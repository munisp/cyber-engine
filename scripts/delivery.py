"""A bounded Kafka to Temporal delivery with real persistence and replay."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import secrets

from confluent_kafka import Producer, Consumer
from confluent_kafka.admin import AdminClient, NewTopic
import psycopg
from psycopg import sql
import redis
from temporalio import activity
from temporalio.client import Client
from temporalio.worker import Worker

from cyberengine.bridge import TENANTS, seal, unpack, receipt, index, persist
from scripts.lab import require, HOST
from scripts.flow import Deliver


def setup(lab):
    roles = {}
    with psycopg.connect(**lab.pg) as db:
        db.execute('CREATE EXTENSION pgaudit')
        db.execute('''CREATE TABLE receipts (tenant text NOT NULL, ref text NOT NULL,
           priority integer NOT NULL CHECK(priority IN (1,2)), created bigint NOT NULL,
           PRIMARY KEY(tenant,ref))''')
        db.execute('ALTER TABLE receipts ENABLE ROW LEVEL SECURITY')
        db.execute('ALTER TABLE receipts FORCE ROW LEVEL SECURITY')
        db.execute('''CREATE POLICY bound ON receipts USING (tenant=current_user)
                      WITH CHECK (tenant=current_user)''')
        for t in TENANTS:
            password = secrets.token_hex(24)
            roles[t] = dict(lab.pg, user=t, password=password)
            db.execute(sql.SQL('CREATE ROLE {} LOGIN PASSWORD {}').format(sql.Identifier(t),sql.Literal(password)))
            db.execute(sql.SQL('GRANT SELECT, INSERT ON receipts TO {}').format(sql.Identifier(t)))
    return roles


async def deliver(lab, case):
    item = receipt('harbor', case)
    roles = setup(lab)
    audit_start = (lab.root/'postgres.log').stat().st_size
    cache = redis.Redis(host=HOST,port=lab.redis_port,password=lab.redis_key,
                        socket_timeout=3,socket_connect_timeout=3)
    key = secrets.token_bytes(32)
    topic = 'receipts.harbor'
    settings = {'bootstrap.servers':lab.broker, 'socket.timeout.ms':10000}
    admin = AdminClient(settings)
    admin.create_topics([NewTopic(topic,1,1)],request_timeout=15)[topic].result(20)
    producer = Producer({**settings,'enable.idempotence':True,'acks':'all','message.timeout.ms':15000})
    delivered = []
    for _ in range(2):
        producer.produce(topic,key=item['ref'],value=seal(item,key),
                         on_delivery=lambda err,msg: delivered.append(err is None))
    require(producer.flush(20)==0 and delivered==[True,True],'durable publish')
    consumer = Consumer({**settings,'group.id':'case-index','enable.auto.commit':False,
                          'auto.offset.reset':'earliest','enable.auto.offset.store':False})
    consumer.subscribe([topic])
    client = await Client.connect(lab.temporal)
    attempts = []
    try:
        for replay in range(2):
            message = consumer.poll(20)
            require(message is not None and not message.error(),'broker delivery')
            record = unpack(message.value(),key,'harbor')
            require(message.key()==record['ref'].encode() and record==item,'broker receipt binding')

            @activity.defn(name='save_receipt')
            def save(ref: str) -> int:
                require(ref == record['ref'],'workflow binding')
                attempt = activity.info().attempt
                with psycopg.connect(**roles['harbor']) as db:
                    persist(db,record)
                if not replay and attempt==1:
                    # Deliberate interruption after PostgreSQL commit, before search delivery.
                    raise RuntimeError('staging interruption')
                index(lab.client,lab.search,record)
                cache.set('harbor:'+ref,b'indexed',ex=60,nx=True)
                return attempt

            queue = 'receipt-'+str(replay)
            with ThreadPoolExecutor(2) as executor:
                async with Worker(client,task_queue=queue,workflows=[Deliver],
                                  activities=[save],activity_executor=executor):
                    attempts.append(await client.execute_workflow(Deliver.run,record['ref'],
                        task_queue=queue,id=topic+'-'+str(message.offset()),
                        execution_timeout=timedelta(seconds=50)))
            partition, = consumer.commit(message=message,asynchronous=False)
            require(not partition.error and partition.offset==message.offset()+1,'consumer checkpoint')
    finally:
        consumer.close()
    require(attempts==[2,1],'Temporal retry and replay')
    require(cache.get('harbor:'+item['ref'])==b'indexed' and
            cache.ttl('harbor:'+item['ref'])>0 and not cache.exists('summit:'+item['ref']),'cache TTL')
    cache.close()
    with psycopg.connect(**roles['summit']) as db:
        require(db.execute('SELECT count(*) FROM receipts').fetchone()==(0,),'RLS read')
        try:
            persist(db,item)
        except psycopg.errors.InsufficientPrivilege:
            pass
        else:
            raise RuntimeError('RLS write')
    with psycopg.connect(**roles['harbor']) as db:
        require(db.execute('SELECT count(*) FROM receipts').fetchone()==(1,),'deduplication')
    hits = lab.client.get(lab.search+'/receipts-harbor/_search').raise_for_status().json()['hits']
    require(hits['total']['value']==1 and hits['hits'][0]['_source']==item,'search projection')
    with (lab.root/'postgres.log').open('rb') as f:
        f.seek(audit_start)
        log = f.read().decode()
    require(all(any('AUDIT: SESSION' in line and operation in line for line in log.splitlines())
                for operation in (',WRITE,INSERT,',',READ,SELECT,')), 'pgAudit')
    return dict(kafka_messages=2, temporal_attempts=attempts, postgres_rows=1,
                indexed_receipts=1, cross_tenant_read_rows=0, cross_tenant_write='denied',
                audit=['INSERT','SELECT'],redis='expiring marker')
