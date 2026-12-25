"""A bounded Kafka to Temporal delivery with real persistence and replay."""
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
import asyncio
import secrets
import json
import subprocess
import sys

from confluent_kafka import Producer, Consumer
from confluent_kafka.admin import AdminClient, NewTopic
import psycopg
from psycopg import sql
import redis
from temporalio import activity
from temporalio.client import Client
from temporalio.worker import Worker

from cyberengine.bridge import TENANTS, seal, unpack, receipt, index, persist, load_receipt
from scripts.lab import require, HOST
from scripts.flow import Deliver
from scripts.interruption import settings as consumer_settings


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
    port = int(lab.broker.split(':')[1])
    crash = subprocess.run([sys.executable,'-m','scripts.interruption'],
        input=json.dumps(dict(broker=port,port=lab.pg['port'],password=roles['harbor']['password'],
                             key=key.hex(),ref=item['ref'])).encode(),
        env=lab.env,timeout=40,capture_output=True)
    require(crash.returncode==72,'consumer did not reach interruption point')
    with psycopg.connect(**roles['harbor']) as db:
        require(db.execute('SELECT ref FROM receipts').fetchall()==[(item['ref'],)],'commit before crash')
    consumer = Consumer(consumer_settings(port))
    consumer.subscribe([topic])
    client = await Client.connect(lab.temporal)
    attempts = []
    try:
        for replay in range(2):
            message = consumer.poll(35)
            require(message is not None and not message.error(),'broker delivery')
            require(message.offset()==replay,'checkpoint skipped or duplicated')
            record = unpack(message.value(),key,'harbor')
            require(message.key()==record['ref'].encode() and record==item,'broker receipt binding')

            # Commit the authenticated projection before scheduling. Workers only need the key.
            with psycopg.connect(**roles['harbor']) as db:
                persist(db,record)
            queue = 'receipt-'+str(replay)
            handle = await client.start_workflow(Deliver.run,record['ref'],
                task_queue=queue,id=topic+'-'+str(message.offset()),
                execution_timeout=timedelta(seconds=65))
            if not replay:
                stopped = await asyncio.to_thread(subprocess.run,
                    [sys.executable,'-m','scripts.worker_loss'],
                    input=json.dumps(dict(temporal=lab.temporal.split(':')[1],port=lab.pg['port'],
                        password=roles['harbor']['password'],ref=record['ref'])).encode(),
                    env=lab.env,timeout=35,capture_output=True)
                require(stopped.returncode==73,'first Temporal worker did not reach read boundary')

            @activity.defn(name='save_receipt')
            def save(ref: str) -> int:
                with psycopg.connect(**roles['harbor']) as db:
                    projection = load_receipt(db,'harbor',ref)
                index(lab.client,lab.search,projection)
                cache.set('harbor:'+ref,b'indexed',ex=60,nx=True)
                return activity.info().attempt

            with ThreadPoolExecutor(2) as executor:
                async with Worker(client,task_queue=queue,workflows=[Deliver],
                                  activities=[save],activity_executor=executor):
                    attempts.append(await handle.result())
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
    return dict(kafka_messages=2, restarted_consumer_offsets=[0,1], committed_before_exit=True,
                temporal_worker_replaced=True,temporal_attempts=attempts, postgres_rows=1,
                indexed_receipts=1, cross_tenant_read_rows=0, cross_tenant_write='denied',
                audit=['INSERT','SELECT'],redis='expiring marker')
