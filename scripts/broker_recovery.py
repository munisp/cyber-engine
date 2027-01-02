"""Supervised handoff of two local Kafka streams to a promoted PostgreSQL replica."""
from dataclasses import replace
from concurrent.futures import ThreadPoolExecutor
import psycopg
from psycopg import sql
from confluent_kafka import Consumer,KafkaError,KafkaException,TopicCollection,TopicPartition
from cyberengine.bridge import TENANTS
from cyberengine.inbox import Stream,position,apply,topic_generation
from cyberengine.store import digest
from scripts.lab import require
from scripts import standby
from scripts.quorum import history_route,check_history_route
from scripts.quorum import initial_descriptions,confirm_prefix,replay_histories,WatermarkHandleLost,WatermarkLeaderChanged,ReaderRetired
from time import monotonic


def install(owner):
    with standby.session(owner,standby.tls.OWNER) as db:
        db.execute("SET synchronous_commit='remote_apply'")
        db.execute('''CREATE TABLE receipt_positions (
            tenant text NOT NULL, pin text NOT NULL, pos bigint NOT NULL CHECK(pos BETWEEN 0 AND 4095),
            ref text NOT NULL, PRIMARY KEY(tenant,pos),
            FOREIGN KEY(tenant,ref) REFERENCES receipts(tenant,ref))''')
        db.execute('ALTER TABLE receipt_positions ENABLE ROW LEVEL SECURITY')
        db.execute('ALTER TABLE receipt_positions FORCE ROW LEVEL SECURITY')
        db.execute('''CREATE POLICY scoped ON receipt_positions USING (tenant=current_user)
                      WITH CHECK (tenant=current_user)''')
        for tenant in TENANTS:
            db.execute(sql.SQL('GRANT SELECT ON receipt_positions TO {}').format(sql.Identifier(tenant)))


def check_failure(db,owner,stream,manifest,key,msg):
    # Deliberately withhold permission for the second write in the transaction.
    try:
        apply(db,stream,manifest,key,msg)
    except psycopg.errors.InsufficientPrivilege as exc:
        require(exc.diag.table_name=='receipt_positions' or 'receipt_positions' in exc.diag.message_primary,
                'wrong operation rejected')
    else:
        raise RuntimeError('unapproved checkpoint')
    require(position(db,stream,manifest)==0 and
            db.execute('SELECT count(*) FROM receipts').fetchone()==(0,),'partial database commit')
    with standby.session(owner,standby.tls.OWNER) as admin:
        admin.execute(sql.SQL('GRANT INSERT ON receipt_positions TO {}').format(sql.Identifier(stream.tenant)))


def describe(admin,cluster,topics,*,initial=False):
    meta=admin.list_topics(timeout=10)
    require(meta.cluster_id==cluster,'broker cluster changed')
    futures=admin.describe_topics(TopicCollection(list(topics.values())),request_timeout=15)
    require(set(futures)==set(topics.values()),'incomplete broker description response')
    result={}
    for tenant,name in topics.items():
        try:
            info=futures[name].result(20)
        except KafkaException as exc:
            if initial and exc.args and isinstance(exc.args[0],KafkaError) and (
                    exc.args[0].code()==KafkaError.UNKNOWN_TOPIC_OR_PART):
                continue
            raise
        require(info.name==name and not info.is_internal and
                [p.id for p in info.partitions]==[0],'changed partition assignment')
        uid=info.topic_id
        result[tenant]=Stream(tenant,cluster,topic_generation(uid.get_most_significant_bits(),
                                                             uid.get_least_significant_bits()))
    require(len({s.generation for s in result.values()})==len(result),'shared topic identity')
    return result


def consume(settings,db_options,stream,key,manifest,start,end,owner=None):
    topic=stream.topic
    replays=0
    consumer=Consumer(settings|{'group.id':'inbox-'+stream.tenant,'enable.auto.commit':False,
                                'enable.auto.offset.store':False,'auto.offset.reset':'error',
                                'allow.auto.create.topics':False})
    try:
        with standby.session(db_options,stream.tenant,autocommit=True) as db:
            cursor=position(db,stream,manifest)
            require(cursor==start,'wrong resume point')
            low,high=consumer.get_watermark_offsets(TopicPartition(topic,0),timeout=15)
            require(low==0 and high==len(manifest) and cursor<end<=high,'unexpected stream bounds')
            # Deliberately redeliver the last committed receipt on every reopen.
            resume=max(0,cursor-1)
            if not cursor:
                # Poll a real later record before permitting the initial transaction.
                consumer.assign([TopicPartition(topic,0,1)])
                later=consumer.poll(15)
                try:
                    apply(db,stream,manifest,key,later)
                except ValueError as exc:
                    require(str(exc)=='delivery gap','unexpected gap rejection')
                else:
                    raise RuntimeError('skipped first offset')
                require(position(db,stream,manifest)==0,'gap advanced the cursor')
            consumer.assign([TopicPartition(topic,0,resume)])
            for n in range(resume,end):
                msg=consumer.poll(15)
                require(msg is not None and not msg.error() and msg.offset()==n,'broker replay position')
                if n==0:
                    check_failure(db,owner,stream,manifest,key,msg)
                    def concurrent():
                        with standby.session(db_options,stream.tenant,autocommit=True) as second:
                            return apply(second,stream,manifest,key,msg)
                    with ThreadPoolExecutor(2) as pool:
                        first=pool.submit(concurrent)
                        second=pool.submit(concurrent)
                        require(sorted([first.result(),second.result()])==['committed','replayed'],
                                'concurrent delivery')
                else:
                    outcome=apply(db,stream,manifest,key,msg)
                    replays+=int(outcome=='replayed')
                    require(outcome==('replayed' if n<cursor else 'committed'),'unexpected replay')
            committed=position(db,stream,manifest)
            require(committed==end,'checkpoint drift')
            require(db.execute('SELECT count(*) FROM receipts').fetchone()==(end,),'wrong receipt count')
            require(db.execute('SELECT count(*) FROM receipt_positions WHERE tenant<>current_user')
                    .fetchone()==(0,),'peer cursor visible')
            other,=[t for t in TENANTS if t!=stream.tenant]
            try:
                db.execute('INSERT INTO receipt_positions (tenant,pin,pos,ref) VALUES (%s,%s,%s,%s)',
                           (other,stream.pin,4000,msg.key().decode()))
            except psycopg.errors.InsufficientPrivilege:
                pass
            else:
                raise RuntimeError('peer position insert')
            try:
                position(db,replace(stream,tenant=other),manifest)
            except PermissionError:
                pass
            else:
                raise RuntimeError('wrong tenant connection')
            try:
                position(db,replace(stream,generation='B'*21+'A'),manifest)
            except ValueError:
                pass
            else:
                raise RuntimeError('unrecognized topic generation accepted')
            return cursor,committed,replays
    finally:
        consumer.close()


def read_bounds(client,part,timeout,size,record):
    """Only an uncached read may signal a restart of both tenant histories."""
    try:
        pair=client.get_watermark_offsets(part,timeout=timeout,cached=False)
    except KafkaException as exc:
        if not exc.args or not isinstance(exc.args[0],KafkaError):
            raise
        code=exc.args[0].code()
        if code==KafkaError._DESTROY_BROKER:
            record['outcome']='watermark_lost'
            raise WatermarkHandleLost('broker lost during range read') from exc
        # Only the leader-loss phase has a twelve-message sender commitment.
        if code==KafkaError.NOT_LEADER_FOR_PARTITION and size==12:
            record['outcome']='leader_changed'
            raise WatermarkLeaderChanged('leader changed during range read') from exc
        raise
    record['ranges']+=1
    return pair


class Recovery:
    def __init__(self,lab,readers,admin,cluster,topics,keys):
        self.lab,self.readers,self.admin=lab,readers,admin
        self.cluster,self.topics,self.keys=cluster,topics,keys
        self.streams,self.metadata_attempts=initial_descriptions(
            topics,lambda:describe(admin,cluster,topics,initial=True))
        self.roles,self.replica=standby.pair(lab)
        install(lab.pg)
        self.records={t:dict(start_positions=[],committed=0,redeliveries=0) for t in TENANTS}

    def prefixes(self,expected,brokers,leaders,*,retirement,rejoining_from):
        """Use each tenant's read-only identity before allowing either publisher."""
        histories={t:tuple(map(digest,expected[t])) for t in TENANTS}
        require(not retirement or all(len(v)==24 for v in histories.values()),'retirement phase')
        require((rejoining_from is not None)==retirement, 'missing prior history topology')
        pending=retirement
        readers=[]
        routes=[]
        def check_topics():
            require(describe(self.admin,self.cluster,self.topics)==self.streams,
                    'topic changed during replay')

        def replay(tenant,deadline):
            stream=self.streams[tenant]
            manifest=histories[tenant]
            record=dict(tenant=tenant,verified=0,ranges=0,outcome='pending')
            def verified(count):
                nonlocal pending
                record['verified']=count
                if pending and tenant=='summit' and count==12:
                    pending=False
                    record['outcome']='retired'
                    raise ReaderRetired('planned close before final range check')
            leader=leaders[tenant]
            live,bootstrap=history_route(brokers,len(manifest),leader)
            client=Consumer(self.readers[tenant]|{'group.id':'inbox-'+tenant,
                'bootstrap.servers':bootstrap,
                'enable.auto.commit':False,'enable.auto.offset.store':False,
                'auto.offset.reset':'error','allow.auto.create.topics':False})
            try:
                part=TopicPartition(stream.topic,0,0)
                def remaining():
                    left=deadline-monotonic()
                    require(left>0,'publisher history deadline')
                    return min(left,15)
                # Resolve only this tenant's topic before assignment or an
                # uncached range read. Charge setup to the original deadline.
                def route():
                    return client.list_topics(topic=stream.topic,timeout=remaining())
                previous = rejoining_from[tenant] if retirement else None
                observations = check_history_route(route,self.cluster,brokers,stream.topic,live,leader,
                                                   rejoining_from=previous)
                remaining()
                routes.append(dict(tenant=tenant, observations=observations))
                if manifest:
                    client.assign([part])
                def bounds():
                    return read_bounds(client,part,remaining(),len(manifest),record)
                count=confirm_prefix(stream,manifest,self.keys[tenant],bounds,
                                     lambda:client.poll(remaining()),verified=verified)
                record['outcome']='complete'
                return count
            finally:
                client.close()
                readers.append(record)

        counts=replay_histories(check_topics,replay,retirement=retirement)
        return counts,readers,routes

    def drain(self,expected,phase):
        require(phase in (0,1,2) and all(len(v['start_positions'])==phase for v in self.records.values()),
                'out of order recovery stage')
        require(describe(self.admin,self.cluster,self.topics)==self.streams,'topic replaced')
        for t in TENANTS:
            limits=[7 if t=='harbor' else 10,24,36]
            start=limits[phase-1] if phase else 0
            manifest=tuple(map(digest,expected[t]))
            target=dict(self.roles[t])
            if phase:
                target=standby.on_standby(target,self.replica)
            cursor,committed,replays=consume(self.readers[t],target,self.streams[t],self.keys[t],manifest,start,
                           limits[phase],self.lab.pg if not phase else None)
            record=self.records[t]
            record['start_positions'].append(cursor)
            record['committed']=committed
            record['redeliveries']+=replays
            record.update(peer_denied=True,changed_generation_denied=True)
            if phase==0:
                record.update(rollback_verified=True,concurrent_first_delivery=True,gap_denied=True)
                with standby.session(standby.on_standby(target,self.replica),t) as db:
                    require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(True,) and
                            position(db,self.streams[t],manifest)==limits[phase],'standby position')
            else:
                with standby.session(target,t) as db:
                    require(db.execute('SELECT pg_is_in_recovery()').fetchone()==(False,),'not promoted')

        require(describe(self.admin,self.cluster,self.topics)==self.streams,'topic changed during read')

    def promote(self):
        standby.promote(self.lab,self.replica)

    def report(self):
        require(all(len(r['start_positions'])==3 for r in self.records.values()),'missing recovery stage')
        return self.records
