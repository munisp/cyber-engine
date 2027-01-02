"""Three disposable Kafka brokers. Recover two authenticated tenant streams after leader loss."""
from concurrent.futures import ThreadPoolExecutor
import json
import secrets
from time import monotonic,monotonic_ns,sleep
from cyberengine.inbox import decode
from cyberengine.bridge import TENANTS,receipt,seal,unpack
from cyberengine.store import digest,now
from scripts.lab import address,require,wait
from scripts import broker_access


def same_cluster(meta,cluster,brokers,required):
    # Never infer cluster identity or tenant routing from broker count alone.
    return (meta.cluster_id==cluster and required<=set(meta.brokers)<=set(brokers)
            and all(type(i) is int and type(b.id) is int and b.id==i and f'{b.host}:{b.port}'==brokers[i][0]
                    for i,b in meta.brokers.items()))


def partition_ready(topic,expected,leader):
    if topic.error or set(topic.partitions)!={0} or type(next(iter(topic.partitions))) is not int:
        return False
    p=topic.partitions[0]
    return (not p.error and type(p.id) is int and p.id==0 and type(p.leader) is int and p.leader in expected
            and all(type(node) is int for node in (*p.replicas,*p.isrs)) and
            len(p.replicas)==3 and set(p.replicas)=={1,2,3} and
            len(p.isrs)==len(expected) and set(p.isrs)==expected and
            (leader is None or p.leader==leader))


def history_route(brokers, count, leader):
    """Bootstrap only from the expected live set for this publication phase."""
    require(type(count) is int and count in (0,12,24) and set(brokers)=={1,2,3},
            'unknown history phase')
    live = {2,3} if count==12 else {1,2,3}
    require(type(leader) is int and leader in live, 'unexpected history leader')
    return live, ','.join(brokers[i][0] for i in sorted(live))


def check_history_route(read, cluster, brokers, topic, live, leader, *, rejoining_from=None, pause=sleep):
    """Wait only for the preceding phase. No assignment until the current route is visible."""
    require(live in ({2,3},{1,2,3}) and type(leader) is int and leader in live,
            'invalid target history topology')
    previous = None
    if rejoining_from is not None:
        require(live=={1,2,3} and type(rejoining_from) is int and rejoining_from in (2,3),
                'invalid prior history leader')
        previous = ({2,3},rejoining_from)
    elif live=={2,3}:
        previous = ({1,2,3},1)
    observations = []
    for attempt in range(20):
        meta=read()
        require(same_cluster(meta,cluster,brokers,live) and set(meta.topics)=={topic}
                and meta.topics[topic].topic==topic, 'changed history route')
        view=meta.topics[topic]
        ready=partition_ready(view,live,leader)
        require(ready or (previous is not None and partition_ready(view,*previous)),
                'unexpected history replication')
        partition=view.partitions[0]
        observations.append(dict(leader=partition.leader, in_sync=sorted(partition.isrs)))
        if ready:
            return observations
        if attempt<19:
            pause(.1)
    raise RuntimeError('stale history route')


def observe_access(read, *, target, transient=None, pause=sleep):
    """Track actual responders. A bootstrap address does not select the replying broker."""
    confirmed=set()
    observations=[]
    for _ in range(36):
        node,status=read()
        require(type(node) is int and node in (1,2,3) and status in ('visible','denied'),
                'unknown broker decision')
        observations.append([node,status])
        if status != target:
            require(status == transient and node not in confirmed, 'unexpected broker permission')
            pause(.1)
            continue
        confirmed.add(node)
        if len(confirmed)==3:
            return observations
    raise RuntimeError('incomplete broker decisions')


def observe_reader(read, *, withdrawn, pause=sleep):
    return observe_access(read, target='denied' if withdrawn else 'visible',
                          transient='visible' if withdrawn else None, pause=pause)


def publisher_ready(read, pause=sleep):
    return observe_access(read, target='visible', transient='denied', pause=pause)


def named_reader(create, settings, brokers, *, clock=monotonic):
    """Wait for a named connection before asking for a topic decision.

    Client statistics establish readiness only. The reply itself must still
    identify the responding broker and pass every metadata check.
    """
    ready = False

    def observe(raw):
        nonlocal ready
        rows = json.loads(raw)['brokers'].values()
        ready = any(type(row.get('nodeid')) is int and row['nodeid'] in brokers
                    and row.get('nodename') == brokers[row['nodeid']][0]
                    and row.get('state') == 'UP' for row in rows)

    client = create(settings | {'allow.auto.create.topics': False,
                                'statistics.interval.ms': 100, 'stats_cb': observe})
    deadline = clock() + 6
    while not ready:
        remaining = deadline - clock()
        require(remaining > 0, 'reader has no named broker connection')
        client.poll(min(.15, remaining))
    return client


def setup_origin(meta, cluster, brokers):
    """Do not create topics through a bootstrap-only connection."""
    node = meta.orig_broker_id
    controller = meta.controller_id
    if (type(node) is not int or node not in brokers
            or type(controller) is not int or controller not in brokers
            or not same_cluster(meta,cluster,brokers,set(brokers))
            or meta.orig_broker_name != f'ssl://{brokers[node][0]}/{node}'):
        return None
    return [node, controller]


def metadata_decision(meta,cluster,brokers,topic,denial_code):
    node=meta.orig_broker_id
    require(same_cluster(meta,cluster,brokers,{1,2,3}) and type(node) is int and node in brokers and
            meta.orig_broker_name==f'ssl://{brokers[node][0]}/{node}' and set(meta.topics)=={topic},
            'unexpected metadata origin')
    result=meta.topics[topic]
    require(result.topic==topic,'unexpected topic response')
    if result.error is not None:
        require(result.error.code()==denial_code and not result.partitions,'unexpected topic error')
        return node,'denied'
    require(partition_ready(result,{1,2,3},None),'unexpected topic topology')
    return node,'visible'


def initial_descriptions(topics,read,pause=sleep):
    """Allow propagation only before the first write. Pin every observed identity."""
    pinned={}
    for attempt in range(1,5):
        current=read()
        require(current.keys()<=topics.keys(),'unknown receipt stream')
        for tenant,stream in current.items():
            require(pinned.setdefault(tenant,stream)==stream,'topic changed during startup')
        # Never combine partial responses into a successful snapshot.
        if current.keys()==topics.keys():
            return current,attempt
        if attempt<4:
            pause(0.25*2**(attempt-1))
    raise RuntimeError('incomplete initial topic metadata')


class BrokerLost(RuntimeError):
    """Topic creation may have committed before the broker handle disappeared."""


def create_streams(names,connect,create):
    for attempt in (1,2):
        admin,meta=connect()
        existing=set(names).intersection(meta.topics)
        require(attempt==2 or not existing,'unexpected existing receipt topic')
        missing=[name for name in names if name not in existing]
        try:
            if missing:
                create(admin,missing,attempt==2)
            return admin,attempt
        except BrokerLost:
            if attempt==2:
                raise
    raise AssertionError('unreachable')


class WatermarkHandleLost(RuntimeError):
    """The read-only range request lost its local Kafka broker handle."""


class WatermarkLeaderChanged(RuntimeError):
    """The old leader rejected a range read during the controlled leader transfer."""


class ReaderRetired(RuntimeError):
    """Planned local reader shutdown after the first half of Summit's retained history."""


def replay_histories(check_topics, replay, clock=monotonic, *, retirement=False):
    """One loss retry per phase. A separate planned retirement never resets that budget."""
    require(type(retirement) is bool, 'invalid reader retirement plan')
    deadlines = {}
    retried = retired = False
    for _ in range(3):
        check_topics()
        counts = {}
        for tenant in TENANTS:
            deadline = deadlines.setdefault(tenant, clock()+30)
            require(clock() < deadline, 'publisher history deadline')
            try:
                counts[tenant] = replay(tenant, deadline)
            except (WatermarkHandleLost, WatermarkLeaderChanged):
                if retried:
                    raise
                retried = True
                break
            except ReaderRetired:
                require(retirement and not retired and tenant == 'summit' and counts == {'harbor':24},
                        'unexpected reader retirement')
                retired = True
                break
            require(clock() < deadline, 'publisher history deadline')
        else:
            require(retirement == retired, 'missing reader retirement')
            check_topics()
            return counts
        # All opened consumers have closed. Recheck topic generations
        # before restarting at offset zero, discarding even a verified peer.
    raise RuntimeError('publisher history retry limit')


def check_range(bounds, count):
    require(type(bounds) is tuple and len(bounds)==2 and all(type(n) is int for n in bounds)
            and bounds==(0,count), 'unexpected retained receipt range')


def confirm_prefix(stream, manifest, key, bounds, read, *, verified=None):
    """Replay a bounded sender commitment. Never advance a group offset."""
    count=len(manifest)
    require(type(manifest) is tuple and count in (0,12,24), 'unexpected producer history')
    check_range(bounds(),count)
    for n in range(count):
        offset,_=decode(stream,manifest,key,read())
        require(offset==n, 'receipt prefix reordered')
        if verified is not None:
            verified(n+1)
    check_range(bounds(),count)
    return count


def confirm_acks(stream, manifest, key, deliveries):
    """Check the callback attached to each specific submission, in any callback order."""
    end=len(manifest)
    require(end in (12,24,36) and len(deliveries)==12, 'incomplete producer reports')
    remaining=set(range(end-12,end))
    for expected,error,message in deliveries:
        require(error is None and type(expected) is int and expected in remaining,
                'duplicate or failed producer report')
        offset,_=decode(stream,manifest,key,message)
        require(offset==expected, 'mismatched producer report')
        remaining.remove(expected)
    require(not remaining,'missing producer report')
    return len(deliveries)


def exercise(lab):
    from scripts.broker_recovery import Recovery
    from scripts.standby import transport_report
    from confluent_kafka import Consumer,Producer,TopicPartition,KafkaException,KafkaError
    from confluent_kafka.admin import AdminClient,NewTopic
    nodes,setup,clients=broker_access.credentials(lab.root)
    brokers={}
    endpoints=set()
    while len(endpoints)<6:
        endpoints.add(address())
    for i in range(1,4):
        brokers[i]=(endpoints.pop(),endpoints.pop())
    voters=','.join(f'{i}@{pair[1]}' for i,pair in brokers.items())
    from scripts.kafka_runtime import BrokerFiles
    lab.broker_files=BrokerFiles(lab.home)
    kafka=lab.broker_files.bin
    def jvm(i):
        return dict(KAFKA_HEAP_OPTS='-Xms128m -Xmx192m -XX:ActiveProcessorCount=2',
                    LOG_DIR=str(lab.root/f'logs-{i}'))
    cluster=lab.run([kafka/'kafka-storage.sh','random-uuid'],jvm(1)).decode().strip()
    def prepare(i):
        data,control=brokers[i]
        path=lab.root/f'kafka-{i}.properties'
        path.write_text(f"""process.roles=broker,controller
node.id={i}
controller.quorum.voters={voters}
listeners=SSL://{data},CONTROLLER://{control}
advertised.listeners=SSL://{data},CONTROLLER://{control}
controller.listener.names=CONTROLLER
{nodes[i]}
log.dirs={lab.root}/storage-{i}
offsets.topic.replication.factor=3
offsets.topic.num.partitions=1
transaction.state.log.replication.factor=3
transaction.state.log.min.isr=2
min.insync.replicas=2
unclean.leader.election.enable=false
auto.create.topics.enable=false
group.initial.rebalance.delay.ms=0
""")
        lab.run([kafka/'kafka-storage.sh','format','-t',cluster,'-c',path],jvm(i))
        return path
    with ThreadPoolExecutor(max_workers=3) as pool:
        configs=dict(zip(brokers,pool.map(prepare,brokers)))
    def start(i):
        lab.broker_files.check(f'broker-{i}')
        lab.start(f'broker-{i}',[kafka/'kafka-server-start.sh',configs[i]],**jvm(i))
    for i in brokers:
        start(i)
    for i in brokers:
        lab.ready(f'broker-{i}',lambda:lab.connected(brokers[i][0]))
    settings={'bootstrap.servers':','.join(p[0] for p in brokers.values()),
              'socket.timeout.ms':6000,'log_level':0}
    for identities in clients.values():
        for identity in identities.values():
            identity.update(settings)
    topics={t:'receipts.'+t for t in TENANTS}
    origins=[]
    def connect():
        client=AdminClient(settings|setup|{'allow.auto.create.topics':False})
        meta=None
        def ready():
            nonlocal meta
            try:
                meta=client.list_topics(timeout=3)
                origin=setup_origin(meta,cluster,brokers)
                if origin is None:
                    return False
                origins.append(origin)
                return True
            except KafkaException:
                return False
        wait(ready,'registered brokers, named responder and controller',50)
        return client,meta

    def create(client,names,retry):
        specs=[NewTopic(name,num_partitions=1,replica_assignment=[[1,2,3]]) for name in names]
        futures=client.create_topics(specs,request_timeout=30)
        require(set(futures)==set(names),'incomplete topic creation response')
        lost=False
        for future in futures.values():
            try:
                future.result(timeout=35)
            except KafkaException as exc:
                code=exc.args[0].code()
                if code==KafkaError._DESTROY_BROKER:
                    lost=True
                elif not (retry and code==KafkaError.TOPIC_ALREADY_EXISTS):
                    raise
        if lost:
            raise BrokerLost('broker handle lost during topic creation')

    # A fresh handle must revalidate the cluster. Both streams still have to
    # pass the topology check and produce contiguous offsets starting at zero.
    admin,attempts=create_streams(list(topics.values()),connect,create)
    stages=[]
    leaders={}
    def healthy(expected,leader=None):
        try:
            meta=admin.list_topics(timeout=3)
            if (same_cluster(meta,cluster,brokers,expected) and
                    all(partition_ready(meta.topics[name],expected,leader) for name in topics.values())):
                leaders.update({t:meta.topics[name].partitions[0].leader for t,name in topics.items()})
                return True
            return False
        except (KeyError,KafkaException):
            return False
    wait(lambda:healthy({1,2,3},1),'fully replicated original leaders',45)
    stages.append('initial')
    keys={t:secrets.token_bytes(32) for t in TENANTS}
    expected={t:[] for t in TENANTS}
    broker_access.policy(admin,topics,install=True)
    def decision(role, tenant):
        client=named_reader(AdminClient,clients[role][tenant],brokers)
        topic=topics[tenant]
        return metadata_decision(client.list_topics(topic=topic,timeout=6),cluster,brokers,topic,
                                 KafkaError.TOPIC_AUTHORIZATION_FAILED)

    # An admin readback can precede propagation at another broker. Do not
    # initialize an idempotent producer until its own grant is visible there.
    grants={t:publisher_ready(lambda t=t: decision('publisher',t)) for t in TENANTS}
    producers={t:Producer(clients['publisher'][t]|{'enable.idempotence':True,'acks':'all',
                                                   'message.timeout.ms':30000}) for t in TENANTS}
    denials={}
    def check_access():
        broker_access.policy(admin,topics)
        denials[stages[-1]]=broker_access.isolation(clients,topics)
    writes=[]
    def publish():
        phase=len(writes)
        require(phase<3 and len(stages)==phase+1 and
                all(len(expected[t])==phase*12 for t in TENANTS),'wrong sender phase')
        # No writes until both retained prefixes match, including their topic IDs.
        prior = writes[1]['leaders'] if phase==2 else None
        prefixes,readers,routes=recovery.prefixes(expected,brokers,leaders,retirement=phase==2,
                                                   rejoining_from=prior)
        require(prefixes=={t:len(expected[t]) for t in TENANTS},'incomplete pre-publication histories')
        validated=monotonic_ns()
        deliveries={t:[] for t in TENANTS}
        for t,topic in topics.items():
            for _ in range(12):
                n=len(expected[t])
                item=receipt(t,dict(id=digest([t,n]),p=2,created=now()))
                def ack(err,msg,tenant=t,index=n):
                    deliveries[tenant].append((index,err,msg))
                producers[t].produce(topic,partition=0,key=item['ref'].encode(),
                                     value=seal(item,keys[t]),on_delivery=ack)
                expected[t].append(item)
        pending=[producer.flush(35) for producer in producers.values()]
        require(pending==[0,0],'missing broker acknowledgement')
        reports={t:confirm_acks(recovery.streams[t],tuple(map(digest,expected[t])),
                                keys[t],deliveries[t]) for t in TENANTS}
        writes.append(dict(phase=stages[-1],leaders=dict(leaders),prefixes=prefixes,readers=readers,routes=routes,
                           verified_reports=reports))
        return validated,monotonic_ns()
    recovery=Recovery(lab,clients['reader'],admin,cluster,topics,keys)
    publish()
    recovery.drain(expected,0)
    check_access()
    started=monotonic_ns()
    # Terminate only the disposable child that holds both partition leaders.
    lab.jobs['broker-1'].kill()
    lab.jobs['broker-1'].wait(10)
    stopped=monotonic_ns()
    wait(lambda:healthy({2,3}),'quorum leadership transfer',60)
    elected=monotonic_ns()
    stages.append('leader_loss')
    validated,acknowledged=publish()
    timeline=[(stamp-started)//1000 for stamp in (stopped,elected,validated,acknowledged)]
    elapsed=round(timeline[-1]/1000)
    recovery.promote()
    recovery.drain(expected,1)
    check_access()
    start(1)
    wait(lambda:healthy({1,2,3}),'rejoin and replica catch-up',60)
    stages.append('rejoined')
    publish()
    recovery.drain(expected,2)
    check_access()
    result={}
    for t,topic in topics.items():
        client=Consumer(clients['reader'][t]|{'group.id':broker_access.group(t,'reader'),'enable.auto.commit':False})
        try:
            client.assign([TopicPartition(topic,0,0)])
            low,high=client.get_watermark_offsets(TopicPartition(topic,0),timeout=15)
            require((low,high)==(0,len(expected[t])),'unexpected broker range')
            for n,item in enumerate(expected[t]):
                msg=client.poll(15)
                require(msg is not None and not msg.error() and msg.topic()==topic and msg.offset()==n
                        and msg.key()==item['ref'].encode() and unpack(msg.value(),keys[t],t)==item,
                        'receipt order, identity or content changed')
            other,=[name for name in TENANTS if name!=t]
            try:
                unpack(msg.value(),keys[t],other)
            except ValueError:
                pass
            else:
                raise RuntimeError('wrong tenant accepted')
            result[t]=dict(before=12,degraded=12,rejoined=12,verified=high,missing=0,
                           duplicates=0,wrong_binding='denied')
        finally:
            client.close()
    def reader_decision():
        return decision('reader','harbor')

    before=observe_reader(reader_decision,withdrawn=False)
    broker_access.policy(admin,topics,withdraw=True)
    after=observe_reader(reader_decision,withdrawn=True)
    broker_access.hidden(clients['reader']['harbor'],topics['harbor'])
    key,value=broker_access.first(clients['reader']['summit'],topics['summit'],'inbox-summit',denied=False)
    original=expected['summit'][0]
    require(key==original['ref'].encode() and unpack(value,keys['summit'],'summit')==original,
            'withdrawal affected retained tenant')
    return dict(database_transport=transport_report(lab),inbox=recovery.report(),broker_denials=denials,
                publisher_observations=grants, withdrawal_observations=dict(before=before,after=after),
                reader_withdrawal=dict(harbor='metadata_denied',summit='receipt_verified'),brokers=3,topic_setup_attempts=attempts,
                setup_origins=origins,
                initial_metadata_attempts=recovery.metadata_attempts,verified_topology=stages,minimum_in_sync=2,leader_loss=True,replicas_after_rejoin=3,
                tenants=result,write_recovery_ms=elapsed,write_checks=writes,
                recovery_marks_us=timeline)
