"""Independent negative checks for local continuity, audit custody and health signals."""
import copy
import json
from pathlib import Path
import tempfile
import unittest

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import httpx

from cyberengine.store import audit,digest,now,txn
from scripts import anchor,watchdog
from scripts.preflight import check_resilience
from scripts.release import build,verify
from tests import test_service as base


class Anchors(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    setUp=base.Platform.setUp

    def test_append_and_whole_chain_rollback(self):
        key=Ed25519PrivateKey.generate()
        first=anchor.seal(self.cfg,'harbor',key)
        with txn(self.cfg,'harbor') as db:
            audit(db,self.cfg,'harbor','harbor-owner','example',digest('synthetic'))
        second=anchor.seal(self.cfg,'harbor',key)
        def verify(receipt,expected):
            return anchor.confirm(self.cfg,'harbor',receipt,key.public_key(),expected)
        self.assertEqual(verify(first,digest(first))['unanchored'],1)
        self.assertEqual(verify(second,digest(second))['unanchored'],0)
        with self.assertRaises(ValueError):
            verify(first,digest(second))
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM audit WHERE seq=?',(second['body']['seq'],))
        with self.assertRaisesRegex(ValueError,'rollback'):
            verify(second,digest(second))
        with txn(self.cfg,'harbor') as db:
            audit(db,self.cfg,'harbor','harbor-owner','example',digest('different'))
        with self.assertRaisesRegex(ValueError,'divergence'):
            verify(second,digest(second))

    def test_wrong_scope_signer_and_changed_payload(self):
        key=Ed25519PrivateKey.generate()
        receipt=anchor.seal(self.cfg,'harbor',key)
        pin=key.public_key()
        with self.assertRaises(ValueError):
            anchor.confirm(self.cfg,'summit',receipt,pin,digest(receipt))
        with self.assertRaises(InvalidSignature):
            anchor.confirm(self.cfg,'harbor',receipt,Ed25519PrivateKey.generate().public_key(),digest(receipt))
        changed=copy.deepcopy(receipt)
        changed['body']['seq']+=1
        with self.assertRaises(InvalidSignature):
            anchor.confirm(self.cfg,'harbor',changed,pin,digest(changed))
        self.scope['retention_days']+=1
        with self.assertRaises(ValueError):
            anchor.confirm(self.cfg,'harbor',receipt,pin,digest(receipt))


class Operations(unittest.TestCase):
    def test_local_only_and_bad_responses(self):
        row=dict(source='gateway',silent=False,attention=False,dropped=0,beat=now(),delay=0,
                 late=False,maintenance=False,until=0)
        good=dict(tenant='harbor',data=[row],audit_tag='a'*64)
        def observe(payload,base='https://127.0.0.1:8443'):
            def handler(request):
                return httpx.Response(200,json=payload)
            with httpx.Client(transport=httpx.MockTransport(handler)) as client:
                return watchdog.observe(client,base,'harbor','gateway','synthetic')
        for endpoint in ('http://127.0.0.1:8443','https://example.invalid:123','https://127.0.0.1:123/a'):
            with self.assertRaises(ValueError):
                observe(good,endpoint)
        self.assertEqual(observe(good),'healthy')
        for change in (dict(tenant='summit'),dict(data=[]),dict(data=[row,row]),dict(audit_tag=''),
                       dict(data=[row|dict(silent=1)]),dict(data=[row|dict(maintenance=True)])):
            self.assertEqual(observe(good|change),'unavailable')
        self.assertEqual(observe(good|dict(data=[row|dict(dropped=2)])),'alarm')
        self.assertEqual(observe(good|dict(data=[row|dict(maintenance=True,until=now()+10)])),'maintenance')

    def test_durable_monitored_scope(self):
        with tempfile.TemporaryDirectory() as d:
            folder=Path(d)
            pin=None
            for state,changed,n in [('alarm',True,1),('alarm',False,1),('maintenance',True,2),
                                    ('unavailable',True,3),('healthy',True,4)]:
                result=watchdog.record(folder,'harbor','gateway',state,expected=pin)
                pin=result['pin']
                self.assertEqual((result['state'],result['changed'],result['sequence']), (state,changed,n))
            for t,s in [('summit','gateway'),('harbor','inventory')]:
                with self.assertRaises(PermissionError):
                    watchdog.record(folder,t,s,'healthy',expected=pin)
            folder.chmod(0o755)
            with self.assertRaises(PermissionError):
                watchdog.record(folder,'harbor','gateway','healthy')

    def test_signer_and_reviewed_file_set(self):
        with tempfile.TemporaryDirectory() as d:
            key=Ed25519PrivateKey.generate()
            path=Path(d)/'stage.zip'
            files={'test':b'one'}
            sig=build(files,path,key)
            self.assertEqual(len(verify(path,sig,key.public_key(),files)),64)
            for alt in ({'test':b'two'},files|{'extra':b''},{}):
                with self.assertRaises(ValueError):
                    verify(path,sig,key.public_key(),alt)
            with self.assertRaises(InvalidSignature):
                verify(path,sig,Ed25519PrivateKey.generate().public_key(),files)
            path.write_bytes(path.read_bytes()+b'changed')
            with self.assertRaises(InvalidSignature):
                verify(path,sig,key.public_key(),files)

    def test_service_overclaims_and_incomplete_runs(self):
        baseline=json.loads(Path('evidence/resilience.json').read_bytes())
        check_resilience(baseline)
        for area,key,value in [('kafka','leader_loss',False),('postgres','recovery_ms',True),
                               ('kafka','initial_metadata_attempts',0),('kafka','initial_metadata_attempts',5),
                               ('kafka','initial_metadata_attempts',True),('kafka','initial_metadata_attempts',1.0),
                               ('kafka','topic_setup_attempts',0),('kafka','topic_setup_attempts',3),
                               ('kafka','topic_setup_attempts',True),('kafka','topic_setup_attempts',1.0),
                               ('kafka','verified_topology',['initial','rejoined']),
                               ('kafka','verified_topology',['initial','rejoined','leader_loss']),
                               ('keycloak','human_mfa',True),('keycloak','retired',200),
                               ('watchdog','external_delivery',True),('watchdog','recovery','unavailable'),
                               ('postgres','primary_stopped',False),('kafka','minimum_in_sync',1)]:
            attempt=copy.deepcopy(baseline)
            attempt[area][key]=value
            with self.assertRaises(ValueError):
                check_resilience(attempt)
        for area in ('postgres','kafka'):
            for tenant in ('harbor','summit'):
                for change in (dict(missing=1),dict(duplicates=False)):
                    attempt=copy.deepcopy(baseline)
                    attempt[area]['tenants'][tenant].update(change)
                    with self.assertRaises(ValueError):
                        check_resilience(attempt)
                attempt=copy.deepcopy(baseline)
                del attempt[area]['tenants'][tenant]
                with self.assertRaises(ValueError):
                    check_resilience(attempt)


class TopologyContracts(unittest.TestCase):
    def test_creation_waits_for_named_metadata_from_the_expected_cluster(self):
        from types import SimpleNamespace as Row
        from scripts.quorum import setup_origin
        brokers={i:(f'127.0.0.1:{8000+i}',None) for i in (1,2,3)}
        meta=dict(cluster_id='lab',controller_id=3,orig_broker_id=2,
                  orig_broker_name='ssl://127.0.0.1:8002/2',
                  brokers={i:Row(id=i,host='127.0.0.1',port=8000+i) for i in brokers})
        self.assertEqual(setup_origin(Row(**meta),'lab',brokers),[2,3])
        for change in (dict(cluster_id='peer'),dict(controller_id=True),dict(controller_id=-1),
                       dict(orig_broker_id=True),dict(orig_broker_id=-1),
                       dict(orig_broker_name='ssl://127.0.0.1:8002/bootstrap'),
                       dict(orig_broker_name='ssl://127.0.0.1:8003/2'),
                       dict(brokers={2:meta['brokers'][2]})):
            with self.subTest(change=change):
                self.assertIsNone(setup_origin(Row(**(meta|change)),'lab',brokers))

    def test_setup_requires_one_responder_and_controller_per_attempt(self):
        baseline=json.loads(Path('evidence/resilience.json').read_bytes())
        for attempts in (1,2):
            record=copy.deepcopy(baseline)
            kafka=record['kafka']
            kafka.update(topic_setup_attempts=attempts,setup_origins=[[1,2],[3,1]][:attempts])
            check_resilience(record)
            for bad in ([],[[1,2]]*(3-attempts),[[0,1]],[[1,4]],[[True,1]],[[1,2.0]],[[3]]):
                kafka['setup_origins']=bad
                with self.assertRaises(ValueError):
                    check_resilience(record)

    """Metadata shapes only. The native recovery drill supplies live Kafka evidence."""

    def test_wait_for_same_snapshot_and_keep_partial_identities(self):
        from scripts.quorum import initial_descriptions
        topics={'harbor':'a','summit':'b'}
        complete={'harbor':'h1','summit':'s1'}
        reads=iter([{'harbor':'h1'},{'summit':'s1'},complete])
        delays=[]
        self.assertEqual(initial_descriptions(topics,reads.__next__,delays.append),(complete,3))
        self.assertEqual(delays,[0.25,0.5])
        for changed in (complete|{'harbor':'h2'},complete|{'other':'x'}):
            reads=iter([{'harbor':'h1'},{'summit':'s1'},changed,complete])
            with self.assertRaises(RuntimeError):
                initial_descriptions(topics,reads.__next__,lambda _:None)
            self.assertEqual(next(reads),complete)

    def test_limit_metadata_reads_and_propagate_permanent_failure(self):
        from scripts.quorum import initial_descriptions
        delays=[]
        reads=iter([{}]*4+[{'tenant':'late'}])
        with self.assertRaisesRegex(RuntimeError,'incomplete'):
            initial_descriptions({'tenant':'topic'},reads.__next__,delays.append)
        self.assertEqual(delays,[0.25,0.5,1])
        self.assertEqual(next(reads),{'tenant':'late'})
        def denied():
            raise PermissionError
        with self.assertRaises(PermissionError):
            initial_descriptions({'tenant':'topic'},denied,self.fail)

    def test_topic_setup_after_ambiguous_ack_uses_only_missing_names(self):
        from types import SimpleNamespace as Row
        from scripts.quorum import BrokerLost,create_streams
        names=['receipts.harbor','receipts.summit']
        for existing in ([],names[:1],names[1:],names):
            with self.subTest(existing=existing):
                calls=[]
                handles=iter([('original',Row(topics={})),('renewed',Row(topics=existing))])
                def create(client,requested,retry):
                    calls.append((client,requested,retry))
                    if not retry:
                        raise BrokerLost()
                self.assertEqual(create_streams(names,lambda:next(handles),create),('renewed',2))
                missing=[t for t in names if t not in existing]
                self.assertEqual(calls,[('original',names,False)]+(
                    [('renewed',missing,True)] if missing else []))

    def test_setup_never_adopts_existing_topics_or_retries_permanent_errors(self):
        from types import SimpleNamespace as Row
        from scripts.quorum import BrokerLost,create_streams
        names=['receipts.harbor','receipts.summit']
        calls=[]
        def lose(*args):
            calls.append(args)
            raise BrokerLost()
        with self.assertRaisesRegex(RuntimeError,'existing receipt'):
            create_streams(names,lambda:(0,Row(topics=names)),lose)
        self.assertEqual(calls,[])
        with self.assertRaises(BrokerLost):
            create_streams(names,lambda:(1,Row(topics={})),lose)
        self.assertEqual(len(calls),2)
        def deny(*args):
            calls.append(args)
            raise PermissionError()
        with self.assertRaises(PermissionError):
            create_streams(names,lambda:(2,Row(topics={})),deny)
        self.assertEqual(len(calls),3)
        sessions=iter([True,False])
        def validate():
            if not next(sessions):
                raise RuntimeError('cluster changed')
            return 3,Row(topics={})
        with self.assertRaisesRegex(RuntimeError,'cluster changed'):
            create_streams(names,validate,lose)
        self.assertEqual(len(calls),4)

    def test_registration_requires_the_original_cluster_and_bound_endpoints(self):
        from types import SimpleNamespace as Row
        from scripts.quorum import same_cluster
        registered={i:(f'127.0.0.1:{4000+i}',None) for i in (1,2,3)}
        metadata=Row(cluster_id='fixture',brokers={
            i:Row(id=i,host='127.0.0.1',port=4000+i) for i in registered})
        def valid(required):
            return same_cluster(metadata,'fixture',registered,required)
        self.assertTrue(valid({1,2,3}))
        metadata.cluster_id='other'
        self.assertFalse(valid({1,2,3}))
        metadata.cluster_id='fixture'
        metadata.brokers[1].port=4002
        self.assertFalse(valid({1,2,3}))
        del metadata.brokers[1]
        self.assertFalse(valid({1,2,3}))
        self.assertTrue(valid({2,3}))
        metadata.brokers[4]=Row(id=4,host='127.0.0.1',port=4004)
        self.assertFalse(valid({2,3}))

    def test_partition_geometry_survives_leader_change(self):
        from types import SimpleNamespace as Row
        from scripts.quorum import partition_ready
        good=dict(id=0,error=None,replicas=[1,2,3],isrs=[3,2],leader=2)
        def topic(**fields):
            return Row(error=None,partitions={0:Row(**(good|fields))})
        self.assertTrue(partition_ready(topic(),{2,3},None))
        self.assertFalse(partition_ready(topic(),{2,3},3))
        self.assertTrue(partition_ready(topic(isrs=[3,2,1],leader=1),{1,2,3},1))
        for change in (dict(leader=1),dict(replicas=[2,3]),dict(replicas=[1,2,4]),
                       dict(isrs=[2,3,3]),dict(isrs=[2]),dict(error='unavailable'),dict(id=1)):
            self.assertFalse(partition_ready(topic(**change),{2,3},None))
        extra=topic()
        extra.partitions[1]=extra.partitions[0]
        self.assertFalse(partition_ready(extra,{2,3},None))


class Reviews(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)
    setUp=base.Platform.setUp
    token=base.Platform.token
    request=base.Platform.request

    def test_all_eight_synthetic_reviews_and_withdrawal(self):
        from scripts.review_packet import packet,verify_packet
        from cyberengine.store import canonical
        owner,reviewer=Ed25519PrivateKey.generate(),Ed25519PrivateKey.generate()
        view=self.request('owner','release-status')
        self.assertEqual(len(view['gates']),8)
        for gate in view['gates']:
            with self.assertRaises(ValueError):
                packet(self.cfg,'harbor',gate)
            submission=dict(gate=gate,version=view['version'],action='submit')
            tag=self.request('owner','release-review',submission)['tag']
            response=self.request('reviewer','release-review',submission|dict(action='examine',previous=tag))
            doc=canonical(packet(self.cfg,'harbor',gate)).encode()
            def sign(key):
                return key.public_key().public_bytes_raw(),key.sign(doc)
            first,second=sign(owner),sign(reviewer)
            def review(a,b,data=doc):
                return verify_packet(self.cfg,'harbor',gate,data,a,b)
            verified=review(first,second)
            self.assertEqual(verified['release'],'held')
            self.assertFalse(verified['production_ready'])
            with self.assertRaises(ValueError):
                review(first,first)
            with self.assertRaises(InvalidSignature):
                review(first,second,doc+b' ')
            with self.assertRaises(ValueError):
                verify_packet(self.cfg,'summit',gate,doc,first,second)
            self.request('owner','release-review',submission|dict(action='withdraw',previous=response['tag']))
            with self.assertRaises(ValueError):
                review(first,second)


class BrokerAccess(unittest.TestCase):
    def test_grants_are_literal_separate_and_tenant_specific(self):
        from scripts.broker_access import permissions
        topics={'harbor':'receipts.harbor','summit':'receipts.summit'}
        rows=permissions(topics)
        self.assertEqual(len(rows),8)
        for t,topic in topics.items():
            self.assertEqual({r[1:] for r in rows if r[0]=='User:CN='+t+'-reader'},
                             {('TOPIC',topic,'READ'),('GROUP','inbox-'+t,'DESCRIBE')})
            self.assertEqual({r[1:] for r in rows if r[0]=='User:CN='+t+'-publisher'},
                             {('TOPIC',topic,'WRITE'),('GROUP','check-publisher-'+t,'DESCRIBE')})
        for invalid in ({},topics|{'harbor':'*'},topics|{'summit':'receipts.harbor'},
                        topics|{'other':'receipts.other'}):
            with self.assertRaises(RuntimeError):
                permissions(invalid)

    def test_bounded_grant_propagation_never_accepts_extra_permissions(self):
        from scripts.broker_access import reconcile
        expected={'one','two'}
        snapshots=iter([[],['two'],['one','two']])
        delays=[]
        reconcile(snapshots.__next__,expected,install=True,pause=delays.append)
        self.assertEqual(delays,[.25,.5])
        for active in (['extra'],['one','one'],['one','two','extra']):
            with self.assertRaises(RuntimeError):
                reconcile(lambda:active,expected,install=True,pause=self.fail)
        with self.assertRaises(RuntimeError):
            reconcile(lambda:['one'],expected,pause=self.fail)
        delays.clear()
        with self.assertRaisesRegex(RuntimeError,'converge'):
            reconcile(lambda:[],expected,install=True,pause=delays.append)
        self.assertEqual(delays,[.25,.5,1.,2.])

    def test_only_named_withdrawal_may_lag(self):
        from scripts.broker_access import reconcile
        remaining={'reader','publisher'}
        active=iter([['reader','retired','publisher'],['reader','publisher']])
        reconcile(active.__next__,remaining,removed='retired',pause=lambda _:None)
        for changed in (['reader'],['retired','publisher'],['reader','publisher','other']):
            with self.assertRaises(RuntimeError):
                reconcile(lambda:changed,remaining,removed='retired',pause=self.fail)

    def test_temporary_certificates_and_node_policies(self):
        import ipaddress
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.serialization import pkcs12
        from cryptography.x509.oid import ExtendedKeyUsageOID as Usage,NameOID
        from scripts.broker_access import credentials

        with tempfile.TemporaryDirectory() as folder:
            root=Path(folder)
            nodes,setup,clients=credentials(root)
            ca=x509.load_pem_x509_certificate(Path(setup['ssl.ca.location']).read_bytes())
            identities=set()
            def verify_identity(cert,cn,key,server=False):
                cert.verify_directly_issued_by(ca)
                self.assertEqual(cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)[0].value,cn)
                self.assertEqual(cert.public_key(),key.public_key())
                self.assertFalse(cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca)
                usages=set(cert.extensions.get_extension_for_class(x509.ExtendedKeyUsage).value)
                self.assertEqual(usages,{Usage.CLIENT_AUTH,Usage.SERVER_AUTH} if server else {Usage.CLIENT_AUTH})
                self.assertLessEqual((cert.not_valid_after_utc-cert.not_valid_before_utc).total_seconds(),3660)
                identities.add(cert.public_key().public_numbers())
            self.assertEqual(set(nodes),{1,2,3})
            for i,properties in nodes.items():
                cfg=dict(s.split('=',1) for s in properties.splitlines())
                self.assertEqual(cfg['ssl.client.auth'],'required')
                self.assertEqual(cfg['ssl.endpoint.identification.algorithm'],'https')
                self.assertEqual(cfg['listener.security.protocol.map'],'SSL:SSL,CONTROLLER:SSL')
                self.assertEqual(cfg['allow.everyone.if.no.acl.found'],'false')
                self.assertEqual(set(cfg['super.users'].split(';')),{'User:CN='+s for s in
                                   ['setup','broker-1','broker-2','broker-3']})
                key,cert,_=pkcs12.load_key_and_certificates(Path(cfg['ssl.keystore.location']).read_bytes(),
                                                          cfg['ssl.keystore.password'].encode())
                verify_identity(cert,'broker-'+str(i),key,True)
                san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
                self.assertEqual(list(san),[x509.IPAddress(ipaddress.ip_address('127.0.0.1'))])
            accounts={t+'-'+role:v for role,values in clients.items() for t,v in values.items()}
            for cn,settings in (accounts|{'setup':setup}).items():
                self.assertEqual(settings['security.protocol'],'ssl')
                self.assertIs(settings['enable.ssl.certificate.verification'],True)
                self.assertEqual(settings['ssl.endpoint.identification.algorithm'],'https')
                cert=x509.load_pem_x509_certificate(Path(settings['ssl.certificate.location']).read_bytes())
                key=serialization.load_pem_private_key(Path(settings['ssl.key.location']).read_bytes(),
                                                        settings['ssl.key.password'].encode())
                verify_identity(cert,cn,key)
            self.assertEqual(len(identities),8)
            self.assertTrue(all(path.stat().st_mode & 0o077==0 for path in root.iterdir()))
            with self.assertRaises(FileExistsError):
                credentials(root)

    def test_missing_phase_or_claimed_denial_fails_review(self):
        baseline=json.loads(Path('evidence/resilience.json').read_bytes())
        check_resilience(baseline)
        for phase in ('initial','leader_loss','rejoined'):
            for tenant in ('harbor','summit'):
                for index in range(4):
                    row=copy.deepcopy(baseline)
                    row['kafka']['broker_denials'][phase][tenant][index]='timeout'
                    with self.assertRaises(ValueError):
                        check_resilience(row)
            row=copy.deepcopy(baseline)
            del row['kafka']['broker_denials'][phase]
            with self.assertRaises(ValueError):
                check_resilience(row)
        for tenant in ('harbor','summit'):
            row=copy.deepcopy(baseline)
            row['kafka']['reader_withdrawal'][tenant]=True
            with self.assertRaises(ValueError):
                check_resilience(row)


class WithdrawalEvidence(unittest.TestCase):
    def test_actual_replying_brokers_and_transient_visibility(self):
        from scripts.quorum import observe_reader
        replies=[(1,'visible'),(2,'denied'),(2,'denied'),(1,'denied'),(3,'denied')]
        delays=[]
        self.assertEqual(observe_reader(iter(replies).__next__,withdrawn=True,pause=delays.append),
                         [list(pair) for pair in replies])
        self.assertEqual(delays,[.1])
        for bad in ([(1,'denied'),(1,'visible')],[(1,'timeout')],[(False,'denied')],
                    [(4,'denied')],[(2,'denied')]*36,[(1,'visible')]*36):
            with self.assertRaises(RuntimeError):
                observe_reader(iter(bad).__next__,withdrawn=True,pause=lambda _:None)
        with self.assertRaises(RuntimeError):
            observe_reader(lambda:(1,'denied'),withdrawn=False)

    def test_reader_waits_for_an_up_broker_with_pinned_id_and_address(self):
        import json
        from scripts.quorum import named_reader
        brokers = {1: ('127.0.0.1:9001',None)}
        ready = dict(nodeid=1,nodename=brokers[1][0],state='UP')
        frames = [ready | dict(nodeid=-1), ready | dict(nodeid=True),
                  ready | dict(state='CONNECT'), ready | dict(nodename='127.0.0.1:9002'), ready]
        settings = {'bootstrap.servers':brokers[1][0]}
        class Client:
            def __init__(self, options):
                self.options = options
            def poll(self, seconds):
                self.options['stats_cb'](json.dumps({'brokers':{'reader':frames.pop(0)}}))
        client = named_reader(Client, settings, brokers)
        self.assertEqual(frames, [])
        self.assertEqual(settings, {'bootstrap.servers':'127.0.0.1:9001'})
        self.assertIs(client.options['allow.auto.create.topics'], False)

    def test_bootstrap_only_reader_times_out_without_a_topic_decision(self):
        from scripts.quorum import named_reader
        class Client:
            def __init__(self, options):
                self.observe = options['stats_cb']
            def poll(self, seconds):
                self.observe('{"brokers":{"bootstrap":{"nodeid":-1,"state":"UP"}}}')
        with self.assertRaisesRegex(RuntimeError, 'no named broker'):
            named_reader(Client, {}, {1: ('127.0.0.1:9001',None)}, clock=iter([0,2,6]).__next__)

    def test_history_bootstrap_excludes_only_stopped_broker(self):
        from scripts.quorum import history_route
        brokers={i:(f'127.0.0.1:{9000+i}',None) for i in (1,2,3)}
        live,addresses=history_route(brokers,12,2)
        self.assertEqual(live,{2,3})
        self.assertEqual(addresses,'127.0.0.1:9002,127.0.0.1:9003')
        for count in (0,24):
            self.assertEqual(history_route(brokers,count,1),({1,2,3},'127.0.0.1:9001,'+addresses))
        for count,leader in [(12,1),(7,2),(False,1),(0,True),(24,4)]:
            with self.assertRaises(RuntimeError):
                history_route(brokers,count,leader)

    def test_history_reader_rechecks_live_replication_and_tenant_route(self):
        from types import SimpleNamespace as Row
        from scripts.quorum import check_history_route
        brokers={i:(f'127.0.0.1:{9000+i}',None) for i in (1,2,3)}
        name='receipts.harbor'
        part=Row(id=0,leader=2,replicas=[1,2,3],isrs=[3,2],error=None)
        topic=Row(topic=name,error=None,partitions={0:part})
        meta=Row(cluster_id='lab',topics={name:topic},
                 brokers={i:Row(id=i,host='127.0.0.1',port=9000+i) for i in (2,3)})
        delays=[]
        def validate(pause=delays.append):
            check_history_route(lambda:meta,'lab',brokers,name,{2,3},2,pause=pause)
        validate()
        part.leader,part.isrs=1,[1,2,3]
        with self.assertRaisesRegex(RuntimeError,'stale history route'):
            validate()
        self.assertEqual(delays,[.1]*19)
        delays.clear()
        def transfer(seconds):
            delays.append(seconds)
            part.leader,part.isrs=2,[2,3]
        validate(transfer)
        self.assertEqual(delays,[.1])
        delays.clear()
        for obj,key,bad in [(part,'leader',3),(part,'isrs',[2]),(part,'isrs',[1,2,3]),
                            (meta,'cluster_id','different'),(meta.brokers[2],'port',9001),
                            (meta,'topics',{name:topic,'receipts.summit':topic}),
                            (topic,'topic','receipts.summit'),(topic,'error',29)]:
            previous=getattr(obj,key)
            setattr(obj,key,bad)
            with self.assertRaises(RuntimeError):
                validate()
            setattr(obj,key,previous)
        self.assertEqual(delays,[])

    def rejoin_route(self, observations, pauses, prior=2):
        from types import SimpleNamespace as Row
        from scripts.quorum import check_history_route
        brokers={i:(f'127.0.0.1:{9000+i}',None) for i in (1,2,3)}
        name='receipts.summit'
        def read():
            leader,isrs,change=next(observations)
            part=Row(id=0,leader=leader,replicas=[1,2,3],isrs=isrs,error=None)
            topic=Row(topic=name,error=None,partitions={0:part})
            meta=Row(cluster_id='lab',topics={name:topic},
                     brokers={i:Row(id=i,host='127.0.0.1',port=9000+i) for i in brokers})
            if change:
                change(meta,part)
            return meta
        return check_history_route(read,'lab',brokers,name,{1,2,3},3,
                                   rejoining_from=prior,pause=pauses.append)

    def test_rejoin_waits_for_current_leader_and_all_replicas(self):
        pauses=[]
        old=(2,[3,2],None)
        replies=iter([old]*19+[(3,[3,1,2],None)])
        self.assertEqual(self.rejoin_route(replies,pauses),
                         [dict(leader=2,in_sync=[2,3])]*19+[dict(leader=3,in_sync=[1,2,3])])
        self.assertEqual(pauses,[.1]*19)

    def test_rejoin_stops_on_stale_view_before_another_read(self):
        pauses=[]
        replies=iter([(2,[2,3],None)]*20+[(3,[1,2,3],None)])
        with self.assertRaisesRegex(RuntimeError,'stale history route'):
            self.rejoin_route(replies,pauses)
        self.assertEqual(pauses,[.1]*19)
        self.assertEqual(next(replies)[1],[1,2,3])

    def test_rejoin_cannot_wait_on_an_unrelated_or_malformed_topology(self):
        for reply in [(3,[2,3],None),(2,[1,2,3],None),(2,[1,2],None),(2,[2,2,3],None),
                      (3,[True,2,3],None),(2,[2,3],lambda m,p:m.brokers.pop(1)),
                      (2,[2,3],lambda m,p:setattr(m.brokers[1],'port',9002)),
                      (2,[2,3],lambda m,p:setattr(m,'cluster_id','other')),
                      (2,[2,3],lambda m,p:setattr(p,'replicas',[1,2,4])),
                      (2,[2,3],lambda m,p:setattr(p,'id',False)),
                      (2,[2,3],lambda m,p:m.topics.update(other=None))]:
            pauses=[]
            with self.subTest(reply=reply), self.assertRaises(RuntimeError):
                self.rejoin_route(iter([reply]),pauses)
            self.assertEqual(pauses,[])
        for prior in (None,1,True,2.0):
            with self.assertRaises(RuntimeError):
                self.rejoin_route(iter([(2,[2,3],None)]),[],prior)

    def test_rejoin_rechecks_identity_after_a_valid_wait(self):
        pauses=[]
        with self.assertRaisesRegex(RuntimeError,'changed history route'):
            self.rejoin_route(iter([(2,[2,3],None),(3,[1,2,3],lambda m,p:m.brokers.pop(3))]),pauses)
        self.assertEqual(pauses,[.1])

    def test_metadata_origin_topic_and_error(self):
        from types import SimpleNamespace as Row
        from scripts.quorum import metadata_decision
        brokers={i:(f'127.0.0.1:{9000+i}',None) for i in (1,2,3)}
        name='receipts.harbor'
        part=Row(id=0,leader=2,replicas=[1,2,3],isrs=[3,2,1],error=None)
        topic=Row(topic=name,error=None,partitions={0:part})
        meta=Row(cluster_id='lab',orig_broker_id=2,orig_broker_name='ssl://127.0.0.1:9002/2',
                 topics={name:topic},brokers={i:Row(id=i,host='127.0.0.1',port=9000+i) for i in brokers})
        def read():
            return metadata_decision(meta,'lab',brokers,name,29)
        self.assertEqual(read(),(2,'visible'))
        topic.error=Row(code=lambda:29)
        with self.assertRaises(RuntimeError):
            read()
        topic.partitions={}
        self.assertEqual(read(),(2,'denied'))
        for obj,key,bad in [(meta,'orig_broker_id',-1),
                            (meta,'orig_broker_name','ssl://127.0.0.1:9002/bootstrap'),
                            (meta,'cluster_id','changed'),(meta,'orig_broker_id',True),
                            (meta,'orig_broker_id',1),(meta,'topics',{}),(topic,'topic','receipts.summit'),
                            (topic,'error',Row(code=lambda:7)),(meta.brokers[2],'port',9012)]:
            previous=getattr(obj,key)
            setattr(obj,key,bad)
            with self.assertRaises(RuntimeError):
                read()
            setattr(obj,key,previous)

    def test_incomplete_withdrawal_or_reappearing_access_rejected(self):
        report=json.loads(Path('evidence/resilience.json').read_bytes())
        observed=report['kafka']['withdrawal_observations']
        for stage,rows in [('before',[[1,'visible'],[2,'visible'],[3,'denied']]),
                           ('after',[[1,'denied'],[1,'visible'],[2,'denied'],[3,'denied']]),
                           ('after',[[True,'denied'],[2,'denied'],[3,'denied']]),
                           ('after',[[1,'denied'],[2,'denied'],[3,'timeout']]),
                           ('after',[[1,'denied'],[2,'denied'],[2,'denied']]),
                           ('after',[[1,'denied'],[2,'denied'],[3,'denied'],[1,'visible']])]:
            original=observed[stage]
            observed[stage]=rows
            with self.assertRaises(ValueError):
                check_resilience(report)
            observed[stage]=original


class PublisherReadiness(unittest.TestCase):
    def test_setup_requires_visibility_from_all_three_brokers(self):
        from scripts.quorum import publisher_ready
        replies = [(2, 'denied'), (1, 'visible'), (2, 'visible'), (1, 'visible'), (3, 'visible')]
        delays = []
        self.assertEqual(publisher_ready(iter(replies).__next__, delays.append),
                         [list(row) for row in replies])
        self.assertEqual(delays, [.1])
        for bad in ([(1, 'visible'), (1, 'denied')], [(False, 'visible')],
                    [(3, 'timeout')], [(1, 'visible'), (2, 'visible')]*18,
                    [(3, 'denied')]*36):
            with self.subTest(first=bad[0]), self.assertRaises(RuntimeError):
                publisher_ready(iter(bad).__next__, lambda _: None)

    def test_release_requires_convergence_for_each_publisher(self):
        report = json.loads(Path('evidence/resilience.json').read_bytes())
        grants = report['kafka']['publisher_observations']
        for tenant in ('harbor', 'summit'):
            complete = [[i, 'visible'] for i in (1, 2, 3)]
            grants[tenant] = [[2, 'denied']] + complete
            check_resilience(report)
            for rows in (complete[:2], complete + [[2, 'denied']],
                         [[1, 'visible'], [1, 'denied']] + complete,
                         [[True, 'visible']] + complete, [[1, 'timeout']] + complete,
                         [[1, 'visible']]*34 + complete):
                grants[tenant] = rows
                with self.subTest(tenant=tenant, count=len(rows)), self.assertRaises(ValueError):
                    check_resilience(report)
            grants[tenant] = complete
        del grants['harbor']
        with self.assertRaises(ValueError):
            check_resilience(report)


class IssuerStartup(unittest.TestCase):
    def test_startup_settings_do_not_escape_a_failed_realm_import(self):
        from scripts.rotation import start_issuer, ISSUER_JVM
        from types import SimpleNamespace

        def interrupted(secret, **options):
            self.assertEqual(lab.env['JAVA_OPTS_APPEND'], ISSUER_JVM)
            self.assertEqual(options, {'rollover': True, 'identity_only': True})
            raise RuntimeError('import stopped')

        for initial in ({'LANG':'C'}, {'JAVA_OPTS_APPEND':'prior'}):
            lab = SimpleNamespace(env=initial.copy(), keycloak=interrupted)
            with self.assertRaisesRegex(RuntimeError,'import stopped'):
                start_issuer(lab, None, rollover=True, identity_only=True)
            self.assertEqual(lab.env, initial)

    def test_denials_must_precede_expiry_and_use_the_same_replacement(self):
        report = json.loads(Path('evidence/resilience.json').read_text())
        windows = report['keycloak']['denial_windows']
        for stage in ('before_pin','retired','disabled'):
            for edit in [dict(remaining_seconds=0), dict(lifetime_seconds=301),
                         dict(remaining_seconds=True), dict(remaining_seconds=302),
                         dict(lifetime_seconds=300.0), dict(unexpected=True)]:
                attempt = copy.deepcopy(report)
                attempt['keycloak']['denial_windows'][stage].update(edit)
                with self.subTest(stage=stage,edit=edit), self.assertRaises(ValueError):
                    check_resilience(attempt)
        windows['before_pin'] = dict(lifetime_seconds=240, remaining_seconds=200)
        for life, left in [(241,190), (240,201)]:
            windows['disabled'] = dict(lifetime_seconds=life, remaining_seconds=left)
            with self.assertRaises(ValueError):
                check_resilience(report)
        del windows['retired']
        with self.assertRaises(ValueError):
            check_resilience(report)

    def test_both_measured_handoffs_are_required(self):
        original = json.loads(Path('evidence/resilience.json').read_text())
        check_resilience(original)
        for key in ('initial','rollover'):
            for value in (None, False, 1.0, -1, 0):
                attempt = copy.deepcopy(original)
                attempt['keycloak']['handoff_ms'][key] = value
                with self.subTest(key=key,value=value), self.assertRaises(ValueError):
                    check_resilience(attempt)
        for value in (None, {}, {'initial':1}, {'initial':1,'rollover':2,'extra':3}):
            attempt = copy.deepcopy(original)
            attempt['keycloak']['handoff_ms'] = value
            with self.assertRaises(ValueError):
                check_resilience(attempt)
