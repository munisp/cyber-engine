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
