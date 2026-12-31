"""Synthetic tenant receipts and local copies only. No external trust service."""
import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from fastapi.testclient import TestClient

from cyberengine.api import create
from cyberengine.checkpoints import RestartDenied, authorize_restart, screen_restart
from cyberengine.stage import issue,write_private
from cyberengine.store import audit,canonical,digest,load,txn,verify
from scripts import anchor
from tests import test_service as base


class GuardedRestart(unittest.TestCase):
    setUpClass=classmethod(base.Platform.setUpClass.__func__)
    tearDownClass=classmethod(base.Platform.tearDownClass.__func__)

    token = base.Platform.token
    request = base.Platform.request

    def setUp(self):
        base.Platform.setUp(self)
        root=tempfile.TemporaryDirectory()
        self.addCleanup(root.cleanup)
        self.folder=Path(root.name)
        original=self.path.read_bytes()
        self.addCleanup(self.path.write_bytes,original)
        self.settings=json.loads(original)
        self.settings['require_restart_checkpoints']=True
        self.path.write_text(canonical(self.settings))
        self.keys={t:Ed25519PrivateKey.generate() for t in self.cfg['tenants']}
        self.proofs=self.seal()

    def seal(self):
        proofs=[]
        for tenant,key in self.keys.items():
            doc=anchor.seal(self.cfg,tenant,key)
            public=self.folder/(tenant+'.pub')
            if not public.exists():
                write_private(public,key.public_key().public_bytes_raw())
            path=self.folder/(digest(doc)+'.receipt')
            if not path.exists():
                write_private(path,canonical(doc).encode())
            proofs.append([tenant,public,path,digest(doc)])
        return proofs

    def append(self,ref):
        with txn(self.cfg,'harbor') as db:
            return audit(db,self.cfg,'harbor','harbor-owner','example',digest(ref))

    def refuse(self,proofs):
        with patch('cyberengine.api.init') as init,self.assertRaises(RestartDenied):
            create(self.path,checkpoints=proofs)
        init.assert_not_called()

    def test_required_set_is_exact_and_pins_cannot_be_substituted(self):
        a,b=self.proofs
        for proofs in [None,[],[a],[a,a],[a,b,b],[a,['third',*b[1:]]],
                       [a,[b[0],a[1],*b[2:]]],[a,[b[0],*a[1:]]],[a,[*b[:3],a[3]]]]:
            self.refuse(proofs)
        for value in (None,0,'true'):
            self.path.write_text(canonical(self.settings|dict(require_restart_checkpoints=value)))
            self.refuse(self.proofs)

    def test_unanchored_append_allowed_offline_but_blocks_restart(self):
        self.append('new')
        (tenant,_,receipt,pin),_=self.proofs
        status=anchor.confirm(self.cfg,tenant,json.loads(receipt.read_bytes()),
                              self.keys[tenant].public_key(),pin)
        self.assertEqual(status['unanchored'],1)
        self.refuse(self.proofs)
        app=create(self.path,checkpoints=self.seal()[::-1])
        self.assertEqual(len(app.state.cfg['_restart_heads']),2)

    def test_receipt_encoding_scope_and_signature_checked_before_start(self):
        a,b=self.proofs
        doc=json.loads(a[2].read_bytes())
        a[2].chmod(0o644)
        self.refuse(self.proofs)
        a[2].chmod(0o600)
        a[2].write_text('{"signature":"extra",'+canonical(doc)[1:])
        self.refuse(self.proofs)
        changed=doc|dict(signature='00'*64)
        a[2].write_text(canonical(changed))
        self.refuse([[*a[:3],digest(changed)],b])
        a[2].write_text(canonical(doc))
        self.settings['tenants']['harbor']['sources']=[]
        self.path.write_text(canonical(self.settings))
        self.refuse(self.proofs)

    def test_missing_database_cannot_trigger_fresh_bootstrap(self):
        path=self.path.parent/'summit'/'state.db'
        path.rename(path.with_suffix('.preserved'))
        self.refuse(self.proofs)
        self.assertFalse(path.exists())

    def test_full_history_is_checked_even_when_signed_tag_survives(self):
        self.append('second')
        proofs=self.seal()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE audit SET at=at+1 WHERE seq=1")
        self.refuse(proofs)

    def test_screen_never_authorizes_or_trusts_an_intact_tail_alone(self):
        self.append('retained')
        proofs=self.seal()
        with txn(self.cfg,'harbor') as db:
            db.execute("UPDATE audit SET at=at+1 WHERE seq=1")
        cfg=load(self.path)
        self.assertIsNone(screen_restart(cfg,proofs))
        self.assertNotIn('_restart_heads',cfg)
        with self.assertRaises(RestartDenied):
            authorize_restart(cfg,proofs)
        self.assertNotIn('_restart_heads',cfg)
        self.refuse(proofs)

    def test_bad_second_proof_stops_before_any_database_is_opened(self):
        first,second=self.proofs
        bad=[first,[*second[:3],'0'*64]]
        cfg=load(self.path)
        for check in (screen_restart,authorize_restart):
            with patch('cyberengine.checkpoints.txn') as connect, self.assertRaises(RestartDenied):
                check(cfg,bad)
            connect.assert_not_called()
            self.assertNotIn('_restart_heads',cfg)

    def test_screening_is_discarded_when_files_change(self):
        cfg=load(self.path)
        screen_restart(cfg,self.proofs)
        self.proofs[1][2].chmod(0o644)
        with self.assertRaises(RestartDenied):
            authorize_restart(cfg,self.proofs)
        self.assertNotIn('_restart_heads',cfg)
        self.proofs[1][2].chmod(0o600)
        screen_restart(cfg,self.proofs)
        self.append('between-checks')
        self.refuse(self.proofs)

    def test_stale_cli_exits_before_web_stack_import(self):
        import subprocess
        import sys
        self.append('new')
        command=[sys.executable,'-c',"""
import sys
from cyberengine.stage import serve
assert 'cyberengine.api' not in sys.modules
try:
    serve(sys.argv[1], 0, checkpoints=[sys.argv[2:6],sys.argv[6:10]])
finally:
    if 'cyberengine.api' in sys.modules or 'uvicorn' in sys.modules:
        raise RuntimeError('web stack imported')
""", self.path, *self.proofs[0], *self.proofs[1]]
        result=subprocess.run(command,capture_output=True,timeout=10)
        self.assertEqual(result.returncode,3,result.stderr)
        self.assertTrue(result.stderr.endswith(b'Restart blocked by audit checkpoint.\n'))

    def test_restart_source_summary_matches_independent_cold_replay(self):
        from cyberengine.store import now, verify_sources
        self.request('inventory', 'events', {'events': [base.ev('inventory')]})
        self.request('admin', 'maintenance', dict(source='inventory', expires=now()+120))
        with txn(self.cfg, 'harbor') as db:
            for n in range(513):
                audit(db, self.cfg, 'harbor', 'analyst-α', 'metrics', str(n))
        cfg = create(self.path, checkpoints=self.seal()[::-1]).state.cfg
        cold = dict(cfg, _source_prefixes={})
        for t in cfg['tenants']:
            with txn(cfg, t, False) as db:
                self.assertEqual(verify_sources(db, cold, t), cfg['_restart_heads'][t][1])
        self.assertEqual(cfg['_source_prefixes'], cold['_source_prefixes'])
        self.assertTrue(cfg['_source_prefixes']['harbor'][3])
        self.assertFalse(cfg['_source_prefixes']['summit'][3])
        head = self.append('new tail')
        with txn(cfg, 'harbor', False) as db:
            self.assertEqual(verify_sources(db, cfg, 'harbor'), head)
            self.assertEqual(verify_sources(db, dict(cold, _source_prefixes={}), 'harbor'), head)

    def test_first_request_checks_restart_interior_tail_and_source_projection(self):
        from cyberengine.store import verify_sources
        self.append('second')
        cfg = create(self.path, checkpoints=self.seal()).state.cfg
        before = cfg['_source_prefixes'].copy()
        self.append('third')
        for change in ('UPDATE audit SET at=at+1 WHERE seq=1',
                       'UPDATE audit SET at=at+1 WHERE seq=3',
                       "INSERT INTO health(source,beat,delay,dropped) VALUES('inventory',1,0,0)"):
            with self.subTest(change=change), self.assertRaisesRegex(ValueError, 'integrity'):
                with txn(cfg, 'harbor') as db:
                    db.execute(change)
                    verify_sources(db, cfg, 'harbor')
            self.assertEqual(cfg['_source_prefixes'], before)
        with txn(cfg, 'summit', False) as db:
            self.assertEqual(verify_sources(db, cfg, 'summit'), before['summit'][1])

    def test_second_store_failure_publishes_neither_restart_summary(self):
        cfg = load(self.path)
        screen_restart(cfg, self.proofs)
        self.assertNotIn('_source_prefixes', cfg)
        with txn(self.cfg, self.proofs[1][0]) as db:
            db.execute('UPDATE audit SET at=at+1 WHERE seq=1')
        with self.assertRaises(RestartDenied):
            authorize_restart(cfg, self.proofs)
        self.assertNotIn('_restart_heads', cfg)
        self.assertNotIn('_source_prefixes', cfg)

    def test_partial_or_writable_replay_cannot_seed_restart(self):
        prefixes = {}
        with txn(self.cfg, 'harbor') as db:
            with self.assertRaisesRegex(ValueError, 'read-only'):
                verify(db, self.cfg, 'harbor', restart_prefixes=prefixes)
        with txn(self.cfg, 'harbor', False) as db:
            db.execute('PRAGMA query_only=ON')
            with self.assertRaisesRegex(ValueError, 'read-only'):
                verify(db, self.cfg, 'harbor', workflow_only=True, restart_prefixes=prefixes)
        self.assertEqual(prefixes, {})

    def test_valid_screen_installs_nothing_and_full_replay_covers_both_tenants(self):
        cfg=load(self.path)
        with patch('cyberengine.checkpoints.verify',wraps=verify) as replay:
            screen_restart(cfg,self.proofs)
            replay.assert_not_called()
            self.assertNotIn('_restart_heads',cfg)
            authorize_restart(cfg,self.proofs)
            self.assertEqual([call.args[2] for call in replay.call_args_list],list(cfg['tenants']))
        self.assertEqual(set(cfg['_restart_heads']),set(cfg['tenants']))

    def test_replay_encoding_matches_original_json_across_threads(self):
        from concurrent.futures import ThreadPoolExecutor
        values=[[t,{'kind':'inventory','asset':'Dakar-Sénégal','payload':[n,None,True,1.25]}]
                for n in range(200) for t in self.cfg['tenants']]
        with ThreadPoolExecutor(4) as workers:
            self.assertEqual(list(workers.map(canonical,values)),
                [json.dumps(v,sort_keys=True,separators=(',',':'),allow_nan=False) for v in values])
        for value in (float('inf'),float('nan')):
            with self.assertRaises(ValueError):
                canonical([value])

    def test_rollback_and_divergence_block_only_changed_store_after_start(self):
        self.append('observed')
        proofs=self.seal()
        app=create(self.path,checkpoints=proofs)
        with txn(self.cfg,'harbor') as db:
            db.execute('DELETE FROM audit WHERE seq=(SELECT max(seq) FROM audit)')
        self.refuse(proofs)
        with self.assertRaisesRegex(ValueError,'restart checkpoint'):
            with txn(app.state.cfg,'harbor',False):
                self.fail('shortened store opened')
        new_head=self.append('different')
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'),new_head)
        self.refuse(proofs)
        client=TestClient(app)
        self.addCleanup(client.close)
        for tenant,code in [('harbor',503),('summit',200),('summit',200)]:
            token=issue(self.path,tenant,'analyst')
            r=client.get('/v1/'+tenant+'/source-health',headers={'Authorization':'Bearer '+token})
            self.assertEqual(r.status_code,code)
        with txn(self.cfg,'harbor',False) as db:
            self.assertEqual(verify(db,self.cfg,'harbor'),new_head)
