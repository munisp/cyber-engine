"""Offline verification of four closed, synthetic Velero reader traces."""
from hashlib import sha256
import json
from pathlib import Path
import subprocess
import sys

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from cyberengine.private_files import read_file, versions
from cyberengine.store import canonical, digest
from legacy.defense import unique_keys
from scripts.anchor import save
from scripts.lab import BASE, require
from scripts.restore_audit import POLICY, SCHEDULE, reconcile
from scripts import restore_recovery

PURPOSE = 'cyber-engine/velero-reader-trace/v1'


class WrongBinding(RuntimeError):
    pass


class StaleHead(RuntimeError):
    pass


def paths(root, index):
    return root/f'reader-{index}.jsonl', root/f'reader-{index}.trace'


def fingerprint(path):
    return sha256(read_file(path, 4194304)).hexdigest()


def review(root, binding, public, head):
    """Rebuild the original client observations without the writer or any credentials."""
    policy = root/'reader-policy.yaml'
    files = [path for i in range(len(SCHEDULE)) for path in paths(root, i)]
    before = versions(policy, *files)
    require(digest(before) == head['revision'], 'changed Velero evidence')
    require(read_file(policy,4096) == POLICY, 'wrong Velero policy')
    boots = []
    prior = None
    for i in range(len(SCHEDULE)):
        server, trace = paths(root, i)
        raw = read_file(trace, 1048576)
        packet = json.loads(raw, object_pairs_hook=unique_keys)
        body = packet['body']
        public.verify(bytes.fromhex(packet['signature']), canonical(body).encode())
        if body['scope'] != binding:
            raise WrongBinding
        expected = dict(purpose=PURPOSE, scope=binding, boot=i, previous=prior,
                        server=fingerprint(server), reader_windows=body['reader_windows'],
                        reader_trace=body['reader_trace'])
        require(raw == canonical(dict(body=expected, signature=packet['signature'])).encode(),
                'Velero trace binding')
        boots.append((server, body['reader_windows'], [tuple(row) for row in body['reader_trace']]))
        prior = digest(packet)
    if head != dict(revision=digest(before), tip=prior):
        raise StaleHead
    result = reconcile(boots)
    require(versions(policy,*files) == before, 'Velero evidence changed during review')
    return result


def fresh(root, binding, public, head, *, refusal=None):
    request = dict(root=str(root), binding=binding, public=public.public_bytes_raw().hex(), head=head)
    result = subprocess.run([sys.executable,'-m','scripts.restore_archive'], cwd=BASE,
                            input=canonical(request).encode(), capture_output=True, timeout=30,
                            env={'PYTHONNOUSERSITE':'1','PYTHONDONTWRITEBYTECODE':'1'})
    if refusal is not None:
        require(result.returncode == {'binding':3,'stale':4}[refusal] and not result.stdout,
                'unconfirmed Velero refusal')
        return
    require(result.returncode == 0, 'Velero trace unavailable')
    return json.loads(result.stdout, object_pairs_hook=unique_keys)


class Recorder:
    """Private staging observer. A new run never reuses earlier receipts."""
    def __init__(self, audit, authorized, readers, public):
        require(set(readers) == {'default','control'} and readers['control'] != readers['default'],
                'incomplete Velero readers')
        self.audit = audit
        self.authorized = authorized
        self.source = digest([PURPOSE, public.public_bytes_raw().hex(), readers, sha256(POLICY).hexdigest()])
        self.binding = self.current()
        self.key = Ed25519PrivateKey.generate()
        self.public = self.key.public_key()
        self.files = [audit.policy]
        self.original = versions(*self.files)
        self.tip = self.previous = None

    def current(self):
        return restore_recovery.binding_for(self.authorized(), self.source)

    def check(self):
        require(self.current() == self.binding, 'Velero audit scope changed')
        require(versions(*self.files) == self.original, 'Velero archive replaced')

    def close_boot(self):
        self.check()
        self.audit.close_boot()
        i = len(self.files)//2
        require(len(self.audit.boots) == i+1 and self.key is not None, 'Velero boot order')
        server, trace = paths(self.audit.root, i)
        path, windows, observed = self.audit.boots[i]
        require(path == server, 'Velero log order')
        body = dict(purpose=PURPOSE, scope=self.binding, boot=i, previous=self.tip,
                    server=fingerprint(server), reader_windows=windows, reader_trace=observed)
        packet = dict(body=body, signature=self.key.sign(canonical(body).encode()).hex())
        tip = save(trace, packet)
        current = versions(*self.files, server, trace)
        require((current[0],current[1][:-2]) == self.original and
                current[1][-2] == self.audit.closed[i] and fingerprint(trace) == tip,
                'Velero trace publication changed')
        self.files.extend((server,trace))
        self.original = current
        self.previous, self.tip = self.tip, tip
        self.check()

    def finish(self):
        self.check()
        result = self.audit.finish()
        require(self.key is not None and len(self.files) == 1 + 2*len(SCHEDULE), 'incomplete Velero trace')
        head = dict(revision=digest(self.original), tip=self.tip)
        expected = {k:v for k,v in result.items() if k not in ('closed_files','policy_rechecked')}
        body = dict(purpose=restore_recovery.PURPOSE, key=self.public.public_bytes_raw().hex(),
                    scope=self.binding, head=head, result=digest(expected))
        packet = dict(reader_checkpoint=body, signature=self.key.sign(canonical(body).encode()).hex())
        self.key = None
        require(self.previous and self.previous != self.tip, 'missing previous Velero trace')
        self.check()
        fresh(self.audit.root, self.binding, self.public, dict(head,tip=self.previous), refusal='stale')
        self.check()
        fresh(self.audit.root, digest(['different-scope',self.binding]), self.public, head, refusal='binding')
        self.check()
        recovered = fresh(self.audit.root, self.binding, self.public, head)
        require(canonical(expected) == canonical(recovered), 'Velero replay mismatch')
        self.check()
        expected_digest = digest(packet)
        revision = restore_recovery.worker(self.audit.root, self.binding, packet=packet)
        self.check()
        self.pin = dict(digest=expected_digest, revision=revision)
        return result, dict(signed_boots=len(SCHEDULE), verified_http=recovered['http_receipts'],
                            verified_cli=recovered['cli_reads'], matched_pairs=recovered['matched_pairs'],
                            stale_rejected=True, wrong_scope_rejected=True,
                            isolated_process=True, independent_custody=False, resume_authorized=False)


if __name__ == '__main__':
    try:
        raw = sys.stdin.buffer.read(8193)
        require(len(raw) <= 8192, 'oversize request')
        args = json.loads(raw, object_pairs_hook=unique_keys)
        args['root'] = Path(args['root'])
        args['public'] = Ed25519PublicKey.from_public_bytes(bytes.fromhex(args['public']))
        sys.stdout.write(canonical(review(**args)))
    except WrongBinding:
        raise SystemExit(3) from None
    except StaleHead:
        raise SystemExit(4) from None
    except (InvalidSignature, KeyError, OSError, RuntimeError, TypeError, ValueError, RecursionError):
        raise SystemExit(1) from None
