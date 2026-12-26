"""Extend the two-tenant financial drill with new Nigerian mandates and offline review."""
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from cyberengine import financial as fs
from cyberengine.store import canonical, digest, load, now
from scripts.anchor import seal
from scripts.financial_exchange import assemble, extract
from scripts.financial_lab import call, enrollment, exercise, interrupt_sender, sign, window
from scripts.financial_review import commitment
from scripts.lab import BASE, Lab, require


def persist(path, data):
    with path.open('xb') as f:
        path.chmod(0o600)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    fd = os.open(path.parent, os.O_DIRECTORY | os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    return path


def later(stamp):
    while now() <= stamp:
        time.sleep(.05)
    return now()


def nigeria(lab):
    mandates = {}
    pins = {}
    for tenant, institution in [('harbor','deposit_bank'), ('summit','psp')]:
        settings, keys = enrollment('NG', institution=institution)
        ref = call(lab, tenant, 'owner', 'plan', settings)['enrollment']
        original = window(ref, keys, now(), tenant=tenant, broken=True)
        paths = {s: lab.root/(tenant+'-'+s+'.json') for s in fs.SOURCES}
        for source, part in paths.items():
            persist(part, canonical(extract(original, source)).encode())
        code = interrupt_sender(lab, tenant, settings, ref, digest(original))
        require(code == 74, 'sender interruption')
        doc = call(lab, tenant, 'analyst', 'status')
        require(doc['institution'] == institution and doc['latest']['controls']['supplier']=='unknown'
                and doc['csat_draft']['risk_management']=='fail', 'original assessment')
        revised = sign(dict(original, revision=2, observed_at=later(original['observed_at']),
                            rail=original['core'], assurance=dict(original['assurance'],
                            supplier_exit_test=True)), keys)
        corrected = call(lab, tenant, 'database', 'batch', revised)
        binding = dict(enrollment=ref, finding=doc['latest']['finding'], receipt=corrected['receipt'])
        call(lab, tenant, 'reviewer', 'verify', binding)
        packets = [original, revised]
        if institution == 'psp':
            # A later unresolved period must not disappear when the first closes.
            pending = window(ref, keys, later(revised['observed_at']), tenant=tenant,
                             sequence=2, broken=True)
            call(lab, tenant, 'database', 'batch', pending)
            packets.append(pending)
        pin = dict(purpose='settlement-history-v1', enrollment=ref,
                   expected=commitment(tenant, ref, settings, packets))
        path = persist(lab.root/(tenant+'.pin'), canonical(pin).encode())
        pins[path] = digest(pin)
        mandates[tenant] = institution, binding, (paths, settings, digest(original)), path
        del original, revised, packets

    lab.stop('engine')
    lab.engine()
    for tenant, (institution, binding, sender, path) in mandates.items():
        paths, settings, packet_digest = sender
        original = assemble(paths, tenant, binding['enrollment'],
                            fs.FinancialPlan.model_validate(settings),
                            lambda: call(lab, tenant, 'analyst', 'status'), pin=packet_digest)
        retry = call(lab, tenant, 'database', 'batch', original)
        require(retry == dict(duplicate=True, receipt=binding['finding']), 'recovered receipt')
        call(lab, tenant, 'owner', 'close', binding)
        view = call(lab, tenant, 'analyst', 'status')
        require(view['outstanding'] == int(institution=='psp'), 'unresolved window lost')
        call(lab, tenant, 'owner', 'revoke', dict(enrollment=binding['enrollment']))
        call(lab, tenant, 'database', 'batch', original, 403)
        require(call(lab, tenant, 'analyst', 'status')['state']=='revoked', 'active mandate')

    lab.stop('engine')
    cfg = load(lab.path)
    results = {}
    for tenant, (institution, _, _, path) in mandates.items():
        key = Ed25519PrivateKey.generate()
        anchor = seal(cfg, tenant, key)
        receipt = persist(lab.root/(tenant+'.receipt'), canonical(anchor).encode())
        public = persist(lab.root/(tenant+'.pub'), key.public_key().public_bytes_raw())
        peer = next(v[3] for k,v in mandates.items() if k != tenant)
        for selected, expected in ((peer, pins[peer]), (path, pins[peer]), (path, pins[path])):
            result = subprocess.run([sys.executable, '-m', 'scripts.financial_review', lab.path,
                    selected, receipt, public, tenant, '--checkpoint', digest(anchor),
                    '--expected', expected],
                    cwd=BASE, env=lab.env, capture_output=True, timeout=30)
            if selected == peer or expected != pins[path]:
                require(result.returncode == 2 and result.stdout == b'' and
                        result.stderr.startswith(b'Review blocked.'), 'peer review')
            else:
                require(result.returncode == 0, 'offline financial review')
                results[institution] = json.loads(result.stdout)
        require(seal(cfg, tenant, key)['body']['head']==anchor['body']['head'], 'changed history')
    return dict(profiles=results, signed_extracts=6, sender_interruptions=2, recovered_receipts=2,
                peer_pins_denied=2, changed_pins_denied=2, revoked_retries_denied=2, unchanged_heads=2)


if __name__ == '__main__':
    require(os.geteuid() != 0, 'unprivileged account required')
    os.umask(0o077)
    os.environ.setdefault('SVC', str(Path.cwd()))
    with tempfile.TemporaryDirectory() as root:
        lab = Lab(Path(root))
        try:
            first = exercise(lab)
            print(json.dumps(dict(ghana_senegal=first, nigeria=nigeria(lab),
                                  release='held', customer_acceptance='pending',
                                  scope='synthetic loopback TLS', external_actions=0),
                             sort_keys=True, indent=2))
        finally:
            lab.close()
