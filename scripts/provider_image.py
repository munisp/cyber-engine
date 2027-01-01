"""Offline verification of a withdrawn provider bundle and its encrypted tenant snapshot."""
import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import sqlite3
import tempfile

from cryptography.exceptions import InvalidSignature, InvalidTag

from cyberengine.private_files import read_file, versions
from cyberengine.stage import write_private
from cyberengine.store import MAX_ARCHIVE, canonical, digest, key, load, recover, txn, verify
from legacy.defense import unique_keys
from scripts import anchor, queue_custody as custody, review_provider, review_journal
from scripts.review_provider import require
from scripts.grant_history import owner_withdrawal
from scripts.signed_queue import private

PURPOSE = 'cyber-engine/provider-image/v1'
FIELDS = {'binding', 'policy', 'bundle', 'image', 'head'}


def document(path, limit):
    raw = read_file(path, limit)
    doc = json.loads(raw, object_pairs_hook=unique_keys)
    require(raw == canonical(doc).encode())
    return doc


def statement(cfg, binding, packet, pin, image):
    tenant, _, _, _ = binding
    require(tenant == 'harbor' and cfg.get('mode') == 'isolated')
    scope = cfg['tenants'][tenant]
    require(scope.get('acceptance') == 'pending' and scope.get('region') == 'loopback-only'
            and binding[3] in scope['assets'])
    require(digest(packet) == pin and packet['scope'] == digest(binding))
    return dict(purpose=PURPOSE, binding=digest(binding), policy=anchor.binding(cfg, tenant),
                bundle=pin, image=sha256(image).hexdigest(),
                head=packet['schedule']['body']['terminal']['body']['head'])


def withdrawals(cfg, binding, head):
    tenant, enrollment, control, asset = binding
    with txn(cfg, tenant, False) as db:
        db.execute('PRAGMA query_only=ON')
        require(verify(db, cfg, tenant) == head)
        plans = dict(db.execute('SELECT id,state FROM plan'))
        require(enrollment in plans and set(plans.values()) == {'revoked'})
        for plan in plans:
            owner_withdrawal(db, tenant, plan)
        # This profile covers one completed observation, even after re-enrollment.
        (raw,), = db.execute('SELECT body FROM report_history LIMIT 2')
        report = json.loads(raw, object_pairs_hook=unique_keys)
        require([report[k] for k in ('enrollment','control','asset')] == [enrollment,control,asset])
        return dict(revoked_plans=len(plans), result=report['result'])


def inspect(cfg, binding, packet, raw, statement_body, public):
    tenant = binding[0]
    require(len(public) == 32 and public.hex() not in packet['keys'].values())
    private(cfg['_root']/tenant)
    with tempfile.TemporaryDirectory() as work:
        root = Path(work).resolve()
        sealed = root/'image'
        write_private(sealed, raw)
        target = root/tenant
        target.mkdir(mode=0o700)
        for purpose in ('audit','backup'):
            write_private(target/(purpose+'.key'), key(cfg, tenant, purpose))
        isolated = dict(mode='isolated', issuer=cfg['issuer'], tenants={tenant:cfg['tenants'][tenant]},
                        _root=root)
        head = statement_body['head']
        status = recover(isolated, tenant, sealed, head, root/'quarantine')
        require(status['policy_matches'] is True and type(status['pending_reconciliation']) is int
                and status['pending_reconciliation'] == 0)
        (root/'quarantine'/'recovered.db').rename(target/'state.db')
        result = review_provider.reconcile(isolated, binding, packet, statement_body['bundle'])
        return dict(**result, snapshot=dict(**withdrawals(isolated, binding, head),
                    pending_operations=status['pending_reconciliation'], distinct_keys=6,
                    promoted=False, resume_authorized=False))


def sources(cfg, binding, *files):
    require(binding[0] == 'harbor' and cfg.get('mode') == 'isolated')
    folder = cfg['_root']/'harbor'
    return versions(*files, folder/'audit.key', folder/'backup.key')


def retain(path, cfg, binding, bundle, pin, image, image_sha256, signer):
    """Publish once, only after replay from the original, separately pinned bytes."""
    before = sources(cfg, binding, bundle, image)
    packet = document(bundle, review_provider.LIMIT)
    raw = read_file(image, MAX_ARCHIVE)
    body = statement(cfg, binding, packet, pin, raw)
    require(body['image'] == image_sha256)
    inspect(cfg, binding, packet, raw, body, signer.public_key().public_bytes_raw())
    signed = custody.sign(signer, body)
    require(before == sources(cfg, binding, bundle, image))
    return custody.save(path, signed)


def review(cfg, binding, bundle, pin, image, receipt, expected, public):
    before = sources(cfg, binding, bundle, image, receipt)
    signed = document(receipt, 4096)
    require(digest(signed) == expected)
    body = custody.authenticate(public, signed, PURPOSE, FIELDS)
    packet = document(bundle, review_provider.LIMIT)
    raw = read_file(image, MAX_ARCHIVE)
    require(body == statement(cfg, binding, packet, pin, raw))
    result = inspect(cfg, binding, packet, raw, body, public)
    require(before == sources(cfg, binding, bundle, image, receipt))
    return result


def review_files(config, binding, bundle, pin, image, receipt, expected, public):
    require(binding[0] == 'harbor')
    folder = config.parent/'harbor'
    paths = (config, public, bundle, image, receipt, folder/'audit.key', folder/'backup.key')
    before = versions(*paths)
    result = review(load(config), binding, bundle, pin, image, receipt, expected, read_file(public, 32))
    require(before == versions(*paths))
    result['snapshot']['rechecked_files'] = len(paths)
    return result


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('config', type=Path)
    parser.add_argument('binding', nargs=4, metavar='SCOPE')
    for field in ('bundle','image','receipt','public'):
        parser.add_argument(field, type=Path)
    parser.add_argument('--bundle-pin', required=True)
    parser.add_argument('--expected', required=True)
    review_journal.arguments(parser)
    args = parser.parse_args()
    try:
        require(os.geteuid() != 0)
        inputs = (args.config, args.binding, args.bundle, args.bundle_pin,
                  args.image, args.receipt, args.expected, args.public)
        if args.journal is None and args.phase is None and args.journal_ack is None:
            result = review_files(*inputs)
        else:
            result = review_journal.run(args.journal, args.phase, 'provider', inputs, ack=args.journal_ack)
    except (InvalidSignature, InvalidTag, sqlite3.Error, OSError, ValueError, KeyError, TypeError,
            IndexError, AttributeError, RuntimeError, OverflowError):
        parser.exit(2, 'Review blocked. Preserve the private snapshot and receipts.\n')
    print(json.dumps(result, sort_keys=True))


if __name__ == '__main__':
    os.umask(0o077)
    main()
