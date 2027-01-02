"""A disposable etcd snapshot drill for the two withdrawn Velero readers."""

from hashlib import sha256
import os
import re
import subprocess
from time import monotonic_ns

from cyberengine.private_files import read_file, versions, directory_ids
from cyberengine.stage import write_private
from scripts import restore_audit
from scripts.lab import address, require


LIMIT = 64 * 1024 * 1024


def fingerprint(path):
    original = versions(path)
    raw = read_file(path, LIMIT)
    require(len(raw) > 32 and sha256(raw[:-32]).digest() == raw[-32:]
            and versions(path) == original, 'unconfirmed snapshot')
    return original, sha256(raw).digest()


def check_source(proc, endpoint):
    require(type(endpoint) is str and re.fullmatch(r'http://127[.]0[.]0[.]1:[1-9][0-9]{3,4}', endpoint)
            and 1024 <= int(endpoint.rsplit(':',1)[1]) <= 65535 and proc.poll() is None
            and os.getsid(proc.pid) == proc.pid
            and [a for a in proc.args if str(a).startswith('--listen-client-urls=')]
                == ['--listen-client-urls='+endpoint], 'unexpected snapshot source')


def recovered_identity(directory):
    member = directory/'member'
    snap = member/'snap'
    parents = directory_ids((directory, member, snap))
    database = versions(snap/'db')
    raw = read_file(snap/'db', LIMIT)
    require(raw and parents == directory_ids((directory, member, snap))
            and versions(snap/'db') == database, 'unstable recovered member')
    return parents, database, sha256(raw).digest()


def recover(lab, endpoint, authorized):
    """Export only the stopped API's private store. Never reuse the source directory."""
    root = lab.root
    archive = root/'withdrawn.db'
    plane = root/'recovered-kv'
    damaged = root/'damaged.db'
    rejected = root/'discard-kv'
    require('kubernetes' not in lab.jobs and lab.jobs['etcd'].poll() is None
            and not any(os.path.lexists(p) for p in (archive, plane, damaged, rejected)),
            'unexpected snapshot state')

    source = lab.jobs['etcd']

    def export():
        check_source(source, endpoint)
        ctl = lab.inputs.check('etcdctl', lab.home/'bin/etcdctl')
        lab.run([ctl, '--endpoints='+endpoint, 'snapshot', 'save', archive])
        check_source(source, endpoint)
        return fingerprint(archive)

    started = monotonic_ns()
    pin = restore_audit.guarded(authorized, export)
    export_ms = (monotonic_ns()-started)//1_000_000
    require(lab.jobs['etcd'] is source and lab.stop('etcd') == -15, 'unconfirmed source shutdown')
    peer = 'http://'+address()

    def command(source, target):
        tool = lab.inputs.check('etcdutl', lab.home/'bin/etcdutl')
        return [tool, 'snapshot', 'restore', source, '--data-dir='+str(target),
                '--name=only', '--initial-cluster=only='+peer, '--initial-advertise-peer-urls='+peer]

    def negative():
        raw = read_file(archive, LIMIT)
        write_private(damaged, raw[:-1] + bytes([raw[-1] ^ 1]))
        result = subprocess.run(command(damaged, rejected), cwd=root, env=lab.env,
                                capture_output=True, timeout=60)
        # The utility may leave a partial directory. It must never be started.
        require(result.returncode == 1 and result.stderr and result.stderr.splitlines()[-1].startswith(b'Error: expected sha256 '),
                'unconfirmed snapshot checksum refusal')

    def positive():
        require(fingerprint(archive) == pin and not os.path.lexists(plane), 'snapshot replaced')
        lab.run(command(archive, plane))
        require(fingerprint(archive) == pin and plane.is_dir() and not plane.is_symlink(),
                'snapshot changed during recovery')

    restore_audit.guarded(authorized, negative)
    started = monotonic_ns()
    restore_audit.guarded(authorized, positive)
    identity = recovered_identity(plane)
    restore_ms = (monotonic_ns()-started)//1_000_000
    return peer, plane, identity, dict(export_ms=export_ms, restore_ms=restore_ms)


def reconcile(raw, receipts):
    rows = list(restore_audit.events(raw, set()))
    expected = [(actor, ns, resource, name, False, 403)
                for ns, actor in restore_audit.ACTORS.items()
                for resource, name in restore_audit.NAMES.items()]
    require([row[1:] for row in rows] == expected and [row[0] for row in rows] == receipts,
            'restored denial audit mismatch')
    return len(rows)


def inspect_copy(lab, boot, client, peer, directory, identity, pairs, authorized, metadata, verify):
    """A separate server lifetime, outside the original four-boot delivery trace."""
    require('kubernetes' not in lab.jobs and 'etcd' not in lab.jobs
            and directory == lab.root/'recovered-kv' and directory.is_dir()
            and not directory.is_symlink(), 'unexpected recovery directory')
    log = lab.root/'snapshot-audit.jsonl'
    policy = lab.root/'snapshot-policy.yaml'
    write_private(log, b'')
    write_private(policy, restore_audit.POLICY)
    original = versions(policy)
    log_id = versions(log)[1][0][:2]
    receipts = []
    matched = 0

    def guarded(operation):
        return restore_audit.guarded(authorized, operation)

    def launch():
        require(recovered_identity(directory) == identity, 'recovered member replaced')
        return boot(peer, 'http://'+address(), address(), directory,
                    ['--audit-policy-file='+str(policy),'--audit-log-path='+str(log),'--audit-log-mode=blocking'])

    base = guarded(launch)
    with client('initializer', base) as owner:
        lab.ready('kubernetes', lambda:owner.get('/readyz').is_success)

        def empty():
            for kind in ('nodes','pods'):
                require(owner.get('/api/v1/'+kind).raise_for_status().json()['items'] == [],
                        'unexpected restored workload')
        guarded(empty)
        for ns, who in restore_audit.ACTORS.items():
            with client(who, base) as reader:
                for resource, name in restore_audit.NAMES.items():
                    path = restore_audit.target(ns, resource, name)
                    headers = {'Accept':metadata}
                    present = guarded(lambda:owner.get(path, headers=headers))
                    kind = resource[:-1]
                    verify(present.raise_for_status().content, pairs[ns][kind], ns, kind)
                    matched += 1
                    denied = guarded(lambda:reader.get(path, headers=headers))
                    require(denied.status_code == 403, 'withdrawn reader recovered access')
                    uid, = denied.headers.get_list('audit-id')
                    receipts.append(uid)

    lab.stop('kubernetes')
    require(lab.stop('etcd') == -15, 'unconfirmed copy shutdown')

    def check_closed():
        frozen = versions(log)
        require(frozen[1][0][:2] == log_id and versions(policy) == original
                and read_file(policy, 4096) == restore_audit.POLICY, 'recovery audit replaced')
        count = reconcile(read_file(log, 4194304), receipts)
        require(versions(log) == frozen and versions(policy) == original, 'recovery audit changed')
        return count

    audited = guarded(check_closed)
    return dict(metadata_revisions=matched, withdrawn_denials=len(receipts), matched_audit_ids=audited,
                damaged_snapshot_rejected=True, nodes=0, workloads=0, controller=False,
                scope='synthetic etcd metadata', resume_authorized=False)
