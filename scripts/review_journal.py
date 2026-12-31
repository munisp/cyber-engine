"""Crash boundaries for offline verification only. Never dispatch or promote work."""
from multiprocessing import get_context
import os
from pathlib import Path
import tempfile

from cyberengine.private_files import directory_ids, read_file, versions
from cyberengine.store import canonical, digest
from scripts.anchor import save

STATES = {'prepare': (), 'record': ('intent.pin',), 'confirm': ('intent.pin','result.receipt')}


class Incomplete(ValueError):
    """No terminal receipt exists. Nothing may be inferred about its contents."""


def require(ok):
    if not ok:
        raise ValueError('inconsistent offline review')


def arguments(parser):
    parser.add_argument('--journal', type=Path)
    parser.add_argument('--phase', choices=tuple(STATES))


def _source(profile, inputs):
    """Use only the two offline readers. No paths or commands come from journal bytes."""
    if profile == 'provider':
        from scripts.provider_image import review_files
        config, scope, bundle, pin, image, receipt, expected, public = inputs
        require(len(scope) == 4 and scope[0] == 'harbor')
        keys = config.parent/'harbor'
        paths = (config, public, bundle, image, receipt, keys/'audit.key', keys/'backup.key')
        identity = [scope, pin, expected]
        return review_files, paths, digest([profile,identity])
    require(profile == 'stream')
    from scripts.stream_archive import locations, review
    data, trust, tenant, cuts, expected = inputs
    folder, keys = locations(data,trust,tenant)
    require(all(type(n) is int and n > 0 for n in cuts))
    paths = (keys/'anchor.pin', folder/'manifest.receipt', folder/'scope.receipt',
             folder/'ledger.backup', keys/'audit.key', keys/'backup.key',
             *(folder/f'{n}.receipt' for n in cuts))
    return review, paths, digest([profile,tenant,cuts,expected])


def run(directory, phase, profile, inputs):
    """Each phase performs a fresh, pinned review. Only confirmation returns findings."""
    require(phase in STATES and directory is not None)
    reader, sources, request = _source(profile, inputs)
    root = directory_ids((directory,))
    require(all(directory.resolve() != p.parent.resolve() for p in sources))
    names = STATES[phase]
    paths = tuple(directory/name for name in names)
    present = {p.name for p in directory.iterdir()}
    if phase == 'confirm' and present == {'intent.pin'}:
        raise Incomplete('review result missing')
    require(present == set(names))
    before = versions(*sources, *paths)

    def unchanged():
        require(directory_ids((directory,)) == root and {p.name for p in directory.iterdir()} == set(names))
        require(versions(*sources, *paths) == before)

    unchanged()
    result = reader(*inputs)
    intent = dict(purpose='offline-review-intent-v1', profile=profile,
                  request=request, result=digest(result))
    receipt = dict(purpose='offline-review-result-v1', intent=digest(intent), result=result)
    require(len(canonical(receipt)) <= 65536)
    if phase in ('record','confirm'):
        require(read_file(paths[0],1024) == canonical(intent).encode())
    if phase == 'confirm':
        require(read_file(paths[1],65536) == canonical(receipt).encode())
    unchanged()
    if phase == 'confirm':
        return result
    if phase == 'prepare':
        save(directory/'intent.pin', intent)
    else:
        save(directory/'result.receipt', receipt)
    return dict(phase=phase, confirmed=False, resume_authorized=False)


def _stop_after_write(directory, phase, profile, inputs, code):
    run(directory,phase,profile,inputs)
    os._exit(code)


def drill(root, profile, inputs, expected):
    """End a disposable writer before acknowledgement at each durable boundary."""
    exits = []
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp)
        peer = get_context('spawn')
        for phase, code in [('prepare',78), ('record',79)]:
            worker = peer.Process(target=_stop_after_write, args=(folder,phase,profile,inputs,code))
            worker.start()
            try:
                worker.join(90)
                require(worker.exitcode == code)
                exits.append(worker.exitcode)
            finally:
                if worker.is_alive():
                    worker.kill()
                    worker.join()
                worker.close()
            if phase == 'prepare':
                require({p.name for p in folder.iterdir()} == {'intent.pin'})
                try:
                    run(folder,'confirm',profile,inputs)
                except Incomplete:
                    pass
                else:
                    raise RuntimeError('incomplete review confirmed')
                first = versions(folder/'intent.pin')
        require(first == versions(folder/'intent.pin'))
        paths = (folder/'intent.pin',folder/'result.receipt')
        before = versions(*paths)
        actual = run(folder,'confirm',profile,inputs)
        require(canonical(actual) == canonical(expected) and before == versions(*paths))
        return dict(writer_exits=exits, incomplete_rejected=True, confirmed_without_rewrite=True,
                    resume_authorized=False)
