"""Crash boundaries for offline verification only. Never dispatch or promote work."""
from multiprocessing import get_context
import os
from pathlib import Path
import tempfile

from cyberengine.private_files import directory_ids, read_file, revision, versions
from cyberengine.store import canonical, digest

STATES = {'prepare': (), 'record': ('intent.pin',), 'confirm': ('intent.pin','result.receipt')}


class Replaced(ValueError):
    """An existing private journal does not match the original review."""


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


def _publish(folder, name, document, unchanged, observe):
    """Keep incomplete bytes unnamed. An existing receipt always wins."""
    require(hasattr(os, 'O_TMPFILE'))
    parent = os.open(folder, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        def check_parent():
            unchanged()
            meta = os.fstat(parent)
            require(directory_ids((folder,))[0] == (meta.st_dev, meta.st_ino))

        check_parent()
        fd = os.open('.', os.O_TMPFILE | os.O_WRONLY, 0o600, dir_fd=parent)
        try:
            meta = os.fstat(fd)
            if callable(document):
                document = document((meta.st_dev, meta.st_ino))
            data = canonical(document).encode()
            midpoint = len(data) // 2
            require(0 < midpoint and len(data) <= (1024 if name == 'intent.pin' else 65536))
            require(os.write(fd, data[:midpoint]) == midpoint)
            observe('partial')
            require(os.write(fd, data[midpoint:]) == len(data) - midpoint)
            os.fsync(fd)
            observe('synced')
            check_parent()
            # Linux linkat follows only our open anonymous descriptor. Never replace.
            os.link(f'/proc/self/fd/{fd}', name, dst_dir_fd=parent, follow_symlinks=True)
            linked = revision(folder/name)
            observe('linked')
            os.fsync(parent)
            meta = os.fstat(parent)
            require(directory_ids((folder,))[0] == (meta.st_dev, meta.st_ino))
            require(os.path.samestat(os.fstat(fd), (folder/name).lstat()))
            require(read_file(folder/name, len(data)) == data)
            require(revision(folder/name) == linked)
            return linked
        finally:
            os.close(fd)
    finally:
        os.close(parent)


def run(directory, phase, profile, inputs):
    return _run(directory, phase, profile, inputs, lambda point: None)


def _run(directory, phase, profile, inputs, observe):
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
    original = versions(*sources)
    prior = versions(*paths)

    def unchanged(extra=()):
        require(directory_ids((directory,)) == root)
        require({p.name for p in directory.iterdir()} == set(names).union(extra))
        require(versions(*sources) == original and versions(*paths) == prior)

    # Files are immutable for this review. Keep local identities out of
    # reports and require a fresh journal if an archive has been copied.
    def intent(identity):
        return dict(purpose='offline-review-intent-v2', profile=profile, request=request,
                    inputs=digest(original), publication=digest((root,identity)),
                    result=digest(result))

    def receipt(identity):
        first = prior[1][0]
        return dict(purpose='offline-review-result-v2', intent=digest(intent(first[:2])),
                    original_intent=digest(first), publication=digest((root,identity)),
                    result=result)

    unchanged()
    result = reader(*inputs)
    if phase in ('record','confirm'):
        if read_file(paths[0],1024) != canonical(intent(prior[1][0][:2])).encode():
            raise Replaced('offline review intent changed')
    if phase == 'confirm':
        if read_file(paths[1],65536) != canonical(receipt(prior[1][1][:2])).encode():
            raise Replaced('offline review result changed')
    unchanged()
    if phase == 'confirm':
        return result
    name, document = ('intent.pin', intent) if phase == 'prepare' else ('result.receipt', receipt)
    linked = _publish(directory, name, document, unchanged, observe)
    # A late change withholds acknowledgement. Never unlink a visible
    # publication or replace it with a different review.
    unchanged((name,))
    require(revision(directory/name) == linked)
    return dict(phase=phase, confirmed=False, resume_authorized=False)


def _interrupt(directory, phase, profile, inputs, stop, code):
    def observe(point):
        if point == stop:
            os._exit(code)
    _run(directory, phase, profile, inputs, observe)
    observe('published')


def _writer(peer, folder, phase, profile, inputs, point, code):
    worker = peer.Process(target=_interrupt, args=(folder, phase, profile, inputs, point, code))
    worker.start()
    try:
        worker.join(90)
        require(worker.exitcode == code)
        return worker.exitcode
    finally:
        if worker.is_alive():
            worker.kill()
            worker.join()
        worker.close()


def linked_drill(root, profile, inputs, expected, peer):
    """Stop after link but before directory sync in a separate disposable journal."""
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp)
        intent, receipt = folder/'intent.pin', folder/'result.receipt'
        first = _writer(peer, folder, 'prepare', profile, inputs, 'linked', 84)
        require(set(folder.iterdir()) == {intent})
        original = revision(intent)
        try:
            run(folder, 'confirm', profile, inputs)
        except Incomplete:
            pass
        else:
            raise RuntimeError('linked intent confirmed alone')
        second = _writer(peer, folder, 'record', profile, inputs, 'linked', 85)
        require(revision(intent) == original)
        before = versions(intent,receipt)
        actual = run(folder,'confirm',profile,inputs)
        require(canonical(actual) == canonical(expected) and before == versions(intent,receipt))

        # Substitute only this drill's own copy of the local result.
        copy = folder/'copy'
        with copy.open('xb') as stream:
            os.fchmod(stream.fileno(),0o600)
            stream.write(read_file(receipt,65536))
        copy.replace(receipt)
        try:
            run(folder, 'confirm', profile, inputs)
        except Replaced:
            return dict(exits=[first,second], read_only_confirmation=True, copy_rejected=True)
        raise RuntimeError('replacement review accepted')


def drill(root, profile, inputs, expected):
    """Stop writers during both publications and before acknowledgement."""
    exits, interrupted = [], {}
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        folder = Path(tmp)
        peer = get_context('spawn')
        for phase, code in [('prepare', 78), ('record', 79)]:
            interrupted[phase] = {}
            paths = tuple(folder / name for name in STATES[phase])
            before = versions(*paths)
            for point, status in [('partial', code + 2), ('synced', code + 4)]:
                interrupted[phase][point] = _writer(peer, folder, phase, profile, inputs, point, status)
                require(set(folder.iterdir()) == set(paths) and versions(*paths) == before)
                try:
                    run(folder, 'confirm', profile, inputs)
                except ValueError:
                    pass
                else:
                    raise RuntimeError('unpublished review confirmed')
            exits.append(_writer(peer, folder, phase, profile, inputs, 'published', code))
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
        linked = linked_drill(root, profile, inputs, expected, peer)
        require(before == versions(*paths))
        return dict(writer_exits=exits, unpublished_exits=interrupted, linked=linked,
                    incomplete_rejected=True, confirmed_without_rewrite=True, resume_authorized=False)
