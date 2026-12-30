"""Bounded private reads shared by the offline restart guard and the relay."""
import os
import stat


def read_file(path, limit):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as stream:
        meta = os.fstat(stream.fileno())
        if not stat.S_ISREG(meta.st_mode) or meta.st_mode & 0o077 or meta.st_size > limit:
            raise ValueError('Expected a private regular file')
        data = stream.read(limit+1)
        final = os.fstat(stream.fileno())
        if (len(data)>limit or len(data)!=meta.st_size or meta.st_nlink!=1 or meta.st_uid!=os.geteuid()
                or final.st_ctime_ns!=meta.st_ctime_ns or final.st_mtime_ns!=meta.st_mtime_ns):
            raise ValueError('File changed while reading')
        return data


def _require(condition):
    if not condition:
        raise ValueError('Unconfirmed private input')


def revision(path):
    info = os.lstat(path)
    _require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1
            and info.st_uid == os.geteuid() and not info.st_mode & 0o077)
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


def directory_ids(directories):
    result = []
    for directory in directories:
        meta = directory.lstat()
        _require(stat.S_ISDIR(meta.st_mode) and not meta.st_mode & 0o077
                and meta.st_uid == os.geteuid())
        result.append((meta.st_dev, meta.st_ino))
    return result


def versions(*paths):
    """Sample file revisions and parent identities around a longer read-only operation."""
    parents = tuple(dict.fromkeys(p.parent for p in paths))
    before = directory_ids(parents)
    files = tuple(revision(p) for p in paths)
    _require(before == directory_ids(parents))
    return before, files
