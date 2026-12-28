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
