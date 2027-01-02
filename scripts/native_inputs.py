"""Sample selected Linux amd64 inputs before use and once more after shutdown."""
import hashlib
import os
from pathlib import Path
import stat

from scripts.native_pins import FILES, LOCKS

# Counts exclude the separate closing read. The same binary pins apply to
# the two independent Kubernetes installations and both Indexer profiles.
PLANE = {'etcd': 1, 'kube-apiserver': 1}
INDEXER = ('launcher', 'engine', 'security', 'securityadmin')
CHECKS = {
    'cluster': {**PLANE, 'falco': 2, 'k8saudit': 2, 'audit_rule': 2},
    'velero': {key: 5 for key in PLANE} | {'velero': 17, 'etcdctl': 1, 'etcdutl': 2},
    'wazuh': dict.fromkeys(INDEXER, 5),
    'opencti': dict.fromkeys(INDEXER, 3) | {'securityadmin': 5, 'graphql': 3, 'loopback': 3},
    'misp': {'database': 6, 'php': 9, 'console': 1, 'front': 7,
             'attributes': 7, 'events': 7, 'mispjson': 3},
}


def require(ok):
    if not ok:
        raise ValueError('native input verification failed')


def verify_locks(files):
    for name, expected in LOCKS.items():
        require(name in files and hashlib.sha256(files[name]).hexdigest() == expected)


def identity(st):
    require(stat.S_ISREG(st.st_mode) and st.st_nlink == 1 and st.st_uid == os.geteuid()
            and not st.st_mode & 0o6022)
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def measure(path, pin):
    size, expected = pin
    require(path.is_absolute() and path.resolve(strict=True) == path)
    before = identity(path.lstat())
    require(before[2] == size)
    with os.fdopen(os.open(path, os.O_NOFOLLOW | os.O_RDONLY | os.O_NONBLOCK), 'rb') as stream:
        require(identity(os.fstat(stream.fileno())) == before)
        measured = hashlib.file_digest(stream, 'sha256').hexdigest()
        require(identity(os.fstat(stream.fileno())) == before and measured == expected)
    require(path.resolve(strict=True) == path and identity(path.lstat()) == before)
    return before, measured


def expected_inputs(profile):
    return {key: dict(sha256=FILES[key][1], before_use=n, after_stop=1)
            for key, n in CHECKS[profile].items()}


class Inputs:
    def __init__(self, profile):
        base = Path(__file__).resolve().parents[1]
        verify_locks({name: (base/name).read_bytes() for name in LOCKS})
        self.expected = CHECKS[profile]
        self.active = True
        self.original = {}
        self.counts = dict.fromkeys(self.expected, 0)

    def check(self, key, path):
        # A failed sample permanently invalidates this run, including when
        # the caller catches an exception during a planned interruption.
        require(self.active)
        self.active = False
        require(key in self.expected and self.counts[key] < self.expected[key])
        stamp, _ = measure(path, FILES[key])
        require(self.original.setdefault(key, (path, stamp)) == (path, stamp))
        self.counts[key] += 1
        self.active = True
        return path

    def finish(self):
        require(self.active)
        self.active = False
        require(self.counts == self.expected)
        result = {}
        for key, (path, stamp) in self.original.items():
            final, measured = measure(path, FILES[key])
            require(final == stamp)
            result[key] = dict(sha256=measured, before_use=self.counts[key], after_stop=1)
        return result
