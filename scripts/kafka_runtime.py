"""Check the exact native broker files used by the disposable local drills."""
from hashlib import file_digest, sha256
from io import BytesIO
import os
from pathlib import Path, PurePosixPath
import stat
import tarfile
import tempfile

VERSION = 'kafka_2.13-4.0.0'
ARCHIVE = VERSION + '.tgz'
LAYER = 'b42f712acf6d10d563f5d08f37f126c68f3cbbb44d108d3757ccb0029a48640b'
PINS = {'archive': '7b852e938bc09de10cd96eca3755258c7d25fb89dbdd76305717607e1835e2aa',
        'layer': LAYER}
LAYER_INVENTORY = '1d89176a69be4cf083a76eb71717fcb7c7de6cdadb36e9a90b264c88e5b7645b'
REQUIRED = {'bin/kafka-storage.sh', 'bin/kafka-server-start.sh', 'bin/kafka-run-class.sh',
            'libs/kafka_2.13-4.0.0.jar', 'libs/kafka-server-4.0.0.jar'}
MAX_INPUT = 192 * 1024 * 1024
SOURCE = '.kafka-source'


def require(ok):
    if not ok:
        raise ValueError('unverified Kafka distribution')


def snapshot(path):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
        meta = os.fstat(src.fileno())
        require(stat.S_ISREG(meta.st_mode) and 0 < meta.st_size <= MAX_INPUT)
        data = src.read(MAX_INPUT + 1)
        require(len(data) == meta.st_size)
        return data


def unpack(data, prefix, target=None):
    """Select ordinary files only. Never follow archive links or apply archive modes."""
    rows = {}
    total = 0
    with tarfile.open(fileobj=BytesIO(data), mode='r:gz') as archive:
        for entry in archive:
            if not entry.name.startswith(prefix):
                continue
            name = entry.name[len(prefix):]
            rel = PurePosixPath(name)
            require(not rel.is_absolute() and '..' not in rel.parts)
            if not rel.parts or rel.parts[0] not in ('bin', 'config', 'libs'):
                continue
            require(str(rel) == name and not any(c in name for c in '\\\n\r'))
            if entry.isdir():
                continue
            total += entry.size
            require(entry.isreg() and not entry.issparse() and name not in rows
                    and len(rows) < 512 and 0 <= entry.size <= MAX_INPUT and total <= 2*MAX_INPUT)
            with archive.extractfile(entry) as stream:
                blob = stream.read()
            require(len(blob) == entry.size)
            rows[name] = sha256(blob).hexdigest()
            if target is not None:
                dest = target / rel
                parent = target
                for part in rel.parts[:-1]:
                    parent = parent/part
                    parent.mkdir(mode=0o700, exist_ok=True)
                    require(stat.S_ISDIR(parent.lstat().st_mode))
                with dest.open('xb') as out:
                    out.write(blob)
                dest.chmod(0o700 if name.startswith('bin/') and name.endswith('.sh') else 0o600)
    require(REQUIRED <= rows.keys())
    return rows


def inventory(rows):
    return sha256(''.join(f'{rows[name]}  {name}\n' for name in sorted(rows)).encode()).hexdigest()


def identify(data, expected=None, target=None):
    pin = sha256(data).hexdigest()
    kind = next((k for k, value in PINS.items() if value == pin), None)
    require(kind is not None and (expected is None or expected == kind))
    rows = unpack(data, 'opt/kafka/' if kind == 'layer' else VERSION+'/', target)
    ref = inventory(rows)
    if kind == 'layer':
        require(len(rows) == 199 and ref == LAYER_INVENTORY)
    return dict(source=kind, sha256=pin, inventory=ref, files=len(rows)), rows


def check_files(folder, rows):
    def owned(path):
        meta = path.lstat()
        require(meta.st_uid == os.geteuid() and not meta.st_mode & 0o077)
        return meta

    found = set()
    def visit(parent):
        require(stat.S_ISDIR(owned(parent).st_mode))
        for path in parent.iterdir():
            meta = owned(path)
            name = path.relative_to(folder).as_posix()
            if stat.S_ISDIR(meta.st_mode):
                require(any(key.startswith(name + '/') for key in rows))
                visit(path)
                continue
            mode = 0o700 if name.startswith('bin/') and name.endswith('.sh') else 0o600
            require(name in rows and stat.S_ISREG(meta.st_mode) and meta.st_nlink == 1
                    and stat.S_IMODE(meta.st_mode) == mode and meta.st_size <= MAX_INPUT)
            with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), 'rb') as src:
                current = os.fstat(src.fileno())
                require(os.path.samestat(meta, current) and stat.S_ISREG(current.st_mode))
                require(file_digest(src, 'sha256').hexdigest() == rows[name])
                after = owned(path)
                require(os.path.samestat(meta, after) and meta.st_ctime_ns == after.st_ctime_ns)
            found.add(name)
    visit(folder)
    require(found == rows.keys())


def install(root, path, kind):
    """A partial setup never supplies a usable broker directory."""
    require(kind in PINS and not os.path.lexists(root/VERSION) and not os.path.lexists(root/SOURCE))
    data = snapshot(path)
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        stage = Path(tmp)/VERSION
        stage.mkdir(mode=0o700)
        _, rows = identify(data, kind, stage)
        check_files(stage, rows)
        with os.fdopen(os.open(root/SOURCE, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600), 'wb') as out:
            out.write(data)
            out.flush()
            os.fsync(out.fileno())
        stage.rename(root/VERSION)


class BrokerFiles:
    def __init__(self, root):
        self.root = root
        self.origin, self.rows = identify(snapshot(root/SOURCE))
        self.checks = []
        self.bin = root/VERSION/'bin'
        self.check('format')

    def check(self, stage):
        check_files(self.root/VERSION, self.rows)
        self.checks.append(stage)

    def finish(self):
        require(sha256(snapshot(self.root/SOURCE)).hexdigest() == self.origin['sha256'])
        self.check('shutdown')
        return dict(**self.origin, checks=list(self.checks))
