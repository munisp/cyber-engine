"""Sign and verify staging releases. Signing keys remain with the caller."""
import io, os, re, subprocess, hashlib, json, zipfile, sys, tempfile
from pathlib import Path
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from legacy.defense import unique_keys


PRIVATE_PURPOSES = {'cyber-engine/velero-review-handoff/v1',
                    'cyber-engine/velero-reader-trace/v1',
                    'offline-review-intent-v1','offline-review-intent-v2','offline-review-result-v1',
                    'offline-review-result-v2','offline-review-result-v3','offline-review-ack-v1',
                    'cyber-engine/stream-archive/v1','cyber-engine/stream-archive/v2','cyber-engine/stream-archive/v3','cyber-engine/opencti-lifecycle/v1',
                    'cyber-engine/inventory-request/v1', 'cyber-engine/inventory-endorsement/v1',
                    'cyber-engine/stopped-inventory/v1', 'cyber-engine/provider-image/v1', 'cyber-engine/provider-recovery/v1', 'cyber-engine/provider-cadence/v1', 'cyber-engine/provider-cadence/v2',
                    'cyber-engine/inventory-handoff/v1/stale', 'cyber-engine/inventory-handoff/v1/reviewer',
                    'cyber-engine/inventory-handoff/v1','cyber-engine/inventory-capture/v1','cyber-engine/inventory-witness/v1','cyber-engine/private-inventory-batch/v1','cyber-engine/sca-checkpoint/v1','cyber-engine/sca-revision/v1','cyber-engine/misp-export/v1','cyber-engine/misp-revision/v1','velero-named-pair-v1','cyber-engine/provider-grants/v1','cyber-engine/model-witness/v1','settlement-history-v1','cyber-engine/event-history/v1','cyber-engine/financial-synthetic/v1','cyber-engine/agent-observation/v1','staging-audit','staging-audit-review-v1','cyber-engine-staging-review-v1','cyber-engine/producer-batch/v1',
                    'cyber-engine/interrupted-delivery/v1','cyber-engine/interrupted-delivery/v2','cyber-engine/delivery-backup/v1','cyber-engine/delivery-backup/v2'}


PRIVATE_FIELDS = {'reader_checkpoint','reader_trace','reader_windows','journal_pin','auditid','audit_id','checkpoint_reviewers','password','private_key','client_secret','client_key_data','client_key',
                  'status_reads','access_token','refresh_token','id_token','bearer_token','api_key',
                  'secret_access_key','authkey_raw','token'}


def check_document(doc):
    stack=[doc]
    while stack:
        item=stack.pop()
        if isinstance(item,list):
            stack.extend(item)
        elif isinstance(item,dict):
            fields={str(k).lower().replace('-','_') for k in item}
            financial_fields = {'core_signature','rail_signature','assurance_signature',
                                'core_key','rail_key','assurance_key'}
            if (fields & PRIVATE_FIELDS or item.get('kind')=='Secret' or
                    any(str(k).lower().replace('-','_') in financial_fields and isinstance(v,str)
                        for k,v in item.items()) or
                    ('amount_minor' in fields and 'channel' in fields and 'ref' in fields
                     and not isinstance(item.get('channel'),dict)) or
                    any(isinstance(item.get(k),str) for k in ('producer_public','provider_hash','witness_public','claimed_digest','outcome_digest')) or
                    ({'channel','outcome_digest','checks'}<=fields and isinstance(item.get('channel'), str)) or
                    ({'routes','covered_runs'}<=fields and isinstance(item.get('routes'), list)) or
                    ({'uid','namespace','name','resourceversion','creationtimestamp'}<=fields and
                     isinstance(item.get('uid'),str)) or
                    {'request','tag','worker'}<=fields or
                    {'verification_key','receipt'}<=fields or
                    {'original_intent','publication','result'}<=fields or
                    {'inputs','publication','profile','request','result'}<=fields or
                    {'generation','revision','binding'}<=fields or
                    'signed_packet' in fields or
                    {'skill_identifier','status'}<=fields or ('safeguards' in fields and isinstance(item.get('identifier_digest'),str)) or
                    (item.get('kty') in ('RSA','EC','OKP') and 'd' in item) or
                    (item.get('kty')=='oct' and 'k' in item) or
                    (item.get('kind')=='Config' and {'clusters','users','contexts'}<=item.keys())):
                raise ValueError('private provider configuration')
            purpose=item.get('purpose')
            if (isinstance(purpose,str) and purpose in PRIVATE_PURPOSES or
                    ({'tenant','asset','control','report'}<=item.keys() and
                     ('enrollment' in item or 'observed_at' in item))):
                raise ValueError('private staging evidence')
            stack.extend(item.values())


def check_yaml(text):
    # Bundled policy files use simple, unaliased, unique string mapping keys.
    import yaml

    class PolicyLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            names=set()
            for key,_ in node.value:
                name=self.construct_object(key,deep=True)
                if not isinstance(name,str) or name in names:
                    raise ValueError('invalid policy mapping')
                names.add(name)
            return super().construct_mapping(node,deep)

    try:
        if any(isinstance(t,yaml.tokens.AliasToken) for t in yaml.scan(text,Loader=PolicyLoader)):
            raise ValueError('aliased policy source')
        for doc in yaml.load_all(text,Loader=PolicyLoader):
            check_document(doc)
    except (yaml.YAMLError,RecursionError,TypeError):
        raise ValueError('invalid policy source') from None


def check_json_records(text):
    records=0
    for line in text.splitlines():
        if line.strip():
            check_document(json.loads(line,object_pairs_hook=unique_keys))
            records+=1
    if not records:
        raise ValueError('empty record source')


def check_source(name, data):
    """Reject common private staging artifacts even when force-added to Git."""
    if (not name or Path(name).is_absolute() or any(part in ('','.','..') for part in name.split('/'))
            or chr(92) in name or chr(0) in name):
        raise ValueError('invalid source path')
    path=Path(name.lower())
    if (path.name=='journal.id' or '.sqlite' in path.name or
            set(path.parts[:-1]) & {'private','stage','local','.venv','__pycache__'} or
            any(part=='.env' or part.startswith('.env.') for part in path.parts) or
            (len(path.stem)==8 and path.stem.isdecimal() and path.suffix in {'.json','.sig'}) or
            path.suffix in {'.pem','.key','.token','.db','.backup','.jwt','.log','.env','.secrets',
                            '.trace','.seal','.witness','.batch','.claim','.tag','.pin','.pair','.receipt','.p12','.pfx','.jks','.kubeconfig','.zip','.tar','.gz'} or
            b'\x00' in data or re.search(rb'-----BEGIN (?:[A-Z0-9-]+ )*PRIVATE KEY-----',data)):
        raise ValueError('private material')
    try:
        text=data.decode('utf-8-sig')
    except UnicodeDecodeError:
        raise ValueError('non-text source') from None
    if path.suffix in {'.yaml','.yml'}:
        check_yaml(text)
    elif path.suffix in {'.ndjson','.jsonl'}:
        check_json_records(text)
    elif path.suffix=='.json' or text.lstrip().startswith(('{','[')):
        try:
            doc=json.loads(text,object_pairs_hook=unique_keys)
        except json.JSONDecodeError:
            if path.suffix=='.json':
                raise ValueError('invalid JSON source') from None
            # A renamed multi-record export must pass the same per-line checks.
            check_json_records(text)
        else:
            check_document(doc)


def contents(root):
    tracked = subprocess.check_output(['git', 'ls-files', '-z'], cwd=root).decode().split('\x00')
    if not tracked[0]:
        raise ValueError('no tracked source')
    files = {}
    for k in sorted(filter(bool,tracked)):
        p = root / k
        if p.resolve()!=root.resolve()/k or not p.is_file():
            raise ValueError('invalid source entry')
        data = p.read_bytes()
        check_source(k,data)
        files[k] = data
    return files

def build(files, out, key):
    if not files:
        raise ValueError('empty release')
    for name,data in files.items():
        check_source(name,data)
    buffer=io.BytesIO()
    with zipfile.ZipFile(buffer,'w',zipfile.ZIP_DEFLATED) as z:
        for name,data in sorted(files.items()):
            info = zipfile.ZipInfo(name, date_time=(2026, 1, 1, 0, 0, 0))
            info.external_attr = 33188 << 16
            z.writestr(info, data, compress_type=zipfile.ZIP_DEFLATED)
    snapshot=buffer.getvalue()
    signature=key.sign(snapshot)
    with out.open('xb') as stream:
        stream.write(snapshot)
        stream.flush()
        os.fsync(stream.fileno())
    return signature

def verify(path, signature, public_key, expected=None):
    return verify_bytes(path.read_bytes(),signature,public_key,expected)


def verify_bytes(data, signature, public_key, expected=None):
    public_key.verify(signature, data)
    # Inspect the same bytes that were signed. A replacement path cannot alter the check.
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        if expected is not None:
            if archive.namelist()!=sorted(expected):
                raise ValueError('archive paths differ from reviewed tree')
            for entry in archive.infolist():
                blob=expected[entry.filename]
                if (entry.external_attr >> 16 != 0o100644 or entry.file_size!=len(blob)
                        or archive.read(entry)!=blob):
                    raise ValueError('archive differs from reviewed tree')
        if archive.testzip() is not None:
            raise ValueError('CRC mismatch')
    return hashlib.sha256(data).hexdigest()

def persist(directory,target,data,*,replace):
    # Publish only after flushing the entire file. Never replace a digest-named artifact.
    stream=tempfile.NamedTemporaryFile(dir=directory,delete=False)
    tmp=Path(stream.name)
    try:
        with stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if replace:
            os.replace(tmp,target)
        else:
            os.link(tmp,target)
    finally:
        tmp.unlink(missing_ok=True)
    fd=os.open(directory,os.O_RDONLY|os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def activate(directory, path, signature, public_key):
    # Keep the verified input snapshot even if the caller moves the source during activation.
    data=path.read_bytes()
    sha=verify_bytes(data,signature,public_key)
    artifact=directory/(sha+'.zip')
    if not artifact.exists():
        try:
            persist(directory,artifact,data,replace=False)
        except FileExistsError:
            pass  # Concurrent publication still requires byte verification below.
    if artifact.is_symlink() or not artifact.is_file() or artifact.read_bytes()!=data:
        raise ValueError('artifact changed')
    persist(directory,directory/'active',sha.encode(),replace=True)
    return sha


if __name__=='__main__':
    import argparse
    p = argparse.ArgumentParser()
    p.add_argument('command', choices=['stage', 'verify'])
    p.add_argument('archive', type=Path)
    p.add_argument('--signing-key',type=Path)
    p.add_argument('--trusted-public-key',type=Path)
    p.add_argument('--expected-sha256')
    args = p.parse_args()
    archive = args.archive
    sig = archive.with_suffix('.sig')
    pub = archive.with_suffix('.pub')
    from cyberengine.relay import read_file
    from scripts.regression_inventory import verify_results
    if args.signing_key and args.signing_key.resolve().is_relative_to(Path.cwd().resolve()):
        p.error('keep the disposable signing key outside the repository')
    if (args.command=='verify' and args.signing_key or
            args.command=='stage' and (args.trusted_public_key or args.expected_sha256)):
        p.error('separate staging and independent verification')
    if args.command=='stage':
        if len({sig,pub,archive})!=3 or any(f.exists() or f.is_symlink() for f in (sig,pub,archive)):
            p.error('choose fresh paths')
        k = (Ed25519PrivateKey.from_private_bytes(read_file(args.signing_key,32))
             if args.signing_key else Ed25519PrivateKey.generate())
        from scripts.preflight import inspect
        files = contents(Path.cwd())
        inspect(files)
        verify_results(files)
        signature = build(files,archive,k)
        with sig.open('xb') as f:
            f.write(signature)
        with pub.open('xb') as f:
            f.write(k.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw))
    if bool(args.trusted_public_key)!=bool(args.expected_sha256):
        p.error('use both an independent key and an approved digest')
    if args.trusted_public_key:
        if pub.exists() and args.trusted_public_key.samefile(pub):
            p.error('use an independently provisioned public key')
        from scripts.preflight import inspect
        local=contents(Path.cwd())
        inspect(local)
        verify_results(local)
        trusted=Ed25519PublicKey.from_public_bytes(read_file(args.trusted_public_key,32))
        result=verify(archive,sig.read_bytes(),trusted,local)
        if result!=args.expected_sha256:
            raise ValueError('unexpected artifact digest')
    else:
        result=verify(archive,sig.read_bytes(),Ed25519PublicKey.from_public_bytes(pub.read_bytes()))
    print(result)
