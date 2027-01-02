"""Fetch verified staging dependencies into a new, private directory outside the repository."""
from concurrent.futures import ThreadPoolExecutor
from hashlib import file_digest
import argparse
import bz2
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

BASE = Path(__file__).resolve().parents[1]


def fetch(item, downloads):
    url = item['url']
    if urlsplit(url).scheme != 'https':
        raise ValueError('invalid source')
    path = downloads/item['sha256']
    config = b''
    registries = {'libk8saudit.so':'falcosecurity/plugins/plugin/k8saudit',
                  'misp-core':'misp/misp-docker/misp-core'}
    if item['tool'] in registries:
        repo = registries[item['tool']]
        if url!='https://ghcr.io/v2/'+repo+'/blobs/sha256:'+item['sha256']:
            raise ValueError('registry binding')
        auth = 'https://ghcr.io/token?service=ghcr.io&scope=repository:'+repo+':pull'
        token = json.loads(subprocess.check_output(['curl','-fsS','--max-time','60',auth]))['token']
        if not token.isascii() or not token.isprintable() or '"' in token or chr(92) in token:
            raise ValueError('unexpected registry response')
        config = ('header = "Authorization: Bearer '+token+'"\n').encode()
    subprocess.run(['curl','--config','-','--proto','=https','--proto-redir','=https','-fsSL','--retry','2',
                    '--max-time','300','--output',path,url],input=config,check=True)
    with path.open('rb') as f:
        if file_digest(f,'sha256').hexdigest()!=item['sha256']:
            raise ValueError('distribution checksum mismatch')
    return path


def extract(root,item,path):
    url,tool = item['url'],item['tool']
    if url.endswith('.deb'):
        subprocess.run(['dpkg-deb','-x',path,root/'debs'],check=True)
    elif url.endswith('.zip'):
        subprocess.run(['unzip','-q',path,'-d',root],check=True)
    elif tool:
        dest = root/'bin'/tool
        with dest.open('xb') as f:
            if tool in ('opa','kube-apiserver'):
                with path.open('rb') as src:
                    shutil.copyfileobj(src,f)
            elif tool=='restic':
                with bz2.open(path,'rb') as src:
                    shutil.copyfileobj(src,f)
            else:
                names = subprocess.check_output(['tar','tf',path],text=True).splitlines()
                member, = [n for n in names if not n.endswith('/') and Path(n).name==tool]
                subprocess.run(['tar','xOf',path,member],check=True,stdout=f)
        dest.chmod(0o700)
        if tool == 'etcd':
            # All three binaries come from the same digest-checked archive.
            for companion in ('etcdctl', 'etcdutl'):
                extract(root, item | dict(tool=companion), path)
    else:
        subprocess.run(['tar','xf',path,'--no-same-owner','-C',root],check=True)


def cluster_items(rows):
    tools={'etcd','kube-apiserver','falco','libk8saudit.so'}
    selected=[row for row in rows if row['tool'] in tools]
    if len(selected)!=len(tools) or {r['tool'] for r in selected}!=tools:
        raise ValueError('missing or duplicate audit lab distribution')
    return selected


def provision(root,*,cluster_only=False,kafka_layer=None):
    from scripts import kafka_runtime as broker
    if cluster_only and kafka_layer is not None:
        raise ValueError('cluster-only mode does not use Kafka')
    if root==BASE or BASE in root.parents or os.geteuid()==0:
        raise ValueError('use a non-root account and a new directory outside the repository')
    items = json.loads((BASE/'ops/services.lock.json').read_text())
    if cluster_only:
        items=cluster_items(items)
    else:
        kafka, = [row for row in items if row['url'].endswith('/'+broker.ARCHIVE)]
        if kafka['sha256'] != broker.PINS['archive']:
            raise ValueError('Kafka archive pin mismatch')
        if kafka_layer is not None:
            items.remove(kafka)
    root.mkdir(mode=0o700)
    (root/'bin').mkdir()
    if kafka_layer is not None:
        broker.install(root,kafka_layer,'layer')
    with tempfile.TemporaryDirectory(dir=root) as tmp, ThreadPoolExecutor(4) as pool:
        tasks = [pool.submit(fetch,item,Path(tmp)) for item in items]
        for item,task in zip(items,tasks):
            path = task.result()
            if not cluster_only and item is kafka:
                broker.install(root,path,'archive')
            else:
                extract(root,item,path)
            path.unlink()
    if cluster_only:
        (root/'cluster-only').touch()
        return
    from scripts.issuer_runtime import ARCHIVE, prepare
    issuer, = [item for item in items if item['url'].endswith('/'+ARCHIVE)]
    prepare(root, issuer['sha256'])
    (root/'bin/osqueryi').symlink_to(root/'debs/opt/osquery/bin/osqueryd')
    subprocess.run([sys.executable,'-m','pip','install','--no-cache-dir','--target',root/'netlibs',
                    '-r',BASE/'ops/netbox.txt'],check=True)
    subprocess.run(['go','build','-mod=readonly','-o',root/'bin/engine-waf','.'],
                   check=True,cwd=BASE/'gateway')
    (root/'complete').touch()


if __name__=='__main__':
    os.umask(0o077)
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--cluster-only',action='store_true')
    parser.add_argument('--kafka-layer',type=Path,help='local pinned Kafka 4.0.0 Linux amd64 layer blob')
    parser.add_argument('root',type=Path)
    options=parser.parse_args()
    provision(options.root.resolve(),cluster_only=options.cluster_only,kafka_layer=options.kafka_layer)
