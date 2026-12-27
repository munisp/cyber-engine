"""Connected preparation only. Stage public distributions without installing system services."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import tarfile

from scripts.provision import BASE,fetch,extract


def unpack(root,item,archive):
    tool = item['tool']
    if tool in ('deb','s3'):
        prefix = item.get('prefix','')
        if prefix not in ('','ph','bk'):
            raise ValueError('unknown package group')
        (root/prefix).mkdir(exist_ok=True)
        extract(root/prefix,item,archive)
    elif tool=='velero':
        extract(root,item,archive)
        (root/'bin/velero').rename(root/'velero')
    elif tool=='wazuh':
        dest = root/'wz'
        dest.mkdir()
        with subprocess.Popen(['dpkg-deb','--fsys-tarfile',archive],stdout=subprocess.PIPE) as data:
            pieces = ['bin','lib','modules','plugins/opensearch-index-management','plugins/opensearch-job-scheduler',
                      'plugins/opensearch-security']
            subprocess.run(['tar','xf','-','--no-same-owner','-C',dest,'./etc/wazuh-indexer',
                            *('./usr/share/wazuh-indexer/'+x for x in pieces)],stdin=data.stdout,check=True)
            if data.wait():
                raise ValueError('invalid indexer package')
        # Each drill installs its own copy of the plugin and private configuration.
        (dest/'usr/share/wazuh-indexer/plugins/opensearch-security').rename(root/'indexer-security')
    elif tool=='opencti':
        subprocess.run(['tar','xf',archive,'--no-same-owner','-C',root,'--exclude=*.map',
                        '--exclude=*/public/static/*','--exclude=*/public/assets/*',
                        'opencti/opencti-platform/opencti-graphql'],check=True)
    elif tool=='misp-core':
        # Reviewed application layers only, in manifest order. No container entrypoints.
        dest = root/'misp'
        dest.mkdir(exist_ok=True)
        base = Path('var/www/MISP')
        with tarfile.open(archive,mode='r|*') as stream:
            for entry in stream:
                path = Path(entry.name)
                if not path.is_relative_to(base):
                    continue
                parts = path.relative_to(base).parts
                if not parts or parts[0] not in ('app','INSTALL','VERSION.json'):
                    continue
                if '.git' in parts or 'files' in parts[1:] or parts[:3]==('app','webroot','img'):
                    continue
                if not (entry.isfile() or entry.isdir()):
                    continue
                stream.extract(entry,dest,filter='data')
                (dest/path).chmod(0o700 if entry.isdir() else 0o600)
    else:
        raise ValueError('unknown distribution')


def python_deps(root):
    subprocess.run([sys.executable,'-m','venv',root/'mods'],check=True)
    for name,python,flags in [('misp',root/'mods/bin/python',[]),
            ('opencti',sys.executable,['--target',root/'ctdeps','--python-version','3.11'])]:
        subprocess.run([python,'-m','pip','install','--disable-pip-version-check','--no-cache-dir',
                        '--require-hashes','--only-binary=:all:','--no-deps',*flags,
                        '-r',BASE/'ops'/(name+'-wheels.txt')],check=True)
    modules, = (root/'mods/lib').glob('python*/site-packages/misp_modules/modules')
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        original = Path(tmp)/'modules'
        modules.rename(original)
        (modules/'import_mod').mkdir(parents=True)
        for path in ('__init__.py','import_mod/__init__.py','import_mod/mispjson.py'):
            shutil.copyfile(original/path,modules/path)


# The four provider checks need only this subset of the general lab.
# Keep the partial runtime separate from the complete services marker.
PACKAGES = frozenset(('libcurl4t64','libhiredis1.1.0','libicu76','libjemalloc2','liblzf1',
                      'libxml2','libxslt1.1','liblua5.1-0','redis-server','redis-tools'))
TOOLS = frozenset(('kube-apiserver','etcd'))


def runtime_items(rows):
    selected = {}
    for row in rows:
        tool = row['tool']
        name = Path(row['url']).name
        package = name.split('_',1)[0]
        if tool in TOOLS:
            key = tool
        elif not tool and name.endswith('.deb') and package in PACKAGES:
            key = package
        else:
            continue
        if key in selected:
            raise ValueError('duplicate provider runtime input')
        selected[key] = row
    if selected.keys()!=PACKAGES | TOOLS:
        raise ValueError('incomplete provider runtime')
    return list(selected.values())


def runtime(root):
    if root==BASE or BASE in root.parents or os.geteuid()==0:
        raise ValueError('use non-root and a new directory outside the repository')
    items = runtime_items(json.loads((BASE/'ops/services.lock.json').read_text()))
    root.mkdir(mode=0o700)
    (root/'bin').mkdir()
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        for item in items:
            archive = fetch(item,Path(tmp))
            extract(root,item,archive)
            archive.unlink()
    (root/'providers-only').touch()


def provision(root):
    if root==BASE or BASE in root.parents or os.geteuid()==0 or sys.version_info[:2]!=(3,12):
        raise ValueError('use non-root Python 3.12 and a new directory outside the repository')
    root.mkdir(mode=0o700)
    (root/'bin').mkdir()
    with tempfile.TemporaryDirectory(dir=root) as tmp:
        for item in json.loads((BASE/'ops/providers.lock.json').read_text()):
            archive = fetch(item,Path(tmp))
            unpack(root,item,archive)
            archive.unlink()
    python_deps(root)
    (root/'complete').touch()


if __name__=='__main__':
    os.umask(0o077)
    parser = argparse.ArgumentParser()
    parser.add_argument('--runtime',action='store_true',help='prepare the provider-only SVC directory')
    parser.add_argument('directory',type=Path)
    args = parser.parse_args()
    (runtime if args.runtime else provision)(args.directory.resolve())
