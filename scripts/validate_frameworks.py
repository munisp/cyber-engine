"""Offline reference validation and a disposable HTTPS exercise. Emit aggregate counts only."""
from collections import defaultdict
from hashlib import file_digest
import json
import os
from pathlib import Path
import sys
import tarfile
import tempfile

from jsonschema import Draft202012Validator, FormatChecker
from referencing import Registry, Resource

from cyberengine.catalog import RULES
from cyberengine.mitre import CATALOG, SIGNALS, layer
from cyberengine.stage import issue
from cyberengine.store import now, digest
from scripts.lab import Lab, require
from scripts.layer import extract
from scripts.mitre_catalog import generate

PINS = {'flow-schema.json':'fff896f5e1bdc39d9b387c0d3571307037cf9be1059de9cd94d066d1da2997cc',
        'stix.tgz':'5a87ac1edbe5c99a261561c86ab7304304dacd0dac137a4066bb1d74efc4bffd'}


def validator(folder):
    for name,sha in PINS.items():
        with (folder/name).open('rb') as f:
            require(file_digest(f,'sha256').hexdigest()==sha,'schema digest mismatch')
    registry = Registry()
    with tarfile.open(folder/'stix.tgz','r:gz') as archive:
        for entry in archive:
            if entry.isfile() and '/schemas/common/' in entry.name and entry.name.endswith('.json'):
                schema = json.load(archive.extractfile(entry))
                registry = registry.with_resource(schema['$id'],Resource.from_contents(schema))
    spec = json.loads((folder/'flow-schema.json').read_text())
    return Draft202012Validator(spec,registry=registry,format_checker=FormatChecker())


def exercise(lab,check):
    lab.engine()
    def call(actor,op,data=None,expected=200):
        r = lab.client.request('GET' if data is None else 'POST',lab.api+'/v1/harbor/'+op,
            headers={'Authorization':'Bearer '+issue(lab.path,'harbor',actor)},json=data)
        require(r.status_code==expected,f'{op} status {r.status_code}')
        if expected==200:
            return r.json()['data']

    assets = {'enterprise':'repo','mobile':'phone','ics':'plant','atlas':'model'}
    results = {}
    bundles = objects = 0
    for domain,asset in assets.items():
        ids = CATALOG['mapped_by_domain'][domain]
        stamp = now()
        selected = []
        batches = defaultdict(list)
        for tid in ids:
            row = dict(technique=tid)
            if tid in SIGNALS:
                kind = sorted(SIGNALS[tid])[0]
                row['evidence'] = digest([domain,tid])
                fields = {}
                if kind in ('secret_flag','identity_anomaly','grant_change'):
                    fields['principal']='operator'
                if kind=='trust_alert':
                    fields['peer']='web'
                if kind=='bulk_export':
                    fields['count']=1001
                batches[RULES[kind][0]].append(dict(schema_version='1.0',asset=asset,
                    uid=row['evidence'],at=stamp,kind=kind,**fields))
            selected.append(row)
        for actor,batch in batches.items():
            call(actor,'events',dict(events=batch))
        body = dict(origin='internal',asset=asset,domain=domain,start=stamp-10,end=stamp,
                    release='2026.12' if domain=='atlas' else '20.2',expected=selected)
        call('owner','exercise-comparison',body,403)
        report = call('reviewer','exercise-comparison',body)
        count = sum('evidence' in row for row in selected)
        require(report['linked']==count and len(report['blueprints'])==4,'review linkage')
        results[domain] = dict(mapped=len(ids),synthetic_links=count,context_only=len(ids)-count)
        if domain=='atlas':
            require(report['navigator'] is None and report['attack_flow'] is None,'domain separation')
            continue
        require([r['technique'] for r in extract(json.dumps(report['navigator']),domain)]==ids,'round trip')
        static = layer({k:'mapped' for k in ids},domain)
        require(static==json.loads(Path(f'evidence/{domain}.layer.json').read_text()),'reference layer')
        root,*actions = report['attack_flow']['objects']
        require(root['start_refs']==[a['id'] for a in actions] and len(actions)==count,'flow references')
        for item in [root]+actions:
            check.validate(item)
            require(not check.is_valid(item|{'extensions':{}}),'invalid extension accepted')
            objects += 1
        bundles += 1
    call('custodian','audit')
    require(not call('reviewer','readiness')['production_ready'],'release status')
    return dict(environment='isolated',synthetic=True,domains=results,flow_bundles=bundles,
                schema_checked_objects=objects,invalid_extensions_rejected=objects,
                d3fend_reference_ids=len(CATALOG['candidates']),effectiveness='unassessed')


if __name__=='__main__':
    os.umask(0o077)
    folder = Path(sys.argv[1])
    require(generate(folder)==CATALOG,'catalog mismatch')
    check = validator(folder)
    os.environ.setdefault('SVC',str(Path.cwd()))
    with tempfile.TemporaryDirectory() as d:
        lab = Lab(Path(d))
        try:
            result = exercise(lab,check)
        finally:
            lab.close()
    print(json.dumps(result,indent=2,sort_keys=True))
