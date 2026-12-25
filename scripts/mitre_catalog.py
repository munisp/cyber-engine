"""Validate a local, hash-pinned set of public MITRE references. Retain identifiers only."""
import csv
from hashlib import file_digest
import json
from pathlib import Path
import re
import sys

BASE = Path(__file__).resolve().parents[1]
PINS = {
    'activities.json':'19c8788bdd8615a0d5dddf8046c902c00b453c1b0247e35c9ca610a99ad98e07',
    'inform-data.json':'b968415ae572ca9777a8bff4fe936c9b0238f3d7e77bd0b7ed6782907f5c3bdc',
    'atlas.yaml':'bfb8d17d7f9759a56e72cb036815c3d9d167e30d7f49c1165ca8ef1580e7ffe8',
    'enterprise.json':'3c1241303e9bac247574e1754c37cb0c21358b322fa95e6475c454c279b0a577',
    'mobile.json':'1b080278cec6e4bbff99dd033df55aac3103bbcda1cb3ffe34277178c9c73288',
    'ics.json':'df02e5c9dc2f0396e99d0db2328154f35e63ebb61f4b95d5accd34a51196c6ef',
    'd3.csv':'979c5b82324893dd3f3c6bb2acbcd6b2a14b49566cbfb2052564665de13506c6',
    'd3.json':'e1546d432c6aa64d45b62dd9e9484b0774ae84de7ff3605ff9dd4e20278957bf'
}


def generate(folder):
    for name,expected in PINS.items():
        with (folder/name).open('rb') as f:
            if file_digest(f,'sha256').hexdigest()!=expected:
                raise ValueError('unexpected snapshot '+name)
    with (BASE/'control-map.csv').open() as f:
        rows = list(csv.DictReader(f))
    contexts = [{'topic':row['video_topic'].split(None,1)[1],
                 'attack':re.findall(r'T[0-9]{4}(?:\.[0-9]{3})?',row['ATT&CK_context']),
                 'd3fend':row['D3FEND_candidates'].split(', ')} for row in rows]
    for item in contexts:
        item['domain'] = 'enterprise'
    with (BASE/'ops/defense-map.csv').open() as f:
        for row in csv.DictReader(f):
            contexts.append(dict(topic=row['topic'],domain=row['domain'],signal=row['signal'],
                                 attack=row['techniques'].split(),d3fend=row['defenses'].split()))
    by_domain = {d:sorted({k for r in contexts if r['domain']==d for k in r['attack']})
                 for d in ('enterprise','ics','mobile','atlas')}
    if {r['domain'] for r in contexts}!=set(by_domain):
        raise ValueError('unrecognized domain')
    mapped = by_domain['enterprise']
    candidates = sorted({v for r in contexts for v in r['d3fend']})
    with (folder/'d3.csv').open() as f:
        identifiers = {line['ID'] for line in csv.DictReader(f)}
    if set(candidates)-identifiers:
        raise ValueError('unknown D3FEND ID')
    graph = json.loads((folder/'d3.json').read_text())['@graph']
    version, = [r['owl:versionInfo'] for r in graph if r.get('owl:versionInfo')]
    catalog = dict(attack_version='20.2',d3fend_version=version,d3fend_ids=len(identifiers),
                   mapped=mapped,candidates=candidates,contexts=contexts,domains={},sha256=PINS)
    import yaml
    atlas = yaml.safe_load((folder/'atlas.yaml').read_text())
    catalog['atlas_version'] = atlas['collection']['version']
    catalog['atlas_ids'] = sorted(atlas['techniques'])
    if set(by_domain['atlas'])-set(catalog['atlas_ids']):
        raise ValueError('unknown ATLAS ID')
    catalog['engage'] = sorted(r['id'] for r in json.loads((folder/'activities.json').read_text()))
    catalog['inform'] = sorted(r['UID'] for r in json.loads((folder/'inform-data.json').read_text()))
    catalog['mapped_by_domain'] = by_domain
    for domain in ('enterprise','mobile','ics'):
        objects = json.loads((folder/(domain+'.json')).read_text())['objects']
        if objects[0]['x_mitre_version']!='20.2':
            raise ValueError('release mismatch')
        live = [a for a in objects if not a.get('revoked') and not a.get('x_mitre_deprecated')]
        active = sorted({a['external_references'][0]['external_id'] for a in live
                         if a['type']=='attack-pattern'})
        if set(by_domain[domain])-set(active):
            raise ValueError('unsupported references '+str(set(by_domain[domain])-set(active)))
        catalog[domain+'_ids'] = active
        if domain=='enterprise':
            if set(mapped)-set(active):
                raise ValueError('retired or unknown Enterprise technique')
            catalog['enterprise_ids'] = active
            software, = [a for a in live if a.get('name')=='ARTEX' and a['type']=='tool']
            catalog['artex_id'] = software['external_references'][0]['external_id']
        catalog['domains'][domain] = dict(active=len(active),parents=sum('.' not in k for k in active),
                                          mapped=len(by_domain[domain]))
    return catalog


if __name__=='__main__':
    result = generate(Path(sys.argv[1]))
    (BASE/'config/mitre.json').write_text(json.dumps(result,indent=2)+'\n')
    print(result['domains'],result['artex_id'])
