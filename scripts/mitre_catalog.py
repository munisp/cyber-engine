"""Validate a local, hash-pinned set of public MITRE references. Retain identifiers only."""
import csv
from hashlib import file_digest
import json
from pathlib import Path
import re
import sys

BASE = Path(__file__).resolve().parents[1]
PINS = {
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
    mapped = sorted({v for r in contexts for v in r['attack']})
    candidates = sorted({v for r in contexts for v in r['d3fend']})
    with (folder/'d3.csv').open() as f:
        identifiers = {line['ID'] for line in csv.DictReader(f)}
    if set(candidates)-identifiers:
        raise ValueError('unknown D3FEND ID')
    graph = json.loads((folder/'d3.json').read_text())['@graph']
    version, = [r['owl:versionInfo'] for r in graph if r.get('owl:versionInfo')]
    catalog = dict(attack_version='20.2',d3fend_version=version,d3fend_ids=len(identifiers),
                   mapped=mapped,candidates=candidates,contexts=contexts,domains={},sha256=PINS)
    for domain in ('enterprise','mobile','ics'):
        objects = json.loads((folder/(domain+'.json')).read_text())['objects']
        if objects[0]['x_mitre_version']!='20.2':
            raise ValueError('release mismatch')
        live = [a for a in objects if not a.get('revoked') and not a.get('x_mitre_deprecated')]
        active = sorted({a['external_references'][0]['external_id'] for a in live
                         if a['type']=='attack-pattern'})
        if domain=='enterprise':
            if set(mapped)-set(active):
                raise ValueError('retired or unknown Enterprise technique')
            catalog['enterprise_ids'] = active
            software, = [a for a in live if a.get('name')=='ARTEX' and a['type']=='tool']
            catalog['artex_id'] = software['external_references'][0]['external_id']
        catalog['domains'][domain] = dict(active=len(active),parents=sum('.' not in k for k in active),
                                          mapped=len(mapped) if domain=='enterprise' else 0)
    return catalog


if __name__=='__main__':
    result = generate(Path(sys.argv[1]))
    (BASE/'config/mitre.json').write_text(json.dumps(result,indent=2)+'\n')
    print(result['domains'],result['artex_id'])
