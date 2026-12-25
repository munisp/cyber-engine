"""Normalize an operator-approved CISA KEV JSON export into an ID-only local file."""
from pathlib import Path
import sys, json, re, os, tempfile

def project(document, blob):
    ids = [v['cveID'] for v in document['vulnerabilities']]
    if not ids or len(set(ids)) != len(ids) or len(ids) != document['count']:
        raise ValueError('incomplete catalog')
    if not all((re.fullmatch('CVE-[0-9]{4}-[0-9]{4,}', i) for i in ids)):
        raise ValueError('invalid ID')
    if not re.fullmatch('[0-9a-f]{40}', blob):
        raise ValueError('invalid source revision')
    return {k: document[k] for k in ['catalogVersion', 'dateReleased', 'count']} | {'blob': blob, 'ids': ids}
if __name__=='__main__':
    source = Path(sys.argv[1])
    if source.stat().st_size > 32000000:
        raise ValueError('too large')
    data = project(json.loads(source.read_bytes()), sys.argv[2])
    target = Path('config/kev.json')
    if data['dateReleased'] < json.loads(target.read_text())['dateReleased']:
        raise ValueError('older catalog')
    with tempfile.NamedTemporaryFile(mode='w',dir=target.parent,delete=False) as f:
        json.dump(data, f, separators=(',', ':'))
        f.write('\n')
    os.replace(f.name, target)
