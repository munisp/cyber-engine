"""Convert a local, completed exercise layer to IDs only. Discard all external references."""
import json
import sys
from cyberengine.mitre import CATALOG
from legacy.defense import unique_keys


def extract(raw,domain="enterprise"):
    if domain not in ("enterprise","mobile","ics"):
        raise ValueError("unsupported domain")
    if len(raw)>1048576:
        raise ValueError('oversize')
    obj = json.loads(raw,object_pairs_hook=unique_keys)
    if (obj['domain']!=domain+'-attack' or obj.get('customDataURL') or
            obj['versions']['layer']!='4.5' or obj['versions']['attack'] not in ('20','20.2')):
        raise ValueError('unsupported layer')
    rows = obj['techniques']
    if type(rows) is not list or not 1<=len(rows)<=1000:
        raise ValueError('invalid layer length')
    selected = set()
    for r in rows:
        enabled = r.get('enabled',True)
        if type(enabled) is not bool or r['techniqueID'] not in CATALOG[domain+"_ids"]:
            raise ValueError('invalid entry')
        if enabled:
            selected.add(r['techniqueID'])
    if not 1<=len(selected)<=200:
        raise ValueError('outside review limit')
    return [{'technique':tid} for tid in sorted(selected)]


if __name__=='__main__':
    import argparse
    parser = argparse.ArgumentParser()
    parser.add_argument('--domain',choices=['enterprise','mobile','ics'],default='enterprise')
    try:
        print(json.dumps(extract(sys.stdin.buffer.read(1048577),parser.parse_args().domain)))
    except (ValueError,TypeError,KeyError,AttributeError,RecursionError):
        raise SystemExit('Unsupported exercise report') from None
