"""Compare tracked staging files and measurement artifacts to a reproducible digest inventory."""
from hashlib import sha256
import json
from pathlib import Path
import sys

from legacy.defense import unique_keys
from scripts.release import contents

NAME = 'evidence/checkpoint.json'
REPORTS = {'financial.json','acceptance.csv','desk.json','cluster.json','custody.json','enterprise.layer.json','frameworks.json','ics.layer.json',
           'loopback.json','mitre.json','mobile.layer.json','regression.txt','providers.json','resilience.json','services.json','stream.json'}


def inventory(files):
    inputs,outputs = {},{}
    for path,data in files.items():
        if path!=NAME:
            group = outputs if path.startswith('evidence/') else inputs
            group[path] = sha256(data).hexdigest()
    if not inputs or set(outputs)!={'evidence/'+k for k in REPORTS}:
        raise ValueError('unexpected report set')
    canonical = json.dumps(inputs,sort_keys=True,separators=(',',':')).encode()
    return dict(version=1,scope='isolated staging',source_files=len(inputs),
                source_sha256=sha256(canonical).hexdigest(),evidence_sha256=outputs)


def verify(files):
    if not files.get(NAME) or json.loads(files[NAME],object_pairs_hook=unique_keys)!=inventory(files):
        raise ValueError('staging files or evidence differ from checkpoint')


if __name__=='__main__':
    files = contents(Path.cwd())
    if sys.argv[1:]==['--inventory']:
        print(json.dumps(inventory(files),sort_keys=True,indent=2))
    elif len(sys.argv)==1:
        verify(files)
        print('Tracked file digests match the staging inventory.')
    else:
        raise SystemExit('Expected --inventory or no arguments')
