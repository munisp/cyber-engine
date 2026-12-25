"""Regenerate the dependency bill from an installed Linux CPython environment."""
from importlib.metadata import distribution
import json
from pathlib import Path
from packaging.requirements import Requirement
from packaging.utils import canonicalize_name

def generate(root):
    parts = {}
    queue = ['cryptography', 'fastapi', 'pydantic', 'PyJWT', 'uvicorn', 'httpx', 'packaging', 'jsonschema', 'pyyaml']
    while queue:
        name = canonicalize_name(queue.pop())
        if name in parts:
            continue
        d = distribution(name)
        lic = d.metadata.get('License-Expression') or d.metadata.get('License') or 'NOASSERTION'
        if len(lic) > 128:
            lic = 'NOASSERTION'
        parts[name]={'type':'library','name':name,'version':d.version,'purl':f'pkg:pypi/{name}@{d.version}',
            'licenses':[{'license':{'name':lic}}]}
        for dep in d.requires or []:
            r = Requirement(dep)
            if not r.marker or r.marker.evaluate():
                queue.append(r.name)
    root.joinpath('requirements.txt').write_text(''.join((f"{n}=={parts[n]['version']}\n" for n in sorted(parts))))
    doc = {'bomFormat': 'CycloneDX', 'specVersion': '1.5', 'version': 1,
        'components': [parts[n] for n in sorted(parts)]}
    root.joinpath('ops/sbom.json').write_text(json.dumps(doc, indent=2) + '\n')
if __name__ == '__main__':
    generate(Path.cwd())
