"""Producer-side fingerprints for approved material already held in memory."""
from hashlib import sha256
import json

from cyberengine.store import digest
from legacy.defense import unique_keys
from scripts.agent_intake import project


def fingerprints(artifact, tools_export):
    """One inert artifact and one complete MCP tools/list result, without pagination."""
    if any(type(blob) is not bytes or not 0<len(blob)<=limit
           for blob,limit in ((artifact,4194304),(tools_export,1048576))):
        raise ValueError('invalid material size')
    reply=json.loads(tools_export.decode('utf-8'),object_pairs_hook=unique_keys)
    if (type(reply) is not dict or set(reply)!={'id','jsonrpc','result'} or
            reply['jsonrpc']!='2.0' or type(reply['id']) not in (int,str) or
            type(reply['result']) is not dict or set(reply['result'])!={'tools'}):
        raise ValueError('expected a complete tools list')
    tools=reply['result']['tools']
    if type(tools) is not list or not 1<=len(tools)<=128:
        raise ValueError('invalid tool count')
    names=set()
    for tool in tools:
        if (type(tool) is not dict or type(tool.get('name')) is not str or
                not 1<=len(tool['name'])<=128 or tool['name']!=tool['name'].strip() or
                tool['name'] in names or type(tool.get('inputSchema')) is not dict or
                tool['inputSchema'].get('type')!='object'):
            raise ValueError('invalid or duplicate tool')
        names.add(tool['name'])
    # No schema resolution. Keep descriptions, annotations and schema fields in the pin.
    ordered=sorted(tools,key=lambda item:item['name'])
    return dict(artifact_sha256=sha256(artifact).hexdigest(),manifest_digest=digest(ordered))


def from_completed_material(artifact, tools_export, **fields):
    """Discard all material except hashes before the trusted producer signs the observation."""
    return project(**fingerprints(artifact,tools_export),**fields)
