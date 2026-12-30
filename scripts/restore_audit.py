"""Reconcile disposable API audit files with the named Velero reader drill."""
from collections import Counter

from cyberengine.collect import decode_record, kubernetes_outcome
from cyberengine.private_files import read_file
from cyberengine.stage import write_private
from scripts.lab import require
from scripts.restore_pins import BACKUP


POLICY = b"""apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: Metadata
  users: ["reader", "peer"]
  verbs: ["get"]
  resources:
  - group: velero.io
    resources: ["backups", "restores"]
- level: None
"""
ACTORS = {'default':'reader', 'control':'peer'}
# Each tuple is ordered within one server lifetime. Negative controls are
# additional traffic, never eligible as a completed observation.
SCHEDULE = (
    (('default','pair'), ('control','pair')),
    (('default','pair'), ('control','pair'), ('control','partial'), ('control','withdrawn')),
    (('control','withdrawn'), ('default','pair'), ('default','interrupted')),
    (('control','withdrawn'), ('default','pair'), ('default','withdrawn')),
)
CLI_ACTORS = (('reader','peer'), ('reader',)+('peer',)*10, ('reader','reader'), ('reader',))
NAMES = {'backups':BACKUP, 'restores':'review'}


def events(raw, seen):
    if not raw.endswith(b'\n') or len(raw)>4194304:
        raise ValueError('incomplete Velero audit')
    for line in raw.splitlines():
        if len(line)>65536:
            raise ValueError('oversize Velero audit row')
        row = decode_record(line)
        kubernetes_outcome(row)
        uid = row['auditID']
        user, obj = row.get('user'), row.get('objectRef')
        if (uid in seen or row.get('verb')!='get' or type(user) is not dict or
                user.get('username') not in ACTORS.values() or type(obj) is not dict or
                obj.get('apiGroup')!='velero.io' or obj.get('apiVersion')!='v1' or
                obj.get('resource') not in NAMES or 'subresource' in obj):
            raise ValueError('unexpected Velero audit row')
        seen.add(uid)
        ns, resource, name = obj.get('namespace'), obj['resource'], obj.get('name')
        path = f'/apis/velero.io/v1/namespaces/{ns}/{resource}/{name}'
        code = row['responseStatus']['code']
        actor = user['username']
        if (ns not in ACTORS or name not in (NAMES[resource],'other') or
                row.get('requestURI')!=path or code not in (200,403) or
                (code==200 and (actor!=ACTORS[ns] or name!=NAMES[resource]))):
            raise ValueError('unexpected Velero audit scope')
        agent = row.get('userAgent')
        if type(agent) is not str or not agent.startswith(('velero/v1.19.0 ', 'python-httpx/')):
            raise ValueError('unexpected Velero client')
        cli = agent.startswith('velero/')
        if cli and (resource!='restores' or code!=200):
            raise ValueError('unexpected Velero CLI selection')
        yield uid, actor, ns, resource, name, cli, code


def sequence(ns,kind):
    """Expected (namespace, resource, name, CLI, status, counter) for one window."""
    other = 'control' if ns=='default' else 'default'
    def named(resource,code,counter):
        return ns,resource,NAMES[resource],False,code,counter

    if kind=='withdrawn':
        for resource in ('restores','backups'):
            yield named(resource,403,'withdrawal_denials')
    elif kind=='partial':
        yield named('backups',403,'partial_denials')
        yield named('restores',200,'retained_restore')
        yield named('backups',403,'partial_denials')
    else:
        if kind=='pair':
            for resource,name in (('restores','review'),('backups',BACKUP)):
                yield ns,resource,'other',False,403,'scope_denials'
                yield other,resource,name,False,403,'scope_denials'
        counter = 'metadata_reads' if kind=='pair' else 'prefix_reads'
        yield named('backups',200,counter)
        yield ns,'restores','review',True,200,'bracketed_cli_reads' if kind=='pair' else 'prefix_reads'
        yield named('backups',200,counter)
        if kind=='pair':
            yield named('restores',200,counter)
            yield named('backups',200,counter)


def reconcile(boots):
    """Match HTTP receipts in closed files. Only a bracketed CLI GET lacks a client ID."""
    seen, retired, counts = set(), set(), Counter()
    require(len(boots)==len(SCHEDULE),'missing Velero boot')
    for (path, windows), expected, actors in zip(boots, SCHEDULE, CLI_ACTORS, strict=True):
        require(tuple((ns,kind) for ns,kind,_ in windows)==expected,'Velero audit schedule')
        rows = list(events(read_file(path,4194304),seen))
        observed = tuple(row[1] for row in rows if row[-2])
        require(observed==actors,'Velero CLI reader sequence')
        counts['cli_reads']+=len(observed)
        require(all(row[-1]==403 for row in rows if row[1] in retired),
                'Velero access returned after restart')
        positions = {row[0]:i for i,row in enumerate(rows)}
        cursor = 0
        for ns,kind,tags in windows:
            steps = list(sequence(ns,kind))
            require(len(tags)==sum(not step[3] for step in steps),'Velero receipt count')
            start = positions.get(tags[0],-1)
            end = start+len(steps)
            require(start>=cursor and end<=len(rows),'Velero receipt order')
            actor = ACTORS[ns]
            receipts = iter(tags)
            for row,step in zip(rows[start:end],steps,strict=True):
                uid,reader,*scope = row
                *target,counter = step
                require(reader==actor and scope==target,'Velero audit mismatch')
                if not row[-2]:
                    require(next(receipts)==uid,'Velero audit ID mismatch')
                counts[counter]+=1
            if kind=='pair':
                counts['matched_pairs']+=1
            elif kind=='interrupted':
                require(end==len(rows),'unexpected confirmation after interruption')
                counts['interrupted_prefixes']+=1
            elif kind=='partial':
                require(all(row[-1]==403 for row in rows[start:]
                            if row[1]==actor and row[3]=='backups'),'Velero backup access returned')
            elif kind=='withdrawn':
                retired.add(actor)
                require(all(row[-1]==403 for row in rows[start:] if row[1]==actor),
                        'Velero access after withdrawal')
            cursor = end
    return dict(level='Metadata',boots=len(boots),**counts)


class Audit:
    def __init__(self,root):
        self.root = root
        self.boots = []
        write_private(root/'reader-policy.yaml', POLICY)

    def flags(self):
        path = self.root/f'reader-{len(self.boots)}.jsonl'
        write_private(path,b'')
        self.boots.append((path,[]))
        return ['--audit-policy-file=reader-policy.yaml','--audit-log-path='+str(path),
                '--audit-log-mode=blocking']

    def record(self,namespace,kind,tags):
        self.boots[-1][1].append((namespace,kind,tuple(tags)))


def capture(response,tags):
    if tags is not None:
        tag, = response.headers.get_list('audit-id')
        tags.append(tag)
    return response
