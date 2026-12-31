"""Reconcile disposable API audit files with the named Velero reader drill."""
from collections import Counter

import httpx

from cyberengine.collect import decode_record, kubernetes_outcome
from cyberengine.private_files import read_file, revision, versions
from cyberengine.stage import write_private
from cyberengine.store import digest
from scripts.lab import require
from scripts.restore_pins import BACKUP


POLICY = b"""apiVersion: audit.k8s.io/v1
kind: Policy
omitStages: [RequestReceived]
rules:
- level: Metadata
  users: ["reader", "peer"]
  verbs: ["get", "list"]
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


def target(ns,resource,name):
    path = f'/apis/velero.io/v1/namespaces/{ns}/{resource}'
    return path if name is None else f'{path}/{name}'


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
        if (uid in seen or row.get('verb') not in ('get','list') or type(user) is not dict or
                user.get('username') not in ACTORS.values() or type(obj) is not dict or
                obj.get('apiGroup')!='velero.io' or obj.get('apiVersion')!='v1' or
                obj.get('resource') not in NAMES or 'subresource' in obj):
            raise ValueError('unexpected Velero audit row')
        seen.add(uid)
        ns, resource, name = obj.get('namespace'), obj['resource'], obj.get('name')
        path = target(ns,resource,name)
        code = row['responseStatus']['code']
        actor = user['username']
        if row['verb']=='list':
            if 'name' in obj or code!=403 or ACTORS.get(ns)!=actor:
                raise ValueError('unexpected Velero list')
        elif name not in (NAMES[resource],'other'):
            raise ValueError('unexpected Velero name')
        if (ns not in ACTORS or row.get('requestURI')!=path or code not in (200,403) or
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
                yield ns,resource,None,False,403,'list_denials'
        counter = 'metadata_reads' if kind=='pair' else 'prefix_reads'
        yield named('backups',200,counter)
        yield ns,'restores','review',True,200,'bracketed_cli_reads' if kind=='pair' else 'prefix_reads'
        yield named('backups',200,counter)
        if kind=='pair':
            yield named('restores',200,counter)
            yield named('backups',200,counter)


def named(ns,resource,code=200,*,cli=False):
    return ACTORS[ns],ns,resource,NAMES[resource],cli,code


def between(rows,ns,kind,retired,counts):
    """Match the control traffic between the ID-anchored windows."""
    gap = [row[1:] for row in rows]
    if kind=='pair':
        require(gap and gap.pop()==named(ns,'restores'),'missing Velero readiness')
        counts['ready_reads']+=1
        retry = named(ns,'restores',403)
    elif kind=='partial':
        # Three Backup changes, two Restore changes with standalone CLI
        # rereads, then nested full and partial withdrawals. The inner
        # confirmation belongs to the partial window, never both.
        backup = named(ns,'backups')
        restore = named(ns,'restores')
        cli = named(ns,'restores',cli=True)
        prefix = [backup,cli,backup]
        controls = prefix*3 + (prefix+[restore,cli])*2 + prefix*2
        require(gap[:len(controls)]==controls,'incomplete Velero revision controls')
        counts['control_reads']+=len(controls)
        gap = gap[len(controls):]
        retry = backup
    elif kind=='withdrawn' and ACTORS[ns] not in retired:
        retry = named(ns,'restores')
    else:
        require(not gap,'unexpected Velero access between windows')
        return
    require(all(row==retry for row in gap),'unexpected Velero retry')
    counts['retry_responses']+=len(gap)


def reconcile(boots):
    """Match HTTP receipts in closed files. Only CLI requests lack a client ID."""
    seen, retired, counts = set(), set(), Counter()
    require(len(boots)==len(SCHEDULE),'missing Velero boot')
    for (path, windows, trace), expected, actors in zip(boots, SCHEDULE, CLI_ACTORS, strict=True):
        require(tuple((ns,kind) for ns,kind,_ in windows)==expected,'Velero audit schedule')
        rows = list(events(read_file(path,4194304),seen))
        observed = tuple(row[1] for row in rows if row[-2])
        require(observed==actors,'Velero CLI reader sequence')
        counts['cli_reads']+=len(observed)
        require(all(row[-1]==403 for row in rows if row[1] in retired),
                'Velero access returned after restart')
        # Match every client observation, including readiness, retries and
        # negative controls outside the completed and interrupted windows.
        # The synchronous CLI exposes no response header to its caller.
        observed_trace = [(None if cli else uid, actor, target(ns,resource,name), code)
                          for uid,actor,ns,resource,name,cli,code in rows]
        require(observed_trace==trace,'Velero access trace or audit ID mismatch')
        counts['http_receipts']+=len(rows)-len(observed)
        require(sum(row[4] is None for row in rows)==2*sum(kind=='pair' for _,kind in expected),
                'unexpected Velero list count')
        positions = {row[0]:i for i,row in enumerate(rows)}
        cursor = 0
        for ns,kind,tags in windows:
            steps = list(sequence(ns,kind))
            require(len(tags)==sum(not step[3] for step in steps),'Velero receipt count')
            start = positions.get(tags[0],-1)
            end = start+len(steps)
            require(start>=cursor and end<=len(rows),'Velero receipt order')
            between(rows[cursor:start],ns,kind,retired,counts)
            actor = ACTORS[ns]
            receipts = iter(tags)
            for row,step in zip(rows[start:end],steps,strict=True):
                uid,reader,*scope = row
                *expected_scope,counter = step
                require(reader==actor and scope==expected_scope,'Velero audit mismatch')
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
        # Only the outer control confirmation remains after nested withdrawal.
        tail = [row[1:] for row in rows[cursor:]]
        expected_tail = [named('control','restores',403)] if ('control','partial') in expected else []
        require(tail==expected_tail,'unexpected Velero access after final window')
        counts['control_reads']+=len(tail)
    return dict(level='Metadata',boots=len(boots),**counts)


class Audit:
    def __init__(self,root):
        self.root = root
        self.boots = []
        self.policy = root/'reader-policy.yaml'
        write_private(self.policy, POLICY)
        self.original = versions(self.policy)
        self.closed = []
        self.active = None

    def check_files(self):
        paths = [row[0] for row in self.boots[:len(self.closed)]]
        parents, files = versions(self.policy,*paths)
        require((parents,files[:1])==self.original and files[1:]==tuple(self.closed),
                'Velero policy or closed audit changed')
        require(read_file(self.policy,4096)==POLICY,'unexpected Velero policy')

    def close_boot(self):
        # Called only after both local processes have exited. The server
        # may append to the original file, but may never substitute another.
        require(self.active is not None,'no active Velero audit')
        state = revision(self.boots[-1][0])
        require(state[:2]==self.active and state[2]>0,'missing or replaced Velero audit')
        self.closed.append(state)
        self.active = None
        self.check_files()

    def finish(self):
        require(self.active is None and len(self.closed)==len(self.boots),'open Velero audit')
        self.check_files()
        result = reconcile(self.boots)
        self.check_files()
        return dict(result,closed_files=len(self.closed),policy_rechecked=True)

    def flags(self):
        require(self.active is None and len(self.boots)<len(SCHEDULE),'unexpected Velero boot')
        self.check_files()
        path = self.root/f'reader-{len(self.boots)}.jsonl'
        write_private(path,b'')
        self.active = revision(path)[:2]
        self.boots.append((path,[],[]))
        return ['--audit-policy-file=reader-policy.yaml','--audit-log-path='+str(path),
                '--audit-log-mode=blocking']

    def http(self,namespace,response):
        uid, = response.headers.get_list('audit-id')
        request = response.request
        require(request.method=='GET' and uid,'missing Velero GET receipt')
        self.boots[-1][2].append((uid,ACTORS[namespace],request.url.raw_path.decode('ascii'),
                                  response.status_code))

    def cli(self,namespace):
        self.boots[-1][2].append((None,ACTORS[namespace],target(namespace,'restores','review'),200))

    def record(self,namespace,kind,tags):
        self.boots[-1][1].append((namespace,kind,tuple(tags)))


def guarded(authorized,operation):
    """Keep grant transport failures distinct from the deliberate server loss."""
    def grant():
        try:
            # The provider verifies the signed response against the exact
            # enrollment, binding and deadline. Snapshot it before the read.
            scope = authorized()
            require(type(scope) is dict and scope.get('tenant')=='harbor','invalid Velero grant')
            return digest(scope)
        except (OSError, httpx.TransportError) as exc:
            raise RuntimeError('Velero grant unavailable') from exc
    before = grant()
    response = operation()
    require(grant()==before,'changed Velero grant')
    return response


class Reader:
    def __init__(self,client,namespace,audit,authorized):
        self.client = client
        self.namespace = namespace
        self.audit = audit
        self.authorized = authorized

    def get(self,path,**kwargs):
        response = guarded(self.authorized,lambda:self.client.get(path,**kwargs))
        self.audit.http(self.namespace,response)
        return response


def capture(response,tags):
    if tags is not None:
        tag, = response.headers.get_list('audit-id')
        tags.append(tag)
    return response
