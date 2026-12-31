"""Isolated Linux service lifecycle. No external addresses, reused data or customer input."""
import json
import os
from pathlib import Path
import secrets
import signal
import socket
import ssl
import subprocess
import sys
import time
import uuid

import httpx
from cyberengine.stage import bootstrap
from cyberengine.store import canonical

HOST = '127.0.0.1'
BASE = Path(__file__).resolve().parents[1]


def require(condition, check):
    if not condition:
        raise RuntimeError(check)


def port():
    with socket.socket() as s:
        s.bind((HOST, 0))
        return s.getsockname()[1]


def address():
    return f'{HOST}:{port()}'


def wait(test, name, seconds=90):
    until = time.monotonic() + seconds
    while time.monotonic() < until:
        try:
            if test():
                return
        except (OSError, httpx.TransportError):
            pass
        time.sleep(.25)
    raise RuntimeError('Timed out waiting for ' + name)


def verify_shutdown(status, pid, output):
    # Pinned Uvicorn re-raises SIGTERM after lifespan shutdown. A signal
    # alone would also match termination before the scheduler drained.
    require(status == -signal.SIGTERM, 'API did not terminate gracefully')
    with output.open('rb') as log:
        log.seek(max(0, os.fstat(log.fileno()).st_size - 4096))
        lines = [line.split() for line in log.read().splitlines()]
    expected = [b'INFO: Application shutdown complete.'.split(),
                f'INFO: Finished server process [{pid}]'.encode().split()]
    require(lines[-2:] == expected, 'incomplete API lifespan shutdown')
    return 'lifespan_complete'


class Lab:
    def __init__(self, root):
        self.root = root
        self.home = Path(os.environ['SVC']).resolve()
        self.jobs = {}
        self.env = {k: os.environ[k] for k in ('PATH','LD_LIBRARY_PATH','PYTHONPATH','JAVA_HOME') if k in os.environ}
        self.env.update(HOME=str(root), TMPDIR=str(root), LANG='C.UTF-8', GOMAXPROCS='3')
        self.path = bootstrap(root/'engine')
        self.ca = self.path.parent/'tls.pem'
        self.key = self.path.parent/'tls.key'
        self.client = self._client()
        self.cfg = json.loads(self.path.read_text())

    def _client(self):
        return httpx.Client(verify=ssl.create_default_context(cafile=str(self.ca)),
                            trust_env=False, timeout=10)

    def run(self, args, extra=None, cwd=None, timeout=60):
        result = subprocess.run(args, cwd=cwd or self.root, env=self.env | (extra or {}),
                                capture_output=True, timeout=timeout)
        require(result.returncode == 0, Path(args[0]).name + ' exited ' + str(result.returncode))
        return result.stdout

    def start(self, name, args, **env):
        with (self.root/(name+'.log')).open('wb') as log:
            self.jobs[name] = subprocess.Popen(args, cwd=self.root, env=self.env | env,
                stdin=subprocess.DEVNULL, stdout=log, stderr=log, start_new_session=True)

    def ready(self, name, test):
        def probe():
            require(self.jobs[name].poll() is None, name+' exited during startup')
            return test()
        wait(probe, name)
        print(name+' ready', file=sys.stderr, flush=True)

    def _terminate(self, name):
        proc = self.jobs[name]
        if proc.poll() is None:
            os.killpg(proc.pid, signal.SIGTERM)
            try:
                proc.wait(15)
            except subprocess.TimeoutExpired:
                os.killpg(proc.pid, signal.SIGKILL)
                proc.wait(5)
        del self.jobs[name]
        return proc.returncode

    def stop(self, name):
        if name != 'engine':
            return self._terminate(name)
        # All requests must have joined. An idle TLS peer can keep Uvicorn
        # waiting for connection shutdown until the lab's kill deadline.
        proc = self.jobs[name]
        require(proc.poll() is None, 'API exited before planned shutdown')
        self.client.close()
        status = self._terminate(name)
        self.client = self._client()
        return verify_shutdown(status, proc.pid, self.root/'engine.log')

    def interrupt_engine(self):
        """Crash only a running disposable API, keeping idle connections open until exit."""
        proc = self.jobs['engine']
        require(proc.poll() is None, 'API exited before interruption')
        proc.kill()
        require(proc.wait(15) == -signal.SIGKILL, 'API not interrupted')
        del self.jobs['engine']
        self.client.close()
        self.client = self._client()

    def close(self):
        self.client.close()
        for name in reversed(list(self.jobs)):
            self._terminate(name)

    def start_search(self):
        root = self.root
        self.search = 'http://' + address()
        self.start('opensearch', [self.home/'opensearch-3.3.0/bin/opensearch',
            '-Ediscovery.type=single-node','-Enetwork.host='+HOST, '-Etransport.port='+str(port()),
            '-Ehttp.port='+self.search.split(':')[-1],'-Epath.data='+str(root/'index'),
            '-Epath.logs='+str(root/'oslog'),'-Enode.store.allow_mmap=false'],
            OPENSEARCH_JAVA_OPTS='-Xms384m -Xmx384m -XX:ActiveProcessorCount=3')

    def infrastructure(self):
        root = self.root
        self.opa = 'https://' + address()
        self.start('opa', ['opa','run','--server','--addr',self.opa[8:],
            '--tls-cert-file', self.ca, '--tls-private-key-file', self.key, BASE/'ops/allow.rego'])
        self.cfg.update(policy='external', opa_url=self.opa+'/v1/data/cyberengine/allow')
        self.bao = 'https://' + address()
        (root/'vault').mkdir()
        config = root/'bao.json'
        config.write_text(canonical(dict(cluster_addr='https://'+address(), api_addr=self.bao,
            storage={'raft':{'path':str(root/'vault'),'node_id':'lab'}},
            listener={'tcp':dict(address=self.bao[8:],tls_cert_file=str(self.ca),tls_key_file=str(self.key))})))
        self.start('bao', ['bao','server','-config',config])
        self.redis_port = port()
        self.redis_key = secrets.token_hex(32)
        rc = root/'redis.conf'
        rc.write_text(f'bind {HOST}\nport {self.redis_port}\nrequirepass {self.redis_key}\nsave ""\n')
        self.start('redis', ['redis-server',rc])
        self.temporal = address()
        self.start('temporal', ['temporal','server','start-dev','--ip',HOST,'--headless',
            '--port',self.temporal.split(':')[1],'--db-filename',root/'temporal.db'])
        self.start_search()
        self.broker = address()
        control = address()
        settings = root/'broker.properties'
        settings.write_text(f"""process.roles=broker,controller
node.id=1
controller.quorum.bootstrap.servers={control}
listeners=PLAINTEXT://{self.broker},CONTROLLER://{control}
advertised.listeners=PLAINTEXT://{self.broker},CONTROLLER://{control}
controller.listener.names=CONTROLLER
controller.quorum.election.timeout.ms=3000
log.dirs={root}/kafka
offsets.topic.replication.factor=1
offsets.topic.num.partitions=1
transaction.state.log.replication.factor=1
transaction.state.log.min.isr=1
auto.create.topics.enable=false
group.initial.rebalance.delay.ms=0
""")
        from scripts.kafka_runtime import BrokerFiles
        self.broker_files = BrokerFiles(self.home)
        kafka = self.broker_files.bin
        jvm = dict(KAFKA_HEAP_OPTS='-Xms256m -Xmx384m -XX:ActiveProcessorCount=3',LOG_DIR=str(root/'klogs'))
        self.run([kafka/'kafka-storage.sh','format','--standalone','-t',
                  self.run([kafka/'kafka-storage.sh','random-uuid'],jvm).decode().strip(),'-c',settings],jvm)
        self.broker_files.check('standalone')
        self.start('kafka',[kafka/'kafka-server-start.sh',settings],**jvm)
        self.pg = dict(host=HOST,port=port(),user='engine_owner',dbname='postgres',
                       password=secrets.token_hex(32),connect_timeout=5)
        (root/'pgpw').write_text(self.pg['password'])
        self.run(['initdb','-D','pg','-U','engine_owner','--no-locale','-E','UTF8',
                  '--pwfile=pgpw','--auth-local=reject','--auth-host=scram-sha-256'])
        self.start('postgres',['postgres','-D','pg','-p',str(self.pg['port']),'-c','unix_socket_directories=','-h',HOST,
            '-c','shared_preload_libraries=pgaudit','-c','pgaudit.log=write,read',
            '-c','pgaudit.log_statement=off','-c','jit=off'])
        address_pg = HOST+':'+str(self.pg['port'])
        self.ready('postgres',lambda: self.connected(address_pg))
        self.ready('redis',lambda: self.connected(HOST+':'+str(self.redis_port)))
        self.ready('opa',lambda: self.client.get(self.opa+'/health').is_success)
        self.ready('bao',lambda: self.client.get(self.bao+'/v1/sys/init').is_success)

    def secrets(self):
        def request(method, path, payload=None, token=None, status=200):
            headers = {'X-Vault-Token':token} if token else {}
            r = self.client.request(method,self.bao+'/v1/'+path,json=payload,headers=headers)
            require(r.status_code == status, f'OpenBao {path} {r.status_code}')
            return r.json() if status == 200 else None
        init = request('PUT','sys/init',dict(secret_shares=1,secret_threshold=1))
        root = init['root_token']
        require(not request('PUT','sys/unseal',dict(key=init['keys'][0]))['sealed'],'unseal')
        request('POST','sys/mounts/engine',dict(type='kv',options={'version':'2'}),root,204)
        path = 'engine/data/harbor'
        request('PUT','sys/policies/acl/collector',dict(policy='path "'+path+'" { capabilities = ["read"] }'),root,204)
        reader = request('POST','auth/token/create',dict(policies=['collector'],ttl='10m'),root)['auth']['client_token']
        request('GET','engine/data/summit',token=reader,status=403)
        for version in (0,1):
            secret = secrets.token_urlsafe(36)
            payload = dict(data=dict(value=secret),options=dict(cas=version))
            request('POST',path,payload,root)
            request('POST',path,payload,root,400)
            require(request('GET',path,token=reader)['data']['data']['value']==secret,'KV rotation')
        request('POST','auth/token/revoke-self',{},reader,204)
        request('GET',path,token=reader,status=403)
        return secret

    def keycloak(self, secret, *, rollover=False, identity_only=False):
        if not rollover:
            self.kc = 'https://'+address()
            self.issuer = self.kc+'/realms/engine'
            self.subject = str(uuid.uuid4())
        install = self.root/('kc-new' if rollover else 'kc')
        from scripts.issuer_identity import launch, prepare_copy
        prepare_copy(self, install)
        folder = install/'data/import'
        folder.mkdir(parents=True,exist_ok=True)
        def mapper(kind,config):
            return dict(name=kind,protocol='openid-connect',protocolMapper='oidc-'+kind+'-mapper',
                config={'access.token.claim':'true',**config})
        client = dict(clientId='gateway',enabled=True,publicClient=False,secret=secret,
            serviceAccountsEnabled=True,standardFlowEnabled=False,directAccessGrantsEnabled=False,
            fullScopeAllowed=False,defaultClientScopes=['basic'],optionalClientScopes=[],
            protocolMappers=[mapper('audience',{'included.custom.audience':'cyber-engine'}),
                mapper('hardcoded-claim',{'claim.name':'tenant','claim.value':'harbor','jsonType.label':'String'})])
        user = dict(id=self.subject,username='service-account-gateway',serviceAccountClientId='gateway',enabled=True)
        (folder/'engine-realm.json').write_text(canonical(dict(realm='engine',enabled=True,
            accessTokenLifespan=300,clients=[client],users=[user])))
        signing = launch(self, install, self.kc, 'engine')
        if not identity_only:
            self.ready('opensearch',lambda:self.client.get(self.search).is_success)
            self.ready('kafka',lambda: self.connected(self.broker))
            self.ready('temporal',lambda: self.connected(self.temporal))
        base = self.issuer+'/protocol/openid-connect'
        self.cfg['collector_issuer'] = dict(issuer=self.issuer, key=signing, client='gateway',
            subject=self.subject, tenant='harbor', identity='harbor-gateway')
        def token(value):
            return self.client.post(base+'/token',data=dict(grant_type='client_credentials',
                client_id='gateway',client_secret=value))
        require(token(secrets.token_hex(24)).status_code==401,'invalid client')
        return token(secret).raise_for_status().json()['access_token']

    @staticmethod
    def connected(endpoint):
        host, p = endpoint.split(':')
        with socket.create_connection((host,int(p)),timeout=1):
            return True

    def checkpoints(self, previous, *, before_sign=None):
        """Simulate review and signing by one lab operator, with pinned predecessors."""
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey
        from cyberengine.checkpoints import advance,approve,review,seal
        from cyberengine.relay import read_file
        from cyberengine.stage import write_private
        from cyberengine.store import digest,load
        from legacy.defense import unique_keys
        from cyberengine.private_files import versions

        def proof_set(proofs):
            ordered = tuple(sorted(proofs, key=lambda item:item[0]))
            return ordered, versions(*(file for _,pub,path,_ in ordered for file in (pub,path)))

        policy = versions(self.path)
        cfg = load(self.path)
        audit_keys = [cfg['_root']/t/'audit.key' for t in cfg['tenants']]
        keys = versions(*audit_keys)

        def unchanged():
            require(policy == versions(self.path) and keys == versions(*audit_keys),
                    'changed checkpoint inputs')
            if previous is not None:
                require(self.last_proofs == proof_set(previous), 'replaced predecessor files')

        if previous is None:
            require(before_sign is None and not hasattr(self,'witnesses'),'missing prior checkpoint set')
            self.review_policy = {}
            self.reviewers = {t:Ed25519PrivateKey.generate() for t in cfg['tenants']}
            self.witnesses = {t:Ed25519PrivateKey.generate() for t in cfg['tenants']}
        else:
            require(cfg['checkpoint_reviewers']==self.review_policy,'changed review policy')
            prior = {t:(pub,path,pin) for t,pub,path,pin in previous}
            require(len(previous)==len(prior) and prior.keys()==cfg['tenants'].keys()==self.witnesses.keys(),
                    'changed checkpoint set')
            # Neither tenant may enter approval on the strength of a partial review.
            unchanged()
            reviews = {}
            for t,(pub,path,pin) in prior.items():
                old = json.loads(read_file(path,4096),object_pairs_hook=unique_keys)
                reader = Ed25519PublicKey.from_public_bytes(read_file(pub,32))
                reviews[t] = old, pin, review(cfg,t,old,reader,pin)
            if before_sign is not None:
                before_sign()
        unchanged()
        documents,continuity = {},{}
        for t,key in self.witnesses.items():
            if previous is None:
                doc = seal(cfg,t,key)
                self.review_policy[t] = dict(custodian=key.public_key().public_bytes_raw().hex(),
                    reviewer=self.reviewers[t].public_key().public_bytes_raw().hex(),baseline=digest(doc))
                continuity[t] = 'initial'
            else:
                unchanged()
                old,pin,checked = reviews[t]
                reviewed = checked['review_digest']
                approval = approve(cfg,t,old,self.reviewers[t],pin,reviewed) if checked['additional_rows'] else None
                doc = advance(cfg,t,old,key,pin,reviewed,approval=approval)
                if checked['additional_rows']:
                    body = doc['body']
                    require(body['previous']==pin and body['previous_seq']==old['body']['seq']
                            and body['seq']>body['previous_seq'],'lost checkpoint predecessor')
                    require(body['version']==3 and body['approval']==approval,'missing reviewer signature')
                    continuity[t] = 'reviewer_signed'
                else:
                    require(digest(doc)==pin,'unchanged tenant was re-signed')
                    continuity[t] = 'unchanged'
            documents[t] = doc
        # Keep both results private until every approval and advancement succeeds.
        unchanged()
        folder = self.root / uuid.uuid4().hex
        folder.mkdir(mode=0o700)
        proofs = []
        for t,doc in documents.items():
            public,receipt = folder/(t+'.pub'),folder/(t+'.receipt')
            write_private(public,self.witnesses[t].public_key().public_bytes_raw())
            write_private(receipt,canonical(doc).encode())
            proofs.append((t,public,receipt,digest(doc)))
        current = proof_set(proofs)
        for t,pub,path,_ in proofs:
            require(read_file(pub,32) == self.witnesses[t].public_key().public_bytes_raw()
                    and read_file(path,4096) == canonical(documents[t]).encode(),
                    'checkpoint publication mismatch')
        unchanged()
        require(current == proof_set(proofs), 'replaced checkpoint output')
        self.last_proofs = current
        return proofs,continuity

    def engine_command(self, endpoint, checkpoints):
        cmd = [sys.executable,'-m','cyberengine.stage','serve',self.path.parent,
               '--port',endpoint.split(':')[-1]]
        for proof in checkpoints:
            cmd.extend(['--checkpoint',*proof])
        return cmd

    def reject_restart(self, checkpoints):
        require('engine' not in self.jobs,'API still running')
        result = subprocess.run(self.engine_command(address(),checkpoints),cwd=BASE,
                                env=self.env,capture_output=True,timeout=45)
        require(result.returncode==3 and result.stderr.endswith(b'Restart blocked by audit checkpoint.\n'),
                'expected a checkpoint refusal before serving')
        return result.returncode

    def reject_changed_reviewer(self, checkpoints, *, reject=None):
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        original = self.path.read_bytes()
        changed = json.loads(original)
        replacement = Ed25519PrivateKey.generate().public_key().public_bytes_raw()
        changed['checkpoint_reviewers']['harbor']['reviewer'] = replacement.hex()
        try:
            self.path.write_text(canonical(changed))
            return (self.reject_restart if reject is None else reject)(checkpoints)
        finally:
            self.path.write_bytes(original)

    def engine(self, checkpoints=()):
        cfg = self.cfg | dict(checkpoint_reviewers=self.review_policy) if checkpoints else self.cfg
        self.path.write_text(canonical(cfg))
        self.api = 'https://'+address()
        self.start('engine',self.engine_command(self.api,checkpoints),
                   PYTHONPATH=str(BASE)+os.pathsep+self.env.get('PYTHONPATH',''))
        self.ready('engine',lambda:self.client.get(self.api+'/healthz').is_success)
        if checkpoints:
            count = self.client.get(self.api+'/healthz').json()['checkpoint_tenants']
            require(count==len(self.cfg['tenants']),'incomplete guarded startup')
            return count
