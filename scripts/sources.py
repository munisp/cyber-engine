"""Generate evidence only from disposable files, approved local tools and the staging DB."""
import json
import secrets
import shutil
import psycopg
import yaml

from cyberengine.bridge import TENANTS
from cyberengine.reports import project, POLICIES
from cyberengine.stage import issue
from cyberengine.store import now
from scripts.lab import BASE, address, require, wait


def recovery(lab):
    password = lab.root/'restic.password'
    password.write_text(secrets.token_hex(32))
    source = lab.root/'export'
    source.mkdir()
    pg = dict(PGHOST=lab.pg['host'],PGUSER=lab.pg['user'],PGPORT=str(lab.pg['port']),
              PGPASSWORD=lab.pg['password'])
    backup = source/'cases.dump'
    lab.run(['pg_dump','--format=custom','--table=receipts','-f',backup,'postgres'],pg)
    args = ['restic','--no-cache','-r',lab.root/'repository','--password-file',password]
    lab.run(args+['init'])
    lab.run(args+['backup','cases.dump'],cwd=source)
    lab.run(args+['check','--read-data'])
    snapshots = json.loads(lab.run(args+['snapshots','--json']))
    require(len(snapshots)==1,'snapshot manifest')
    target = lab.root/'quarantine'
    lab.run(args+['restore',snapshots[0]['id'],'--target',target])
    copy = target/'cases.dump'
    require(copy.read_bytes()==backup.read_bytes(),'recovery digest')
    with psycopg.connect(**lab.pg,autocommit=True) as db:
        db.execute('CREATE DATABASE recovered')
        rows = db.execute('SELECT * FROM receipts ORDER BY tenant').fetchall()
    lab.run(['pg_restore','--exit-on-error','-d','recovered',copy],pg)
    with psycopg.connect(**dict(lab.pg,dbname='recovered')) as db:
        require([row[0] for row in rows]==list(TENANTS) and db.execute('SELECT * FROM receipts ORDER BY tenant').fetchall()==rows,'restored contents')
        for role in TENANTS:
            db.execute(psycopg.sql.SQL('SET ROLE {}').format(psycopg.sql.Identifier(role)))
            visible = db.execute('SELECT * FROM receipts').fetchall()
            require(visible==[row for row in rows if row[0]==role],'restored isolation')
            db.execute('RESET ROLE')
    return snapshots


def tools(lab):
    doc = lab.root/'sample'
    doc.mkdir()
    marker = doc/'marker.txt'
    marker.write_text('DEMO_SENTINEL_ONLY')
    marker.chmod(0o600)
    # Only check this generated marker. No host-wide enumeration.
    path = str(marker).replace("'","''")
    query = f"SELECT CASE WHEN mode='0600' THEN '1' ELSE '0' END AS compliant FROM file WHERE path='{path}';"

    def baseline():
        rows = json.loads(lab.run(['osqueryi','--json','--disable_extensions','--disable_events',query]))
        return dict(name='approved_endpoint_baseline',action='snapshot',unixTime=now(),snapshot=rows)

    first = baseline()
    require(first['snapshot']==[{'compliant':'1'}],'file baseline')
    marker.chmod(0o640)
    require(baseline()['snapshot']==[{'compliant':'0'}],'mode drift')
    marker.chmod(0o600)
    rule = lab.root/'rule.toml'
    rule.write_text('[[rules]]\nid="lab"\ndescription="synthetic marker"\nregex="DEMO_SENTINEL_ONLY"\n')
    report = lab.root/'result.sarif'
    lab.run(['gitleaks','dir',doc,'--config',rule,'--redact','--report-format','sarif',
             '--report-path',report,'--exit-code','0'])
    sarif = json.loads(report.read_text())
    run, = sarif['runs']
    require(len(run['results'])==1 and run['results'][0]['ruleId']=='lab','synthetic marker detection')
    # The local process returned success. Never infer this for uploaded SARIF.
    run.setdefault('invocations',[{'executionSuccessful':True}])
    shutil.copyfile(BASE/'requirements.txt',doc/'requirements.txt')
    bom = json.loads(lab.run(['syft','dir:'+str(doc),'-o','cyclonedx-json'],
                             dict(SYFT_CHECK_FOR_APP_UPDATE='false')))
    require(any(c.get('name')=='httpx' for c in bom['components']),'package inventory')
    report = json.loads(lab.run(['kyverno','apply',BASE/'ops/ownership.yaml','--resource',
                  BASE/'ops/owned-pod.yaml','--policy-report','--output-format','json']))
    require(report['summary']['pass']==1,'Kyverno ownership policy')
    return {'endpoint-baseline':first, 'build-policy':sarif,
            'sbom-inventory':bom,'workload-policy':report}


def assess(lab,api,denial):
    evidence = tools(lab)
    evidence.update({'backup-current':recovery(lab),'access-policy':denial})
    expected = {k:('fail' if k in ('access-policy','build-policy') else 'pass') for k in evidence}
    pairs = [dict(control=k,asset=POLICIES[k]['assets'][0]) for k in evidence]
    plan = api('owner','assessment-plan',dict(bindings=pairs,interval_seconds=60,expires=now()+900))
    for pair in pairs:
        name = pair['control']
        report = project(name,pair['asset'],evidence[name],now(),plan['enrollment'])
        require(report['result']==expected[name],name+' result')
        api(POLICIES[name]['source'],'assessment-report',report)

    def complete():
        status = api('analyst','assessment-status')
        return {r['control']:r['result'] for r in status['results']} == expected
    wait(complete,'scheduler',15)
    require(len([c for c in api('analyst','cases') if c['title'].startswith('Assessment / ')])==2,
            'review cases')
    return expected


def scrape(lab):
    token = lab.root/'metrics.token'
    token.write_text(issue(lab.path,'harbor','reviewer'))
    config = lab.root/'prometheus.yml'
    target = dict(job_name='engine',scrape_interval='2s',scrape_timeout='1s',scheme='https',
        metrics_path='/v1/harbor/assessment-metrics',authorization={'credentials_file':str(token)},
        tls_config={'ca_file':str(lab.ca)},static_configs=[{'targets':[lab.api[8:]]}])
    config.write_text(yaml.safe_dump({'scrape_configs':[target]}))
    endpoint = address()
    lab.start('prometheus',['prometheus','--config.file='+str(config),'--web.listen-address='+endpoint,
              '--storage.tsdb.path='+str(lab.root/'metrics')])
    def sample(expr,n):
        response = lab.client.get('http://'+endpoint+'/api/v1/query',params={'query':expr})
        if response.status_code!=200:
            return False
        rows = response.json()['data']['result']
        return len(rows)==1 and float(rows[0]['value'][1])==n
    lab.ready('prometheus',lambda:sample('cyberengine_assessment_current',1))
    require(sample('cyberengine_assessment_checks{result="fail"}',2),'failure gauge')
    return dict(current=1,failed_controls=2)
