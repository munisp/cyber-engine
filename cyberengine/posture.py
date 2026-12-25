"""Read bounded, completed report extracts. Never execute a producer or keep finding text."""
from .store import digest

PRODUCERS = ('dependency-track','trivy','grype','checkov','prowler','scoutsuite','defectdojo','greenbone')
LIMIT = 10000


def require(ok):
    if not ok:
        raise ValueError('Invalid report extract')


def count(n):
    require(type(n) is int and 0<=n<=LIMIT)
    return n


def rows(value):
    require(type(value) is list and len(value)<=LIMIT and all(type(v) is dict for v in value))
    return value


def project(name,raw,original_time,scope):
    require(type(raw) is dict and set(raw)=={'producer','complete','generated_at','assessed','payload'})
    require(name in PRODUCERS and raw['producer']==name and type(raw['complete']) is bool)
    stamp = original_time(raw['generated_at'])
    assessed = count(raw['assessed'])
    data = raw['payload']
    incomplete = not raw['complete'] or not assessed
    findings = urgent = 0
    seen = {}

    def add(level,identity=None):
        nonlocal findings,urgent
        require(type(level) is str and level.lower() in
                ('critical','high','medium','moderate','low','negligible','info','informational','unknown','danger','warning'))
        if identity is not None:
            require(all(type(v) is str and 0<len(v.strip())<=1024 for v in identity))
            if identity in seen:
                require(seen[identity]==level.lower())
                return
            seen[identity] = level.lower()
        findings += 1
        require(findings<=LIMIT)
        urgent += int(level.lower() in ('high','critical','danger'))

    if name=='dependency-track':
        numbers = {k:count(data[k]) for k in ('critical','high','medium','low','unassigned')}
        findings = count(sum(numbers.values()))
        urgent = numbers['critical']+numbers['high']
        require(count(data['vulnerabilities'])==findings and count(data['components'])==assessed)
    elif name=='trivy':
        require(data['SchemaVersion']==2 and type(data['SchemaVersion']) is int)
        stamp = min(stamp,original_time(data['CreatedAt']))
        results = rows(data['Results'])
        incomplete |= not results
        for result in results:
            require(result['Class'] in ('os-pkgs','lang-pkgs'))
            target = result.get('Target')
            require(type(target) is str and 0<len(target.strip()) and len(target)<=1024)
            for v in rows(result.get('Vulnerabilities',[])):
                add(v['Severity'],(target,v['PkgName'],v['InstalledVersion'],v['VulnerabilityID']))
    elif name=='grype':
        require(data['descriptor']['name']=='grype')
        for match in rows(data['matches']):
            v = match['vulnerability']
            add(v['severity'],(match['artifact']['id'],v['id']))
        incomplete |= bool(rows(data.get('ignoredMatches',[])))
    elif name=='checkov':
        results = data['results']
        summary = data['summary']
        for k in ('failed','passed','skipped'):
            require(count(summary[k])==len(rows(results[k+'_checks'])))
        require(sum(summary[k] for k in ('failed','passed','skipped'))==assessed)
        incomplete |= bool(count(summary['parsing_errors']) or summary['skipped'])
        for v in results['failed_checks']:
            add(v.get('severity') or 'unknown',(v['check_id'],v['resource']))
    elif name=='prowler':
        records = rows(data)
        require(len(records)==assessed)
        for v in records:
            require(type(v['time']) is int)
            stamp = min(stamp,original_time(v['time']))
            if v['status_code']=='FAIL':
                add(v['severity'])
            elif v['status_code']!='PASS':
                incomplete = True
    elif name=='scoutsuite':
        checks = data['findings']
        require(type(checks) is dict and 0<len(checks)<=LIMIT)
        total = 0
        for key,v in checks.items():
            require(type(key) is str and bool(key.strip()) and len(key)<=1024)
            require(type(v) is dict and v.get('level') in ('danger','warning','info'))
            checked,flagged = count(v['checked_items']),count(v['flagged_items'])
            require(flagged<=checked)
            total += checked
            incomplete |= checked==0
            findings += flagged
            if v['level']=='danger':
                urgent += flagged
        require(total==assessed)
    elif name=='defectdojo':
        entries = rows(data['results'])
        total = count(data['count'])
        require(total>=len(entries))
        incomplete |= (data['next'] is not None or data['previous'] is not None or total!=len(entries))
        identifiers = set()
        for v in entries:
            require(type(v['active']) is bool and type(v['false_p']) is bool and
                    type(v['id']) is int and v['id']>0)
            require(v['id'] not in identifiers)
            identifiers.add(v['id'])
            if v['active'] and not v['false_p']:
                add(v['severity'],(str(v['id']),))
    elif name=='greenbone':
        # Selected columns of a finished results CSV, supplied as JSON records.
        for v in rows(data):
            level = v['Severity']
            if level!='Log':
                add(level)
    summary = dict(findings=findings,urgent=urgent,incomplete=incomplete,assessed=assessed,
                   fingerprint=digest([scope,raw]))
    return dict(result=verdict(summary),observed_at=stamp,summary=summary)


def verdict(summary):
    if summary['findings']:
        return 'fail'
    return 'unknown' if summary['incomplete'] or not summary['assessed'] else 'pass'
