"""Render an offline acceptance snapshot from actual local test results."""
from pathlib import Path
import csv, re, json, html, sys
p = Path

def data(name):
    return [line.split('|') for line in p('ops/' + name + '.txt').read_text().splitlines()]
escape = html.escape

def main(target):
    r = json.loads(p('evidence/loopback.json').read_text())
    tests = p('evidence/regression.txt').read_text()
    count = int(re.search('Ran (\\d+) tests', tests)[1])
    if not tests.strip().endswith('OK') or r['readiness']['production_ready']:
        raise ValueError('verify the evidence first')
    tasks = list(csv.DictReader(p('pilot-backlog.csv').open()))
    details = data('tasks')
    caps = data('capabilities')
    assert len(tasks) == len(details) == 32 and len(caps) == 16
    output = []
    for i,(row,(title,done,remaining)) in enumerate(zip(tasks,details),1):
        name = re.search('^test_' + str(i).zfill(2) + '_\\w+ .* \\.\\.\\. ok$', tests, re.M)[0].split()[0]
        output.append([row['ID'], row['Work item'], row['Proposed owner'], name, done, remaining])
    with open('evidence/acceptance.csv','w') as f:
        writer = csv.writer(f, lineterminator='\n')
        writer.writerow(['ID', 'Work item', 'Responsible role', 'Passing scoped test', 'Local evidence', 'Remaining acceptance'])
        writer.writerows(output)
    html_out="""<!doctype html><html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Cyber Engine · Staging report</title><style>
*{box-sizing:border-box}body{margin:0;background:#f4f7f9;color:#123143;font:16px/1.5 system-ui,sans-serif}main,.wrap{max-width:1120px;margin:auto;padding:24px}header{background:#102e40;color:white}header a{color:#8de1d5}header span{color:#94ead7;font-weight:700;letter-spacing:1.4px;font-size:13px}h1{font-size:clamp(27px,4vw,44px);line-height:1.1;letter-spacing:-1px;margin:16px 0}h2{margin:32px 0 8px}h3{margin:8px 0}p{max-width:84ch}article,details{border:1px solid #d4dfe4;background:white;border-radius:10px;padding:15px 18px;margin:8px 0}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(195px,1fr));gap:10px}strong{display:block;font-size:27px;color:#006359}summary{cursor:pointer;font-weight:650}b{color:#066e64}.hold{color:#854510;background:#fff1d7;border:1px solid #f6d198;padding:14px 18px;border-radius:10px}small{color:#405e6d;overflow-wrap:anywhere}table{background:white;text-align:left;border-collapse:collapse;width:100%;font-size:14px}td,th{vertical-align:top;border-bottom:1px solid #d8e0e4;padding:11px}th{background:#193f52;color:white}td:first-child{font-weight:650}a{color:#006359}nav{display:flex;gap:16px;flex-wrap:wrap}li{margin:6px 0}details p{margin:6px 0} @media(max-width:640px){table,tbody,td,tr{display:block}th,thead{display:none}td{border:none}tr{border-bottom:2px solid #d8e0e4}td:last-child:before{content:'Pending · ';color:#8e4c16}} @media print{details{break-inside:avoid}tr{break-inside:avoid}header{color:#14344b}}</style>
<header><div class="wrap"><span>NEWWAVE &nbsp; / &nbsp; CYBER ENGINE &nbsp; / &nbsp; 25 DEC 2026</span><h1>Isolated staging results</h1>
<nav><a href="#limits">Release conditions</a><a href="#caps">16 capabilities</a><a href="#tasks">32 acceptance items</a><a href="https://github.com/munisp/cyber-engine">Source repository</a></nav></div></header><main>
<div class="hold"><b>Production release on hold.</b> Customer approval and vendor acceptance remain pending. These results apply only to synthetic data and isolated local services.</div><section class="grid">"""
    for value,title in [(count,'Python tests passed'),(len(r['synthetic_profiles']),'fixture formats exercised'),(r['sampled_reads']['completed'],'successful HTTPS reads'),(r['business_recovery']['lost_committed_rows'],'lost synthetic settlement rows')]:
        html_out += f'<article><strong>{value}</strong>{title}</article>'
    html_out+=f"""</section><h2>What ran</h2><p>Two test tenants used separate databases and keys. Local package inventory and a real file change fed the API. The exercise linked four behavior patterns, obtained approval, applied and rolled back a local decision, checked a replay and closed one case. The separate policy endpoint used a test double.</p>
<p>Eight concurrent clients completed 80 reads with a measured 95th percentile of {r['sampled_reads']['p95_ms']} ms. This short run cannot establish capacity. An encrypted restore preserved one operation for reconciliation. A second drill reconciled three payments in two currencies and denied a restricted appointment read. No vendor service was contacted in the drill.</p>
<h2 id="limits">Release conditions</h2><ul>"""
    for reason in r['readiness']['pending'].values():
        html_out += '<li>' + escape(reason) + '</li>'
    html_out += '</ul><h2 id="caps">Capability coverage</h2><table><thead><tr><th>Function</th><th>Local implementation</th><th>Remaining work</th></tr></thead><tbody>'
    for cap in caps:
        html_out += '<tr>' + ''.join(('<td>' + escape(s) + '</td>' for s in cap)) + '</tr>'
    html_out += '</tbody></table><h2 id="tasks">Acceptance register</h2><p>Open a row to inspect its test, owner and outstanding requirement. Passing a scoped test does not confer production acceptance.</p>'
    for key,title,owner,test,done,pending in output:
        html_out += f'<details><summary><b>{key}</b> &nbsp; {escape(title)}</summary><p>{escape(done)}</p><p><b>Pending</b> &nbsp;{escape(pending)}</p><small>{escape(owner)} &nbsp; / &nbsp; {escape(test)}</small></details>'
    p(target).write_text(html_out + '</main></html>')
if __name__ == '__main__':
    main(sys.argv[1])
