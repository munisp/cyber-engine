"""Offline HTML snapshot of one authenticated assessment-overview response."""
from datetime import datetime,timezone
from html import escape
import json
import sys
from pathlib import Path

from legacy.defense import unique_keys


def when(stamp):
    return datetime.fromtimestamp(stamp,timezone.utc).strftime('%d %b %Y · %H:%M UTC')


def e(value):
    return escape(str(value))


def render(tenant,view):
    if view['state']!='active' or not view['checks']:
        raise ValueError('No active assessment')
    labels = {'fail':'Failed','unknown':'Unknown','deferred':'Deferred','pass':'Passed'}
    def percent(key):
        return '—' if view[key] is None else f"{float(view[key]):.1f}%"
    def bar(counts):
        total=sum(counts.values())
        return '<div class="bar">' + ''.join(
            f'<div class="{k}" style="width:{100*counts[k]/max(total,1):.4f}%"></div>'
            for k in labels) + '</div>'
    counts=view['counts']
    cards=[(percent('coverage_percent'),'Evidence coverage','Current pass or fail'),
           (percent('failed_weight_percent'),'Weighted failure rate','Of assessed controls'),
           (view['awaiting_review'],'Awaiting review','Passing with an open case'),
           (view['overdue'],'Overdue cases','Past the review deadline')]
    stats=''.join(f'<div><b>{e(n)}</b><strong>{title}</strong><small>{note}</small></div>' for n,title,note in cards)
    legend=''.join(f'<span><i class="{key}"></i>{e(counts[key])} {label.lower()}</span>' for key,label in labels.items())
    history=''.join(f'<div class="run"><span>Run {e(row["generation"])}</span>'+bar(row['counts'])+
        f'<span>{e(row["counts"]["fail"])} failed</span></div>' for row in view['trend'])
    entries=[]
    for x in view['checks']:
        k=x['result']
        label=labels[k]
        status='Review' if k=='pass' and x['case'] else label
        priority='P'+str(x['priority']) if x['priority'] else '—'
        observed=when(x['observed_at']) if x['observed_at'] is not None else 'No report'
        due=when(x['due']) if x['due'] else 'No open case'
        finding=''
        if 'findings' in x:
            finding=f'<small>{e(x["findings"])} findings · {e(x["urgent"])} high or critical</small>'
            if x['incomplete']:
                finding+='<small>Incomplete export</small>'
        entries.append(f'''<details class="row {k} {"review" if x["case"] else ""}"><summary>
        <span class="id">{e(priority)}</span><span><strong>{e(x['label'])}</strong>
        <small>{e(x['asset'])} · {e(x['owner'])} team</small></span>
        <span class="pill">{status}</span><span class="reason">{e(x['reason'].replace('_',' '))}</span>
        </summary><section><strong>{e(x['action'])}</strong>{finding}
        <small>Observed {e(observed)} &nbsp; / &nbsp; Due {e(due)}</small>
        <small>Workflow &nbsp; {e(x['state'] or 'monitoring')} &nbsp; / &nbsp; Source &nbsp; {e(x['provider'])}</small>
        </section></details>''')
    return f'''<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none';style-src 'unsafe-inline';base-uri 'none';form-action 'none'">
<title>Cyber Engine · Assessment overview</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:#f2f5f6;color:#152f3e;font:15px/1.45 system-ui,sans-serif}}
.wrap,main{{max-width:1080px;margin:auto;padding:24px}}header{{background:#102b3c;color:#f8ffff}}
nav,.line,.legend,.run{{display:flex;align-items:center;justify-content:space-between;gap:16px;flex-wrap:wrap}}
nav{{font-size:13px;letter-spacing:.11em;font-weight:700;color:#80dfcd}}nav span{{color:#ffdb89;font-size:12px}}
h1{{font-size:clamp(28px,4vw,42px);line-height:1.15;margin:26px 0 8px;letter-spacing:-.04em}}
h2{{font-size:21px;margin:0 0 12px}}small,.reason{{display:block;color:#4d6471;font-size:13px}}
.cards,.panel,.row{{background:white;border:1px solid #d7e2e7;border-radius:12px}}
.cards{{display:grid;grid-template-columns:repeat(4,1fr);margin-bottom:18px}}
.cards>div{{padding:20px}}b,strong{{display:block}}b{{font-size:32px;letter-spacing:-.04em;color:#105f59}}
.panels{{display:grid;grid-template-columns:1.1fr 1fr;gap:16px;margin-bottom:28px}}.panel{{padding:20px}}
.bar{{display:flex;overflow:hidden;height:13px;border-radius:4px;background:#edf1f4;flex:1}}
.fail{{--color:#b73d32}}.pass{{--color:#167568}}.unknown{{--color:#945e05}}.deferred{{--color:#506f91}}
.bar div,i{{background:var(--color)}}.legend{{justify-content:start;margin:14px 0;gap:8px 15px;font-size:13px}}
i{{display:inline-block;width:9px;height:9px;margin-right:6px;border-radius:50%}}.run{{font-size:13px;margin:6px 0}}
.row{{margin:7px 0}}summary{{padding:14px;display:grid;grid-template-columns:50px 1fr 105px 170px;align-items:center;cursor:pointer}}
summary:hover{{background:#f6fafb}}.id{{color:#526875;font-weight:600}}.pill{{color:var(--color);font-weight:700}}.review.pass .pill{{color:#445d97}}
.reason:after{{content:"＋";float:right}}[open] .reason:after{{content:"−"}}section{{padding:4px 16px 18px 64px}}
label{{cursor:pointer;display:inline-block;margin:0 12px 8px 0}}input{{accent-color:#116a65}}
#cases:checked ~ .row:not(.review),#failed:checked ~ .row:not(.fail),#gaps:checked ~ .row:not(.unknown):not(.deferred){{display:none}}
footer{{color:#47616f;font-size:13px;margin:24px 0}}@media(max-width:760px){{main,.wrap{{padding:16px}}
.cards{{grid-template-columns:1fr 1fr}}.cards>div{{padding:12px}}.panels{{grid-template-columns:1fr}}
summary{{grid-template-columns:34px 1fr 68px;gap:4px;font-size:14px}}.reason{{grid-column:2/4}}section{{padding:12px}}}}
</style><header><div class="wrap"><nav>CYBER ENGINE <span>ISOLATED STAGING &nbsp; / &nbsp; RELEASE HELD</span></nav>
<h1>Assessment overview</h1><div class="line"><span>{e(tenant)} · Synthetic tenant · {len(entries)} checks</span>
<span>{e(when(view['as_of']))}</span></div></div></header><main>
<div class="cards">{stats}</div><div class="panels"><div class="panel"><h2>Current evidence</h2>
{bar(counts)}<div class="legend">{legend}</div><small>Unknown and deferred checks stay outside the failure rate. High-impact assets carry double weight.</small></div>
<div class="panel"><h2>Recent evaluations</h2>{history or 'Waiting for the first evaluation.'}
<small>Latest 12 scheduled results, shown in order. Current evidence may have aged since evaluation.</small></div></div>
<h2>Remediation queue</h2><p>Open a row for the next step, evidence time and review deadline.</p>
<input type="radio" name="f" id="all" checked><label for="all">All checks</label>
<input type="radio" name="f" id="cases"><label for="cases">Open cases</label>
<input type="radio" name="f" id="failed"><label for="failed">Failures</label>
<input type="radio" name="f" id="gaps"><label for="gaps">Evidence gaps</label>
{''.join(entries)}<footer>This offline snapshot contains synthetic data. A passing result does not close a case.
Independent evidence review and owner approval are required. Customer acceptance remains pending.</footer></main></html>'''


if __name__=='__main__':
    data=json.load(sys.stdin,object_pairs_hook=unique_keys)
    page=render(data['tenant'],data['data'])
    with Path(sys.argv[1]).open('x') as file:
        file.write(page)
