"""Render only the cards returned by the authorized API into a private offline snapshot."""
import datetime
from html import escape
import json
import os
from pathlib import Path
import sys

STYLE="""
*{box-sizing:border-box}body{margin:0;background:#f1f5f7;color:#152f44;font:16px/1.52 system-ui,sans-serif}
main,header div{max-width:1120px;margin:auto;padding:24px}header{background:#102c41;color:white;border-bottom:5px solid #11b6ac}
header div{padding-block:34px}header small{color:#9fe4de;font-weight:700;letter-spacing:.12em}
header p{color:#d1e2e9;margin:0}h1,h2,h3,p{margin:0 0 10px}h1{font-size:clamp(1.9rem,4vw,2.65rem);letter-spacing:-.03em}
h2{margin-top:26px;font-size:1.4rem}h3{font-size:1rem}p{max-width:86ch}
.grid{display:grid;gap:12px;grid-template-columns:repeat(auto-fit,minmax(min(100%,215px),1fr))}
article,details{background:white;border:1px solid #ccdae1;border-radius:10px;padding:16px}
.grid strong{display:block;font-size:1.75rem;line-height:1.2;color:#00685e}
.grid p{margin:0}.hold{color:#764812;background:#fff3dc;border:1px solid #ecd2a9;padding:14px 18px;margin:18px 0;border-radius:9px}
summary{cursor:pointer;display:flex;align-items:center;gap:14px;font-weight:700}
summary:after{content:'+';font-size:1.3rem;color:#00716c}details[open]>summary:after{content:'−'}
summary i{font-style:normal;font-variant-numeric:tabular-nums;color:#09766e}
summary span{margin-left:auto;font-size:.84rem;color:#3d5b70;font-weight:500;text-align:right}
details{margin-block:9px}section{padding-top:14px}section p{font-size:.96rem}
ol{padding-left:22px}li{margin-block:10px}li strong{color:#0e594f}li p{margin:2px 0 8px}
small,footer{color:#50697b}footer{margin:24px 0}b{color:#00685e}
:focus-visible{outline:3px solid #00716c;outline-offset:5px}body{overflow-wrap:anywhere}
@media(max-width:580px){main,header div{padding:16px}summary{flex-wrap:wrap;gap:6px 10px}summary span{margin-left:0;width:88%;text-align:left}summary:after{margin-left:auto}.metrics{grid-template-columns:1fr 1fr}.metrics article{padding:12px}}
@media print{details,article{break-inside:avoid}header{background:white;color:#152f44}header p,header small{color:#152f44}}
"""


def render(board):
    if board['release']!='held' or board['customer_acceptance']!='pending' or board['production_ready'] is not False:
        raise ValueError('Expected held staging output')
    cards=board['capabilities']
    ids=[c['id'] for c in cards]
    if not ids or any(type(i) is not int or not 1<=i<=16 for i in ids) or len(ids)!=len(set(ids)):
        raise ValueError('Invalid scope')
    sections=[]
    tasks=set()
    verified=0
    gates=set()
    for card in cards:
        lines=[]
        confirmed=0
        for row in card['tasks']:
            if row['task'] in tasks:
                raise ValueError('Repeated task')
            tasks.add(row['task'])
            confirmed+=int(row['state']=='verified_local')
            status='Local retest recorded' if row['state']=='verified_local' else row['state'].replace('_',' ').capitalize()
            lines.append(f"""<li><strong>{escape(row['task'])} · {escape(row['description'])}</strong>
            <p>{escape(row['responsible'])} · {escape(status)}</p>
            <p>{escape(row['remaining'])}</p></li>""")
        if not lines or confirmed!=card['verified_local'] or card['acceptance']!='pending':
            raise ValueError('Inconsistent task evidence')
        gates.update(card['gates'])
        verified+=confirmed
        sections.append(f"""<details><summary><i>{card['id']:02d}</i>{escape(card['name'])}
        <span>{confirmed} of {len(lines)} local retests</span></summary><section>
        <p><b>Staging evidence</b> · {escape(card['demonstrated'])}</p>
        <p><b>Still required</b> · {escape(card['remaining'])}</p>
        <h3>Responsible roles and acceptance work</h3><ol>{''.join(lines)}</ol>
        <small>Related release requirements · {escape(' · '.join(card['gates'].values()))}</small>
        </section></details>""")
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%d %b %Y · %H:%M UTC')
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Cyber Engine | Stakeholder onboarding and capability review</title><style>{STYLE}</style></head>
<body><header><div><small>CYBER ENGINE &nbsp; / &nbsp; ISOLATED STAGING</small>
<h1>Stakeholder onboarding and capability review</h1><p>Synthetic exercise · {stamp}</p></div></header>
<main><div class="grid metrics"><article><strong>{len(cards)}</strong>Capabilities shown</article>
<article><strong>{verified} / {len(tasks)}</strong>Local retests recorded</article>
<article><strong>{len(gates)}</strong>Related release gates</article>
<article><strong>0</strong>Production approvals</article></div>
<div class="hold"><strong>Release held.</strong> The exercise uses simulated identities and synthetic evidence.
A local retest checks a specific software behavior. Customer and independent reviews remain pending.</div>
<h2>How stakeholders get access</h2><div class="grid">
<article><h3>1 · Nominate</h3><p>A tenant administrator selects a pre-registered test identity, the capabilities it needs and an expiration time.</p></article>
<article><h3>2 · Approve</h3><p>A separate tenant owner reviews the scope and deadline. The administrator cannot approve the request.</p></article>
<article><h3>3 · Accept</h3><p>The invited member starts a fresh session and accepts or declines the assignment. The service sends no email.</p></article>
<article><h3>4 · Review and revoke</h3><p>Members read assigned summaries only. An administrator or owner can withdraw access. Expiry also blocks new reads.</p></article>
</div>
<h2>Capability register</h2><p>Open any row to see the local evidence, remaining work and responsible roles. The counts cover only the displayed scope.</p>
{''.join(sections)}
<footer>This private snapshot cannot grant access. It remains readable after revocation. Use the authorized API for current status.
Production onboarding requires approved scope, managed identity, real MFA and independent controls.</footer></main></body></html>"""


def save(board,path):
    data=render(board)
    with Path(path).open('x',encoding='utf8') as stream:
        os.fchmod(stream.fileno(),0o600)
        stream.write(data)


if __name__=='__main__':
    os.umask(0o077)
    if len(sys.argv)!=2:
        raise SystemExit('Specify a new private output file')
    save(json.loads(sys.stdin.buffer.read(1048577))['data'],sys.argv[1])
