<!doctype html><html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>NewWave • Defensive operations lab</title>
<style>
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,sans-serif;color:#132e41;background:#f1f5f7}main,header>div{max-width:1180px;margin:auto;padding:20px 28px}header{background:#0d2b3e;color:white}header>div,.row{display:flex;justify-content:space-between;align-items:center;gap:10px;flex-wrap:wrap}header b{font-size:20px;letter-spacing:-.5px}header span,small,.label{font:600 12px/1.6 ui-monospace,monospace;letter-spacing:.05em;color:#486276}header span{color:#83e4cb}h1{font-size:32px;letter-spacing:-1px;margin:6px 0}h2,h3,p{margin:6px 0 12px}h2{font-size:21px;letter-spacing:-.5px}h3{font-size:15px;margin-top:18px}p{color:#466074}button,select{font:inherit;cursor:pointer;background:white;color:inherit;border:1px solid #cad7de;border-radius:7px;padding:8px 13px}button:hover{background:#ecf8f7}button:disabled{opacity:.5;cursor:default}button.action{color:white;background:#07695c;border:0;font-weight:650}.stats{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:20px 0}.stats div,.box,details{background:white;border:1px solid #d5dfe6;border-radius:11px;padding:18px 22px}.stats b{display:block;font-size:30px;font-variant-numeric:tabular-nums}.grid{display:grid;grid-template-columns:minmax(300px, .9fr) minmax(360px,1.5fr);gap:16px;align-items:start}#list{display:grid;gap:8px;margin-top:12px}.pick{text-align:left;display:grid;gap:4px;padding:14px;width:100%;overflow-wrap:anywhere}.pick[aria-pressed=true]{box-shadow:inset 4px 0 #007665;border-color:#007665;background:#f1faf8}.tag{font-weight:bold;color:#964700;background:#fff1da;padding:3px 7px;border-radius:5px;font-size:12px}.P1{background:#fbe5e3;color:#9f292c}.good{background:#dff5ec;color:#09644a}.event{border-left:3px solid #5aa999;margin:9px 0;padding:4px 14px;overflow-wrap:anywhere}.event b{display:block}.event p{font-size:14px;margin:2px 0 4px}label{display:flex;gap:10px;padding:7px 0;align-items:start}input{accent-color:#007665;width:17px;height:17px;flex:none}details{margin:14px 0}summary{font-weight:bold;cursor:pointer}#log{display:grid;grid-template-columns:repeat(2,1fr);gap:8px}.notice{padding:11px 15px;background:#e2edf4;border-radius:8px;color:#294c61;font-size:14px}.bottom{color:#476072;font-size:13px}select{max-width:100%}#review{margin-top:15px}#meta{overflow-wrap:anywhere}
@media(max-width:800px){.grid,#log{grid-template-columns:1fr}.stats{grid-template-columns:1fr 1fr}main,header>div{padding:14px}.box,.stats div{padding:14px}h1{font-size:25px}}@media print{button.action,select{display:none}.grid{display:block}.box{break-inside:avoid}}
</style>
<header><div><b>NewWave &nbsp; / &nbsp; Cyber Defense</b><span>OFFLINE LAB &nbsp; • &nbsp; SIMULATION</span></div></header>
<main><div class="row"><div><h1>Incident review</h1><div id="meta"></div></div><button id="export">Export exercise record ↓</button></div>
<section id="stats" class="stats" aria-live="polite"></section>
<p class="notice" id="absence"></p>
<div class="grid"><section class="box"><div class="row"><h2>Cases</h2><select id="filter" aria-label="Filter cases"><option>All</option><option>P1</option><option>P2</option><option>Open</option><option>Rehearsed</option></select></div><div id="list"></div></section>
<section class="box" id="detail" aria-live="polite"></section></div>
<details><summary id="feed"></summary><div id="log"></div></details>
<p class="bottom">Synthetic exercise only. Checks record rehearsal steps in this tab until reload. Export before leaving. No account, system or policy is changed. Technique tags are hypotheses. A patch receipt alone cannot close a case.</p></main>
<script type="application/json" id="data">%%REPORT%%</script>
<script>
const $=s=>document.getElementById(s), data=JSON.parse($('data').textContent);
const cases=data.cases.map(c=>({...c,checks:c.steps.map(()=>false),done:false}));
let selected=cases[0];
function add(root,tag,t,cls=''){const el=document.createElement(tag);el.className=cls;el.textContent=t;root.append(el);return el}
$('meta').textContent=data.tenant+'   /   Snapshot '+data.cutoff.replace('T',' ').replace('Z',' UTC');
$('absence').textContent=data.absent.length?'No events from '+data.absent.join(', ')+'. Check collector health separately. Silence cannot establish coverage.':'All source types represented. Event presence alone cannot establish collector health.';
function eventCard(parent,e){
 const [,name,att,d3,next]=data.catalog[e.kind],card=add(parent,'div','','event');
 add(card,'small',e.at.slice(0,10)+' · '+e.at.slice(11,19)+' UTC  /  '+e.id+'  /  '+e.source);
 add(card,'b',name);add(card,'p',e.asset+(e.principal?'  ·  '+e.principal:'')+'  /  '+att+'  /  '+d3);add(card,'p',next)
}
$('feed').textContent='Full event timeline ('+data.events.length+')';
data.events.forEach(e=>eventCard($('log'),e));
function draw(){
 const f=$('filter').value,show=cases.filter(c=>f==='All'||f===c.priority||f===(c.done?'Rehearsed':'Open'));
 if(!show.includes(selected))selected=show[0];
 const list=$('list'),detail=$('detail'),stats=$('stats');[list,detail,stats].forEach(x=>x.replaceChildren());
 for(const [t,n] of [['EVENTS',data.events.length],['P1 OPEN',cases.filter(c=>!c.done&&c.priority==='P1').length],['P2 OPEN',cases.filter(c=>!c.done&&c.priority==='P2').length],['REHEARSED',cases.filter(c=>c.done).length+' / '+cases.length]]){
 let d=add(stats,'div','');add(d,'small',t);add(d,'b',n)}
 for(const c of show){
 const b=add(list,'button','','pick'),row=add(b,'div','','row');
 b.setAttribute('aria-pressed',String(selected===c));add(row,'span',c.done?'Rehearsed':c.priority,'tag '+(c.done?'good':c.priority));
 add(row,'small',c.events.at(-1).at.slice(11,16)+' UTC');add(b,'b',c.title);add(b,'small',c.events.map(e=>e.asset).filter((a,i,arr)=>i===arr.indexOf(a)).join(' → '));b.onclick=()=>{selected=c;draw()}
 }
 if(!selected){add(detail,'p','No cases in this view.');return}
 const c=selected;
 add(detail,'small',c.owner.toUpperCase()+'   /   '+(c.events.length>1?'CORRELATED':'SINGLE EVENT'));
 add(detail,'h2',c.title);
 if(c.events.length>1){let [a,b]=c.events;add(detail,'p','Same '+(a.kind==='secret_flag'?'principal':'asset')+' within '+(Date.parse(b.at)-Date.parse(a.at))/1000+' seconds. Confirm the link before escalation.')}
 c.events.forEach(e=>eventCard(detail,e));
 add(detail,'h3','Rehearse the response');const box=add(detail,'div',''),row=add(detail,'div','','row');row.id='review';
 const count=add(row,'small',''),button=add(row,'button',c.done?'Reopen exercise':'Mark rehearsed','action');
 function refresh(){button.disabled=!c.checks.every(Boolean);count.textContent=c.checks.filter(Boolean).length+' / '+c.steps.length+' STEPS'}
 c.steps.forEach((t,i)=>{let label=add(box,'label',''),input=add(label,'input','');input.type='checkbox';input.checked=c.checks[i];input.disabled=c.done;input.onchange=()=>{c.checks[i]=input.checked;refresh()};add(label,'span',t)});
 button.onclick=()=>{c.done=!c.done;draw()};refresh()
}
$('filter').onchange=draw;$('export').onclick=()=>{let obj={simulation:true,tenant:data.tenant,cutoff:data.cutoff,cases};let a=document.createElement('a');a.href=URL.createObjectURL(new Blob([JSON.stringify(obj,null,2)],{type:'application/json'}));a.download='exercise.json';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000)};draw()
</script></html>
