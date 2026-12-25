// Offline smoke test for report logic. Minimal DOM, no real browser or network.
import fs from 'node:fs';
import assert from 'node:assert/strict';
import vm from 'node:vm';
class Element {
 constructor(tag){this.tag=tag;this.children=[]}
 append(e){this.children.push(e)}
 replaceChildren(){this.children=[]}
 setAttribute(k,v){this[k]=v}
 click(){if(this.onclick&&!this.disabled)this.onclick()}
 all(t){return [this,...this.children.flatMap(e=>e.all(t))].filter(e=>e.tag===t)}
}
const html=fs.readFileSync(process.argv[2],'utf8'),elements={};
const doc={getElementById:k=>elements[k]??=new Element('div'),createElement:t=>new Element(t)};
const $=doc.getElementById;
$('data').textContent=html.match(/id="data">([\s\S]*?)<\/script>/)[1];
$('filter').value='All';
let saved;
vm.runInNewContext(html.match(/<script>([\s\S]*?)<\/script>/)[1],{document:doc,Blob,URL:{createObjectURL:b=>{saved=b},revokeObjectURL(){}},setTimeout:fn=>fn()});
assert.equal($('list').children.length,5);assert.equal($('log').children.length,9);
const button=()=>$('detail').all('button')[0];
assert.ok(button().disabled);
for(let i of $('detail').all('input')){i.checked=true;i.onchange()}
assert.ok(!button().disabled);button().click();
const filter=value=>{$('filter').value=value;$('filter').onchange()};
filter('Rehearsed');assert.equal($('list').children.length,1);
$('export').click();assert.equal(JSON.parse(await saved.text()).cases[0].done,true);
button().click();assert.equal($('list').children.length,0);
filter('P2');assert.equal($('list').children.length,2);
$('list').children[1].click();assert.equal($('detail').all('h2')[0].textContent,'Recovery test failed');
console.log('Report logic smoke test passed using a minimal DOM.');
