// Large groups and the graph view: a group of more than five members shows its chosen members
// first and at most five, «ещё K» opens and closes it, links of folded members leave from that
// row; the scale goes below 60 % by hand; the scale, position and opened groups survive leaving
// the page (saved only on leaving); «Развернуть» takes the window, «Свернуть» and Esc return,
// on a phone without sideways scrolling. DASHBOARD_URL_FILE contains the locally printed URL of
// `run … --dashboard` with the test_admin config; the scenario applies its own configuration, so
// it needs a fresh process. Requires a running Chromium with --remote-debugging-port=18773.
// Never prints the URL/token.
import fs from 'node:fs/promises';
import http from 'node:http';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
const root = process.env.ARTIFACT_DIR || '/tmp/dashboard-browser-evidence';
await fs.mkdir(root,{recursive:true});
const url=(await fs.readFile(process.env.DASHBOARD_URL_FILE||'/tmp/dashboard-live-url','utf8')).trim();
const pages=await (await fetch(process.env.CDP_URL||'http://127.0.0.1:18773/json')).json();
const ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl);
await new Promise(r=>ws.onopen=r);
let seq=0;const pending=new Map(),errors=[],checks=[],failed=[];
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);};
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<120;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){const value=await evaluate(expression);if(value===true)checks.push(name);else failed.push(`${name}: ${JSON.stringify(value)}`);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
async function click(selector){const p=await evaluate(`(()=>{const r=document.querySelector(${JSON.stringify(selector)}).getBoundingClientRect();return {x:r.left+r.width/2,y:r.top+r.height/2};})()`);
  await send('Input.dispatchMouseEvent',{type:'mousePressed',x:p.x,y:p.y,button:'left',clickCount:1});await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:p.x,y:p.y,button:'left',clickCount:1});await delay(150);}
async function key(name,code,text){await send('Input.dispatchKeyEvent',{type:'keyDown',key:name,code:name,windowsVirtualKeyCode:code,...(text?{text}:{})});await send('Input.dispatchKeyEvent',{type:'keyUp',key:name,code:name,windowsVirtualKeyCode:code});await delay(150);}
async function open(){await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
  await evaluate('paused=true;tab("config");configView(false)');await until('!!document.querySelector("#graph-world svg.gedges")');}
// Probes of the delay groups answer here, so `pick` takes several members.
const health=http.createServer((q,s)=>{s.writeHead(204);s.end();});
await new Promise(r=>health.listen(0,'127.0.0.1',r));
const members=Array.from({length:8},(_,i)=>`m${i}`);
const delayGroup=(tag,pick)=>`  ${tag}:\n    members: [${members.join(', ')}]\n    rank:\n      delay:\n        pick: ${pick}\n        probe:\n          url: http://127.0.0.1:${health.address().port}/\n          interval: 10m\n`;
const source=inbounds=>`log:\n  level: info\n\n${inbounds}outbounds:\n${members.map(t=>`  ${t}:\n    direct:\n`).join('')}\ngroups:\n  big:\n    members: [${members.join(', ')}]\n    rank:\n      manual:\n        default: m6\n${delayGroup('picked',3)}${delayGroup('many',7)}\nroute:\n  rules:\n    - match:\n        domain_suffix: p.example\n      to:\n        group: picked\n    - match:\n        domain_suffix: m.example\n      to:\n        group: many\n  final:\n    group: big\n`;
const chips=tag=>`[...graphView.el.get("outbound[${tag}]").querySelectorAll(".chip")]`;
const fold=tag=>`document.querySelector('.gfold[data-fold="${tag}"]')`;

await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);
await send('Storage.clearDataForOrigin',{origin:new URL(url).origin,storageTypes:'local_storage'});
await open();
const inbounds=await evaluate('state.source.slice(state.source.indexOf("inbounds:"),state.source.indexOf("outbounds:"))');
await evaluate(`setSource(${JSON.stringify(source(inbounds))});invalidate();await preview();$("apply").click()`);
await until('!busy&&!refreshing&&state.source===$("source").value&&state.groups.length===3');
await evaluate('for(const group of ["picked","many"])await api("probe",{group});await refresh()');
await until('state.groups.find(g=>g.tag==="picked").chosen.tcp.length===3&&state.groups.find(g=>g.tag==="many").chosen.tcp.length===7');
await until('graphView.nodes.get("outbound[picked]").members.filter(m=>m.kind==="sel").length===3');

// Manual group: the chosen member (the seventh) comes first, five shown, the rest behind «ещё 3».
await check('a group of eight shows five members, the chosen one first and marked',`(()=>{const c=${chips('big')};return c.length===5&&c[0].textContent==="m6"&&c[0].classList.contains("on")&&c.slice(1).every(x=>!x.classList.contains("on"))||c.map(x=>x.textContent+(x.classList.contains("on")?"*":""));})()`);
await check('«ещё 3» is a labelled button, closed',`(()=>{const b=${fold('big')};return !!b&&b.tagName==="BUTTON"&&b.textContent.trim()==="ещё 3"&&b.getAttribute("aria-expanded")==="false"&&!!b.getAttribute("aria-label")||b&&b.outerHTML;})()`);
await check('pick 3: the three chosen members first, then two others',`(()=>{const c=${chips('picked')},chosen=state.groups.find(g=>g.tag==="picked").chosen.tcp;return c.length===5&&c.slice(0,3).every(x=>chosen.includes(x.dataset.member)&&x.classList.contains("on"))&&c.slice(3).every(x=>!x.classList.contains("on"))&&${fold('picked')}.textContent.trim()==="ещё 3"||{chips:c.map(x=>x.textContent),chosen};})()`);
await check('pick 7: five chosen members shown, no more',`(()=>{const c=${chips('many')};return c.length===5&&c.every(x=>x.classList.contains("on"))&&${fold('many')}.textContent.trim()==="ещё 3"||c.map(x=>x.textContent);})()`);
// The two chosen members of `many` that are folded keep their links, drawn from the «ещё» row.
await check('links of folded members leave from the «ещё K» row',`(()=>{const b=${fold('many')}.getBoundingClientRect(),hidden=graphView.nodes.get("outbound[many]").members.filter(m=>m.folded);
  const paths=hidden.map(m=>document.querySelector(\`#graph-world .edge-line[data-from="outbound[many]"][data-to="\${m.to}"]\`));
  return hidden.length===3&&paths.every(p=>{if(!p||!("folded" in p.dataset))return false;const q=p.getPointAtLength(0),s=new DOMPoint(q.x,q.y).matrixTransform(p.getScreenCTM());return s.y>=b.top-1&&s.y<=b.bottom+1;})&&paths.filter(p=>p.dataset.kind==="sel").length===2||paths.map(p=>p&&[p.dataset.kind,"folded" in p.dataset]);})()`);
await capture('graph-groups-folded');
// The corner of the field has the zoom buttons and a message over it: the group is brought to the middle.
await evaluate('ours.graph.searchGraph("default: m6");ours.graph.searchGraph("");ours.flush()');
await click('.gfold[data-fold="big"]');
await check('«ещё 3» opens the group, the button stays focused',`(()=>{const c=${chips('big')},b=${fold('big')};return c.length===8&&c[0].textContent==="m6"&&b.getAttribute("aria-expanded")==="true"&&b.textContent.trim()==="свернуть"&&document.activeElement===b||[c.length,b.textContent,document.activeElement.outerHTML.slice(0,80)];})()`);
await check('an opened group has no folded links','!document.querySelector(\'#graph-world .edge-line[data-from="outbound[big]"][data-folded]\')');
await key('Enter',13,'\r');
await check('the keyboard closes it again',`${chips('big')}.length===5&&${fold('big')}.getAttribute("aria-expanded")==="false"&&document.activeElement===${fold('big')}`);

// Below the readable default only by hand.
await evaluate('fitGraph()');
for(let i=0;i<6;i++)await click('#graph-zoom-out');
await check('zoom out goes below 60 % by hand','parseInt($("graph-zoom-label").textContent)<=40||$("graph-zoom-label").textContent');

// Kept on leaving the page only.
await click('.gfold[data-fold="big"]');
const drag=await evaluate('(()=>{const r=$("graph").getBoundingClientRect();return {x:r.right-30,y:r.bottom-30};})()');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:drag.x,y:drag.y,button:'left',clickCount:1});
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:drag.x-60,y:drag.y-40,button:'left',buttons:1});
await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:drag.x-60,y:drag.y-40,button:'left',clickCount:1});await delay(100);
const view=await evaluate('({scale:graphView.scale,x:graphView.x,y:graphView.y})');
await check('nothing is stored while the page is used','localStorage.getItem("ours.graph")===null||localStorage.getItem("ours.graph")');
await evaluate('Object.defineProperty(document,"visibilityState",{value:"hidden",configurable:true});document.dispatchEvent(new Event("visibilitychange"));delete document.visibilityState');
await check('a hidden page stores the view',`(()=>{const s=JSON.parse(localStorage.getItem("ours.graph"));return s.view.scale===${view.scale}&&s.view.x===${view.x}&&s.view.y===${view.y}&&s.open.includes("big")||s;})()`);
await evaluate('localStorage.removeItem("ours.graph")');
await open();
await check('leaving the page stores the view; it is restored on the next open',`Math.abs(graphView.scale-${view.scale})<1e-9&&Math.abs(graphView.x-${view.x})<.5&&Math.abs(graphView.y-${view.y})<.5&&${chips('big')}.length===8||{scale:graphView.scale,x:graphView.x,y:graphView.y,want:${JSON.stringify(view)},chips:${chips('big')}.length}`);
await evaluate('const s=JSON.parse(localStorage.getItem("ours.graph"));s.view.x=-1e6;s.view.y=1e6;localStorage.setItem("ours.graph",JSON.stringify(s));savedGraph=s;graphView.fitted=false;drawEdges()');
await check('a stored position is kept within the graph','(()=>{const v=$("graph"),w=graphView.width*graphView.scale,h=graphView.height*graphView.scale;return graphView.x+w>0&&graphView.x<v.clientWidth&&graphView.y+h>0&&graphView.y<v.clientHeight||[graphView.x,graphView.y,w,h];})()');
await evaluate('const t=JSON.parse(localStorage.getItem("ours.graph"));t.view.graph="another";t.view.x=500;localStorage.setItem("ours.graph",JSON.stringify(t));savedGraph=t;graphView.fitted=false;drawEdges()');
await check('another configuration takes only the scale',`Math.abs(graphView.scale-${view.scale})<1e-9&&graphView.x===12&&graphView.y===12||[graphView.scale,graphView.x,graphView.y]`);

// The whole window, and back by the button and by Esc.
const before=await evaluate('graphView.scale');
await click('#graph-max');
await check('«Развернуть» gives the graph the window',`(()=>{const g=$("graph").getBoundingClientRect(),b=$("graph-max");return g.left<=16&&g.right>=innerWidth-16&&g.top<=90&&g.bottom>=innerHeight-32&&b.getAttribute("aria-label")==="Свернуть"&&b.getAttribute("aria-pressed")==="true"&&document.activeElement===b&&scrollY===0||{g:[g.left,g.top,g.right,g.bottom],text:b.getAttribute("aria-label"),focus:document.activeElement.id};})()`);
await check('a scale set by hand is kept',`graphView.scale===${before}`);
await capture('graph-groups-max');
await click('#graph-max');
await check('«Свернуть» returns the graph to the page','(()=>{const g=$("graph").getBoundingClientRect();return !$("graph-view").classList.contains("max")&&g.left>100&&$("graph-max").getAttribute("aria-label")==="Развернуть"&&document.activeElement===$("graph-max")||[g.left,$("graph-max").getAttribute("aria-label")];})()');
await click('#graph-max');await key('Escape',27);
await check('Esc returns it too, the focus stays on the button','!$("graph-view").classList.contains("max")&&$("graph-max").getAttribute("aria-pressed")==="false"&&document.activeElement===$("graph-max")');

await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:2,mobile:true});await delay(300);
await check('phone: the page does not scroll sideways','document.documentElement.scrollWidth<=innerWidth||document.documentElement.scrollWidth');
await click('#graph-max');
await check('phone: expanded graph fills the screen, the buttons in view','(()=>{const g=$("graph").getBoundingClientRect(),b=$("graph-max").getBoundingClientRect();return document.documentElement.scrollWidth<=innerWidth&&g.left>=0&&g.right<=innerWidth&&g.width>=innerWidth-30&&g.bottom<=innerHeight&&g.height>=innerHeight*.6&&b.right<=innerWidth&&b.top>=0||{g:[g.left,g.top,g.right,g.bottom],b:[b.left,b.right],sw:document.documentElement.scrollWidth};})()');
await capture('graph-groups-phone-max');
await key('Escape',27);
await check('phone: Esc returns the graph','!$("graph-view").classList.contains("max")&&document.documentElement.scrollWidth<=innerWidth');

await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await evaluate('localStorage.removeItem("ours.graph");savedGraph=null;tab("overview")');
health.close();
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/graph-groups-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
