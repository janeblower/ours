// A large configuration in the graph: fitted at a readable scale from the inputs, moved by
// the wheel, zoomed by Ctrl with the wheel and by a pinch around the point under them, a long target tag not hiding the condition;
// on a phone the small configuration is readable too. DASHBOARD_URL_FILE contains the locally
// printed URL of `run … --dashboard` with the test_admin config; the large configuration is only
// a draft (preview), nothing is applied. Requires a running Chromium with
// --remote-debugging-port=18773. Never prints the URL/token.
import fs from 'node:fs/promises';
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
function result(name,ok,value){if(ok)checks.push(name);else failed.push(`${name}: ${JSON.stringify(value)}`);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
// 60 outbounds, 6 groups, 81 rules; rule 5 sends to a 62-character tag.
const long='provider-subscription-de-frankfurt-premium-node-0042-wireguard';
const tags=Array.from({length:60},(_,i)=>i===5?long:`node-${String(i).padStart(2,'0')}`);
const big=(inbounds)=>`${inbounds}\noutbounds:\n${tags.map(t=>`  ${t}:\n    direct:\n`).join('')}\ngroups:\n${Array.from({length:6},(_,g)=>`  g${g}:\n    members: [${tags.slice(g*10,g*10+10).join(', ')}]\n    rank:\n      manual:\n        default: ${tags[g*10]}\n`).join('')}\nroute:\n  rules:\n${Array.from({length:81},(_,i)=>`    - match:\n        domain_suffix: d${i}.example\n      to:\n        ${i%7===3?`group: g${i%6}`:`outbound: ${tags[i%60]}`}\n`).join('')}  final:\n    group: g0\n`;
const zoom='parseInt($("graph-zoom-label").textContent)';
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('paused=true');
const inbounds=await evaluate('state.source.slice(state.source.indexOf("inbounds:"),state.source.indexOf("outbounds:"))');
await evaluate(`tab("config");configView(false);setSource(${JSON.stringify('log:\n  level: info\n\n'+big(inbounds))});invalidate();await preview();await new Promise(r=>requestAnimationFrame(()=>requestAnimationFrame(r)));fitGraph()`);
await check('large graph is fitted at a readable scale',`${zoom}>=85||$("graph-zoom-label").textContent`);
await check('fitted graph starts at the inputs','(()=>{const v=$("graph").getBoundingClientRect(),c=document.querySelector("#graph .gcard.inbound").getBoundingClientRect();return c.left>=v.left&&c.top>=v.top&&c.right<=v.right&&c.bottom<=v.bottom||{v:[v.left,v.top,v.right,v.bottom],c:[c.left,c.top,c.right,c.bottom]};})()');
await capture('graph-zoom-fit');
// The point under the cursor stays where it was when Ctrl with the wheel zooms.
const probe=await evaluate('(()=>{const r=document.querySelector("#graph .grow").getBoundingClientRect();return {x:Math.round(r.left+20),y:Math.round(r.top+r.height/2),frac:(Math.round(r.left+20)-r.left)/r.width,before:'+zoom+'};})()');
// The same point of the rule row, wherever the zoom put the row.
const under=`(()=>{const r=document.querySelector("#graph .grow").getBoundingClientRect();return {x:r.left+${probe.frac}*r.width,y:r.top+r.height/2};})()`;
await send('Input.dispatchMouseEvent',{type:'mouseWheel',x:probe.x,y:probe.y,deltaX:0,deltaY:-300,modifiers:2});await delay(200);
const wheeled=await evaluate(`({zoom:${zoom},at:${under}})`);
result('Ctrl with the wheel zooms in around the cursor',wheeled.zoom>probe.before&&Math.hypot(wheeled.at.x-probe.x,wheeled.at.y-probe.y)<4,{probe,wheeled});
await send('Input.dispatchMouseEvent',{type:'mouseWheel',x:probe.x,y:probe.y,deltaX:0,deltaY:300,modifiers:2});await delay(200);
result('Ctrl with the wheel zooms back out',await evaluate(zoom)<wheeled.zoom,await evaluate(zoom));
const place='({scale:graphView.scale,x:graphView.x,y:graphView.y})',still=await evaluate(place);
await send('Input.dispatchMouseEvent',{type:'mouseWheel',x:probe.x,y:probe.y,deltaX:0,deltaY:300});await delay(200);
const moved=await evaluate(place);
result('the wheel alone moves the graph',moved.scale===still.scale&&Math.abs(moved.y-still.y+300)<1&&moved.x===still.x,{still,moved});
await check('the page did not scroll with the wheel','scrollY===0||scrollY');
await evaluate('tab("overview");tab("config")');await delay(200);
await check('the place outlives another section',`JSON.stringify(${place})===${JSON.stringify(JSON.stringify(moved))}||${place}`);
await evaluate('setSource($("source").value.replace("domain_suffix: d80.example","domain_suffix: d80.example.org"));await preview()');
await check('and an edit of the draft',`JSON.stringify(${place})===${JSON.stringify(JSON.stringify(moved))}||${place}`);
// Two fingers apart zoom in.
const mid=await evaluate('(()=>{const v=$("graph").getBoundingClientRect();return {x:Math.round(v.left+v.width/2),y:Math.round(v.top+v.height/2),before:'+zoom+'};})()');
await send('Emulation.setTouchEmulationEnabled',{enabled:true,maxTouchPoints:2});
const fingers=d=>[{x:mid.x-d,y:mid.y,id:0},{x:mid.x+d,y:mid.y,id:1}];
await send('Input.dispatchTouchEvent',{type:'touchStart',touchPoints:fingers(40)});
for(const d of [60,80,100,120])await send('Input.dispatchTouchEvent',{type:'touchMove',touchPoints:fingers(d)});
await send('Input.dispatchTouchEvent',{type:'touchEnd',touchPoints:[]});await delay(200);
await send('Emulation.setTouchEmulationEnabled',{enabled:false});
result('a pinch zooms in',await evaluate(zoom)>=mid.before*2,{before:mid.before,after:await evaluate(zoom)});
await evaluate('fitGraph()');
await check('a long target tag leaves the condition visible','(()=>{const row=[...document.querySelectorAll("#graph .grow")].find(r=>r.textContent.includes("d5.example"));if(!row)return "no rule 5";const c=row.querySelector(".gc").getBoundingClientRect(),p=row.querySelector(".pill").getBoundingClientRect(),r=row.getBoundingClientRect();return c.width>=60&&p.right<=r.right+1||{cond:c.width,pill:[p.left,p.right],row:[r.left,r.right]};})()');
await capture('graph-zoom-long-tag');
await evaluate('setSource(state.source);invalidate();await syncDraft()');
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:2,mobile:true});
await delay(300);await evaluate('fitGraph()');
await check('small graph on a phone is fitted at a readable scale',`${zoom}>=85||$("graph-zoom-label").textContent`);
await capture('graph-zoom-phone');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await evaluate('configView(false);tab("overview")');
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/graph-zoom-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
