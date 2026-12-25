// Browser acceptance checks using Chromium's CDP and Node's native WebSocket.
// DASHBOARD_URL_FILE contains the locally printed URL. Requires a running Chromium
// with --remote-debugging-port=18773. Never prints the URL/token.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
const root = process.env.ARTIFACT_DIR || '/tmp/dashboard-browser-evidence';
await fs.mkdir(root,{recursive:true});
const url=(await fs.readFile(process.env.DASHBOARD_URL_FILE||'/tmp/dashboard-live-url','utf8')).trim();
const pages=await (await fetch(process.env.CDP_URL||'http://127.0.0.1:18773/json')).json();
const ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl);
await new Promise(r=>ws.onopen=r);
let seq=0;const pending=new Map(),errors=[],checks=[];
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);};
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<80;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){const value=await evaluate(expression);assert.equal(value,true,name+': '+JSON.stringify(value));checks.push(name);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(50);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('$("tab-overview").focus()');
await send('Input.dispatchKeyEvent',{type:'keyDown',key:'ArrowDown'});
await send('Input.dispatchKeyEvent',{type:'keyUp',key:'ArrowDown'});
await check('arrow key selects and focuses the next section','document.activeElement===$("tab-config")&&$("tab-config").getAttribute("aria-selected")==="true"&&!$("config").hidden&&$("config").getAttribute("aria-labelledby")==="tab-config"');
await check('overview separates groups from exits and uses singular forms', '(()=>{const v=[...$("summary").querySelectorAll(".v")].map(n=>n.textContent);return v[2]==="1"&&v[3].startsWith("2")&&v[3].includes("1 группа")&&v[4]==="1"||v})()');
await evaluate('const previousWorld=$("graph-world");setSource(state.source+"\\n# comment\\n");const loading=preview();ours.flush();const loadingStable=previousWorld===$("graph-world")&&$("check-note").textContent.includes("Проверяется")&&off("apply");await loading;setSource(state.source);await syncDraft()');
await check('preview loading preserves diagram and disables apply','loadingStable');
await evaluate('paused=true;tab("config");const activeSource=state.source;const activeConfig=structuredClone(state.config);selectObject("route.rules[0]");fill("object-source",$("object-source").value.replace("outbound: B","outbound: A"));$("object-form").requestSubmit()');await until('!busy&&!refreshing');
await check('rule editing preserves siblings and remains a draft','draftConfig.route.rules[0].outbound==="A"&&draftConfig.route.final===activeConfig.route.final&&JSON.stringify(draftConfig.outbounds)===JSON.stringify(activeConfig.outbounds)&&state.source===activeSource&&!$("apply").disabled');
await evaluate('setSource($("source").value+"\\ndns:\\n  upstreams:\\n    real-dns:\\n      udp: 127.0.0.1:9\\n  fakeip:\\n    inet4: 198.18.0.0/15\\n  rules:\\n    - match:\\n        query_type: HTTPS\\n      to: block\\n    - match:\\n        query_type: [A, AAAA]\\n      do: fakeip\\n  final:\\n    upstream: real-dns\\n");invalidate();await preview();selectObject("dns-server[fakeip]");fill("object-source",$("object-source").value.replace("198.18.0.0/15","198.19.0.0/16"));$("object-form").requestSubmit()');await until('!busy&&!refreshing');
await check('DNS server editing changes one array member','draftConfig.dns.servers[1].inet4_range==="198.19.0.0/16"&&draftConfig.dns.servers[0].server==="127.0.0.1"&&draftConfig.dns.final==="real-dns"&&draftConfig.dns.rules.length===2&&!$("apply").disabled');
await evaluate('selectObject("dns.rules[0]");fill("object-source",$("object-source").value.replace("to: block","to:\\n  block: drop"));$("object-form").requestSubmit()');await until('!busy&&!refreshing');
await check('DNS rule editing preserves other rules and servers','draftConfig.dns.rules[0].method==="drop"&&draftConfig.dns.rules[1].server==="fakeip"&&draftConfig.dns.servers[1].inet4_range==="198.19.0.0/16"');
await evaluate('$("apply").click()');await until('!busy&&!refreshing');await check('previewed rule edits apply through the actual API','state.config.route.rules[0].outbound==="A"&&state.config.dns.rules[0].method==="drop"&&state.config.dns.servers[1].inet4_range==="198.19.0.0/16"');
await evaluate('$("rollback").click();const rollbackWarning=answer(false)');
await check('declining rollback with a clean draft preserves the active configuration','rollbackWarning.includes("соединения могут закрыться")&&state.config.route.rules[0].outbound==="A"&&!busy');
await evaluate('$("rollback").click();answer(true)');await until('!busy&&!refreshing');await check('rollback restores original routing and removes added DNS view','state.source===activeSource&&!draftConfig.dns&&!graphView.rows.some(r=>r.section==="dns")');
await evaluate('setSource(state.source.replace(/  rules:\\n[^]*?(?=  final:)/,"  rules:\\n    - match:\\n        domain_suffix: one.example\\n      to:\\n        outbound: A\\n    - match:\\n        domain_suffix: two.example\\n      to:\\n        outbound: B\\n"));invalidate();await preview()');await until('!busy&&!refreshing');await delay(150);
const grip=await evaluate('(()=>{const r=graphView.el.get("route.rules[1]").querySelector(".gi").getBoundingClientRect(),t=graphView.el.get("route.rules[0]").getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2,ty:t.top+3}})()');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:grip.x,y:grip.y,button:'left',clickCount:1});
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:grip.x,y:grip.ty,button:'left',buttons:1});
await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:grip.x,y:grip.ty,button:'left',clickCount:1});await delay(100);await until('!busy&&!refreshing');
await check('dragging a rule number reorders rules in the draft only','draftConfig.route.rules.map(r=>[].concat(r.domain_suffix)[0]).join()==="two.example,one.example"&&state.config.route.rules.length===1&&$("source").value!==state.source&&$("gpop").hidden');
await evaluate('graphView.el.get("route.rules[0]").focus()');
const press = async (key, code, windowsVirtualKeyCode) => {
  for (const type of ['keyDown', 'keyUp']) {
    const text = type === 'keyDown' && key === 'Enter' ? '\r' : undefined;
    await send('Input.dispatchKeyEvent',{type,key,code,windowsVirtualKeyCode,text});
  }
};
await press('Enter','Enter',13);
await check('rule actions open with keyboard focus and respect the first boundary',`(()=>{const pop=$("gpop"),active=document.activeElement;return active===pop.querySelector(".gx")&&pop.querySelector('[data-move="-1"]').disabled||{active:active.outerHTML.slice(0,180),hidden:pop.hidden,buttons:[...pop.querySelectorAll("button")].map(b=>[b.textContent,b.disabled])}})()`);
for (let i=0;i<8&&!await evaluate('document.activeElement.dataset.move==="1"');i++) await press('Tab','Tab',9);
await check('move down is reachable with Tab','document.activeElement.dataset.move==="1"');
await press('Enter','Enter',13);
await until('!busy&&!refreshing');
await check('keyboard reorder only edits the draft and focuses the moved rule','draftConfig.route.rules.map(r=>[].concat(r.domain_suffix)[0]).join()==="one.example,two.example"&&state.source===activeSource&&document.activeElement===graphView.el.get("route.rules[1]")');
await press('Enter','Enter',13);
await check('last rule can move up but cannot cross the default route',`!$("gpop").querySelector('[data-move="-1"]').disabled&&$("gpop").querySelector('[data-move="1"]').disabled`);
await evaluate('setSource(state.source);invalidate();await syncDraft();selectObject("route.rules[0]");const asIs=$("object-source").value;fill("object-source",asIs+" # x");$("object-form").requestSubmit()');await until('!busy&&!refreshing');
await check('an edit of the form is checked','$("source").value!==state.source&&!!$("preview-result")');
await evaluate('fill("object-source",asIs);$("object-form").requestSubmit()');await until('!busy&&!refreshing');
await check('an edit taken back leaves neither a draft nor its check','$("source").value===state.source&&!$("preview-result")');
await evaluate('setSource(state.source.replace("  rules:\\n","  rules:\\n    - do: sniff\\n"));invalidate();await preview();const ask=fetch;fetch=async(u,o)=>u.endsWith("/move")?new Response(JSON.stringify({error:"admin queue busy"}),{status:503}):ask(u,o);graphView.el.get("route.rules[1]").click();$("gpop").querySelector(\'[data-move="-1"]\').click()');await until('!busy&&!refreshing');
await check('a refused move keeps the order and says why','$("notice").textContent.includes("Порядок правил остался прежним. Admin API занят")&&draftConfig.route.rules[0].action==="sniff"&&!document.querySelector(".gblock .draft:not([hidden])")||$("notice")?.textContent');
await evaluate('fetch=ask');
await evaluate('setSource(state.source);invalidate();await syncDraft();fill("graph-search","OUTBOUND: b")');await delay(300);
await check('the search finds an object by its text','$("graph-found").textContent==="1 из 1"&&graphView.el.get("route.rules[0]").classList.contains("current")||$("graph-found").textContent');
await evaluate('fill("graph-search","");$("graph-max").click()');await delay(200);
await evaluate('closeGraphPopover();graphView.el.get("outbound[A]").click();$("gpop").querySelector("[data-act=edit]").click()');await delay(200);
await check('from the whole window «Редактировать» shows the form','(()=>{const r=$("object-editor").getBoundingClientRect();return !$("graph-view").classList.contains("max")&&r.top<innerHeight&&r.bottom>0&&document.activeElement===$("object-source");})()');
await evaluate('draftConfig={};draftGraph=[];renderGraph()');
await check('an empty config says how to begin','document.querySelector("#graph-view .empty").textContent.includes("Конфиг пуст")&&!!document.querySelector("#graph-view .empty button")');
await evaluate('setSource(state.source);invalidate();draftConfig=state.config;draftGraph=state.graph;renderGraph()');
assert.deepEqual(errors,[],'uncaught browser errors');
await fs.writeFile(root+'/diagram-edit-results.json',JSON.stringify({checks,errors,notes:['Real API preview/apply/rollback; only local echo traffic and a nonqueried loopback DNS server.']},null,2));console.log(`PASS ${checks.length} rule/DNS editor checks; artifacts: ${root}`);ws.close();
