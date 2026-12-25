// Browser acceptance checks using Chromium's CDP and Node's native WebSocket.
// DASHBOARD_URL_FILE contains the locally printed URL. Requires a running Chromium
// with --remote-debugging-port=18773. Never prints the URL/token.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
import { installGraphChecks } from './graph-checks.mjs';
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
async function check(name,expression){assert.ok(await evaluate(expression),name);checks.push(name);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride',{width:1800,height:1100,deviceScaleFactor:1,mobile:false});
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await check('demo visibly labelled','state.demo && !!document.querySelector(".view:not([hidden]) .demo-chip")');
await evaluate('tab("config");selectObject("route")');await delay(100);
await check('configured DNS shown as a rule block, no phantom DNS/log nodes','draftGraph.some(n=>n.id==="dns") && !draftGraph.some(n=>n.id==="log") && document.querySelector(".gb-dns") && !document.querySelector("[data-node=dns]") && !document.querySelector("[data-node=log]")');
await check('TPROXY inbound and five rule sets visible','[...document.querySelectorAll("[data-node]")].some(n=>n.dataset.node==="inbound[transparent]"&&n.textContent.includes("tproxy")) && draftGraph.filter(n=>n.kind==="rule-set").length===5');
await evaluate(installGraphChecks);await check('blocks and cards laid out without overlap','__g.noOverlap()&&__g.columnsInOrder()');
await check('demo changes disabled','off("apply")&&off("preview")&&off("save")&&off("rollback")&&$("source").readOnly');
await capture('demo-graph-desktop');
await evaluate('selectObject("rule-set[claude]")');await check('remote rule set opens route configuration','$("object-title").textContent==="rule_sets.claude" && $("object-source").value.includes("rules.example.com")');
await evaluate('tab("connections")');await until('state.connections.length>0');
await check('synthetic records only','state.connections.length===10 && state.connections.every(c=>c.synthetic&&c.trace.length)');
await check('a row for each but DNS, hidden by default, and no close buttons for fake connections','document.querySelectorAll("[data-detail]").length===state.connections.filter(c=>c.protocol!=="dns").length&&!document.querySelector("[data-close]")');
await evaluate('selectedId="demo-01";renderDetail()');await check('AI trace calculated by explain','$("connection-detail").textContent.includes("симуляция explain")&&$("connection-detail").textContent.includes("ai → america")');
await evaluate('selectedId="demo-05";renderDetail()');await check('trace graph keeps only blocks that routed the connection','(()=>{const g=document.querySelector("#connection-trace .tgraph"),chain=[...g.querySelectorAll("[data-chain]")].map(n=>n.textContent);return g.querySelector("[data-in]").textContent.includes("transparent")&&chain.length===3&&chain[0].includes("media")&&chain[2].includes("europe")&&g.querySelector(".grow.skip")&&g.querySelector(".grow.decision").textContent.includes("telegram")&&g.querySelectorAll(".edge-line").length===5&&g.querySelector("[data-step]")})()');
await evaluate('document.querySelector("#connection-trace [data-expand]").click()');await check('collapsed misses expand to every evaluated rule','document.querySelectorAll("#connection-trace .tgraph .grow").length===state.connections.find(c=>c.id==="demo-05").trace.length');
await evaluate('selectedId="demo-02";renderDetail()');await check('FakeIP step sits between the inbound and the rules','(()=>{const s=document.querySelector("#connection-trace .tgraph [data-step]");return s&&s.textContent.includes("FakeIP · fakeip")&&s.textContent.includes("198.18.0.4 → claude.ai")&&document.querySelector("#connection-trace .edge-line.k-dns")&&document.querySelectorAll("#connection-trace .tgraph .edge-line.k-input").length===1})()');
await evaluate('document.querySelector("#connection-trace [data-step]").click()');await check('trace FakeIP step shows its DNS server','(()=>{const p=document.querySelector("#connection-trace .gpop");return !p.hidden&&p.querySelector("b").textContent==="dns.fakeip"&&p.querySelector("pre").textContent.includes("inet4:")})()');
await check('trace grows to fit its popover instead of scrolling vertically','(()=>{const s=document.querySelector("#connection-trace .tscroll"),p=s.querySelector(".gpop").getBoundingClientRect(),b=s.getBoundingClientRect();return s.scrollHeight<=s.clientHeight&&p.bottom<=b.bottom&&p.right<=b.right+1})()');
await evaluate('document.querySelector("#connection-trace [data-step]").click()');await check('closing the popover restores the trace height','!document.querySelector("#connection-trace .tgraph").style.minHeight');
await evaluate('document.querySelector("#connection-trace [data-step]").click()');
await evaluate('renderDetail()');await check('popover survives polling re-render','!document.querySelector("#connection-trace .gpop").hidden');
await evaluate('document.querySelector("#connection-trace .tchain [data-cfg]").click()');await check('trace outbound shows its own YAML','document.querySelector("#connection-trace .gpop pre").textContent.startsWith("members:")&&document.querySelector("#connection-trace .gpop b").textContent==="groups.ai"');
await evaluate('document.querySelector("#connection-trace .grow.decision").click()');await check('trace rule shows its code from the active config','document.querySelector("#connection-trace .gpop b").textContent===state.objects["route.rules[5]"].path&&document.querySelector("#connection-trace .gpop pre").textContent.includes("group: ai")');
await evaluate('document.querySelector("#connection-trace .gpop [data-act=edit]").click()');await check('trace popover edit opens the rule in the config editor','!$("config").hidden&&$("object-title").textContent==="route.rules[5]"');await evaluate('tab("connections")');
await evaluate('selectedId="demo-01";renderDetail()');await check('no step without FakeIP or reverse mapping','!document.querySelector("#connection-trace .tgraph [data-step]")');
// Reverse mapping and an unknown pool address are explicit client fixtures, not demo traffic.
await evaluate('const savedConnections=state.connections;state.connections=savedConnections.map(c=>c.id==="demo-06"?{...c,reverse:"149.154.167.51",domain:"telegram.org"}:c.id==="demo-04"?{...c,fake:null,original:"198.18.0.200:443",trace:[],chain:[],closed:true}:c);selectedId="demo-06";renderDetail()');
await check('reverse mapping is shown as its own step','document.querySelector("#connection-trace [data-step]").textContent.includes("reverse mapping")&&document.querySelector("#connection-trace [data-step]").textContent.includes("149.154.167.51 → telegram.org")');
await evaluate('selectedId="demo-04";renderDetail()');await check('a pool address nobody was given ends at reject before the rules','document.querySelector("#connection-trace [data-step].invalid").textContent.includes("запись не найдена")&&document.querySelector("#connection-trace .tgraph .gcard.reject")&&document.querySelector("#connection-trace .edge-line.k-reject")');
await evaluate('state.connections=savedConnections');
await evaluate('selectedId="demo-08";renderDetail()');await check('rejected connection ends at the reject action','document.querySelector("#connection-trace .tgraph .gcard.reject")&&document.querySelector("#connection-trace .edge-line.k-reject")');
await evaluate('selectedId="demo-10";renderDetail()');await check('unmatched connection ends at final','document.querySelector("#connection-trace .grow.final.decision")&&document.querySelector("#connection-trace .edge-line.k-final")');
await evaluate('selectedId="demo-05";renderDetail()');await check('trace graph sits right under its connection','$("connection-trace").previousElementSibling.dataset.detail===selectedId');
const tp=await evaluate('(()=>{const b=document.querySelector("#connection-trace .tscroll"),r=b.getBoundingClientRect();return {x:r.left+120,y:r.bottom-12,pannable:b.classList.contains("pannable")}})()');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:tp.x,y:tp.y,button:'left',clickCount:1});
for(let i=1;i<=8;i++)await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:tp.x-40*i,y:tp.y,button:'left',buttons:1});
await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:tp.x-320,y:tp.y,button:'left',clickCount:1});await delay(100);
await check('a wide trace graph is dragged sideways instead of scrolled',`(()=>{const b=document.querySelector("#connection-trace .tscroll"),m=/-?[\\d.]+/.exec(document.querySelector("#connection-trace .tgraph").style.transform)?.[0];return getComputedStyle(b).overflowX==="hidden"&&(${tp.pannable}?+m<0:+m===0)||m})()`);
await evaluate('window.__wide=document.querySelector(".conn-scroll").offsetWidth;$("toggle-detail").click();ours.flush()');await check('«Детали» hides the panel and gives the table its width','!$("connection-detail")&&$("toggle-detail").getAttribute("aria-pressed")==="false"&&document.querySelector(".conn-scroll").offsetWidth>__wide&&!!$("connection-trace")');
await evaluate('$("toggle-detail").click();ours.flush()');await check('«Детали» shows the panel again','!!$("connection-detail")&&$("toggle-detail").getAttribute("aria-pressed")==="true"');
await capture('demo-connections-desktop');
await evaluate('$("connection-detail").scrollIntoView({block:"start"})');await capture('demo-trace-desktop');await evaluate('scrollTo(0,0)');
for(let i=1;i<=10;i++){await evaluate(`selectedId="demo-${String(i).padStart(2,'0')}";renderDetail()`);await check(`trace available for sample ${i}`,'!$("connection-detail").hidden && $("connection-detail").querySelectorAll(".trace li").length>0');}
await evaluate('$("filter").value="telegram.org:443";$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush()');await check('fake samples can be filtered','document.querySelectorAll("[data-detail]").length===1');await evaluate('$("filter").value="";$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush()');
await evaluate('tab("overview");$("destination").value="github.com:443";$("route-connection").requestSubmit()');await until('!busy&&!refreshing');await check('interactive simulator uses real explain','$("route-result").textContent.includes("direct") && $("route-result").textContent.includes("совпало")');
await check('server rejects config mutations','await api("apply",{source:"{}"}).then(()=>false,e=>e.message.includes("Демо только для просмотра"))');
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await evaluate('tab("connections");selectedId="demo-08";renderDetail()');await check('demo remains usable on mobile','document.documentElement.scrollWidth<=innerWidth && !!document.querySelector(".view:not([hidden]) .demo-chip")');await capture('demo-mobile');
assert.deepEqual(errors,[],'uncaught browser errors');
await fs.writeFile(root+'/demo-browser-results.json',JSON.stringify({checks,errors,viewports:['1800x1100','390x844']},null,2));console.log(`PASS ${checks.length} demo browser checks; artifacts: ${root}`);ws.close();
