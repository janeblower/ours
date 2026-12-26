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
// While set, /api/v1/connections answers carry one more connection, a DNS one: the test
// process makes none.
let withDns=false;
async function addDns(m){
  const body=await send('Fetch.getResponseBody',{requestId:m.params.requestId});
  const value=JSON.parse(body.base64Encoded?Buffer.from(body.body,'base64').toString():body.body);
  if(value.connections?.length)value.connections.push({...value.connections[0],id:'dns-probe',protocol:'dns'});
  await send('Fetch.fulfillRequest',{requestId:m.params.requestId,responseCode:m.params.responseStatusCode,responseHeaders:m.params.responseHeaders,body:Buffer.from(JSON.stringify(value)).toString('base64')});
}
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);if(m.method==='Fetch.requestPaused')(withDns&&m.params.request.url.endsWith('/api/v1/connections')?addDns(m):send('Fetch.continueResponse',{requestId:m.params.requestId})).catch(e=>errors.push(String(e)));};
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<80;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){assert.ok(await evaluate(expression),name);checks.push(name);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');await send('Network.enable');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'},{name:'prefers-reduced-motion',value:'no-preference'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1440,height:1000,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('document.readyState==="complete" && typeof state !== "undefined" && state && !refreshing');
await check('authenticated real process / token removed from address','state.total_live>=1 && !location.hash.includes("token") && !$("auth")');
await capture('overview-desktop');
await evaluate('pauseButton().click()');await check('pause button state','paused && pauseButton().getAttribute("aria-pressed")==="true"');
await evaluate('document.querySelector("[data-tab=config]").click();[...document.querySelectorAll("[data-node]")].find(b=>b.dataset.node==="outbound[choice]").click();$("gpop").querySelector("[data-act=edit]").click()');
await check('graph and object editor','$("object-title").textContent==="groups.choice" && document.querySelectorAll(".gedges .edge-line").length>0');
await until('!!$("object-source").nextElementSibling.querySelector(".y-key")');await check('the YAML of an object is coloured in its card and in the form','$("gpop").querySelector("pre .y-key").textContent==="members"&&$("gpop").querySelector("pre").textContent===$("object-source").value&&$("object-source").nextElementSibling.textContent===$("object-source").value&&!!$("object-source").nextElementSibling.querySelector(".y-key")');
await capture('config-desktop');
await evaluate('fill("object-source",$("object-source").value.replace("default: A","default: B"));$("object-form").requestSubmit()');
await until('!busy&&!refreshing');await check('form updates draft without applying','$("source").value.includes("B") && state.config.outbounds[0].rank.manual.default==="A" && !$("apply").disabled');
await evaluate('setSource($("source").value+"\\nreload:\\n  connections: keep\\n");$("preview").click()');
await until('!busy&&!refreshing');await check('preview required after editing','!$("apply").disabled && $("preview-result").textContent.includes("сохранить")');
await check('the changed lines are coloured and keep their spacing','(k=>!!k&&getComputedStyle(k).padding==="0px"&&k.parentNode.textContent==="+ reload:")([...$("diff").querySelectorAll(".add .y-key")].find(k=>k.textContent==="reload"))');
await evaluate('$("apply").click()');await until('!busy&&!refreshing');await check('apply updates active revision','state.config.outbounds[0].rank.manual.default==="B" && !$("rollback").disabled');
await evaluate('$("save").click()');await until('!busy&&!refreshing');await check('save reaches persisted state','state.saved && off("save")');
await evaluate('$("rollback").click();answer(true)');await until('!busy&&!refreshing');await check('rollback restores previous config','state.config.outbounds[0].rank.manual.default==="A"');
await evaluate('setSource("{bad");$("preview").click()');await until('!busy&&!refreshing');await check('validation error prevents apply','!!$("check-note").querySelector(".bad") && off("apply")');
await evaluate('configView(true);setSource(state.source+"\\n# line".repeat(300)+"\\nend: 1");$("source").scrollTop=1e6');await until('$("source").nextElementSibling.firstChild.lastChild?.textContent==="1"');
await check('the colours of the editor follow its scroll','(()=>{const f=$("source"),p=f.nextElementSibling.firstChild,s=getComputedStyle(f);return p.lastChild.textContent==="1"&&p.textContent.split("\\n").length<100&&Math.abs(p.getBoundingClientRect().bottom-(f.getBoundingClientRect().top+f.clientTop+f.clientHeight-parseFloat(s.paddingBottom)))<1.5})()');
await evaluate('configView(false);setSource(state.source);clearPreview()');
await evaluate('tab("overview");$("destination").value="www.example.org:443";$("route-connection").requestSubmit()');await until('!busy&&!refreshing');await check('route simulator explains matching rule','$("route-result").textContent.includes("B") && $("route-result").textContent.includes("совпало")');
await evaluate('tab("connections")');await until('!busy&&!refreshing');
await evaluate('$("filter").value="no-such-connection";$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush()');await check('empty filter state','$("connection-rows").textContent.includes("нет")');
await evaluate('$("filter").value="";$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush();document.querySelector("[data-detail]").click()');await check('live connection detail has actual trace','$("connection-detail").querySelectorAll(".trace li").length>0');
await send('Fetch.enable',{patterns:[{urlPattern:'*/api/v1/connections',requestStage:'Response'}]});
withDns=true;await evaluate('await refresh();ours.flush()');
await check('DNS is hidden by default','!!$("filter-chips")&&!$("filter-reset")&&state.connections.some(c=>c.id==="dns-probe")&&!document.querySelector("#connection-rows [data-detail=dns-probe]")');
await evaluate('$("connection-filters").click();ours.flush()');await check('the filter menu opens with DNS left out','document.querySelector("#filter-menu [data-group=protocol] [data-value=dns]")?.checked===false');
await evaluate('document.querySelector("#filter-menu [data-group=protocol] [data-value=dns]").click();ours.flush()');
await check('taking DNS in shows its row','!!document.querySelector("#connection-rows [data-detail=dns-probe]")');
await evaluate('document.querySelector("#filter-menu [data-group=protocol] [data-value=dns]").click();ours.flush()');
withDns=false;await evaluate('await refresh();ours.flush()');await send('Fetch.disable');
await evaluate('document.querySelector("#filter-menu [data-group=network] [data-value=tcp]").click();ours.flush()');
await check('a network left out hides its rows','document.querySelectorAll("#connection-rows [data-detail]").length===0&&$("connection-count").textContent.includes("·")');
await check('the filters are kept','JSON.parse(localStorage.getItem("dashboard-connection-filters")).off.includes("network:tcp")');
await capture('connection-filters');
await evaluate('$("filter-reset").click();$("connection-filters").click();ours.flush()');
await check('reset brings the rows back','document.querySelectorAll("#connection-rows [data-detail]").length>0&&!$("filter-reset")&&!$("filter-menu")');
await capture('connections-desktop');
await evaluate('$("connection-filters").click();ours.flush();document.querySelector("#filter-menu [data-group=network] [data-value=tcp]").click();$("connection-filters").click();ours.flush()');
await evaluate('ours.store.selectedConn.set(null);ours.flush();ours.showConnection(state.connections.find(c=>c.network==="tcp").id);ours.flush()');
await check('opening a connection the filters hide shows it and keeps them','document.querySelectorAll("#connection-rows [data-detail]").length>0&&!!document.querySelector(".link-chip")&&JSON.parse(localStorage.getItem("dashboard-connection-filters")).off.includes("network:tcp")');
await evaluate('document.querySelector(".link-chip button").click();ours.flush()');await check('the kept filters come back','!document.querySelector(".link-chip")&&document.querySelectorAll("#connection-rows [data-detail]").length===0');
await evaluate('$("filter-reset").click();ours.flush();ours.showConnection(state.connections.find(c=>c.network==="tcp").id);ours.flush()');
await evaluate('$("find-rule").click()');await check('connection links to the rule that decided its route','(()=>{const d=traceDecision(state.connections.find(c=>c.id===selectedId));return !$("config").hidden && $("object-title").textContent===(d?"route.rules["+d.index+"]":"route.final");})()');
await evaluate('tab("events")');await until('!busy&&!refreshing');await check('events rendered','$("event-rows").textContent.includes("dashboard")');
await evaluate('const savedToken=sessionStorage.getItem("admin-token");await login("incorrect")');await check('permission state offers token entry','!!$("auth") && $("live").classList.contains("off")');
await evaluate('await login(savedToken);clearNotice()');
await evaluate('const omitted=state.omitted;state.omitted=1;renderOverview();state.omitted=omitted');await check('partial diagnostics clearly labelled','$("health").textContent.includes("пропущено")');await evaluate('renderOverview()');
await send('Network.emulateNetworkConditions',{offline:true,latency:0,downloadThroughput:-1,uploadThroughput:-1});await evaluate('await refresh()');await check('offline error preserves data and disables mutations','$("live").classList.contains("off") && (!$("apply")||off("apply"))');
await send('Network.emulateNetworkConditions',{offline:false,latency:0,downloadThroughput:-1,uploadThroughput:-1});await evaluate('await refresh();clearNotice();tab("overview")');
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await delay(150);await capture('overview-mobile');
await check('mobile layout has no page overflow','document.documentElement.scrollWidth<=innerWidth');
await evaluate('tab("config");selectObject("outbound[choice]")');await delay(100);await check('mobile editor fits','document.documentElement.scrollWidth<=innerWidth');await capture('config-mobile');
await evaluate('tab("connections")');await check('mobile connections stay inside horizontal table scroller','document.documentElement.scrollWidth<=innerWidth');await capture('connections-mobile');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'},{name:'prefers-reduced-motion',value:'reduce'}]});
await evaluate('tab("overview")');await capture('overview-mobile-dark');
await check('dark theme and reduced motion','matchMedia("(prefers-reduced-motion: reduce)").matches && getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()==="#13171c"');
await evaluate('document.querySelector(".tabbar button").focus()');await send('Input.dispatchKeyEvent',{type:'keyDown',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});await send('Input.dispatchKeyEvent',{type:'keyUp',key:'Tab',code:'Tab',windowsVirtualKeyCode:9});await check('keyboard navigation / labelled fields','document.activeElement===document.querySelectorAll(".tabbar button")[1] && document.activeElement.matches(":focus-visible") && [...document.querySelectorAll("input,select,textarea")].every(e=>e.closest("label")||e.getAttribute("aria-label")||document.querySelector(`label[for="${e.id}"]`))');
assert.deepEqual(errors,[],'uncaught browser exceptions');checks.push('no uncaught JS errors');
await fs.writeFile(root+'/browser-results.json',JSON.stringify({checks,errors,viewports:['1440x1000','390x844'],notes:['Permission/offline states exercised against real API. Partial-capacity presentation checked by temporary client-state injection; capacity enforcement tested in Rust.']},null,2));
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
