// Stale data when the process is unreachable, and the config draft against loss.
// DASHBOARD_URL_FILE contains the locally printed URL. Requires a running Chromium
// with --remote-debugging-port=18773 and a fresh `run … --dashboard` process (it applies and
// rolls back). With OURS_PID set, the process is stopped at the end to check the real outage.
// Never prints the URL/token.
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
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
const offline=on=>send('Network.emulateNetworkConditions',{offline:on,latency:0,downloadThroughput:-1,uploadThroughput:-1});
// The page reports the outage instead of the last good status.
const stale=`(()=>{const l=$('live').textContent,n=$('notice')?.textContent||'';return $('live').classList.contains('off')&&/[а-я]/i.test(n)&&!/\\d [AP]M/.test(n)&&!n.includes('Failed to fetch')&&off('preview')&&off('apply')&&document.querySelector('main').classList.contains('stale')||{live:l,notice:n,main:document.querySelector('main').className};})()`;
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');await send('Network.enable');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('paused=true');

await offline(true);await evaluate('await refresh()');
await check('unreachable process: status, notice and actions show stale data',stale);
await capture('offline-overview');
await offline(false);await evaluate('await refresh()');
await check('reconnect restores status and actions','$("live").classList.contains("paused")&&!$("notice")&&!document.querySelector("main").classList.contains("stale")||$("live").textContent');
await evaluate('window.__token=sessionStorage.getItem("admin-token");await login("0".repeat(64))');
await check('rejected token explains what to do in Russian','(()=>{const n=$("auth").textContent;return /Токен не подош/.test(n)&&!n.includes("open the dashboard")&&$("live").classList.contains("off")||n;})()');
await evaluate('await login(window.__token)');

await evaluate('tab("config");configView(true);setSource($("source").value+"\\n# applied\\n");invalidate();await preview();$("apply").click()');await until('!busy&&!refreshing&&state.can_rollback');
await evaluate('setSource($("source").value+"# my unsaved work\\n");invalidate()');
await send('Page.reload');await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing&&!!$("source").value');await evaluate('paused=true');
await check('a changed draft outlives a reload','$("source").value.includes("# my unsaved work")&&!$("source-view").hidden||$("source").value.slice(-60)');
await evaluate('window.__asked=[];window.__revision=state.revision;$("rollback").click();__asked.push(answer(false))');await until('!busy&&!refreshing');await evaluate('await refresh()');
await check('rollback with a changed draft asks first and can be declined','/черновик сохранится/.test(__asked[0])&&state.revision===__revision&&$("source").value.includes("# my unsaved work")||{asked:__asked,revision:state.revision}');
await evaluate('$("rollback").click();answer(true)');await until('!busy&&!refreshing');await evaluate('await refresh()');
await check('confirmed rollback keeps the draft','state.revision!==__revision&&$("source").value.includes("# my unsaved work")||{revision:state.revision,draft:$("source").value.slice(-40)}');
await capture('rollback-keeps-draft');
await evaluate('$("reset-draft")?.click()');await until('!busy&&!refreshing');
await check('draft resets to the active config','$("source").value===state.source||$("source").value.slice(-40)');
await check('a clean draft is not kept','dispatchEvent(new Event("pagehide")),sessionStorage.getItem("ours-draft")===null||sessionStorage.getItem("ours-draft").slice(0,60)');
await evaluate('configView(false);selectObject("route.rules[0]");window.__before=$("source").value;fill("object-source",$("object-source").value.replace(/^/,"# edited\\n"));$("object-form").requestSubmit()');await until('!busy&&!refreshing');
await check('object edit changes the draft','$("source").value!==__before');
await check('undo is offered after a programmatic edit','!!$("undo-draft")&&!$("undo-draft").disabled||String($("undo-draft")?.disabled)');
await evaluate('$("undo-draft")?.click()');await until('!busy&&!refreshing');
await check('undo restores the previous draft','$("source").value===__before||$("source").value.slice(0,60)');
await capture('config-undo');

if(process.env.OURS_PID){
  process.kill(+process.env.OURS_PID,'SIGTERM');await delay(1500);await evaluate('tab("overview");await refresh()');
  await check('stopped process: status, notice and actions show stale data',stale);
  await capture('process-stopped');
}
await offline(false);
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/draft-offline-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
