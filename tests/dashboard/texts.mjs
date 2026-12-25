// Texts the server sends, as the page shows them: in Russian, without Rust debug output; states
// of connections, their durations and start, the time of events and links between the two.
// DASHBOARD_URL_FILE contains the locally printed URL of a fresh `run … --dashboard` whose rules
// send blocked.test to `block`, with two connections through its SOCKS inbound: one open, one to
// blocked.test:443. Requires a running Chromium with --remote-debugging-port=18773.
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
// What Rust's Debug and the server's English leave in a text.
const leaks=`t=>/Outbound\\(|Default|Reject\\(|Updated|Added|Removed|DependencyChanged|ComponentId|\\b(keep|close|reroute|active|closed|rejected|dial failed)\\b|message=|destination without/.test(t)`;
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('paused=true;window.__leaks='+leaks);

const route=async destination=>{await evaluate(`clearNotice();$('destination').value=${JSON.stringify(destination)};$('route-connection').requestSubmit()`);await until('!busy&&!refreshing');};
await route('www.example.org:443');
await check('route to an outbound is named in Russian','(t=>/выход/i.test(t)&&t.includes("B")&&!__leaks(t)||t)($("route-result").querySelector(".result b")?.textContent||"")');
await route('zzz.test:443');
await check('default route is named in Russian','(t=>/по умолчанию/i.test(t)&&t.includes("choice")&&!__leaks(t)||t)($("route-result").querySelector(".result b")?.textContent||"")');
await route('blocked.test:443');
await check('rejecting route is named in Russian','(t=>/отклон/i.test(t)&&!__leaks(t)||t)($("route-result").querySelector(".result b")?.textContent||"")');
await route('nonsense');
await check('a name without a port is read with one','(t=>/nonsense, порт 443 подставлен/.test(t)||t)($("route-result").textContent)');
for(const [given,read] of [['https://example.org/page?q=1','example.org, порт 443'],['http://example.org','example.org, порт 80'],['example.org:8443','example.org, порт 8443'],['2001:db8::1','[2001:db8::1], порт 443'],['http://user@[2001:db8::1]:81/','[2001:db8::1], порт 81']]){
  await route(given);await check(`${given} is read as it is pasted`,`(t=>t.includes(${JSON.stringify(read)})||t)($("route-result").textContent)`);
}
await route('not an address');
await check('what is no address is said so by its field','(t=>/Не похоже на адрес/.test(t)&&document.activeElement===$("destination")||t)($("destination-error")?.textContent||"")');
await evaluate('api("route",{destination:"nonsense",inbound:"local",network:"tcp"}).catch(e=>{window.__refused=e.message})');await until('!!window.__refused');
await check('a refused route check explains itself in Russian','/[а-я]/i.test(__refused)&&!__leaks(__refused)||__refused');
await capture('texts-route');

await evaluate('tab("config");configView(true);setSource(state.source.replace("group: choice","outbound: B"));invalidate();await preview()');
await check('preview names changes in Russian','(t=>/изменён|добавлен|удалён/i.test(t)&&!__leaks(t)||t)($("preview-result").textContent)');
await capture('texts-preview');
await evaluate('setSource(state.source);invalidate();clearPreview()');

await evaluate('tab("connections")');await until('state.connections.length>0');await evaluate('renderConnections()');
const row=`[...$('connection-rows').rows].find(r=>r.textContent.includes(DEST))`;
const blocked=row.replace('DEST','"blocked.test"'),open=`[...$('connection-rows').rows].find(r=>!r.textContent.includes("blocked.test")&&!r.classList.contains("closed"))`;
await check('a rejected connection says so instead of «Выбор маршрута…»',`(r=>r&&!r.cells[1].textContent.includes("Выбор маршрута")&&/отклон/i.test(r.cells[1].textContent+r.cells[3].textContent)&&!__leaks(r.textContent)||r?.textContent)(${blocked})`);
await check('an open connection is «активно»',`(r=>r&&/активно/i.test(r.cells[3].textContent)&&!__leaks(r.cells[3].textContent)||r?.textContent)(${open})`);
await check('durations are minutes and seconds, not «s»',`(r=>r&&!/\\d s\\b/.test(r.cells[3].textContent)&&/\\d+\\s?с/.test(r.cells[3].textContent)||r?.cells[3].textContent)(${open})`);
await evaluate('const c=state.connections.find(c=>!c.closed);c.elapsed_ms=90061000;renderConnections()');
await check('a day-long connection reads as days and hours',`(r=>/1\\s?д\\s?1\\s?ч/.test(r?.cells[3].textContent)||r?.cells[3].textContent)(${open})`);
await evaluate(`(${open}).click()`);
await check('connection detail shows when it started','(t=>/Начало/.test(t)&&/\\d{1,2}:\\d{2}:\\d{2}/.test(t)||t)($("connection-detail").textContent)');
await capture('texts-connections');
await evaluate(`ours.showConnection(state.connections.find(c=>c.destination.startsWith("blocked.test")).id);ours.flush();$("connection-detail").querySelector('[data-events]')?.click()`);
await until('$("event-rows").querySelectorAll(".event").length>0');
await check('a rejected connection links to its events','(()=>{const id=state.connections.find(c=>c.destination.startsWith("blocked.test")).id;return !$("events").hidden&&$("event-filter").value==="["+id+"]"&&$("event-rows").querySelectorAll(".event").length>0||{events:!$("events").hidden,filter:$("event-filter").value};})()');

await evaluate('$("event-filter").value="";$("event-filter").dispatchEvent(new Event("input",{bubbles:true}));tab("events");renderEvents()');
await check('events carry no «message=» and each has a time','(()=>{const rows=[...$("event-rows").querySelectorAll(".event")];return rows.length>0&&rows.every(r=>!r.textContent.includes("message=")&&r.querySelector("time[datetime]"))||rows.slice(0,3).map(r=>r.textContent);})()');
await check('an event names its connection as a link','!!$("event-rows").querySelector("[data-conn]")||$("event-rows").textContent.slice(0,200)');
await capture('texts-events');
await evaluate('$("event-rows").querySelector("[data-conn]")?.click()');
await check('the link opens that connection','(()=>!$("connections").hidden&&!$("connection-detail").hidden&&$("connection-detail").textContent.includes(selectedId)||{tab:$("connections").hidden,selected:selectedId})()');

assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/texts-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
