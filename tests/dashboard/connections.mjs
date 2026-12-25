// Connections table: layout with long names and thousands of rows.
// DASHBOARD_URL_FILE contains the locally printed URL. Requires a running Chromium
// with --remote-debugging-port=18773 and at least one live connection whose destination or
// route is long (60+ characters). Never prints the URL/token.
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
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
// /api/v1/connections answers are padded with synthetic connections while `extra` is set.
// Each answer has their counters further on, every connection at a speed of its own.
let extra=0,answers=0;
const synthetic=(base,n)=>Array.from({length:n},(_,i)=>({...base,id:String(100000+i),destination:`node-${i}.cdn-${i%97}.example.net:443`,domain:`node-${i}.cdn-${i%97}.example.net`,source:`10.0.${i>>8&255}.${i&255}:${20000+i}`,up:(i*7919)%1000003+answers*(i*37%4409),down:(i*104729)%9999991+answers*(i*101%8821),elapsed_ms:(i*31337)%3600000,closed:i%17===0,state:i%17===0?'closed':'active',synthetic:false}));
// Failures in the server's words, and what the page says of each.
const by=(name,rest)=>({by:name,...rest});
const faults=[
  ['failed','timed out',by('server',{address:'192.0.2.7:443',tag:'far'}),'Сервер 192.0.2.7:443 (far): время ожидания вышло'],
  ['failed','Connection refused (os error 111)',by('site',{address:'192.0.2.8:443',tag:'direct'}),'Сайт 192.0.2.8:443: в соединении отказано'],
  ['error','dns rule[1]: dns/udp[isp]: no answer to 3 queries in a row',by('dns',{upstream:'isp',rule:1}),'DNS: isp не ответил на запрос shop.example.net'],
  ['failed','lookup fault-3.example.net: NXDOMAIN (A, AAAA)',null,'DNS: имени fault-3.example.net не существует'],
  ['rejected','its user is gone',null,'Отклонено: клиент отключён или удалён'],
  ['failed','the block outbound refuses connections',by('rule',{index:null}),'Отклонено маршрутом по умолчанию (route.final)'],
  ['error','Broken pipe (os error 32)',null,'соединение оборвано'],
];
const failing=base=>faults.map(([state,reason,blame],i)=>({...base,id:String(200000+i),destination:`fault-${i}.example.net:443`,domain:blame?.by==='dns'?'':`fault-${i}.example.net`,queries:blame?.by==='dns'?['shop.example.net']:[],state,reason,blame,warning:null,trace:[],closed:true}));
async function padState(m){
  const body=await send('Fetch.getResponseBody',{requestId:m.params.requestId});
  const value=JSON.parse(body.base64Encoded?Buffer.from(body.body,'base64').toString():body.body);
  if(value.connections?.length){answers++;value.connections.push(...synthetic(value.connections[0],extra),...failing(value.connections[0]));}
  await send('Fetch.fulfillRequest',{requestId:m.params.requestId,responseCode:m.params.responseStatusCode,responseHeaders:m.params.responseHeaders,body:Buffer.from(JSON.stringify(value)).toString('base64')});
}
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);if(m.method==='Fetch.requestPaused')(extra&&m.params.request.url.endsWith('/api/v1/connections')?padState(m):send('Fetch.continueResponse',{requestId:m.params.requestId})).catch(e=>errors.push(String(e)));};
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<120;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){const value=await evaluate(expression);if(value===true)checks.push(name);else failed.push(`${name}: ${JSON.stringify(value)}`);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
// Every live row's traffic, time and close button lie inside the table panel.
const fits=`(()=>{const box=document.querySelector('#connections .conn-scroll'),panel=box.getBoundingClientRect(),table=box.querySelector('table');const out=[...document.querySelectorAll('#connection-rows tr:not(.closed)')].filter(tr=>[...tr.querySelectorAll('td.r')].some(c=>{const r=c.getBoundingClientRect();return r.right>panel.right+1||r.left<panel.left-1;})).map(tr=>tr.dataset.detail);const wide=table.scrollWidth>box.clientWidth+1;return !out.length&&!wide&&document.documentElement.scrollWidth<=innerWidth||{rowsOutside:out.slice(0,5),table:table.scrollWidth,panel:box.clientWidth,page:document.documentElement.scrollWidth};})()`;
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Fetch.enable',{patterns:[{urlPattern:'*/api/v1/connections',requestStage:'Response'}]});
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('paused=true;tab("connections")');await until('state.connections.length>0');
await check('a long live connection is present','state.connections.some(c=>!c.closed&&(c.destination.length>=60||c.chain.join(" → ").length>=60))');
await check('1280 px: traffic and time stay inside the panel',fits);
await capture('connections-1280');
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await delay(150);
await check('390 px: traffic and time stay inside the panel',fits);
await capture('connections-390');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});await delay(150);

extra=4351;await evaluate('await refresh()');
await delay(1600);await evaluate('await refresh()');
await check('fixture loaded','state.connections.length>4096');
await check('rows rendered are bounded','document.querySelectorAll("#connection-rows tr").length<=500||document.querySelectorAll("#connection-rows tr").length');
await check('count says how many match','$("connection-count").textContent.replace(/\\D+/g," ").trim()==="200 "+state.connections.length.toLocaleString("ru").replace(/\\D+/g," ")||$("connection-count").textContent');
await evaluate('document.querySelector("#connection-rows [data-detail]").focus()');
await evaluate('window.__focused=document.activeElement.dataset.detail;await refresh()');
await check('keyboard focus survives polling','document.activeElement?.dataset?.detail===window.__focused||document.activeElement?.tagName');
for(const q of ['elapsed_ms','trace','false','synthetic']){
  await evaluate(`$("filter").value=${JSON.stringify(q)};$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush()`);
  await check(`search does not match field name "${q}"`,'document.querySelectorAll("#connection-rows [data-detail]").length===0||$("connection-count").textContent');
}
await evaluate('$("filter").value="node-4242.";$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush()');
await check('search finds a destination','[...document.querySelectorAll("#connection-rows [data-detail]")].map(b=>b.dataset.detail).join()==="104242"||$("connection-count").textContent');
for(const [i,[,,,text]] of faults.entries()){
  await evaluate(`$("filter").value="fault-${i}.";$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush()`);
  await check(`says why: ${text}`,`document.querySelector("#connection-rows .why")?.innerText===${JSON.stringify(text)}||$("connection-rows").innerText`);
}
await evaluate('$("filter").value="";$("filter").dispatchEvent(new Event("input",{bubbles:true}));ours.flush()');
await check('table has sortable headers','document.querySelectorAll("#connections th [data-sort]").length>=3||document.querySelectorAll("#connections th [data-sort]").length');
await evaluate('document.querySelector("#connections th [data-sort=traffic]")?.click()');
const first=value=>`(()=>{const value=${value},first=value(state.connections.find(c=>c.id===document.querySelector("#connection-rows [data-detail]").dataset.detail)),all=state.connections.map(value);return first===Math.BEST(...all)||first;})()`;
const speed='c=>(c.up_rate||0)+(c.down_rate||0)';
await check('sort by traffic puts the fastest connection first',first(speed).replace('BEST','max'));
await check('the speeds differ','new Set(state.connections.map(c=>c.up_rate)).size>100');
await evaluate('document.querySelector("#connections th [data-sort=traffic]")?.click()');
await check('second click reverses the order',first(speed).replace('BEST','min'));
await evaluate('$("connection-sort").value="total";$("connection-sort").dispatchEvent(new Event("change",{bubbles:true}));ours.flush()');
await check('the list of orders puts the most traffic first',first('c=>c.up+c.down').replace('BEST','max'));
await evaluate('[...document.querySelectorAll("#connection-rows [data-detail]")].at(-1).click()');await delay(300);
await check('detail opens in view','(()=>{const r=$("connection-detail").getBoundingClientRect();return !$("connection-detail").hidden&&r.top<innerHeight&&r.bottom>0||{top:r.top,height:innerHeight};})()');
await capture('connections-scale-detail');
extra=0;await evaluate('await refresh()');await send('Fetch.disable');
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/connections-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
