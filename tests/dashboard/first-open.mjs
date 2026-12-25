// The first open without a token: only the sign-in form, in Russian, with where the token is;
// a wrong token said as such; `localhost` and another local port (an SSH tunnel) accepted; a
// foreign Host on `/` answered with a page, not JSON. DASHBOARD_URL_FILE contains the locally
// printed URL of `run … --dashboard` without `admin.users`. Requires a running Chromium with
// --remote-debugging-port=18773. Never prints the URL/token.
import fs from 'node:fs/promises';
import http from 'node:http';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
const root = process.env.ARTIFACT_DIR || '/tmp/dashboard-browser-evidence';
await fs.mkdir(root,{recursive:true});
const url=new URL((await fs.readFile(process.env.DASHBOARD_URL_FILE||'/tmp/dashboard-live-url','utf8')).trim());
const secret=new URLSearchParams(url.hash.slice(1)).get('token'),bare=url.origin+'/';
// A context of its own: a token another scenario left in sessionStorage would sign in at once.
const cdp=(process.env.CDP_URL||'http://127.0.0.1:18773/json').replace(/\/json$/,'');
const browser=new WebSocket((await (await fetch(cdp+'/json/version')).json()).webSocketDebuggerUrl);
await new Promise(r=>browser.onopen=r);
const asBrowser=(id,method,params)=>new Promise(resolve=>{browser.addEventListener('message',function on(e){const m=JSON.parse(e.data);if(m.id===id){browser.removeEventListener('message',on);resolve(m.result);}});browser.send(JSON.stringify({id,method,params}));});
const {browserContextId}=await asBrowser(1,'Target.createBrowserContext',{});
const {targetId}=await asBrowser(2,'Target.createTarget',{url:'about:blank',browserContextId});
const ws=new WebSocket(cdp.replace(/^http/,'ws')+'/devtools/page/'+targetId);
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
const get=(path,headers)=>new Promise((resolve,reject)=>http.get({host:url.hostname,port:url.port,path,headers},r=>{let body='';r.setEncoding('utf8');r.on('data',d=>body+=d);r.on('end',()=>resolve({status:r.statusCode,type:r.headers['content-type']||'',body}));}).on('error',reject));
// Only the sign-in form is on screen: no skeleton of sections waiting for data that never comes.
const signin=`(()=>{const shown=e=>!!e&&e.getClientRects().length>0,t=document.body.innerText;
  const visible=['header','nav','footer','#overview','#groups'].filter(s=>shown(document.querySelector(s)));
  return shown($('auth'))&&!visible.length&&!/Загрузка|Ожидание Admin API|Получение состояния/.test(t)&&!/open the dashboard|enter its token/.test(t)||{visible,text:t.slice(0,300)};})()`;
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});

await send('Page.navigate',{url:bare});await delay(300);await until('typeof refreshing!=="undefined"&&!refreshing&&!!$("auth")');
await check('without a token only the sign-in form is shown',signin);
await check('the form says where the token is printed, and what to do under systemd','(e=>{e.querySelector("#no-link summary").click();const t=e.innerText;return /Dashboard:/.test(t)&&/generate password-hash/.test(t)&&/users:/.test(t)&&/токен/i.test(t)||t;})($("auth"))');
await check('the token field has the focus','document.activeElement===$("token")||document.activeElement?.outerHTML.slice(0,80)');
await capture('first-open');
await evaluate('$("token").value="0".repeat(64);$("login").click()');await delay(300);await until('!refreshing');
await check('a wrong token is said to be wrong','(t=>/не подош/i.test(t)||t)(document.body.innerText)');
await check('a wrong token keeps the rest hidden',signin);
await capture('first-open-wrong-token');
await evaluate(`$("token").value=${JSON.stringify(`  Dashboard: ${url.href}  `)};$("login").click()`);await until('typeof state!=="undefined"&&!!state&&!refreshing');
await check('the line the process prints opens the dashboard','(e=>e.getClientRects().length>0&&!$("auth"))(document.querySelector("header"))');

await send('Page.navigate',{url:`http://localhost:${url.port}/#token=${secret}`});await delay(300);
await until('document.readyState==="complete"&&(typeof state==="undefined"||!!state||!!$("notice"))');
await check('localhost is a valid address of the dashboard','typeof state!=="undefined"&&!!state||document.body.innerText.slice(0,200)');

const tunnel=await get('/api/v1/status',{Host:'127.0.0.1:8080',Authorization:'Bearer '+secret});
result('another local port (SSH tunnel) is accepted',tunnel.status===200,tunnel);
const foreign=await get('/',{Host:'example.org'});
result('a foreign Host on / is answered with a page in Russian',foreign.status>=400&&foreign.type.startsWith('text/html')&&/[а-я]/i.test(foreign.body)&&foreign.body.includes(`127.0.0.1:${url.port}`),{status:foreign.status,type:foreign.type,body:foreign.body.slice(0,200)});
const api=await get('/api/v1/status',{Host:'example.org',Authorization:'Bearer '+secret});
result('a foreign Host is still refused by the API',api.status===403,{status:api.status});

await asBrowser(3,'Target.disposeBrowserContext',{browserContextId});
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/first-open-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();browser.close();
