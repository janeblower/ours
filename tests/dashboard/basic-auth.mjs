// Sign-in with admin.users: the browser is challenged on the page itself, answers as a user
// would in its own dialog, and the dashboard works on those credentials without a token.
// DASHBOARD_URL_FILE holds the printed URL (without a token); ADMIN_USER and ADMIN_PASSWORD
// (default admin/secret) are a user of the running process. Requires a running Chromium with
// --remote-debugging-port=18773. Never prints the credentials.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
const url=(await fs.readFile(process.env.DASHBOARD_URL_FILE||'/tmp/dashboard-live-url','utf8')).trim().split(' ')[0];
const [username,password]=[process.env.ADMIN_USER||'admin',process.env.ADMIN_PASSWORD||'secret'];
// A context of its own: credentials the browser keeps from an earlier sign-in would skip the challenge.
const cdp=(process.env.CDP_URL||'http://127.0.0.1:18773/json').replace(/\/json$/,'');
const browser=new WebSocket((await (await fetch(cdp+'/json/version')).json()).webSocketDebuggerUrl);
await new Promise(r=>browser.onopen=r);
const asBrowser=(id,method,params)=>new Promise(resolve=>{browser.addEventListener('message',function on(e){const m=JSON.parse(e.data);if(m.id===id){browser.removeEventListener('message',on);resolve(m.result);}});browser.send(JSON.stringify({id,method,params}));});
const {browserContextId}=await asBrowser(1,'Target.createBrowserContext',{});
const {targetId}=await asBrowser(2,'Target.createTarget',{url:'about:blank',browserContextId});
const ws=new WebSocket(cdp.replace(/^http/,'ws')+'/devtools/page/'+targetId);
await new Promise(r=>ws.onopen=r);
let seq=0,challenges=0;const pending=new Map(),errors=[],checks=[],authorizations=[];
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
ws.onmessage=e=>{const m=JSON.parse(e.data);
  if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}
  if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);
  if(m.method==='Fetch.authRequired'){challenges++;send('Fetch.continueWithAuth',{requestId:m.params.requestId,authChallengeResponse:{response:'ProvideCredentials',username,password}});}
  if(m.method==='Fetch.requestPaused')send('Fetch.continueRequest',{requestId:m.params.requestId});
  if(m.method==='Network.requestWillBeSentExtraInfo'){const a=Object.entries(m.params.headers).find(([k])=>k.toLowerCase()==='authorization');if(a)authorizations.push(a[1].split(' ')[0]);}
};
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<120;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){assert.ok(await evaluate(expression),name);checks.push(name);}
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');await send('Network.enable');
await send('Fetch.enable',{handleAuthRequests:true,patterns:[{urlPattern:'*'}]});
await send('Page.navigate',{url});await delay(400);
await until('document.readyState==="complete" && typeof state !== "undefined" && state && !refreshing');
assert.ok(challenges>=1,'the page itself asks for credentials');checks.push('page challenged for Basic credentials');
await check('signed in without a token, token entry hidden','state.revision && !$("auth") && token==="" && !$("notice")');
await check('a refresh works on the credentials the browser keeps','(await refresh(), state && !$("notice"))');
assert.ok(authorizations.length>0 && authorizations.every(scheme=>scheme==='Basic'),'every request carried Basic credentials: '+authorizations.join(','));checks.push('requests carry Basic, never Bearer');
await evaluate('sessionStorage.setItem("admin-token","stale")');await send('Page.reload');await delay(400);
await until('document.readyState==="complete" && typeof state !== "undefined" && state && !refreshing');
await check('a token left from another run is not sent','token==="" && !$("auth") && !$("notice")');
assert.deepEqual(errors,[],'uncaught browser exceptions');checks.push('no uncaught JS errors');
await send('Fetch.disable');
ws.close();await asBrowser(3,'Target.disposeBrowserContext',{browserContextId});browser.close();
console.log(`PASS ${checks.length} browser checks`);
