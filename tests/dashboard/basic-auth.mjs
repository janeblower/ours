// Sign-in with admin.users: the page asks in its own form, the browser's window never opens, the
// password goes once and only the session it was changed for is kept.
// DASHBOARD_URL_FILE holds the printed URL (without a token); ADMIN_USER and ADMIN_PASSWORD
// (default admin/secret) are a user of the running process, `prom` with the same password one with
// the role metrics. Requires a running Chromium with --remote-debugging-port=18773. Never prints
// the credentials.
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
  if(m.method==='Fetch.authRequired'){challenges++;send('Fetch.continueWithAuth',{requestId:m.params.requestId,authChallengeResponse:{response:'CancelAuth'}});}
  if(m.method==='Fetch.requestPaused')send('Fetch.continueRequest',{requestId:m.params.requestId});
  if(m.method==='Network.requestWillBeSentExtraInfo'){const h=Object.fromEntries(Object.entries(m.params.headers).map(([k,v])=>[k.toLowerCase(),v]));if(h.authorization)authorizations.push(h.authorization.split(' ')[0]);}
};
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<120;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){const value=await evaluate(expression);assert.equal(value,true,name+': '+JSON.stringify(value));checks.push(name);}
const signIn=async(name,secret)=>{await evaluate(`fill("auth-name",${JSON.stringify(name)});fill("auth-password",${JSON.stringify(secret)});$("login").click()`);await delay(100);await until('!$("login")||$("login").ariaBusy!=="true"');};
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');await send('Network.enable');
await send('Fetch.enable',{handleAuthRequests:true,patterns:[{urlPattern:'*'}]});
await send('Page.navigate',{url});await delay(400);
await until('document.readyState==="complete"&&!!$("auth-name")');
await check('the page asks for a name in its own form','document.activeElement===$("auth-name")&&!$("token")&&$("auth-error").textContent===""');
await signIn(username,'not '+password);
await check('a wrong password is said to be wrong, the name stays','/не подошли/.test($("auth-error").textContent)&&$("auth-name").value.length>0&&document.activeElement===$("auth-password")');
await signIn('prom',password);
await check('the role metrics is refused in other words','/metrics/.test($("auth-error").textContent)||$("auth-error").textContent');
await signIn(username,password);await until('typeof state!=="undefined"&&!!state&&!refreshing');
await check('signed in at once','!!state.revision&&!$("auth")&&!$("notice")');
await check('the password is not kept',`!Object.values({...sessionStorage,...localStorage}).some(v=>v.includes(${JSON.stringify(password)})||v.includes("Basic")||v.includes(btoa(${JSON.stringify(`${username}:${password}`)})))`);
await check('a refresh works on the session','(await refresh(),!!state&&!$("notice"))');
assert.deepEqual(authorizations.filter(scheme=>scheme!=='Bearer'),['Basic','Basic','Basic'],'the password is sent once for each sign-in');checks.push('the password is sent once');
await send('Page.reload');await delay(400);
await until('document.readyState==="complete"&&typeof state!=="undefined"&&!!state&&!refreshing');
await check('the session outlives a reload','!$("auth")&&!$("notice")');
const session=await evaluate('sessionStorage.getItem("admin-token").replace("users:","")');
await evaluate('$("logout").click()');await until('!!$("auth-name")');
await until(`fetch("/api/v1/status",{credentials:"omit",headers:{"X-Ours-Page":"1",Authorization:"Bearer "+${JSON.stringify(session)}}}).then(r=>r.status===401)`);
checks.push('signing out ends the session');
await delay(2500);await check('and the form stays','!!$("auth-name")&&!state&&$("auth-error").textContent===""');
await evaluate('sessionStorage.setItem("admin-token","stale")');await send('Page.reload');await delay(400);await until('!!$("auth-name")');
await check('a token left from another run leads to the form','/Вход изменился/.test($("auth-error").textContent)&&sessionStorage.getItem("admin-token")===null||$("auth-error").textContent');
assert.equal(challenges,0,'the browser opened a sign-in window of its own');checks.push('no sign-in window of the browser');
assert.deepEqual(errors,[],'uncaught browser exceptions');checks.push('no uncaught JS errors');
await send('Fetch.disable');
ws.close();await asBrowser(3,'Target.disposeBrowserContext',{browserContextId});browser.close();
console.log(`PASS ${checks.length} browser checks`);
