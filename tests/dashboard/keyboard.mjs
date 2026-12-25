// Keyboard and session: Esc closes the connection panel and the graph legend and gives the focus
// back; «/», Ctrl+Enter, Enter and Tab do what the focus is on; on a phone the state of the link stays in sight; signing out forgets the token and stops
// the polling; the page keeps its API to itself unless the checks ask for it before it loads.
// DASHBOARD_URL_FILE contains the locally printed URL of `run … --dashboard` without
// `admin.users`, with a connection open. Never prints the URL/token.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
const root = process.env.ARTIFACT_DIR || '/tmp/dashboard-browser-evidence';
await fs.mkdir(root,{recursive:true});
const url=(await fs.readFile(process.env.DASHBOARD_URL_FILE||'/tmp/dashboard-live-url','utf8')).trim();
const cdp=(process.env.CDP_URL||'http://127.0.0.1:18773/json').replace(/\/json$/,'');
const browser=new WebSocket((await (await fetch(cdp+'/json/version')).json()).webSocketDebuggerUrl);
await new Promise(r=>browser.onopen=r);
const asBrowser=(id,method,params)=>new Promise(resolve=>{browser.addEventListener('message',function on(e){const m=JSON.parse(e.data);if(m.id===id){browser.removeEventListener('message',on);resolve(m.result);}});browser.send(JSON.stringify({id,method,params}));});
const {browserContextId}=await asBrowser(1,'Target.createBrowserContext',{});
const {targetId}=await asBrowser(2,'Target.createTarget',{url:'about:blank',browserContextId});
const ws=new WebSocket(cdp.replace(/^http/,'ws')+'/devtools/page/'+targetId);
await new Promise(r=>ws.onopen=r);
let seq=0;const pending=new Map(),errors=[],checks=[],failed=[];
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.exception?.description||m.params.exceptionDetails.text);};
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<120;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){const value=await evaluate(expression);if(value===true)checks.push(name);else failed.push(`${name}: ${JSON.stringify(value)}`);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
const escape=()=>send('Input.dispatchKeyEvent',{type:'keyDown',key:'Escape',code:'Escape',windowsVirtualKeyCode:27});
const shown=selector=>`(e=>!!e&&e.getClientRects().length>0)(document.querySelector(${JSON.stringify(selector)}))`;
await send('Page.enable');await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});

await send('Page.navigate',{url});await delay(300);
await until('document.readyState==="complete"&&!!document.getElementById("live")');
await check('the page keeps its API to itself','typeof window.ours==="undefined"');

await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(300);
await until('typeof state!=="undefined"&&!!state&&!refreshing');
await check('the checks get the page API they ask for','typeof window.ours==="object"');

await evaluate('tab("connections")');await until('!!document.querySelector("[data-detail]")');
await evaluate('document.querySelector("[data-detail]").click()');await until('!!$("connection-detail")');
await evaluate('$("connection-detail").querySelector("button.x").focus()');await escape();await delay(100);
await check('Esc closes the connection panel and the focus goes back to its row','!$("connection-detail")&&!!document.activeElement?.dataset.detail||document.activeElement?.outerHTML.slice(0,80)');

await evaluate('tab("config")');await until('!!$("graph-legend")');
await evaluate('$("graph-legend").click();$("graph-legend").focus()');await until('!!document.querySelector(".legend")');
await escape();await delay(100);
await check('Esc closes the legend and the focus stays on its button','!document.querySelector(".legend")&&document.activeElement?.id==="graph-legend"||document.activeElement?.outerHTML.slice(0,80)');

// Real keys from here on: what the focus is on decides what they do.
const KEYS={Enter:13,Escape:27,Tab:9,' ':32,'/':191,ArrowDown:40};
const press=async(key,modifiers=0)=>{const code=KEYS[key],text=key==='Enter'?'\r':key.length===1&&!modifiers?key:undefined;
  await send('Input.dispatchKeyEvent',{type:text?'keyDown':'rawKeyDown',key,windowsVirtualKeyCode:code,modifiers,...(text?{text}:{})});await send('Input.dispatchKeyEvent',{type:'keyUp',key,windowsVirtualKeyCode:code,modifiers});await delay(150);};
const at='`${document.activeElement.tagName}#${document.activeElement.id}.${document.activeElement.className}`';
for(const [name,field] of [['connections','filter'],['events','event-filter'],['overview','destination'],['config','graph-search']]){
  await evaluate(`tab("${name}");document.activeElement.blur()`);await until('!refreshing');await press('/');
  await check(`«/» goes to the search of ${name} and is not typed`,`document.activeElement===$("${field}")&&$("${field}").value===""||${at}`);
}
await evaluate('configView(true);setSource(state.source+"\\n# by hand\\n");$("source").focus()');await press('Enter',2);await until('!busy&&!off("apply")');
await check('Ctrl+Enter checks the draft','$("check-note").textContent.includes("Проверено")||$("check-note").textContent');
await evaluate('$("apply").focus()');await press('Enter');await until('!busy&&!refreshing&&state.can_rollback');
await check('after «Применить» the focus is on what comes next',`document.activeElement===$("save")||${at}`);
await evaluate('tab("overview");document.querySelector("#route-form .hint").focus()');await press('Enter');
await check('«?» opens its text from the keyboard','!!document.querySelector("#route-form .tip")');
await press('Escape');await check('Esc closes it and the focus stays','!document.querySelector(".tip")&&document.activeElement.matches("#route-form .hint")');

await evaluate('tab("connections")');await until('!!document.querySelector("[data-detail]")');
await evaluate('document.querySelector("[data-detail]").focus();window.__row=document.activeElement.dataset.detail');await press('Enter');
await check('Enter on a row opens its details and goes to them',`!!$("connection-detail")&&document.activeElement===$("connection-detail").querySelector("h3")||${at}`);
await evaluate('document.querySelector("#connection-trace [data-in]").focus()');await press('Enter');
await check('a node of the trace opens its card with the focus in it',`!!document.activeElement.closest("#connection-trace .gpop")||${at}`);
await press('Escape');await check('Esc closes the card first',`!!$("connection-detail")&&document.activeElement.matches("[data-in]")||${at}`);
await press('Escape');await check('and then the details, back to the row',`!$("connection-detail")&&document.activeElement.dataset.detail===__row||${at}`);
await evaluate('$("connection-filters").focus()');await press('Enter');await press('Tab');
await evaluate('window.__in=document.activeElement');await evaluate('await refresh();await refresh()');
await check('the filter menu keeps the focus while the list is read again',`!!$("filter-menu")&&document.activeElement===__in&&__in.isConnected&&!!__in.closest("#filter-menu")||${at}`);
await evaluate('window.__box=()=>document.activeElement.matches("#filter-menu [data-value]")&&document.activeElement');
for(let i=0;i<4&&!await evaluate('!!__box()');i++)await press('Tab');
await evaluate('window.__in=__box();window.__was=__in.checked');await press(' ');await evaluate('await refresh();await refresh()');
await check('Space flips a filter and the focus stays on it while the list is read again',`document.activeElement===__in&&__in.isConnected&&__in.checked!==__was||${at}`);
await press('Tab');await check('Tab goes on from there',`!!document.activeElement.closest("#filter-menu")&&document.activeElement!==__in&&!!(__in.compareDocumentPosition(document.activeElement)&Node.DOCUMENT_POSITION_FOLLOWING)||${at}`);
await press('Tab',8);await press(' ');
await press('Escape');await check('Esc closes the menu, the focus is on its button',`!$("filter-menu")&&document.activeElement===$("connection-filters")||${at}`);

await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:2,mobile:true});await delay(200);
await check('on a phone the state of the link is in the header of the page',`${shown('section.view:not([hidden]) .top-live.on')}&&!${shown('#live')}`);
await capture('keyboard-phone');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});await delay(200);

await evaluate('$("logout").click()');await until('!!$("auth")');
await check('signing out forgets the token of the tab','sessionStorage.getItem("admin-token")===null&&document.activeElement===$("token")||{stored:sessionStorage.getItem("admin-token"),focus:document.activeElement?.id}');
const asked=`performance.getEntriesByType('resource').filter(e=>e.name.includes('/api/v1/')).length`;
const before=await evaluate(asked);await delay(4500);const after=await evaluate(asked);
if(after===before)checks.push('the sign-in form does not poll');else failed.push(`the sign-in form does not poll: ${after-before} requests in 4.5 s`);

await asBrowser(3,'Target.disposeBrowserContext',{browserContextId});
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/keyboard-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();browser.close();
