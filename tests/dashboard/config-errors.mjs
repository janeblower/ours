// A configuration error with a position: shown once, with line numbers next to the editor and a
// link that puts the cursor on that line and column, also from an object edited in the graph.
// DASHBOARD_URL_FILE contains the locally printed URL of `run … --dashboard` with the test_admin
// config; nothing is applied. Requires a running Chromium with --remote-debugging-port=18773.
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
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('paused=true');
// Shown where: each visible place that holds the error's text.
const places=`[$('notice'),$('toast'),$('check-note'),$('object-error')].filter(e=>e&&!e.hidden&&e.textContent.includes(NEEDLE)).map(e=>e.id)`;
// Where the cursor is, as line:column from 1.
const cursor=`(()=>{const t=$('source'),before=t.value.slice(0,t.selectionStart).split('\\n');return before.length+':'+(before.at(-1).length+1);})()`;
// A broken rule far down a long file.
await evaluate('tab("config");configView(true);window.__broken="#\\n".repeat(80)+state.source.replace("outbound: B","outbound: nosuch");setSource(__broken);invalidate()');
const line=await evaluate('__broken.split("\\n").findIndex(l=>l.includes("nosuch"))+1');
await evaluate('$("preview").click()');await until('!busy&&!refreshing');
const message=await evaluate('$("check-note").textContent');
await check('the error is shown once',`(p=>p.length===1||p)(${places.replace('NEEDLE','"nosuch"')})`);
await check('line numbers stand next to the editor',`(()=>{const g=$('source-view').querySelector('.lines');if(!g)return 'no line numbers';const n=__broken.split('\\n').length,r=g.getBoundingClientRect(),t=$('source').getBoundingClientRect();return g.textContent.includes(String(n))&&r.right<=t.left+1&&r.width>0||{n,text:g.textContent.slice(-20)};})()`);
await check('the error links to its line',`(()=>{const a=$('check-note').querySelector('[data-line]');return !!a&&+a.dataset.line===${line}&&/строк/i.test(a.textContent)||(a?.outerHTML||${JSON.stringify(message)});})()`);
await evaluate('$("source").scrollTop=0;$("source").setSelectionRange(0,0);$("check-note").querySelector("[data-line]")?.click()');
await check('the link puts the cursor on that line and column',`(()=>{const a=$('check-note').querySelector('[data-line]'),at=${cursor},t=$('source');return document.activeElement===t&&a&&at===a.dataset.line+':'+a.dataset.column&&t.scrollTop>0||{at,scroll:t.scrollTop,active:document.activeElement?.id};})()`);
// The browser sends `scroll` in the next frame.
await evaluate('await new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(done)))');
await check('line numbers follow the editor scroll','(()=>{const g=$("source-view").querySelector(".lines");return !!g&&Math.abs(g.scrollTop-$("source").scrollTop)<2||{g:g?.scrollTop,t:$("source").scrollTop};})()');
await capture('config-error-line');

// A refusal without a position is told by the check that starts itself, too.
await evaluate('setSource("")');await until('/empty|пуст/i.test($("check-note")?.textContent)');checks.push('an emptied draft is refused in words');

// An object edited in the graph: the position is in the whole file, the link leads to it in the form.
await evaluate('setSource(state.source);invalidate();clearPreview();configView(false);await syncDraft();for(let i=0;i<state.config.route.rules.length&&!($("object-source")?.value||"").includes("outbound: B");i++)selectObject(`route.rules[${i}]`);fill("object-source",$("object-source").value.replace("outbound: B","outbound: nosuch"));$("object-form").requestSubmit()');
await until('!busy&&!refreshing');
await check('an object edit error is shown once with a link',`(p=>p.length===1&&!!document.querySelector('[data-line]:not([hidden])')||p)(${places.replace('NEEDLE','"nosuch"')})`);
await evaluate('document.querySelector("#object-error [data-line]")?.click()');await delay(300);
await check('the link puts the cursor on the mistake in the form',`(()=>{const t=$('object-source'),line=t.value.slice(0,t.selectionStart).split('\\n').length-1;return document.activeElement===t&&!$('graph-view').hidden&&/nosuch|outbound:/.test(t.value.split('\\n')[line])||{active:document.activeElement?.id,at:t.selectionStart,text:t.value};})()`);
await capture('config-error-object');
await evaluate('setSource(state.source);invalidate();clearNotice();configView(false);tab("overview")');
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/config-errors-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
