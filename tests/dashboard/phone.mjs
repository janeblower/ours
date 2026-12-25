// A phone, 390 px wide: no section scrolls sideways, even with a group member whose tag is long,
// and the theme switch lies over nothing. DASHBOARD_URL_FILE contains the locally printed URL of
// a fresh `run … --dashboard` with the test_admin config (the scenario applies a long tag).
// Requires a running Chromium with --remote-debugging-port=18773. Never prints the URL/token.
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
const long='provider-subscription-de-frankfurt-premium-node-0042-wireguard';
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate(`const source=state.source.replace("  B:\\n    direct:\\n","  B:\\n    direct:\\n  ${long}:\\n    direct:\\n").replace("members: [A, B]","members: [A, B, ${long}]");await api('apply',{source});await refresh()`);
await until(`state.source.includes(${JSON.stringify(long)})`);
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:2,mobile:true});
await evaluate('tab("overview");await refresh()');await delay(300);
// Nothing sideways: the page is no wider than the screen, and no control sticks out of its panel.
const fits=`(()=>{const w=document.documentElement.clientWidth,out=[...document.querySelectorAll('main select,main input,main button,main textarea')].filter(e=>e.getClientRects().length&&!e.closest('.graph,.tscroll,.scroll')).filter(e=>e.getBoundingClientRect().right>Math.min(w,(e.closest('.panel')||document.querySelector('main')).getBoundingClientRect().right)+0.5).map(e=>e.id||e.textContent.slice(0,30));return document.documentElement.scrollWidth<=w&&!out.length||{scroll:document.documentElement.scrollWidth,width:w,out};})()`;
await check('overview does not scroll sideways with a long member tag',fits);
// The tab bar at the bottom must not cover the end of a section.
const bar=`(()=>{const b=document.querySelector('.tabbar').getBoundingClientRect(),last=document.querySelector('.view:not([hidden]) .body').lastElementChild.getBoundingClientRect();return b.height>0&&b.bottom<=innerHeight+0.5&&(last.bottom<=b.top+0.5||last.top>=innerHeight)||{bar:[b.top,b.bottom],last:[last.top,last.bottom]};})()`;
await check('tab bar stays in the window','(()=>{const b=document.querySelector(".tabbar").getBoundingClientRect();return b.height>0&&b.left>=0&&b.right<=innerWidth+0.5&&b.bottom<=innerHeight+0.5||[b.left,b.top,b.right,b.bottom];})()');
await evaluate('scrollTo(0,document.documentElement.scrollHeight)');await delay(100);
await check('tab bar covers nothing at the end of the page',bar);
await capture('phone-overview');
await evaluate('scrollTo(0,0)');
for(const name of ['config','connections','events','clients']){
  await evaluate(`tab(${JSON.stringify(name)});await refresh()`);await delay(200);
  await check(`${name} does not scroll sideways`,fits);
}
// Every control of a page can be hit with a finger, and the header has no button that does nothing.
const small=`[...document.querySelectorAll('.view:not([hidden]) :is(button,select),.tabbar button')].filter(b=>b.checkVisibility()&&!b.matches('.link,.sort,.graph *')&&b.getBoundingClientRect().height<39.5).map(b=>(b.id||b.className||b.textContent)+' '+Math.round(b.getBoundingClientRect().height))`;
for(const name of ['overview','config','connections','events','clients']){
  await evaluate(`tab(${JSON.stringify(name)});await refresh()`);await delay(200);
  await check(`${name}: controls are 40 px high`,`(l=>!l.length||l)(${small})`);
  await check(`${name}: the header has only buttons that work`,`(l=>!l.length||l)([...document.querySelectorAll('.view:not([hidden]) .top button')].filter(b=>b.checkVisibility()&&b.disabled).map(b=>b.id||b.textContent))`);
}
await evaluate('tab("connections")');
await check('the order of connections is chosen from a list','$("connection-sort").checkVisibility()&&$("connection-sort").options.length>=5');
await evaluate('tab("config");configView(true);setSource(state.source+"\\n# by hand\\n");await preview();ours.flush()');await delay(200);
await check('«Применить» stands above the tab bar and can be pressed','(()=>{const a=$("apply"),r=a.getBoundingClientRect(),b=document.querySelector(".tabbar").getBoundingClientRect();return !a.disabled&&r.bottom<=b.top+0.5&&document.elementFromPoint(r.left+r.width/2,r.top+r.height/2)===a||[r.top,r.bottom,b.top];})()');
await evaluate('setSource(state.source);await syncDraft()');
const button='(()=>{const r=$("object-form").querySelector("[type=submit]").getBoundingClientRect(),b=Math.min(...[...document.querySelectorAll("#draft-bar,.tabbar")].filter(e=>e.checkVisibility()).map(e=>e.getBoundingClientRect().top));return r.top>0&&r.bottom<=b||[r.top,r.bottom,b];})()';
await evaluate('configView(false);ours.graph.openObject("outbound[A]");ours.flush();const asIs=$("object-source").value');await delay(300);
await evaluate('fill("object-source","x");$("object-form").requestSubmit()');await until('!busy&&!refreshing&&!!$("object-error")');await delay(100);
await check('a mistake in the form does not push its button under the tab bar',button);
await evaluate('fill("object-source",asIs+" # x");$("object-form").requestSubmit()');await until('!busy&&!refreshing&&!!$("draft-bar")');await delay(100);
await check('the bar of the draft does not cover the form it came from',button);
await evaluate('setSource(state.source);await syncDraft();clearSelection()');
await evaluate('document.querySelector(".tabbar button:last-child").click();ours.flush()');
await check('the «more» menu has the way out and the version','!!$("sheet-logout")&&/\\d+\\.\\d+/.test(document.querySelector(".sheet-foot").textContent)||document.querySelector(".sheet-foot")?.textContent');
await check('theme switch in the «more» menu still switches','(()=>{const t=document.querySelector(".sheet .icon-btn"),before=document.documentElement.dataset.theme;t.click();const after=document.documentElement.dataset.theme;t.click();t.click();return before!==after||after;})()');
await evaluate('document.querySelector(".tabbar button:last-child").click();ours.flush();tab("overview");ours.store.toast("message");ours.flush()');await delay(200);
await evaluate('document.querySelector(".tabbar button:last-child").click();ours.flush()');await delay(200);
await check('a message does not lie over the open menu','(()=>{const t=$("toast").getBoundingClientRect(),m=document.querySelector(".sheet").getBoundingClientRect();return t.bottom<=m.top||[t.bottom,m.top];})()');
await evaluate('document.querySelector("#toast .x").focus();document.querySelector("#toast .x").click();ours.flush()');await delay(100);
await check('the focus stays on the page when a message closes','!$("toast")&&document.activeElement!==document.body');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await evaluate('tab("overview")');
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/phone-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
