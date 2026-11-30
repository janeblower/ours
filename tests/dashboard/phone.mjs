// A phone, 390 px wide: no section scrolls sideways, even with a group member whose tag is long,
// and the theme switch lies over nothing. DASHBOARD_URL_FILE contains the locally printed URL of
// a fresh `run … --dashboard` with the test_admin config (the scenario applies a long tag).
// Requires a running Chromium with --remote-debugging-port=18773. Never prints the URL/token.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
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
await send('Page.enable');await send('Runtime.enable');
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
// The theme switch must not cover the sections at any scroll position.
const theme=`(()=>{const t=$('theme-toggle').getBoundingClientRect(),m=document.querySelector('main').getBoundingClientRect();const over=!(t.bottom<=m.top||t.top>=m.bottom||t.right<=m.left||t.left>=m.right);return t.width>0&&!over||{theme:[t.left,t.top,t.right,t.bottom],main:[m.left,m.top,m.right,m.bottom]};})()`;
await check('theme switch lies over nothing at the top',theme);
await evaluate('scrollTo(0,document.documentElement.scrollHeight)');await delay(100);
await check('theme switch lies over nothing at the bottom',theme);
await capture('phone-overview');
await evaluate('scrollTo(0,0)');
for(const name of ['config','connections','events','clients']){
  await evaluate(`tab(${JSON.stringify(name)});await refresh()`);await delay(200);
  await check(`${name} does not scroll sideways`,fits);
}
await check('theme switch still switches','(()=>{const before=document.documentElement.dataset.theme;$("theme-toggle").click();const after=document.documentElement.dataset.theme;$("theme-toggle").click();$("theme-toggle").click();return before!==after||after;})()');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await evaluate('tab("overview")');
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/phone-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
