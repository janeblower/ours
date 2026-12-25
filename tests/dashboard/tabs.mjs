// The Clients and Adblock tabs: a vless inbound's clients and their links, and the Adblock tab a
// rule list brings, both applied as a draft through the page and rolled back. DASHBOARD_URL_FILE
// contains the locally printed URL of `run … --dashboard` with the test_admin config; FREE_PORT a
// port the vless inbound may listen on. Requires a running Chromium with
// --remote-debugging-port=18773. Never prints the URL/token.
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
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('tab("clients")');await until('$("client-list")');
await check('without client endpoints the Clients tab says so','$("client-list").textContent.includes("Здесь будут люди")&&!!$("client-list").querySelector("button")||$("client-list").textContent');
await evaluate('tab("adblock")');await until('$("adblock").querySelector(".card")');
await check('without adblock its page says so and offers an example','$("adblock").textContent.includes("Сейчас он не настроен")&&!!$("adblock").querySelector(".body button")||$("adblock").textContent');
const vless=`inbounds:\n  links:\n    vless:\n      listen: 127.0.0.1:${process.env.FREE_PORT}\n      users:\n        - name: u\n          uuid: b831381d-6324-4d53-ad4f-8cda48b30811\n`;
const adblock=`adblock:\n  rules:\n    - '||ads.example^'\n  lists:\n    off:\n      url: https://127.0.0.1:1/list.txt\n      enabled: false\ndns:\n  upstreams:\n    near:\n      udp: 127.0.0.1:53\n  final:\n    upstream: near\n`;
await evaluate(`setSource(state.source.replace("inbounds:\\n",${JSON.stringify(vless)})+${JSON.stringify(adblock)});$("preview").click()`);
await until('!busy&&!refreshing');await evaluate('$("apply").click()');await until('!busy&&!refreshing&&state.modules.includes("adblock")');
await evaluate('tab("clients")');await until('$("client-list")?.textContent.includes("links")');
await check('the inbound and its client are listed','$("client-list").textContent.includes("links")&&!!document.querySelector("[data-links=links][data-name=u]")||$("client-list").textContent');
await evaluate('document.querySelector("[data-links=links]").click()');await until('$("client-result")');
await check('the link of the client is shown with its QR code','$("client-result").textContent.includes("vless://b831381d-6324-4d53-ad4f-8cda48b30811@")&&!!$("client-result").querySelector("svg")||$("client-result").textContent');
await capture('clients');
// The answers to the new client are made up: a server without an address of its own, and a file not written.
await evaluate(`{const real=window.fetch;window.fetch=async(url,o)=>{if(!String(url).endsWith('clients/add'))return real(url,o);
const {host,name}=JSON.parse(o.body);return host?Response.json({name,host,subscription:'',saved:false,warnings:[],links:[{tag:'links',type:'vless',name,enabled:true,host,link:'vless://new@'+host,qr:''}]}):Response.json({error:'host: the host has no WAN address; give the host clients reach'},{status:400});};}
document.querySelector('#client-result .x').click();document.querySelector('[data-endpoint=links] [name=name]').value='guest';document.querySelector('[data-endpoint=links] [type=submit]').click()`);
await until('$("host-given")');await evaluate('$("host-given").value="https://vpn.example.com";$("ask-yes").click()');
await until('$("host-wrong")');await evaluate('$("host-given").value="vpn.example.com";$("ask-yes").click()');await until('$("client-result")');
await check('a server that does not know its address asks for it','$("client-result").textContent.includes("vless://new@vpn.example.com")||$("client-result").textContent');
await until('!busy&&!refreshing');await evaluate('document.querySelector("#client-result .x").click()');await until('!$("client-result")');
await check('a client not written to the file can be saved after its window','[...document.querySelectorAll("#toast button")].some(b=>b.textContent==="Сохранить в файл")||$("toast")?.textContent');
await evaluate('document.querySelector("[data-tab=adblock]").click()');await until('$("adblock")&&!$("adblock").hidden&&$("adblock").textContent.includes("DNS-запросов")');
await check('the Adblock tab opens on its summary','$("adblock").textContent.includes("Заблокировано")');
await send('Emulation.setDeviceMetricsOverride',{width:1200,height:1300,deviceScaleFactor:1,mobile:false});
await evaluate(`{const real=window.fetch;window.fetch=async(url,...rest)=>{const r=await real(url,...rest);if(!String(url).includes('adblock/stats'))return r;
const d='a-long-name.'.repeat(6)+'example';return Response.json({...await r.json(),top_blocked:[[d,2]],top_queried:[[d,38]],top_clients:[['fd00:1111:2222:3333:4444:5555:6666:7777',1232,190]]});};}
document.querySelector('#ab-period button').click()`);
await until('$("ab-panel").textContent.includes("fd00:1111")');
await check('long names stay inside the cards of the summary','(t=>t.length>=4&&t.every(e=>e.getBoundingClientRect().right<=e.closest(".card").getBoundingClientRect().right)||t.map(e=>[e.offsetWidth,e.closest(".card").offsetWidth]))([...document.querySelectorAll("#ab-panel .card table")])');
await check('the blocks of the summary are 16px apart','(g=>g.length===4&&g.every(v=>Math.round(v)===16)||g)([...$("ab-panel").children].slice(1).map(e=>e.getBoundingClientRect().top-e.previousElementSibling.getBoundingClientRect().bottom))');
await capture('adblock-summary');
await evaluate('$("ab-tab-clients").click()');await until('$("ab-panel").textContent.includes("Активные клиенты")');
await check('long names stay inside the cards of the clients','(t=>t.length>=1&&t.every(e=>e.getBoundingClientRect().right<=e.closest(".card").getBoundingClientRect().right)||t.map(e=>[e.offsetWidth,e.closest(".card").offsetWidth]))([...document.querySelectorAll("#ab-panel .card table")])');
await capture('adblock-clients');
await evaluate('[...$("adblock").querySelectorAll("button")].find(b=>b.textContent==="Списки и правила").click()');await until('$("adblock").textContent.includes("ads.example")');
await check('its own rules are listed','$("adblock").textContent.includes("||ads.example^")||$("adblock").textContent.slice(0,300)');
await capture('adblock');
await evaluate('window.asked=0;window.answers=window.fetch;window.fetch=(url,...rest)=>{if(String(url).includes("adblock/status"))asked++;return answers(url,...rest);};0');await delay(6500);
await check('while nothing changes the section keeps its own pace','asked>0&&asked<3||asked');
await evaluate('window.fetch=async(url,...rest)=>{const r=await answers(url,...rest);if(String(url).includes("adblock/"))await new Promise(ok=>setTimeout(ok,5300));return r;};$("ab-tab-log").click()');await delay(5500);await until('$("ab-rows")');
await check('an answer slower than the poll is shown','$("ab-panel").textContent.includes("Запросов по этому фильтру нет.")||$("ab-panel").textContent.slice(0,300)');
await evaluate('window.fetch=answers;$("ab-tab-lists").click()');await until('document.querySelector("#ab-block .switch")');
await evaluate('window.fetch=()=>Promise.reject(TypeError("offline"));document.querySelector("#ab-block .switch").click()');await until('!busy&&!refreshing&&$("notice")');
await check('without the connection the switch is as it was and waits','(e=>!e.checked&&e.disabled||[e.checked,e.disabled])(document.querySelector("#ab-block .switch"))');
await evaluate('window.fetch=answers;0');await until('!busy&&!refreshing&&!$("notice")');
await evaluate('document.querySelector(".modal .x")?.click();tab("overview");document.querySelector("#route-form [data-pick=dns]").click()');
const dns=async()=>{await evaluate('$("dns-name").value="ads.example";$("dns-form").requestSubmit()');await until('!busy&&!refreshing');};
await dns();
await check('the DNS check names the rule that blocks','(t=>t.includes("ads.example A: заблокирован")&&t.includes("||ads.example^")||t)($("dns-result").textContent)');
await evaluate('api("adblock/pause",{minutes:5}).then(()=>refresh(true))');await until('state.adblock.paused_until');await dns();
await check('a paused filter blocks nothing in the DNS check','(t=>t.includes("ads.example A: спросит near")&&t.includes("на паузе, не проверяет")||t)($("dns-result").textContent)');
await evaluate('document.querySelector(".modal .x")?.click();tab("config");$("rollback").click();answer(true)');await until('!busy&&!refreshing&&!state.modules.includes("adblock")');
await evaluate('tab("adblock")');await until('$("adblock").textContent.includes("Сейчас он не настроен")');
await check('rolled back, the Adblock page is empty again','!$("ab-panel")');await evaluate('tab("config")');
await check('rolled back, the draft is the active configuration','!state.source.includes("links:")&&$("source").value===state.source||"draft differs"');
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/tabs-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
