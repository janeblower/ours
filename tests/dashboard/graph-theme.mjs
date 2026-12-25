// Browser acceptance checks using Chromium's CDP and Node's native WebSocket.
// DASHBOARD_URL_FILE contains the locally printed URL. Requires a running Chromium
// with --remote-debugging-port=18773. Never prints the URL/token.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
import { installGraphChecks } from './graph-checks.mjs';
const root = process.env.ARTIFACT_DIR || '/tmp/dashboard-browser-evidence';
await fs.mkdir(root,{recursive:true});
const url=(await fs.readFile(process.env.DASHBOARD_URL_FILE||'/tmp/dashboard-live-url','utf8')).trim();
const pages=await (await fetch(process.env.CDP_URL||'http://127.0.0.1:18773/json')).json();
const ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl);
await new Promise(r=>ws.onopen=r);
let seq=0;const pending=new Map(),errors=[],checks=[];
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);};
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<80;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression);}
async function check(name,expression){assert.ok(await evaluate(expression),name);checks.push(name);}
async function capture(name){await delay(100);const r=await send('Page.captureScreenshot',{format:'png',captureBeyondViewport:false});await fs.writeFile(root+'/'+name+'.png',Buffer.from(r.data,'base64'));}
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride',{width:1600,height:1000,deviceScaleFactor:1,mobile:false});
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined" && state && !refreshing');
await evaluate('if(state.config.outbounds.some(o=>o.tag==="root")){await api("rollback",{});await refresh();}themeMode="system";applyTheme();localStorage.removeItem("dashboard-theme");tab("config")');await delay(100);
await evaluate(installGraphChecks);
await check('field holds a grid of blocks','getComputedStyle($("graph")).display==="block" && getComputedStyle($("graph-world")).display==="grid" && document.querySelector(".gb-route") && document.querySelector(".gb-exit")');
await check('group sits left of or above its members','__g.containersFirst() && __g.rect("outbound[choice]").right<=__g.rect("outbound[A]").left');
await check('blocks and cards do not overlap','__g.noOverlap()');
await check('rounded routing and actual selector choice','[...document.querySelectorAll(".edge-line")].every(p=>/[LQ]/.test(p.getAttribute("d"))&&p.getAttribute("marker-end")) && __g.edgeRendered("outbound[choice]","outbound[A]","sel") && graphView.el.get("outbound[choice]").querySelector(`.chip.on[data-ref="outbound[A]"]`)');
const start=await evaluate('(()=>{const r=__g.rect("outbound[choice]");return {x:r.x+r.width/2,y:r.y+10,left:r.left-graphView.x,top:r.top-graphView.y,panX:graphView.x,panY:graphView.y,source:$("source").value}})()');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:start.x,y:start.y,button:'left',clickCount:1});
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:start.x+24,y:start.y+96,button:'left',buttons:1});
await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:start.x+24,y:start.y+96,button:'left',clickCount:1});await delay(100);
await check('dragging a card moves the field, the layout and the configuration stay',`Math.abs(graphView.x-${start.panX+24})<1 && Math.abs(graphView.y-${start.panY+96})<1 && Math.abs(__g.rect("outbound[choice]").left-graphView.x-${start.left})<1 && Math.abs(__g.rect("outbound[choice]").top-graphView.y-${start.top})<1 && $("gpop").hidden && $("source").value===${JSON.stringify(start.source)}`);
const pan=await evaluate('({x:graphView.x,y:graphView.y,r:{left:$("graph").getBoundingClientRect().left,top:$("graph").getBoundingClientRect().top}})');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:pan.r.left+8,y:pan.r.top+8,button:'left',clickCount:1});await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:pan.r.left+56,y:pan.r.top+32,button:'left',buttons:1});await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:pan.r.left+56,y:pan.r.top+32,button:'left',clickCount:1});await delay(50);
await check('actual background pan',`Math.abs(graphView.x-${pan.x+48})<1&&Math.abs(graphView.y-${pan.y+24})<1`);
await evaluate('$("graph-fit").click();selectObject("outbound[choice]")');await capture('free-graph-desktop');
await evaluate('const nested=state.source.replace("groups:\\n","groups:\\n  root:\\n    members: [choice, B]\\n    rank:\\n      manual:\\n        default: choice\\n").replace("group: choice","group: root")+"\\nreload:\\n  connections: keep\\n";await api("apply",{source:nested});await refresh();tab("config");selectObject("outbound[root]")');await delay(100);
await check('real nested group resolves to a concrete leaf','__g.edgeRendered("outbound[root]","outbound[choice]","sel") && (focusGraph("outbound[root]"),[...document.querySelectorAll(".edge-line.hl")].some(p=>p.dataset.from==="outbound[choice]"&&p.dataset.to==="outbound[A]")) && (clearGraphFocus(),true)');
await evaluate('const cardPositions=()=>JSON.stringify([...graphView.el].filter(([,e])=>e.classList.contains("gcard")).map(([id])=>[id,Math.round(__g.rect(id).left),Math.round(__g.rect(id).top)]));const beforePositions=cardPositions();await api("select",{group:"root",member:"B"});await refresh()');
await check('live selection updates edges without moving cards','cardPositions()===beforePositions && __g.edgeRendered("outbound[root]","outbound[B]","sel") && !__g.edgeRendered("outbound[root]","outbound[choice]","sel")');
await evaluate('await api("select",{group:"root",member:"choice"});await refresh()');
await check('links avoid unrelated cards','__g.avoidsCards()');
await capture('nested-groups-desktop');
// Split TCP/UDP and no-health states are explicit client presentation fixtures, not fake probe results.
await evaluate('const savedGroups=state.groups;state.groups=state.groups.map(g=>g.tag==="root"?{...g,tcp:"choice",udp:"B",chosen:{tcp:["choice"],udp:["B"]}}:g);updateGraphGroups()');
await check('different TCP/UDP selections highlight both concrete paths','[...document.querySelectorAll(".edge-line")].filter(p=>p.dataset.from==="outbound[root]"&&p.dataset.kind==="sel").length===2 && graphView.el.get("outbound[root]").textContent.includes("UDP")');
await evaluate('state.groups=savedGroups;const rootConfig=draftConfig.outbounds.find(o=>o.tag==="root");const {rank:savedRank,members:savedMembers}=rootConfig;rootConfig.rank={delay:{}};rootConfig.members=[...savedMembers].reverse();setSource($("source").value+" ");updateGraphGroups()');
await check('unprobed draft group does not pretend its first member is selected','graphView.el.get("outbound[root]").textContent.includes("выбор не определён") && !__g.edgeRendered("outbound[root]","outbound[choice]","sel")');
await evaluate('rootConfig.rank=savedRank;rootConfig.members=savedMembers;setSource(state.source);updateGraphGroups()');
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});await check('system theme follows dark OS preference','getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()==="#13171c"');
await evaluate('$("theme-toggle").click()');await check('explicit light overrides dark OS','document.documentElement.dataset.theme==="light" && getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()==="#f3f5f7"');await capture('graph-theme-light');
await evaluate('$("theme-toggle").click()');await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});await check('explicit dark overrides light OS','document.documentElement.dataset.theme==="dark" && getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()==="#13171c"');await capture('graph-theme-dark');
await send('Page.reload');await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');await check('theme survives reload','themeMode==="dark" && document.documentElement.dataset.theme==="dark"');
await check('theme button at lower left on desktop','(()=>{const r=$("theme-toggle").getBoundingClientRect();return r.left<40&&r.bottom>innerHeight-40&&r.bottom<=innerHeight})()');
await evaluate('$("theme-toggle").click()');await check('third mode returns to OS preference','themeMode==="system" && getComputedStyle(document.documentElement).getPropertyValue("--bg").trim()==="#f3f5f7"');
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await evaluate('tab("config");$("graph-fit").click()');await delay(100);
await check('fit on mobile: whole graph or readable scale, no page overflow','(graphView.width*graphView.scale<=$("graph").clientWidth && graphView.height*graphView.scale<=$("graph").clientHeight || graphView.scale>=READABLE_SCALE) && document.documentElement.scrollWidth<=innerWidth');
await evaluate('document.querySelector(".tabbar button:last-child").click();ours.flush()');await check('theme button in the «more» menu on mobile, inside the window','(()=>{const r=document.querySelector(".sheet .icon-btn").getBoundingClientRect();return r.width>0&&r.right<=innerWidth&&r.bottom<=innerHeight})()');await capture('free-graph-mobile');
await evaluate('document.querySelector(".sheet .icon-btn").focus()');await send('Input.dispatchKeyEvent',{type:'keyDown',key:' ',code:'Space',windowsVirtualKeyCode:32});await send('Input.dispatchKeyEvent',{type:'keyUp',key:' ',code:'Space',windowsVirtualKeyCode:32});await check('theme button works with keyboard','themeMode==="light"');
await evaluate('themeMode="system";applyTheme();localStorage.removeItem("dashboard-theme");await api("rollback",{});await refresh()');
assert.deepEqual(errors,[],'uncaught browser errors');
await fs.writeFile(root+'/graph-theme-results.json',JSON.stringify({checks,errors,viewports:['1600x1000','390x844'],notes:['Real API nested selectors and selection changes. Split TCP/UDP and unprobed-draft presentation are explicitly injected client fixtures.']},null,2));
console.log(`PASS ${checks.length} graph/theme browser checks; artifacts: ${root}`);ws.close();
