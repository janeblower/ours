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
await send('Emulation.setDeviceMetricsOverride',{width:1800,height:1100,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(50);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('tab("config");paused=true;themeMode="light";applyTheme()');await delay(100);
await evaluate(installGraphChecks);
await check('configured rules expanded in their original order','["route","dns"].every(k=>[...document.querySelectorAll(`.grows[data-section=${k}] .grow`)].map(e=>e.dataset.node).join("|")===[...state.config[k].rules.map((r,i)=>k+".rules["+i+"]"),k+".final"].join("|"))');
await check('rule blocks replace aggregate route and DNS nodes','document.querySelector(".gb-route")&&document.querySelector(".gb-dns")&&!graphView.el.has("route")&&!graphView.el.has("dns")');
await check('DNS hijack enters the DNS rules block','__g.edgeRendered("route.rules[1]","dns-entry","dns")');
await check('rule order is positional: no next/no-match links','![...document.querySelectorAll(".edge-line")].some(p=>p.dataset.kind==="next")&&!document.querySelector(".edge-label")');
await check('fakeip is limited to A/AAAA and restores domain through a chip, not a link','graphNode("dns.rules[1]").rule.query_type.join(",")==="A,AAAA"&&graphView.el.get("dns-server[fakeip]").querySelector(`.chip[data-ref="inbound[transparent]"]`)&&![...document.querySelectorAll(".edge-line")].some(p=>p.dataset.from==="dns-server[fakeip]")');
await check('finals use the configured targets','__g.edgeRendered("route.final","outbound[fallback]","final")&&__g.edgeRendered("dns.final","dns-server[real-dns]","final")');
await check('every modeled edge rendered','__g.allEdgesRendered()');
await check('rounded links avoid unrelated cards','[...document.querySelectorAll(".edge-line")].some(p=>p.getAttribute("d").includes("Q"))&&__g.avoidsCards()');
await check('blocks and cards do not overlap','__g.noOverlap()');
await check('columns: inputs, rules, outputs; containers left of or above members','__g.columnsInOrder()&&__g.containersFirst()');
await capture('diagram-desktop');
await evaluate('selectObject("route.rules[2]")');await check('rule opens its own YAML and linked definitions','object.id==="route.rules[2]"&&$("object-source").value.includes("fallback")&&$("object-links").textContent.includes("rule-set[claude]")');
await evaluate('selectObject("dns-server[fakeip]")');await check('DNS server opens its own YAML','object.path==="dns.fakeip"&&$("object-source").value.includes("inet4:")');
await evaluate('selectObject("route.final")');await check('final opens its own YAML','object.path==="route.final"&&$("object-source").value.includes("fallback")');
await evaluate('selectObject("rule-set[claude]")');await check('rule-set block keeps original definitions editable','$("object-source").value.includes("anthropic.com")&&document.querySelectorAll(".gb-sets .gset").length===4');
await evaluate('clearSelection();graphView.el.get("route.rules[2]").click()');await check('clicking a rule shows its code in place','!$("gpop").hidden&&$("gpop").querySelector("b").textContent===draftObjects["route.rules[2]"].path&&$("gpop").querySelector("pre").textContent.includes("fallback")');
await evaluate('graphView.el.get("inbound[transparent]").click()');await check('an inbound card shows its own YAML and path','$("gpop").querySelector("b").textContent==="inbounds.transparent"&&$("gpop").querySelector("pre").textContent.startsWith("tproxy:")');
await evaluate('graphView.el.get("inbound[transparent]").click()');await check('a second click on the same card closes its popover','$("gpop").hidden&&!graphView.el.get("inbound[transparent]").classList.contains("open")');
await evaluate('graphView.el.get("outbound[wg]").click()');await check('an endpoint is an exit card with its own YAML','!graphView.el.has("missing[wg]")&&__g.edgeRendered("route.rules[5]","outbound[wg]")&&$("gpop").querySelector("b").textContent==="endpoints.wg"&&$("gpop").querySelector("pre").textContent.startsWith("wireguard:")');
await evaluate('graphView.el.get("dns-server[fakeip]").click()');await check('a DNS server card shows its own YAML and path','$("gpop").querySelector("b").textContent==="dns.fakeip"&&$("gpop").querySelector("pre").textContent.includes("inet4:")');
await evaluate('graphView.el.get("rule-set[claude]").click()');await check('clicking a rule set shows its definition and users','!$("gpop").hidden&&$("gpop").textContent.includes("route.rules[2]")&&$("gpop").querySelector("b").textContent==="rule_sets.claude"');
await evaluate('closeGraphPopover();const savedDiagram={config:draftConfig,graph:draftGraph};const logical=structuredClone(draftConfig);logical.route.rules=[{type:"logical",mode:"or",rules:[{domain_suffix:["one.example"]},{domain_suffix:["two.example"]}],action:"route-options",udp_timeout:"30s"},{action:"reject"},{domain:"unreachable.example",outbound:"direct"}];draftConfig=logical;renderGraph()');await delay(100);
await check('logical OR stays one rule and a nonfinal action has no exit link','graphView.el.get("route.rules[0]").textContent.includes("OR")&&graphView.el.get("route.rules[0]").textContent.includes("↓")&&![...document.querySelectorAll(".edge-line")].some(p=>p.dataset.from==="route.rules[0]")');
await check('unconditional terminal action links to its action card','__g.edgeRendered("route.rules[1]","route.action[1]","reject")&&graphView.el.get("route.action[1]").classList.contains("reject")');
await evaluate('const savedSource=$("source").value;selectObject("route.rules[1]");draftConfig={};draftGraph=[];renderGraph()');await check('empty config has a useful state and no phantom nodes','graphView.nodes.size===0&&document.querySelector(".graph-empty").textContent.includes("исходник")&&!$("object-editor")&&!object');
await evaluate('draftConfig=savedDiagram.config;draftGraph=savedDiagram.graph;renderGraph();setSource(savedSource)');await delay(100);
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-reduced-motion',value:'reduce'}]});
await evaluate('themeMode="dark";applyTheme()');await capture('diagram-dark');
await check('dark colours and readable rule text remain','getComputedStyle(document.documentElement).getPropertyValue("--dns").trim()==="#55bfb0"&&[...document.querySelectorAll(".grow .gc")].every(n=>n.scrollHeight<=n.clientHeight+1)');
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await evaluate('clearSelection();themeMode="light";applyTheme();fitGraph();$("graph").scrollIntoView({block:"start"})');await delay(100);
await check('mobile fit: whole or readable, no horizontal page overflow','(graphView.width*graphView.scale<=$("graph").clientWidth&&graphView.height*graphView.scale<=$("graph").clientHeight||graphView.scale>=READABLE_SCALE)&&document.documentElement.scrollWidth<=innerWidth');
await capture('diagram-mobile');
await evaluate('$("graph").focus();const beforeKey=graphView.x');await send('Input.dispatchKeyEvent',{type:'keyDown',key:'ArrowRight',code:'ArrowRight',windowsVirtualKeyCode:39});await send('Input.dispatchKeyEvent',{type:'keyUp',key:'ArrowRight',code:'ArrowRight',windowsVirtualKeyCode:39});await check('keyboard pan works','graphView.x===beforeKey-48');
await evaluate('$("graph-zoom-in").focus()');await delay(150);await evaluate('const beforeKeyboardZoom=graphView.scale');await send('Input.dispatchKeyEvent',{type:'keyDown',key:' ',code:'Space',windowsVirtualKeyCode:32});await send('Input.dispatchKeyEvent',{type:'keyUp',key:' ',code:'Space',windowsVirtualKeyCode:32});await check('keyboard zoom and visible focus','graphView.scale>beforeKeyboardZoom&&document.activeElement===$("graph-zoom-in")&&getComputedStyle(document.activeElement).outlineStyle!=="none"');
await evaluate('$("graph-fit").click();themeMode="system";applyTheme();localStorage.removeItem("dashboard-theme")');
assert.deepEqual(errors,[],'uncaught browser errors');
await fs.writeFile(root+'/diagram-results.json',JSON.stringify({checks,errors,viewports:['1800x1100','390x844'],notes:['Actual read-only demo config and CLI explain; logical/empty states are explicitly injected frontend fixtures. No packets, TPROXY listeners or synthetic runtime records injected into a live proxy.']},null,2));console.log(`PASS ${checks.length} diagram checks; artifacts: ${root}`);ws.close();
