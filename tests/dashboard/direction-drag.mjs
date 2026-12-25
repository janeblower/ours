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
await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'light'}]});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');
await evaluate('tab("config")');await delay(150);
await check('large demo has two immediately visible inbound cards','(()=>{const r=$("graph").getBoundingClientRect(),nodes=[...document.querySelectorAll("[data-node]")].filter(n=>n.dataset.node.startsWith("inbound["));return nodes.length===2&&nodes.every(n=>{const b=n.getBoundingClientRect();return b.left>=r.left&&b.right<=r.right&&b.top>=r.top&&b.bottom<=r.bottom;});})()');
await evaluate(installGraphChecks);
await check('strict input -> rules -> outputs, containers left of or above members','__g.columnsInOrder()&&__g.containersFirst()');
await check('refusals are route actions, not a block outbound card','!graphView.el.has("outbound[block]")&&graphView.nodes.has("route.action[1]")');
await check('blocks and cards do not overlap','__g.noOverlap()');
await check('large graph renders every edge and avoids unrelated cards','__g.allEdgesRendered()&&__g.avoidsCards()');
await capture('direction-desktop');
const caption=await evaluate('(()=>{const b=document.querySelector(".ghead").getBoundingClientRect();return {x:b.left+3,y:b.top+b.height/2,pan:graphView.x};})()');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:caption.x,y:caption.y,button:'left',clickCount:1});
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:caption.x+120,y:caption.y+40,button:'left',buttons:1});
await check('background drag moves field without selecting captions or card text',`Math.abs(graphView.x-${caption.pan+120})<1 && !getSelection().toString()`);
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:caption.x+150,y:caption.y+700,button:'left',buttons:1});
await check('captured drag outside canvas does not select other page text','!getSelection().toString()');
await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:caption.x+150,y:caption.y+700,button:'left',clickCount:1});await delay(50);
await evaluate('$("graph-fit").click()');
const card=await evaluate('(()=>{const n=graphView.el.get("inbound[local]"),r=n.querySelector("b").getBoundingClientRect(),c=n.getBoundingClientRect();return {x:r.x+4,y:r.y+r.height/2,left:c.left-graphView.x,top:c.top-graphView.y,panX:graphView.x,panY:graphView.y}})()');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:card.x,y:card.y,button:'left',clickCount:1});
await send('Input.dispatchMouseEvent',{type:'mouseMoved',x:card.x+50,y:card.y+240,button:'left',buttons:1});
await check('dragging a card label never selects its text','!getSelection().toString() && getComputedStyle(document.querySelector(".gcard b")).userSelect==="none"');
await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:card.x+50,y:card.y+240,button:'left',clickCount:1});await delay(50);
await check('cards are laid out: dragging one moves the field, not the card in it',`(()=>{const c=__g.rect("inbound[local]");return Math.abs(graphView.x-${card.panX+50})<1&&Math.abs(graphView.y-${card.panY+240})<1&&Math.abs(c.left-graphView.x-${card.left})<1&&Math.abs(c.top-graphView.y-${card.top})<1&&$("gpop").hidden})()`);
await evaluate('$("graph-fit").click()');
const routePoint=await evaluate('(()=>{const r=graphView.el.get("outbound[direct]").getBoundingClientRect();return {x:r.x+r.width/2,y:r.y+r.height/2};})()');
await send('Input.dispatchMouseEvent',{type:'mousePressed',x:routePoint.x,y:routePoint.y,button:'left',clickCount:1});await send('Input.dispatchMouseEvent',{type:'mouseReleased',x:routePoint.x,y:routePoint.y,button:'left',clickCount:1});await delay(50);
await check('normal physical click opens the code popover','!$("gpop").hidden&&$("gpop").querySelector("b").textContent==="outbounds.direct"&&$("gpop").querySelector("pre").textContent.startsWith("direct:")');
await evaluate('$("gpop").querySelector("[data-act=edit]").click()');await check('popover edit opens the node editor','!!$("object-editor")&&$("object-title").textContent==="outbounds.direct"&&$("gpop").hidden');
// The object is brought into the field two frames after its form opens.
await evaluate('await new Promise(done=>requestAnimationFrame(()=>requestAnimationFrame(()=>requestAnimationFrame(done))))');
await evaluate('selectObject("route");$("object-source").focus()');
await send('Input.dispatchKeyEvent',{type:'keyDown',key:'a',code:'KeyA',windowsVirtualKeyCode:65,modifiers:2});await send('Input.dispatchKeyEvent',{type:'keyUp',key:'a',code:'KeyA',windowsVirtualKeyCode:65,modifiers:2});
await check('config editor text can still be selected','$("object-source").selectionEnd-$("object-source").selectionStart===$("object-source").value.length && getComputedStyle($("object-source")).userSelect!=="none"');
await evaluate('$("graph-fit").click();$("graph-fit").focus();scrollTo(0,0)');
await send('Emulation.setDeviceMetricsOverride',{width:390,height:844,deviceScaleFactor:1,mobile:true});await delay(150);
const inField='(()=>{const r=$("graph").getBoundingClientRect();return [...document.querySelectorAll("[data-node]")].filter(n=>n.dataset.node.startsWith("inbound[")).every(n=>{const b=n.getBoundingClientRect();return b.left>=r.left&&b.right<=r.right&&b.top>=r.top&&b.bottom<=r.bottom;})&&document.documentElement.scrollWidth<=innerWidth;})()';
await until(inField).catch(()=>{});
await check('resize keeps both inbounds in field and no page overflow',inField);
await check('fit does not rely on native canvas scrolling','$("graph").scrollLeft===0&&$("graph").scrollTop===0');
await evaluate('const beforeZoom=graphView.scale;$("graph-zoom-out").click()');await check('zoom-out really decreases tiny overview scale','graphView.scale<beforeZoom');await evaluate('$("graph-fit").click();$("graph").scrollIntoView({block:"start"})');await capture('direction-mobile');
await send('Emulation.setDeviceMetricsOverride',{width:1800,height:1100,deviceScaleFactor:1,mobile:false});await send('Emulation.setEmulatedMedia',{features:[{name:'prefers-color-scheme',value:'dark'}]});await delay(100);await evaluate('scrollTo(0,0)');await capture('direction-dark');
assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/direction-drag-results.json',JSON.stringify({checks,errors,viewports:['1800x1100','390x844']},null,2));console.log(`PASS ${checks.length} direction/drag checks; artifacts: ${root}`);ws.close();
