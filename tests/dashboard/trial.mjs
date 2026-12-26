// The life of a change: applied on trial, taken back into the draft or kept, saved beside a copy,
// overtaken by another hand on the file; things added by forms; the sign-in changed from the page.
// DASHBOARD_URL_FILE contains the locally printed URL of a fresh `run … --dashboard` with the
// test_admin config, CONFIG_FILE the path of that config, PASSWORD_HASH the hash of the password
// `secret`. Requires a running Chromium with --remote-debugging-port=18773. Never prints the
// URL/token.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { pageNames } from './page.mjs';
const root = process.env.ARTIFACT_DIR || '/tmp/dashboard-browser-evidence';
await fs.mkdir(root,{recursive:true});
const url=(await fs.readFile(process.env.DASHBOARD_URL_FILE||'/tmp/dashboard-live-url','utf8')).trim(),file=process.env.CONFIG_FILE;
const pages=await (await fetch(process.env.CDP_URL||'http://127.0.0.1:18773/json')).json();
const ws=new WebSocket(pages.find(p=>p.type==='page').webSocketDebuggerUrl);
await new Promise(r=>ws.onopen=r);
let seq=0;const pending=new Map(),errors=[],checks=[],failed=[];
ws.onmessage=e=>{const m=JSON.parse(e.data);if(m.id){const p=pending.get(m.id);pending.delete(m.id);m.error?p.reject(Error(JSON.stringify(m.error))):p.resolve(m.result);}if(m.method==='Runtime.exceptionThrown')errors.push(m.params.exceptionDetails.text);};
const send=(method,params={})=>new Promise((resolve,reject)=>{const id=++seq;pending.set(id,{resolve,reject});ws.send(JSON.stringify({id,method,params}));});
async function evaluate(expression){const r=await send('Runtime.evaluate',{expression,awaitPromise:true,returnByValue:true,replMode:true});if(r.exceptionDetails)throw Error(JSON.stringify(r.exceptionDetails));return r.result.value;}
const delay=ms=>new Promise(r=>setTimeout(r,ms));
async function until(expression){for(let i=0;i<160;i++){if(await evaluate(expression))return;await delay(50);}throw Error('Timeout: '+expression+' · '+await evaluate('[$("notice")?.textContent,$("toast")?.textContent,$("check-note")?.textContent].join(" | ")'));}
// The page reads the state again after an action, so what is to be seen may take a moment.
async function check(name,expression){let value;for(let i=0;i<60&&(value=await evaluate(expression))!==true;i++)await delay(50);if(value===true)checks.push(name);else failed.push(`${name}: ${JSON.stringify(value)}`);}
const edit=async(from,to)=>{await evaluate(`tab("config");configView(true);setSource($("source").value.replace(${JSON.stringify(from)},${JSON.stringify(to)}));await preview();ours.flush()`);};
const press=async id=>{await until(`!busy&&!!$(${JSON.stringify(id)})&&!$(${JSON.stringify(id)}).disabled`);await evaluate(`$(${JSON.stringify(id)}).click();ours.flush()`);};
const said=(text,where='toast')=>`(t=>t.includes(${JSON.stringify(text)})||t)($(${JSON.stringify(where)})?.textContent??"")`;
const saysSo=(text,where)=>until(said(text,where)+'===true');
await send('Page.enable');await send('Page.addScriptToEvaluateOnNewDocument',{source:pageNames});await send('Runtime.enable');
await send('Emulation.setDeviceMetricsOverride',{width:1280,height:900,deviceScaleFactor:1,mobile:false});
await send('Page.navigate',{url:'about:blank'});await delay(100);await send('Page.navigate',{url});await delay(400);await until('typeof state!=="undefined"&&state&&!refreshing');

// On trial: the version before it is one press, or a minute, away.
await edit('level: debug','level: info');await press('on-trial');await press('apply');await until('!!state.confirm&&!!$("take-back")&&!busy');
await check('the bar counts the seconds of the trial','/через (60|5\\d) с/.test(document.querySelector(".trial").textContent)||document.querySelector(".trial").textContent');
await check('nothing is saved or applied over it','$("save").disabled');
await press('take-back');await until('!state.confirm&&!busy');await saysSo('Вернулась прежняя версия');
await check('taken back, the change is in the draft','state.source.includes("level: debug")&&$("source").value.includes("level: info")');
await evaluate('await preview();ours.flush()');await press('on-trial');await press('apply');await until('!!state.confirm&&!!$("keep")&&!busy');
await press('keep');await saysSo('Версия оставлена');
await check('kept, it goes on running','!state.confirm&&state.source.includes("level: info")&&!state.saved');
// In a wide window the message fits under the bar while nothing stands over it.
const wide=width=>send('Emulation.setDeviceMetricsOverride',{width,height:900,deviceScaleFactor:1,mobile:false});
await wide(1440);await delay(200);
await evaluate('ours.store.notice.set({message:"what stands over the bar ".repeat(20)});ours.flush()');
await check('a message keeps off the bar that a notice has moved','((t,b)=>t.bottom<=b.top||t.top>=b.bottom||[t.top,t.bottom,b.top,b.bottom].join())($("toast").getBoundingClientRect(),$("draft-bar").getBoundingClientRect())');
await evaluate('clearNotice()');await wide(1280);
const before=await fs.readFile(file,'utf8');
await press('save');await saysSo('config.yaml.bak');
await check('saved','state.saved');
assert.equal(await fs.readFile(file+'.bak','utf8'),before,'the copy is the former file');checks.push('the former file is kept beside it');

// Another hand on the file: it is not written over, and the change made here is not lost.
await edit('level: info','level: warn');await press('apply');await until('!state.saved&&!busy');
await fs.writeFile(file,(await fs.readFile(file,'utf8')).replace('level: info','level: error'));
await press('save');await saysSo('изменён на диске','notice');
await evaluate('[...document.querySelectorAll("#notice button")].find(b=>b.textContent==="Перечитать файл").click()');await until('!busy&&state.source.includes("level: error")');
await check('the file runs, the change is a draft','state.saved&&$("source").value.includes("level: warn")||[state.saved,state.revision,$("source").value.slice(0,60)]');
await evaluate('setSource(state.source);await syncDraft()');
const good=await fs.readFile(file,'utf8');
await fs.writeFile(file,good.replace('log:','lgo:'));await evaluate('api("reload",{}).catch(()=>{});await refresh()');await until('!!$("file-error")');
await press('show-file');await until('!!document.querySelector(".file mark")');
await check('the line the file breaks at is shown','document.querySelector(".file mark").textContent.includes("lgo:")&&!document.querySelector(".file mark span")&&!!document.querySelector(".file .y-key")||document.querySelector(".file mark").textContent');
await evaluate('document.querySelector(".modal .x").click()');
await fs.writeFile(file,good);await evaluate('await api("reload",{});await refresh();ours.flush()');await until('!$("file-error")');

// Forms put things into the draft in one step, with the text around them left alone.
const added=async(kind,fields)=>{await press('add');await evaluate(`document.querySelector("[data-add=${kind}]").click()`);await until('!!$("add-form")');await evaluate(fields+';$("add-ok").click()');await until('!$("add-form")&&!busy');};
await added('home','fill("add-name","guests")');
await added('rule','fill("add-sites","https://news.example/a b.example");$("add-to").value="outbound:B";$("add-to").dispatchEvent(new Event("change",{bubbles:true}))');
await check('the new inbound and the new first rule are in the draft','draftConfig.inbounds.some(i=>i.tag==="guests")&&draftConfig.route.rules[0].domain_suffix.join()==="news.example,b.example"&&draftConfig.route.rules[0].outbound==="B"&&draftConfig.route.rules.length===state.config.route.rules.length+1');
await check('the comment of the file is where it was','$("source").value.startsWith("# written by hand")');
await check('the new rule is pointed at','document.querySelector("#graph-world .new")?.dataset.node==="route.rules[0]"');
await evaluate('graphView.el.get("inbound[guests]").click();$("gpop").querySelector("[data-act=source]").click()');
await until('document.activeElement===$("source")');
await check('«Открыть в YAML» stands on the object','$("source").value.slice($("source").selectionStart).startsWith("guests:")');
await press('undo-draft');await until('!busy');await press('undo-draft');await until('!busy');
await check('each form is one step back','$("source").value===state.source');

// The sign-in changed on trial: with the version before it the former sign-in works again by itself,
// also for the one who came in by the new name.
const users=JSON.stringify(`\nadmin:\n  users:\n    - username: admin\n      password_hash: "${process.env.PASSWORD_HASH}"\n`);
const signIn=async()=>{await until('!!$("auth-name")');await evaluate('fill("auth-name","admin");fill("auth-password","secret");$("login").click()');await until('!$("auth")&&!refreshing&&!busy');};
await evaluate(`setSource(state.source+${users});await preview();ours.flush()`);await press('on-trial');await press('apply');await evaluate('answer(true)');
await signIn();await press('take-back');await until('state.admin.mode==="token"&&!$("auth")&&!busy');
await check('the former token is taken again','!$("notice")&&$("source").value.includes("password_hash")');

// The sign-in changed from the page: it says who can come in, and asks for them once.
await evaluate(`setSource(state.source+${users});await preview();ours.flush()`);await press('apply');
await check('a change of the sign-in is asked about',said('Смогут войти по имени и паролю: admin','ask'));
await evaluate('answer(true)');await until('!!$("auth-name")');
await check('the page stays under the form','!$("config").hidden&&$("source").value.includes("password_hash")');
await signIn();
await check('signed in at the first try','state.admin.mode==="users"');

// The configuration a draft was started from outlives a reload, not a sign-out.
const kept='JSON.stringify({...sessionStorage}).includes("written by hand")';
await evaluate('setSource(state.source+"# mine\\n")');await send('Page.reload');await delay(400);await until('typeof state!=="undefined"&&!!state&&!refreshing');
await check('a reload keeps the draft',`$("source").value.endsWith("# mine\\n")&&${kept}`);
await evaluate('$("logout").click();ours.flush();answer(true)');await until('!!$("auth-name")');
await check('signing out leaves nothing of it in the tab',`!${kept}`);
await send('Page.reload');await delay(400);await until('!!$("auth-name")');
await check('nor does leaving the page after it',`!${kept}`);

assert.deepEqual(errors,[],'uncaught browser exceptions');
await fs.writeFile(root+'/trial-results.json',JSON.stringify({checks,failed},null,2));
assert.deepEqual(failed,[],'failed checks');
console.log(`PASS ${checks.length} browser checks; artifacts: ${root}`);ws.close();
