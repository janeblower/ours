// The page overtaken by another hand, by its own user or by time: a step back to a draft does not
// hide another's change, a late answer does not bring back what was dropped, a trial that ends
// without the page returns the change to the draft, another language asks about an unsaved text.
// DASHBOARD_URL_FILE contains the locally printed URL of a fresh `run … --dashboard` with the
// test_admin config. Requires a running Chromium, its address in CDP_URL. Never prints the URL/token.
import { openPage } from './page.mjs';

const page = await openPage('overtaken'), { evaluate, until, check, click, says } = page;
const loaded = () => until('typeof state!=="undefined"&&state&&!refreshing');
const theirs = async line => { await evaluate(`await api("apply",{source:state.source+${JSON.stringify(line + '\n')}});await refresh(true)`); await until(`state.source.includes(${JSON.stringify(line)})`); };
const warned = 'Черновик отменит чужую правку';
await evaluate('tab("config");configView(true)');

// By a reset and back.
await evaluate('setSource(state.source+"# mine\\n")'); await until('ours.store.draftBase()===state.revision');
await theirs('# theirs');
await check('a draft from before another\'s change is warned of', says('#check-note', warned));
await click('#reset-draft'); await until('!busy&&$("source").value===state.source');
await click('#undo-draft'); await until('!busy&&$("source").value.includes("# mine")');
await check('and still is after a reset is undone', says('#check-note', warned));
await click('#apply');
await check('it is asked about', says('#ask', 'Отменить чужую правку?', '# theirs'));
await click('#ask-no'); await click('#reset-draft'); await until('!busy&&$("source").value===state.source');

// By a step back over an applied edit.
const edit = async () => { await evaluate('ours.store.setDraft(state.source+"# edit\\n");await syncDraft()'); await click('#apply'); await until('!busy&&!refreshing&&state.source.includes("# edit")'); };
await edit();
await click('#undo-draft'); await until('!busy&&!$("source").value.includes("# edit")');
await check('a step back over one\'s own change is no warning', `(t=>t.includes("Проверено")&&!t.includes("${warned}")||t)($("check-note").textContent)`);
await click('#apply'); await until('!busy&&!refreshing&&!state.source.includes("# edit")');
await edit();
await theirs('# also theirs');
await click('#undo-draft'); await click('#ask-yes'); await until('!busy&&!$("source").value.includes("# edit")');
await click('#show-details');
await check('over another\'s, it names their lines and not one\'s own', '(t=>t.includes("# also theirs")&&!t.includes("# edit")||t)(document.querySelector(".overwritten")?.textContent??"no warning")');
await click('#reset-draft'); await until('!busy&&$("source").value===state.source');

// An answer to a check comes after the draft was dropped.
await evaluate(`window.__fetch=fetch;window.__late=null;window.fetch=(url,...rest)=>url.endsWith("/preview")?new Promise(done=>{window.__late=()=>done(__fetch(url,...rest));}):__fetch(url,...rest);
  setSource(state.source.replace("  B:\\n","  phantom:\\n    direct:\\n  B:\\n"));void preview();ours.flush()`);
await until('!!__late'); await click('#reset-draft'); await until('!busy');
await evaluate('window.fetch=__fetch;__late();for(let i=0;i<20;i++){await new Promise(r=>setTimeout(r,20));}ours.flush()');
await check('a late answer does not show the dropped draft', '!$("preview-result")&&!draftConfig.outbounds.some(o=>o.tag==="phantom")&&!$("check-note")?.textContent');

// A trial that ends while the page is away.
await evaluate('setSource(state.source+"# on trial\\n");await preview();await ours.store.apply({confirm:10})');
await until('!!state.confirm&&!refreshing&&state.source.includes("# on trial")');
await evaluate('location.href="/api/v1/status"');
await new Promise(r => setTimeout(r, 11000));
await evaluate('location.href="/"'); await loaded();
await check('its change is in the draft, and it is said', `${says('#toast', 'Вернулась прежняя версия')}===true&&!state.confirm&&$("source").value.includes("# on trial")&&!state.source.includes("# on trial")||[$("toast")?.textContent,$("source").value.slice(-40)]`);
await click('#reset-draft'); await until('!busy&&$("source").value===state.source');

// Another language reads the page anew.
await evaluate('configView(false);selectObject("outbound[B]");fill("object-source",$("object-source").value+"\\n# typed");window.__same=true');
const english = '.prefs .seg button:not(.on)';
await evaluate('tab("overview")'); await click(english);
await check('an unsaved text of an object is asked about', says('#ask', 'Отбросить правку объекта?'));
await click('#ask-no');
await check('and is there on return', '__same&&document.activeElement===$("object-source")&&$("object-source").value.endsWith("# typed")');
await click(english); await click('#ask-yes');
await check('given up, the page is read anew', 'typeof __same==="undefined"');
page.finish();
