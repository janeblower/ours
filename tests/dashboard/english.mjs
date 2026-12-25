// Every section in English on a phone 390 px wide: no word of Russian is left on the page or in what a
// screen reader reads, and nothing scrolls sideways. The configuration fills every section.
import { openPage } from './page.mjs';

const page = await openPage('english', { width: 390, height: 844, mobile: true, lang: 'en' }), { evaluate, until, check, click } = page;
// The texts of the page, hidden and read aloud ones included.
const russian = `(l=>!l.length||[...new Set(l)].slice(0,10))((()=>{
  const out=[],walk=document.createTreeWalker(document.body,NodeFilter.SHOW_ELEMENT|NodeFilter.SHOW_TEXT);
  for(let n;n=walk.nextNode();){
    if((n.nodeType===3?n.parentElement:n).closest('script,style'))continue;
    for(const t of n.nodeType===3?[n.data]:['title','aria-label','aria-valuetext','placeholder','alt'].map(a=>n.getAttribute(a)))if(/[а-яё]/i.test(t||''))out.push(t.trim().slice(0,60));
  }
  return out;
})())`;
const fits = '(w=>document.documentElement.scrollWidth<=w||[document.documentElement.scrollWidth,w])(document.documentElement.clientWidth)';
const look = async where => { await check(`${where}: in English`, russian); await check(`${where}: as wide as the screen`, fits); };

await check('the language of the document is told', 'document.documentElement.lang==="en"');
for (const [name, ready] of [['overview', '$("traffic").querySelector(".sums")'], ['config', '$("graph-legend")'], ['connections', 'document.querySelector("#connection-rows [data-detail]")'], ['events', 'state.events.length'], ['clients', 'document.querySelector("[data-client]")']]) {
  await evaluate(`tab("${name}")`); await until(`!refreshing&&${ready}`);
  await look(name);
}
await click('[data-links]'); await until('$("client-result")'); await look('a link of a client');
await click('#client-result .x');
await evaluate('tab("connections")');
await click('#connection-filters'); await look('the filters'); await click('#filter-menu .primary');
await click('#connection-rows [data-detail]'); await until('$("connection-detail")'); await look('a connection'); await click('#connection-detail .x');
await evaluate('tab("config");configView(true);setSource(state.source.replace("level: debug","level: info"));await preview();ours.flush()');
await until('!busy&&!off("apply")'); await look('a draft');
await evaluate('setSource(state.source.replace("level: debug","lvel: debug"));await preview().catch(()=>{});ours.flush()'); await look('an error of a draft');
await evaluate('setSource(state.source);await syncDraft()');
await click('#add'); await look('what can be added'); await page.press('Escape');
await evaluate('tab("adblock")');
for (const name of ['stats', 'log', 'lists', 'clients', 'settings']) { await click(`#ab-tab-${name}`); await until('$("ab-panel").textContent'); await look(`adblock ${name}`); }
await click('.tabbar button:last-child'); await until('document.querySelector(".sheet")'); await look('the menu');
page.finish();
