// The buttons of Adblock that change the configuration and apply it at once: a rule from the query
// log, one's own rule, a switch of a list. Each is compared with the YAML that runs after it, and
// one step back undoes the last. The configuration has the DNS inbound, the rule `||ads.example^` and
// the list `extra` turned off; `ads.example` and `shop.example` were asked for.
import { openPage } from './page.mjs';

const page = await openPage('adblock'), { evaluate, until, check, click, says } = page;
const line = name => `[...document.querySelectorAll("#ab-rows tr")].find(r=>r.querySelector(".name").textContent.startsWith("${name}"))`;
// What runs: the rules, the list and nothing of the text around them.
const runs = (rules, list) => `(s=>s===${JSON.stringify(`adblock:\n  rules:\n${rules.map(r => `    - '${r}'\n`).join('')}  lists:\n    extra:\n${list}`)}||s)(state.source.slice(state.source.indexOf("adblock:")))`;
const PATH = /^ {6}path: .*\n/m;
await evaluate('tab("adblock")');
const path = PATH.exec(await evaluate('state.source'))[0], OFF = path + '      enabled: false\n';

await click('#ab-tab-log');
await until(`${line('ads.example')}&&${line('shop.example')}`);
await check('the log names the rule that blocked', `${line('ads.example')}.textContent.includes("||ads.example^")||${line('ads.example')}.textContent`);
const act = async (name, word) => {
  await until(`!busy&&!refreshing&&!${line(name)}.querySelector("button.small").disabled`);
  await evaluate(`${line(name)}.querySelector("button.small").click()`);
  await check(`${name}: what came of it is told`, says('#toast', word));
};
await act('shop.example', 'shop.example блокируется');
await check('«Заблокировать» adds a rule and applies it', runs(['||ads.example^', '||shop.example^'], OFF));
await act('ads.example', 'ads.example не блокируется');
await check('«Разблокировать» puts an exception in place of the rule', runs(['||shop.example^', '@@||ads.example^'], OFF));

await click('#ab-tab-lists');
const lists = '#ab-block .switch';
await click(lists);
await check('the switch of a list turns it on', runs(['||shop.example^', '@@||ads.example^'], path));
await check('and shows it', `document.querySelector("${lists}").checked&&!busy`);
// The next press comes while the page still reads what the last one applied, and that ends amid it.
await evaluate('window.__fetch=fetch;window.fetch=async(...a)=>{const ms=/config$/.test(a[0])?300:/preview$/.test(a[0])?700:0;await new Promise(r=>setTimeout(r,ms));return __fetch(...a);}');
await click(lists);
await check('and off', runs(['||shop.example^', '@@||ads.example^'], OFF));
await click(lists);
await check('a press right after another is not lost', runs(['||shop.example^', '@@||ads.example^'], path));
await evaluate('window.fetch=__fetch');
await click(lists);
await check('and off again', runs(['||shop.example^', '@@||ads.example^'], OFF));

const own = async text => { await until('!busy&&$("ab-rule")'); await evaluate(`fill("ab-rule",${JSON.stringify(text)})`); await click('#ab-rule-add'); };
await own('||bad.example^$nonsense');
await check('a line that is no rule is refused beside the field', says('#ab-rule-error', 'nonsense'));
// What is typed while it is added is the next one.
await evaluate('window.__fetch=fetch;window.fetch=async(...a)=>{await new Promise(r=>setTimeout(r,200));return __fetch(...a);}');
await own('||third.example^');
await evaluate('fill("ab-rule","||next.example^")');
await until('state.source.includes("third.example")&&!busy');
await check('the field keeps what was typed meanwhile', '$("ab-rule").value==="||next.example^"||$("ab-rule").value');
await evaluate('window.fetch=__fetch;fill("ab-rule","")');
await check('one\'s own rule is added', runs(['||shop.example^', '@@||ads.example^', '||third.example^'], OFF));
await click('#ab-own li:first-child button');
await check('and removed', runs(['@@||ads.example^', '||third.example^'], OFF));

await evaluate('tab("config")');
await click('#rollback'); await click('#ask-yes');
await check('one step back undoes the last of them', runs(['||shop.example^', '@@||ads.example^', '||third.example^'], OFF));
await check('nothing was written to the file by itself', '!state.saved');
page.finish();
