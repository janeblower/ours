// What the overview acts on: a subscription read from a file, a member of a group chosen by hand, a
// probe of a group, and a live connection that is closed. SUBSCRIPTION_FILE is the file of the
// subscription `work` with two servers; `choice` is a manual group and `probed` one with a probe.
import fs from 'node:fs/promises';
import { openPage } from './page.mjs';

const page = await openPage('overview'), { evaluate, until, check, click, says } = page;
const sub = '[data-sub-row=work]', file = process.env.SUBSCRIPTION_FILE;
await check('the subscription is listed with its servers', says(sub, 'work', '2 сервера'));
const links = await fs.readFile(file, 'utf8');
await fs.writeFile(file, links + links.split('\n')[0].replace(/#.*/, '#three') + '\n');
await click('[data-subscription=work]');
await check('an update tells what changed', says('#toast', 'work: 3 сервера, добавлен 1'));
await check('and the new server is an outbound', 'state.config.outbounds.some(o=>o.tag==="work/three")');

await until('document.querySelector("[data-group=choice]:enabled")');
await evaluate('(e=>{e.value="B";e.dispatchEvent(new Event("change",{bubbles:true}));})(document.querySelector("[data-group=choice]"))');
await check('a member is chosen', 'state.groups.find(g=>g.tag==="choice").tcp==="B"&&document.querySelector("[data-group=choice]").value==="B"');
await click('[data-probe=probed]');
await check('a probe is told of', says('#toast', 'Группа probed проверена'));
await check('and its delays are shown', '(t=>t.length===2&&t.every(x=>/\\d мс/.test(x))||t)([...document.querySelectorAll("[data-group-row=probed] .lat a")].map(a=>a.textContent))');

await evaluate('tab("connections")');
// Not just the first open one: another connection may end before its button is there.
const open = 'state.connections.find(c=>c.inbound==="local"&&!c.closed)';
await until(open);
const live = await evaluate(`${open}.id`);
await click(`[data-detail="${live}"]`);
await click('[data-close]');
await check('a connection is closed', says('#toast', 'Соединение закрыто'));
await check('and is history', 'state.connections.filter(c=>c.inbound==="local").every(c=>c.closed&&c.reason==="dashboard")||state.connections');
page.finish();
