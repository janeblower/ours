// Access for people, as someone gives and takes it: a WireGuard client and a user of vless are added
// by name, shown with a QR code, refused under a name that is taken, and removed; the file follows.
// CONFIG_FILE is the path of the running configuration, which has the endpoint `wg` with a
// `public_endpoint` and the vless inbound `links`.
import fs from 'node:fs/promises';
import assert from 'node:assert/strict';
import { openPage } from './page.mjs';

const page = await openPage('people'), { evaluate, until, check, click, says } = page;
const file = () => fs.readFile(process.env.CONFIG_FILE, 'utf8'), before = await file();
const box = tag => `[data-endpoint=${tag}]`, row = tag => `${box(tag)} [data-client=guest]`;
const add = async tag => {
  await until(`!busy&&!!document.querySelector('${box(tag)} [name=name]:enabled')`);
  await evaluate(`document.querySelector('${box(tag)} [name=name]').value='guest'`);
  await click(`${box(tag)} [type=submit]`);
};
await evaluate('tab("clients")');

for (const [tag, secret] of [['wg', 'PrivateKey = '], ['links', 'vless://']]) {
  await add(tag);
  // The namespace of the test has no address of its own to put into a link.
  if (tag === 'links') { await until('$("host-given")'); await evaluate('$("host-given").value="vpn.example.com"'); await click('#ask-yes'); }
  await check(`${tag}: what the device needs is on the screen with its QR code`, `(w=>!!w?.querySelector(".qr svg")&&w.textContent.includes(${JSON.stringify(secret)})&&w.textContent.includes("vpn.example.com")||!!w)($("client-result"))`);
  if (tag === 'wg') {
    await click('#client-result .x');
    await check('a key shown once is not lost by one press', says('#ask', 'Закрыть и потерять ключ?'));
    await click('#ask-yes');
  } else await click('#client-result .x');
  await until('!$("client-result")&&!$("ask")');
  await check(`${tag}: the client is listed`, `!!document.querySelector('${row(tag)}')`);
  const written = await file();
  assert.ok(/name: "?guest"?\n/.test(written) && written.startsWith('# written by hand'), `${tag}: the file has the client and its comment`);
  await add(tag);
  await check(`${tag}: a name that is taken is refused beside the field`, `((why,field)=>!!why&&document.activeElement===field||[why,document.activeElement.outerHTML.slice(0,80)])(document.querySelector('${box(tag)} .add-note').textContent,document.querySelector('${box(tag)} [name=name]'))`);
  assert.equal(await file(), written, `${tag}: a refusal writes nothing`);
  await evaluate(`document.querySelector('${box(tag)} [name=name]').value=''`);
  await click(`${row(tag)} [data-remove]`);
  await check(`${tag}: removing is asked about by name`, says('#ask', 'Удалить клиента guest?'));
  await click('#ask-yes');
  await until(`!busy&&!document.querySelector('${row(tag)}')`);
  await check(`${tag}: and told of`, says('#toast', 'Удалён guest'));
  assert.equal(await file(), before, `${tag}: the file is as it was`);
}
page.finish();
