// The parts of the page that need no browser: reading what people paste, numbers and words, the
// comparison of two texts, the editing of YAML, and the translation of every text in the sources.
// The argument is the language, `ru` or `en`.
import assert from 'node:assert/strict';
import fs from 'node:fs';
import test from 'node:test';

const lang = process.argv[2] || 'ru';
globalThis.window = { localStorage: { getItem: () => lang } };
globalThis.document = { documentElement: {} };
const src = new URL('../../app/ui/web/src/', import.meta.url), part = name => import(new URL(name, src));
const { bytes, duration, isAddress, target, tokenOf, visible } = await part('util.ts');
const { EN, counted } = await part('i18n.ts');
const { prefs } = await part('persist.ts');
const { diff, parts, undone } = await part('diff.ts');
const { indentAt, pathKeys, sections, shift } = await part('yaml-edit.ts');
const { ink, inked } = await part('yaml-ink.ts');
const { readVless } = await part('vless-link.ts');

test('a token is found in whatever was pasted', () => {
  for (const text of ['abc123', ' abc\n123 ', '#token=abc123', 'Dashboard: http://127.0.0.1:9090/#token=abc123 (keep it)', 'http://127.0.0.1:9090/#token=abc123&x=1'])
    assert.equal(tokenOf(text), 'abc123', text);
});

test('an address is read as people write it', () => {
  const read = text => { const t = target(text); return t && `${t.host} ${t.port} ${t.given}`; };
  for (const [text, want] of [
    ['example.org', 'example.org 443 false'], ['example.org:8443', 'example.org 8443 true'],
    ['https://user:pw@example.org/page?q=a:1#x', 'example.org 443 false'], ['http://example.org', 'example.org 80 false'],
    ['192.0.2.7:53', '192.0.2.7 53 true'], ['2001:db8::1', '[2001:db8::1] 443 false'], ['[2001:db8::1]:853', '[2001:db8::1] 853 true'],
    ['пример.рф', 'xn--e1afmkfd.xn--p1ai 443 false'], ['example.org:0', null], ['example.org:70000', null], ['two words', null], ['', null],
  ]) assert.equal(read(text), want, text);
  for (const [text, want] of [['10.0.0.41', true], ['10.0.0.256', false], ['2001:db8::1', true], ['laptop', false]]) assert.equal(isAddress(text), want, text);
});

test('numbers, units and words', () => {
  const ru = lang === 'ru';
  const cases = [
    [bytes(0), '0 Б', '0 B'], [bytes(1023), '1023 Б', '1023 B'], [bytes(1536), '1,5 КиБ', '1.5 KiB'], [bytes(5 * 1024 ** 4), '5,0 ТиБ', '5.0 TiB'],
    [duration(1500), '1,5 с', '1.5 s'], [duration(65e3), '1 мин 05 с', '1 min 05 s'], [duration(26 * 3600e3), '1 д 2 ч', '1 d 2 h'],
    ...[[1, '1 правило', '1 rule'], [3, '3 правила', '3 rules'], [11, '11 правил', '11 rules'], [22, '22 правила', '22 rules']].map(([n, ...want]) => [counted(n, ...(ru ? ['правило', 'правила', 'правил'] : ['rule', 'rules', 'rules'])), ...want]),
  ];
  for (const [got, inRu, inEn] of cases) assert.equal(got, ru ? inRu : inEn);
  assert.equal(visible('a\u202eb\u200b'), 'a⟨U+202E⟩b⟨U+200B⟩');
  assert.equal(visible('a\\u{202e}b'), 'a⟨U+202E⟩b');
});

test('what a browser refuses to store lasts while the page is open', () => {
  prefs.set('host', 'vpn.example.com');
  assert.equal(prefs.get('host'), 'vpn.example.com');
  prefs.del('host');
  assert.equal(prefs.get('host'), lang);
});

test('a comparison rebuilds both texts', () => {
  let seed = 7;
  const pick = n => (seed = seed * 48271 % 2147483647) % n, text = () => Array.from({ length: pick(9) }, () => 'abc'[pick(3)]).join('\n');
  for (let i = 0; i < 3000; i++) {
    const a = text(), b = text(), rows = diff(a, b), side = sign => rows.filter(r => r[0] !== sign).map(r => r[1]).join('\n');
    assert.deepEqual([side('+'), side('-')], [a, b], `case ${i}`);
    assert.deepEqual(rows.filter(r => r[2]).map(r => r[2]), a.split('\n').map((_, n) => n + 1), `case ${i}`);
    assert.deepEqual(parts(rows).flatMap(p => p.rows || p.fold), rows, `case ${i}`);
  }
  const signs = diff('a: 1\nb: 2\nc: 3', 'a: 1\nb: 4\nc: 3').map(r => r[0]).join('');
  assert.equal(signs, ' -+ ');
});

test('what a draft takes back of another hand is told from its own edits', () => {
  const base = 'a: 1\nb: 2\nc: 3', active = 'a: 1\nb: 2\nnew: 1';
  assert.deepEqual(undone(base, active, 'a: 9\nb: 2\nc: 3'), { lost: [[3, 'new: 1']], back: ['c: 3'] });
  assert.deepEqual(undone(base, active, 'a: 9\nb: 2\nnew: 1'), { lost: [], back: [] });
});

test('the keys of the YAML field and the paths of objects', () => {
  const press = (text, start, end, back) => { const c = shift(text, start, end, back); return [text.slice(0, c.from) + c.insert + text.slice(c.to), c.start, c.end]; };
  assert.deepEqual(press('a\nb', 1, 1), ['a  \nb', 3, 3]);
  assert.deepEqual(press('a\nb\nc', 0, 4), ['  a\n  b\nc', 2, 8]);
  assert.deepEqual(press('  a\n b', 4, 6, true), ['  a\nb', 4, 5]);
  assert.equal(indentAt('a:\n    b: 1', 11), '    ');
  assert.deepEqual(pathKeys('outbounds.my.server'), ['outbounds', 'my.server']);
  assert.deepEqual(pathKeys('dns.upstreams.isp.v6'), ['dns', 'upstreams', 'isp.v6']);
  assert.deepEqual(pathKeys('route.rules[12]'), ['route', 'rules', 12]);
  assert.deepEqual(sections('# x\nlog:\n  level: info\n\nroute: {'), [{ name: 'log', line: 2 }, { name: 'route', line: 5 }]);
});

test('a vless link becomes an outbound, or says what is wrong', () => {
  const id = '00000000-0000-4000-8000-000000000001', link = `vless://${id}@198.51.100.10:443?security=reality&pbk=KEY&sid=0a&sni=www.example.com&flow=xtls-rprx-vision#My%20server`;
  assert.deepEqual(readVless(link), {
    name: 'My server', about: '198.51.100.10:443 · REALITY · www.example.com',
    block: { vless: { server: '198.51.100.10:443', uuid: id, flow: 'xtls-rprx-vision', tls: { sni: 'www.example.com', utls: { fingerprint: 'chrome' }, reality: { public_key: 'KEY', short_id: '0a' } } } },
  });
  for (const bad of ['', 'vmess://x', link + ' x', link.replace(id, 'short'), link.replace(id, '%zz'), link.replace(':443', ''), link.replace('&pbk=KEY', ''), link + '\n' + link, link.replace('security=reality', 'type=xhttp')])
    assert.throws(() => readVless(bad), e => !(e instanceof URIError) && !(e instanceof TypeError), bad);
});

test('every text of the page is translated, and every translation used', () => {
  const texts = new Set(), left = [];
  // The text of a template from its opening quote, with {} for the values, and where it ends.
  const template = (code, i) => {
    let key = '';
    while (code[++i] !== '`') {
      if (!code.startsWith('${', i)) { key += code[i]; continue; }
      key += '{}'; i++;
      for (let depth = 1; depth;) { const c = code[++i]; if (c === '`') i = template(code, i).end; else if (c === '{') depth++; else if (c === '}') depth--; }
    }
    return { key, end: i };
  };
  for (const file of fs.readdirSync(src, { recursive: true }).filter(f => /\.tsx?$/.test(f) && !f.startsWith('i18n'))) {
    const code = fs.readFileSync(new URL(file, src), 'utf8').replace(/^\s*(\/\/|\/?\*).*$|\/\*.*?\*\/|\s\/\/ .*$/gm, '');
    const outside = code.replace(/\bT\(\s*(["'])((?:(?!\1)[^\\]|\\.)*)\1,?\s*\)/g, (_, quote, text) => { texts.add(text.replaceAll('\\' + quote, quote)); return 'T()'; });
    for (const m of code.matchAll(/\bT`/g)) texts.add(template(code, m.index + 1).key);
    // A line that asks for the language itself needs no T.
    left.push(...outside.replace(/\bT`(?:[^`$]|\$(?!\{)|\$\{(?:[^{}`]|\{[^{}]*\}|`[^`]*`)*\})*`/g, '').split('\n').filter(l => /[а-яё]/i.test(l) && !l.includes('LANG === "ru"')).map(l => `${file}: ${l.trim().slice(0, 100)}`));
  }
  assert.ok(texts.size > 1000, `only ${texts.size} texts were found`);
  assert.deepEqual([...texts].filter(t => /[а-яё]/i.test(t) && !Object.hasOwn(EN, t)), [], 'no English');
  assert.deepEqual(left, [], 'Russian outside T');
  assert.deepEqual(Object.keys(EN).filter(t => !texts.has(t)), [], 'translations of nothing');
});

test('the parts of YAML are told apart', () => {
  // `k‹key› s‹string› l‹literal› m‹mark› n‹comment›`, the rest as it is.
  const seen = text => inked(text).replace(/<span class="y-(.)\w*">(.*?)<\/span>/g, '$1‹$2›').replace(/&quot;/g, '"').replace(/&#39;/g, "'").replace(/&lt;/g, '<').replace(/&amp;/g, '&');
  for (const [text, want] of [
    ['listen: 127.0.0.1:9090 # here', 'k‹listen›: 127.0.0.1:9090 n‹# here›'],
    ['port: 443', 'k‹port›: l‹443›'], ['on: true', 'k‹on›: l‹true›'], ['timeout: 5m', 'k‹timeout›: 5m'], ['url: http://a.example/#b', 'k‹url›: http://a.example/#b'],
    ['- match: {user: [alice, "b: c"], port: 53}', '- k‹match›: {k‹user›: [alice, s‹"b: c"›], k‹port›: l‹53›}'],
    ['- [a,', '- [a,'], ['"a b": \'it\'\'s\'', 'k‹"a b"›: s‹\'it\'\'s\'›'], ['x: "a\\"b" # c', 'k‹x›: s‹"a\\"b"› n‹# c›'],
    ['a: &one !!str b', 'k‹a›: m‹&one› m‹!!str› b'], ['<<: *one', 'k‹<<›: m‹*one›'], ["- '||ads.example^'", "- s‹'||ads.example^'›"],
    ['- key: |-\n    a: 1\n\n    # b\n  next: 1', '- k‹key›: m‹|-›\ns‹    a: 1›\n\ns‹    # b›\n  k‹next›: l‹1›'],
    ['a: "one\n  two: 2"\nb: 2', 'k‹a›: s‹"one›\ns‹  two: 2"›\nk‹b›: l‹2›'],
  ]) assert.equal(seen(text), want, text);
});

test('the colours keep every character of a text, also of a broken one', () => {
  const plain = html => html.replace(/<\/?span[^>]*>/g, '').replace(/&(amp|lt|gt|quot|#39);/g, (_, n) => ({ amp: '&', lt: '<', gt: '>', quot: '"', '#39': "'" })[n]);
  const bits = ['a', ' ', '  ', ':', ': ', '#', ' #', '"', "'", '\\', '[', ']', '{', '}', ',', '|', '>', '-', '- ', '&', '*', '!', '1', '<b>', '\n', '\t', 'я'];
  let seed = 7;
  const pick = n => (seed = seed * 48271 % 2147483647) % n;
  for (let i = 0; i < 20000; i++) {
    const text = Array.from({ length: pick(24) }, () => bits[pick(bits.length)]).join(''), rows = ink(text);
    assert.equal(plain(rows.join('\n')), text);
    assert.equal(rows.length, text.split('\n').length);
    assert.ok(!/<(?!\/?span)/.test(rows.join('')), text);
  }
});
