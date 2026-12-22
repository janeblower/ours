// The documentation site: `npm ci && npm run build` in docs/, the site lands in docs/.vitepress/dist.
// English is docs/, Russian is docs/ru/. The pages are written to be read on GitHub; the
// markdown rule below adapts them, the sidebar follows NAV.
import fs from 'node:fs'
import path from 'node:path'
import { fileURLToPath } from 'node:url'
import { defineConfig, type DefaultTheme } from 'vitepress'

const REPO = 'https://github.com/janeblower/ours'
const DOCS = fileURLToPath(new URL('..', import.meta.url)).replace(/\/$/, '')
const ROOT = path.dirname(DOCS)
const EXCLUDE = ['README.md', 'ru/README.md', 'superpowers/**', 'architecture/debt.md', 'ru/architecture/debt.md']

// A README is its directory's index, and so is a page next to a directory of the same name that
// has none: MkDocs served both at dir/.
function route(rel: string) {
  const dir = rel.replace(/\.md$/, '')
  if (fs.existsSync(path.join(DOCS, dir)) && !fs.existsSync(path.join(DOCS, dir, 'README.md'))) return dir + '/index.md'
  return rel.replace(/(^|\/)README\.md$/, '$1index.md')
}

const onSite = (file: string) => {
  const rel = path.relative(DOCS, file).split(path.sep).join('/')
  return file.endsWith('.md') && !rel.startsWith('..') && !rel.startsWith('superpowers/') &&
    !rel.includes('node_modules/') && !EXCLUDE.includes(rel) && fs.existsSync(file)
}

// The site has its own language switch.
const LANGUAGE_LINE = /^(English \| \[Русский\]\([^)]*\)|\[English\]\([^)]*\) \| Русский)[ \t]*\n/m
// tests/docs.rs skips blocks marked ```yaml fragment; the site shows them as plain yaml.
const FRAGMENT = /^(\s*```\w+) fragment[ \t]*$/gm
const SNIPPET = /^--8<-- "([^"]+)"$/gm
const LINK = /\]\(([^)\s#]+)(#[^)\s]*)?\)/g
// A row of the table of what needs what: both cells are lists of build.toml keys.
const NEEDS_ROW = /^\|((?: *`[\w.-]+`,?)+) *\|((?: *`[\w.-]+`,?)+) *\|$/gm
const KEY = /`([\w.-]+)`/g
const PICKER = '<div class="ours-picker" markdown>'

function needs(markdown: string) {
  const out: Record<string, string[]> = {}
  for (const [, keys, wanted] of markdown.matchAll(NEEDS_ROW)) {
    for (const [, key] of keys.matchAll(KEY)) (out[key] ??= []).push(...[...wanted.matchAll(KEY)].map((m) => m[1]))
  }
  return out
}

function adapt(src: string, file: string) {
  src = src.replace(LANGUAGE_LINE, '').replace(FRAGMENT, '$1')
  src = src.replace(SNIPPET, (_, name) => fs.readFileSync(path.join(ROOT, name), 'utf8').replace(/\n$/, ''))
  if (src.includes(PICKER)) {
    const data = JSON.stringify(needs(src)).replace(/&/g, '&amp;').replace(/"/g, '&quot;')
    src = src.replace(PICKER, `<div class="ours-picker" markdown data-needs="${data}">`)
  }
  const here = path.dirname(file)
  return src.replace(LINK, (all, target: string, anchor = '') => {
    if (target.includes('://') || target.startsWith('/') || target.startsWith('mailto:')) return all
    const full = path.resolve(here, decodeURI(target))
    if (onSite(full)) return `](/${route(path.relative(DOCS, full))}${anchor})`
    if (!full.startsWith(ROOT + path.sep) || !fs.existsSync(full)) return all
    // Sources, other files of the repository and pages kept off the site stay on GitHub.
    const kind = fs.statSync(full).isDirectory() ? 'tree' : 'blob'
    return `](${REPO}/${kind}/master/${path.relative(ROOT, full)}${anchor})`
  })
}

// GitHub's anchors, Cyrillic included: the pages link to each other by them.
const slugify = (s: string) => s.trim().toLowerCase().replace(/[^\p{L}\p{M}\p{N}\p{Pc} -]/gu, '').replace(/ /g, '-')

// The sidebar: [English title, Russian title, entries] is a group, a path is a page titled by its
// heading, "dir/" stands for the pages of that directory, its README first.
type Nav = string | [string, string, Nav[] | string]
const NAV: [string, string, Nav[]][] = [
  ['Get started', 'Начало', ['index.md', 'usage/install.md', 'usage/first-config.md']],
  ['Guides', 'Руководства', [
    'usage/examples/',
    ['Coming from sing-box / Xray', 'Переход с sing-box / Xray', 'usage/migration.md'],
    'usage/dashboard.md', 'usage/build.md', 'usage/troubleshooting.md', 'usage/limitations.md',
  ]],
  ['Reference', 'Справочник', [
    ['Configuration', 'Конфигурация', [
      'usage/config/README.md', 'usage/config/inbounds.md', 'usage/config/outbounds.md',
      'usage/config/groups.md',
      ['Routing', 'Маршрутизация', 'usage/config/route/'],
      ['Subscriptions', 'Подписки', 'usage/config/subscriptions/'],
      'usage/config/rule-sets.md', 'usage/config/http-clients.md', 'usage/config/certificate.md',
      'usage/config/log.md', 'usage/config/cache.md', 'usage/config/ntp.md', 'usage/config/reload.md',
      'usage/config/runtime.md', 'usage/config/network-namespaces.md',
    ]],
    ['DNS', 'DNS', [
      'usage/config/dns/README.md', 'usage/config/dns/upstreams.md',
      ...['udp', 'tcp', 'dot', 'https', 'quic', 'h3', 'local', 'hosts', 'mdns'].map((name) => `usage/config/dns/upstreams/${name}.md`),
      'usage/config/dns/rules.md', 'usage/config/dns/fakeip.md', 'usage/config/adblock.md',
    ]],
    ['Protocols', 'Протоколы', 'usage/protocols/'],
    ['Transports', 'Транспорты', 'usage/transports/'],
    ['Shared blocks', 'Общие блоки', 'usage/blocks/'],
    ['Tools', 'Инструменты', ['usage/cli.md', 'usage/config/admin.md']],
  ]],
  ['Internals', 'Устройство', [
    'architecture/README.md', 'architecture/layers.md', 'architecture/data-path.md',
    ['Kernel', 'Ядро', 'architecture/kernel/'],
    ['Module contract', 'Контракт модуля', 'architecture/contract/'],
    ['Configuration', 'Конфигурация', 'architecture/config/'],
    ['Modules', 'Модули', 'architecture/modules/'],
    ['Crates', 'Крейты', 'architecture/crates/'],
    ['Libraries', 'Библиотеки', 'architecture/libs/'],
    'architecture/build.md',
    ['Testing', 'Тестирование', ['architecture/testing.md', 'architecture/testing/']],
    ['How-to', 'Как сделать', 'architecture/how-to/'],
    ['Differences', 'Отличия', 'architecture/differences/'],
  ]],
]

// In the sidebar, under "Transports" or "Shared blocks", the word is noise: "The `ws` transport" is `ws`.
const SECTION_WORD = /^(?:The |Транспорт |Блок )?(`[^`]+`)(?: transport| block)?(.*)$/

function sidebar(lang: string): DefaultTheme.SidebarItem[] {
  const prefix = lang === 'ru' ? 'ru/' : ''
  const link = (page: string) => '/' + route(prefix + page).replace(/(^|\/)index\.md$/, '$1').replace(/\.md$/, '')
  const title = (page: string) => {
    let h1 = fs.readFileSync(path.join(DOCS, prefix, page), 'utf8').match(/^# (.+)$/m)?.[1] ?? page
    if (/usage\/(transports|blocks)\/(?!README)/.test(page)) h1 = h1.replace(SECTION_WORD, '$1$2')
    return h1.replace(/`/g, '')
  }
  const listing = (dir: string) => fs.readdirSync(path.join(DOCS, prefix, dir))
    .filter((name) => name.endsWith('.md')).sort().sort((a, b) => +(a !== 'README.md') - +(b !== 'README.md'))
    .map((name) => dir + name)
  const pages = (items: Nav[]): DefaultTheme.SidebarItem[] => items.flatMap((item) => {
    if (typeof item !== 'string') {
      const [en, ru, inner] = item
      const text = lang === 'ru' ? ru : en
      if (typeof inner === 'string' && inner.endsWith('.md')) return [{ text, link: link(inner) }]
      const list = typeof inner === 'string' ? listing(inner) : inner.flatMap((i) => (typeof i === 'string' && i.endsWith('/') ? listing(i) : [i]))
      const index = typeof list[0] === 'string' && /(README|index)\.md$/.test(list[0]) ? (list.shift() as string) : undefined
      return [{ text, link: index && link(index), collapsed: true, items: pages(list) }]
    }
    return item.endsWith('/') ? listing(item).map((page) => ({ text: title(page), link: link(page) })) : [{ text: title(item), link: link(item) }]
  })
  return NAV.map(([en, ru, items]) => ({ text: lang === 'ru' ? ru : en, items: pages(items) }))
}

function theme(lang: string): DefaultTheme.Config {
  const ru = lang === 'ru'
  const prefix = ru ? '/ru/' : '/'
  const groups = sidebar(lang)
  return {
    nav: [
      { text: groups[0].text!, link: prefix, activeMatch: `^${prefix}(usage/(install|first-config))?$` },
      { text: groups[1].text!, link: `${prefix}usage/examples/`, activeMatch: `^${prefix}usage/(examples|migration|dashboard|build|troubleshooting|limitations)` },
      { text: groups[2].text!, link: `${prefix}usage/config/`, activeMatch: `^${prefix}usage/(config|protocols|transports|blocks|cli)` },
      { text: groups[3].text!, link: `${prefix}architecture/`, activeMatch: `^${prefix}architecture/` },
    ],
    sidebar: { [`${prefix}architecture/`]: groups.slice(3), [prefix]: groups.slice(0, 3) },
    outline: { level: [2, 3], label: ru ? 'На странице' : 'On this page' },
    editLink: {
      pattern: `${REPO}/edit/master/docs/:path`,
      text: ru ? 'Изменить страницу' : 'Edit this page',
    },
    ...(ru && {
      docFooter: { prev: 'Назад', next: 'Дальше' },
      darkModeSwitchLabel: 'Тема',
      lightModeSwitchTitle: 'Светлая тема',
      darkModeSwitchTitle: 'Тёмная тема',
      sidebarMenuLabel: 'Меню',
      returnToTopLabel: 'Наверх',
      langMenuLabel: 'Язык',
      skipToContentLabel: 'К содержимому',
      notFound: { title: 'Страница не найдена', quote: '', linkText: 'На главную' },
    }),
  }
}

export default defineConfig({
  base: '/ours/',
  title: 'ours',
  description: 'A proxy kernel for Linux servers and routers.',
  cleanUrls: true,
  srcExclude: EXCLUDE,
  rewrites: route,
  head: [
    ['link', { rel: 'icon', href: '/ours/favicon.svg', type: 'image/svg+xml' }],
    ['link', { rel: 'preconnect', href: 'https://fonts.googleapis.com' }],
    ['link', { rel: 'stylesheet', href: 'https://fonts.googleapis.com/css2?family=IBM+Plex+Sans:wght@400;500;600&family=JetBrains+Mono:wght@400;600&display=swap' }],
    // Until the reader picks a language with the switch (the theme remembers it), the site follows
    // the browser's interface language: navigator.languages often starts with en-US in a Russian
    // browser, so it only breaks a tie.
    ['script', {}, `(() => {
  let chosen;
  try { chosen = localStorage.getItem("ours.language"); } catch (e) { return; }
  if (chosen) return;
  const root = "/ours/";
  const path = location.pathname;
  if (!path.startsWith(root)) return;
  const here = path.startsWith(root + "ru/") || path === root + "ru" ? "ru" : "en";
  const tags = [Intl.DateTimeFormat().resolvedOptions().locale, ...(navigator.languages || [navigator.language])];
  const want = tags.map((tag) => String(tag).slice(0, 2).toLowerCase()).find((lang) => lang === "ru" || lang === "en") || "en";
  if (want === here) return;
  const rest = here === "ru" ? path.slice((root + "ru/").length) : path.slice(root.length);
  location.replace((want === "ru" ? root + "ru/" : root) + rest + location.search + location.hash);
})();`],
  ],
  locales: {
    root: { label: 'English', lang: 'en', themeConfig: theme('en') },
    ru: { label: 'Русский', lang: 'ru', description: 'Прокси-ядро для Linux-серверов и роутеров.', themeConfig: theme('ru') },
  },
  themeConfig: {
    logo: { light: '/logo.svg', dark: '/logo-dark.svg', alt: 'ours' },
    siteTitle: false,
    socialLinks: [{ icon: 'github', link: REPO }],
    search: {
      provider: 'local',
      options: {
        locales: {
          ru: {
            translations: {
              button: { buttonText: 'Поиск', buttonAriaLabel: 'Поиск' },
              modal: { noResultsText: 'Ничего не найдено', resetButtonTitle: 'Сбросить', backButtonTitle: 'Закрыть', displayDetails: 'Подробнее',
                footer: { selectText: 'выбрать', navigateText: 'перейти', closeText: 'закрыть' } },
            },
          },
        },
      },
    },
    footer: { message: 'GPL-3.0-or-later' },
  },
  // MkDocs served page.md at page/: links to the old site keep working.
  buildEnd({ outDir }) {
    for (const file of fs.readdirSync(outDir, { recursive: true, encoding: 'utf8' })) {
      if (!file.endsWith('.html') || /(^|\/)(index|404)\.html$/.test(file)) continue
      const name = path.basename(file, '.html')
      if (fs.existsSync(path.join(outDir, file.slice(0, -5), 'index.html'))) continue
      fs.mkdirSync(path.join(outDir, file.slice(0, -5)), { recursive: true })
      fs.writeFileSync(path.join(outDir, file.slice(0, -5), 'index.html'),
        `<!DOCTYPE html><meta charset="utf-8"><link rel="canonical" href="../${name}">` +
        `<script>location.replace("../${name}" + location.search + location.hash)</script>` +
        `<meta http-equiv="refresh" content="0; url=../${name}">`)
    }
  },
  markdown: {
    anchor: { slugify },
    config(md) {
      md.core.ruler.before('normalize', 'ours_adapt', (state) => {
        const file = state.env?.realPath ?? state.env?.path
        if (file) state.src = adapt(state.src, file)
      })
    },
  },
})
