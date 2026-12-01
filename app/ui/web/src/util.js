import { LANG, T } from './i18n.js';

export const esc = v => String(v ?? '').replace(/[&<>"']/g, c => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' })[c]);
export const list = value => value == null ? [] : Array.isArray(value) ? value : [value];
export const num = n => Number(n || 0).toLocaleString(LANG);

export function bytes(n) {
  if (n < 1024) return Math.round(n) + ' B';
  const units = ['KiB', 'MiB', 'GiB'];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < 2);
  return n.toFixed(1) + ' ' + units[i];
}

export function duration(ms) {
  const s = Math.floor(ms / 1000), m = Math.floor(s / 60), h = Math.floor(m / 60), pad = n => String(n).padStart(2, '0');
  return s < 10 ? (ms / 1000).toLocaleString(LANG, { minimumFractionDigits: 1, maximumFractionDigits: 1 }) + T('с')
    : s < 60 ? s + T('с') : m < 60 ? T`${m}м ${pad(s % 60)}с` : h < 24 ? T`${h}ч ${pad(m % 60)}м` : T`${Math.floor(h / 24)}д ${h % 24}ч`;
}

export function download(text, name) {
  const url = URL.createObjectURL(new Blob([text], { type: 'application/yaml' }));
  const a = document.createElement('a');
  a.href = url; a.download = name; a.click();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const copy = text => navigator.clipboard?.writeText(text);
export const inView = e => { const r = e.getBoundingClientRect(); return r.bottom > 0 && r.top < innerHeight; };
