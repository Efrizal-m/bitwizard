// Everything that is in an item, for the web vault and the extension's popup.
import { h, formatTime } from './dom.js';
import { formerPasswords } from './former-passwords.js';
import { codeNow, liveCode } from './live-code.js';
import { copyButton, hiddenSecret } from './secrets.js';

/** Only web addresses become links; anything else, such as javascript:, stays text. */
function safeLink(uri) {
  try {
    const url = new URL(/^[a-z][a-z0-9+.-]*:/i.test(uri) ? uri : `https://${uri}`);
    return url.protocol === 'https:' || url.protocol === 'http:' ? url.href : null;
  } catch {
    return null;
  }
}

function line(label, value, ...actions) {
  return h('div', { class: 'line' }, h('dt', {}, label),
    h('dd', {}, h('div', { class: 'value' }, value), h('div', { class: 'tools' }, actions)));
}

function secretLine(app, label, secret, remarks) {
  const { value, buttons } = hiddenSecret(app, label, secret);
  return h('div', { class: 'line' }, h('dt', {}, label), h('dd', {}, value, h('div', { class: 'tools' }, buttons), remarks));
}

/** One ruled line for each part of an item. remarks goes below the password. */
export function itemLines(app, entry, remarks) {
  const lines = [];
  if (entry.username) lines.push(line('Username', entry.username, copyButton(app, 'Username', entry.username)));
  if (entry.password) lines.push(secretLine(app, 'Password', entry.password, remarks));
  if (entry.totp) lines.push(line('Kode verifikasi', liveCode(app, entry.id), copyButton(app, 'Kode verifikasi', () => codeNow(app, entry.id))));
  for (const uri of entry.uris ?? []) {
    const href = safeLink(uri);
    lines.push(line('Situs', href
      ? h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, uri.replace(/^https?:\/\//, '').replace(/\/$/, ''))
      : uri, copyButton(app, 'Situs', uri)));
  }
  if (entry.totp) lines.push(secretLine(app, 'Secret TOTP', entry.totp));
  for (const f of entry.fields ?? []) {
    lines.push(f.hidden ? secretLine(app, f.name, f.value)
      : line(f.name, f.value.includes('\n') ? h('p', { class: 'notes' }, f.value) : f.value, copyButton(app, f.name, f.value)));
  }
  if (entry.notes) lines.push(line('Catatan', h('p', { class: 'notes' }, entry.notes), copyButton(app, 'Catatan', entry.notes)));
  if (entry.tags?.length) lines.push(line('Tag', entry.tags.map((tag) => `#${tag}`).join(' ')));
  lines.push(line('Diubah', formatTime(entry.updated_at)));
  if (entry.history?.length) lines.push(h('div', { class: 'line' }, h('dt', {}, 'Password lama'), h('dd', {}, formerPasswords(app, entry))));
  return h('dl', { class: 'lines' }, lines);
}
