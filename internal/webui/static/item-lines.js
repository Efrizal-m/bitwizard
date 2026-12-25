// Everything that is in an item, for the web vault and the extension's popup.
import { h, formatDate, formatSize, formatTime } from './dom.js';
import { formerPasswords } from './former-passwords.js';
import { expired, kinds, shownExpiry } from './kinds.js';
import { codeNow, liveCode } from './live-code.js';
import { cardLook, copyButton, hiddenSecret } from './secrets.js';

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

function secretLine(app, label, secret, remarks, look) {
  const { value, buttons } = hiddenSecret(app, label, secret, label, look);
  return h('div', { class: 'line' }, h('dt', {}, label), h('dd', {}, value, h('div', { class: 'tools' }, buttons), remarks));
}

/** A line of text that may have lines of its own. */
const textLine = (app, label, text) => line(label, text.includes('\n') ? h('p', { class: 'notes' }, text) : text, copyButton(app, label, text));

/** What the extension says about attachments. */
const fileNames = ({ attachments }) => h('div', { class: 'value' },
  attachments.map((file) => h('p', {}, `${file.name} (${formatSize(file.size)})`)),
  h('p', { class: 'hint' }, 'Buka item ini di web vault untuk melihat atau mengunduhnya.'));

/** A part that only cards or only identities have. */
function partLine(app, { key, label, hidden }, value) {
  if (key === 'number') return secretLine(app, label, value, null, cardLook(value));
  if (hidden) return secretLine(app, label, value);
  if (key === 'birth_date') {
    const [year, month, day] = value.split('-').map(Number);
    return textLine(app, label, formatDate(new Date(year, month - 1, day)));
  }
  if (key !== 'expires') return textLine(app, label, value);
  const row = textLine(app, label, shownExpiry(value));
  if (expired(value)) row.lastChild.append(h('p', { class: 'remarks' }, 'Kartu ini sudah tidak berlaku.'));
  return row;
}

/**
 * One ruled line for each part of an item. remarks goes below the password. files is how
 * to show the attachments where there is more to do with them than to know that they exist.
 */
export function itemLines(app, entry, { remarks, files = fileNames } = {}) {
  const lines = [];
  for (const part of kinds[entry.type]?.parts ?? []) {
    const value = entry.details?.[part.key];
    if (value) lines.push(partLine(app, part, value));
  }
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
    lines.push(f.hidden ? secretLine(app, f.name, f.value) : textLine(app, f.name, f.value));
  }
  if (entry.notes) lines.push(line('Catatan', h('p', { class: 'notes' }, entry.notes), copyButton(app, 'Catatan', entry.notes)));
  if (entry.attachments?.length) lines.push(h('div', { class: 'line' }, h('dt', {}, 'Lampiran'), h('dd', {}, files(entry))));
  if (entry.tags?.length) lines.push(line('Tag', entry.tags.map((tag) => `#${tag}`).join(' ')));
  lines.push(line('Diubah', formatTime(entry.updated_at)));
  if (entry.history?.length) lines.push(h('div', { class: 'line' }, h('dt', {}, 'Password lama'), h('dd', {}, formerPasswords(app, entry))));
  return h('dl', { class: 'lines' }, lines);
}
