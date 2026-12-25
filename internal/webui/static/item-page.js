// The right page while an item is open.
import { h, busy, confirmDialog, formatDate, formatTime } from './dom.js';
import { codeNow, liveCode } from './live-code.js';
import { copyButton, mask, revealed } from './secrets.js';

const TRASH_DAYS = 30;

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

function secretLine(app, label, secret) {
  const value = h('div', { class: 'value' }, mask());
  let shown = false;
  const toggle = h('button', {
    type: 'button', class: 'quiet', 'aria-label': `Lihat ${label.toLowerCase()}`,
    onclick() {
      shown = !shown;
      value.replaceChildren(shown ? revealed(secret) : mask());
      toggle.textContent = shown ? 'Sembunyikan' : 'Lihat';
      toggle.setAttribute('aria-label', `${toggle.textContent} ${label.toLowerCase()}`);
    },
  }, 'Lihat');
  return h('div', { class: 'line' }, h('dt', {}, label),
    h('dd', {}, value, h('div', { class: 'tools' }, toggle, copyButton(app, label, secret))));
}

/** Everything that is in an item, one ruled line for each part. */
export function itemLines(app, entry) {
  const lines = [];
  if (entry.username) lines.push(line('Username', entry.username, copyButton(app, 'Username', entry.username)));
  if (entry.password) lines.push(secretLine(app, 'Password', entry.password));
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
  return h('dl', { class: 'lines' }, lines);
}

export function itemPage(app, entry) {
  const act = (label, work, props = {}) => {
    const button = h('button', { type: 'button', class: 'plain', ...props, onclick: () => busy(button, null, work, app.report) }, label);
    return button;
  };

  const actions = entry.deleted_at
    ? [
      act('Pulihkan', () => app.restore(entry), { class: 'solid' }),
      act('Hapus permanen', async () => {
        const sure = await confirmDialog({
          title: `Hapus ${entry.name} secara permanen?`, body: 'Item ini tidak bisa dikembalikan lagi, juga dari perangkat lain.',
          action: 'Hapus permanen', danger: true,
        });
        if (sure) await app.purge(entry);
      }, { class: 'plain danger' }),
    ]
    : [
      h('a', { class: 'solid', href: `#/item/${entry.id}/edit` }, 'Ubah'),
      act(entry.favorite ? 'Hapus dari favorit' : 'Jadikan favorit', () => app.toggleFavorite(entry)),
      act('Buang ke sampah', () => app.trash(entry)),
    ];

  return h('article', {},
    h('h1', { tabindex: '-1' }, h('span', { class: entry.favorite ? 'marked' : null }, entry.name)),
    entry.deleted_at && h('p', { class: 'warning' },
      `Ada di sampah sejak ${formatDate(entry.deleted_at)}. Dihapus permanen pada ${formatDate(entry.deleted_at + TRASH_DAYS * 86_400_000)}.`),
    itemLines(app, entry),
    h('div', { class: 'actions' }, actions));
}
