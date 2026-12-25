// The right page while an item is being written or changed.
import { h, field, busy } from './dom.js';
import { explain } from './messages.js';
import { generator } from './generator.js';
import { cardGroups, kinds, mistyped, shownExpiry } from './kinds.js';
import { revealToggle } from './secrets.js';

const lines = (text) => text.split('\n').map((s) => s.trim()).filter(Boolean);
const noFill = { spellcheck: 'false', autocapitalize: 'off', 'data-1p-ignore': true, 'data-lpignore': 'true', 'data-bwignore': 'true' };

/** The place to write down a part of a card or an identity. */
function partField({ key, label, hidden, tag, props, hint }, entry) {
  const stored = entry?.details?.[key] ?? '';
  const shown = { number: () => cardGroups(stored).join(' '), expires: () => shownExpiry(stored) }[key]?.() ?? stored;
  const { row, input } = field(label, { value: shown, class: hidden && 'code', ...noFill, ...props }, { tag, hint });
  if (hidden && stored) { // what is only just being copied from a card has to be seen
    input.type = 'password';
    input.after(revealToggle(input).button);
  }
  if (key === 'number') {
    const doubt = h('p', { class: 'hint', role: 'status' });
    input.addEventListener('change', () => {
      doubt.textContent = mistyped(input.value) ? 'Sepertinya ada angka yang salah. Cocokkan lagi dengan kartunya.' : '';
    });
    row.querySelector('.control').append(doubt);
  }
  return { key, row, input };
}

export function formPage(app, entry) {
  let type = entry?.type ?? 'login';

  const name = field('Nama', { required: true, value: entry?.name ?? '' });
  const parts = Object.fromEntries(Object.entries(kinds).map(([kind, { parts: all }]) => [kind, all.map((part) => partField(part, entry))]));
  const username = field('Username', { value: entry?.username ?? '', ...noFill });
  const password = field('Password', { type: 'password', class: 'code', value: entry?.password ?? '', ...noFill, autocomplete: 'new-password' });
  const uris = field('Situs', { rows: 2, inputmode: 'url', value: (entry?.uris ?? []).join('\n'), ...noFill }, { tag: 'textarea', hint: 'Satu alamat per baris.' });
  const totp = field('Secret TOTP', { class: 'code', value: entry?.totp ?? '', ...noFill }, { hint: 'Dari situs yang meminta aplikasi autentikator. Kode verifikasinya lalu tampil di sini.' });
  const notes = field('Catatan', { rows: 5, value: entry?.notes ?? '' }, { tag: 'textarea' });
  const tags = field('Tag', { value: (entry?.tags ?? []).join(', '), ...noFill }, { hint: 'Pisahkan dengan koma.' });
  const favorite = h('input', { type: 'checkbox', checked: entry?.favorite ?? false });

  const reveal = revealToggle(password.input);
  const maker = h('details', { class: 'maker', ontoggle(event) {
    // The generator starts working only once it is opened.
    if (event.target.open && maker.children.length === 1) {
      maker.append(generator(app, { onUse(made) {
        password.input.value = made;
        reveal.set(true);
        maker.open = false;
        app.dirty = true;
        password.input.focus();
      } }));
    }
  } }, h('summary', {}, 'Buat password acak'));
  password.input.after(reveal.button, maker);

  const extra = h('div', { class: 'extra' });
  function addField(f = { name: '', value: '', hidden: true }) {
    // An input would silently drop the line breaks of, say, an imported private key.
    const value = h(f.value.includes('\n') ? 'textarea' : 'input',
      { 'aria-label': 'Isi field', placeholder: 'Isi', rows: 4, value: f.value, 'data-part': 'value', class: 'code', ...noFill });
    const row = h('div', { class: 'custom' },
      h('input', { 'aria-label': 'Nama field', placeholder: 'Nama field', value: f.name, 'data-part': 'name', ...noFill }), value,
      h('label', { class: 'check' }, h('input', { type: 'checkbox', checked: f.hidden, 'data-part': 'hidden' }), 'Sembunyikan'),
      h('button', { type: 'button', class: 'quiet', onclick() { row.remove(); app.dirty = true; } }, 'Hapus'));
    extra.append(row);
    return row;
  }
  for (const f of entry?.fields ?? []) addField({ hidden: false, ...f });

  const sections = Object.entries(parts).map(([kind, fields]) => h('div', { 'data-kind': kind },
    kind === 'login' ? [username.row, password.row, uris.row, totp.row] : fields.map(({ row }) => row)));
  const typeChoice = !entry && h('div', { class: 'choice', role: 'group', 'aria-label': 'Jenis item' },
    Object.entries(kinds).map(([kind, { label }]) => h('button', { type: 'button', 'data-kind': kind, onclick: () => choose(kind) }, label)));
  function choose(kind) {
    type = kind;
    for (const section of sections) section.hidden = section.dataset.kind !== type;
    for (const button of typeChoice?.children ?? []) button.setAttribute('aria-pressed', String(button.dataset.kind === type));
  }
  choose(type);

  function collect() {
    const login = type === 'login';
    const secret = totp.input.value.trim();
    return {
      type,
      name: name.input.value.trim(),
      username: login ? username.input.value : '',
      password: login ? password.input.value : '',
      uris: login ? lines(uris.input.value) : [],
      totp: !login ? '' : secret.toLowerCase().startsWith('otpauth:') ? secret : secret.replace(/\s+/g, '').toUpperCase(),
      details: { ...entry?.details, ...Object.fromEntries(parts[type].map(({ key, input }) => [key, input.value])) },
      notes: notes.input.value,
      tags: [...new Set(tags.input.value.split(',').map((t) => t.trim().replace(/^#/, '')).filter(Boolean))],
      favorite: favorite.checked,
      fields: [...extra.children].map((row) => {
        const part = (p) => row.querySelector(`[data-part=${p}]`);
        return { name: part('name').value.trim(), value: part('value').value, hidden: part('hidden').checked };
      }).filter((f) => f.name),
    };
  }

  const problem = h('div', { class: 'problem', role: 'alert', hidden: true });
  const save = h('button', { class: 'solid' }, entry ? 'Simpan perubahan' : 'Simpan item');

  function submit() {
    problem.hidden = true;
    busy(save, 'Menyimpan\u2026', () => app.save(entry?.id, collect()), (err) => {
      if (err.code === 'reset') return;
      problem.replaceChildren(h('p', {}, explain(err)));
      if (err.code === 'conflict') {
        // Saving again would now overwrite the other device's change, so that has to be
        // an explicit choice rather than a second press of the same button.
        save.hidden = true;
        problem.append(h('div', { class: 'actions' },
          h('button', { type: 'button', class: 'solid', onclick() { app.dirty = false; location.hash = `#/item/${entry.id}`; } }, 'Buka versi terbaru'),
          h('button', { type: 'button', class: 'plain danger', onclick() { save.hidden = false; submit(); } }, 'Timpa dengan versiku')));
      }
      problem.hidden = false;
    });
  }

  return h('form', {
    class: 'sheet', oninput() { app.dirty = true; },
    onsubmit(event) { event.preventDefault(); submit(); },
  },
  h('h1', { tabindex: '-1' }, entry ? 'Ubah item' : 'Item baru'),
  typeChoice, name.row, sections, notes.row, tags.row,
  h('div', { class: 'field' }, h('span', { class: 'label' }, 'Lainnya'), h('div', { class: 'control stack' },
    h('label', { class: 'check' }, favorite, 'Favorit'), extra,
    h('button', { type: 'button', class: 'plain', onclick() { addField().querySelector('input').focus(); app.dirty = true; } }, 'Tambah field'))),
  problem,
  h('div', { class: 'actions' }, save, h('a', { class: 'plain', href: entry ? `#/item/${entry.id}` : '#/' }, 'Batal')));
}
