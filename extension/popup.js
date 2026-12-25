// The popup under the toolbar button: the notebook, open at the site that the user is on.
// Everything that needs the vault is done by the background script.
import { h, busy, field } from './dom.js';
import { form, passwordField } from './forms.js';
import { generator } from './generator.js';
import { itemLines } from './item-lines.js';
import { ask, say } from './link.js';
import { codeNow, liveCode } from './live-code.js';
import { copyButton } from './secrets.js';

const STALE_AFTER = 60_000;
const root = document.getElementById('app');
const notice = document.getElementById('notice');
let noticeTimer = 0;

let status = {};
let tab = {}; // the web page behind the popup; url is empty where browsers keep extensions out
let here = null; // what the background script knows about that page
let items = null; // the whole vault without its secrets, once a search has asked for it

const app = {
  call: ask,

  notify(text, wrong) {
    clearTimeout(noticeTimer);
    notice.replaceChildren(h('div', { class: 'note', role: wrong ? 'alert' : null }, h('span', {}, text)));
    noticeTimer = setTimeout(() => notice.replaceChildren(), 8000);
  },

  report(err) {
    if (err.code === 'locked') lockedPage(say(err));
    else app.notify(say(err), true);
  },

  async copy(what, source) {
    try {
      await navigator.clipboard.writeText(await source);
      await ask('copied');
      app.notify(`${what} tersalin. Clipboard dibersihkan setelah 30 detik.`);
    } catch (err) {
      if (err.code) app.report(err);
      else app.notify('Browser tidak mengizinkan penyalinan. Tampilkan isinya, lalu salin sendiri.', true);
    }
  },

  /** Makes a former password the current one again. That one becomes a former password. */
  async putBack({ id }, password) {
    await ask('setPassword', { id, password });
    here = await ask('look', { tabId: tab.id, url: tab.url }); // the page may offer the other one now
    await itemPage(id);
    app.notify('Password lama dipakai lagi. Yang tadi berlaku sekarang ada di password lama.');
  },
};

let first = null; // what the keyboard goes to when the popup opens

/**
 * Puts the keyboard on an element. Firefox shows the popup a moment after this page is
 * ready and ignores the wish until then, so it is repeated once the popup is in front.
 */
function focusFirst(el) {
  first = el;
  el.focus({ preventScroll: true });
}
addEventListener('focus', () => { if (first?.isConnected && document.activeElement === document.body) focusFirst(first); });

const go = (page, ...args) => () => Promise.resolve(page(...args)).catch(app.report);

function button(label, work, props) {
  const el = h('button', { type: 'button', class: 'plain', onclick: () => busy(el, null, work, app.report), ...props }, label);
  return el;
}

// ---- while there is no open vault ----

function cover(...content) {
  root.replaceChildren(h('main', { class: 'cover' }, h('section', { class: 'plate' },
    h('h1', {}, h('img', { src: 'icon.svg', alt: '', width: 32, height: 32 }), 'BitWizard'), content)));
  focusFirst(root.querySelector('input, button'));
}

function connectPage() {
  cover(
    h('p', { class: 'lead' }, status.last ? 'Sesi di browser ini sudah berakhir.' : 'Sambungkan ekstensi ini ke server BitWizard milikmu.'),
    h('div', { class: 'actions' }, button(status.last ? 'Masuk lagi' : 'Sambungkan', openSettings, { class: 'solid' })));
}

function lockedPage(message) {
  const password = passwordField('Master password');
  cover(
    message && h('p', { class: 'lead' }, message),
    h('p', { class: 'owner' }, status.email),
    form({
      fields: [password.row], submit: 'Buka kunci', working: 'Membuka\u2026',
      async action() {
        await ask('unlock', { password: password.input.value });
        await start();
      },
      extra: button('Setelan', openSettings, { class: 'quiet' }),
    }));
}

// ---- the open notebook ----

const paper = h('main', { class: 'paper' });
const search = h('input', {
  type: 'search', 'aria-label': 'Cari di semua item', placeholder: 'Cari di semua item', autocomplete: 'off', spellcheck: 'false',
  oninput: () => go(homePage)(),
});
const nav = h('nav', { 'aria-label': 'Menu' },
  h('button', { type: 'button', 'data-place': 'home', onclick() { search.value = ''; go(homePage)(); } }, 'Isi'),
  h('button', { type: 'button', 'data-place': 'add', onclick: () => go(addPage)() }, 'Tambah'),
  h('button', { type: 'button', 'data-place': 'maker', onclick: () => go(generatorPage)() }, 'Generator'),
  h('button', { type: 'button', onclick: () => leaveFor(status.server) }, 'Web vault'),
  h('button', { type: 'button', onclick: openSettings }, 'Setelan'));
const book = [
  h('header', {}, h('img', { src: 'icon.svg', alt: 'BitWizard', width: 28, height: 28 }), search,
    h('button', { type: 'button', class: 'lock', onclick: () => ask('lock').catch(app.report) }, 'Kunci')),
  paper, nav];

async function openSettings() {
  await chrome.runtime.openOptionsPage();
  close();
}

async function leaveFor(url) {
  await chrome.tabs.create({ url });
  close();
}

function show(place, ...content) {
  if (!paper.isConnected) root.replaceChildren(...book);
  for (const el of nav.children) {
    if (el.dataset.place === place) el.setAttribute('aria-current', 'page');
    else el.removeAttribute('aria-current');
  }
  paper.replaceChildren(...content.flat().filter(Boolean));
  paper.scrollTop = 0;
}

const article = (title, ...content) => h('article', {}, h('h1', { tabindex: '-1' }, title), content);
const back = (page) => h('button', { type: 'button', class: 'quiet back', onclick: page }, 'Kembali');
const inVault = (label, path) => button(label, () => leaveFor(`${status.server}/#/${path}`));

// ---- the page for this site ----

const hostOf = (url) => new URL(url).hostname.replace(/^www\./, '');
const letterOf = (name) => (/\p{L}/u.exec(name)?.[0] ?? '#').toUpperCase();
const matchOf = (id) => here.page.matches.find((match) => match.id === id);

async function fill(id) {
  await ask('fill', { tabId: tab.id, url: tab.url, id });
  close(); // back to the page, where Enter signs in
}

/** One item on a ruled line. Those that belong to this page can be filled in. */
function row(item, i, all) {
  const match = matchOf(item.id);
  const letter = letterOf(item.name);
  const site = match && !match.same_host && item.hosts?.[0]; // worth a look before filling it in here
  return h('li', {},
    h('span', { class: 'letter', 'aria-hidden': 'true' }, i === 0 || letterOf(all[i - 1].name) !== letter ? letter : ''),
    h('button', { type: 'button', class: 'entry', onclick: go(itemPage, item.id) },
      h('span', { class: item.favorite ? 'name marked' : 'name' }, item.name),
      h('span', { class: 'detail' }, item.type === 'note' ? 'Catatan aman' : [item.username || 'Tanpa username', site].filter(Boolean).join(', '))),
    match && button('Isi', () => fill(item.id), { class: 'solid', 'aria-label': `Isi ${item.name}` }));
}

/** The two-factor code of a login that was just listed, on the line below it. */
const codeRow = (item) => item.has_code && h('li', { class: 'coderow' }, h('span', {}), liveCode(app, item.id),
  copyButton(app, `Kode verifikasi ${item.name}`, () => codeNow(app, item.id)));

function matching(text) {
  const words = text.toLowerCase().split(/\s+/);
  return items.filter((item) => words.every((word) => [item.name, item.username, ...(item.hosts ?? []), ...(item.tags ?? [])]
    .some((part) => part.toLowerCase().includes(word))));
}

async function homePage() {
  here ??= await ask('look', { tabId: tab.id, url: tab.url });
  const text = search.value.trim();
  if (text) {
    items ??= await ask('list');
    if (text !== search.value.trim()) return; // the user has typed on
    const found = matching(text);
    show('home', h('h1', { class: 'place' }, found.length ? `${found.length} item cocok` : 'Tidak ada yang cocok'),
      h('ol', { class: 'entries' }, found.slice(0, 50).map(row)));
    return;
  }
  const { host, matches, insecure } = here.page;
  const site = h('h1', { class: 'place' }, host ? h('span', { class: 'marked host' }, h('bdi', {}, host)) : 'Bukan halaman web');
  const list = matches.length > 0 && h('ol', { class: 'entries' }, matches.map((item, i) => [row(item, i, matches), codeRow(item)]));
  show('home', site, ...(here.offer?.state === 'changed' ? [list, offerNote()] : [offerNote(), list]), !list && !here.offer && h('div', { class: 'empty' },
    h('p', {}, !host ? 'Buka situsnya dulu untuk mengisi login, atau cari item di atas.'
      : insecure ? 'Halaman ini tidak memakai HTTPS. Orang lain di jaringan yang sama bisa membaca isinya, jadi login tidak ditawarkan di sini.'
        : 'Belum ada login untuk situs ini.'),
    host && !insecure && h('button', { type: 'button', class: 'plain', onclick: go(addPage) }, 'Buat login baru')));
  // Enter fills in what is stored, or else saves what is new. It never replaces anything.
  focusFirst(paper.querySelector('.entries .solid') ?? paper.querySelector('.offer .solid') ?? search);
}

/** A login that was typed into the page and is not in the vault like that. */
function offerNote() {
  const { offer } = here;
  if (!offer) return null;
  const done = async (text) => {
    here = items = null;
    await homePage();
    app.notify(text);
  };
  const drop = async () => {
    await ask('dismiss', { tabId: tab.id });
    here.offer = null;
    await homePage();
  };
  if (offer.state === 'changed') {
    return h('section', { class: 'offer' }, h('p', {}, 'Password yang kamu ketik berbeda dari yang tersimpan di ', h('strong', {}, offer.name), '.'),
      h('div', { class: 'actions' }, button('Perbarui password', async () => {
        await ask('setPassword', { tabId: tab.id, id: offer.id, password: offer.password });
        await done(`Password ${offer.name} sudah diperbarui. Yang sebelumnya ada di password lama item itu.`);
      }), button('Abaikan', drop, { class: 'quiet' })));
  }
  return h('section', { class: 'offer' }, h('p', {}, 'Simpan login ', h('strong', {}, offer.username || 'tanpa username'), ` untuk ${hostOf(offer.url)}?`),
    h('div', { class: 'actions' }, button('Simpan', async () => {
      const { url, username, password } = offer;
      await ask('save', { tabId: tab.id, url, username, password });
      await done('Login tersimpan.');
    }, { class: 'solid' }), button('Ubah dulu', () => addPage(offer), { class: 'quiet' }), button('Abaikan', drop, { class: 'quiet' })));
}

// ---- one item ----

async function itemPage(id) {
  const entry = await ask('get', { id });
  const { host, insecure } = here.page;
  show('home', back(go(homePage)), article(h('span', { class: entry.favorite ? 'marked' : null }, entry.name), itemLines(app, entry),
    h('div', { class: 'actions' },
      matchOf(id) ? button('Isi', () => fill(id), { class: 'solid' })
        : host && !insecure && entry.type === 'login' && h('button', { type: 'button', class: 'plain', onclick: go(otherSitePage, entry) }, 'Isi di halaman ini'),
      inVault('Ubah di web vault', `item/${id}/edit`))));
  paper.querySelector('h1').focus();
}

/** Look-alike sites live off a moment of inattention, so this asks for a second look. */
async function otherSitePage(entry) {
  items ??= await ask('list');
  const stored = items.find(({ id }) => id === entry.id)?.hosts ?? [];
  const line = (label, value) => h('div', { class: 'line' }, h('dt', {}, label), h('dd', {}, h('div', { class: 'value' }, value)));
  show('home', back(go(itemPage, entry.id)), article('Periksa alamatnya',
    h('dl', { class: 'lines' }, line('Tersimpan', stored.join(', ') || 'Belum ada situs'), line('Terbuka', h('strong', {}, here.page.host))),
    h('p', { class: 'warning' }, 'Situs tiruan memakai alamat yang mirip. Jangan lanjutkan kalau kamu sampai di sini lewat tautan dari pesan atau email.'),
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'solid', onclick: go(itemPage, entry.id) }, 'Batal'),
      button('Tambahkan alamat ini dan isi', async () => {
        await ask('addAddress', { id: entry.id, url: tab.url });
        here = items = null;
        await fill(entry.id);
      }))));
  paper.querySelector('.solid').focus();
}

// ---- a new login ----

async function addPage(from = here.offer ?? here.typed ?? {}) {
  const url = from.url ?? tab.url;
  if (!here.page.host) {
    show('add', article('Login baru', h('p', {}, 'Buka situsnya dulu, lalu tambahkan login-nya dari sana. Catatan dan item lain ditambahkan di web vault.'),
      h('div', { class: 'actions' }, inVault('Buka web vault', 'new'))));
    return;
  }
  const name = field('Nama', { required: true, value: hostOf(url) });
  const username = field('Username', { value: from.username ?? '', autocapitalize: 'off', spellcheck: 'false' });
  const password = passwordField('Password');
  password.input.classList.add('code');
  const use = (made) => {
    password.input.value = made;
    password.reveal(true); // one that was just made up has to be seen
  };
  if (from.password) password.input.value = from.password;
  else if (from.signUp) use(await ask('generate', { options: { length: 20 } }));
  const maker = h('details', { class: 'maker', ontoggle() {
    if (maker.open && maker.children.length === 1) maker.append(generator(app, { onUse(made) { use(made); maker.open = false; } }));
  } }, h('summary', {}, from.signUp ? 'Buat password lain' : 'Buat password acak'));
  password.row.querySelector('.control').append(maker);

  const save = async (andFill) => {
    await ask('save', { tabId: tab.id, url, name: name.input.value, username: username.input.value, password: password.input.value, andFill });
    if (andFill) return close();
    here = items = null;
    await homePage();
    return app.notify('Login tersimpan.');
  };
  const fillable = from.form && !from.password;
  const body = form({
    fields: [name.row, username.row, password.row], submit: fillable ? 'Simpan dan isi' : 'Simpan', working: 'Menyimpan\u2026',
    errors: { no_fields: 'Login sudah tersimpan, tetapi kolom password di halaman ini tidak bisa diisi.' }, action: () => save(fillable),
    extra: fillable && button('Simpan saja', () => save(false)),
  });
  body.classList.add('sheet');
  show('add', article('Login baru', body));
  (username.input.value ? password.input : username.input).focus({ preventScroll: true });
}

function generatorPage() {
  show('maker', article('Generator', generator(app)));
  paper.querySelector('h1').focus();
}

// ---- keyboard ----

/** Up and down move through the list, and typing anywhere in it starts a search. */
document.addEventListener('keydown', (event) => {
  if (!paper.querySelector('.place')) return;
  const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
  const stops = [search, ...[...paper.querySelectorAll('.entries li:not(.coderow)')].map((li) => li.querySelector('.solid') ?? li.querySelector('.entry'))];
  const at = Math.max(stops.findIndex((el) => el === event.target || (el !== search && el.parentNode.contains(event.target))), 0);
  if (step) stops[Math.min(Math.max(at + step, 0), stops.length - 1)].focus();
  else if (event.key === 'Enter' && event.target === search) stops[1]?.click();
  else {
    if (event.key.length === 1 && event.key !== ' ' && !event.ctrlKey && !event.metaKey && !event.altKey) search.focus();
    return;
  }
  event.preventDefault();
});

// ---- start ----

async function start() {
  here = items = null;
  search.value = '';
  status = await ask('status');
  if (!status.signed_in) connectPage();
  else if (!status.unlocked) lockedPage();
  else {
    await homePage();
    if (here.missed) app.notify(say({ code: here.missed }), true);
    if (Date.now() - status.synced_at > STALE_AFTER) refresh();
  }
}

/** Fetches news from the server while the copy is already on the page. */
async function refresh() {
  try {
    if (!await ask('sync')) return;
    items = null;
    here = await ask('look', { tabId: tab.id, url: tab.url });
    if (paper.querySelector('.place')) await homePage();
  } catch (err) {
    if (err.code === 'unreachable') app.notify('Server tidak bisa dihubungi. Yang tampil adalah salinan terakhir di browser ini.');
  }
}

// Locked by the button above, or from elsewhere, for example because the screen was.
chrome.storage.session.onChanged.addListener(({ unlocked }) => { if (unlocked && !unlocked.newValue && paper.isConnected) lockedPage(); });
// The device was revoked, or signed out on the settings page.
chrome.storage.local.onChanged.addListener(({ state }) => { if (state && !state.newValue) start(); });

// In a window of its own, the popup is told which page it is for.
const asked = new URLSearchParams(location.search);
const [active] = asked.has('tab') ? [{ id: Number(asked.get('tab')), url: asked.get('url') }] : await chrome.tabs.query({ active: true, currentWindow: true });
tab = { id: active?.id, url: active?.url ?? '' };
start().catch((err) => {
  cover(h('p', { class: 'lead' }, say(err)), button('Coba lagi', async () => location.reload(), { class: 'solid' }));
});
