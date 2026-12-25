// Starts the web vault and ties its pages together. This file holds what the pages
// share: the decrypted list (names and usernames, no secrets), the route, and locking.
import { h, confirmDialog } from './dom.js';
import { Vault } from './vault.js';
import { explain } from './messages.js';
import { copySecret } from './clipboard.js';
import { describeDevice } from './device.js';
import { failureScreen, loadingScreen, loginScreen, setupScreen, unlockScreen } from './cover.js';
import { createIndex } from './index-page.js';
import { itemPage } from './item-page.js';
import { formPage } from './form-page.js';
import { generatorPage } from './generator.js';
import { accountPage, devicesPage, passwordPage } from './account-page.js';
import { healthPage } from './health.js';
import { twoFactorPage } from './two-factor-page.js';
import { backupPage } from './backup-page.js';
import { exportPage, importPage } from './transfer-page.js';

const LOCK_AFTER = 15 * 60_000;
const RESYNC_AFTER = 60_000;

const icon = new URL('./icon.svg', import.meta.url).href;
const notice = document.getElementById('notice');

let index = null; // the open book's left page, or null while the vault is locked
let leaf = null;
let book = null;
let lastActivity = Date.now();
let resuming = null;
let shownHash = '';
let ticket = 0;
let noticeTimer = 0;

const app = {
  root: document.getElementById('app'),
  vault: new Vault(broken),
  device: describeDevice(),
  email: '',
  items: [],
  broken: 0,
  syncedAt: 0,
  backup: null, // how the server's backups are doing, once it has said so
  route: null,
  dirty: false,

  /** Like vault.call, but an expired session leads back to the login screen. */
  call: (method, params) => guard(app.vault.call(method, params)),

  /** Waits until the worker knows which session it belongs to. */
  resumed: () => guard(resuming.catch(() => resume())),

  report(err) {
    if (err.code !== 'reset') app.notify(explain(err));
  },

  notify(text, { undo, countdown } = {}) {
    clearTimeout(noticeTimer);
    const duration = countdown ?? 8000;
    // A tap takes it away, because on a phone it can cover a button for quite a while.
    notice.replaceChildren(h('div', { class: countdown ? 'note counting' : 'note', onclick: () => notice.replaceChildren() },
      h('span', {}, text),
      undo && h('button', { type: 'button', class: 'quiet', onclick() { notice.replaceChildren(); undo().catch(app.report); } }, 'Urungkan')));
    noticeTimer = setTimeout(() => notice.replaceChildren(), duration);
  },

  async copy(what, source) {
    try {
      const countdown = await copySecret(source);
      app.notify(`${what} tersalin. Clipboard dibersihkan setelah ${countdown / 1000} detik.`, { countdown });
    } catch (err) {
      if (err.code) app.report(err);
      else app.notify('Browser tidak mengizinkan penyalinan. Tampilkan isinya, lalu salin sendiri.');
    }
  },

  copyPassword: (id) => app.copy('Password', app.call('get', { id }).then((entry) => entry.password)),

  /** Shows the vault after a successful login or unlock. */
  async open() {
    await load();
    app.syncedAt = lastActivity = Date.now();
    index = createIndex(app);
    leaf = h('section', { class: 'page leaf', 'aria-label': 'Isi' });
    const link = (href, label) => h('a', { href, 'data-nav': href }, label);
    book = h('div', { class: 'book' },
      h('header', { class: 'bar' },
        h('a', { class: 'brand', href: '#/' }, h('img', { src: icon, alt: '', width: 28, height: 28 }), 'BitWizard'),
        index.search,
        h('nav', { class: 'nav', 'aria-label': 'Menu' },
          link('#/', 'Daftar'), link('#/new', 'Tambah'), link('#/generator', 'Generator'), link('#/account', 'Akun')),
        h('button', { type: 'button', class: 'lock', onclick: () => lock() }, 'Kunci')),
      h('main', {}, index.tabs, index.page, leaf));
    app.root.replaceChildren(book);
    index.render();
    if (location.hash === '#/new' || location.hash.endsWith('/edit')) history.replaceState(null, '', '#/');
    shownHash = location.hash;
    app.refreshBackup().catch(() => {}); // a warning can wait; the vault cannot
    await showRoute();
  },

  /** Asks the server about its backups, and shows a warning by the list if they fail. */
  async refreshBackup() {
    app.backup = await app.call('backup');
    app.showBackupState();
    return app.backup;
  },

  showBackupState: () => index?.renderBackup(),

  /** Tells how many recovery codes are left after one was used to sign in. */
  async warnAboutRecoveryCodes(code) {
    if (/^\s*\d{3}\s?\d{3}\s*$/.test(code)) return; // a code from the authenticator app
    const { recovery_codes_left: left } = await app.call('twoFactor');
    app.notify(`Kode pemulihan itu sekarang tidak berlaku lagi. Tersisa ${left}.`);
  },

  /** Fetches changes from the server; by hand, or quietly when the page comes back into view. */
  async refresh(byHand) {
    try {
      const version = () => {
        const item = app.items.find(({ id }) => id === app.route?.id);
        return item && `${item.updated_at} ${item.deleted_at}`;
      };
      const before = version();
      await app.call('sync');
      await load();
      app.syncedAt = Date.now();
      index?.render();
      app.refreshBackup().catch(() => {});
      // An open item must not go on showing a password that was changed elsewhere.
      if (app.route?.name === 'item' && version() !== before) await showRoute();
      if (byHand) app.notify('Daftar sudah sesuai dengan server.');
    } catch (err) {
      if (byHand) app.report(err);
    }
  },

  async save(id, item) {
    const saved = await mutate(id ? 'update' : 'add', { id, item });
    app.dirty = false;
    location.hash = `#/item/${saved.id}`;
    app.notify(id ? 'Perubahan tersimpan.' : 'Item tersimpan.');
  },

  importItems: () => mutate('import'),

  async toggleFavorite(entry) {
    await mutate('update', { id: entry.id, item: { ...entry, favorite: !entry.favorite } });
    await showRoute();
  },

  /** Makes a former password the current one again. That one becomes a former password. */
  async putBack(entry, password) {
    await mutate('setPassword', { id: entry.id, password });
    await showRoute();
    app.notify('Password lama dipakai lagi. Yang tadi berlaku sekarang ada di password lama.');
  },

  async forgetHistory(entry) {
    await mutate('forgetHistory', { id: entry.id });
    await showRoute();
    app.notify(`Password lama ${entry.name} sudah dihapus.`);
  },

  async trash(entry) {
    await mutate('trash', { id: entry.id });
    location.hash = '#/';
    app.notify(`${entry.name} dibuang ke sampah.`, { undo: () => app.restore(entry) });
  },

  async restore(entry) {
    await mutate('restore', { id: entry.id });
    if (location.hash === `#/item/${entry.id}`) await showRoute();
    else location.hash = `#/item/${entry.id}`;
    app.notify(`${entry.name} dipulihkan.`);
  },

  async purge(entry) {
    await mutate('purge', { id: entry.id });
    location.hash = '#/';
    app.notify(`${entry.name} dihapus permanen.`);
  },

  async signOut() {
    try {
      await app.resumed();
      await app.vault.call('logout');
    } catch (err) {
      if (err.code !== 'unauthorized') {
        app.report(err);
        return;
      }
    }
    leave('Kamu sudah keluar dari perangkat ini.');
  },

  async signOutEverywhere() {
    await app.call('revokeAll');
    leave('Semua perangkat sudah dikeluarkan.');
  },

  reroute: () => showRoute(),

  /** Scrolls the right page back up, for a page that replaces its own content. */
  toTop() { leaf.scrollTop = 0; },
};

async function load() {
  const list = await app.call('list');
  app.email = list.email;
  app.items = list.items;
  app.broken = list.broken;
}

/** Changes an item and brings the list up to date, also when the change was refused. */
async function mutate(method, params) {
  try {
    return await app.call(method, params);
  } finally {
    if (index) {
      await load();
      index?.render();
    }
  }
}

async function guard(work) {
  try {
    return await work;
  } catch (err) {
    if (err.code !== 'unauthorized') throw err;
    close();
    app.vault.reset();
    loginScreen(app, explain(err));
    err.code = 'reset'; // already dealt with; callers stay quiet about it
    throw err;
  }
}

// ---- locking ----

/** Drops everything decrypted that this page holds. */
function close() {
  index = leaf = book = null;
  app.items = [];
  app.backup = null;
  app.dirty = false;
  app.route = null;
  ticket++;
  clearTimeout(noticeTimer);
  notice.replaceChildren();
  for (const dialog of document.querySelectorAll('dialog')) dialog.remove();
}

function lock(message) {
  if (!index) return;
  close();
  app.vault.reset();
  resume().catch(() => {}); // reported when the user tries to unlock
  unlockScreen(app, message);
}

function leave(message) {
  close();
  app.vault.reset();
  history.replaceState(null, '', '#/');
  loginScreen(app, message);
}

function resume() {
  resuming = app.vault.call('resume');
  return resuming;
}

function checkIdle() {
  if (index && Date.now() - lastActivity >= LOCK_AFTER) {
    lock('Terkunci otomatis setelah 15 menit tanpa aktivitas.');
  }
}

for (const event of ['pointerdown', 'keydown', 'wheel', 'touchmove']) {
  addEventListener(event, () => {
    checkIdle(); // a computer waking from sleep must not count this as activity in time
    lastActivity = Date.now();
  }, { passive: true, capture: true });
}
setInterval(checkIdle, 5000);
document.addEventListener('visibilitychange', () => {
  if (document.visibilityState !== 'visible') return;
  checkIdle();
  if (index && !app.dirty && Date.now() - app.syncedAt > RESYNC_AFTER) app.refresh(false);
});
// Leaving the page destroys the vault, so the back button cannot bring it back open.
addEventListener('pagehide', () => {
  close();
  app.vault.stop();
  app.root.replaceChildren();
});
addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });

// ---- routes ----

const accountPages = {
  health: healthPage, '2fa': twoFactorPage, backup: backupPage, import: importPage, export: exportPage, devices: devicesPage, password: passwordPage,
};

function parseRoute() {
  const [name, id, sub] = location.hash.replace(/^#\/?/, '').split('/');
  if (name === 'item' && id) return { name: sub === 'edit' ? 'edit' : 'item', id };
  if (name === 'account') return { name, page: Object.hasOwn(accountPages, id) ? id : undefined };
  return { name: ['new', 'generator'].includes(name) ? name : 'list' };
}

async function pageFor(route) {
  switch (route.name) {
    case 'item': return itemPage(app, await app.call('get', { id: route.id }));
    case 'edit': return formPage(app, await app.call('get', { id: route.id }));
    case 'new': return formPage(app);
    case 'generator': return generatorPage(app);
    case 'account': return route.page ? accountPages[route.page](app) : accountPage(app);
    default: return h('div', { class: 'blank' }, app.items.length
      ? [h('p', {}, 'Pilih item di sebelah kiri untuk membukanya.'),
        h('p', { class: 'hint' }, 'Tekan ', h('kbd', {}, '/'), ' untuk mencari.')]
      : h('p', {}, 'Isi item akan tampil di halaman ini.'));
  }
}

async function showRoute() {
  const mine = ++ticket;
  const route = parseRoute();
  let content;
  try {
    content = await pageFor(route);
  } catch (err) {
    if (err.code === 'reset') return;
    content = h('div', { class: 'blank' }, h('p', {}, explain(err)), h('a', { class: 'plain', href: '#/' }, 'Ke daftar'));
  }
  if (mine !== ticket || !leaf) return; // the user has already moved on
  app.route = route;
  app.dirty = false;
  book.dataset.view = route.name === 'list' ? 'index' : 'leaf';
  const back = route.page
    ? h('a', { class: 'back up quiet', href: '#/account' }, 'Kembali ke akun')
    : route.name !== 'list' && h('a', { class: 'back quiet', href: '#/' }, 'Kembali ke daftar');
  leaf.replaceChildren(...(back ? [back] : []), content);
  leaf.scrollTop = 0;
  for (const link of book.querySelectorAll('[data-nav]')) {
    const here = link.dataset.nav === (['item', 'edit', 'list'].includes(route.name) ? '#/' : `#/${route.name}`);
    if (here) link.setAttribute('aria-current', 'page');
    else link.removeAttribute('aria-current');
  }
  index.select(route.id);
  const target = route.name === 'new' ? 'input' : 'h1';
  leaf.querySelector(target)?.focus({ preventScroll: true });
}

addEventListener('hashchange', async () => {
  if (!index || location.hash === shownHash) return;
  if (app.dirty) {
    const wanted = location.hash;
    history.replaceState(null, '', shownHash || '#/');
    const discard = await confirmDialog({
      title: 'Buang perubahan?', body: 'Yang sudah kamu ketik di halaman ini belum disimpan.', action: 'Buang perubahan', danger: true,
    });
    if (!discard) return;
    app.dirty = false;
    location.hash = wanted;
    return;
  }
  shownHash = location.hash;
  await showRoute();
});

addEventListener('keydown', (event) => {
  if (event.key !== '/' || !index || event.ctrlKey || event.metaKey || event.altKey) return;
  if (event.target.closest('input, textarea, dialog')) return;
  event.preventDefault();
  if (book.dataset.view === 'leaf' && getComputedStyle(index.page).display === 'none') location.hash = '#/';
  index.search.focus();
  index.search.select();
});

// ---- start ----

/**
 * The worker could not be started. The usual reason is that the server was upgraded while
 * this page was open: assets have versioned addresses, and the old ones are gone.
 */
function broken(reason) {
  close();
  console.warn('vault worker:', reason);
  failureScreen(app, 'Bagian yang membuka vault tidak bisa dimuat. Biasanya ini karena server baru saja diperbarui; muat ulang halaman untuk memakai versi barunya.',
    'Muat ulang', () => location.reload());
}

async function start() {
  loadingScreen(app);
  try {
    app.email = (await resume()).email;
    unlockScreen(app);
  } catch (err) {
    if (err.code !== 'unauthorized') {
      failureScreen(app, explain(err), 'Coba lagi', start);
      return;
    }
    try {
      const { initialized } = await app.vault.call('status');
      if (initialized) loginScreen(app);
      else setupScreen(app);
    } catch (failure) {
      failureScreen(app, explain(failure), 'Coba lagi', start);
    }
  }
}

start();
