// Starts the web vault and ties its pages together. This file holds what the pages
// share: the decrypted list (names and usernames, no secrets), the route, and locking.
import { h, busy, confirmDialog, formatRecent, formatTime } from './dom.js';
import { Vault, VaultError } from './vault.js';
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
import { stopAsking } from './passkeys.js';
import { backupPage } from './backup-page.js';
import { notifyPage } from './notify-page.js';
import { exportPage, importPage } from './transfer-page.js';
import { forgetPage, keepPage, offlinePage, onNewVersion } from './offline-page.js';

const LOCK_AFTER = 15 * 60_000;
const RESYNC_AFTER = 60_000;
// How soon to look for a server that is gone. The first tries follow quickly, because a
// phone that has just been picked up needs a moment to get its network back.
const RETRY_FIRST = 2000;
const RETRY_LAST = 30_000;
const GRACE = 1500; // for the server to bring a copy up to date before it is shown

const icon = new URL('./icon.svg', import.meta.url).href;
const notice = document.getElementById('notice');

let index = null; // the open book's left page, or null while the vault is locked
let leaf = null;
let book = null;
let strip = null;
let lastActivity = Date.now();
let worker = null; // what the present worker has found: a copy here, and an answer from the server
let shownHash = '';
let failed = false; // the right page could not be shown
let outdated = false; // the browser has a newer version of this page
let ticket = 0;
let noticeTimer = 0;
let retryTimer = 0;
let retryAfter = RETRY_FIRST;

const app = {
  root: document.getElementById('app'),
  vault: new Vault(broken),
  device: describeDevice(),
  email: '',
  items: [],
  broken: 0,
  syncedAt: 0,
  server: 'ok', // or 'waiting' for its first answer, 'lost', or 'none' for a mere copy
  stored: null, // what is known about the copy in this browser, if there is one
  detached: false, // showing that copy, whatever the server says
  backup: null, // how the server's backups are doing, once it has said so
  channels: null, // and what it says about the notifications
  route: null,
  dirty: false,

  /** Like vault.call, but an expired session leads back to the login screen. */
  call: (method, params, file) => guard(app.vault.call(method, params, file)),

  report(err) {
    if (err.code !== 'reset') app.notify(explain(err));
  },

  notify(text, { undo, countdown, duration = countdown ?? 8000 } = {}) {
    clearTimeout(noticeTimer);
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

  /** Copies what an item is most often opened for: a password, or the number of a card. */
  copyQuick: ({ id, type }) => app.copy(type === 'card' ? 'Nomor kartu' : 'Password',
    app.call('get', { id }).then((entry) => (type === 'card' ? entry.details.number : entry.password))),

  /** Opens the vault with the master password: from the copy at once, or with the server. */
  async unlock(password) {
    const mine = worker;
    const copied = app.detached || opensAlone(await mine.copy);
    if (!copied) await admitted();
    await app.call('unlock', { password });
    let pending = false;
    if (copied && !app.detached) {
      pending = true;
      const fresh = app.refresh(false).then(() => { pending = false; });
      if (app.server !== 'lost') await Promise.race([fresh, new Promise((resolve) => { setTimeout(resolve, GRACE); })]);
      if (mine !== worker) throw new VaultError({ code: 'reset', message: 'signed out in the meantime' });
    }
    const early = pending;
    await app.open();
    if (early && !pending) await showList(); // the news came while the book was being opened
  },

  /** Shows the vault after a successful login or unlock. */
  async open() {
    strip = h('div', { class: 'strip', role: 'status', hidden: true });
    await load();
    lastActivity = Date.now();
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
      strip,
      h('main', {}, index.tabs, index.page, leaf));
    app.root.replaceChildren(book);
    index.render();
    if (location.hash === '#/new' || location.hash.endsWith('/edit')) history.replaceState(null, '', '#/');
    shownHash = location.hash;
    lookForTrouble(); // a warning can wait; the vault cannot
    await showRoute();
  },

  /** Opens the copy in this browser for what it is, whatever the server says. */
  async openCopy() {
    close();
    app.vault.reset();
    app.detached = true;
    worker = { copy: app.vault.call('openCopy') };
    try {
      app.stored = await worker.copy;
      app.email = app.stored.email;
      unlockScreen(app, `Salinan vault di perangkat ini, dari ${formatTime(app.stored.synced_at)}.`);
    } catch (err) {
      if (err.code === 'reset') return; // asked twice
      app.detached = false;
      failureScreen(app, explain(err), 'Kembali', () => start());
    }
  },

  /** Asks the server about its backups, and shows a warning by the list if they fail. */
  async refreshBackup() {
    app.backup = await app.call('backup');
    app.showAlerts();
    return app.backup;
  },

  /** The same for notifications. */
  async refreshChannels() {
    app.channels = await app.call('notify');
    app.showAlerts();
    return app.channels;
  },

  showAlerts: () => index?.renderAlerts(),

  /** Tells how many recovery codes are left after one was used to sign in. */
  async warnAboutRecoveryCodes(code) {
    if (/^[\d\s]+$/.test(code)) return; // from the authenticator app, or made with a passkey
    const { recovery_codes_left: left } = await app.call('twoFactor');
    app.notify(`Kode pemulihan itu sekarang tidak berlaku lagi. Tersisa ${left}.`);
  },

  /** Fetches changes from the server; by hand, or quietly when the page comes back into view. */
  async refresh(byHand) {
    if (byHand) retryAfter = RETRY_FIRST;
    try {
      const version = () => {
        const item = app.items.find(({ id }) => id === app.route?.id);
        return item && `${item.updated_at} ${item.deleted_at}`;
      };
      const before = version();
      try {
        await app.call('sync');
      } finally {
        await showList(); // also after a failure, because that is something to tell
      }
      lookForTrouble();
      // An open item must not go on showing a password that was changed elsewhere.
      if (failed || (app.route?.name === 'item' && version() !== before)) await showRoute();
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
    app.notify('Password lama dipakai lagi.');
  },

  async forgetHistory(entry) {
    await mutate('forgetHistory', { id: entry.id });
    await showRoute();
    app.notify(`Password lama ${entry.name} sudah dihapus.`);
  },

  /** Gives an item a file. The page still has to show it: see reopen. */
  attach: (entry, file) => mutate('attach', { id: entry.id, name: file.name }, file),

  async detach(entry, file) {
    await mutate('detach', { id: entry.id, attachment: file.id });
    await app.reopen(entry);
    app.notify(`${file.name} dihapus.`);
  },

  /** Shows an item again after a change, unless the user is somewhere else by now. */
  async reopen(entry) {
    if (app.route?.name !== 'item' || app.route.id !== entry.id) return;
    const { scrollTop } = leaf;
    await showRoute();
    if (leaf) leaf.scrollTop = scrollTop;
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
    if (!await worthLosing('Keluar')) return;
    try {
      if (!index) await admitted();
      await app.vault.call('logout');
    } catch (err) {
      if (!['unauthorized', 'storage'].includes(err.code)) {
        app.report(err);
        return;
      }
      if (err.code === 'storage') {
        leave('Kamu sudah keluar, tetapi salinan di perangkat ini tidak bisa dihapus. Hapus data situs ini lewat setelan browser.');
        return;
      }
    }
    leave('Kamu sudah keluar dari perangkat ini.');
  },

  async signOutEverywhere() {
    if (!await worthLosing('Keluarkan semua')) return;
    await app.call('revokeAll');
    leave('Semua perangkat sudah dikeluarkan.');
  },

  restart: (message) => restart(message),

  reroute: () => showRoute(),

  /** Scrolls the right page back up, for a page that replaces its own content. */
  toTop() { leaf.scrollTop = 0; },
};

function lookForTrouble() {
  for (const answer of [app.refreshBackup(), app.refreshChannels()]) answer.catch(() => {});
}

async function load() {
  const list = await app.call('list');
  app.email = list.email;
  app.items = list.items;
  app.broken = list.broken;
  app.syncedAt = list.synced_at;
  app.server = list.server;
  app.stored = list.copy;
  tellServer();
  clearTimeout(retryTimer);
  if (absent()) {
    retryTimer = setTimeout(retry, retryAfter);
    retryAfter = Math.min(2 * retryAfter, RETRY_LAST);
  } else {
    retryAfter = RETRY_FIRST;
  }
}

/** Whether the server should be there, and is not. */
const absent = () => ['lost', 'waiting'].includes(app.server);

/** Looks whether the server is back, if somebody is there to see it. */
function retry() {
  if (index && absent() && document.visibilityState === 'visible') app.refresh(false);
}

/** Says so above the pages when what they show does not come from the server right now. */
function tellServer() {
  if (!strip) return;
  const from = formatRecent(app.syncedAt);
  const text = {
    waiting: `Menghubungi server. Ini salinan dari ${from}.`,
    lost: app.stored ? `Server tidak terjangkau. Ini salinan dari ${from}, dan hanya bisa dibaca.`
      : 'Server tidak terjangkau. Vault hanya bisa dibaca, dan setelah terkunci baru bisa dibuka lagi saat server kembali.',
    none: `Ini salinan di perangkat ini dari ${from}, bukan isi server.`,
  }[app.server];
  strip.hidden = !text;
  if (!text || strip.dataset.server === app.server) {
    if (text) strip.firstChild.textContent = text;
    return;
  }
  strip.dataset.server = app.server;
  const button = (label, onclick) => h('button', { type: 'button', class: 'quiet', onclick }, label);
  strip.replaceChildren(h('span', {}, text), ...{
    waiting: [],
    lost: [button('Sambungkan', (event) => busy(event.target, 'Menghubungi\u2026', () => app.refresh(true), app.report))],
    none: [button('Tutup', () => restart())],
  }[app.server]);
}

/** Changes an item and brings the list up to date, also when the change was refused. */
async function mutate(method, params, file) {
  try {
    return await app.call(method, params, file);
  } finally {
    await showList();
  }
}

/** Brings the list on the screen up to date with the worker's. */
async function showList() {
  if (!index) return;
  await load();
  index?.render();
}

async function guard(work) {
  try {
    return await work;
  } catch (err) {
    // An open vault that is locked all of a sudden was the copy of another account.
    if (err.code === 'unauthorized') restart(explain(err));
    else if (err.code === 'locked' && index) restart();
    else throw err;
    err.code = 'reset'; // already dealt with; callers stay quiet about it
    throw err;
  }
}

// ---- locking ----

/** Drops everything decrypted that this page holds. */
function close() {
  index = leaf = book = strip = null;
  app.items = [];
  app.backup = app.channels = null;
  app.dirty = false;
  app.route = null;
  ticket++;
  clearTimeout(noticeTimer);
  clearTimeout(retryTimer);
  retryAfter = RETRY_FIRST;
  notice.replaceChildren();
  for (const dialog of document.querySelectorAll('dialog')) dialog.remove();
}

function lock(message) {
  if (!index) return;
  if (app.detached) {
    restart(message);
    return;
  }
  if (outdated) {
    location.reload();
    return;
  }
  close();
  app.vault.reset();
  begin();
  standBy(message, unlockScreen(app, message));
}

/** After signing out, nothing stays in this browser. */
function leave(message) {
  close();
  app.vault.reset();
  worker = app.stored = null;
  forgetPage().catch(() => {});
  history.replaceState(null, '', '#/');
  loginScreen(app, message);
}

/** Asks before signing out deletes a copy that has more than the server. */
async function worthLosing(action) {
  return !app.stored?.missing || confirmDialog({
    title: 'Hapus juga salinan lama?', danger: true, action,
    body: `Di perangkat ini ada salinan dengan ${app.stored.missing} item yang tidak ada di server. Keluar menghapus salinan itu.`,
  });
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
  retryAfter = RETRY_FIRST;
  if (absent()) retry();
  else if (index && !app.detached && !app.dirty && Date.now() - app.syncedAt > RESYNC_AFTER) app.refresh(false);
});
addEventListener('online', () => {
  retryAfter = RETRY_FIRST;
  retry();
});

// On a phone the page can stay open for weeks. It changes over to a new version the next time
// that the vault gets locked.
onNewVersion(() => { outdated = true; });

// Leaving the page destroys the vault, so the back button cannot bring it back open.
addEventListener('pagehide', () => {
  close();
  app.vault.stop();
  app.root.replaceChildren();
});
addEventListener('pageshow', (event) => { if (event.persisted) location.reload(); });

// ---- routes ----

const accountPages = {
  health: healthPage, '2fa': twoFactorPage, backup: backupPage, notify: notifyPage, offline: offlinePage, import: importPage,
  export: exportPage, devices: devicesPage, password: passwordPage,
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
  let problem = null;
  try {
    content = await pageFor(route);
  } catch (err) {
    if (err.code === 'reset') return;
    problem = err;
    content = h('div', { class: 'blank' }, h('p', {}, explain(err)), h('a', { class: 'plain', href: '#/' }, 'Ke daftar'));
  }
  if (mine !== ticket || !leaf) return; // the user has already moved on
  stopAsking();
  failed = Boolean(problem);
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

const opensAlone = (copy) => Boolean(copy && !copy.missing);

/** Lets a fresh worker look for a copy in this browser, and then ask the server. */
function begin() {
  const begun = app.vault.call('begin');
  const mine = worker = { copy: begun.then(({ copy }) => copy), server: begun.then(() => app.vault.call('contact')) };
  begun.then(({ wanted, copy }) => {
    if (mine === worker) app.stored = copy;
    // What another tab or the browser itself has left over is of no use without a copy.
    if (!wanted) return forgetPage();
  }).catch(() => {});
  for (const answer of [mine.copy, mine.server]) answer.catch(() => {}); // whoever waits for it hears about it
  app.server = 'waiting';
}

/** Shows how to get into the vault: with the copy at once, or after the server's answer. */
async function start(message) {
  loadingScreen(app);
  begin();
  const mine = worker;
  const copy = await mine.copy.catch(() => null);
  if (mine !== worker) return;
  if (opensAlone(copy)) app.email = copy.email;
  await standBy(message, opensAlone(copy) ? unlockScreen(app, message) : null);
}

/**
 * Waits for the server's first word about this browser, and shows the screen that fits.
 * remark writes on the unlock screen, if that is what the user sees in the meantime.
 */
async function standBy(message, remark) {
  const mine = worker;
  let at;
  try {
    at = await mine.server;
  } catch (err) {
    if (mine !== worker || err.code === 'reset') return;
    app.server = 'lost';
    if (!remark) {
      failureScreen(app, explain(err), 'Coba lagi', () => start(message));
    } else if (opensAlone(app.stored)) {
      const reason = err.code === 'unreachable' ? 'Server tidak terjangkau.' : explain(err);
      remark(`${reason} Yang akan terbuka salinan dari ${formatRecent(app.stored.synced_at)}, dan hanya bisa dibaca.`);
    }
    return;
  }
  if (mine !== worker) return;
  if (!at.signed_in) {
    turnAway(at, remark ? explain({ code: 'unauthorized' }) : message);
    return;
  }
  app.stored = at.copy;
  app.server = 'ok';
  if (at.copy) keepPage().catch(() => {}); // the browser may have dropped it, or have an old one
  if (index ? !at.unlocked : at.email !== app.email || !remark) {
    // Also when the copy turned out to be that of another account.
    app.email = at.email;
    if (index) restart(message);
    else unlockScreen(app, message);
  }
}

/** This browser is not signed in, or the server has no account yet. */
function turnAway(at, message) {
  if (index) { // opened from the copy
    restart(explain({ code: 'unauthorized' }));
    return;
  }
  app.stored = at.copy;
  if (at.initialized) loginScreen(app, message);
  else setupScreen(app);
}

/** Waits until the server has accepted this browser, and asks again if it did not answer. */
async function admitted() {
  const mine = worker;
  const at = await mine.server.catch(() => {
    mine.server = app.vault.call('contact');
    return mine.server;
  });
  if (at.signed_in) return;
  if (mine === worker) turnAway(at, explain({ code: 'unauthorized' }));
  throw new VaultError({ code: 'reset', message: 'not signed in' });
}

/** Leaves whatever is open, and starts from the beginning. */
function restart(message) {
  close();
  if (app.detached) history.replaceState(null, '', '#/'); // the server may not have that item
  app.detached = false;
  app.vault.reset();
  start(message);
}

start();
