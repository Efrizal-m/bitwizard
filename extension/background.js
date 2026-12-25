// The background script. It holds the vault, and does what the popup, the settings page
// and the keyboard shortcut ask for.
//
// The browser stops this script after half a minute without work and starts it again when
// something happens. What has to survive that is in storage: on disk only what the
// command-line client keeps there too, an encrypted copy of the vault and the session
// token; the key of an unlocked vault only in session storage, which is in memory, out of
// reach of web pages, and gone when the browser closes.
import { EVERY_SITE } from './access.js';
import { core, stop } from './core.js';

const LOCK_AFTER = 15; // minutes away from the computer
const OFFER_FOR = 10; // minutes that a login which was sent to a site can still be saved
const { local, session } = chrome.storage;
console.log('BW skrip latar mulai'); // temporary
addEventListener('error', (e) => console.log(`BW ERROR ${e.message} ${e.error?.stack}`));
addEventListener('unhandledrejection', (e) => console.log(`BW DITOLAK ${e.reason} ${e.reason?.stack}`));

// Scripts in web pages have no business in here either. Firefox has no such switch.
local.setAccessLevel?.({ accessLevel: 'TRUSTED_CONTEXTS' });

const fail = (code, message) => Object.assign(new Error(message), { code });

// ---- the vault ----

let opened = null;

/** Puts the core back to where it was before the browser stopped this script. */
function open() {
  opened ??= (async () => {
    const [{ state = '' }, { unlocked }] = await Promise.all([local.get('state'), session.get('unlocked')]);
    try {
      await core('restore', { state, session: unlocked });
    } catch (err) {
      if (err.code !== 'damaged') throw err;
      await local.remove('state'); // it is only a copy, and signing in brings a new one
    }
  })().catch((err) => {
    opened = null;
    throw err;
  });
  return opened;
}

async function call(method, params) {
  for (;;) {
    const mine = open();
    await mine;
    if (opened === mine) return core(method, params); // otherwise it was locked just now
  }
}

const keepCopy = async () => local.set({ state: await core('state') });

async function unlockedWith(key) {
  await session.set({ unlocked: key, seen: Date.now() });
  await chrome.alarms.create('tick', { periodInMinutes: 1 });
  await showState();
}

async function lock() {
  opened = null;
  stop();
  await session.clear();
  await chrome.alarms.clear('tick');
  await showState();
}

/** Removes the vault from this browser, and with it every access that was asked for. */
async function forget() {
  await Promise.all([local.remove('state'), lock()]);
  await setOffering({ on: false });
  const { origins } = await chrome.permissions.getAll();
  if (origins.length) await chrome.permissions.remove({ origins });
}

let syncing = null;

/** Fetches what has changed on the server. Resolves to whether anything did. */
function sync() {
  syncing ??= (async () => {
    try {
      const changed = await call('sync');
      if (changed) await keepCopy();
      await session.set({ syncedAt: Date.now() });
      return changed > 0;
    } catch (err) {
      // The session was ended from another device, so this one must not keep a copy.
      if (err.code === 'unauthorized') await forget();
      throw err;
    }
  })().finally(() => { syncing = null; });
  return syncing;
}

/** Changes an item on the server, and the copy here with it. */
async function change(method, params) {
  try {
    return await call(method, params);
  } catch (err) {
    if (err.code === 'unauthorized') await forget();
    throw err;
  } finally {
    // Also after a conflict, which brings the newer version. Should it fail, the next sync
    // fetches the item again.
    if (opened) await keepCopy().catch(() => {});
  }
}

// ---- locking ----

chrome.idle.setDetectionInterval(LOCK_AFTER * 60);
chrome.idle.onStateChanged.addListener((state) => { if (state !== 'active') lock(); });

/** A computer that slept does not always say so. The gap between two ticks does. */
async function lockIfAway() {
  const { unlocked, seen } = await session.get(['unlocked', 'seen']);
  if (!unlocked) return;
  if (Date.now() - seen > LOCK_AFTER * 60_000) await lock();
  else await session.set({ seen: Date.now() });
}

async function showState() {
  const { unlocked } = await session.get('unlocked');
  const name = unlocked ? 'icon' : 'locked';
  await chrome.action.setIcon({ path: { 16: `${name}-16.png`, 32: `${name}-32.png` } });
  await chrome.action.setTitle({ title: unlocked ? 'BitWizard' : 'BitWizard (terkunci)' });
}

// ---- web pages ----

const originOf = (url) => {
  try { return new URL(url).origin; } catch { return ''; }
};

/** Does a task in a tab, in every frame that belongs to origin. See page.js. */
async function inPage(tabId, origin, task, values = null) {
  const target = { tabId, allFrames: true };
  try {
    await chrome.scripting.executeScript({ target, files: ['page.js'] });
    const answers = await chrome.scripting.executeScript({
      target, args: [origin, task, values], func: (...args) => globalThis.bitwizardPage?.run(...args) ?? null,
    });
    return answers.map(({ result }) => result).filter(Boolean);
  } catch (err) {
    throw fail('page_closed', err.message);
  }
}

async function put(tabId, origin, task, login) {
  const done = (await inPage(tabId, origin, task, login)).flat();
  if (!done.length) throw fail('no_fields', 'there is no field for this login on the page');
}

const remember = async (tabId, id) => {
  const { recent = {} } = await session.get('recent');
  await session.set({ recent: { ...recent, [tabId]: id } });
};

async function fill({ tabId, url, id }) {
  // The core refuses if the login does not belong to this address.
  const { origin, ...login } = await call('login', { id, url });
  await put(tabId, origin, 'fill', login);
  await remember(tabId, id); // the next page may ask for a code
}

/** The shortcut fills if it is clear which login is meant. Resolves to whether it was. */
async function fillByKey({ id: tabId, url }) {
  await lockIfAway();
  if (!url || !(await call('status')).unlocked) return false;
  const { matches } = await call('look', { url });
  const { recent = {} } = await session.get('recent');
  const sameHost = matches.filter((m) => m.same_host);
  const candidates = sameHost.length ? sameHost : matches;
  const login = matches.find(({ id }) => id === recent[tabId]) ?? (candidates.length === 1 ? candidates[0] : null);
  if (login) await fill({ tabId, url, id: login.id });
  return login !== null;
}

chrome.commands.onCommand.addListener(async (command, tab) => {
  if (command !== 'fill') return;
  const t0 = performance.now(); const bw = (what) => console.log(`BW ${what} ${Math.round(performance.now() - t0)}`);
  globalThis.bw = bw; bw('perintah');
  try {
    if (await fillByKey(tab)) return;
  } catch (err) {
    await session.set({ missed: { tabId: tab.id, code: err.code } }); // the popup says why
  }
  bw('terkunci atau tidak jelas');
  await openPopup(tab);
  bw('openPopup selesai');
});

/** Small windows, such as those for signing in with another account, have no toolbar. */
async function openPopup({ id, url, windowId }) {
  if ((await chrome.windows.get(windowId)).type === 'normal') {
    globalThis.bw?.('jendela biasa');
    await chrome.action.openPopup().catch((err) => globalThis.bw?.(`openPopup DITOLAK: ${err.message}`)); // it may be open already
  } else {
    await chrome.windows.create({ type: 'popup', width: 400, height: 560, url: `popup.html?${new URLSearchParams({ tab: id, url })}` });
  }
}

// ---- logins to save ----

/** Notes a login that was just sent to a site. This only runs with the offer switched on. */
async function submitted({ username, password }, { tab, url }) {
  const { signed_in: signedIn, unlocked, server } = await call('status');
  if (!signedIn || !tab || originOf(url) === server || typeof password !== 'string' || !password) return;
  const login = { url, username: String(username ?? ''), password };
  if (unlocked && (await call('judge', login)).state === 'known') return;
  const { offers = {} } = await session.get('offers');
  await session.set({ offers: { ...offers, [tab.id]: login } });
  await chrome.alarms.create('offers', { delayInMinutes: OFFER_FOR });
  await showOffer(tab.id);
}

/** Marks the toolbar button of a tab that has a login to save. */
async function showOffer(tabId) {
  const { offers = {} } = await session.get('offers');
  await chrome.action.setBadgeBackgroundColor({ color: '#ffe45e' });
  await chrome.action.setBadgeTextColor({ color: '#1c2140' });
  await chrome.action.setBadgeText({ tabId, text: offers[tabId] ? '+' : '' });
}

/**
 * What the user has typed into the page, and whether to offer saving it. A login that was
 * sent a moment ago counts too, because by now there usually is another page.
 */
async function typedIn(tabId, url) {
  const origin = originOf(url);
  if (!origin || origin === (await call('status')).server) return {};
  const answers = await inPage(tabId, origin, 'read').catch(() => []);
  const { offers = {} } = await session.get('offers');
  const typed = answers.find((login) => login.password) ?? answers.find((login) => login.form);
  const login = typed?.password ? { ...typed, url } : offers[tabId];
  const verdict = login && await call('judge', login);
  return { typed, offer: verdict && verdict.state !== 'known' ? { ...login, ...verdict } : undefined };
}

async function dismiss({ tabId }) {
  const { offers = {} } = await session.get('offers');
  delete offers[tabId];
  await session.set({ offers });
  await showOffer(tabId);
}

/** Watching for new logins needs access to every site, which the settings page asks for. */
async function setOffering({ on }) {
  await chrome.scripting.unregisterContentScripts({ ids: ['watch'] }).catch(() => {}); // it may not be there
  if (on) {
    await chrome.scripting.registerContentScripts([{ id: 'watch', matches: EVERY_SITE.origins, js: ['page.js', 'watch.js'], runAt: 'document_start' }]);
  } else {
    await chrome.permissions.remove(EVERY_SITE);
  }
  await local.set({ offering: on });
}

// ---- the clipboard ----

/** Only a page can reach the clipboard. Chrome has invisible ones for that. */
async function clearClipboard() {
  if (!chrome.offscreen) {
    await navigator.clipboard.writeText(' ');
    return;
  }
  await chrome.offscreen.createDocument({ url: 'offscreen.html', reasons: ['CLIPBOARD'], justification: 'Wipes a copied password from the clipboard' });
  await chrome.offscreen.closeDocument();
}

chrome.alarms.onAlarm.addListener(({ name }) => {
  if (name === 'tick') lockIfAway();
  if (name === 'clipboard') clearClipboard();
  if (name === 'offers') session.remove('offers');
});

// ---- what the extension's own pages can ask for ----

const methods = {
  async status() {
    const [status, { last, offering = false }, { syncedAt = 0 }] = await Promise.all([
      call('status'), local.get(['last', 'offering']), session.get('syncedAt')]);
    return { ...status, last, offering, synced_at: syncedAt };
  },

  async signIn(credentials) {
    const key = await core('signIn', credentials);
    opened = Promise.resolve();
    await keepCopy();
    await unlockedWith(key);
    const { server, email } = await core('status');
    await local.set({ last: { server, email } });
    await sync().catch(() => {}); // signed in is signed in; the popup tries again
  },

  async unlock({ password }) {
    await unlockedWith(await call('unlock', { password }));
    sync().catch(() => {}); // the copy is good enough until the server answers
  },

  lock,
  sync,

  /** Signs out here in any case. Resolves to whether the server knows about it. */
  async signOut() {
    const told = call('signOut').then(() => true, () => false);
    await local.remove(['state', 'last']);
    const known = await Promise.race([told, new Promise((resolve) => { setTimeout(resolve, 5000, false); })]);
    await forget();
    return known;
  },

  async look({ tabId, url }) {
    const { missed } = await session.get('missed');
    await session.remove('missed');
    return { page: await call('look', { url }), ...await typedIn(tabId, url), missed: missed?.tabId === tabId ? missed.code : undefined };
  },

  fill,
  dismiss,
  setOffering,

  /** Saves a new login, and with andFill also puts it into the page's sign-up form. */
  async save({ tabId, url, name, username, password, andFill }) {
    const { id } = await change('add', { url, name, username, password });
    await dismiss({ tabId });
    await remember(tabId, id);
    if (andFill) await put(tabId, originOf(url), 'fillNew', { username, password });
  },

  async setPassword({ tabId, id, password }) {
    await change('setPassword', { id, password });
    await dismiss({ tabId });
  },

  addAddress: ({ id, url }) => change('addAddress', { id, url }),

  copied: () => chrome.alarms.create('clipboard', { delayInMinutes: 0.5 }),

  list: () => call('list'),
  get: ({ id }) => call('get', { id }),
  code: ({ id }) => call('code', { id }),
  generate: ({ options }) => call('generate', { options }),
  passphrase: ({ words }) => call('passphrase', { words }),
};

chrome.runtime.onMessage.addListener((message, sender, answer) => {
  // Only the extension's own pages can ask for something. A script in a web page can at
  // most report a login or that a page has opened, and never gets an answer.
  if (!sender.url?.startsWith(chrome.runtime.getURL(''))) {
    if (message.submitted) submitted(message.submitted, sender).catch(() => {});
    else if (sender.tab) showOffer(sender.tab.id).catch(() => {}); // the browser takes the mark off with every new page
    return false;
  }
  const work = methods[message.method];
  lockIfAway().then(() => work(message.params ?? {})).then(
    (result) => answer({ result }),
    ({ code = 'invalid', message: text, retry_after }) => answer({ error: { code, message: text, retry_after } }),
  );
  return true;
});

chrome.runtime.onInstalled.addListener(async ({ reason }) => {
  const { offering } = await local.get('offering');
  if (offering) await setOffering({ on: true }); // an update drops the registered scripts
  if (reason === 'install') await chrome.runtime.openOptionsPage();
});

showState();
