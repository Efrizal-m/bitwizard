// What could differ in Firefox: another kind of background script, its own rules for
// permissions, popups and the clipboard, and another wall between pages and extensions.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { test as base, expect, email, master } from './helpers.js';
import { pause, press, seed } from './extension.js';
import { Firefox } from './firefox.js';

const test = base.extend({
  firefox: async ({ server }, use, info) => {
    await server.restart({ BITWIZARD_TRUST_PROXY: '1' });
    const firefox = new Firefox(server);
    await firefox.start();
    await use(firefox);
    if (info.status !== info.expectedStatus) {
      const state = await firefox.inside(`return JSON.stringify({ active: Services.focus.activeWindow?.location.href, focused: Services.focus.focusedElement?.outerHTML.slice(0, 200),
        popups: [...document.querySelectorAll('.webextension-popup-browser')].map((el) => [el.currentURI?.spec, el.closest('panel')?.state, el.contentTitle]) })`).catch((err) => err.message);
      console.log(`Firefox ${firefox.version}\n${state}\n${firefox.log.slice(-3000)}`);
    }
    await firefox.dispose();
  },
});

const login = '<form action="/masuk"><label>Email <input name="user"></label><label>Kata sandi <input name="pass" type="password"></label><button>Masuk</button></form>';

test('works in Firefox as well', async ({ firefox, server }) => {
  test.setTimeout(180_000);
  await seed(server, [{ name: 'Toko', sites: ['toko.example'], username: email, password: 'kunci-toko-1' }]);
  firefox.sites = { 'www.toko.example': login, 'forum.example': login };
  const typed = () => firefox.run(() => [...document.querySelectorAll('input')].map((el) => el.value));
  const text = () => firefox.run(() => document.body.innerText);
  const filled = [email, 'kunci-toko-1'];

  await firefox.page('options.html');
  await firefox.type('Alamat server', 'vault.example');
  await firefox.type('Email', email);
  await firefox.type('Master password', master);
  await firefox.click('Sambungkan');
  await expect.poll(text).toContain('Ekstensi tersambung');
  expect(await text()).toContain('Alt+L');

  await firefox.visit('www.toko.example');
  await press('alt+l');
  await expect.poll(typed).toEqual(filled);

  // The real popup: its first button has the focus, so Enter fills the page.
  await firefox.visit('www.toko.example');
  expect(await typed()).toEqual(['', '']);
  await press('alt+shift+l');
  await pause(2000);
  console.log(await firefox.inside(`return JSON.stringify([Services.focus.activeWindow?.location.href, Services.focus.focusedElement?.outerHTML.slice(0, 200), [...document.querySelectorAll('.webextension-popup-browser')].map((el) => [el.currentURI?.spec, el.closest('panel')?.state])])`));
  console.log('SNAPSHOT', await firefox.inside(`return (async () => { const el = document.querySelector('.webextension-popup-browser'); if (!el) return 'none';
    const b = await el.browsingContext.currentWindowGlobal.drawSnapshot(null, 1, 'white'); const c = document.createElementNS('http://www.w3.org/1999/xhtml', 'canvas'); c.width = b.width; c.height = b.height; c.getContext('2d').drawImage(b, 0, 0); return c.toDataURL(); })()`).catch((err) => err.message));
  await press('Return');
  await expect.poll(typed).toEqual(filled);

  await firefox.visit('forum.example');
  await firefox.type('user', 'budi_s');
  await firefox.type('pass', 'rahasia-1');
  await press('alt+shift+l');
  await pause(2000);
  await press('Return', 'Escape'); // saves what was typed, and closes the popup
  await expect.poll(async () => {
    await server.cli('sync');
    return server.cli('get', 'forum.example', '--field', 'password').catch(() => '');
  }).toBe('rahasia-1');

  // Locked, the shortcut opens the popup, which asks for the master password.
  await firefox.page('options.html');
  await firefox.run(() => chrome.runtime.sendMessage({ method: 'lock' }));
  await expect.poll(text).toContain('Terkunci.');
  await firefox.visit('www.toko.example');
  await press('alt+l');
  await pause(2000);
  await promisify(execFile)('xdotool', ['type', master]);
  await press('Return');
  await pause(3000);
  await press('Return');
  await expect.poll(typed).toEqual(filled);

  // The clipboard, from the same popup in a tab, where the test can reach its buttons.
  const clipboard = async () => (await promisify(execFile)('xclip', ['-o', '-selection', 'clipboard'])).stdout;
  await firefox.page('popup.html');
  await firefox.type('Cari di semua item', 'toko');
  await firefox.click('Toko');
  await firefox.click('Salin password');
  await expect.poll(clipboard).toBe('kunci-toko-1');
  await expect.poll(clipboard, { timeout: 45_000, intervals: [1000] }).toBe(' ');

  await firefox.page('options.html');
  await firefox.click('Keluar dari browser ini');
  await expect.poll(text).toContain('Sambungkan ekstensi ini ke server milikmu.');
  expect(await firefox.run(async () => [Object.keys(await chrome.storage.local.get()), (await chrome.permissions.getAll()).origins])).toEqual([['offering'], []]);
});
