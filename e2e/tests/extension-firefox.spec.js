// What could differ in Firefox: another kind of background script, its own rules for
// permissions, popups and the clipboard, and another wall between pages and extensions.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { test as base, expect, email, master } from './helpers.js';
import { press, seed } from './extension.js';
import { Firefox } from './firefox.js';

const test = base.extend({
  firefox: async ({ server }, use, info) => {
    await server.restart({ BITWIZARD_TRUST_PROXY: '1' });
    const firefox = new Firefox(server);
    await firefox.start();
    await use(firefox);
    if (info.status !== info.expectedStatus) console.log(`Firefox ${firefox.version}\n${firefox.log.slice(-3000)}`);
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
  // What Enter or typing goes to in the real popup.
  const popupFocus = () => firefox.inPopup(() => document.activeElement.getAttribute('aria-label') ?? document.activeElement.textContent);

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
  await expect.poll(popupFocus).toBe('Isi Toko');
  await press('Return');
  await expect.poll(typed).toEqual(filled);

  await firefox.visit('forum.example');
  await firefox.type('user', 'budi_s');
  await firefox.type('pass', 'rahasia-1');
  await press('alt+shift+l');
  await expect.poll(popupFocus).toBe('Simpan');
  await press('Return');
  await expect.poll(popupFocus).toBe('Isi forum.example'); // saved, and offered like the others
  await press('Escape');
  await expect.poll(async () => {
    await server.cli('sync');
    return server.cli('get', 'forum.example', '--field', 'password').catch(() => '');
  }).toBe('rahasia-1');

  // Locked, the shortcut opens the popup, which asks for the master password.
  await firefox.page('options.html');
  await firefox.run(() => chrome.runtime.sendMessage({ method: 'lock' }));
  await expect.poll(text).toContain('Terkunci.');
  await firefox.visit('www.toko.example');
  let t = Date.now();
  const lap = (what) => { console.log(`UKUR ${what}: ${Date.now() - t} ms`); t = Date.now(); };
  await press('alt+l');
  await expect.poll(() => firefox.inPopup(() => document.activeElement.type), { timeout: 30_000, intervals: [50] }).toBe('password');
  lap('popup terkunci terbuka');
  await promisify(execFile)('xdotool', ['type', master]);
  console.log('UKUR isi kolom', await firefox.inPopup(() => document.activeElement.value === 'kuda benar baterai staples'));
  t = Date.now();
  await press('Return');
  await expect.poll(async () => { const now = await popupFocus(); if (now !== 'Isi Toko') console.log('UKUR fokus', now, await firefox.inPopup(() => document.body.innerText.replace(/\s+/g, ' ').slice(0, 160))); return now; }, { timeout: 30_000, intervals: [300] }).toBe('Isi Toko');
  lap('terbuka lagi');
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
