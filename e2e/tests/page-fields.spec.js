// The script that fills web pages, tried on the kinds of forms that sites have. It runs in
// every engine here; extension.spec.js covers it inside the real extension.
import { join } from 'node:path';
import { test, expect } from '@playwright/test';

const script = join(import.meta.dirname, '..', '..', 'extension', 'page.js');
const origin = 'https://contoh.test';
const login = { username: 'budi@example.com', password: 'kunci-1', code: '482913' };

async function open(page, html) {
  await page.route(`${origin}/**`, (route) => route.fulfill({ contentType: 'text/html', body: `<!doctype html><meta charset="utf-8"><body>${html}` }));
  await page.goto(origin);
  await page.addScriptTag({ path: script });
}
const run = (page, task, values, at = origin) => page.evaluate(([o, t, v]) => globalThis.bitwizardPage.run(o, t, v), [at, task, values]);
const values = (page) => page.evaluate(() => Object.fromEntries([...document.querySelectorAll('input')].map((el, i) => [el.id || el.name || i, el.value])));

test('fills a plain login form and leaves the cursor in the password', async ({ page }) => {
  await open(page, `<form action="/cari"><input name="q" type="text" placeholder="Cari produk"></form>
    <form><input type="email" id="promo" placeholder="Email untuk promo"></form>
    <form id="login"><label>Nomor HP atau email <input type="text" id="name"></label>
    <label>Kata sandi <input type="password" id="pass"></label><label><input type="checkbox" id="ingat">Ingat saya</label><button>Masuk</button></form>`);
  expect(await run(page, 'fill', login)).toEqual(['username', 'password']);
  expect(await values(page)).toEqual({ q: '', promo: '', name: login.username, pass: login.password, ingat: 'on' });
  expect(await page.evaluate(() => document.activeElement.id)).toBe('pass');
});

test('works without a form element, and tells the scripts of the page', async ({ page }) => {
  // React keeps its own idea of a field's value and ignores events that do not change it.
  await open(page, `<div><input id="name" autocomplete="username"><input id="pass" type="password" autocomplete="current-password"></div>
    <script>globalThis.seen = {};
      for (const el of document.querySelectorAll('input')) {
        const real = Object.getOwnPropertyDescriptor(HTMLInputElement.prototype, 'value'); let tracked = '';
        Object.defineProperty(el, 'value', { get() { return real.get.call(this); }, set(v) { tracked = v; real.set.call(this, v); } });
        document.addEventListener('input', (e) => { if (e.target === el && el.value !== tracked) { tracked = el.value; seen[el.id] = el.value; } });
      }</script>`);
  expect(await run(page, 'fill', login)).toEqual(['username', 'password']);
  expect(await page.evaluate(() => globalThis.seen)).toEqual({ name: login.username, pass: login.password });
});

test('follows a login that is spread over several pages', async ({ page }) => {
  await open(page, `<form><label>Email atau nomor HP<input id="name" type="text" name="identifier"></label><button>Lanjut</button></form>`);
  expect(await run(page, 'fill', login)).toEqual(['username']);
  await open(page, `<form><input type="hidden" name="email" value="budi@example.com"><input type="password" id="pass"></form>`);
  expect(await run(page, 'fill', login)).toEqual(['password']);
  await open(page, `<form><label>Masukkan kode verifikasi<input id="kode" type="text" inputmode="numeric" maxlength="6"></label></form>`);
  expect(await run(page, 'fill', login)).toEqual(['code']);
  expect(await values(page)).toEqual({ kode: login.code });
});

test('fills a code in one field, in six boxes, or next to the password', async ({ page }) => {
  await open(page, '<input id="a" autocomplete="one-time-code">');
  expect(await run(page, 'fill', login)).toEqual(['code']);
  await open(page, Array.from({ length: 6 }, (_, i) => `<input id="d${i}" type="tel" maxlength="1">`).join(''));
  expect(await run(page, 'fill', login)).toEqual(['code']);
  expect(Object.values(await values(page)).join('')).toBe(login.code);
  await open(page, '<form><input id="name" name="username"><input id="pass" type="password"><input id="otp" name="otp" type="password"></form>');
  expect(await run(page, 'fill', login)).toEqual(['code', 'username', 'password']);
  expect(await values(page)).toEqual({ name: login.username, pass: login.password, otp: login.code });
  // A login without a code leaves such a field alone.
  await open(page, '<form><input id="name" name="username"><input id="pass" type="password"><input id="otp" name="otp" type="password"></form>');
  expect(await run(page, 'fill', { ...login, code: '' })).toEqual(['username', 'password']);
  expect((await values(page)).otp).toBe('');
});

test('never fills what the user cannot see, or what is not a login', async ({ page }) => {
  await open(page, `<form><input id="h1" type="password" style="display:none"><input id="h2" name="email" style="visibility:hidden">
    <input id="h3" type="password" style="opacity:0"><input id="h4" type="password" style="position:absolute;left:-9999px">
    <div style="opacity:0"><input id="h5" type="password"></div><input id="h6" type="password" style="width:1px;height:1px;padding:0;border:0">
    <input id="h7" type="password" disabled><input id="h8" type="password" readonly>
    <input id="kartu" name="card_number"><input id="cvv" name="cvv" maxlength="3"></form>`);
  expect(await run(page, 'fill', login)).toEqual([]);
  expect(Object.values(await values(page)).join('')).toBe('');
});

test('keeps an existing login out of forms for a new password', async ({ page }) => {
  const signUp = `<form id="daftar"><input id="n1" name="email"><label>Kata sandi baru<input id="p1" type="password"></label>
    <label>Konfirmasi kata sandi<input id="p2" type="password"></label></form>`;
  await open(page, signUp);
  expect(await run(page, 'fill', login)).toEqual([]);
  expect(await run(page, 'fillNew', login)).toEqual(['username', 'password']);
  expect(await values(page)).toEqual({ n1: login.username, p1: login.password, p2: login.password });

  await open(page, `${signUp}<form id="masuk"><input id="n" name="email"><input id="p" type="password" autocomplete="current-password"></form>`);
  expect(await run(page, 'fill', login)).toEqual(['username', 'password']);
  expect(await values(page)).toEqual({ n1: '', p1: '', p2: '', n: login.username, p: login.password });
});

test('fills the form that the cursor is in', async ({ page }) => {
  await open(page, `<form><input id="n1" name="user"><input id="p1" type="password"></form><form><input id="n2" name="user"><input id="p2" type="password"></form>`);
  await page.locator('#n2').focus();
  await run(page, 'fill', login);
  expect(await values(page)).toEqual({ n1: '', p1: '', n2: login.username, p2: login.password });
});

test('finds fields inside web components', async ({ page }) => {
  await open(page, `<login-box></login-box><script>customElements.define('login-box', class extends HTMLElement {
    constructor() { super(); this.attachShadow({ mode: 'open' }).innerHTML = '<input id="n" name="username"><input id="p" type="password">'; } });</script>`);
  expect(await run(page, 'fill', login)).toEqual(['username', 'password']);
  expect(await page.evaluate(() => [...document.querySelector('login-box').shadowRoot.querySelectorAll('input')].map((el) => el.value))).toEqual([login.username, login.password]);
});

test('reads what was typed, so that it can be saved', async ({ page }) => {
  const read = async () => {
    const { username, password, form, signUp } = await run(page, 'read');
    return [username, password, signUp ? 'sign-up' : form ? 'login' : 'no form'];
  };
  await open(page, `<form><input name="q" value="sepatu" type="search"></form><form><input id="n" name="email"><input id="p" type="password"></form>`);
  expect(await read()).toEqual(['', '', 'login']);
  await page.locator('#n').fill(' budi@example.com ');
  expect(await read()).toEqual(['budi@example.com', '', 'login']);
  await page.locator('#p').fill('baru-1');
  expect(await read()).toEqual(['budi@example.com', 'baru-1', 'login']);

  // The second page of a login, with the name from the first one tucked away.
  await open(page, '<form><input type="hidden" name="email" value="siti@example.com"><input type="password" value="p-2"></form>');
  expect(await read()).toEqual(['siti@example.com', 'p-2', 'login']);

  // Changing a password: the new one is what counts.
  await open(page, `<form><input autocomplete="username" value="budi" readonly><input type="password" autocomplete="current-password" value="lama">
    <input type="password" autocomplete="new-password" value="baru"><input type="password" autocomplete="new-password" value="baru"></form>`);
  expect(await read()).toEqual(['budi', 'baru', 'sign-up']);
  await open(page, '<input name="q" value="sepatu">');
  expect(await read()).toEqual(['', '', 'no form']);

  // BitWizard's web vault has a password field too, for the one password that is not to be saved.
  await open(page, '<meta name="application-name" content="BitWizard"><form><input type="email" value="budi@example.com"><input type="password" value="utama"></form>');
  expect(await run(page, 'read')).toBeNull();
});

test('does nothing in a document of another origin', async ({ page }) => {
  await open(page, '<form><input name="user"><input type="password"></form>');
  for (const other of ['https://contoh.test:8443', 'http://contoh.test', 'https://www.contoh.test', '']) {
    expect(await run(page, 'fill', login, other)).toBeNull();
  }
  expect(Object.values(await values(page)).join('')).toBe('');

  // Sites show uploaded pages in a sandbox. Those have the address, but not the origin.
  await page.route(`${origin}/kiriman`, (route) => route.fulfill({ contentType: 'text/html', headers: { 'content-security-policy': 'sandbox allow-scripts' }, body: '<input type="password">' }));
  await page.goto(`${origin}/kiriman`);
  await page.addScriptTag({ path: script });
  expect(await page.evaluate(() => location.origin)).toBe(origin);
  expect(await run(page, 'fill', login)).toBeNull();
});
