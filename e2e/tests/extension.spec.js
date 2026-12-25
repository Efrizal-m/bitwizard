import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test, expect, allow, connect, email, fillSignIn, master, pause, press, seed } from './extension.js';
import { enableTwoFactor, formerPasswords, openAccount, passkeyDevice, signIn, totp } from './helpers.js';

const vault = { url: 'https://vault.example' };
const shop = { name: 'Toko', sites: ['toko.example'], username: email, password: 'kunci-toko-1' };
const forms = {
  login: '<form action="/masuk"><label>Email <input name="user"></label><label>Kata sandi <input name="pass" type="password"></label><button>Masuk</button></form>',
  name: '<form action="/sandi"><label>Email <input name="user"></label><button>Lanjut</button></form>',
  password: '<form action="/kode"><input type="hidden" name="email" value="x"><label>Kata sandi <input name="pass" type="password"></label><button>Masuk</button></form>',
  code: '<form action="/beranda"><label>Kode OTP <input name="otp" maxlength="6"></label><button>Lanjut</button></form>',
  signUp: `<form action="/beranda"><label>Email <input name="user" type="email"></label><label>Buat kata sandi <input name="pass" type="password" autocomplete="new-password"></label>
    <label>Ulangi kata sandi <input name="again" type="password" autocomplete="new-password"></label><button>Daftar</button></form>`,
  home: '<h1>Beranda</h1>',
};

/** What is in the fields of the page, by name. */
const typed = (page) => page.evaluate(() => Object.fromEntries([...document.querySelectorAll('input:not([type=hidden])')].map((el) => [el.name, el.value])));

async function type(page, values) {
  for (const [name, value] of Object.entries(values)) await page.locator(`[name=${name}]`).fill(value);
}

test('connects once the browser allows it, with a two-factor code', async ({ chrome, server }) => {
  test.slow();
  await seed(server, [shop]);
  await signIn(chrome.page, vault);
  const { key } = await enableTwoFactor(chrome.page);

  const settings = await chrome.settings();
  const sambungkan = settings.getByRole('button', { name: 'Sambungkan' });
  await settings.getByLabel('Email').fill(email);
  await settings.getByLabel('Master password').fill(master);
  await settings.getByLabel('Alamat server').fill('http://192.168.1.10:8222');
  await sambungkan.click();
  await expect(settings.getByRole('alert')).toContainText('harus diawali https://');

  await fillSignIn(settings);
  await pause(800);
  await press('space'); // "Deny" is what the browser suggests
  await expect(settings.getByRole('alert')).toContainText('Tanpa izin itu ekstensi tidak bisa menghubungi server');
  await sambungkan.click();
  await allow();
  await settings.getByLabel('Kode verifikasi').fill(totp(key, 1));
  await settings.getByRole('button', { name: 'Lanjutkan' }).click();
  await expect(settings.getByRole('heading', { name: 'Ekstensi tersambung' })).toBeVisible();
  await expect(settings.getByText('Alt+L', { exact: true })).toBeVisible();

  await chrome.page.bringToFront();
  await openAccount(chrome.page, 'Perangkat');
  await expect(chrome.page.getByText('Ekstensi Chrome di Linux')).toBeVisible();
});

test('connects with a code from the web vault if there are only passkeys', async ({ chrome, server }) => {
  test.slow();
  await seed(server, [shop]);
  const { page } = chrome;
  await passkeyDevice(page);
  await signIn(page, vault);
  await openAccount(page, 'Verifikasi dua langkah');
  await page.getByRole('button', { name: 'Buat passkey' }).click();
  await page.getByLabel('Master password').fill(master);
  await page.getByRole('button', { name: 'Buat passkey' }).click();
  await page.getByRole('button', { name: 'Sudah saya catat' }).click();

  const settings = await chrome.settings();
  await fillSignIn(settings);
  await allow();
  await expect(settings.getByText('Passkey belum bisa dipakai di sini.')).toBeVisible();
  await settings.getByLabel('Kode verifikasi').fill('1234 5678');
  await settings.getByRole('button', { name: 'Lanjutkan' }).click();
  await expect(settings.getByRole('alert')).toContainText('Kode salah, sudah pernah dipakai');

  await page.bringToFront();
  await page.getByRole('button', { name: 'Buat kode', exact: true }).click();
  await page.getByLabel('Master password').fill(master);
  await page.getByRole('button', { name: 'Buat kode' }).click();
  const code = await page.locator('.usercode').innerText();
  await settings.bringToFront();
  await settings.getByLabel('Kode verifikasi').fill(code);
  await settings.getByRole('button', { name: 'Lanjutkan' }).click();
  await expect(settings.getByRole('heading', { name: 'Ekstensi tersambung' })).toBeVisible();
});

test('fills with one key press, or from the popup', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  chrome.sites = { 'www.toko.example': forms.login, 'www.toko.example/masuk': forms.home };
  const page = await chrome.visit('www.toko.example');
  await press('alt+l');
  await expect.poll(() => typed(page)).toEqual({ user: email, pass: shop.password });
  await press('Return'); // nothing is sent before the user does it
  await expect(page.getByRole('heading', { name: 'Beranda' })).toBeVisible();

  await chrome.visit('www.toko.example');
  const popup = await chrome.popup();
  await expect(popup.getByRole('heading', { name: 'toko.example' })).toBeVisible();
  await expect(popup.getByRole('button', { name: 'Isi Toko' })).toBeFocused();
  await press('Return');
  await expect.poll(() => typed(page)).toEqual({ user: email, pass: shop.password });
  await expect.poll(() => popup.isClosed()).toBe(true);
});

test('follows a login over several pages and remembers which one was meant', async ({ chrome, server }) => {
  const key = 'JBSWY3DPEHPK3PXP';
  await seed(server, [shop, { ...shop, name: 'Toko kantor', username: 'kantor@example.com', password: 'kunci-toko-2', totp: key }]);
  await connect(chrome);
  chrome.sites = { 'toko.example': forms.name, 'toko.example/sandi': forms.password, 'toko.example/kode': forms.code };
  const page = await chrome.visit('toko.example');
  const popup = await chrome.popup('alt+l'); // two logins fit, so the choice is the user's
  await expect(popup.locator('.live .code')).toHaveText(/^\d{3} \d{3}$/);
  await popup.getByRole('button', { name: 'Isi Toko kantor' }).click();
  await expect.poll(() => typed(page)).toEqual({ user: 'kantor@example.com' });
  await press('Return');
  await expect(page.locator('[name=pass]')).toBeVisible();
  await press('alt+l');
  await expect.poll(() => typed(page)).toEqual({ pass: 'kunci-toko-2' });
  await press('Return');
  await expect(page.locator('[name=otp]')).toBeVisible();
  await press('alt+l');
  await expect.poll(async () => [totp(key), totp(key, -1)].includes((await typed(page)).otp)).toBe(true);
});

test('works in the small windows that some sites open for signing in', async ({ chrome, server }) => {
  await seed(server, [shop, { ...shop, name: 'Toko kantor', username: 'kantor@example.com', password: 'kunci-toko-2' }]);
  await connect(chrome);
  chrome.sites = { 'forum.example': `<button onclick="open('https://toko.example/', '', 'width=480,height=600')">Masuk lewat Toko</button>`, 'toko.example': forms.login };
  const page = await chrome.visit('forum.example');
  const opened = page.waitForEvent('popup');
  await page.getByRole('button').click();
  const small = await opened;
  await small.locator('[name=pass]').waitFor();
  await small.bringToFront();
  const chooser = chrome.context.waitForEvent('page', { predicate: (p) => p.url().includes('/popup.html?') });
  await press('alt+l');
  await (await chooser).getByRole('button', { name: 'Isi Toko kantor' }).click();
  await expect.poll(() => typed(small)).toEqual({ user: 'kantor@example.com', pass: 'kunci-toko-2' });
  await expect.poll(async () => (await chooser).isClosed()).toBe(true);
});

test('keeps a login away from other sites until the user has looked twice', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  chrome.sites = { 'tok0.example': forms.login, 'toko-baru.example': forms.login };
  const page = await chrome.visit('tok0.example');
  const popup = await chrome.popup('alt+l');
  await expect(popup.getByText('Belum ada login untuk situs ini.')).toBeVisible();
  await press('t', 'o', 'k', 'o', 'Return'); // typing searches the whole vault
  await popup.getByRole('button', { name: 'Isi di halaman ini' }).click();
  await expect(popup.getByText('Situs tiruan memakai alamat yang mirip.')).toBeVisible();
  await expect(popup.locator('.lines')).toContainText('toko.example');
  await expect(popup.getByRole('button', { name: 'Batal' })).toBeFocused();
  await press('Return');
  await expect(popup.getByRole('heading', { name: 'Toko' })).toBeVisible();

  // The background script decides for itself, whatever a page of the extension asks for.
  const ask = (url) => popup.evaluate(async (address) => {
    const send = (method, params) => chrome.runtime.sendMessage({ method, params });
    const [{ id: tabId }] = await chrome.tabs.query({ active: true });
    const { result: [{ id }] } = await send('list');
    return (await send('fill', { tabId, id, url: address })).error?.code;
  }, url);
  expect(await ask('https://tok0.example/')).toBe('other_site');
  expect(await ask('https://toko.example/')).toBe('no_fields'); // the tab has moved on meanwhile
  expect(await typed(page)).toEqual({ user: '', pass: '' });

  await chrome.visit('toko-baru.example');
  const again = await chrome.popup();
  await press('t', 'o', 'k', 'o', 'Return');
  await again.getByRole('button', { name: 'Isi di halaman ini' }).click();
  await again.getByRole('button', { name: 'Tambahkan alamat ini dan isi' }).click();
  await expect.poll(() => typed(page)).toEqual({ user: email, pass: shop.password });
  await server.cli('sync');
  expect(await server.cli('get', 'Toko')).toContain('https://toko-baru.example');
});

test('saves what was typed into a page, and brings an overwritten password back', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  chrome.sites = { 'forum.example': forms.login };
  const page = await chrome.visit('forum.example');
  await type(page, { user: 'budi_s', pass: 'rahasia-1' });
  let popup = await chrome.popup();
  await expect(popup.getByText('Simpan login budi_s untuk forum.example?')).toBeVisible();
  await popup.getByRole('button', { name: 'Simpan' }).click();
  await expect(popup.getByRole('status')).toHaveText('Login tersimpan.');
  await expect(popup.getByRole('button', { name: 'Isi forum.example' })).toBeVisible();
  await expect(popup.locator('.offer')).toHaveCount(0);
  await popup.close();

  await type(page, { pass: 'salah-ketik' });
  popup = await chrome.popup();
  await expect(popup.getByText('Password yang kamu ketik berbeda dari yang tersimpan di forum.example.')).toBeVisible();
  await expect(popup.getByRole('button', { name: 'Isi forum.example' })).toBeFocused(); // Enter must not overwrite anything
  await popup.getByRole('button', { name: 'Perbarui password' }).click();
  await expect(popup.getByRole('status')).toContainText('Password forum.example sudah diperbarui.');
  await expect(popup.locator('.offer')).toHaveCount(0);
  await server.cli('sync');
  expect(await server.cli('get', 'forum.example', '--field', 'password')).toBe('salah-ketik');

  await popup.locator('.entry').click();
  expect(await formerPasswords(popup)).toEqual(['rahasia-1']);
  await expect(popup.getByRole('button', { name: 'Hapus semuanya' })).toHaveCount(0); // that is for the web vault
  await popup.getByRole('button', { name: 'Pakai lagi' }).click();
  await expect(popup.getByRole('status')).toContainText('Password lama dipakai lagi.');
  expect(await formerPasswords(popup)).toEqual(['salah-ketik']);
  await server.cli('sync');
  expect(await server.cli('get', 'forum.example', '--field', 'password')).toBe('rahasia-1');
  // What is on the page differs from the vault again, so it is offered again.
  await popup.getByRole('button', { name: 'Kembali' }).click();
  await expect(popup.getByText('Password yang kamu ketik berbeda dari yang tersimpan di forum.example.')).toBeVisible();
});

test('makes a password for a new account and fills it in', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  chrome.sites = { 'baru.example': forms.signUp };
  const page = await chrome.visit('baru.example');
  await type(page, { user: email });
  const popup = await chrome.popup();
  await popup.getByRole('button', { name: 'Buat login baru' }).click();
  await expect(popup.getByLabel('Username')).toHaveValue(email);
  const password = await popup.getByLabel('Password', { exact: true }).inputValue();
  expect(password).toHaveLength(20);
  await popup.getByRole('button', { name: 'Simpan dan isi' }).click();
  await expect.poll(() => typed(page)).toEqual({ user: email, pass: password, again: password });
  await server.cli('sync');
  expect(await server.cli('get', 'baru.example', '--field', 'password')).toBe(password);
});

test('offers to save after signing in, once that is switched on', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  chrome.sites = { 'forum.example': forms.login, 'forum.example/masuk': forms.home, 'toko.example': forms.login, 'toko.example/masuk': forms.home };
  const badge = async () => (await chrome.worker()).evaluate(async () => chrome.action.getBadgeText({ tabId: (await chrome.tabs.query({ active: true }))[0].id }));
  const login = async (site, values) => {
    const page = await chrome.visit(site);
    await type(page, values);
    await page.getByRole('button', { name: 'Masuk' }).click();
    await expect(page.getByRole('heading', { name: 'Beranda' })).toBeVisible();
  };
  await login('forum.example', { user: 'budi_s', pass: 'rahasia-1' });
  await pause(500);
  expect(await badge()).toBe('');

  const settings = await chrome.settings();
  const offer = settings.getByLabel('Tawarkan menyimpan setelah saya masuk ke sebuah situs');
  await offer.click();
  await allow();
  await expect(offer).toBeChecked();
  await login('forum.example', { user: 'budi_s', pass: 'rahasia-1' });
  await expect.poll(badge).toBe('+');
  const popup = await chrome.popup();
  await popup.getByRole('button', { name: 'Simpan' }).click();
  await expect(popup.getByRole('button', { name: 'Isi forum.example' })).toBeVisible();
  await expect.poll(badge).toBe('');
  await popup.close();
  await login('toko.example', { user: email, pass: shop.password }); // known already
  await pause(500);
  expect(await badge()).toBe('');

  // The master password is nobody's business, not even this feature's. The script in the
  // vault's page does not report it, and the background script would not listen.
  await signIn(chrome.page, vault);
  await pause(500);
  const kept = async () => JSON.stringify(await (await chrome.worker()).evaluate(() => chrome.storage.session.get()));
  expect(await kept()).not.toContain(master);
  const report = (url) => settings.evaluate(async (address) => {
    const [{ id: tabId }] = await chrome.tabs.query({ url: address });
    await chrome.scripting.executeScript({ target: { tabId }, func: () => { chrome.runtime.sendMessage({ submitted: { username: 'x', password: 'lapor-langsung' } }).catch(() => {}); } });
  }, url);
  await report('https://vault.example/*');
  await pause(500);
  expect(await kept()).not.toContain('lapor-langsung');
  await chrome.visit('forum.example');
  await report('https://forum.example/*');
  await expect.poll(kept).toContain('lapor-langsung');

  await settings.bringToFront();
  await offer.click();
  await expect(offer).not.toBeChecked();
  expect((await settings.evaluate(() => chrome.permissions.getAll())).origins).toEqual(['https://vault.example/*']);
  expect(await settings.evaluate(() => chrome.scripting.getRegisteredContentScripts())).toEqual([]);
  await login('forum.example', { user: 'lain', pass: 'rahasia-2' });
  await pause(500);
  expect(await kept()).not.toContain('rahasia-2');
});

test('locks on demand, after a break and with the browser', async ({ chrome, server }) => {
  test.slow();
  const other = { name: 'Tabungan rahasia', sites: ['bank.example'], username: 'BUDI1234', password: 'kunci-bank-1' };
  await seed(server, [shop, other]);
  await connect(chrome);
  chrome.sites = { 'toko.example': forms.login };
  await chrome.visit('toko.example');
  const inWorker = async (work) => (await chrome.worker()).evaluate(work);
  const unlock = async (popup) => {
    await popup.getByLabel('Master password').fill(master);
    await popup.getByRole('button', { name: 'Buka kunci' }).click();
    await expect(popup.getByRole('button', { name: 'Isi Toko' })).toBeVisible();
  };
  let popup = await chrome.popup();
  await popup.getByRole('button', { name: 'Kunci', exact: true }).click();
  await expect(popup.getByLabel('Master password')).toBeFocused();
  // Firefox ignores a wish for the keyboard until the popup is in front, and tells then.
  await popup.evaluate(() => { document.activeElement.blur(); dispatchEvent(new Event('focus')); });
  await expect(popup.getByLabel('Master password')).toBeFocused();
  await popup.getByLabel('Master password').fill('bukan ini');
  await popup.getByRole('button', { name: 'Buka kunci' }).click();
  await expect(popup.getByRole('alert')).toHaveText('Master password salah.');
  await unlock(popup);

  // While the popup is open, the screen gets locked.
  await inWorker(() => chrome.idle.onStateChanged.dispatch('locked'));
  await unlock(popup);
  await popup.close();

  // The same while the settings page is still being put together.
  const settings = await chrome.settings();
  await settings.addInitScript(() => {
    const { getAll } = chrome.commands;
    chrome.commands.getAll = async () => { await new Promise((resolve) => { setTimeout(resolve, 700); }); return getAll(); };
  });
  await settings.reload();
  await expect(settings.locator('main')).toHaveCount(0);
  await inWorker(() => chrome.idle.onStateChanged.dispatch('locked'));
  await expect(settings.getByText('Terkunci. Buka lewat ikon BitWizard.')).toBeVisible();
  await settings.close();
  await chrome.page.bringToFront();
  popup = await chrome.popup();
  await unlock(popup);
  await popup.close();

  // The computer has slept: no tick for sixteen minutes.
  await inWorker(() => chrome.storage.session.set({ seen: Date.now() - 16 * 60_000 }));
  popup = await chrome.popup('alt+l');
  await unlock(popup);
  await popup.close();

  // The browser stops the background script all the time. That does not lock anything.
  await inWorker(() => { globalThis.before = true; });
  await chrome.stopWorker();
  await press('alt+l');
  await expect.poll(() => typed(chrome.page)).toEqual({ user: email, pass: shop.password });
  expect(await inWorker(() => globalThis.before)).toBeUndefined();

  // Closing the browser does, and what stays on the disk is encrypted.
  const { key, sealed } = await inWorker(async () => (await chrome.storage.session.get('unlocked')).unlocked);
  await chrome.stop();
  const disk = chrome.leftovers();
  expect(disk).toContain('wrapped_vault_key');
  for (const secret of [master, key, sealed, shop.password, other.name, other.sites[0], other.username, other.password]) {
    expect(disk.includes(secret), secret).toBe(false);
  }
  await chrome.start();
  await chrome.visit('toko.example');
  await unlock(await chrome.popup());
});

test('works from its copy while the server is out of reach', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  chrome.sites = { 'toko.example': forms.login };
  const page = await chrome.visit('toko.example');
  await server.stop();
  await (await chrome.worker()).evaluate(() => chrome.storage.session.remove('syncedAt'));
  const popup = await chrome.popup();
  await expect(popup.getByRole('status')).toContainText('Server tidak bisa dihubungi.');
  await popup.getByRole('button', { name: 'Isi Toko' }).click();
  await expect.poll(() => typed(page)).toEqual({ user: email, pass: shop.password });
});

test('forgets the vault when the device is revoked or signed out', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  await chrome.visit('vault.example');
  await server.cli('sessions', '--revoke-all');
  const stored = async () => Object.keys(await (await chrome.worker()).evaluate(() => chrome.storage.local.get()));
  expect(await stored()).toContain('state');
  await (await chrome.worker()).evaluate(() => chrome.storage.session.remove('syncedAt'));
  const popup = await chrome.popup();
  await expect(popup.getByText('Sesi di browser ini sudah berakhir.')).toBeVisible();
  expect(await stored()).not.toContain('state');
  await popup.close();

  let settings = await chrome.settings(); // helps to sign in again
  await expect(settings.getByLabel('Alamat server')).toHaveValue('https://vault.example');
  await expect(settings.getByLabel('Email')).toHaveValue(email);
  await connect(chrome);
  settings = await chrome.settings();
  await settings.getByRole('button', { name: 'Keluar dari browser ini' }).click();
  await expect(settings.getByLabel('Alamat server')).toHaveValue('');
  expect(await stored()).toEqual(['offering']);
  expect(await settings.evaluate(() => chrome.permissions.getAll())).toMatchObject({ origins: [] });
  await server.cli('login', '--server', server.url, '--email', email);
  expect(await server.cli('sessions')).not.toContain('Ekstensi');

  // A damaged copy is no use to anybody. Signing in again brings a new one.
  await connect(chrome);
  await (await chrome.worker()).evaluate(() => chrome.storage.local.set({ state: '{"items":' }));
  await chrome.stopWorker();
  await chrome.visit('vault.example');
  await expect((await chrome.popup()).getByRole('button', { name: 'Masuk lagi' })).toBeVisible();
  expect(await stored()).not.toContain('state');
});

test('copies a password and wipes the clipboard after thirty seconds', async ({ chrome, server }) => {
  test.slow();
  await seed(server, [shop]);
  await server.cli('add', '--type', 'card', '--name', 'Debit', '--field', 'number=4111 1111 1111 1111', '--field', 'expires=07/99', '--field', 'code=123');
  writeFileSync(join(server.home, 'struk.txt'), 'lunas');
  await server.cli('files', 'Debit', '--add', join(server.home, 'struk.txt'));
  await connect(chrome);
  chrome.sites = { 'toko.example': forms.login };
  await chrome.context.grantPermissions(['clipboard-read'], { origin: 'https://toko.example' });
  const page = await chrome.visit('toko.example');
  const popup = await chrome.popup();
  await popup.getByLabel('Cari di semua item').fill('visa'); // a card is found by what it is
  await popup.getByRole('button', { name: /^Debit/ }).click();
  await expect(popup.locator('.lines')).toContainText('07/99');
  await expect(popup.locator('.lines')).toContainText('struk.txt (1 KB)');
  await expect(popup.locator('.lines')).toContainText('Buka item ini di web vault');
  await expect(popup.getByRole('button', { name: 'Isi di halaman ini' })).toBeHidden(); // that is for logins
  const clipboard = () => page.evaluate(() => navigator.clipboard.readText());
  await popup.getByRole('button', { name: 'Salin nomor kartu' }).click();
  await expect(popup.getByRole('status')).toContainText('Nomor kartu tersalin.');
  await popup.getByLabel('Cari di semua item').fill('toko');
  await popup.getByRole('button', { name: /^Toko/ }).click();
  await popup.getByRole('button', { name: 'Salin password' }).click();
  await expect(popup.getByRole('status')).toContainText('Password tersalin.');
  await popup.close();
  await page.bringToFront();
  expect(await clipboard()).toBe(shop.password);
  await expect.poll(clipboard, { timeout: 45_000, intervals: [1000] }).toBe(' ');

  // Every time, too: the browser used to lose the order now and then. And also if it has
  // stopped the background script halfway through the time before.
  await chrome.context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: 'https://toko.example' });
  const worker = await chrome.worker();
  const helper = () => worker.evaluate(() => globalThis.chrome.offscreen.hasDocument());
  await expect.poll(helper).toBe(false);
  await worker.evaluate(() => globalThis.chrome.offscreen.createDocument({ url: 'offscreen.html', reasons: ['CLIPBOARD'], justification: 'left over' }));
  for (let i = 0; i < 6; i++) {
    await page.evaluate(() => navigator.clipboard.writeText('rahasia'));
    await worker.evaluate(() => globalThis.chrome.alarms.onAlarm.dispatch({ name: 'clipboard' }));
    await expect.poll(clipboard, { timeout: 5000 }).toBe(' ');
    await expect.poll(helper).toBe(false);
  }
});

test('answers its own pages only', async ({ chrome, server }) => {
  await seed(server, [shop]);
  await connect(chrome);
  chrome.sites = { 'toko.example': forms.login };
  await chrome.visit('toko.example');
  const popup = await chrome.popup(); // gives access to the page behind it
  const fromPage = await popup.evaluate(async () => {
    const [{ id: tabId }] = await chrome.tabs.query({ active: true });
    const [{ result }] = await chrome.scripting.executeScript({ target: { tabId }, func: async () => {
      const answers = [];
      for (const method of ['list', 'status', 'lock']) answers.push(await chrome.runtime.sendMessage({ method }).catch((err) => err.message) ?? 'no answer');
      for (const storage of [chrome.storage.session, chrome.storage.local]) answers.push(await storage.get().catch((err) => err.message));
      return answers;
    } });
    return result;
  });
  const closed = expect.stringContaining('Access to storage is not allowed');
  expect(fromPage).toEqual(['no answer', 'no answer', 'no answer', closed, closed]);
  await expect(popup.getByRole('button', { name: 'Isi Toko' })).toBeVisible();
  expect(await chrome.page.evaluate(() => typeof globalThis.chrome?.runtime?.sendMessage)).toBe('undefined');
});
