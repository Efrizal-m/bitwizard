import {
  test, expect, watch, visit, createAccount, toList, openAccount, enableTwoFactor, passkeyDevice, secureServer, passOn, totp, email, master,
} from './helpers.js';

// Every sign-in and every check of the master password takes a moment, by design.
test.beforeEach(({ server }) => {
  test.slow();
  server.url = server.url.replace('127.0.0.1', 'localhost'); // passkeys belong to a name
});

const PAGE = 'Verifikasi dua langkah';
const button = (page, name) => page.getByRole('button', { name, exact: true });
const item = (page, name) => page.getByRole('region', { name: 'Isi' }).getByRole('listitem').filter({ hasText: name });

async function signOut(page) {
  await page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Akun' }).click();
  await button(page, 'Keluar dari perangkat ini').click();
  await expect(page.getByText('Kamu sudah keluar')).toBeVisible();
}

async function submitLogin(page) {
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Masuk').click();
}

/** Adds a passkey on the page that is open. */
async function makePasskey(page, name) {
  await page.getByRole('button', { name: /^(Buat|Tambah) passkey$/ }).click();
  await expect(page.getByLabel('Nama')).not.toHaveValue('');
  await page.getByLabel('Nama').fill(name);
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Buat passkey').click();
}

async function noteCodes(page) {
  await expect(page.getByRole('heading', { name: 'Kode pemulihan' })).toBeVisible();
  const codes = await page.locator('.codes li').allInnerTexts();
  expect(codes).toHaveLength(8);
  await button(page, 'Sudah saya catat').click();
  await expect(page.getByText('Tersisa 8 kode pemulihan.')).toBeVisible();
  return codes;
}

/** Makes a code with the passkey for signing in somewhere else. */
async function signInCode(page) {
  await openAccount(page, PAGE);
  await button(page, 'Buat kode').click();
  await expect(button(page, 'Pakai kode')).toHaveCount(0); // this takes the passkey
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Buat kode').click();
  await expect(page.getByText('Berlaku untuk satu kali masuk')).toBeVisible();
  const code = await page.locator('.usercode').innerText();
  expect(code).toMatch(/^\d{4} \d{4}$/);
  return code;
}

test('a passkey as the second step, from the first one to the last', async ({ page, server }) => {
  const device = await passkeyDevice(page);
  await createAccount(page, server);
  await openAccount(page, PAGE);

  // The browser's question can be dismissed, and then asked again without starting over.
  await device.user('refuses');
  await makePasskey(page, 'Laptop Budi');
  await expect(page.getByRole('alert')).toContainText('Passkey belum dibuat');
  await device.user('agrees');
  await button(page, 'Buat passkey').click();
  const codes = await noteCodes(page);
  expect(await device.count()).toBe(1);
  await expect(item(page, 'Laptop Budi')).toContainText('belum pernah dipakai');

  // Signing in asks for it right away.
  await signOut(page);
  await submitLogin(page);
  await toList(page);
  await openAccount(page, PAGE);
  await expect(item(page, 'Laptop Budi')).toContainText('terakhir dipakai');
  await expect(page.getByText('Tersisa 8 kode pemulihan.')).toBeVisible();

  // No device needs two of them.
  await makePasskey(page, 'Laptop lagi');
  await expect(page.getByRole('alert')).toContainText('sudah punya passkey');
  await button(page, 'Batal').click();
  await expect(item(page, 'Passkey')).toHaveCount(1);

  // Whoever says no can try again, or use a code.
  await signOut(page);
  await device.user('refuses');
  await submitLogin(page);
  await expect(page.getByRole('alert')).toContainText('Passkey belum dipakai');
  await button(page, 'Pakai passkey').click();
  await expect(page.getByRole('alert')).toContainText('Passkey belum dipakai');
  await button(page, 'Pakai kode').click();
  await page.getByLabel('Kode verifikasi').fill('123456');
  await button(page, 'Lanjutkan').click();
  await expect(page.getByRole('alert')).toContainText('Kode salah, sudah pernah dipakai');
  await device.user('agrees');
  await button(page, 'Pakai passkey').click();
  await toList(page);
  await signOut(page);
  await device.user('refuses');
  await submitLogin(page);
  await button(page, 'Pakai kode').click();
  await page.getByLabel('Kode verifikasi').fill(codes[0]);
  await button(page, 'Lanjutkan').click();
  await expect(page.getByText('Tersisa 7.')).toBeVisible();
  await device.user('agrees');

  // A code from here lets the command line in, which has no passkeys.
  const login = ['login', '--server', server.url, '--email', email];
  await expect(server.cli(...login)).rejects.toThrow(/two-factor code is needed/);
  const code = await signInCode(page);
  expect(await server.cli(...login, '--code', code)).toContain('Signed in');
  await expect(server.cli(...login, '--code', code)).rejects.toThrow(/wrong code/);
  expect(await server.cli('2fa')).toMatch(/is on\. 7 recovery codes left\.\s+Passkey {2}Laptop Budi {2}http:\/\/localhost:\d+ {2}last used /);

  // A wrong master password does not get as far as the passkey.
  await button(page, 'Selesai').click();
  await button(page, 'Hapus passkey Laptop Budi').click();
  await expect(page.getByText('Ini satu-satunya langkah kedua')).toBeVisible();
  await page.getByLabel('Master password').fill('salah salah salah');
  await button(page, 'Hapus').click();
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Hapus').click();
  await expect(page.getByText('Passkey Laptop Budi dihapus.')).toBeVisible();
  await expect(button(page, 'Buat passkey')).toBeVisible();
  await signOut(page);
  await submitLogin(page);
  await toList(page);
});

test('a device without the passkey signs in with a code, and gets a passkey of its own', async ({ page, server, browser, contextOptions }) => {
  await passkeyDevice(page);
  await createAccount(page, server);
  await openAccount(page, PAGE);
  await makePasskey(page, 'Laptop');
  await noteCodes(page);

  const context = await browser.newContext(contextOptions);
  const phone = await context.newPage();
  const complaints = watch(phone, server);
  await passkeyDevice(phone);
  await visit(phone, server);
  await submitLogin(phone);
  await expect(phone.getByRole('alert')).toContainText('Passkey belum dipakai'); // it is not on this device
  await button(phone, 'Pakai kode').click();
  await expect(phone.getByText('Akun, Verifikasi dua langkah, Buat kode')).toBeVisible();
  await phone.getByLabel('Kode verifikasi').fill(await signInCode(page));
  await button(phone, 'Lanjutkan').click();
  await toList(phone);

  await openAccount(phone, PAGE);
  await makePasskey(phone, 'HP');
  await expect(phone.getByRole('alert')).toContainText('Passkey belum dipakai');
  await button(phone, 'Pakai kode').click();
  await phone.getByLabel('Kode verifikasi').fill(await signInCode(page));
  await button(phone, 'Buat passkey').click();
  await expect(phone.getByText('Passkey HP sudah bisa dipakai.')).toBeVisible();
  await expect(phone.getByText('Tersisa 8 kode pemulihan.')).toBeVisible();
  await signOut(phone);
  await submitLogin(phone);
  await toList(phone);

  // The laptop can take it away again. The phone stays signed in, and needs a code the next time.
  await openAccount(page, PAGE);
  await button(page, 'Hapus passkey HP').click();
  await expect(page.getByText('Perangkat yang sudah masuk tidak ikut keluar.')).toBeVisible();
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Hapus').click();
  await expect(item(page, 'HP')).toHaveCount(0);
  await expect(item(page, 'Laptop')).toHaveCount(1);
  await signOut(phone);
  await submitLogin(phone);
  await expect(phone.getByRole('alert')).toContainText('Passkey belum dipakai');
  expect(complaints).toEqual([]);
  await context.close();
});

test('an authenticator app next to a passkey', async ({ page, server }) => {
  const device = await passkeyDevice(page);
  await createAccount(page, server);
  const { key, codes } = await enableTwoFactor(page);
  await makePasskey(page, 'Laptop'); // it takes a code, as there is no passkey yet
  await expect(page.getByRole('heading', { name: 'Buat passkey' })).toBeVisible();
  await page.getByLabel('Kode verifikasi').fill(codes[0]);
  await device.user('refuses');
  await button(page, 'Buat passkey').click();
  await expect(page.getByRole('alert')).toContainText('Passkey belum dibuat');
  await device.user('agrees');
  await button(page, 'Buat passkey').click(); // the same code would not do for another request
  await expect(item(page, 'Laptop')).toBeVisible();
  await expect(page.getByText('Tersisa 7 kode pemulihan.')).toBeVisible();

  // Each of the two is enough.
  await signOut(page);
  await submitLogin(page);
  await toList(page);
  await signOut(page);
  await device.user('refuses');
  await submitLogin(page);
  await button(page, 'Pakai kode').click();
  await page.getByLabel('Kode verifikasi').fill(totp(key, 1));
  await button(page, 'Lanjutkan').click();
  await toList(page);
  await device.user('agrees');

  // The app goes, comes back, and everything goes.
  await openAccount(page, PAGE);
  await button(page, 'Lepas aplikasi autentikator').click();
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Lepas').click();
  await expect(page.getByText('Aplikasi autentikator dilepas.')).toBeVisible();
  await button(page, 'Pasang aplikasi autentikator').click();
  const next = await page.locator('.key').innerText();
  await page.getByLabel('Kode', { exact: true }).fill(totp(next));
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Aktifkan').click();
  await expect(page.getByText('Aplikasi autentikator sudah bisa dipakai.')).toBeVisible();
  await expect(page.getByText('Tersisa 7 kode pemulihan.')).toBeVisible();
  await button(page, 'Matikan verifikasi dua langkah').click();
  await page.getByLabel('Master password').fill(master);
  await button(page, 'Matikan').click();
  await expect(page.getByText('Verifikasi dua langkah dimatikan.')).toBeVisible();
  await expect(button(page, 'Buat passkey')).toBeVisible();
});

test('passkeys stay with the address that they were made for', async ({ page, server }) => {
  await passkeyDevice(page);
  await createAccount(page, server);
  await openAccount(page, PAGE);
  await makePasskey(page, 'Laptop');
  const codes = await noteCodes(page);

  server.url = server.url.replace('localhost', '127.0.0.1');
  await visit(page, server);
  await submitLogin(page);
  await expect(page.getByText('Passkey-mu dibuat untuk alamat lain')).toBeVisible();
  await expect(button(page, 'Pakai passkey')).toHaveCount(0);
  await page.getByLabel('Kode verifikasi').fill(codes[0]);
  await button(page, 'Lanjutkan').click();
  await toList(page);
  await openAccount(page, PAGE);
  await expect(item(page, 'Laptop')).toContainText(/Passkey untuk localhost:\d+/);
  await expect(page.getByText('Di alamat ini belum bisa.')).toBeVisible();
  await expect(button(page, 'Tambah passkey')).toHaveCount(0);
  await expect(button(page, 'Buat kode')).toHaveCount(0);
  await button(page, 'Hapus passkey Laptop').click();
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Kode verifikasi').fill(codes[1]);
  await button(page, 'Hapus').click();
  await expect(page.getByText('Passkey Laptop dihapus.')).toBeVisible();
  await expect(button(page, 'Buat passkey')).toHaveCount(0);
  await expect(item(page, 'Passkey')).toContainText('Di alamat ini belum bisa.');
});

test('a request that has waited too long is asked for again', async ({ page, server }) => {
  const device = await passkeyDevice(page);
  await page.clock.install();
  await createAccount(page, server);
  await openAccount(page, PAGE);
  await makePasskey(page, 'Laptop');
  await noteCodes(page);
  await signOut(page);
  await device.user('refuses');
  await submitLogin(page);
  await expect(page.getByRole('alert')).toContainText('Passkey belum dipakai');
  await device.user('agrees');
  let asked = 0;
  page.on('request', (request) => { if (request.url().endsWith('/auth/login')) asked++; });
  await page.clock.fastForward('04:30');
  await button(page, 'Pakai passkey').click();
  await toList(page);
  expect(asked).toBe(2); // once for the new request, and once with the answer
});

test('one request for one answer, also for changes', async ({ page, server }) => {
  const device = await passkeyDevice(page);
  await createAccount(page, server);
  await openAccount(page, PAGE);
  const late = (path, status) => page.route(`**${path}`,
    (route) => route.fulfill({ status, json: { code: 'passkey_expired', message: 'too long ago' } }), { times: 1 });
  const asked = { new: 0, ask: 0 };
  page.on('request', (request) => {
    const [, what] = request.url().match(/\/two-factor\/passkeys\/(new|ask)$/) ?? [];
    if (what) asked[what]++;
  });
  await late('/two-factor/passkeys', 409);
  await makePasskey(page, 'Laptop');
  await expect(page.getByRole('alert')).toContainText('Waktunya habis');
  await button(page, 'Buat passkey').click();
  await noteCodes(page);
  expect(asked.new).toBe(2);

  await button(page, 'Hapus passkey Laptop').click();
  await page.getByLabel('Master password').fill(master);
  await device.user('refuses');
  await button(page, 'Hapus').click();
  await expect(page.getByRole('alert')).toContainText('Passkey belum dipakai');
  await device.user('agrees');
  await late('/two-factor/passkeys/remove', 401);
  await button(page, 'Hapus').click();
  await expect(page.getByRole('alert')).toContainText('Waktunya habis');
  expect(asked.ask).toBe(1); // nobody has answered the first time
  await button(page, 'Hapus').click();
  await expect(page.getByText('Passkey Laptop dihapus.')).toBeVisible();
  expect(asked.ask).toBe(2);
});

test('an answer that got lost on its way does not get in the way', async ({ page, server }) => {
  await passkeyDevice(page);
  await createAccount(page, server);
  await openAccount(page, PAGE);
  await makePasskey(page, 'Laptop');
  await noteCodes(page);
  await signOut(page);
  let lose = true;
  await page.route('**/auth/login', async (route) => {
    if (!lose || !route.request().postDataJSON().passkey) {
      await route.continue();
      return;
    }
    lose = false;
    await route.fetch(); // it does arrive, and only the reply is lost
    await route.abort();
  });
  await submitLogin(page);
  await expect(page.getByRole('alert')).toContainText('Server tidak bisa dihubungi');
  await button(page, 'Pakai passkey').click();
  await toList(page);
});

test('the browser stops asking when the user goes another way', async ({ page, server }) => {
  const device = await passkeyDevice(page);
  await createAccount(page, server);
  await openAccount(page, PAGE);
  await makePasskey(page, 'Laptop');
  const codes = await noteCodes(page);
  await signOut(page);

  await device.user('waits');
  await submitLogin(page);
  await expect.poll(device.open).toBe(1);
  await button(page, 'Pakai kode').click();
  expect(await device.open()).toBe(0);
  await button(page, 'Pakai passkey').click();
  await expect.poll(device.open).toBe(1);
  await button(page, 'Batal').click();
  expect(await device.open()).toBe(0);
  await submitLogin(page);
  await button(page, 'Pakai kode').click();
  await page.getByLabel('Kode verifikasi').fill(codes[0]);
  await button(page, 'Lanjutkan').click();
  await expect(page.getByText('Tersisa 7.')).toBeVisible();

  await openAccount(page, PAGE);
  const remove = async () => {
    await button(page, 'Hapus passkey Laptop').click();
    await page.getByLabel('Master password').fill(master);
    await button(page, 'Hapus').click();
    await expect.poll(device.open).toBe(1);
  };
  await remove();
  await button(page, 'Batal').click();
  await expect(item(page, 'Laptop')).toBeVisible();
  expect(await device.open()).toBe(0);
  await remove();
  await button(page, 'Pakai kode').click();
  expect(await device.open()).toBe(0);
  await expect(page.getByRole('alert')).toHaveCount(0);
  await page.getByLabel('Kode verifikasi').fill(codes[1]);
  await button(page, 'Hapus').click();
  await expect(page.getByText('Passkey Laptop dihapus.')).toBeVisible();
});

// These have no fingerprint reader, do not remember whom their passkeys belong to, and count.
for (const protocol of ['ctap2', 'u2f']) {
  test(`a simple security key, ${protocol}`, async ({ page, server, browserName }) => {
    test.skip(browserName !== 'chromium', 'only Chromium can pretend to have one');
    await passkeyDevice(page, { protocol, transport: 'usb', hasResidentKey: false, hasUserVerification: false });
    await createAccount(page, server);
    await openAccount(page, PAGE);
    await makePasskey(page, 'Kunci USB');
    await noteCodes(page);
    for (let i = 0; i < 2; i++) {
      await signOut(page);
      await submitLogin(page);
      await toList(page);
    }
    await signInCode(page);
  });
}

// This is how it is going to be used, through Tailscale Serve.
test('a passkey over HTTPS, behind a proxy', async ({ server, browser, contextOptions }) => {
  await server.restart({ BITWIZARD_TRUST_PROXY: '1' });
  const proxy = await secureServer(passOn(server));
  const secure = { url: `https://localhost:${proxy.port}` };
  const context = await browser.newContext({ ...contextOptions, ignoreHTTPSErrors: true });
  const page = await context.newPage();
  await passkeyDevice(page);
  await createAccount(page, server);
  await openAccount(page, PAGE);
  await makePasskey(page, 'Lama');
  const codes = await noteCodes(page);

  // The same name at another port is another address. (This order, because WebKit only goes
  // to a name over HTTPS once the server has asked for that, whatever the port.)
  const complaints = watch(page, secure);
  await visit(page, secure);
  await submitLogin(page);
  await expect(page.getByText('Passkey-mu dibuat untuk alamat lain')).toBeVisible();
  await page.getByLabel('Kode verifikasi').fill(codes[0]);
  await button(page, 'Lanjutkan').click();
  await toList(page);
  await openAccount(page, PAGE);
  await expect(item(page, 'Lama')).toContainText(`Passkey untuk ${new URL(server.url).host}.`);
  await expect(button(page, 'Buat kode')).toHaveCount(0);

  await makePasskey(page, 'HP'); // which takes a code here
  await page.getByLabel('Kode verifikasi').fill(codes[1]);
  await button(page, 'Buat passkey').click();
  await expect(item(page, 'HP')).toBeVisible();
  await expect(button(page, 'Buat kode')).toBeVisible();
  await signOut(page);
  await submitLogin(page);
  await toList(page);
  expect(complaints).toEqual([]);
  await context.close();
  proxy.close();
});
