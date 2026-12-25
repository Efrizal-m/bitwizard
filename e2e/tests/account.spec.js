import { execFileSync } from 'node:child_process';
import { readFileSync, readdirSync } from 'node:fs';
import { createServer } from 'node:https';
import { request as httpRequest } from 'node:http';
import { join } from 'node:path';
import { test, expect, watch, visit, Server, createAccount, signIn, unlock, toList, openAccount, openItem, addLogin, revealed, totp, email, master } from './helpers.js';
import { FakeGoogle, clientID, clientSecret } from './google.js';

const fixture = join(import.meta.dirname, '..', '..', 'internal', 'client', 'testdata', 'bitwarden.json');

/** Turns two-factor sign-in on and returns the key and the recovery codes. */
async function enableTwoFactor(page) {
  await openAccount(page, 'Verifikasi dua langkah');
  await page.getByRole('button', { name: 'Aktifkan' }).click();
  await expect(page.getByRole('img', { name: 'Kode QR' })).toBeVisible();
  const key = await page.locator('.key').innerText();
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Kode', { exact: true }).fill(totp(key, 5)); // too far ahead
  await page.getByRole('button', { name: 'Aktifkan' }).click();
  await expect(page.getByRole('alert')).toContainText('Kode tidak cocok');
  await page.getByLabel('Kode', { exact: true }).fill(totp(key));
  await page.getByRole('button', { name: 'Aktifkan' }).click();
  await expect(page.getByRole('heading', { name: 'Kode pemulihan' })).toBeVisible();
  const codes = await page.locator('.codes li').allInnerTexts();
  expect(codes).toHaveLength(8);
  await page.getByRole('button', { name: 'Sudah saya catat' }).click();
  await expect(page.getByText('Tersisa 8 kode pemulihan.')).toBeVisible();
  return { key, codes };
}

async function signOut(page) {
  await page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Akun' }).click();
  await page.getByRole('button', { name: 'Keluar dari perangkat ini' }).click();
  await expect(page.getByText('Kamu sudah keluar')).toBeVisible();
}

async function submitLogin(page) {
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(master);
  await page.getByRole('button', { name: 'Masuk' }).click();
}

test('two-factor sign-in, from the QR code to switching it off', async ({ page, server }) => {
  test.slow(); // every sign-in and every check of the master password takes a moment, by design
  await createAccount(page, server);
  const { key, codes } = await enableTwoFactor(page);

  // Unlocking a device that is signed in takes no code.
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await unlock(page);
  await expect(page.getByText('Tersisa 8 kode pemulihan.')).toBeVisible();

  await signOut(page);
  await submitLogin(page);
  const code = page.getByLabel('Kode verifikasi');
  await code.fill('bukan-kode');
  await page.getByRole('button', { name: 'Lanjutkan' }).click();
  await expect(page.getByRole('alert')).toContainText('Kode salah');
  await code.fill(totp(key, 1));
  await page.getByRole('button', { name: 'Lanjutkan' }).click();
  await toList(page);

  await signOut(page);
  await submitLogin(page);
  await code.fill(codes[0].toUpperCase());
  await page.getByRole('button', { name: 'Lanjutkan' }).click();
  await expect(page.getByText('Tersisa 7.')).toBeVisible();

  await openAccount(page, 'Verifikasi dua langkah');
  await page.getByRole('button', { name: 'Buat kode pemulihan baru' }).click();
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Kode verifikasi').fill(codes[1]);
  await page.getByRole('button', { name: 'Buat kode baru' }).click();
  await expect(page.getByRole('heading', { name: 'Kode pemulihan' })).toBeVisible();
  const fresh = await page.locator('.codes li').allInnerTexts();
  await page.getByRole('button', { name: 'Sudah saya catat' }).click();

  await page.getByRole('button', { name: 'Matikan' }).click();
  await page.getByLabel('Master password').fill('salah salah salah');
  await page.getByLabel('Kode verifikasi').fill(fresh[0]);
  await page.getByRole('button', { name: 'Matikan' }).click();
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await page.getByLabel('Master password').fill(master);
  await page.getByRole('button', { name: 'Matikan' }).click();
  await expect(page.getByText('Verifikasi dua langkah dimatikan.')).toBeVisible();
  await signOut(page);
  await submitLogin(page);
  await toList(page);
});

test('backs up to Google Drive, and a new server takes over from there', async ({ page, server, browser, contextOptions }) => {
  test.slow(); // every sign-in and every check of the master password takes a moment, by design
  const google = await new FakeGoogle().start();
  await server.restart({ BITWIZARD_TEST_GOOGLE_URL: google.url });
  await createAccount(page, server);
  await addLogin(page, { name: 'Bank', username: 'budi', password: 'pin-1234' });
  await toList(page);
  await expect(page.getByText('Backup hanya ada di server ini.')).toBeVisible();
  const { key, codes } = await enableTwoFactor(page);

  await openAccount(page, 'Backup');
  const connect = async (id) => {
    await page.getByLabel('Client ID').fill(id);
    await page.getByLabel('Client secret').fill(clientSecret);
    await page.locator('form').filter({ hasText: 'Client ID' }).getByLabel('Master password').fill(master);
    await page.getByRole('button', { name: 'Hubungkan' }).click();
  };
  await connect('salah');
  await expect(page.getByRole('alert').filter({ hasText: 'Google tidak mengenali client ini' })).toBeVisible();
  await connect(clientID);
  await expect(page.locator('.usercode')).toContainText('GQV-QJK-ECWX');
  await expect(page.getByRole('link', { name: 'google.com/device' })).toHaveAttribute('href', 'https://www.google.com/device');
  google.approval = 'approved';
  await expect(page.getByText('Terhubung sebagai budi@gmail.com.')).toBeVisible({ timeout: 20_000 });
  await expect.poll(() => google.backups.length, { timeout: 10_000 }).toBe(1);

  // Changes made later reach Drive as well.
  await addLogin(page, { name: 'Sesudahnya', password: 'x-9' });
  await openAccount(page, 'Backup');
  await page.getByRole('button', { name: 'Backup sekarang' }).click();
  await expect(page.getByText('Backup tersimpan di server dan di Google Drive.')).toBeVisible();
  const [backup] = google.backups;
  const file = { name: backup.name, mimeType: 'application/octet-stream', buffer: backup.data };
  expect(backup.data.toString()).not.toContain(email);

  // The owner can test the file without another server.
  const check = page.locator('form').filter({ hasText: 'Periksa' });
  await check.getByLabel('File').setInputFiles(file);
  await check.getByLabel('Master password').fill('salah salah salah');
  await check.getByRole('button', { name: 'Periksa' }).click();
  await expect(check.getByRole('alert')).toContainText('tidak cocok dengan backup ini');
  await check.getByLabel('Master password').fill(master);
  await check.getByRole('button', { name: 'Periksa' }).click();
  await expect(page.getByText(`Backup ${email}`)).toContainText('2 item, dan 0 di sampah. Semuanya bisa dibuka.');

  // A failure is announced where the owner will see it.
  google.enabled = false;
  await page.getByRole('button', { name: 'Backup sekarang' }).click();
  await expect(page.getByText('Google Drive API belum diaktifkan')).toBeVisible();
  await toList(page);
  await expect(page.getByText('Backup gagal sejak')).toBeVisible();
  google.enabled = true;

  // The server is lost. A new one is set up from the file alone.
  await server.stop();
  const next = await Server.another({ BITWIZARD_TEST_GOOGLE_URL: google.url });
  const context = await browser.newContext(contextOptions);
  const other = await context.newPage();
  const complaints = watch(other, next);
  await visit(other, next);
  await other.getByRole('button', { name: 'Pulihkan dari backup' }).click();
  await other.getByLabel('Token setup').fill(next.token);
  await other.getByLabel('File backup').setInputFiles({ name: 'x.txt', mimeType: 'text/plain', buffer: Buffer.from('bukan backup') });
  await other.getByLabel('Master password').fill(master);
  await other.getByRole('button', { name: 'Pulihkan' }).click();
  await expect(other.getByRole('alert')).toContainText('bukan file backup BitWizard');
  await other.getByLabel('File backup').setInputFiles(file);
  await other.getByRole('button', { name: 'Pulihkan' }).click();
  await expect(other.getByText('sudah dipulihkan: 2 item.')).toBeVisible();
  await expect(other.getByLabel('Email')).toHaveValue(email);
  await other.getByLabel('Master password').fill(master);
  await other.getByRole('button', { name: 'Masuk' }).click();
  await other.getByLabel('Kode verifikasi').fill(totp(key, 1));
  await other.getByRole('button', { name: 'Lanjutkan' }).click();
  await openItem(other, 'Bank');
  expect(await revealed(other)).toBe('pin-1234');
  // It goes on making backups to the same Drive without being connected again.
  await openAccount(other, 'Backup');
  await expect(other.getByText('Terhubung sebagai budi@gmail.com.')).toBeVisible();
  await other.getByRole('button', { name: 'Backup sekarang' }).click();
  await expect(other.getByText('Backup tersimpan di server dan di Google Drive.')).toBeVisible();
  await other.getByRole('button', { name: 'Putuskan Google Drive' }).click();
  await other.locator('form').filter({ hasText: 'Putuskan' }).getByLabel('Master password').fill(master);
  await other.getByRole('button', { name: 'Putuskan', exact: true }).click();
  await expect(other.getByLabel('Client ID')).toBeVisible();
  expect(google.backups).toHaveLength(1);
  expect(complaints).toEqual([]);
  await context.close();
  await next.dispose();

  // A rehearsal on a third server must not touch the backups in Drive.
  const third = await Server.another({ BITWIZARD_TEST_GOOGLE_URL: google.url });
  const rehearsal = await browser.newContext(contextOptions);
  const spare = await rehearsal.newPage();
  await visit(spare, third);
  await spare.getByRole('button', { name: 'Pulihkan dari backup' }).click();
  await spare.getByLabel('Token setup').fill(third.token);
  await spare.getByLabel('File backup').setInputFiles(file);
  await spare.getByLabel('Master password').fill(master);
  await spare.getByLabel('Teruskan backup ke Google Drive').uncheck();
  await spare.getByRole('button', { name: 'Pulihkan' }).click();
  await expect(spare.getByText('sudah dipulihkan: 2 item.')).toBeVisible();
  await spare.getByLabel('Master password').fill(master);
  await spare.getByRole('button', { name: 'Masuk' }).click();
  await spare.getByLabel('Kode verifikasi').fill(codes[0]);
  await spare.getByRole('button', { name: 'Lanjutkan' }).click();
  await toList(spare);
  await expect(spare.getByText('Backup hanya ada di server ini.')).toBeVisible();
  await rehearsal.close();
  await third.dispose();
  google.stop();
});

test('imports from Bitwarden and a browser, without duplicates', async ({ page, server }) => {
  await createAccount(page, server);
  await page.getByRole('link', { name: 'Impor', exact: true }).click(); // from the empty list
  const file = page.getByLabel('File', { exact: true });
  await file.setInputFiles({ name: 'foto.png', mimeType: 'image/png', buffer: Buffer.from([0x89, 0x50, 0x4e, 0x47]) });
  await expect(page.getByRole('alert')).toContainText('bukan ekspor dari Bitwarden, browser, atau BitWizard');
  await file.setInputFiles({ name: 'x.json', mimeType: 'application/json', buffer: Buffer.from('{"encrypted":true,"data":"2.x"}') });
  await expect(page.getByRole('alert')).toContainText('Ekspor Bitwarden ini terenkripsi');

  await file.setInputFiles(fixture);
  await expect(page.getByRole('alert')).toBeHidden();
  await expect(page.getByRole('heading', { name: '8 item baru dari Bitwarden' })).toBeVisible();
  await expect(page.getByText('Passkey untuk GitHub tetap di tempat lama.')).toBeVisible();
  await expect(page.getByText('Belum ada item.')).toBeAttached(); // nothing is stored before the button is pressed
  await page.getByRole('button', { name: 'Impor 8 item' }).click();
  await expect(page.getByText('8 item sudah masuk ke vault.')).toBeVisible();
  await expect(page.getByText('bitwarden.json berisi semua password itu tanpa enkripsi.')).toBeVisible();
  await page.getByRole('link', { name: 'Lihat daftar' }).click();
  await openItem(page, 'GitHub');
  await expect(page.getByText('budi-dev').last()).toBeVisible();
  await page.getByRole('button', { name: 'Lihat password' }).click();
  await expect(page.locator('.squares')).toContainText('✓');

  // A private key keeps its lines, on the page and through the form.
  await openItem(page, 'Laptop SSH');
  await page.getByRole('button', { name: 'Lihat kunci privat' }).click();
  await expect(page.locator('pre')).toHaveText(/BEGIN OPENSSH PRIVATE KEY-----\nabc\n-----END/);
  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  await page.getByLabel('Catatan', { exact: true }).fill('diubah');
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(page.getByText('Perubahan tersimpan.')).toBeVisible();
  await server.cli('login', '--server', server.url, '--email', email);
  expect(await server.cli('get', 'Laptop SSH', '--field', 'Kunci privat')).toContain('-----\nabc\n-----');

  await openAccount(page, 'Impor');
  await page.getByLabel('File', { exact: true }).setInputFiles(fixture);
  await expect(page.getByRole('heading', { name: '1 item baru dari Bitwarden' })).toBeVisible(); // the one that was changed
  await page.getByLabel('File', { exact: true }).setInputFiles({ name: 'Chrome Passwords.csv', mimeType: 'text/csv',
    buffer: Buffer.from('name,url,username,password,note\r\nshopee.co.id,https://shopee.co.id/,budi,s1,\r\n') });
  await page.getByRole('button', { name: 'Impor 1 item' }).click();
  await openItem(page, 'shopee.co.id');
  expect(await revealed(page)).toBe('s1');
});

test('an import that lost its answer is not stored twice', async ({ page, server }) => {
  await createAccount(page, server);
  await openAccount(page, 'Impor');
  await page.getByLabel('File', { exact: true }).setInputFiles(fixture);
  // The server stores everything, and then the connection breaks.
  await page.route('**/api/v1/items/batch', async (route) => {
    expect((await route.fetch()).status()).toBe(201);
    await route.abort();
  }, { times: 1 });
  await page.getByRole('button', { name: 'Impor 8 item' }).click();
  await expect(page.getByRole('alert')).toContainText('Server tidak bisa dihubungi');
  await page.getByRole('button', { name: 'Coba lagi' }).click();
  await expect(page.getByRole('heading', { name: 'Tidak ada item baru' })).toBeVisible();
  await expect(page.getByText('9 dilewati karena sama persis')).toBeVisible();
  await expect(page.getByRole('alert')).toBeHidden();
  await toList(page);
  await page.getByRole('button', { name: 'Sinkronkan' }).click();
  await expect(page.locator('.entries li')).toHaveCount(8);
});

test('exports to an encrypted file and to a readable one', async ({ page, server, browser, contextOptions }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Netflix', username: 'budi', password: 'n-1', tags: 'hiburan, bulanan' });
  await openAccount(page, 'Ekspor');
  const save = async (button) => {
    const download = page.waitForEvent('download');
    await page.getByRole('button', { name: button }).click();
    const file = await download;
    return { name: file.suggestedFilename(), text: readFileSync(await file.path(), 'utf8') };
  };

  const filePassword = 'gunung biru menari pelan';
  await page.getByLabel('Password file').fill(filePassword);
  await page.getByLabel('Ulangi').fill(filePassword);
  await page.getByLabel('Master password').fill('salah salah salah');
  await page.getByRole('button', { name: 'Simpan file' }).click();
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await page.getByLabel('Master password').fill(master);
  const sealed = await save('Simpan file');
  expect(sealed.name).toMatch(/^bitwizard-ekspor-\d{4}-\d\d-\d\d\.bitwizard$/);
  expect(sealed.text).toContain('"format":"bitwizard-export"');
  for (const secret of ['Netflix', 'hiburan', email]) expect(sealed.text).not.toContain(secret);
  await expect(page.getByText('1 item disimpan ke file.')).toBeVisible();

  await page.getByRole('button', { name: 'Tanpa enkripsi', exact: true }).click();
  await expect(page.getByText('Siapa pun yang mendapat file ini')).toBeVisible();
  await page.getByLabel('Master password').fill(master);
  const plain = await save('Simpan tanpa enkripsi');
  expect(plain.name).toMatch(/\.json$/);
  const doc = JSON.parse(plain.text);
  expect(doc).toMatchObject({ encrypted: false, folders: [{ name: 'hiburan' }], items: [{ type: 1, name: 'Netflix', login: { username: 'budi', password: 'n-1' } }] });
  await server.cli('login', '--server', server.url, '--email', email);
  expect(await server.cli('audit')).toMatch(/vault_exported .* unencrypted\n.*vault_exported .* encrypted/);

  // The encrypted file moves the vault to another server.
  const next = await Server.another();
  const context = await browser.newContext(contextOptions);
  const other = await context.newPage();
  const complaints = watch(other, next);
  await createAccount(other, next);
  await openAccount(other, 'Impor');
  await other.getByLabel('File', { exact: true }).setInputFiles({ name: sealed.name, mimeType: 'application/octet-stream', buffer: Buffer.from(sealed.text) });
  await other.getByLabel('Password file').fill('salah salah salah');
  await other.getByRole('button', { name: 'Buka file' }).click();
  await expect(other.getByRole('alert').filter({ hasText: 'Password file salah.' })).toBeVisible();
  await other.getByLabel('Password file').fill(filePassword);
  await other.getByRole('button', { name: 'Buka file' }).click();
  await other.getByRole('button', { name: 'Impor 1 item' }).click();
  await expect(other.getByText('1 item sudah masuk ke vault.')).toBeVisible();
  await expect(other.getByText('tanpa enkripsi')).toHaveCount(0);
  await openItem(other, 'Netflix');
  await expect(other.getByText('#hiburan #bulanan')).toBeVisible();
  expect(complaints).toEqual([]);
  await context.close();
  await next.dispose();
});

// Tailscale Serve ends TLS in front of the server and passes these headers on. Phones get
// the vault this way.
test('works over HTTPS behind a proxy, with a cookie that never leaves HTTPS', async ({ server, browser, contextOptions }) => {
  await server.restart({ BITWIZARD_TRUST_PROXY: '1' });
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost', '-keyout', join(server.home, 'key.pem'), '-out', join(server.home, 'cert.pem')], { stdio: 'ignore' });
  const read = (name) => readFileSync(join(server.home, name));
  const proxy = createServer({ key: read('key.pem'), cert: read('cert.pem') }, (req, res) => {
    const headers = { ...req.headers, 'x-forwarded-host': req.headers.host, 'x-forwarded-proto': 'https', 'x-forwarded-for': '100.101.102.103' };
    const onward = httpRequest({ port: server.port, host: '127.0.0.1', method: req.method, path: req.url, headers }, (answer) => {
      res.writeHead(answer.statusCode, answer.headers);
      answer.pipe(res);
    });
    req.pipe(onward);
  });
  await new Promise((resolve) => proxy.listen(0, '127.0.0.1', resolve));
  const secure = { url: `https://localhost:${proxy.address().port}`, get token() { return server.token; } };
  const context = await browser.newContext({ ...contextOptions, ignoreHTTPSErrors: true });
  const page = await context.newPage();
  const complaints = watch(page, secure);
  await createAccount(page, secure);
  expect(await context.cookies()).toMatchObject([{ name: '__Host-bitwizard_session', secure: true, httpOnly: true, sameSite: 'Strict' }]);
  await addLogin(page, { name: 'Dari HP', password: 'hp-1' });
  await page.reload();
  await unlock(page);
  await expect(page.getByRole('heading', { name: 'Dari HP' })).toBeVisible();
  await openAccount(page, 'Perangkat');
  await expect(page.getByText('dari 100.101.102.103')).toBeVisible(); // the phone's address, not the proxy's

  // The SSH tunnel still works next to it, as a device of its own.
  const tunnel = await browser.newContext(contextOptions);
  const laptop = await tunnel.newPage();
  await signIn(laptop, server);
  await openItem(laptop, 'Dari HP');
  await tunnel.close();
  expect(complaints).toEqual([]);
  await context.close();
  proxy.closeAllConnections();
  proxy.close();
});

test('keeps a week of backups on the server and offers the newest for download', async ({ page, server }) => {
  await createAccount(page, server);
  // The first backup is made as soon as the account exists.
  const names = () => { try { return readdirSync(join(server.data, 'backups')); } catch { return []; } };
  await expect.poll(names).toHaveLength(1);
  await openAccount(page, 'Backup');
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: 'Unduh yang terakhir' }).click();
  const file = await download;
  expect(file.suggestedFilename()).toBe(names()[0]);
  expect(readFileSync(await file.path(), 'utf8')).toBe(readFileSync(join(server.data, 'backups', names()[0]), 'utf8'));
});
