import { createServer } from 'node:http';
import { join } from 'node:path';
import { test, expect, watch, visit, createAccount, signIn, unlock, toList, openAccount, openItem, addLogin, revealed, formerPasswords, leakService, totp, email, master } from './helpers.js';

test('creates the account, stores a login, locks and unlocks', async ({ page, server }) => {
  await visit(page, server);
  const submit = page.getByRole('button', { name: 'Buat akun' });
  await page.getByLabel('Token setup').fill('salah');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill('pendek');
  await page.getByLabel('Ulangi').fill('pendekk');
  await submit.click();
  await expect(page.getByRole('alert')).toContainText('tidak sama');
  await page.getByLabel('Ulangi').fill('pendek');
  await submit.click();
  await expect(page.getByRole('alert')).toContainText('minimal 12 karakter');
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Ulangi').fill(master);
  await submit.click();
  await expect(page.getByRole('alert')).toContainText('Token setup salah');
  await page.getByLabel('Token setup').fill(server.token);
  await submit.click();
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();

  await addLogin(page, { name: 'Bank BCA', username: 'budi1987', password: 'Il1O0-kq7#', site: 'ibank.klikbca.com', tags: 'keuangan, rumah' });
  await expect(page.getByRole('link', { name: 'ibank.klikbca.com' })).toHaveAttribute('href', 'https://ibank.klikbca.com/');
  await expect(page.locator('.leaf')).not.toContainText('Il1O0');
  expect(await revealed(page)).toBe('Il1O0-kq7#');

  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await expect(page.getByText('Vault terkunci.')).toBeVisible();
  const html = await page.content();
  for (const secret of ['Bank BCA', 'budi1987', 'Il1O0']) expect(html).not.toContain(secret);

  await unlock(page, 'password yang salah');
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await unlock(page);
  // The page returns to the item that was open.
  await expect(page.getByRole('heading', { name: 'Bank BCA' })).toBeVisible();
});

test('after a reload only the master password is needed, and scripts cannot see the session', async ({ page, server, context }) => {
  await createAccount(page, server);
  const [cookie] = await context.cookies();
  expect(cookie).toMatchObject({ name: 'bitwizard_session', httpOnly: true, sameSite: 'Strict', path: '/' });
  expect(await page.evaluate(() => document.cookie)).toBe('');

  await page.reload();
  await expect(page.getByText(email)).toBeVisible();
  await expect(page.getByLabel('Email')).toHaveCount(0);
  await unlock(page);
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();

  await page.getByRole('link', { name: 'Akun' }).click();
  await page.getByRole('button', { name: 'Keluar dari perangkat ini' }).click();
  await expect(page.getByText('Kamu sudah keluar')).toBeVisible();
  expect(await context.cookies()).toEqual([]);
  await page.reload();
  await expect(page.getByRole('button', { name: 'Masuk' })).toBeVisible();
});

test('shares one vault with the command-line client', async ({ page, server }) => {
  await createAccount(page, server);
  await server.cli('login', '--server', server.url, '--email', email, '--device', 'terminal');
  await server.cli('add', '--name', 'Dari CLI', '--username', 'cli-user', '--uri', 'https://example.com', '--field', 'pin=2468', '--totp', 'jbsw y3dp');

  await page.getByRole('button', { name: 'Sinkronkan' }).click();
  await openItem(page, 'Dari CLI');
  await expect(page.getByRole('region', { name: 'Isi' }).getByText('cli-user')).toBeVisible();
  await page.getByRole('button', { name: 'Lihat pin' }).click();
  expect((await page.locator('.squares').innerText()).replace(/\s/g, '')).toBe('2468');

  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  await page.getByLabel('Password', { exact: true }).fill('dari-web-123');
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(page.getByText('Perubahan tersimpan.')).toBeVisible();
  expect(await server.cli('get', 'Dari CLI', '--field', 'password')).toBe('dari-web-123');
  expect(await server.cli('get', 'Dari CLI', '--field', 'pin')).toBe('2468');
  expect(await server.cli('get', 'Dari CLI', '--field', 'totp')).toBe('JBSWY3DP');
});

test('shows the two-factor code of an account, and says so if its secret is wrong', async ({ page, server, context, browserName }) => {
  const key = 'JBSWY3DPEHPK3PXP';
  // The code may change after it was shown, so what it can be is worked out last.
  const expectCurrent = (shown) => expect([totp(key), totp(key, -1)]).toContain(shown);
  await createAccount(page, server);
  await server.cli('login', '--server', server.url, '--email', email);
  await server.cli('add', '--name', 'GitHub', '--username', 'budi', '--totp', key);
  await server.cli('add', '--name', 'Bank', '--username', 'budi', '--totp', `otpauth://totp/Bank?secret=${key}&digits=8`);
  expectCurrent(await server.cli('get', 'GitHub', '--field', 'code'));
  await page.getByRole('button', { name: 'Sinkronkan' }).click();
  await openItem(page, 'Bank');
  await expect(page.locator('.live .code')).toHaveText(/^\d{8}$/);
  await openItem(page, 'GitHub');
  const code = page.locator('.live .code');
  await expect(code).toHaveText(/^\d{3} \d{3}$/);
  expectCurrent((await code.innerText()).replace(' ', ''));
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-write'], { origin: server.url });
  await page.getByRole('button', { name: 'Salin kode verifikasi' }).click();
  await page.getByText('Kode verifikasi tersalin.').click(); // which takes the message away
  await expect(page.getByText('Kode verifikasi tersalin.')).toHaveCount(0);

  await page.getByRole('link', { name: 'Ubah' }).click();
  await page.getByLabel('Secret TOTP', { exact: true }).fill('kode 0189');
  await page.getByRole('button', { name: 'Simpan' }).click();
  await expect(page.getByText('Secret ini tidak bisa dipakai untuk membuat kode.')).toBeVisible();
});

test('an open item follows a change made elsewhere', async ({ page, server }) => {
  await page.clock.install();
  await createAccount(page, server);
  await addLogin(page, { name: 'Netflix', password: 'lama' });
  await server.cli('login', '--server', server.url, '--email', email);
  await server.cli('edit', 'Netflix', '--username', 'baru-dari-cli');
  await page.clock.fastForward('02:00');
  await page.evaluate(() => document.dispatchEvent(new Event('visibilitychange'))); // back from another tab
  await expect(page.getByRole('region', { name: 'Isi' }).getByText('baru-dari-cli')).toBeVisible();
});

test('a change made on another device is never overwritten silently', async ({ page, server, browser, contextOptions }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Email', password: 'versi-awal' });
  const otherContext = await browser.newContext(contextOptions);
  const other = await otherContext.newPage();
  const complaints = watch(other, server);
  await signIn(other, server);

  const edit = async (p, password) => {
    await openItem(p, 'Email');
    await p.getByRole('link', { name: 'Ubah', exact: true }).click();
    await p.getByLabel('Password', { exact: true }).fill(password);
  };
  await edit(page, 'dari-laptop');
  await edit(other, 'dari-hp');
  await other.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(other.getByText('Perubahan tersimpan.')).toBeVisible();

  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(page.getByRole('alert')).toContainText('sudah diubah di perangkat lain');
  await expect(page.getByRole('button', { name: 'Simpan perubahan' })).toBeHidden();
  await page.getByRole('button', { name: 'Buka versi terbaru' }).click();
  await expect(page.getByRole('heading', { name: 'Email' })).toBeVisible();
  expect(await revealed(page)).toBe('dari-hp');

  // The same again, this time deciding to keep the own version.
  await edit(page, 'tetap-laptop');
  await edit(other, 'hp-lagi');
  await other.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(other.getByRole('heading', { name: 'Email' })).toBeVisible();
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await page.getByRole('button', { name: 'Timpa dengan versiku' }).click();
  await expect(page.getByRole('heading', { name: 'Email' })).toBeVisible();
  expect(await revealed(page)).toBe('tetap-laptop');
  expect(complaints).toEqual([]);
  await otherContext.close();
});

test('keeps former passwords until they are wanted again, or not any more', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Email', password: 'sandi-1' });
  await expect(page.locator('.past')).toHaveCount(0);
  for (const next of ['sandi-2', 'sandi-3']) {
    await page.getByRole('link', { name: 'Ubah', exact: true }).click();
    await page.getByLabel('Password', { exact: true }).fill(next);
    await page.getByRole('button', { name: 'Simpan perubahan' }).click();
    await expect(page.getByRole('heading', { name: 'Email' })).toBeVisible();
  }
  await page.getByRole('button', { name: 'Jadikan favorit' }).click();
  await expect(page.getByRole('button', { name: 'Hapus dari favorit' })).toBeVisible();
  expect(await formerPasswords(page)).toEqual(['sandi-2', 'sandi-1']);

  await page.locator('.past li').last().getByRole('button', { name: 'Pakai lagi' }).click();
  await expect(page.getByText('Password lama dipakai lagi.')).toBeVisible();
  expect(await revealed(page)).toBe('sandi-1');
  await page.getByRole('button', { name: 'Sembunyikan password', exact: true }).click();
  expect(await formerPasswords(page)).toEqual(['sandi-3', 'sandi-2']);

  // The command line shows the same, and can do the same.
  await server.cli('login', '--server', server.url, '--email', email);
  expect(await server.cli('history', 'Email')).not.toContain('sandi');
  expect(await server.cli('history', 'Email', '--show')).toMatch(/1 .* sandi-3\n2 .* sandi-2$/);
  expect(await server.cli('history', 'Email', '--use', '2')).toContain('has its former password again');
  expect(await server.cli('get', 'Email', '--field', 'password')).toBe('sandi-2');
  expect(JSON.parse(await server.cli('history', 'Email', '--json')).map((old) => old.password)).toEqual(['sandi-1', 'sandi-3']);
  await page.getByRole('button', { name: 'Hapus dari favorit' }).click(); // from an old copy, so it is refused
  await expect(page.getByText('sudah diubah di perangkat lain')).toBeVisible();

  // An item in the trash can be read, and not changed.
  await openItem(page, 'Email');
  await page.reload();
  await unlock(page);
  await page.getByRole('button', { name: 'Buang ke sampah' }).click();
  await toList(page);
  await page.getByRole('button', { name: 'Sampah' }).click();
  await page.getByRole('link', { name: 'Email' }).click();
  expect(await formerPasswords(page)).toEqual(['sandi-1', 'sandi-3']);
  await expect(page.locator('.past').getByRole('button', { name: 'Pakai lagi' })).toHaveCount(0);
  await expect(page.locator('.past').getByRole('button', { name: 'Hapus' })).toHaveCount(0);
  await expect(page.locator('.remarks')).toBeHidden(); // a login that is not used any more needs no better password
  await page.getByRole('button', { name: 'Pulihkan' }).click();
  await expect(page.locator('.remarks')).toBeVisible();

  await page.locator('.past summary').click();
  await page.getByRole('button', { name: 'Hapus semuanya' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Batal' }).click();
  await expect(page.locator('.past li')).toHaveCount(2);
  await page.getByRole('button', { name: 'Hapus semuanya' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Hapus password lama' }).click();
  await expect(page.getByText('Password lama Email sudah dihapus.')).toBeVisible();
  await expect(page.locator('.past')).toHaveCount(0);
  expect(await revealed(page)).toBe('sandi-2');
  await server.cli('sync');
  expect(await server.cli('history', 'Email')).toBe('Email has no former passwords.');
});

test('finds passwords that are weak, reused or leaked', async ({ page, server }) => {
  const service = await leakService(page, { password1: 2413945, 'sudah-lama-diganti': 5 });
  await createAccount(page, server);
  const line = page.getByRole('region', { name: 'Isi' }).getByRole('link', { name: 'Kesehatan password' });
  const toAccount = () => page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Akun' }).click();
  await toAccount();
  await expect(line).toContainText('Belum ada password');
  const shared = 'vT7q-Lm2xRb!9';
  await addLogin(page, { name: 'Bagus', password: 'gelas-langit-sepeda-kopi', site: 'bagus.example' });
  await expect(page.locator('.remarks')).toBeHidden();
  await addLogin(page, { name: 'Kompas', username: 'budi', password: 'kompas2024', site: 'kompas.id' });
  await expect(page.locator('.remarks')).toHaveText('Mudah ditebak. Dibuat dari nama situs atau username.');
  await addLogin(page, { name: 'Toko A', password: shared, site: 'toko-a.example' });
  await addLogin(page, { name: 'Toko B', password: shared, site: 'toko-b.example' });
  await expect(page.locator('.remarks')).toHaveText('Dipakai juga di Toko A.');
  await page.locator('.remarks').getByRole('link', { name: 'Toko A' }).click();
  await expect(page.locator('.remarks')).toHaveText('Dipakai juga di Toko B.');
  await addLogin(page, { name: 'Umum', password: 'password1' });
  await toAccount();
  await expect(line).toContainText('4 perlu diganti');
  await line.click();

  const leaf = page.getByRole('region', { name: 'Isi' });
  await expect(leaf.getByText('4 dari 5 password sebaiknya diganti.')).toBeVisible();
  await expect(leaf.getByRole('listitem').filter({ hasText: 'Kompas' })).toContainText('Dibuat dari nama situs atau username');
  await expect(leaf.locator('.shared').getByRole('link')).toHaveText(['Toko A', 'Toko B']);
  await expect(leaf.getByText('Bagus')).toHaveCount(0);

  // Nothing leaves before the user wants it, and then only the start of a hash.
  expect(service.asked).toEqual([]);
  service.down = true;
  await leaf.getByRole('button', { name: 'Periksa kebocoran' }).click();
  await expect(leaf.getByRole('alert')).toHaveText('haveibeenpwned.com tidak bisa dihubungi. Periksa koneksi internet, lalu coba lagi.');
  service.down = false;
  service.asked.length = 0;
  await leaf.getByRole('button', { name: 'Periksa kebocoran' }).press('Enter');
  await expect(leaf.getByRole('listitem').filter({ hasText: 'Ditemukan 2.413.945 kali' })).toContainText('Umum');
  await expect(leaf.getByRole('button', { name: 'Periksa kebocoran' })).toHaveCount(0);
  await expect(leaf.getByRole('heading', { name: 'Kebocoran' })).toBeFocused(); // the button is gone, but not the place
  expect(service.asked).toHaveLength(4); // two of the five are the same
  for (const { url, headers } of service.asked) {
    expect(url).toMatch(/^https:\/\/api\.pwnedpasswords\.com\/range\/[0-9A-F]{5}$/);
    expect(headers).toMatchObject({ 'add-padding': 'true' });
    for (const name of ['cookie', 'authorization', 'referer']) expect(headers).not.toHaveProperty(name);
  }

  // A changed password has not been compared yet.
  await leaf.getByRole('link', { name: 'Umum' }).last().click();
  await expect(page.locator('.remarks')).toContainText('Termasuk password yang paling sering dipakai orang.');
  await expect(page.locator('.remarks')).toContainText('Pernah bocor. Ditemukan 2.413.945 kali.');
  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  await page.getByLabel('Password', { exact: true }).fill('x-Kp4!wRz8@tq');
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(page.locator('.past')).toBeVisible();
  await expect(page.locator('.remarks')).toBeHidden();
  await openAccount(page, 'Kesehatan password');
  await expect(leaf.getByText('3 dari 5 password sebaiknya diganti.')).toBeVisible();
  await leaf.getByRole('button', { name: 'Periksa kebocoran' }).click();
  await expect(leaf.getByText('Tidak ada password-mu yang ditemukan di daftar kebocoran.')).toBeVisible();
  expect(service.asked).toHaveLength(5);

  // Locking forgets the answers.
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await unlock(page);
  await expect(leaf.getByRole('button', { name: 'Periksa kebocoran' })).toBeVisible();
});

test('stays usable while leaked passwords are looked up, and stops when nobody is watching', async ({ page, server }) => {
  const service = await leakService(page, {});
  await createAccount(page, server);
  await openAccount(page, 'Impor');
  const rows = Array.from({ length: 30 }, (_, i) => `Situs ${i},https://situs-${i}.example,budi,k7-Lm${i}xRb!9qT,`);
  await page.getByLabel('File').setInputFiles({ name: 'sandi.csv', mimeType: 'text/csv', buffer: Buffer.from(['name,url,username,password,note', ...rows, ''].join('\n')) });
  await page.getByRole('button', { name: 'Impor 30 item' }).click();
  await page.getByRole('link', { name: 'Periksa kesehatan password' }).click();
  await expect(page.getByText('Tidak ada masalah di 30 password yang tersimpan.')).toBeVisible();

  let answer;
  service.wait = new Promise((resolve) => { answer = resolve; });
  await page.getByRole('button', { name: 'Periksa kebocoran' }).click();
  await expect(page.getByText('Memeriksa 0 dari 30 password')).toBeVisible();
  await expect.poll(() => service.asked.length).toBe(8);
  await openItem(page, 'Situs 7'); // although no answer has come yet
  expect(await revealed(page)).toBe('k7-Lm7xRb!9qT');
  answer();
  await openAccount(page, 'Kesehatan password');
  await expect(page.getByRole('button', { name: 'Periksa kebocoran' })).toBeVisible();
  expect(service.asked).toHaveLength(8);

  await page.getByRole('button', { name: 'Periksa kebocoran' }).click(); // goes on with the rest
  await expect(page.getByText('Tidak ada password-mu yang ditemukan di daftar kebocoran.')).toBeVisible();
  expect(new Set(service.asked.map(({ url }) => url)).size).toBe(service.asked.length);
});

test('speaks up about a master password from before it was checked like this', async ({ page, server }) => {
  // The version of milestone 4 has made this backup. It accepted the password.
  server.password = 'jakarta 2024';
  await server.cli('recover', join(import.meta.dirname, 'files', 'm4-backup.bitwizard'), '--server', server.url, '--setup-token-file', join(server.data, 'setup-token'));
  await server.cli('login', '--server', server.url, '--email', email);
  expect(await server.cli('health')).toContain('Your master password is easy to guess: made from common words or patterns.');

  await signIn(page, server, server.password);
  await openItem(page, 'Dari versi lama');
  expect(await revealed(page)).toBe('sandi-lama');
  await openAccount(page, 'Kesehatan password');
  const warning = page.getByRole('heading', { name: 'Master password-mu mudah ditebak' });
  await expect(warning).toBeVisible();
  await page.getByRole('link', { name: 'Ganti master password' }).click();
  const change = async (next) => {
    await page.getByLabel('Sekarang').fill(server.password);
    await page.getByLabel('Yang baru').fill(next);
    await page.getByLabel('Ulangi').fill(next);
    await page.getByRole('button', { name: 'Ganti master password' }).click();
  };
  await change('Bandung#2025!');
  await expect(page.getByRole('alert')).toContainText('mudah ditebak');
  await change(master);
  await expect(page.getByText('Master password sudah diganti.')).toBeVisible();
  await openAccount(page, 'Kesehatan password');
  await expect(page.getByText('1 dari 1 password sebaiknya diganti.')).toBeVisible(); // the one in the vault
  await expect(warning).toHaveCount(0);
});

test('only the worker can reach the service for leaked passwords, and nothing else', async ({ server, context }) => {
  const page = await context.newPage(); // not watched, because the browser complains about what it blocks
  await page.route('https://*.pwnedpasswords.com/**', (route) => route.fulfill({ status: 200, headers: { 'access-control-allow-origin': '*' }, body: 'ada' }));
  await visit(page, server);
  await expect(page.getByLabel('Token setup')).toBeVisible();
  const ask = (url) => fetch(url).then((answer) => answer.text(), () => 'tidak bisa');
  const range = 'https://api.pwnedpasswords.com/range/00000';
  expect(await page.evaluate(ask, range)).toBe('tidak bisa');
  const [worker] = page.workers();
  expect(await worker.evaluate(ask, range)).toBe('ada');
  expect(await worker.evaluate(ask, 'https://api.pwnedpasswords.com/lain')).toBe('tidak bisa');
  expect(await worker.evaluate(ask, 'https://www.pwnedpasswords.com/range/00000')).toBe('tidak bisa');
});

test('locks itself after fifteen idle minutes', async ({ page, server }) => {
  await page.clock.install();
  await createAccount(page, server);
  await addLogin(page, { name: 'Rahasia', password: 'x-9' });
  await page.clock.fastForward('14:00');
  await expect(page.getByRole('heading', { name: 'Rahasia' })).toBeVisible();
  await page.keyboard.press('Shift'); // any activity starts the count again
  await page.clock.fastForward('14:00');
  await expect(page.getByRole('heading', { name: 'Rahasia' })).toBeVisible();

  // An open dialog must neither delay the lock nor survive it.
  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  await page.getByLabel('Nama', { exact: true }).fill('Rahasia diubah');
  await page.getByRole('link', { name: 'Batal' }).click();
  await expect(page.getByRole('dialog')).toBeVisible();
  await page.clock.fastForward('15:10');
  await expect(page.getByText('Terkunci otomatis')).toBeVisible();
  await expect(page.getByRole('dialog')).toHaveCount(0);
  expect(await page.content()).not.toContain('Rahasia');
});

test('copies a password and wipes the clipboard after thirty seconds', async ({ page, server, context, browserName }) => {
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-write'], { origin: server.url });
  // The vault's own page may not read the clipboard, so another page pastes it.
  const site = createServer((_, res) => res.setHeader('Content-Type', 'text/html').end('<textarea aria-label="tempel"></textarea>'));
  await new Promise((r) => site.listen(0, '127.0.0.1', r));
  const reader = await context.newPage();
  await reader.goto(`http://127.0.0.1:${site.address().port}`);
  const paste = async () => {
    await reader.bringToFront();
    const box = reader.getByLabel('tempel');
    await box.fill('');
    await box.press('ControlOrMeta+V');
    const text = await box.inputValue();
    await page.bringToFront();
    return text;
  };

  await page.bringToFront();
  await page.clock.install();
  await createAccount(page, server);
  await page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Tambah' }).click();
  await page.getByRole('button', { name: 'Kartu', exact: true }).click();
  await page.getByLabel('Nama', { exact: true }).fill('Debit');
  await page.getByLabel('Nomor kartu').fill('4111 1111 1111 1111');
  await page.getByRole('button', { name: 'Simpan item' }).click();
  await expect(page.getByRole('heading', { name: 'Debit' })).toBeVisible(); // otherwise the new form gives way to it
  await addLogin(page, { name: 'Wifi', username: 'tamu', password: 'rumah-12345' });
  await page.getByRole('button', { name: 'Salin password', exact: true }).click();
  await expect(page.getByText('Password tersalin. Clipboard dibersihkan setelah 30 detik.')).toBeVisible();
  expect(await paste()).toBe('rumah-12345');

  await toList(page);
  await page.getByRole('button', { name: 'Salin password Wifi' }).click(); // straight from the list
  await expect(page.getByText('Password tersalin.')).toBeVisible();
  expect(await paste()).toBe('rumah-12345');
  // A card has no password. Its number is copied the way that websites take it.
  await page.getByRole('button', { name: 'Salin nomor kartu Debit' }).click();
  await expect(page.getByText('Nomor kartu tersalin.')).toBeVisible();
  expect(await paste()).toBe('4111111111111111');
  await page.clock.runFor(31_000);
  await expect.poll(async () => (await paste()).trim()).toBe('');
  site.close();
});

test('nothing readable leaves the browser or reaches the server', async ({ page, server }) => {
  const sent = [];
  page.on('request', (request) => sent.push(request.url(), request.postData() ?? ''));
  await createAccount(page, server);
  const canary = { name: 'canary-nama-81', username: 'canary-user-82', password: 'canary-sandi-83', site: 'https://canary-situs-84.example', tags: 'canary-tag-85', notes: 'canary-catatan-86' };
  await addLogin(page, canary);
  await page.getByRole('button', { name: 'Jadikan favorit' }).click();
  await expect(page.getByRole('button', { name: 'Hapus dari favorit' })).toBeVisible();
  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  const second = 'canary-sandi-88'; // the first one is a former password now
  await page.getByLabel('Password', { exact: true }).fill(second);
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(page.locator('.past')).toBeVisible();
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await unlock(page);
  await expect(page.getByRole('heading', { name: canary.name })).toBeVisible();
  await openAccount(page, 'Impor');
  const imported = 'canary-impor-87';
  await page.getByLabel('File').setInputFiles({ name: 'sandi.csv', mimeType: 'text/csv', buffer: Buffer.from(`name,url,username,password,note\nX,,,${imported},\n`) });
  await page.getByRole('button', { name: 'Impor 1 item' }).click();
  await expect(page.getByText('1 item sudah masuk ke vault.')).toBeVisible();
  await openAccount(page, 'Backup');
  await page.getByRole('button', { name: 'Backup sekarang' }).click();
  await expect(page.getByText('Backup tersimpan di server.')).toBeVisible();
  await server.stop();

  const traffic = sent.join('\n');
  const stored = server.leftovers();
  expect(traffic).toContain(email); // proves that both places were really searched
  expect(stored).toContain(email);
  expect(stored).toContain('"format":"bitwizard-backup"');
  for (const secret of [master, encodeURIComponent(master), second, imported, ...Object.values(canary)]) {
    expect(traffic).not.toContain(secret);
    expect(stored).not.toContain(secret);
  }
});

test('trash, undo, restore and erase', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Lama', password: 'x' });
  await page.getByRole('button', { name: 'Buang ke sampah' }).click();
  await page.getByRole('button', { name: 'Urungkan' }).click();
  await expect(page.getByRole('heading', { name: 'Lama' })).toBeVisible();

  await page.getByRole('button', { name: 'Buang ke sampah' }).click();
  await expect(page.getByText('Lama dibuang ke sampah.')).toBeVisible();
  await toList(page);
  await page.getByRole('button', { name: 'Sampah' }).click();
  await page.getByRole('link', { name: 'Lama' }).click();
  await expect(page.getByText('Dihapus permanen pada')).toBeVisible();
  await page.getByRole('button', { name: 'Hapus permanen' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Batal' }).click();
  await expect(page.getByRole('heading', { name: 'Lama' })).toBeVisible();
  await page.getByRole('button', { name: 'Hapus permanen' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Hapus permanen' }).click();
  await expect(page.getByText('Lama dihapus permanen.')).toBeVisible();
  await toList(page);
  await expect(page.getByText('Sampah kosong.')).toBeVisible();
});

test('finds items by text, filter, tag and index letter', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Tokopedia', username: 'belanja', site: 'tokopedia.com', tags: 'toko' });
  await addLogin(page, { name: 'Bank Mandiri', username: 'budi', tags: 'uang' });
  await addLogin(page, { name: '1Password lama', username: 'arsip' });
  await toList(page);
  const list = page.getByRole('region', { name: 'Daftar item' });
  const names = () => list.locator('.name').allInnerTexts();
  expect(await names()).toEqual(['1Password lama', 'Bank Mandiri', 'Tokopedia']);
  await expect(page.getByRole('navigation', { name: 'Indeks huruf' }).getByRole('button')).toHaveText(['#', 'B', 'T']);

  const search = page.getByLabel('Cari');
  await search.fill('TOKOPEDIA.com');
  expect(await names()).toEqual(['Tokopedia']);
  await search.fill('tidak ada');
  await expect(list).toContainText('Tidak ada yang cocok');
  await page.getByRole('button', { name: 'Hapus pencarian' }).click();
  await list.getByRole('button', { name: '#uang' }).click();
  expect(await names()).toEqual(['Bank Mandiri']);
  await list.getByRole('button', { name: 'Favorit' }).click();
  await expect(list).toContainText('Belum ada item di sini.');
  await list.getByRole('button', { name: 'Semua' }).click();
  expect(await names()).toHaveLength(3);
});

test('treats stored text as text, not as markup or script links', async ({ page, server }) => {
  await createAccount(page, server);
  const nasty = '<img src=x onerror="document.title=1">';
  await addLogin(page, { name: nasty, username: '<b>tebal</b>', site: 'javascript:document.title=2', notes: '</p><script>document.title=3</script>' });
  await expect(page.getByRole('heading', { name: nasty })).toBeVisible();
  await expect(page.getByText('javascript:document.title=2')).toBeVisible();
  await expect(page.locator('.leaf a[href^="javascript"], .leaf img, .leaf script, .leaf b')).toHaveCount(0);
  await toList(page);
  await expect(page.getByText(nasty).first()).toBeVisible();
  expect(await page.title()).toBe('BitWizard');
});

test('generates passwords and passphrases', async ({ page, server }) => {
  await createAccount(page, server);
  await page.getByRole('link', { name: 'Generator' }).click();
  const squares = page.locator('.squares span');
  await expect(squares).toHaveCount(20);
  await page.getByLabel('Simbol').uncheck();
  await expect(page.locator('.squares .symbol')).toHaveCount(0);
  const first = await page.locator('.squares').innerText();
  await page.getByRole('button', { name: 'Buat lagi' }).click();
  await expect.poll(() => page.locator('.squares').innerText()).not.toBe(first);
  await page.getByRole('button', { name: 'Kata acak' }).click();
  await expect(page.locator('.phrase')).toHaveText(/^([a-z]+-){4}[a-z]+$/);

  // From a form, the generated password goes straight into the field.
  await page.getByRole('link', { name: 'Tambah', exact: true }).click();
  await page.getByLabel('Nama', { exact: true }).fill('Akun baru');
  await page.getByText('Buat password acak').click();
  await page.getByRole('button', { name: 'Karakter acak' }).click();
  await expect(squares).toHaveCount(20);
  const made = (await page.locator('.squares').innerText()).replace(/\s/g, '');
  await page.getByRole('button', { name: 'Pakai password ini' }).click();
  await expect(page.getByLabel('Password', { exact: true })).toHaveValue(made);
  await page.getByRole('button', { name: 'Simpan item' }).click();
  await expect(page.getByRole('heading', { name: 'Akun baru' })).toBeVisible();
  expect(await revealed(page)).toBe(made);
});

test('manages devices and changes the master password', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Tetap ada', password: 'isi-lama' });
  await server.cli('login', '--server', server.url, '--email', email, '--device', 'terminal');
  await openAccount(page, 'Perangkat');
  await page.getByRole('listitem').filter({ hasText: 'terminal' }).getByRole('button', { name: 'Keluarkan' }).click();
  await expect(page.getByText('terminal sudah dikeluarkan.')).toBeVisible();
  await expect(server.cli('sync')).rejects.toThrow(/expired or was revoked/);

  const next = 'sepeda ungu melompati awan';
  await openAccount(page, 'Master password');
  await page.getByLabel('Sekarang').fill('bukan ini');
  await page.getByLabel('Yang baru').fill(next);
  await page.getByLabel('Ulangi').fill(next);
  await page.getByRole('button', { name: 'Ganti master password' }).click();
  await expect(page.getByRole('alert')).toContainText('sekarang salah');
  await page.getByLabel('Sekarang').fill(master);
  await page.getByRole('button', { name: 'Ganti master password' }).click();
  await expect(page.getByText('Master password sudah diganti.')).toBeVisible();

  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await unlock(page, master);
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await unlock(page, next);
  await openItem(page, 'Tetap ada');
  expect(await revealed(page)).toBe('isi-lama');
});

test('asks for a reload when the server was upgraded behind an open page', async ({ page, server }) => {
  await createAccount(page, server);
  await page.route('**/worker.js', (route) => route.fulfill({ status: 404, body: 'not found' }));
  await page.getByRole('button', { name: 'Kunci', exact: true }).click(); // needs a fresh worker
  await expect(page.getByText('server baru saja diperbarui')).toBeVisible();
  await page.unroute('**/worker.js');
  await page.getByRole('button', { name: 'Muat ulang' }).click();
  await unlock(page);
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();
});

test('says what is wrong when the server or the session is gone', async ({ page, server }) => {
  await createAccount(page, server);
  await server.cli('login', '--server', server.url, '--email', email);
  await server.cli('sessions', '--revoke-all');
  await page.getByRole('link', { name: 'Akun' }).click();
  await expect(page.getByText('Sesi di perangkat ini sudah berakhir.')).toBeVisible();
  await expect(page.getByLabel('Email')).toHaveValue(email);

  await server.stop();
  await page.getByLabel('Master password').fill(master);
  await page.getByRole('button', { name: 'Masuk' }).click();
  await expect(page.getByRole('alert')).toContainText('Server tidak bisa dihubungi');
  await server.start();
  await page.getByRole('button', { name: 'Masuk' }).click();
  await toList(page);
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();
});
