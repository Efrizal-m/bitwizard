import { writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test, expect, watch, createAccount, signIn, unlock, toList, openAccount, enableTwoFactor, master } from './helpers.js';
import { FakeMail, FakeNtfy, FakeTelegram, botToken } from './messengers.js';

const leaf = (page) => page.getByRole('region', { name: 'Isi' });

/** Fills in the form for a new channel and sends it off. */
async function connect(page, kind, fields, submit, password = master) {
  const more = page.getByRole('button', { name: 'Tambah atau ganti tujuan' });
  if (await more.isVisible()) await more.click();
  await page.getByRole('button', { name: kind, exact: true }).click();
  if (fields.Server) await page.getByText('Pakai server ntfy sendiri').click();
  for (const [label, value] of Object.entries(fields)) await leaf(page).getByLabel(label, { exact: true }).fill(value);
  await leaf(page).getByLabel('Master password').fill(password);
  await page.getByRole('button', { name: submit }).click();
}

const codeIn = (text) => text.match(/\b\d{6}\b/)[0];

async function confirm(page, code) {
  await page.getByLabel('Kode', { exact: true }).fill(code);
  await page.getByRole('button', { name: 'Aktifkan' }).click();
}

test('tells the owner about a sign-in, and about switching that off', async ({ page, server, browser, contextOptions }) => {
  test.slow(); // every sign-in and every check of the master password takes a moment, by design
  const telegram = await new FakeTelegram().start();
  await server.restart({ BITWIZARD_TEST_TELEGRAM_URL: telegram.url });
  await createAccount(page, server);
  await openAccount(page, 'Notifikasi');
  await connect(page, 'Telegram', { 'Token bot': '123456789:AAbukanbukanbukanbukanbukanbukan' }, 'Lanjutkan');
  await expect(page.getByRole('alert')).toContainText('Telegram tidak mengenali token ini');
  await connect(page, 'Telegram', { 'Token bot': botToken }, 'Lanjutkan', 'salah salah salah');
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await connect(page, 'Telegram', { 'Token bot': botToken }, 'Lanjutkan');
  const link = page.getByRole('link', { name: 'Buka di Telegram' });
  await expect(link).toHaveAttribute('href', /^https:\/\/t\.me\/budi_vault_bot\?start=[\w-]{32}$/);
  await expect(page.getByRole('img', { name: 'Kode QR untuk membuka bot' })).toBeVisible();

  // Going to Telegram and back can make a phone load the page again. It waits all the same.
  const address = await link.getAttribute('href');
  await page.reload();
  await unlock(page);
  await expect(link).toHaveAttribute('href', address);
  expect(telegram.messages).toEqual([]);
  const sync = page.getByRole('button', { name: 'Sinkronkan' }); // it asks about the notifications too
  if (await sync.isVisible()) await sync.click();
  telegram.open(address);
  await expect(page.getByText('Notifikasi lewat Telegram aktif.')).toBeVisible();
  await expect(leaf(page).getByText('@budi_vault_bot')).toBeVisible();
  await expect.poll(() => telegram.messages.length).toBe(1);
  expect(telegram.messages[0]).toContain('BitWizard terhubung');

  // Somebody signs in elsewhere.
  const context = await browser.newContext(contextOptions);
  const other = await context.newPage();
  const complaints = watch(other, server);
  await signIn(other, server);
  await expect.poll(() => telegram.messages.length).toBe(2);
  expect(telegram.messages[1]).toMatch(/^Login baru\n(Chrome|Firefox|Safari) di .+ masuk ke BitWizard\.\n\nWaktu: \d+ \w{3} \d{4}, \d\d\.\d\d WIB\nAlamat IP: 127\.0\.0\.1 /);
  // And tries to keep the next message from arriving.
  await openAccount(other, 'Notifikasi');
  await other.getByRole('button', { name: 'Putuskan Telegram' }).click();
  await leaf(other).getByLabel('Master password').fill('salah salah salah');
  await leaf(other).getByRole('button', { name: 'Putuskan', exact: true }).click();
  await expect(other.getByRole('alert')).toContainText('Master password salah');
  await leaf(other).getByLabel('Master password').fill(master);
  await leaf(other).getByRole('button', { name: 'Putuskan', exact: true }).click();
  await expect(other.getByText('Telegram sudah diputuskan.')).toBeVisible();
  expect(telegram.messages[2]).toContain('Notifikasi ke sini dimatikan');
  await expect(other.getByRole('heading', { name: 'Pilih tujuan' })).toBeVisible();
  expect(complaints).toEqual([]);
  await context.close();

  // The page that is still open elsewhere finds out when it matters.
  await page.getByRole('button', { name: 'Kirim percobaan lewat Telegram' }).click();
  await expect(page.getByRole('heading', { name: 'Pilih tujuan' })).toBeVisible();
  expect(telegram.messages).toHaveLength(3);
  expect(server.leftovers()).not.toContain(botToken);
  telegram.stop();
});

test('ntfy and email are used once the owner has the code from there', async ({ page, server }) => {
  test.slow();
  const ntfy = await new FakeNtfy().start();
  const mail = await new FakeMail().start();
  const authority = join(server.home, 'authority.pem');
  writeFileSync(authority, mail.certificate);
  await server.restart({ SSL_CERT_FILE: authority });
  await createAccount(page, server);
  await openAccount(page, 'Notifikasi');

  await page.getByRole('button', { name: 'ntfy', exact: true }).click();
  await expect(page.getByLabel('Topik', { exact: true })).toHaveValue(/^bitwizard(-[a-z]+){4,}$/);
  const topic = await page.getByLabel('Topik', { exact: true }).inputValue();
  // What is wrong with a setting shows up even if that is folded away.
  await page.getByText('Pakai server ntfy sendiri').click();
  await leaf(page).getByLabel('Server', { exact: true }).fill('ntfy.example');
  await page.getByText('Pakai server ntfy sendiri').click();
  await leaf(page).getByLabel('Master password').fill(master);
  await page.getByRole('button', { name: 'Kirim kode' }).click();
  await expect(leaf(page).getByLabel('Server', { exact: true })).toBeVisible();
  await connect(page, 'ntfy', { Server: 'http://ntfy.example' }, 'Kirim kode');
  await expect(page.getByRole('alert')).toContainText('alamat server ntfy diawali https://');
  await leaf(page).getByLabel('Server', { exact: true }).fill(ntfy.url);
  await page.getByRole('button', { name: 'Kirim kode' }).click();
  await expect(page.getByText(topic, { exact: true })).toBeVisible();
  expect(ntfy.messages).toMatchObject([{ topic, title: expect.stringMatching(/^BitWizard: Kode \d{6}$/) }]);
  const code = codeIn(ntfy.messages[0].title);
  await confirm(page, code === '123456' ? '654321' : '123456');
  await expect(page.getByRole('alert')).toContainText('Kodenya tidak cocok');
  await confirm(page, code);
  await expect(page.getByText('Notifikasi lewat ntfy aktif.')).toBeVisible();
  await expect(page.getByText(topic, { exact: true })).toBeHidden();

  const settings = { 'Kirim ke': 'budi@example.com', Username: mail.user, 'Password email': 'password biasa', 'Server SMTP': 'localhost', Port: String(mail.port) };
  await connect(page, 'Email', settings, 'Kirim kode');
  await expect(page.getByRole('alert')).toContainText('Gmail hanya menerima app password');
  await leaf(page).getByLabel('Password email', { exact: true }).fill(mail.password);
  await page.getByRole('button', { name: 'Kirim kode' }).click();
  await expect(page.getByText('Kode sudah dikirim ke budi@example.com.')).toBeVisible();
  // Changing one's mind leaves things as they were.
  await page.getByRole('button', { name: 'Batal' }).click();
  await expect(page.getByLabel('Kirim ke')).toBeVisible();
  await connect(page, 'Email', { ...settings, 'Password email': mail.password }, 'Kirim kode');
  await expect.poll(() => mail.letters.length).toBe(2);
  await confirm(page, codeIn(mail.letters[1]));
  await expect(page.getByText('Notifikasi lewat Email aktif.')).toBeVisible();
  await expect.poll(() => ntfy.messages.at(-1).title).toBe('BitWizard: Tujuan notifikasi ditambah');

  await page.getByRole('link', { name: 'Kembali ke akun' }).click();
  await expect(leaf(page).getByRole('link', { name: 'Notifikasi' })).toContainText('ntfy, Email');
  // What the server has on its disk gives none of it away.
  const disk = server.leftovers();
  for (const secret of [topic, mail.password]) expect(disk).not.toContain(secret);
  ntfy.stop();
  mail.stop();
});

test('says so when messages do not go out', async ({ page, server }) => {
  test.slow();
  const telegram = await new FakeTelegram().start();
  await server.restart({ BITWIZARD_TEST_TELEGRAM_URL: telegram.url });
  await createAccount(page, server);
  await openAccount(page, 'Notifikasi');
  await connect(page, 'Telegram', { 'Token bot': botToken }, 'Lanjutkan');
  const link = page.getByRole('link', { name: 'Buka di Telegram' });
  await expect(link).toBeVisible();
  // Another device calls it off, which is not to be taken for an arrival.
  expect(await page.evaluate(() => fetch('/api/v1/notify/cancel', { method: 'POST' }).then((res) => res.status))).toBe(200);
  await expect(page.getByRole('heading', { name: 'Pilih tujuan' })).toBeVisible();
  expect(await page.getByText('Notifikasi lewat Telegram aktif.').isVisible()).toBe(false); // it would go away by itself
  await connect(page, 'Telegram', { 'Token bot': botToken }, 'Lanjutkan');
  telegram.open(await link.getAttribute('href'));
  await expect(page.getByText('Notifikasi lewat Telegram aktif.')).toBeVisible();
  await expect.poll(() => telegram.messages.length).toBe(1);

  // The owner has blocked the bot, and somebody tries passwords.
  telegram.blocked = true;
  server.password = 'salah salah salah';
  for (let i = 0; i < 5; i++) await expect(server.cli('login', '--server', server.url, '--email', 'budi@example.com')).rejects.toThrow();
  await toList(page);
  await page.goto(`${server.url}/#/`); // where nothing but the warning asks about notifications
  await expect(async () => {
    await page.reload();
    await unlock(page);
    await expect(page.getByText('Notifikasi gagal terkirim sejak')).toBeVisible({ timeout: 2000 });
  }).toPass();
  await page.getByText('Notifikasi gagal terkirim sejak').locator('..').getByRole('link', { name: 'Periksa' }).click();
  await expect(leaf(page).getByText('Bot ini kamu blokir')).toContainText('1 pesan menunggu.');
  await page.getByRole('button', { name: 'Kirim percobaan lewat Telegram' }).click();
  await expect(leaf(page).getByText('Bot ini kamu blokir')).toBeVisible();

  telegram.blocked = false;
  await page.getByRole('button', { name: 'Kirim percobaan lewat Telegram' }).click();
  await expect(page.getByText('Pesan percobaan sudah dikirim lewat Telegram.')).toBeVisible();
  await expect.poll(() => telegram.messages.map((m) => m.split('\n')[0])).toEqual(['BitWizard terhubung', 'Pesan percobaan', 'Percobaan masuk gagal berulang kali']);
  await toList(page);
  await expect(page.getByText('Notifikasi gagal terkirim sejak')).toBeHidden();

  // What somebody does on the server itself is no secret either.
  await enableTwoFactor(page);
  await expect.poll(() => telegram.messages.at(-1)).toContain('Verifikasi dua langkah diaktifkan dari');
  expect(await server.admin('disable-2fa')).toContain('is now off for budi@example.com');
  await server.restart(server.env); // the server looks once a minute, and when it starts
  await expect.poll(() => telegram.messages.at(-1)).toMatch(/^Verifikasi dua langkah dimatikan\nVerifikasi dua langkah dimatikan\. [^]*Alamat IP: server\n/);
  telegram.stop();
});
