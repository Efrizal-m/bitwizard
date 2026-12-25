import { randomBytes } from 'node:crypto';
import { readFileSync, rmSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { test, expect, watch, visit, Server, createAccount, unlock, toList, openAccount, openItem, addLogin, email, master } from './helpers.js';

const leaf = (page) => page.getByRole('region', { name: 'Isi' });
const files = (page) => page.locator('.attached li');
const notice = (page) => page.locator('#notice');

const choose = (page, ...chosen) => leaf(page).locator('input[type=file]').setInputFiles(chosen);
const file = (name, buffer, mimeType = 'application/octet-stream') => ({ name, mimeType, buffer: Buffer.from(buffer) });

async function saved(page, name) {
  const download = page.waitForEvent('download');
  await page.getByRole('button', { name: `Unduh ${name}`, exact: true }).click();
  const got = await download;
  expect(got.suggestedFilename().replaceAll('_', ' ')).toBe(name.replaceAll('_', ' ')); // Playwright's WebKit does not like spaces
  return readFileSync(await got.path());
}

/**
 * A photo the way a phone takes it: large, lying on its side, and with a note in it that
 * says which side is up. Red is the top then, and blue the bottom.
 */
async function photo(page, name) {
  const picture = await page.evaluate(async () => {
    const canvas = Object.assign(document.createElement('canvas'), { width: 2800, height: 1800 });
    const pen = canvas.getContext('2d');
    const dots = pen.createImageData(canvas.width, canvas.height);
    for (let i = 0; i < dots.data.length; i += 4) {
      const left = (i / 4) % canvas.width < canvas.width / 2;
      dots.data.set([left ? 200 : 20, Math.random() * 80, left ? 20 : 200, 255], i);
    }
    pen.putImageData(dots, 0, 0);
    const blob = await new Promise((resolve) => { canvas.toBlob(resolve, 'image/jpeg', 0.95); });
    const reader = new FileReader();
    await new Promise((resolve) => { reader.onload = resolve; reader.readAsDataURL(blob); });
    return reader.result.split(',')[1];
  });
  const turned = Buffer.from('ffe100224578696600004d4d002a00000008000101120003000000010006000000000000', 'hex');
  const plain = Buffer.from(picture, 'base64');
  return file(name, Buffer.concat([plain.subarray(0, 2), turned, plain.subarray(2)]), 'image/jpeg');
}

test('keeps a photo and other files with an item, on every device', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Data diri' });
  const original = await photo(page, 'IMG_2027.jpeg');
  expect(original.buffer.length).toBeGreaterThan(1_500_000);
  await choose(page, original);
  const question = page.getByRole('dialog');
  await expect(question).toContainText('Ukuran IMG_2027.jpeg');
  await page.keyboard.press('Escape'); // not now
  await expect(question).toBeHidden();
  await expect(files(page)).toHaveCount(0);
  await choose(page, original);
  await question.getByRole('button', { name: 'Perkecil' }).click();
  await expect(notice(page)).toContainText('IMG_2027.jpg terlampir.');
  const smaller = await saved(page, 'IMG_2027.jpg');
  expect(smaller.length).toBeLessThan(0.7 * original.buffer.length);

  await page.getByRole('button', { name: 'Lihat IMG_2027.jpg' }).click();
  const seen = await page.getByRole('img', { name: 'IMG_2027.jpg' }).evaluate((canvas) => {
    const at = (y) => canvas.getContext('2d').getImageData(canvas.width / 2, y * canvas.height, 1, 1).data;
    return { width: canvas.width, height: canvas.height, top: at(0.1)[0] - at(0.1)[2], bottom: at(0.9)[0] - at(0.9)[2] };
  });
  expect(seen.height).toBe(2400);
  expect(seen.width).toBeLessThan(seen.height);
  expect(seen.top).toBeGreaterThan(100);
  expect(seen.bottom).toBeLessThan(-100);
  await page.getByRole('button', { name: 'Tutup' }).click();
  await expect(page.getByRole('dialog')).toHaveCount(0);

  // Several at once. What looks like markup is text.
  const codes = '1. canary-isi-91\n<img src=x onerror=alert(1)>\n';
  const scan = randomBytes(3_000_000);
  await choose(page, file('kode canary-berkas-92.txt', codes, 'text/plain'), file('Sertifikat.pdf', scan, 'application/pdf'));
  await expect(notice(page)).toContainText('2 file terlampir.');
  await expect(files(page)).toHaveCount(3);
  await page.getByRole('button', { name: 'Lihat kode canary-berkas-92.txt' }).click();
  expect(await page.getByRole('dialog').locator('pre').innerText()).toBe(codes);
  await page.getByRole('button', { name: 'Tutup' }).click();
  await expect(page.getByRole('button', { name: 'Lihat Sertifikat.pdf' })).toHaveCount(0);
  expect((await saved(page, 'Sertifikat.pdf')).equals(scan)).toBe(true);
  await expect(notice(page)).toContainText('tanpa enkripsi');

  // The command-line client has the same ones, and adds another.
  await server.cli('login', '--server', server.url, '--email', email);
  expect(await server.cli('files', 'Data diri')).toMatch(/1 +IMG_2027\.jpg .*\n2 +kode canary-berkas-92\.txt .*\n3 +Sertifikat\.pdf +2930 KB/);
  const out = join(server.home, 'keluar.pdf');
  await server.cli('files', 'Data diri', '--save', '3', '--out', out);
  expect(readFileSync(out).equals(scan)).toBe(true);
  writeFileSync(join(server.home, 'Sertifikat.pdf'), 'versi lain');
  await server.cli('files', 'Data diri', '--add', join(server.home, 'Sertifikat.pdf'));
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await unlock(page);
  await expect(files(page)).toHaveCount(4);
  expect((await saved(page, 'Sertifikat (2).pdf')).toString()).toBe('versi lain');

  const place = () => leaf(page).evaluate((el) => Math.round(el.scrollTop));
  await page.getByRole('button', { name: 'Hapus Sertifikat (2).pdf' }).scrollIntoViewIfNeeded(); // which is further down
  const before = await place();
  await page.getByRole('button', { name: 'Hapus Sertifikat.pdf' }).click();
  await question.getByRole('button', { name: 'Hapus file' }).click();
  await expect(notice(page)).toContainText('Sertifikat.pdf dihapus.');
  await expect(files(page)).toHaveCount(3);
  if (test.info().project.name.startsWith('phone')) { // the page stays where it is
    expect(before).toBeGreaterThan(50);
    expect(await place()).toBeGreaterThan(50);
  }
  expect(JSON.parse(await server.cli('files', 'Data diri', '--json')).map(({ name }) => name)).toEqual(['IMG_2027.jpg', 'kode canary-berkas-92.txt', 'Sertifikat (2).pdf']);

  // Changing the item leaves them alone, and the list finds it by them.
  await page.getByRole('link', { name: 'Ubah', exact: true }).click();
  await page.getByLabel('Catatan', { exact: true }).fill('Aslinya di lemari.');
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(files(page)).toHaveCount(3);
  await addLogin(page, { name: 'Tanpa berkas' });
  await toList(page);
  const list = page.getByRole('region', { name: 'Daftar item' });
  await list.getByRole('button', { name: 'Lampiran' }).click();
  await expect(list.getByRole('listitem')).toHaveCount(1);
  await expect(list.getByRole('listitem')).toContainText('3 file, ');
  await expect(list).toContainText(/juga yang di sampah: \d.* dari 50 MB/);

  await server.stop();
  for (const secret of ['canary-isi-91', 'canary-berkas-92', 'IMG_2027', 'versi lain']) expect(server.leftovers()).not.toContain(secret);
});

test('says which files cannot be attached, and why', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Berkas' });
  await choose(page, file('kosong.txt', ''), file('besar.zip', Buffer.alloc(10_000_001)), file('catatan.txt', 'muat'));
  await expect(notice(page)).toContainText('1 file terlampir. kosong.txt: File ini kosong. besar.zip: File ini lebih besar dari 10 MB.');
  await expect(files(page)).toHaveCount(1);

  // Without the server there are names, but no contents.
  await server.stop();
  await page.getByRole('button', { name: 'Lihat catatan.txt' }).click();
  await expect(notice(page)).toContainText('Isi lampiran hanya ada di server');
  await choose(page, file('lagi.txt', 'a'), file('nanti.txt', 'b'));
  await expect(notice(page)).toContainText('lagi.txt: Server tidak bisa dihubungi.');
  await expect(notice(page)).toContainText('1 file sesudahnya belum diunggah.');
  await expect(notice(page)).not.toContainText('nanti.txt'); // nobody waits for a second failure
  await expect(files(page)).toHaveCount(1);
  await server.start();
  await choose(page, file('lagi.txt', 'a'));
  await expect(notice(page)).toContainText('lagi.txt terlampir.');
  await expect(files(page)).toHaveCount(2);

  // Another device has deleted it in the meantime.
  await server.cli('login', '--server', server.url, '--email', email);
  await server.cli('files', 'Berkas', '--delete', 'catatan.txt');
  await page.getByRole('button', { name: 'Unduh catatan.txt' }).click();
  await expect(notice(page)).toContainText('Isi file ini tidak ada di server.');
  await expect(files(page)).toHaveCount(1);

  // Erasing an item erases its files. The trash comes first.
  await page.getByRole('button', { name: 'Buang ke sampah' }).click();
  await toList(page);
  await page.getByRole('region', { name: 'Daftar item' }).getByRole('button', { name: 'Sampah' }).click();
  await openItem(page, 'Berkas');
  await expect(page.getByRole('button', { name: 'Unduh lagi.txt' })).toBeVisible();
  await expect(page.getByRole('button', { name: 'Hapus lagi.txt' })).toHaveCount(0);
  await expect(page.getByRole('button', { name: 'Lampirkan file' })).toHaveCount(0);
  await page.getByRole('button', { name: 'Hapus permanen' }).click();
  await expect(page.getByRole('dialog')).toContainText('Item ini dan lampirannya tidak bisa dikembalikan lagi');
  await page.getByRole('dialog').getByRole('button', { name: 'Batal' }).click();

  // A device that was signed out hears about it, even if it has not finished sending.
  await page.getByRole('button', { name: 'Pulihkan' }).click();
  await expect(notice(page)).toContainText('Berkas dipulihkan.');
  await server.cli('sessions', '--revoke-all');
  await choose(page, file('besar.bin', randomBytes(9_500_000)));
  await expect(page.getByText('Sesi di perangkat ini sudah berakhir.')).toBeVisible();
});

test('backups and exports take the files along to another server', async ({ page, server, browser, contextOptions }) => {
  test.slow();
  await createAccount(page, server);
  await addLogin(page, { name: 'Berkas' });
  const large = randomBytes(9_500_000);
  await choose(page, file('besar.bin', large), file('kecil.txt', 'sedikit'));
  await expect(notice(page)).toContainText('2 file terlampir.');

  const download = async (button) => {
    const event = page.waitForEvent('download');
    await page.getByRole('button', { name: button }).click();
    return (await event).path();
  };
  await openAccount(page, 'Backup');
  await page.getByRole('button', { name: 'Backup sekarang' }).click();
  await expect(notice(page)).toContainText('Backup tersimpan di server.');
  const backup = await download('Unduh yang terakhir');
  const check = page.locator('form').filter({ hasText: 'Periksa' });
  await check.getByLabel('File').setInputFiles(backup);
  await check.getByLabel('Master password').fill(master);
  await check.getByRole('button', { name: 'Periksa' }).click();
  await expect(page.getByText(`Backup ${email}`)).toContainText('1 item, dan 0 di sampah, dengan 2 lampiran. Semuanya bisa dibuka.');
  const cut = join(server.home, 'terpotong.bitwizard');
  writeFileSync(cut, readFileSync(backup).subarray(0, 5_000_000));
  await check.getByLabel('File').setInputFiles(cut);
  await check.getByRole('button', { name: 'Periksa' }).click();
  await expect(page.getByText(`Backup ${email}`)).toContainText('dengan 2 lampiran. 2 lampiran rusak atau hilang. Sisanya bisa dibuka.');

  await openAccount(page, 'Ekspor');
  await page.getByRole('button', { name: 'Tanpa enkripsi', exact: true }).click();
  await page.getByLabel('Master password').fill(master);
  await download('Simpan tanpa enkripsi');
  await expect(notice(page)).toContainText('2 lampiran tidak ikut, karena format ini tidak punya tempat untuk itu.');
  await page.getByRole('button', { name: 'Terenkripsi', exact: true }).click();
  const filePassword = 'gunung biru menari pelan';
  await page.getByLabel('Password file').fill(filePassword);
  await page.getByLabel('Ulangi').fill(filePassword);
  await page.getByLabel('Master password').fill(master);
  const exported = await download('Simpan file');
  await expect(notice(page)).toContainText('1 item dan 2 lampiran disimpan ke file.');

  const elsewhere = async (arrive) => {
    const next = await Server.another();
    const context = await browser.newContext(contextOptions);
    const other = await context.newPage();
    const complaints = watch(other, next);
    await arrive(other, next);
    await openItem(other, 'Berkas');
    expect((await saved(other, 'besar.bin')).equals(large)).toBe(true);
    expect((await saved(other, 'kecil.txt')).toString()).toBe('sedikit');
    expect(complaints).toEqual([]);
    await context.close();
    await next.dispose();
  };
  await elsewhere(async (other, next) => {
    await visit(other, next);
    await other.getByRole('button', { name: 'Pulihkan dari backup' }).click();
    await other.getByLabel('Token setup').fill('salah');
    await other.getByLabel('File backup').setInputFiles(backup);
    await other.getByLabel('Master password').fill(master);
    await other.getByRole('button', { name: 'Pulihkan' }).click();
    await expect(other.getByRole('alert')).toContainText('Token setup salah.'); // although the server had to read all of it first
    await other.getByLabel('Token setup').fill(next.token);
    await other.getByRole('button', { name: 'Pulihkan' }).click();
    await expect(other.getByText('sudah dipulihkan: 1 item dan 2 lampiran.')).toBeVisible();
    await other.getByLabel('Master password').fill(master);
    await other.getByRole('button', { name: 'Masuk' }).click();
  });
  await elsewhere(async (other, next) => {
    await createAccount(other, next);
    await openAccount(other, 'Impor');
    const copy = join(next.home, 'ekspor.bitwizard');
    writeFileSync(copy, readFileSync(exported));
    await other.getByLabel('File', { exact: true }).setInputFiles(copy);
    await other.getByLabel('Password file').fill(filePassword);
    await other.getByRole('button', { name: 'Buka file' }).click();
    await expect(other.getByText('1 login akan ditambahkan, dengan 2 lampiran.')).toBeVisible();
    await other.getByRole('button', { name: 'Impor 1 item' }).click();
    await expect(other.getByText('1 item sudah masuk ke vault.')).toBeVisible();
    // The same file again brings nothing new.
    await other.reload();
    await unlock(other);
    await other.getByLabel('File', { exact: true }).setInputFiles(copy);
    await expect(other.getByLabel('Password file')).toBeVisible();
    rmSync(copy);
    await other.getByLabel('Password file').fill(filePassword);
    await other.getByRole('button', { name: 'Buka file' }).click();
    await expect(other.getByRole('alert').filter({ hasText: 'File ini tidak bisa dibaca.' })).toBeVisible();
    writeFileSync(copy, readFileSync(exported));
    await other.getByLabel('File', { exact: true }).setInputFiles([]);
    await other.getByLabel('File', { exact: true }).setInputFiles(copy);
    await other.getByLabel('Password file').fill(filePassword);
    await other.getByRole('button', { name: 'Buka file' }).click();
    await expect(other.getByRole('heading', { name: 'Tidak ada item baru' })).toBeVisible();
  });
});
