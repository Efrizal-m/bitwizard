import { cpSync, rmSync } from 'node:fs';
import { createServer as createWebServer, request } from 'node:http';
import { createServer } from 'node:net';
import { test, expect, Server, watch, createAccount, signIn, unlock, toList, openAccount, openItem, addLogin, revealed, email, master } from './helpers.js';

/** Everything that the vault's origin has stored in this browser. */
const stored = (page) => page.evaluate(async () => {
  const records = await new Promise((resolve, reject) => {
    const request = indexedDB.open('bitwizard');
    request.onupgradeneeded = () => request.transaction.abort();
    request.onerror = () => resolve(null);
    request.onsuccess = () => {
      const all = request.result.transaction('copy').objectStore('copy').getAll();
      all.onsuccess = () => { request.result.close(); resolve(all.result); };
      all.onerror = () => reject(all.error);
    };
  });
  return {
    records,
    caches: await caches.keys(),
    workers: (await navigator.serviceWorker.getRegistrations()).length,
    others: [localStorage.length, sessionStorage.length],
  };
});
const nothing = { records: null, caches: [], workers: 0, others: [0, 0] };

/** Turns offline access on, from wherever the page is. */
async function keepCopy(page) {
  await openAccount(page, 'Akses offline');
  await page.getByRole('button', { name: 'Simpan salinan' }).click();
  await expect(page.getByText('BitWizard sekarang bisa dibuka tanpa server.')).toBeVisible();
}

const strip = (page) => page.locator('.strip');
const lostRemark = 'Server tidak terjangkau. Yang akan terbuka salinan dari';

/** The browser says that it is online again. The page would look for the server anyway, but later. */
const tellOnline = (page) => page.evaluate(() => { dispatchEvent(new Event('online')); });

async function reconnect(page) {
  await tellOnline(page);
  await expect(strip(page)).toBeHidden();
}

/** Loads the page again while the server is gone, and opens the copy. */
async function openWithoutServer(page, password = master) {
  await page.reload();
  await expect(page.getByText(lostRemark)).toBeVisible({ timeout: 20_000 });
  await unlock(page, password);
  await expect(strip(page)).toContainText('Server tidak terjangkau. Ini salinan dari');
}

test('opens without the server, and follows it again when it is back', async ({ page, server, context, browserName }) => {
  if (browserName === 'chromium') await context.grantPermissions(['clipboard-read', 'clipboard-write'], { origin: server.url });
  await createAccount(page, server);
  await addLogin(page, { name: 'Bank BCA', username: 'budi1987', password: 'Il1O0-kq7#', site: 'ibank.klikbca.com', notes: 'PIN di dompet' });
  expect(await stored(page)).toEqual(nothing); // until the owner asks for it
  await keepCopy(page);
  await expect(page.locator('.leaf')).toContainText('1 item (');

  // What is kept is what the server has: nothing that can be read.
  const kept = await stored(page);
  expect(kept).toMatchObject({ records: { length: 2 }, caches: { length: 1 }, workers: 1, others: [0, 0] });
  const text = kept.records.join('\n');
  expect(text).toContain(email);
  for (const secret of ['Bank BCA', 'budi1987', 'Il1O0', 'klikbca', 'PIN di dompet', master]) expect(text).not.toContain(secret);

  await server.stop();
  await page.reload();
  await expect(page.getByText(lostRemark)).toBeVisible();
  await unlock(page, 'password yang salah');
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await unlock(page);
  await openItem(page, 'Bank BCA');
  await expect(page.locator('.leaf')).toContainText('PIN di dompet');
  expect(await revealed(page)).toBe('Il1O0-kq7#');
  await page.getByRole('button', { name: 'Salin password', exact: true }).click();
  await page.getByText('Password tersalin.').click(); // on a phone it covers the next button

  // Changes wait for the server. What has been typed stays.
  await page.getByRole('link', { name: 'Ubah' }).click();
  await page.getByLabel('Password', { exact: true }).fill('baru-1');
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(page.getByRole('alert')).toContainText('Server tidak bisa dihubungi');
  await expect(page.getByLabel('Password', { exact: true })).toHaveValue('baru-1');
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await unlock(page); // again, without loading the page
  await expect(strip(page)).toBeVisible();
  await openAccount(page, 'Perangkat');
  await expect(page.locator('.leaf')).toContainText('Server tidak bisa dihubungi');
  await strip(page).getByRole('button', { name: 'Sambungkan' }).click();
  await expect(page.locator('#notice')).toContainText('Server tidak bisa dihubungi');

  await server.start();
  await expect(strip(page)).toBeHidden({ timeout: 35_000 }); // the page finds out by itself
  await expect(page.locator('.leaf')).toContainText('perangkat ini'); // this one had failed
  await openItem(page, 'Bank BCA');
  await page.getByRole('link', { name: 'Ubah' }).click();
  await page.getByLabel('Password', { exact: true }).fill('baru-2');
  await page.getByRole('button', { name: 'Simpan perubahan' }).click();
  await expect(page.getByText('Perubahan tersimpan.')).toBeVisible();

  // The copy has the change at once.
  await server.stop();
  await openWithoutServer(page);
  await openItem(page, 'Bank BCA');
  expect(await revealed(page)).toBe('baru-2');
});

test('the copy learns what other devices did, before it is shown', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Wifi', username: 'lama' });
  await keepCopy(page);
  await server.cli('login', '--server', server.url, '--email', email);
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await expect(page.getByText('Vault terkunci.')).toBeVisible();
  await server.cli('edit', 'Wifi', '--username', 'baru');
  await server.cli('add', '--name', 'Kantor');
  await page.evaluate(() => {
    globalThis.firstList = new Promise((resolve) => {
      new MutationObserver((_, observer) => {
        const list = document.querySelector('.entries');
        if (!list?.children.length) return;
        observer.disconnect();
        resolve(list.innerText);
      }).observe(document.getElementById('app'), { childList: true, subtree: true });
    });
  });
  await unlock(page);
  expect(await page.evaluate(() => globalThis.firstList)).toContain('Kantor');
  await openItem(page, 'Kantor');
  await expect(strip(page)).toBeHidden();
  await openItem(page, 'Wifi');
  await expect(page.locator('.leaf')).toContainText('baru');
  await server.stop();
  await openWithoutServer(page);
  await openItem(page, 'Kantor');
});

test('does not wait for a server that never answers, nor believe a proxy without one', async ({ page, server }) => {
  test.slow();
  await createAccount(page, server);
  await addLogin(page, { name: 'Wifi', password: 'rumah-12345' });
  await keepCopy(page);
  await server.stop();

  // A machine that is off or behind a dead tunnel: connections open, and nothing comes.
  const open = new Set();
  const asked = [];
  const silent = createServer((socket) => {
    open.add(socket);
    socket.on('error', () => {});
    socket.on('data', (data) => asked.push(data.toString().split('\r\n')[0]));
  });
  await new Promise((resolve) => { silent.listen(server.port, '127.0.0.1', resolve); });
  const before = Date.now();
  const elapsed = () => Date.now() - before;
  await page.reload();
  await unlock(page);
  await expect(strip(page)).toContainText('Menghubungi server. Ini salinan dari');
  expect(elapsed()).toBeLessThan(10_000);
  await openItem(page, 'Wifi'); // while the page is still waiting for an answer
  expect(await revealed(page)).toBe('rumah-12345');
  await expect(strip(page)).toContainText('Server tidak terjangkau', { timeout: 30_000 });
  expect(elapsed()).toBeLessThan(20_000);
  // Anything else would keep a browser waiting that has it already.
  expect(asked.filter((line) => !/^GET \/(sw\.js|api\/v1\/session)? /.test(line))).toEqual([]);
  for (const socket of open) socket.destroy();
  await new Promise((resolve) => { silent.close(resolve); });

  const proxy = createWebServer((req, res) => res.writeHead(502, { 'content-type': 'text/html' }).end('<h1>Bad Gateway</h1>'));
  await new Promise((resolve) => { proxy.listen(server.port, '127.0.0.1', resolve); });
  await openWithoutServer(page);
  await openItem(page, 'Wifi');
  proxy.closeAllConnections();
  await new Promise((resolve) => { proxy.close(resolve); });
  await server.start();
  await reconnect(page);
});

test('nothing stays behind after signing out or switching it off', async ({ page, server, context }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Wifi', password: 'rumah-12345' });
  await keepCopy(page);
  await page.getByRole('button', { name: 'Hapus salinan' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Batal' }).click();
  await expect(page.getByRole('button', { name: 'Hapus salinan' })).toBeVisible();
  await page.getByRole('button', { name: 'Hapus salinan' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Hapus salinan' }).click();
  await expect(page.getByRole('button', { name: 'Simpan salinan' })).toBeVisible();
  expect(await stored(page)).toEqual(nothing);

  // Right away again, with the same page.
  await page.getByRole('button', { name: 'Simpan salinan' }).click();
  await expect(page.getByRole('button', { name: 'Hapus salinan' })).toBeVisible();
  await server.stop();
  await openWithoutServer(page);
  await openItem(page, 'Wifi');
  await server.start();

  // Another tab must not bring the copy back after this one has signed out.
  const other = await context.newPage();
  await other.goto(server.url);
  await unlock(other);
  await toList(other);
  await page.getByRole('link', { name: 'Akun' }).click();
  await page.getByRole('button', { name: 'Keluar dari perangkat ini' }).click();
  await expect(page.getByText('Kamu sudah keluar dari perangkat ini.')).toBeVisible();
  await toList(other);
  await other.getByRole('button', { name: 'Sinkronkan' }).click();
  await expect(other.getByText('Sesi di perangkat ini sudah berakhir.')).toBeVisible();
  await expect.poll(() => stored(page)).toEqual(nothing);
  await server.stop();
  await expect(page.reload()).rejects.toThrow(); // the browser itself says that there is no server
});

test('a device that was signed out from elsewhere loses its copy when it is back', async ({ page, server }) => {
  await createAccount(page, server);
  await addLogin(page, { name: 'Wifi', password: 'rumah-12345' });
  await keepCopy(page);
  await server.cli('login', '--server', server.url, '--email', email);
  await server.cli('sessions', '--revoke-all');
  await server.stop();
  await openWithoutServer(page); // it cannot know yet
  await server.start();
  await tellOnline(page);
  await expect(page.getByText('Sesi di perangkat ini sudah berakhir.')).toBeVisible();
  await expect(page.getByText('salinan')).toHaveCount(0);
  expect((await stored(page)).records).toEqual([]);

  // Signing in is enough to have one again.
  await signIn(page, server);
  await expect.poll(async () => (await stored(page)).records.length).toBe(2);
  await server.stop();
  await openWithoutServer(page);
  await openItem(page, 'Wifi');
});

test('the copy opens with the present master password only', async ({ page, server }) => {
  const next = 'sepeda ungu melompat pagar';
  await createAccount(page, server);
  await addLogin(page, { name: 'Wifi', password: 'rumah-12345' });
  await keepCopy(page);
  await openAccount(page, 'Master password');
  await page.getByLabel('Sekarang').fill(master);
  await page.getByLabel('Yang baru').fill(next);
  await page.getByLabel('Ulangi').fill(next);
  await page.getByRole('button', { name: 'Ganti master password' }).click();
  await expect(page.getByText('Master password sudah diganti.')).toBeVisible();
  await server.stop();
  await page.reload();
  await unlock(page);
  await expect(page.getByRole('alert')).toContainText('Master password salah');
  await unlock(page, next);
  await openItem(page, 'Wifi');
});

/** Opens the copy that the screen in front offers, exports it and returns the file's path. */
async function rescue(page) {
  await page.getByRole('button', { name: 'Buka salinan' }).click();
  await expect(page.getByText('Salinan vault di perangkat ini, dari')).toBeVisible();
  await unlock(page);
  await expect(strip(page)).toContainText('bukan isi server');
  await openAccount(page, 'Ekspor');
  await page.getByLabel('Password file').fill('jendela biru kopi tubruk');
  await page.getByLabel('Ulangi').fill('jendela biru kopi tubruk');
  await page.getByLabel('Master password').fill(master);
  const [download] = await Promise.all([page.waitForEvent('download'), page.getByRole('button', { name: 'Simpan file' }).click()]);
  return download.path();
}

async function importFile(page, path) {
  await openAccount(page, 'Impor');
  await page.getByLabel('File', { exact: true }).setInputFiles(path);
  await page.getByLabel('Password file').fill('jendela biru kopi tubruk');
  await page.getByRole('button', { name: 'Buka file' }).click();
  await page.getByRole('button', { name: /^Impor \d+ item$/ }).click();
  await expect(page.getByText('sudah masuk ke vault.')).toBeVisible();
}

test('the copy survives the loss of the server, and fills a new one', async ({ page, server }) => {
  test.slow();
  await createAccount(page, server);
  await addLogin(page, { name: 'Wifi', password: 'rumah-12345' });
  await addLogin(page, { name: 'Bank', password: 'pin-1234' });
  await page.getByRole('region', { name: 'Isi' }).locator('input[type=file]')
    .setInputFiles({ name: 'surat.txt', mimeType: 'text/plain', buffer: Buffer.from('Dengan hormat') });
  await expect(page.locator('#notice')).toContainText('surat.txt terlampir.');
  await keepCopy(page);

  // The server and its database are gone, and there was no backup.
  await server.stop();
  rmSync(server.data, { recursive: true });
  await server.start();
  await page.reload();
  await expect(page.getByText('Server ini belum punya akun.')).toBeVisible();
  const file = await rescue(page);
  await expect(page.locator('#notice')).toContainText('1 lampiran tidak ikut, karena server tidak terjangkau');
  await openItem(page, 'Bank');
  await page.getByRole('button', { name: 'Unduh surat.txt' }).click();
  await expect(page.locator('#notice')).toContainText('Isi lampiran hanya ada di server, bukan di salinan ini.');
  await openItem(page, 'Wifi');
  await page.getByRole('button', { name: 'Buang ke sampah' }).click();
  await expect(page.locator('#notice')).toContainText('hanya bisa dibaca dan diekspor');
  await strip(page).getByRole('button', { name: 'Tutup' }).click();

  await page.getByLabel('Token setup').fill(server.token);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Ulangi').fill(master);
  await page.getByRole('button', { name: 'Buat akun' }).click();
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();
  // The new account has the same name, but its vault does not replace the old copy.
  await expect(page.getByText('2 item di perangkat ini tidak ada di server.')).toBeVisible();
  await importFile(page, file);
  await openItem(page, 'Bank');
  expect(await revealed(page)).toBe('pin-1234');
  await page.reload();
  await unlock(page); // this is the server's vault
  await openAccount(page, 'Akses offline');
  await expect(page.locator('.leaf')).toContainText('2 item di salinan ini tidak ada di server');

  // Signing out would delete it, so that is a question first.
  await page.getByRole('link', { name: 'Kembali ke akun' }).click();
  await page.getByRole('button', { name: 'Keluar dari perangkat ini' }).click();
  await expect(page.getByRole('dialog')).toContainText('2 item yang tidak ada di server');
  await page.getByRole('dialog').getByRole('button', { name: 'Batal' }).click();
  await page.getByRole('link', { name: 'Akses offline' }).click();
  await page.getByRole('button', { name: 'Hapus salinan' }).click();
  await page.getByRole('dialog').getByRole('button', { name: 'Hapus salinan' }).click();
  await page.getByRole('button', { name: 'Simpan salinan' }).click();
  await expect(page.locator('.leaf')).toContainText('2 item (');
  await server.stop();
  await openWithoutServer(page);
  await openItem(page, 'Wifi');
});

test('says so when the server has gone back in time', async ({ page, server }) => {
  test.slow();
  await createAccount(page, server);
  await addLogin(page, { name: 'Kemarin', password: 'k-1' });
  await keepCopy(page);
  await server.stop();
  cpSync(server.data, `${server.home}/kemarin`, { recursive: true });
  await server.start();
  await addLogin(page, { name: 'Hari ini', password: 'h-1' });

  // The database of yesterday is put back.
  await server.stop();
  rmSync(server.data, { recursive: true });
  cpSync(`${server.home}/kemarin`, server.data, { recursive: true });
  await server.start();
  await page.reload();
  await unlock(page);
  await toList(page);
  await expect(page.getByText('1 item di perangkat ini tidak ada di server.')).toBeVisible();
  await expect(page.locator('.entries')).toContainText('Kemarin');
  await expect(page.locator('.entries')).not.toContainText('Hari ini');
  await page.getByRole('link', { name: 'Periksa' }).click();
  await page.getByRole('button', { name: 'Buka salinan' }).click();
  await unlock(page);
  await openItem(page, 'Hari ini');
  expect(await revealed(page)).toBe('h-1');
  await strip(page).getByRole('button', { name: 'Tutup' }).click();
  await unlock(page);
  await toList(page);
  await expect(page.locator('.entries')).not.toContainText('Hari ini');
});

/**
 * A server whose page can become another version: the same files, in a directory with
 * another name. That is all a browser gets to see of an upgrade.
 */
class Upgradable {
  version = '0';
  missing = null; // a path that is not found

  constructor(server) { this.server = server; }

  static async before(server) {
    const front = new Upgradable(server);
    const page = await (await fetch(server.url)).text();
    front.real = page.match(/assets\/([0-9a-f]{16})/)[1];
    front.web = createWebServer((req, res) => front.answer(req, res));
    await new Promise((resolve) => { front.web.listen(0, '127.0.0.1', resolve); });
    front.port = front.web.address().port;
    front.url = `http://127.0.0.1:${front.port}`;
    return front;
  }

  get token() { return this.server.token; }
  get name() { return this.version.repeat(16); }

  answer(req, res) {
    const path = req.url.replace(this.name, this.real);
    if (req.url === this.missing || (path === req.url && path.startsWith('/assets/'))) {
      res.writeHead(404).end();
      return;
    }
    const headers = { ...req.headers, 'accept-encoding': 'identity' };
    const onward = request({ port: this.server.port, host: '127.0.0.1', method: req.method, path, headers }, async (answer) => {
      res.writeHead(answer.statusCode, answer.headers);
      if (!['/', '/sw.js'].includes(req.url) && !req.url.endsWith('.html')) {
        answer.pipe(res);
        return;
      }
      const parts = await answer.toArray();
      res.end(Buffer.concat(parts).toString().replaceAll(this.real, this.name));
    });
    onward.on('error', () => res.destroy());
    res.on('close', () => onward.destroy());
    req.pipe(onward);
  }

  stop() {
    this.web.closeAllConnections();
    return new Promise((resolve) => { this.web.close(resolve); });
  }
}

test('keeps the newest version of the page that it has seen', async ({ server, browser, contextOptions }) => {
  const front = await Upgradable.before(server);
  const context = await browser.newContext(contextOptions);
  const page = await context.newPage();
  const complaints = watch(page, front);
  const version = () => page.evaluate(() => document.querySelector('script').src.match(/assets\/(.)/)[1]);
  await createAccount(page, front);
  await addLogin(page, { name: 'Wifi', password: 'rumah-12345' });

  // If something is missing, offline access does not come on by halves.
  front.missing = `/assets/${front.name}/index.html`;
  await openAccount(page, 'Akses offline');
  await page.getByRole('button', { name: 'Simpan salinan' }).click();
  await expect(page.getByRole('alert')).toContainText('Halaman ini tidak bisa disimpan di browser.');
  expect(await stored(page)).toEqual(nothing);
  front.missing = null;
  await page.getByRole('button', { name: 'Simpan salinan' }).click();
  await expect(page.getByRole('button', { name: 'Hapus salinan' })).toBeVisible();

  front.version = '1';
  await page.reload();
  expect(await version()).toBe('1'); // at once, not only the next time
  await unlock(page);
  const newest = () => expect.poll(async () => (await stored(page)).caches).toEqual([`bitwizard /assets/${front.name}`]);
  await newest();

  // A window that stays open changes over when it gets locked.
  front.version = '2';
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await unlock(page);
  await openItem(page, 'Wifi');
  await newest();
  await page.getByRole('button', { name: 'Kunci', exact: true }).click();
  await expect(page.getByText('Vault terkunci.')).toBeVisible();
  await expect.poll(version).toBe('2');
  await unlock(page);
  await openItem(page, 'Wifi');

  await front.stop();
  await page.reload();
  expect(await version()).toBe('2');
  await unlock(page);
  await openItem(page, 'Wifi');
  expect(complaints).toEqual([]);
  await context.close();
});

test('opens in a browser that stores nothing, or gives no answer', async ({ page, server }) => {
  let storage = "() => { throw new DOMException('refused', 'SecurityError'); }";
  await page.route('**/offline-copy.js', async (route) => {
    const answer = await route.fetch();
    await route.fulfill({ response: answer, body: `Object.defineProperty(globalThis, 'indexedDB', { value: { open: ${storage}, deleteDatabase: ${storage} } });\n${await answer.text()}` });
  });
  await createAccount(page, server);
  await addLogin(page, { name: 'Wifi', password: 'rumah-12345' });
  await openAccount(page, 'Akses offline');
  await expect(page.locator('.leaf')).toContainText('Browser ini tidak mengizinkan penyimpanan.');
  await openAccount(page, 'Master password');
  await page.getByLabel('Sekarang').fill(master);
  await page.getByLabel('Yang baru').fill('sepeda ungu melompat pagar');
  await page.getByLabel('Ulangi').fill('sepeda ungu melompat pagar');
  await page.getByRole('button', { name: 'Ganti master password' }).click();
  await expect(page.getByText('Master password sudah diganti.')).toBeVisible();
  await page.getByRole('link', { name: 'Kembali ke akun' }).click();
  await page.getByRole('button', { name: 'Keluar dari perangkat ini' }).click();
  await expect(page.getByText('Kamu sudah keluar dari perangkat ini.')).toBeVisible();

  storage = '() => ({})';
  await signIn(page, server, 'sepeda ungu melompat pagar');
  const before = Date.now();
  await addLogin(page, { name: 'Kantor' });
  await openItem(page, 'Wifi');
  expect(Date.now() - before).toBeLessThan(5000); // it is not asked again for every change
});

test('can be put on the home screen', async ({ page, server }) => {
  await createAccount(page, server);
  const { href, manifest, icons } = await page.evaluate(async () => {
    const link = document.querySelector('link[rel="manifest"]');
    const content = await (await fetch(link.href)).json();
    const pictures = await Promise.all([...content.icons, { src: document.querySelector('link[rel="apple-touch-icon"]').href, sizes: '192x192' }].map(async ({ src, sizes }) => {
      const picture = new Image();
      picture.src = new URL(src, link.href).href;
      await picture.decode();
      return { path: new URL(picture.src).pathname, right: `${picture.naturalWidth}x${picture.naturalHeight}` === sizes };
    }));
    return { href: link.getAttribute('href'), manifest: content, icons: pictures };
  });
  // These addresses must not change from one version to the next.
  expect(href).toBe('/app/manifest.webmanifest');
  expect(icons.map(({ path }) => path)).toEqual(['/app/icon-192.png', '/app/icon-512.png', '/app/icon-maskable-512.png', '/app/icon-192.png']);
  expect(icons.every(({ right }) => right)).toBe(true);
  expect(manifest).toMatchObject({ id: '/', start_url: '/', display: 'standalone', name: 'BitWizard' });
});
