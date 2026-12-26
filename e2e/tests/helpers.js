import { spawn, execFile, execFileSync } from 'node:child_process';
import { createHash, createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, existsSync, rmSync, statSync } from 'node:fs';
import { request } from 'node:http';
import { createServer as createSecureServer } from 'node:https';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { test as base, expect } from '@playwright/test';

const bin = join(import.meta.dirname, '..', '..', 'bin');
export const email = 'budi@example.com';
export const master = 'kuda benar baterai staples';

export const freePort = () => new Promise((resolve) => {
  const probe = createServer().listen(0, '127.0.0.1', () => {
    const { port } = probe.address();
    probe.close(() => resolve(port));
  });
});

/** A real server on an empty data directory. */
export class Server {
  env = {};
  password = master; // what the command-line client types

  constructor(port) {
    this.port = port;
    this.url = `http://127.0.0.1:${port}`;
    this.home = mkdtempSync(join(tmpdir(), 'bitwizard-e2e-'));
    this.log = '';
  }

  /** Another server next to the one that every test gets. Call dispose at the end. */
  static async another(env = {}) {
    const server = Object.assign(new Server(await freePort()), { env });
    await server.start();
    return server;
  }

  async dispose() {
    await this.stop();
    rmSync(this.home, { recursive: true, force: true });
  }

  get data() { return join(this.home, 'data'); }
  get token() { return readFileSync(join(this.data, 'setup-token'), 'utf8').trim(); }

  async start(env = this.env) {
    this.env = env;
    this.process = spawn(join(bin, 'bitwizardd'), ['--listen', `127.0.0.1:${this.port}`, '--data-dir', this.data],
      { stdio: ['ignore', 'ignore', 'pipe'], env: { PATH: process.env.PATH, ...env } });
    this.process.stderr.on('data', (chunk) => { this.log += chunk; });
    for (let i = 0; i < 200; i++) {
      if (await fetch(`${this.url}/healthz`).then((r) => r.ok, () => false)) return;
      await new Promise((r) => setTimeout(r, 50));
    }
    throw new Error(`server did not start:\n${this.log}`);
  }

  async stop() {
    if (!this.process) return;
    const gone = new Promise((r) => this.process.once('exit', r));
    this.process.kill();
    await gone;
    this.process = null;
  }

  /** Runs the command-line client against this server. */
  async cli(...args) {
    const { stdout } = await promisify(execFile)(join(bin, 'bwz'), args, {
      env: { PATH: process.env.PATH, BWZ_HOME: join(this.home, 'cli'), BWZ_PASSWORD: this.password },
    });
    return stdout.trim();
  }

  /** Runs a command of the server program next to the server. */
  async admin(...args) {
    const { stdout } = await promisify(execFile)(join(bin, 'bitwizardd'), [...args, '--data-dir', this.data], { env: { PATH: process.env.PATH } });
    return stdout.trim();
  }

  /** Starts the server again with other settings. */
  async restart(env) {
    await this.stop();
    await this.start(env);
  }

  /** Everything the server has on disk, plus its log. */
  leftovers() {
    const files = existsSync(this.data) ? readdirSync(this.data, { recursive: true }).map((f) => join(this.data, f)) : [];
    return files.filter((f) => statSync(f).isFile()).map((f) => readFileSync(f, 'latin1')).join('\n') + this.log;
  }
}

/** A key and a certificate for localhost that nobody has signed. */
export function selfSigned() {
  const dir = mkdtempSync(join(tmpdir(), 'bitwizard-tls-'));
  const [key, cert] = ['key.pem', 'cert.pem'].map((name) => join(dir, name));
  execFileSync('openssl', ['req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:P-256', '-nodes', '-days', '1', '-subj', '/CN=localhost',
    '-addext', 'subjectAltName=DNS:localhost,DNS:*.example', '-keyout', key, '-out', cert], { stdio: 'ignore' });
  const pair = { key: readFileSync(key), cert: readFileSync(cert) };
  rmSync(dir, { recursive: true });
  return pair;
}

/** A web server with HTTPS, under a certificate that nobody has signed. */
export async function secureServer(answer) {
  const server = createSecureServer(selfSigned(), answer);
  await new Promise((resolve) => { server.listen(0, '127.0.0.1', resolve); });
  return {
    port: server.address().port,
    close() {
      server.closeAllConnections();
      server.close();
    },
  };
}

/** What Tailscale Serve does in front of a server: it ends HTTPS and passes these headers on. */
export const passOn = (server) => (req, res) => {
  const headers = { ...req.headers, 'x-forwarded-host': req.headers.host, 'x-forwarded-proto': 'https', 'x-forwarded-for': '100.101.102.103' };
  const onward = request({ port: server.port, host: '127.0.0.1', method: req.method, path: req.url, headers }, (answer) => {
    res.writeHead(answer.statusCode, answer.headers);
    answer.pipe(res);
  });
  onward.on('error', () => res.destroy()); // the server is down
  req.pipe(onward);
};

/** What an authenticator app shows for a key. ahead asks for a later code; none works twice. */
export function totp(key, ahead = 0) {
  const bits = [...key.replace(/\s/g, '')].map((c) => 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'.indexOf(c).toString(2).padStart(5, '0')).join('');
  const secret = Buffer.from(bits.match(/.{8}/g).map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + ahead));
  const mac = createHmac('sha1', secret).update(counter).digest();
  return String((mac.readUInt32BE(mac[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0');
}

/**
 * Tests get a server and a page that is being watched: any console error, script error,
 * blocked resource or request to another origin fails the test.
 */
export const test = base.extend({
  server: async ({}, use) => {
    const server = await Server.another();
    await use(server);
    await server.dispose();
  },

  page: async ({ page, server }, use) => {
    const complaints = watch(page, server);
    await use(page);
    expect(complaints).toEqual([]);
  },
});

export function watch(page, server) {
  const complaints = [];
  // This is how WebKit reports that the vault's core was cut off while it was still loading,
  // because the test went on to load the page again. A core that really cannot be loaded
  // leaves the page without any function.
  const cutOff = (text) => text === 'Importing a module script failed.'
    || (/^(Fetch API cannot|Cannot) load /.test(text) && text.includes(` ${server.url}/assets/`) && text.endsWith(' due to access control checks.'));
  page.on('pageerror', ({ message }) => { if (!cutOff(message)) complaints.push(`script error: ${message}`); });
  page.on('console', (message) => {
    const text = message.text();
    // The browser itself logs refused API calls (401, 409, 429). Tests provoke those.
    if (message.type() !== 'error' || /Failed to load resource|\b(401|409|429)\b/.test(text) || cutOff(text)) return;
    complaints.push(`console: ${text}`);
  });
  page.on('request', (request) => {
    // Saving a file goes through an address inside the browser. Asking about leaked
    // passwords is the only thing that goes elsewhere, and the user starts it.
    const allowed = [`${server.url}/`, `blob:${server.url}/`, page.leaksAllowed && 'https://api.pwnedpasswords.com/range/'];
    if (!allowed.some((start) => start && request.url().startsWith(start))) complaints.push(`request to ${request.url()}`);
  });
  return complaints;
}

export { expect };

/**
 * Opens the vault in a new page. Its Cross-Origin-Opener-Policy moves it to a process of
 * its own, and every now and then that gets stuck in the browsers of Playwright. Its
 * Firefox has the vault on the screen, but Playwright still sees the empty page from
 * before. (A bare page with only that header does the same.) Its WebKit receives the whole
 * page and then does nothing with it, about once in 5000 visits. A second try works.
 */
export async function visit(page, { url }) {
  if (test.info().project.use.defaultBrowserType === 'chromium') await page.goto(url);
  else await page.goto(url, { timeout: 5000 }).catch(() => page.goto(url));
}

export async function createAccount(page, server) {
  await visit(page, server);
  await page.getByLabel('Token setup').fill(server.token);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Ulangi').fill(master);
  await page.getByRole('button', { name: 'Buat akun' }).click();
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();
}

export async function signIn(page, server, password = master) {
  await visit(page, server);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(password);
  await page.getByRole('button', { name: 'Masuk' }).click();
  await expect(page.getByRole('button', { name: 'Kunci', exact: true })).toBeVisible();
}

export async function unlock(page, password = master) {
  await page.getByLabel('Master password').fill(password);
  await page.getByRole('button', { name: 'Buka kunci' }).click();
}

/** Goes back to the list. On a phone it is a screen of its own; on a laptop it is always there. */
export async function toList(page) {
  await expect(page.getByRole('button', { name: 'Kunci', exact: true })).toBeVisible();
  const link = page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Daftar' });
  if (await link.isVisible()) await link.click();
  await expect(page.getByRole('region', { name: 'Daftar item' })).toBeVisible();
}

export async function openItem(page, name) {
  await toList(page);
  await page.getByRole('region', { name: 'Daftar item' }).getByRole('link', { name }).click();
  await expect(page.getByRole('heading', { name })).toBeVisible();
}

export async function addLogin(page, { name, username = '', password = '', site = '', tags = '', notes = '' }) {
  await page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Tambah' }).click();
  await page.getByLabel('Nama', { exact: true }).fill(name);
  await page.getByLabel('Username').fill(username);
  await page.getByLabel('Password', { exact: true }).fill(password);
  await page.getByLabel('Situs').fill(site);
  await page.getByLabel('Tag').fill(tags);
  await page.getByLabel('Catatan', { exact: true }).fill(notes);
  await page.getByRole('button', { name: 'Simpan item' }).click();
  await expect(page.getByRole('heading', { name })).toBeVisible();
}

/** Opens one of the pages behind Akun, for example 'Backup'. */
export async function openAccount(page, part) {
  await page.getByRole('navigation', { name: 'Menu' }).getByRole('link', { name: 'Akun' }).click();
  await expect(page.getByRole('heading', { name: 'Akun' })).toBeVisible();
  await page.getByRole('region', { name: 'Isi' }).getByRole('link', { name: part }).click();
  await expect(page.getByRole('link', { name: 'Kembali ke akun' })).toBeVisible();
}

/**
 * Gives the browser a device that keeps passkeys. Chromium has one for tests, with all of its
 * own rules around it. In the others, which have none, Playwright answers in their place.
 * user('refuses') makes the user say no from now on, and user('waits') leaves the browser's
 * questions open, until user('agrees') or until the page is loaded again. open says how many
 * questions there are that the page has not taken back.
 */
export async function passkeyDevice(page, options) {
  const context = page.context();
  const device = {
    user: (does) => page.evaluate((now) => {
      const { credentials } = navigator;
      globalThis.answers ??= { create: credentials.create, get: credentials.get };
      globalThis.questions ??= new Set();
      const instead = {
        refuses: () => Promise.reject(new DOMException('The user said no.', 'NotAllowedError')),
        waits: ({ signal }) => new Promise((_, reject) => {
          globalThis.questions.add(signal);
          signal.addEventListener('abort', () => {
            globalThis.questions.delete(signal);
            reject(signal.reason);
          });
        }),
      }[now];
      for (const [method, answer] of Object.entries(globalThis.answers)) credentials[method] = instead ?? answer;
    }, does),
    open: () => page.evaluate(() => globalThis.questions.size),
  };
  if (test.info().project.use.defaultBrowserType !== 'chromium' && !test.info().project.name.startsWith('extension')) {
    await context.addInitScript(() => { globalThis.PublicKeyCredential ??= class {}; }); // WebKit has no passkeys at all on Linux
    await context.credentials.install();
    return { ...device, count: async () => (await context.credentials.get()).length };
  }
  const cdp = await context.newCDPSession(page);
  await cdp.send('WebAuthn.enable');
  const { authenticatorId } = await cdp.send('WebAuthn.addVirtualAuthenticator', {
    options: { protocol: 'ctap2', transport: 'internal', hasResidentKey: true, hasUserVerification: true, isUserVerified: true, ...options },
  });
  return { ...device, count: async () => (await cdp.send('WebAuthn.getCredentials', { authenticatorId })).credentials.length };
}

const unsquared = (squares) => squares.innerText().then((text) => text.replace(/\s/g, ''));

/**
 * Stands in for Have I Been Pwned, which knows these passwords. Returns what it was asked,
 * and two ways to disturb it: down, or a promise to wait for before it answers.
 */
export async function leakService(page, leaked) {
  const service = { asked: [], down: false, wait: null };
  page.leaksAllowed = true; // see watch
  await page.route('https://api.pwnedpasswords.com/**', async (route) => {
    const request = route.request();
    if (request.method() === 'OPTIONS') { // the browser asks whether it may send the header
      await route.fulfill({ status: 200, headers: { 'access-control-allow-origin': '*', 'access-control-allow-headers': 'Add-Padding' } });
      return;
    }
    const prefix = new URL(request.url()).pathname.replace('/range/', '');
    service.asked.push({ url: request.url(), headers: await request.allHeaders() });
    await service.wait;
    if (service.down) {
      await route.abort();
      return;
    }
    const lines = Object.entries(leaked).map(([password, count]) => [createHash('sha1').update(password).digest('hex').toUpperCase(), count])
      .filter(([hash]) => hash.startsWith(prefix)).map(([hash, count]) => `${hash.slice(5)}:${count}`);
    await route.fulfill({ status: 200, contentType: 'text/plain', headers: { 'access-control-allow-origin': '*' }, body: [`${'0'.repeat(35)}:0`, ...lines].join('\r\n') });
  });
  return service;
}

/** The revealed password as plain text. */
export async function revealed(page) {
  await page.getByRole('button', { name: 'Lihat password', exact: true }).click();
  return unsquared(page.locator('.squares'));
}

/** The former passwords of the open item as plain text, the latest first. */
export async function formerPasswords(page) {
  const past = page.locator('.past');
  if (!await past.evaluate((el) => el.open)) await past.locator('summary').click();
  for (const row of await past.locator('li').all()) await row.getByRole('button', { name: 'Lihat' }).click();
  return Promise.all((await past.locator('.squares').all()).map(unsquared));
}

/** Turns two-factor sign-in on with an app, and returns the key and the recovery codes. */
export async function enableTwoFactor(page) {
  await openAccount(page, 'Verifikasi dua langkah');
  await page.getByRole('button', { name: 'Pasang aplikasi autentikator' }).click();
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
