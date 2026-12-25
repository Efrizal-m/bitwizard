import { spawn, execFile, execFileSync } from 'node:child_process';
import { createHmac } from 'node:crypto';
import { mkdtempSync, readFileSync, readdirSync, existsSync, rmSync, statSync } from 'node:fs';
import { createServer } from 'node:net';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { test as base, expect } from '@playwright/test';

const bin = join(import.meta.dirname, '..', '..', 'bin');
export const email = 'budi@example.com';
export const master = 'kuda benar baterai staples';

const freePort = () => new Promise((resolve) => {
  const probe = createServer().listen(0, '127.0.0.1', () => {
    const { port } = probe.address();
    probe.close(() => resolve(port));
  });
});

/** A real server on an empty data directory. */
export class Server {
  env = {};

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
      env: { PATH: process.env.PATH, BWZ_HOME: join(this.home, 'cli'), BWZ_PASSWORD: master },
    });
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
  page.on('pageerror', (err) => complaints.push(`script error: ${err.message}`));
  page.on('console', (message) => {
    // The browser itself logs refused API calls (401, 409, 429). Tests provoke those.
    if (message.type() === 'error' && !/Failed to load resource|\b(401|409|429)\b/.test(message.text())) {
      complaints.push(`console: ${message.text()}`);
    }
  });
  page.on('request', (request) => {
    // Saving a file goes through an address inside the browser.
    if (!request.url().startsWith(`${server.url}/`) && !request.url().startsWith(`blob:${server.url}/`)) complaints.push(`request to ${request.url()}`);
  });
  return complaints;
}

export { expect };

async function open(page, server) {
  const t0 = Date.now(); const at = () => ((Date.now() - t0) / 1000).toFixed(2); const running = new Map(); const log = [];
  page.on('request', (r) => { running.set(r, at()); log.push(`${at()} > ${r.url().replace(server.url, '')}`); });
  page.on('requestfinished', (r) => { running.delete(r); log.push(`${at()} < ${r.url().replace(server.url, '')}`); });
  page.on('requestfailed', (r) => { running.delete(r); log.push(`${at()} X ${r.url().replace(server.url, '')} ${r.failure()?.errorText}`); });
  page.on('domcontentloaded', () => log.push(`${at()} DOMContentLoaded`)); page.on('load', () => log.push(`${at()} load`));
  try { await page.goto(server.url, { timeout: 12_000 }); } catch (err) {
    console.log('HANG', err.message.split('\n')[0]); console.log(log.join('\n')); console.log('unfinished:', [...running.keys()].map((r) => r.url()));
    const state = await Promise.race([page.evaluate(() => ({ url: location.href, ready: document.readyState, body: document.body?.innerText.slice(0, 80), res: performance.getEntriesByType('resource').map((e) => `${e.name.split('/').pop()} ${e.startTime | 0}-${e.responseEnd | 0}`) })).catch((e) => e.message), new Promise((r) => setTimeout(() => r('evaluate hangs too'), 5000))]);
    console.log('page:', JSON.stringify(state)); console.log(execFileSync('sh', ['-c', `ss -tnp | grep ':${server.port} ' | head -30`]).toString()); console.log('server log:', server.log.slice(-600));
    console.log('fetch from node:', await fetch(server.url, { signal: AbortSignal.timeout(3000) }).then((r) => r.status, (e) => e.message));
    throw err;
  }
}

export async function createAccount(page, server) {
  await open(page, server);
  await page.getByLabel('Token setup').fill(server.token);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Ulangi').fill(master);
  await page.getByRole('button', { name: 'Buat akun' }).click();
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();
}

export async function signIn(page, server, password = master) {
  await open(page, server);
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

/** The revealed password as plain text. */
export async function revealed(page) {
  await page.getByRole('button', { name: 'Lihat password' }).click();
  return page.locator('.squares').innerText().then((text) => text.replace(/\s/g, ''));
}
