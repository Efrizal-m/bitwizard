import { spawn, execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, existsSync, rmSync } from 'node:fs';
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
class Server {
  constructor(port) {
    this.port = port;
    this.url = `http://127.0.0.1:${port}`;
    this.home = mkdtempSync(join(tmpdir(), 'bitwizard-e2e-'));
    this.log = '';
  }

  get data() { return join(this.home, 'data'); }
  get token() { return readFileSync(join(this.data, 'setup-token'), 'utf8').trim(); }

  async start() {
    this.process = spawn(join(bin, 'bitwizardd'), ['--listen', `127.0.0.1:${this.port}`, '--data-dir', this.data], { stdio: ['ignore', 'ignore', 'pipe'] });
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

  /** Everything the server has on disk, plus its log. */
  leftovers() {
    const files = existsSync(this.data) ? readdirSync(this.data).map((f) => readFileSync(join(this.data, f), 'latin1')) : [];
    return files.join('\n') + this.log;
  }
}

/**
 * Tests get a server and a page that is being watched: any console error, script error,
 * blocked resource or request to another origin fails the test.
 */
export const test = base.extend({
  server: async ({}, use) => {
    const server = new Server(await freePort());
    await server.start();
    await use(server);
    await server.stop();
    rmSync(server.home, { recursive: true, force: true });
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
    if (!request.url().startsWith(`${server.url}/`)) complaints.push(`request to ${request.url()}`);
  });
  return complaints;
}

export { expect };

export async function createAccount(page, server) {
  await page.goto(server.url);
  await page.getByLabel('Token setup').fill(server.token);
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(master);
  await page.getByLabel('Ulangi').fill(master);
  await page.getByRole('button', { name: 'Buat akun' }).click();
  await expect(page.getByText('Belum ada item. Mulai dari login')).toBeVisible();
}

export async function signIn(page, server, password = master) {
  await page.goto(server.url);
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

/** The revealed password as plain text. */
export async function revealed(page) {
  await page.getByRole('button', { name: 'Lihat password' }).click();
  return page.locator('.squares').innerText().then((text) => text.replace(/\s/g, ''));
}
