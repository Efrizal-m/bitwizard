// Runs the packed extension in a real browser window and works it with real key presses,
// because browsers give an extension access to a page only when the user does something.
import { execFile } from 'node:child_process';
import { mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { chromium } from '@playwright/test';
import { test as base, expect, passOn, secureServer, email, master } from './helpers.js';

process.env.PW_CHROMIUM_ATTACH_TO_OTHER = '1'; // makes Playwright see the popup

const pack = join(import.meta.dirname, '..', '..', 'dist', 'extension', 'chrome');
export const pause = (ms) => new Promise((resolve) => { setTimeout(resolve, ms); });

/** Presses keys on the keyboard of the display that the browser is on. */
export const press = (...keys) => promisify(execFile)('xdotool', ['key', ...keys]);

/** Answers the browser's own question about more permissions, once it is on the screen. */
export async function allow() {
  await pause(800);
  await press('Tab', 'space');
}

/** All that a browser can reach in a test: made-up sites, and the server at vault.example. */
export class Web {
  sites = {}; // the pages by their address, for example 'toko.example/masuk'

  constructor(server) {
    this.toVault = passOn(server);
  }

  async open() {
    this.web = await secureServer((req, res) => this.answer(req, res));
  }

  answer(req, res) {
    const { host } = req.headers;
    const body = this.sites[host + req.url.replace(/\?.*/, '')] ?? this.sites[host];
    if (host === 'vault.example') this.toVault(req, res);
    else if (body === undefined) res.writeHead(404).end();
    else res.setHeader('content-type', 'text/html; charset=utf-8').end(`<!doctype html><title>${host}</title>${body}`);
  }
}

/** Chromium with the extension. */
export class Browser extends Web {
  complaints = [];
  profile = mkdtempSync(join(tmpdir(), 'bitwizard-browser-'));

  async start() {
    if (!this.web) await this.open();
    this.context = await chromium.launchPersistentContext(this.profile, {
      channel: 'chromium', headless: false, locale: 'id-ID', timezoneId: 'Asia/Jakarta', viewport: null,
      args: [`--disable-extensions-except=${pack}`, `--load-extension=${pack}`, '--window-size=1200,860', '--window-position=0,0', '--lang=id',
        '--no-proxy-server', '--ignore-certificate-errors', `--host-resolver-rules=MAP *.example 127.0.0.1:${this.web.port}, MAP * ~NOTFOUND, EXCLUDE 127.0.0.1`],
    });
    this.context.on('page', (page) => this.watch(page));
    this.context.pages().forEach((page) => this.watch(page));
    this.id = new URL((await this.worker()).url()).host;
    // The extension opens its settings when it is installed, which is every time here.
    await expect.poll(() => this.context.pages().some((page) => page.url().endsWith('/options.html'))).toBe(true);
    this.page = await this.context.newPage();
  }

  /** Any script error or blocked resource in the extension's own pages fails the test. */
  watch(page) {
    page.on('pageerror', (err) => this.complaints.push(`${page.url()}: ${err.message}`));
    page.on('console', (message) => {
      if (message.type() === 'error' && page.url().startsWith('chrome-extension:')) this.complaints.push(`${page.url()}: ${message.text()}`);
    });
  }

  /** The background script. The browser may have stopped it; a new one comes on demand. */
  async worker() {
    return this.context.serviceWorkers()[0] ?? this.context.waitForEvent('serviceworker');
  }

  /** Stops the background script, as the browser does whenever it has nothing to do. */
  async stopWorker() {
    const cdp = await this.context.browser().newBrowserCDPSession();
    const running = async () => (await cdp.send('Target.getTargets')).targetInfos.find(({ type }) => type === 'service_worker');
    await cdp.send('Target.closeTarget', { targetId: (await running()).targetId });
    await expect.poll(running).toBeUndefined();
  }

  async stop() {
    await this.context.close();
  }

  async dispose() {
    await this.stop();
    this.web.close();
    rmSync(this.profile, { recursive: true, force: true });
  }

  /** Opens a page of one of the sites, as the page that the user looks at. */
  async visit(address) {
    await this.page.goto(address.includes('://') ? address : `https://${address}`);
    await this.page.bringToFront();
    return this.page;
  }

  /** Opens the popup with its shortcut, or with another one that is expected to open it. */
  async popup(keys = 'alt+shift+l') {
    const opened = this.context.waitForEvent('page', { predicate: (page) => page.url().endsWith('/popup.html') });
    await press(keys);
    const popup = await opened;
    await popup.locator('main').waitFor();
    return popup;
  }

  /** The settings page, which also has the form to sign in. */
  async settings() {
    let page = this.context.pages().find((open) => open.url().endsWith('/options.html'));
    if (!page) {
      page = await this.context.newPage();
      await page.goto(`chrome-extension://${this.id}/options.html`);
    }
    await page.bringToFront();
    await page.locator('main').waitFor();
    return page;
  }

  /** Everything that the browser has written to its profile. */
  leftovers() {
    return readdirSync(this.profile, { recursive: true }).map((name) => join(this.profile, name))
      .filter((path) => statSync(path, { throwIfNoEntry: false })?.isFile()).map((path) => readFileSync(path, 'latin1')).join('\n');
  }
}

/** Makes the server's account and fills its vault, without a browser. */
export async function seed(server, items) {
  const token = join(server.home, 'token');
  writeFileSync(token, server.token);
  await server.cli('setup', '--server', server.url, '--email', email, '--setup-token-file', token);
  await server.cli('login', '--server', server.url, '--email', email, '--device', 'terminal');
  const file = join(server.home, 'items.json');
  writeFileSync(file, JSON.stringify({ encrypted: false, folders: [], items: items.map(({ name, sites, username, password, totp }) => ({
    type: 1, name, login: { uris: sites.map((site) => ({ uri: `https://${site}` })), username, password, totp },
  })) }));
  await server.cli('import', file);
}

export async function fillSignIn(page) {
  await page.getByLabel('Alamat server').fill('vault.example');
  await page.getByLabel('Email').fill(email);
  await page.getByLabel('Master password').fill(master);
  await page.getByRole('button', { name: 'Sambungkan' }).click();
}

/** Connects the extension to the server and closes the settings page again. */
export async function connect(chrome) {
  const page = await chrome.settings();
  await fillSignIn(page);
  await allow();
  await expect(page.getByRole('heading', { name: 'Ekstensi tersambung' })).toBeVisible();
  await page.close();
}

export const test = base.extend({
  chrome: async ({ server }, use) => {
    await server.restart({ BITWIZARD_TRUST_PROXY: '1' });
    const chrome = new Browser(server);
    await chrome.start();
    await use(chrome);
    await chrome.dispose();
    expect(chrome.complaints).toEqual([]);
  },
});

export { expect, email, master };
