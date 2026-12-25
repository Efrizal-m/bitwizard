// Firefox with the extension. Playwright cannot install extensions there, so this speaks
// WebDriver with the geckodriver of the system instead.
import { execFile, spawn } from 'node:child_process';
import { createServer } from 'node:http';
import { connect } from 'node:net';
import { join } from 'node:path';
import { promisify } from 'node:util';
import { freePort } from './helpers.js';
import { Web, pause } from './extension.js';

const pack = join(import.meta.dirname, '..', '..', 'dist', 'extension', 'bitwizard-firefox.zip');
const uuid = '5b3c1a52-9a4e-4f0e-8c0e-0d6a2f1b7c11'; // part of the address of the extension's pages
const element = 'element-6066-11e4-a52e-4f735466cecf'; // how WebDriver marks a reference to one

export class Firefox extends Web {
  log = '';

  async start() {
    await this.open();
    // A proxy that leads every address to the made-up sites.
    this.proxy = createServer().on('connect', (_, client) => {
      const onward = connect(this.web.port, '127.0.0.1', () => {
        client.write('HTTP/1.1 200 OK\r\n\r\n');
        onward.pipe(client).pipe(onward);
      });
      onward.on('error', () => client.destroy());
      client.on('error', () => onward.destroy());
    });
    await new Promise((resolve) => { this.proxy.listen(0, '127.0.0.1', resolve); });

    const port = await freePort();
    // Firefox counts the extension's own pages as part of the system.
    this.driver = spawn('geckodriver', ['--port', port, '--allow-system-access'], { stdio: ['ignore', 'pipe', 'pipe'] });
    for (const stream of [this.driver.stdout, this.driver.stderr]) stream.on('data', (chunk) => { this.log += chunk; });
    this.url = `http://127.0.0.1:${port}`;
    while (!await fetch(`${this.url}/status`).then((res) => res.ok, () => false)) await pause(100);
    const { sessionId, capabilities } = await this.ask('/session', { capabilities: { alwaysMatch: {
      acceptInsecureCerts: true,
      proxy: { proxyType: 'manual', sslProxy: `127.0.0.1:${this.proxy.address().port}` },
      'moz:firefoxOptions': { prefs: {
        'extensions.webextensions.uuids': JSON.stringify({ 'bitwizard@efrizal-m': uuid }),
        'extensions.webextOptionalPermissionPrompts': false, // the question cannot be answered from here
        'devtools.console.stdout.content': true, // temporary
        'focusmanager.testmode': false, // the popup has to get the keyboard like for a real user
      } },
    } } });
    this.url += `/session/${sessionId}`;
    this.version = capabilities.browserVersion;
    await this.ask('/moz/addon/install', { path: pack, temporary: true });
    // Firefox closes popups right away in a window that is not the active one.
    await promisify(execFile)('xdotool', ['search', '--sync', '--onlyvisible', '--class', 'firefox', 'windowactivate', '--sync']);
  }

  async dispose() {
    await this.ask('', undefined, 'DELETE').catch(() => {});
    this.driver.kill();
    this.proxy.close();
    this.web.close();
  }

  async ask(path, body, method = 'POST') {
    const res = await fetch(this.url + path, { method, headers: { 'content-type': 'application/json' }, body: body && JSON.stringify(body) });
    const { value } = await res.json();
    if (!res.ok) throw new Error(`WebDriver ${path}: ${value.error}: ${value.message}`);
    return value;
  }

  visit(address) {
    return this.ask('/url', { url: address.includes('://') ? address : `https://${address}` });
  }

  /** One of the extension's own pages, in a tab. */
  page(name) {
    return this.visit(`moz-extension://${uuid}/${name}`);
  }

  /** Runs a function in the page. */
  run(work, ...args) {
    return this.ask('/execute/sync', { script: `return (${work}).apply(null, arguments)`, args });
  }

  /** Runs a function in the popup under the toolbar button, once it has the keyboard. */
  async inPopup(work) {
    await this.ask('/moz/context', { context: 'chrome' });
    try {
      return await this.ask('/execute/sync', { args: [`return (${work})()`], script: `
        const popup = document.querySelector('.webextension-popup-browser');
        if (!popup || Services.focus.focusedElement !== popup) return null;
        return popup.browsingContext.currentWindowGlobal.getActor('MarionetteCommands')
          .executeScript(arguments[0], [], {}).catch(String); // it may be on its way out` });
    } finally {
      await this.ask('/moz/context', { context: 'content' });
    }
  }

  /** Finds an element, waiting for it if need be. */
  async find(xpath) {
    for (let tries = 0; ; tries++) {
      try {
        return (await this.ask('/element', { using: 'xpath', value: xpath }))[element];
      } catch (err) {
        if (tries > 50) throw new Error(`${err.message}\nThe page says:\n${await this.run(() => document.body.innerText)}`, { cause: err });
        await pause(200);
      }
    }
  }

  async click(label) {
    await this.ask(`/element/${await this.find(`//button[normalize-space()="${label}" or @aria-label="${label}" or span="${label}"]`)}/click`, {});
  }

  async type(label, text) {
    await this.ask(`/element/${await this.find(`//input[@name="${label}" or @aria-label="${label}" or @id=//label[normalize-space()="${label}"]/@for]`)}/value`, { text });
  }
}
