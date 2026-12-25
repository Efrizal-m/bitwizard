// Temporary: repeats the first visit of a page in WebKit and writes down what happens when it hangs.
import { createServer, request } from 'node:http';
import { join } from 'node:path';
import { test as base } from '@playwright/test';
import { Server, email } from './helpers.js';

const test = base.extend({});
const kinds = ['recovered', 'plain', 'bare', 'bare-coop'];
const file = join(import.meta.dirname, 'files', 'm4-backup.bitwizard');
const until = Date.now() + 13 * 60_000;

for (let i = 0; i < 2000; i++) {
  const kind = kinds[i % kinds.length];
  test(`${kind} ${i}`, async ({ page }) => {
    test.skip(Date.now() > until);
    test.setTimeout(90_000);
    const events = [];
    const t0 = Date.now();
    const note = (text) => events.push(`${String(Date.now() - t0).padStart(6)} ${text}`);
    page.on('request', (r) => note(`page asks ${new URL(r.url()).pathname.split('/').pop() || '/'}`));
    page.on('requestfinished', (r) => note(`page has  ${new URL(r.url()).pathname.split('/').pop() || '/'}`));
    page.on('requestfailed', (r) => note(`page failed ${new URL(r.url()).pathname.split('/').pop() || '/'} ${r.failure()?.errorText}`));
    page.on('domcontentloaded', () => note('domcontentloaded'));
    page.on('load', () => note('load'));
    page.on('crash', () => note('crash'));
    page.on('worker', (w) => { note('worker started'); w.on('close', () => note('worker closed')); });
    const server = await Server.another();
    if (kind === 'recovered') {
      server.password = 'jakarta 2024';
      await server.cli('recover', file, '--server', server.url, '--setup-token-file', join(server.data, 'setup-token'));
      await server.cli('login', '--server', server.url, '--email', email);
      await server.cli('health');
    } else {
      await new Promise((r) => { setTimeout(r, 1500); });
    }
    // Everything goes through a proxy that writes down what arrives.
    const proxy = createServer((req, res) => {
      const name = req.url.split('/').pop() || '/';
      note(`server gets ${name}`);
      res.on('close', () => note(`server is done with ${name}${res.writableFinished ? '' : ' (cut off)'}`));
      if (kind.startsWith('bare')) {
        res.writeHead(200, { 'content-type': 'text/html', ...(kind === 'bare-coop' ? { 'cross-origin-opener-policy': 'same-origin' } : {}) });
        res.end('<!doctype html><title>x</title><p>halo');
        return;
      }
      const onward = request({ port: server.port, host: '127.0.0.1', method: req.method, path: req.url, headers: req.headers }, (answer) => { res.writeHead(answer.statusCode, answer.headers); answer.pipe(res); });
      onward.on('error', () => res.destroy());
      req.pipe(onward);
    });
    await new Promise((r) => { proxy.listen(0, '127.0.0.1', r); });
    const url = `http://127.0.0.1:${proxy.address().port}/`;
    note('goto');
    try {
      await page.goto(url, { timeout: 12_000 });
      note('there');
    } catch (err) {
      note(`HANGS: ${err.message.split('\n')[0]}`);
      const shot = await Promise.race([page.evaluate(() => `${location.href} ${document.readyState} ${document.body?.innerText.slice(0, 60)}`).catch((e) => `no: ${e.message.split('\n')[0]}`), new Promise((r) => { setTimeout(r, 3000, 'no answer'); })]);
      note(`page.url ${page.url()}; inside: ${shot}`);
      await page.goto(url, { timeout: 12_000 }).then(() => note('second try works'), (e) => note(`second try: ${e.message.split('\n')[0]}`));
      console.log(`=== ${kind} ${i}\n${events.join('\n')}`);
      console.log(`HANG ${kind}`);
    } finally {
      proxy.closeAllConnections();
      proxy.close();
      await server.dispose();
    }
    console.log(`DONE ${kind} ${Date.now() - t0}`);
  });
}
