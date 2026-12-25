import { createServer } from 'node:http';
import { test, expect, Server } from './helpers.js';
const until = process.env.UNTIL, kind = process.env.KIND, keepOpen = process.env.KEEP === '1';
test('navigations', async ({ browser, contextOptions, server }) => {
  test.setTimeout(600_000); const N = 120; let lost = 0, notShown = 0, shownLate = 0, details = 0, saved = 0;
  let url = server.url, control;
  if (kind !== 'app') {
    control = createServer((q, r) => { r.writeHead(200, { 'Content-Type': 'text/html', ...(kind === 'coop' ? { 'Cross-Origin-Opener-Policy': 'same-origin' } : {}) }); r.end('<!DOCTYPE html><title>x</title><label>Token setup <input></label>'); });
    await new Promise((r) => control.listen(0, '127.0.0.1', r)); url = `http://127.0.0.1:${control.address().port}`;
  }
  const keep = await browser.newContext(contextOptions); const first = await keep.newPage(); if (keepOpen) await first.goto(url, { waitUntil: 'commit' });
  for (let i = 0; i < N; i++) {
    const context = await browser.newContext(contextOptions); const page = await context.newPage(); const log = []; const t0 = Date.now();
    const note = (s) => log.push(`${((Date.now() - t0) / 1000).toFixed(2)} ${s}`);
    page.on('requestfinished', (r) => note(`< ${r.url().split('/').pop()}`)); page.on('requestfailed', (r) => note(`X ${r.url()} ${r.failure()?.errorText}`));
    page.on('console', (m) => note(`console ${m.text()}`)); page.on('pageerror', (e) => note(`error ${e.message}`)); page.on('framenavigated', (f) => note(`navigated ${f.url()}`)); page.on('load', () => note('load')); page.on('crash', () => note('crash'));
    let failed = false;
    await page.goto(url, { waitUntil: until, timeout: 3000 }).catch(() => { lost++; failed = true; });
    await expect(page.getByLabel('Token setup')).toBeVisible({ timeout: 4000 }).catch(() => { notShown++; failed = true; });
    if (failed && details++ < 3) {
      const state = await Promise.race([page.evaluate(() => `${location.href} ${document.readyState} ${document.body?.innerText.slice(0, 60)}`).catch((e) => e.message), new Promise((r) => setTimeout(() => r('evaluate hangs'), 3000))]);
      console.log(`DETAIL ${kind} ${until} #${i} playwright thinks it is at ${page.url()}; page says: ${JSON.stringify(state)}; ${log.length} events: ${log.slice(0, 6).join(' | ')} ... ${log.slice(-4).join(' | ')}`);
    }
    if (failed) await page.goto(url, { waitUntil: until, timeout: 5000 }).then(() => expect(page.getByLabel('Token setup')).toBeVisible({ timeout: 4000 })).then(() => { saved++; }, (e) => console.log('RETRY FAILED', e.message.split('\n')[0]));
    await context.close();
  }
  console.log(`RESULT ${kind} ${until} keep=${keepOpen}: ${lost} of ${N} never reported, ${notShown} not shown, ${saved} fine at the second try`);
  control?.close();
});
