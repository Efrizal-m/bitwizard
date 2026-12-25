import { test, expect, Server } from './helpers.js';
// Counts how often a navigation in a fresh context never reports back, per event waited for.
for (const until of ['load', 'domcontentloaded', 'commit']) for (const part of [1, 2]) test(`${until} ${part}`, async ({ browser, contextOptions, server }) => {
  test.setTimeout(400_000); let lost = 0, notShown = 0; const N = 110;
  const keep = await browser.newContext(contextOptions); const first = await keep.newPage(); await first.goto(server.url, { waitUntil: 'commit' });
  for (let i = 0; i < N; i++) {
    const context = await browser.newContext(contextOptions); const page = await context.newPage();
    await page.goto(server.url, { waitUntil: until, timeout: 4000 }).catch(() => { lost++; });
    await expect(page.getByLabel('Token setup')).toBeVisible({ timeout: 5000 }).catch(() => { notShown++; });
    await context.close();
  }
  console.log(`RESULT ${until} ${part}: ${lost} of ${N} navigations never reported, ${notShown} pages not shown`);
});
