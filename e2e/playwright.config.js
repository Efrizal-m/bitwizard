import { defineConfig, devices } from '@playwright/test';

// Every test starts its own server with an empty data directory, so tests can run in
// parallel and never touch a real vault. Build the binaries first with `make build`.
const all = [
  { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
  { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
  { name: 'webkit', use: { ...devices['Desktop Safari'] } },
  { name: 'phone-chromium', use: { ...devices['Pixel 7'] } },
  { name: 'phone-webkit', use: { ...devices['iPhone 14'] } },
].map((project) => ({ ...project, testIgnore: '**/extension*.spec.js' }));

// The browser extension runs in a window of its own on a real display, one at a time
// because key presses go to the window in front: BROWSERS=extension xvfb-run npx playwright
// test. It needs `make extension` first, and xdotool. extension-firefox takes the Firefox
// and the geckodriver of the system, and xclip.
const extension = [
  { name: 'extension', testMatch: '**/extension.spec.js', workers: 1 },
  { name: 'extension-firefox', testMatch: '**/extension-firefox.spec.js', workers: 1 },
];

// BROWSERS=chromium limits a local run to the engines that are installed.
const wanted = process.env.BROWSERS?.split(',');
const chosen = wanted && extension.filter((p) => wanted.includes(p.name));

export default defineConfig({
  testDir: 'tests',
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { locale: 'id-ID', timezoneId: 'Asia/Jakarta', trace: 'retain-on-failure' },
  projects: chosen?.length ? chosen : all.filter((p) => !wanted || wanted.includes(p.use.defaultBrowserType)),
});
