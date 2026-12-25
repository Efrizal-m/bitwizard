import { defineConfig, devices } from '@playwright/test';

// Every test starts its own server with an empty data directory, so tests can run in
// parallel and never touch a real vault. Build the binaries first with `make build`.
const all = [
  { name: 'chromium', use: { ...devices['Desktop Chrome'] } },
  { name: 'firefox', use: { ...devices['Desktop Firefox'] } },
  { name: 'webkit', use: { ...devices['Desktop Safari'] } },
  { name: 'phone-chromium', use: { ...devices['Pixel 7'] } },
  { name: 'phone-webkit', use: { ...devices['iPhone 14'] } },
];

// BROWSERS=chromium limits a local run to the engines that are installed.
const wanted = process.env.BROWSERS?.split(',');

export default defineConfig({
  testDir: 'tests',
  fullyParallel: true,
  forbidOnly: Boolean(process.env.CI),
  retries: 0,
  timeout: 60_000,
  expect: { timeout: 10_000 },
  reporter: process.env.CI ? [['list'], ['html', { open: 'never' }]] : 'list',
  use: { locale: 'id-ID', timezoneId: 'Asia/Jakarta', trace: 'retain-on-failure' },
  projects: wanted ? all.filter((p) => wanted.includes(p.use.defaultBrowserType)) : all,
});
