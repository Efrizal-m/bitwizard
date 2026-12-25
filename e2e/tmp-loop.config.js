import { devices } from '@playwright/test';
import config from './playwright.config.js';
export default { ...config, retries: 0, reporter: 'dot', projects: [{ name: 'loop', testMatch: '**/tmp-webkit-loop.js', use: { ...devices['iPhone 14'] } }] };
