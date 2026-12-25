import { devices } from '@playwright/test';
import config from './playwright.config.js';
export default { ...config, retries: 0, reporter: [['json', { outputFile: 'loop.json' }]], projects: [{ name: 'loop', testMatch: '**/tmp-webkit-loop.js', use: { ...devices['iPhone 14'] } }] };
