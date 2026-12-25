import config from './playwright.config.js';
export default { ...config, retries: 0, projects: [{ name: 'loop', testMatch: '**/tmp-firefox-loop.spec.js', workers: 1 }] };
