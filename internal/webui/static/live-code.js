// The current two-factor code of an account in the vault. The line that it is written on
// gets shorter until the next code takes over.
import { h } from './dom.js';
import { explain } from './messages.js';

const grouped = (code) => (code.length === 6 ? `${code.slice(0, 3)} ${code.slice(3)}` : code);

/** The code, kept up to date for as long as it is on the page. */
export function liveCode(app, id) {
  const box = h('p', { class: 'live' });
  async function renew() {
    let left = 5000; // tried again if the vault is busy
    try {
      const { code, until, period } = await app.call('code', { id });
      left = Math.max(until - Date.now(), 0) + 50;
      const line = h('span', { class: 'timeline', 'aria-hidden': 'true' });
      line.style.setProperty('--from', left / period);
      line.style.animationDuration = `${left}ms`;
      box.replaceChildren(h('span', { class: 'code', translate: 'no' }, grouped(code)), line);
    } catch (err) {
      if (err.code === 'reset' || err.code === 'locked') return;
      box.replaceChildren(h('span', { class: 'hint' }, explain(err)));
      if (err.code === 'totp_secret') return;
    }
    setTimeout(() => { if (box.isConnected) renew(); }, left);
  }
  renew();
  return box;
}

/** The code at the moment of asking, for copying. */
export const codeNow = (app, id) => app.call('code', { id }).then(({ code }) => code);
