// Copying secrets, and wiping them from the clipboard again half a minute later.
import { h } from './dom.js';

const CLEAR_AFTER = 30_000;

let clearTimer = 0;
let clearPending = false;

// Pages served over plain http, such as a VPN address, have no clipboard API.
function legacyCopy(text) {
  const box = h('textarea', { class: 'offscreen', readonly: true, value: text });
  document.body.append(box);
  box.select();
  const done = document.execCommand('copy');
  box.remove();
  if (!done) throw new Error('copy refused');
}

// source is a string, or a promise for one. Safari only accepts a value that arrives
// later if the promise itself is handed over during the click.
async function write(source) {
  if (typeof source !== 'string' && navigator.clipboard?.write && globalThis.ClipboardItem) {
    try {
      const blob = source.then((text) => new Blob([text], { type: 'text/plain' }));
      await navigator.clipboard.write([new ClipboardItem({ 'text/plain': blob })]);
      return;
    } catch {
      // Fall through to the ways that need the value first.
    }
  }
  const text = await source;
  if (navigator.clipboard?.writeText) {
    try {
      await navigator.clipboard.writeText(text);
      return;
    } catch {
      // Fall through: some browsers refuse the API but still allow the old command.
    }
  }
  legacyCopy(text);
}

// Browsers only allow this while the page has focus. If the user is elsewhere when the
// time is up, it happens as soon as they come back.
async function clear() {
  clearPending = true;
  if (!document.hasFocus()) return;
  try {
    // A space rather than an empty string, which some browsers ignore.
    if (navigator.clipboard?.writeText) await navigator.clipboard.writeText(' ');
    else legacyCopy(' ');
    clearPending = false;
  } catch {
    // Tried again on the next focus.
  }
}

for (const event of ['focus', 'pointerdown']) {
  addEventListener(event, () => { if (clearPending) clear(); });
}

/**
 * Copies a secret, given as a string or a promise for one, and schedules its removal.
 * Returns the delay in milliseconds.
 */
export async function copySecret(source) {
  await write(source);
  clearPending = false;
  clearTimeout(clearTimer);
  clearTimer = setTimeout(clear, CLEAR_AFTER);
  return CLEAR_AFTER;
}
