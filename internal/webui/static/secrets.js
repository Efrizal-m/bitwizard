// How secrets look on the page, and the buttons that act on them.
import { h } from './dom.js';
import { cardGroups } from './kinds.js';

// Digits and symbols are coloured so that 1 and l, or 0 and O, cannot be mixed up.
function kind(ch) {
  if (/[0-9]/.test(ch)) return 'digit';
  return /\p{L}/u.test(ch) ? null : 'symbol';
}

/**
 * A secret written one character per square, like in a squared exercise book. Each square
 * is numbered underneath, which helps when a bank asks for "the third character" or when
 * the password has to be typed on another device.
 */
export function squares(secret) {
  return h('p', { class: 'squares', translate: 'no' }, one(secret));
}

const one = (part) => [...part].map((ch) => h('span', { class: kind(ch) }, ch === ' ' ? '\u2423' : ch));

/** How a card number looks: in the groups that it is printed in, and hidden but for the last one. */
export const cardLook = (number) => ({
  open: () => h('p', { class: 'squares card', translate: 'no' }, cardGroups(number).map((group) => h('span', { class: 'group' }, one(group)))),
  masked: () => (number.length < 12 ? mask() : h('p', {}, h('span', { class: 'mask', 'aria-hidden': 'true' }, '\u2022\u2022\u2022\u2022 '), number.slice(-4))),
});

/** A secret in squares, or as plain lines if it is something like a private key. */
export function revealed(secret) {
  return secret.length > 128 || secret.includes('\n') ? h('pre', { translate: 'no' }, secret) : squares(secret);
}

/** A stand-in of fixed length, so it does not give the real length away. */
export function mask() {
  return h('p', { class: 'mask', 'aria-label': 'Disembunyikan' }, '\u2022'.repeat(12));
}

/**
 * text is what to copy, or a function that gets it once it is wanted. name tells the
 * button from others that copy the same kind of thing.
 */
export function copyButton(app, what, text, name = what) {
  return h('button', {
    type: 'button', class: 'quiet', 'aria-label': `Salin ${name.toLowerCase()}`,
    onclick: () => app.copy(what, typeof text === 'function' ? text() : text),
  }, 'Salin');
}

/**
 * A secret that is hidden until it is asked for: its place on the page, and its buttons.
 * The last argument is for a secret with a look of its own.
 */
export function hiddenSecret(app, what, secret, name = what, { masked = mask, open = () => revealed(secret) } = {}) {
  const value = h('div', { class: 'value' }, masked());
  let shown = false;
  const toggle = h('button', {
    type: 'button', class: 'quiet', 'aria-label': `Lihat ${name.toLowerCase()}`,
    onclick() {
      shown = !shown;
      value.replaceChildren(shown ? open() : masked());
      toggle.textContent = shown ? 'Sembunyikan' : 'Lihat';
      toggle.setAttribute('aria-label', `${toggle.textContent} ${name.toLowerCase()}`);
    },
  }, 'Lihat');
  return { value, buttons: [toggle, copyButton(app, what, secret, name)] };
}

/** Adds a show/hide button to a password input. */
export function revealToggle(input) {
  const button = h('button', {
    type: 'button', class: 'quiet',
    onclick: () => set(input.type === 'password'),
  }, 'Lihat');
  function set(visible) {
    input.type = visible ? 'text' : 'password';
    button.textContent = visible ? 'Sembunyikan' : 'Lihat';
  }
  return { button, set };
}
