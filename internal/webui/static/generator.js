// Making random passwords and passphrases. The randomness comes from the Go core.
import { h } from './dom.js';
import { copyButton, squares } from './secrets.js';

// Remembered while the page is open.
const settings = { mode: 'password', length: 20, words: 5, upper: true, lower: true, digits: true, symbols: true };

export function generator(app, { onUse } = {}) {
  const output = h('div', { class: 'made', 'aria-live': 'polite' });
  const tools = h('div', { class: 'actions' });
  const controls = h('div', { class: 'controls' });
  let ticket = 0;

  async function make() {
    const mine = ++ticket;
    const made = settings.mode === 'password'
      ? await app.call('generate', { options: {
        length: settings.length, no_upper: !settings.upper, no_lower: !settings.lower,
        no_digits: !settings.digits, no_symbols: !settings.symbols,
      } })
      : await app.call('passphrase', { words: settings.words });
    if (mine !== ticket) return; // a newer request has overtaken this one
    output.replaceChildren(settings.mode === 'password' ? squares(made) : h('p', { class: 'phrase', translate: 'no' }, made));
    tools.replaceChildren(
      ...(onUse ? [h('button', { type: 'button', class: 'solid', onclick: () => onUse(made) }, 'Pakai password ini')] : []),
      h('button', { type: 'button', class: 'plain', onclick: refresh }, 'Buat lagi'),
      copyButton(app, 'Password baru', made));
  }
  const refresh = () => make().catch(app.report);

  function slider(label, key, min, max, unit) {
    const value = h('output', {}, `${settings[key]} ${unit}`);
    return h('label', { class: 'slider' }, h('span', {}, label), h('input', {
      type: 'range', min, max, value: settings[key],
      oninput(event) {
        settings[key] = Number(event.target.value);
        value.textContent = `${settings[key]} ${unit}`;
        refresh();
      },
    }), value);
  }

  function toggle(label, key) {
    return h('label', { class: 'check' }, h('input', {
      type: 'checkbox', checked: settings[key],
      onchange(event) {
        settings[key] = event.target.checked;
        if (!settings.upper && !settings.lower && !settings.digits && !settings.symbols) {
          settings[key] = event.target.checked = true; // at least one kind has to stay
        }
        refresh();
      },
    }), label);
  }

  function renderControls() {
    const mode = (value, label) => h('button', {
      type: 'button', 'aria-pressed': String(settings.mode === value),
      onclick() { settings.mode = value; renderControls(); refresh(); },
    }, label);
    controls.replaceChildren(
      h('div', { class: 'choice', role: 'group', 'aria-label': 'Jenis password' }, mode('password', 'Karakter acak'), mode('passphrase', 'Kata acak')),
      ...(settings.mode === 'password'
        ? [slider('Panjang', 'length', 8, 64, 'karakter'),
          h('div', { class: 'checks' }, toggle('Huruf besar', 'upper'), toggle('Huruf kecil', 'lower'), toggle('Angka', 'digits'), toggle('Simbol', 'symbols'))]
        : [slider('Jumlah', 'words', 4, 12, 'kata')]));
  }

  renderControls();
  refresh();
  return h('div', { class: 'generator' }, output, tools, controls);
}

export function generatorPage(app) {
  return h('article', {},
    h('h1', { tabindex: '-1' }, 'Generator'),
    h('p', { class: 'lead' }, 'Password acak untuk akun baru, atau kata acak untuk password yang harus kamu ketik sendiri.'),
    generator(app));
}
