// The closed book: what is shown while there is no unlocked vault on this page.
import { h, field, busy } from './dom.js';
import { explain } from './messages.js';
import { revealToggle } from './secrets.js';

const icon = new URL('./icon.svg', import.meta.url).href;

function cover(app, content) {
  app.root.replaceChildren(
    h('main', { class: 'cover' },
      h('section', { class: 'plate' },
        h('h1', {}, h('img', { src: icon, alt: '', width: 40, height: 40 }), 'BitWizard'),
        content)));
  app.root.querySelector('input')?.focus();
}

function passwordField(label, options) {
  const { row, input } = field(label, { type: 'password', required: true, spellcheck: 'false', autocapitalize: 'off' }, options);
  const { button, set } = revealToggle(input);
  row.querySelector('.control').insertBefore(button, input.nextSibling);
  return { row, input, reveal: set };
}

function form(app, { fields, submit, working, action, errors, extra }) {
  const problem = h('p', { class: 'problem', role: 'alert', hidden: true });
  const button = h('button', { class: 'solid' }, submit);
  return h('form', {
    onsubmit(event) {
      event.preventDefault();
      problem.hidden = true;
      busy(button, working, action, (err) => {
        if (err.code === 'reset') return;
        problem.textContent = explain(err, errors);
        problem.hidden = false;
      });
    },
  }, fields, problem, h('div', { class: 'actions' }, button, extra));
}

export function loadingScreen(app) {
  cover(app, h('p', { class: 'lead' }, 'Memuat\u2026'));
}

export function failureScreen(app, text, action, retry) {
  cover(app, [
    h('p', { class: 'lead' }, text),
    h('div', { class: 'actions' }, h('button', { class: 'solid', onclick: retry }, action)),
  ]);
}

export function setupScreen(app) {
  const token = field('Token setup', { required: true, spellcheck: 'false', autocapitalize: 'off' },
    { hint: 'Isi file setup-token di direktori data server, biasanya /var/lib/bitwizard/setup-token.' });
  const email = field('Email', { type: 'email', required: true }, { hint: 'Hanya dipakai sebagai nama akun.' });
  const password = passwordField('Master password');
  const repeat = passwordField('Ulangi');
  const suggestion = h('div', { class: 'suggestion', hidden: true });

  const suggest = h('button', {
    type: 'button', class: 'plain',
    async onclick() {
      const phrase = await app.vault.call('passphrase', { words: 5 });
      password.input.value = phrase;
      repeat.input.value = '';
      // Shown in full, because an input would cut a phrase this long off.
      suggestion.replaceChildren(h('p', { class: 'phrase', translate: 'no' }, phrase),
        h('p', { class: 'hint' }, 'Tulis di kertas, lalu ketik ulang di bawah dari catatanmu.'));
      suggestion.hidden = false;
      repeat.input.focus();
    },
  }, 'Buatkan passphrase');
  password.row.querySelector('.control').append(suggestion);

  cover(app, [
    h('p', { class: 'lead' }, 'Server ini belum punya akun. Buat satu akun untuk dirimu sendiri.'),
    form(app, {
      fields: [
        token.row, email.row, password.row, repeat.row,
        h('p', { class: 'warning' }, 'Master password yang terlupa tidak bisa dipulihkan oleh siapa pun. Simpan catatannya di tempat aman, di luar komputer.'),
      ],
      submit: 'Buat akun', working: 'Membuat akun\u2026', extra: suggest,
      errors: { unauthorized: 'Token setup salah. Salin lagi dari server.' },
      async action() {
        if (password.input.value !== repeat.input.value) {
          throw Object.assign(new Error(), { code: 'mismatch' });
        }
        const credentials = { email: email.input.value, password: password.input.value };
        await app.vault.call('setup', { ...credentials, token: token.input.value });
        await app.vault.call('login', { ...credentials, device: app.device });
        await app.open();
      },
    }),
  ]);
}

export function loginScreen(app, message) {
  const email = field('Email', { type: 'email', required: true, value: app.email });
  const password = passwordField('Master password');
  cover(app, [
    message && h('p', { class: 'lead' }, message),
    form(app, {
      fields: [email.row, password.row], submit: 'Masuk', working: 'Memeriksa\u2026',
      errors: { unauthorized: 'Email atau master password salah.' },
      async action() {
        await app.vault.call('login', { email: email.input.value, password: password.input.value, device: app.device });
        await app.open();
      },
    }),
  ]);
  if (app.email) password.input.focus();
}

export function unlockScreen(app, message) {
  const password = passwordField('Master password');
  cover(app, [
    h('p', { class: 'lead' }, message ?? 'Vault terkunci.'),
    h('p', { class: 'owner' }, app.email),
    form(app, {
      fields: [password.row], submit: 'Buka kunci', working: 'Membuka\u2026',
      async action() {
        await app.resumed();
        await app.call('unlock', { password: password.input.value });
        await app.open();
      },
      extra: h('button', { type: 'button', class: 'plain', onclick: () => app.signOut() }, 'Keluar'),
    }),
  ]);
}
