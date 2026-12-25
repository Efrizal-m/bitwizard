// The closed book: what is shown while there is no unlocked vault on this page.
import { h, field, formatTime } from './dom.js';
import { codeField, fileField, form, insistSame, passwordField, textField } from './forms.js';

const icon = new URL('./icon.svg', import.meta.url).href;

function cover(app, content) {
  app.root.replaceChildren(
    h('main', { class: 'cover' },
      h('section', { class: 'plate' },
        h('h1', {}, h('img', { src: icon, alt: '', width: 40, height: 40 }), 'BitWizard'),
        content)));
  app.root.querySelector('input')?.focus();
}

export function loadingScreen(app) {
  cover(app, h('p', { class: 'lead' }, 'Memuat\u2026'));
}

/** Leads to the copy in this browser where the vault itself does not open. */
const copyHere = (app) => app.stored && h('p', { class: 'aside' }, `Di perangkat ini ada salinan vault dari ${formatTime(app.stored.synced_at)}. `,
  h('button', { type: 'button', class: 'quiet', onclick: () => app.openCopy() }, 'Buka salinan'));

export function failureScreen(app, text, action, retry) {
  cover(app, [
    h('p', { class: 'lead' }, text),
    h('div', { class: 'actions' }, h('button', { class: 'solid', onclick: retry }, action)),
    copyHere(app),
  ]);
}

const tokenField = () => textField('Token setup',
  { hint: 'Isi file setup-token di direktori data server, biasanya /var/lib/bitwizard/setup-token.' });
const wrongToken = { unauthorized: 'Token setup salah. Salin lagi dari server.' };

export function setupScreen(app) {
  const token = tokenField();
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
    form({
      fields: [
        token.row, email.row, password.row, repeat.row,
        h('p', { class: 'warning' }, 'Master password yang terlupa tidak bisa dipulihkan oleh siapa pun. Simpan catatannya di tempat aman, di luar komputer.'),
      ],
      submit: 'Buat akun', working: 'Membuat akun\u2026', extra: suggest, errors: wrongToken,
      async action() {
        insistSame(password.input, repeat.input);
        const credentials = { email: email.input.value, password: password.input.value };
        await app.vault.call('setup', { ...credentials, token: token.input.value });
        await app.vault.call('login', { ...credentials, device: app.device });
        await app.open();
      },
    }),
    h('p', { class: 'aside' }, 'Pindah dari server lama? ',
      h('button', { type: 'button', class: 'quiet', onclick: () => recoverScreen(app) }, 'Pulihkan dari backup')),
    copyHere(app),
  ]);
}

/** Sets up a new server from the backup of an old one. */
export function recoverScreen(app) {
  const token = tokenField();
  const file = fileField('File backup', { hint: 'Yang terbaru dari folder BitWizard Backup di Google Drive.' });
  const password = passwordField('Master password', { hint: 'Yang berlaku saat backup itu dibuat.' });
  // Two servers on one connection would overwrite each other's backup of the day.
  const takeOver = h('input', { type: 'checkbox', checked: true });
  cover(app, [
    h('p', { class: 'lead' }, 'Backup dibuka di browser ini. Master password tidak dikirim ke server.'),
    form({
      fields: [token.row, file.row, password.row,
        h('div', {}, h('label', { class: 'check' }, takeOver, 'Teruskan backup ke Google Drive dan notifikasi'),
          h('p', { class: 'hint' }, 'Hilangkan centangnya kalau ini hanya latihan dan server yang lama masih berjalan.'))],
      submit: 'Pulihkan', working: 'Memulihkan\u2026',
      errors: { ...wrongToken, wrong_password: 'Master password tidak cocok dengan backup ini, atau filenya rusak.', file_unknown: 'Ini bukan file backup BitWizard.' },
      extra: h('button', { type: 'button', class: 'plain', onclick: () => setupScreen(app) }, 'Batal'),
      async action() {
        const backup = await app.vault.call('recover',
          { password: password.input.value, token: token.input.value, take_over: takeOver.checked }, file.input.files[0]);
        app.email = backup.email;
        const files = backup.files ? ` dan ${backup.files} lampiran` : '';
        const lost = backup.files_broken ? ` ${backup.files_broken} lampiran rusak atau hilang dari file itu.` : '';
        loginScreen(app, `Backup ${formatTime(backup.created_at)} sudah dipulihkan: ${backup.items} item${files}.${lost} Masuk untuk membukanya.`);
      },
    }),
  ]);
}

export function loginScreen(app, message) {
  const email = field('Email', { type: 'email', required: true, value: app.email });
  const password = passwordField('Master password');
  const login = async (code) => {
    await app.vault.call('login', { email: email.input.value, password: password.input.value, code, device: app.device });
    await app.open();
    if (code) await app.warnAboutRecoveryCodes(code);
  };
  cover(app, [
    message && h('p', { class: 'lead' }, message),
    form({
      fields: [email.row, password.row], submit: 'Masuk', working: 'Memeriksa\u2026',
      errors: { unauthorized: 'Email atau master password salah.' },
      async action() {
        try {
          await login();
        } catch (err) {
          if (err.code !== 'totp_required') throw err;
          codeScreen(app, login);
        }
      },
    }),
    copyHere(app),
  ]);
  if (app.email) password.input.focus();
}

/** The second step of signing in. */
function codeScreen(app, login) {
  const code = codeField('Kode verifikasi', { hint: 'Enam angka dari aplikasi autentikator, atau salah satu kode pemulihan.' });
  code.input.removeAttribute('inputmode'); // recovery codes have letters
  cover(app, form({
    fields: [code.row], submit: 'Lanjutkan', working: 'Memeriksa\u2026',
    action: () => login(code.input.value),
    extra: h('button', { type: 'button', class: 'plain', onclick: () => loginScreen(app) }, 'Batal'),
  }));
}

/** Returns a function that tells the user something below the name of the account. */
export function unlockScreen(app, message) {
  const password = passwordField('Master password');
  const remark = h('p', { class: 'warning', role: 'status', hidden: true });
  cover(app, [
    h('p', { class: 'lead' }, message ?? 'Vault terkunci.'),
    h('p', { class: 'owner' }, app.email),
    remark,
    form({
      fields: [password.row], submit: 'Buka kunci', working: 'Membuka\u2026',
      action: () => app.unlock(password.input.value),
      extra: app.detached
        ? h('button', { type: 'button', class: 'plain', onclick: () => app.restart() }, 'Kembali')
        : h('button', { type: 'button', class: 'plain', onclick: () => app.signOut() }, 'Keluar'),
    }),
  ]);
  return (text) => {
    remark.textContent = text;
    remark.hidden = !text;
  };
}
