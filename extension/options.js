// The settings page: connecting the extension to a server, and what it may do. This is a
// page of its own because the browser's permission question would close the popup.
import { EVERY_SITE, accessTo } from './access.js';
import { describeDevice } from './device.js';
import { h, busy, field, formatTime } from './dom.js';
import { codeField, form, passwordField, textField } from './forms.js';
import { ask, say } from './link.js';
import { WRONG_CODE } from './messages.js';

const root = document.getElementById('app');
const notice = document.getElementById('notice');

const fail = (code) => Object.assign(new Error(code), { code });
const notify = (text) => notice.replaceChildren(h('div', { class: 'note' }, h('span', {}, text)));

function button(label, work, props) {
  const el = h('button', { type: 'button', class: 'plain', onclick: () => busy(el, null, work, (err) => notify(say(err))), ...props }, label);
  return el;
}

// ---- signing in ----

function cover(...content) {
  root.replaceChildren(h('main', { class: 'cover' }, h('section', { class: 'plate' },
    h('h1', {}, h('img', { src: 'icon.svg', alt: '', width: 40, height: 40 }), 'BitWizard'), content)));
  [...root.querySelectorAll('input')].find((input) => !input.value)?.focus();
}

const errors = {
  bad_server: 'Alamat ini tidak bisa dipakai. Tulis alamat yang kamu buka untuk web vault, misalnya https://bitwizard.nama-jaringan.ts.net.',
  insecure_server: 'Alamat harus diawali https://. Alamat http:// hanya boleh untuk komputer ini sendiri, misalnya http://127.0.0.1:8222 lewat terowongan SSH.',
  refused: 'Tanpa izin itu ekstensi tidak bisa menghubungi server. Tekan Sambungkan lagi, lalu izinkan.',
  unauthorized: 'Email atau master password salah.',
  ...Object.fromEntries(['internal', 'invalid'].map((code) => [code, 'Jawaban dari alamat ini bukan seperti dari server BitWizard. Periksa alamatnya, atau lihat log server.'])),
  unreachable: 'Server tidak bisa dihubungi. Periksa alamatnya, dan pastikan Tailscale atau terowongan SSH-nya menyala.',
};

/** The address that the user typed. Plain http is only for a server on this computer. */
function serverFrom(text) {
  const address = text.includes('://') ? text.trim() : `https://${text.trim()}`;
  if (!URL.canParse(address)) throw fail('bad_server');
  const url = new URL(address);
  if (url.protocol === 'http:' && !['localhost', '127.0.0.1'].includes(url.hostname)) throw fail('insecure_server');
  if (!['http:', 'https:'].includes(url.protocol)) throw fail('bad_server');
  return url.origin;
}

function signInPage({ last }) {
  const server = textField('Alamat server', { hint: 'Sama dengan alamat yang kamu buka untuk web vault.' });
  server.input.value = last?.server ?? '';
  server.input.inputMode = 'url';
  const email = field('Email', { type: 'email', required: true, value: last?.email });
  const password = passwordField('Master password');

  const signIn = async (code) => {
    await ask('signIn', { server: serverFrom(server.input.value), email: email.input.value, password: password.input.value, code, device: `Ekstensi ${describeDevice()}` });
    await settingsPage(true);
  };

  cover(h('p', { class: 'lead' }, last ? 'Sesi di browser ini sudah berakhir. Masuk lagi untuk melanjutkan.'
    : 'Sambungkan ekstensi ini ke server milikmu. Browser akan bertanya apakah ekstensi boleh menghubunginya.'),
    form({
      fields: [server.row, email.row, password.row], submit: 'Sambungkan', working: 'Menyambungkan\u2026', errors,
      async action() {
        // Browsers only show their question right after a click, so this has to come first.
        if (!await chrome.permissions.request(accessTo(serverFrom(server.input.value)))) throw fail('refused');
        try {
          await signIn();
        } catch (err) {
          if (err.code !== 'totp_required') throw err;
          codePage(signIn, last, err.factors);
        }
      },
    }));
}

function codePage(signIn, last, { app: hasApp } = { app: true }) {
  const code = codeField('Kode verifikasi', { hint: hasApp ? 'Enam angka dari aplikasi autentikator, atau salah satu kode pemulihan.'
    : 'Passkey belum bisa dipakai di sini. Buat kode di web vault: Akun, Verifikasi dua langkah, Buat kode. Salah satu kode pemulihan juga bisa.' });
  code.input.removeAttribute('inputmode'); // recovery codes have letters
  cover(form({
    fields: [code.row], submit: 'Lanjutkan', working: 'Memeriksa\u2026', errors: hasApp ? {} : { totp_invalid: WRONG_CODE },
    action: () => signIn(code.input.value),
    extra: h('button', { type: 'button', class: 'plain', onclick: () => signInPage({ last }) }, 'Batal'),
  }));
}

// ---- settings ----

const line = (label, value, ...tools) => h('div', { class: 'line' }, h('dt', {}, label),
  h('dd', {}, h('div', { class: 'value' }, value), h('div', { class: 'tools' }, tools)));

async function shortcuts() {
  const what = { fill: 'Isi login di halaman ini. Kalau situsnya lalu meminta kode verifikasi, tekan sekali lagi.', _execute_action: 'Buka popup BitWizard.' };
  const all = await chrome.commands.getAll();
  const change = button('Ubah pintasan', () => (chrome.commands.openShortcutSettings
    ? chrome.commands.openShortcutSettings() : chrome.tabs.create({ url: 'chrome://extensions/shortcuts' })));
  return h('section', { class: 'part' }, h('h2', {}, 'Pintasan'),
    h('dl', { class: 'lines' }, Object.keys(what).map((name) => {
      const { shortcut } = all.find((command) => command.name === name) ?? {};
      return line(shortcut ? h('kbd', {}, shortcut) : 'Belum ada', what[name]);
    })),
    h('div', { class: 'actions' }, change));
}

function offering({ offering: current, server }) {
  const box = h('input', {
    type: 'checkbox', checked: current,
    async onchange() {
      const on = box.checked;
      try {
        if (on && !await chrome.permissions.request(EVERY_SITE)) box.checked = false;
        else await ask('setOffering', { on });
        // Chrome takes the access to the server away together with that to every site.
        if (!on && !await chrome.permissions.contains(accessTo(server))) await chrome.permissions.request(accessTo(server));
      } catch (err) {
        box.checked = !on;
        notify(say(err));
      }
    },
  });
  return h('section', { class: 'part' }, h('h2', {}, 'Login baru'),
    h('div', {}, h('label', { class: 'check' }, box, 'Tawarkan menyimpan setelah saya masuk ke sebuah situs'),
      h('p', { class: 'hint' }, 'Tawarannya muncul sebagai tanda + di ikon BitWizard. Untuk ini ekstensi harus boleh membaca semua situs. '
        + 'Tanpa ini pun login baru bisa disimpan: ketik di situsnya, lalu buka popup sebelum menekan tombol masuk.')));
}

let changes = 0; // how often the vault was locked or unlocked while this page is open

async function settingsPage(fresh = false) {
  const before = changes;
  const status = await ask('status');
  if (!status.signed_in) {
    signInPage(status);
    return;
  }
  const reachable = await chrome.permissions.contains(accessTo(status.server));
  const { isOnToolbar = true } = await chrome.action.getUserSettings?.() ?? {};
  const keys = await shortcuts();
  if (changes !== before) {
    await settingsPage(fresh);
    return;
  }
  root.replaceChildren(h('main', { class: 'paper' }, h('article', {},
    h('h1', { tabindex: '-1' }, fresh ? 'Ekstensi tersambung' : 'Setelan ekstensi'),
    !reachable && h('div', { class: 'warning' }, h('p', {}, 'Browser tidak lagi mengizinkan ekstensi menghubungi server, jadi perubahan dari perangkat lain tidak masuk ke sini.'),
      button('Izinkan', async () => {
        await chrome.permissions.request(accessTo(status.server));
        await settingsPage();
      }, { class: 'quiet' })),
    !isOnToolbar && h('p', { class: 'warning' }, 'Ikon BitWizard masih tersembunyi. Klik ikon puzzle di toolbar, lalu sematkan BitWizard.'),
    h('dl', { class: 'lines' },
      line('Server', h('a', { href: status.server, target: '_blank', rel: 'noopener' }, status.server.replace('https://', ''))),
      line('Akun', status.email),
      line('Vault', status.unlocked ? 'Terbuka. Terkunci sendiri setelah 15 menit tidak dipakai, saat layar dikunci, dan saat browser ditutup.' : 'Terkunci. Buka lewat ikon BitWizard.'),
      line('Tersinkron', status.synced_at ? formatTime(status.synced_at) : 'Belum sejak browser dibuka', status.unlocked && button('Sinkronkan', async () => {
        await ask('sync');
        await settingsPage();
      }, { class: 'quiet' }))),
    keys,
    offering(status),
    h('section', { class: 'part' }, h('h2', {}, 'Keluar'),
      h('p', {}, 'Salinan vault yang terenkripsi dihapus dari browser ini. Item di server tetap ada.'),
      h('div', { class: 'actions' }, button('Keluar dari browser ini', async () => {
        const known = await ask('signOut');
        await settingsPage();
        if (!known) notify('Sudah keluar di sini, tetapi server belum tahu. Cabut perangkat ini lewat web vault, di Akun, Perangkat.');
      }, { class: 'plain danger' }))))));
  root.querySelector('h1').focus();
}

chrome.storage.session.onChanged.addListener(({ unlocked }) => {
  if (!unlocked || Boolean(unlocked.newValue) === Boolean(unlocked.oldValue)) return;
  changes++;
  if (root.querySelector('.paper')) settingsPage();
});

settingsPage().catch((err) => cover(h('p', { class: 'lead' }, say(err))));
