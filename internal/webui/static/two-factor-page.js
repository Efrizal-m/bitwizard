// Two-factor sign-in: passkeys and an authenticator app, and the recovery codes for the day
// when neither is at hand.
import { h, field, formatClock, formatDay, formatTime } from './dom.js';
import { codeField, form, passwordField } from './forms.js';
import { WRONG_CODE } from './messages.js';
import { createPasskey, passkeysWork, stopAsking, usePasskey } from './passkeys.js';
import { qrCode } from './qr-code.js';
import { copyButton } from './secrets.js';

const FEW = 2;
const MOST = 8; // passkeys

const grouped = (text) => text.match(/.{1,4}/g).join(' ');
const button = (label, onclick, look = 'plain', name = undefined) => h('button', { type: 'button', class: look, onclick, 'aria-label': name }, label);

const add = (page, ...content) => page.append(...content.filter(Boolean));

/** Puts another step on the page. */
function turnTo(app, page, title, ...content) {
  page.replaceChildren(h('h1', { tabindex: '-1' }, title));
  add(page, ...content);
  page.querySelector('h1').focus();
  app.toTop();
}

function recoveryCodes(app, page, codes) {
  turnTo(app, page, 'Kode pemulihan',
    h('p', { class: 'lead' }, 'Kalau HP atau passkey-mu hilang, salah satu kode ini menggantikannya saat masuk. Setiap kode hanya berlaku sekali.'),
    h('ol', { class: 'codes', translate: 'no' }, codes.map((code) => h('li', {}, code))),
    h('p', { class: 'warning' }, 'Tulis di kertas dan simpan bersama catatan master password. Kode ini tidak akan ditampilkan lagi.'),
    h('div', { class: 'actions' },
      button('Sudah saya catat', () => app.reroute(), 'solid'),
      button('Salin semua', () => app.copy('Kode pemulihan', codes.join('\n')))));
}

/** Whether one of the passkeys can be used on this page. */
const worksHere = ({ passkeys }) => passkeysWork() && passkeys.some(({ origin }) => origin === location.origin);

/**
 * The second factor for a change, next to the master password. Returns the fields that it
 * needs, the button that changes over between a passkey and a code, and a function that gets
 * it. As long as two-factor sign-in is off, there is nothing to it.
 */
function secondFactor(app, status, password, { codes = true } = {}) {
  if (!status.enabled) return { rows: [], extra: [], get: async () => ({}) };
  const here = worksHere(status);
  const code = codeField('Kode verifikasi', { hint: status.app ? 'Dari aplikasi autentikator, atau salah satu kode pemulihan.'
    : 'Salah satu kode pemulihan, atau kode yang kamu buat di halaman ini di perangkat lain.' });
  code.input.removeAttribute('inputmode'); // recovery codes have letters
  const place = h('div', { hidden: here }, here ? [] : code.row);
  const other = button('Pakai kode', () => {
    place.hidden = !place.hidden;
    place.replaceChildren(...(place.hidden ? [] : [code.row])); // a field that is not there cannot be missing
    other.textContent = place.hidden ? 'Pakai kode' : 'Pakai passkey';
    stopAsking();
    if (!place.hidden) code.input.focus();
  });
  let request = null; // good for one answer, so it stays if the browser's question was dismissed
  return {
    rows: [place],
    extra: here && codes ? [other] : [],
    async get() {
      if (!place.hidden) return { code: code.input.value };
      request ??= await app.call('askPasskey', { password: password.input.value });
      const passkey = await usePasskey(request);
      request = null;
      return { passkey };
    },
  };
}

/** A step that takes both factors, and then does something with them. */
function confirmStep(app, page, status, { title, intro, fields = [], submit, working, danger, errors, codes, action }) {
  const password = passwordField('Master password');
  const second = secondFactor(app, status, password, { codes });
  turnTo(app, page, title, intro && h('p', { class: 'lead' }, intro), form({
    fields: [...fields, password.row, ...second.rows], submit, working, danger, errors: { ...!status.app && { totp_invalid: WRONG_CODE }, ...errors },
    action: () => action(async () => ({ password: password.input.value, ...await second.get() })),
    extra: [...second.extra, button('Batal', () => app.reroute())],
  }));
  password.input.focus();
}

// ---- adding ----

function addPasskey(app, page, status) {
  const name = field('Nama', { required: true, maxlength: 60, value: app.device }, { hint: 'Supaya nanti kamu tahu ini passkey yang mana.' });
  let request = null; // the same goes for this one
  confirmStep(app, page, status, {
    title: 'Buat passkey',
    intro: `${worksHere(status) ? 'Browser bertanya dua kali: konfirmasi dulu dengan passkey yang sudah ada, lalu buat yang baru.'
      : 'Browser akan meminta sidik jari, wajah, atau PIN perangkatmu.'} Passkey ini hanya berlaku untuk web vault di ${location.host}.`,
    fields: [name.row], submit: 'Buat passkey', working: 'Menunggu\u2026',
    async action(proof) {
      request ??= await app.call('newPasskey', await proof());
      const made = await createPasskey(request);
      request = null;
      const codes = await app.call('addPasskey', { made: { ...made, name: name.input.value } });
      if (codes.length) {
        recoveryCodes(app, page, codes);
        return;
      }
      app.notify(`Passkey ${name.input.value} sudah bisa dipakai.`);
      app.reroute();
    },
  });
}

async function addApp(app, page, status) {
  const made = await app.call('newTwoFactorSecret');
  const code = codeField('Kode', { hint: 'Enam angka yang sekarang tampil di aplikasi.' });
  const password = passwordField('Master password');
  const second = secondFactor(app, status, password);
  turnTo(app, page, 'Pasang di aplikasi',
    h('p', { class: 'lead' }, 'Pindai kode ini dengan aplikasi autentikator, misalnya Google Authenticator, Aegis, atau 2FAS.'),
    h('div', { class: 'enrol' }, qrCode(made.qr, 'Kode QR untuk aplikasi autentikator'),
      h('div', {},
        h('p', {}, 'Sedang memakai HP itu sendiri? ', h('a', { href: made.url }, 'Buka di aplikasi autentikator'), ', atau masukkan kunci ini dengan tangan:'),
        h('p', { class: 'code key', translate: 'no' }, grouped(made.text)),
        copyButton(app, 'Kunci', made.text))),
    form({
      fields: [code.row, password.row, ...second.rows], submit: 'Aktifkan', working: 'Memeriksa\u2026',
      errors: { totp_invalid: 'Kode tidak cocok. Pastikan jam HP-mu diatur otomatis, lalu masukkan kode yang sedang tampil.' },
      extra: [...second.extra, button('Batal', () => app.reroute())],
      async action() {
        const codes = await app.call('enableTwoFactor', {
          secret: made.secret, code: code.input.value, password: password.input.value, proof: await second.get(),
        });
        if (codes.length) {
          recoveryCodes(app, page, codes);
          return;
        }
        app.notify('Aplikasi autentikator sudah bisa dipakai.');
        app.reroute();
      },
    }));
}

// ---- what there is, and what can be done about it ----

const row = (name, text, ...tools) => h('li', {}, h('div', {}, h('strong', {}, name), h('p', { class: 'hint' }, text)), tools);
const noPasskeysHere = 'Butuh HTTPS dan alamat yang punya nama, misalnya alamat Tailscale-mu. Di alamat ini belum bisa.';

function whenOff(app, page, status) {
  add(page,
    h('p', { class: 'lead' }, 'Saat masuk dari perangkat baru, master password saja tidak cukup lagi. Kamu juga perlu passkey, atau kode dari aplikasi di HP.'),
    h('p', { class: 'hint' }, 'Perangkat yang sudah masuk tetap dibuka dengan master password saja.'),
    h('ul', { class: 'devices' },
      row('Passkey', passkeysWork() ? 'Cukup sidik jari, wajah, atau PIN perangkatmu. Hanya untuk web vault, di alamat ini.' : noPasskeysHere,
        passkeysWork() && button('Buat', () => addPasskey(app, page, status), 'solid', 'Buat passkey')),
      row('Aplikasi autentikator', 'Enam angka yang berganti setiap 30 detik. Berlaku di mana saja, juga di ekstensi dan bwz.',
        button('Pasang', () => addApp(app, page, status).catch(app.report), 'solid', 'Pasang aplikasi autentikator'))),
    h('p', { class: 'hint' }, 'Keduanya boleh dipakai bersama. Yang lain bisa ditambah kapan saja.'));
}

function whenOn(app, page, status) {
  const { app: hasApp, passkeys, recovery_codes_left: left } = status;
  const last = passkeys.length + (hasApp ? 1 : 0) === 1;
  const lastWarning = 'Ini satu-satunya langkah kedua yang ada. Tanpa itu, verifikasi dua langkah mati dan kode pemulihannya tidak berlaku lagi.';
  const step = (options) => () => confirmStep(app, page, status, options);
  const done = (text) => {
    app.notify(text);
    app.reroute();
  };

  const removePasskey = ({ id, name }) => step({
    title: `Hapus passkey ${name}?`,
    intro: last ? lastWarning : 'Passkey ini tidak bisa dipakai untuk masuk lagi. Perangkat yang sudah masuk tidak ikut keluar.',
    submit: 'Hapus', working: 'Menghapus\u2026', danger: true,
    async action(proof) {
      await app.call('removePasskey', { id, ...await proof() });
      done(`Passkey ${name} dihapus. Hapus juga dari pengelola password di perangkatnya.`);
    },
  });
  const about = ({ origin, created_at: made, used_at: used }) => [
    `Passkey${origin === location.origin ? '' : ` untuk ${new URL(origin).host}`}. Dibuat ${formatDay(made)}, `,
    used ? `terakhir dipakai ${formatTime(used)}.` : 'belum pernah dipakai.',
  ];

  add(page,
    h('p', { class: 'lead' }, 'Aktif. Masuk dari perangkat baru memerlukan salah satu dari ini, selain master password.'),
    h('ul', { class: 'devices' },
      passkeys.map((passkey) => row(passkey.name, about(passkey), button('Hapus', removePasskey(passkey), 'plain', `Hapus passkey ${passkey.name}`))),
      hasApp && row('Aplikasi autentikator', 'Enam angka yang berganti setiap 30 detik.', button('Lepas', step({
        title: 'Lepas aplikasi autentikator?', intro: last ? lastWarning : 'Kode dari aplikasi itu tidak berlaku lagi.',
        submit: 'Lepas', working: 'Melepas\u2026', danger: true,
        async action(proof) {
          await app.call('removeApp', await proof());
          done('Aplikasi autentikator dilepas.');
        },
      }), 'plain', 'Lepas aplikasi autentikator'))),
    h('div', { class: 'actions' },
      passkeysWork() && passkeys.length < MOST && button('Tambah passkey', () => addPasskey(app, page, status)),
      !hasApp && button('Pasang aplikasi autentikator', () => addApp(app, page, status).catch(app.report))),
    !passkeysWork() && h('p', { class: 'hint' }, `Passkey: ${noPasskeysHere}`));

  if (worksHere(status)) {
    add(page, h('h2', {}, 'Masuk di tempat lain'),
      h('p', {}, 'Ekstensi, bwz, dan perangkat yang tidak menyimpan passkey-mu bisa masuk dengan kode sekali pakai.'),
      h('div', { class: 'actions' }, button('Buat kode', step({
        title: 'Kode untuk masuk di tempat lain', intro: 'Buktikan dengan passkey di sini, lalu pakai kodenya di sana sebagai kode verifikasi.',
        submit: 'Buat kode', working: 'Membuat\u2026', codes: false,
        async action(proof) {
          const { code, expires_at: until } = await app.call('signInCode', await proof());
          turnTo(app, page, 'Kode untuk masuk di tempat lain',
            h('p', { class: 'usercode' }, h('strong', { class: 'code', translate: 'no' }, code)),
            h('p', {}, `Berlaku untuk satu kali masuk, sampai pukul ${formatClock(until)}.`),
            h('p', { class: 'warning' }, 'Hanya untuk kamu sendiri. BitWizard tidak pernah meminta kode ini lewat telepon atau pesan.'),
            h('div', { class: 'actions' }, button('Selesai', () => app.reroute(), 'solid')));
        },
      }))));
  }

  add(page, h('h2', {}, 'Kode pemulihan'),
    h('p', left <= FEW ? { class: 'warning' } : {}, left
      ? `Tersisa ${left} kode pemulihan.${left <= FEW ? ' Buat yang baru sebelum habis.' : ''}`
      : 'Kode pemulihan sudah habis. Buat yang baru, supaya kamu tetap bisa masuk kalau HP atau passkey-mu hilang.'),
    h('div', { class: 'actions' },
      button('Buat kode pemulihan baru', step({
        title: 'Buat kode pemulihan baru', intro: 'Kode yang lama langsung tidak berlaku lagi.', submit: 'Buat kode baru', working: 'Membuat\u2026',
        async action(proof) {
          recoveryCodes(app, page, await app.call('newRecoveryCodes', await proof()));
        },
      }))),
    h('div', { class: 'actions' }, button('Matikan verifikasi dua langkah', step({
      title: 'Matikan verifikasi dua langkah?', intro: 'Semua passkey dan aplikasi autentikator dilepas. Setelah itu, siapa pun yang tahu master password-mu bisa masuk.',
      submit: 'Matikan', working: 'Mematikan\u2026', danger: true,
      async action(proof) {
        await app.call('disableTwoFactor', await proof());
        done('Verifikasi dua langkah dimatikan.');
      },
    }), 'plain danger')));
}

export async function twoFactorPage(app) {
  const status = await app.call('twoFactor');
  const page = h('article', {}, h('h1', { tabindex: '-1' }, 'Verifikasi dua langkah'));
  (status.enabled ? whenOn : whenOff)(app, page, status);
  return page;
}
