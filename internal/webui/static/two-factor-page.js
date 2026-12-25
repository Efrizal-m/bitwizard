// Two-factor sign-in: switching it on with an authenticator app, and the recovery codes.
import { h } from './dom.js';
import { codeField, form, passwordField } from './forms.js';
import { copyButton } from './secrets.js';

const SVG = 'http://www.w3.org/2000/svg';
const FEW = 2;

/** Draws a QR code, always dark on white, because scanners expect that. */
function qrCode(rows) {
  const margin = 4;
  const size = rows.length + 2 * margin;
  const make = (tag, attributes) => {
    const el = document.createElementNS(SVG, tag);
    for (const [name, value] of Object.entries(attributes)) el.setAttribute(name, value);
    return el;
  };
  const path = rows.flatMap((row, y) => [...row.matchAll(/1+/g)]
    .map((run) => `M${run.index + margin} ${y + margin}h${run[0].length}v1h-${run[0].length}z`)).join('');
  const svg = make('svg', { viewBox: `0 0 ${size} ${size}`, class: 'qr', role: 'img', 'aria-label': 'Kode QR untuk aplikasi autentikator' });
  svg.append(make('rect', { width: size, height: size, fill: '#fff' }), make('path', { d: path, fill: '#000' }));
  return svg;
}

const grouped = (text) => text.match(/.{1,4}/g).join(' ');

function recoveryCodes(app, page, codes) {
  page.replaceChildren(
    h('h1', { tabindex: '-1' }, 'Kode pemulihan'),
    h('p', { class: 'lead' }, 'Kalau HP-mu hilang, salah satu kode ini menggantikan kode dari aplikasi. Setiap kode hanya berlaku sekali.'),
    h('ol', { class: 'codes', translate: 'no' }, codes.map((code) => h('li', {}, code))),
    h('p', { class: 'warning' }, 'Tulis di kertas dan simpan bersama catatan master password. Kode ini tidak akan ditampilkan lagi.'),
    h('div', { class: 'actions' },
      h('button', { type: 'button', class: 'solid', onclick: () => app.reroute() }, 'Sudah saya catat'),
      h('button', { type: 'button', class: 'plain', onclick: () => app.copy('Kode pemulihan', codes.join('\n')) }, 'Salin semua')));
  page.querySelector('h1').focus();
  app.toTop();
}

function whenOff(app, page) {
  async function start() {
    const made = await app.call('newTwoFactorSecret');
    const code = codeField('Kode', { hint: 'Enam angka yang sekarang tampil di aplikasi.' });
    const password = passwordField('Master password');
    page.replaceChildren(
      h('h1', { tabindex: '-1' }, 'Pasang di aplikasi'),
      h('p', { class: 'lead' }, 'Pindai kode ini dengan aplikasi autentikator, misalnya Google Authenticator, Aegis, atau 2FAS.'),
      h('div', { class: 'enrol' }, qrCode(made.qr),
        h('div', {},
          h('p', {}, 'Sedang memakai HP itu sendiri? ', h('a', { href: made.url }, 'Buka di aplikasi autentikator'), ', atau masukkan kunci ini dengan tangan:'),
          h('p', { class: 'code key', translate: 'no' }, grouped(made.text)),
          copyButton(app, 'Kunci', made.text))),
      form({
        fields: [code.row, password.row], submit: 'Aktifkan', working: 'Memeriksa\u2026',
        errors: { totp_invalid: 'Kode tidak cocok. Pastikan jam HP-mu diatur otomatis, lalu masukkan kode yang sedang tampil.' },
        extra: h('button', { type: 'button', class: 'plain', onclick: () => app.reroute() }, 'Batal'),
        async action() {
          const codes = await app.call('enableTwoFactor', { secret: made.secret, code: code.input.value, password: password.input.value });
          recoveryCodes(app, page, codes);
        },
      }));
    page.querySelector('h1').focus();
    app.toTop();
  }
  page.append(
    h('p', { class: 'lead' }, 'Saat masuk dari perangkat baru, kamu juga harus memasukkan kode dari aplikasi di HP. Orang yang tahu master password-mu saja jadi tidak bisa masuk.'),
    h('p', { class: 'hint' }, 'Perangkat yang sudah masuk tetap dibuka dengan master password saja.'),
    h('div', { class: 'actions' }, h('button', { type: 'button', class: 'solid', onclick: () => start().catch(app.report) }, 'Aktifkan')));
}

function whenOn(app, page, left) {
  const place = h('div', { class: 'actions' });
  // Both changes ask for the same two things.
  const ask = (submit, working, danger, action) => {
    const password = passwordField('Master password');
    const code = codeField('Kode verifikasi', { hint: 'Dari aplikasi autentikator, atau salah satu kode pemulihan.' });
    code.input.removeAttribute('inputmode');
    const body = form({
      fields: [password.row, code.row], submit, working, danger,
      action: () => action({ password: password.input.value, code: code.input.value }),
      extra: h('button', { type: 'button', class: 'plain', onclick: () => app.reroute() }, 'Batal'),
    });
    place.replaceWith(body);
    password.input.focus();
  };
  place.append(
    h('button', { type: 'button', class: 'plain', onclick: () => ask('Buat kode baru', 'Membuat\u2026', false, async (proof) => {
      recoveryCodes(app, page, await app.call('newRecoveryCodes', proof));
    }) }, 'Buat kode pemulihan baru'),
    h('button', { type: 'button', class: 'plain danger', onclick: () => ask('Matikan', 'Mematikan\u2026', true, async (proof) => {
      await app.call('disableTwoFactor', proof);
      app.notify('Verifikasi dua langkah dimatikan.');
      app.reroute();
    }) }, 'Matikan'));
  page.append(
    h('p', { class: 'lead' }, 'Aktif. Masuk dari perangkat baru memerlukan kode dari aplikasi autentikator.'),
    h('p', left <= FEW ? { class: 'warning' } : {}, left
      ? `Tersisa ${left} kode pemulihan.${left <= FEW ? ' Buat yang baru sebelum habis.' : ''}`
      : 'Kode pemulihan sudah habis. Buat yang baru, supaya kamu tetap bisa masuk kalau HP-mu hilang.'),
    place);
}

export async function twoFactorPage(app) {
  const { enabled, recovery_codes_left: left } = await app.call('twoFactor');
  const page = h('article', {}, h('h1', { tabindex: '-1' }, 'Verifikasi dua langkah'));
  if (enabled) whenOn(app, page, left);
  else whenOff(app, page);
  return page;
}
