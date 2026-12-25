// The server's backups: when, where, and whether they can be opened.
import { h, busy, formatDay, formatSize, formatTime } from './dom.js';
import { explain } from './messages.js';
import { fileField, form, passwordField, saveFile, textField } from './forms.js';
import { copyButton } from './secrets.js';

const GUIDE = 'https://github.com/Efrizal-m/bitwizard/blob/main/docs/backup.md';
const POLL_EVERY = 3000;

const outside = (href, label) => h('a', { href, target: '_blank', rel: 'noopener noreferrer' }, label);

export async function backupPage(app) {
  const page = h('article', {}, h('h1', { tabindex: '-1' }, 'Backup'));
  const summary = h('div', { class: 'part' });
  const drive = h('div', { class: 'part' });
  page.append(
    h('p', { class: 'lead' }, 'Server menulis satu file terenkripsi per hari, dan memperbaruinya paling lambat satu jam setelah ada perubahan. File itu hanya bisa dibuka dengan master password.'),
    summary, h('h2', {}, 'Google Drive'), drive, h('h2', {}, 'Periksa file backup'), checkFile(app));

  function show(status) {
    app.backup = status;
    app.showAlerts();
    showSummary(app, summary, status, show);
    showDrive(app, drive, status, show);
  }
  show(await app.call('backup'));
  return page;
}

function showSummary(app, place, status, show) {
  const row = (label, ...value) => h('div', { class: 'line' }, h('dt', {}, label), h('dd', {}, h('div', { class: 'value' }, ...value)));
  const { drive } = status;
  place.replaceChildren(
    h('dl', { class: 'lines' },
      row('Terakhir', status.last_at ? `${formatTime(status.last_at)} (${formatSize(status.size)})` : 'Belum ada'),
      row('Di luar server', drive.connected
        ? (drive.last_at ? `Google Drive, ${formatTime(drive.last_at)}` : 'Google Drive, belum ada yang diunggah')
        : 'Belum ada. Kalau server rusak, backup-nya ikut hilang.')),
    status.problem ? h('p', { class: 'problem' },
      status.problem_since ? `Gagal sejak ${formatDay(status.problem_since)}. ` : '', explain({ code: status.problem, message: status.problem_message })) : '',
    h('div', { class: 'actions' },
      h('button', {
        type: 'button', class: 'solid',
        onclick: (event) => busy(event.target, 'Membuat backup\u2026', async () => {
          const now = await app.call('backupNow');
          show(now);
          if (!now.problem) app.notify(now.drive.connected ? 'Backup tersimpan di server dan di Google Drive.' : 'Backup tersimpan di server.');
        }, app.report),
      }, 'Backup sekarang'),
      status.last_at ? h('button', {
        type: 'button', class: 'plain',
        onclick: (event) => busy(event.target, 'Mengunduh\u2026', async () => {
          const file = await app.call('latestBackup');
          saveFile(file.name, file.content);
        }, app.report),
      }, 'Unduh yang terakhir') : ''));
}

function showDrive(app, place, status, show) {
  const { drive } = status;
  if (drive.pending) {
    const { user_code: code, url, expires_at: until } = drive.pending;
    place.replaceChildren(
      h('p', {}, 'Buka ', outside(url, url.replace(/^https?:\/\/(www\.)?/, '')), ' di perangkat mana pun, masukkan kode ini, lalu setujui izinnya.'),
      h('div', { class: 'usercode' }, h('p', { class: 'code', translate: 'no' }, code), copyButton(app, 'Kode', code)),
      h('p', { class: 'hint' }, `Menunggu persetujuanmu di Google. Kode berlaku sampai ${formatTime(until)}.`));
    // Ask again for as long as this page stays open.
    setTimeout(async () => {
      if (!place.isConnected) return;
      try {
        const now = await app.call('backup');
        if (!now.drive.pending && now.drive.connected) app.notify('Google Drive terhubung. Backup pertama sedang diunggah.');
        show(now);
      } catch (err) {
        if (err.code === 'unreachable') showDrive(app, place, status, show);
        else app.report(err);
      }
    }, POLL_EVERY);
    return;
  }
  if (drive.connected) {
    const button = h('button', { type: 'button', class: 'plain', onclick() {
      const password = passwordField('Master password');
      button.replaceWith(form({
        fields: [password.row], submit: 'Putuskan', working: 'Memutuskan\u2026', danger: true,
        extra: h('button', { type: 'button', class: 'plain', onclick: () => showDrive(app, place, status, show) }, 'Batal'),
        async action() {
          await app.call('disconnectDrive', { password: password.input.value });
          show(await app.call('backup'));
          app.notify('Google Drive sudah diputuskan. File yang sudah ada di sana tidak dihapus.');
        },
      }));
      password.input.focus();
    } }, 'Putuskan Google Drive');
    place.replaceChildren(
      h('p', {}, drive.account ? `Terhubung sebagai ${drive.account}. ` : 'Terhubung. ',
        'File disimpan di folder BitWizard Backup selama 30 hari, atau lebih singkat kalau semuanya lebih dari 500 MB. Server hanya bisa mengakses file yang dibuatnya sendiri, bukan isi Drive-mu yang lain.'),
      h('div', { class: 'actions' }, button));
    return;
  }
  const id = textField('Client ID');
  const secret = passwordField('Client secret');
  const password = passwordField('Master password');
  place.replaceChildren(
    drive.problem ? h('p', { class: 'problem' }, explain({ code: drive.problem, message: drive.problem_message })) : '',
    h('p', {}, 'Untuk menghubungkannya, kamu perlu satu client OAuth dari akun Google-mu sendiri. Gratis dan cukup dibuat sekali. ',
      outside(GUIDE, 'Baca panduannya'), '.'),
    form({
      fields: [id.row, secret.row, password.row], submit: 'Hubungkan', working: 'Menghubungi Google\u2026',
      async action() {
        await app.call('connectDrive', { client_id: id.input.value, client_secret: secret.input.value, password: password.input.value });
        show(await app.call('backup'));
      },
    }));
}

/** Opens a backup in the browser, to know that it can be opened before it is needed. */
function checkFile(app) {
  const file = fileField('File');
  const password = passwordField('Master password');
  const result = h('p', { class: 'result', role: 'status' });
  return h('div', { class: 'part' },
    h('p', {}, 'Unduh file dari Google Drive sesekali dan pastikan isinya bisa dibuka. File dibaca di browser ini saja dan tidak mengubah apa pun.'),
    form({
      fields: [file.row, password.row], submit: 'Periksa', working: 'Membuka\u2026',
      errors: { wrong_password: 'Master password tidak cocok dengan backup ini, atau filenya rusak.', file_unknown: 'Ini bukan file backup BitWizard.' },
      async action() {
        result.textContent = '';
        const b = await app.vault.call('checkBackup', { password: password.input.value }, file.input.files[0]);
        const attached = b.files + b.files_broken;
        const bad = [[b.broken, 'item rusak'], [b.files_broken, 'lampiran rusak atau hilang']].filter(([n]) => n).map(([n, what]) => `${n} ${what}`);
        result.textContent = `Backup ${b.email} dari ${formatTime(b.created_at)}: ${b.items} item, dan ${b.trashed} di sampah`
          + `${attached ? `, dengan ${attached} lampiran` : ''}. ${bad.length ? `${bad.join(' dan ')}. Sisanya bisa dibuka.` : 'Semuanya bisa dibuka.'}`;
      },
    }), result);
}
