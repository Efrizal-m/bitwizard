// The account: a table of contents with the state of each part, and its shorter pages.
import { h, busy, confirmDialog, formatDay, formatTime } from './dom.js';
import { form, insistSame, passwordField } from './forms.js';
import { healthState } from './health.js';
import { notifyState } from './notify-page.js';
import { offlineState } from './offline-page.js';

/** The table of contents. Each line fills in its state once the server has answered. */
export function accountPage(app) {
  const line = (href, label, state) => {
    const value = h('span', { class: 'state' }, typeof state === 'string' ? state : '');
    if (typeof state !== 'string') {
      const show = ({ text, bad }) => {
        value.textContent = text;
        value.classList.toggle('bad', Boolean(bad));
      };
      state.then(show, (err) => (['unreachable', 'detached'].includes(err.code) ? show({ text: 'Perlu server' }) : app.report(err)));
    }
    return h('li', {}, h('a', { href: `#/account/${href}` }, h('span', { class: 'name' }, label), value));
  };
  const backup = app.refreshBackup().then((status) => {
    if (status.problem) return { text: status.problem_since ? `Gagal sejak ${formatDay(status.problem_since)}` : 'Belum berjalan', bad: true };
    if (!status.last_at) return { text: 'Belum ada' };
    return { text: status.drive.connected ? formatTime(status.last_at) : 'Hanya di server ini', bad: !status.drive.connected };
  });
  const channels = app.refreshChannels().then(notifyState);
  const twoFactor = app.call('twoFactor').then(({ enabled }) => ({ text: enabled ? 'Aktif' : 'Belum aktif' }));
  const devices = app.call('sessions').then((list) => ({ text: `${list.length} masuk` }));
  const offline = offlineState(app);
  const health = healthState(app); // takes the longest, so the others must not wait for it
  return h('article', {},
    h('h1', { tabindex: '-1' }, 'Akun'),
    h('p', { class: 'lead' }, app.email),
    h('ul', { class: 'contents' },
      line('health', 'Kesehatan password', health),
      line('2fa', 'Verifikasi dua langkah', twoFactor),
      line('backup', 'Backup', backup),
      line('notify', 'Notifikasi', channels),
      line('offline', 'Akses offline', offline),
      line('import', 'Impor', 'Dari Bitwarden atau browser'),
      line('export', 'Ekspor', 'Ke file'),
      line('devices', 'Perangkat', devices),
      line('password', 'Master password', 'Ganti')),
    h('div', { class: 'actions' }, h('button', {
      type: 'button', class: 'plain', onclick: (event) => busy(event.target, null, () => app.signOut(), app.report),
    }, 'Keluar dari perangkat ini')));
}

export async function devicesPage(app) {
  const list = h('ul', { class: 'devices' });
  async function load() {
    const sessions = await app.call('sessions');
    list.replaceChildren(...sessions.map((s) => h('li', {},
      h('div', {},
        h('strong', {}, s.device_name), s.current && h('span', { class: 'marked' }, 'perangkat ini'),
        h('p', { class: 'hint' }, `Terakhir aktif ${formatTime(s.last_seen_at)} dari ${s.ip}`)),
      !s.current && h('button', {
        type: 'button', class: 'plain',
        onclick: (event) => busy(event.target, null, async () => {
          await app.call('revoke', { id: s.id });
          await load();
          app.notify(`${s.device_name} sudah dikeluarkan.`);
        }, app.report),
      }, 'Keluarkan'))));
  }
  await load();
  return h('article', {},
    h('h1', { tabindex: '-1' }, 'Perangkat'),
    h('p', { class: 'lead' }, 'Perangkat yang sudah masuk hanya butuh master password untuk membuka vault. Keluarkan yang tidak kamu kenal, lalu ganti master password.'),
    list,
    h('div', { class: 'actions' }, h('button', {
      type: 'button', class: 'plain',
      async onclick(event) {
        const sure = await confirmDialog({
          title: 'Keluarkan semua perangkat?', body: 'Semua perangkat, termasuk yang ini, harus masuk lagi dengan master password.', action: 'Keluarkan semua',
        });
        if (sure) busy(event.target, null, () => app.signOutEverywhere(), app.report);
      },
    }, 'Keluarkan semua')));
}

export function passwordPage(app) {
  const current = passwordField('Sekarang');
  const next = passwordField('Yang baru');
  const repeat = passwordField('Ulangi');
  const body = form({
    fields: [current.row, next.row, repeat.row,
      h('p', { class: 'warning' }, 'Master password yang terlupa tidak bisa dipulihkan. Catat yang baru sebelum menggantinya. Backup yang lama tetap dibuka dengan master password lama.')],
    submit: 'Ganti master password', working: 'Mengganti\u2026',
    errors: { wrong_password: 'Master password yang sekarang salah.' },
    async action() {
      insistSame(next.input, repeat.input);
      await app.call('changePassword', { password: current.input.value, next: next.input.value });
      body.reset();
      app.notify('Master password sudah diganti. Perangkat lain sudah dikeluarkan.');
    },
  });
  return h('article', {}, h('h1', { tabindex: '-1' }, 'Ganti master password'), body);
}
