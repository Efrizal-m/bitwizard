// The right page for the account: devices, master password, signing out.
import { h, field, busy, confirmDialog, formatTime } from './dom.js';
import { explain } from './messages.js';
import { revealToggle } from './secrets.js';

function devices(app) {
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
  load().catch(app.report);
  return list;
}

function changePassword(app) {
  const secret = (label) => {
    const f = field(label, { type: 'password', required: true, spellcheck: 'false', autocapitalize: 'off' });
    f.input.after(revealToggle(f.input).button);
    return f;
  };
  const current = secret('Sekarang');
  const next = secret('Yang baru');
  const repeat = secret('Ulangi');
  const problem = h('p', { class: 'problem', role: 'alert', hidden: true });
  const button = h('button', { class: 'solid' }, 'Ganti master password');
  const form = h('form', {
    onsubmit(event) {
      event.preventDefault();
      problem.hidden = true;
      busy(button, 'Mengganti\u2026', async () => {
        if (next.input.value !== repeat.input.value) throw Object.assign(new Error(), { code: 'mismatch' });
        await app.vault.call('changePassword', { password: current.input.value, next: next.input.value });
        form.reset();
        app.notify('Master password sudah diganti. Perangkat lain sudah dikeluarkan.');
        app.reroute();
      }, (err) => {
        if (err.code === 'reset') return;
        problem.textContent = explain(err, {
          wrong_password: 'Master password yang sekarang salah.', unauthorized: 'Master password yang sekarang salah, atau sesi ini sudah berakhir.',
        });
        problem.hidden = false;
      });
    },
  }, current.row, next.row, repeat.row,
  h('p', { class: 'warning' }, 'Master password yang terlupa tidak bisa dipulihkan. Catat yang baru sebelum menggantinya.'),
  problem, h('div', { class: 'actions' }, button));
  return form;
}

export function accountPage(app) {
  const act = (label, title, body, method) => h('button', {
    type: 'button', class: 'plain',
    async onclick(event) {
      if (body && !await confirmDialog({ title, body, action: label })) return;
      busy(event.target, null, method, app.report);
    },
  }, label);
  return h('article', {},
    h('h1', { tabindex: '-1' }, 'Akun'),
    h('p', { class: 'lead' }, app.email),
    h('h2', {}, 'Perangkat yang masuk'),
    devices(app),
    h('div', { class: 'actions' },
      act('Keluar dari perangkat ini', null, null, () => app.signOut()),
      act('Keluarkan semua', 'Keluarkan semua perangkat?', 'Semua perangkat, termasuk yang ini, harus masuk lagi dengan master password.', () => app.signOutEverywhere())),
    h('h2', {}, 'Ganti master password'),
    changePassword(app));
}
