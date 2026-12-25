// The passwords that an item had before, crossed out as they would be on paper.
import { h, busy, confirmDialog, formatTime } from './dom.js';
import { hiddenSecret } from './secrets.js';

export function formerPasswords(app, entry) {
  const row = ({ password, replaced_at: at }) => {
    const when = at ? `Diganti ${formatTime(at)}` : 'Tanggalnya tidak diketahui';
    const name = at ? `password yang diganti ${formatTime(at)}` : 'password lama';
    const { value, buttons } = hiddenSecret(app, 'Password lama', password, name);
    const again = !entry.deleted_at && h('button', {
      type: 'button', class: 'quiet', 'aria-label': `Pakai lagi ${name}`,
      onclick: () => busy(again, null, () => app.putBack(entry, password), app.report),
    }, 'Pakai lagi');
    return h('li', {}, h('div', { class: 'was' }, value, h('p', { class: 'hint' }, when)), h('div', { class: 'tools' }, buttons, again));
  };

  const forget = app.forgetHistory && !entry.deleted_at && h('button', {
    type: 'button', class: 'quiet danger',
    async onclick() {
      const sure = await confirmDialog({
        title: `Hapus password lama ${entry.name}?`, body: 'Password yang dipakai sekarang tidak berubah. Yang lama tidak bisa dikembalikan lagi.',
        action: 'Hapus password lama', danger: true,
      });
      if (sure) await busy(forget, null, () => app.forgetHistory(entry), app.report);
    },
  }, 'Hapus semuanya');

  return h('details', { class: 'past' }, h('summary', {}, `${entry.history.length} tersimpan`), h('ol', {}, entry.history.map(row)), forget);
}
