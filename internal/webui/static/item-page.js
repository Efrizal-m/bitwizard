// The right page while an item is open.
import { attachButton, fileList } from './attachments.js';
import { h, busy, confirmDialog, formatDate } from './dom.js';
import { remarksOn } from './health.js';
import { itemLines } from './item-lines.js';

const TRASH_DAYS = 30;

export function itemPage(app, entry) {
  const act = (label, work, props = {}) => {
    const button = h('button', { type: 'button', class: 'plain', ...props, onclick: () => busy(button, null, work, app.report) }, label);
    return button;
  };

  const actions = entry.deleted_at
    ? [
      act('Pulihkan', () => app.restore(entry), { class: 'solid' }),
      act('Hapus permanen', async () => {
        const sure = await confirmDialog({
          title: `Hapus ${entry.name} secara permanen?`,
          body: `Item ini ${entry.attachments ? 'dan lampirannya ' : ''}tidak bisa dikembalikan lagi, juga dari perangkat lain.`,
          action: 'Hapus permanen', danger: true,
        });
        if (sure) await app.purge(entry);
      }, { class: 'plain danger' }),
    ]
    : [
      h('a', { class: 'solid', href: `#/item/${entry.id}/edit` }, 'Ubah'),
      attachButton(app, entry),
      act(entry.favorite ? 'Hapus dari favorit' : 'Jadikan favorit', () => app.toggleFavorite(entry)),
      act('Buang ke sampah', () => app.trash(entry)),
    ];

  return h('article', {},
    h('h1', { tabindex: '-1' }, h('span', { class: entry.favorite ? 'marked' : null }, entry.name)),
    entry.deleted_at && h('p', { class: 'warning' },
      `Ada di sampah sejak ${formatDate(entry.deleted_at)}. Dihapus permanen pada ${formatDate(entry.deleted_at + TRASH_DAYS * 86_400_000)}.`),
    itemLines(app, entry, { remarks: remarksOn(app, entry), files: () => fileList(app, entry) }),
    h('div', { class: 'actions' }, actions));
}
