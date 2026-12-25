// The left page: search, filters, the ruled list, and the index tabs on its edge.
import { h, formatDay, formatSize, formatTime } from './dom.js';
import { kinds } from './kinds.js';

const collator = new Intl.Collator('id', { sensitivity: 'base', numeric: true });

/** The index letter an item is filed under; everything that is not a letter goes to #. */
function letterOf(name) {
  const first = name.trim().normalize('NFD')[0]?.toUpperCase() ?? '#';
  return first >= 'A' && first <= 'Z' ? first : '#';
}

function hostOf(uri) {
  try {
    return new URL(/^[a-z][a-z0-9+.-]*:/i.test(uri) ? uri : `https://${uri}`).host || uri;
  } catch {
    return uri;
  }
}

export function createIndex(app) {
  let filter = 'all';
  let rows = [];

  const search = h('input', {
    type: 'search', id: 'search', placeholder: 'Cari nama, username, situs, atau tag', autocomplete: 'off',
    'aria-label': 'Cari', spellcheck: 'false', enterkeyhint: 'search', oninput: render,
    onkeydown(event) {
      if (event.key === 'Escape') {
        search.value = '';
        render();
      } else if (event.key === 'ArrowDown') {
        event.preventDefault();
        list.querySelector('a')?.focus();
      }
    },
  });
  const filters = h('div', { class: 'filters', role: 'group', 'aria-label': 'Saring daftar' });
  const list = h('ol', { class: 'entries' });
  const message = h('div', { class: 'empty' });
  const alerts = h('div', { class: 'alerts' });
  const foot = h('p', { class: 'foot' });
  const tabs = h('nav', { class: 'tabs', 'aria-label': 'Indeks huruf' });
  const page = h('section', { class: 'page index', 'aria-label': 'Daftar item', onscroll: markTab },
    h('h1', { class: 'offscreen' }, 'Daftar item'), filters, alerts, message, list, foot);

  // Up and down move through the list like a menu.
  list.addEventListener('keydown', (event) => {
    const step = { ArrowDown: 1, ArrowUp: -1 }[event.key];
    if (!step || !event.target.matches('a')) return;
    event.preventDefault();
    const links = [...list.querySelectorAll('a')];
    const next = links[links.indexOf(event.target) + step];
    (next ?? (step < 0 ? search : event.target)).focus();
  });

  function visible() {
    const query = search.value.trim().toLowerCase();
    return app.items.filter((item) => {
      if ((filter === 'trash') !== Boolean(item.deleted_at)) return false;
      if (filter === 'favorite' && !item.favorite) return false;
      if (filter === 'files' && !item.files) return false;
      if (filter.startsWith('type:') && item.type !== filter.slice(5)) return false;
      if (filter.startsWith('tag:') && !(item.tags ?? []).includes(filter.slice(4))) return false;
      return !query || [item.name, item.detail, ...(item.uris ?? []), ...(item.tags ?? [])]
        .some((text) => text.toLowerCase().includes(query));
    }).map((item) => ({ item, letter: letterOf(item.name) }))
      .sort((a, b) => (a.letter < b.letter ? -1 : a.letter > b.letter ? 1 : collator.compare(a.item.name, b.item.name)));
  }

  function renderFilters() {
    const live = app.items.filter((item) => !item.deleted_at);
    const tags = [...new Set(live.flatMap((item) => item.tags ?? []))].sort(collator.compare);
    const some = (type, label) => (live.some((item) => item.type === type) ? [[`type:${type}`, label]] : []);
    const options = [['all', 'Semua'], ['favorite', 'Favorit'], ['type:note', 'Catatan'], ...some('card', 'Kartu'), ...some('identity', 'Identitas'),
      ...(live.some((item) => item.files) ? [['files', 'Lampiran']] : []), ['trash', 'Sampah'],
      ...tags.map((tag) => [`tag:${tag}`, `#${tag}`])];
    if (!options.some(([value]) => value === filter)) filter = 'all';
    filters.replaceChildren(...options.map(([value, label]) => h('button', {
      type: 'button', 'aria-pressed': String(filter === value),
      onclick() { filter = value; render(); page.scrollTop = 0; },
    }, label)));
  }

  function emptyMessage() {
    if (search.value.trim()) {
      return [h('p', {}, `Tidak ada yang cocok dengan \u201c${search.value.trim()}\u201d.`),
        h('button', { type: 'button', class: 'plain', onclick() { search.value = ''; render(); search.focus(); } }, 'Hapus pencarian')];
    }
    if (filter === 'trash') return [h('p', {}, 'Sampah kosong.')];
    if (filter !== 'all') return [h('p', {}, 'Belum ada item di sini.')];
    return [h('p', {}, 'Belum ada item. Mulai dari login yang paling sering kamu pakai, atau pindahkan semuanya dari password manager lama.'),
      h('div', { class: 'actions' }, h('a', { class: 'solid', href: '#/new' }, 'Tambah item'), h('a', { class: 'plain', href: '#/account/import' }, 'Impor'))];
  }

  function row({ item, letter }, i) {
    const detail = (filter === 'files' && `${item.files} file, ${formatSize(item.files_size)}`)
      || item.detail || (item.type === 'login' ? hostOf(item.uris?.[0] ?? '') || 'Tanpa username' : kinds[item.type].label);
    return h('li', {},
      h('span', { class: 'letter', 'aria-hidden': 'true' }, i === 0 || rows[i - 1].letter !== letter ? letter : ''),
      h('a', { href: `#/item/${item.id}`, 'data-id': item.id },
        h('span', { class: item.favorite ? 'name marked' : 'name' }, item.name),
        h('span', { class: 'detail' }, detail)),
      item.has_secret && !item.deleted_at && h('button', {
        type: 'button', class: 'quiet', 'aria-label': `Salin ${item.type === 'card' ? 'nomor kartu' : 'password'} ${item.name}`,
        onclick: () => app.copyQuick(item),
      }, 'Salin'));
  }

  function render() {
    renderFilters();
    page.style.scrollPaddingTop = `${filters.offsetHeight}px`; // rows stop below the sticky filters
    rows = visible();
    list.replaceChildren(...rows.map(row));
    message.replaceChildren(...(rows.length ? [] : emptyMessage()));
    foot.replaceChildren(
      filter === 'files' ? `Lampiran di seluruh vault, juga yang di sampah: ${formatSize(app.items.reduce((sum, item) => sum + item.files_size, 0))} dari 50 MB. ` : '',
      app.broken ? h('strong', {}, `${app.broken} item tidak bisa dibuka karena datanya rusak atau diubah. `) : '',
      ...(app.detached ? [`Salinan dari ${formatTime(app.syncedAt)}.`] : [`Tersinkron ${formatTime(app.syncedAt)}. `,
        h('button', { type: 'button', class: 'quiet', onclick: () => app.refresh(true) }, 'Sinkronkan')]));
    const letters = [...new Set(rows.map((r) => r.letter))];
    tabs.replaceChildren(...(letters.length < 2 ? [] : letters).map((letter) => h('button', {
      type: 'button', 'data-letter': letter, 'aria-label': `Ke huruf ${letter}`,
      onclick() { list.children[rows.findIndex((r) => r.letter === letter)].scrollIntoView({ block: 'start' }); },
    }, letter)));
    renderAlerts();
    select(app.route?.id);
    markTab();
  }

  /**
   * Warns when backups or notifications fail or the server has lost something, because
   * nobody goes to look for that. Without a backup outside the server there is a quieter
   * reminder below the list, once there is something to lose.
   */
  function renderAlerts() {
    const { backup } = app;
    const silent = app.channels?.channels.find((c) => c.problem);
    const alert = (text, href) => h('div', { class: 'alert' }, h('span', {}, text), h('a', { class: 'quiet', href }, 'Periksa'));
    alerts.replaceChildren(...[
      !app.detached && app.stored?.missing && alert(`${app.stored.missing} item di perangkat ini tidak ada di server.`, '#/account/offline'),
      backup?.problem && alert(backup.problem_since ? `Backup gagal sejak ${formatDay(backup.problem_since)}.` : 'Backup belum berjalan.', '#/account/backup'),
      silent && alert(`Notifikasi gagal terkirim sejak ${formatDay(silent.problem_since)}.`, '#/account/notify'),
    ].filter(Boolean));
    foot.querySelector('.reminder')?.remove();
    if (backup && !backup.problem && !backup.drive.connected && app.items.length) {
      foot.append(h('span', { class: 'reminder' }, 'Backup hanya ada di server ini. ', h('a', { class: 'quiet', href: '#/account/backup' }, 'Atur')));
    }
  }

  /** Marks the open item in the list. */
  function select(id) {
    for (const link of list.querySelectorAll('a')) {
      if (link.dataset.id === id) link.setAttribute('aria-current', 'true');
      else link.removeAttribute('aria-current');
    }
  }

  /** Marks the tab of the first item in view. */
  function markTab() {
    const top = filters.getBoundingClientRect().bottom + 2;
    const i = [...list.children].findIndex((li) => li.getBoundingClientRect().bottom > top);
    for (const tab of tabs.children) {
      if (tab.dataset.letter === rows[i]?.letter) tab.setAttribute('aria-current', 'true');
      else tab.removeAttribute('aria-current');
    }
  }

  return { search, page, tabs, render, renderAlerts, select };
}
