// How good the passwords in the vault are. The worker does the counting; what arrives here
// are the IDs of items and what is wrong with them.
import { h } from './dom.js';
import { explain } from './messages.js';

const reasons = {
  common: 'Termasuk password yang paling sering dipakai orang',
  personal: 'Dibuat dari nama situs atau username',
  word: 'Tersusun dari kata atau pola yang umum',
  pattern: 'Berupa pola, seperti 12345 atau qwerty',
  date: 'Berupa tanggal atau tahun',
  phone: 'Berupa nomor HP',
  short: 'Terlalu pendek',
};

const timesFound = (count) => `Ditemukan ${count.toLocaleString('id-ID')} kali`;

/** The IDs of all items whose password should be changed. */
const affected = (report) => new Set([...report.weak, ...report.leaked].map(({ id }) => id).concat(report.reused.flat()));

/** The state of the passwords in a few words, for the account's table of contents. */
export async function healthState(app) {
  const report = await app.call('health');
  const count = affected(report).size + (report.master ? 1 : 0);
  return count ? { text: `${count} perlu diganti`, bad: true } : { text: report.checked ? 'Baik' : 'Belum ada password' };
}

const nameOf = (app, id) => app.items.find((item) => item.id === id)?.name ?? '';
const linkTo = (app, id) => h('a', { href: `#/item/${id}` }, nameOf(app, id));

/** What is wrong with an item's password. It is filled in once the worker has looked. */
export function remarksOn(app, entry) {
  const place = h('ul', { class: 'remarks', hidden: true });
  if (!entry.password) return place;
  app.call('health').then(({ weak, reused, leaked }) => {
    const reason = weak.find(({ id }) => id === entry.id)?.reason;
    const others = reused.find((ids) => ids.includes(entry.id))?.filter((id) => id !== entry.id) ?? [];
    const leak = leaked.find(({ id }) => id === entry.id);
    const shown = others.slice(0, others.length > 4 ? 3 : 4).map((id) => linkTo(app, id));
    if (others.length > 4) shown.push(h('a', { href: '#/account/health' }, `${others.length - 3} lainnya`));
    const list = shown.flatMap((link, i) => [i === 0 ? '' : i < shown.length - 1 ? ', ' : ' dan ', link]);
    place.append(...[
      reason && h('li', {}, `Mudah ditebak. ${reasons[reason]}.`),
      others.length && h('li', {}, 'Dipakai juga di ', ...list, '.'),
      leak && h('li', {}, `Pernah bocor. ${timesFound(leak.count)}.`),
    ].filter(Boolean));
    place.hidden = !place.children.length;
  }, app.report);
  return place;
}

export async function healthPage(app) {
  const verdict = h('p', { class: 'lead' });
  const findings = h('div', { class: 'part' });
  const leaks = h('section', { class: 'part' });
  const page = h('article', {}, h('h1', { tabindex: '-1' }, 'Kesehatan password'), verdict, findings, leaks);

  const row = (id, state) => {
    const item = app.items.find((other) => other.id === id);
    return item && h('li', {}, h('a', { href: `#/item/${id}` },
      h('span', { class: 'who' }, h('span', { class: 'name' }, item.name), item.username && h('span', { class: 'detail' }, item.username)),
      state && h('span', { class: 'state' }, state)));
  };

  function show(report) {
    const { size } = affected(report);
    verdict.textContent = !report.checked ? 'Belum ada password di vault ini.'
      : size ? `${size} dari ${report.checked} password sebaiknya diganti.`
        : `Tidak ada masalah di ${report.checked} password yang tersimpan.`;
    findings.replaceChildren(...[
      report.master && h('section', { class: 'part' }, h('h2', {}, 'Master password-mu mudah ditebak'),
        h('p', {}, `${reasons[report.master]}. Siapa pun yang berhasil menebaknya bisa membuka semua isi vault.`),
        h('div', { class: 'actions' }, h('a', { class: 'solid', href: '#/account/password' }, 'Ganti master password'))),
      report.weak.length && h('section', { class: 'part' }, h('h2', {}, 'Mudah ditebak'),
        h('ul', { class: 'contents' }, report.weak.map(({ id, reason }) => row(id, reasons[reason])))),
      report.reused.length && h('section', { class: 'part' }, h('h2', {}, 'Dipakai di lebih dari satu situs'),
        h('p', {}, 'Kalau satu situs bocor, akun di situs lainnya ikut terbuka. Kalau sebenarnya satu akun, gabungkan alamatnya dalam satu item.'),
        report.reused.map((ids) => h('ul', { class: 'contents shared' }, ids.map((id) => row(id))))),
    ].filter(Boolean));
    showLeaks(report);
  }

  function showLeaks({ checked, leaked, unasked }, problem) {
    leaks.hidden = !checked;
    fill(...[
      leaked.length > 0 && h('p', {}, 'Password ini ada di daftar yang pernah bocor, jadi termasuk yang dicoba lebih dulu. Belum tentu akunmu yang bocor.'),
      leaked.length > 0 && h('ul', { class: 'contents' }, leaked.map(({ id, count }) => row(id, timesFound(count)))),
      unasked === 0 && !leaked.length && h('p', {}, 'Tidak ada password-mu yang ditemukan di daftar kebocoran.'),
      unasked > 0 && h('p', {}, 'Password-mu bisa dicocokkan dengan daftar password yang pernah bocor di internet, milik siapa pun. Ini lewat haveibeenpwned.com, langsung dari browser ini.'),
      unasked > 0 && h('p', { class: 'hint' }, 'Yang dikirim hanya lima karakter pertama dari sidik jari (SHA-1) tiap password. Password, nama situs, dan username tidak ikut. Seperti situs lain, haveibeenpwned.com melihat alamat IP-mu dan alamat server ini.'),
      problem && h('p', { class: 'problem', role: 'alert' }, problem),
      unasked > 0 && h('div', { class: 'actions' }, h('button', { type: 'button', class: 'solid', onclick: check }, 'Periksa kebocoran')),
    ].filter(Boolean));
  }

  /** Puts something below the last heading. The keyboard stays there if it was there. */
  function fill(...content) {
    const here = leaks.contains(document.activeElement);
    const title = h('h2', { tabindex: '-1' }, 'Kebocoran');
    leaks.replaceChildren(title, ...content);
    if (here) title.focus({ preventScroll: true });
  }

  /** Asks for a few passwords at a time, until none are left or the user goes elsewhere. */
  async function check() {
    try {
      let report = await app.call('health');
      const total = report.unasked;
      const bar = h('progress', { max: total, 'aria-label': 'Kemajuan' });
      const text = h('p', { role: 'status' });
      fill(text, bar);
      while (report.unasked && page.isConnected) {
        bar.value = total - report.unasked;
        text.textContent = `Memeriksa ${bar.value} dari ${total} password\u2026`;
        report = await app.call('checkLeaks');
      }
      show(report);
    } catch (err) {
      if (err.code !== 'reset') showLeaks(await app.call('health'), explain(err));
    }
  }

  show(await app.call('health'));
  return page;
}
