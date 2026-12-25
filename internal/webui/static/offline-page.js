// Offline access: the page opens without its server, and has a copy of the vault to show.
import { h, busy, confirmDialog, formatSize, formatTime } from './dom.js';
import { explain } from './messages.js';
import { scriptURL } from './scripts.js';

// Chrome says when it could install the page as an app, and then waits for a sign.
let installer = null;
addEventListener('beforeinstallprompt', (event) => {
  event.preventDefault();
  installer = event;
});
addEventListener('appinstalled', () => { installer = null; });

const installed = () => navigator.standalone === true || matchMedia('(display-mode: standalone)').matches;
const onAppleTouch = () => /iPhone|iPad|iPod/.test(navigator.userAgent) || (/Macintosh/.test(navigator.userAgent) && navigator.maxTouchPoints > 1);

/** Asks a service worker for the version of the page that it has, and has it complete that. */
const ask = (worker) => new Promise((resolve) => {
  const { port1, port2 } = new MessageChannel();
  port1.onmessage = ({ data }) => resolve(data);
  worker.postMessage('complete?', [port2]);
});

/** Tells when the browser has another version of the page than the one that is open. */
export function onNewVersion(tell) {
  const { serviceWorker } = navigator;
  serviceWorker?.addEventListener('controllerchange', async () => {
    if (!serviceWorker.controller) return;
    const { directory } = await ask(serviceWorker.controller);
    if (!import.meta.url.includes(`${directory}/`)) tell();
  });
}

/** Has the browser keep the page itself, and resolves once it opens without the server. */
export async function keepPage() {
  const registration = await navigator.serviceWorker.register(scriptURL('offline'));
  if (!registration.installing) registration.update().catch(() => {}); // browsers look only now and then
  const worker = registration.installing ?? registration.waiting ?? registration.active;
  await new Promise((resolve, reject) => {
    const look = () => {
      if (worker.state === 'activated') resolve();
      if (worker.state === 'redundant') reject(new Error('the page could not be stored'));
    };
    worker.addEventListener('statechange', look);
    look();
  });
  const { problem } = await ask(worker);
  if (problem) throw new Error(problem);
}

/** Undoes keepPage. The page that is open goes on working. */
export async function forgetPage() {
  for (const registration of await navigator.serviceWorker?.getRegistrations() ?? []) await registration.unregister();
  for (const name of await globalThis.caches?.keys() ?? []) await caches.delete(name);
}

/** The state of the copy in a few words, for the account's table of contents. */
export async function offlineState(app) {
  const { copy } = await app.call('copyState');
  if (!copy) return { text: 'Belum aktif' };
  return copy.missing ? { text: `${copy.missing} item tidak ada di server`, bad: true } : { text: formatTime(copy.synced_at) };
}

export async function offlinePage(app) {
  const place = h('div', { class: 'part' });

  async function show() {
    const state = await app.call('copyState');
    app.stored = state.copy;
    app.showAlerts();
    place.replaceChildren(...(!state.copy ? offer(state) : app.detached || state.copy.missing ? leftOver(state.copy) : here(state)));
  }

  const button = (label, working, action, look = 'solid') => h('button', {
    type: 'button', class: look, onclick: (event) => busy(event.target, working, action, app.report),
  }, label);

  async function drop(body) {
    if (!await confirmDialog({ title: 'Hapus salinan di perangkat ini?', body, action: 'Hapus salinan', danger: true })) return;
    await app.call('dropCopy');
    await forgetPage();
    if (app.detached) {
      app.restart('Salinan di perangkat ini sudah dihapus.');
      return;
    }
    await show();
    app.notify('Salinan di perangkat ini sudah dihapus.');
  }

  function offer(state) {
    const problem = h('p', { class: 'problem', role: 'alert', hidden: true });
    const enable = async () => {
      problem.hidden = true;
      try {
        await app.call('keepCopy');
        await keepPage().catch(() => { throw Object.assign(new Error(), { code: 'offline_page' }); });
      } catch (err) {
        if (err.code === 'reset') return;
        await app.call('dropCopy');
        await forgetPage().catch(() => {});
        problem.textContent = explain(err, {
          offline_page: 'Halaman ini tidak bisa disimpan di browser. Periksa koneksi ke server, dan pakai jendela biasa, bukan jendela samaran atau pribadi.',
        });
        problem.hidden = false;
        return;
      }
      navigator.storage?.persist?.().catch(() => {}); // asks the browser not to clear it away on its own
      await show();
      app.notify('Salinan tersimpan. BitWizard sekarang bisa dibuka tanpa server.');
    };
    return [
      h('p', {}, 'Simpan salinan vault di perangkat ini, supaya tetap bisa dibuka saat server mati atau perangkat ini tidak tersambung.'),
      h('ul', { class: 'facts' },
        h('li', {}, 'Salinannya terenkripsi, dan hanya terbuka dengan master password.'),
        h('li', {}, 'Tanpa server, isi vault hanya bisa dibaca, disalin, dan diekspor. Isi lampiran tidak ikut disalin ke sini.'),
        h('li', {}, 'Salinan terhapus saat kamu keluar di perangkat ini. Kalau kamu mengeluarkan perangkat ini lewat perangkat lain, salinannya terhapus begitu tersambung lagi ke server.')),
      state.master ? h('p', { class: 'warning' }, 'Master password-mu mudah ditebak, dan orang yang memegang salinan ini bisa mencoba tanpa batas. ',
        h('a', { href: '#/account/password' }, 'Ganti dulu'), '.') : '',
      appleFirst() || h('p', { class: 'warning' }, 'Nyalakan hanya di perangkat milikmu sendiri.'),
      problem,
      globalThis.isSecureContext
        ? h('div', { class: 'actions' }, button('Simpan salinan', 'Menyimpan\u2026', enable))
        : h('p', { class: 'problem' }, 'Alamat ini tidak memakai HTTPS, jadi browser tidak mengizinkan akses offline.'),
    ];
  }

  function here({ copy, problem }) {
    const row = (label, value) => h('div', { class: 'line' }, h('dt', {}, label), h('dd', {}, h('div', { class: 'value' }, value)));
    return [
      h('p', {}, 'BitWizard bisa dibuka di perangkat ini tanpa server. Selama itu isinya hanya bisa dibaca, disalin, dan diekspor, dan lampiran tidak bisa dibuka. Salinannya diperbarui setiap kali kamu membuka vault dan server terjangkau.'),
      h('dl', { class: 'lines' },
        row('Isi', `${copy.items} item (${formatSize(copy.size)})`),
        row('Terakhir', formatTime(copy.synced_at))),
      problem ? h('p', { class: 'problem' }, 'Salinan ini tidak bisa diperbarui. Periksa sisa ruang di perangkat.') : '',
      h('p', { class: 'hint' }, 'Browser bisa menghapus salinan ini sendiri kalau ruang di perangkat hampir habis, jadi ini bukan pengganti backup.'),
      appleFirst() || '',
      install() || '',
      h('div', { class: 'actions' }, button('Hapus salinan', null, () => drop(
        'Vault di server tidak berubah. Tanpa salinan, vault tidak bisa dibuka di perangkat ini selama server tidak terjangkau.'), 'plain danger')),
    ];
  }

  /** A copy that has more than the server, because the server has lost something. */
  function leftOver(copy) {
    return [
      copy.missing ? h('p', { class: 'problem' }, `${copy.missing} item di salinan ini tidak ada di server, atau lebih baru daripada yang di sana.`) : '',
      h('p', {}, `Salinannya milik ${copy.email}, dari ${formatTime(copy.synced_at)}. Isinya tidak akan ditimpa selama ada yang tidak dimiliki server.`),
      h('p', {}, app.detached
        ? 'Untuk memindahkannya ke server, ekspor isinya ke file, tekan Tutup di atas, lalu impor file itu ke vault di server.'
        : 'Untuk mengembalikannya, buka salinan ini, ekspor isinya ke file, lalu impor file itu ke vault di server.'),
      h('div', { class: 'actions' },
        app.detached ? h('a', { class: 'solid', href: '#/account/export' }, 'Ekspor') : button('Buka salinan', null, () => app.openCopy()),
        button('Hapus salinan', null, () => drop(copy.missing
          ? `${copy.missing} item yang hanya ada di salinan ini akan hilang.`
          : 'Yang hanya ada di salinan ini dan tidak ada di server akan hilang.'), 'plain danger')),
    ];
  }

  // Safari forgets a site that has not been opened for seven days, but not an app on the
  // home screen. That app has a storage of its own.
  const appleFirst = () => onAppleTouch() && !installed() && h('p', { class: 'warning' },
    'Di iPhone dan iPad, tambahkan dulu halaman ini ke Layar Utama lewat menu Bagikan di Safari. Masuk dan simpan salinan dari ikon itu, bukan dari sini: ',
    'Safari menghapus salinan yang tidak dibuka selama 7 hari.');

  const install = () => installer && !installed() && h('div', { class: 'actions' }, button('Pasang sebagai aplikasi', null, async () => {
    const question = installer;
    installer = null; // it can be asked only once
    await question.prompt();
    await show();
  }, 'plain'));

  await show();
  return h('article', {}, h('h1', { tabindex: '-1' }, 'Akses offline'), place);
}
