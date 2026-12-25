// Moving in from another password manager, and carrying a copy away.
import { h, busy } from './dom.js';
import { explain } from './messages.js';
import { fileField, form, insistSame, passwordField, saveFile, today } from './forms.js';

const sources = { bitwarden: 'Bitwarden', chrome: 'browser', firefox: 'Firefox', safari: 'Safari', bitwizard: 'BitWizard' };

const list = (names, limit = 8) => names.slice(0, limit).join(', ') + (names.length > limit ? `, dan ${names.length - limit} lainnya` : '');

export function importPage(app) {
  const problem = h('p', { class: 'problem', role: 'alert', hidden: true });
  const place = h('div', { class: 'part' });
  const file = fileField('File', { hint: '.json dari Bitwarden, .csv dari browser, atau .bitwizard dari halaman Ekspor.' });
  let name = '';

  const fail = (err) => {
    if (err.code === 'reset') return;
    problem.textContent = explain(err, { file_unknown: 'File ini bukan ekspor dari Bitwarden, browser, atau BitWizard.' });
    problem.hidden = false;
  };

  // The password form stays until the file is open, because it shows a wrong password.
  async function read(chosen, password) {
    problem.hidden = true;
    try {
      show(await app.call('readImport', { password }, chosen), () => read(chosen, password));
    } catch (err) {
      if (err.code !== 'file_needs_password') throw err;
      const secret = passwordField('Password file', { hint: 'Yang kamu buat saat mengekspor.' });
      place.replaceChildren(form({
        fields: [secret.row], submit: 'Buka file', working: 'Membuka\u2026', errors: { wrong_password: 'Password file salah.' },
        action: () => read(chosen, secret.input.value),
      }));
      secret.input.focus();
    }
  }

  function show(found, again) {
    const kinds = [[found.logins, 'login'], [found.cards, 'kartu'], [found.identities, 'identitas'], [found.notes, 'catatan']].filter(([n]) => n);
    const count = kinds.reduce((sum, [n]) => sum + n, 0);
    const words = kinds.map(([n, kind]) => `${n} ${kind}`);
    place.replaceChildren(
      h('h2', {}, count ? `${count} item baru dari ${sources[found.source]}` : 'Tidak ada item baru'),
      h('ul', { class: 'facts' },
        count ? h('li', {}, `${words.length > 1 ? `${words.slice(0, -1).join(', ')} dan ${words.at(-1)}` : words[0]} akan ditambahkan${found.files ? `, dengan ${found.files} lampiran` : ''}.`) : '',
        found.files_broken ? h('li', {}, `${found.files_broken} lampiran di file ini rusak atau hilang, jadi tidak ikut.`) : '',
        found.converted ? h('li', {}, `${found.converted} catatan di antaranya kunci SSH, rekening, atau sejenisnya. Isinya disimpan sebagai field.`) : '',
        found.duplicates ? h('li', {}, `${found.duplicates} dilewati karena sama persis dengan item yang sudah ada.`) : '',
        found.too_large ? h('li', {}, `Terlalu besar, jadi tidak ikut: ${list(found.too_large)}.`) : '',
        found.passkeys ? h('li', {}, `Passkey tidak bisa dipindahkan. Passkey untuk ${list(found.passkeys)} tetap di tempat lama.`) : ''),
      count ? h('div', { class: 'actions' }, h('button', {
        type: 'button', class: 'solid',
        onclick: (event) => busy(event.target, 'Mengimpor\u2026', async () => {
          const done = await app.importItems();
          finish(done, found.source);
        }, (err) => interrupted(err, again)),
      }, `Impor ${count} item`)) : '');
  }

  /** Reads the file once more after a failure, because some items may have arrived. */
  function interrupted(err, again) {
    fail(err);
    place.replaceChildren(h('div', { class: 'actions' }, h('button', {
      type: 'button', class: 'solid', onclick: (event) => busy(event.target, 'Membaca file\u2026', again, fail),
    }, 'Coba lagi')));
  }

  function finish(done, source) {
    file.row.hidden = true;
    app.toTop();
    place.replaceChildren(
      h('p', { class: 'result', role: 'status' }, `${done} item sudah masuk ke vault.`),
      source === 'bitwizard' ? '' : h('p', { class: 'warning' },
        `${name} berisi semua password itu tanpa enkripsi. Setelah kamu memeriksa hasilnya, hapus file itu dari perangkat ini, juga dari tempat sampahnya.`),
      h('div', { class: 'actions' }, h('a', { class: 'solid', href: '#/' }, 'Lihat daftar'),
        h('a', { class: 'plain', href: '#/account/health' }, 'Periksa kesehatan password')));
  }

  file.input.addEventListener('change', async () => {
    const [chosen] = file.input.files;
    if (!chosen) return;
    name = chosen.name;
    place.replaceChildren(h('p', { class: 'hint' }, 'Membaca file\u2026'));
    try {
      await read(chosen);
    } catch (err) {
      place.replaceChildren();
      fail(err);
    }
  });

  return h('article', {},
    h('h1', { tabindex: '-1' }, 'Impor'),
    h('p', { class: 'lead' }, 'File dibaca di browser ini, dan isinya dienkripsi sebelum dikirim ke server. Item yang sudah ada di vault tidak digandakan.'),
    h('dl', { class: 'howto' },
      h('dt', {}, 'Bitwarden'), h('dd', {}, 'Tools, Export vault, lalu pilih format .json.'),
      h('dt', {}, 'Chrome atau Edge'), h('dd', {}, 'Buka pengelola password di setelan browser, lalu Export passwords.'),
      h('dt', {}, 'Firefox'), h('dd', {}, 'Buka about:logins, lalu Export Passwords dari menu di kanan atas.')),
    h('form', { onsubmit: (event) => event.preventDefault() }, file.row),
    problem, place);
}

export function exportPage(app) {
  const place = h('div', { class: 'part' });
  const done = (out, why) => app.notify([
    `${out.items} item${out.files ? ` dan ${out.files} lampiran` : ''} disimpan ke file.`,
    out.broken && `${out.broken} item rusak tidak ikut.`,
    out.files_missing && `${out.files_missing} lampiran tidak ikut, ${why}.`,
  ].filter(Boolean).join(' '), out.files_missing ? { duration: 20_000 } : {});

  function encrypted() {
    const password = passwordField('Password file', { hint: 'Tanpa password ini, file tidak bisa dibuka. Catat bersama master password.' });
    const repeat = passwordField('Ulangi');
    const master = passwordField('Master password');
    const body = form({
      fields: [password.row, repeat.row, master.row], submit: 'Simpan file', working: 'Mengenkripsi\u2026',
      async action() {
        insistSame(password.input, repeat.input);
        const out = await app.call('export', { password: master.input.value, next: password.input.value });
        saveFile(`bitwizard-ekspor-${today()}.bitwizard`, out.content);
        body.reset();
        done(out, 'karena server tidak terjangkau atau isinya rusak');
      },
    });
    return [h('p', {}, 'Salinan untuk disimpan di luar server, misalnya di USB. Buat yang baru sebulan sekali. Lampiran ikut di dalamnya. File ini bisa diimpor lagi ke BitWizard mana pun.'), body];
  }

  function plain() {
    const master = passwordField('Master password');
    const body = form({
      fields: [master.row], submit: 'Simpan tanpa enkripsi', working: 'Menyiapkan\u2026', danger: true,
      async action() {
        const out = await app.call('export', { password: master.input.value });
        saveFile(`bitwizard-ekspor-${today()}.json`, out.content);
        body.reset();
        done(out, 'karena format ini tidak punya tempat untuk itu');
      },
    });
    return [
      h('p', { class: 'warning' }, 'Siapa pun yang mendapat file ini bisa membaca semua password-mu. Pakai hanya untuk pindah ke aplikasi lain, lalu langsung hapus.'),
      h('p', {}, 'Formatnya JSON Bitwarden, yang bisa dibaca kebanyakan password manager. Bitwarden hanya mengenal satu folder per item, jadi hanya tag pertama yang terbawa ke sana. Lampiran tidak ikut; unduh satu per satu dari item-nya.'),
      body];
  }

  const kinds = { encrypted, plain };
  const choose = (kind) => {
    for (const button of choice.children) button.setAttribute('aria-pressed', String(button.dataset.kind === kind));
    place.replaceChildren(...kinds[kind]());
  };
  const choice = h('div', { class: 'choice', role: 'group', 'aria-label': 'Jenis file' },
    [['encrypted', 'Terenkripsi'], ['plain', 'Tanpa enkripsi']].map(([kind, label]) => h('button', {
      type: 'button', 'data-kind': kind, onclick: () => choose(kind),
    }, label)));
  choose('encrypted');
  return h('article', {},
    h('h1', { tabindex: '-1' }, 'Ekspor'),
    h('p', { class: 'lead' }, 'Semua item kecuali yang ada di sampah.'),
    choice, place);
}
