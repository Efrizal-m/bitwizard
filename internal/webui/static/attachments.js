// The files of an item: looking at them, saving them, and adding and deleting some. Their
// contents are not part of the copy of the vault, so all of this needs the server.
import { h, busy, confirmDialog, formatDate, formatSize, openDialog } from './dom.js';
import { saveFile } from './forms.js';
import { explain } from './messages.js';
import { decode, draw, shrink } from './pictures.js';

// As in internal/client/attachments.go. What is larger is not even read.
const MAX_FILE_SIZE = 10_000_000;
const MAX_TEXT_SIZE = 300_000; // with more than that a page gets slow
const MAX_SIDE = 3400; // of a picture on the screen; phones have no room for much more

const pictures = {
  jpg: 'image/jpeg', jpeg: 'image/jpeg', png: 'image/png', webp: 'image/webp', gif: 'image/gif', avif: 'image/avif',
  bmp: 'image/bmp', heic: 'image/heic', heif: 'image/heif',
};
const texts = new Set(['txt', 'md', 'csv', 'log', 'json', 'yml', 'yaml', 'xml', 'ini', 'conf', 'env', 'pem', 'key', 'pub', 'crt', 'asc', 'ovpn']);

const endingOf = (name) => name.slice(name.lastIndexOf('.') + 1).toLowerCase();

const away = 'Isi lampiran hanya ada di server';
const situations = {
  unreachable: `${away}, dan server tidak bisa dihubungi. Periksa koneksi atau VPN, lalu coba lagi.`,
  detached: `${away}, bukan di salinan ini.`,
  not_found: 'File ini sudah dihapus.',
};

/** The files of an item, each with what can be done with it. */
export function fileList(app, entry) {
  const report = (err) => {
    if (err.code === 'reset') return;
    app.notify(explain(err, situations));
    if (err.code === 'attachment_missing') app.refresh(false); // another device may have deleted it
  };
  const contentOf = async (file) => (await app.call('attachment', { id: entry.id, attachment: file.id })).content;
  const tools = {
    async Lihat(file) {
      const content = await contentOf(file);
      const type = pictures[endingOf(file.name)];
      view(file.name, type ? await picture(file.name, content, type) : h('pre', {}, new TextDecoder().decode(content)));
    },
    async Unduh(file) {
      saveFile(file.name, await contentOf(file));
      app.notify(`${file.name} disimpan di perangkat ini tanpa enkripsi. Hapus kalau sudah selesai dipakai.`);
    },
    async Hapus(file) {
      const sure = await confirmDialog({
        title: `Hapus ${file.name}?`, action: 'Hapus file', danger: true,
        body: 'File ini langsung hilang dari vault, tidak lewat sampah. Setelah itu isinya hanya masih ada di backup lama.',
      });
      if (sure) await app.detach(entry, file);
    },
  };
  return h('ul', { class: 'attached' }, entry.attachments.map((file) => {
    const ending = endingOf(file.name);
    const useful = {
      Lihat: Object.hasOwn(pictures, ending) || (texts.has(ending) && file.size <= MAX_TEXT_SIZE), Unduh: true, Hapus: !entry.deleted_at,
    };
    return h('li', {},
      h('div', { class: 'value' }, file.name, h('p', { class: 'hint' }, `${formatSize(file.size)}, ${formatDate(file.added_at)}`)),
      h('div', { class: 'tools' }, Object.keys(tools).filter((name) => useful[name]).map((name) => {
        const button = h('button', {
          type: 'button', class: 'quiet', 'aria-label': `${name} ${file.name}`, onclick: () => busy(button, null, () => tools[name](file), report),
        }, name);
        return button;
      })));
  }));
}

/** A picture on a canvas, because the page may load pictures from the server only. */
async function picture(name, content, type) {
  try {
    const canvas = draw(await decode(new Blob([content], { type })), MAX_SIDE);
    canvas.setAttribute('role', 'img');
    canvas.setAttribute('aria-label', name);
    return canvas;
  } catch {
    throw Object.assign(new Error('this browser cannot show the picture'), { code: 'picture' });
  }
}

/** Shows what is in a file, without saving it anywhere. */
function view(name, content) {
  const sight = h('div', { class: 'sight', role: 'region', 'aria-label': 'Isi file', tabindex: '0' }, content);
  const enlarge = content instanceof HTMLCanvasElement && h('button', {
    type: 'button', class: 'plain', 'aria-pressed': 'false',
    onclick() {
      const full = sight.classList.toggle('full');
      enlarge.setAttribute('aria-pressed', String(full));
      content.style.width = full ? `${content.width / devicePixelRatio}px` : '';
      sight.scrollTo((sight.scrollWidth - sight.clientWidth) / 2, (sight.scrollHeight - sight.clientHeight) / 2);
    },
  }, 'Ukuran penuh');
  openDialog(h('dialog', { class: 'viewer', 'aria-labelledby': 'dialog-title' },
    h('h2', { id: 'dialog-title' }, name), sight,
    h('form', { method: 'dialog' }, h('div', { class: 'actions' }, h('button', { class: 'solid' }, 'Tutup'), enlarge))));
}

/** The button for adding files. It has to be on the page together with its hidden input. */
export function attachButton(app, entry) {
  const input = h('input', {
    type: 'file', multiple: true, hidden: true,
    onchange() {
      const files = [...input.files];
      input.value = ''; // otherwise nothing happens when the same file is chosen again
      if (files.length) busy(button, 'Menyiapkan\u2026', () => attachAll(app, entry, files, (text) => { button.textContent = text; }), app.report);
    },
  });
  const button = h('button', { type: 'button', class: 'plain', onclick: () => input.click() }, 'Lampirkan file');
  return [button, input];
}

async function attachAll(app, entry, chosen, progress) {
  const files = await sized(chosen);
  if (!files) return;
  const trouble = [];
  let done = 0;
  for (const [i, file] of files.entries()) {
    progress(files.length > 1 ? `Mengunggah ${i + 1} dari ${files.length}\u2026` : 'Mengunggah\u2026');
    try {
      if (file.size > MAX_FILE_SIZE) throw Object.assign(new Error('the file is too large'), { code: 'attachment_size' });
      await app.attach(entry, file);
      done += 1;
    } catch (err) {
      if (err.code === 'reset') return;
      trouble.push(`${file.name}: ${explain(err, { attachment_missing: 'Unggahannya terputus. Coba lagi.' })}`);
      if (['attachment_size', 'file_no_content', 'file_unreadable'].includes(err.code)) continue;
      const left = files.length - i - 1;
      if (left) trouble.push(`${left} file sesudahnya belum diunggah.`);
      break;
    }
  }
  if (done) await app.reopen(entry);
  if (done) trouble.unshift(files.length === 1 ? `${files[0].name} terlampir.` : `${done} file terlampir.`);
  app.notify(trouble.join(' '), done === files.length ? {} : { duration: 20_000 });
}

/** Asks whether to make large photos smaller. Resolves to null if the user calls it off. */
async function sized(files) {
  const smaller = [];
  for (const file of files) smaller.push(await shrink(file)); // one by one, because each takes a lot of memory
  const large = files.filter((_, i) => smaller[i]);
  if (!large.length) return files;
  const total = (list) => formatSize(list.reduce((sum, file) => sum + file.size, 0));
  const answer = await confirmDialog({
    title: large.length > 1 ? `Perkecil ${large.length} foto?` : 'Perkecil foto ini?',
    body: `${large.length > 1 ? 'Ukurannya' : `Ukuran ${large[0].name}`} ${total(large)}. Kalau diperkecil jadi ${total(smaller.filter(Boolean))}, dan tulisan di dalamnya tetap terbaca.`,
    action: 'Perkecil', alternative: 'Simpan aslinya',
  });
  return answer === null ? null : files.map((file, i) => (answer && smaller[i]) || file);
}
