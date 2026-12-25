// Notifications: where the owner hears of sign-ins, attacks, and backups that fail.
import { h, busy, field, formatDay, formatTime } from './dom.js';
import { explain } from './messages.js';
import { codeField, form, passwordField, textField } from './forms.js';
import { qrCode } from './qr-code.js';
import { copyButton } from './secrets.js';

const GUIDE = 'https://github.com/Efrizal-m/bitwizard/blob/main/docs/notifikasi.md';
const POLL_EVERY = 3000;
const KINDS = { telegram: 'Telegram', ntfy: 'ntfy', email: 'Email' };

let topicIdea = null; // stays the same until the page is loaded again

const outside = (href, label, look) => h('a', { href, class: look, target: '_blank', rel: 'noopener noreferrer' }, label);
const guide = (part) => outside(`${GUIDE}#${part}`, 'Baca panduannya');

/** The state of all channels in a few words, for the account's table of contents. */
export function notifyState({ channels }) {
  if (channels.some((c) => c.problem)) return { text: 'Gagal terkirim', bad: true };
  return { text: channels.length ? channels.map((c) => KINDS[c.kind]).join(', ') : 'Belum aktif' };
}

export async function notifyPage(app) {
  const connected = h('div', { class: 'part' });
  const next = h('div', { class: 'part' });
  let shown = null;
  let adding = false;
  let chosen = null;

  function show(status) {
    shown = app.channels = status;
    app.showAlerts();
    connected.replaceChildren(...(status.channels.length ? [h('dl', { class: 'lines' }, status.channels.map(line))] : []));
    if (status.pending) next.replaceChildren(...waiting(status));
    else if (adding || status.problem || !status.channels.length) next.replaceChildren(...offer(status));
    else next.replaceChildren(h('div', { class: 'actions' }, h('button', { type: 'button', class: 'plain', onclick() { adding = true; turnTo(shown); } }, 'Tambah atau ganti tujuan')));
  }

  /** Shows the next step, and takes along those who cannot see the change. */
  function turnTo(status) {
    show(status);
    next.querySelector('h2').focus();
  }

  /** A channel works now, which is what a new status amounts to. */
  function arrived(status, kind) {
    adding = false;
    chosen = null;
    show(status);
    app.notify(`Notifikasi lewat ${KINDS[kind]} aktif.`);
  }

  // ---- channels in use ----

  function line({ kind, name, last_at: lastAt, problem, problem_since: since, problem_message: message, waiting: count }) {
    const place = h('dd', {},
      h('div', { class: 'value' }, name, h('p', { class: 'hint' }, lastAt ? `Pesan terakhir ${formatTime(lastAt)}` : 'Belum ada pesan')),
      h('div', { class: 'tools' },
        h('button', { type: 'button', class: 'quiet', 'aria-label': `Kirim percobaan lewat ${KINDS[kind]}`, onclick: (event) => busy(event.target, 'Mengirim\u2026', async () => {
          const now = await app.call('testNotify', { kind });
          show(now);
          if (!now.channels.find((c) => c.kind === kind).problem) app.notify(`Pesan percobaan sudah dikirim lewat ${KINDS[kind]}.`);
        }, failed) }, 'Kirim percobaan'),
        h('button', { type: 'button', class: 'quiet', 'aria-label': `Putuskan ${KINDS[kind]}`, onclick: () => {
          const password = passwordField('Master password');
          place.replaceChildren(form({
            fields: [password.row], submit: 'Putuskan', working: 'Memutuskan\u2026', danger: true,
            extra: h('button', { type: 'button', class: 'plain', onclick: () => show(shown) }, 'Batal'),
            async action() {
              show(await app.call('disconnectNotify', { kind, password: password.input.value }));
              app.notify(`${KINDS[kind]} sudah diputuskan.`);
            },
          }));
          password.input.focus();
        } }, 'Putuskan')),
      problem && h('p', { class: 'remarks' }, `Gagal terkirim sejak ${formatDay(since)}. ${explain({ code: problem, message })}`,
        count ? ` ${count} pesan menunggu.` : ''));
    return h('div', { class: 'line' }, h('dt', {}, KINDS[kind]), place);
  }

  /** Another device may have been faster. */
  function failed(err) {
    if (err.code === 'not_found') app.call('notify').then(show).catch(app.report);
    else app.report(err);
  }

  // ---- a new channel ----

  function offer({ channels, problem, problem_message: message }) {
    const place = h('div', { class: 'part' });
    const used = channels.map((c) => c.kind);
    chosen ??= Object.keys(KINDS).find((kind) => !used.includes(kind)) ?? 'telegram';
    const choice = h('div', { class: 'choice', role: 'group', 'aria-label': 'Tujuan' }, Object.entries(KINDS).map(([kind, label]) => h('button', {
      type: 'button', onclick() { chosen = kind; choose(); },
    }, label)));
    function choose() {
      [...choice.children].forEach((button, i) => button.setAttribute('aria-pressed', String(Object.keys(KINDS)[i] === chosen)));
      const now = channels.find((c) => c.kind === chosen);
      const [intro, body] = forms[chosen]();
      place.replaceChildren(intro, now ? h('p', { class: 'warning' }, `Setelah aktif, ini menggantikan ${now.name}.`) : '', body);
    }
    choose();
    return [h('h2', { tabindex: '-1' }, channels.length ? 'Tambah atau ganti tujuan' : 'Pilih tujuan'),
      problem ? h('p', { class: 'problem' }, explain({ code: problem, message })) : '', choice, place];
  }

  /** The end of every form: who may do this, and what happens then. */
  function connect(fields, submit, settings) {
    const password = passwordField('Master password');
    return form({
      fields: [...fields, password.row], submit, working: 'Menghubungi\u2026',
      async action() {
        const channel = { kind: chosen, ...settings() };
        turnTo(await app.call('connectNotify', { channel, password: password.input.value, zone: Intl.DateTimeFormat().resolvedOptions().timeZone }));
      },
    });
  }

  const forms = {
    telegram() {
      const token = passwordField('Token bot');
      return [
        h('p', {}, 'Pesan dikirim oleh bot milikmu sendiri. Di Telegram, buka @BotFather, kirim /newbot, lalu salin token yang diberikannya. ', guide('telegram'), '.'),
        connect([token.row], 'Lanjutkan', () => ({ token: token.input.value })),
      ];
    },

    ntfy() {
      const topic = textField('Topik', { hint: 'Siapa pun yang tahu nama topik ini bisa membaca pesannya, jadi biarkan sulit ditebak.' });
      topic.input.setAttribute('pattern', '[A-Za-z0-9_\\-]+');
      topic.input.setAttribute('maxlength', '64');
      topic.row.querySelector('.control').insertBefore(h('button', {
        type: 'button', class: 'quiet', 'aria-label': 'Salin topik', onclick: () => app.copy('Topik', topic.input.value),
      }, 'Salin'), topic.input.nextSibling);
      topicIdea ??= app.call('passphrase', { words: 4 });
      topicIdea.then((words) => { topic.input.value ||= `bitwizard-${words}`; }, app.report);
      const server = field('Server', {
        type: 'url', required: true, value: 'https://ntfy.sh', spellcheck: 'false',
        oninvalid: (event) => { event.target.closest('details').open = true; }, // or nobody sees what is wrong
      });
      const token = passwordField('Token akses', { hint: 'Hanya untuk topik yang dilindungi.' });
      token.input.required = false;
      return [
        h('p', {}, 'Pasang aplikasi ntfy di HP, lalu tambahkan topik di bawah ini di sana. ', guide('ntfy'), '.'),
        connect([topic.row, h('details', { class: 'maker' }, h('summary', {}, 'Pakai server ntfy sendiri'), server.row, token.row)], 'Kirim kode',
          () => ({ topic: topic.input.value, server: server.input.value, token: token.input.value })),
      ];
    },

    email() {
      const to = field('Kirim ke', { type: 'email', required: true, value: app.email });
      const username = textField('Username', { hint: 'Alamat email yang mengirim. Boleh sama dengan tujuannya.' });
      const password = passwordField('Password email', { hint: 'Untuk Gmail: app password, bukan password akunmu.' });
      const server = textField('Server SMTP');
      const port = field('Port', { type: 'number', required: true, min: 1, max: 65535, value: 465 }, { hint: 'Pakai 587 kalau 465 tidak bisa.' });
      server.input.value = 'smtp.gmail.com';
      if (app.email.endsWith('@gmail.com')) username.input.value = app.email;
      return [
        h('p', {}, 'Server mengirim lewat akun email milikmu. ', guide('email'), '.'),
        connect([to.row, username.row, password.row, server.row, port.row], 'Kirim kode', () => ({
          to: to.input.value, username: username.input.value, password: password.input.value, server: server.input.value, port: Number(port.input.value),
        })),
      ];
    },
  };

  // ---- waiting for the owner ----

  /** What the owner has to do before the channel is put to use. */
  function waiting(status) {
    const { kind, name, url, expires_at: until } = status.pending;
    const heading = h('h2', { tabindex: '-1' }, `Hubungkan ${KINDS[kind]}`);
    const cancel = h('button', {
      type: 'button', class: 'plain', onclick: (event) => busy(event.target, null, async () => show(await app.call('cancelNotify')), app.report),
    }, 'Batal');
    if (kind === 'telegram') {
      poll(status.pending);
      return [heading,
        h('div', { class: 'enrol onward' }, qrCode(status.qr, 'Kode QR untuk membuka bot'),
          h('div', {},
            h('p', {}, `Buka ${name} lewat link ini, lalu tekan Start.`),
            outside(url, 'Buka di Telegram', 'solid'),
            h('p', { class: 'hint' }, 'Kalau Telegram ada di perangkat lain, pindai kodenya dengan kamera perangkat itu.'))),
        h('p', { class: 'hint' }, `Menunggu kamu menekan Start, sampai ${formatTime(until)}.`),
        h('div', { class: 'actions' }, cancel)];
    }
    const code = codeField('Kode', { hint: 'Enam angka di judul pesannya. Memasukkannya di sini membuktikan bahwa pesannya sampai.' });
    const [topic] = name.split(' ');
    return [heading,
      ...(kind === 'ntfy' ? [
        h('p', {}, 'Kode sudah dikirim ke topik ini. Kalau belum terlihat, pastikan topiknya sudah kamu tambahkan di aplikasi ntfy.'),
        h('div', { class: 'usercode' }, h('p', { class: 'code key', translate: 'no' }, topic), copyButton(app, 'Topik', topic)),
      ] : [h('p', {}, `Kode sudah dikirim ke ${name}. Kalau belum masuk, periksa folder spam.`)]),
      form({
        fields: [code.row], submit: 'Aktifkan', working: 'Memeriksa\u2026', extra: cancel,
        action: async () => arrived(await app.call('confirmNotify', { code: code.input.value }), kind),
      })];
  }

  /** Asks again for as long as this page stays open and waits for the same thing. */
  function poll(pending) {
    setTimeout(async () => {
      if (!next.isConnected || shown.pending !== pending) return;
      try {
        const now = await app.call('notify');
        if (shown.pending !== pending) return;
        if (now.pending?.url === pending.url) poll(pending);
        else if (!now.pending && !now.problem && now.channels.some((c) => c.kind === pending.kind)) arrived(now, pending.kind);
        else show(now);
      } catch (err) {
        if (err.code === 'unreachable') poll(pending);
        else app.report(err);
      }
    }, POLL_EVERY);
  }

  show(await app.call('notify'));
  return h('article', {}, h('h1', { tabindex: '-1' }, 'Notifikasi'),
    h('p', { class: 'lead' }, 'BitWizard mengirim pesan saat ada login baru, percobaan masuk yang gagal berulang kali, perubahan keamanan akun, atau backup yang gagal. Isinya nama perangkat, alamat IP, dan waktu, tidak pernah password atau link.'),
    connected, next);
}
