// Temporary: repeats the locked shortcut in Firefox and writes down what happens.
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { test, expect, email, master } from './helpers.js';
import { pause, press, seed } from './extension.js';
import { Firefox } from './firefox.js';

const login = '<form action="/masuk"><label>Email <input name="user"></label><label>Kata sandi <input name="pass" type="password"></label><button>Masuk</button></form>';
const look = `
  const line = (el) => el ? el.localName + (el.id ? '#' + el.id : '') + (el.className ? '.' + String(el.className).split(' ')[0] : '') : null;
  return Promise.all([...document.querySelectorAll('.webextension-popup-browser')].map(async (popup) => {
    const inside = await popup.browsingContext?.currentWindowGlobal?.getActor('MarionetteCommands').executeScript(
      "return [document.hasFocus(), document.activeElement?.getAttribute('aria-label') || document.activeElement?.type || document.activeElement?.localName, document.body.innerText.replace(/\\\\s+/g, ' ').slice(0, 70)]", [], {}).catch(String);
    return [popup.closest('panel')?.id, popup.closest('panel')?.state, inside];
  })).then((popups) => JSON.stringify({ active: Services.focus.activeWindow === window, focus: line(Services.focus.focusedElement), panels: [...document.querySelectorAll('panel')].filter((p) => p.state !== 'closed').map((p) => p.id + ':' + p.state), popups }));`;

test('loop', async ({ server }) => {
  test.setTimeout(900_000);
  await server.restart({ BITWIZARD_TRUST_PROXY: '1' });
  const firefox = new Firefox(server);
  await firefox.start();
  const state = async () => {
    await firefox.ask('/moz/context', { context: 'chrome' });
    try { return await firefox.ask('/execute/sync', { script: look, args: [] }); } finally { await firefox.ask('/moz/context', { context: 'content' }); }
  };
  try {
    await seed(server, [{ name: 'Toko', sites: ['toko.example'], username: email, password: 'kunci-toko-1' }]);
    firefox.sites = { 'www.toko.example': login };
    const typed = () => firefox.run(() => [...document.querySelectorAll('input')].map((el) => el.value));
    const text = () => firefox.run(() => document.body.innerText);
    await firefox.page('options.html');
    await firefox.type('Alamat server', 'vault.example');
    await firefox.type('Email', email);
    await firefox.type('Master password', master);
    await firefox.click('Sambungkan');
    await expect.poll(text).toContain('Ekstensi tersambung');
    for (let i = 1; i <= 60; i++) {
      await firefox.page('options.html');
      await firefox.run(() => chrome.runtime.sendMessage({ method: 'lock' }));
      await expect.poll(text).toContain('Terkunci.');
      await firefox.visit('www.toko.example');
      const mark = firefox.log.length;
      const t = Date.now();
      await press('alt+l');
      let last = '', ready = 0;
      while (Date.now() - t < 3000 && !ready) {
        const now = await state();
        if (now !== last) console.log(`#${i} ${String(Date.now() - t).padStart(5)} ms ${now}`);
        last = now;
        const { focus, popups } = JSON.parse(now);
        if (focus?.includes('popup-browser') && popups[0]?.[2]?.[1] === 'password') ready = Date.now() - t;
        else await pause(60);
      }
      console.log(`#${i} ${ready ? `SIAP setelah ${ready} ms` : 'TIDAK SIAP'}`);
      if (ready) {
        await promisify(execFile)('xdotool', ['type', master]);
        const u = Date.now();
        await press('Return');
        let filled = false;
        while (Date.now() - u < 12000) {
          const { popups } = JSON.parse(await state());
          if (popups[0]?.[2]?.[1] === 'Isi Toko') { console.log(`#${i} terbuka setelah ${Date.now() - u} ms`); await press('Return'); break; }
          await pause(60);
        }
        for (let k = 0; k < 20 && !filled; k++) { filled = (await typed())[1] !== ''; if (!filled) await pause(100); }
        console.log(`#${i} terisi: ${filled}`);
      } else {
        console.log(`#${i} log: ${firefox.log.slice(mark).split('\n').filter((l) => /BW |openPopup|Refused|focused/.test(l)).join(' / ')}`);
        await press('Escape');
        await pause(500);
        // Unlock it behind the scenes, so that the second half has an open vault.
        await firefox.page('options.html');
        await firefox.run((password) => chrome.runtime.sendMessage({ method: 'unlock', params: { password } }), master);
      }
      console.log(`#${i} jejak: ${firefox.log.slice(mark).split('\n').filter((l) => /BW /.test(l)).map((l) => l.replace(/^.*?BW /, '')).join(' | ')}`);
      if (i > 0) continue;
      // The same for an open vault, where the button has to get the keyboard.
      await firefox.visit('www.toko.example');
      const v = Date.now();
      await press('alt+shift+l');
      let open = 0, seen = '';
      while (Date.now() - v < 3000 && !open) {
        seen = await state();
        const { focus, popups } = JSON.parse(seen);
        if (focus?.includes('popup-browser') && popups[0]?.[2]?.[1] === 'Isi Toko') open = Date.now() - v;
        else await pause(40);
      }
      console.log(`#${i} popup terbuka: ${open ? `SIAP setelah ${open} ms` : `TIDAK SIAP ${seen}`}`);
      await press('Return');
      let again = false;
      for (let k = 0; k < 30 && !again; k++) { again = (await typed())[1] !== ''; if (!again) await pause(100); }
      console.log(`#${i} terisi dari popup: ${again}`);
    }
  } finally {
    console.log(`LOG AKHIR\n${firefox.log.split('\n').filter((l) => !/nimbus|RemoteSettings|favicon|MIMEType/i.test(l)).slice(-25).map((l) => `= ${l.slice(0, 400)}`).join('\n')}`);
    await firefox.dispose();
  }
});
