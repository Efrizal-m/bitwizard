import { createServer as createWebServer } from 'node:http';
import { createServer } from 'node:net';
import { createInterface } from 'node:readline';
import { TLSSocket } from 'node:tls';
import { selfSigned } from './helpers.js';

// Stand-ins for the services that notifications go through, just large enough for a message
// to get through. internal/notify tests the server against stricter ones, with all errors.

const listen = (server) => new Promise((resolve) => { server.listen(0, '127.0.0.1', () => resolve(server.address().port)); });

class WebService {
  async start() {
    this.server = createWebServer(async (req, res) => {
      const chunks = [];
      for await (const chunk of req) chunks.push(chunk);
      const [status, answer] = this.answer(req, JSON.parse(Buffer.concat(chunks).toString() || '{}'));
      res.writeHead(status, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify(answer));
    });
    this.url = `http://127.0.0.1:${await listen(this.server)}`;
    return this;
  }

  stop() {
    this.server.closeAllConnections();
    this.server.close();
  }
}

export const botToken = '123456789:contoh-token-untuk_tes'; // too short to be taken for one that has leaked

export class FakeTelegram extends WebService {
  messages = []; // what the bot has written to the owner
  blocked = false;
  #updates = [];

  /** The owner opens the bot through a link and presses Start. */
  open(link) {
    const code = new URL(link).searchParams.get('start');
    this.#updates.push({ update_id: 1000 + this.#updates.length, message: { text: `/start ${code}`, chat: { id: 42, type: 'private' } } });
  }

  answer(req, body) {
    const refusal = (code, description) => [code, { ok: false, error_code: code, description }];
    const [, token, method] = req.url.match(/^\/bot([^/]+)\/(\w+)$/) ?? [];
    if (token !== botToken) return refusal(401, 'Unauthorized');
    if (method === 'getMe') return [200, { ok: true, result: { id: 1, is_bot: true, first_name: 'BitWizard', username: 'budi_vault_bot' } }];
    if (method === 'getUpdates') return [200, { ok: true, result: this.#updates.filter((u) => u.update_id >= body.offset) }];
    if (this.blocked) return refusal(403, 'Forbidden: bot was blocked by the user');
    if (body.chat_id !== 42) return refusal(400, 'Bad Request: chat not found');
    this.messages.push(body.text.replace(/<\/?\w+>/g, ''));
    return [200, { ok: true, result: { message_id: this.messages.length } }];
  }
}

export class FakeNtfy extends WebService {
  messages = [];

  answer(req, body) {
    this.messages.push(body);
    return [200, { id: `m${this.messages.length}`, event: 'message', topic: body.topic }];
  }
}

/** A mail server that wants encryption and an app password. */
export class FakeMail {
  letters = [];
  user = 'budi@gmail.example';
  password = 'abcdefghijklmnop';

  async start() {
    const pair = selfSigned();
    this.certificate = pair.cert;
    this.server = createServer((plain) => {
      plain.on('error', () => {});
      const serve = (socket, encrypted) => {
        const say = (...lines) => socket.write(lines.map((l) => `${l}\r\n`).join(''));
        const lines = createInterface({ input: socket });
        let letter = null;
        lines.on('line', (line) => {
          if (letter) {
            if (line !== '.') letter.push(line);
            else {
              this.letters.push(letter.join('\n'));
              letter = null;
              say('250 queued');
            }
            return;
          }
          const verb = line.split(' ')[0].toUpperCase();
          if (verb === 'EHLO') say('250-mail.example', encrypted ? '250 AUTH PLAIN LOGIN' : '250 STARTTLS');
          else if (verb === 'STARTTLS') {
            lines.close();
            plain.removeAllListeners('data');
            say('220 go ahead');
            const secured = new TLSSocket(plain, { isServer: true, ...pair });
            secured.on('error', () => {});
            serve(secured, true);
          } else if (verb === 'AUTH') {
            const [, user, password] = Buffer.from(line.split(' ')[2], 'base64').toString().split('\0');
            say(encrypted && user === this.user && password === this.password ? '235 Accepted' : '535 5.7.8 Username and Password not accepted');
          } else if (verb === 'DATA') {
            letter = [];
            say('354 go');
          } else say(verb === 'QUIT' ? '221 bye' : '250 OK');
        });
        if (!encrypted) say('220 mail.example ESMTP');
      };
      serve(plain, false);
    });
    this.port = await listen(this.server);
    return this;
  }

  stop() { this.server.close(); }
}
