import { createHash } from 'node:crypto';
import { createServer } from 'node:http';

export const clientID = '123-abc.apps.googleusercontent.com';
export const clientSecret = 'GOCSPX-rahasia';
const FOLDER = 'application/vnd.google-apps.folder';

/**
 * A stand-in for Google's sign-in and Drive, just large enough for a backup to get
 * through. internal/backup tests the client against a stricter one, with all the errors.
 */
export class FakeGoogle {
  approval = 'authorization_pending'; // or 'approved', or an error code
  enabled = true; // whether the Drive API is switched on in the project
  files = new Map();
  #sessions = new Map();

  async start() {
    this.server = createServer((req, res) => this.#answer(req, res));
    await new Promise((resolve) => this.server.listen(0, '127.0.0.1', resolve));
    this.url = `http://127.0.0.1:${this.server.address().port}`;
    return this;
  }

  stop() {
    this.server.closeAllConnections();
    this.server.close();
  }

  /** The files a user would find in the backup folder. */
  get backups() {
    return [...this.files.values()].filter((f) => f.mimeType !== FOLDER && !f.trashed && this.files.get(f.parents?.[0])?.name === 'BitWizard Backup');
  }

  async #answer(req, res) {
    const url = new URL(req.url, this.url);
    const chunks = [];
    for await (const chunk of req) chunks.push(chunk);
    const body = Buffer.concat(chunks);
    const send = (status, value, headers = {}) => {
      res.writeHead(status, { 'Content-Type': 'application/json', ...headers });
      res.end(value === undefined ? '' : JSON.stringify(value));
    };
    const show = (f) => ({
      id: f.id, name: f.name, trashed: Boolean(f.trashed), size: String(f.data?.length ?? 0),
      sha256Checksum: createHash('sha256').update(f.data ?? '').digest('hex'),
    });
    const add = (f) => {
      f.id = `file-${this.files.size + 1}`;
      this.files.set(f.id, f);
      return f;
    };
    const form = new URLSearchParams(body.toString());

    switch (url.pathname) {
      case '/device/code':
        if (form.get('client_id') !== clientID) return send(401, { error: 'invalid_client' });
        return send(200, { device_code: 'device-1', user_code: 'GQV-QJK-ECWX', verification_url: 'https://www.google.com/device', expires_in: 1800, interval: 5 });
      case '/token':
        if (form.get('client_secret') !== clientSecret) return send(401, { error: 'invalid_client' });
        if (form.has('device_code') && this.approval !== 'approved') return send(this.approval === 'authorization_pending' ? 428 : 403, { error: this.approval });
        return send(200, { access_token: 'access', refresh_token: form.has('device_code') ? 'refresh' : undefined, expires_in: 3599, token_type: 'Bearer' });
      case '/revoke':
        return send(200, {});
    }
    if (url.pathname === '/upload/drive/v3/files' && req.method === 'PUT') {
      const file = this.#sessions.get(url.searchParams.get('upload_id'));
      file.data = body;
      return send(200, show(file.id ? file : add(file)));
    }
    if (req.headers.authorization !== 'Bearer access') return send(401, { error: { code: 401, message: 'Invalid Credentials' } });
    if (!this.enabled) {
      return send(403, { error: { code: 403, message: 'Google Drive API has not been used in project 123 before or it is disabled.', errors: [{ reason: 'accessNotConfigured' }] } });
    }
    if (url.pathname === '/drive/v3/about') return send(200, { user: { emailAddress: 'budi@gmail.com' } });
    const [, upload, id] = url.pathname.match(/^(\/upload)?\/drive\/v3\/files(?:\/(.+))?$/) ?? [];
    const meta = req.method === 'GET' ? {} : JSON.parse(body.toString());
    if (upload) {
      const key = `s${this.#sessions.size + 1}`;
      this.#sessions.set(key, id ? this.files.get(id) : meta);
      return send(200, undefined, { Location: `${this.url}/upload/drive/v3/files?uploadType=resumable&upload_id=${key}` });
    }
    if (id) {
      const file = this.files.get(id);
      if (!file) return send(404, { error: { code: 404, message: 'File not found' } });
      return send(200, show(Object.assign(file, meta)));
    }
    if (req.method === 'POST') return send(200, show(add(meta)));
    const parent = url.searchParams.get('q').match(/^'(.+)' in parents/)?.[1];
    const found = [...this.files.values()].filter((f) => !f.trashed && (parent ? f.parents?.[0] === parent : f.mimeType === FOLDER));
    return send(200, { files: found.map(show) });
  }
}
