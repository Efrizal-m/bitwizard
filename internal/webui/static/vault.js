// The page's side of the conversation with the worker.

const workerURL = new URL('./worker.js', import.meta.url).href;

// The page's only Trusted Types policy. It can do exactly one thing: start our worker.
const policy = globalThis.trustedTypes?.createPolicy('bitwizard', {
  createScriptURL(url) {
    if (url !== workerURL) throw new TypeError('unexpected script URL');
    return url;
  },
});

export class VaultError extends Error {
  constructor({ code, message, retry_after: retryAfter }) {
    super(message);
    this.code = code;
    this.retryAfter = retryAfter ?? 0;
  }
}

export class Vault {
  #worker = null;
  #pending = new Map();
  #nextID = 1;
  #onFatal;

  constructor(onFatal) {
    this.#onFatal = onFatal;
    this.#start();
  }

  #start() {
    const worker = new Worker(policy ? policy.createScriptURL(workerURL) : workerURL, { type: 'module' });
    worker.addEventListener('message', ({ data }) => {
      if (worker !== this.#worker) return; // a last word from a worker already terminated
      if (data.fatal) {
        this.#onFatal(data.fatal);
        return;
      }
      const { resolve, reject } = this.#pending.get(data.id);
      this.#pending.delete(data.id);
      const { result, error } = JSON.parse(data.reply);
      if (error) reject(new VaultError(error));
      else resolve(result);
    });
    worker.addEventListener('error', (event) => {
      if (worker === this.#worker) this.#onFatal(event.message || 'worker failed to load');
    });
    this.#worker = worker;
  }

  call(method, params = {}) {
    return new Promise((resolve, reject) => {
      const id = this.#nextID++;
      this.#pending.set(id, { resolve, reject });
      this.#worker.postMessage({ id, method, params });
    });
  }

  // stop destroys the worker, and with it every key and decrypted item it holds. Calls
  // still in flight fail with the code "reset".
  stop() {
    this.#worker.terminate();
    this.#worker = null;
    for (const { reject } of this.#pending.values()) {
      reject(new VaultError({ code: 'reset', message: 'the vault was locked' }));
    }
    this.#pending.clear();
  }

  // reset does the same and starts a fresh worker.
  reset() {
    this.stop();
    this.#start();
  }
}
