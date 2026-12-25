// Runs the Go core, compiled to WebAssembly, inside the background script. It is the only
// part of the extension that decrypts anything.
import './wasm_exec.js';

let running = null;

async function start() {
  const go = new globalThis.Go();
  const { instance } = await WebAssembly.instantiateStreaming(fetch(chrome.runtime.getURL('core.wasm')), go.importObject);
  return new Promise((resolve) => {
    globalThis.bitwizardReady = () => resolve(globalThis.bitwizardCall);
    go.run(instance);
  });
}

/** Calls a method of cmd/extension. Failures carry a code. */
export async function core(method, params = {}) {
  running ??= start().catch((err) => {
    running = null;
    throw err;
  });
  const call = await running;
  return new Promise((resolve, reject) => {
    call(method, JSON.stringify(params), (reply) => {
      const { result, error } = JSON.parse(reply);
      if (error) reject(Object.assign(new Error(error.message), error));
      else resolve(result);
    });
  });
}

/**
 * Lets go of the core and with it of everything that it has decrypted. The old core wipes
 * its keys as soon as it is done with what it is doing; the next call starts a new one.
 */
export function stop() {
  running?.then((call) => call('lock', '{}', () => {}), () => {});
  running = null;
}
