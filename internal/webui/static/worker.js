// The only place in the browser that holds the vault key. It runs the Go core compiled
// to WebAssembly and answers one message at a time. The page locks the vault by
// terminating this worker, which throws away its whole memory.
import './wasm_exec.js';
import { copy } from './offline-copy.js';

globalThis.offlineCopy = copy;
const ready = new Promise((resolve) => { globalThis.bitwizardReady = resolve; });

async function start() {
  const go = new globalThis.Go();
  const response = fetch(new URL('./vault.wasm', import.meta.url));
  const { instance } = await WebAssembly.instantiateStreaming(response, go.importObject);
  go.run(instance); // never returns while the worker lives
  await ready;
}

const started = start();
started.catch((err) => postMessage({ fatal: String(err) }));

addEventListener('message', async ({ data: { id, method, params } }) => {
  try {
    await started;
  } catch {
    return; // the page has heard of it already
  }
  globalThis.bitwizardCall(method, JSON.stringify(params), (reply) => postMessage({ id, reply }));
});
