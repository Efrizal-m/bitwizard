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

addEventListener('message', async ({ data: { id, method, params, file } }) => {
  try {
    await started;
  } catch {
    return; // the page has heard of it already
  }
  let bytes;
  try {
    bytes = file && new Uint8Array(await file.arrayBuffer());
  } catch (err) { // it was moved, or it is in the cloud and does not come from there
    postMessage({ id, reply: JSON.stringify({ error: { code: 'file_unreadable', message: String(err) } }) });
    return;
  }
  globalThis.bitwizardCall(method, JSON.stringify(params), (reply, content) => {
    postMessage({ id, reply, content }, content ? [content.buffer] : []);
  }, bytes);
});
