// Passkeys, for the second step of signing in. This file does the talking with the browser,
// which finds the device that has the passkey and has its owner approve. A browser gives a
// passkey only to pages at the address that it was made for.
import { VaultError } from './vault.js';

const PATIENCE = 5 * 60_000; // the server waits just as long

const decode = (base64) => Uint8Array.from(atob(base64), (char) => char.charCodeAt(0));
const encode = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)));
const descriptors = (passkeys) => passkeys.map(({ id, transports }) => ({ type: 'public-key', id: decode(id), transports }));

// Browsers do not say whether the user has dismissed their question, whether time ran out, or
// whether there is no such passkey on any device at hand.
const dismissed = { create: 'passkey_not_made', get: 'passkey_not_used' };
const reasons = {
  AbortError: 'reset', // see stopAsking
  InvalidStateError: 'passkey_twice',
  SecurityError: 'passkey_address',
};

let question = null; // the last one that was put to the browser

/** Takes the browser's question back if it is still open, because the user goes another way. */
export function stopAsking() {
  question?.abort();
  question = null;
}

async function ask(method, publicKey) {
  stopAsking(); // browsers only deal with one at a time
  question = new AbortController();
  try {
    return await navigator.credentials[method]({ publicKey: { ...publicKey, timeout: PATIENCE }, signal: question.signal });
  } catch (err) {
    const code = err.name === 'NotAllowedError' ? dismissed[method] : reasons[err.name];
    throw new VaultError({ code: code ?? 'passkey_failed', message: `${err.name}: ${err.message}` });
  }
}

/** Whether passkeys work here. The browser has to know them, and the address needs a name. */
export const passkeysWork = () => Boolean(globalThis.PublicKeyCredential) && !/^(\[.*\]|[\d.]+)$/.test(location.hostname);

/** Makes a passkey as the server wants it, and returns what the server needs to know of it. */
export async function createPasskey({ challenge, algorithms, user_id: id, user_name: name, exclude }) {
  const { response } = await ask('create', {
    challenge: decode(challenge),
    rp: { name: 'BitWizard' },
    user: { id: decode(id), name, displayName: name },
    pubKeyCredParams: algorithms.map((alg) => ({ type: 'public-key', alg })),
    excludeCredentials: descriptors(exclude),
    // The master password comes first, so there is no need to insist on a PIN as well.
    authenticatorSelection: { residentKey: 'preferred', userVerification: 'discouraged' },
    attestation: 'none',
  });
  return {
    client_data: encode(response.clientDataJSON), attestation: encode(response.attestationObject), transports: response.getTransports?.() ?? [],
  };
}

/** Has one of the passkeys answer the server's request. */
export async function usePasskey({ challenge, passkeys }) {
  const { rawId, response } = await ask('get', {
    challenge: decode(challenge), allowCredentials: descriptors(passkeys), userVerification: 'discouraged',
  });
  return {
    id: encode(rawId), client_data: encode(response.clientDataJSON), authenticator_data: encode(response.authenticatorData), signature: encode(response.signature),
  };
}
