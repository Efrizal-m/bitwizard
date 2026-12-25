// The page's only Trusted Types policy. Browsers that know about these accept the address
// of a script only from here, and this knows exactly two: the vault's worker, and the
// service worker that opens the page without a server.
const known = { vault: new URL('./worker.js', import.meta.url).href, offline: new URL('/sw.js', import.meta.url).href };

const policy = globalThis.trustedTypes?.createPolicy('bitwizard', {
  createScriptURL(name) {
    if (!Object.hasOwn(known, name)) throw new TypeError('unknown script');
    return known[name];
  },
});

export const scriptURL = (name) => (policy ? policy.createScriptURL(name) : known[name]);
