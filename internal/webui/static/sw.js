// Opens the web vault when the server cannot be reached. The browser only has this script
// while offline access is on. It keeps the files of the page, as the server handed them
// out, and nothing else: the copy of the vault is the worker's business, see offline-copy.js.
//
// The server fills in the names, so a new version of the page comes with a new script.

const DIRECTORY = '%ASSETS%';
const FILES = '%FILES%'.split(' '); // with their paths
const PAGE = `${DIRECTORY}/index.html`;
const CACHE = `bitwizard ${DIRECTORY}`;

// A server that is up answers much sooner. One that is down may not answer at all.
const PATIENCE = 3000;

const kept = (path) => caches.match(path, { cacheName: CACHE, ignoreVary: true });

/** Fetches the files that are not here yet. */
async function fill() {
  const here = await Promise.all(FILES.map(kept));
  const missing = FILES.filter((_, i) => !here[i]);
  if (missing.length) await (await caches.open(CACHE)).addAll(missing);
}

addEventListener('install', (event) => {
  // Without waiting, because what opens without a server should be the last version seen.
  event.waitUntil(fill().then(() => skipWaiting()));
});

addEventListener('activate', (event) => {
  event.waitUntil((async () => {
    for (const name of await caches.keys()) if (name !== CACHE) await caches.delete(name);
    await clients.claim();
  })());
});

// The page asks which version this is, and whether all of it is here: a browser that needs
// room may have removed something.
addEventListener('message', (event) => {
  const answer = (problem) => event.ports[0].postMessage({ directory: DIRECTORY, problem });
  event.waitUntil(fill().then(() => answer(''), (err) => answer(String(err))));
});

/** The server's page if there is one, so that a new version is in use at once. */
async function page(request) {
  const late = new Promise((resolve) => { setTimeout(resolve, PATIENCE); });
  const fresh = await Promise.race([fetch(request), late]).catch(() => null);
  // A proxy that finds no server behind it answers with an error of its own.
  if (fresh && fresh.status < 500) return fresh;
  return await kept(PAGE) ?? fresh ?? fetch(request);
}

addEventListener('fetch', (event) => {
  const { request } = event;
  const { origin, pathname } = new URL(request.url);
  if (origin !== location.origin || request.method !== 'GET') return;
  if (request.mode === 'navigate') {
    if (pathname === '/') event.respondWith(page(request));
  } else if (/^\/(assets|app)\//.test(pathname)) {
    // What is here belongs to this version. The page of another one names other files.
    event.respondWith(kept(pathname).then((file) => file ?? fetch(request)));
  }
});
