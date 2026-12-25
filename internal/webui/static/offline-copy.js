// Where the browser keeps the encrypted copy of the vault, if the owner wants one on this
// device. There are two records in it: the copy itself, and a few facts about it. What is
// in them is up to the core; only the worker loads this file.
//
// The database exists for as long as a copy is wanted, even while there is none in it.

// To be raised when a page of an older version could not read the records any more. That
// page then finds no copy instead of a broken one.
const VERSION = 1;

// Browsers have had faults that leave a request without any answer. The vault must open
// all the same.
const PATIENCE = 5000;

/** Runs start(resolve, reject), and gives up if nothing comes of it. */
const soon = (start) => new Promise((resolve, reject) => {
  setTimeout(() => reject(new Error('the storage of the browser does not answer')), PATIENCE);
  start(resolve, reject);
});

const open = (create) => soon((resolve, reject) => {
  const request = indexedDB.open('bitwizard', VERSION);
  let absent = false;
  request.onupgradeneeded = () => {
    if (create) {
      request.result.createObjectStore('copy');
    } else {
      absent = true;
      request.transaction.abort(); // looking must not create it
    }
  };
  request.onsuccess = () => {
    const db = request.result;
    db.onversionchange = () => db.close(); // nobody has to wait for this one to delete it
    resolve(db);
  };
  request.onerror = () => (absent ? resolve(null) : reject(request.error));
});

/** Runs work on the records, all of it or none, and returns the results of its requests. */
async function within(mode, work, create = false) {
  const db = await open(create);
  if (!db) return null;
  try {
    const transaction = db.transaction('copy', mode);
    const requests = work(transaction.objectStore('copy'));
    await soon((resolve, reject) => {
      transaction.oncomplete = resolve;
      transaction.onabort = () => reject(transaction.error);
    });
    return requests.map(({ result }) => result ?? null);
  } finally {
    db.close();
  }
}

export const copy = {
  /** Returns [the facts], or [null] while there is no copy, or null if none is wanted. */
  look: () => within('readonly', (store) => [store.get('about')]),

  load: () => within('readonly', (store) => [store.get('vault')]).then((found) => found?.[0] ?? null),

  /** Replaces the facts and, unless it is null, the copy. Does nothing if none is wanted. */
  save: (about, vault) => within('readwrite', (store) => [
    store.put(about, 'about'), ...(vault === null ? [] : [store.put(vault, 'vault')])]),

  want: () => within('readwrite', () => [], true),

  clear: () => within('readwrite', (store) => [store.clear()]),

  remove: () => soon((resolve, reject) => {
    const request = indexedDB.deleteDatabase('bitwizard');
    request.onsuccess = () => resolve(null);
    request.onerror = () => reject(request.error);
  }),
};
