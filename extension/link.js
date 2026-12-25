// How the extension's own pages talk to the background script.
import { explain } from './messages.js';

export async function ask(method, params) {
  const { result, error } = await chrome.runtime.sendMessage({ method, params });
  if (error) throw Object.assign(new Error(error.message), { code: error.code, retryAfter: error.retry_after, factors: error.factors });
  return result;
}

const texts = {
  no_fields: 'Tidak ada kolom login yang terlihat di halaman ini. Buka formulir masuknya dulu, atau salin dari sini.',
  page_closed: 'Browser tidak mengizinkan ekstensi mengisi halaman ini.',
  other_site: 'Login ini disimpan untuk situs lain, jadi tidak diisikan.',
  locked: 'Vault sudah terkunci. Buka lagi dengan master password.',
  conflict: 'Item ini baru saja diubah di perangkat lain. Periksa isinya, lalu coba lagi.',
};

export const say = (err, own) => explain(err, { ...texts, ...own });
