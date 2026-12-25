// Turns error codes into something the user can act on.

function wait(seconds) {
  return seconds < 90 ? `${seconds} detik` : `${Math.ceil(seconds / 60)} menit`;
}

const texts = {
  unauthorized: 'Sesi di perangkat ini sudah berakhir. Masuk lagi untuk melanjutkan.',
  wrong_password: 'Master password salah.',
  mismatch: 'Kedua isian master password tidak sama.',
  weak_password: 'Master password minimal 12 karakter dan tidak boleh hanya mengulang karakter yang sama. Passphrase berisi beberapa kata acak lebih aman dan lebih mudah diingat.',
  unreachable: 'Server tidak bisa dihubungi. Periksa koneksi, VPN, atau terowongan SSH, lalu coba lagi.',
  conflict: 'Item ini sudah diubah di perangkat lain, jadi perubahanmu belum disimpan. Versi terbarunya sudah dimuat di daftar.',
  trashed: 'Item ini ada di sampah. Pulihkan dulu sebelum mengubahnya.',
  not_found: 'Item ini sudah tidak ada.',
  already_initialized: 'Server ini sudah punya akun. Muat ulang halaman untuk masuk.',
  cross_origin: 'Server menolak permintaan ini karena alamatnya tidak cocok dengan alamat halaman. Buka BitWizard lewat alamat aslinya.',
  internal: 'Server mengalami kesalahan. Periksa log-nya, lalu coba lagi.',
};

/** explain(err) or explain(err, { code: 'text for this situation' }) */
export function explain(err, overrides = {}) {
  if (err.code === 'rate_limited') {
    return `Terlalu banyak percobaan yang gagal. Coba lagi dalam ${wait(err.retryAfter)}.`;
  }
  return overrides[err.code] ?? texts[err.code] ?? `Terjadi kesalahan: ${err.message}`;
}
