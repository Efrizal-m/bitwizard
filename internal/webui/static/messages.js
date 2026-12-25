// Turns error codes into something the user can act on.

function wait(seconds) {
  return seconds < 90 ? `${seconds} detik` : `${Math.ceil(seconds / 60)} menit`;
}

const texts = {
  unauthorized: 'Sesi di perangkat ini sudah berakhir. Masuk lagi untuk melanjutkan.',
  wrong_password: 'Master password salah.',
  mismatch: 'Kedua isian password tidak sama.',
  weak_password: 'Password ini terlalu pendek atau mudah ditebak. Pakai minimal 12 karakter. Passphrase berisi beberapa kata acak lebih aman dan lebih mudah diingat.',
  unreachable: 'Server tidak bisa dihubungi. Periksa koneksi, VPN, atau terowongan SSH, lalu coba lagi.',
  detached: 'Ini salinan yang tersimpan di perangkat ini. Isinya hanya bisa dibaca dan diekspor.',
  no_copy: 'Tidak ada salinan yang bisa dibuka di perangkat ini.',
  storage: 'Browser ini tidak mengizinkan penyimpanan. Pakai jendela biasa, bukan jendela samaran atau pribadi, dan periksa sisa ruang di perangkat.',
  conflict: 'Item ini sudah diubah di perangkat lain, jadi perubahanmu belum disimpan. Versi terbarunya sudah dimuat di daftar.',
  trashed: 'Item ini ada di sampah. Pulihkan dulu sebelum mengubahnya.',
  not_found: 'Item ini sudah tidak ada.',
  attachment_size: 'File ini lebih besar dari 10 MB.',
  attachments_full: 'Ruang untuk lampiran sudah penuh. Semua lampiran bersama-sama paling banyak 50 MB, termasuk yang ada di sampah.',
  attachment_missing: 'Isi file ini tidak ada di server.',
  file_no_content: 'File ini kosong.',
  file_one_too_many: 'Satu item paling banyak punya 100 lampiran.',
  picture: 'Browser ini tidak bisa menampilkan foto ini. Unduh untuk membukanya dengan aplikasi lain.',
  file_unreadable: 'File ini tidak bisa dibaca. Kalau masih tersimpan di cloud, unduh dulu ke perangkat ini, lalu pilih lagi.',
  card_expiry: 'Tanggal berlaku kartunya tidak terbaca. Tulis bulan dan tahunnya, misalnya 07/28.',
  already_initialized: 'Server ini sudah punya akun. Muat ulang halaman untuk masuk.',
  cross_origin: 'Server menolak permintaan ini karena alamatnya tidak cocok dengan alamat halaman. Buka BitWizard lewat alamat aslinya.',
  internal: 'Server mengalami kesalahan. Periksa log-nya, lalu coba lagi.',

  totp_invalid: 'Kode salah atau sudah pernah dipakai. Tunggu sampai aplikasi menampilkan kode berikutnya, dan pastikan jam HP-mu diatur otomatis.',
  totp_secret: 'Secret ini tidak bisa dipakai untuk membuat kode. Salin lagi dari situsnya.',
  totp_state: 'Verifikasi dua langkah sudah diubah dari perangkat lain. Muat ulang halaman ini.',
  passkey_address: 'Passkey butuh HTTPS dan alamat yang punya nama, misalnya alamat Tailscale-mu. Di alamat ini belum bisa.',
  passkey_expired: 'Waktunya habis. Coba lagi.',
  passkey_invalid: 'Server menolak passkey ini. Pakai passkey lain, atau kode.',
  passkey_limit: 'Sudah ada 8 passkey. Hapus dulu yang tidak dipakai lagi.',
  passkey_not_used: 'Passkey belum dipakai. Coba lagi, atau pakai kode.',
  passkey_not_made: 'Passkey belum dibuat. Tekan tombolnya untuk mencoba lagi.',
  passkey_twice: 'Perangkat atau pengelola password ini sudah punya passkey untuk BitWizard.',

  leak_service: 'haveibeenpwned.com tidak bisa dihubungi. Periksa koneksi internet, lalu coba lagi.',

  file_unknown: 'File ini tidak dikenali.',
  file_damaged: 'File ini rusak atau terpotong, jadi tidak bisa dibaca.',
  file_empty: 'Tidak ada item di dalam file ini.',
  file_is_backup: 'Ini file backup server. Backup dipulihkan dari halaman pertama di server baru yang belum punya akun.',
  file_is_export: 'Ini file ekspor, bukan backup. Masukkan lewat halaman Impor.',
  file_bitwarden_encrypted: 'Ekspor Bitwarden ini terenkripsi. Ekspor ulang dari Bitwarden dengan format .json biasa.',
  file_zip: 'Ini file .zip. Buka dulu, lalu pilih file .json di dalamnya. Lampiran dari Bitwarden belum bisa diimpor, jadi lampirkan sendiri ke item-nya.',
  file_bitwarden_csv: 'Format CSV dari Bitwarden tidak memuat semuanya. Ekspor ulang dari Bitwarden dengan format .json.',

  backup_no_key: 'Backup menunggu kunci dari perangkatmu. Kunci vault ini, lalu buka lagi dengan master password.',
  backup_failed: 'Server gagal menulis file backup. Periksa sisa ruang disk dan log server.',
  drive_unreachable: 'Server tidak bisa menghubungi Google. Dicoba lagi setiap jam.',
  drive_client: 'Google tidak mengenali client ini. Periksa Client ID dan Client secret, dan pastikan jenisnya \u201cTVs and Limited Input devices\u201d.',
  drive_api_disabled: 'Google Drive API belum diaktifkan di proyek Google Cloud-mu. Aktifkan, tunggu beberapa menit, lalu tekan \u201cBackup sekarang\u201d.',
  drive_denied: 'Google tidak memberikan izin untuk menyimpan file. Hubungkan lagi, lalu setujui izinnya.',
  drive_expired: 'Kodenya kedaluwarsa sebelum disetujui. Hubungkan lagi untuk mendapat kode baru.',
  drive_revoked: 'Izin dari Google sudah dicabut atau kedaluwarsa. Hubungkan lagi. Kalau ini terjadi setiap 7 hari, aplikasinya di Google Cloud masih berstatus Testing dan perlu dipublikasikan.',
  drive_full: 'Google Drive-mu penuh, jadi backup tidak bisa diunggah.',
  drive_failed: 'Google Drive menolak permintaan server. Rinciannya ada di log server.',

  notify_settings: 'Ada isian yang tidak bisa dipakai. Topik hanya boleh berisi huruf, angka, _ dan -, alamat server ntfy diawali https://, dan alamat email harus lengkap.',
  notify_unreachable: 'Server tidak bisa menghubungi layanan ini. Periksa alamatnya, dan pastikan VPS-mu boleh membuka koneksi keluar ke sana.',
  notify_limited: 'Layanan ini sedang membatasi jumlah pesan. Server mencoba lagi nanti.',
  notify_code: 'Kodenya tidak cocok. Pakai kode dari pesan yang terakhir.',
  notify_expired: 'Waktunya habis, atau kodenya terlalu sering salah. Ulangi dari awal.',
  telegram_token: 'Telegram tidak mengenali token ini. Salin lagi dari @BotFather, mulai dari angka di depannya.',
  telegram_busy: 'Bot ini sedang dipakai program lain. Buat bot baru khusus untuk BitWizard.',
  telegram_blocked: 'Bot ini kamu blokir, atau obrolannya sudah dihapus. Buka lagi bot itu di Telegram, tekan Start, lalu kirim percobaan.',
  ntfy_denied: 'Topik ini dilindungi. Isi token akses yang boleh menulis ke sana.',
  mail_login: 'Server email menolak username atau password ini. Gmail hanya menerima app password.',
  mail_address: 'Server email menolak alamat tujuannya.',
};

/** For totp_invalid where there is no authenticator app. */
export const WRONG_CODE = 'Kode salah, sudah pernah dipakai, atau sudah lewat waktunya.';

/** explain(err) or explain(err, { code: 'text for this situation' }) */
export function explain(err, overrides = {}) {
  if (err.code === 'rate_limited') {
    return `Terlalu banyak percobaan yang gagal. Coba lagi dalam ${wait(err.retryAfter)}.`;
  }
  if (err.code === 'notify_refused') return `Layanan itu menolak pesannya. Jawabannya: ${err.message}`;
  if (err.code === 'passkey_failed') return `Browser gagal memakai passkey. Katanya: ${err.message}`;
  return overrides[err.code] ?? texts[err.code] ?? `Terjadi kesalahan: ${err.message}`;
}
