# Web vault

Web vault disajikan oleh `bitwizardd` di alamat yang sama dengan API-nya. Tampilannya HTML, CSS, dan
JavaScript biasa tanpa framework. Semua kriptografinya memakai kode Go yang sama dengan CLI, yang
di-compile ke WebAssembly.

## Bagian-bagiannya

| Bagian | Lokasi | Tugas |
|---|---|---|
| Inti vault | `cmd/webvault`, memakai `internal/client` | Turunan kunci, enkripsi, sinkronisasi, generator. Satu-satunya yang memegang vault key. |
| Worker | `internal/webui/static/worker.js` | Menjalankan inti vault di Web Worker, terpisah dari halaman. |
| Halaman | `internal/webui/static/*.js` | Menampilkan data dan meneruskan perintah ke worker. |
| Penyaji | `internal/webui/webui.go` | Menyajikan file yang di-embed, lengkap dengan header keamanannya. |

`make web` membangun modul WebAssembly ke `internal/webui/static/gen`, dan `make build` menjalankannya
otomatis. Hasil build tidak disimpan di git. Binary yang dibangun dengan `go build` atau `go install`
saja tetap berfungsi sebagai server API, tetapi halaman webnya menampilkan pesan bahwa web vault tidak
ikut di-build.

## Siapa memegang apa

- **Vault key** hanya ada di memori worker. Mengunci vault berarti mematikan worker, sehingga seluruh
  memorinya dibuang, termasuk salinan yang mungkin dibuat garbage collector Go.
- **Halaman** memegang nama, username, situs, dan tag semua item selama vault terbuka, karena daftar
  dan pencarian membutuhkannya. Password dan rahasia lain baru diserahkan ke halaman untuk satu item,
  saat item itu dibuka atau disalin.
- **Token sesi** disimpan browser dalam cookie `HttpOnly` dan `SameSite=Strict`, sehingga tidak bisa
  dibaca skrip mana pun. Lewat HTTPS, cookie itu juga `Secure` dan berawalan `__Host-`.
- **Penyimpanan browser** (localStorage, IndexedDB) tidak dipakai. Setelah halaman dimuat ulang, vault
  diambil lagi dari server dan master password diminta kembali.
- **File impor, ekspor, dan backup** dibuka dan ditulis di worker. Server hanya menerima item yang sudah
  dienkripsi. Pengecualiannya pemulihan: isi backup dikirim ke server baru setelah dibuka, tetapi isinya
  sama dengan yang memang disimpan server, yaitu item yang masih terenkripsi.
- **Kunci backup** diserahkan browser ke server saat master password diketik. Kunci itu hanya bisa
  membuka file backup, bukan vault di dalamnya. Lihat [crypto-spec.md](crypto-spec.md).

## Kapan vault terkunci

- Setelah 15 menit tanpa aktivitas, termasuk bila komputer baru bangun dari mode tidur.
- Saat tombol Kunci ditekan, halaman dimuat ulang, atau halaman ditinggalkan.

Clipboard dibersihkan 30 detik setelah menyalin. Browser hanya mengizinkannya saat halaman sedang
aktif, jadi bila kamu sedang di aplikasi lain, pembersihan dilakukan begitu kamu kembali. Riwayat
clipboard milik sistem operasi atau keyboard HP tidak bisa dibersihkan dari browser.

## Perlindungan halaman

- Content-Security-Policy hanya mengizinkan file dari server sendiri. Tidak ada skrip atau gaya inline,
  tidak ada CDN, dan form tidak bisa mengirim ke mana pun.
- Isi vault selalu ditampilkan sebagai teks, tidak pernah sebagai HTML. Di browser yang mendukung
  Trusted Types, aturan itu juga dipaksakan oleh browser.
- Hanya alamat `http` dan `https` yang menjadi tautan.
- Server menolak permintaan yang mengubah data bila berasal dari situs lain.
- Master password diminta lagi untuk mengubah verifikasi dua langkah, menghubungkan atau memutuskan
  Google Drive, dan mengekspor. Halaman yang ditinggal terbuka tidak cukup untuk itu.

## Batasan

- **Kamu mempercayai server setiap kali membuka halaman ini.** Server yang diretas bisa menyajikan
  halaman yang sudah diubah dan mencuri master password. Ini batas bawaan semua web vault. CLI tidak
  punya kelemahan ini karena dipasang terpisah dari server.
- String JavaScript tidak bisa dihapus paksa dari memori. Master password dan rahasia yang sempat
  ditampilkan bisa tertinggal di memori halaman sampai browser membersihkannya.
- Kalau secret TOTP sebuah akun disimpan di vault, password dan kodenya berada di tempat yang sama.
  Untuk akun terpenting, seperti email dan akun Google yang menyimpan backup, aplikasi autentikator
  terpisah tetap lebih aman.
- Peringatan backup yang gagal hanya tampil di dalam aplikasi. Belum ada email atau notifikasi.
- Vault belum bisa dibuka tanpa koneksi ke server. CLI dan [ekstensi](ekstensi.md) bisa.

## Pengujian

```sh
make build
cd e2e && npm ci && npx playwright install && npx playwright test
```

Tes menjalankan server sungguhan dengan direktori data kosong, dalam ukuran laptop dan HP. CI
menjalankannya di Chromium, Firefox, dan WebKit. Untuk satu mesin saja: `BROWSERS=chromium npx playwright test`.
Tes langsung gagal bila halaman memuat sesuatu dari luar server, melanggar Content-Security-Policy,
atau memunculkan error skrip. Google diperankan oleh server tiruan (`e2e/tests/google.js`), dan Tailscale
oleh proxy HTTPS yang mengirim header yang sama.
