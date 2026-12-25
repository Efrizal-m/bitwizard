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

## Password lama

Saat password sebuah item diganti, yang lama pindah ke bagian "Password lama" di item itu. Yang disimpan
lima terakhir, dari web vault, ekstensi, maupun CLI. Dari sana password lama bisa dilihat, disalin, atau
dipakai lagi, misalnya kalau situsnya ternyata menolak password yang baru. "Hapus semuanya" membuangnya.
Di CLI, hal yang sama ada di `bwz history`.

Riwayat ini bagian dari item, jadi ikut terenkripsi, ikut di-backup, dan ikut dalam impor dan ekspor
Bitwarden. Klien yang lebih lama dari fitur ini, yaitu ekstensi sebelum versi 0.5.0 dan `bwz` yang belum
diperbarui, membuang riwayat sebuah item ketika mengubah item itu. Perbarui keduanya bersamaan dengan server.

## Kesehatan password

Laporannya ada di Akun, Kesehatan password. Hal yang sama tampil di bawah password setiap item yang
bermasalah, dan di CLI lewat `bwz health`.

- **Mudah ditebak.** Perkiraannya memakai cara [zxcvbn](https://github.com/dropbox/zxcvbn):
  password diurai menjadi potongan yang biasa dipakai orang, lalu dihitung berapa tebakan yang dibutuhkan.
  Potongannya antara lain password yang paling sering bocor, kata Indonesia dan Inggris, nama orang dan kota,
  nama situsnya, semua username di vault, tanggal, nomor HP, dan pola keyboard. Yang bisa ditemukan dalam
  sepuluh miliar tebakan dianggap mudah ditebak, begitu juga yang lebih pendek dari 8 karakter.
- **PIN** (4 sampai 6 angka) dinilai lebih longgar, karena panjangnya ditentukan situsnya. Yang ditandai hanya
  PIN yang dicoba semua orang lebih dulu, seperti 123456.
- **Dipakai di lebih dari satu situs.** Subdomain dari situs yang sama tidak dihitung, begitu juga aplikasi
  Android dari pembuat yang sama. Kalau dua alamat ternyata satu akun, seperti `live.com` dan `microsoft.com`,
  gabungkan keduanya dalam satu item.
- **Kebocoran** hanya diperiksa setelah kamu menekan tombolnya. Worker mengirim lima karakter pertama dari hash
  SHA-1 tiap password ke [Have I Been Pwned](https://haveibeenpwned.com/Passwords), menerima ratusan sisa hash
  yang berawalan sama, lalu mencocokkannya sendiri. Layanan itu tidak tahu password mana yang dimaksud, tetapi
  melihat alamat IP-mu dan alamat server ini. Server BitWizard tidak ikut dalam percakapan itu. Hasilnya dilupakan
  saat vault dikunci.

Semuanya dihitung di worker. Yang sampai ke halaman hanya ID item dan jenis masalahnya. Perkiraan ini alat bantu,
bukan jaminan: password yang tidak ditandai bisa saja lemah, terutama kalau memakai nama atau julukan yang tidak
ada di daftar mana pun. Password acak dari Generator sepanjang 12 karakter atau lebih tidak ditandai, kecuali
kalau isinya hanya angka.

Penilaian yang sama berlaku untuk master password baru dan password ekspor.

## Perlindungan halaman

- Content-Security-Policy hanya mengizinkan file dari server sendiri. Tidak ada skrip atau gaya inline,
  tidak ada CDN, dan form tidak bisa mengirim ke mana pun. Satu-satunya alamat lain adalah
  `api.pwnedpasswords.com/range/` untuk pemeriksaan kebocoran, dan hanya worker yang boleh menghubunginya.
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
