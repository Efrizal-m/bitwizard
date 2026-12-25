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
| Service worker | `internal/webui/static/sw.js` | Membuka halaman saat server tidak menjawab. Hanya terpasang kalau akses offline aktif. |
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
- **Penyimpanan browser** tidak dipakai, kecuali kalau kamu menyalakan [akses offline](#akses-offline).
  Setelah halaman dimuat ulang, vault diambil lagi dari server dan master password diminta kembali.
- **File impor, ekspor, backup, dan lampiran** dibuka dan ditulis di worker. Server hanya menerima item dan
  lampiran yang sudah dienkripsi. Pengecualiannya pemulihan: isi backup dikirim ke server baru setelah dibuka, tetapi isinya
  sama dengan yang memang disimpan server, yaitu item yang masih terenkripsi.
- **Kunci backup** diserahkan browser ke server saat master password diketik. Kunci itu hanya bisa
  membuka file backup, bukan vault di dalamnya. Lihat [crypto-spec.md](crypto-spec.md).

## Kapan vault terkunci

- Setelah 15 menit tanpa aktivitas, termasuk bila komputer baru bangun dari mode tidur.
- Saat tombol Kunci ditekan, halaman dimuat ulang, atau halaman ditinggalkan.

Clipboard dibersihkan 30 detik setelah menyalin. Browser hanya mengizinkannya saat halaman sedang
aktif, jadi bila kamu sedang di aplikasi lain, pembersihan dilakukan begitu kamu kembali. Riwayat
clipboard milik sistem operasi atau keyboard HP tidak bisa dibersihkan dari browser.

## Akses offline

Di Akun, Akses offline, kamu bisa menyimpan salinan vault di browser yang sedang dipakai. Sesudah itu
BitWizard bisa dibuka di perangkat itu saat server mati atau perangkatnya tidak tersambung. Fitur ini mati
sampai kamu menyalakannya, dan berlaku per browser.

- **Yang disimpan** ada dua: halaman BitWizard, oleh service worker, dan salinan vault, di IndexedDB. Isi
  salinan itu sama dengan yang dipegang server: email, vault key yang terbungkus, dan item yang terenkripsi.
- **Membukanya** tetap butuh master password. Verifikasi dua langkah tidak ikut ditanyakan, karena itu urusan
  server. Jadi orang yang memegang perangkatnya bisa menebak master password tanpa batas percobaan, dan yang
  menahannya hanya Argon2id dan master password yang kuat.
- **Isinya hanya bisa dibaca**, disalin, dan diekspor. Kode verifikasi dan kesehatan password tetap berjalan.
  Mengubah item menunggu sampai server terjangkau, jadi tidak pernah ada dua versi yang harus digabung.
- **Halaman menandai** kalau yang tampil adalah salinan, dan dari kapan. Selama halamannya terlihat, server terus
  dicoba, paling jarang setiap 30 detik.
- **Kalau server terjangkau**, halamannya selalu diambil dari server, supaya versi baru langsung dipakai. Vault
  dibuka dari salinan, lalu disamakan dengan server sebelum ditampilkan. Kalau server butuh lebih dari
  1,5 detik, salinannya tampil lebih dulu.

Salinan dihapus saat kamu keluar di perangkat itu, atau saat kamu menekan Hapus salinan. Kalau kamu mengeluarkan
perangkat itu atau mengganti master password lewat perangkat lain, atau kalau sesinya kedaluwarsa, salinannya
dihapus begitu perangkat itu menghubungi server. Sebelum itu, salinannya masih bisa dibuka dengan master password
yang lama.

Ada satu pengecualian: salinan tidak dihapus dan tidak ditimpa kalau isinya tidak semuanya ada di server, misalnya
karena server dipasang ulang atau dipulihkan dari backup yang lebih lama. Salinan itu bisa jadi satu-satunya yang
tersisa. Halaman masuk menawarkan untuk membukanya, dan isinya bisa diekspor lalu diimpor ke server yang baru. Untuk
memutuskan ini, server punya nama acak untuk databasenya, dan menjawab apakah ia memegang database itu sampai
revisi tertentu.

Browser boleh menghapus salinan ini sendiri, misalnya saat ruang penyimpanan hampir habis. Safari menghapusnya
kalau BitWizard tidak dibuka selama 7 hari, kecuali BitWizard sudah ditambahkan ke Layar Utama. Akses offline butuh
HTTPS, atau alamat `127.0.0.1` lewat terowongan SSH.

## Kartu dan identitas

Selain login dan catatan, sebuah item bisa berupa kartu (nomor, nama, masa berlaku, kode keamanan, PIN) atau
identitas (nama lengkap, NIK, tanggal lahir, alamat, NPWP, paspor, SIM, dan seterusnya). Yang tidak diisi tidak
ditampilkan. Nomor kartu, NIK, dan nomor lain yang rawan disembunyikan sampai kamu menekan Lihat, dan di daftar
hanya empat angka terakhir kartunya yang tampil. Kalau nomor kartu salah ketik, form memberi tahu, karena angka
terakhir di kartu adalah angka pemeriksa.

Kartu dan identitas dari Bitwarden masuk apa adanya. Kalau kamu mengimpor sebelum versi ini, keduanya masih
berupa catatan dengan tag `#kartu` dan `#identitas`: impor file yang sama sekali lagi, periksa hasilnya, lalu
hapus catatan lamanya.

## Lampiran

Setiap item bisa membawa file: foto KTP, kode cadangan, sertifikat. Tekan **Lampirkan file** di halaman item.

- **Batasnya** 10 MB per file dan 50 MB untuk seluruh vault, termasuk yang ada di sampah. Semua lampiran ikut di
  setiap file backup, jadi ini tempat untuk dokumen penting, bukan pengganti Google Drive.
- **Foto besar** bisa diperkecil sebelum dikirim. BitWizard menunjukkan ukuran sebelum dan sesudahnya, lalu kamu
  yang memutuskan. Sisi panjangnya jadi 2400 piksel, cukup untuk membaca tulisan di foto satu halaman surat. Data
  di dalam foto, seperti lokasi, ikut hilang.
- **Lihat** membuka foto dan file teks tanpa menyimpannya di perangkat. File lain, seperti PDF, harus diunduh dulu.
- **Unduh** menyimpan salinan tanpa enkripsi. Hapus salinan itu setelah dipakai, juga dari tempat sampah
  perangkatnya.
- **Hapus** berlaku langsung, tidak lewat sampah. Kalau item-nya yang dibuang ke sampah, lampirannya ikut, dan
  kembali saat item itu dipulihkan.
- Filter **Lampiran** di atas daftar menampilkan item yang punya file beserta ukurannya, dan total yang terpakai.

Nama file, isinya, dan ukuran persisnya tidak terlihat oleh server; lihat [crypto-spec.md](crypto-spec.md#lampiran).
Di CLI, hal yang sama ada di `bwz files`. Ekstensi hanya menampilkan nama filenya.

Isi lampiran tidak ikut disalin untuk [akses offline](#akses-offline). Ekspor terenkripsi membawanya, sedangkan
ekspor ke format Bitwarden tidak, karena format itu tidak punya tempat untuk file. Lampiran yang ada di Bitwarden
juga tidak ikut terimpor: ekspor vault-nya sebagai `.zip (with attachments)`, impor file `.json` di dalamnya, lalu
lampirkan file-filenya sendiri.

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

## Verifikasi dua langkah

Di Akun, Verifikasi dua langkah, kamu bisa mewajibkan langkah kedua setelah master password untuk masuk dari
perangkat baru. Ada dua cara, dan keduanya boleh dipakai bersama:

| | Passkey | Aplikasi autentikator |
|---|---|---|
| Yang kamu lakukan | Sidik jari, wajah, atau PIN perangkat, atau menyentuh security key | Mengetik enam angka dari aplikasi di HP |
| Berlaku di | Web vault, di alamat tempat passkey itu dibuat | Web vault, ekstensi, dan `bwz`, di alamat mana pun |
| Di halaman palsu | Tidak berfungsi, karena browser hanya memakainya di alamat aslinya | Kode yang kamu ketik di sana bisa langsung dipakai pencurinya |

Cara yang pertama diaktifkan datang bersama delapan kode pemulihan. Catat di kertas: tanpa itu, HP yang hilang bisa
membuatmu tidak bisa masuk lagi.

- **Alamat untuk passkey** harus memakai HTTPS dan punya nama, jadi siapkan [Tailscale](akses-hp.md) lebih dulu. Di
  `http://127.0.0.1:8222` passkey tidak bisa dibuat. Lewat terowongan SSH, `http://localhost:8222` bisa, tetapi
  passkey-nya hanya berlaku di sana. Kalau alamat servermu berubah, passkey yang lama tidak ikut pindah.
- **Di tempat lain**, yaitu di ekstensi, di `bwz`, dan di perangkat yang tidak menyimpan passkey-mu, masuklah dengan
  kode. Buka halaman ini di perangkat yang punya passkey, lalu tekan **Buat kode**. Kodenya berlaku lima menit untuk
  satu kali masuk.
- **Passkey bisa tersinkron** ke perangkatmu yang lain oleh pengelola password dari Google, Apple, atau yang lain. Kalau
  begitu, satu passkey cukup untuk semuanya. Paling banyak ada delapan, karena sebagian security key tidak bisa
  menjawab kalau ditanya lebih dari itu.
- **Mengubah apa pun** di halaman itu butuh master password dan salah satu langkah kedua yang sudah ada.
- **Menghapus passkey di sini** membuatnya tidak berlaku lagi. Di HP atau pengelola password-mu ia masih tampil sampai
  kamu menghapusnya di sana.

Passkey tidak menggantikan master password, karena hanya master password yang bisa membuka enkripsi vault. Perangkat
yang sudah masuk juga tetap dibuka dengan master password saja. Kalau aplikasi autentikator ikut dipakai, kode darinya
tetap bisa ditipu lewat halaman palsu. Jadi ketik kode hanya di alamat yang benar.

## Perlindungan halaman

- Content-Security-Policy hanya mengizinkan file dari server sendiri. Tidak ada skrip atau gaya inline,
  tidak ada CDN, dan form tidak bisa mengirim ke mana pun. Satu-satunya alamat lain adalah
  `api.pwnedpasswords.com/range/` untuk pemeriksaan kebocoran, dan hanya worker yang boleh menghubunginya.
- Isi vault selalu ditampilkan sebagai teks, tidak pernah sebagai HTML. Di browser yang mendukung
  Trusted Types, aturan itu juga dipaksakan oleh browser.
- Hanya alamat `http` dan `https` yang menjadi tautan.
- Lampiran tidak pernah dibuka sebagai halaman. Foto digambar ke kanvas, teks tampil sebagai teks, dan selain
  itu hanya bisa diunduh.
- Server menolak permintaan yang mengubah data bila berasal dari situs lain.
- Master password diminta lagi untuk mengubah verifikasi dua langkah, menghubungkan atau memutuskan
  Google Drive dan notifikasi, dan mengekspor. Halaman yang ditinggal terbuka tidak cukup untuk itu.

## Batasan

- **Kamu mempercayai server setiap kali membuka halaman ini.** Server yang diretas bisa menyajikan
  halaman yang sudah diubah dan mencuri master password. Ini batas bawaan semua web vault. CLI tidak
  punya kelemahan ini karena dipasang terpisah dari server.
- String JavaScript tidak bisa dihapus paksa dari memori. Master password dan rahasia yang sempat
  ditampilkan bisa tertinggal di memori halaman sampai browser membersihkannya.
- Kalau secret TOTP sebuah akun disimpan di vault, password dan kodenya berada di tempat yang sama.
  Untuk akun terpenting, seperti email dan akun Google yang menyimpan backup, aplikasi autentikator
  terpisah tetap lebih aman.
- Peringatan di luar aplikasi, misalnya saat backup gagal, hanya datang kalau [notifikasi](notifikasi.md) sudah diatur.
- Salinan offline di browser hanya bisa dibaca, tidak memuat isi lampiran, dan bukan pengganti [backup](backup.md).

## Pengujian

```sh
make build
cd e2e && npm ci && npx playwright install && npx playwright test
```

Tes menjalankan server sungguhan dengan direktori data kosong, dalam ukuran laptop dan HP. CI
menjalankannya di Chromium, Firefox, dan WebKit. Untuk satu mesin saja: `BROWSERS=chromium npx playwright test`.
Tes langsung gagal bila halaman memuat sesuatu dari luar server, melanggar Content-Security-Policy,
atau memunculkan error skrip. Google, Telegram, ntfy, dan server email diperankan oleh server tiruan
(`e2e/tests/google.js` dan `messengers.js`), dan Tailscale oleh proxy HTTPS yang mengirim header yang sama.
