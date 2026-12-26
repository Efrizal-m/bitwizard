# BitWizard

Password manager pribadi yang di-host sendiri. Satu binary Go, satu file SQLite, dan enkripsi
end-to-end: server hanya menyimpan ciphertext dan tidak pernah menerima master password.

> **Status: masih dikembangkan dan belum diaudit.** Jangan jadikan ini satu-satunya tempat
> menyimpan password. Tetap pakai password manager yang sekarang secara paralel.

## Yang sudah ada

| Tahap | Isi | Status |
|---|---|---|
| M0 | Paket kripto, spesifikasi format, test vector dari implementasi referensi terpisah | Selesai |
| M1 | Server API, penyimpanan SQLite, pustaka klien, CLI `bwz` | Selesai |
| M2 | Web vault untuk laptop dan HP | Selesai |
| M3 | Backup ke Google Drive dan pemulihan, impor dan ekspor, 2FA, akses dari HP lewat Tailscale | Selesai, menunggu dicoba dengan Google dan Tailscale sungguhan |
| M4 | Ekstensi untuk Chrome dan Firefox, kode verifikasi per item | Selesai |
| M5 | Riwayat password, kesehatan password, akses offline, notifikasi, kartu, identitas, lampiran, dan passkey | Selesai |

Yang sudah berjalan:

- Web vault: buat akun, login, cari, tambah, ubah, generator, salin dengan pembersihan clipboard,
  kunci otomatis setelah 15 menit, sampah, daftar perangkat, dan ganti master password.
- Satu akun per server, dibuat sekali dengan token setup yang ditulis server ke direktori datanya.
- Login dengan kunci turunan Argon2id. Sesi bisa dilihat dan dicabut, dan kedaluwarsa setelah 30 hari tanpa aktivitas.
- Item login, kartu, identitas, dan catatan aman, dengan tag, favorit, field kustom, sampah 30 hari, dan
  penghapusan permanen.
- Lampiran terenkripsi sampai 10 MB per file, misalnya foto KTP atau kode cadangan. Foto dan teks bisa dilihat
  tanpa disimpan di perangkat, dan semuanya ikut di setiap backup.
- Sinkronisasi antarperangkat dengan nomor revisi. Perubahan yang bertabrakan ditolak, tidak ditimpa.
- Ganti master password tanpa mengenkripsi ulang item, dengan pencabutan semua sesi lain.
- Pembatasan percobaan login dengan jeda yang makin panjang, dan log peristiwa keamanan.
- Salinan vault terenkripsi di perangkat, sehingga vault tetap bisa dibaca saat server mati: selalu di CLI dan
  ekstensi, dan di web vault kalau kamu menyalakannya. Web vault bisa dipasang di layar utama HP.
- Backup terenkripsi setiap hari, paling lambat satu jam setelah ada perubahan, di server dan di Google
  Drive milik sendiri. Server baru bisa dipulihkan hanya dengan satu file dan master password.
- Verifikasi dua langkah dengan passkey, aplikasi autentikator, atau keduanya, dan kode pemulihan sekali pakai.
- Impor dari Bitwarden, Chrome, Edge, Firefox, dan Safari tanpa menggandakan item. Ekspor ke file
  terenkripsi atau ke format Bitwarden.
- Akses dari HP lewat Tailscale dengan HTTPS, tanpa membuka port ke internet.
- Ekstensi browser yang mengisi login dengan satu pintasan, termasuk di halaman masuk yang bertahap,
  menyimpan login baru, membuat password, dan tetap berfungsi saat server tidak terjangkau.
- Kode verifikasi enam angka untuk akun yang secret TOTP-nya tersimpan, di web vault, ekstensi, dan CLI.
- Lima password terakhir setiap item tetap tersimpan, dan bisa dipakai lagi.
- Notifikasi lewat Telegram, ntfy, atau email saat ada login baru, percobaan masuk yang gagal berulang kali,
  perubahan keamanan akun, atau backup yang gagal.
- Laporan kesehatan password: mana yang mudah ditebak dan mana yang dipakai di lebih dari satu situs. Kalau
  kamu memintanya, juga mana yang pernah bocor menurut Have I Been Pwned, tanpa mengirim password-nya.

## Cara kerja keamanannya

- Master password diolah di klien dengan Argon2id menjadi tiga kunci terpisah. Kunci autentikasi dan
  kunci backup diserahkan ke server, sedangkan kunci pembungkus tidak pernah dikirim. Kunci backup hanya
  membuka file backup, bukan vault di dalamnya.
- Kunci pembungkus membuka vault key acak, dan vault key mengenkripsi setiap item dan lampiran dengan
  XChaCha20-Poly1305. Ciphertext terikat pada ID akun dan ID item atau lampiran.
- Server menyimpan hash kunci autentikasi, vault key yang terbungkus, dan ciphertext. Nama item, URL,
  username, password, catatan, tag, dan nama file lampiran semuanya berada di dalam ciphertext.
- Klien menolak parameter KDF yang lemah dari server.
- Web vault memakai kode kripto Go yang sama dengan CLI, di-compile ke WebAssembly. Vault key hanya
  ada di memori sebuah Web Worker, dan mengunci vault mematikan worker itu. Salinan untuk akses offline
  tersimpan dalam bentuk yang sama dengan di server, jadi tetap butuh master password.
- Master password yang terlupa tidak bisa dipulihkan. Ini disengaja.

- Ekstensi hanya masuk ke sebuah halaman saat pengguna memintanya, tidak menambahkan apa pun ke halaman
  itu, dan menolak mengisi login di situs yang bukan tempatnya.

Rinciannya ada di [docs/crypto-spec.md](docs/crypto-spec.md), [docs/web-vault.md](docs/web-vault.md), dan
[docs/ekstensi.md](docs/ekstensi.md).

## Panduan

- [Tes dan deploy ke VPS](docs/deploy-vps.md)
- [Backup ke Google Drive dan pemulihan](docs/backup.md)
- [Memakai dari HP lewat Tailscale](docs/akses-hp.md)
- [Notifikasi lewat Telegram, ntfy, atau email](docs/notifikasi.md)
- [Ekstensi untuk Chrome dan Firefox](docs/ekstensi.md)

## Mulai cepat

Butuh Go 1.27 atau lebih baru.

```sh
make build                       # menghasilkan bin/bitwizardd (dengan web vault) dan bin/bwz
./bin/bitwizardd --data-dir ./data
```

Buka <http://127.0.0.1:8222>, lalu buat akun dengan token di `./data/setup-token`.

Hal yang sama lewat CLI:

```sh
./bin/bwz setup --server http://127.0.0.1:8222 --email kamu@example.com --setup-token-file ./data/setup-token
./bin/bwz login --server http://127.0.0.1:8222 --email kamu@example.com
./bin/bwz add --name "Email" --username kamu --uri https://mail.example.com --tag pribadi --generate
./bin/bwz list
./bin/bwz get Email --field password
```

`bwz help` menampilkan semua perintah. Master password diminta di terminal tanpa ditampilkan. Supaya
tidak ditanya di setiap perintah, jalankan `eval "$(bwz unlock)"`. Untuk skrip, isi variabel lingkungan
`BWZ_PASSWORD`.

Server menolak melayani HTTP polos di alamat selain loopback, dan CLI menolak mengirim ke server
`http://` selain loopback. Keduanya bisa dilonggarkan dengan `--insecure-http` dan `--insecure`
bila jalurnya sudah dilindungi, misalnya oleh VPN.

## Pengujian

```sh
make test          # semua test
make test-race     # dengan race detector
make test-wasm     # kripto, pencocokan alamat, dan kekuatan password sebagai WebAssembly, dengan Node.js
make build && bash deploy/smoke.sh bin   # alur lengkap dengan binary sungguhan
cd e2e && npm ci && npx playwright test  # web vault di browser sungguhan
```

Cara menguji ekstensi ada di [docs/ekstensi.md](docs/ekstensi.md#untuk-pengembang).

Test end-to-end di `internal/client` menjalankan server, penyimpanan, dan klien yang sebenarnya,
termasuk dua perangkat yang saling bertabrakan, pemulihan di server kedua, dan pemeriksaan bahwa
plaintext, kunci, dan token tidak pernah muncul di database, backup, maupun log server.

## Struktur repo

| Lokasi | Isi |
|---|---|
| `cmd/bitwizardd` | Binary server |
| `cmd/bwz` | Binary CLI |
| `cmd/webvault`, `cmd/extension` | Inti web vault dan inti ekstensi, di-compile ke WebAssembly |
| `extension` | Halaman dan skrip ekstensi browser |
| `internal/vaultcrypto` | Kripto sisi klien, tanpa I/O, bisa di-compile ke WebAssembly |
| `internal/api` | Bentuk pesan JSON antara klien dan server |
| `internal/store` | Penyimpanan SQLite dan migrasi skema |
| `internal/server` | HTTP API, sesi, pembatasan login, verifikasi dua langkah |
| `internal/backup` | Backup terenkripsi, jadwalnya, dan Google Drive |
| `internal/notify` | Notifikasi: kejadian mana yang diberitahukan, antreannya, dan pengirimannya |
| `internal/keyring` | Enkripsi rahasia yang harus bisa dibaca lagi oleh server |
| `internal/totp` | Kode verifikasi (RFC 6238), untuk masuk ke server ini dan untuk akun di dalam vault |
| `internal/webauthn` | Memeriksa passkey (Web Authentication Level 3) saat didaftarkan dan dipakai |
| `internal/client` | Klien API, enkripsi item, generator, impor, ekspor, pemulihan. Dipakai CLI, web vault, dan ekstensi |
| `internal/bridge`, `internal/promise` | Penghubung antara halaman JavaScript dan inti WebAssembly |
| `internal/site`, `internal/fill` | Mencocokkan alamat halaman dengan login yang tersimpan |
| `internal/strength`, `internal/words` | Menilai apakah sebuah password mudah ditebak, dan daftar kata untuk passphrase |
| `internal/webui` | Halaman web vault dan penyajiannya |
| `e2e` | Tes browser dengan Playwright |
| `tools/extension` | Mengemas ekstensi untuk setiap browser |
| `deploy` | Unit systemd, skrip pasang, skrip Tailscale, smoke test |
| `docs` | Panduan, spesifikasi kripto, dan halaman yang diwajibkan Google |

## Batasan saat ini

- Tanpa koneksi ke server, vault hanya bisa dibaca, dan lampiran tidak bisa dibuka.
- Lampiran dibatasi 50 MB untuk seluruh vault, karena setiap backup memuat semuanya. PDF harus diunduh dulu
  untuk dibaca.
- Ekstensi belum ada di toko Chrome maupun Firefox, jadi dipasang sendiri.
- Notifikasi dikirim oleh server itu sendiri, jadi server yang mati tidak bisa memberi tahu.
- Passkey untuk situs lain tidak bisa diimpor atau disimpan. Passkey untuk masuk ke BitWizard sendiri hanya berlaku
  di web vault.
- Kata-kata passphrase berbahasa Inggris, dari daftar kata EFF.
- Driver SQLite yang dipakai adalah `github.com/ncruces/go-sqlite3` (pure Go, tanpa CGO). Kode
  hanya memakai `database/sql`, jadi driver bisa diganti tanpa mengubah logika.
- Batasan kriptografi tercatat di bagian akhir [docs/crypto-spec.md](docs/crypto-spec.md).

Font, daftar kata, daftar password umum, dan daftar domain dari pihak lain tercantum di [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
