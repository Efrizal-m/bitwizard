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
| M2 | Web vault | Belum |
| M3 | 2FA TOTP, impor dan ekspor, backup otomatis, TLS atau VPN | Belum |
| M4 | Ekstensi browser | Belum |

Yang sudah berjalan di M1:

- Satu akun per server, dibuat sekali dengan token setup yang ditulis server ke direktori datanya.
- Login dengan kunci turunan Argon2id. Sesi bisa dilihat dan dicabut, dan kedaluwarsa setelah 30 hari tanpa aktivitas.
- Item login dan catatan aman, dengan tag, favorit, field kustom, sampah 30 hari, dan penghapusan permanen.
- Sinkronisasi antarperangkat dengan nomor revisi. Perubahan yang bertabrakan ditolak, tidak ditimpa.
- Ganti master password tanpa mengenkripsi ulang item, dengan pencabutan semua sesi lain.
- Pembatasan percobaan login dengan jeda yang makin panjang, dan log peristiwa keamanan.
- Salinan vault terenkripsi di perangkat, sehingga CLI tetap bisa membaca saat server mati.

## Cara kerja keamanannya

- Master password diolah di klien dengan Argon2id menjadi dua kunci terpisah: kunci autentikasi
  yang dikirim ke server, dan kunci pembungkus yang tidak pernah dikirim.
- Kunci pembungkus membuka vault key acak, dan vault key mengenkripsi setiap item dengan
  XChaCha20-Poly1305. Ciphertext terikat pada ID akun dan ID item.
- Server menyimpan hash kunci autentikasi, vault key yang terbungkus, dan ciphertext item. Nama
  item, URL, username, password, catatan, dan tag semuanya berada di dalam ciphertext.
- Klien menolak parameter KDF yang lemah dari server.
- Master password yang terlupa tidak bisa dipulihkan. Ini disengaja.

Rinciannya ada di [docs/crypto-spec.md](docs/crypto-spec.md).

## Mulai cepat

Butuh Go 1.27 atau lebih baru.

```sh
make build                       # menghasilkan bin/bitwizardd dan bin/bwz

# Terminal 1: server, mendengarkan di 127.0.0.1:8222
./bin/bitwizardd --data-dir ./data

# Terminal 2: buat akun, login, lalu pakai
./bin/bwz setup --server http://127.0.0.1:8222 --email kamu@example.com --setup-token-file ./data/setup-token
./bin/bwz login --server http://127.0.0.1:8222 --email kamu@example.com
./bin/bwz add --name "Email" --username kamu --uri https://mail.example.com --tag pribadi --generate
./bin/bwz list
./bin/bwz get Email --field password
```

`bwz help` menampilkan semua perintah. Master password diminta di terminal tanpa ditampilkan.
Untuk skrip, isi variabel lingkungan `BWZ_PASSWORD`.

Server menolak melayani HTTP polos di alamat selain loopback, dan CLI menolak mengirim ke server
`http://` selain loopback. Keduanya bisa dilonggarkan dengan `--insecure-http` dan `--insecure`
bila jalurnya sudah dilindungi, misalnya oleh VPN.

## Pengujian

```sh
make test          # semua test
make test-race     # dengan race detector
make test-wasm     # paket kripto sebagai WebAssembly, dijalankan dengan Node.js
make build && bash deploy/smoke.sh bin   # alur lengkap dengan binary sungguhan
```

Test end-to-end di `internal/client` menjalankan server, penyimpanan, dan klien yang sebenarnya,
termasuk dua perangkat yang saling bertabrakan dan pemeriksaan bahwa plaintext, kunci, dan token
tidak pernah muncul di file database maupun log server.

Tes di VPS dan cara deploy dijelaskan di [docs/deploy-vps.md](docs/deploy-vps.md).

## Struktur repo

| Lokasi | Isi |
|---|---|
| `cmd/bitwizardd` | Binary server |
| `cmd/bwz` | Binary CLI |
| `internal/vaultcrypto` | Kripto sisi klien, tanpa I/O, bisa di-compile ke WebAssembly |
| `internal/api` | Bentuk pesan JSON antara klien dan server |
| `internal/store` | Penyimpanan SQLite dan migrasi skema |
| `internal/server` | HTTP API, sesi, pembatasan login |
| `internal/client` | Klien API, enkripsi item, salinan lokal |
| `deploy` | Unit systemd, skrip pasang, smoke test |
| `docs` | Spesifikasi kripto dan panduan VPS |

## Batasan saat ini

- Belum ada 2FA, impor dan ekspor, web vault, maupun backup otomatis.
- CLI meminta master password di setiap perintah. Perintah `unlock` belum ada.
- Generator baru menghasilkan password acak, belum passphrase.
- Driver SQLite yang dipakai adalah `github.com/ncruces/go-sqlite3` (pure Go, tanpa CGO). Kode
  hanya memakai `database/sql`, jadi driver bisa diganti tanpa mengubah logika.
- Batasan kriptografi tercatat di bagian akhir [docs/crypto-spec.md](docs/crypto-spec.md).
