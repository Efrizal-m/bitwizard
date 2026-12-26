# Spesifikasi kripto BitWizard, format versi 1

Dokumen ini menjelaskan bagaimana BitWizard melindungi isi vault. Operasinya dijalankan klien, dan
implementasinya ada di `internal/vaultcrypto`. Server tidak pernah memegang kunci yang bisa membuka
vault. Yang dihitung server hanya hash untuk memeriksa login, enkripsi file backup, dan enkripsi
rahasianya sendiri.

## Primitif

| Fungsi | Algoritma | Sumber implementasi |
|---|---|---|
| Peregangan password | Argon2id versi 0x13 | `golang.org/x/crypto/argon2` |
| Turunan sub-kunci | HKDF-SHA256 (RFC 5869) | `crypto/hkdf` |
| Enkripsi terautentikasi | XChaCha20-Poly1305, nonce 24 byte | `golang.org/x/crypto/chacha20poly1305` |
| Hash | SHA-256 | `crypto/sha256` |
| Acak | CSPRNG sistem operasi | `crypto/rand` |

Tidak ada algoritma buatan sendiri. Semua kunci berukuran 32 byte.

## Hierarki kunci

```
master password (byte UTF-8 persis seperti diketik)
        |
        |  Argon2id(salt, memori, iterasi, paralelisme) -> 32 byte
        v
   master key  (hanya ada sesaat di memori klien)
        |
        +-- HKDF-SHA256(info = "bitwizard/v1/auth")   -> kunci autentikasi  (dikirim ke server saat login)
        |
        +-- HKDF-SHA256(info = "bitwizard/v1/backup") -> kunci backup       (diserahkan ke server)
        |
        +-- HKDF-SHA256(info = "bitwizard/v1/kek")    -> kunci pembungkus   (tidak pernah dikirim)
                                                              |
                                                              v
                                        membungkus vault key (32 byte acak, dibuat klien)
                                                              |
                                                              v
                                          mengenkripsi setiap item dan lampiran
```

HKDF dipakai dengan salt kosong, karena master key sudah acak seragam. Label `info` yang berbeda
membuat sub-kuncinya saling bebas: mengetahui kunci autentikasi atau kunci backup tidak membantu menebak
kunci pembungkus.

### Parameter Argon2id

Parameter disimpan per akun bersama salt acak 16 byte, lalu dikirim server ke klien saat prelogin.

| Parameter | Default akun baru | Batas yang diterima klien |
|---|---|---|
| Memori | 64 MiB | 19 MiB sampai 1 GiB |
| Iterasi | 3 | 2 sampai 16 |
| Paralelisme | 4 | 1 sampai 16 |

Klien menolak parameter di luar batas. Batas bawah penting untuk keamanan: server yang diretas
tidak boleh bisa meminta turunan kunci yang murah untuk ditebak.

Hasil ukur parameter default di mesin 2 vCPU (Xeon 2,3 GHz): sekitar 0,14 detik secara native dan
0,39 detik di WebAssembly (Node.js). Ukur ulang di perangkat terlemah yang dipakai dengan
`go test -run '^$' -bench DeriveDefault ./internal/vaultcrypto/`.

## Format envelope

Semua ciphertext memakai satu format:

```
envelope = versi (1 byte, 0x01) || nonce (24 byte acak) || ciphertext || tag (16 byte)
```

Data terkait (AAD) yang diautentikasi adalah `versi || konteks`, sehingga byte versi tidak bisa
diubah tanpa terdeteksi. Konteksnya:

| Isi envelope | Kunci | Konteks |
|---|---|---|
| Vault key | kunci pembungkus | `"bitwizard/v1/vault-key" 0x00 user_id` |
| Item | vault key | `"bitwizard/v1/item" 0x00 user_id 0x00 item_id` |
| Isi lampiran | vault key | `"bitwizard/v1/attachment" 0x00 user_id 0x00 attachment_id` |
| File backup atau ekspor | kunci file | `"bitwizard/v1/file" 0x00 baris_header` |
| Isi lampiran di dalam ekspor | kunci file | `"bitwizard/v1/file-part" 0x00 attachment_id` |
| Rahasia milik server | kunci server | `"bitwizard/v1/server-secret" 0x00 nama` |

`user_id`, `item_id`, dan `attachment_id` adalah 32 karakter heksadesimal yang dibuat klien. Karena ID
ikut diautentikasi, server tidak bisa menukar ciphertext dua item atau dua lampiran, atau memindahkannya
ke akun lain, tanpa membuat dekripsi gagal.

Nonce 24 byte dipilih acak untuk setiap enkripsi. Dengan ukuran itu peluang nonce berulang bisa
diabaikan, jadi klien tidak perlu menyimpan penghitung.

## Isi item

Plaintext sebuah item adalah satu dokumen JSON yang berisi semua datanya: jenis, nama, username, password,
URL, catatan, secret TOTP, field kustom, tag, penanda favorit, data kartu atau identitas, daftar lampiran,
dan paling banyak lima password lama beserta waktu digantinya. Sebelum dienkripsi, dokumen
ditambah spasi di belakang sampai panjangnya kelipatan 256 byte. Parser JSON mengabaikan spasi
itu, dan server hanya bisa melihat ukuran kasar item.

Field `v` adalah versi dokumen. Klien menolak versi yang tidak dikenalnya. Field baru yang boleh diabaikan
klien lama ditambahkan tanpa menaikkan versi, dan klien yang mengubah sebuah item wajib mempertahankan field
yang tidak dikenalnya.

Yang terlihat oleh server untuk setiap item hanyalah ID, nomor revisi, waktu dibuat, diubah, dan
dihapus, serta ukuran envelope.

## Lampiran

Isi setiap file dienkripsi sendiri dengan vault key, dan disimpan server terpisah dari item. Nama file,
ukuran sebenarnya, dan waktu ditambahkan ada di daftar lampiran di dalam dokumen item, jadi ikut terenkripsi.

Sebelum dienkripsi, isi file ditambah byte nol di belakang mengikuti skema
[PADMÉ](https://arxiv.org/abs/1806.03160), minimal sampai 256 byte. Tambahannya paling banyak 12 persen, dan
makin kecil untuk file yang makin besar. Server hanya bisa melihat ukuran kasarnya. Setelah didekripsi, isi
file dipotong lagi menurut ukuran di daftar.

Mengunggah berjalan dalam dua langkah: ciphertext dikirim lebih dulu, lalu item disimpan bersama daftar ID
lampiran yang dimilikinya. Dalam transaksi yang sama, server memberikan lampiran itu ke item dan menghapus
lampiran item yang tidak disebut lagi. Lampiran yang tidak diambil item mana pun dihapus setelah satu jam.
Klien lama yang tidak mengenal lampiran tidak mengirim daftar itu, dan lampirannya dibiarkan.

Yang terlihat oleh server untuk setiap lampiran hanyalah ID-nya, item pemiliknya, waktu diunggah, dan ukuran
envelope.

## Autentikasi

1. Klien meminta parameter KDF dan salt untuk emailnya (prelogin).
2. Klien menurunkan kunci autentikasi dan mengirimkannya lewat TLS.
3. Server menghitung `SHA-256("bitwizard/v1/auth-hash" 0x00 kunci_autentikasi)` dan
   membandingkannya dengan nilai tersimpan dalam waktu konstan.

Server hanya menyimpan hash itu. Database yang bocor tidak bisa dipakai untuk login. Menebak
master password dari database yang bocor tetap harus melewati Argon2id untuk setiap tebakan.

Di browser, token sesi disimpan sebagai cookie yang tidak bisa dibaca skrip. Setelah halaman dimuat
ulang, klien meminta parameter KDF dan vault key terbungkus lewat sesi itu (`GET /api/v1/session`),
lalu membukanya dengan master password. Artinya pemegang token sesi bisa memperoleh vault key
terbungkus, tetapi untuk membukanya tetap harus menebak master password lewat Argon2id.

Untuk email yang tidak terdaftar, prelogin mengembalikan salt palsu yang tetap (HMAC dari email
dengan rahasia server), sehingga jawaban prelogin tidak membocorkan ada tidaknya sebuah akun.

## Ganti master password

Klien menurunkan kunci baru dari password baru dengan salt baru, membungkus ulang vault key yang
sama, lalu mengirim kunci autentikasi lama sebagai bukti bersama kunci autentikasi baru, kunci backup
baru, dan vault key terbungkus yang baru. Item tidak dienkripsi ulang. Server mencabut semua sesi lain.

## File backup dan ekspor

Keduanya berupa file teks. Tanpa lampiran, isinya dua baris:

```
{"format":"bitwizard-backup","version":1,"created_at":1798164000000,"kdf":{...}}
<base64 dari satu envelope>
```

Kalau ada lampiran, `version` bernilai 2 dan setiap lampiran menambah satu baris base64 berisi envelope-nya
sendiri. Daftar lampiran di dalam envelope pertama menentukan baris mana milik lampiran mana, menurut
urutannya. Di dalam backup, envelope lampiran sama dengan yang disimpan server. Di dalam ekspor, isinya
dienkripsi ulang dengan kunci file. Jumlah lampiran dan ukuran kasarnya terlihat oleh siapa pun yang memegang
file itu. Baris yang hilang atau rusak hanya menghilangkan lampiran itu; sisanya tetap bisa dibuka.

Baris pertama adalah header yang bisa dibaca siapa saja: jenis file, waktu dibuat, dan parameter
Argon2id beserta salt. Baris itu diautentikasi byte demi byte sebagai konteks envelope, jadi tidak bisa
diubah tanpa terdeteksi. Parameter Argon2id di header tunduk pada batas yang sama seperti di atas.

| | `bitwizard-backup` | `bitwizard-export` |
|---|---|---|
| Dibuat oleh | server, setiap hari | klien, atas permintaan pengguna |
| Dibuka dengan | master password saat backup dibuat | password yang dipilih saat mengekspor |
| Label HKDF | `bitwizard/v1/backup` | `bitwizard/v1/export` |
| Isi | akun, item dan lampiran yang masih terenkripsi, setelan verifikasi dua langkah, log keamanan, koneksi Drive, tujuan notifikasi | item dan lampiran yang sudah didekripsi |

Server butuh kunci backup supaya bisa menulis backup tanpa ditemani. Kunci itu diserahkan klien sesudah
login atau membuka vault, disertai kunci autentikasi sebagai bukti. Yang bisa dibuka dengan kunci itu
hanyalah data yang memang sudah dipegang server; item di dalam backup tetap terkunci oleh vault key.

Pemulihan dilakukan klien: file didekripsi di perangkat, setiap item dan lampiran dicoba dibuka, lalu isinya
dikirim ke server baru bersama token setup. Server baru tidak pernah menerima master password.

## Verifikasi dua langkah

- Kode mengikuti RFC 6238 dengan HMAC-SHA-1, enam angka, dan langkah 30 detik. Secret-nya 20 byte acak
  yang dibuat klien.
- Server menerima kode untuk langkah sekarang serta satu langkah sebelum dan sesudahnya. Kode yang sudah
  dipakai, dan semua kode yang lebih lama, ditolak.
- Ada delapan kode pemulihan sekali pakai, masing-masing 80 bit acak. Server hanya menyimpan
  `SHA-256("bitwizard/v1/recovery-code" 0x00 kode)`.
- Kode yang salah dihitung sebagai login yang gagal, jadi ikut dibatasi.

Passkey mengikuti [Web Authentication Level 3](https://www.w3.org/TR/webauthn-3/):

- Perangkat membuat pasangan kunci (ES256, atau RS256 di sebagian komputer lama). Server hanya menyimpan bagian
  publiknya, ID-nya, alamat halaman tempat ia dibuat, namanya, dan hitungan tanda tangannya.
- Setiap permintaan memuat challenge 32 byte acak. Server mengingatnya di memori selama lima menit, untuk satu
  jawaban dan satu keperluan: masuk, mengubah verifikasi dua langkah, atau mendaftarkan passkey baru. Dua yang
  terakhir juga terikat ke sesi yang memintanya.
- Jawaban diterima kalau alamat halamannya persis sama dengan saat passkey itu didaftarkan, termasuk portnya, halaman itu
  tidak berada di dalam halaman lain, ada orang yang menyetujuinya, dan tanda tangannya cocok. Passkey yang menghitung
  tanda tangannya juga harus selalu maju. Kalau tidak, bisa jadi ada salinannya.
- PIN atau biometrik tidak diwajibkan server, karena faktor pertamanya sudah master password. Keterangan tentang merek
  perangkat (attestation) tidak diminta dan tidak diperiksa.
- Kode untuk masuk di tempat lain terdiri dari delapan angka acak. Membuatnya butuh master password dan passkey, bukan
  kode lain. Ia hanya ada di memori server, berlaku lima menit, dan sekali pakai.
- Setiap kali langkah kedua ditambah atau dihapus, kode itu dan semua permintaan yang belum dijawab langsung hangus.

Backup memuat passkey bersama setelan lainnya. Versi isi backup (`version`) lalu menjadi 2, supaya program lama yang
belum mengenal passkey menolaknya, dan tidak memulihkan akun tanpa langkah keduanya. Tanpa passkey, versinya tetap 1.

Verifikasi dua langkah melindungi login ke server, bukan enkripsinya. Orang yang sudah memegang salinan
database atau file backup tidak terhalang olehnya.

## Rahasia yang disimpan server

Empat hal harus bisa dibaca lagi oleh server: secret verifikasi dua langkah, kunci backup, koneksi ke
Google Drive, dan tujuan notifikasi beserta token atau password-nya. Semuanya disimpan di database dalam
envelope, dengan kunci acak 32 byte dari file terpisah (`server.key`). Salinan database saja tidak
membocorkannya. Orang yang menguasai server bisa membaca keduanya, tetapi tetap tidak bisa membuka vault.

## Pemeriksaan kebocoran

Atas permintaan pengguna, klien bisa menanyakan ke Have I Been Pwned apakah sebuah password pernah bocor.
Yang dikirim adalah lima digit heksadesimal pertama (20 bit) dari SHA-1 password itu, dengan header
`Add-Padding: true` supaya ukuran jawabannya tidak membocorkan pertanyaannya. Jawabannya memuat sisa hash dari
semua password bocor yang berawalan sama, dan dicocokkan di klien. Urutan pertanyaannya diacak. SHA-1 di sini
bukan pengaman, melainkan cara layanan itu menamai password.

Permintaan ini dikirim klien langsung, tidak lewat server BitWizard. Kalau lewat server, server yang diretas akan
mengetahui 20 bit dari hash setiap password.

## Test vector

`internal/vaultcrypto/testdata/vectors.json` dihasilkan oleh `gen_vectors.py`, implementasi
referensi terpisah dalam Python (pustaka `cryptography` di atas OpenSSL, ditambah HChaCha20 yang
ditulis dari spesifikasi dan dicek terhadap vektor draft-irtf-cfrg-xchacha). Test Go memeriksa
bahwa turunan kunci, envelope, pembungkusan vault key, enkripsi item dan lampiran, serta kedua versi file
menghasilkan byte yang sama persis dengan referensi itu, baik pada build native maupun WebAssembly:

```
make test        # native
make test-wasm   # GOOS=js GOARCH=wasm, dijalankan dengan Node.js
```

Pemeriksaan passkey diuji dengan vektor dari spesifikasinya sendiri, bagian 16, di
`internal/webauthn/testdata/vectors.json`.

## Batasan yang diketahui

- Password tidak dinormalisasi Unicode. Karakter yang sama tetapi diketik dengan urutan kode
  berbeda di perangkat lain akan menghasilkan kunci berbeda. Passphrase ASCII aman dari masalah ini.
- Penghapusan kunci dari memori di CLI bersifat upaya terbaik, karena garbage collector Go bisa
  menyalin data sebelum dihapus. Di web vault, mengunci membuang seluruh memori worker. Lihat
  [web-vault.md](web-vault.md) untuk batasan khusus browser.
- Klien belum mengingat parameter KDF dari login sebelumnya. Penurunan parameter oleh server
  dibatasi oleh batas bawah di atas, tetapi belum dideteksi sebagai perubahan.
- Server yang diretas tidak bisa membaca atau memalsukan item dan lampiran, tetapi bisa menyembunyikannya
  atau menyajikan kembali versi lama sebuah item yang ciphertext-nya masih sah. Klien belum
  mendeteksi hal itu.
- Kerahasiaan bergantung pada kekuatan master password. Format ini tidak melindungi password yang
  lemah dari tebakan offline setelah database atau file backup bocor.
- File backup lama tetap terbuka dengan master password lama. Setelah password itu bocor, backup dan
  ekspor lama harus dihapus. Lihat [backup.md](backup.md).
