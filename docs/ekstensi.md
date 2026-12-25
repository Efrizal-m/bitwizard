# Ekstensi browser

Ekstensi mengisi login dari vault-mu langsung di halaman situs, menyimpan login baru, dan membuat
password. Bisa dipasang di Chrome, Edge, Brave, dan browser lain yang sekeluarga dengan Chrome, serta
di Firefox 149 atau lebih baru.

## 1. Ambil paketnya

Buka [daftar CI](https://github.com/Efrizal-m/bitwizard/actions/workflows/ci.yml?query=branch%3Amain),
pilih yang paling atas dengan tanda centang hijau, lalu unduh `bitwizard-extension` di bagian Artifacts.
Isinya satu zip untuk setiap browser. Kamu harus masuk ke GitHub dulu.

Kalau punya Go, membuatnya sendiri cukup dengan `make extension`. Hasilnya ada di `dist/extension`.

## 2. Pasang

### Chrome, Edge, Brave

1. Ekstrak `bitwizard-chrome.zip` ke folder yang tidak akan kamu pindahkan atau hapus.
2. Buka `chrome://extensions` dan nyalakan **Mode developer**.
3. Klik **Muat yang belum dibuka**, lalu pilih folder tadi.
4. Klik ikon puzzle di toolbar, lalu sematkan BitWizard.

Mode developer harus tetap menyala. Kalau dimatikan, Chrome ikut mematikan ekstensi yang dipasang dengan
cara ini.

Untuk memperbarui, timpa isi folder itu dengan versi baru, lalu tekan tombol muat ulang di kartu
BitWizard. Sambungan ke server tidak hilang.

### Firefox

Firefox hanya mau memasang ekstensi yang ditandatangani Mozilla. Tanda tangannya gratis, dan
ekstensinya tidak perlu tampil di toko mereka.

1. Masuk ke [addons.mozilla.org/developers](https://addons.mozilla.org/developers/), pilih
   **Submit a New Add-on**, lalu **On your own**.
2. Unggah `bitwizard-firefox.zip`. Peringatan tentang `offscreen` dan `openOrClosedShadowRoot` boleh
   diabaikan, karena keduanya hanya dipakai di Chrome.
3. Mozilla bertanya apakah ada kode hasil kompilasi. Jawab ya, untuk `core.wasm`. Unggah kode sumbernya
   (di halaman repo: **Code**, **Download ZIP**) dan tulis cara membangunnya: `make extension` dengan
   Go 1.27.
4. Unduh file `.xpi` yang sudah ditandatangani, lalu buka dengan Firefox.

Untuk sekadar mencoba, buka `about:debugging#/runtime/this-firefox`, klik **Load Temporary Add-on**, dan
pilih zip-nya. Ekstensi yang dipasang begini hilang saat Firefox ditutup.

## 3. Sambungkan ke server

Halaman setelan terbuka sendiri setelah ekstensi terpasang. Isi alamat yang biasa kamu buka untuk web
vault, email, dan master password, lalu tekan **Sambungkan**. Browser akan bertanya apakah ekstensi boleh
mengakses alamat itu.

Alamatnya harus `https://`, misalnya dari [Tailscale](akses-hp.md). Lewat terowongan SSH, alamat
`http://127.0.0.1:8222` juga bisa.

Kalau verifikasi dua langkah aktif, ekstensi lalu meminta kode dari aplikasi autentikator. Passkey belum bisa dipakai di
ekstensi. Sebagai gantinya, buka web vault, Akun, Verifikasi dua langkah, tekan **Buat kode**, lalu ketik kode itu di
ekstensi.

## Memakainya

| Tombol | Yang terjadi |
|---|---|
| `Alt+L` | Mengisi login di halaman yang sedang terbuka |
| `Alt+Shift+L` | Membuka popup, sama seperti mengklik ikonnya |

- **Masuk ke situs.** Buka halaman masuknya, tekan `Alt+L`, lalu Enter. Kalau situsnya meminta kode
  verifikasi di halaman berikutnya, tekan `Alt+L` sekali lagi.
- **Kode verifikasi.** Simpan secret TOTP-nya di item itu lewat web vault. Kodenya lalu tampil di popup
  dan ikut terisi. Untuk akun terpenting, aplikasi autentikator terpisah tetap lebih aman.
- **Lebih dari satu akun.** Popup terbuka supaya kamu bisa memilih. Panah atas dan bawah untuk pindah,
  Enter untuk mengisi.
- **Login baru.** Ketik di situsnya seperti biasa, lalu buka popup sebelum menekan tombol masuk. Popup
  menawarkan untuk menyimpannya. Kalau mau ditawari sendiri sesudah masuk, nyalakan di Setelan.
- **Akun baru.** Di formulir pendaftaran, buka popup, pilih **Buat login baru**, lalu **Simpan dan isi**.
  Password acaknya langsung terisi, juga di kolom ulangi password.
- **Password yang diganti.** Kalau password yang kamu ketik berbeda dari yang tersimpan, popup menawarkan untuk
  memperbaruinya. Yang sebelumnya pindah ke "Password lama" di item itu. Dari sana ia bisa dipakai lagi.
- **Mencari.** Buka popup lalu langsung mengetik. Pencarian mencakup seluruh vault.

Ekstensi tidak pernah menekan tombol masuk sendiri. Pintasannya bisa diganti lewat Setelan.

## Kapan sebuah login ditawarkan

Login ditawarkan di situs yang sama dengan alamat yang tersimpan, termasuk subdomainnya: login untuk
`tokopedia.com` juga cocok di `seller.tokopedia.com`. Batas sebuah situs diambil dari
[Public Suffix List](https://publicsuffix.org), daftar yang juga dipakai browser, jadi
`budi.github.io` tidak dianggap sama dengan `siti.github.io`.

Situs tiruan seperti `tokopedla.com` tidak mendapat apa-apa. Kamu masih bisa mencari login-nya di popup
dan menambahkan alamat baru, tetapi ekstensi menampilkan kedua alamatnya lebih dulu supaya bisa kamu
bandingkan. Halaman tanpa HTTPS juga tidak ditawari, kecuali alamatnya memang tersimpan dengan `http://`.

## Yang disimpan di browser

- **Di disk:** salinan vault yang terenkripsi, token sesi, email, dan alamat server. Sama seperti yang
  disimpan CLI. Karena ada salinan ini, login tetap bisa diisi saat server tidak terjangkau.
- **Di memori:** kunci vault, selama vault terbuka. Ia tidak pernah ditulis ke disk dan tidak bisa dibaca
  halaman web.

Vault terkunci setelah 15 menit komputer tidak dipakai, saat layar dikunci, sehabis komputer tidur lebih
dari 15 menit, saat browser ditutup, dan saat kamu menekan **Kunci**. Password yang disalin dihapus dari
clipboard setelah 30 detik.

Kalau laptop hilang, buka Akun, Perangkat di web vault dan keluarkan perangkat bernama "Ekstensi …".
Begitu ekstensinya menghubungi server lagi, salinan vault di sana dihapus. Orang yang memegang laptopnya
bisa mencegah itu dengan tidak menyambungkannya ke internet, jadi yang benar-benar melindungi salinan itu
adalah master password-mu.

## Izin yang diminta

| Izin | Untuk apa |
|---|---|
| Alamat server-mu | Mengambil dan menyimpan item |
| Halaman yang sedang terbuka, hanya saat kamu membuka popup atau menekan pintasan | Mengisi dan membaca kolom login |
| Penyimpanan, waktu, status tidak aktif, dan menulis ke clipboard | Salinan terenkripsi, kunci otomatis, dan membersihkan clipboard |
| Semua situs, **hanya kalau kamu menyalakan** "Tawarkan menyimpan" | Mengetahui bahwa kamu baru saja masuk ke sebuah situs |

Ekstensi tidak menambahkan tombol atau menu ke halaman web. Password manager yang melakukannya
[pernah dikelabui](https://thehackernews.com/2025/08/dom-based-extension-clickjacking.html) oleh halaman jahat yang
menyembunyikan menunya dan membuat pengguna mengkliknya tanpa sadar.

## Batasan

- Formulir masuk di dalam bingkai milik situs lain, seperti jendela masuk Apple yang ditanam di situs
  lain, tidak bisa diisi. Salin dari popup.
- Bagian vault yang belum ada di ekstensi: mengubah item selain password dan alamatnya, catatan baru,
  melihat atau menambah lampiran, sampah, kesehatan password, impor, dan ekspor. Popup punya tautan ke web vault
  untuk itu. Kartu dan identitas bisa dibuka dan disalin dari popup, tetapi tidak diisikan ke halaman.
- Versi sebelum 0.5.0 belum mengenal password lama, dan membuangnya dari sebuah item ketika mengubah item itu.
- Versi sebelum 0.6.0 belum mengenal kartu, identitas, dan lampiran. Kartu dan identitas tampil di sana seperti
  login tanpa username. Tidak ada yang hilang, juga kalau item-nya diubah dari sana.
- Passkey tidak didukung.
- Belum tersedia untuk browser HP. Di HP, pakai web vault.

## Kalau ada masalah

| Gejala | Yang perlu diperiksa |
|---|---|
| "Server tidak bisa dihubungi" | Tailscale atau terowongan SSH harus menyala. Coba buka alamatnya di tab biasa. |
| Setelan menampilkan "Browser tidak lagi mengizinkan ekstensi menghubungi server" | Tekan **Izinkan**. Ini terjadi kalau aksesnya dicabut lewat pengaturan browser. |
| `Alt+L` tidak bereaksi | Buka Setelan, bagian Pintasan. Kalau tertulis "Belum ada", tombolnya sudah dipakai ekstensi lain. Pilih yang lain lewat **Ubah pintasan**. |
| "Tidak ada kolom login yang terlihat" | Buka dulu formulir masuknya. Beberapa situs baru menampilkannya setelah tombol Masuk diklik. |
| Ekstensi hilang di Chrome | Mode developer dimatikan, atau foldernya dipindah. |

## Untuk pengembang

| Bagian | Lokasi | Tugas |
|---|---|---|
| Inti vault | `cmd/extension`, memakai `internal/client` | Dekripsi, sinkronisasi, dan keputusan apakah sebuah login cocok dengan halaman. Di-compile ke WebAssembly |
| Skrip latar | `extension/background.js` | Memegang inti vault, mengunci, dan menyuntikkan skrip halaman |
| Skrip halaman | `extension/page.js` | Mencari dan mengisi kolom. Bekerja hanya di dokumen dengan origin yang diminta inti vault |
| Popup dan setelan | `extension/popup.js`, `extension/options.js` | Tampilan, memakai modul dan gaya web vault |
| Penawaran simpan | `extension/watch.js` | Hanya terdaftar kalau penawaran dinyalakan |
| Pengepak | `tools/extension` | Menggabungkan semuanya untuk setiap browser |

Popup hanya bisa berbicara dengan skrip latar, dan skrip latar hanya menjawab halaman milik ekstensi
sendiri. Skrip di halaman web paling jauh bisa melaporkan "ada login yang baru dikirim".

Naikkan `version` di `extension/manifest.json` setiap kali paketnya berubah. Mozilla menolak menandatangani
versi yang sama dua kali.

```sh
make build extension
cd e2e && npm ci && npx playwright install chromium
BROWSERS=extension xvfb-run -a -s "-screen 0 1280x900x24" npx playwright test
```

Tesnya memasang paket yang sama dengan yang dibagikan, di jendela browser sungguhan dengan penekanan
tombol sungguhan, karena browser hanya membuka akses ke halaman bila pengguna melakukan sesuatu. Karena
itu dibutuhkan `xvfb` dan `xdotool`. `BROWSERS=extension-firefox` melakukan hal yang sama di Firefox, dengan
`geckodriver`, `xclip`, dan sebuah window manager seperti `openbox`.
