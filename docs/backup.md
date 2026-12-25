# Backup dan pemulihan

Setiap hari server menulis satu file terenkripsi yang berisi seluruh vault. File itu diperbarui paling
lambat satu jam setelah ada perubahan, disimpan di server, dan diunggah ke Google Drive milikmu bila
sudah dihubungkan. Yang dibutuhkan untuk memulihkannya hanya file itu dan master password.

| | Di server | Di Google Drive |
|---|---|---|
| Lokasi | `/var/lib/bitwizard/backups` | Folder **BitWizard Backup** |
| Nama file | `bitwizard-2026-12-25.bitwizard` | Sama |
| Disimpan | 7 file terakhir | 30 hari selama semuanya tidak lebih dari 500 MB, dan 7 file terbaru tidak pernah dihapus |

Tanggal di nama file memakai UTC, jadi sebelum pukul 07.00 WIB masih tanggal kemarin.

Isinya semua item termasuk sampah, semua lampiran, akun, setelan verifikasi dua langkah, log keamanan, koneksi
ke Google Drive, dan tujuan notifikasi. Perangkat yang sedang masuk tidak ikut, jadi setelah pemulihan semuanya
harus masuk lagi.

Setiap file lengkap, jadi satu file saja cukup untuk memulihkan. Akibatnya lampiran ada di setiap file, dan di
sana ukurannya sepertiga lebih besar: 6 MB lampiran menjadi sekitar 8 MB. Kalau ruang lampiran terpakai penuh
(50 MB), satu backup sekitar 70 MB, tujuh backup di server sekitar 0,5 GB, dan di Google Drive hanya tujuh yang
terakhir yang disimpan.

Backup mulai dibuat setelah vault dibuka satu kali dengan versi yang mendukungnya, karena server
menunggu kunci backup dari perangkatmu.

## Menghubungkan Google Drive

Google meminta setiap server memakai identitas aplikasi sendiri, yang disebut client OAuth. Membuatnya
gratis dan cukup sekali. Tampilan Google bisa berbahasa Indonesia; nama menu di bawah memakai versi
Inggris.

BitWizard hanya meminta izin `drive.file`, jadi ia hanya bisa melihat dan mengubah file yang dibuatnya
sendiri, bukan isi Drive-mu yang lain.

### 1. Halaman depan aplikasi

Google mewajibkan setiap aplikasi punya halaman depan dan kebijakan privasi. Keduanya sudah ada di repo
ini dan tinggal ditayangkan lewat GitHub Pages:

Buka repo di GitHub, **Settings**, **Pages**. Di **Source** pilih **Deploy from a branch**, di **Branch**
pilih `main` dan folder `/docs`, lalu klik **Save**. Setelah satu dua menit,
<https://efrizal-m.github.io/bitwizard/> bisa dibuka.

### 2. Proyek dan Drive API

1. Buka [New Project](https://console.cloud.google.com/projectcreate), beri nama `BitWizard`, lalu klik
   **Create**. Pastikan proyek itu yang terpilih di bagian atas halaman.
2. Buka [Google Drive API](https://console.cloud.google.com/apis/library/drive.googleapis.com), lalu
   klik **Enable**.

### 3. Identitas aplikasi

1. Buka [Branding](https://console.cloud.google.com/auth/branding), lalu klik **Get started**. Isi nama
   aplikasi `BitWizard` dan email-mu, pilih **External**, isi email kontak, setujui ketentuannya, lalu
   klik **Create**.
2. Masih di **Branding**, isi bagian App domain, lalu klik **Save**. Biarkan logo kosong, karena logo
   memicu proses pemeriksaan oleh Google.

   | Kolom | Isi |
   |---|---|
   | Authorized domains | `efrizal-m.github.io` |
   | Application home page | `https://efrizal-m.github.io/bitwizard/` |
   | Application privacy policy link | `https://efrizal-m.github.io/bitwizard/privacy.html` |

3. Buka [Audience](https://console.cloud.google.com/auth/audience), klik **Publish app**, lalu
   konfirmasi. Statusnya berubah menjadi **In production**. Tombol **Verify branding** tidak perlu
   ditekan.

   Jangan lewati langkah ini. Selama statusnya **Testing**, Google mencabut izinnya setiap 7 hari dan
   backup ikut berhenti.

### 4. Client OAuth

1. Buka [Clients](https://console.cloud.google.com/auth/clients), lalu klik **Create client**.
2. Di **Application type** pilih **TVs and Limited Input devices**, lalu klik **Create**. Jenis lain tidak
   akan berfungsi.
3. Salin **Client ID** dan **Client secret**. Google hanya menampilkan secret satu kali.

### 5. Di BitWizard

1. Buka Akun, Backup. Isi Client ID, Client secret, dan master password, lalu klik **Hubungkan**.
2. Buka [google.com/device](https://www.google.com/device), masukkan kode yang tampil, pilih akun Google
   tempat backup akan disimpan, lalu setujui. Kalau muncul peringatan bahwa Google belum memverifikasi
   aplikasi ini, itu aplikasi buatanmu sendiri: klik **Advanced**, lalu lanjutkan.
3. Halaman Backup menampilkan akun yang terhubung, dan backup pertama langsung diunggah. Pastikan
   filenya ada di folder **BitWizard Backup**.

Client secret sekarang boleh dilupakan. Server menyimpannya terenkripsi, dan salinannya ada di dalam
setiap backup.

## Memeriksa backup

Backup yang tidak pernah dicoba belum bisa diandalkan. Sebulan sekali, unduh file terbaru dari Google
Drive, lalu buka lewat Akun, Backup, **Periksa file backup**. BitWizard mendekripsi setiap item dan lampiran,
dan melaporkan jumlahnya tanpa mengubah apa pun. Lewat CLI:

```sh
bwz recover bitwizard-2026-12-25.bitwizard --check
```

Kalau backup gagal, peringatannya tampil di atas daftar item, dan penyebabnya di halaman Backup. Server
mencoba lagi setiap jam. Supaya kamu juga tahu saat tidak membuka BitWizard, atur [notifikasi](notifikasi.md).

## Memulihkan ke server baru

1. Kalau server lama masih hidup, matikan dulu dengan `systemctl disable --now bitwizard`. Dua server
   yang terhubung ke Drive yang sama akan saling menimpa backup hari itu.
2. Siapkan VPS baru dan pasang BitWizard seperti di [deploy-vps.md](deploy-vps.md).
3. Unduh file terbaru dari folder **BitWizard Backup** ke laptop.
4. Buka terowongan SSH ke server baru, lalu buka <http://127.0.0.1:8222>:

   ```sh
   ssh -N -L 8222:127.0.0.1:8222 root@ALAMAT_VPS_BARU
   ```

5. Klik **Pulihkan dari backup**. Isi token setup, pilih filenya, dan ketik master password yang berlaku
   saat backup itu dibuat. File dibuka di browser, jadi master password tidak dikirim ke server.
6. Masuk seperti biasa. Kode verifikasi dari aplikasi autentikator tetap berlaku. Passkey belum bisa dipakai di alamat
   ini, jadi kalau hanya itu langkah keduamu, pakai salah satu kode pemulihan.
7. Kalau memakai HP, hapus dulu server lama dari [daftar mesin
   Tailscale](https://login.tailscale.com/admin/machines), lalu jalankan `bitwizard-tailscale` di server baru. Dengan
   urutan ini alamatnya tetap sama, sehingga passkey-mu berlaku lagi.

Backup ke Google Drive dan notifikasi berlanjut sendiri dari server baru. Lewat CLI, langkah 5 menjadi:

```sh
bwz recover bitwizard-2026-12-25.bitwizard --server http://127.0.0.1:8222
```

### Latihan pemulihan

Latihan bisa dilakukan di server yang sama tanpa mengganggu vault asli:

```sh
ssh -t -L 8333:127.0.0.1:8333 root@ALAMAT_VPS \
  bitwizardd --data-dir /root/latihan --listen 127.0.0.1:8333
```

Buka <http://127.0.0.1:8333> dan pulihkan dari backup. Token setup-nya ditampilkan oleh
`ssh root@ALAMAT_VPS cat /root/latihan/setup-token`. **Hilangkan centang "Teruskan backup ke Google
Drive dan notifikasi"**, supaya latihan ini tidak menyentuh backup yang asli.

Setelah selesai, tekan Ctrl+C, lalu hapus datanya dengan `ssh root@ALAMAT_VPS rm -r /root/latihan`.

## Kalau master password pernah bocor

Backup selalu dibuka dengan master password yang berlaku saat dibuat. Setelah mengganti master password,
hapus backup lama di Google Drive dan file ekspor lama, karena keduanya masih bisa dibuka dengan
password yang bocor. Lalu ganti juga password akun-akun terpenting di dalam vault.

## Cadangan ketiga

Akun Google juga bisa terkunci atau hilang. Sebulan sekali, simpan file ekspor terenkripsi ke USB lewat
Akun, Ekspor. File ekspor punya password sendiri, yang sebaiknya dicatat bersama master password.

## Kalau server hilang dan tidak ada backup

Perangkat yang memakai akses offline masih menyimpan salinan vault. Selama perangkat itu tidak keluar dari
BitWizard, salinannya tidak hilang walaupun servernya diganti:

1. Siapkan server baru di **alamat yang sama**, karena browser hanya memberikan salinan itu ke alamat asalnya.
2. Buka alamat itu di perangkat yang menyimpan salinan. Halaman pertamanya menawarkan **Buka salinan**.
3. Buka dengan master password lama, lalu simpan isinya ke file lewat Akun, Ekspor. Lampiran tidak ikut, karena
   isinya hanya ada di server.
4. Tekan **Tutup**, buat akun baru, lalu masukkan file itu lewat Akun, Impor.

Kalau server dipulihkan dari backup yang lebih lama daripada salinannya, BitWizard memberi tahu ada berapa item
yang tidak ada di server. Caranya sama, mulai dari Akun, Akses offline.

Ini jalan terakhir. Browser boleh menghapus salinannya sewaktu-waktu, jadi tetap hubungkan Google Drive.

## Kalau ada masalah

| Pesan atau gejala | Penyebab dan jalan keluar |
|---|---|
| Lampiran rusak atau hilang | File backup-nya terpotong, biasanya karena unduhannya berhenti di tengah. Unduh lagi. Kalau tetap sama, item dan lampiran yang utuh tetap bisa dipulihkan, atau pakai file dari hari sebelumnya. |
| Tombol **Publish app** tidak bisa ditekan | Halaman Branding belum lengkap. Tiga kolom di langkah 3 wajib terisi dan disimpan. |
| Google tidak mengenali client ini | Client ID atau secret salah salin, atau jenis client-nya bukan **TVs and Limited Input devices**. Client yang baru dibuat kadang butuh lima menit sampai aktif. |
| Google Drive API belum diaktifkan | Langkah 2 belum dilakukan di proyek yang sama. |
| Izin dari Google dicabut setiap 7 hari | Aplikasinya masih berstatus **Testing**. Ulangi langkah 3 bagian **Publish app**, lalu hubungkan lagi. |
| Backup menunggu kunci dari perangkatmu | Kunci vault, lalu buka lagi dengan master password. |
