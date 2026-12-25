# Memakai BitWizard dari HP

HP dan laptop mencapai server lewat [Tailscale](https://tailscale.com), jaringan pribadi yang hanya
berisi perangkatmu sendiri. Alamatnya memakai HTTPS dengan sertifikat asli, dan tidak ada port yang
dibuka ke internet. Paket Personal-nya gratis untuk pemakaian pribadi.

Menyiapkannya cukup sekali.

## 1. Di server

Jalankan ini dari laptop. Skripnya sudah ikut terpasang bersama BitWizard.

```sh
ssh -t root@ALAMAT_VPS bitwizard-tailscale
```

Skrip memasang Tailscale bila belum ada, lalu menampilkan tautan. Buka tautan itu dan masuk dengan akun
Google, GitHub, Apple, atau Microsoft milikmu. Akun ini juga yang nanti dipakai di HP, jadi pastikan
verifikasi dua langkahnya aktif.

Bisa jadi muncul tautan kedua untuk mengaktifkan HTTPS. Buka dan setujui juga. Setelah selesai, skrip
menampilkan alamat BitWizard, misalnya `https://bitwizard.nama-jaringan.ts.net`.

Nama server ikut tercatat di log sertifikat yang bisa dilihat publik. Log itu tidak memberi akses apa
pun, tetapi kalau kamu lebih suka nama lain, tulis di belakang perintahnya:
`bitwizard-tailscale nama-lain`.

## 2. Supaya tidak putus setelah 180 hari

Tailscale meminta setiap perangkat masuk ulang setelah 180 hari. Untuk server, matikan aturan itu:
buka [daftar mesin](https://login.tailscale.com/admin/machines), klik menu di baris server, lalu pilih
**Disable key expiry**.

## 3. Di HP dan laptop

1. Pasang aplikasi Tailscale dan masuk dengan akun yang sama.
2. Buka alamat dari langkah 1 di browser, lalu tambahkan halamannya ke layar utama. Di iPhone lewat menu Bagikan
   di Safari, di Android lewat menu Chrome.
3. Buka BitWizard dari ikon di layar utama, lalu masuk. Di iPhone, ikon itu punya penyimpanan sendiri, jadi
   masuknya di sana, bukan di Safari.
4. Supaya vault tetap bisa dibuka saat server mati atau HP tidak ada sinyal, buka Akun, **Akses offline**, lalu
   tekan **Simpan salinan**. Coba sekali: matikan Tailscale dan data seluler, lalu buka BitWizard lagi.
5. Di alamat ini [passkey](web-vault.md#verifikasi-dua-langkah) bisa dipakai sebagai langkah kedua saat masuk. Buat di
   Akun, **Verifikasi dua langkah**. Passkey terikat ke alamatnya, jadi jangan ganti nama server ini di Tailscale
   sesudahnya.

Di laptop, alamat ini menggantikan terowongan SSH. Terowongan tetap bisa dipakai sebagai cadangan.
CLI memakai alamat yang sama:

```sh
bwz login --server https://bitwizard.nama-jaringan.ts.net --email kamu@example.com
```

## Kalau HP hilang

1. Di BitWizard, buka Akun, Perangkat, lalu keluarkan HP itu. Kalau ada passkey di HP itu, hapus di Akun, Verifikasi
   dua langkah.
2. Hapus HP itu dari [daftar mesin Tailscale](https://login.tailscale.com/admin/machines). Sejak itu HP
   tidak bisa lagi mencapai server.
3. Kalau vault mungkin sedang terbuka saat HP hilang, ganti master password dan password akun-akun
   terpenting.

Kalau akses offline aktif di HP itu, salinan vault-nya masih tersimpan di sana. Salinan itu terenkripsi, dan
terhapus sendiri hanya kalau HP itu sempat menghubungi server setelah langkah 1. Kalau master password-mu pendek
atau mudah ditebak, anggap isinya bisa terbuka, dan ganti juga password di dalamnya.

## Siapa yang bisa melihat apa

- Koneksi terenkripsi dari perangkatmu sampai ke server. Tailscale mengatur siapa boleh tersambung,
  tetapi tidak bisa membaca isinya.
- Orang yang menguasai akun Tailscale-mu bisa menambahkan perangkatnya ke jaringanmu dan membuka halaman
  masuk BitWizard. Ia tetap butuh master password, dan langkah kedua kalau kamu mengaktifkannya di
  Akun, Verifikasi dua langkah.
- BitWizard sendiri tetap hanya mendengarkan di `127.0.0.1`. Karena Tailscale yang meneruskan
  permintaan, skrip menambahkan `BITWIZARD_TRUST_PROXY=1` di `/etc/bitwizard/bitwizard.env`, supaya
  server tahu alamat perangkat yang sebenarnya.

## Kalau ada masalah

| Gejala | Yang perlu diperiksa |
|---|---|
| Halaman tidak terbuka di HP | Tailscale di HP harus aktif dan memakai akun yang sama. |
| Muncul "Server tidak terjangkau. Ini salinan dari ..." | Sama seperti di atas, atau servernya mati. Yang tampil salinan di HP. Tekan **Sambungkan** setelah diperbaiki. |
| Pertama kali dibuka terasa lama atau gagal | Sertifikat baru dibuat saat alamat pertama kali dipakai. Tunggu satu menit, lalu coba lagi. |
| Tiba-tiba putus setelah berbulan-bulan | Key server kedaluwarsa. Jalankan `bitwizard-tailscale` lagi, lalu matikan key expiry. |
| Skrip bilang server sudah membagikan hal lain | Kamu sudah memakai Tailscale Serve untuk aplikasi lain. Ikuti perintah yang ditampilkan untuk memakai port 8443. |

Skrip aman dijalankan ulang. Untuk membatalkannya, jalankan `tailscale serve --https=443 off` di server.
