# Notifikasi

BitWizard bisa memberi tahu kamu lewat Telegram, [ntfy](https://ntfy.sh), atau email kalau ada sesuatu yang perlu
kamu ketahui. Satu tujuan sudah cukup. Kalau kamu memakai lebih dari satu, setiap pesan dikirim ke semuanya.

Mengaturnya di web vault: Akun, **Notifikasi**. Di CLI, `bwz notify` menampilkan keadaannya, dan `bwz notify --test`
mengirim pesan percobaan.

## Kapan ada pesan

| Kejadian | Keterangan |
|---|---|
| Login baru | Setiap kali ada perangkat yang masuk. Membuka kunci vault di perangkat yang sudah masuk tidak dihitung. |
| Percobaan masuk gagal berulang kali | Lima kali salah dalam 24 jam, baik master password, kode verifikasi, maupun passkey. Paling sering satu pesan per jam, berisi jumlahnya. Percobaan ke email lain tidak dihitung, karena tidak mungkin berhasil. |
| Master password-mu dipakai | Ada yang memasukkan master password yang benar, tetapi tidak menyelesaikan langkah kedua dalam 10 menit. Hanya kalau verifikasi dua langkah aktif. |
| Keamanan akun berubah | Master password diganti, verifikasi dua langkah diaktifkan atau dimatikan, passkey atau aplikasi autentikator ditambah atau dilepas, kode pemulihan dipakai atau diganti, semua perangkat dikeluarkan, vault diekspor, Google Drive diputuskan, atau vault dipulihkan di server baru. |
| Backup gagal | Setelah dua jam tidak berhasil, lalu seminggu sekali selama belum diperbaiki. Ada pesan lagi begitu backup kembali berjalan. |
| Tujuan notifikasi berubah | Dikirim ke tujuan yang lama dan ke semua tujuan lain. Tujuan yang diputuskan mendapat satu pesan terakhir. |

Pesan yang belum bisa dikirim menunggu di server sampai tujuh hari, juga kalau servernya dimulai ulang. Selama ada
yang gagal terkirim, peringatannya tampil di atas daftar item.

## Isi pesannya

Nama perangkat, alamat IP, dan waktunya. Contoh:

> **Login baru**
> Chrome di Android masuk ke BitWizard.
>
> Waktu: 25 Des 2026, 22.38 WIB
> Alamat IP: 100.64.1.2
>
> Kalau ini bukan kamu, keluarkan perangkat itu di Akun, Perangkat, lalu ganti master password.

- Telegram, ntfy.sh, dan penyedia email bisa membaca pesan yang lewat di sana. Karena itu isi vault, password, alamat
  email akunmu, dan alamat servermu tidak pernah ikut dikirim.
- **Pesan dari BitWizard tidak pernah berisi link** dan tidak pernah meminta password. Kalau ada yang begitu, itu
  palsu. Buka BitWizard sendiri lewat alamat yang biasa.
- Token dan password untuk mengirim disimpan terenkripsi di server, dan ikut di dalam backup yang terenkripsi.
  Setelah pemulihan, server baru melanjutkan notifikasinya.

## Telegram

Pesannya dikirim oleh bot milikmu sendiri, jadi tidak ada layanan lain di tengahnya selain Telegram.

1. Di Telegram, buka [@BotFather](https://t.me/BotFather) dan kirim `/newbot`.
2. Beri nama, misalnya `BitWizard`, lalu username yang berakhiran `bot`, misalnya `budi_vault_bot`.
3. Salin token yang diberikannya. Bentuknya angka, titik dua, lalu huruf acak.
4. Di BitWizard, pilih **Telegram**, tempel tokennya, isi master password, lalu klik **Lanjutkan**.
5. Buka bot-nya lewat **Buka di Telegram** atau dengan memindai kode QR, lalu tekan **Start**. Bot langsung membalas.

Link di langkah 5 berisi kode rahasia yang hanya berlaku 15 menit. Orang lain bisa menemukan bot-mu dan mengirim
pesan ke sana, tetapi tidak akan menerima apa pun darinya.

Pakai bot baru khusus untuk BitWizard, jangan bot yang sudah dipakai program lain. Kalau tokennya bocor, buat token
baru dengan `/token` di @BotFather, lalu hubungkan lagi dengan token itu.

## ntfy

ntfy adalah aplikasi notifikasi yang tidak butuh akun. Ada untuk
[Android](https://play.google.com/store/apps/details?id=io.heckel.ntfy) dan
[iPhone](https://apps.apple.com/app/id1625396347).

1. Di BitWizard, pilih **ntfy** dan salin topiknya.
2. Di aplikasi ntfy, tambahkan topik itu dengan tombol **+**.
3. Kembali ke BitWizard, isi master password, lalu klik **Kirim kode**.
4. Pesan berisi kode masuk ke aplikasi. Masukkan kodenya di BitWizard, lalu klik **Aktifkan**.

Di ntfy.sh, siapa pun yang tahu nama topiknya bisa membaca pesannya, dan juga mengirim pesan palsu ke sana. Biarkan
nama acaknya, dan jangan dibagikan. Setelah aktif, BitWizard hanya menampilkan awalnya.

Di Android, nyalakan **Instant delivery** untuk topik itu di aplikasi ntfy. Tanpa itu, pesan bisa terlambat selama HP
tidak dipakai.

Kalau punya server ntfy sendiri, buka **Pakai server ntfy sendiri** dan isi alamatnya, serta token akses kalau
topiknya dilindungi. Alamatnya harus HTTPS, kecuali ntfy berjalan di server yang sama. Supaya pesan sampai ke iPhone
tanpa menunggu, server itu perlu setelan
[`upstream-base-url`](https://docs.ntfy.sh/config/#ios-instant-notifications).

## Email

BitWizard mengirim lewat akun email milikmu, dengan SMTP. Koneksinya harus terenkripsi; server email yang tidak
mendukungnya ditolak.

Untuk Gmail:

1. Aktifkan verifikasi dua langkah di [akun Google-mu](https://myaccount.google.com/security). Tanpa itu, Google
   tidak menyediakan app password.
2. Buka [App passwords](https://myaccount.google.com/apppasswords), beri nama `BitWizard`, lalu salin 16 huruf yang
   ditampilkan.
3. Di BitWizard, pilih **Email** dan isi:

   | Kolom | Isi |
   |---|---|
   | Kirim ke | Alamat yang ingin menerima pesannya |
   | Username | Alamat Gmail yang mengirim. Boleh sama dengan di atas. |
   | Password email | App password dari langkah 2 |
   | Server SMTP | `smtp.gmail.com` |
   | Port | `465` |

4. Klik **Kirim kode**, lalu masukkan kode yang masuk ke email itu.

App password bisa dipakai untuk membaca email juga, jadi sebaiknya kirim dari akun Gmail terpisah yang tidak dipakai
untuk hal lain. Google mencabut semua app password kalau password akun Google-nya diganti.

Penyedia lain biasanya menyebutkan alamat server SMTP-nya di halaman bantuan. Outlook.com dan Hotmail tidak bisa dipakai
untuk mengirim, karena Microsoft tidak lagi menerima password untuk itu. Sebagai alamat penerima keduanya tetap bisa.

## Batasannya

- Yang mengirim adalah server BitWizard. Kalau servernya mati atau tidak punya internet, tidak ada pesan. Sesekali buka
  BitWizard, atau klik **Kirim percobaan**.
- Orang yang sudah menguasai servernya bisa mematikan notifikasi tanpa pesan terakhir.
- Pesan datang setelah kejadiannya. Ia tidak mencegah apa pun, jadi master password yang kuat dan
  verifikasi dua langkah tetap yang utama.

## Kalau dapat pesan yang tidak kamu kenali

1. Buka BitWizard lewat alamat yang biasa, lalu Akun, **Perangkat**. Keluarkan perangkat yang bukan milikmu.
2. Ganti master password di Akun, **Master password**. Semua perangkat lain ikut dikeluarkan.
3. Kalau verifikasi dua langkah belum aktif, aktifkan sekarang.
4. Kalau perangkat asing sempat masuk, anggap isi vault sudah terbaca. Ganti password akun-akun terpenting di
   dalamnya, mulai dari email dan bank. Hapus juga backup lama, seperti dijelaskan di
   [backup.md](backup.md#kalau-master-password-pernah-bocor).

## Kalau ada masalah

| Pesan atau gejala | Penyebab dan jalan keluar |
|---|---|
| Telegram tidak mengenali token ini | Tokennya salah salin, atau sudah diganti lewat @BotFather. Salin yang terbaru. |
| Bot ini sedang dipakai program lain | Program lain membaca pesan bot itu, atau memasang webhook. Buat bot baru. |
| Bot ini kamu blokir | Buka obrolan dengan bot itu, buka blokirnya, tekan **Start**, lalu klik **Kirim percobaan**. |
| Kode dari ntfy tidak muncul | Pastikan nama topiknya sama persis. Kalau topiknya baru ditambahkan setelah kodenya dikirim, buka topik itu di aplikasi. Kalau tetap kosong, klik **Batal** dan kirim lagi. |
| Pesan ntfy terlambat di Android | Nyalakan **Instant delivery** untuk topik itu, dan kecualikan ntfy dari penghemat baterai. |
| Server email menolak username atau password | Untuk Gmail, pakai app password yang masih berlaku. |
| Server tidak bisa menghubungi layanan ini | Penyedia VPS bisa memblokir port email. Coba port 587. Kalau tetap tidak bisa, pakai Telegram atau ntfy. |
