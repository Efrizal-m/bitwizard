# Tes dan deploy ke VPS

Workflow **VPS test** (`.github/workflows/vps.yml`) membangun binary, menyalinnya ke VPS lewat SSH,
lalu menjalankan smoke test di sana. Dengan opsi `deploy`, workflow juga memasang atau memperbarui
service-nya.

Repo ini publik. Jangan menulis alamat VPS, password, atau key di file mana pun dalam repo. Semuanya
disimpan sebagai secret GitHub.

## Persiapan satu kali

1. Buat SSH key khusus untuk deploy di komputer sendiri. Jangan memakai key pribadi.

   ```sh
   ssh-keygen -t ed25519 -N "" -C "bitwizard-deploy" -f ./bitwizard_deploy
   ```

2. Pasang public key-nya di VPS. Perintah ini meminta password VPS satu kali, di terminal sendiri.

   ```sh
   ssh-copy-id -i ./bitwizard_deploy.pub root@ALAMAT_VPS
   ```

3. Ambil host key VPS, supaya workflow hanya mau tersambung ke server yang benar.

   ```sh
   ssh-keyscan -t ed25519 ALAMAT_VPS
   ```

4. Tambahkan secret di GitHub lewat Settings, Secrets and variables, Actions.

   | Secret | Isi | Wajib |
   |---|---|---|
   | `VPS_HOST` | Alamat IP atau domain VPS | Ya |
   | `VPS_SSH_KEY` | Seluruh isi file `bitwizard_deploy` (private key) | Ya |
   | `VPS_KNOWN_HOSTS` | Keluaran `ssh-keyscan` dari langkah 3 | Disarankan |
   | `VPS_USER` | User SSH, bila bukan `root` | Tidak |
   | `VPS_PORT` | Port SSH, bila bukan 22 | Tidak |

   Dengan GitHub CLI:

   ```sh
   gh secret set VPS_HOST --body "ALAMAT_VPS"
   gh secret set VPS_SSH_KEY < ./bitwizard_deploy
   ssh-keyscan -t ed25519 ALAMAT_VPS | gh secret set VPS_KNOWN_HOSTS
   ```

5. Hapus file `bitwizard_deploy` dari komputer setelah tersimpan sebagai secret.

Setelah key terpasang, login root dengan password sebaiknya dimatikan di VPS
(`PasswordAuthentication no` di `/etc/ssh/sshd_config`), dan password root tidak perlu dibagikan
ke siapa pun.

## Menjalankan

Workflow manual baru muncul di tab Actions setelah file workflow-nya ada di branch `main`.
Sesudah itu:

- Lewat web: Actions, VPS test, Run workflow, lalu pilih branch yang mau dites.
- Lewat CLI: `gh workflow run vps.yml --ref NAMA_BRANCH -f deploy=false`

Secret tidak diberikan kepada pull request dari fork, dan workflow ini hanya bisa dijalankan oleh
orang yang punya akses tulis ke repo.

## Yang dilakukan workflow

Smoke test (`deploy/smoke.sh`) selalu berjalan:

- menyalakan server sementara di `127.0.0.1:18999` dengan direktori data sementara,
- memastikan web vault ikut tersaji dan permintaan dari situs lain ditolak,
- membuat akun, login sebagai dua perangkat, menambah, mengubah, membuang, dan memulihkan item,
- memastikan password yang salah ditolak dan salinan lokal tetap terbaca saat server mati,
- membuat backup, lalu memulihkannya di server kedua hanya dengan file itu dan master password,
- mengekspor vault dan mengimpornya lagi,
- memastikan tidak ada plaintext di database, log server, backup, maupun file ekspor,
- lalu menghapus semuanya.

Tes ini tidak menyentuh data service yang sebenarnya, jadi aman dijalankan di VPS yang sudah dipakai.

Setelah itu workflow memeriksa apakah [notifikasi](notifikasi.md) bisa keluar dari VPS: ia menyapa Telegram dan
Gmail tanpa masuk ke akun siapa pun, lalu mengirim dua pesan contoh ke topik acak di ntfy.sh dan membacanya lagi.
Hasilnya hanya untuk diketahui. Kalau gagal, langkah berikutnya tetap berjalan.

Dengan `deploy` dicentang, `deploy/install.sh` kemudian:

- membuat user sistem `bitwizard` tanpa shell,
- memasang `bitwizardd` dan `bwz` ke `/usr/local/bin`, dan `bitwizard-tailscale` ke `/usr/local/sbin`,
- memasang unit systemd `bitwizard` dengan pembatasan hak akses,
- menyalin database dan binary lama ke `/var/backups/bitwizard` sebelum memperbarui, dan menyimpan lima
  salinan terakhir,
- menyalakan service di `127.0.0.1:8222` dengan data di `/var/lib/bitwizard`.

Pengaturan tambahan bisa ditaruh di `/etc/bitwizard/bitwizard.env`, misalnya
`BITWIZARD_TRUST_PROXY=1` bila service berada di belakang reverse proxy.

## Membuat akun dan memakainya dari laptop

Service hanya mendengarkan di `127.0.0.1`, jadi tidak terbuka ke internet. Untuk membuat akun, buka
terowongan SSH dari laptop:

```sh
ssh -N -L 8222:127.0.0.1:8222 root@ALAMAT_VPS
```

Biarkan perintah itu berjalan, lalu buka <http://127.0.0.1:8222> di browser laptop. Halaman pertama
meminta token setup, yang ditampilkan oleh perintah ini:

```sh
ssh root@ALAMAT_VPS cat /var/lib/bitwizard/setup-token
```

Token setup hanya berlaku satu kali. Setelah akun dibuat, file token dihapus dan pendaftaran
tertutup.

Buat akunnya dari laptop, jangan dari terminal VPS, supaya master password tidak pernah diketik di
server. Kalau lebih suka CLI, perintahnya sama-sama dijalankan di laptop:

```sh
bwz setup --server http://127.0.0.1:8222 --email kamu@example.com
bwz login --server http://127.0.0.1:8222 --email kamu@example.com
```

Setelah akun dibuat, tiga hal lagi sebaiknya langsung disiapkan:

- [akses dari HP dan laptop tanpa terowongan](akses-hp.md), dengan menjalankan `bitwizard-tailscale`,
- [backup ke Google Drive](backup.md), karena tanpa itu backup hanya ada di server ini,
- [notifikasi](notifikasi.md), supaya kamu tahu kalau ada yang masuk atau backup gagal.

## Kembali ke versi sebelumnya

Versi lama tidak bisa membuka database yang sudah diperbarui oleh versi baru, jadi keduanya dikembalikan
bersama-sama. Perubahan yang dibuat setelah upgrade ikut hilang dari server. Kalau ada perangkat yang memakai akses
offline, ekspor dulu dari sana sebelum perangkat itu tersambung lagi.

```sh
ls /var/backups/bitwizard                       # pilih salinan dari sebelum upgrade
cd /var/backups/bitwizard/TANGGAL-JAM
systemctl stop bitwizard
rm /var/lib/bitwizard/bitwizard.db*
cp -a bitwizard.db* /var/lib/bitwizard/
install -m 0755 bitwizardd bwz /usr/local/bin/
systemctl start bitwizard
```

## HP dan kode pemulihan sama-sama hilang

Verifikasi dua langkah bisa dimatikan dari server oleh orang yang punya akses root. Semua passkey dan aplikasi
autentikator dilepas. Vault tetap terkunci dengan master password.

```sh
runuser -u bitwizard -- bitwizardd disable-2fa --data-dir /var/lib/bitwizard
```
