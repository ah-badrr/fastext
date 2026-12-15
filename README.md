# TextRoom

**Kirim teks dan gambar kecil antar perangkat—langsung dari browser.**

[Buka TextRoom](https://ah-badrr.github.io/fastext/)

TextRoom adalah ruang kirim pesan sementara tanpa akun dan tanpa backend yang perlu kamu kelola. Buat room, buka link-nya di perangkat lain, lalu kirim pesan. Isi pesan dienkripsi di browser; pengiriman menggunakan relay publik ntfy.

## ✨ Fitur

- **Tanpa login** — buat room dan bagikan link atau kode room.
- **Teks panjang** — pesan otomatis dipecah menjadi potongan dan dirangkai lagi di perangkat penerima.
- **Edit pesan** — edit pesan teks milikmu sampai 15 menit setelah dikirim.
- **Gambar kecil** — gambar dikompres ke WebP dan dikirim sebagai potongan lewat relay.
- **Edit gambar** — coret dengan warna dan ukuran yang bisa diatur, tambahkan teks, potong area, putar, atau urungkan sebelum mengirim. Gambar yang sudah dikirim siapa pun juga bisa diedit dari pratinjau dan dikirim ulang sebagai pesan baru.
- **Pratinjau gambar** — ketuk gambar untuk membuka tampilan besar dan gunakan tombol *Perbesar*.
- **Tema otomatis** — mengikuti pengaturan terang/gelap perangkat.
- **Privasi di browser** — pesan dan gambar dienkripsi sebelum dikirim.

## 🚀 Cara menggunakan

1. Buka [TextRoom](https://ah-badrr.github.io/fastext/).
2. Pilih **Buat room baru**, atau masukkan kode room yang sudah ada.
3. Buka link room di perangkat lain atau bagikan kodenya kepada penerima.
4. Ketik pesan lalu tekan **Kirim**. Untuk gambar, tekan **Gambar**, edit jika perlu, lalu tekan **Kirim** di editor. Untuk mengedit gambar yang ada di room, ketuk gambarnya, pilih **Edit**, lalu kirim hasil edit sebagai gambar baru.

Teks di kolom pesan tidak ikut menjadi caption gambar; kirim teksnya secara terpisah.

## 🖼️ Batas gambar

- File sumber maksimal **20 MB**.
- Gambar dikompres di browser menjadi WebP dengan sisi terpanjang maksimal **640 px** dan ukuran hasil maksimal **40 KB**.
- Gambar dikirim dalam beberapa potongan melalui ntfy. Kalau jaringan terputus di tengah pengiriman, coba kirim ulang.
- GIF menjadi gambar diam setelah dikompres.

Karena ukuran hasilnya dibatasi, fitur ini cocok untuk pratinjau kecil—bukan untuk mengirim foto resolusi penuh.

## 🔒 Privasi dan batasan

- Pesan dienkripsi di browser menggunakan **AES-GCM**. Kunci dibuat dari kode room menggunakan **PBKDF2-SHA-256**.
- Kode room asli tidak dikirim ke relay, tetapi pesan dikirim lewat layanan publik **ntfy.sh**. Relay tetap dapat melihat metadata koneksi seperti waktu dan ukuran kiriman.
- Relay menyimpan pesan sementara, sekitar **12 jam**. Ketersediaan dan retensi relay mengikuti kebijakan ntfy.
- Gunakan kode room acak yang dibuat aplikasi. Kode pendek atau mudah ditebak lebih rentan dicoba orang lain.
- Edit pesan mengirim pembaruan baru; pesan terenkripsi yang lama tidak dihapus dari relay sebelum masa retensinya habis.
- Nama dan ID perangkat disimpan di `localStorage`. Riwayat pesan tidak disimpan di `localStorage`.

Jangan gunakan room berkode mudah ditebak untuk informasi yang sangat sensitif.

## 🛠️ Menjalankan secara lokal

Tidak ada proses build atau dependency tambahan. Jalankan server statis dari direktori proyek:

```sh
python3 -m http.server 8000
```

Lalu buka <http://localhost:8000>. Gunakan `localhost` atau HTTPS; beberapa fitur browser seperti Web Crypto tidak tersedia pada konteks yang tidak aman.

## 🌐 Deploy ke GitHub Pages

Repository ini menggunakan GitHub Pages dari branch `main`, folder root:

1. Buka **Settings → Pages** pada repository.
2. Pastikan sumber deploy adalah **Deploy from a branch**, branch **`main`**, folder **`/ (root)`**.
3. Commit dan push perubahan ke `main`.

GitHub Pages akan menerbitkan ulang situs secara otomatis. TextRoom adalah situs statis; tidak perlu Firebase, kartu pembayaran, atau server khusus.

## 🧰 Teknologi

- HTML, CSS, dan JavaScript tanpa framework.
- Web Crypto API untuk enkripsi di browser.
- [ntfy](https://ntfy.sh/) sebagai relay pesan.
- GitHub Pages untuk hosting situs statis.
