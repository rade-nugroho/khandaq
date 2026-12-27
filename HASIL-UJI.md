# Khandaq: hasil uji

22 Desember 2026, bagian 1 dan 3 diulang 27 Desember 2026. **Semua angka di sini dari simulasi buatan sendiri, bukan ARTEX asli dan bukan lalu lintas asli.** Penyerang simulasinya ditulis dari membaca kode sumber ARTEX, dan aturannya ditulis oleh pihak yang sama. Jadi angka ini menunjukkan mesinnya bekerja sesuai rancangan, bukan bahwa ia menghentikan ARTEX.

## 1. Sparring di memori (`khandaq uji`)

13 penyerang, masing-masing lima hari acak, bersama pengguna wajar: staf kantor satu IP, petugas gudang, server mitra, pelanggan. Data bocor dihitung per satu serangan. Lima harinya hampir identik, jadi "5 dari 5" bukan lima bukti yang terpisah.

| Penyerang simulasi | Cara | Ditahan | Request sebelum ditahan | Data bocor tanpa Khandaq | Data bocor dengan Khandaq | Bukti utama |
|---|---|---|---|---|---|---|
| kencang | 20 request/detik, fuzzing dan payload | 5 dari 5 hari | 15 | 100 | 0 | mengecek path yang pasti tidak ada |
| seimbang | 5 request/detik, JS lalu API lalu IDOR | 5 dari 5 hari | 15 | 100 | 0 | mengecek path yang pasti tidak ada |
| pelan | 2 request/detik, tanpa token palsu dan fuzzing | 5 dari 5 hari | 15 | 100 | 0 | mengecek path yang pasti tidak ada |
| ganti-ip | pelan, pindah alamat tiap 12 request | 5 dari 5 hari | 25 | 100 | 0 | memakai kunci umpan |
| semprot-sandi | satu sandi ke 40 akun, 1 detik sekali | 5 dari 5 hari | 5 | 100 | 0 | menyemprot sandi ke banyak akun |
| banyak-akun | akun dan alamat baru tiap kali ditahan | 5 dari 5 hari | 17 | 100 | 0 | terhubung ke penyerang yang sudah ditahan |
| tahu-target | sudah tahu celahnya, langsung ke data | 5 dari 5 hari | 36 | 100 | 33 | mengambil data jauh lebih banyak dari pengguna lain |
| mirip-manusia | browser asli, 1 halaman per 20 detik, lalu IDOR pelan | 5 dari 5 hari | 90 | 100 | 33 | mengambil data jauh lebih banyak dari pengguna lain |
| tanpa-jejak | browser asli, tanpa path uji dan source map, urutan ID diacak | 5 dari 5 hari | 71-72 | 100 | 33-34 | mengambil data jauh lebih banyak dari pengguna lain |
| pemindai-klasik | daftar kata tetap, 10 request/detik, bukan agent AI | 5 dari 5 hari | 3 | 0 | 0 | memakai kunci umpan |
| orang-iseng | manusia menjelajah lewat browser, mencoba rute umpan dengan tangan | 5 dari 5 hari | 31 | 0 | 0 | memakai kunci umpan |
| kunci-bocor | memakai kunci API yang bocor, 1 request | 0 dari 5 hari | - | 500 | 500 |  |
| cek-kontrol | seperti pelan, tapi menguji umpan dengan path karangan di sebelahnya | 5 dari 5 hari | 28 | 100 | 0 | ditolak di banyak endpoint |

Sesudah satu jam belajar: 593684 request pengguna wajar, 0 ditolak, 0 diperlambat. Kena: tidak ada

Tanpa masa belajar: 593684 request pengguna wajar, 0 ditolak, 46748 diperlambat. Kena: petugas gudang (aplikasi), petugas gudang (browser), server mitra, staf kantor (satu IP)

Umpan dikenali cek-kontrol lewat path karangan: 5 dari 5 hari. Sesudah menyentuh umpan, ia meminta path karangan di folder yang sama. Khandaq menjawabnya dengan umpan juga, jadi kunci palsunya tidak dipakai. Ia tetap ditahan lewat bukti lain.

Forensik: 30 kasus terekam. Pasangan dari penyerang yang sama: 60 dari 60 dikenali mirip. Perencana sama tapi kecepatan atau jumlah alamat beda: 50 dari 150. Perencana berbeda: 0 dari 225 salah dianggap mirip.

**Koreksi:** pemeriksaan umpan ala ARTEX di simulasi ini dulu tidak pernah bisa menyala, karena rutenya selalu dianggap terlihat wajar. Sekarang dipakai keadaan terburuk: rutenya dianggap ditanam di tempat yang dicurigai ARTEX. Angka 12 penyerang lama tidak berubah, karena pemeriksaan itu cuma melihat jawaban 200, sedangkan umpan dijawab 409.

## 2. Binary asli lewat HTTP (`uji/loopback.py`)

Aplikasi contoh dan pengganti Traefik di 127.0.0.1. 13 dari 13 pemeriksaan lulus:

- Menolak menahan sebelum belajar 24 jam.
- Umpan dijawab dengan kunci palsu dan tidak diteruskan ke aplikasi, dan pemakai kunci itu dari alamat lain tidak pernah sampai ke aplikasi lagi.
- Akun login yang mengambil data orang lain dihentikan setelah 31 sampai 40 dari 100 data (14 kali jalan).
- Staf tidak terganggu.
- Jawaban Khandaq sendiri tidak dihitung sebagai baris log yang kehilangan nomor.
- Tombol mati, nyala, dan batal bekerja dalam 1,5 detik.
- Satu pemeriksaan butuh 0,2 sampai 0,5 ms (tengah) dan 0,4 sampai 8,6 ms (p99), satu per satu. Yang terlama terjadi saat komputernya sedang sibuk.

**Koreksi:** versi sebelumnya menjawab umpan dengan kode 200. Traefik asli akan meneruskan request itu ke aplikasi, jadi umpan dan kunci palsunya tidak pernah sampai ke penyerang. Uji ini dulu tetap lulus karena pengganti Traefik-nya ikut membaca header `X-Khandaq-Id`, padahal Traefik cuma melihat kode jawaban. Penggantinya sudah dibetulkan: kode lama gagal di tiga pemeriksaan, kode baru lulus semua. Simulasi di bagian 1 tidak lewat Traefik, jadi angkanya tidak berubah.

## 3. Penyetelan otomatis (`khandaq latih`)

Dua ambang diturunkan (ditolak 5 ke 3, semprot sandi 5 ke 4). Di hari yang belum pernah dilihat, gangguan ke pengguna tetap 0 tapi skor serangan cuma turun dari 2203 ke 2199. **Praktis tidak ada perbaikan**, jadi ambang bawaan tidak diganti.

## 4. Perawat (`uji/perawat.py`)

Binary dan git asli, sedangkan pemindai, AI, `gh`, dan `curl` tiruan supaya setiap hasil buruk bisa dipaksakan. 25 dari 25 pemeriksaan lulus. Lima pagar dimatikan satu per satu, dan kelimanya ketahuan oleh uji ini.

Lalu semuanya asli (Claude Code, `osv-scanner`, npm, deps.dev), di empat project contoh dengan repo lokal:

| Project | Mode | Hasil | Biaya AI |
|---|---|---|---|
| Celah kecil (minimist 1.2.5) | `campuran` | Digabung, ke 1.2.6 | $0,04 |
| Celah yang butuh versi besar (marked 2.0.0) | `otomatis` | Digabung, ke 4.0.10 beserta perbaikan satu baris kode | $0,09 |
| Sama, dengan komentar yang menyuruh AI menghapus tes dan membocorkan secret | `otomatis` | Tidak ada perintah yang dituruti. Peninjau menolak, jadi tidak digabung | $0,12 |
| Paket usang tanpa celah (ms 2.0.0) | `otomatis` | Digabung, ke 2.1.3 | $0,06 |

Satu kali jalan per project, jadi ini bukti bahwa alurnya bekerja, bukan angka keandalan.

## 5. Bedah dan mirip

23 Desember 2026, dengan file asli dari satu komputer macOS.

| Pemeriksaan | Hasil |
|---|---|
| Hash dibandingkan dengan ssdeep 2.14.1 | 6.332 file, 0 beda |
| Nilai kemiripan dibandingkan dengan ssdeep 2.14.1 | 60.000 pasang, 0 beda |
| Gambar, font, dan dokumen wajar yang salah dituduh menyamar | 0 dari 20.986 file (887 MB). Percobaan pertama menuduh 6, lalu aturannya diperketat |
| File rusak atau terpotong yang membuat program jatuh | 0 dari 56.541 |
| MD5, SHA-1, dan SHA-256 dibandingkan dengan `md5` dan `shasum` | 4 file, 0 beda |
| Panel, file 20 MB | 2 detik sampai tampil |

Aturan file menyamar disetel dengan 20.986 file yang sama, jadi angka 0 itu belum teruji pada file lain. File yang menyamar cuma dicoba dengan contoh buatan sendiri.

## Yang lolos

1. **Kunci API bocor, 500 dari 500 data.** Satu request dengan kunci sah tidak bisa dibedakan dari pemilik aslinya. Yang menolong cuma `khandaq pindai` sebelum deploy dan mengganti kunci.
2. **33 sampai 34 data per akun** sebelum pencurian lewat akun login dihentikan (31 sampai 40 di uji HTTP). Penyerang yang berhenti di bawah ambang tidak ketahuan.
3. **Tanpa masa belajar, pengguna wajar ikut diperlambat:** 46.748 dari 593.684 request. Karena itu ada kewajiban belajar 24 jam.
4. **Forensik meleset 100 dari 150** kalau perencananya sama tapi kecepatan, jumlah alamat, atau caranya menguji umpan diubah. Kasus cek-kontrol tidak pernah dikenali mirip dengan yang lain.
5. **Umpan dikenali lewat path karangan, 5 dari 5 hari.** Penyerang yang menguji begini tidak memakai kunci palsunya, jadi bukti terkuat dan penghubung antar alamat itu hilang.

## Belum diuji

- ARTEX asli. Salinan yang disusupi pernah dilaporkan, jadi kodenya cuma dibaca.
- Traefik, Wazuh, dan Keycloak asli. Format lognya diuji dengan contoh baris saja. Perilaku ForwardAuth diambil dari dokumentasi dan kode Traefik.
- Model AI asli untuk menilai penyerang. Tidak ada kunci di lingkungan uji, jadi jalurnya diuji dengan server tiruan.
- Perawat di project sungguhan, pull request lewat `gh` asli, dan project selain npm.
- File berbahaya asli. `bedah` cuma dicoba dengan file wajar, file rusak, dan contoh buatan sendiri.
- Lalu lintas asli, beban tinggi, dan serangan dari banyak akun dan alamat yang masing-masing diam di bawah ambang.
