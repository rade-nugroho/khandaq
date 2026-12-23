# Khandaq: hasil uji

22 Desember 2026. **Semua angka di sini dari simulasi buatan sendiri, bukan ARTEX asli dan bukan lalu lintas asli.** Penyerang simulasinya ditulis dari membaca kode sumber ARTEX, dan aturannya ditulis oleh pihak yang sama. Jadi angka ini menunjukkan mesinnya bekerja sesuai rancangan, bukan bahwa ia menghentikan ARTEX.

## 1. Sparring di memori (`khandaq uji`)

12 penyerang, masing-masing lima hari acak, bersama pengguna wajar: staf kantor satu IP, petugas gudang, server mitra, pelanggan. Data bocor dihitung per satu serangan. Lima harinya hampir identik, jadi "5 dari 5" bukan lima bukti yang terpisah.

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

Sesudah satu jam belajar: 548016 request pengguna wajar, 0 ditolak, 0 diperlambat. Kena: tidak ada

Tanpa masa belajar: 548016 request pengguna wajar, 0 ditolak, 43152 diperlambat. Kena: petugas gudang (aplikasi), petugas gudang (browser), server mitra, staf kantor (satu IP)

Forensik: 25 kasus terekam. Pasangan dari penyerang yang sama: 50 dari 50 dikenali mirip. Perencana sama tapi kecepatan atau jumlah alamat beda: 50 dari 75. Perencana berbeda: 0 dari 175 salah dianggap mirip.

## 2. Binary asli lewat HTTP (`uji/loopback.py`)

Aplikasi contoh dan pengganti Traefik di 127.0.0.1. 12 dari 12 pemeriksaan lulus:

- Menolak menahan sebelum belajar 24 jam.
- Umpan dijawab dengan kunci palsu, dan pemakai kunci itu dari alamat lain tidak pernah sampai ke aplikasi lagi.
- Akun login yang mengambil data orang lain dihentikan setelah 40 dari 100 data.
- Staf tidak terganggu.
- Tombol mati, nyala, dan batal bekerja dalam 1,5 detik.
- Satu pemeriksaan butuh 0,29 ms (tengah) dan 0,75 ms (p99), satu per satu tanpa beban.

## 3. Penyetelan otomatis (`khandaq latih`)

Dua ambang diturunkan (ditolak 5 ke 3, semprot sandi 5 ke 4). Di hari yang belum pernah dilihat, gangguan ke pengguna tetap 0 tapi skor serangan cuma turun dari 2195 ke 2194. **Praktis tidak ada perbaikan**, jadi ambang bawaan tidak diganti.

## Yang lolos

1. **Kunci API bocor, 500 dari 500 data.** Satu request dengan kunci sah tidak bisa dibedakan dari pemilik aslinya. Yang menolong cuma `khandaq pindai` sebelum deploy dan mengganti kunci.
2. **33 sampai 34 data per akun** sebelum pencurian lewat akun login dihentikan (40 di uji HTTP). Penyerang yang berhenti di bawah ambang tidak ketahuan.
3. **Tanpa masa belajar, pengguna wajar ikut diperlambat:** 43.152 dari 548.016 request. Karena itu ada kewajiban belajar 24 jam.
4. **Forensik meleset 25 dari 75** kalau perencananya sama tapi kecepatan atau jumlah alamatnya diubah.

## Belum diuji

- ARTEX asli. Salinan yang disusupi pernah dilaporkan, jadi kodenya cuma dibaca.
- Traefik, Wazuh, dan Keycloak asli. Format lognya diuji dengan contoh baris saja.
- Model AI asli. Tidak ada kunci di lingkungan uji, jadi jalurnya diuji dengan server tiruan.
- Lalu lintas asli, beban tinggi, dan serangan dari banyak akun dan alamat yang masing-masing diam di bawah ambang.
