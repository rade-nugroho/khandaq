# Khandaq: desain teknis v1

AI-driven autonomous cyber-defense framework designed to automate defensive security.

Khandaq artinya parit. Penyerang tidak dikejar; ia dibuat mentok di parit, sibuk dengan umpan, dan tidak sampai ke aplikasi. Sifatnya bertahan saja: tidak ada serangan balik, tidak ada upaya membongkar identitas atau IP asli penyerang, dan Sparring cuma menyerang aplikasi uji di memori dan 127.0.0.1.

Status: v1 jalan dan diuji lokal, belum terpasang di mana pun. Hasilnya di [HASIL-UJI.md](HASIL-UJI.md).

## Kenapa WAF dan rate limit saja tidak cukup

Dari membaca kode sumber ARTEX (22 Des 2026, dibaca saja, tidak dijalankan):

| Yang dilakukan ARTEX | Akibatnya buat pertahanan |
|---|---|
| Profil kecepatan 2, 5, atau 20 request/detik dengan jeda acak; default-nya tanpa batas | Profil pelan ada di bawah rate limit biasa. Yang dinilai harus polanya, bukan cuma kecepatannya |
| User-Agent bisa diganti bebas | Blokir berdasarkan nama tool gampang dilewati |
| Mengunduh semua file JavaScript, mengambil daftar endpoint, baru memanggil API | Jejaknya: borong file JS tanpa CSS/gambar, lalu API |
| Mencoba token `alg:none` dan sesi palsu | Sinyal hampir pasti, hampir tidak ada pengguna normal yang begini |
| Mengecek path yang pasti tidak ada untuk mengenali halaman 404 | Sinyal awal yang murah |
| Kalau profil kecepatannya aktif, patuh pada `Retry-After` (jeda 10 sampai 60 detik). Kalau `off` atau pakai tool lain, tidak | 429 murah dan sering membantu, tapi tidak boleh jadi satu-satunya penahan |
| Punya pendeteksi umpan sendiri | Umpan yang asal tempel akan dilewati (lihat bagian Penipu) |

## Alur

```
request -> Traefik -> Khandaq /periksa (ForwardAuth) -> lanjut | 429 | umpan | 403
                            |
log Traefik, Wazuh, Keycloak ---> Pemburu -> graph + bukti -> Komandan -> pagar pengaman -> Penahan
                                                                 |
                                  Penipu -> Forensik <-----------'
Sparring: serang aplikasi uji -> yang lolos -> ambang baru
```

Satu proses Rust, tanpa paket luar.

## Agent

| Agent | Tugas | Pakai LLM? |
|---|---|---|
| **Pemburu** | Mengubah request dan log jadi 26 jenis bukti berbobot per IP, sesi, akun, dan sidik klien | Tidak |
| **Komandan** | Menilai kasus dan memilih tindakan | Aturan selalu jalan; LLM cuma dimintai pendapat soal kasus abu-abu |
| **Penipu** | Menjawab path yang tidak nyata dengan umpan dan kunci palsu unik | Tidak |
| **Penahan** | Memperlambat, memblokir, mencabut sesi, menyusun isolasi container | Tidak |
| **Forensik** | Merekam sidik perilaku dari yang terpancing | Tidak |
| **Sparring** | Menyerang aplikasi uji dan menyetel ambang | Tidak |
| **Perawat** | Memperbarui paket dan membetulkan kode project | Ya, terkurung; pagarnya bukan LLM |

Dalam menilai penyerang, LLM hanya bisa menaikkan kecurigaan, tidak pernah menurunkannya. Kalau API mati, menolak, atau dibohongi lewat isi log, penahanan berbasis aturan tetap jalan.

## Penilaian

Skor adalah jumlah bobot jenis bukti yang berbeda, turun separuh tiap 30 menit.

| Skor | Yang terjadi otomatis |
|---|---|
| di bawah 40 | Dicatat |
| 40 sampai 69 (pertahanan lapis tengah) | Satu request per 3 detik, sisanya 429; path menarik yang tidak nyata dijawab umpan |
| 70 ke atas | Blokir IP atau sesi, dan cabut sesi kalau sudah login |

- **Ganti alamat atau akun:** dihubungkan lewat sesi, akun, kunci palsu, dan sidik klien yang tidak dipakai pengguna wajar.
- **Kantor satu IP:** sesi yang sudah terbukti wajar tetap bisa masuk walau IP-nya ditahan.
- **Di dalam parit:** penyerang yang pernah menyentuh umpan dilayani sampai 60 jawaban palsu, lalu 403. Rute asli tertutup sejak awal.
- **Pencurian data lewat akun login:** Khandaq belajar berapa data yang wajar diambil satu pengguna per rute. Yang mengambil lebih dari 30 data dan lebih dari tiga kali kebiasaan itu diblokir. Rute yang belum dipelajari cuma diperlambat.

## Penipu vs pendeteksi umpan ARTEX

ARTEX menandai umpan kalau path-nya cuma ada di tempat yang tidak dirender **dan** jawabannya kehilangan header yang biasa dikirim aplikasi. Jadi umpan Khandaq:

1. ditaruh sebagai string di JavaScript;
2. dijawab dengan header yang sama seperti aplikasi asli;
3. berisi kunci palsu unik. Siapa pun yang memakainya pasti pernah mengambil umpan;
4. dijawab dengan kode 409, bukan 200. ForwardAuth di Traefik menganggap semua kode 2xx sebagai izin lewat: isi umpan dibuang dan request diteruskan ke aplikasi. Kode lain dikirim ke pengunjung apa adanya, lengkap dengan header dan isinya.

Kode 409 meniru [TuringPot](https://github.com/tracebit-com/turingpot). Pembuatnya melaporkan ARTEX tetap mengerjakan soal yang halaman pertamanya dijawab 409. Khandaq sendiri belum diuji dengan ARTEX asli.

**Batasnya:** penyerang yang sudah diperlambat juga mendapat umpan untuk path karangan yang kelihatan menarik. Jadi yang meminta path karangan di sebelah umpan bisa tahu bahwa server ini menjawab apa saja. Di simulasi (`cek-kontrol`) itu berhasil 5 dari 5 hari.

## Lapisan forensik

Dimulai saat penyerang pertama kali menyentuh umpan, bukan sebelumnya. Yang direkam:

| Yang direkam | Contoh |
|---|---|
| Waktu | Jeda antar request dan ritmenya |
| Urutan langkah | JavaScript, lalu API, lalu ID, lalu login |
| Kebiasaan perencana | Reaksi ke 429, mengulang path, cara memilih ID |
| Bahasa | Header `Accept-Language` |
| Sidik TLS | Hanya kalau proxy mengirim header `X-JA4`. Traefik bawaan tidak mengirimnya, jadi biasanya kosong |

Batasnya:

- Alamat cuma dihitung jumlahnya, tidak disimpan di catatan forensik.
- Yang dikenali adalah **alat dan kebiasaannya, bukan orangnya**. Dua orang dengan alat dan setelan yang sama akan terlihat sama.
- Kecocokan cuma petunjuk untuk manusia dan tidak pernah jadi alasan memblokir.

## Pertahanan ke MITRE D3FEND

| Khandaq | D3FEND |
|---|---|
| Deteksi: mengecek path yang pasti tidak ada | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: banyak path 404 berbeda | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: memborong JavaScript tanpa aset lain | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: mengambil source map | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: menyapu banyak API tanpa memuat halaman | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: ritme request seperti mesin | D3-PMAD Protocol Metadata Anomaly Detection |
| Deteksi: mencari file rahasia | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: mengambil artefak yang dijalankan agen (.pyc, pickle, paket) | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: nama tool penyerang | D3-PMAD Protocol Metadata Anomaly Detection |
| Deteksi: ditolak di banyak endpoint | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: mencoba banyak ID objek yang ditolak | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: menyusuri ID berurutan | D3-RAPA Resource Access Pattern Analysis |
| Deteksi: mengambil data jauh lebih banyak dari pengguna lain | D3-UBA User Behavior Analysis |
| Deteksi: mengambil banyak data di rute yang belum dipelajari | D3-UBA User Behavior Analysis |
| Deteksi: sesi pindah ke klien lain | D3-WSAA Web Session Activity Analysis |
| Deteksi: menebak sandi satu akun | D3-ANET Authentication Event Thresholding |
| Deteksi: menyemprot sandi ke banyak akun | D3-ANET Authentication Event Thresholding |
| Deteksi: akun baru langsung mencoba akses terlarang | D3-WSAA Web Session Activity Analysis |
| Deteksi: payload serangan | D3-CSPP Client-server Payload Profiling |
| Deteksi: token tanpa tanda tangan | D3-CSPP Client-server Payload Profiling |
| Deteksi: menyentuh umpan | D3-DNR Decoy Network Resource |
| Deteksi: memakai kunci umpan | D3-DUC Decoy User Credential |
| Deteksi: alert Wazuh | (tidak ada padanan yang pas) |
| Deteksi: tiga tahap serangan atau lebih | (tidak ada padanan yang pas) |
| Deteksi: terhubung ke penyerang yang sudah ditahan | (tidak ada padanan yang pas) |
| Deteksi: sidik klien sama dengan penyerang | D3-PMAD Protocol Metadata Anomaly Detection |
| Deteksi: dinilai mencurigakan oleh AI | (tidak ada padanan yang pas) |
| Aksi: memperlambat | (tidak ada padanan yang pas) |
| Aksi: memblokir | D3-ITF Inbound Traffic Filtering |
| Aksi: mencabut sesi | D3-ANCI Authentication Cache Invalidation |
| Aksi: mengisolasi container | D3-NI Network Isolation |

Deteksi "mengambil artefak yang dijalankan agen" diambil dari perilaku yang dipetakan [ArtexPot](https://github.com/NebuSec/ArtexPot) (lisensi PolyForm Noncommercial, tidak ada kodenya di sini): agen seperti ARTEX mengambil `.pyc`, pickle, atau paket lalu menjalankannya. Khandaq cuma menandai pengambilannya; tidak ada umpan yang berjalan di sisi lawan.

## Umpan ke MITRE Engage

| Khandaq | Pendekatan | Aktivitas |
|---|---|---|
| Rute umpan yang ditanam di JavaScript | EAP0004 Direct | EAC0005 Lures |
| Kunci palsu unik per pengunjung | EAP0002 Detect | EAC0005 Lures |
| Data karangan di jawaban umpan | EAP0006 Reassure | EAC0011 Pocket Litter |
| Umpan memakai header aplikasi asli | EAP0006 Reassure | EAC0015 Information Manipulation |
| Memperlambat yang mencurigakan | EAP0005 Disrupt | EAC0016 Network Manipulation |
| Yang terjerat dilayani umpan, bukan aplikasi | EAP0005 Disrupt | EAC0020 Isolation |
| Sidik perilaku dari dalam umpan | EAP0001 Collect | EAC0004 Network Analysis |
| Pola lalu lintas wajar dipelajari dulu | EAP0003 Prevent | EAC0019 Baseline |


ID D3FEND dan Engage dicocokkan lewat salinan pihak ketiga (Aerospace SPARTA dan MISP), bukan situs MITRE langsung. Periksa lagi sebelum dipakai di dokumen resmi.

## Batas aksi otomatis (usulan, belum disetujui pemilik)

Hanya ada empat tindakan: perlambat, blokir, cabut sesi, isolasi container. Tidak ada perintah bebas, dan saran LLM lewat pagar yang sama.

- **Kedaluwarsa sendiri:** 15 menit, lalu 1 jam, lalu 6 jam kalau berulang.
- **IP sendiri dikecualikan** lewat konfigurasi. Kosong berarti Khandaq menolak menahan.
- **Batas laju:** maksimal 60 blokir per 10 menit.
- **Tombol mati:** `khandaq mati` melepas semuanya dalam sekitar satu detik.
- **Catatan dan pembatalan:** semua tindakan masuk `audit.jsonl` dan bisa dibatalkan satu per satu atau sekaligus.
- **Mode pantau** adalah bawaan, dan wajib 24 jam sebelum boleh menahan.

## Perawat

`khandaq rawat <rawat.json>` menjaga project tetap mutakhir: mencari paket yang punya celah atau usang, menyuruh AI menaikkan versinya dan membetulkan kode yang rusak, lalu memutuskan sendiri nasib hasilnya. Tujuannya project aman tanpa harus dijaga terus.

**Perawat tidak pernah membaca lalu lintas penyerang.** Penyerang bisa menyelipkan perintah palsu di request, jadi AI yang membaca serangan tidak boleh bisa mengubah kode, dan sebaliknya.

Urutan kerjanya, per project:

1. Kloning bersih ke folder sementara. Folder kerja Anda tidak disentuh.
2. Pindai dengan `osv-scanner`. Celah didahulukan; paket usang baru diurus kalau tidak ada celah.
3. Jalankan tes sebelum apa pun diubah. Kalau sudah gagal dari awal, berhenti, karena hasilnya tidak akan bisa dinilai.
4. AI (Claude Code, mode terkurung) mengubah versi dan kode.
5. Commit, buang semua yang tidak ikut commit, lalu pindai dan tes ulang. Yang diuji persis yang akan digabung.
6. Pagar memutuskan: gabung, pull request, atau buang.

| Mode | Yang digabung sendiri |
|---|---|
| `pantau` (bawaan) | Tidak ada. Cuma melapor, tanpa AI dan tanpa biaya |
| `campuran` | Tambalan celah yang cuma mengubah angka versi (lockfile, `package.json`, dan sejenisnya) dan tidak naik versi besar. Sisanya jadi pull request |
| `otomatis` | Semua yang lolos pagar, termasuk versi besar dan perubahan kode |

### Pagar

Dinilai dari isi commit, bukan dari laporan AI.

**Dibuang, di mode apa pun:** tes gagal; celah tidak berkurang atau muncul celah baru; menyentuh berkas berawalan titik (CI, `.npmrc`, `.cargo`, `.env`) atau `osv-scanner.toml`; menambah symlink atau submodule; menambah teks yang berbentuk rahasia.

**Tidak digabung sendiri, jadi pull request:** project tanpa tes; ada paket yang muncul atau hilang; versi turun; asal paket baru; tes dihapus atau dilewati; skrip pemasangan ditambah; lebih dari 10 berkas atau 300 baris di luar lockfile; versi yang umurnya di bawah 7 hari dan bukan versi perbaikan resmi celahnya; umur versi tidak bisa dicek.

**Peninjau:** kalau kodenya berubah, AI kedua yang tidak punya alat apa pun membaca diff-nya. Ragu atau gagal dihubungi berarti pull request.

Penggabungan cuma fast-forward, tidak pernah memaksa. Kalau `main` sudah bergerak atau dilindungi, hasilnya jadi pull request. `khandaq mati <state>` menghentikan Perawat sebelum langkah berikutnya.

### Batas Perawat

- **Menggabung bisa berarti memasang.** Kalau server Anda memasang otomatis dari `main`, mode `otomatis` ikut memasang ke server.
- **Tes menjalankan kode paket baru di komputer ini,** sebelum umurnya dicek. Token di variabel lingkungan dibuang dulu, tapi kunci SSH dan login `gh` tetap terjangkau. Di server, jalankan dengan pengguna terpisah.
- **Sebagus tesnya.** Kerusakan yang tidak ditangkap tes akan ikut tergabung.
- **Belum ada:** paket sistem (`apt`), sertifikat, dan rollback setelah dipasang.

Pilihan lain: Dependabot atau Renovate. Keduanya matang untuk menaikkan versi, tapi tidak membetulkan kode yang rusak karenanya, dan itu inti permintaannya.

## Panel

`khandaq panel <state>` membuka halaman web untuk operator di `http://127.0.0.1:9798`: dashboard dengan grafik, tindakan dan riwayat, rute, bukti, kemampuan, pagar, dan administrasi. Yang mengubah Khandaq cuma tiga: matikan atau nyalakan semua, batalkan tindakan, dan mengganti model AI.

- **Proses terpisah dari gerbang.** Panel cuma membaca folder state dan meninggalkan berkas `MATI`, `batal/`, dan `llm.json`. Khandaq membaca ulang `llm.json` tiap 10 detik. Panel yang macet tidak mengganggu lalu lintas.
- **Tanpa login, jadi cuma mendengar di 127.0.0.1.** Dari komputer lain pakai SSH tunnel. Siapa pun yang punya akun di server itu bisa membuka panel, mematikan Khandaq, dan mengganti model AI-nya, jadi jalankan hanya saat dipakai.
- **Situs lain ditolak.** `Host` harus 127.0.0.1 atau localhost (menahan DNS rebinding), tombol cuma menerima `Origin` milik panel sendiri, dan halaman tidak bisa dibingkai.
- **Data basi diberi tahu.** Kalau `status.json` berhenti diperbarui lebih dari 5 detik, halaman bilang Khandaq tidak jalan, bukan menampilkan data lama seolah baru.
- **Halamannya ikut di dalam binary.** Sumbernya di `panel/` (Vite, React, Astryx, React Flow) dan hasil build-nya disimpan di git, jadi `cargo build` tetap tidak butuh Node dan tidak menambah paket Rust.
- **Peta rute dari audit.** Saat menindak, Khandaq menulis baris `rute` di `audit.jsonl`: paling banyak 20 rute asli dan umpan yang sudah disentuh target. Path yang tidak ada di aplikasi tidak ditulis, karena itu karangan pemindai. Tindakan dari sebelum baris ini ada tampil di peta tanpa garis.
- **Profil bukan akun.** Nama, tampilan, dan letak node disimpan di browser, tidak dikirim ke Khandaq, dan tidak masuk audit.
- **Model AI milik pengguna.** Kunci disimpan di `llm.json` (0600) dan tidak pernah dikirim balik. Kunci cuma berlaku untuk alamat yang dulu diisi bersamanya; alamat baru minta kunci baru, jadi kunci tidak bisa dipancing ke server lain. Alamatnya harus https, kecuali di komputer itu sendiri. Penggantian model masuk audit.
- **Tanya AI cuma membaca.** Model menerima ringkasan keadaan dan tidak punya alat, jadi jawabannya tidak bisa menindak apa pun. Isi log yang mencoba menipu model paling jauh menghasilkan jawaban yang salah, dan jawabannya tampil sebagai teks biasa.
- **Angka untuk grafik.** Khandaq menulis `lalu-lintas.json` tiap detik (jam ini, 100 request terakhir, yang dicurigai) dan satu baris `lalu-lintas.jsonl` tiap jam. Path dicatat tanpa isi setelah tanda tanya, dan token di dalamnya disamarkan. Panggilan AI masuk `ai.jsonl`, dan konfigurasi yang sedang dipakai masuk `info.json`.
- **Bedah file menerima file dari browser**, bukan nama file di server, supaya panel tidak bisa dipakai membaca berkas apa pun di server. Filenya dibaca di memori lalu dilupakan. Batasnya 20 MB; permintaan lain ke panel tetap 64 KB.
- **Tidak ada:** login, dan ubah aturan atau konfigurasi dari halaman. Tanpa login, siapa pun di server bisa melonggarkan pertahanan.
- **Tampilannya meniru ARTEX**, supaya operator yang kenal ARTEX tidak perlu belajar lagi. Dibuat ulang dengan Astryx; tidak ada kode ARTEX (AGPL-3.0) di dalamnya. Halaman ARTEX yang tidak dibuat karena tidak ada padanannya di Khandaq: browser, jembatan bot chat, server MCP, sinkronisasi aset, serta login dan ganti sandi.

Pilihan lain: panel yang cuma bisa dilihat. Lebih aman kalau sampai terbuka ke luar, tapi saat darurat tetap harus ke baris perintah. Pemilik memilih yang ada tombolnya.

## Bedah dan mirip

Kemampuan [ssdeep](https://salsa.debian.org/pkg-security-team/ssdeep) dan [HexWalk](https://salsa.debian.org/gcarmix/hexwalk) dibuat ulang di `src/mirip.rs` dan `src/bedah.rs`, tanpa paket luar.

- **Tidak ada kode mereka di sini.** Keduanya GPL, sedangkan Khandaq MIT, jadi menyalin kodenya berarti melanggar lisensi mereka. `mirip` ditulis dari makalah Kornblum (2006) dan format hash yang terbuka, `bedah` dari tanda pengenal tiap format yang diterbitkan pembuatnya. ssdeep asli cuma dijalankan sebagai pembanding di luar repo.
- **Cuma membaca.** File mungkin berbahaya, jadi tidak ada yang dijalankan, dibongkar, atau diubah.
- **File menyamar** adalah program atau skrip yang bernama gambar, dokumen, font, suara, atau video, baik seluruhnya maupun ditempel di dalamnya. `pindai` ikut mencarinya. Tanda yang pendek seperti `<?=` harus diikuti sesuatu yang terbaca sebagai kode, karena di dalam font dan foto tanda itu muncul kebetulan.
- **Tidak ketahuan:** kode yang disandikan, atau yang ada di dalam arsip dan dokumen. Office dan PDF yang berisi makro atau JavaScript juga tidak ditandai.
- **Tidak dibuat dari HexWalk:** mengubah byte (bukti tidak boleh berubah), pembongkar arsip (membuka file berbahaya butuh ruang terpisah), pembaca kode mesin (butuh paket Capstone), pencarian regex, pewarnaan struktur file, dan kalkulator bilangan.

## Risiko sebelum pasang

- **ForwardAuth gagal tertutup.** Kalau Khandaq mati, Traefik menolak semua request ke aplikasi itu. Kalau Khandaq terlalu sibuk, request justru diloloskan.
- **Masa belajar bisa diracuni.** Penyerang yang aktif saat belajar membuat pencurian terlihat wajar. Manusia perlu membaca `rute.json`.
- **Isi body tidak terlihat.** Payload di body POST tidak terdeteksi.
- **Aplikasi yang menjawab 200 untuk semua path** membuat bukti 404 lemah.
- **Serangan yang disebar** ke banyak akun dan alamat, masing-masing di bawah ambang, bisa lolos.
- **Tidak ada penyambung live** ke CrowdSec, Keycloak, atau Docker. Blokir dan cabut sesi berlaku di gerbang Khandaq saja; perintah untuk alat lain cuma disusun untuk ditinjau.

## Pilihan yang diambil

- **Tanpa paket luar.** Registry paket tidak bisa dijangkau dari lingkungan kerja ini, jadi Postgres, Neo4j, dan rig.rs seperti di Odesa tidak bisa dikompilasi dan diuji. LLM dipanggil lewat `curl`, state disimpan di file.
