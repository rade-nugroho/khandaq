# Khandaq

AI-driven autonomous cyber-defense framework designed to automate defensive security.

Khandaq bertahan otomatis dari agent penyerang seperti ARTEX: membaca pola request, memasang umpan, memperlambat, memblokir, dan mencabut sesi. Tidak ada serangan balik.

**Status:** v0.1, baru diuji lokal. Belum terpasang di server mana pun dan belum pernah diuji lawan ARTEX asli. Hasilnya di [HASIL-UJI.md](HASIL-UJI.md), desainnya di [DESAIN.md](DESAIN.md).

## Coba di komputer sendiri

Butuh Rust 1.85+. Tidak ada paket luar.

```sh
cargo test
cargo build --release
./target/release/khandaq uji                              # 12 penyerang simulasi, di memori
python3 uji/loopback.py target/release/khandaq            # binary asli lewat HTTP di 127.0.0.1
python3 uji/perawat.py target/release/khandaq             # Perawat di repo git sementara, AI tiruan
./target/release/khandaq pindai /folder/hasil-build       # rahasia bocor, source map, file menyamar
```

## Perintah

| Perintah | Gunanya |
|---|---|
| `jalan <khandaq.json>` | Jalankan gerbang dan pembaca log |
| `pindai <folder>` | Cari rahasia bocor, source map, dan file yang menyamar. Keluar dengan kode 2 kalau ada temuan, jadi bisa menggagalkan CI |
| `bedah <file>` | Jenis asli, isi tersembunyi, entropi, dan hash sebuah file. [Pilihannya](#bedah-file) |
| `mirip <file\|folder> [daftar]` | Hash kemiripan seperti ssdeep, atau cari yang mirip dengan file di daftar |
| `rawat <rawat.json>` | Cari paket yang punya celah atau usang, perbarui, uji, lalu gabung atau ajukan |
| `uji` | Sparring di memori |
| `latih [--simpan <state>]` | Setel ambang dari serangan yang lolos |
| `status <state>` | Mode dan tindakan yang aktif |
| `panel <state>` | Halaman web di http://127.0.0.1:9798 |
| `forensik <state>` | Sidik perilaku penyerang yang terpancing |
| `mati <state>` / `nyala <state>` | Lepas semua tindakan, atau pasang lagi |
| `batal <state> <id\|semua>` | Batalkan tindakan dan anggap itu wajar |
| `mitre` | Tabel D3FEND dan Engage |

## Panel

```sh
./target/release/khandaq panel /var/lib/khandaq
```

Buka http://127.0.0.1:9798. Jalankan sebagai pengguna yang sama dengan `khandaq jalan`, supaya berkas yang ditulis panel bisa dibaca Khandaq.

| Bagian | Halaman |
|---|---|
| Ringkasan | Dashboard dengan grafik 24 jam sampai 30 hari, dan Tanya AI |
| Pertahanan | Tindakan, Riwayat, Rute (peta yang node-nya bisa digeser) |
| Bukti | Lalu lintas, Forensik, Bedah file, Perintah yang disiapkan, Rekaman AI |
| AI dan kemampuan | LLM, Agent, Deteksi, Alat |
| Pagar | Aturan, Pengecualian, Keputusan |
| Administrasi | Sumber log, Log, Berkas, Notifikasi browser |
| Kiri bawah | Pengaturan dan Profil |

Yang bisa diubah dari panel: matikan atau nyalakan semua, batalkan tindakan, dan model AI. Aturan dan pengecualian cuma ditampilkan. Tekan ⌘K atau Ctrl+K untuk mencari halaman atau target.

Panel tidak punya login dan cuma mendengar di komputer itu sendiri. Dari komputer lain, lewat SSH tunnel:

```sh
ssh -L 9798:127.0.0.1:9798 server
```

Siapa pun yang punya akun di server itu bisa memakai tombolnya dan mengganti model AI, jadi jalankan panel hanya saat dipakai.

Halamannya sudah ikut di dalam binary. Node cuma dibutuhkan kalau `panel/` diubah:

```sh
cd panel && npm ci && npm run build && cd .. && cargo build --release
```

## Bedah file

Untuk file yang mencurigakan, misalnya foto kiriman pengguna yang ternyata berisi kode. File cuma dibaca: tidak dijalankan, tidak dibongkar, tidak diubah.

```sh
khandaq bedah foto.jpg                          # jenis asli, yang ditempel di dalamnya, entropi, hash
khandaq bedah foto.jpg teks                     # semua teks yang terbaca
khandaq bedah foto.jpg hex 0x5040               # byte mulai dari posisi itu
khandaq bedah foto.jpg cari 'hex:4d 5a ?? 00'   # atau teks biasa, huruf besar kecil sama saja
khandaq bedah foto.jpg beda asli.jpg            # di mana bedanya, dan seberapa mirip
```

`mirip` menemukan file yang sudah diubah sedikit, yang lolos dari pencocokan hash biasa. Daftarnya sama dengan daftar ssdeep, jadi daftar dari orang lain langsung bisa dipakai:

```sh
khandaq mirip /folder/file-jahat > jahat.txt    # buat daftar
khandaq mirip /var/www/uploads jahat.txt        # kode 2 kalau ada yang mirip
```

Semuanya juga ada di halaman Bedah file di panel, untuk file sampai 20 MB. Di terminal, `bedah` menerima sampai 512 MB. `mirip` pada folder melewati file yang lebih besar dari 20 MB.

## Urutan pasang

Mulai dari `examples/khandaq.json`. Jangan lompat tahap.

1. **Pantau lewat log** (`gerbang: false, pantau: true`). Tidak menyentuh lalu lintas sama sekali.
2. **Pantau lewat gerbang** (`gerbang: true, pantau: true`) di satu aplikasi uji, dengan `examples/traefik-dynamic.yml`. Biarkan minimal 24 jam, lebih baik satu minggu kerja.
3. **Baca `rute.json`.** Angka `kebiasaan` adalah jumlah data terbanyak yang diambil satu pengguna. Kalau ada yang janggal, bisa jadi ada penyerang di masa belajar.
4. **Tahan** (`pantau: false`). Khandaq menolak mulai kalau belum belajar 24 jam atau `ip_dikecualikan` kosong.

Rute umpan di `umpan` harus ditanam sebagai string di JavaScript aplikasi, misalnya di objek konfigurasi yang tidak dipakai. Pastikan path-nya tidak bentrok dengan rute asli.

Umpan dijawab dengan kode 409. Kalau Traefik Anda memakai middleware `errors` untuk mengganti halaman 4xx, keluarkan 409 dari daftarnya, karena isi umpan akan ikut terganti.

## Perawat

Butuh `git`, `osv-scanner`, `claude` (Claude Code yang sudah login), `curl`, dan `gh` untuk pull request.

```sh
cp examples/rawat.json rawat.json      # lalu isi project Anda
./target/release/khandaq rawat rawat.json
```

Mulai dari `pantau`, naik ke `campuran`, baru `otomatis` kalau tesnya sudah bisa dipercaya.

| Mode | Yang terjadi |
|---|---|
| `pantau` | Cuma melapor. Tanpa AI, tanpa biaya |
| `campuran` | Tambalan celah kecil digabung ke cabang utama, sisanya jadi pull request |
| `otomatis` | Semua yang lolos pagar digabung sendiri, termasuk versi besar dan perubahan kode |

| Pengaturan | Isi |
|---|---|
| `siapkan`, `tes` | Perintah untuk memasang paket dan menguji. Tanpa `tes`, tidak ada yang digabung sendiri |
| `perintah` | Awalan perintah yang boleh dijalankan AI. Isi sesempit mungkin |
| `usang` | Perintah yang mencetak paket usang. Kosong berarti cuma mengurus celah |
| `batas_usd` | Batas biaya AI untuk satu kali kerja |
| `setiap_jam` | Di tingkat atas, misalnya `"setiap_jam": 24`. Tanpa ini, jalan sekali lalu selesai |

Hasilnya dicetak dan dicatat di `rawat.jsonl` dalam folder `state`. Hentikan dengan `khandaq mati <state>`.

- **Kalau server memasang otomatis dari cabang utama, mode `otomatis` ikut memasang ke server.**
- Tes menjalankan kode paket baru di komputer ini. Di server, pakai pengguna terpisah yang cuma bisa menulis ke repo itu.

Semua pagarnya ada di [DESAIN.md](DESAIN.md#perawat).

## Pendapat AI (opsional)

Cara paling mudah: buka halaman LLM di panel, isi penyedia, model, dan kuncinya, lalu tekan Tes model. Bisa memakai Anthropic, OpenAI, OpenRouter, Ollama di server sendiri, atau alamat lain yang memakai format Anthropic Messages atau OpenAI Chat Completions. Khandaq memakainya dalam 10 detik tanpa dijalankan ulang.

Kuncinya disimpan tanpa enkripsi di `llm.json` dalam folder state, cuma bisa dibaca pemilik berkasnya, dan tidak pernah dikirim balik ke halaman. Alamatnya harus `https://`, kecuali model di server itu sendiri.

Lewat variabel lingkungan juga bisa. Kalau dua-duanya diisi, yang dari panel yang dipakai:

| Variabel | Isi |
|---|---|
| `ANTHROPIC_API_KEY` | Tanpa ini, Khandaq jalan dengan aturan saja |
| `KHANDAQ_LLM_MODEL` | Ganti model |
| `KHANDAQ_LLM_URL` | Ganti alamat API |

Salin `.env.example` jadi `.env` dan isi di sana. Khandaq tidak membaca `.env` sendiri, jadi muat dulu lewat shell:

```sh
(set -a; . ./.env; exec ./target/release/khandaq jalan khandaq.json)
```

AI cuma ditanya soal kasus skor 25 sampai 70, dan cuma bisa menaikkan kecurigaan. Yang terkirim: skor, bukti, path, dan kode jawaban. Tanya AI di panel juga mengirim alamat IP, akun, dan catatan terbaru, tapi cuma saat kamu bertanya. Token dan cookie disamarkan dulu. Semua panggilan tercatat di halaman Rekaman AI. Model bawaannya mewajibkan data disimpan 30 hari di penyedia, jadi ganti modelnya kalau itu tidak boleh.
