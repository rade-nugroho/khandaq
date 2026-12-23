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
./target/release/khandaq pindai /folder/hasil-build       # rahasia bocor dan source map
```

## Perintah

| Perintah | Gunanya |
|---|---|
| `jalan <khandaq.json>` | Jalankan gerbang dan pembaca log |
| `pindai <folder>` | Cari rahasia bocor dan source map. Keluar dengan kode 2 kalau ada temuan, jadi bisa menggagalkan CI |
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
| Bukti | Lalu lintas, Forensik, Perintah yang disiapkan, Rekaman AI |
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

## Urutan pasang

Mulai dari `examples/khandaq.json`. Jangan lompat tahap.

1. **Pantau lewat log** (`gerbang: false, pantau: true`). Tidak menyentuh lalu lintas sama sekali.
2. **Pantau lewat gerbang** (`gerbang: true, pantau: true`) di satu aplikasi uji, dengan `examples/traefik-dynamic.yml`. Biarkan minimal 24 jam, lebih baik satu minggu kerja.
3. **Baca `rute.json`.** Angka `kebiasaan` adalah jumlah data terbanyak yang diambil satu pengguna. Kalau ada yang janggal, bisa jadi ada penyerang di masa belajar.
4. **Tahan** (`pantau: false`). Khandaq menolak mulai kalau belum belajar 24 jam atau `ip_dikecualikan` kosong.

Rute umpan di `umpan` harus ditanam sebagai string di JavaScript aplikasi, misalnya di objek konfigurasi yang tidak dipakai. Pastikan path-nya tidak bentrok dengan rute asli.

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
