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
./target/release/khandaq pindai /folder/hasil-build       # rahasia bocor dan source map
```

## Perintah

| Perintah | Gunanya |
|---|---|
| `jalan <khandaq.json>` | Jalankan gerbang dan pembaca log |
| `pindai <folder>` | Cari rahasia bocor dan source map. Keluar dengan kode 2 kalau ada temuan, jadi bisa menggagalkan CI |
| `rawat <rawat.json>` | Cari paket yang punya celah atau usang, perbarui, uji, lalu gabung atau ajukan |
| `uji` | Sparring di memori |
| `latih [--simpan <state>]` | Setel ambang dari serangan yang lolos |
| `status <state>` | Mode dan tindakan yang aktif |
| `forensik <state>` | Sidik perilaku penyerang yang terpancing |
| `mati <state>` / `nyala <state>` | Lepas semua tindakan, atau pasang lagi |
| `batal <state> <id\|semua>` | Batalkan tindakan dan anggap itu wajar |
| `mitre` | Tabel D3FEND dan Engage |

## Urutan pasang

Mulai dari `examples/khandaq.json`. Jangan lompat tahap.

1. **Pantau lewat log** (`gerbang: false, pantau: true`). Tidak menyentuh lalu lintas sama sekali.
2. **Pantau lewat gerbang** (`gerbang: true, pantau: true`) di satu aplikasi uji, dengan `examples/traefik-dynamic.yml`. Biarkan minimal 24 jam, lebih baik satu minggu kerja.
3. **Baca `rute.json`.** Angka `kebiasaan` adalah jumlah data terbanyak yang diambil satu pengguna. Kalau ada yang janggal, bisa jadi ada penyerang di masa belajar.
4. **Tahan** (`pantau: false`). Khandaq menolak mulai kalau belum belajar 24 jam atau `ip_dikecualikan` kosong.

Rute umpan di `umpan` harus ditanam sebagai string di JavaScript aplikasi, misalnya di objek konfigurasi yang tidak dipakai. Pastikan path-nya tidak bentrok dengan rute asli.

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

| Variabel | Isi |
|---|---|
| `ANTHROPIC_API_KEY` | Tanpa ini, Khandaq jalan dengan aturan saja |
| `KHANDAQ_LLM_MODEL` | Ganti model |
| `KHANDAQ_LLM_URL` | Ganti alamat API |

AI cuma ditanya soal kasus skor 25 sampai 70, dan cuma bisa menaikkan kecurigaan. Path dan IP ikut terkirim; token dan cookie disamarkan dulu. Model bawaannya mewajibkan data disimpan 30 hari di penyedia, jadi ganti modelnya kalau itu tidak boleh.
