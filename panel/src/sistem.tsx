import {useState} from 'react';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Grid} from '@astryxdesign/core/Grid';
import {Heading} from '@astryxdesign/core/Heading';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Selector} from '@astryxdesign/core/Selector';
import {pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {Brain, Drama, Fingerprint, Pause, Play, Search, ShieldBan, Swords, type LucideIcon} from 'lucide-react';
import {HARI, angka, besar, jumlah, lama, pecahAlasan, sejakJam, useData, waktu, type Info, type Jam, type Keadaan, type Kejadian, type Lalu, type PanggilanAi, type Sumber} from './data';
import {Angka, Kotak, Kutipan, Muat, Sasaran, Tabel, Titik, nomori, type Baris} from './halaman';
import {SEBAB, judul} from './riwayat';

/** The six roles inside the one Khandaq process, with what each is doing now. */
export function Agent({k}: {k?: Keadaan}) {
  const {data: lalu} = useData<Lalu>('/api/lalu');
  const {data: jam} = useData<Jam[]>('/api/jam', {jarang: true});
  const {data: forensik} = useData<unknown[]>('/api/forensik', {jarang: true});
  if (!k || lalu === undefined || !jam) return <Spinner label="Memuat" />;
  const sehari = sejakJam(lalu, jam, k.sekarang - HARI);
  const model = k.status?.ai;
  const agent: {nama: string; ikon: LucideIcon; tugas: string; kini: string; ai?: string; ke?: string}[] = [
    {nama: 'Pemburu', ikon: Search, tugas: 'Mengubah request dan log jadi bukti berbobot untuk tiap alamat, sesi, akun, dan klien.', kini: `${angka((lalu?.sumber ?? []).reduce((n, s) => n + s.baris, 0))} baris log dibaca sejak jalan`, ke: 'deteksi'},
    {nama: 'Komandan', ikon: Brain, tugas: 'Menilai kasus dan memilih tindakan. AI cuma dimintai pendapat soal kasus yang meragukan.', kini: `${angka(lalu?.dicurigai.length ?? 0)} target sedang dinilai`, ai: model && 'model' in model ? model.model : 'Belum ada model', ke: 'llm'},
    {nama: 'Penipu', ikon: Drama, tugas: 'Menjawab path yang tidak nyata dengan umpan dan kunci palsu yang unik.', kini: `${angka(jumlah(sehari, 'diumpan'))} jawaban umpan 24 jam ini`, ke: 'alat'},
    {nama: 'Penahan', ikon: ShieldBan, tugas: 'Memperlambat, memblokir, mencabut sesi, dan menyiapkan isolasi container.', kini: `${angka(k.status?.aktif.length ?? 0)} tindakan aktif`, ke: 'tindakan'},
    {nama: 'Forensik', ikon: Fingerprint, tugas: 'Merekam kebiasaan penyerang yang sudah menyentuh umpan.', kini: `${angka(forensik?.length ?? 0)} kasus terekam`, ke: 'forensik'},
    {nama: 'Sparring', ikon: Swords, tugas: 'Menyerang aplikasi tiruan di memori untuk menguji dan menyetel ambang.', kini: 'Dijalankan sendiri lewat terminal: khandaq uji', ke: 'aturan'},
  ];
  return (
    <Grid columns={{minWidth: 280, max: 3}} gap={3}>
      {agent.map(a => (
        <Card key={a.nama}>
          <VStack gap={3} style={{blockSize: '100%'}}>
            <HStack gap={2} vAlign="center">
              <span className="ikon-ubin" aria-hidden="true">
                <a.ikon size={16} />
              </span>
              <Heading level={2}>{a.nama}</Heading>
              <Badge variant={a.ai ? 'info' : 'neutral'} label={a.ai ? 'Aturan + AI' : 'Aturan'} />
            </HStack>
            <Text>{a.tugas}</Text>
            <VStack gap={0.5} style={{marginBlockStart: 'auto'}}>
              <Text type="supporting">{a.kini}</Text>
              {a.ai && <Text type="supporting">{a.ai}</Text>}
            </VStack>
            <HStack>
              <Button size="sm" href={`#/${a.ke}`} label={`Lihat pekerjaan ${a.nama}`}>
                Lihat
              </Button>
            </HStack>
          </VStack>
        </Card>
      ))}
    </Grid>
  );
}

type Kemampuan = {deteksi: {nama: string; bobot: number; tahap: string; mitre: string | null}[]; aksi: {nama: string; mitre: string | null}[]; umpan: {nama: string; mitre: string}[]};

const TAHAP: Record<string, string> = {Pengintaian: 'Pengintaian', Pemetaan: 'Pemetaan', Akses: 'Akses', Eksploitasi: 'Eksploitasi', Lain: 'Lainnya'};

export function Deteksi() {
  const {data: riwayat} = useData<Kejadian[]>('/api/riwayat', {jarang: true});
  const kali = (nama: string) => (riwayat ?? []).filter(e => e.op === 'pasang' && pecahAlasan(e.alasan).includes(besar(nama))).length;
  return (
    <Muat<Kemampuan>
      jarang
      url="/api/kemampuan"
      isi={d => (
        <Tabel
          judul="Yang dikenali Khandaq"
          ket="Bobot dijumlahkan jadi skor. Mulai 40 diperlambat, mulai 70 diblokir."
          kosong="Tidak ada"
          kolom={[
            {key: 'nama', header: 'Tanda', width: proportional(3, {minWidth: 230}), renderCell: x => <Text>{besar(x.nama)}</Text>},
            {key: 'bobot', header: 'Bobot', width: pixel(80), align: 'end', renderCell: x => <Angka>{x.bobot}</Angka>},
            {key: 'tahap', header: 'Tahap serangan', width: pixel(140), renderCell: x => <Text>{TAHAP[x.tahap] ?? x.tahap}</Text>},
            {key: 'kali', header: 'Jadi alasan', width: pixel(110), align: 'end', renderCell: x => <Angka>{kali(x.nama)}</Angka>},
            {key: 'mitre', header: 'MITRE D3FEND', width: proportional(2, {minWidth: 220}), renderCell: x => <Text color="secondary">{x.mitre ?? '–'}</Text>},
          ]}
          data={d.deteksi.toSorted((a, b) => b.bobot - a.bobot)}
          kunci="nama"
          cari={x => `${x.nama} ${x.mitre}`}
          petunjuk="Cari tanda"
          saring={{label: 'Tahap serangan', semua: 'Semua tahap', pilihan: TAHAP, nilai: x => x.tahap}}
        />
      )}
    />
  );
}

const ARTI: Record<string, [string, string]> = {
  lambat: ['Lambat', 'Satu request per 3 detik, sisanya disuruh menunggu.'],
  blokir: ['Blokir', 'Semua request dari alamat atau sesi itu ditolak.'],
  cabut_sesi: ['Cabut sesi', 'Sesi login tidak berlaku lagi, jadi harus masuk ulang.'],
  isolasi: ['Isolasi', 'Container diputus dari jaringan. Cuma disiapkan sebagai perintah.'],
};

export const Alat = () => (
  <Muat<Kemampuan>
    jarang
    url="/api/kemampuan"
    isi={d => (
      <>
        <Tabel
          judul="Tindakan"
          kosong="Tidak ada"
          kolom={[
            {key: 'nama', header: 'Tindakan', width: pixel(140), renderCell: x => <Text weight="semibold">{ARTI[x.nama]?.[0] ?? x.nama}</Text>},
            {key: 'arti', header: 'Yang terjadi', width: proportional(3, {minWidth: 260}), renderCell: x => <Text>{ARTI[x.nama]?.[1]}</Text>},
            {key: 'mitre', header: 'MITRE D3FEND', width: proportional(2, {minWidth: 200}), renderCell: x => <Text color="secondary">{x.mitre ?? '–'}</Text>},
          ]}
          data={d.aksi}
          kunci="nama"
        />
        <Tabel
          judul="Umpan"
          kosong="Tidak ada"
          kolom={[
            {key: 'nama', header: 'Cara', width: proportional(3, {minWidth: 260}), renderCell: x => <Text>{x.nama}</Text>},
            {key: 'mitre', header: 'MITRE Engage', width: proportional(3, {minWidth: 260}), renderCell: x => <Text color="secondary">{x.mitre}</Text>},
          ]}
          data={d.umpan}
          kunci="nama"
        />
      </>
    )}
  />
);

const AMBANG: Record<string, [string, string]> = {
  path_404: ['Path 404 yang berbeda', 'path'],
  ditolak: ['Rute berbeda yang menjawab 401 atau 403', 'rute'],
  objek: ['ID yang ditolak pada satu rute', 'ID'],
  berurutan: ['ID yang dibuka berurutan pada satu rute', 'ID'],
  panen: ['Data yang dibuka pada satu rute tertutup dalam sehari', 'data'],
  js: ['Berkas JavaScript tanpa aset lain', 'berkas'],
  api_rute: ['Rute API tanpa memuat halamannya', 'rute'],
  ritme: ['Request dengan jeda seteratur mesin', 'request'],
  sandi_akun: ['Gagal masuk pada satu akun', 'kali'],
  sandi_semprot: ['Akun yang gagal masuk dari satu alamat', 'akun'],
};

const BelumAda = () => (
  <Card>
    <EmptyState isCompact title="Belum ada datanya" description="Pengaturan ini ditulis saat Khandaq mulai. Jalankan ulang Khandaq dengan versi terbaru." />
  </Card>
);

export const Aturan = () => (
  <Muat<Info>
    jarang
    url="/api/info"
    isi={d =>
      d ? (
        <>
          <Tabel
            judul="Ambang deteksi"
            ket="Dihitung dalam 15 menit terakhir, kecuali disebut lain."
            kosong="Tidak ada"
            kolom={[
              {key: 'nama', header: 'Ditandai kalau mencapai', width: proportional(3, {minWidth: 260}), renderCell: a => <Text>{AMBANG[a.nama]?.[0] ?? a.nama}</Text>},
              {key: 'nilai', header: 'Dipakai', width: pixel(130), align: 'end', renderCell: a => <Text weight="semibold" hasTabularNumbers>{`${a.nilai} ${AMBANG[a.nama]?.[1] ?? ''}`}</Text>},
              {key: 'bawaan', header: 'Bawaan', width: pixel(90), align: 'end', renderCell: a => <Angka>{a.bawaan}</Angka>},
              {key: 'minimum', header: 'Paling rendah', width: pixel(120), align: 'end', renderCell: a => <Angka>{a.minimum}</Angka>},
              {key: 'beda', header: 'Asal', width: pixel(130), renderCell: a => (a.nilai === a.bawaan ? <Text color="secondary">Bawaan</Text> : <Badge variant="info" label="Hasil latihan" />)},
            ]}
            data={d.aturan}
            kunci="nama"
          />
          <Kotak judul="Cara mengubahnya" ket="Ambang disetel oleh Khandaq sendiri dari serangan yang lolos, supaya pengguna wajar tidak ikut kena.">
            <Text>Jalankan perintah ini di server, lalu jalankan ulang Khandaq. Hasil yang tidak lebih baik dibuang.</Text>
            <CodeBlock language="bash" hasLanguageLabel={false} width="100%" isWrapped code="khandaq latih --simpan <folder state>" />
          </Kotak>
        </>
      ) : (
        <BelumAda />
      )
    }
  />
);

const DaftarKonfig = ({judul: j, ket, isi, kosong}: {judul: string; ket: string; isi: string[]; kosong: string}) => (
  <Kotak judul={j} ket={ket}>
    {isi.length ? (
      <HStack gap={2} wrap="wrap">
        {isi.map(x => (
          <span key={x} className="kutipan">
            <Text type="code">{x}</Text>
          </span>
        ))}
      </HStack>
    ) : (
      <Text color="secondary">{kosong}</Text>
    )}
  </Kotak>
);

export const Pengecualian = () => (
  <Muat<Info>
    jarang
    url="/api/info"
    isi={d =>
      d ? (
        <>
          <Grid columns={{minWidth: 320, max: 2}} gap={3}>
            <DaftarKonfig judul="Tidak pernah ditindak" ket="ip_dikecualikan" isi={d.konfig.ip_dikecualikan} kosong="Belum ada. Alamat kantor atau pemantau biasanya ditaruh di sini." />
            <DaftarKonfig judul="Container yang boleh diisolasi" ket="isolasi_boleh" isi={d.konfig.isolasi_boleh} kosong="Tidak ada, jadi Khandaq tidak pernah menyiapkan isolasi." />
            <DaftarKonfig judul="Path umpan" ket="umpan" isi={d.konfig.umpan} kosong="Belum ada umpan tambahan." />
            <DaftarKonfig judul="Proxy yang dipercaya" ket="proxy" isi={d.konfig.proxy} kosong="Tidak ada." />
          </Grid>
          <Kotak judul={`Paling banyak ${d.konfig.blokir_per_10_menit} blokir per 10 menit`} ket="blokir_per_10_menit">
            <Text>Batas ini mencegah satu kesalahan menutup pintu untuk semua orang. Yang lewat dari batas dicatat di halaman Keputusan.</Text>
          </Kotak>
          <Banner status="info" title="Diubah di server" description="Ubah khandaq.json di server lalu jalankan ulang Khandaq. Panel cuma menampilkan, karena siapa pun yang bisa membukanya tidak perlu login." />
        </>
      ) : (
        <BelumAda />
      )
    }
  />
);

const MACAM: Record<string, string> = {ditolak: 'Tidak jadi', batal: 'Dibatalkan', tombol: 'Tombol darurat'};
const macam = (e: Kejadian) => (e.op.startsWith('tombol') ? 'tombol' : e.op);

const KOLOM_KEPUTUSAN: TableColumn<Baris<Kejadian>>[] = [
  {key: 'ts', header: 'Waktu', width: pixel(150), renderCell: e => <Angka>{waktu(e.ts)}</Angka>},
  {key: 'op', header: 'Keputusan', width: pixel(200), renderCell: e => <Titik warna={e.op === 'tombol_nyala' ? 'success' : e.op === 'batal' ? 'neutral' : 'warning'}>{judul(e)}</Titik>},
  {key: 'target', header: 'Target', width: proportional(1, {minWidth: 170}), renderCell: e => (e.target ? <Sasaran target={e.target} /> : <Text>Semua</Text>)},
  {key: 'oleh', header: 'Oleh', width: pixel(110), renderCell: e => <Text>{e.op === 'ditolak' ? 'Khandaq' : 'Operator'}</Text>},
  {key: 'sebab', header: 'Karena', width: proportional(2, {minWidth: 220}), renderCell: e => <Kutipan>{e.sebab ? besar(SEBAB[e.sebab] ?? e.sebab) : e.op === 'batal' ? 'Dianggap wajar' : undefined}</Kutipan>},
];

export const Keputusan = () => (
  <Muat<Kejadian[]>
    url="/api/riwayat"
    isi={d => (
      <Tabel
        judul="Keputusan manusia dan pagar"
        kosong="Belum ada keputusan"
        ketKosong="Muncul saat kamu membatalkan tindakan, menekan tombol darurat, atau saat pagar pengaman menahan Khandaq."
        kolom={KOLOM_KEPUTUSAN}
        data={nomori(d.filter(e => ['ditolak', 'batal', 'tombol_mati', 'tombol_nyala'].includes(e.op)))}
        kunci="no"
        cari={e => `${e.target} ${judul(e)} ${SEBAB[e.sebab ?? '']}`}
        petunjuk="Cari target"
        saring={{label: 'Jenis keputusan', semua: 'Semua keputusan', pilihan: MACAM, nilai: macam}}
      />
    )}
  />
);

const KOLOM_SUMBER = (now: number): TableColumn<Sumber>[] => [
  {key: 'berkas', header: 'Berkas', width: proportional(3, {minWidth: 240}), renderCell: s => <Kutipan kode>{s.berkas}</Kutipan>},
  {key: 'galat', header: 'Keadaan', width: proportional(2, {minWidth: 190}), renderCell: s => (s.galat ? <Titik warna="error">{s.galat}</Titik> : s.baris ? <Titik warna="success">Terbaca</Titik> : <Titik warna="neutral">Menunggu baris baru</Titik>)},
  {key: 'baris', header: 'Baris dipahami', width: pixel(130), align: 'end', renderCell: s => <Angka>{angka(s.baris)}</Angka>},
  {key: 'terakhir', header: 'Baris terakhir', width: pixel(150), renderCell: s => <Angka>{s.terakhir ? `${lama(now - s.terakhir)} lalu` : '–'}</Angka>},
];

export function SumberLog({k}: {k?: Keadaan}) {
  const tanpaId = k?.status?.baris_log_tanpa_id ?? 0;
  return (
    <Muat<Lalu>
      url="/api/lalu"
      isi={d => (
        <>
          {tanpaId > 0 && (
            <Banner status="warning" title={`${angka(tanpaId)} baris log tidak punya nomor request`} description="Tanpa nomor itu Khandaq tidak tahu jawaban aplikasi untuk request yang mana. Pastikan Traefik mencatat header X-Khandaq-Id, seperti contoh di README." />
          )}
          <Tabel judul="Berkas yang diikuti" ket="Dihitung sejak Khandaq terakhir dijalankan." kosong="Tidak ada berkas log" ketKosong="Isi daftar log di khandaq.json, lalu jalankan ulang Khandaq." kolom={KOLOM_SUMBER(k?.sekarang ?? Date.now())} data={d?.sumber ?? []} kunci="berkas" />
        </>
      )}
    />
  );
}

type BarisLog = {ts: number; tingkat: 'info' | 'warning' | 'error'; asal: string; isi: string};
const TINGKAT = {info: 'Info', warning: 'Peringatan', error: 'Galat'};

function keLog(e: Kejadian): BarisLog {
  const {ts, op, rute, ...lain} = e;
  const isi = Object.entries(lain).map(([k, v]) => `${k}=${Array.isArray(v) ? v.join(' ') : v}`);
  if (rute) isi.push(...rute.map(r => `${r.cara}=${r.rute}`));
  return {ts, asal: op, tingkat: op === 'ditolak' || op === 'tombol_mati' ? 'warning' : 'info', isi: isi.join(' ')};
}
const aiKeLog = (a: PanggilanAi): BarisLog => ({ts: a.ts, asal: `ai:${a.jenis}`, tingkat: a.galat ? 'error' : 'info', isi: `model=${a.model} ms=${a.ms} token=${a.masuk}+${a.keluar} ${a.galat ?? a.alasan ?? ''}`});

export function Log() {
  const {data: riwayat, galat} = useData<Kejadian[]>('/api/riwayat');
  const {data: ai} = useData<PanggilanAi[]>('/api/ai');
  const [beku, setBeku] = useState<BarisLog[]>();
  const [sejak, setSejak] = useState(0);
  const [kata, setKata] = useState('');
  const [tingkat, setTingkat] = useState('semua');
  if (!riwayat) return galat ? null : <Spinner label="Memuat" />;
  const semua = beku ?? [...riwayat.map(keLog), ...(ai ?? []).map(aiKeLog)].sort((a, b) => b.ts - a.ts);
  const k = kata.trim().toLowerCase();
  const tampil = semua.filter(b => b.ts > sejak && (tingkat === 'semua' || b.tingkat === tingkat) && (!k || `${b.asal} ${b.isi}`.toLowerCase().includes(k)));
  return (
    <Card padding={0}>
      <HStack gap={2} vAlign="center" wrap="wrap" style={{padding: '12px 16px'}}>
        <TextInput type="search" label="Cari di log" isLabelHidden startIcon="search" hasClear placeholder="Cari di log" width={280} value={kata} onChange={setKata} />
        <Selector label="Tingkat" isLabelHidden width={170} options={[{value: 'semua', label: 'Semua tingkat'}, ...Object.entries(TINGKAT).map(([value, label]) => ({value, label}))]} value={tingkat} onChange={v => setTingkat(v ?? 'semua')} />
        <Button label={beku ? 'Lanjutkan' : 'Jeda'} icon={beku ? <Play size={14} /> : <Pause size={14} />} onClick={() => setBeku(beku ? undefined : semua)} />
        {sejak ? <Button variant="ghost" label="Tampilkan yang lama" onClick={() => setSejak(0)} /> : <Button variant="ghost" label="Bersihkan layar" isDisabled={!semua.length} onClick={() => setSejak(semua[0].ts)} />}
        <Text type="supporting" hasTabularNumbers>
          {`${angka(tampil.length)} baris`}
        </Text>
      </HStack>
      <div className="log" tabIndex={0} role="region" aria-label="Log Khandaq">
        {tampil.map((b, i) => (
          <div key={`${b.ts} ${i}`}>
            <time>{waktu(b.ts)}</time>
            <span className={`tingkat ${b.tingkat}`}>{TINGKAT[b.tingkat]}</span>
            <span className="asal">{b.asal}</span>
            <span className="kutipan">{b.isi}</span>
          </div>
        ))}
        {!tampil.length && <EmptyState isCompact title={semua.length ? 'Tidak ada baris yang cocok' : 'Log masih kosong'} />}
      </div>
    </Card>
  );
}

const ISI: Record<string, string> = {
  'status.json': 'Mode dan tindakan yang aktif, ditulis ulang setiap detik',
  'audit.jsonl': 'Catatan semua tindakan dan keputusan',
  'forensik.jsonl': 'Kebiasaan penyerang yang menyentuh umpan',
  'rute.json': 'Rute aplikasi yang sudah dipelajari',
  'aturan.json': 'Ambang hasil latihan',
  'mulai-belajar': 'Kapan masa belajar dimulai',
  'lalu-lintas.json': 'Hitungan jam ini, request terakhir, dan yang dicurigai',
  'lalu-lintas.jsonl': 'Hitungan per jam, untuk grafik',
  'ai.jsonl': 'Panggilan ke model AI',
  'llm.json': 'Model AI kamu dan kuncinya. Jangan dibagikan',
  'info.json': 'Pengaturan yang sedang dipakai',
  MATI: 'Tanda bahwa Khandaq sedang dimatikan',
  'khandaq.json': 'Pengaturan Khandaq',
};
const UKURAN = new Intl.NumberFormat('id-ID', {maximumFractionDigits: 1});
const ukuran = (n: number) => (n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${UKURAN.format(n / 1024)} KB` : `${UKURAN.format(n / 1024 ** 2)} MB`);

export const Berkas = () => (
  <Muat<{nama: string; ukuran: number; ubah: number}[]>
    url="/api/berkas"
    isi={d => (
      <Tabel
        judul="Folder state"
        ket={`${d.length} berkas, ${ukuran(d.reduce((n, f) => n + f.ukuran, 0))}. Isinya tidak ditampilkan di sini.`}
        kosong="Folder kosong"
        kolom={[
          {key: 'nama', header: 'Berkas', width: proportional(2, {minWidth: 170}), renderCell: f => <Kutipan kode>{f.nama}</Kutipan>},
          {key: 'isi', header: 'Isi', width: proportional(4, {minWidth: 240}), renderCell: f => <Text>{ISI[f.nama] ?? 'Bukan berkas yang dikenal panel'}</Text>},
          {key: 'ukuran', header: 'Ukuran', width: pixel(100), align: 'end', renderCell: f => <Angka>{ukuran(f.ukuran)}</Angka>},
          {key: 'ubah', header: 'Terakhir diubah', width: pixel(160), renderCell: f => <Angka>{waktu(f.ubah)}</Angka>},
        ]}
        data={d}
        kunci="nama"
        cari={f => `${f.nama} ${ISI[f.nama] ?? ''}`}
        petunjuk="Cari berkas"
      />
    )}
  />
);
