import {useState} from 'react';
import {Badge} from '@astryxdesign/core/Badge';
import {Button} from '@astryxdesign/core/Button';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {Collapsible} from '@astryxdesign/core/Collapsible';
import {Spinner} from '@astryxdesign/core/Spinner';
import {pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {Pause, Play} from 'lucide-react';
import {besar, HARI, angka, jumlah, lama, sasaran, sejakJam, useData, waktu, type Dicurigai, type Jam, type Keadaan, type Kejadian, type Lalu, type PanggilanAi, type Permintaan} from './data';
import {Grafik} from './grafik';
import {Angka, Kutipan, Muat, Sasaran, Tabel, Titik, nomori, type Baris} from './halaman';
import {kolomkan} from './hitung';

const HASIL: Record<string, string> = {diperlambat: 'Diperlambat', diumpan: 'Dijawab umpan', ditolak: 'Ditolak'};
const kelompok = (h: Permintaan['hasil']) => (typeof h === 'string' ? h : `${Math.floor(h / 100)}xx`);

const KOLOM_CURIGA: TableColumn<Dicurigai>[] = [
  {key: 'target', header: 'Target', width: proportional(2, {minWidth: 180}), renderCell: c => <Sasaran target={c.target} />},
  {key: 'skor', header: 'Skor', width: pixel(80), align: 'end', renderCell: c => <Angka>{c.skor}</Angka>},
  {key: 'bukti', header: 'Bukti', width: proportional(4, {minWidth: 240}), renderCell: c => <Kutipan>{besar(c.bukti)}</Kutipan>},
];

const KOLOM_REQUEST: TableColumn<Baris<Permintaan>>[] = [
  {key: 'ts', header: 'Waktu', width: pixel(150), renderCell: r => <Angka>{waktu(r.ts)}</Angka>},
  {key: 'ip', header: 'Dari', width: proportional(2, {minWidth: 170}), renderCell: r => <Sasaran target={`ip:${r.ip}`} />},
  {key: 'cara', header: 'Cara', width: pixel(80), renderCell: r => <Text type="code">{r.cara}</Text>},
  {key: 'jalur', header: 'Path', width: proportional(3, {minWidth: 220}), renderCell: r => <Kutipan kode>{r.jalur}</Kutipan>},
  {
    key: 'hasil',
    header: 'Hasil',
    width: pixel(150),
    renderCell: r => (typeof r.hasil === 'string' ? <Badge variant={r.hasil === 'ditolak' ? 'warning' : 'info'} label={HASIL[r.hasil] ?? r.hasil} /> : <Badge variant="neutral" label={String(r.hasil)} />),
  },
];

export function LaluLintas({k}: {k?: Keadaan}) {
  const {data: kini} = useData<Lalu>('/api/lalu');
  const {data: jam} = useData<Jam[]>('/api/jam', {jarang: true});
  const [beku, setBeku] = useState<Permintaan[]>();
  if (kini === undefined || !jam || !k) return <Spinner label="Memuat" />;
  const semua = sejakJam(kini, jam, 0);
  const sehari = semua.filter(j => j.mulai > k.sekarang - HARI);
  return (
    <>
      <Grafik
        judul="Jawaban Khandaq"
        ket={`24 jam terakhir. ${angka(jumlah(sehari, 'diteruskan'))} request lain diteruskan ke aplikasi.`}
        seri={['Diperlambat', 'Dijawab umpan', 'Ditolak']}
        data={kolomkan(semua, '24 jam', k.sekarang, ['diperlambat', 'diumpan', 'ditolak'])}
        rentang="24 jam"
        kosong="Tidak ada request yang ditahan."
        tinggi={150}
      />
      <Tabel judul="Sedang dicurigai" ket="Skor turun separuh setiap 30 menit tanpa bukti baru." kosong="Tidak ada yang mencurigakan" kolom={KOLOM_CURIGA} data={kini?.dicurigai ?? []} kunci="target" />
      <Tabel
        judul="Request terakhir"
        ket="100 yang paling baru. Isi setelah tanda tanya tidak dicatat, dan token di path disamarkan."
        kosong="Belum ada request"
        kolom={KOLOM_REQUEST}
        data={nomori(beku ?? kini?.terakhir ?? [])}
        kunci="no"
        cari={r => `${r.ip} ${r.cara} ${r.jalur} ${r.hasil}`}
        petunjuk="Cari alamat atau path"
        saring={{label: 'Hasil', semua: 'Semua hasil', pilihan: {...HASIL, '2xx': 'Berhasil (2xx)', '3xx': 'Dialihkan (3xx)', '4xx': 'Ditolak aplikasi (4xx)', '5xx': 'Aplikasi gagal (5xx)'}, nilai: r => kelompok(r.hasil)}}
        aksi={<Button size="sm" label={beku ? 'Lanjutkan' : 'Jeda'} icon={beku ? <Play size={14} /> : <Pause size={14} />} onClick={() => setBeku(beku ? undefined : (kini?.terakhir ?? []))} />}
      />
    </>
  );
}

const KOLOM_PERINTAH = (now: number): TableColumn<Baris<Kejadian>>[] => [
  {key: 'ts', header: 'Waktu', width: pixel(150), renderCell: e => <Angka>{waktu(e.ts)}</Angka>},
  {key: 'target', header: 'Target', width: proportional(2, {minWidth: 170}), renderCell: e => <Sasaran target={e.target ?? ''} />},
  {
    key: 'perintah',
    header: 'Perintah',
    width: proportional(4, {minWidth: 320}),
    renderCell: e => <CodeBlock size="sm" width="100%" isWrapped hasLanguageLabel={false} language="bash" code={(e.perintah_belum_dijalankan ?? []).join(' ')} />,
  },
  {key: 'sampai', header: 'Masih perlu?', width: pixel(140), renderCell: e => ((e.sampai ?? 0) > now ? <Titik warna="success">{`${lama(e.sampai! - now)} lagi`}</Titik> : <Titik warna="neutral">Sudah lewat</Titik>)},
];

export const Perintah = ({k}: {k?: Keadaan}) => (
  <Muat<Kejadian[]>
    url="/api/riwayat"
    isi={d => (
      <Tabel
        judul="Perintah yang disiapkan"
        kosong="Belum ada perintah"
        ketKosong="Perintah muncul saat Khandaq memblokir alamat atau mengisolasi container."
        kolom={KOLOM_PERINTAH(k?.sekarang ?? Date.now())}
        data={nomori(d.filter(e => e.perintah_belum_dijalankan))}
        kunci="no"
        cari={e => `${sasaran(e.target ?? '')} ${e.perintah_belum_dijalankan?.join(' ')}`}
        petunjuk="Cari alamat atau perintah"
      />
    )}
  />
);

export const JENIS_AI: Record<string, string> = {kasus: 'Penilaian kasus', tes: 'Tes model', obrolan: 'Tanya AI'};

const KOLOM_AI: TableColumn<Baris<PanggilanAi>>[] = [
  {key: 'ts', header: 'Waktu', width: pixel(150), renderCell: a => <Angka>{waktu(a.ts)}</Angka>},
  {key: 'jenis', header: 'Untuk', width: pixel(150), renderCell: a => <Text>{JENIS_AI[a.jenis] ?? a.jenis}</Text>},
  {
    key: 'hasil',
    header: 'Hasil',
    width: proportional(3, {minWidth: 260}),
    renderCell: a => (
      <>
        {a.target && <Sasaran target={a.target} />}
        <Titik warna={a.galat ? 'error' : a.mencurigakan ? 'warning' : 'neutral'}>{a.galat ? 'Gagal' : a.mencurigakan === undefined ? 'Dijawab' : a.mencurigakan ? 'Mencurigakan' : 'Wajar atau tidak yakin'}</Titik>
        {(a.galat ?? a.alasan) && <Kutipan>{a.galat ?? a.alasan}</Kutipan>}
        {a.dikirim && (
          <Collapsible defaultIsOpen={false} trigger={<Text type="supporting">Yang dikirim ke model</Text>}>
            <CodeBlock size="sm" width="100%" isWrapped language="json" hasLanguageLabel={false} code={JSON.stringify(rapikan(a.dikirim), null, 2)} />
          </Collapsible>
        )}
      </>
    ),
  },
  {key: 'model', header: 'Model', width: proportional(1, {minWidth: 130}), renderCell: a => <Kutipan>{a.model}</Kutipan>},
  {key: 'masuk', header: 'Token', width: pixel(110), align: 'end', renderCell: a => <Angka>{angka(a.masuk + a.keluar)}</Angka>},
  {key: 'ms', header: 'Lama', width: pixel(90), align: 'end', renderCell: a => <Angka>{(a.ms / 1000).toLocaleString('id-ID', {maximumFractionDigits: 1})} dtk</Angka>},
];

/** Masking may have cut the text so that it is no longer JSON. */
function rapikan(t: string): unknown {
  try {
    return JSON.parse(t);
  } catch {
    return t;
  }
}

export const TabelAi = ({data, judul = 'Panggilan ke model'}: {data: PanggilanAi[]; judul?: string}) => (
  <Tabel
    judul={judul}
    kosong="Belum ada panggilan"
    ketKosong="Khandaq bertanya ke model cuma soal kasus yang meragukan."
    kolom={KOLOM_AI}
    data={nomori(data)}
    kunci="no"
    cari={a => `${sasaran(a.target ?? '')} ${a.model} ${a.alasan} ${a.galat}`}
    petunjuk="Cari alamat, model, atau alasan"
    saring={{label: 'Untuk', semua: 'Semua panggilan', pilihan: JENIS_AI, nilai: a => a.jenis}}
  />
);

export const RekamanAi = () => <Muat<PanggilanAi[]> url="/api/ai" isi={d => <TabelAi data={d} />} />;
