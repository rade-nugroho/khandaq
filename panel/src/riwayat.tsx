import {Button} from '@astryxdesign/core/Button';
import {useMediaQuery} from '@astryxdesign/core/hooks';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {besar, lama, sasaran, uraikan, type Aktif, type Keadaan, type Kejadian} from './data';
import {Muat, Sasaran, Tabel, Titik, WARNA_AKSI} from './halaman';

const KERJA: Record<string, string> = {lambat: 'diperlambat', blokir: 'diblokir', cabut_sesi: 'sesinya dicabut', isolasi: 'diisolasi'};
export const SEBAB: Record<string, string> = {
  TombolMati: 'Khandaq sedang dimatikan',
  Dikecualikan: 'alamat ini dikecualikan',
  BatasLaju: 'batas blokir per 10 menit sudah tercapai',
  TidakTerdaftar: 'container ini tidak terdaftar',
};

/** An action and how it ended are two lines in the audit, but one story here. */
type Cerita = {no: number; mulai: Kejadian; akhir?: Kejadian};

function susun(terbaru: Kejadian[]): Cerita[] {
  const cerita: Cerita[] = [];
  const berjalan = new Map<number, Cerita>();
  for (const e of terbaru.toReversed()) {
    if (e.op === 'rute') continue;
    const awal = e.op === 'batal' || e.op === 'habis' ? berjalan.get(e.id ?? -1) : undefined;
    if (awal && awal.mulai.target === e.target) {
      awal.akhir = e;
      continue;
    }
    const c = {no: cerita.length, mulai: e};
    cerita.push(c);
    if (e.op === 'pasang' && e.id !== undefined) berjalan.set(e.id, c);
  }
  return cerita.reverse();
}

export function judul({op, aksi = '', mode}: Kejadian) {
  const kerja = KERJA[aksi] ?? aksi;
  if (op === 'pasang') return mode === 'pantau' ? `Seharusnya ${kerja}` : besar(kerja);
  if (op === 'ditolak') return `Tidak jadi ${kerja}`;
  return {batal: 'Tindakan dibatalkan', habis: 'Tindakan selesai', tombol_mati: 'Khandaq dimatikan', tombol_nyala: 'Khandaq dinyalakan', ai: 'Model AI diganti'}[op] ?? op;
}

const JAM = new Intl.DateTimeFormat('id-ID', {hour: '2-digit', minute: '2-digit'});
const TANGGAL = new Intl.DateTimeFormat('id-ID', {day: 'numeric', month: 'short'});
export const jam = (ts: number) => JAM.format(ts);
export function hari(ts: number) {
  const tengahMalam = new Date().setHours(0, 0, 0, 0);
  // Noon yesterday is yesterday even when a clock change makes a day shorter.
  return ts >= tengahMalam ? 'Hari ini' : new Date(ts).toDateString() === new Date(tengahMalam - 12 * 3_600_000).toDateString() ? 'Kemarin' : TANGGAL.format(ts);
}

export const Riwayat = ({k, batal}: {k?: Keadaan; batal: (a: Aktif) => void}) => (
  <Muat<Kejadian[]> url="/api/riwayat" isi={data => <TabelRiwayat judul="Kejadian terbaru" {...{data, k, batal}} />} />
);

export function TabelRiwayat({judul: nama, data, k, batal}: {judul: string; data: Kejadian[]; k?: Keadaan; batal: (a: Aktif) => void}) {
  const sempit = useMediaQuery('(max-width: 767px)');
  const aktif = new Map(k?.status?.aktif.map(a => [a.id, a]));

  const keadaan = ({mulai: e, akhir}: Cerita): {teks: string; ket?: string; aktif?: Aktif; selesai?: boolean} => {
    if (akhir) return {teks: akhir.op === 'batal' ? 'Dibatalkan' : 'Selesai', ket: `${hari(akhir.ts)} ${JAM.format(akhir.ts)}`, selesai: true};
    if (e.op !== 'pasang') return {teks: ''};
    const a = aktif.get(e.id!);
    if (!a) return {teks: 'Selesai', selesai: true};
    const sisa = `${lama(a.sampai - k!.sekarang)} lagi`;
    if (e.mode === 'pantau') return {teks: 'Cuma dicatat', ket: sisa, aktif: a};
    return {teks: k!.status!.mode === 'mati' ? 'Tertunda' : 'Masih aktif', ket: sisa, aktif: a};
  };

  const kolom: TableColumn<Cerita>[] = [
    {
      key: 'waktu',
      header: 'Waktu',
      width: pixel(sempit ? 76 : 110),
      renderCell: ({mulai: e}) => (
        <VStack>
          <Text hasTabularNumbers>{JAM.format(e.ts)}</Text>
          <Text type="supporting">{hari(e.ts)}</Text>
        </VStack>
      ),
    },
    {
      key: 'kejadian',
      header: 'Kejadian',
      width: proportional(1, {minWidth: 130}),
      renderCell: ({mulai: e}) => {
        const {skor, isi} = uraikan(e.alasan);
        const ket = [e.sebab && `Karena ${SEBAB[e.sebab] ?? e.sebab}`, isi, skor && `skor ${skor}`, e.oleh === 'ai' && 'usulan AI', e.op === 'ai' && (e.model || 'dilepas')].filter(Boolean).join(' · ');
        return (
          <VStack gap={0.5}>
            <HStack gap={2} wrap="wrap">
              <Titik warna={e.op === 'pasang' && e.mode !== 'pantau' ? (WARNA_AKSI[e.aksi ?? ''] ?? 'neutral') : e.op === 'tombol_nyala' ? 'success' : e.op === 'tombol_mati' ? 'warning' : 'neutral'}>{judul(e)}</Titik>
              {e.target && <Sasaran target={e.target} />}
            </HStack>
            {ket && (
              <Text color="secondary" className="kutipan">
                {ket}
              </Text>
            )}
          </VStack>
        );
      },
    },
    {
      key: 'keadaan',
      header: 'Keadaan',
      width: pixel(sempit ? 116 : 240),
      renderCell: c => {
        const s = keadaan(c);
        return (
          <HStack gap={2} hAlign="between" wrap="wrap">
            <VStack>
              <Text weight={s.aktif ? 'semibold' : undefined}>{s.teks}</Text>
              {s.ket && <Text type="supporting">{s.ket}</Text>}
            </VStack>
            {s.aktif && (
              <Button size="sm" label={`Batalkan tindakan untuk ${sasaran(s.aktif.target)}`} onClick={() => batal(s.aktif!)}>
                Batal
              </Button>
            )}
          </HStack>
        );
      },
    },
  ];

  return (
    <Tabel
      judul={nama}
      kosong="Belum ada kejadian"
      ketKosong="Tindakan Khandaq muncul di sini begitu ada yang mencurigakan."
      kolom={kolom}
      data={susun(data)}
      kunci="no"
      cari={({mulai: e}) => [judul(e), e.target, sasaran(e.target ?? ''), e.alasan].join(' ')}
      petunjuk="Cari alamat, akun, atau alasan"
      saring={{
        label: 'Keadaan',
        semua: 'Semua keadaan',
        pilihan: {aktif: 'Masih aktif', selesai: 'Selesai'},
        nilai: c => {
          const s = keadaan(c);
          return s.aktif ? 'aktif' : s.selesai ? 'selesai' : '';
        },
      }}
    />
  );
}
