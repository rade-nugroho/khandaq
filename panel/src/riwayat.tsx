import {useState} from 'react';
import {Button} from '@astryxdesign/core/Button';
import {useMediaQuery} from '@astryxdesign/core/hooks';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {lama, sasaran, uraikan, type Aktif, type Keadaan, type Kejadian} from './data';
import {Muat, Tabel, Titik, WARNA_AKSI} from './halaman';

const KERJA: Record<string, string> = {lambat: 'diperlambat', blokir: 'diblokir', cabut_sesi: 'sesinya dicabut', isolasi: 'diisolasi'};
const SEBAB: Record<string, string> = {
  TombolMati: 'Khandaq sedang dimatikan',
  Dikecualikan: 'alamat ini dikecualikan',
  BatasLaju: 'batas blokir per 10 menit sudah tercapai',
  TidakTerdaftar: 'container ini tidak terdaftar',
};
const besar = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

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

function judul({op, aksi = '', mode}: Kejadian) {
  const kerja = KERJA[aksi] ?? aksi;
  if (op === 'pasang') return mode === 'pantau' ? `Seharusnya ${kerja}` : besar(kerja);
  if (op === 'ditolak') return `Tidak jadi ${kerja}`;
  return {batal: 'Tindakan dibatalkan', habis: 'Tindakan selesai', tombol_mati: 'Khandaq dimatikan', tombol_nyala: 'Khandaq dinyalakan'}[op] ?? op;
}

const JAM = new Intl.DateTimeFormat('id-ID', {hour: '2-digit', minute: '2-digit'});
const TANGGAL = new Intl.DateTimeFormat('id-ID', {day: 'numeric', month: 'short'});
function hari(ts: number) {
  const tengahMalam = new Date().setHours(0, 0, 0, 0);
  // Noon yesterday is yesterday even when a clock change makes a day shorter.
  return ts >= tengahMalam ? 'Hari ini' : new Date(ts).toDateString() === new Date(tengahMalam - 12 * 3_600_000).toDateString() ? 'Kemarin' : TANGGAL.format(ts);
}

const AWAL = 50;

export function Riwayat({k, batal}: {k?: Keadaan; batal: (a: Aktif) => void}) {
  const [cari, setCari] = useState('');
  const [saring, setSaring] = useState('semua');
  const [banyak, setBanyak] = useState(AWAL);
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
        const ket = [e.sebab && `Karena ${SEBAB[e.sebab] ?? e.sebab}`, isi, skor && `skor ${skor}`, e.oleh === 'ai' && 'usulan AI'].filter(Boolean).join(' · ');
        return (
          <VStack gap={0.5}>
            <HStack gap={2} wrap="wrap">
              <Titik warna={e.op === 'pasang' && e.mode !== 'pantau' ? (WARNA_AKSI[e.aksi ?? ''] ?? 'neutral') : e.op === 'tombol_nyala' ? 'success' : e.op === 'tombol_mati' ? 'warning' : 'neutral'}>{judul(e)}</Titik>
              {e.target && (
                <Text weight="semibold" className="kutipan">
                  {sasaran(e.target)}
                </Text>
              )}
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
    <Muat<Kejadian[]>
      url="/api/riwayat"
      isi={data => {
        const semua = susun(data);
        const kata = cari.trim().toLowerCase();
        const cocok = semua.filter(c => {
          const s = keadaan(c);
          const e = c.mulai;
          return (saring === 'semua' || (saring === 'aktif' ? s.aktif : s.selesai)) && [judul(e), e.target, sasaran(e.target ?? ''), e.alasan, s.teks].join(' ').toLowerCase().includes(kata);
        });
        const disaring = kata !== '' || saring !== 'semua';
        return (
          <>
            <HStack gap={3} wrap="wrap" vAlign="center">
              <TextInput type="search" label="Cari di riwayat" isLabelHidden startIcon="search" hasClear placeholder="Cari alamat, akun, atau alasan" width={sempit ? '100%' : 320} value={cari} onChange={setCari} />
              <SegmentedControl label="Saring riwayat" value={saring} onChange={setSaring}>
                <SegmentedControlItem value="semua" label="Semua" />
                <SegmentedControlItem value="aktif" label={`Masih aktif (${semua.filter(c => keadaan(c).aktif).length})`} />
                <SegmentedControlItem value="selesai" label="Selesai" />
              </SegmentedControl>
            </HStack>
            <Tabel
              judul={disaring ? `${cocok.length} kejadian cocok` : 'Kejadian terbaru'}
              kosong={disaring ? 'Tidak ada yang cocok' : 'Belum ada kejadian'}
              ketKosong={disaring ? undefined : 'Tindakan Khandaq muncul di sini begitu ada yang mencurigakan.'}
              aksiKosong={
                disaring && (
                  <Button
                    label="Tampilkan semua"
                    onClick={() => {
                      setCari('');
                      setSaring('semua');
                    }}
                  />
                )
              }
              kolom={kolom}
              data={cocok.slice(0, banyak)}
              kunci="no"
            />
            {cocok.length > banyak && <Button label={`Tampilkan lebih banyak (${cocok.length - banyak} lagi)`} onClick={() => setBanyak(banyak + AWAL)} />}
          </>
        );
      }}
    />
  );
}
