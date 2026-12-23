import type {ReactNode} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Grid} from '@astryxdesign/core/Grid';
import {Heading} from '@astryxdesign/core/Heading';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Spinner} from '@astryxdesign/core/Spinner';
import {StatusDot, type StatusDotVariant} from '@astryxdesign/core/StatusDot';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {FileQuestion, GraduationCap, ShieldBan, ShieldCheck} from 'lucide-react';
import {AKSI, PUTUS, lama, sasaran, uraikan, useData, waktu, type Aktif, type Kasus, type Keadaan, type Rute as DataRute} from './data';

export const Titik = ({warna, children}: {warna: StatusDotVariant; children: string}) => (
  <HStack gap={2} vAlign="center">
    <StatusDot variant={warna} label="" />
    <Text>{children}</Text>
  </HStack>
);

/** Text that an attacker may have written. */
export const Kutipan = ({children, kode}: {children?: string; kode?: boolean}) => (
  <Text type={kode ? 'code' : 'body'} className="kutipan">
    {children || '–'}
  </Text>
);

const Angka = ({children}: {children: ReactNode}) => <Text hasTabularNumbers>{children}</Text>;

function Ubin({ikon, nama, nilai, ket}: {ikon: ReactNode; nama: string; nilai: string; ket: string}) {
  return (
    <Card>
      <VStack gap={1}>
        <HStack gap={2} vAlign="center">
          <span className="ikon-ubin" aria-hidden="true">
            {ikon}
          </span>
          <Text type="label" color="secondary">
            {nama}
          </Text>
        </HStack>
        <Text size="2xl" weight="bold">
          {nilai}
        </Text>
        <Text type="supporting">{ket}</Text>
      </VStack>
    </Card>
  );
}

const JAM = 3_600_000;
export const WARNA_AKSI: Record<string, StatusDotVariant> = {lambat: 'neutral', blokir: 'warning', cabut_sesi: 'warning', isolasi: 'warning'};

export function Tindakan({k, mode, batal}: {k: Keadaan; mode: string; batal: (a?: Aktif) => void}) {
  const aktif = k.status?.aktif ?? [];
  const belajar = k.mulai_belajar === null ? null : Math.floor((k.sekarang - k.mulai_belajar) / JAM);
  const jumlah = Object.entries(AKSI)
    .map(([a, nama]) => [aktif.filter(x => x.aksi === a).length, nama.toLowerCase()] as const)
    .filter(([n]) => n > 0)
    .map(([n, nama]) => `${n} ${nama}`);
  const tanpaId = k.status?.baris_log_tanpa_id ?? 0;
  // Switched off, they hold nobody, but come back with the switch.
  const nama = k.status?.mode === 'mati' ? 'Tindakan tertunda' : 'Tindakan aktif';
  const kolom: TableColumn<Aktif>[] = [
    {key: 'aksi', header: 'Tindakan', width: pixel(130), renderCell: a => <Titik warna={WARNA_AKSI[a.aksi] ?? 'neutral'}>{AKSI[a.aksi] ?? a.aksi}</Titik>},
    {key: 'target', header: 'Target', width: proportional(2, {minWidth: 190}), renderCell: a => <Kutipan>{sasaran(a.target)}</Kutipan>},
    {key: 'alasan', header: 'Alasan', width: proportional(3, {minWidth: 220}), renderCell: a => <Kutipan>{uraikan(a.alasan).isi}</Kutipan>},
    {key: 'sampai', header: 'Sisa', width: pixel(120), renderCell: a => <Angka>{lama(a.sampai - k.sekarang)}</Angka>},
    {key: 'id', header: 'Batalkan', width: pixel(110), align: 'end', renderCell: a => <Button size="sm" label={`Batalkan ${AKSI[a.aksi] ?? a.aksi} ${sasaran(a.target)}`} onClick={() => batal(a)}>Batal</Button>},
  ];
  return (
    <>
      <Grid columns={{minWidth: 150, max: 4}} gap={3}>
        <Ubin ikon={<ShieldCheck size={16} />} nama="Mode" nilai={mode} ket={k.status ? `Data ${waktu(k.status.ts)}` : 'Belum ada data'} />
        <Ubin
          ikon={<GraduationCap size={16} />}
          nama="Masa belajar"
          nilai={belajar === null ? 'Belum mulai' : belajar < 24 ? `${belajar} dari 24 jam` : 'Cukup'}
          ket={belajar === null ? 'Mulai saat mode pantau dijalankan' : belajar < 24 ? 'Belum boleh menahan' : `Mulai ${waktu(k.mulai_belajar!)}`}
        />
        <Ubin ikon={<ShieldBan size={16} />} nama={nama} nilai={String(aktif.length)} ket={jumlah.join(' · ') || 'Tidak ada'} />
        <Ubin ikon={<FileQuestion size={16} />} nama="Log tanpa pasangan" nilai={tanpaId.toLocaleString('id-ID')} ket={tanpaId ? 'Kalau terus naik, Traefik belum mencatat X-Khandaq-Id' : 'Semua log cocok dengan request'} />
      </Grid>
      <Tabel
        judul={nama}
        aksi={aktif.length > 1 && <Button size="sm" label="Batalkan semua" onClick={() => batal()} />}
        kosong="Tidak ada tindakan"
        kolom={kolom}
        data={aktif}
        kunci="id"
      />
    </>
  );
}

export function Tabel<T extends Record<string, unknown>>({judul, aksi, kosong, ketKosong, aksiKosong, kolom, data, kunci}: {judul: string; aksi?: ReactNode; kosong: string; ketKosong?: string; aksiKosong?: ReactNode; kolom: TableColumn<T>[]; data: T[]; kunci: (keyof T & string) | ((x: T) => string | number)}) {
  return (
    <Card padding={0}>
      <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap" style={{padding: '12px 16px', minHeight: 52}}>
        <Heading level={2}>{judul}</Heading>
        {aksi}
      </HStack>
      <div style={{padding: '0 8px'}}>
        <Table aria-label={judul} density="compact" hasHover data={data} columns={kolom} idKey={kunci} emptyState={<EmptyState isCompact title={kosong} description={ketKosong} actions={aksiKosong} />} />
      </div>
    </Card>
  );
}

/** Loading and failure look the same on every page that reads one file. */
export function Muat<T>({url, isi}: {url: string; isi: (data: T) => ReactNode}) {
  const {data, galat} = useData<T>(url);
  return (
    <>
      {galat && galat !== PUTUS && <Banner status="error" title="Data ini gagal diperbarui" description={galat} />}
      {data !== undefined ? isi(data) : !galat && <Spinner label="Memuat" />}
    </>
  );
}

type Baris<T> = T & {no: number};
const nomori = <T,>(v: T[]): Baris<T>[] => v.map((x, no) => ({...x, no}));

const KOLOM_FORENSIK: TableColumn<Baris<Kasus>>[] = [
  {key: 'mulai', header: 'Mulai', width: pixel(140), renderCell: x => <Angka>{waktu(x.mulai)}</Angka>},
  {key: 'selesai', header: 'Lama', width: pixel(80), renderCell: x => <Angka>{lama(x.selesai - x.mulai)}</Angka>},
  {key: 'langkah', header: 'Request', width: pixel(80), align: 'end', renderCell: x => <Angka>{x.langkah}</Angka>},
  {key: 'jumlah_alamat', header: 'Alamat', width: pixel(70), align: 'end', renderCell: x => <Angka>{x.jumlah_alamat}</Angka>},
  {key: 'waktu', header: 'Jeda tengah', width: pixel(100), align: 'end', renderCell: x => <Angka>{(x.waktu.jeda_tengah_ms / 1000).toLocaleString('id-ID', {maximumFractionDigits: 1})} dtk</Angka>},
  {key: 'urutan', header: 'Urutan langkah', width: proportional(2, {minWidth: 190}), renderCell: x => <Kutipan>{x.urutan.map(u => u.replaceAll('_', ' ')).join(' → ')}</Kutipan>},
  {key: 'kunci', header: 'Kunci umpan', width: pixel(110), renderCell: x => <Text>{x.perencana.memakai_kunci_umpan ? 'Dipakai' : 'Tidak'}</Text>},
  {key: 'patuh', header: 'Patuh jeda', width: pixel(95), align: 'end', renderCell: x => <Angka>{x.perencana.patuh_retry_after_persen === null ? '–' : `${x.perencana.patuh_retry_after_persen}%`}</Angka>},
  {key: 'bahasa', header: 'Bahasa', width: proportional(1, {minWidth: 95}), renderCell: x => <Kutipan>{x.bahasa.join(', ')}</Kutipan>},
];

export const Forensik = () => (
  <Muat<Kasus[]> url="/api/forensik" isi={d => <Tabel judul="Kasus terekam" kosong="Belum ada kasus yang selesai" ketKosong="Kasus dicatat setelah penyerang yang menyentuh umpan diam selama 10 menit." kolom={KOLOM_FORENSIK} data={nomori(d)} kunci="no" />} />
);

const KOLOM_RUTE: TableColumn<DataRute>[] = [
  {key: 'rute', header: 'Rute', width: proportional(3, {minWidth: 240}), renderCell: r => <Kutipan kode>{r.rute}</Kutipan>},
  {key: 'publik', header: 'Akses', width: pixel(160), renderCell: r => <Text>{r.publik ? 'Publik' : r.perlu_login ? 'Perlu login' : 'Belum diketahui'}</Text>},
  {key: 'kebiasaan', header: 'Data terbanyak per pengguna', width: pixel(220), align: 'end', renderCell: r => <Angka>{r.kebiasaan.toLocaleString('id-ID')}</Angka>},
];

export const TabelRute = ({data}: {data: DataRute[]}) => (
  <Tabel judul="Rute yang dipelajari" kosong="Belum ada rute yang dipelajari" kolom={KOLOM_RUTE} data={data.toSorted((a, b) => b.kebiasaan - a.kebiasaan)} kunci="rute" />
);
