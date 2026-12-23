import {use, useState, type ReactNode} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {Grid} from '@astryxdesign/core/Grid';
import {Heading} from '@astryxdesign/core/Heading';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
import {Pagination} from '@astryxdesign/core/Pagination';
import {Selector} from '@astryxdesign/core/Selector';
import {Spinner} from '@astryxdesign/core/Spinner';
import {StatusDot, type StatusDotVariant} from '@astryxdesign/core/StatusDot';
import {Table, pixel, proportional, type TableColumn} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {FileQuestion, GraduationCap, ShieldBan, ShieldCheck} from 'lucide-react';
import {AKSI, PUTUS, keTarget, lama, sasaran, uraikan, useData, waktu, type Aktif, type Kasus, type Keadaan, type Rute as DataRute} from './data';
import {Pilihan} from './simpanan';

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

/** A target by name, leading to everything known about it. */
export const Sasaran = ({target}: {target: string}) => (
  <span className="kutipan">
    <Link href={keTarget(target)} color="primary" weight="semibold" isStandalone>
      {sasaran(target)}
    </Link>
  </span>
);

export const Angka = ({children}: {children: ReactNode}) => <Text hasTabularNumbers>{children}</Text>;

export function Ubin({ikon, nama, nilai, ket, href}: {ikon: ReactNode; nama: string; nilai: string; ket: string; href?: string}) {
  return (
    <Card>
      <VStack gap={1}>
        <HStack gap={2} vAlign="center">
          <span className="ikon-ubin" aria-hidden="true">
            {ikon}
          </span>
          {href ? (
            <Link href={href} type="label" color="secondary" isStandalone className="tautan-ubin">
              {nama}
            </Link>
          ) : (
            <Text type="label" color="secondary">
              {nama}
            </Text>
          )}
        </HStack>
        <Text size="2xl" weight="bold">
          {nilai}
        </Text>
        <Text type="supporting">{ket}</Text>
      </VStack>
    </Card>
  );
}

export const Kotak = ({judul, ket, aksi, children}: {judul: string; ket?: string; aksi?: ReactNode; children: ReactNode}) => (
  <Card>
    <VStack gap={3}>
      <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
        <VStack gap={0.5}>
          <Heading level={2}>{judul}</Heading>
          {ket && <Text type="supporting">{ket}</Text>}
        </VStack>
        {aksi}
      </HStack>
      {children}
    </VStack>
  </Card>
);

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
    {key: 'target', header: 'Target', width: proportional(2, {minWidth: 190}), renderCell: a => <Sasaran target={a.target} />},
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
        <Ubin ikon={<FileQuestion size={16} />} nama="Log tanpa pasangan" nilai={tanpaId.toLocaleString('id-ID')} ket={tanpaId ? 'Kalau terus naik, lihat halaman Sumber log' : 'Semua log cocok dengan request'} />
      </Grid>
      <Tabel
        judul={nama}
        aksi={aktif.length > 1 && <Button size="sm" label="Batalkan semua" onClick={() => batal()} />}
        kosong="Tidak ada tindakan"
        kolom={kolom}
        data={aktif}
        kunci="id"
        cari={a => `${sasaran(a.target)} ${a.alasan}`}
        petunjuk="Cari alamat, akun, atau alasan"
        saring={{label: 'Jenis tindakan', semua: 'Semua jenis', pilihan: AKSI, nilai: a => a.aksi}}
      />
    </>
  );
}

type TabelProps<T extends Record<string, unknown>> = {
  judul: string;
  ket?: string;
  aksi?: ReactNode;
  kosong: string;
  ketKosong?: string;
  kolom: TableColumn<T>[];
  data: T[];
  kunci: (keyof T & string) | ((x: T) => string | number);
  /** The text of a row that the search box looks in. */
  cari?: (x: T) => string;
  petunjuk?: string;
  saring?: {label: string; semua: string; pilihan: Record<string, string>; nilai: (x: T) => string};
};

export function Tabel<T extends Record<string, unknown>>({judul, ket, aksi, kosong, ketKosong, kolom, data, kunci, cari, petunjuk = 'Cari', saring}: TabelProps<T>) {
  const {padat, baris} = use(Pilihan);
  const [kata, setKata] = useState('');
  const [pilih, setPilih] = useState('semua');
  const [halaman, setHalaman] = useState(1);
  const k = kata.trim().toLowerCase();
  const cocok = data.filter(x => (pilih === 'semua' || saring?.nilai(x) === pilih) && (!k || cari?.(x).toLowerCase().includes(k)));
  const disaring = k !== '' || pilih !== 'semua';
  // Live data can shrink under the page that is open.
  const h = Math.min(halaman, Math.max(1, Math.ceil(cocok.length / baris)));
  return (
    <Card padding={0}>
      <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap" style={{padding: '12px 16px', minHeight: 52}}>
        <VStack gap={0.5}>
          <Heading level={2}>{judul}</Heading>
          {ket && <Text type="supporting">{ket}</Text>}
        </VStack>
        {aksi}
      </HStack>
      {cari && (data.length > 0 || disaring) && (
        <HStack gap={2} vAlign="center" wrap="wrap" style={{padding: '0 16px 12px'}}>
          <TextInput
            type="search"
            label={`Cari di ${judul.toLowerCase()}`}
            isLabelHidden
            startIcon="search"
            hasClear
            placeholder={petunjuk}
            width={300}
            value={kata}
            onChange={v => {
              setKata(v);
              setHalaman(1);
            }}
          />
          {saring && (
            <Selector
              label={saring.label}
              isLabelHidden
              width={190}
              options={[{value: 'semua', label: saring.semua}, ...Object.entries(saring.pilihan).map(([value, label]) => ({value, label}))]}
              value={pilih}
              onChange={v => {
                setPilih(v ?? 'semua');
                setHalaman(1);
              }}
            />
          )}
          <Text type="supporting" hasTabularNumbers>
            {disaring ? `${cocok.length} dari ${data.length}` : `${data.length} baris`}
          </Text>
        </HStack>
      )}
      <div style={{padding: '0 8px'}}>
        <Table
          aria-label={judul}
          density={padat}
          hasHover
          data={cocok.slice((h - 1) * baris, h * baris)}
          columns={kolom}
          idKey={kunci}
          emptyState={
            <EmptyState
              isCompact
              title={disaring ? 'Tidak ada yang cocok' : kosong}
              description={disaring ? undefined : ketKosong}
              actions={
                disaring && (
                  <Button
                    label="Tampilkan semua"
                    onClick={() => {
                      setKata('');
                      setPilih('semua');
                    }}
                  />
                )
              }
            />
          }
        />
      </div>
      {cocok.length > baris && (
        <HStack hAlign="end" style={{padding: '8px 16px 12px'}}>
          <Pagination page={h} onChange={setHalaman} totalItems={cocok.length} pageSize={baris} size="sm" label={`Halaman ${judul.toLowerCase()}`} />
        </HStack>
      )}
    </Card>
  );
}

/** Loading and failure look the same on every page that reads one file. */
export function Muat<T>({url, isi, jarang}: {url: string; isi: (data: T, segarkan: () => void) => ReactNode; jarang?: boolean}) {
  const {data, galat, segarkan} = useData<T>(url, {jarang});
  return (
    <>
      {galat && galat !== PUTUS && <Banner status="error" title="Data ini gagal diperbarui" description={galat} />}
      {data !== undefined ? isi(data, segarkan) : !galat && <Spinner label="Memuat" />}
    </>
  );
}

export type Baris<T> = T & {no: number};
export const nomori = <T,>(v: T[]): Baris<T>[] => v.map((x, no) => ({...x, no}));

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

export const AKSES = {publik: 'Publik', login: 'Perlu login', belum: 'Belum diketahui'};
export const akses = (r: DataRute): keyof typeof AKSES => (r.publik ? 'publik' : r.perlu_login ? 'login' : 'belum');

const KOLOM_RUTE: TableColumn<DataRute>[] = [
  {key: 'rute', header: 'Rute', width: proportional(3, {minWidth: 240}), renderCell: r => <Kutipan kode>{r.rute}</Kutipan>},
  {key: 'publik', header: 'Akses', width: pixel(160), renderCell: r => <Text>{AKSES[akses(r)]}</Text>},
  {key: 'kebiasaan', header: 'Data terbanyak per pengguna', width: pixel(220), align: 'end', renderCell: r => <Angka>{r.kebiasaan.toLocaleString('id-ID')}</Angka>},
];

export const TabelRute = ({data}: {data: DataRute[]}) => (
  <Tabel
    judul="Rute yang dipelajari"
    kosong="Belum ada rute yang dipelajari"
    kolom={KOLOM_RUTE}
    data={data.toSorted((a, b) => b.kebiasaan - a.kebiasaan)}
    kunci="rute"
    cari={r => r.rute}
    petunjuk="Cari rute"
    saring={{label: 'Akses', semua: 'Semua akses', pilihan: AKSES, nilai: akses}}
  />
);
