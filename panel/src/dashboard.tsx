import {useState, type ReactNode} from 'react';
import {Button} from '@astryxdesign/core/Button';
import {Heading} from '@astryxdesign/core/Heading';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Spinner} from '@astryxdesign/core/Spinner';
import {StatusDot, type StatusDotVariant} from '@astryxdesign/core/StatusDot';
import {Text} from '@astryxdesign/core/Text';
import {Activity, BrainCircuit, Eye, Route, ShieldBan, ShieldCheck} from 'lucide-react';
import {AKSI, HARI, MODE, angka, jumlah, keTarget, lama, modeKini, pecahAlasan, sasaran, sejakJam, useData, waktu, type Info, type Jam, type Keadaan, type Kejadian, type Lalu, type PanggilanAi, type Rute} from './data';
import {Batang, Grafik} from './grafik';
import {AKSES, Kotak, Sasaran, Titik, Ubin, WARNA_AKSI, akses} from './halaman';
import {RENTANG, kolomkan, terbanyak, type Rentang} from './hitung';
import {hari, jam as pukul, judul} from './riwayat';

const JAM = 3_600_000;
const TANGGAL = new Intl.DateTimeFormat('id-ID', {weekday: 'long', day: 'numeric', month: 'long', year: 'numeric'});
const salam = (j: number) => (j >= 4 && j < 11 ? 'pagi' : j >= 11 && j < 15 ? 'siang' : j >= 15 && j < 18 ? 'sore' : 'malam');

type Perhatian = {warna: StatusDotVariant; isi: string; href?: string; tombol?: string};

/** What an operator can do something about. The state of Khandaq itself is already in the banner. */
function perhatian(k: Keadaan, lalu: Lalu | undefined, sehari: Kejadian[], ai: PanggilanAi[]): Perhatian[] {
  const v: Perhatian[] = [];
  const belajar = k.mulai_belajar === null ? 0 : (k.sekarang - k.mulai_belajar) / JAM;
  if (belajar < 24) v.push({warna: 'neutral', isi: `Khandaq baru belajar ${Math.floor(belajar)} dari 24 jam, jadi belum boleh menahan.`});
  for (const s of lalu?.sumber ?? []) {
    if (s.galat) v.push({warna: 'error', isi: `Log ${s.berkas} tidak bisa dibaca.`, href: '#/sumber-log', tombol: 'Periksa'});
    else if (!s.baris) v.push({warna: 'warning', isi: `Belum ada baris baru dari ${s.berkas} sejak Khandaq jalan.`, href: '#/sumber-log', tombol: 'Periksa'});
  }
  const tanpaId = k.status?.baris_log_tanpa_id ?? 0;
  if (tanpaId) v.push({warna: 'warning', isi: `${angka(tanpaId)} baris log tidak punya nomor request dari Khandaq.`, href: '#/sumber-log', tombol: 'Periksa'});
  const penuh = sehari.filter(e => e.sebab === 'BatasLaju').length;
  if (penuh) v.push({warna: 'warning', isi: `${penuh} blokir tidak jadi karena batas per 10 menit sudah tercapai.`, href: '#/keputusan', tombol: 'Lihat'});
  const perintah = sehari.filter(e => e.perintah_belum_dijalankan && e.mode !== 'pantau').length;
  if (perintah) v.push({warna: 'neutral', isi: `${perintah} perintah disiapkan Khandaq dan menunggu kamu jalankan sendiri kalau perlu.`, href: '#/perintah', tombol: 'Lihat'});
  const model = k.status?.ai;
  if (model && 'galat' in model) v.push({warna: 'error', isi: `Pengaturan model AI bermasalah: ${model.galat}.`, href: '#/llm', tombol: 'Perbaiki'});
  else if (model && ai[0]?.galat) v.push({warna: 'warning', isi: `Panggilan AI terakhir gagal: ${ai[0].galat}.`, href: '#/llm', tombol: 'Periksa'});
  return v;
}

const Lagi = ({ke, children}: {ke: string; children: string}) => (
  <Link href={`#/${ke}`} isStandalone>
    {children}
  </Link>
);

const Daftar = ({children}: {children: ReactNode}) => <ul className="daftar">{children}</ul>;

export function Dashboard({k, nama}: {k?: Keadaan; nama: string}) {
  const {data: lalu} = useData<Lalu>('/api/lalu');
  const {data: jamLalu} = useData<Jam[]>('/api/jam', {jarang: true});
  const {data: riwayat} = useData<Kejadian[]>('/api/riwayat');
  const {data: rute} = useData<Rute[] | null>('/api/rute', {jarang: true});
  const {data: ai} = useData<PanggilanAi[]>('/api/ai', {jarang: true});
  const {data: info} = useData<Info>('/api/info', {jarang: true});
  const [rentang, setRentang] = useState<Rentang>('24 jam');

  const salamnya = (
    <VStack gap={0.5}>
      <Heading level={1}>{`Selamat ${salam(new Date().getHours())}${nama ? `, ${nama}` : ''}`}</Heading>
      <Text color="secondary">{TANGGAL.format(new Date())}</Text>
    </VStack>
  );
  if (!k || lalu === undefined || !jamLalu || !riwayat)
    return (
      <>
        {salamnya}
        <Spinner label="Memuat" />
      </>
    );

  const now = k.sekarang;
  const semua = sejakJam(lalu, jamLalu, 0);
  const sehari = semua.filter(j => j.mulai > now - HARI);
  const kejadian = riwayat.filter(e => e.ts > now - HARI);
  const aktif = k.status?.aktif ?? [];
  const tahan = jumlah(sehari, 'diperlambat', 'diumpan', 'ditolak');
  const total = tahan + jumlah(sehari, 'diteruskan');
  const pasang = kejadian.filter(e => e.op === 'pasang');
  const token = (ai ?? []).filter(a => a.ts > now - HARI).reduce((n, a) => n + a.masuk + a.keluar, 0);
  const curiga = lalu?.dicurigai ?? [];
  const perlu = perhatian(k, lalu, kejadian, ai ?? []);
  const mode = modeKini(k);
  const model = k.status?.ai;
  const sumber = lalu?.sumber ?? [];

  const inti = total
    ? `Dalam 24 jam terakhir ada ${angka(total)} request. ${tahan ? `${angka(tahan)} di antaranya ditahan` : 'Tidak ada yang ditahan'}, dan ${aktif.length ? `${aktif.length} tindakan masih aktif` : 'tidak ada tindakan yang masih aktif'}.`
    : 'Belum ada request yang tercatat dalam 24 jam terakhir.';

  return (
    <>
      <HStack hAlign="between" vAlign="end" gap={3} wrap="wrap">
        {salamnya}
        <Button href="#/tanya" variant="secondary" label="Tanya AI" icon={<BrainCircuit size={16} />} />
      </HStack>
      <Text size="lg">{inti}</Text>

      <Kotak judul="Perlu dilihat">
        {perlu.length ? (
          <Daftar>
            {perlu.map(p => (
              <li key={p.isi}>
                <HStack gap={3} hAlign="between" vAlign="center">
                  <HStack gap={2} vAlign="center" className="kutipan">
                    <StatusDot variant={p.warna} label="" />
                    <Text>{p.isi}</Text>
                  </HStack>
                  {p.href && <Button size="sm" href={p.href} label={p.tombol!} style={{flexShrink: 0}} />}
                </HStack>
              </li>
            ))}
          </Daftar>
        ) : (
          <Titik warna="success">Semua beres. Tidak ada yang menunggu kamu.</Titik>
        )}
      </Kotak>

      <div className="enam">
        <Ubin href="#/tindakan" ikon={<ShieldBan size={16} />} nama={mode === 'mati' ? 'Tindakan tertunda' : 'Tindakan aktif'} nilai={angka(aktif.length)} ket={`${angka(pasang.length)} dipasang 24 jam ini`} />
        <Ubin href="#/lalu-lintas" ikon={<Eye size={16} />} nama="Dicurigai" nilai={angka(curiga.length)} ket={curiga.length ? `Skor tertinggi ${curiga[0].skor}` : 'Tidak ada saat ini'} />
        <Ubin href="#/lalu-lintas" ikon={<Activity size={16} />} nama="Request" nilai={angka(total)} ket="24 jam terakhir" />
        <Ubin href="#/riwayat" ikon={<ShieldCheck size={16} />} nama="Ditahan" nilai={angka(tahan)} ket={total ? `${((tahan / total) * 100).toLocaleString('id-ID', {maximumFractionDigits: 1})}% dari semua request` : '24 jam terakhir'} />
        <Ubin href="#/rute" ikon={<Route size={16} />} nama="Rute" nilai={angka(rute?.length ?? 0)} ket="Sudah dipelajari" />
        <Ubin href="#/rekaman-ai" ikon={<BrainCircuit size={16} />} nama="Token AI" nilai={angka(token)} ket={model || token ? '24 jam terakhir' : 'Belum ada model AI'} />
      </div>

      <Grafik
        judul="Request yang ditahan"
        seri={['Diperlambat', 'Dijawab umpan', 'Ditolak']}
        data={kolomkan(semua, rentang, now, ['diperlambat', 'diumpan', 'ditolak'])}
        rentang={rentang}
        kosong="Tidak ada request yang ditahan dalam rentang ini."
        aksi={
          <SegmentedControl size="sm" label="Rentang waktu" value={rentang} onChange={v => setRentang(v as Rentang)}>
            {Object.keys(RENTANG).map(r => (
              <SegmentedControlItem key={r} value={r} label={r} />
            ))}
          </SegmentedControl>
        }
      />

      <div className="dua">
        <div className="grafik-tunggal">
          <Grafik judul="Semua request" ket={`Rentang ${rentang}`} seri={['Request']} data={kolomkan(semua, rentang, now, ['diteruskan', 'diperlambat', 'diumpan', 'ditolak']).map(c => ({...c, nilai: [c.nilai.reduce((a, b) => a + b, 0)]}))} rentang={rentang} kosong="Belum ada request dalam rentang ini." tinggi={170} />
        </div>
        <Kotak judul="Jawaban aplikasi" ket="24 jam terakhir, dari log">
          <Batang
            kosong="Belum ada jawaban yang tercatat."
            data={(
              [
                ['2xx', 'Berhasil'],
                ['3xx', 'Dialihkan'],
                ['4xx', 'Ditolak atau tidak ada'],
                ['5xx', 'Aplikasi gagal'],
              ] as const
            )
              .map(([s, n]) => ({nama: `${n} (${s})`, nilai: jumlah(sehari, s)}))
              .filter((_, __, v) => v.some(x => x.nilai))}
          />
        </Kotak>
      </div>

      <div className="tiga">
        <Kotak judul="Alasan terbanyak" ket="Dari tindakan 24 jam terakhir">
          <Batang kosong="Belum ada tindakan." data={terbanyak(pasang.flatMap(e => pecahAlasan(e.alasan)), 6)} />
        </Kotak>
        <Kotak judul="Jenis tindakan" ket="24 jam terakhir">
          <Batang kosong="Belum ada tindakan." data={terbanyak(pasang.map(e => AKSI[e.aksi ?? ''] ?? e.aksi ?? ''), 4)} />
        </Kotak>
        <Kotak judul="Akses rute" ket="Rute yang sudah dipelajari">
          <Batang kosong="Belum ada rute." data={terbanyak((rute ?? []).map(r => AKSES[akses(r)]), 3)} />
        </Kotak>
      </div>

      <div className="tiga">
        <Kotak judul="Kejadian terbaru" aksi={<Lagi ke="riwayat">Semua</Lagi>}>
          {riwayat.length ? (
            <Daftar>
              {riwayat
                .filter(e => e.op !== 'rute')
                .slice(0, 6)
                .map((e, i) => (
                  <li key={`${e.ts} ${i}`}>
                    <HStack hAlign="between" gap={2}>
                      <Titik warna={e.op === 'pasang' ? (WARNA_AKSI[e.aksi ?? ''] ?? 'neutral') : 'neutral'}>{judul(e)}</Titik>
                      <Text type="supporting" hasTabularNumbers>
                        {e.ts > now - HARI ? pukul(e.ts) : hari(e.ts)}
                      </Text>
                    </HStack>
                    {e.target && <Sasaran target={e.target} />}
                  </li>
                ))}
            </Daftar>
          ) : (
            <Text color="secondary">Belum ada kejadian.</Text>
          )}
        </Kotak>
        <Kotak judul="Paling dicurigai" ket="Skor saat ini. Mulai 40 diperlambat, mulai 70 diblokir.">
          <Batang kosong="Tidak ada yang mencurigakan." data={curiga.slice(0, 5).map(c => ({nama: sasaran(c.target), nilai: c.skor, ket: pecahAlasan(c.bukti).join(', '), href: keTarget(c.target)}))} />
        </Kotak>
        <Kotak judul="Kondisi sistem">
          <MetadataList>
            <MetadataListItem label="Mode">{MODE[mode]}</MetadataListItem>
            <MetadataListItem label="Jalan sejak">{info ? `${waktu(info.mulai)} (${lama(now - info.mulai)})` : 'Belum diketahui'}</MetadataListItem>
            <MetadataListItem label="Data terakhir">{k.status ? waktu(k.status.ts) : 'Belum ada'}</MetadataListItem>
            <MetadataListItem label="Sumber log">{sumber.length ? `${sumber.filter(s => !s.galat).length} dari ${sumber.length} terbaca` : 'Tidak ada'}</MetadataListItem>
            <MetadataListItem label="Model AI">{!model ? 'Belum diatur' : 'galat' in model ? 'Bermasalah' : model.model}</MetadataListItem>
            {info && <MetadataListItem label="Versi">{info.versi}</MetadataListItem>}
          </MetadataList>
        </Kotak>
      </div>
    </>
  );
}
