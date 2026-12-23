import {useEffect, useMemo, useState, type ReactNode} from 'react';
import {createRoot} from 'react-dom/client';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {AppShell} from '@astryxdesign/core/AppShell';
import {Avatar} from '@astryxdesign/core/Avatar';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {CommandPalette, CommandPaletteInput, useCommandPaletteContext} from '@astryxdesign/core/CommandPalette';
import {Heading} from '@astryxdesign/core/Heading';
import {useMediaQuery} from '@astryxdesign/core/hooks';
import {InternationalizationProvider} from '@astryxdesign/core/i18n';
import {IconButton} from '@astryxdesign/core/IconButton';
import {Kbd} from '@astryxdesign/core/Kbd';
import {HStack, Layout, LayoutContent, LayoutHeader, VStack} from '@astryxdesign/core/Layout';
import {MoreMenu} from '@astryxdesign/core/MoreMenu';
import {SideNav, SideNavCollapseButton, SideNavHeading, SideNavItem, SideNavSection} from '@astryxdesign/core/SideNav';
import {Spinner} from '@astryxdesign/core/Spinner';
import {StatusDot, type StatusDotVariant} from '@astryxdesign/core/StatusDot';
import {Text} from '@astryxdesign/core/Text';
import {Theme} from '@astryxdesign/core/theme';
import {createStaticSource} from '@astryxdesign/core/Typeahead';
import {
  Activity,
  Bell,
  BookLock,
  Bot,
  BrainCircuit,
  Cable,
  CircleUser,
  ClipboardCheck,
  FileSearch,
  Fingerprint,
  FolderOpen,
  History,
  LayoutDashboard,
  MessagesSquare,
  Moon,
  PanelLeft,
  Power,
  Radio,
  Route,
  ScanEye,
  ScrollText,
  Search,
  Settings,
  Shield,
  ShieldBan,
  ShieldOff,
  SlidersHorizontal,
  SquareTerminal,
  Sun,
  Wrench,
  type LucideIcon,
} from 'lucide-react';
import {BedahBerkas} from './bedah';
import {LaluLintas, Perintah, RekamanAi} from './bukti';
import {Dashboard} from './dashboard';
import {AKSI, Jeda, MODE, PUTUS, keTarget, modeKini, sasaran, tekan, useData, waktu, type Aktif, type Keadaan} from './data';
import {Forensik, Tindakan} from './halaman';
import {HalamanLlm} from './llm';
import {Notifikasi, usePemberitahuan} from './notifikasi';
import {HalamanPengaturan} from './pengaturan';
import {Rute} from './peta';
import {HalamanProfil} from './profil';
import {Riwayat} from './riwayat';
import {ATUR_AWAL, JEJAK_AWAL, PROFIL_AWAL, Pilihan, useSimpanan, type Atur, type Jejak, type Profil} from './simpanan';
import {Agent, Alat, Aturan, Berkas, Deteksi, Keputusan, Log, Pengecualian, SumberLog} from './sistem';
import {TanyaAi, useObrolan} from './tanya';
import {Target} from './target';
import {tema} from './tema';
import './gaya.css';

const HALAMAN = {
  dashboard: {judul: 'Dashboard', ikon: LayoutDashboard, ket: ''},
  tanya: {judul: 'Tanya AI', ikon: MessagesSquare, ket: 'Tanya soal keadaan Khandaq dengan bahasa sehari-hari.'},
  tindakan: {judul: 'Tindakan', ikon: ShieldBan, ket: 'Siapa yang sedang ditahan, kenapa, dan berapa lama lagi.'},
  riwayat: {judul: 'Riwayat', ikon: History, ket: 'Apa yang sudah dilakukan Khandaq, dan bagaimana akhirnya.'},
  rute: {judul: 'Rute', ikon: Route, ket: 'Rute aplikasi yang dipelajari Khandaq, dan siapa saja yang ditindak setelah menyentuhnya.'},
  'lalu-lintas': {judul: 'Lalu lintas', ikon: Activity, ket: 'Request yang lewat, dan bagaimana Khandaq menjawabnya.'},
  forensik: {judul: 'Forensik', ikon: Fingerprint, ket: 'Kebiasaan penyerang yang menyentuh umpan. Yang dikenali alatnya, bukan orangnya.'},
  bedah: {judul: 'Bedah file', ikon: FileSearch, ket: 'Lihat isi sebenarnya dari file yang mencurigakan, tanpa membukanya.'},
  perintah: {judul: 'Perintah', ikon: SquareTerminal, ket: 'Perintah yang ditulis Khandaq tapi tidak dijalankannya. Kamu yang memutuskan.'},
  'rekaman-ai': {judul: 'Rekaman AI', ikon: Radio, ket: 'Semua pertanyaan Khandaq ke model AI, jawabannya, dan berapa token yang dipakai.'},
  llm: {judul: 'LLM', ikon: BrainCircuit, ket: 'Model AI milik kamu, dan berapa banyak dipakainya.'},
  agent: {judul: 'Agent', ikon: Bot, ket: 'Enam peran di dalam Khandaq, dan apa yang sedang mereka kerjakan.'},
  deteksi: {judul: 'Deteksi', ikon: ScanEye, ket: 'Tanda-tanda serangan yang dikenali Khandaq.'},
  alat: {judul: 'Alat', ikon: Wrench, ket: 'Tindakan dan umpan yang bisa dipakai Khandaq.'},
  notifikasi: {judul: 'Notifikasi', ikon: Bell, ket: 'Supaya kamu tahu tanpa harus terus melihat panel.'},
  aturan: {judul: 'Aturan', ikon: SlidersHorizontal, ket: 'Kapan suatu kebiasaan dianggap mencurigakan.'},
  pengecualian: {judul: 'Pengecualian', ikon: ShieldOff, ket: 'Yang tidak boleh disentuh Khandaq, dan batas tindakannya.'},
  keputusan: {judul: 'Keputusan', ikon: ClipboardCheck, ket: 'Tindakan yang dibatalkan operator atau ditahan pagar pengaman.'},
  'sumber-log': {judul: 'Sumber log', ikon: Cable, ket: 'Berkas log yang dibaca Khandaq, dan apakah masih mengalir.'},
  log: {judul: 'Log', ikon: ScrollText, ket: 'Catatan mentah, baris demi baris.'},
  berkas: {judul: 'Berkas', ikon: FolderOpen, ket: 'Isi folder state Khandaq di server.'},
  pengaturan: {judul: 'Pengaturan', ikon: Settings, ket: 'Tampilan, model AI, notifikasi, dan tombol darurat.'},
  profil: {judul: 'Profil', ikon: CircleUser, ket: 'Siapa yang memakai panel di browser ini.'},
  target: {judul: 'Target', ikon: BookLock, ket: 'Semua yang diketahui Khandaq tentang target ini.'},
} satisfies Record<string, {judul: string; ikon: LucideIcon; ket: string}>;
type Halaman = keyof typeof HALAMAN;

const MENU: [string, Halaman[]][] = [
  ['Ringkasan', ['dashboard', 'tanya']],
  ['Pertahanan', ['tindakan', 'riwayat', 'rute']],
  ['Bukti', ['lalu-lintas', 'forensik', 'bedah', 'perintah', 'rekaman-ai']],
  ['AI dan kemampuan', ['llm', 'agent', 'deteksi', 'alat']],
  ['Pagar', ['aturan', 'pengecualian', 'keputusan']],
  ['Administrasi', ['sumber-log', 'log', 'berkas', 'notifikasi']],
];

const WARNA: Record<keyof typeof MODE, StatusDotVariant> = {tahan: 'success', pantau: 'neutral', mati: 'warning', henti: 'error', putus: 'error'};

/** `#/riwayat`, or `#/target/ip:203.0.113.9` with what it is about. */
function useHalaman(awal: Halaman): [Halaman, string] {
  const [hash, setHash] = useState(location.hash);
  useEffect(() => {
    const ganti = () => setHash(location.hash);
    addEventListener('hashchange', ganti);
    return () => removeEventListener('hashchange', ganti);
  }, []);
  const [h, ...sisa] = hash.slice(2).split('/');
  let id = '';
  try {
    id = decodeURIComponent(sisa.join('/'));
  } catch {
    // A broken address ends up on the first page.
  }
  return h in HALAMAN && (h !== 'target' || id) ? [h as Halaman, id] : [awal, ''];
}

/** Highlights the first result, so that Enter opens it without an arrow key. */
function SorotPertama() {
  const c = useCommandPaletteContext();
  const hasil = c?.searchResults;
  useEffect(() => {
    if (c?.search && hasil?.length) c.setHighlightedIndex(0);
  }, [hasil]);
  return null;
}

type Tanya = {judul: string; isi: string; tombol: string; url: string; apa: string};

type PanelProps = {atur: Atur; simpanAtur: (a: Partial<Atur>) => void; profil: Profil; simpanProfil: (p: Partial<Profil>) => void; jejak: Jejak; simpanJejak: (j: Partial<Jejak>) => void};

function Panel({atur, simpanAtur, profil, simpanProfil, jejak, simpanJejak}: PanelProps) {
  const [halaman, id] = useHalaman(atur.awal);
  const {data: k, galat, segarkan} = useData<Keadaan>('/api/status');
  const [tanya, setTanya] = useState<Tanya>();
  const [buka, setBuka] = useState(false);
  const [cari, setCari] = useState(false);
  const [sibuk, setSibuk] = useState(false);
  const [gagal, setGagal] = useState<string>();
  const obrolan = useObrolan();
  const sempit = useMediaQuery('(max-width: 767px)');
  const sistemGelap = useMediaQuery('(prefers-color-scheme: dark)');
  usePemberitahuan(k, !!galat, atur.notif);

  const mode = galat ? 'putus' : modeKini(k);
  const namaMode = MODE[mode];
  const aktif = k?.status?.aktif ?? [];
  const judul = halaman === 'target' ? sasaran(id) : HALAMAN[halaman].judul;
  const {ket} = HALAMAN[halaman];
  const gelap = atur.tema === 'dark' || (atur.tema === 'system' && sistemGelap);
  useEffect(() => {
    document.title = `${judul} · Khandaq`;
  }, [judul]);
  useEffect(() => {
    const tombol = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        setCari(c => !c);
      }
    };
    addEventListener('keydown', tombol);
    return () => removeEventListener('keydown', tombol);
  }, []);

  const jalankan = async (url: string, apa: string) => {
    setSibuk(true);
    setGagal(undefined);
    try {
      await tekan(url);
      simpanJejak({daftar: [{ts: Date.now(), apa}, ...jejak.daftar].slice(0, 20)});
    } catch (e) {
      setGagal((e as Error).message);
    }
    segarkan();
    setSibuk(false);
    setBuka(false);
  };
  const tanyakan = (t: Tanya) => {
    setTanya(mode === 'henti' ? {...t, isi: `${t.isi} Khandaq sedang tidak jalan, jadi baru berlaku saat ia jalan lagi.`} : t);
    setBuka(true);
  };
  const matikan = () =>
    tanyakan({
      judul: 'Matikan Khandaq?',
      isi: 'Semua blokir dan perlambatan dilepas dalam sekitar satu detik, termasuk untuk penyerang yang sedang ditahan. Tidak ada yang ditahan sampai Khandaq dinyalakan lagi.',
      tombol: 'Matikan semua',
      url: '/api/mati',
      apa: 'Mematikan Khandaq',
    });
  const nyalakan = () => jalankan('/api/nyala', 'Menyalakan Khandaq lagi');
  const batal = (a?: Aktif) =>
    tanyakan({
      judul: a ? `Batalkan ${(AKSI[a.aksi] ?? a.aksi).toLowerCase()} ini?` : 'Batalkan semua tindakan?',
      isi: `Khandaq akan menganggap ${a ? sasaran(a.target) : 'semua target'} wajar: kecurigaannya kembali ke nol, dan jumlah data yang sudah diambil jadi batas wajar yang baru. Jangan batalkan kalau ini memang penyerang.`,
      tombol: a ? 'Batalkan tindakan' : 'Batalkan semua',
      url: `/api/batal/${a ? a.id : 'semua'}`,
      apa: a ? `Membatalkan ${(AKSI[a.aksi] ?? a.aksi).toLowerCase()} untuk ${sasaran(a.target)}` : 'Membatalkan semua tindakan',
    });

  const lipat = {isCollapsed: atur.lipat && !sempit, onCollapsedChange: (l: boolean) => simpanAtur({lipat: l}), hasButton: false};
  const gantiTema = () => simpanAtur({tema: gelap ? 'light' : 'dark'});
  const menu = (h: Halaman) => {
    const {judul: label, ikon} = HALAMAN[h];
    const n = h === 'tindakan' ? aktif.length : 0;
    return <SideNavItem key={h} label={label} icon={ikon} href={`#/${h}`} isSelected={h === halaman || (h === 'tindakan' && halaman === 'target')} endContent={n > 0 && <Badge variant="info" label={n} />} />;
  };

  const target = [...new Set(aktif.map(a => a.target))].join('\n');
  const sumberCari = useMemo(
    () =>
      createStaticSource(
        [
          ...(Object.keys(HALAMAN) as Halaman[]).filter(h => h !== 'target').map(h => ({id: `#/${h}`, label: HALAMAN[h].judul, auxiliaryData: {group: 'Halaman', kata: HALAMAN[h].ket}})),
          ...target.split('\n').filter(Boolean).map(t => ({id: keTarget(t), label: sasaran(t), auxiliaryData: {group: 'Sedang ditindak', kata: t}})),
          {id: 'tema', label: 'Ganti terang atau gelap', auxiliaryData: {group: 'Perintah', kata: 'tema dark light mode'}},
          {id: 'mati', label: 'Matikan atau nyalakan Khandaq', auxiliaryData: {group: 'Perintah', kata: 'darurat stop power'}},
        ],
        {keywords: x => [x.auxiliaryData.kata]},
      ),
    [target],
  );
  const pilih = (apa: string) => {
    setCari(false);
    if (apa === 'tema') gantiTema();
    else if (apa !== 'mati') location.hash = apa;
    else if (k?.tombol_mati) nyalakan();
    else if (k && mode !== 'putus') matikan();
  };

  const isi: Record<Halaman, () => ReactNode> = {
    dashboard: () => <Dashboard k={k} nama={profil.nama} />,
    tanya: () => <TanyaAi {...obrolan} />,
    tindakan: () => (k ? <Tindakan k={k} mode={namaMode} batal={batal} /> : !galat && <Spinner label="Memuat" />),
    riwayat: () => <Riwayat k={k} batal={batal} />,
    rute: () => <Rute />,
    'lalu-lintas': () => <LaluLintas k={k} />,
    forensik: () => <Forensik />,
    bedah: () => <BedahBerkas />,
    perintah: () => <Perintah k={k} />,
    'rekaman-ai': () => <RekamanAi />,
    llm: () => <HalamanLlm k={k} />,
    agent: () => <Agent k={k} />,
    deteksi: () => <Deteksi />,
    alat: () => <Alat />,
    notifikasi: () => <Notifikasi atur={atur} simpan={simpanAtur} />,
    aturan: () => <Aturan />,
    pengecualian: () => <Pengecualian />,
    keputusan: () => <Keputusan />,
    'sumber-log': () => <SumberLog k={k} />,
    log: () => <Log />,
    berkas: () => <Berkas />,
    pengaturan: () => (
      <HalamanPengaturan
        atur={atur}
        simpan={simpanAtur}
        k={k}
        matikan={matikan}
        batalSemua={() => batal()}
        hapusData={() => {
          for (const x of Object.keys(localStorage)) if (x.startsWith('khandaq-')) localStorage.removeItem(x);
          location.reload();
        }}
      />
    ),
    profil: () => <HalamanProfil profil={profil} simpan={simpanProfil} jejak={jejak} />,
    target: () => <Target key={id} id={id} k={k} batal={batal} />,
  };

  return (
    <AppShell
      sideNav={
        <Theme theme={tema} mode="dark">
          <SideNav
            aria-label="Menu utama"
            collapsible={lipat}
            header={<SideNavHeading heading="Khandaq" icon={<Shield size={20} />} headingHref="#/dashboard" />}
            footer={
              <>
                {menu('pengaturan')}
                <SideNavItem
                  label={profil.nama || 'Profil kamu'}
                  icon={<Avatar name={profil.nama} src={profil.foto || undefined} size={24} tooltip={false} />}
                  href="#/profil"
                  isSelected={halaman === 'profil'}
                  actions={
                    <MoreMenu
                      label="Menu akun"
                      size="sm"
                      placement="above"
                      alignment="end"
                      items={[
                        {label: 'Lihat profil', href: '#/profil'},
                        {label: 'Model AI', href: '#/llm'},
                        {label: gelap ? 'Pakai tema terang' : 'Pakai tema gelap', onClick: gantiTema},
                      ]}
                    />
                  }
                />
              </>
            }>
            {MENU.map(([nama, daftar]) => (
              <SideNavSection key={nama} title={nama}>
                {daftar.map(menu)}
              </SideNavSection>
            ))}
          </SideNav>
        </Theme>
      }>
      <Layout
        header={
          <LayoutHeader hasDivider>
            <HStack hAlign="between" vAlign="center" gap={3}>
              <HStack gap={2} vAlign="center">
                {!sempit && (
                  <SideNavCollapseButton collapsible={lipat}>
                    <PanelLeft size={18} />
                  </SideNavCollapseButton>
                )}
                {sempit ? (
                  <IconButton variant="ghost" label="Cari" icon={<Search size={18} />} onClick={() => setCari(true)} />
                ) : (
                  <Button variant="ghost" label="Cari halaman atau target" icon={<Search size={16} />} onClick={() => setCari(true)}>
                    <HStack gap={2} vAlign="center">
                      Cari <Kbd keys="mod+k" />
                    </HStack>
                  </Button>
                )}
              </HStack>
              <HStack gap={2} vAlign="center">
                {(k || galat) && (
                  <HStack gap={2} vAlign="center" style={{marginInlineEnd: 8}}>
                    <StatusDot variant={WARNA[mode]} label="" />
                    <Text weight="semibold">{namaMode}</Text>
                  </HStack>
                )}
                {k?.tombol_mati ? (
                  <Button variant="primary" label="Nyalakan lagi" icon={<Power size={16} />} isDisabled={mode === 'putus'} clickAction={nyalakan} />
                ) : (
                  <Button variant="destructive" label="Matikan semua" icon={<Power size={16} />} isDisabled={!k || mode === 'putus'} onClick={matikan}>
                    {sempit ? 'Matikan' : 'Matikan semua'}
                  </Button>
                )}
                {!sempit && (
                  <>
                    <IconButton variant="ghost" label={gelap ? 'Pakai tema terang' : 'Pakai tema gelap'} tooltip={gelap ? 'Tema terang' : 'Tema gelap'} icon={gelap ? <Sun size={18} /> : <Moon size={18} />} onClick={gantiTema} />
                    <IconButton variant="ghost" label="Pengaturan" tooltip="Pengaturan" icon={<Settings size={18} />} href="#/pengaturan" />
                    <Avatar name={profil.nama} alt="Profil" src={profil.foto || undefined} size={32} href="#/profil" tooltip="Profil" />
                  </>
                )}
              </HStack>
            </HStack>
          </LayoutHeader>
        }
        content={
          <LayoutContent key={`${halaman} ${id}`}>
            <VStack gap={4} className="isi">
              {gagal && <Banner status="error" title={gagal === PUTUS ? 'Perintah belum tentu sampai' : 'Perintah gagal, tidak ada yang berubah'} description={gagal === PUTUS ? `${gagal} Lihat dulu mode dan tindakan yang aktif sebelum mencoba lagi.` : gagal} isDismissable onDismiss={() => setGagal(undefined)} />}
              {mode === 'putus' && <Banner status="error" title="Panel tidak bisa dihubungi" description={`${k ? 'Yang tampil di bawah adalah data terakhir. ' : ''}Periksa apakah khandaq panel masih jalan dan tunnel-nya tersambung. ${galat}`} />}
              {k && mode === 'henti' && (
                <Banner
                  status="error"
                  title="Khandaq tidak jalan"
                  description={`${k.status ? `Data terakhir ${waktu(k.status.ts)}. ` : ''}Kalau Traefik memakai gerbang Khandaq, semua request ke aplikasi sedang ditolak.`}
                />
              )}
              {mode === 'mati' && <Banner status="warning" title="Khandaq dimatikan" description="Tidak ada yang ditahan. Tindakan yang belum habis waktunya terpasang lagi saat dinyalakan." />}
              {mode === 'pantau' && <Banner status="info" title="Mode pantau" description="Tindakan cuma dicatat. Belum ada yang diperlambat atau diblokir." />}
              {halaman !== 'dashboard' && (
                <VStack gap={0.5}>
                  <Heading level={1} className="kutipan">
                    {judul}
                  </Heading>
                  <Text color="secondary">{ket}</Text>
                </VStack>
              )}
              {isi[halaman]()}
            </VStack>
          </LayoutContent>
        }
      />
      <CommandPalette
        isOpen={cari}
        onOpenChange={setCari}
        searchSource={sumberCari}
        onValueChange={pilih}
        label="Cari halaman atau target"
        emptySearchText="Tidak ada yang cocok"
        emptyBootstrapText="Ketik untuk mencari"
        input={
          <>
            <CommandPaletteInput />
            <SorotPertama />
          </>
        }
      />
      <AlertDialog
        isOpen={buka}
        onOpenChange={b => !sibuk && setBuka(b)}
        title={tanya?.judul ?? ''}
        description={tanya?.isi ?? ''}
        actionLabel={tanya?.tombol ?? ''}
        cancelLabel="Tidak jadi"
        isActionLoading={sibuk}
        onAction={() => tanya && jalankan(tanya.url, tanya.apa)}
      />
    </AppShell>
  );
}

/** Astryx has no Indonesian catalog; these are the defaults this page shows. */
const TEKS = {
  '@astryx.appShell.mobileNavigation': 'Menu',
  '@astryx.appShell.skipToContent': 'Langsung ke isi',
  '@astryx.banner.dismiss': 'Tutup',
  '@astryx.button.loading': 'Memproses',
  '@astryx.mobileNav.closeNavigation': 'Tutup menu',
  '@astryx.mobileNav.navigation': 'Menu',
  '@astryx.mobileNav.toggle.open': 'Buka menu',
  '@astryx.field.optional': 'Opsional',
  '@astryx.inputClearButton.tooltip': 'Hapus',
  '@astryx.textInput.clearLabel': 'Kosongkan {label}',
  '@astryx.field.required': 'Wajib',
  '@astryx.selector.placeholder': 'Pilih',
  '@astryx.moreMenu.label': 'Pilihan lain',
  '@astryx.dropdownMenu.label': 'Menu',
  '@astryx.tabList.label': 'Bagian',
  '@astryx.textArea.counter': '{count, number}/{limit, number}',
  '@astryx.textArea.charactersRemaining': 'Sisa {count, number} karakter',
  '@astryx.codeBlock.code': 'Kode',
  '@astryx.codeBlock.copyCode': 'Salin',
  '@astryx.codeBlock.copied': 'Tersalin',
  '@astryx.codeBlock.copyFailed': 'Gagal menyalin.',
  '@astryx.fileInput.clearLabel': 'Hapus {label}',
  '@astryx.fileInput.dropHint': 'Taruh file di sini',
  '@astryx.fileInput.errorMaxSize': '"{fileName}" lebih besar dari {maxSize}. Pakai khandaq bedah di terminal.',
  '@astryx.fileInput.fileSelected': '1 file dipilih: {fileName}',
  '@astryx.fileInput.placeholder': 'Pilih file',
  '@astryx.fileInput.triggerWithFiles': '{label}, {fileNames}',
  '@astryx.pagination.first': 'Halaman pertama',
  '@astryx.pagination.last': 'Halaman terakhir',
  '@astryx.pagination.pageLabel': 'Halaman',
  '@astryx.pagination.goToPageInput': 'Nomor halaman',
  '@astryx.pagination.label': 'Halaman tabel',
  '@astryx.pagination.next': 'Halaman berikutnya',
  '@astryx.pagination.previous': 'Halaman sebelumnya',
  '@astryx.pagination.goToPage': 'Ke halaman {page, number}',
  '@astryx.pagination.pageAnnounce': 'Halaman {current, number}',
  '@astryx.pagination.pageOfTotal': 'Halaman {current, number} dari {total, number}',
  '@astryx.commandPalette.footer.close': 'Tutup',
  '@astryx.commandPalette.footer.navigate': 'Pindah',
  '@astryx.commandPalette.footer.select': 'Pilih',
  '@astryx.commandPalette.input.label': 'Cari',
  '@astryx.commandPalette.input.placeholder': 'Cari halaman, target, atau perintah',
  '@astryx.commandPalette.list.label': 'Hasil',
  '@astryx.commandPalette.loading': 'Memuat',
  '@astryx.commandPalette.resultCount': '{count, number} hasil',
  '@astryx.chat.composerInput.label': 'Pertanyaan',
  '@astryx.chatSendButton.send': 'Kirim',
  '@astryx.chatSendButton.stop': 'Berhenti',
  '@astryx.chatMessage.messageFrom': 'Pesan dari {sender}',
  '@astryx.sideNav.label': 'Menu utama',
  '@astryx.scrollRegion.label': 'Isi',
  '@astryx.sideNavCollapseButton.collapseSidebar': 'Tutup sidebar',
  '@astryx.sideNavCollapseButton.expandSidebar': 'Buka sidebar',
  '@astryx.sideNav.resizeSidebar': 'Ubah lebar sidebar',
  '@astryx.spinner.loading': 'Memuat',
};

function Akar() {
  const [atur, simpanAtur] = useSimpanan('khandaq-pengaturan', ATUR_AWAL);
  const [profil, simpanProfil] = useSimpanan('khandaq-profil', PROFIL_AWAL);
  const [jejak, simpanJejak] = useSimpanan('khandaq-jejak', JEJAK_AWAL);
  return (
    <InternationalizationProvider locale="id" messages={{id: TEKS}}>
      <Theme theme={tema} mode={atur.tema}>
        <Jeda value={atur.jeda * 1000}>
          <Pilihan value={atur}>
            <Panel {...{atur, simpanAtur, profil, simpanProfil, jejak, simpanJejak}} />
          </Pilihan>
        </Jeda>
      </Theme>
    </InternationalizationProvider>
  );
}

createRoot(document.getElementById('root')!).render(<Akar />);
