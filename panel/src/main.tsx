import {useEffect, useState} from 'react';
import {createRoot} from 'react-dom/client';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {AppShell} from '@astryxdesign/core/AppShell';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Heading} from '@astryxdesign/core/Heading';
import {InternationalizationProvider} from '@astryxdesign/core/i18n';
import {HStack, Layout, LayoutContent, LayoutHeader, VStack} from '@astryxdesign/core/Layout';
import {SideNav, SideNavHeading, SideNavItem, SideNavSection} from '@astryxdesign/core/SideNav';
import {Spinner} from '@astryxdesign/core/Spinner';
import {StatusDot, type StatusDotVariant} from '@astryxdesign/core/StatusDot';
import {Text} from '@astryxdesign/core/Text';
import {Theme} from '@astryxdesign/core/theme';
import {CircleUser, Fingerprint, History, Power, Route, Settings, Shield, ShieldBan} from 'lucide-react';
import {AKSI, Jeda, MODE, PUTUS, modeKini, sasaran, tekan, useData, waktu, type Aktif, type Keadaan} from './data';
import {Forensik, Tindakan} from './halaman';
import {HalamanPengaturan} from './pengaturan';
import {Rute} from './peta';
import {HalamanProfil} from './profil';
import {Riwayat} from './riwayat';
import {ATUR_AWAL, PROFIL_AWAL, useSimpanan, type Atur, type Profil} from './simpanan';
import {tema} from './tema';
import './gaya.css';

const HALAMAN = {
  tindakan: {judul: 'Tindakan', ikon: ShieldBan, ket: 'Siapa yang sedang ditahan, kenapa, dan berapa lama lagi.'},
  riwayat: {judul: 'Riwayat', ikon: History, ket: 'Apa yang sudah dilakukan Khandaq, dan bagaimana akhirnya.'},
  forensik: {judul: 'Forensik', ikon: Fingerprint, ket: 'Kebiasaan penyerang yang menyentuh umpan. Yang dikenali alatnya, bukan orangnya.'},
  rute: {judul: 'Rute', ikon: Route, ket: 'Rute aplikasi yang dipelajari Khandaq, dan siapa saja yang ditindak setelah menyentuhnya.'},
  pengaturan: {judul: 'Pengaturan', ikon: Settings, ket: 'Atur tampilan panel ini.'},
  profil: {judul: 'Profil', ikon: CircleUser, ket: 'Siapa yang memakai panel di browser ini.'},
};
type Halaman = keyof typeof HALAMAN;

const WARNA: Record<keyof typeof MODE, StatusDotVariant> = {tahan: 'success', pantau: 'neutral', mati: 'warning', henti: 'error', putus: 'error'};

function useHalaman(): Halaman {
  const baca = () => {
    const h = location.hash.slice(2);
    return h in HALAMAN ? (h as Halaman) : 'tindakan';
  };
  const [h, setH] = useState(baca);
  useEffect(() => {
    const ganti = () => setH(baca());
    addEventListener('hashchange', ganti);
    return () => removeEventListener('hashchange', ganti);
  }, []);
  return h;
}

type Tanya = {judul: string; isi: string; tombol: string; url: string};

type PanelProps = {atur: Atur; simpanAtur: (a: Partial<Atur>) => void; profil: Profil; simpanProfil: (p: Partial<Profil>) => void};

function Panel({atur, simpanAtur, profil, simpanProfil}: PanelProps) {
  const halaman = useHalaman();
  const {data: k, galat, segarkan} = useData<Keadaan>('/api/status');
  const [tanya, setTanya] = useState<Tanya>();
  const [buka, setBuka] = useState(false);
  const [sibuk, setSibuk] = useState(false);
  const [gagal, setGagal] = useState<string>();

  const mode = galat ? 'putus' : modeKini(k);
  const namaMode = MODE[mode];
  const {judul, ket} = HALAMAN[halaman];

  const jalankan = async (url: string) => {
    setSibuk(true);
    setGagal(undefined);
    try {
      await tekan(url);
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
    });
  const batal = (a?: Aktif) =>
    tanyakan({
      judul: a ? `Batalkan ${(AKSI[a.aksi] ?? a.aksi).toLowerCase()} ini?` : 'Batalkan semua tindakan?',
      isi: `Khandaq akan menganggap ${a ? sasaran(a.target) : 'semua target'} wajar: kecurigaannya kembali ke nol, dan jumlah data yang sudah diambil jadi batas wajar yang baru. Jangan batalkan kalau ini memang penyerang.`,
      tombol: a ? 'Batalkan tindakan' : 'Batalkan semua',
      url: `/api/batal/${a ? a.id : 'semua'}`,
    });

  const menu = (id: Halaman, label = HALAMAN[id].judul) => <SideNavItem key={id} label={label} icon={HALAMAN[id].ikon} href={`#/${id}`} isSelected={id === halaman} />;

  return (
    <AppShell
      sideNav={
        <Theme theme={tema} mode="dark">
          <SideNav
            aria-label="Menu utama"
            collapsible
            resizable={{defaultWidth: 255, minWidth: 200, maxWidth: 360, autoSaveId: 'khandaq-sidebar'}}
            header={<SideNavHeading heading="Khandaq" icon={<Shield size={20} />} />}>
            <SideNavSection title="Khandaq" isHeaderHidden>
              {menu('tindakan')}
              {menu('riwayat')}
              {menu('forensik')}
              {menu('rute')}
            </SideNavSection>
            <SideNavSection title="Panel ini">
              {menu('pengaturan')}
              {menu('profil', profil.nama || 'Profil')}
            </SideNavSection>
          </SideNav>
        </Theme>
      }>
      <Layout
        header={
          <LayoutHeader hasDivider>
            <HStack hAlign="between" vAlign="center" gap={3}>
              {(k || galat) && (
                <HStack gap={2} vAlign="center">
                  <StatusDot variant={WARNA[mode]} label="" />
                  <Text weight="semibold">{namaMode}</Text>
                </HStack>
              )}
              {k?.tombol_mati ? (
                <Button variant="primary" label="Nyalakan lagi" icon={<Power size={16} />} isDisabled={mode === 'putus'} clickAction={() => jalankan('/api/nyala')} />
              ) : (
                <Button variant="destructive" label="Matikan semua" icon={<Power size={16} />} isDisabled={!k || mode === 'putus'} onClick={matikan} />
              )}
            </HStack>
          </LayoutHeader>
        }
        content={
          <LayoutContent>
            <VStack gap={4}>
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
              <VStack gap={0.5}>
                <Heading level={1}>{judul}</Heading>
                <Text color="secondary">{ket}</Text>
              </VStack>
              {halaman === 'tindakan' && (k ? <Tindakan k={k} mode={namaMode} batal={batal} /> : !galat && <Spinner label="Memuat" />)}
              {halaman === 'riwayat' && <Riwayat k={k} batal={batal} />}
              {halaman === 'forensik' && <Forensik />}
              {halaman === 'rute' && <Rute />}
              {halaman === 'pengaturan' && <HalamanPengaturan atur={atur} simpan={simpanAtur} k={k} />}
              {halaman === 'profil' && <HalamanProfil profil={profil} simpan={simpanProfil} />}
            </VStack>
          </LayoutContent>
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
        onAction={() => tanya && jalankan(tanya.url)}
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
  '@astryx.scrollRegion.label': 'Isi',
  '@astryx.sideNavCollapseButton.collapseSidebar': 'Tutup sidebar',
  '@astryx.sideNavCollapseButton.expandSidebar': 'Buka sidebar',
  '@astryx.sideNav.resizeSidebar': 'Ubah lebar sidebar',
  '@astryx.spinner.loading': 'Memuat',
};

function Akar() {
  const [atur, simpanAtur] = useSimpanan('khandaq-pengaturan', ATUR_AWAL);
  const [profil, simpanProfil] = useSimpanan('khandaq-profil', PROFIL_AWAL);
  return (
    <InternationalizationProvider locale="id" messages={{id: TEKS}}>
      <Theme theme={tema} mode={atur.tema}>
        <Jeda value={atur.jeda * 1000}>
          <Panel {...{atur, simpanAtur, profil, simpanProfil}} />
        </Jeda>
      </Theme>
    </InternationalizationProvider>
  );
}

createRoot(document.getElementById('root')!).render(<Akar />);
