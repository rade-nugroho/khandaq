import {useState, type ReactNode} from 'react';
import {AlertDialog} from '@astryxdesign/core/AlertDialog';
import {Button} from '@astryxdesign/core/Button';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Selector} from '@astryxdesign/core/Selector';
import {Switch} from '@astryxdesign/core/Switch';
import {Tab, TabList} from '@astryxdesign/core/TabList';
import {Text} from '@astryxdesign/core/Text';
import {MODE, modeKini, waktu, type Info, type Keadaan} from './data';
import {Kotak, Muat} from './halaman';
import {ModelMilikmu} from './llm';
import {Notifikasi} from './notifikasi';
import {BOLEH, type Atur} from './simpanan';

const TEMA: Record<Atur['tema'], string> = {system: 'Ikut sistem', light: 'Terang', dark: 'Gelap'};
const PADAT: Record<Atur['padat'], string> = {compact: 'Rapat', balanced: 'Sedang', spacious: 'Lega'};
const AWAL: Record<Atur['awal'], string> = {dashboard: 'Dashboard', tindakan: 'Tindakan', riwayat: 'Riwayat', 'lalu-lintas': 'Lalu lintas'};
const BAGIAN = {tampilan: 'Tampilan', ai: 'Model AI', notifikasi: 'Notifikasi', khandaq: 'Khandaq', data: 'Data & darurat'};
type Bagian = keyof typeof BAGIAN;

const Baris = ({label, ket, children}: {label: string; ket?: string; children: ReactNode}) => (
  <HStack hAlign="between" vAlign="center" gap={4} wrap="wrap" className="baris-atur">
    <VStack gap={0.5} style={{flex: '1 1 220px'}}>
      <Text weight="semibold">{label}</Text>
      {ket && <Text type="supporting">{ket}</Text>}
    </VStack>
    {children}
  </HStack>
);

function Pilih<T extends string | number>({label, isi, value, onChange}: {label: string; isi: [T, string][]; value: T; onChange: (v: T) => void}) {
  return (
    <SegmentedControl label={label} value={String(value)} onChange={v => onChange(isi.find(([x]) => String(x) === v)![0])}>
      {isi.map(([v, n]) => (
        <SegmentedControlItem key={v} value={String(v)} label={n} />
      ))}
    </SegmentedControl>
  );
}

const isi = <T extends string>(o: Record<T, string>) => Object.entries(o) as [T, string][];
const YaTidak = (v: string[]) => v.join(', ') || 'Tidak ada';

type Props = {atur: Atur; simpan: (a: Partial<Atur>) => void; k?: Keadaan; matikan: () => void; batalSemua: () => void; hapusData: () => void};

export function HalamanPengaturan({atur, simpan, k, matikan, batalSemua, hapusData}: Props) {
  const [bagian, setBagian] = useState<Bagian>('tampilan');
  const [yakin, setYakin] = useState(false);
  const aktif = k?.status?.aktif.length ?? 0;
  return (
    <>
      <TabList value={bagian} onChange={v => setBagian(v as Bagian)} hasDivider>
        {isi(BAGIAN).map(([v, n]) => (
          <Tab key={v} value={v} label={n} />
        ))}
      </TabList>

      {bagian === 'tampilan' && (
        <Kotak judul="Tampilan panel" ket="Langsung berlaku, dan cuma untuk browser ini.">
          <Baris label="Tema">
            <Pilih label="Tema" isi={isi(TEMA)} value={atur.tema} onChange={tema => simpan({tema})} />
          </Baris>
          <Baris label="Halaman pertama" ket="Yang terbuka saat kamu membuka panel.">
            <Selector label="Halaman pertama" isLabelHidden width={200} options={isi(AWAL).map(([value, label]) => ({value, label}))} value={atur.awal} onChange={v => simpan({awal: v as Atur['awal']})} />
          </Baris>
          <Baris label="Kerapatan tabel">
            <Pilih label="Kerapatan tabel" isi={isi(PADAT)} value={atur.padat} onChange={padat => simpan({padat})} />
          </Baris>
          <Baris label="Baris per halaman" ket="Untuk semua tabel.">
            <Pilih label="Baris per halaman" isi={BOLEH.baris.map(n => [n, String(n)])} value={atur.baris} onChange={baris => simpan({baris})} />
          </Baris>
          <Baris label="Segarkan data setiap" ket="Pilih yang lebih jarang kalau SSH tunnel ke server lambat.">
            <Pilih label="Segarkan data setiap" isi={BOLEH.jeda.map(d => [d, `${d} detik`])} value={atur.jeda} onChange={jeda => simpan({jeda})} />
          </Baris>
          <Baris label="Sidebar ringkas" ket="Cuma ikon, supaya isi halaman lebih lebar.">
            <Switch label="Sidebar ringkas" isLabelHidden value={atur.lipat} onChange={lipat => simpan({lipat})} />
          </Baris>
        </Kotak>
      )}

      {bagian === 'ai' && (
        <>
          <ModelMilikmu k={k} />
          <Text>
            Pemakaian token ada di halaman <Link href="#/llm">LLM</Link>, dan isi tiap panggilan di <Link href="#/rekaman-ai">Rekaman AI</Link>.
          </Text>
        </>
      )}

      {bagian === 'notifikasi' && <Notifikasi atur={atur} simpan={simpan} />}

      {bagian === 'khandaq' && (
        <Muat<Info>
          jarang
          url="/api/info"
          isi={d => (
            <Kotak judul="Pengaturan yang sedang dipakai" ket="Ditulis di khandaq.json di server, dan cuma dibaca saat Khandaq mulai. Panel tidak bisa mengubahnya karena tidak punya login.">
              <MetadataList>
                <MetadataListItem label="Mode">{k ? MODE[modeKini(k)] : 'Belum diketahui'}</MetadataListItem>
                <MetadataListItem label="Mulai belajar">{k?.mulai_belajar ? waktu(k.mulai_belajar) : 'Belum mulai'}</MetadataListItem>
                {d && (
                  <>
                    <MetadataListItem label="Versi">{d.versi}</MetadataListItem>
                    <MetadataListItem label="Jalan sejak">{waktu(d.mulai)}</MetadataListItem>
                    <MetadataListItem label="Gerbang">{d.konfig.gerbang ? 'Dipakai Traefik' : 'Tidak, cuma membaca log'}</MetadataListItem>
                    <MetadataListItem label="Alamat">{d.konfig.dengar}</MetadataListItem>
                    <MetadataListItem label="Cookie sesi">{YaTidak(d.konfig.cookie_sesi)}</MetadataListItem>
                    <MetadataListItem label="Dikecualikan">{YaTidak(d.konfig.ip_dikecualikan)}</MetadataListItem>
                    <MetadataListItem label="Batas blokir">{`${d.konfig.blokir_per_10_menit} per 10 menit`}</MetadataListItem>
                  </>
                )}
              </MetadataList>
              <Text>
                Lihat juga <Link href="#/aturan">Aturan</Link>, <Link href="#/pengecualian">Pengecualian</Link>, dan <Link href="#/sumber-log">Sumber log</Link>.
              </Text>
            </Kotak>
          )}
        />
      )}

      {bagian === 'data' && (
        <>
          <Kotak judul="Darurat" ket="Berlaku untuk Khandaq, bukan cuma browser ini.">
            <Baris label="Matikan semua" ket="Lepas semua blokir dan perlambatan sampai dinyalakan lagi.">
              <Button variant="destructive" label="Matikan semua" isDisabled={!k || k.tombol_mati} onClick={matikan} />
            </Baris>
            <Baris label="Batalkan semua tindakan" ket={aktif ? `${aktif} tindakan aktif akan dianggap salah sasaran.` : 'Tidak ada tindakan aktif.'}>
              <Button label="Batalkan semua" isDisabled={!aktif} onClick={batalSemua} />
            </Baris>
          </Kotak>
          <Kotak judul="Data panel di browser ini" ket="Profil, pengaturan tampilan, jejak tombol, dan obrolan AI. Data Khandaq di server tidak ikut terhapus.">
            <HStack>
              <Button label="Hapus data panel" onClick={() => setYakin(true)} />
            </HStack>
          </Kotak>
          <AlertDialog
            isOpen={yakin}
            onOpenChange={setYakin}
            title="Hapus data panel di browser ini?"
            description="Profil, pengaturan tampilan, jejak tombol, dan semua obrolan AI di browser ini hilang dan tidak bisa dikembalikan. Model AI dan catatan Khandaq di server tetap ada."
            actionLabel="Hapus"
            cancelLabel="Tidak jadi"
            onAction={hapusData}
          />
        </>
      )}
    </>
  );
}
