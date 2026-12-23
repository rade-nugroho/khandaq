import {useState} from 'react';
import {Badge} from '@astryxdesign/core/Badge';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Grid} from '@astryxdesign/core/Grid';
import {Heading} from '@astryxdesign/core/Heading';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Selector} from '@astryxdesign/core/Selector';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {BrainCircuit, Coins, TriangleAlert} from 'lucide-react';
import {HARI, angka, kirim, useData, type Keadaan, type ModelAi, type PanggilanAi} from './data';
import {Grafik} from './grafik';
import {Titik, Ubin} from './halaman';
import {kolomkan, type Rentang} from './hitung';

const PENYEDIA: Record<string, {label: string; format: ModelAi['format']; url: string; contoh: string}> = {
  anthropic: {label: 'Anthropic', format: 'anthropic', url: 'https://api.anthropic.com/v1/messages', contoh: 'claude-opus-5-6'},
  openai: {label: 'OpenAI', format: 'openai', url: 'https://api.openai.com/v1/chat/completions', contoh: 'nama model dari OpenAI'},
  openrouter: {label: 'OpenRouter', format: 'openai', url: 'https://openrouter.ai/api/v1/chat/completions', contoh: 'penyedia/nama-model'},
  ollama: {label: 'Ollama di server ini', format: 'openai', url: 'http://127.0.0.1:11434/v1/chat/completions', contoh: 'nama model yang sudah diunduh'},
  lain: {label: 'Lainnya', format: 'openai', url: '', contoh: 'nama model'},
};
const kenali = (m?: ModelAi | null) => (m ? (Object.keys(PENYEDIA).find(p => PENYEDIA[p].url === m.url) ?? 'lain') : 'anthropic');
const tuan = (url: string) => URL.parse(url)?.host ?? url;

function Formulir({awal, selesai, batal}: {awal: ModelAi | null; selesai: () => void; batal?: () => void}) {
  const [penyedia, setPenyedia] = useState(kenali(awal));
  const [isian, setIsian] = useState({format: awal?.format ?? 'anthropic', url: awal?.url ?? PENYEDIA.anthropic.url, model: awal?.model ?? '', kunci: ''});
  const [galat, setGalat] = useState<string>();
  const [sibuk, setSibuk] = useState(false);
  const ubah = (b: Partial<typeof isian>) => setIsian({...isian, ...b});
  // The server only keeps a key for the address it was given for.
  const simpananBerlaku = !!awal?.dari_panel && awal.ada_kunci && awal.url === isian.url.trim();
  const lokal = penyedia === 'ollama';

  const simpan = async () => {
    setSibuk(true);
    setGalat(undefined);
    try {
      await kirim('/api/llm', {...isian, url: isian.url.trim(), model: isian.model.trim(), kunci: isian.kunci.trim()});
      selesai();
    } catch (e) {
      setGalat((e as Error).message);
      setSibuk(false);
    }
  };

  return (
    <form
      onSubmit={e => {
        e.preventDefault();
        if (!sibuk) simpan();
      }}>
      <VStack gap={4}>
        {galat && <Banner status="error" title="Belum tersimpan" description={galat} />}
        <Selector
          label="Penyedia"
          options={Object.entries(PENYEDIA).map(([value, p]) => ({value, label: p.label}))}
          value={penyedia}
          onChange={v => {
            const p = PENYEDIA[v!];
            setPenyedia(v!);
            ubah({format: p.format, url: p.url, model: ''});
          }}
        />
        {penyedia === 'lain' && (
          <VStack gap={1}>
            <Text type="label">Format API</Text>
            <SegmentedControl label="Format API" value={isian.format} onChange={v => ubah({format: v as ModelAi['format']})}>
              <SegmentedControlItem value="openai" label="OpenAI (chat completions)" />
              <SegmentedControlItem value="anthropic" label="Anthropic (messages)" />
            </SegmentedControl>
          </VStack>
        )}
        <TextInput label="Alamat API" isRequired type="url" description="Alamat lengkap sampai ke endpoint-nya. Harus https, kecuali model di server ini." value={isian.url} onChange={url => ubah({url})} isReadOnly={penyedia !== 'lain' && !lokal} />
        <TextInput label="Model" isRequired autoCapitalize="off" hasSpellCheck={false} placeholder={PENYEDIA[penyedia].contoh} value={isian.model} onChange={model => ubah({model})} />
        <TextInput
          label="Kunci API"
          type="password"
          autoComplete="off"
          isOptional={simpananBerlaku || lokal}
          isRequired={!simpananBerlaku && !lokal}
          description={simpananBerlaku ? 'Kosongkan untuk memakai kunci yang sudah tersimpan.' : 'Disimpan di server, dan tidak pernah dikirim balik ke halaman ini.'}
          value={isian.kunci}
          onChange={kunci => ubah({kunci})}
        />
        <Text type="supporting">
          Yang dikirim ke model: skor, jenis bukti, path, dan kode jawaban dari klien yang meragukan. Tanya AI juga mengirim alamat IP, akun, dan catatan terbaru. Token panjang disamarkan dulu.
        </Text>
        <HStack gap={2}>
          <Button type="submit" variant="primary" label="Simpan" isLoading={sibuk} isDisabled={!isian.url.trim() || !isian.model.trim()} />
          {batal && <Button label="Tidak jadi" onClick={batal} />}
        </HStack>
      </VStack>
    </form>
  );
}

/** The operator's own model: shown, entered, tried and removed. */
export function ModelMilikmu({k}: {k?: Keadaan}) {
  const {data: m, galat, segarkan} = useData<ModelAi | null>('/api/llm', {jarang: true});
  const [ubah, setUbah] = useState(false);
  const [hasil, setHasil] = useState<{baik: boolean; judul: string; isi: string}>();
  const [sibuk, setSibuk] = useState(false);
  if (m === undefined && !galat) return <Spinner label="Memuat" />;

  const dipakai = k?.status?.ai;
  const tes = async () => {
    setHasil(undefined);
    try {
      const r = (await kirim<PanggilanAi>('/api/llm/tes'))!;
      setHasil({baik: true, judul: `Model menjawab dalam ${(r.ms / 1000).toLocaleString('id-ID', {maximumFractionDigits: 1})} detik`, isi: `Contoh kasus dinilai ${r.mencurigakan ? 'mencurigakan' : 'wajar'}: ${r.alasan} (${angka(r.masuk + r.keluar)} token)`});
    } catch (e) {
      setHasil({baik: false, judul: 'Tes gagal', isi: (e as Error).message});
    }
  };
  const hapus = async () => {
    setSibuk(true);
    setHasil(undefined);
    try {
      await kirim('/api/llm/hapus');
      segarkan();
    } catch (e) {
      setHasil({baik: false, judul: 'Belum terhapus', isi: (e as Error).message});
    }
    setSibuk(false);
  };

  return (
    <Card maxWidth={640}>
      <VStack gap={4}>
        <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap">
          <VStack gap={0.5}>
            <Heading level={2}>{m && !ubah ? m.model : 'Model AI kamu'}</Heading>
            {m && !ubah && <Text type="supporting">{tuan(m.url)}</Text>}
          </VStack>
          {m && !ubah && <Badge variant="info" label={m.format === 'openai' ? 'Format OpenAI' : 'Format Anthropic'} />}
        </HStack>
        {galat && <Banner status="error" title="Pengaturan model tidak bisa dibaca" description={`${galat}. Isi ulang di bawah untuk menggantinya.`} />}
        {hasil && <Banner status={hasil.baik ? 'success' : 'error'} title={hasil.judul} description={hasil.isi} />}
        {m && !ubah ? (
          <>
            <MetadataList>
              <MetadataListItem label="Kunci API">{m.ada_kunci ? 'Tersimpan di server' : 'Tidak dipakai'}</MetadataListItem>
              <MetadataListItem label="Diatur lewat">{m.dari_panel ? 'Panel ini' : 'Variabel lingkungan di server'}</MetadataListItem>
              <MetadataListItem label="Dipakai Khandaq">
                {!dipakai ? <Titik warna="neutral">Belum, biasanya dalam 10 detik</Titik> : 'galat' in dipakai ? <Titik warna="error">Pengaturan ditolak</Titik> : dipakai.model === m.model && dipakai.url === m.url ? <Titik warna="success">Ya</Titik> : <Titik warna="neutral">{`Masih ${dipakai.model}`}</Titik>}
              </MetadataListItem>
            </MetadataList>
            <HStack gap={2} wrap="wrap">
              <Button variant="primary" label="Tes model" clickAction={tes} />
              <Button label={m.dari_panel ? 'Ubah' : 'Pakai model lain'} onClick={() => setUbah(true)} />
              {m.dari_panel && <Button variant="ghost" label="Hapus model ini" isLoading={sibuk} onClick={hapus} />}
            </HStack>
            <Text type="supporting">Tes mengirim satu contoh kasus buatan, jadi memakai sedikit token.</Text>
          </>
        ) : (
          <>
            {!m && dipakai && 'model' in dipakai && <Banner status="info" title={`Khandaq sedang memakai ${dipakai.model}`} description="Model itu diatur lewat variabel lingkungan layanannya, dan panel ini tidak punya kuncinya. Isi di sini kalau mau menggantinya, atau supaya Tanya AI bisa dipakai." />}
            {!m && <Text>Khandaq tetap jalan tanpa AI. Dengan model kamu sendiri, kasus yang meragukan ikut dinilai, dan kamu bisa bertanya di halaman Tanya AI.</Text>}
            <Formulir
              awal={m ?? null}
              batal={m ? () => setUbah(false) : undefined}
              selesai={() => {
                setUbah(false);
                setHasil({baik: true, judul: 'Tersimpan', isi: 'Khandaq mulai memakainya dalam 10 detik. Coba tes dulu supaya yakin kuncinya benar.'});
                segarkan();
              }}
            />
          </>
        )}
      </VStack>
    </Card>
  );
}

export function HalamanLlm({k}: {k?: Keadaan}) {
  const {data: ai} = useData<PanggilanAi[]>('/api/ai', {jarang: true});
  const [rentang, setRentang] = useState<Rentang>('24 jam');
  const now = k?.sekarang ?? Date.now();
  const sehari = (ai ?? []).filter(a => a.ts > now - HARI);
  const gagal = sehari.filter(a => a.galat).length;
  const kolom = (f: (a: PanggilanAi) => number) => kolomkan((ai ?? []).map(a => ({mulai: a.ts, diteruskan: f(a)})), rentang, now, ['diteruskan']);
  const [masuk, keluar] = [kolom(a => a.masuk), kolom(a => a.keluar)];
  return (
    <>
      <ModelMilikmu k={k} />
      <Grid columns={{minWidth: 170, max: 3}} gap={3}>
        <Ubin ikon={<BrainCircuit size={16} />} nama="Panggilan" nilai={angka(sehari.length)} ket="24 jam terakhir" href="#/rekaman-ai" />
        <Ubin ikon={<Coins size={16} />} nama="Token" nilai={angka(sehari.reduce((n, a) => n + a.masuk + a.keluar, 0))} ket="24 jam terakhir" />
        <Ubin ikon={<TriangleAlert size={16} />} nama="Gagal" nilai={angka(gagal)} ket={gagal ? 'Lihat alasannya di Rekaman AI' : 'Semua panggilan berhasil'} />
      </Grid>
      <Grafik
        judul="Pemakaian token"
        ket={(ai?.length ?? 0) >= 500 ? 'Dari 500 panggilan terbaru.' : undefined}
        seri={['Dikirim', 'Dijawab']}
        data={masuk.map((c, i) => ({...c, nilai: [c.nilai[0], keluar[i].nilai[0]]}))}
        rentang={rentang}
        kosong="Belum ada token yang dipakai dalam rentang ini."
        tinggi={170}
        aksi={
          <SegmentedControl size="sm" label="Rentang waktu" value={rentang} onChange={v => setRentang(v as Rentang)}>
            <SegmentedControlItem value="24 jam" label="24 jam" />
            <SegmentedControlItem value="7 hari" label="7 hari" />
            <SegmentedControlItem value="30 hari" label="30 hari" />
          </SegmentedControl>
        }
      />
    </>
  );
}
