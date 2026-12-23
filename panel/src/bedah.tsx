import {useEffect, useMemo, useRef, useState, type KeyboardEvent, type MouseEvent, type RefObject} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {CodeBlock} from '@astryxdesign/core/CodeBlock';
import {FileInput} from '@astryxdesign/core/FileInput';
import {Grid} from '@astryxdesign/core/Grid';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Pagination} from '@astryxdesign/core/Pagination';
import {Spinner} from '@astryxdesign/core/Spinner';
import {pixel, proportional} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import {angka, kirimByte, ukuran} from './data';
import {Angka, Kotak, Kutipan, Tabel, nomori} from './halaman';
import {barisHex, beda, posisi, susunan} from './hitung';

/** The server takes this much; `khandaq bedah` in the terminal takes more. */
const MAKS = 20_000_000;

type Laporan = {
  ukuran: number;
  jenis: string;
  menyamar: string | null;
  entropi: number;
  besar_bagian: number;
  entropi_bagian: number[];
  md5: string;
  sha1: string;
  sha256: string;
  ssdeep: string;
  isi: {posisi: number; nama: string; kali: number}[];
  jumlah_teks: number;
  teks: {posisi: number; isi: string}[];
};

/** Bytes to show, and how many of them to mark. */
type Tuju = {di: number; n: number};

function useBedah(file: File | null) {
  const [hasil, setHasil] = useState<{b?: Uint8Array<ArrayBuffer>; l?: Laporan; galat?: string}>({});
  useEffect(() => {
    let selesai = false;
    setHasil({});
    const ambil = async (f: File) => {
      const b = new Uint8Array(await f.arrayBuffer());
      const l = await kirimByte<Laporan>('/api/bedah', f.name, b);
      if (!selesai) setHasil({b, l});
    };
    if (file) ambil(file).catch(e => !selesai && setHasil({galat: (e as Error).message}));
    return () => {
      selesai = true;
    };
  }, [file]);
  return hasil;
}

const satuFile = (f: File | File[] | null) => (Array.isArray(f) ? (f[0] ?? null) : f);

export function BedahBerkas() {
  const [file, setFile] = useState<File | null>(null);
  const {b, l, galat} = useBedah(file);
  return (
    <>
      <Kotak judul="Pilih file" ket="File dikirim ke Khandaq untuk dibaca saja. Tidak dijalankan, tidak dibuka, dan tidak disimpan.">
        <FileInput label="File yang mau dibedah" isLabelHidden mode="dropzone" maxSize={MAKS} value={file} onChange={f => setFile(satuFile(f))} />
      </Kotak>
      {galat && <Banner status="error" title="File ini gagal dibedah" description={galat} />}
      {file && !l && !galat && <Spinner label="Membedah" />}
      {file && b && l && <Hasil key={l.sha256 + file.name} b={b} l={l} />}
    </>
  );
}

const padat = (n: number) => (n > 7.5 ? 'Hampir acak: terkompresi, terenkripsi, atau dikemas' : n < 1 ? 'Hampir seragam: isinya banyak yang berulang' : 'Wajar untuk teks, program, atau data biasa');
const bit = (n: number) => n.toLocaleString('id-ID', {minimumFractionDigits: 2, maximumFractionDigits: 2});

function Hasil({b, l}: {b: Uint8Array<ArrayBuffer>; l: Laporan}) {
  const [tuju, setTuju] = useState<Tuju>({di: 0, n: 0});
  const hex = useRef<HTMLDivElement>(null);
  const ke = (di: number, n = 1) => {
    setTuju({di, n});
    hex.current?.scrollIntoView({block: 'nearest'});
  };
  const kePosisi = (di: number, n?: number) => (
    <Button size="sm" variant="ghost" label={`Lihat posisi ${posisi(di)}`} onClick={() => ke(di, n)}>
      <Text type="code">{posisi(di)}</Text>
    </Button>
  );
  return (
    <>
      {l.menyamar && <Banner status="warning" title="File ini menyamar" description={`File ini ${l.menyamar}. Jangan dibuka, dan cari tahu siapa yang menaruhnya.`} />}
      <Kotak judul={l.jenis === 'tidak dikenal' ? 'Jenisnya tidak dikenal' : l.jenis.charAt(0).toUpperCase() + l.jenis.slice(1)} ket="Dilihat dari isinya, bukan dari namanya.">
        <Grid columns={{minWidth: 220, max: 2}} gap={3}>
          <VStack gap={0.5}>
            <Text type="label" color="secondary">
              Ukuran
            </Text>
            <Text hasTabularNumbers>{`${ukuran(l.ukuran)} (${angka(l.ukuran)} byte)`}</Text>
          </VStack>
          <VStack gap={0.5}>
            <Text type="label" color="secondary">
              Kepadatan isi (entropi)
            </Text>
            <Text hasTabularNumbers>{`${bit(l.entropi)} dari 8`}</Text>
            {l.ukuran > 0 && <Text type="supporting">{padat(l.entropi)}</Text>}
          </VStack>
        </Grid>
        <CodeBlock language="text" title="Sidik file" hasLanguageLabel={false} width="100%" isWrapped code={`md5     ${l.md5}\nsha1    ${l.sha1}\nsha256  ${l.sha256}\nssdeep  ${l.ssdeep}`} />
      </Kotak>
      {b.length > 0 && <Peta b={b} l={l} ke={ke} />}
      <Tabel
        judul="Yang dikenali di dalamnya"
        ket="Jenis file yang tandanya ditemukan, termasuk yang ditempel di tengah atau di belakang."
        kosong="Tidak ada tanda yang dikenal"
        kolom={[
          {key: 'posisi', header: 'Posisi', width: pixel(140), renderCell: x => kePosisi(x.posisi, 4)},
          {key: 'nama', header: 'Jenis', width: proportional(3, {minWidth: 220}), renderCell: x => <Text>{x.nama}</Text>},
          {key: 'kali', header: 'Berapa kali', width: pixel(110), align: 'end', renderCell: x => <Angka>{angka(x.kali)}</Angka>},
        ]}
        data={nomori(l.isi)}
        kunci="no"
      />
      {b.length > 0 && <Hex b={b} tuju={tuju} ke={ke} wadah={hex} />}
      <Tabel
        judul="Teks yang terbaca"
        ket={l.jumlah_teks > l.teks.length ? `${angka(l.teks.length)} yang pertama dari ${angka(l.jumlah_teks)}. Pakai pencarian byte di atas untuk mencari di seluruh file.` : 'Potongan teks, enam huruf atau lebih.'}
        kosong="Tidak ada teks yang terbaca"
        kolom={[
          {key: 'posisi', header: 'Posisi', width: pixel(140), renderCell: x => kePosisi(x.posisi, x.isi.length)},
          {key: 'isi', header: 'Teks', width: proportional(3, {minWidth: 260}), renderCell: x => <Kutipan kode>{x.isi}</Kutipan>},
        ]}
        data={l.teks}
        kunci="posisi"
        cari={x => x.isi}
        petunjuk="Cari di teks"
      />
      <Banding b={b} l={l} kePosisi={kePosisi} />
    </>
  );
}

const GOLONGAN = ['Teks', 'Byte rendah', 'Byte tinggi', 'Nol'];

/** How dense the file is and what kind of bytes it holds, from start to end. */
function Peta({b, l, ke}: {b: Uint8Array; l: Laporan; ke: (di: number) => void}) {
  const [di, setDi] = useState<number>();
  const [tabel, setTabel] = useState(false);
  const isi = useMemo(() => susunan(b, l.besar_bagian), [b, l]);
  const n = isi.length;
  const awal = (i: number) => i * l.besar_bagian;
  const persen = (x: number) => `${Math.round(x * 100)}%`;
  const garis = l.entropi_bagian.map((e, i) => `${i ? 'L' : 'M'}${i} ${8 - e}H${i + 1}`).join('');
  const golongan = (g: number) => isi.map((s, i) => `M${i} ${1 - s.slice(0, g).reduce((x, y) => x + y, 0)}h1v${-s[g]}h-1z`).join('');
  const di_ = (e: MouseEvent) => {
    const r = e.currentTarget.getBoundingClientRect();
    return Math.min(n - 1, Math.max(0, Math.floor(((e.clientX - r.left) / r.width) * n)));
  };
  const tombol = (e: KeyboardEvent) => {
    if (e.key === 'Escape') setDi(undefined);
    if (e.key === 'Enter') ke(awal(di ?? 0));
    const baru = {ArrowLeft: (di ?? n) - 1, ArrowRight: (di ?? -1) + 1, Home: 0, End: n - 1}[e.key];
    if (baru === undefined) return;
    e.preventDefault();
    setDi(Math.min(n - 1, Math.max(0, baru)));
  };
  const rincian = (i: number) => `Mulai ${posisi(awal(i))}, kepadatan ${bit(l.entropi_bagian[i])}, ${GOLONGAN.map((g, j) => `${g.toLowerCase()} ${persen(isi[i][j])}`).join(', ')}`;
  return (
    <Kotak
      judul="Peta file"
      ket="Dari awal sampai akhir. Klik untuk melihat byte di situ. Bagian yang tiba-tiba padat bisa berarti ada yang disembunyikan."
      aksi={<Button size="sm" variant="ghost" label={tabel ? 'Lihat grafik' : 'Lihat angka'} onClick={() => setTabel(!tabel)} />}>
      {tabel ? (
        <div className="angka-grafik" tabIndex={0} role="region" aria-label="Angka peta file" style={{maxBlockSize: 280}}>
          <table>
            <thead>
              <tr>
                {['Mulai', 'Kepadatan', ...GOLONGAN].map(x => (
                  <th key={x} scope="col">
                    {x}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {isi.map((s, i) => (
                <tr key={i}>
                  <th scope="row">{posisi(awal(i))}</th>
                  <td>{bit(l.entropi_bagian[i])}</td>
                  {s.map((x, j) => (
                    <td key={j}>{persen(x)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <>
          <div className="grafik peta-file">
            <Text type="supporting">Kepadatan, 0 sampai 8</Text>
            <div style={{position: 'relative', blockSize: 110, marginBlock: '8px 12px'}}>
              {[0, 4, 8].map(g => (
                <div key={g} className="garis" style={{insetBlockEnd: `${(g / 8) * 100}%`}}>
                  <span>{g}</span>
                </div>
              ))}
              <svg className="jalur" viewBox={`0 0 ${n} 8`} preserveAspectRatio="none" aria-hidden="true">
                <path className="padat" d={`${garis}V8H0z`} />
                <path className="tepi" d={garis} />
              </svg>
            </div>
            <Text type="supporting">Jenis byte</Text>
            <svg className="jalur susunan" viewBox={`0 0 ${n} 1`} preserveAspectRatio="none" shapeRendering="crispEdges" aria-hidden="true">
              {[0, 1, 2].map(g => (
                <path key={g} className={`seri-${g}`} d={golongan(g)} />
              ))}
            </svg>
            <div
              className="kolom-kolom petunjuk-peta"
              tabIndex={0}
              role="slider"
              aria-label="Peta file. Panah kiri dan kanan untuk pindah bagian, Enter untuk melihat bytenya."
              aria-valuemin={0}
              aria-valuemax={n - 1}
              aria-valuenow={di ?? 0}
              aria-valuetext={rincian(di ?? 0)}
              onKeyDown={tombol}
              onBlur={() => setDi(undefined)}
              onPointerMove={e => setDi(di_(e))}
              onPointerLeave={() => setDi(undefined)}
              onClick={e => ke(awal(di_(e)))}>
              {di !== undefined && <div className="penunjuk" style={{insetInlineStart: `${(di / n) * 100}%`, inlineSize: `max(2px, ${100 / n}%)`}} />}
            </div>
            <span className="tanda" style={{insetInlineStart: 0}}>
              0
            </span>
            <span className="tanda" style={{insetInlineEnd: 0}}>
              {ukuran(b.length)}
            </span>
            {di !== undefined && (
              <div className="keterangan" style={{[di < n / 2 ? 'insetInlineStart' : 'insetInlineEnd']: `calc(${((di < n / 2 ? di + 1 : n - di) / n) * 100}% + 8px)`}}>
                <strong>{posisi(awal(di))}</strong>
                <span>
                  Kepadatan<b>{bit(l.entropi_bagian[di])}</b>
                </span>
                {GOLONGAN.map((g, j) => (
                  <span key={g}>
                    <span className={`warna seri-${j}`} aria-hidden="true" />
                    {g}
                    <b>{persen(isi[di][j])}</b>
                  </span>
                ))}
              </div>
            )}
          </div>
          <HStack gap={4} wrap="wrap">
            {GOLONGAN.map((g, j) => (
              <HStack key={g} gap={2} vAlign="center">
                <span className={`warna seri-${j}`} aria-hidden="true" />
                <Text type="supporting">{g}</Text>
              </HStack>
            ))}
          </HStack>
        </>
      )}
    </Kotak>
  );
}

const PER_HALAMAN = 512;

function Hex({b, tuju, ke, wadah}: {b: Uint8Array<ArrayBuffer>; tuju: Tuju; ke: (di: number, n?: number) => void; wadah: RefObject<HTMLDivElement | null>}) {
  const [pola, setPola] = useState('');
  const [hasil, setHasil] = useState<{pola: string; di: number[]; ke: number}>();
  const [galat, setGalat] = useState<string>();
  const halaman = Math.floor(tuju.di / PER_HALAMAN);
  const lompat = (h: {pola: string; di: number[]; ke: number}) => {
    setHasil(h);
    const di = h.di[h.ke];
    // Text as Windows writes it has a zero byte after every letter.
    const n = h.pola.startsWith('hex:') ? h.pola.slice(4).replace(/\s/g, '').length / 2 : new TextEncoder().encode(h.pola).length * (b[di + 1] === 0 ? 2 : 1);
    if (di !== undefined) ke(di, n);
  };
  const cari = async () => {
    setGalat(undefined);
    setHasil(undefined);
    try {
      lompat({pola, di: await kirimByte<number[]>('/api/bedah/cari', pola, b), ke: 0});
    } catch (e) {
      setGalat((e as Error).message);
    }
  };
  const geser = (n: number) => hasil && lompat({...hasil, ke: (hasil.ke + n + hasil.di.length) % hasil.di.length});
  return (
    <div ref={wadah}>
      <Kotak judul="Isi per byte" ket="Cari teks biasa, atau byte seperti hex:4d 5a ?? 00. Tanda ?? berarti byte apa saja.">
        <HStack gap={2} vAlign="center" wrap="wrap">
          <TextInput type="search" label="Cari di seluruh file" isLabelHidden startIcon="search" hasClear placeholder="Teks atau hex:" width={280} value={pola} onChange={setPola} onEnter={cari} />
          <Button label="Cari" isDisabled={!pola} clickAction={cari} />
          {hasil && (
            <>
              <Text type="supporting" hasTabularNumbers>
                {hasil.di.length ? `${angka(hasil.ke + 1)} dari ${angka(hasil.di.length)}${hasil.di.length === 1000 ? ' yang pertama' : ''}` : 'Tidak ditemukan'}
              </Text>
              {hasil.di.length > 1 && (
                <>
                  <Button size="sm" label="Sebelumnya" onClick={() => geser(-1)} />
                  <Button size="sm" label="Berikutnya" onClick={() => geser(1)} />
                </>
              )}
            </>
          )}
        </HStack>
        {galat && <Banner status="error" title="Pencarian gagal" description={galat} />}
        <div className="hex" tabIndex={0} role="region" aria-label="Isi per byte">
          {barisHex(b, halaman * PER_HALAMAN, PER_HALAMAN, tuju.di, tuju.n).map(x => (
            <div key={x.di}>
              <span className="di">{posisi(x.di)}</span>
              <span>
                {x.hex[0]}
                <mark>{x.hex[1]}</mark>
                {x.hex[2]}
              </span>
              <span>
                {x.teks[0]}
                <mark>{x.teks[1]}</mark>
                {x.teks[2]}
              </span>
            </div>
          ))}
        </div>
        {b.length > PER_HALAMAN && <Pagination variant="input" size="sm" page={halaman + 1} totalItems={b.length} pageSize={PER_HALAMAN} onChange={p => ke((p - 1) * PER_HALAMAN, 0)} label="Halaman isi per byte" />}
      </Kotak>
    </div>
  );
}

const arti = (n: number) => (n === 0 ? 'Tidak ada kemiripan yang terbaca. File yang kecil atau terkompresi memang sulit dibandingkan.' : n < 50 ? 'Ada bagian yang sama.' : n < 90 ? 'Kemungkinan besar turunan dari file yang sama.' : 'Hampir sama persis.');

function Banding({b, l, kePosisi}: {b: Uint8Array; l: Laporan; kePosisi: (di: number, n: number) => React.ReactNode}) {
  const [file, setFile] = useState<File | null>(null);
  const [tempel, setTempel] = useState('');
  const lain = useBedah(file);
  const [mirip, setMirip] = useState<{n?: number; galat?: string}>();
  const hash = lain.l?.ssdeep ?? (file ? '' : tempel.trim());
  useEffect(() => {
    let selesai = false;
    setMirip(undefined);
    if (hash)
      kirimByte<number>('/api/mirip', l.ssdeep, hash).then(
        n => !selesai && setMirip({n}),
        e => !selesai && setMirip({galat: (e as Error).message}),
      );
    return () => {
      selesai = true;
    };
  }, [hash, l]);
  const d = useMemo(() => lain.b && beda(b, lain.b), [b, lain.b]);
  const galat = lain.galat ?? mirip?.galat;
  return (
    <>
      <Kotak judul="Bandingkan" ket="Dengan file kedua, atau dengan hash ssdeep dari laporan orang lain.">
        <Grid columns={{minWidth: 280, max: 2}} gap={3}>
          <FileInput label="File kedua" maxSize={MAKS} value={file} onChange={f => setFile(satuFile(f))} />
          <TextInput label="Hash ssdeep" placeholder="384:k/AFGyTy…:kYGyTy…" hasClear isDisabled={!!file} value={tempel} onChange={setTempel} />
        </Grid>
        {galat && <Banner status="error" title="Tidak bisa dibandingkan" description={galat} />}
        {hash && mirip?.n !== undefined && (
          <VStack gap={0.5}>
            <Text size="2xl" weight="bold" hasTabularNumbers>{`Mirip ${mirip.n} dari 100`}</Text>
            <Text>{d?.tempat === 0 ? 'Kedua file sama persis.' : arti(mirip.n)}</Text>
          </VStack>
        )}
      </Kotak>
      {d && d.tempat > 0 && (
        <Tabel
          judul="Di mana bedanya"
          ket={`${angka(d.tempat)} tempat, ${angka(d.byte)} byte. Dibandingkan posisi demi posisi, jadi satu byte yang disisipkan membuat semua sesudahnya tampak berbeda.${d.tempat > d.awal.length ? ` Yang tampil ${angka(d.awal.length)} yang pertama.` : ''}`}
          kosong="Tidak ada"
          kolom={[
            {key: 'di', header: 'Posisi', width: pixel(140), renderCell: x => (x.di < b.length ? kePosisi(x.di, x.n) : <Text type="code">{posisi(x.di)}</Text>)},
            {key: 'n', header: 'Panjang', width: proportional(1, {minWidth: 120}), renderCell: x => <Angka>{`${angka(x.n)} byte`}</Angka>},
          ]}
          data={d.awal}
          kunci="di"
        />
      )}
    </>
  );
}
