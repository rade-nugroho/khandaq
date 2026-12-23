import {useState, type KeyboardEvent, type ReactNode} from 'react';
import {Button} from '@astryxdesign/core/Button';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
import {Text} from '@astryxdesign/core/Text';
import {angka} from './data';
import {Kotak} from './halaman';
import {skala, type Kolom, type Rentang} from './hitung';

const JAM = new Intl.DateTimeFormat('id-ID', {hour: '2-digit', minute: '2-digit'});
const TANGGAL = new Intl.DateTimeFormat('id-ID', {day: 'numeric', month: 'short'});
const HARI = new Intl.DateTimeFormat('id-ID', {weekday: 'long', day: 'numeric', month: 'short'});

type Props = {judul: string; ket?: string; aksi?: ReactNode; seri: string[]; data: Kolom[]; rentang: Rentang; kosong: string; tinggi?: number};

/** Stacked columns over time. The arrow keys walk through them as the mouse does, and the same numbers are there as a table. */
export function Grafik({judul, ket, aksi, seri, data, rentang, kosong, tinggi = 200}: Props) {
  const [di, setDi] = useState<number>();
  const [tabel, setTabel] = useState(false);
  const total = data.map(k => k.nilai.reduce((a, b) => a + b, 0));
  const garis = skala(Math.max(...total));
  const puncak = garis.at(-1)!;
  const ada = total.some(n => n > 0);
  const sehari = rentang === '24 jam';
  const pendek = (k: Kolom) => (sehari ? JAM : TANGGAL).format(k.mulai);
  const penuh = (k: Kolom) => (sehari ? `${JAM.format(k.mulai)}–${JAM.format(k.sampai)}` : HARI.format(k.mulai));
  const tiap = Math.ceil(data.length / 8);
  const pilih = di === undefined ? undefined : data[di];

  const tombol = (e: KeyboardEvent) => {
    const ke = {ArrowLeft: (di ?? data.length) - 1, ArrowRight: (di ?? -1) + 1, Home: 0, End: data.length - 1}[e.key];
    if (e.key === 'Escape') setDi(undefined);
    if (ke === undefined) return;
    e.preventDefault();
    setDi(Math.min(data.length - 1, Math.max(0, ke)));
  };
  const rincian = (k: Kolom) => seri.map((s, i) => `${s} ${angka(k.nilai[i])}`).join(', ');

  return (
    <Kotak
      judul={judul}
      ket={ket}
      aksi={
        <HStack gap={2} vAlign="center">
          {aksi}
          {ada && <Button size="sm" variant="ghost" label={tabel ? 'Lihat grafik' : 'Lihat angka'} onClick={() => setTabel(!tabel)} />}
        </HStack>
      }>
      {seri.length > 1 && !tabel && (
        <HStack gap={4} wrap="wrap">
          {seri.map((s, i) => (
            <HStack key={s} gap={2} vAlign="center">
              <span className={`warna seri-${i}`} aria-hidden="true" />
              <Text type="supporting">{s}</Text>
            </HStack>
          ))}
        </HStack>
      )}
      {tabel ? (
        <div className="angka-grafik" tabIndex={0} role="region" aria-label={`Angka ${judul}`} style={{maxBlockSize: tinggi + 60}}>
          <table>
            <thead>
              <tr>
                <th scope="col">Waktu</th>
                {seri.map(s => (
                  <th key={s} scope="col">
                    {s}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.toReversed().map(k => (
                <tr key={k.mulai}>
                  <th scope="row">{penuh(k)}</th>
                  {k.nilai.map((n, i) => (
                    <td key={seri[i]}>{angka(n)}</td>
                  ))}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="grafik" style={{blockSize: tinggi}}>
          {garis.map(g => (
            <div key={g} className="garis" style={{insetBlockEnd: `${(g / puncak) * 100}%`}}>
              <span>{angka(g)}</span>
            </div>
          ))}
          <div className="kolom-kolom" tabIndex={0} role="group" aria-label={`${judul}. Panah kiri dan kanan untuk membaca tiap kolom.`} onKeyDown={tombol} onBlur={() => setDi(undefined)} onPointerLeave={() => setDi(undefined)}>
            {data.map((k, i) => (
              <div key={k.mulai} className={i === di ? 'kolom dipilih' : 'kolom'} onPointerEnter={() => setDi(i)} onPointerDown={() => setDi(i)}>
                <div className="tumpukan" style={{blockSize: `${(total[i] / puncak) * 100}%`}}>
                  {k.nilai.map((n, s) => n > 0 && <div key={s} className={`seri-${s}`} style={{flexGrow: n}} />)}
                </div>
                {i % tiap === 0 && <span className={(i / tiap) % 2 ? 'tanda ganjil' : 'tanda'}>{pendek(k)}</span>}
              </div>
            ))}
          </div>
          {pilih && (
            <div className="keterangan" style={{insetInlineStart: `clamp(80px, ${((di! + 0.5) / data.length) * 100}%, 100% - 80px)`}}>
              <strong>{penuh(pilih)}</strong>
              {seri.map((s, i) => (
                <span key={s}>
                  <span className={`warna seri-${i}`} aria-hidden="true" />
                  {s}
                  <b>{angka(pilih.nilai[i])}</b>
                </span>
              ))}
            </div>
          )}
          {!ada && (
            <div className="grafik-kosong">
              <Text color="secondary">{kosong}</Text>
            </div>
          )}
          <span className="tersembunyi" aria-live="polite">
            {pilih && `${penuh(pilih)}: ${rincian(pilih)}`}
          </span>
        </div>
      )}
    </Kotak>
  );
}

/** Bars side by side with their number, for a ranking or a few fixed kinds. */
export function Batang({data, kosong}: {data: {nama: string; nilai: number; ket?: string; href?: string}[]; kosong: string}) {
  const puncak = Math.max(1, ...data.map(d => d.nilai));
  if (!data.length) return <Text color="secondary">{kosong}</Text>;
  return (
    <ul className="batang">
      {data.map(d => (
        <li key={d.nama}>
          <HStack hAlign="between" gap={3}>
            <span className="kutipan">
              {d.href ? (
                <Link href={d.href} color="primary" isStandalone>
                  {d.nama}
                </Link>
              ) : (
                <Text>{d.nama}</Text>
              )}
            </span>
            <Text hasTabularNumbers weight="semibold">
              {angka(d.nilai)}
            </Text>
          </HStack>
          <div className="rel" aria-hidden="true">
            <div style={{inlineSize: `${(d.nilai / puncak) * 100}%`}} />
          </div>
          {d.ket && (
            <VStack>
              <Text type="supporting" maxLines={2} hasTruncateTooltip={false} className="kutipan">
                {d.ket}
              </Text>
            </VStack>
          )}
        </li>
      ))}
    </ul>
  );
}
