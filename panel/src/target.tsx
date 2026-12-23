import {Badge} from '@astryxdesign/core/Badge';
import {Button} from '@astryxdesign/core/Button';
import {Grid} from '@astryxdesign/core/Grid';
import {HStack} from '@astryxdesign/core/Layout';
import {Link} from '@astryxdesign/core/Link';
import {Spinner} from '@astryxdesign/core/Spinner';
import {pixel, proportional} from '@astryxdesign/core/Table';
import {Text} from '@astryxdesign/core/Text';
import {ArrowLeft, Clock, Eye, Gauge, ShieldBan} from 'lucide-react';
import {TabelAi} from './bukti';
import {besar, AKSI, angka, lama, useData, waktu, type Aktif, type Keadaan, type Kejadian, type Lalu, type PanggilanAi} from './data';
import {Kutipan, Kotak, Tabel, Ubin} from './halaman';
import {TabelRiwayat} from './riwayat';

const CARA: Record<string, string> = {menyentuh: 'Mencoba', membaca: 'Mendapat data', terpancing: 'Kena umpan'};

/** Everything that is known about one address, session, account or client. */
export function Target({id, k, batal}: {id: string; k?: Keadaan; batal: (a: Aktif) => void}) {
  const {data: riwayat} = useData<Kejadian[]>('/api/riwayat');
  const {data: lalu} = useData<Lalu>('/api/lalu');
  const {data: ai} = useData<PanggilanAi[]>('/api/ai', {jarang: true});
  if (!k || !riwayat || lalu === undefined) return <Spinner label="Memuat" />;

  const punya = riwayat.filter(e => e.target === id);
  const curiga = lalu?.dicurigai.find(c => c.target === id);
  const aktif = k.status?.aktif.filter(a => a.target === id) ?? [];
  const tentang = (ai ?? []).filter(a => a.target === id);
  const rute = new Map(punya.filter(e => e.op === 'rute').flatMap(e => e.rute ?? []).toReversed().map(r => [r.rute, r]));
  const request = id.startsWith('ip:') ? (lalu?.terakhir ?? []).filter(r => r.ip === id.slice(3)).length : 0;

  return (
    <>
      <HStack>
        <Link href="#/tindakan" isStandalone>
          <HStack gap={1} vAlign="center">
            <ArrowLeft size={14} aria-hidden="true" /> Semua tindakan
          </HStack>
        </Link>
      </HStack>
      <Grid columns={{minWidth: 170, max: 4}} gap={3}>
        <Ubin ikon={<ShieldBan size={16} />} nama="Sekarang" nilai={aktif.map(a => AKSI[a.aksi] ?? a.aksi).join(', ') || 'Bebas'} ket={aktif.length ? `${lama(Math.max(...aktif.map(a => a.sampai)) - k.sekarang)} lagi` : 'Tidak ada tindakan aktif'} />
        <Ubin ikon={<Gauge size={16} />} nama="Skor" nilai={curiga ? angka(curiga.skor) : 'Rendah'} ket={curiga ? 'Mulai 70 diblokir' : 'Tidak masuk daftar dicurigai'} />
        <Ubin ikon={<Clock size={16} />} nama="Terakhir dicatat" nilai={punya[0] ? `${lama(k.sekarang - punya[0].ts)} lalu` : 'Belum pernah'} ket={punya.length ? `Pertama ${waktu(punya.at(-1)!.ts)}` : 'Tidak ada di catatan audit terbaru'} />
        <Ubin ikon={<Eye size={16} />} nama="Request terakhir" nilai={angka(request)} ket="Dari 100 request terbaru" />
      </Grid>
      {curiga && (
        <Kotak judul="Bukti saat ini">
          <Kutipan>{besar(curiga.bukti)}</Kutipan>
        </Kotak>
      )}
      {aktif.length > 0 && (
        <Kotak judul="Kalau ini bukan penyerang" ket="Membatalkan juga menganggap target ini wajar, jadi kecurigaannya kembali ke nol.">
          <HStack gap={2} wrap="wrap">
            {aktif.map(a => (
              <Button key={a.id} label={`Batalkan ${(AKSI[a.aksi] ?? a.aksi).toLowerCase()}`} onClick={() => batal(a)} />
            ))}
          </HStack>
        </Kotak>
      )}
      <TabelRiwayat judul="Yang terjadi pada target ini" data={punya} {...{k, batal}} />
      <Tabel
        judul="Rute yang disentuh"
        kosong="Belum ada rute yang tercatat"
        ketKosong="Rute dicatat saat Khandaq mengambil tindakan."
        kolom={[
          {key: 'rute', header: 'Rute', width: proportional(3, {minWidth: 220}), renderCell: r => <Kutipan kode>{r.rute}</Kutipan>},
          {key: 'cara', header: 'Hasil', width: pixel(160), renderCell: r => (r.cara === 'menyentuh' ? <Text>{CARA[r.cara]}</Text> : <Badge variant={r.cara === 'membaca' ? 'warning' : 'info'} label={CARA[r.cara] ?? r.cara} />)},
        ]}
        data={[...rute.values()]}
        kunci="rute"
      />
      {tentang.length > 0 && <TabelAi judul="Pendapat AI" data={tentang} />}
    </>
  );
}
