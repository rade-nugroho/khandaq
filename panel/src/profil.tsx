import {useRef, useState} from 'react';
import {Avatar} from '@astryxdesign/core/Avatar';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {Grid} from '@astryxdesign/core/Grid';
import {Heading} from '@astryxdesign/core/Heading';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {Text} from '@astryxdesign/core/Text';
import {TextArea} from '@astryxdesign/core/TextArea';
import {TextInput} from '@astryxdesign/core/TextInput';
import {waktu} from './data';
import {Kotak} from './halaman';
import type {Jejak, Profil} from './simpanan';

const PANJANG = 60;
const CATATAN = 1000;

/** A small square copy, so that a photo from a phone fits in the browser's storage. */
async function kecilkan(f: File): Promise<string> {
  const g = await createImageBitmap(f);
  const sisi = Math.min(g.width, g.height);
  const c = document.createElement('canvas');
  c.width = c.height = 192;
  c.getContext('2d')!.drawImage(g, (g.width - sisi) / 2, (g.height - sisi) / 2, sisi, sisi, 0, 0, 192, 192);
  return c.toDataURL('image/jpeg', 0.85);
}

export function HalamanProfil({profil, simpan, jejak}: {profil: Profil; simpan: (p: Partial<Profil>) => void; jejak: Jejak}) {
  const [isian, setIsian] = useState(profil);
  const [kabar, setKabar] = useState('');
  const berkas = useRef<HTMLInputElement>(null);
  const rapi = {nama: isian.nama.trim(), peran: isian.peran.trim(), tim: isian.tim.trim(), email: isian.email.trim(), catatan: isian.catatan.trim()};
  const berubah = (Object.keys(rapi) as (keyof typeof rapi)[]).some(k => rapi[k] !== profil[k]);
  const ubah = (p: Partial<Profil>) => {
    setIsian({...isian, ...p});
    setKabar('');
  };
  const pilihFoto = async (f?: File) => {
    if (!f) return;
    try {
      simpan({foto: await kecilkan(f)});
      setKabar('Foto tersimpan');
    } catch {
      setKabar('Foto itu tidak bisa dibuka. Coba berkas JPG atau PNG.');
    }
  };
  return (
    <>
      <Card padding={0}>
        <div className="sampul" aria-hidden="true" />
        <HStack gap={4} vAlign="end" wrap="wrap" className="kepala-profil">
          <Avatar name={profil.nama} src={profil.foto || undefined} size={96} tooltip={false} />
          <VStack gap={0.5} style={{flex: '1 1 200px', minWidth: 0}}>
            <Heading level={2}>{profil.nama || 'Belum ada nama'}</Heading>
            <Text color="secondary" className="kutipan">
              {[profil.peran, profil.tim].filter(Boolean).join(' · ') || 'Isi peran dan tim kamu di bawah'}
            </Text>
          </VStack>
          <HStack gap={2}>
            <input ref={berkas} type="file" accept="image/*" hidden onChange={e => pilihFoto(e.target.files?.[0]).then(() => (e.target.value = ''))} />
            <Button label={profil.foto ? 'Ganti foto' : 'Pasang foto'} onClick={() => berkas.current?.click()} />
            {profil.foto && <Button variant="ghost" label="Hapus foto" onClick={() => simpan({foto: ''})} />}
          </HStack>
        </HStack>
      </Card>

      <div className="dua">
        <Kotak judul="Data diri" ket="Nama dipakai untuk menyapa kamu di dashboard.">
          <form
            onSubmit={e => {
              e.preventDefault();
              if (!berubah) return;
              simpan(rapi);
              setIsian({...isian, ...rapi});
              setKabar('Tersimpan');
            }}>
            <VStack gap={4}>
              <Grid columns={{minWidth: 220, max: 2}} gap={4}>
                <TextInput label="Nama" autoComplete="name" value={isian.nama} onChange={v => ubah({nama: v.slice(0, PANJANG)})} />
                <TextInput label="Peran" isOptional placeholder="Misalnya admin server" autoComplete="organization-title" value={isian.peran} onChange={v => ubah({peran: v.slice(0, PANJANG)})} />
                <TextInput label="Tim" isOptional autoComplete="organization" value={isian.tim} onChange={v => ubah({tim: v.slice(0, PANJANG)})} />
                <TextInput label="Email" isOptional type="email" autoComplete="email" value={isian.email} onChange={v => ubah({email: v.slice(0, 120)})} />
              </Grid>
              <TextArea label="Catatan jaga" isOptional description="Untuk diri sendiri, misalnya hal yang harus dipantau besok." rows={4} maxLength={CATATAN} htmlMaxLength={CATATAN} value={isian.catatan} onChange={catatan => ubah({catatan})} />
              <HStack gap={3} vAlign="center">
                <Button type="submit" variant="primary" label="Simpan" isDisabled={!berubah} />
                <span role="status">{kabar && <Text color="secondary">{kabar}</Text>}</span>
              </HStack>
            </VStack>
          </form>
        </Kotak>
        <VStack gap={4}>
          <Kotak judul="Tentang akun ini">
            <MetadataList>
              <MetadataListItem label="Login">Tidak ada</MetadataListItem>
              <MetadataListItem label="Tersimpan di">Browser ini saja</MetadataListItem>
              <MetadataListItem label="Catatan audit">Tanpa nama</MetadataListItem>
            </MetadataList>
            <Text type="supporting">Siapa pun yang bisa membuka panel ini punya hak yang sama. Aksesnya dijaga oleh SSH ke server, jadi tidak ada sandi yang perlu diganti di sini.</Text>
          </Kotak>
          <Kotak judul="Yang kamu tekan" ket="Dari browser ini, 20 yang terakhir.">
            {jejak.daftar.length ? (
              <ul className="daftar">
                {jejak.daftar.map(j => (
                  <li key={j.ts}>
                    <Text className="kutipan">{j.apa}</Text>
                    <Text type="supporting" display="block">
                      {waktu(j.ts)}
                    </Text>
                  </li>
                ))}
              </ul>
            ) : (
              <Text color="secondary">Belum ada. Tindakan yang kamu batalkan dan tombol darurat yang kamu tekan muncul di sini.</Text>
            )}
          </Kotak>
        </VStack>
      </div>
    </>
  );
}
