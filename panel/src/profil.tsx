import {useState} from 'react';
import {Avatar} from '@astryxdesign/core/Avatar';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Text} from '@astryxdesign/core/Text';
import {TextInput} from '@astryxdesign/core/TextInput';
import type {Profil} from './simpanan';

const PANJANG = 60;

export function HalamanProfil({profil, simpan}: {profil: Profil; simpan: (p: Partial<Profil>) => void}) {
  const [isian, setIsian] = useState(profil);
  const [tersimpan, setTersimpan] = useState(false);
  const rapi = {nama: isian.nama.trim(), peran: isian.peran.trim()};
  const berubah = rapi.nama !== profil.nama || rapi.peran !== profil.peran;
  const ubah = (p: Partial<Profil>) => {
    setIsian({...isian, ...p});
    setTersimpan(false);
  };
  return (
    <Card maxWidth={560}>
      <form
        onSubmit={e => {
          e.preventDefault();
          if (!berubah) return;
          simpan(rapi);
          setIsian(rapi);
          setTersimpan(true);
        }}>
        <VStack gap={4}>
          <HStack gap={3} vAlign="center">
            <Avatar name={rapi.nama} size={64} tooltip={false} />
            <VStack gap={0.5} style={{minWidth: 0}}>
              <Text weight="semibold" className="kutipan">
                {rapi.nama || 'Belum ada nama'}
              </Text>
              {rapi.peran && (
                <Text type="supporting" className="kutipan">
                  {rapi.peran}
                </Text>
              )}
            </VStack>
          </HStack>
          <Text>Nama dan peran cuma disimpan di browser ini. Khandaq tidak punya login, jadi ini bukan akun, dan tidak ditulis ke catatan auditnya.</Text>
          <TextInput label="Nama" autoComplete="name" value={isian.nama} onChange={v => ubah({nama: v.slice(0, PANJANG)})} />
          <TextInput label="Peran" isOptional description="Misalnya admin server." autoComplete="organization-title" value={isian.peran} onChange={v => ubah({peran: v.slice(0, PANJANG)})} />
          <HStack gap={3} vAlign="center">
            <Button type="submit" variant="primary" label="Simpan" isDisabled={!berubah} />
            <span role="status">{tersimpan && <Text color="secondary">Tersimpan</Text>}</span>
          </HStack>
        </VStack>
      </form>
    </Card>
  );
}
