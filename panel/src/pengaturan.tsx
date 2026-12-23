import {Card} from '@astryxdesign/core/Card';
import {Heading} from '@astryxdesign/core/Heading';
import {VStack} from '@astryxdesign/core/Layout';
import {MetadataList, MetadataListItem} from '@astryxdesign/core/MetadataList';
import {RadioList, RadioListItem} from '@astryxdesign/core/RadioList';
import {Text} from '@astryxdesign/core/Text';
import {MODE, modeKini, waktu, type Keadaan} from './data';
import {BOLEH, type Atur} from './simpanan';

const TEMA: Record<Atur['tema'], string> = {system: 'Ikut sistem', light: 'Terang', dark: 'Gelap'};

export function HalamanPengaturan({atur, simpan, k}: {atur: Atur; simpan: (a: Partial<Atur>) => void; k?: Keadaan}) {
  return (
    <>
      <Card maxWidth={560}>
        <VStack gap={4}>
          <VStack gap={0.5}>
            <Heading level={2}>Panel ini</Heading>
            <Text type="supporting">Langsung berlaku, dan cuma untuk browser ini.</Text>
          </VStack>
          <RadioList label="Tampilan" value={atur.tema} onChange={(v: string) => simpan({tema: v as Atur['tema']})}>
            {BOLEH.tema.map(t => (
              <RadioListItem key={t} value={t} label={TEMA[t]} />
            ))}
          </RadioList>
          <RadioList
            label="Segarkan data"
            description="Pilih yang lebih jarang kalau SSH tunnel ke server lambat."
            value={String(atur.jeda)}
            onChange={(v: string) => simpan({jeda: Number(v) as Atur['jeda']})}>
            {BOLEH.jeda.map(d => (
              <RadioListItem key={d} value={String(d)} label={`Setiap ${d} detik`} />
            ))}
          </RadioList>
        </VStack>
      </Card>
      <Card maxWidth={560}>
        <VStack gap={4}>
          <Heading level={2}>Khandaq</Heading>
          {k ? (
            <MetadataList>
              <MetadataListItem label="Mode">{MODE[modeKini(k)]}</MetadataListItem>
              <MetadataListItem label="Mulai belajar">{k.mulai_belajar === null ? 'Belum mulai' : waktu(k.mulai_belajar)}</MetadataListItem>
            </MetadataList>
          ) : (
            <Text>Belum ada data dari Khandaq.</Text>
          )}
          <Text type="supporting">
            Pengaturan Khandaq sendiri, seperti mode pantau dan alamat yang dikecualikan, ada di berkas khandaq.json di server. Berkas itu cuma dibaca saat Khandaq mulai, jadi perubahannya baru berlaku setelah Khandaq dijalankan ulang. Panel tidak bisa mengubahnya karena tidak punya login.
          </Text>
        </VStack>
      </Card>
    </>
  );
}
