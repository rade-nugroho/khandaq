import {useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {ChatComposer, ChatMessage, ChatMessageBubble, ChatMessageList} from '@astryxdesign/core/Chat';
import {EmptyState} from '@astryxdesign/core/EmptyState';
import {IconButton} from '@astryxdesign/core/IconButton';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Spinner} from '@astryxdesign/core/Spinner';
import {Text} from '@astryxdesign/core/Text';
import {BrainCircuit, Plus, Trash2} from 'lucide-react';
import {kirim, useData, waktu, type ModelAi} from './data';
import {useSimpanan} from './simpanan';

type Pesan = {dari: 'kamu' | 'ai'; isi: string; ts: number};
type Obrolan = {id: number; pesan: Pesan[]};

const CONTOH = ['Ada apa saja sejak kemarin?', 'Siapa yang paling mencurigakan?', 'Ada yang mungkin salah sasaran?', 'Apa yang perlu aku lakukan hari ini?'];
const MAKS_OBROLAN = 20;
/** Sent along with each question; the server takes no more than 64 KB. */
const MAKS_PESAN = 20;

/** Lives above the page, so that an answer still arrives while another page is open. */
export function useObrolan() {
  const [{daftar}, simpan] = useSimpanan<{daftar: Obrolan[]}>('khandaq-obrolan', {daftar: []});
  const [buka, setBuka] = useState<number>();
  const [tunggu, setTunggu] = useState<number>();
  const [galat, setGalat] = useState<string>();
  const [draf, setDraf] = useState('');
  const kini = daftar.find(o => o.id === buka);

  const tanya = async (isi: string) => {
    const id = kini?.id ?? Date.now();
    const pesan: Pesan[] = [...(kini?.pesan ?? []), {dari: 'kamu', isi, ts: Date.now()}];
    const lain = daftar.filter(o => o.id !== id).slice(0, MAKS_OBROLAN - 1);
    simpan({daftar: [{id, pesan}, ...lain]});
    setBuka(id);
    setDraf('');
    setGalat(undefined);
    setTunggu(id);
    try {
      const r = await kirim<{isi: string}>('/api/tanya', pesan.slice(-MAKS_PESAN));
      simpan({daftar: [{id, pesan: [...pesan, {dari: 'ai', isi: r!.isi, ts: Date.now()}]}, ...lain]});
    } catch (e) {
      // The question goes back into the box, so that it can be sent again.
      simpan({daftar: [...(kini ? [kini] : []), ...lain]});
      setDraf(isi);
      setGalat((e as Error).message);
    }
    setTunggu(undefined);
  };
  const pilih = (id?: number) => {
    setBuka(id);
    setGalat(undefined);
  };
  const hapus = (id: number) => simpan({daftar: daftar.filter(o => o.id !== id)});
  return {daftar, kini, sibuk: tunggu !== undefined, galat, draf, setDraf, tanya, pilih, hapus};
}

export function TanyaAi({daftar, kini, sibuk, galat, draf, setDraf, tanya, pilih, hapus}: ReturnType<typeof useObrolan>) {
  const {data: model} = useData<ModelAi | null>('/api/llm', {jarang: true});
  if (model === undefined) return <Spinner label="Memuat" />;
  if (!model)
    return (
      <Card>
        <EmptyState icon={<BrainCircuit size={32} />} title="Belum ada model AI" description="Isi model kamu sendiri dulu. Setelah itu kamu bisa bertanya apa saja soal keadaan Khandaq di sini." actions={<Button variant="primary" href="#/llm" label="Isi model AI" />} />
      </Card>
    );

  return (
    <div className="obrolan">
      <Card>
        <VStack gap={3}>
          <Button
            variant="primary"
            label="Obrolan baru"
            icon={<Plus size={16} />}
            isDisabled={sibuk}
            onClick={() => pilih()}
          />
          <Text type="supporting">{daftar.length ? `${daftar.length} obrolan, cuma tersimpan di browser ini` : 'Belum ada obrolan'}</Text>
          <ul className="daftar-obrolan">
            {daftar.map(o => (
              <li key={o.id} className={o === kini ? 'dibuka' : undefined}>
                <button type="button" aria-current={o === kini} disabled={sibuk} onClick={() => pilih(o.id)}>
                  <span>{o.pesan[0]?.isi}</span>
                  <small>{waktu(o.id)}</small>
                </button>
                <IconButton size="sm" variant="ghost" label={`Hapus obrolan ${o.pesan[0]?.isi.slice(0, 40)}`} icon={<Trash2 size={14} />} isDisabled={sibuk} onClick={() => hapus(o.id)} />
              </li>
            ))}
          </ul>
        </VStack>
      </Card>
      <Card>
        <div className="percakapan">
          {kini?.pesan.length ? (
            <ChatMessageList>
              {kini.pesan.map(p => (
                <ChatMessage key={p.ts} sender={p.dari === 'ai' ? 'assistant' : 'user'} name={p.dari === 'ai' ? model.model : 'Kamu'}>
                  <ChatMessageBubble metadata={waktu(p.ts)}>
                    {/* Plain text on purpose: an attacker's words may be in it. */}
                    <span className="apa-adanya">{p.isi}</span>
                  </ChatMessageBubble>
                </ChatMessage>
              ))}
              {sibuk && (
                <ChatMessage sender="assistant" name={model.model}>
                  <ChatMessageBubble>
                    <Spinner size="sm" label="Membaca catatan Khandaq" />
                  </ChatMessageBubble>
                </ChatMessage>
              )}
            </ChatMessageList>
          ) : (
            <EmptyState
              icon={<BrainCircuit size={32} />}
              title="Tanya soal Khandaq"
              description={`Dijawab oleh ${model.model} dari catatan 24 jam terakhir. AI cuma membaca, tidak bisa memblokir atau membatalkan apa pun.`}
              actions={
                <HStack gap={2} wrap="wrap" hAlign="center">
                  {CONTOH.map(c => (
                    <Button key={c} size="sm" label={c} onClick={() => tanya(c)} />
                  ))}
                </HStack>
              }
            />
          )}
        </div>
        <VStack gap={2}>
          {galat && <Banner status="error" title="Pertanyaan belum terjawab" description={galat} />}
          <ChatComposer value={draf} onChange={setDraf} isDisabled={sibuk} placeholder="Tulis pertanyaan" onSubmit={v => v.trim() && tanya(v.trim())} />
          <Text type="supporting">AI bisa salah. Cek dulu di halaman Tindakan sebelum memutuskan sesuatu.</Text>
        </VStack>
      </Card>
    </div>
  );
}
