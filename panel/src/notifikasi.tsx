import {useEffect, useRef, useState} from 'react';
import {Banner} from '@astryxdesign/core/Banner';
import {Button} from '@astryxdesign/core/Button';
import {HStack, VStack} from '@astryxdesign/core/Layout';
import {Switch} from '@astryxdesign/core/Switch';
import {Text} from '@astryxdesign/core/Text';
import {AKSI, MODE, modeKini, sasaran, uraikan, type Keadaan} from './data';
import {Kotak} from './halaman';
import type {Atur} from './simpanan';

const ada = 'Notification' in window;
const tampil = (judul: string, isi: string) => ada && Notification.permission === 'granted' && new Notification(judul, {body: isi, tag: judul});

/** Tells the operator about new actions, and when Khandaq stops, while this tab is open. */
export function usePemberitahuan(k: Keadaan | undefined, putus: boolean, nyala: boolean) {
  const lama = useRef<{id: Set<number>; mode: keyof typeof MODE}>(undefined);
  useEffect(() => {
    if (!k) return;
    const aktif = k.status?.aktif ?? [];
    const mode = putus ? 'putus' : modeKini(k);
    const dulu = lama.current;
    lama.current = {id: new Set(aktif.map(a => a.id)), mode};
    if (!dulu || !nyala) return;
    if (mode !== dulu.mode && ['henti', 'putus', 'mati'].includes(mode)) tampil(`Khandaq: ${MODE[mode]}`, mode === 'mati' ? 'Semua tindakan dilepas.' : 'Buka panel untuk memeriksanya.');
    // Switching back on brings the old ones back; that is not news.
    const baru = mode === dulu.mode ? aktif.filter(a => !dulu.id.has(a.id)) : [];
    if (baru.length === 1) tampil(`${AKSI[baru[0].aksi] ?? baru[0].aksi}: ${sasaran(baru[0].target)}`, uraikan(baru[0].alasan).isi);
    else if (baru.length) tampil(`${baru.length} tindakan baru`, baru.map(a => sasaran(a.target)).join(', '));
  }, [k, putus, nyala]);
}

export function Notifikasi({atur, simpan}: {atur: Atur; simpan: (a: Partial<Atur>) => void}) {
  const [izin, setIzin] = useState(ada ? Notification.permission : 'denied');
  const nyala = atur.notif && izin === 'granted';
  return (
    <Kotak judul="Notifikasi browser" ket="Muncul di komputer ini selama tab panel terbuka, walaupun sedang di belakang.">
      <VStack gap={4}>
        {!ada ? (
          <Banner status="warning" title="Browser ini tidak mendukung notifikasi" />
        ) : (
          izin === 'denied' && <Banner status="warning" title="Notifikasi diblokir di browser" description="Izinkan notifikasi untuk halaman ini lewat pengaturan situs di browser, lalu muat ulang." />
        )}
        <Switch
          label="Beri tahu aku"
          description="Saat ada tindakan baru, dan saat Khandaq berhenti, dimatikan, atau tidak bisa dihubungi."
          value={nyala}
          isDisabled={!ada || izin === 'denied'}
          onChange={async v => {
            const i = v && izin === 'default' ? await Notification.requestPermission() : izin;
            setIzin(i);
            simpan({notif: v && i === 'granted'});
          }}
        />
        <HStack>
          <Button label="Kirim contoh" isDisabled={!nyala} onClick={() => tampil('Blokir: Alamat 203.0.113.9', 'Ini cuma contoh. Notifikasi sudah jalan.')} />
        </HStack>
        <Text type="supporting">Belum ada notifikasi ke Telegram, email, atau webhook. Khandaq tidak mengirim apa pun ke luar server selain ke model AI yang kamu isi.</Text>
      </VStack>
    </Kotak>
  );
}
