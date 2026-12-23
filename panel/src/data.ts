import {createContext, use, useEffect, useState} from 'react';

export type Aktif = {id: number; aksi: string; target: string; alasan?: string; sampai: number};

export type Keadaan = {
  /** The server's clock. Through a tunnel, this browser's may differ. */
  sekarang: number;
  tombol_mati: boolean;
  mulai_belajar: number | null;
  status: {ts: number; mode: 'mati' | 'pantau' | 'tahan'; aktif: Aktif[]; baris_log_tanpa_id: number} | null;
};

export const MODE = {tahan: 'Menahan', pantau: 'Memantau', mati: 'Dimatikan', henti: 'Tidak jalan', putus: 'Terputus'};

/** Khandaq rewrites status.json every second; five silent ones mean it stopped. */
export const modeKini = (k?: Keadaan): keyof typeof MODE => (!k?.status || k.sekarang - k.status.ts > 5000 ? 'henti' : k.status.mode);

export type Kejadian = {
  ts: number;
  op: string;
  id?: number;
  sampai?: number;
  /** On `op: "rute"`: what the target had touched when it was acted on. */
  rute?: {rute: string; cara: string}[];
  aksi?: string;
  target?: string;
  oleh?: string;
  alasan?: string;
  sebab?: string;
  mode?: string;
};

export type Kasus = {
  kasus: number;
  mulai: number;
  selesai: number;
  langkah: number;
  jumlah_alamat: number;
  waktu: {jeda_tengah_ms: number};
  urutan: string[];
  perencana: {patuh_retry_after_persen: number | null; memakai_kunci_umpan: boolean};
  bahasa: string[];
};

export type Rute = {rute: string; perlu_login: boolean; publik: boolean; kebiasaan: number};

/** The page says this once at the top, so the parts below stay quiet about it. */
export const PUTUS = 'Panel tidak menjawab.';

async function minta(url: string, method = 'GET') {
  // Without a limit, a stalled tunnel would leave old data on screen as if live.
  const r = await fetch(url, {method, signal: AbortSignal.timeout(5000)}).catch(() => {
    throw new Error(PUTUS);
  });
  if (!r.ok) throw new Error((await r.text()) || `HTTP ${r.status}`);
  return r;
}

/** Milliseconds between two refreshes, from the settings page. */
export const Jeda = createContext(2000);

/** Keeps the last good data next to an error, so the page can say it is old. */
export function useData<T>(url: string) {
  const jeda = use(Jeda);
  const [hasil, setHasil] = useState<{data?: T; galat?: string}>({});
  const [putaran, setPutaran] = useState(0);
  useEffect(() => {
    let selesai = false;
    let jam: ReturnType<typeof setTimeout>;
    const ambil = async () => {
      try {
        const data = await (await minta(url)).json();
        if (!selesai) setHasil({data});
      } catch (e) {
        if (!selesai) setHasil(h => ({...h, galat: (e as Error).message}));
      }
      if (!selesai) jam = setTimeout(ambil, jeda);
    };
    ambil();
    return () => {
      selesai = true;
      clearTimeout(jam);
    };
  }, [url, jeda, putaran]);
  return {...hasil, segarkan: () => setPutaran(n => n + 1)};
}

/** Khandaq looks for its switch files once a second, so wait for it to act. */
export async function tekan(url: string) {
  await minta(url, 'POST');
  await new Promise(r => setTimeout(r, 1500));
}

const WAKTU = new Intl.DateTimeFormat('id-ID', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'});
export const waktu = (ms: number) => WAKTU.format(ms);

export function lama(ms: number) {
  const dtk = Math.max(0, Math.round(ms / 1000));
  if (dtk < 60) return `${dtk} dtk`;
  const mnt = Math.round(dtk / 60);
  return mnt < 60 ? `${mnt} mnt` : `${Math.floor(mnt / 60)} jam ${mnt % 60} mnt`;
}

export const AKSI: Record<string, string> = {lambat: 'Lambat', blokir: 'Blokir', cabut_sesi: 'Cabut sesi', isolasi: 'Isolasi'};

const SASARAN: Record<string, string> = {ip: 'Alamat', akun: 'Akun', sesi: 'Sesi', sidik: 'Klien', container: 'Container'};
/** "ip:203.0.113.9" as a person would say it. */
export function sasaran(target: string) {
  const i = target.indexOf(':');
  const jenis = SASARAN[target.slice(0, i)];
  return jenis ? `${jenis} ${target.slice(i + 1)}` : target;
}

/** "skor 70: menebak sandi" in two parts, the reason as a sentence. */
export function uraikan(alasan = '') {
  const [, skor, isi] = /^skor (\d+): (.*)$/s.exec(alasan) ?? [undefined, undefined, alasan];
  return {skor, isi: isi.charAt(0).toUpperCase() + isi.slice(1)};
}
