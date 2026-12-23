import {createContext, use, useEffect, useState} from 'react';

export type Aktif = {id: number; aksi: string; target: string; alasan?: string; sampai: number};

export type Keadaan = {
  /** The server's clock. Through a tunnel, this browser's may differ. */
  sekarang: number;
  tombol_mati: boolean;
  mulai_belajar: number | null;
  status: {ts: number; mode: 'mati' | 'pantau' | 'tahan'; aktif: Aktif[]; baris_log_tanpa_id: number; ai?: ModelAi | {galat: string} | null} | null;
};

export type ModelAi = {format: 'anthropic' | 'openai'; url: string; model: string; ada_kunci: boolean; dari_panel?: boolean};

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
  model?: string;
  d3fend?: string;
  perintah_belum_dijalankan?: string[];
};

/** Counts of one hour. A count that stayed at zero is left out. */
export type Jam = {mulai: number} & Partial<Record<'diteruskan' | 'diperlambat' | 'diumpan' | 'ditolak' | '2xx' | '3xx' | '4xx' | '5xx' | 'lambat' | 'blokir' | 'cabut_sesi' | 'isolasi', number>>;
export type Dicurigai = {target: string; skor: number; bukti: string};
export type Permintaan = {ts: number; ip: string; cara: string; jalur: string; hasil: number | string};
export type Sumber = {berkas: string; baris: number; terakhir: number | null; galat: string | null};
export type Lalu = {jam: Jam; terakhir: Permintaan[]; sumber: Sumber[]; dicurigai: Dicurigai[]} | null;

export type PanggilanAi = {ts: number; jenis: string; model: string; ms: number; masuk: number; keluar: number; target?: string; dikirim?: string; mencurigakan?: boolean; alasan?: string; galat?: string};

export type Info = {
  versi: string;
  mulai: number;
  konfig: {dengar: string; gerbang: boolean; proxy: string[]; cookie_sesi: string[]; umpan: string[]; ip_dikecualikan: string[]; isolasi_boleh: string[]; blokir_per_10_menit: number};
  aturan: {nama: string; nilai: number; bawaan: number; minimum: number}[];
} | null;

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

async function minta(url: string, method = 'GET', body?: string | Blob, batas = 5000) {
  // Without a limit, a stalled tunnel would leave old data on screen as if live.
  const r = await fetch(url, {method, body, signal: AbortSignal.timeout(batas)}).catch(() => {
    throw new Error(PUTUS);
  });
  if (!r.ok) throw new Error((await r.text()) || `HTTP ${r.status}`);
  return r;
}

/** Milliseconds between two refreshes, from the settings page. */
export const Jeda = createContext(2000);

/** `jarang`: this data changes by the hour, or only when the operator changes it. */
type Pilihan = {jarang?: boolean};

/** Keeps the last good data next to an error, so the page can say it is old. */
export function useData<T>(url: string, {jarang}: Pilihan = {}) {
  const jeda = Math.max(use(Jeda), jarang ? 15_000 : 0);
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

/** Sends something and hands back the answer. A model may take 90 seconds. */
export async function kirim<T>(url: string, isi?: unknown): Promise<T | undefined> {
  const t = await (await minta(url, 'POST', isi === undefined ? undefined : JSON.stringify(isi), 100_000)).text();
  return t ? JSON.parse(t) : undefined;
}

/** Sends a name or a pattern on the first line and what it is about below it. */
export async function kirimByte<T>(url: string, kepala: string, isi: BlobPart): Promise<T> {
  return (await minta(url, 'POST', new Blob([kepala.replaceAll('\n', ' '), '\n', isi]), 100_000)).json();
}

const WAKTU = new Intl.DateTimeFormat('id-ID', {day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', second: '2-digit'});
export const waktu = (ms: number) => WAKTU.format(ms);

export function lama(ms: number) {
  const dtk = Math.max(0, Math.round(ms / 1000));
  if (dtk < 60) return `${dtk} dtk`;
  const mnt = Math.round(dtk / 60);
  return mnt < 60 ? `${mnt} mnt` : `${Math.floor(mnt / 60)} jam ${mnt % 60} mnt`;
}

export const angka = (n: number) => n.toLocaleString('id-ID');

const UKURAN = new Intl.NumberFormat('id-ID', {maximumFractionDigits: 1});
export const ukuran = (n: number) => (n < 1024 ? `${n} B` : n < 1024 ** 2 ? `${UKURAN.format(n / 1024)} KB` : `${UKURAN.format(n / 1024 ** 2)} MB`);

export const jumlah = (jam: Jam[], ...kunci: (keyof Jam)[]) => jam.reduce((n, j) => n + kunci.reduce((m, k) => m + (j[k] ?? 0), 0), 0);

export const HARI = 86_400_000;

/** The running hour and the finished ones after `sejak`, newest first. */
export const sejakJam = (lalu: Lalu | undefined, jam: Jam[] | undefined, sejak: number) => [...(lalu ? [lalu.jam] : []), ...(jam ?? []).filter(j => j.mulai !== lalu?.jam.mulai)].filter(j => j.mulai > sejak);

/** "Banyak path 404 berbeda (25), mencari file rahasia" as separate reasons. */
export const pecahAlasan = (alasan?: string) =>
  uraikan(alasan)
    .isi.replace(/ \([^)]*\)/g, '')
    .split(', ')
    .filter(Boolean)
    .map(besar);

export const besar = (s: string) => s.charAt(0).toUpperCase() + s.slice(1);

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
  return {skor, isi: besar(isi)};
}

/** Where everything known about one target is shown. */
export const keTarget = (target: string) => `#/target/${encodeURIComponent(target)}`;
