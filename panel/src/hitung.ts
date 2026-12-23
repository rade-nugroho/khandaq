import {jumlah, type Jam} from './data.ts';

/** Round steps for an axis from zero: at most four, never a fraction of a request. */
export function skala(puncak: number): number[] {
  const kasar = Math.max(1, puncak / 4);
  const pangkat = 10 ** Math.floor(Math.log10(kasar));
  const langkah = [1, 2, 5, 10].map(n => n * pangkat).find(n => n >= kasar)!;
  return Array.from({length: Math.max(1, Math.ceil(puncak / langkah)) + 1}, (_, i) => i * langkah);
}

export const RENTANG = {'24 jam': 24, '7 hari': 7, '30 hari': 30} as const;
export type Rentang = keyof typeof RENTANG;

export type Kolom = {mulai: number; sampai: number; nilai: number[]};

/** One column per hour for a day, per calendar day for longer. Quiet ones stay, as zero. */
export function kolomkan(jam: Jam[], rentang: Rentang, now: number, kunci: (keyof Jam)[]): Kolom[] {
  const n = RENTANG[rentang];
  const mulai = (mundur: number) => {
    const d = new Date(now);
    return rentang === '24 jam' ? d.setMinutes(0, 0, 0) - mundur * 3_600_000 : new Date(d.getFullYear(), d.getMonth(), d.getDate() - mundur).getTime();
  };
  return Array.from({length: n}, (_, i) => {
    const [a, b] = [mulai(n - 1 - i), mulai(n - 2 - i)];
    const isi = jam.filter(j => j.mulai >= a && j.mulai < b);
    return {mulai: a, sampai: b, nilai: kunci.map(k => jumlah(isi, k))};
  });
}

/** The most frequent values first. */
export function terbanyak(v: string[], n: number) {
  const m = new Map<string, number>();
  for (const x of v) m.set(x, (m.get(x) ?? 0) + 1);
  return [...m].sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0])).slice(0, n).map(([nama, nilai]) => ({nama, nilai}));
}
