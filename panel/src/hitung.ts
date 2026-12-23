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

/** A position in a file, as every other tool writes it. */
export const posisi = (n: number) => `0x${n.toString(16).padStart(8, '0')}`;

const cetak = (c: number) => c > 31 && c < 127;

/** For each part of a file, the share of text, low, high and zero bytes. */
export function susunan(b: Uint8Array, bagian: number): number[][] {
  return Array.from({length: Math.ceil(b.length / bagian)}, (_, i) => {
    const p = b.subarray(i * bagian, (i + 1) * bagian);
    const n = [0, 0, 0, 0];
    for (const c of p) n[c === 0 ? 3 : c > 127 ? 2 : cetak(c) || c === 9 || c === 10 || c === 13 ? 0 : 1]++;
    return n.map(x => x / p.length);
  });
}

/** Rows of 16 bytes, each cut in three: before, inside and after the marked bytes. */
export function barisHex(b: Uint8Array, dari: number, banyak: number, tandai: number, n: number) {
  const p = b.subarray(dari, dari + banyak);
  return Array.from({length: Math.ceil(p.length / 16)}, (_, r) => {
    const di = dari + r * 16;
    const isi = [...p.subarray(r * 16, (r + 1) * 16)];
    const a = Math.min(isi.length, Math.max(0, tandai - di));
    const z = Math.max(a, Math.min(isi.length, tandai + n - di));
    const potong = (f: (v: number[]) => string) => [f(isi.slice(0, a)), f(isi.slice(a, z)), f(isi.slice(z))];
    return {di, hex: potong(v => v.map(c => `${c.toString(16).padStart(2, '0')} `).join('')), teks: potong(v => v.map(c => (cetak(c) ? String.fromCharCode(c) : '.')).join(''))};
  });
}

/** Where two files differ, place by place, with only the first places listed. */
export function beda(a: Uint8Array, b: Uint8Array, maks = 1000) {
  const awal: {di: number; n: number}[] = [];
  let [tempat, byte, sama] = [0, 0, true];
  for (let i = 0; i < Math.max(a.length, b.length); i++) {
    if (a[i] === b[i]) {
      sama = true;
      continue;
    }
    byte++;
    if (sama && ++tempat <= maks) awal.push({di: i, n: 0});
    if (tempat <= maks) awal.at(-1)!.n++;
    sama = false;
  }
  return {tempat, byte, awal};
}
