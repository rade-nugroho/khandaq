import {createContext, useState} from 'react';

/** Allowed values per field. A field not listed here takes any value of its type. */
export const BOLEH = {tema: ['system', 'light', 'dark'], jeda: [2, 5, 15], awal: ['dashboard', 'tindakan', 'riwayat', 'lalu-lintas'], padat: ['compact', 'balanced', 'spacious'], baris: [10, 20, 50]} as const;

export type Profil = {nama: string; peran: string; tim: string; email: string; catatan: string; foto: string};
export type Atur = {
  tema: (typeof BOLEH.tema)[number];
  /** Seconds between two data refreshes. */
  jeda: (typeof BOLEH.jeda)[number];
  /** The page that opens when the address names none. */
  awal: (typeof BOLEH.awal)[number];
  padat: (typeof BOLEH.padat)[number];
  /** Rows per page in a table. */
  baris: (typeof BOLEH.baris)[number];
  /** The sidebar shows icons only. */
  lipat: boolean;
  notif: boolean;
};
/** What was pressed on this browser, newest first. */
export type Jejak = {daftar: {ts: number; apa: string}[]};

export const PROFIL_AWAL: Profil = {nama: '', peran: '', tim: '', email: '', catatan: '', foto: ''};
export const ATUR_AWAL: Atur = {tema: 'system', jeda: 2, awal: 'dashboard', padat: 'compact', baris: 20, lipat: false, notif: false};
export const JEJAK_AWAL: Jejak = {daftar: []};

export const Pilihan = createContext(ATUR_AWAL);

const sah = (k: string, v: unknown, awal: unknown) => typeof v === typeof awal && Array.isArray(v) === Array.isArray(awal) && ((BOLEH as Record<string, readonly unknown[]>)[k]?.includes(v) ?? true);

function baca<T extends object>(kunci: string, awal: T): T {
  try {
    const s = JSON.parse(localStorage.getItem(kunci) ?? '{}');
    return Object.fromEntries(Object.entries(awal).map(([k, v]) => [k, sah(k, s[k], v) ? s[k] : v])) as T;
  } catch {
    return awal;
  }
}

/** An object kept in localStorage. Where the browser refuses that, it lasts until the page is closed. */
export function useSimpanan<T extends object>(kunci: string, awal: T): [T, (baru: Partial<T>) => void] {
  const [nilai, setNilai] = useState(() => baca(kunci, awal));
  const simpan = (baru: Partial<T>) => {
    const n = {...nilai, ...baru};
    setNilai(n);
    try {
      localStorage.setItem(kunci, JSON.stringify(n));
    } catch {
      // Blocked or full: the choice still holds for this visit.
    }
  };
  return [nilai, simpan];
}
