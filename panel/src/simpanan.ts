import {useState} from 'react';

/** Allowed values per field. A field not listed here takes any value of its type. */
export const BOLEH = {tema: ['system', 'light', 'dark'], jeda: [2, 5, 15]} as const;

export type Profil = {nama: string; peran: string};
/** `jeda` is the number of seconds between two data refreshes. */
export type Atur = {tema: (typeof BOLEH.tema)[number]; jeda: (typeof BOLEH.jeda)[number]};

export const PROFIL_AWAL: Profil = {nama: '', peran: ''};
export const ATUR_AWAL: Atur = {tema: 'system', jeda: 2};

const sah = (k: string, v: unknown, awal: unknown) => typeof v === typeof awal && ((BOLEH as Record<string, readonly unknown[]>)[k]?.includes(v) ?? true);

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
