import assert from 'node:assert/strict';
import test from 'node:test';
import {pecahAlasan, sejakJam, type Lalu} from './src/data.ts';
import {kolomkan, skala, terbanyak} from './src/hitung.ts';

const JAM = 3_600_000;

test('an axis has few, whole, round steps that reach the highest column', () => {
  assert.deepEqual(skala(0), [0, 1]);
  assert.deepEqual(skala(3), [0, 1, 2, 3]);
  assert.deepEqual(skala(87), [0, 50, 100]);
  for (let n = 1; n < 3000; n += 7) {
    const s = skala(n);
    assert.ok(s.at(-1)! >= n && s.length <= 5 && s.every(Number.isInteger), `${n}: ${s}`);
  }
});

test('every hour lands in exactly one column, and quiet ones stay', () => {
  const now = new Date(2026, 11, 23, 9, 30).getTime();
  const ini = new Date(2026, 11, 23, 9).getTime();
  const lalu = {jam: {mulai: ini, ditolak: 1}, terakhir: [], sumber: [], dicurigai: []} as Lalu;
  // The running hour may be on both sides for a moment.
  const jam = sejakJam(lalu, [{mulai: ini, ditolak: 1}, {mulai: ini - 10 * JAM, ditolak: 2}, {mulai: ini - 24 * JAM, ditolak: 4}], 0);
  const sehari = kolomkan(jam, '24 jam', now, ['ditolak']);
  assert.deepEqual([sehari.length, sehari[23].nilai, sehari[13].nilai, sehari[0].nilai], [24, [1], [2], [0]]);
  const seminggu = kolomkan(jam, '7 hari', now, ['ditolak']);
  assert.deepEqual(seminggu.slice(-3).map(k => k.nilai[0]), [0, 6, 1]);
});

test('reasons are split without the details an attacker may have written', () => {
  const v = pecahAlasan('skor 70: menebak sandi satu akun (akun a, b), payload serangan');
  assert.deepEqual(v, ['Menebak sandi satu akun', 'Payload serangan']);
  assert.deepEqual(terbanyak([...v, 'Payload serangan'], 1), [{nama: 'Payload serangan', nilai: 2}]);
});
