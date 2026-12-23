import {useEffect, useState} from 'react';
import {Background, BaseEdge, Controls, Handle, MarkerType, Position, ReactFlow, getBezierPath, useNodesState, type Edge, type EdgeProps, type Node, type NodeChangeset, type NodeProps, type ReactFlowInstance} from '@xyflow/react';
import '@xyflow/react/dist/style.css';
import {Button} from '@astryxdesign/core/Button';
import {Card} from '@astryxdesign/core/Card';
import {HStack} from '@astryxdesign/core/Layout';
import {SegmentedControl, SegmentedControlItem} from '@astryxdesign/core/SegmentedControl';
import {Text} from '@astryxdesign/core/Text';
import {AKSI, sasaran, type Kejadian, type Rute as DataRute} from './data';
import {Muat, TabelRute} from './halaman';

type Isi = {jenis: 'app' | 'grup' | 'rute' | 'umpan' | 'target'; judul: string; ket: string};
type Simpul = Node<Isi, 'simpul'>;
type Titik = {x: number; y: number};

const CARA: Record<string, string> = {menyentuh: 'mencoba', membaca: 'dapat data', terpancing: 'kena umpan'};
const BERAT = ['menyentuh', 'membaca', 'terpancing'];
const X = {app: 0, grup: 220, rute: 430, target: 860};
const BARIS = 70;
/** shortcut: a map of thousands of routes is unreadable; the table has them all. */
const MAKS_RUTE = 80;
const MAKS_TARGET = 25;

/** The application's routes on the left, whoever Khandaq acted on at the right, and the audit's links between them. */
function susun(rute: DataRute[], riwayat: Kejadian[]) {
  const target = new Map<string, Kejadian>();
  for (const e of riwayat) if (e.op === 'pasang' && e.target && !target.has(e.target) && target.size < MAKS_TARGET) target.set(e.target, e);
  const akhir = new Map(riwayat.map(e => [`${e.op} ${e.id} ${e.target}`, e]));
  const sentuh = new Map<string, Map<string, string>>();
  const umpan = new Set<string>();
  for (const e of riwayat) {
    if (e.op !== 'rute' || !e.target || !target.has(e.target)) continue;
    const m = sentuh.get(e.target) ?? new Map<string, string>();
    sentuh.set(e.target, m);
    for (const r of e.rute ?? []) {
      if (r.cara === 'terpancing') umpan.add(r.rute);
      if (BERAT.indexOf(r.cara) > BERAT.indexOf(m.get(r.rute) ?? '')) m.set(r.rute, r.cara);
    }
  }
  const disentuh = new Set([...sentuh.values()].flatMap(m => [...m.keys()]));
  const tampil = rute
    .toSorted((a, b) => Number(disentuh.has(b.rute)) - Number(disentuh.has(a.rute)) || b.kebiasaan - a.kebiasaan)
    .slice(0, MAKS_RUTE)
    .sort((a, b) => a.rute.localeCompare(b.rute));

  const simpul: Simpul[] = [];
  const garis: Edge[] = [];
  const taruh = (id: string, data: Isi, position: Titik) => simpul.push({id, type: 'simpul', position, data, ariaLabel: `${data.judul}, ${data.ket}`});
  const cabang = (source: string, target: string) => garis.push({id: `${source}>${target}`, source, target, sourceHandle: 'kanan', targetHandle: 'kiri', focusable: false});
  const tinggi = new Map<string, number>();
  let y = 0;

  const kelompok = new Map<string, DataRute[]>();
  for (const r of tampil) {
    const g = `/${r.rute.split('/')[1] ?? ''}`;
    kelompok.set(g, [...(kelompok.get(g) ?? []), r]);
  }
  for (const [g, isi] of kelompok) {
    const awal = y;
    const induk = isi.length > 1 ? `grup:${g}` : 'app';
    for (const r of isi) {
      const akses = r.publik ? 'Publik' : r.perlu_login ? 'Perlu login' : 'Akses belum diketahui';
      taruh(`rute:${r.rute}`, {jenis: 'rute', judul: r.rute, ket: r.kebiasaan ? `${akses} · paling banyak ${r.kebiasaan} data` : akses}, {x: X.rute, y});
      cabang(induk, `rute:${r.rute}`);
      tinggi.set(r.rute, y);
      y += BARIS;
    }
    if (isi.length > 1) {
      taruh(induk, {jenis: 'grup', judul: g, ket: `${isi.length} rute`}, {x: X.grup, y: (awal + y - BARIS) / 2});
      cabang('app', induk);
    }
  }
  taruh('app', {jenis: 'app', judul: 'Aplikasi', ket: `${rute.length} rute dipelajari`}, {x: X.app, y: Math.max(0, y - BARIS) / 2});
  // Decoys hang loose: they are planted, not part of the application.
  for (const u of umpan) {
    taruh(`umpan:${u}`, {jenis: 'umpan', judul: u, ket: 'Umpan'}, {x: X.rute, y});
    tinggi.set(u, y);
    y += BARIS;
  }

  // Next to what they touched, so that few lines cross.
  const pusat = (t: string) => {
    const v = [...(sentuh.get(t)?.keys() ?? [])].flatMap(r => tinggi.get(r) ?? []);
    return v.length ? v.reduce((a, b) => a + b) / v.length : Infinity;
  };
  let bawah = -Infinity;
  for (const [t, e] of [...target].sort((a, b) => pusat(a[0]) - pusat(b[0]) || 0)) {
    const p = pusat(t);
    bawah = Math.max(bawah + BARIS, p === Infinity ? 0 : p);
    const aksi = `${AKSI[e.aksi ?? ''] ?? e.aksi}${e.mode === 'pantau' ? ' (dicatat saja)' : ''}${akhir.has(`batal ${e.id} ${t}`) ? ' · dibatalkan' : akhir.has(`habis ${e.id} ${t}`) ? ' · selesai' : ''}`;
    taruh(`target:${t}`, {jenis: 'target', judul: sasaran(t), ket: sentuh.has(t) ? aksi : `${aksi} · tanpa rute`}, {x: X.target, y: bawah});
    for (const [r, cara] of sentuh.get(t) ?? []) {
      const tujuan = cara === 'terpancing' ? `umpan:${r}` : `rute:${r}`;
      if (tinggi.has(r)) garis.push({id: `${t}>${r}`, type: 'sentuh', source: `target:${t}`, target: tujuan, sourceHandle: 'kiri', targetHandle: 'kanan', label: CARA[cara] ?? cara, className: 'serangan', markerEnd: {type: MarkerType.ArrowClosed}, focusable: false});
    }
  }
  return {simpul, garis};
}

const Simpul = ({data}: NodeProps<Simpul>) => (
  <div className={`simpul ${data.jenis}`} title={`${data.judul}\n${data.ket}`}>
    <Handle id="kiri" type={data.jenis === 'target' ? 'source' : 'target'} position={Position.Left} isConnectable={false} />
    <strong>{data.judul}</strong>
    <span>{data.ket}</span>
    <Handle id="kanan" type={data.jenis === 'app' || data.jenis === 'grup' ? 'source' : 'target'} position={Position.Right} isConnectable={false} />
  </div>
);
const JENIS = {simpul: Simpul};

/** The label sits near the route, where lines from several targets are still apart. */
function Sentuh({sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition, label, markerEnd}: EdgeProps) {
  const [path] = getBezierPath({sourceX, sourceY, targetX, targetY, sourcePosition, targetPosition});
  return <BaseEdge path={path} label={label} labelX={targetX + (sourceX - targetX) * 0.34} labelY={targetY + (sourceY - targetY) * 0.22} markerEnd={markerEnd} />;
}
const GARIS = {sentuh: Sentuh};

/** A big map starts readable and is panned, instead of shrinking until it fits. */
const MUAT = {minZoom: 0.7, maxZoom: 1};

/** Where the user put each node, in this browser only. */
const KUNCI = 'khandaq-peta';
function bacaPosisi(): Record<string, Titik> {
  try {
    const v = Object.entries(JSON.parse(localStorage.getItem(KUNCI) ?? '{}') as Record<string, Titik>);
    return Object.fromEntries(v.filter(([, p]) => Number.isFinite(p?.x) && Number.isFinite(p?.y)));
  } catch {
    return {};
  }
}
function simpanPosisi(p: Record<string, Titik>) {
  try {
    localStorage.setItem(KUNCI, JSON.stringify(p));
  } catch {
    // Blocked or full: the arrangement still holds for this visit.
  }
}

const TEKS = {
  'node.a11yDescription.default': 'Tekan Enter untuk memilih, lalu tombol panah untuk menggeser.',
  'node.a11yDescription.ariaLiveMessage': ({x, y}: {x: number; y: number}) => `Digeser ke ${Math.round(x)}, ${Math.round(y)}`,
  'controls.ariaLabel': 'Atur tampilan peta',
  'controls.zoomIn.ariaLabel': 'Perbesar',
  'controls.zoomOut.ariaLabel': 'Perkecil',
  'controls.fitView.ariaLabel': 'Tampilkan semua',
};

function Peta({rute, riwayat}: {rute: DataRute[]; riwayat: Kejadian[]}) {
  const {simpul, garis} = susun(rute, riwayat);
  const [nodes, setNodes, ubah] = useNodesState<Simpul>([]);
  const [aliran, setAliran] = useState<ReactFlowInstance<Simpul>>();
  const isi = JSON.stringify(simpul);

  // Fresh data must not move a node that is being dragged, so only new ones get a place.
  useEffect(() => {
    const posisi = bacaPosisi();
    setNodes(lama => {
      const ada = new Map(lama.map(n => [n.id, n]));
      return (JSON.parse(isi) as Simpul[]).map(n => ({...ada.get(n.id), ...n, position: ada.get(n.id)?.position ?? posisi[n.id] ?? n.position}));
    });
  }, [isi, setNodes]);

  const geser = (c: NodeChangeset<Simpul>) => {
    const pindah = c.getByType('position').flatMap(x => (x.position && !x.dragging ? [[x.id, x.position] as const] : []));
    ubah(c);
    if (pindah.length) simpanPosisi({...bacaPosisi(), ...Object.fromEntries(pindah)});
  };
  const rapikan = () => {
    simpanPosisi({});
    setNodes(simpul);
    requestAnimationFrame(() => aliran?.fitView({...MUAT, duration: 300}));
  };

  return (
    <Card padding={0}>
      <HStack hAlign="between" vAlign="center" gap={3} wrap="wrap" style={{padding: '12px 16px'}}>
        <Text color="secondary">
          Geser node mana saja, posisinya diingat di browser ini.
          {rute.length > MAKS_RUTE && ` Peta memuat ${MAKS_RUTE} dari ${rute.length} rute, sisanya ada di tabel.`}
        </Text>
        <Button size="sm" label="Rapikan" onClick={rapikan} />
      </HStack>
      <div className="peta">
        <ReactFlow
          nodes={nodes}
          edges={garis}
          nodeTypes={JENIS}
          edgeTypes={GARIS}
          onNodesChange={geser}
          onInit={setAliran}
          nodesConnectable={false}
          deleteKeyCode={null}
          minZoom={0.15}
          maxZoom={1.5}
          fitView
          fitViewOptions={MUAT}
          ariaLabelConfig={TEKS}>
          <Background />
          <Controls showInteractive={false} />
        </ReactFlow>
      </div>
    </Card>
  );
}

export function Rute() {
  const [tampilan, setTampilan] = useState('peta');
  return (
    <>
      <SegmentedControl label="Tampilan rute" value={tampilan} onChange={setTampilan} style={{alignSelf: 'start'}}>
        <SegmentedControlItem value="peta" label="Peta" />
        <SegmentedControlItem value="tabel" label="Tabel" />
      </SegmentedControl>
      <Muat<DataRute[] | null>
        url="/api/rute"
        isi={rute => (tampilan === 'tabel' ? <TabelRute data={rute ?? []} /> : <Muat<Kejadian[]> url="/api/riwayat" isi={riwayat => <Peta rute={rute ?? []} riwayat={riwayat} />} />)}
      />
    </>
  );
}
