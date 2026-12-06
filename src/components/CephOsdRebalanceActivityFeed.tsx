import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Download,
  Lock,
  Pause,
  Play,
  RefreshCw,
  ScrollText,
  Search,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

export type RebalancePhase = 'PEERING' | 'RECOVERING' | 'BACKFILLING' | 'COMPLETED';
type PhaseFilter = 'ALL' | RebalancePhase;

interface OsdRebalanceLogEntry {
  id: string;
  timestampZ: string;
  pgId: string;
  pool: string;
  sourceOsd: string;
  targetOsd: string;
  phase: RebalancePhase;
  objectsMoved: number;
  bytesMovedMb: number;
  rateMBs: number;
  crushEpoch: number;
  wireCrypto: string;
  detail: string;
}

interface CephOsdRebalanceActivityFeedProps {
  clusterKey: string;
  rebalanceSignal: number;
  isStreaming: boolean;
}

const POOLS_BY_CLUSTER: Record<string, string[]> = {
  'telco-5g-ceph': ['cinder-rbd-luks2', 'nova-ephemeral-nvme', 'cephfs_metadata', 'glance-images'],
  'ovh-gra11-ceph': ['cinder-rbd-luks2', 'swift-rgw-buckets', 'nova-ephemeral-nvme', 'glance-images'],
  'airgap-mil-ceph': ['cinder-rbd-luks2', 'barbican-sealed-rbd', 'cephfs_metadata', 'glance-images'],
};

const PG_SUFFIXES = ['3a', '7c', 'b4', '1f', '9e', 'c2', '4d', '8b', 'e0', '5f'];

function createEntry(
  clusterKey: string,
  seq: number,
  epochBase: number,
  phaseOverride?: RebalancePhase,
  offsetSec = 0
): OsdRebalanceLogEntry {
  const prefix =
    clusterKey === 'telco-5g-ceph' ? '12' : clusterKey === 'ovh-gra11-ceph' ? '14' : '18';
  const pools = POOLS_BY_CLUSTER[clusterKey] ?? POOLS_BY_CLUSTER['telco-5g-ceph'];
  const pgId = `${prefix}.${PG_SUFFIXES[seq % PG_SUFFIXES.length]}`;
  const pool = pools[seq % pools.length];
  const srcNum = (seq * 3 + 1) % 12;
  const dstNum = (srcNum + 4 + (seq % 3)) % 12;
  const sourceOsd = `osd.${srcNum}`;
  const targetOsd = `osd.${dstNum}`;

  const phases: RebalancePhase[] = ['PEERING', 'BACKFILLING', 'RECOVERING', 'COMPLETED'];
  const phase = phaseOverride ?? phases[seq % phases.length];
  const objectsMoved =
    phase === 'PEERING'
      ? 0
      : phase === 'COMPLETED'
      ? 1280 + (seq % 7) * 240
      : 180 + (seq % 9) * 145;
  const bytesMovedMb =
    phase === 'PEERING'
      ? 0
      : Number((objectsMoved * (0.42 + (seq % 4) * 0.11)).toFixed(1));
  const rateMBs = phase === 'PEERING' ? 0 : 120 + (seq % 6) * 48;
  const crushEpoch = epochBase + Math.floor(seq / 3);

  const detailByPhase: Record<RebalancePhase, string> = {
    PEERING: `Primary ${sourceOsd} negotiated authoritative PG log epoch e${crushEpoch} with ${targetOsd}; mClock backfill reservation granted`,
    BACKFILLING: `Streaming ${objectsMoved.toLocaleString()} misplaced objects (${bytesMovedMb} MB) via upmap target ${targetOsd}`,
    RECOVERING: `Replaying degraded shards from ${sourceOsd} → ${targetOsd} (${rateMBs} MB/s) under client-QoS cap`,
    COMPLETED: `Acting set converged on ${targetOsd}; PG ${pgId} promoted to active+clean with CRC32C & SHA-256 scrub verified`,
  };

  return {
    id: `reb-${clusterKey}-${seq}-${Date.now()}-${Math.random().toString(36).slice(2, 6)}`,
    timestampZ: formatZuluTime(new Date(Date.now() - offsetSec * 1000)),
    pgId,
    pool,
    sourceOsd,
    targetOsd,
    phase,
    objectsMoved,
    bytesMovedMb,
    rateMBs,
    crushEpoch,
    wireCrypto: 'msgr2-secure · AES-128-GCM',
    detail: detailByPhase[phase],
  };
}

function buildSeedFeed(clusterKey: string): OsdRebalanceLogEntry[] {
  const epochBase = clusterKey === 'telco-5g-ceph' ? 1842 : clusterKey === 'ovh-gra11-ceph' ? 2410 : 1190;
  const seedPhases: RebalancePhase[] = [
    'BACKFILLING',
    'RECOVERING',
    'PEERING',
    'BACKFILLING',
    'COMPLETED',
    'RECOVERING',
    'PEERING',
    'COMPLETED',
    'BACKFILLING',
    'COMPLETED',
  ];
  return seedPhases.map((phase, idx) => createEntry(clusterKey, idx + 1, epochBase, phase, idx * 9));
}

export const CephOsdRebalanceActivityFeed: React.FC<CephOsdRebalanceActivityFeedProps> = ({
  clusterKey,
  rebalanceSignal,
  isStreaming,
}) => {
  const [entries, setEntries] = useState<OsdRebalanceLogEntry[]>(() => buildSeedFeed(clusterKey));
  const [phaseFilter, setPhaseFilter] = useState<PhaseFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [feedPaused, setFeedPaused] = useState(false);
  const seqRef = useRef(11);
  const lastSignalRef = useRef(rebalanceSignal);

  const epochBase =
    clusterKey === 'telco-5g-ceph' ? 1842 : clusterKey === 'ovh-gra11-ceph' ? 2410 : 1190;

  // Reset feed when switching Ceph clusters
  useEffect(() => {
    seqRef.current = 11;
    setEntries(buildSeedFeed(clusterKey));
  }, [clusterKey]);

  // Inject immediate PG migration burst when parent triggers CRUSH Rebalance
  useEffect(() => {
    if (rebalanceSignal === lastSignalRef.current) return;
    lastSignalRef.current = rebalanceSignal;
    const burst: OsdRebalanceLogEntry[] = [
      createEntry(clusterKey, seqRef.current++, epochBase + 4, 'PEERING', 0),
      createEntry(clusterKey, seqRef.current++, epochBase + 4, 'BACKFILLING', 0),
      createEntry(clusterKey, seqRef.current++, epochBase + 4, 'RECOVERING', 0),
    ];
    setEntries((prev) => [...burst, ...prev].slice(0, 60));
  }, [rebalanceSignal, clusterKey, epochBase]);

  // Live streaming PG migration feed
  useEffect(() => {
    if (!isStreaming || feedPaused) return;
    const timer = window.setInterval(() => {
      const next = createEntry(clusterKey, seqRef.current++, epochBase);
      setEntries((prev) => [next, ...prev].slice(0, 60));
    }, 3600);
    return () => window.clearInterval(timer);
  }, [isStreaming, feedPaused, clusterKey, epochBase]);

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return entries.filter((item) => {
      if (phaseFilter !== 'ALL' && item.phase !== phaseFilter) return false;
      if (!q) return true;
      return (
        item.pgId.toLowerCase().includes(q) ||
        item.pool.toLowerCase().includes(q) ||
        item.sourceOsd.toLowerCase().includes(q) ||
        item.targetOsd.toLowerCase().includes(q) ||
        item.detail.toLowerCase().includes(q)
      );
    });
  }, [entries, phaseFilter, searchQuery]);

  const phaseCounts = useMemo(() => {
    return entries.reduce(
      (acc, e) => {
        acc[e.phase] += 1;
        return acc;
      },
      { PEERING: 0, RECOVERING: 0, BACKFILLING: 0, COMPLETED: 0 } as Record<RebalancePhase, number>
    );
  }, [entries]);

  const totalMovedGb = useMemo(
    () => (entries.reduce((sum, e) => sum + e.bytesMovedMb, 0) / 1024).toFixed(2),
    [entries]
  );

  const handleInjectBurst = () => {
    const burst = [
      createEntry(clusterKey, seqRef.current++, epochBase + 2, 'PEERING', 0),
      createEntry(clusterKey, seqRef.current++, epochBase + 2, 'BACKFILLING', 0),
    ];
    setEntries((prev) => [...burst, ...prev].slice(0, 60));
  };

  const handleExportNdjson = () => {
    const ndjson = filteredEntries.map((row) => JSON.stringify(row)).join('\n');
    const blob = new Blob([ndjson], { type: 'application/x-ndjson' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ceph-osd-rebalance-${clusterKey}-${new Date().toISOString().slice(0, 19).replace(/:/g, '-')}.ndjson`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  const phaseTextStyle = (phase: RebalancePhase) => {
    switch (phase) {
      case 'PEERING':
        return 'text-violet-300 font-semibold';
      case 'RECOVERING':
        return 'text-amber-300 font-semibold';
      case 'BACKFILLING':
        return 'text-cyan-300 font-semibold';
      case 'COMPLETED':
        return 'text-emerald-300 font-semibold';
    }
  };

  return (
    <div className="pt-5 border-t border-slate-800 space-y-3.5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={feedPaused || !isStreaming ? 'text-amber-300 font-semibold' : 'text-emerald-300 font-semibold'}>
              {feedPaused || !isStreaming ? 'Stream Paused' : 'Live PG Migration Feed'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{entries.length} Events Buffered</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{totalMovedGb} GB Migrated</span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1 text-cyan-300">
              <Lock className="w-3 h-3" />
              <span>msgr2 Secure Mode (AES-128-GCM)</span>
            </span>
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <ScrollText className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>OSD Rebalance Activity — Granular PG Migration Log Feed</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setFeedPaused((p) => !p)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {feedPaused ? <Play className="w-3 h-3 text-emerald-400" /> : <Pause className="w-3 h-3 text-amber-400" />}
            <span>{feedPaused ? 'Resume Feed' : 'Pause Feed'}</span>
          </button>

          <button
            type="button"
            onClick={handleInjectBurst}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-3 h-3 text-cyan-400" />
            <span>Simulate PG Move</span>
          </button>

          <button
            type="button"
            onClick={handleExportNdjson}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3 h-3 text-slate-400" />
            <span>Export NDJSON</span>
          </button>
        </div>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
        <div
          role="group"
          aria-label="Filter OSD rebalance activity by PG phase"
          className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          {(
            [
              { id: 'ALL', label: `All (${entries.length})` },
              { id: 'PEERING', label: `Peering (${phaseCounts.PEERING})` },
              { id: 'RECOVERING', label: `Recovering (${phaseCounts.RECOVERING})` },
              { id: 'BACKFILLING', label: `Backfilling (${phaseCounts.BACKFILLING})` },
              { id: 'COMPLETED', label: `Completed (${phaseCounts.COMPLETED})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setPhaseFilter(tab.id)}
              className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                phaseFilter === tab.id
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-64">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter PG, OSD, or pool..."
            aria-label="Filter OSD rebalance activity by PG ID, OSD, or pool"
            className="w-full pl-8 pr-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs font-mono text-slate-200 placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Scrollable Activity Feed */}
      <div className="rounded-lg bg-slate-950/70 border border-slate-800 overflow-hidden">
        <div className="max-h-[260px] overflow-y-auto divide-y divide-slate-800/75 font-mono text-[11.5px]">
          {filteredEntries.length === 0 ? (
            <div className="py-8 px-4 text-center space-y-2">
              <div className="text-xs text-slate-300 font-sans">
                No PG migration entries match the active filter.
              </div>
              <button
                type="button"
                onClick={() => {
                  setPhaseFilter('ALL');
                  setSearchQuery('');
                }}
                className="px-3 py-1 rounded-md bg-slate-800 hover:bg-slate-700 text-[11px] text-cyan-200 cursor-pointer"
              >
                Reset Filters
              </button>
            </div>
          ) : (
            filteredEntries.map((row) => (
              <div
                key={row.id}
                className="px-3.5 py-2.5 hover:bg-slate-900/80 transition-colors grid grid-cols-1 xl:grid-cols-12 gap-2 items-center"
              >
                <div className="xl:col-span-3 flex flex-wrap items-center gap-2">
                  <span className="text-slate-500 tabular-nums">{row.timestampZ}</span>
                  <span className="text-slate-100 font-bold tabular-nums">pg {row.pgId}</span>
                  <span className={phaseTextStyle(row.phase)}>{row.phase}</span>
                </div>

                <div className="xl:col-span-3 flex items-center gap-1.5 text-slate-200 tabular-nums">
                  <span className="text-amber-200">{row.sourceOsd}</span>
                  <ArrowRight className="w-3 h-3 text-slate-500 shrink-0" />
                  <span className="text-emerald-300">{row.targetOsd}</span>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-400 truncate">{row.pool}</span>
                </div>

                <div className="xl:col-span-4 text-slate-400 font-sans text-[11.5px] leading-snug">
                  {row.detail}
                </div>

                <div className="xl:col-span-2 flex xl:justify-end items-center gap-2 text-[11px] text-slate-400 tabular-nums">
                  {row.bytesMovedMb > 0 ? (
                    <span className="text-slate-200">{row.bytesMovedMb.toFixed(1)} MB</span>
                  ) : (
                    <span>e{row.crushEpoch}</span>
                  )}
                  <span className="text-slate-600">·</span>
                  <span>{row.rateMBs > 0 ? `${row.rateMBs} MB/s` : 'Quorum Sync'}</span>
                </div>
              </div>
            ))
          )}
        </div>
      </div>
    </div>
  );
};
