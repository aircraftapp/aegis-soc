import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Flame,
  HardDrive,
  RefreshCw,
  Wrench,
  Zap,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

export interface CephOsdHeatmapInput {
  id: string;
  host: string;
  rack: string;
  pool: string;
  deviceClass: 'NVMe' | 'SSD';
  utilizationPct: number;
  iops: number;
  status: 'up+in' | 'nearfull';
}

type LatencyMetricMode = 'rebalanceWaitMs' | 'applyWaitMs' | 'commitWaitMs' | 'p99WaitMs';

interface OsdLatencyCell extends CephOsdHeatmapInput {
  rebalanceWaitMs: number;
  recoveryDeltaMs: number;
  backfillingPgs: number;
  applyWaitMs: number;
  commitWaitMs: number;
  p99WaitMs: number;
  queueDepth: number;
  mclockProfile: 'balanced' | 'high_client_ops' | 'high_recovery_ops';
  bottleneckLevel: 'OPTIMAL' | 'ELEVATED' | 'BOTTLENECK';
  updatedAtZ: string;
}

interface CephOsdLatencyHeatmapPanelProps {
  clusterKey: string;
  osds: CephOsdHeatmapInput[];
  skewSimulated: boolean;
  isStreaming: boolean;
  rebalanceActive?: boolean;
  rebalanceProgressPct?: number;
  inFlightPgs?: number;
  rebalanceSignal?: number;
}

function classifyLatency(ms: number): 'OPTIMAL' | 'ELEVATED' | 'BOTTLENECK' {
  if (ms >= 7.5) return 'BOTTLENECK';
  if (ms >= 3.5) return 'ELEVATED';
  return 'OPTIMAL';
}

function getHeatmapCellStyle(ms: number, selected: boolean): string {
  const ring = selected ? 'ring-2 ring-cyan-400 ring-offset-1 ring-offset-slate-950' : '';
  if (ms >= 10.0) {
    return `bg-rose-500/35 border-rose-500/80 text-rose-100 ${ring}`;
  }
  if (ms >= 7.5) {
    return `bg-rose-500/22 border-rose-500/60 text-rose-100 ${ring}`;
  }
  if (ms >= 4.5) {
    return `bg-amber-500/24 border-amber-500/60 text-amber-100 ${ring}`;
  }
  if (ms >= 2.5) {
    return `bg-cyan-500/18 border-cyan-500/45 text-cyan-100 ${ring}`;
  }
  return `bg-emerald-500/16 border-emerald-500/40 text-emerald-100 ${ring}`;
}

function buildLatencyGrid(
  osds: CephOsdHeatmapInput[],
  clusterKey: string,
  skewSimulated: boolean,
  hotspotOsdId: string | null,
  throttledIds: string[],
  rebalanceActive: boolean,
  rebalanceSpike: boolean
): OsdLatencyCell[] {
  const clusterBase =
    clusterKey === 'telco-5g-ceph' ? 0.85 : clusterKey === 'ovh-gra11-ceph' ? 1.25 : 0.72;
  const nowZ = formatZuluTime();

  return osds.map((osd, idx) => {
    const isSsd = osd.deviceClass === 'SSD';
    const isNearfull = osd.utilizationPct >= 80;
    const isHotspot = hotspotOsdId === osd.id || (skewSimulated && (idx === 2 || idx === 7));
    const isThrottled = throttledIds.includes(osd.id);

    const isBackfillTarget =
      isHotspot ||
      (rebalanceActive && (idx % 3 === 1 || idx === 7)) ||
      (rebalanceSpike && (idx === 1 || idx === 5 || idx === 7 || idx === 10));

    const backfillingPgs = isThrottled
      ? Math.max(0, isBackfillTarget ? 1 : 0)
      : isHotspot
      ? 6 + (idx % 4)
      : isBackfillTarget
      ? 3 + (idx % 3)
      : rebalanceActive
      ? 1 + (idx % 2)
      : 0;

    const baseApply =
      clusterBase +
      (isSsd ? 1.45 : 0.2) +
      (isNearfull ? 2.4 : 0) +
      (idx % 3) * 0.25 +
      Math.random() * 0.45;

    const hotspotDelta = isHotspot && !isThrottled ? 6.4 + Math.random() * 2.8 : 0;
    const applyWaitMs = Number(Math.max(0.35, baseApply + hotspotDelta).toFixed(2));
    const commitWaitMs = Number(
      Math.max(0.22, applyWaitMs * (0.62 + (idx % 4) * 0.04)).toFixed(2)
    );

    const rawRecoveryDelta = isThrottled
      ? 0.35 + Math.random() * 0.25
      : backfillingPgs * (isSsd ? 0.92 : 0.58) +
        (rebalanceSpike && isBackfillTarget ? 3.2 : 0) +
        (rebalanceActive ? 0.65 : 0.15) +
        Math.random() * 0.4;

    const recoveryDeltaMs = Number(Math.max(0.1, rawRecoveryDelta).toFixed(2));
    const rebalanceWaitMs = Number(
      Math.max(0.45, applyWaitMs + recoveryDeltaMs * (isHotspot && !isThrottled ? 0.65 : 0.85)).toFixed(2)
    );

    const p99WaitMs = Number(
      (rebalanceWaitMs * (isHotspot && !isThrottled ? 1.55 : 1.32)).toFixed(2)
    );
    const queueDepth = Math.round(
      (isHotspot && !isThrottled ? 42 : 8) +
        backfillingPgs * 4 +
        (idx % 5) * 3 +
        (isNearfull ? 10 : 0)
    );

    const mclockProfile: OsdLatencyCell['mclockProfile'] = isThrottled
      ? 'high_client_ops'
      : rebalanceSpike && isBackfillTarget
      ? 'high_recovery_ops'
      : 'balanced';

    return {
      ...osd,
      rebalanceWaitMs,
      recoveryDeltaMs,
      backfillingPgs,
      applyWaitMs,
      commitWaitMs,
      p99WaitMs,
      queueDepth,
      mclockProfile,
      bottleneckLevel: classifyLatency(rebalanceWaitMs),
      updatedAtZ: nowZ,
    };
  });
}

export const CephOsdLatencyHeatmapPanel: React.FC<CephOsdLatencyHeatmapPanelProps> = ({
  clusterKey,
  osds,
  skewSimulated,
  isStreaming,
  rebalanceActive = true,
  rebalanceProgressPct = 78.4,
  inFlightPgs = 14,
  rebalanceSignal = 0,
}) => {
  const [metricMode, setMetricMode] = useState<LatencyMetricMode>('rebalanceWaitMs');
  const [rackFilter, setRackFilter] = useState<
    'all' | 'rack-a' | 'rack-b' | 'rack-c' | 'bottlenecks' | 'backfilling'
  >('all');
  const [hotspotOsdId, setHotspotOsdId] = useState<string | null>('osd.7');
  const [rebalanceSpike, setRebalanceSpike] = useState<boolean>(false);
  const [throttledIds, setThrottledIds] = useState<string[]>([]);
  const [selectedOsdId, setSelectedOsdId] = useState<string>('osd.7');
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const [cells, setCells] = useState<OsdLatencyCell[]>(() =>
    buildLatencyGrid(osds, clusterKey, skewSimulated, 'osd.7', [], rebalanceActive, false)
  );

  useEffect(() => {
    if (rebalanceSignal > 0) {
      setThrottledIds([]);
      setRebalanceSpike(true);
      setActionNotice(
        `[${formatZuluTime()}] Cluster rebalance triggered — elevated recovery I/O wait mapped across active backfilling OSDs.`
      );
    }
  }, [rebalanceSignal]);

  useEffect(() => {
    setCells(
      buildLatencyGrid(
        osds,
        clusterKey,
        skewSimulated,
        hotspotOsdId,
        throttledIds,
        rebalanceActive,
        rebalanceSpike
      )
    );
  }, [osds, clusterKey, skewSimulated, hotspotOsdId, throttledIds, rebalanceActive, rebalanceSpike]);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      setCells(
        buildLatencyGrid(
          osds,
          clusterKey,
          skewSimulated,
          hotspotOsdId,
          throttledIds,
          rebalanceActive,
          rebalanceSpike
        )
      );
    }, 3000);
    return () => window.clearInterval(timer);
  }, [
    isStreaming,
    osds,
    clusterKey,
    skewSimulated,
    hotspotOsdId,
    throttledIds,
    rebalanceActive,
    rebalanceSpike,
  ]);

  const metricLabel =
    metricMode === 'rebalanceWaitMs'
      ? 'Rebalance / Recovery I/O Wait (ms)'
      : metricMode === 'applyWaitMs'
      ? 'Apply Wait (ms)'
      : metricMode === 'commitWaitMs'
      ? 'Commit Wait (ms)'
      : 'p99 Tail Wait (ms)';

  const racks = useMemo(() => {
    const groups: Record<string, OsdLatencyCell[]> = {
      'rack-a': [],
      'rack-b': [],
      'rack-c': [],
    };
    cells.forEach((cell) => {
      if (rackFilter === 'bottlenecks' && cell[metricMode] < 7.5) return;
      if (rackFilter === 'backfilling' && cell.backfillingPgs === 0) return;
      if (
        rackFilter !== 'all' &&
        rackFilter !== 'bottlenecks' &&
        rackFilter !== 'backfilling' &&
        cell.rack !== rackFilter
      ) {
        return;
      }
      if (!groups[cell.rack]) groups[cell.rack] = [];
      groups[cell.rack].push(cell);
    });
    return Object.entries(groups).filter(([, list]) => list.length > 0);
  }, [cells, rackFilter, metricMode]);

  const bottleneckCells = useMemo(
    () => cells.filter((c) => c[metricMode] >= 7.5),
    [cells, metricMode]
  );

  const activeBackfillOsds = useMemo(
    () => cells.filter((c) => c.backfillingPgs > 0),
    [cells]
  );

  const peakCell = useMemo(() => {
    if (cells.length === 0) return null;
    return cells.reduce((max, cur) => (cur[metricMode] > max[metricMode] ? cur : max), cells[0]);
  }, [cells, metricMode]);

  const clusterMeanWait = useMemo(() => {
    if (cells.length === 0) return 0;
    return Number(
      (cells.reduce((sum, c) => sum + c[metricMode], 0) / cells.length).toFixed(2)
    );
  }, [cells, metricMode]);

  const selectedCell = useMemo(
    () => cells.find((c) => c.id === selectedOsdId) ?? cells[0],
    [cells, selectedOsdId]
  );

  const handleToggleRebalanceSpike = () => {
    if (!rebalanceSpike) {
      setThrottledIds([]);
      setRebalanceSpike(true);
      setMetricMode('rebalanceWaitMs');
      setSelectedOsdId('osd.7');
      setActionNotice(
        `[${formatZuluTime()}] Simulated high-concurrency PG backfill storm — inspect rose cells to apply mClock high_client_ops throttling.`
      );
    } else {
      setRebalanceSpike(false);
      setActionNotice(null);
    }
  };

  const handleInjectBottleneck = () => {
    const candidates = ['osd.2', 'osd.5', 'osd.7', 'osd.10'];
    const nextHotspot =
      candidates[(candidates.indexOf(hotspotOsdId ?? '') + 1) % candidates.length];
    setThrottledIds((prev) => prev.filter((id) => id !== nextHotspot));
    setHotspotOsdId(nextHotspot);
    setSelectedOsdId(nextHotspot);
    setActionNotice(null);
  };

  const handleMitigateBottleneck = (osdId: string) => {
    setThrottledIds((prev) => (prev.includes(osdId) ? prev : [...prev, osdId]));
    if (hotspotOsdId === osdId) {
      setHotspotOsdId(null);
    }
    setActionNotice(
      `[${formatZuluTime()}] Applied mClock high_client_ops profile & primary-affinity shift on ${osdId} — rebalance recovery wait throttled below SLA.`
    );
  };

  return (
    <div className="pt-5 border-t border-slate-800 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                bottleneckCells.length > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {bottleneckCells.length > 0
                ? `${bottleneckCells.length} Rebalance Bottleneck${bottleneckCells.length > 1 ? 's' : ''} Detected`
                : 'All 12 OSDs Within Recovery I/O SLA'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              {rebalanceActive
                ? `Rebalance ${rebalanceProgressPct.toFixed(1)}% · ${inFlightPgs} In-Flight PGs`
                : 'Rebalance Idle'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Mean {clusterMeanWait.toFixed(2)} ms</span>
            {peakCell && (
              <>
                <span aria-hidden="true">·</span>
                <span className="tabular-nums text-slate-300">
                  Peak {peakCell.id} ({peakCell[metricMode].toFixed(2)} ms)
                </span>
              </>
            )}
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Flame className="w-4 h-4 text-amber-400 shrink-0" />
            <span>Ceph OSD Rebalance / Recovery Latency Heatmap — Per-OSD I/O Wait Grid</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Metric Segmented Selector */}
          <div
            role="group"
            aria-label="Select OSD rebalance and recovery latency metric"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(
              [
                { id: 'rebalanceWaitMs', label: 'Recovery Wait' },
                { id: 'applyWaitMs', label: 'Apply Wait' },
                { id: 'commitWaitMs', label: 'Commit Wait' },
                { id: 'p99WaitMs', label: 'p99 Tail' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setMetricMode(tab.id)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  metricMode === tab.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleToggleRebalanceSpike}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border text-[11px] font-mono transition-colors cursor-pointer whitespace-nowrap ${
              rebalanceSpike
                ? 'bg-rose-950/50 border-rose-600/70 text-rose-200 hover:bg-rose-950/70'
                : 'bg-slate-950 hover:bg-slate-900 border-slate-700 text-cyan-200'
            }`}
          >
            <RefreshCw className="w-3 h-3 text-cyan-400" />
            <span>{rebalanceSpike ? 'Clear Backfill Storm' : 'Simulate Backfill Storm'}</span>
          </button>

          <button
            type="button"
            onClick={handleInjectBottleneck}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-[11px] font-mono text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Shift Hotspot OSD</span>
          </button>
        </div>
      </div>

      {actionNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{actionNotice}</span>
          </span>
          <button
            type="button"
            onClick={() => setActionNotice(null)}
            className="text-[11px] text-emerald-300 hover:text-emerald-100 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Heatmap Matrix + Live Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 8 Cols: Rack x OSD Color-Gradient Grid */}
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3.5">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            {/* Rack / Bottleneck / Backfilling Filter */}
            <div
              role="group"
              aria-label="Filter OSD rebalance latency heatmap by rack or recovery state"
              className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-[11px]"
            >
              {(
                [
                  { id: 'all', label: 'All Racks' },
                  { id: 'rack-a', label: 'rack-a' },
                  { id: 'rack-b', label: 'rack-b' },
                  { id: 'rack-c', label: 'rack-c' },
                  { id: 'backfilling', label: `Backfilling (${activeBackfillOsds.length})` },
                  { id: 'bottlenecks', label: `Bottlenecks (${bottleneckCells.length})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRackFilter(tab.id)}
                  className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    rackFilter === tab.id
                      ? 'bg-slate-800 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            {/* Continuous Color-Gradient Severity Scale */}
            <div className="flex items-center gap-2 text-[10.5px] font-mono text-slate-400">
              <span className="tabular-nums text-emerald-300">0ms</span>
              <div
                className="w-28 h-2 rounded-sm border border-slate-800 bg-gradient-to-r from-emerald-500/70 via-cyan-500/65 via-60% via-amber-500/75 to-rose-500/85"
                aria-hidden="true"
              />
              <span className="tabular-nums text-rose-300">&ge;10ms</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-slate-400 pb-2 border-b border-slate-800/80">
            <span className="text-slate-300">
              Metric: {metricLabel} · Click any OSD cell to inspect rebalance wait delta &amp; mClock QoS
            </span>
            <div className="flex flex-wrap items-center gap-3">
              <span>&lt;3.5ms Optimal</span>
              <span aria-hidden="true">·</span>
              <span>3.5–7.5ms Elevated</span>
              <span aria-hidden="true">·</span>
              <span className="text-rose-300">&ge;7.5ms Bottleneck</span>
            </div>
          </div>

          {racks.length === 0 ? (
            <div className="py-8 px-4 rounded-lg bg-slate-900/50 border border-slate-800 text-center space-y-2.5">
              <div className="text-xs font-semibold text-emerald-300">
                No OSDs match the active filter ({rackFilter})
              </div>
              <p className="text-xs text-slate-400">
                All 12 OSDs across rack-a, rack-b, and rack-c are operating within normal recovery wait bounds.
              </p>
              <button
                type="button"
                onClick={() => setRackFilter('all')}
                className="px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 text-xs font-mono text-cyan-200 transition-colors cursor-pointer"
              >
                Show All Racks
              </button>
            </div>
          ) : (
            <div className="space-y-3">
              {racks.map(([rackName, rackCells]) => (
                <div
                  key={rackName}
                  className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-center"
                >
                  <div className="sm:col-span-2 text-[11px] font-mono text-slate-400">
                    <div className="font-semibold text-slate-200 uppercase">{rackName}</div>
                    <div className="text-[10px] text-slate-500">
                      {rackCells.length} OSD{rackCells.length !== 1 ? 's' : ''}
                    </div>
                  </div>

                  <div className="sm:col-span-10 grid grid-cols-2 md:grid-cols-4 gap-2">
                    {rackCells.map((cell) => {
                      const val = cell[metricMode];
                      const isSelected = selectedCell?.id === cell.id;
                      const level = classifyLatency(val);

                      return (
                        <button
                          key={cell.id}
                          type="button"
                          onClick={() => setSelectedOsdId(cell.id)}
                          className={`p-2.5 rounded-lg border text-left transition-all cursor-pointer font-mono ${getHeatmapCellStyle(
                            val,
                            isSelected
                          )}`}
                        >
                          <div className="flex items-center justify-between gap-1 text-[10.5px]">
                            <span className="font-bold text-slate-50">{cell.id}</span>
                            <span className="text-[10px] opacity-80">{cell.deviceClass}</span>
                          </div>
                          <div className="text-base font-bold tabular-nums mt-1 leading-tight">
                            {val.toFixed(2)} <span className="text-[10px] font-normal">ms</span>
                          </div>
                          <div className="flex items-center justify-between text-[10px] opacity-90 mt-1">
                            <span>{level}</span>
                            <span className="tabular-nums">
                              {cell.backfillingPgs > 0
                                ? `${cell.backfillingPgs} PG`
                                : `QD ${cell.queueDepth}`}
                            </span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Right 4 Cols: Selected OSD Rebalance / Recovery Bottleneck Inspector */}
        {selectedCell && (
          <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
                <div className="flex items-center gap-2">
                  <HardDrive className="w-4 h-4 text-cyan-400 shrink-0" />
                  <div>
                    <div className="text-xs font-bold font-mono text-slate-100">
                      {selectedCell.id} · {selectedCell.host}
                    </div>
                    <div className="text-[11px] font-mono text-slate-400">
                      {selectedCell.rack} · {selectedCell.deviceClass} · {selectedCell.pool}
                    </div>
                  </div>
                </div>
                <span
                  className={`text-[11px] font-mono font-bold ${
                    classifyLatency(selectedCell[metricMode]) === 'BOTTLENECK'
                      ? 'text-rose-300'
                      : classifyLatency(selectedCell[metricMode]) === 'ELEVATED'
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                  }`}
                >
                  {classifyLatency(selectedCell[metricMode])}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2.5 font-mono text-xs">
                <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                  <div className="text-[10.5px] text-slate-400">Recovery I/O Wait</div>
                  <div className="text-sm font-bold text-slate-100 tabular-nums mt-0.5">
                    {selectedCell.rebalanceWaitMs.toFixed(2)} ms
                  </div>
                </div>
                <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                  <div className="text-[10.5px] text-slate-400">Rebalance Delta</div>
                  <div className="text-sm font-bold text-amber-300 tabular-nums mt-0.5">
                    +{selectedCell.recoveryDeltaMs.toFixed(2)} ms
                  </div>
                </div>
                <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                  <div className="text-[10.5px] text-slate-400">Apply / Commit Wait</div>
                  <div className="text-sm font-bold text-slate-100 tabular-nums mt-0.5">
                    {selectedCell.applyWaitMs.toFixed(1)} / {selectedCell.commitWaitMs.toFixed(1)} ms
                  </div>
                </div>
                <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                  <div className="text-[10.5px] text-slate-400">Backfilling PGs / QD</div>
                  <div className="text-sm font-bold text-cyan-300 tabular-nums mt-0.5">
                    {selectedCell.backfillingPgs} PGs · QD {selectedCell.queueDepth}
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 px-1">
                <span>mClock QoS Profile</span>
                <span className="text-slate-200 font-semibold">{selectedCell.mclockProfile}</span>
              </div>

              {classifyLatency(selectedCell[metricMode]) === 'BOTTLENECK' ? (
                <div className="p-2.5 rounded-md bg-rose-950/30 border border-rose-700/60 text-xs text-rose-100 space-y-1">
                  <div className="font-semibold flex items-center gap-1.5 text-rose-200">
                    <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                    <span>Rebalance I/O Bottleneck on {selectedCell.id}</span>
                  </div>
                  <p className="text-[11px] text-rose-200/85 leading-relaxed">
                    {selectedCell.backfillingPgs} concurrent backfilling PGs are saturating BlueStore
                    WAL/DB queues on <span className="font-mono">{selectedCell.pool}</span>. Switch
                    mClock profile to <span className="font-mono">high_client_ops</span> to protect
                    OpenStack VM latency.
                  </p>
                </div>
              ) : (
                <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span>
                    Rebalance I/O pacing nominal · Updated {selectedCell.updatedAtZ}
                  </span>
                </div>
              )}
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-800">
              <code className="block p-2 rounded bg-slate-900 border border-slate-800 text-[10.5px] font-mono text-slate-300 break-all">
                ceph config set {selectedCell.id} osd_mclock_profile high_client_ops &amp;&amp; ceph
                osd primary-affinity {selectedCell.id} 0.5
              </code>

              {classifyLatency(selectedCell[metricMode]) !== 'OPTIMAL' && (
                <button
                  type="button"
                  onClick={() => handleMitigateBottleneck(selectedCell.id)}
                  className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Throttle Rebalance I/O ({selectedCell.id})</span>
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
};
