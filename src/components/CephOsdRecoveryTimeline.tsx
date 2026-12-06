import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  GitMerge,
  RefreshCw,
  RotateCcw,
  Sliders,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

export type PgRecoveryState = 'peering' | 'recovering' | 'backfilling' | 'active+clean';
type RecoveryStateFilter = 'ALL' | 'peering' | 'recovering' | 'backfilling';
type BackfillProfile = 'conservative' | 'balanced' | 'fast';

interface PgTimelineSample {
  timeZ: string;
  peering: number;
  recovering: number;
  backfilling: number;
  throughputMBs: number;
}

interface ActivePgRecoveryJob {
  pgId: string;
  pool: string;
  actingSet: string;
  upSet: string;
  state: PgRecoveryState;
  progressPct: number;
  objectsRemaining: number;
  objectsTotal: number;
  rateMBs: number;
  etaSec: number;
  startedAtZ: string;
}

export interface GlobalRebalanceProgressMetrics {
  progressPct: number;
  migratedGb: number;
  totalMigrationGb: number;
  throughputMBs: number;
  etaSec: number;
  etaZuluTime: string | null;
  peeringPgs: number;
  recoveringPgs: number;
  backfillingPgs: number;
  inFlightPgs: number;
  misplacedObjects: number;
}

interface CephOsdRecoveryTimelineProps {
  clusterKey: string;
  skewSimulated: boolean;
  rebalanceSignal: number;
  isStreaming: boolean;
  onProgressChange?: (metrics: GlobalRebalanceProgressMetrics) => void;
}

const BACKFILL_PROFILES: Record<
  BackfillProfile,
  {
    label: string;
    maxBackfills: number;
    stepBonus: number;
    rateMultiplier: number;
    clientIoImpact: string;
  }
> = {
  conservative: {
    label: 'Conservative (max_backfills=1)',
    maxBackfills: 1,
    stepBonus: 4,
    rateMultiplier: 0.72,
    clientIoImpact: '<1.2% Cinder latency delta',
  },
  balanced: {
    label: 'Balanced (max_backfills=2)',
    maxBackfills: 2,
    stepBonus: 8,
    rateMultiplier: 1.0,
    clientIoImpact: '~2.8% Cinder latency delta',
  },
  fast: {
    label: 'Fast Recovery (max_backfills=4)',
    maxBackfills: 4,
    stepBonus: 14,
    rateMultiplier: 1.55,
    clientIoImpact: '~6.5% Cinder latency delta',
  },
};

function createInitialPgJobs(clusterKey: string, active: boolean): ActivePgRecoveryJob[] {
  const nowZ = formatZuluTime();
  if (!active) return [];

  const prefix = clusterKey === 'telco-5g-ceph' ? '12' : clusterKey === 'ovh-gra11-ceph' ? '14' : '18';

  return [
    {
      pgId: `${prefix}.3a`,
      pool: 'cinder-rbd-luks2',
      actingSet: '[osd.2, osd.5, osd.9]',
      upSet: '[osd.4, osd.5, osd.9]',
      state: 'peering',
      progressPct: 18,
      objectsRemaining: 4120,
      objectsTotal: 5020,
      rateMBs: 145,
      etaSec: 94,
      startedAtZ: nowZ,
    },
    {
      pgId: `${prefix}.7f`,
      pool: 'cinder-rbd-luks2',
      actingSet: '[osd.7, osd.1, osd.11]',
      upSet: '[osd.8, osd.1, osd.11]',
      state: 'recovering',
      progressPct: 46,
      objectsRemaining: 2890,
      objectsTotal: 5350,
      rateMBs: 312,
      etaSec: 62,
      startedAtZ: nowZ,
    },
    {
      pgId: `${prefix}.1c`,
      pool: 'cephfs-manila',
      actingSet: '[osd.2, osd.6, osd.10]',
      upSet: '[osd.3, osd.6, osd.10]',
      state: 'recovering',
      progressPct: 61,
      objectsRemaining: 1640,
      objectsTotal: 4210,
      rateMBs: 284,
      etaSec: 41,
      startedAtZ: nowZ,
    },
    {
      pgId: `${prefix}.4b`,
      pool: 'cinder-rbd-luks2',
      actingSet: '[osd.7, osd.0, osd.4]',
      upSet: '[osd.9, osd.0, osd.4]',
      state: 'backfilling',
      progressPct: 74,
      objectsRemaining: 1480,
      objectsTotal: 5690,
      rateMBs: 418,
      etaSec: 29,
      startedAtZ: nowZ,
    },
    {
      pgId: `${prefix}.9d`,
      pool: 'glance-images',
      actingSet: '[osd.2, osd.8, osd.11]',
      upSet: '[osd.5, osd.8, osd.11]',
      state: 'backfilling',
      progressPct: 83,
      objectsRemaining: 710,
      objectsTotal: 4180,
      rateMBs: 390,
      etaSec: 18,
      startedAtZ: nowZ,
    },
    {
      pgId: `${prefix}.2e`,
      pool: 'rgw-cdr',
      actingSet: '[osd.7, osd.3, osd.6, osd.10]',
      upSet: '[osd.1, osd.3, osd.6, osd.10]',
      state: 'backfilling',
      progressPct: 89,
      objectsRemaining: 420,
      objectsTotal: 3820,
      rateMBs: 365,
      etaSec: 12,
      startedAtZ: nowZ,
    },
  ];
}

function createTimelineSeed(active: boolean): PgTimelineSample[] {
  const now = Date.now();
  return Array.from({ length: 12 }, (_, idx) => {
    const t = formatZuluTime(new Date(now - (11 - idx) * 3000));
    if (!active) {
      return {
        timeZ: t,
        peering: 0,
        recovering: 0,
        backfilling: 0,
        throughputMBs: 0,
      };
    }
    const peering = idx < 3 ? 4 - idx : idx < 6 ? 2 : 1;
    const recovering = idx < 2 ? 1 : idx < 8 ? 3 : 2;
    const backfilling = idx < 3 ? 1 : idx < 9 ? 4 : 3;
    const throughputMBs = Math.round((recovering * 260 + backfilling * 340 + peering * 90) * 0.9);
    return {
      timeZ: t,
      peering,
      recovering,
      backfilling,
      throughputMBs,
    };
  });
}

function deriveNextPgState(progressPct: number): PgRecoveryState {
  if (progressPct >= 100) return 'active+clean';
  if (progressPct < 28) return 'peering';
  if (progressPct < 68) return 'recovering';
  return 'backfilling';
}

export const CephOsdRecoveryTimeline: React.FC<CephOsdRecoveryTimelineProps> = ({
  clusterKey,
  skewSimulated,
  rebalanceSignal,
  isStreaming,
  onProgressChange,
}) => {
  const [stateFilter, setStateFilter] = useState<RecoveryStateFilter>('ALL');
  const [backfillProfile, setBackfillProfile] = useState<BackfillProfile>('balanced');
  const [manualRebalanceActive, setManualRebalanceActive] = useState<boolean>(true);
  const [pgJobs, setPgJobs] = useState<ActivePgRecoveryJob[]>(() =>
    createInitialPgJobs(clusterKey, true)
  );
  const [timeline, setTimeline] = useState<PgTimelineSample[]>(() =>
    createTimelineSeed(true)
  );

  // Sync when parent toggles skew test or switches clusters
  useEffect(() => {
    const active = skewSimulated || manualRebalanceActive;
    setPgJobs(createInitialPgJobs(clusterKey, active));
    setTimeline(createTimelineSeed(active));
  }, [clusterKey, skewSimulated]);

  // Kick off live rebalancing visualization whenever parent invokes Rebalance CRUSH
  useEffect(() => {
    if (rebalanceSignal === 0) return;
    setManualRebalanceActive(true);
    setPgJobs(createInitialPgJobs(clusterKey, true));
    setTimeline(createTimelineSeed(true));
  }, [rebalanceSignal, clusterKey]);

  // Live recovery progression tick
  useEffect(() => {
    if (!isStreaming) return;
    const profile = BACKFILL_PROFILES[backfillProfile];

    const timer = window.setInterval(() => {
      setPgJobs((prevJobs) => {
        if (prevJobs.length === 0) {
          setTimeline((prev) => [
            ...prev.slice(-15),
            {
              timeZ: formatZuluTime(),
              peering: 0,
              recovering: 0,
              backfilling: 0,
              throughputMBs: 0,
            },
          ]);
          return prevJobs;
        }

        const updatedJobs = prevJobs.map((job) => {
          if (job.state === 'active+clean') return job;

          // If skewSimulated is still pinned without remediation, keep a steady active rebalancing load
          const increment = skewSimulated
            ? Math.max(1, Math.round(profile.stepBonus * 0.25))
            : profile.stepBonus + Math.round(Math.random() * 4);

          const rawProgress = job.progressPct + increment;
          const nextProgress = skewSimulated ? Math.min(92, rawProgress) : Math.min(100, rawProgress);
          const nextState = deriveNextPgState(nextProgress);
          const remainingRatio = Math.max(0, (100 - nextProgress) / 100);
          const nextRemaining = Math.round(job.objectsTotal * remainingRatio);
          const nextRate =
            nextState === 'active+clean'
              ? 0
              : Math.round(
                  (nextState === 'peering' ? 140 : nextState === 'recovering' ? 295 : 410) *
                    profile.rateMultiplier +
                    (Math.random() - 0.5) * 36
                );
          const nextEta =
            nextState === 'active+clean'
              ? 0
              : Math.max(3, Math.round((nextRemaining / Math.max(1, nextRate)) * 4.5));

          return {
            ...job,
            progressPct: nextProgress,
            state: nextState,
            objectsRemaining: nextRemaining,
            rateMBs: nextRate,
            etaSec: nextEta,
          };
        });

        const peering = updatedJobs.filter((j) => j.state === 'peering').length;
        const recovering = updatedJobs.filter((j) => j.state === 'recovering').length;
        const backfilling = updatedJobs.filter((j) => j.state === 'backfilling').length;
        const throughputMBs = updatedJobs.reduce((sum, j) => sum + j.rateMBs, 0);

        setTimeline((prev) => [
          ...prev.slice(-15),
          {
            timeZ: formatZuluTime(),
            peering,
            recovering,
            backfilling,
            throughputMBs,
          },
        ]);

        if (peering === 0 && recovering === 0 && backfilling === 0) {
          setManualRebalanceActive(false);
        }

        return updatedJobs;
      });
    }, 3000);

    return () => window.clearInterval(timer);
  }, [isStreaming, backfillProfile, skewSimulated]);

  const counts = useMemo(() => {
    const peering = pgJobs.filter((j) => j.state === 'peering').length;
    const recovering = pgJobs.filter((j) => j.state === 'recovering').length;
    const backfilling = pgJobs.filter((j) => j.state === 'backfilling').length;
    const completed = pgJobs.filter((j) => j.state === 'active+clean').length;
    const totalRate = pgJobs.reduce((sum, j) => sum + j.rateMBs, 0);
    const maxEta = pgJobs.reduce((max, j) => Math.max(max, j.etaSec), 0);
    const misplacedObjects = pgJobs.reduce((sum, j) => sum + j.objectsRemaining, 0);
    const totalObjects = pgJobs.reduce((sum, j) => sum + j.objectsTotal, 0);
    const completedObjects = Math.max(0, totalObjects - misplacedObjects);
    const totalMigrationGb = totalObjects > 0 ? Number((totalObjects * 0.064).toFixed(1)) : 0;
    const migratedGb = totalObjects > 0 ? Number((completedObjects * 0.064).toFixed(1)) : 0;
    const progressPct =
      pgJobs.length === 0
        ? 100
        : Number(((completedObjects / Math.max(1, totalObjects)) * 100).toFixed(1));

    return {
      peering,
      recovering,
      backfilling,
      completed,
      inFlight: peering + recovering + backfilling,
      totalRate,
      maxEta,
      misplacedObjects,
      progressPct,
      migratedGb,
      totalMigrationGb,
    };
  }, [pgJobs]);

  useEffect(() => {
    if (!onProgressChange) return;
    onProgressChange({
      progressPct: counts.progressPct,
      migratedGb: counts.migratedGb,
      totalMigrationGb: counts.totalMigrationGb,
      throughputMBs: counts.totalRate,
      etaSec: counts.maxEta,
      etaZuluTime:
        counts.inFlight > 0 && counts.maxEta > 0
          ? formatZuluTime(new Date(Date.now() + counts.maxEta * 1000))
          : null,
      peeringPgs: counts.peering,
      recoveringPgs: counts.recovering,
      backfillingPgs: counts.backfilling,
      inFlightPgs: counts.inFlight,
      misplacedObjects: counts.misplacedObjects,
    });
  }, [counts, onProgressChange]);

  const visibleJobs = useMemo(() => {
    if (stateFilter === 'ALL') return pgJobs;
    return pgJobs.filter((j) => j.state === stateFilter);
  }, [pgJobs, stateFilter]);

  const handleStartRebalance = () => {
    setManualRebalanceActive(true);
    setPgJobs(createInitialPgJobs(clusterKey, true));
    setTimeline(createTimelineSeed(true));
  };

  const handleResetClean = () => {
    setManualRebalanceActive(false);
    setPgJobs([]);
    setTimeline(createTimelineSeed(false));
  };

  const profileMeta = BACKFILL_PROFILES[backfillProfile];

  return (
    <div className="pt-5 border-t border-slate-800 space-y-4">
      {/* Section Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={counts.inFlight > 0 ? 'text-amber-300 font-semibold' : 'text-emerald-300 font-semibold'}>
              {counts.inFlight > 0 ? `${counts.inFlight} PGs Rebalancing` : '3,584 / 3,584 active+clean'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Recovery I/O {counts.totalRate} MB/s</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {counts.inFlight > 0 ? `ETA ~${counts.maxEta}s` : '0 misplaced objects'}
            </span>
            <span aria-hidden="true">·</span>
            <span>{profileMeta.clientIoImpact}</span>
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <GitMerge className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Ceph OSD Recovery Timeline — Placement Group State Progression</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
            <Sliders className="w-3.5 h-3.5 text-slate-500" />
            <select
              aria-label="Select Ceph recovery throttle profile"
              value={backfillProfile}
              onChange={(e) => setBackfillProfile(e.target.value as BackfillProfile)}
              className="px-2 py-1 rounded-md bg-slate-950 border border-slate-700 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              {(Object.keys(BACKFILL_PROFILES) as BackfillProfile[]).map((key) => (
                <option key={key} value={key}>
                  {BACKFILL_PROFILES[key].label}
                </option>
              ))}
            </select>
          </div>

          {counts.inFlight > 0 ? (
            <button
              type="button"
              onClick={handleResetClean}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              <RotateCcw className="w-3 h-3 text-slate-400" />
              <span>Mark Clean</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={handleStartRebalance}
              className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-[11px] font-mono font-semibold text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
            >
              <RefreshCw className="w-3 h-3" />
              <span>Simulate CRUSH Rebalance</span>
            </button>
          )}
        </div>
      </div>

      {/* Recovery Chart + Per-PG Timeline Grid */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 5 Cols: Stacked PG State Timeline */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-slate-100">
              <Activity className="w-3.5 h-3.5 text-amber-400" />
              <span>PG State Transitions (UTC / Zulu)</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              P:{counts.peering} · R:{counts.recovering} · B:{counts.backfilling}
            </span>
          </div>

          <div className="h-[205px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={timeline} margin={{ top: 8, right: 8, left: -20, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 10 }} allowDecimals={false} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    fontSize: '11px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '11px' }} />
                <Area
                  type="monotone"
                  dataKey="peering"
                  name="Peering PGs"
                  stackId="pgs"
                  stroke="#f43f5e"
                  fill="#f43f5e"
                  fillOpacity={0.35}
                />
                <Area
                  type="monotone"
                  dataKey="recovering"
                  name="Recovering PGs"
                  stackId="pgs"
                  stroke="#f59e0b"
                  fill="#f59e0b"
                  fillOpacity={0.35}
                />
                <Area
                  type="monotone"
                  dataKey="backfilling"
                  name="Backfilling PGs"
                  stackId="pgs"
                  stroke="#22d3ee"
                  fill="#22d3ee"
                  fillOpacity={0.3}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 7 Cols: Live Per-PG Rebalancing Queue */}
        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-semibold text-slate-100">
              Active Placement Group Rebalancing Queue
            </div>

            {/* Functional Segmented Filter Bar */}
            <div
              role="group"
              aria-label="Filter Placement Groups by recovery state"
              className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-[11px]"
            >
              {(
                [
                  { id: 'ALL', label: `All (${pgJobs.length})` },
                  { id: 'peering', label: `Peering (${counts.peering})` },
                  { id: 'recovering', label: `Recovering (${counts.recovering})` },
                  { id: 'backfilling', label: `Backfilling (${counts.backfilling})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setStateFilter(tab.id)}
                  className={`px-2 py-0.5 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    stateFilter === tab.id
                      ? 'bg-slate-800 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {pgJobs.length === 0 ? (
            <div className="py-10 px-4 text-center space-y-2.5 border border-dashed border-slate-800 rounded-lg">
              <div className="inline-flex items-center gap-2 text-xs font-mono text-emerald-300 font-semibold">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>All 3,584 Placement Groups are active+clean</span>
              </div>
              <p className="text-xs text-slate-400 max-w-md mx-auto">
                No OSD peering, object recovery, or backfilling events are currently active. Run a
                CRUSH rebalance simulation to observe PG state progression and recovery I/O pacing.
              </p>
              <button
                type="button"
                onClick={handleStartRebalance}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 transition-colors cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Simulate CRUSH Rebalance Event</span>
              </button>
            </div>
          ) : visibleJobs.length === 0 ? (
            <div className="py-8 text-center text-xs font-mono text-slate-400">
              No Placement Groups currently in <span className="text-slate-200">{stateFilter}</span>{' '}
              state.
            </div>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                  <tr>
                    <th className="py-1.5 pr-3">PG ID · Pool</th>
                    <th className="py-1.5 pr-3">OSD Set Remap (Acting → Up)</th>
                    <th className="py-1.5 pr-3">State</th>
                    <th className="py-1.5 pr-3 w-36">Timeline Progress</th>
                    <th className="py-1.5 text-right">Rate / ETA</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 font-mono">
                  {visibleJobs.map((job) => {
                    const stateTone =
                      job.state === 'peering'
                        ? 'text-rose-300'
                        : job.state === 'recovering'
                        ? 'text-amber-300'
                        : job.state === 'backfilling'
                        ? 'text-cyan-300'
                        : 'text-emerald-300';
                    const barTone =
                      job.state === 'peering'
                        ? 'bg-rose-400'
                        : job.state === 'recovering'
                        ? 'bg-amber-400'
                        : job.state === 'backfilling'
                        ? 'bg-cyan-400'
                        : 'bg-emerald-400';

                    return (
                      <tr key={job.pgId} className="hover:bg-slate-900/50">
                        <td className="py-2 pr-3">
                          <div className="text-slate-100 font-semibold">{job.pgId}</div>
                          <div className="text-[10.5px] text-slate-500">{job.pool}</div>
                        </td>
                        <td className="py-2 pr-3 text-[11px] text-slate-300">
                          <div>{job.actingSet}</div>
                          <div className="text-[10.5px] text-cyan-300/80">→ {job.upSet}</div>
                        </td>
                        <td className={`py-2 pr-3 font-semibold text-[11px] ${stateTone}`}>
                          {job.state}
                        </td>
                        <td className="py-2 pr-3">
                          <div className="flex items-center justify-between text-[10.5px] text-slate-400 tabular-nums mb-1">
                            <span>{job.progressPct}%</span>
                            <span>{job.objectsRemaining.toLocaleString()} obj left</span>
                          </div>
                          <div className="h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
                            <div
                              className={`h-full transition-all duration-300 ${barTone}`}
                              style={{ width: `${job.progressPct}%` }}
                            />
                          </div>
                        </td>
                        <td className="py-2 text-right tabular-nums text-[11px]">
                          <div className="text-slate-200">{job.rateMBs} MB/s</div>
                          <div className="text-[10.5px] text-slate-500">
                            {job.etaSec > 0 ? `~${job.etaSec}s` : 'Complete'}
                          </div>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
