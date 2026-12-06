import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  CheckCircle2,
  Clock,
  Gauge,
  HardDrive,
  RefreshCw,
  Wrench,
} from 'lucide-react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

type MclockRecoveryProfile = 'high_client_ops' | 'balanced' | 'high_recovery_ops';

interface CephPgPeeringBackfillVelocityGaugeProps {
  clusterKey: string;
  isStreaming: boolean;
  rebalanceSignal: number;
  inFlightPgs?: number;
  peeringPgs?: number;
  backfillingPgs?: number;
}

const PROFILE_CONFIG: Record<
  MclockRecoveryProfile,
  {
    label: string;
    cliProfile: string;
    baseVelocityMBs: number;
    maxLineRateMBs: number;
    clientImpact: string;
  }
> = {
  high_client_ops: {
    label: 'High Client Ops',
    cliProfile: 'high_client_ops',
    baseVelocityMBs: 1120,
    maxLineRateMBs: 3200,
    clientImpact: 'Minimal VM I/O impact (<1.2 ms)',
  },
  balanced: {
    label: 'Balanced (Default)',
    cliProfile: 'balanced',
    baseVelocityMBs: 1980,
    maxLineRateMBs: 3200,
    clientImpact: 'Moderate VM I/O pacing (<2.8 ms)',
  },
  high_recovery_ops: {
    label: 'High Recovery Ops',
    cliProfile: 'high_recovery_ops',
    baseVelocityMBs: 2840,
    maxLineRateMBs: 3200,
    clientImpact: 'Aggressive self-healing (priority re-redundancy)',
  },
};

function formatEtaDuration(seconds: number): string {
  if (seconds <= 0) return '00m 00s';
  const hrs = Math.floor(seconds / 3600);
  const mins = Math.floor((seconds % 3600) / 60);
  const secs = Math.floor(seconds % 60);
  if (hrs > 0) {
    return `${hrs}h ${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
  }
  return `${String(mins).padStart(2, '0')}m ${String(secs).padStart(2, '0')}s`;
}

export const CephPgPeeringBackfillVelocityGauge: React.FC<
  CephPgPeeringBackfillVelocityGaugeProps
> = ({
  clusterKey,
  isStreaming,
  rebalanceSignal,
  inFlightPgs = 6,
  peeringPgs = 1,
  backfillingPgs = 3,
}) => {
  const [profile, setProfile] = useState<MclockRecoveryProfile>('balanced');
  const [replacedSlot, setReplacedSlot] = useState<string>('osd.4 · NVMe U.2 7.68TB (ceph-node-02)');
  const [totalReRedundancyGb, setTotalReRedundancyGb] = useState<number>(640.0);
  const [remainingDegradedGb, setRemainingDegradedGb] = useState<number>(214.6);
  const [velocityMBs, setVelocityMBs] = useState<number>(1980);
  const [objectsPerSec, setObjectsPerSec] = useState<number>(495);
  const [activePeeringPgs, setActivePeeringPgs] = useState<number>(peeringPgs);
  const [activeBackfillPgs, setActiveBackfillPgs] = useState<number>(
    Math.max(1, backfillingPgs)
  );
  const [swapNotice, setSwapNotice] = useState<string | null>(null);
  const [lastSampleZ, setLastSampleZ] = useState<string>(() => formatZuluTime());

  const clusterScale =
    clusterKey === 'telco-5g-ceph' ? 1.05 : clusterKey === 'ovh-gra11-ceph' ? 0.92 : 1.12;

  useEffect(() => {
    const cfg = PROFILE_CONFIG[profile];
    const nextVel = Math.round(cfg.baseVelocityMBs * clusterScale);
    setVelocityMBs(nextVel);
    setObjectsPerSec(Math.round(nextVel / 4.0));
  }, [profile, clusterScale]);

  useEffect(() => {
    if (rebalanceSignal > 0) {
      setTotalReRedundancyGb(720.0);
      setRemainingDegradedGb(540.0);
      setActivePeeringPgs(2);
      setActiveBackfillPgs(Math.max(4, inFlightPgs));
      setSwapNotice(
        `[${formatZuluTime()}] Cluster rebalance active — tracking PG peering & backfill velocity toward full 3× replica re-redundancy.`
      );
    }
  }, [rebalanceSignal, inFlightPgs]);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      const cfg = PROFILE_CONFIG[profile];
      const jitter = (Math.random() - 0.45) * 140;
      const nextVel = Math.max(
        420,
        Math.min(cfg.maxLineRateMBs - 80, Math.round(cfg.baseVelocityMBs * clusterScale + jitter))
      );
      setVelocityMBs(nextVel);
      setObjectsPerSec(Math.round(nextVel / 3.9 + (Math.random() - 0.5) * 18));
      setLastSampleZ(formatZuluTime());

      setRemainingDegradedGb((prev) => {
        if (prev <= 0) return 0;
        // Advance self-healing realistically (2.5s tick)
        const healedGb = (nextVel / 1024) * 2.5;
        const nextRemaining = Number(Math.max(0, prev - healedGb).toFixed(1));
        if (nextRemaining === 0) {
          setActivePeeringPgs(0);
          setActiveBackfillPgs(0);
        } else if (nextRemaining < totalReRedundancyGb * 0.25) {
          setActivePeeringPgs(0);
          setActiveBackfillPgs(2);
        }
        return nextRemaining;
      });
    }, 2500);
    return () => window.clearInterval(timer);
  }, [isStreaming, profile, clusterScale, totalReRedundancyGb]);

  const handleSimulateHardwareReplacement = () => {
    const slots = [
      'osd.4 · NVMe U.2 7.68TB (ceph-node-02)',
      'osd.7 · Enterprise SSD 3.84TB (ceph-node-03)',
      'osd.11 · NVMe U.2 7.68TB (ceph-node-04)',
      'osd.1 · NVMe U.2 7.68TB (ceph-node-01)',
    ];
    const nextSlot = slots[(slots.indexOf(replacedSlot) + 1) % slots.length];
    setReplacedSlot(nextSlot);
    setTotalReRedundancyGb(680.0);
    setRemainingDegradedGb(680.0);
    setActivePeeringPgs(3);
    setActiveBackfillPgs(8);
    setSwapNotice(
      `[${formatZuluTime()}] Hot-swap hardware replacement initiated on ${nextSlot} — Ceph CRUSH peering & backfill self-healing engaged.`
    );
  };

  const cfg = PROFILE_CONFIG[profile];
  const healedGb = Number(Math.max(0, totalReRedundancyGb - remainingDegradedGb).toFixed(1));
  const reRedundancyPct = Number(
    Math.min(100, (healedGb / Math.max(1, totalReRedundancyGb)) * 100).toFixed(1)
  );
  const effectiveVelocityMBs = remainingDegradedGb > 0 ? velocityMBs : 0;
  const velocityUtilizationPct = Number(
    Math.min(100, (effectiveVelocityMBs / cfg.maxLineRateMBs) * 100).toFixed(1)
  );
  const etaSeconds =
    remainingDegradedGb <= 0
      ? 0
      : Math.round((remainingDegradedGb * 1024) / Math.max(120, effectiveVelocityMBs));
  const etaUtc =
    etaSeconds === 0
      ? 'COMPLETE'
      : formatZuluTime(new Date(Date.now() + etaSeconds * 1000));

  const gaugeData = useMemo(() => {
    const activeVal = effectiveVelocityMBs;
    const headroomVal = Math.max(0, cfg.maxLineRateMBs - activeVal);
    return [
      {
        name: 'Active Backfill Velocity',
        value: activeVal,
        color:
          remainingDegradedGb === 0
            ? '#10b981'
            : profile === 'high_recovery_ops'
            ? '#22d3ee'
            : profile === 'balanced'
            ? '#10b981'
            : '#f59e0b',
      },
      {
        name: 'Line-Rate Headroom',
        value: headroomVal,
        color: '#1e293b',
      },
    ];
  }, [effectiveVelocityMBs, cfg.maxLineRateMBs, remainingDegradedGb, profile]);

  const healingStateLabel =
    remainingDegradedGb === 0
      ? 'RE-REDUNDANCY COMPLETE'
      : activePeeringPgs > 0
      ? 'PEERING + BACKFILLING'
      : 'ACTIVE BACKFILLING';

  const healingStateColor =
    remainingDegradedGb === 0
      ? 'text-emerald-300'
      : activePeeringPgs > 0
      ? 'text-amber-300'
      : 'text-cyan-300';

  return (
    <div className="pt-5 border-t border-slate-800 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className={`font-semibold ${healingStateColor}`}>{healingStateLabel}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-slate-200">
              {remainingDegradedGb === 0
                ? '100% 3× Replica Clean'
                : `ETA ${formatEtaDuration(etaSeconds)} (${etaUtc})`}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              {activePeeringPgs} Peering · {activeBackfillPgs} Backfilling PGs
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Updated {lastSampleZ}</span>
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Gauge className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              Ceph PG Peering / Backfill Velocity Gauge — Hardware Replacement Self-Healing ETA
            </span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            role="group"
            aria-label="Select Ceph mClock self-healing recovery priority profile"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
          >
            {(
              ['high_client_ops', 'balanced', 'high_recovery_ops'] as MclockRecoveryProfile[]
            ).map((key) => (
              <button
                key={key}
                type="button"
                onClick={() => setProfile(key)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  profile === key
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {PROFILE_CONFIG[key].label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleSimulateHardwareReplacement}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-900 border border-slate-700 text-[11px] font-mono text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-3 h-3 text-amber-400" />
            <span>Simulate OSD Drive Swap</span>
          </button>
        </div>
      </div>

      {swapNotice && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2 text-xs font-mono text-cyan-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{swapNotice}</span>
          </span>
          <button
            type="button"
            onClick={() => setSwapNotice(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Main 12-Col Gauge + Re-Redundancy Telemetry Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 5 Cols: Recharts Semi-Circular Velocity Gauge */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Self-Healing Throughput</span>
            <span className="tabular-nums text-slate-300">
              Ceiling {cfg.maxLineRateMBs.toLocaleString()} MB/s
            </span>
          </div>

          <div className="relative h-44 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={gaugeData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="82%"
                  startAngle={180}
                  endAngle={0}
                  innerRadius="68%"
                  outerRadius="96%"
                  stroke="none"
                  isAnimationActive={true}
                  animationDuration={400}
                >
                  {gaugeData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#e2e8f0',
                  }}
                  formatter={(value, name) => [
                    `${Number(value ?? 0).toLocaleString()} MB/s`,
                    String(name ?? ''),
                  ]}
                />
              </PieChart>
            </ResponsiveContainer>

            <div className="pointer-events-none absolute inset-x-0 bottom-2 flex flex-col items-center">
              <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 leading-none">
                {effectiveVelocityMBs.toLocaleString()}{' '}
                <span className="text-xs font-normal text-slate-400">MB/s</span>
              </div>
              <div className="text-[11px] font-mono text-cyan-300 tabular-nums mt-1">
                {remainingDegradedGb === 0
                  ? 'Idle · All PGs Active+Clean'
                  : `${velocityUtilizationPct}% Line Rate · ${objectsPerSec.toLocaleString()} obj/s`}
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono text-slate-400">
            <span>Profile: {cfg.cliProfile}</span>
            <span className="text-slate-300">{cfg.clientImpact}</span>
          </div>
        </div>

        {/* Right 7 Cols: Hardware Replacement Context & Re-Redundancy Countdown */}
        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
              <div className="flex items-center gap-2 text-xs font-mono">
                <HardDrive className="w-4 h-4 text-amber-400 shrink-0" />
                <span className="text-slate-400">Active Replacement Target:</span>
                <span className="font-semibold text-slate-100">{replacedSlot}</span>
              </div>
              <span className="text-[11px] font-mono text-emerald-300 tabular-nums font-semibold">
                {reRedundancyPct.toFixed(1)}% Re-Redundant
              </span>
            </div>

            {/* Linear Re-Redundancy Progress Bar */}
            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span>3× Replica Data Re-Redundancy Progress</span>
                <span className="tabular-nums text-slate-200">
                  {healedGb.toFixed(1)} GB / {totalReRedundancyGb.toFixed(1)} GB Restored
                </span>
              </div>
              <div className="h-2.5 w-full rounded-full bg-slate-900 border border-slate-800 overflow-hidden">
                <div
                  className={`h-full transition-all duration-500 ${
                    remainingDegradedGb === 0
                      ? 'bg-emerald-400'
                      : 'bg-gradient-to-r from-cyan-500 to-emerald-400'
                  }`}
                  style={{ width: `${reRedundancyPct}%` }}
                />
              </div>
            </div>

            {/* 4 Key Self-Healing Readouts */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 font-mono">
              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400 flex items-center gap-1">
                  <Clock className="w-3 h-3 text-cyan-400" />
                  <span>Re-Redundancy ETA</span>
                </div>
                <div className="text-sm font-bold text-cyan-300 tabular-nums mt-1">
                  {remainingDegradedGb === 0 ? 'Complete' : formatEtaDuration(etaSeconds)}
                </div>
                <div className="text-[10px] text-slate-500 tabular-nums mt-0.5">{etaUtc}</div>
              </div>

              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400">Remaining Degraded</div>
                <div className="text-sm font-bold text-slate-100 tabular-nums mt-1">
                  {remainingDegradedGb.toFixed(1)} GB
                </div>
                <div className="text-[10px] text-slate-500 tabular-nums mt-0.5">
                  3× CRUSH Pool
                </div>
              </div>

              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400">PG Peering / Backfill</div>
                <div className="text-sm font-bold text-amber-300 tabular-nums mt-1">
                  {activePeeringPgs} / {activeBackfillPgs} PGs
                </div>
                <div className="text-[10px] text-slate-500 mt-0.5">
                  {activePeeringPgs > 0 ? 'Peering active' : 'Peering converged'}
                </div>
              </div>

              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400 flex items-center gap-1">
                  <Activity className="w-3 h-3 text-emerald-400" />
                  <span>Object Recovery</span>
                </div>
                <div className="text-sm font-bold text-emerald-300 tabular-nums mt-1">
                  {(remainingDegradedGb === 0 ? 0 : objectsPerSec).toLocaleString()} /s
                </div>
                <div className="text-[10px] text-slate-500 mt-0.5">4 MiB RADOS objs</div>
              </div>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px] font-mono">
            <code className="text-slate-300 truncate">
              ceph config set osd osd_mclock_profile {cfg.cliProfile} &amp;&amp; ceph pg stat
            </code>
            <span className="inline-flex items-center gap-1 text-slate-400 shrink-0">
              <Wrench className="w-3 h-3 text-cyan-400" />
              <span>mClock Scheduler Active</span>
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
