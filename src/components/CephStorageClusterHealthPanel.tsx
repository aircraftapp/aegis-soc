import React, { useEffect, useMemo, useState } from 'react';
import {
  Database,
  HardDrive,
  Activity,
  CheckCircle2,
  AlertTriangle,
  Copy,
  Check,
  Pause,
  Play,
  RefreshCw,
  Wrench,
  Layers,
  Zap,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  Cell,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';
import { CephOsdLatencyHeatmapPanel } from './CephOsdLatencyHeatmapPanel';
import { CephPgPeeringBackfillVelocityGauge } from './CephPgPeeringBackfillVelocityGauge';
import {
  CephOsdRecoveryTimeline,
  GlobalRebalanceProgressMetrics,
} from './CephOsdRecoveryTimeline';
import { CephOsdRebalanceActivityFeed } from './CephOsdRebalanceActivityFeed';
import { CinderBackupSnapshotIntegrityMonitor } from './CinderBackupSnapshotIntegrityMonitor';
import { CephS3ObjectStorageIntegrityPanel } from './CephS3ObjectStorageIntegrityPanel';

type CephClusterKey = 'telco-5g-ceph' | 'ovh-gra11-ceph' | 'airgap-mil-ceph';
type CephPoolFilter = 'ALL' | 'cinder-rbd-luks2' | 'cephfs-manila' | 'glance-images' | 'rgw-cdr';

interface OsdTelemetry {
  id: string;
  host: string;
  rack: string;
  pool: Exclude<CephPoolFilter, 'ALL'>;
  deviceClass: 'NVMe' | 'SSD';
  utilizationPct: number;
  crushWeight: number;
  iops: number;
  status: 'up+in' | 'nearfull';
}

interface MdsLatencySample {
  timeZ: string;
  mdsActiveAMs: number;
  mdsActiveBMs: number;
  mdsReplayMs: number;
  cacheHitPct: number;
}

interface CrushFailureDomain {
  domain: string;
  bucketType: string;
  ruleName: string;
  algorithm: 'straw2';
  weightVariancePct: number;
  pgActiveClean: number;
  pgTotal: number;
  status: 'BALANCED' | 'REWEIGHT_NEEDED';
}

const CLUSTER_CONFIG: Record<
  CephClusterKey,
  {
    label: string;
    release: string;
    openstackBinding: string;
    monQuorum: string;
    baseOsdPct: number;
    baseMdsMs: number;
  }
> = {
  'telco-5g-ceph': {
    label: 'Telecom 5G NFVI · Ceph 19.2 Squid (All-NVMe)',
    release: 'Ceph 19.2 Squid',
    openstackBinding: 'Cinder RBD · Manila CephFS · Glance · RGW CDR',
    monQuorum: '5/5 MONs',
    baseOsdPct: 62,
    baseMdsMs: 0.72,
  },
  'ovh-gra11-ceph': {
    label: 'OVHcloud GRA11 · Ceph 18.2 Reef (SecNumCloud)',
    release: 'Ceph 18.2 Reef',
    openstackBinding: 'Cinder LUKS2 · Nova Ephemeral · Manila CephFS',
    monQuorum: '3/3 MONs',
    baseOsdPct: 58,
    baseMdsMs: 1.05,
  },
  'airgap-mil-ceph': {
    label: 'Air-Gapped Enclave · Ceph 19.2 Squid (FIPS HSM)',
    release: 'Ceph 19.2 Squid',
    openstackBinding: 'Cinder Barbican KMIP · Manila Classified Vault',
    monQuorum: '5/5 MONs',
    baseOsdPct: 51,
    baseMdsMs: 0.64,
  },
};

function buildOsdInventory(cluster: CephClusterKey, skewSimulated: boolean): OsdTelemetry[] {
  const base = CLUSTER_CONFIG[cluster].baseOsdPct;
  const pools: Exclude<CephPoolFilter, 'ALL'>[] = [
    'cinder-rbd-luks2',
    'cinder-rbd-luks2',
    'cephfs-manila',
    'glance-images',
    'rgw-cdr',
    'cinder-rbd-luks2',
  ];
  const racks = ['rack-a', 'rack-b', 'rack-c'];

  return Array.from({ length: 12 }, (_, idx) => {
    const rack = racks[idx % 3];
    const pool = pools[idx % pools.length];
    const jitter = Math.round(((idx * 7) % 11) - 5 + (Math.random() - 0.5) * 3);
    const isSkewedTarget = skewSimulated && (idx === 2 || idx === 7);
    const utilizationPct = Math.min(93, Math.max(28, base + jitter + (isSkewedTarget ? 24 : 0)));
    return {
      id: `osd.${idx}`,
      host: `${rack}-sto-0${(idx % 4) + 1}`,
      rack,
      pool,
      deviceClass: idx % 4 === 3 ? 'SSD' : 'NVMe',
      utilizationPct,
      crushWeight: Number((isSkewedTarget ? 4.18 : 3.64 + ((idx % 3) - 1) * 0.04).toFixed(2)),
      iops: Math.round(4200 + (idx % 5) * 640 + (isSkewedTarget ? 2100 : 0)),
      status: utilizationPct >= 80 ? 'nearfull' : 'up+in',
    };
  });
}

function buildMdsSeed(cluster: CephClusterKey, skewSimulated: boolean): MdsLatencySample[] {
  const base = CLUSTER_CONFIG[cluster].baseMdsMs;
  const now = Date.now();
  return Array.from({ length: 12 }, (_, idx) => {
    const d = new Date(now - (11 - idx) * 3000);
    const spike = skewSimulated && idx >= 8 ? 3.2 : 1.0;
    return {
      timeZ: formatZuluTime(d),
      mdsActiveAMs: Number(Math.max(0.25, (base + (Math.random() - 0.4) * 0.28) * spike).toFixed(2)),
      mdsActiveBMs: Number(
        Math.max(0.28, (base * 1.12 + (Math.random() - 0.4) * 0.3) * (spike > 1 ? 2.4 : 1)).toFixed(2)
      ),
      mdsReplayMs: Number(Math.max(0.18, base * 0.65 + (Math.random() - 0.5) * 0.14).toFixed(2)),
      cacheHitPct: Number((skewSimulated && idx >= 8 ? 94.6 : 99.4).toFixed(1)),
    };
  });
}

export const CephStorageClusterHealthPanel: React.FC = () => {
  const [clusterKey, setClusterKey] = useState<CephClusterKey>('telco-5g-ceph');
  const [poolFilter, setPoolFilter] = useState<CephPoolFilter>('ALL');
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [skewSimulated, setSkewSimulated] = useState<boolean>(false);
  const [rebalanceSignal, setRebalanceSignal] = useState<number>(0);
  const [rebalanceProgress, setRebalanceProgress] = useState<GlobalRebalanceProgressMetrics>({
    progressPct: 60.2,
    migratedGb: 1088.6,
    totalMigrationGb: 1809.3,
    throughputMBs: 1914,
    etaSec: 94,
    etaZuluTime: formatZuluTime(new Date(Date.now() + 94 * 1000)),
    peeringPgs: 1,
    recoveringPgs: 2,
    backfillingPgs: 3,
    inFlightPgs: 6,
    misplacedObjects: 11260,
  });
  const [remediationNote, setRemediationNote] = useState<string | null>(null);
  const [copiedCli, setCopiedCli] = useState<boolean>(false);

  const [osds, setOsds] = useState<OsdTelemetry[]>(() => buildOsdInventory('telco-5g-ceph', false));
  const [mdsHistory, setMdsHistory] = useState<MdsLatencySample[]>(() =>
    buildMdsSeed('telco-5g-ceph', false)
  );

  const cfg = CLUSTER_CONFIG[clusterKey];

  useEffect(() => {
    setOsds(buildOsdInventory(clusterKey, skewSimulated));
    setMdsHistory(buildMdsSeed(clusterKey, skewSimulated));
  }, [clusterKey, skewSimulated]);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      const base = CLUSTER_CONFIG[clusterKey].baseMdsMs;
      const spike = skewSimulated ? 3.1 : 1.0;
      const nextSample: MdsLatencySample = {
        timeZ: formatZuluTime(),
        mdsActiveAMs: Number(Math.max(0.25, (base + (Math.random() - 0.45) * 0.3) * spike).toFixed(2)),
        mdsActiveBMs: Number(
          Math.max(0.28, (base * 1.12 + (Math.random() - 0.45) * 0.32) * (spike > 1 ? 2.3 : 1)).toFixed(2)
        ),
        mdsReplayMs: Number(Math.max(0.18, base * 0.65 + (Math.random() - 0.5) * 0.14).toFixed(2)),
        cacheHitPct: Number((skewSimulated ? 94.8 : 99.4).toFixed(1)),
      };
      setMdsHistory((prev) => [...prev.slice(-15), nextSample]);
    }, 3500);
    return () => window.clearInterval(timer);
  }, [isStreaming, clusterKey, skewSimulated]);

  const filteredOsds = useMemo(
    () => (poolFilter === 'ALL' ? osds : osds.filter((o) => o.pool === poolFilter)),
    [osds, poolFilter]
  );

  const nearfullOsds = useMemo(() => osds.filter((o) => o.utilizationPct >= 80), [osds]);
  const avgOsdPct = useMemo(
    () => Math.round(osds.reduce((sum, o) => sum + o.utilizationPct, 0) / Math.max(1, osds.length)),
    [osds]
  );
  const latestMds = mdsHistory[mdsHistory.length - 1] ?? {
    timeZ: formatZuluTime(),
    mdsActiveAMs: cfg.baseMdsMs,
    mdsActiveBMs: cfg.baseMdsMs * 1.1,
    mdsReplayMs: cfg.baseMdsMs * 0.65,
    cacheHitPct: 99.4,
  };

  const crushDomains: CrushFailureDomain[] = useMemo(
    () => [
      {
        domain: 'rack-a · rack-b · rack-c',
        bucketType: 'Rack Failure Domain (3× RF)',
        ruleName: 'replicated_nvme_cinder',
        algorithm: 'straw2',
        weightVariancePct: skewSimulated ? 8.6 : 1.4,
        pgActiveClean: skewSimulated ? 2042 : 2048,
        pgTotal: 2048,
        status: skewSimulated ? 'REWEIGHT_NEEDED' : 'BALANCED',
      },
      {
        domain: 'rack-a · rack-b · rack-c',
        bucketType: 'Host/Rack EC (k=4, m=2)',
        ruleName: 'erasure_archive_rgw',
        algorithm: 'straw2',
        weightVariancePct: 1.1,
        pgActiveClean: 1024,
        pgTotal: 1024,
        status: 'BALANCED',
      },
      {
        domain: 'rack-a · rack-b',
        bucketType: 'NVMe Metadata Pool (CephFS)',
        ruleName: 'cephfs_manila_meta_nvme',
        algorithm: 'straw2',
        weightVariancePct: skewSimulated ? 4.9 : 0.9,
        pgActiveClean: 512,
        pgTotal: 512,
        status: skewSimulated ? 'REWEIGHT_NEEDED' : 'BALANCED',
      },
    ],
    [skewSimulated]
  );

  const clusterHealthState = nearfullOsds.length > 0 || latestMds.mdsActiveAMs >= 2.0 ? 'HEALTH_WARN' : 'HEALTH_OK';

  const handleRebalanceCrush = () => {
    setSkewSimulated(false);
    setRebalanceSignal((prev) => prev + 1);
    setOsds(buildOsdInventory(clusterKey, false));
    setRemediationNote(
      `[${formatZuluTime()}] CRUSH straw2 reweight-by-utilization & MDS cache trim applied — PG peering, recovery, and backfilling timeline initiated below.`
    );
  };

  const cephCli = `ceph osd df tree && ceph osd crush rule ls && ceph mds stat && ceph fs perf stats`;

  const handleCopyCli = () => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(cephCli);
    }
    setCopiedCli(true);
    window.setTimeout(() => setCopiedCli(false), 1800);
  };

  return (
    <section
      aria-label="Ceph Storage Cluster Health"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-emerald-300 font-semibold">{cfg.release}</span>
            <span aria-hidden="true">·</span>
            <span>{cfg.monQuorum}</span>
            <span aria-hidden="true">·</span>
            <span>{cfg.openstackBinding}</span>
            <span aria-hidden="true">·</span>
            <span
              className={
                clusterHealthState === 'HEALTH_OK'
                  ? 'text-emerald-300 font-semibold'
                  : 'text-amber-300 font-semibold'
              }
            >
              {clusterHealthState}
            </span>
          </div>

          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Database className="w-5 h-5 text-emerald-400 shrink-0" />
            <span>Ceph Storage Cluster Health</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Monitors OSD capacity distribution, CRUSH map weight parity across failure domains, and
            active/standby CephFS Metadata Server (MDS) latency for OpenStack Cinder, Glance, and
            Manila storage backends.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            aria-label="Select Ceph Storage Cluster"
            value={clusterKey}
            onChange={(e) => {
              setClusterKey(e.target.value as CephClusterKey);
              setRemediationNote(null);
            }}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            {(Object.keys(CLUSTER_CONFIG) as CephClusterKey[]).map((key) => (
              <option key={key} value={key}>
                {CLUSTER_CONFIG[key].label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3.5 h-3.5 text-amber-400" />
                <span>Pause</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 text-emerald-400" />
                <span>Resume</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => {
              setSkewSimulated((prev) => !prev);
              setRemediationNote(null);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
              skewSimulated
                ? 'bg-amber-500/20 border-amber-500/60 text-amber-200'
                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" />
            <span>{skewSimulated ? 'Clear Skew Test' : 'Test Nearfull / MDS Spike'}</span>
          </button>
        </div>
      </div>

      {/* Warning / Remediation Banner */}
      {clusterHealthState !== 'HEALTH_OK' ? (
        <div
          role="alert"
          className="rounded-lg bg-amber-950/25 border border-amber-700/60 px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
        >
          <div className="flex items-start gap-2.5 text-amber-100">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-semibold">
                {clusterHealthState} — {nearfullOsds.length} OSD Nearfull (&ge;80%) &amp; Elevated
                MDS Latency ({latestMds.mdsActiveAMs} ms)
              </div>
              <p className="text-amber-200/80">
                CRUSH weight skew detected on{' '}
                <span className="font-mono">{nearfullOsds.map((o) => o.id).join(', ')}</span>. Run
                CRUSH balancer reweight and MDS stray-cache trim to restore nominal OpenStack Cinder
                and Manila I/O.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleRebalanceCrush}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors shrink-0 cursor-pointer whitespace-nowrap"
          >
            <Wrench className="w-3.5 h-3.5" />
            <span>Rebalance CRUSH &amp; Trim MDS</span>
          </button>
        </div>
      ) : (
        remediationNote && (
          <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-4 py-2.5 text-xs font-mono text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{remediationNote}</span>
          </div>
        )
      )}

      {/* 4-Column Hairline KPI Summary */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950/50 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 font-mono">
        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Mean OSD Utilization</div>
          <div className="text-lg font-bold text-emerald-300 tabular-nums">{avgOsdPct}%</div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            {osds.length - nearfullOsds.length}/{osds.length} OSDs nominal (&lt;80%)
          </div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">CRUSH Map Status</div>
          <div
            className={`text-lg font-bold ${
              skewSimulated ? 'text-amber-300' : 'text-emerald-300'
            }`}
          >
            {skewSimulated ? 'Reweight Needed' : 'Optimal · straw2'}
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            Max variance {skewSimulated ? '±8.6%' : '±1.4%'} · 3 racks
          </div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Active MDS Latency</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              latestMds.mdsActiveAMs >= 2.0 ? 'text-amber-300' : 'text-cyan-300'
            }`}
          >
            {latestMds.mdsActiveAMs.toFixed(2)}{' '}
            <span className="text-xs font-normal text-slate-400">ms</span>
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            MDS-B {latestMds.mdsActiveBMs.toFixed(2)} ms · Cache {latestMds.cacheHitPct}%
          </div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Placement Groups</div>
          <div className="text-lg font-bold text-slate-100 tabular-nums">
            {rebalanceProgress.inFlightPgs > 0
              ? `${(3584 - rebalanceProgress.inFlightPgs).toLocaleString()} / 3,584`
              : '3,584 / 3,584'}
          </div>
          <div className="text-[11px] text-slate-500">
            {rebalanceProgress.inFlightPgs > 0
              ? `${rebalanceProgress.inFlightPgs} PG migrating across OSDs`
              : '100% active+clean'}
          </div>
        </div>
      </div>

      {/* Global Rebalance Progress Bar (Total OSD Data Migration & ETA) */}
      <div className="p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-2.5">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2">
          <div className="space-y-0.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-semibold text-slate-100">
              <RefreshCw
                className={`w-3.5 h-3.5 text-cyan-400 shrink-0 ${
                  rebalanceProgress.inFlightPgs > 0 && isStreaming ? 'animate-spin' : ''
                }`}
              />
              <span>Global Rebalance Progress — Cluster-Wide OSD Data Migration</span>
            </div>
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
              <span>
                {rebalanceProgress.inFlightPgs > 0
                  ? `${rebalanceProgress.migratedGb.toFixed(1)} GB / ${rebalanceProgress.totalMigrationGb.toFixed(1)} GB migrated`
                  : 'All OSD shards balanced across rack failure domains'}
              </span>
              <span aria-hidden="true">·</span>
              <span>{rebalanceProgress.throughputMBs.toLocaleString()} MB/s recovery I/O</span>
              <span aria-hidden="true">·</span>
              <span>
                {rebalanceProgress.misplacedObjects.toLocaleString()} misplaced objects remaining
              </span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-3 font-mono shrink-0">
            <div className="text-right">
              <div className="text-[10.5px] text-slate-400">Estimated Completion</div>
              <div
                className={`text-xs font-semibold tabular-nums ${
                  rebalanceProgress.inFlightPgs > 0 ? 'text-amber-300' : 'text-emerald-300'
                }`}
              >
                {rebalanceProgress.inFlightPgs > 0
                  ? `~${Math.floor(rebalanceProgress.etaSec / 60)}m ${String(
                      rebalanceProgress.etaSec % 60
                    ).padStart(2, '0')}s · ETA ${rebalanceProgress.etaZuluTime ?? '—'}`
                  : 'Complete · 0s remaining'}
              </div>
            </div>

            <div className="text-right pl-3 border-l border-slate-800">
              <div className="text-[10.5px] text-slate-400">Migrated</div>
              <div
                className={`text-lg font-bold tabular-nums leading-none ${
                  rebalanceProgress.progressPct >= 100 ? 'text-emerald-300' : 'text-cyan-300'
                }`}
              >
                {rebalanceProgress.progressPct.toFixed(1)}%
              </div>
            </div>
          </div>
        </div>

        {/* Progress Bar Track */}
        <div
          role="progressbar"
          aria-label="Global Ceph OSD rebalance data migration progress"
          aria-valuenow={Math.round(rebalanceProgress.progressPct)}
          aria-valuemin={0}
          aria-valuemax={100}
          className="h-2.5 w-full rounded-full bg-slate-900 border border-slate-800 overflow-hidden flex"
        >
          <div
            className={`h-full transition-all duration-500 ${
              rebalanceProgress.progressPct >= 100
                ? 'bg-emerald-400'
                : 'bg-gradient-to-r from-emerald-400 via-cyan-400 to-cyan-300'
            }`}
            style={{ width: `${Math.min(100, Math.max(0, rebalanceProgress.progressPct))}%` }}
          />
          {rebalanceProgress.inFlightPgs > 0 && rebalanceProgress.progressPct < 100 && (
            <div
              className="h-full bg-amber-400/50 transition-all duration-500"
              style={{
                width: `${Math.min(
                  100 - rebalanceProgress.progressPct,
                  Math.max(2, rebalanceProgress.recoveringPgs * 2.5)
                )}%`,
              }}
            />
          )}
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 tabular-nums">
          <div className="flex flex-wrap items-center gap-3">
            <span className="text-rose-300">Peering: {rebalanceProgress.peeringPgs} PGs</span>
            <span aria-hidden="true">·</span>
            <span className="text-amber-300">
              Recovering: {rebalanceProgress.recoveringPgs} PGs
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300">
              Backfilling: {rebalanceProgress.backfillingPgs} PGs
            </span>
          </div>
          {rebalanceProgress.inFlightPgs === 0 && (
            <button
              type="button"
              onClick={() => setRebalanceSignal((prev) => prev + 1)}
              className="text-cyan-300 hover:text-cyan-200 cursor-pointer"
            >
              Run CRUSH Rebalance Cycle
            </button>
          )}
        </div>
      </div>

      {/* Dual Chart Row: OSD Utilization Bar Chart + MDS Latency Trend */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 6 Columns: OSD Utilization Bar Chart */}
        <div className="xl:col-span-6 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <HardDrive className="w-4 h-4 text-emerald-400" />
              <span>OSD Utilization Distribution (% · Nearfull 80%)</span>
            </div>

            <select
              aria-label="Filter OSDs by OpenStack pool"
              value={poolFilter}
              onChange={(e) => setPoolFilter(e.target.value as CephPoolFilter)}
              className="px-2 py-1 rounded bg-slate-900 border border-slate-700 text-[11px] font-mono text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              <option value="ALL">All Pools ({osds.length})</option>
              <option value="cinder-rbd-luks2">cinder-rbd-luks2</option>
              <option value="cephfs-manila">cephfs-manila</option>
              <option value="glance-images">glance-images</option>
              <option value="rgw-cdr">rgw-cdr</option>
            </select>
          </div>

          <div className="h-[215px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={filteredOsds} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="id" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 10 }} domain={[0, 100]} unit="%" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    fontSize: '11px',
                  }}
                  formatter={(value) => [`${Number(value ?? 0)}%`, 'OSD Utilization']}
                />
                <ReferenceLine
                  y={80}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                  label={{
                    value: 'Nearfull 80%',
                    position: 'insideTopRight',
                    fill: '#fbbf24',
                    fontSize: 10,
                  }}
                />
                <Bar dataKey="utilizationPct" name="Utilization %" radius={[3, 3, 0, 0]}>
                  {filteredOsds.map((osd) => (
                    <Cell
                      key={osd.id}
                      fill={
                        osd.utilizationPct >= 85
                          ? '#f43f5e'
                          : osd.utilizationPct >= 80
                          ? '#f59e0b'
                          : '#10b981'
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 6 Columns: Metadata Server (MDS) Latency */}
        <div className="xl:col-span-6 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>Metadata Server (MDS) Latency — CephFS / Manila (ms)</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              2 Active · 1 Standby-Replay · UTC {latestMds.timeZ}
            </span>
          </div>

          <div className="h-[215px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={mdsHistory} margin={{ top: 8, right: 10, left: -14, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 10 }} unit="ms" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    fontSize: '11px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '11px' }} />
                <ReferenceLine
                  y={2.0}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                  label={{
                    value: 'SLA 2.0ms',
                    position: 'insideTopRight',
                    fill: '#fbbf24',
                    fontSize: 10,
                  }}
                />
                <Line
                  type="monotone"
                  dataKey="mdsActiveAMs"
                  name="mds-a active (ms)"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  dot={false}
                />
                <Line
                  type="monotone"
                  dataKey="mdsActiveBMs"
                  name="mds-b active (ms)"
                  stroke="#a78bfa"
                  strokeWidth={2}
                  dot={false}
                />
                <Line
                  type="monotone"
                  dataKey="mdsReplayMs"
                  name="mds-c replay (ms)"
                  stroke="#10b981"
                  strokeWidth={1.8}
                  dot={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* CRUSH Map Health & Failure Domain Matrix + CLI */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 pt-2 border-t border-slate-800">
        <div className="xl:col-span-8 space-y-2.5">
          <div className="flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyan-400" />
              <span>CRUSH Map Health Status &amp; Failure Domains</span>
            </h3>
            <button
              type="button"
              onClick={() => setOsds(buildOsdInventory(clusterKey, skewSimulated))}
              className="inline-flex items-center gap-1 text-[11px] font-mono text-cyan-300 hover:text-cyan-200 cursor-pointer"
            >
              <RefreshCw className="w-3 h-3" />
              <span>Refresh Map</span>
            </button>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                <tr>
                  <th className="py-2 pr-3">CRUSH Rule</th>
                  <th className="py-2 pr-3">Failure Domain</th>
                  <th className="py-2 pr-3">Algorithm</th>
                  <th className="py-2 pr-3">Weight Variance</th>
                  <th className="py-2 pr-3">PGs Active+Clean</th>
                  <th className="py-2 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {crushDomains.map((row) => (
                  <tr key={row.ruleName} className="hover:bg-slate-800/30">
                    <td className="py-2.5 pr-3 text-slate-100 font-semibold">{row.ruleName}</td>
                    <td className="py-2.5 pr-3 text-slate-300 font-sans">
                      {row.bucketType}{' '}
                      <span className="font-mono text-[11px] text-slate-500">({row.domain})</span>
                    </td>
                    <td className="py-2.5 pr-3 text-cyan-300">{row.algorithm}</td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-200">
                      &plusmn;{row.weightVariancePct.toFixed(1)}%
                    </td>
                    <td className="py-2.5 pr-3 tabular-nums text-slate-200">
                      {row.pgActiveClean}/{row.pgTotal}
                    </td>
                    <td className="py-2.5 text-right">
                      <span
                        className={
                          row.status === 'BALANCED'
                            ? 'text-emerald-300'
                            : 'text-amber-300 font-semibold'
                        }
                      >
                        {row.status}
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-3">
          <div className="space-y-1.5">
            <div className="text-xs font-semibold text-slate-100">
              OpenStack Storage Backend Verification
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              CRUSH balancer runs in <span className="font-mono text-slate-200">upmap</span> mode
              with Barbican LUKS2 key custody for Cinder volumes and dedicated NVMe metadata pools
              for Manila CephFS mounts.
            </p>
          </div>

          <div className="space-y-1.5 pt-2 border-t border-slate-800">
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span>Ceph Diagnostic CLI</span>
              <button
                type="button"
                onClick={handleCopyCli}
                className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200 cursor-pointer"
              >
                {copiedCli ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
            <code className="block p-2 rounded bg-slate-900 border border-slate-800 text-[10.5px] font-mono text-slate-300 break-all leading-relaxed">
              {cephCli}
            </code>
          </div>
        </div>
      </div>

      {/* Ceph OSD Rebalance / Recovery Latency Heatmap (Real-Time Per-OSD I/O Wait Grid) */}
      <CephOsdLatencyHeatmapPanel
        clusterKey={clusterKey}
        osds={osds}
        skewSimulated={skewSimulated}
        isStreaming={isStreaming}
        rebalanceActive={rebalanceProgress.inFlightPgs > 0}
        rebalanceProgressPct={rebalanceProgress.progressPct}
        inFlightPgs={rebalanceProgress.inFlightPgs}
        rebalanceSignal={rebalanceSignal}
      />

      {/* Ceph PG Peering / Backfill Velocity Gauge (Hardware Replacement Self-Healing ETA) */}
      <CephPgPeeringBackfillVelocityGauge
        clusterKey={clusterKey}
        isStreaming={isStreaming}
        rebalanceSignal={rebalanceSignal}
        inFlightPgs={rebalanceProgress.inFlightPgs}
        peeringPgs={rebalanceProgress.peeringPgs}
        backfillingPgs={rebalanceProgress.backfillingPgs}
      />

      {/* Ceph OSD Recovery Timeline (Peering · Recovering · Backfilling Placement Groups) */}
      <CephOsdRecoveryTimeline
        clusterKey={clusterKey}
        skewSimulated={skewSimulated}
        rebalanceSignal={rebalanceSignal}
        isStreaming={isStreaming}
        onProgressChange={setRebalanceProgress}
      />

      {/* OSD Rebalance Activity Log Feed (Granular Per-PG Migration Transparency) */}
      <CephOsdRebalanceActivityFeed
        clusterKey={clusterKey}
        rebalanceSignal={rebalanceSignal}
        isStreaming={isStreaming}
      />

      {/* Cinder Backup & Snapshot Integrity Monitor (Success Rates · Off-Site RBD Mirror Latency) */}
      <CinderBackupSnapshotIntegrityMonitor clusterKey={clusterKey} isStreaming={isStreaming} />

      {/* S3 / Object Storage Integrity Monitor (Ceph RGW & OpenStack Swift Metadata Consistency & Replication Lag) */}
      <CephS3ObjectStorageIntegrityPanel clusterKey={clusterKey} isStreaming={isStreaming} />
    </section>
  );
};
