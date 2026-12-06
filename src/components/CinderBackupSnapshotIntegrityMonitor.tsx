import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  Archive,
  CheckCircle2,
  CloudUpload,
  RefreshCw,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

interface SyncLatencySample {
  timeZ: string;
  offsiteSyncSec: number;
  snapshotSuccessPct: number;
}

interface CinderVolumeBackupRow {
  volumeId: string;
  volumeName: string;
  tenant: string;
  pool: string;
  backupPolicy: string;
  successRatePct: number;
  offsiteSyncSec: number;
  lastVerifiedZ: string;
  checksumAlg: 'SHA-256 + LUKS2';
  integrityStatus: 'VERIFIED' | 'SYNC_LAG' | 'CHECKSUM_DRIFT';
}

interface CinderBackupSnapshotIntegrityMonitorProps {
  clusterKey: string;
  isStreaming: boolean;
}

const DR_SITE_MAP: Record<
  string,
  { drTarget: string; baseSyncSec: number; rpoSlaSec: number }
> = {
  'telco-5g-ceph': {
    drTarget: 'Paris NFVI → Lyon Sovereign DR Vault (rbd-mirror)',
    baseSyncSec: 12.4,
    rpoSlaSec: 30,
  },
  'ovh-gra11-ceph': {
    drTarget: 'OVHcloud GRA11 → SBG5 SecNumCloud Mirror',
    baseSyncSec: 15.8,
    rpoSlaSec: 30,
  },
  'airgap-mil-ceph': {
    drTarget: 'Enclave-A → Optical Diode Bunker-B WORM',
    baseSyncSec: 9.6,
    rpoSlaSec: 25,
  },
};

function buildVolumeRows(
  clusterKey: string,
  faultInjected: boolean
): CinderVolumeBackupRow[] {
  const nowZ = formatZuluTime();
  const baseSync = DR_SITE_MAP[clusterKey]?.baseSyncSec ?? 12.4;

  return [
    {
      volumeId: 'vol-cinder-01',
      volumeName: 'cinder-5g-upf-state',
      tenant: 'Telco-5G-SA-Core',
      pool: 'cinder-rbd-luks2',
      backupPolicy: '15m Snapshot + Async Mirror',
      successRatePct: faultInjected ? 93.4 : 99.9,
      offsiteSyncSec: Number((baseSync + (faultInjected ? 31.5 : 1.2)).toFixed(1)),
      lastVerifiedZ: nowZ,
      checksumAlg: 'SHA-256 + LUKS2',
      integrityStatus: faultInjected ? 'SYNC_LAG' : 'VERIFIED',
    },
    {
      volumeId: 'vol-cinder-02',
      volumeName: 'cinder-ims-hss-subscriber',
      tenant: 'IMS-VoLTE-Plane',
      pool: 'cinder-rbd-luks2',
      backupPolicy: '15m Snapshot + Journal Mirror',
      successRatePct: faultInjected ? 91.2 : 99.8,
      offsiteSyncSec: Number((baseSync + (faultInjected ? 26.8 : 0.8)).toFixed(1)),
      lastVerifiedZ: nowZ,
      checksumAlg: 'SHA-256 + LUKS2',
      integrityStatus: faultInjected ? 'CHECKSUM_DRIFT' : 'VERIFIED',
    },
    {
      volumeId: 'vol-cinder-03',
      volumeName: 'cinder-swift-settlement-db',
      tenant: 'Banking-SIIV-Core',
      pool: 'cinder-rbd-luks2',
      backupPolicy: '5m Snapshot + Sync Mirror',
      successRatePct: 100.0,
      offsiteSyncSec: Number((baseSync * 0.72).toFixed(1)),
      lastVerifiedZ: nowZ,
      checksumAlg: 'SHA-256 + LUKS2',
      integrityStatus: 'VERIFIED',
    },
    {
      volumeId: 'vol-cinder-04',
      volumeName: 'cinder-soc-forensic-vault',
      tenant: 'SecOps-Evidence',
      pool: 'cephfs-manila',
      backupPolicy: 'Hourly WORM + Off-Site S3',
      successRatePct: 99.9,
      offsiteSyncSec: Number((baseSync * 1.15).toFixed(1)),
      lastVerifiedZ: nowZ,
      checksumAlg: 'SHA-256 + LUKS2',
      integrityStatus: 'VERIFIED',
    },
  ];
}

function buildSyncHistorySeed(
  clusterKey: string,
  faultInjected: boolean
): SyncLatencySample[] {
  const base = DR_SITE_MAP[clusterKey]?.baseSyncSec ?? 12.4;
  const now = Date.now();
  return Array.from({ length: 12 }, (_, idx) => {
    const t = formatZuluTime(new Date(now - (11 - idx) * 4000));
    const surge = faultInjected && idx >= 7 ? 26 + (idx - 7) * 3.2 : 0;
    return {
      timeZ: t,
      offsiteSyncSec: Number(
        Math.max(4.5, base + (Math.random() - 0.45) * 3.1 + surge).toFixed(1)
      ),
      snapshotSuccessPct: Number(
        (faultInjected && idx >= 7 ? 94.2 - (idx - 7) * 0.4 : 99.85 + (Math.random() - 0.5) * 0.2).toFixed(2)
      ),
    };
  });
}

export const CinderBackupSnapshotIntegrityMonitor: React.FC<
  CinderBackupSnapshotIntegrityMonitorProps
> = ({ clusterKey, isStreaming }) => {
  const [faultInjected, setFaultInjected] = useState<boolean>(false);
  const [volumes, setVolumes] = useState<CinderVolumeBackupRow[]>(() =>
    buildVolumeRows(clusterKey, false)
  );
  const [syncHistory, setSyncHistory] = useState<SyncLatencySample[]>(() =>
    buildSyncHistorySeed(clusterKey, false)
  );
  const [actionBanner, setActionBanner] = useState<string | null>(null);

  const drConfig = DR_SITE_MAP[clusterKey] ?? DR_SITE_MAP['telco-5g-ceph'];

  useEffect(() => {
    setVolumes(buildVolumeRows(clusterKey, faultInjected));
    setSyncHistory(buildSyncHistorySeed(clusterKey, faultInjected));
  }, [clusterKey, faultInjected]);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      const surge = faultInjected ? 29.5 : 0;
      const nextPt: SyncLatencySample = {
        timeZ: formatZuluTime(),
        offsiteSyncSec: Number(
          Math.max(4.5, drConfig.baseSyncSec + (Math.random() - 0.45) * 3.4 + surge).toFixed(1)
        ),
        snapshotSuccessPct: Number(
          (faultInjected ? 93.4 + (Math.random() - 0.5) * 0.8 : 99.9 + (Math.random() - 0.5) * 0.15).toFixed(2)
        ),
      };
      setSyncHistory((prev) => [...prev.slice(-15), nextPt]);
    }, 4000);
    return () => window.clearInterval(timer);
  }, [isStreaming, faultInjected, drConfig.baseSyncSec]);

  const metrics = useMemo(() => {
    const avgSuccess = Number(
      (
        volumes.reduce((sum, v) => sum + v.successRatePct, 0) / Math.max(1, volumes.length)
      ).toFixed(2)
    );
    const maxSyncSec = volumes.reduce((max, v) => Math.max(max, v.offsiteSyncSec), 0);
    const verifiedCount = volumes.filter((v) => v.integrityStatus === 'VERIFIED').length;
    const hasIntegrityAlert = verifiedCount < volumes.length || maxSyncSec > drConfig.rpoSlaSec;
    return { avgSuccess, maxSyncSec, verifiedCount, hasIntegrityAlert };
  }, [volumes, drConfig.rpoSlaSec]);

  const handleVerifyAndResync = () => {
    setFaultInjected(false);
    setVolumes(buildVolumeRows(clusterKey, false));
    setSyncHistory(buildSyncHistorySeed(clusterKey, false));
    setActionBanner(
      `[${formatZuluTime()}] Re-verified Cinder RBD snapshot SHA-256 digests and resynchronized off-site rbd-mirror — RPO latency restored <${drConfig.rpoSlaSec}s.`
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
                metrics.hasIntegrityAlert
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {metrics.hasIntegrityAlert
                ? 'RPO Sync Lag / Digest Alert'
                : `Snapshot Integrity ${metrics.avgSuccess}% Verified`}
            </span>
            <span aria-hidden="true">·</span>
            <span>{drConfig.drTarget}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">RPO SLA &le;{drConfig.rpoSlaSec}s</span>
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Archive className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Cinder Backup &amp; Snapshot Integrity Monitor</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => {
              setFaultInjected((prev) => !prev);
              setActionBanner(null);
            }}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border text-[11px] font-mono transition-colors cursor-pointer whitespace-nowrap ${
              faultInjected
                ? 'bg-amber-500/20 border-amber-500/60 text-amber-200 font-semibold'
                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>{faultInjected ? 'Clear Sync Lag Test' : 'Test Off-Site Sync Lag'}</span>
          </button>

          <button
            type="button"
            onClick={handleVerifyAndResync}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/45 text-[11px] font-mono font-semibold text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-3 h-3" />
            <span>Verify &amp; Resync Snapshots</span>
          </button>
        </div>
      </div>

      {/* Alert or Remediation Confirmation */}
      {metrics.hasIntegrityAlert ? (
        <div
          role="alert"
          className="rounded-lg bg-amber-950/25 border border-amber-700/60 px-4 py-2.5 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
        >
          <div className="flex items-start gap-2 text-amber-100">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <span>
              Off-site RBD mirror lag reached{' '}
              <strong className="font-mono tabular-nums">{metrics.maxSyncSec.toFixed(1)}s</strong>{' '}
              (SLA &le;{drConfig.rpoSlaSec}s) with snapshot verification drift on{' '}
              <span className="font-mono">cinder-ims-hss-subscriber</span>.
            </span>
          </div>
          <button
            type="button"
            onClick={handleVerifyAndResync}
            className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs shrink-0 cursor-pointer whitespace-nowrap"
          >
            <Wrench className="w-3.5 h-3.5" />
            <span>Force RBD Mirror Resync</span>
          </button>
        </div>
      ) : (
        actionBanner && (
          <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{actionBanner}</span>
          </div>
        )
      )}

      {/* Chart + Volume Integrity Matrix */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 5 Cols: Off-Site Sync Latency & Snapshot Success Chart */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-slate-100">
              <CloudUpload className="w-3.5 h-3.5 text-cyan-400" />
              <span>Off-Site Sync Latency (s) vs RPO SLA</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              Success {metrics.avgSuccess}% · {metrics.verifiedCount}/{volumes.length} verified
            </span>
          </div>

          <div className="h-[205px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={syncHistory} margin={{ top: 8, right: 10, left: -18, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 10 }} unit="s" />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    fontSize: '11px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '11px' }} />
                <ReferenceLine
                  y={drConfig.rpoSlaSec}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                  label={{
                    value: `RPO SLA ${drConfig.rpoSlaSec}s`,
                    position: 'insideTopRight',
                    fill: '#fbbf24',
                    fontSize: 10,
                  }}
                />
                <Area
                  type="monotone"
                  dataKey="offsiteSyncSec"
                  name="Off-Site Sync Lag (s)"
                  stroke="#22d3ee"
                  fill="#22d3ee"
                  fillOpacity={0.22}
                  strokeWidth={2}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 7 Cols: Cinder Volume Snapshot Integrity Table */}
        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-1.5 font-semibold text-slate-100">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              <span>Cinder Volume Backup &amp; Cryptographic Snapshot Audit</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Barbican LUKS2 + SHA-256 Digest
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                <tr>
                  <th className="py-1.5 pr-3">Cinder Volume · Tenant</th>
                  <th className="py-1.5 pr-3">Backup Policy</th>
                  <th className="py-1.5 pr-3">Success Rate</th>
                  <th className="py-1.5 pr-3">Off-Site Sync</th>
                  <th className="py-1.5 text-right">Integrity</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono">
                {volumes.map((row) => {
                  const statusTone =
                    row.integrityStatus === 'VERIFIED'
                      ? 'text-emerald-300'
                      : row.integrityStatus === 'SYNC_LAG'
                      ? 'text-amber-300 font-semibold'
                      : 'text-rose-300 font-semibold';

                  return (
                    <tr key={row.volumeId} className="hover:bg-slate-900/50">
                      <td className="py-2 pr-3">
                        <div className="text-slate-100 font-semibold">{row.volumeName}</div>
                        <div className="text-[10.5px] text-slate-500">
                          {row.tenant} · {row.pool}
                        </div>
                      </td>
                      <td className="py-2 pr-3 font-sans text-[11.5px] text-slate-300">
                        <div>{row.backupPolicy}</div>
                        <div className="font-mono text-[10.5px] text-slate-500">
                          {row.checksumAlg}
                        </div>
                      </td>
                      <td className="py-2 pr-3 tabular-nums">
                        <span
                          className={
                            row.successRatePct >= 99.5
                              ? 'text-emerald-300 font-semibold'
                              : 'text-amber-300 font-semibold'
                          }
                        >
                          {row.successRatePct.toFixed(1)}%
                        </span>
                      </td>
                      <td className="py-2 pr-3 tabular-nums">
                        <span
                          className={
                            row.offsiteSyncSec > drConfig.rpoSlaSec
                              ? 'text-amber-300 font-semibold'
                              : 'text-cyan-300'
                          }
                        >
                          {row.offsiteSyncSec.toFixed(1)}s
                        </span>
                      </td>
                      <td className={`py-2 text-right text-[11px] ${statusTone}`}>
                        {row.integrityStatus}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
