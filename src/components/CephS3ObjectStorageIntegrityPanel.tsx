import React, { useEffect, useMemo, useState } from 'react';
import {
  AlertTriangle,
  CheckCircle2,
  Database,
  Download,
  RefreshCw,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import {
  ResponsiveContainer,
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

type GatewayKind = 'CEPH_RGW' | 'OPENSTACK_SWIFT';
type GatewayFilter = 'ALL' | 'CEPH_RGW' | 'OPENSTACK_SWIFT' | 'ISSUES';

interface ObjectBucketIntegrityRow {
  id: string;
  bucketUri: string;
  gateway: GatewayKind;
  zonePair: string;
  encryptionMode: string;
  objectsPrimary: number;
  objectsReplica: number;
  metadataStatus: 'CONSISTENT' | 'INDEX_DRIFT' | 'SYNC_LAG';
  replicationLagSec: number;
  checksumVerifiedPct: number;
  lastAuditZ: string;
}

interface LagHistoryPoint {
  timeZ: string;
  rgwLagSec: number;
  swiftLagSec: number;
}

interface CephS3ObjectStorageIntegrityPanelProps {
  clusterKey: string;
  isStreaming: boolean;
}

function buildInitialBuckets(clusterKey: string): ObjectBucketIntegrityRow[] {
  const nowZ = formatZuluTime();
  const zoneSuffix =
    clusterKey === 'telco-5g-ceph'
      ? 'eu-west ↔ eu-central'
      : clusterKey === 'ovh-gra11-ceph'
      ? 'gra11 ↔ sbg5'
      : 'mil-core-a ↔ mil-core-b';

  return [
    {
      id: 'bkt-siem-worm',
      bucketUri: 's3://aegiscore-siem-immutable',
      gateway: 'CEPH_RGW',
      zonePair: zoneSuffix,
      encryptionMode: 'SSE-KMS (Barbican LUKS2) · WORM',
      objectsPrimary: 1482910,
      objectsReplica: 1482910,
      metadataStatus: 'CONSISTENT',
      replicationLagSec: 2.1,
      checksumVerifiedPct: 100.0,
      lastAuditZ: nowZ,
    },
    {
      id: 'bkt-5g-cdr',
      bucketUri: 's3://telco-5g-cdr-archive',
      gateway: 'CEPH_RGW',
      zonePair: zoneSuffix,
      encryptionMode: 'SSE-S3 AES-256-GCM · EC 4+2',
      objectsPrimary: 942380,
      objectsReplica: 942238,
      metadataStatus: 'INDEX_DRIFT',
      replicationLagSec: 18.6,
      checksumVerifiedPct: 99.98,
      lastAuditZ: nowZ,
    },
    {
      id: 'bkt-cinder-bkp',
      bucketUri: 's3://cinder-volume-backups',
      gateway: 'CEPH_RGW',
      zonePair: zoneSuffix,
      encryptionMode: 'Barbican KMIP AES-256',
      objectsPrimary: 318450,
      objectsReplica: 318450,
      metadataStatus: 'CONSISTENT',
      replicationLagSec: 3.4,
      checksumVerifiedPct: 100.0,
      lastAuditZ: nowZ,
    },
    {
      id: 'sw-glance-img',
      bucketUri: 'swift://glance-golden-images',
      gateway: 'OPENSTACK_SWIFT',
      zonePair: 'swift-az1 ↔ swift-az2',
      encryptionMode: 'Swift Keymaster + ML-DSA Signed',
      objectsPrimary: 4820,
      objectsReplica: 4820,
      metadataStatus: 'CONSISTENT',
      replicationLagSec: 1.8,
      checksumVerifiedPct: 100.0,
      lastAuditZ: nowZ,
    },
    {
      id: 'sw-nova-snap',
      bucketUri: 'swift://nova-ephemeral-snapshots',
      gateway: 'OPENSTACK_SWIFT',
      zonePair: 'swift-az1 ↔ swift-az2',
      encryptionMode: 'Barbican AES-256-CTR',
      objectsPrimary: 62140,
      objectsReplica: 62092,
      metadataStatus: 'SYNC_LAG',
      replicationLagSec: 16.4,
      checksumVerifiedPct: 99.92,
      lastAuditZ: nowZ,
    },
    {
      id: 'sw-dora-evid',
      bucketUri: 'swift://dora-audit-evidence',
      gateway: 'OPENSTACK_SWIFT',
      zonePair: 'swift-az1 ↔ swift-az2',
      encryptionMode: 'TempURL + SHA-256 Manifest',
      objectsPrimary: 19450,
      objectsReplica: 19450,
      metadataStatus: 'CONSISTENT',
      replicationLagSec: 2.5,
      checksumVerifiedPct: 100.0,
      lastAuditZ: nowZ,
    },
  ];
}

function buildInitialLagSeries(): LagHistoryPoint[] {
  const now = Date.now();
  return Array.from({ length: 10 }, (_, idx) => ({
    timeZ: formatZuluTime(new Date(now - (9 - idx) * 6000)),
    rgwLagSec: Number((4.8 + Math.sin(idx * 0.7) * 2.1 + (idx >= 7 ? 8.4 : 0)).toFixed(1)),
    swiftLagSec: Number((3.6 + Math.cos(idx * 0.6) * 1.6 + (idx >= 6 ? 7.2 : 0)).toFixed(1)),
  }));
}

export const CephS3ObjectStorageIntegrityPanel: React.FC<
  CephS3ObjectStorageIntegrityPanelProps
> = ({ clusterKey, isStreaming }) => {
  const [buckets, setBuckets] = useState<ObjectBucketIntegrityRow[]>(() =>
    buildInitialBuckets(clusterKey)
  );
  const [lagHistory, setLagHistory] = useState<LagHistoryPoint[]>(buildInitialLagSeries);
  const [gatewayFilter, setGatewayFilter] = useState<GatewayFilter>('ALL');
  const [auditNotice, setAuditNotice] = useState<string | null>(null);

  useEffect(() => {
    setBuckets(buildInitialBuckets(clusterKey));
    setLagHistory(buildInitialLagSeries());
    setAuditNotice(null);
  }, [clusterKey]);

  // Live replication lag telemetry ticks
  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      setBuckets((prev) => {
        const next = prev.map((row) => {
          const jitter = (Math.random() - 0.48) * 0.8;
          const nextLag = Number(Math.max(0.9, row.replicationLagSec + jitter).toFixed(1));
          return {
            ...row,
            replicationLagSec: nextLag,
            lastAuditZ: formatZuluTime(),
          };
        });

        const rgwRows = next.filter((b) => b.gateway === 'CEPH_RGW');
        const swiftRows = next.filter((b) => b.gateway === 'OPENSTACK_SWIFT');
        const avgRgw = Number(
          (rgwRows.reduce((s, r) => s + r.replicationLagSec, 0) / Math.max(1, rgwRows.length)).toFixed(1)
        );
        const avgSwift = Number(
          (
            swiftRows.reduce((s, r) => s + r.replicationLagSec, 0) /
            Math.max(1, swiftRows.length)
          ).toFixed(1)
        );

        setLagHistory((hist) => [
          ...hist.slice(-11),
          { timeZ: formatZuluTime(), rgwLagSec: avgRgw, swiftLagSec: avgSwift },
        ]);

        return next;
      });
    }, 4500);
    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const filteredBuckets = useMemo(() => {
    return buckets.filter((b) => {
      if (gatewayFilter === 'CEPH_RGW') return b.gateway === 'CEPH_RGW';
      if (gatewayFilter === 'OPENSTACK_SWIFT') return b.gateway === 'OPENSTACK_SWIFT';
      if (gatewayFilter === 'ISSUES') return b.metadataStatus !== 'CONSISTENT';
      return true;
    });
  }, [buckets, gatewayFilter]);

  const issueCount = useMemo(
    () => buckets.filter((b) => b.metadataStatus !== 'CONSISTENT').length,
    [buckets]
  );

  const avgRgwLag = useMemo(() => {
    const rows = buckets.filter((b) => b.gateway === 'CEPH_RGW');
    return (rows.reduce((s, r) => s + r.replicationLagSec, 0) / Math.max(1, rows.length)).toFixed(1);
  }, [buckets]);

  const avgSwiftLag = useMemo(() => {
    const rows = buckets.filter((b) => b.gateway === 'OPENSTACK_SWIFT');
    return (rows.reduce((s, r) => s + r.replicationLagSec, 0) / Math.max(1, rows.length)).toFixed(1);
  }, [buckets]);

  const handleResyncBucket = (id: string) => {
    const target = buckets.find((b) => b.id === id);
    if (!target) return;
    const nowZ = formatZuluTime();
    setBuckets((prev) =>
      prev.map((row) =>
        row.id === id
          ? {
              ...row,
              objectsReplica: row.objectsPrimary,
              metadataStatus: 'CONSISTENT',
              replicationLagSec: Number((1.4 + Math.random() * 1.2).toFixed(1)),
              checksumVerifiedPct: 100.0,
              lastAuditZ: nowZ,
            }
          : row
      )
    );
    setAuditNotice(
      `[${nowZ}] Reconciled ${target.bucketUri} via ${
        target.gateway === 'CEPH_RGW'
          ? 'radosgw-admin bucket check --fix --check-objects'
          : 'swift-container-sync --reconcile'
      } — 100% metadata parity restored.`
    );
  };

  const handleRunFullAudit = () => {
    const nowZ = formatZuluTime();
    setBuckets((prev) =>
      prev.map((row) => ({
        ...row,
        objectsReplica: row.objectsPrimary,
        metadataStatus: 'CONSISTENT',
        replicationLagSec: Number((1.5 + Math.random() * 1.6).toFixed(1)),
        checksumVerifiedPct: 100.0,
        lastAuditZ: nowZ,
      }))
    );
    setAuditNotice(
      `[${nowZ}] Verified bucket index metadata & ETag/SHA-256 manifests across all ${buckets.length} Ceph RGW and OpenStack Swift endpoints.`
    );
  };

  const handleSimulateIndexDrift = () => {
    const nowZ = formatZuluTime();
    setBuckets((prev) =>
      prev.map((row, idx) =>
        idx === 1
          ? {
              ...row,
              objectsReplica: Math.max(0, row.objectsPrimary - 184),
              metadataStatus: 'INDEX_DRIFT',
              replicationLagSec: 22.4,
              checksumVerifiedPct: 99.96,
              lastAuditZ: nowZ,
            }
          : row
      )
    );
    setAuditNotice(null);
  };

  const handleExportReport = () => {
    const payload = {
      schema: 'AegisCore-Object-Storage-Integrity-v1',
      clusterKey,
      exportedAt: new Date().toISOString(),
      avgRgwLagSec: Number(avgRgwLag),
      avgSwiftLagSec: Number(avgSwiftLag),
      buckets,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `s3-swift-integrity-${clusterKey}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="pt-5 border-t border-slate-800 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                issueCount > 0
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {issueCount > 0
                ? `${issueCount} Bucket / Container Sync Issue${issueCount > 1 ? 's' : ''}`
                : 'All 6 RGW & Swift Containers Consistent'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">Ceph RGW Mean {avgRgwLag}s</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-violet-300">OpenStack Swift Mean {avgSwiftLag}s</span>
            <span aria-hidden="true">·</span>
            <span>RPO SLA &le; 15s</span>
          </div>

          <h3 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
            <Database className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>S3 / Object Storage Integrity — Ceph RGW &amp; OpenStack Swift Gateways</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleSimulateIndexDrift}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-[11px] font-mono text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Simulate Index Drift</span>
          </button>

          <button
            type="button"
            onClick={handleRunFullAudit}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Verify &amp; Resync All</span>
          </button>

          <button
            type="button"
            onClick={handleExportReport}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3 h-3 text-slate-400" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {auditNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{auditNotice}</span>
        </div>
      )}

      {/* Replication Lag Chart + Distributed Bucket Metadata Table */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left 5 Cols: Live RGW vs Swift Replication Lag Chart */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-100">
              Cross-Zone Replication Lag (Seconds)
            </span>
            <span className="text-[11px] font-mono text-slate-400">RGW vs Swift</span>
          </div>

          <div className="h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={lagHistory} margin={{ top: 8, right: 12, left: -16, bottom: 0 }}>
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
                  y={15}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                  label={{
                    value: 'RPO SLA 15s',
                    position: 'insideTopRight',
                    fill: '#fbbf24',
                    fontSize: 10,
                  }}
                />
                <Line
                  type="monotone"
                  dataKey="rgwLagSec"
                  name="Ceph RGW Multisite (s)"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  dot={false}
                />
                <Line
                  type="monotone"
                  dataKey="swiftLagSec"
                  name="OpenStack Swift Sync (s)"
                  stroke="#a78bfa"
                  strokeWidth={2}
                  dot={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 7 Cols: Bucket & Container Metadata Consistency Table */}
        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-xs font-semibold text-slate-100">
              Bucket &amp; Container Metadata Consistency Matrix
            </span>
            <div
              role="group"
              aria-label="Filter object storage gateways"
              className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-[10.5px]"
            >
              {(
                [
                  { id: 'ALL', label: 'All (6)' },
                  { id: 'CEPH_RGW', label: 'Ceph RGW' },
                  { id: 'OPENSTACK_SWIFT', label: 'Swift' },
                  { id: 'ISSUES', label: `Drift/Lag (${issueCount})` },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setGatewayFilter(tab.id)}
                  className={`px-2 py-0.5 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    gatewayFilter === tab.id
                      ? 'bg-slate-800 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="border-b border-slate-800 text-[10.5px] font-mono text-slate-400">
                <tr>
                  <th className="py-2 pr-3">Bucket / Container</th>
                  <th className="py-2 pr-3">Gateway &amp; Zones</th>
                  <th className="py-2 pr-3">Object Parity</th>
                  <th className="py-2 pr-3">Lag</th>
                  <th className="py-2 pr-3">Metadata State</th>
                  <th className="py-2 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 font-mono text-[11px]">
                {filteredBuckets.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="py-6 text-center text-slate-400 font-sans text-xs">
                      All Ceph RGW buckets and OpenStack Swift containers are consistent with zero
                      drift.
                    </td>
                  </tr>
                ) : (
                  filteredBuckets.map((row) => {
                    const delta = row.objectsPrimary - row.objectsReplica;
                    return (
                      <tr key={row.id} className="hover:bg-slate-900/60">
                        <td className="py-2.5 pr-3">
                          <div className="text-slate-100 font-semibold">{row.bucketUri}</div>
                          <div className="text-[10px] text-slate-500 font-sans">
                            {row.encryptionMode}
                          </div>
                        </td>
                        <td className="py-2.5 pr-3">
                          <div
                            className={
                              row.gateway === 'CEPH_RGW' ? 'text-cyan-300' : 'text-violet-300'
                            }
                          >
                            {row.gateway === 'CEPH_RGW' ? 'Ceph RGW' : 'OpenStack Swift'}
                          </div>
                          <div className="text-[10px] text-slate-500">{row.zonePair}</div>
                        </td>
                        <td className="py-2.5 pr-3 tabular-nums">
                          <div className="text-slate-200">
                            {row.objectsReplica.toLocaleString()} /{' '}
                            {row.objectsPrimary.toLocaleString()}
                          </div>
                          <div className="text-[10px] text-slate-500">
                            {delta > 0
                              ? `-${delta} objs pending`
                              : `${row.checksumVerifiedPct.toFixed(2)}% ETag match`}
                          </div>
                        </td>
                        <td
                          className={`py-2.5 pr-3 tabular-nums font-semibold ${
                            row.replicationLagSec > 15 ? 'text-rose-300' : 'text-emerald-300'
                          }`}
                        >
                          {row.replicationLagSec.toFixed(1)}s
                        </td>
                        <td className="py-2.5 pr-3 whitespace-nowrap">
                          {row.metadataStatus === 'CONSISTENT' ? (
                            <span className="inline-flex items-center gap-1 text-emerald-300">
                              <ShieldCheck className="w-3.5 h-3.5" />
                              <span>CONSISTENT</span>
                            </span>
                          ) : (
                            <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                              <AlertTriangle className="w-3.5 h-3.5" />
                              <span>{row.metadataStatus.replace('_', ' ')}</span>
                            </span>
                          )}
                        </td>
                        <td className="py-2.5 text-right">
                          {row.metadataStatus !== 'CONSISTENT' ? (
                            <button
                              type="button"
                              onClick={() => handleResyncBucket(row.id)}
                              className="px-2 py-1 rounded bg-amber-500/20 hover:bg-amber-500/30 border border-amber-500/50 text-[10.5px] text-amber-200 font-semibold cursor-pointer whitespace-nowrap"
                            >
                              Resync Index
                            </button>
                          ) : (
                            <span className="text-[10.5px] text-slate-500">Synced</span>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
