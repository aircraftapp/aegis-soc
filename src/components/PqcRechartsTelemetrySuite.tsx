import React, { useEffect, useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  PieChart,
  Pie,
  Cell,
  ScatterChart,
  Scatter,
  XAxis,
  YAxis,
  ZAxis,
  Tooltip,
  CartesianGrid,
  BarChart,
  Bar,
  ReferenceLine,
} from 'recharts';
import {
  Gauge,
  AlertTriangle,
  ShieldCheck,
  Activity,
  Globe,
  Sliders,
  Zap,
  CheckCircle2,
  Flame,
} from 'lucide-react';

interface GeoNodePqcProfile {
  id: string;
  name: string;
  region: 'EMEA' | 'APAC' | 'AMER';
  countryCode: string;
  aesGcmBaseMs: number;
  mlKem768BaseMs: number;
  trafficWeightPct: number;
  hwOffload: 'AES-NI + AVX-512' | 'ARMv9 Crypto' | 'QAT Hardware' | 'Software Fallback';
  workloads: {
    handshake: number; // +ms overhead ML-KEM-768 vs AES-GCM
    control64b: number;
    api15kb: number;
    telemetry64k: number;
    vaultBulk: number;
  };
}

const GEO_NODE_PROFILES: GeoNodePqcProfile[] = [
  {
    id: 'fra-de',
    name: 'Frankfurt Tier-0',
    region: 'EMEA',
    countryCode: 'DE',
    aesGcmBaseMs: 3.2,
    mlKem768BaseMs: 4.9,
    trafficWeightPct: 26,
    hwOffload: 'AES-NI + AVX-512',
    workloads: { handshake: 2.35, control64b: 0.92, api15kb: 1.48, telemetry64k: 1.84, vaultBulk: 2.18 },
  },
  {
    id: 'par-fr',
    name: 'Paris SecNumCloud',
    region: 'EMEA',
    countryCode: 'FR',
    aesGcmBaseMs: 3.6,
    mlKem768BaseMs: 5.5,
    trafficWeightPct: 22,
    hwOffload: 'QAT Hardware',
    workloads: { handshake: 2.52, control64b: 1.05, api15kb: 1.62, telemetry64k: 2.08, vaultBulk: 2.41 },
  },
  {
    id: 'sto-se',
    name: 'Stockholm Zero-Trust',
    region: 'EMEA',
    countryCode: 'SE',
    aesGcmBaseMs: 4.1,
    mlKem768BaseMs: 6.4,
    trafficWeightPct: 14,
    hwOffload: 'AES-NI + AVX-512',
    workloads: { handshake: 2.94, control64b: 1.24, api15kb: 1.96, telemetry64k: 2.45, vaultBulk: 2.88 },
  },
  {
    id: 'zrh-ch',
    name: 'Zurich Clearing Core',
    region: 'EMEA',
    countryCode: 'CH',
    aesGcmBaseMs: 2.9,
    mlKem768BaseMs: 4.5,
    trafficWeightPct: 16,
    hwOffload: 'QAT Hardware',
    workloads: { handshake: 2.12, control64b: 0.84, api15kb: 1.35, telemetry64k: 1.71, vaultBulk: 2.05 },
  },
  {
    id: 'sin-sg',
    name: 'Singapore APAC Edge',
    region: 'APAC',
    countryCode: 'SG',
    aesGcmBaseMs: 7.4,
    mlKem768BaseMs: 11.2,
    trafficWeightPct: 12,
    hwOffload: 'ARMv9 Crypto',
    workloads: { handshake: 4.45, control64b: 1.98, api15kb: 3.12, telemetry64k: 3.86, vaultBulk: 4.28 },
  },
  {
    id: 'iad-us',
    name: 'Virginia AMER Bridge',
    region: 'AMER',
    countryCode: 'US',
    aesGcmBaseMs: 6.8,
    mlKem768BaseMs: 10.1,
    trafficWeightPct: 10,
    hwOffload: 'Software Fallback',
    workloads: { handshake: 4.18, control64b: 1.75, api15kb: 2.74, telemetry64k: 3.42, vaultBulk: 3.92 },
  },
];

const WORKLOAD_COLUMNS = [
  { key: 'handshake', label: 'mTLS Handshake' },
  { key: 'control64b', label: '64B Control' },
  { key: 'api15kb', label: '1.5KB GraphQL' },
  { key: 'telemetry64k', label: '64KB Telemetry' },
  { key: 'vaultBulk', label: 'Bulk Vault Sync' },
] as const;

type WorkloadKey = (typeof WORKLOAD_COLUMNS)[number]['key'];

interface HeatmapCellPoint {
  xIndex: number;
  yIndex: number;
  workloadLabel: string;
  nodeId: string;
  nodeName: string;
  region: string;
  hwOffload: string;
  overheadMs: number;
  aesBaseMs: number;
  mlKemTotalMs: number;
  overheadPct: number;
}

function getHeatCellColor(overheadMs: number, warnMs: number, critMs: number): string {
  if (overheadMs >= critMs) return '#ef4444';
  if (overheadMs >= warnMs) return '#f59e0b';
  if (overheadMs >= warnMs * 0.65) return '#06b6d4';
  return '#10b981';
}

// Custom rounded square cell shape for Recharts ScatterChart heatmap
const HeatmapRectShape = (props: any) => {
  const { cx, cy, payload, warnThresholdMs, critThresholdMs } = props;
  if (typeof cx !== 'number' || typeof cy !== 'number' || !payload) return null;
  const fill = getHeatCellColor(payload.overheadMs, warnThresholdMs, critThresholdMs);
  const w = 68;
  const h = 30;
  return (
    <g>
      <rect
        x={cx - w / 2}
        y={cy - h / 2}
        width={w}
        height={h}
        rx={5}
        fill={fill}
        fillOpacity={0.86}
        stroke="#0f172a"
        strokeWidth={1.5}
      />
      <text
        x={cx}
        y={cy + 3.5}
        textAnchor="middle"
        fill="#f8fafc"
        fontSize={10.5}
        fontWeight={700}
        fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
      >
        +{payload.overheadMs.toFixed(2)}ms
      </text>
    </g>
  );
};

export const PqcRechartsTelemetrySuite: React.FC = () => {
  // Operational thresholds (configurable by SOC)
  const [warnThresholdMs, setWarnThresholdMs] = useState<number>(2.4);
  const [critThresholdMs, setCritThresholdMs] = useState<number>(3.6);
  const [liveBurstMode, setLiveBurstMode] = useState<boolean>(false);
  const [jitterTick, setJitterTick] = useState<number>(0);

  // Enabled geo-nodes for projected production traffic impact & heatmap
  const [enabledNodeIds, setEnabledNodeIds] = useState<string[]>(
    GEO_NODE_PROFILES.map((n) => n.id)
  );

  useEffect(() => {
    const timer = window.setInterval(() => {
      setJitterTick((t) => (t + 1) % 60);
    }, 2400);
    return () => window.clearInterval(timer);
  }, []);

  const toggleGeoNode = (id: string) => {
    setEnabledNodeIds((prev) => {
      if (prev.includes(id)) {
        if (prev.length === 1) return prev; // Keep at least 1 geo-node active
        return prev.filter((item) => item !== id);
      }
      return [...prev, id];
    });
  };

  const activeNodes = useMemo(
    () => GEO_NODE_PROFILES.filter((n) => enabledNodeIds.includes(n.id)),
    [enabledNodeIds]
  );

  // Deterministic live micro-jitter + optional load burst multiplier
  const liveTelemetry = useMemo(() => {
    const burstBoost = liveBurstMode ? 1.55 : 1.0;
    const wave = Math.sin(jitterTick * 0.55) * 0.14;

    const totalWeight = activeNodes.reduce((sum, n) => sum + n.trafficWeightPct, 0) || 1;
    let weightedAesMs = 0;
    let weightedMlKemMs = 0;
    let peakOverheadMs = 0;

    const perNodeComparison = activeNodes.map((node, idx) => {
      const nodeWave = Math.cos((jitterTick + idx * 2) * 0.45) * 0.09;
      const aesMs = Number((node.aesGcmBaseMs + nodeWave * 0.4).toFixed(2));
      const baseOverhead = node.mlKem768BaseMs - node.aesGcmBaseMs;
      const mlKemOverhead = Number(
        Math.max(0.45, baseOverhead * burstBoost + wave + nodeWave).toFixed(2)
      );
      const mlKemMs = Number((aesMs + mlKemOverhead).toFixed(2));
      const pctDelta = Math.round((mlKemOverhead / Math.max(0.1, aesMs)) * 100);

      weightedAesMs += aesMs * (node.trafficWeightPct / totalWeight);
      weightedMlKemMs += mlKemMs * (node.trafficWeightPct / totalWeight);
      if (mlKemOverhead > peakOverheadMs) peakOverheadMs = mlKemOverhead;

      return {
        ...node,
        aesMs,
        mlKemMs,
        overheadMs: mlKemOverhead,
        pctDelta,
      };
    });

    const avgAesMs = Number(weightedAesMs.toFixed(2));
    const avgMlKemMs = Number(weightedMlKemMs.toFixed(2));
    const avgOverheadMs = Number(Math.max(0.2, avgMlKemMs - avgAesMs).toFixed(2));
    const overheadPct = Math.round((avgOverheadMs / Math.max(0.1, avgAesMs)) * 100);

    // Performance Impact Score (0 = zero overhead, 100 = severe degradation)
    const impactScore = Math.min(100, Math.max(4, Math.round((avgOverheadMs / 5.5) * 100)));

    const alertLevel: 'OPTIMAL' | 'WARNING' | 'CRITICAL' =
      avgOverheadMs >= critThresholdMs
        ? 'CRITICAL'
        : avgOverheadMs >= warnThresholdMs
        ? 'WARNING'
        : 'OPTIMAL';

    return {
      avgAesMs,
      avgMlKemMs,
      avgOverheadMs,
      peakOverheadMs: Number(peakOverheadMs.toFixed(2)),
      overheadPct,
      impactScore,
      alertLevel,
      perNodeComparison,
    };
  }, [activeNodes, liveBurstMode, jitterTick, warnThresholdMs, critThresholdMs]);

  // Recharts Semi-Circular Gauge Data (0 .. 6.0 ms max scale)
  const gaugeMaxMs = 6.0;
  const clampedOverhead = Math.min(gaugeMaxMs, liveTelemetry.avgOverheadMs);
  const gaugeArcData = useMemo(() => {
    const activeColor =
      liveTelemetry.alertLevel === 'CRITICAL'
        ? '#ef4444'
        : liveTelemetry.alertLevel === 'WARNING'
        ? '#f59e0b'
        : '#10b981';
    return [
      { name: 'ML-KEM-768 Overhead', value: clampedOverhead, color: activeColor },
      { name: 'Remaining Budget', value: Math.max(0.05, gaugeMaxMs - clampedOverhead), color: '#1e293b' },
    ];
  }, [clampedOverhead, liveTelemetry.alertLevel]);

  // Outer threshold reference ring for the Recharts Gauge
  const thresholdBandData = useMemo(
    () => [
      { name: 'Nominal Band', value: warnThresholdMs, color: '#065f46' },
      { name: 'Warning Band', value: Math.max(0.2, critThresholdMs - warnThresholdMs), color: '#92400e' },
      { name: 'Critical Band', value: Math.max(0.2, gaugeMaxMs - critThresholdMs), color: '#7f1d1d' },
    ],
    [warnThresholdMs, critThresholdMs]
  );

  // Recharts ScatterChart Heatmap dataset (Active Geo-Nodes x Traffic Profiles)
  const heatmapPoints = useMemo<HeatmapCellPoint[]>(() => {
    const burstBoost = liveBurstMode ? 1.55 : 1.0;
    const points: HeatmapCellPoint[] = [];
    activeNodes.forEach((node, yIdx) => {
      WORKLOAD_COLUMNS.forEach((col, xIdx) => {
        const rawOverhead = node.workloads[col.key as WorkloadKey];
        const overheadMs = Number((rawOverhead * burstBoost).toFixed(2));
        const mlKemTotalMs = Number((node.aesGcmBaseMs + overheadMs).toFixed(2));
        const overheadPct = Math.round((overheadMs / Math.max(0.1, node.aesGcmBaseMs)) * 100);
        points.push({
          xIndex: xIdx,
          yIndex: yIdx,
          workloadLabel: col.label,
          nodeId: node.id,
          nodeName: `${node.name} (${node.countryCode})`,
          region: node.region,
          hwOffload: node.hwOffload,
          overheadMs,
          aesBaseMs: node.aesGcmBaseMs,
          mlKemTotalMs,
          overheadPct,
        });
      });
    });
    return points;
  }, [activeNodes, liveBurstMode]);

  return (
    <section
      aria-label="PQC Tunnelling Latency Gauge and Encryption Overhead Heatmap"
      className="space-y-6"
    >
      {/* SOC Threshold Alert Banner when ML-KEM-768 overhead exceeds operational SLA */}
      {liveTelemetry.alertLevel !== 'OPTIMAL' && (
        <div
          role="alert"
          className={`rounded-xl border px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3 ${
            liveTelemetry.alertLevel === 'CRITICAL'
              ? 'bg-red-950/60 border-red-600/70 text-red-100'
              : 'bg-amber-950/50 border-amber-500/60 text-amber-100'
          }`}
        >
          <div className="flex items-start gap-2.5 text-xs">
            <AlertTriangle
              className={`w-4 h-4 shrink-0 mt-0.5 ${
                liveTelemetry.alertLevel === 'CRITICAL' ? 'text-red-400' : 'text-amber-400'
              }`}
            />
            <div>
              <div className="font-bold font-mono uppercase">
                SOC PQC LATENCY THRESHOLD {liveTelemetry.alertLevel}: +{liveTelemetry.avgOverheadMs}ms ML-KEM-768 Overhead
              </div>
              <p className="text-slate-200 mt-0.5">
                Projected production overhead exceeds the{' '}
                <span className="font-mono font-semibold">
                  {liveTelemetry.alertLevel === 'CRITICAL' ? critThresholdMs : warnThresholdMs}ms
                </span>{' '}
                operational threshold (Performance Impact Score: {liveTelemetry.impactScore}/100). Recommend enabling Intel QAT / AVX-512 session-ticket caching on software-fallback geo-nodes.
              </p>
            </div>
          </div>
          {liveBurstMode && (
            <button
              type="button"
              onClick={() => setLiveBurstMode(false)}
              className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 shrink-0 cursor-pointer"
            >
              Restore Nominal Load
            </button>
          )}
        </div>
      )}

      {/* Main Split: Panel 1 (Recharts PQC Tunnelling Latency Gauge) + Panel 2 (Recharts PQC Encryption Heatmap) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* LEFT (5 cols): PQC Tunnelling Latency Gauge (Recharts) */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="flex items-start justify-between gap-2">
            <div>
              <div className="text-xs font-mono text-cyan-400 uppercase tracking-wider flex items-center gap-1.5">
                <Gauge className="w-3.5 h-3.5" />
                PQC Tunnelling Latency (Recharts Gauge)
              </div>
              <h2 className="text-base font-bold text-slate-100 mt-1">
                ML-KEM-768 vs. AES-GCM-256 Overhead
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Real-time cryptographic encapsulation overhead across {activeNodes.length} active ZTNA geo-nodes.
              </p>
            </div>

            <button
              type="button"
              onClick={() => setLiveBurstMode((v) => !v)}
              className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-mono font-semibold flex items-center gap-1 shrink-0 cursor-pointer ${
                liveBurstMode
                  ? 'bg-red-600/20 border-red-500/60 text-red-300'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-300'
              }`}
            >
              <Flame className="w-3.5 h-3.5" />
              {liveBurstMode ? 'Burst Active' : 'Test Burst'}
            </button>
          </div>

          {/* Recharts Semi-Circular Gauge */}
          <div className="relative h-[220px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                {/* Outer SLA Threshold Reference Arc */}
                <Pie
                  data={thresholdBandData}
                  dataKey="value"
                  cx="50%"
                  cy="76%"
                  startAngle={180}
                  endAngle={0}
                  innerRadius={96}
                  outerRadius={104}
                  stroke="none"
                  isAnimationActive={false}
                >
                  {thresholdBandData.map((entry, idx) => (
                    <Cell key={`band-${idx}`} fill={entry.color} />
                  ))}
                </Pie>

                {/* Primary Real-Time ML-KEM-768 Overhead Gauge Arc */}
                <Pie
                  data={gaugeArcData}
                  dataKey="value"
                  cx="50%"
                  cy="76%"
                  startAngle={180}
                  endAngle={0}
                  innerRadius={64}
                  outerRadius={90}
                  cornerRadius={5}
                  stroke="none"
                  animationDuration={450}
                >
                  {gaugeArcData.map((entry, idx) => (
                    <Cell key={`arc-${idx}`} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  formatter={(value: any, name: any) => [`${Number(value).toFixed(2)} ms`, String(name)]}
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'ui-monospace, monospace',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>

            {/* Center Numeric Readout inside Gauge */}
            <div className="pointer-events-none absolute inset-x-0 bottom-5 flex flex-col items-center text-center">
              <div className="text-[11px] font-mono text-slate-400 uppercase">ML-KEM-768 Overhead</div>
              <div
                className={`text-3xl font-bold font-mono tabular-nums ${
                  liveTelemetry.alertLevel === 'CRITICAL'
                    ? 'text-red-400'
                    : liveTelemetry.alertLevel === 'WARNING'
                    ? 'text-amber-400'
                    : 'text-emerald-400'
                }`}
              >
                +{liveTelemetry.avgOverheadMs.toFixed(2)}ms
              </div>
              <div className="text-xs font-mono text-slate-300 tabular-nums mt-0.5">
                Impact Score:{' '}
                <span className="font-bold text-cyan-300">{liveTelemetry.impactScore} / 100</span>
                <span className="text-slate-500"> · +{liveTelemetry.overheadPct}% vs AES-GCM</span>
              </div>
            </div>
          </div>

          {/* Direct AES-GCM vs ML-KEM-768 Metric Strip */}
          <div className="grid grid-cols-3 gap-2.5 text-xs font-mono">
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">AES-GCM Base</div>
              <div className="text-sm font-bold text-slate-200 tabular-nums mt-0.5">
                {liveTelemetry.avgAesMs.toFixed(2)} ms
              </div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">ML-KEM-768 Total</div>
              <div className="text-sm font-bold text-cyan-300 tabular-nums mt-0.5">
                {liveTelemetry.avgMlKemMs.toFixed(2)} ms
              </div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] text-slate-500 uppercase">Peak Geo Delta</div>
              <div className="text-sm font-bold text-amber-300 tabular-nums mt-0.5">
                +{liveTelemetry.peakOverheadMs.toFixed(2)} ms
              </div>
            </div>
          </div>

          {/* Operational Threshold Sliders */}
          <div className="pt-3 border-t border-slate-800 space-y-2 text-[11px] font-mono">
            <div className="flex items-center justify-between text-slate-400">
              <span className="flex items-center gap-1.5">
                <Sliders className="w-3.5 h-3.5 text-cyan-400" />
                SOC Alert Thresholds
              </span>
              <span
                className={`font-semibold flex items-center gap-1 ${
                  liveTelemetry.alertLevel === 'OPTIMAL'
                    ? 'text-emerald-400'
                    : liveTelemetry.alertLevel === 'WARNING'
                    ? 'text-amber-400'
                    : 'text-red-400'
                }`}
              >
                {liveTelemetry.alertLevel === 'OPTIMAL' ? (
                  <CheckCircle2 className="w-3 h-3" />
                ) : (
                  <AlertTriangle className="w-3 h-3" />
                )}
                {liveTelemetry.alertLevel}
              </span>
            </div>
            <div className="grid grid-cols-2 gap-3">
              <label className="space-y-1">
                <span className="flex items-center justify-between text-slate-400">
                  <span>Warn SLA</span>
                  <span className="text-amber-300 tabular-nums">{warnThresholdMs.toFixed(1)}ms</span>
                </span>
                <input
                  type="range"
                  min={1.0}
                  max={3.5}
                  step={0.1}
                  value={warnThresholdMs}
                  onChange={(e) => {
                    const nextWarn = Number(e.target.value);
                    setWarnThresholdMs(nextWarn);
                    if (nextWarn >= critThresholdMs) {
                      setCritThresholdMs(Number((nextWarn + 0.5).toFixed(1)));
                    }
                  }}
                  className="w-full accent-amber-400 cursor-pointer"
                />
              </label>
              <label className="space-y-1">
                <span className="flex items-center justify-between text-slate-400">
                  <span>Critical SLA</span>
                  <span className="text-red-400 tabular-nums">{critThresholdMs.toFixed(1)}ms</span>
                </span>
                <input
                  type="range"
                  min={2.0}
                  max={5.5}
                  step={0.1}
                  value={critThresholdMs}
                  onChange={(e) => {
                    const nextCrit = Number(e.target.value);
                    setCritThresholdMs(Math.max(warnThresholdMs + 0.3, nextCrit));
                  }}
                  className="w-full accent-red-500 cursor-pointer"
                />
              </label>
            </div>
          </div>
        </div>

        {/* RIGHT (7 cols): PQC Encryption Heatmap (Recharts) + Interactive Geo-Node Toggles */}
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3">
            <div>
              <div className="text-xs font-mono text-cyan-400 uppercase tracking-wider flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5" />
                PQC Encryption Heatmap (Recharts)
              </div>
              <h2 className="text-base font-bold text-slate-100 mt-1">
                ML-KEM-768 vs. AES-GCM Production Overhead by Geo-Node &amp; Workload
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Toggle sovereign geo-nodes below to inspect projected production latency across handshake, API, telemetry, and vault sync tunnels.
              </p>
            </div>

            <div className="flex items-center gap-2 text-[10px] font-mono shrink-0">
              <span className="text-emerald-400">■ Low</span>
              <span className="text-cyan-400">■ Moderate</span>
              <span className="text-amber-400">■ Warn</span>
              <span className="text-red-400">■ Critical</span>
            </div>
          </div>

          {/* Interactive Geo-Node Toggle Strip */}
          <div className="flex flex-wrap items-center gap-1.5">
            {GEO_NODE_PROFILES.map((node) => {
              const isEnabled = enabledNodeIds.includes(node.id);
              return (
                <button
                  key={node.id}
                  type="button"
                  onClick={() => toggleGeoNode(node.id)}
                  className={`px-2.5 py-1 rounded-md border text-[11px] font-mono transition-colors cursor-pointer flex items-center gap-1.5 ${
                    isEnabled
                      ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                      : 'bg-slate-950 border-slate-800 text-slate-500 hover:text-slate-300'
                  }`}
                >
                  <span>{node.countryCode}</span>
                  <span>{node.name.split(' ')[0]}</span>
                  <span className="text-[10px] opacity-75">({node.region})</span>
                </button>
              );
            })}
          </div>

          {/* Recharts ScatterChart Heatmap Matrix */}
          <div className="w-full h-[245px] bg-slate-950/70 border border-slate-800 rounded-lg p-2">
            <ResponsiveContainer width="100%" height="100%">
              <ScatterChart margin={{ top: 14, right: 20, bottom: 10, left: 10 }}>
                <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" />
                <XAxis
                  type="number"
                  dataKey="xIndex"
                  domain={[-0.6, WORKLOAD_COLUMNS.length - 0.4]}
                  ticks={WORKLOAD_COLUMNS.map((_, i) => i)}
                  tickFormatter={(val) => WORKLOAD_COLUMNS[val]?.label || ''}
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'ui-monospace, monospace' }}
                  interval={0}
                />
                <YAxis
                  type="number"
                  dataKey="yIndex"
                  domain={[-0.6, Math.max(0.6, activeNodes.length - 0.4)]}
                  ticks={activeNodes.map((_, i) => i)}
                  tickFormatter={(val) =>
                    activeNodes[val] ? `${activeNodes[val].countryCode} · ${activeNodes[val].name.split(' ')[0]}` : ''
                  }
                  tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'ui-monospace, monospace' }}
                  width={92}
                />
                <ZAxis type="number" dataKey="overheadMs" range={[200, 200]} />
                <Tooltip
                  cursor={{ strokeDasharray: '3 3', stroke: '#38bdf8' }}
                  content={({ active, payload }) => {
                    if (!active || !payload?.length) return null;
                    const p = payload[0].payload as HeatmapCellPoint;
                    return (
                      <div className="bg-slate-950 border border-slate-700 rounded-lg p-2.5 text-[11px] font-mono space-y-1 shadow-lg">
                        <div className="text-cyan-300 font-bold">
                          {p.nodeName} · {p.workloadLabel}
                        </div>
                        <div className="text-slate-300">
                          AES-GCM Base: <span className="text-slate-100">{p.aesBaseMs.toFixed(2)}ms</span>
                        </div>
                        <div className="text-slate-300">
                          ML-KEM-768 Total:{' '}
                          <span className="text-cyan-200 font-semibold">{p.mlKemTotalMs.toFixed(2)}ms</span>
                        </div>
                        <div className="text-amber-300 font-semibold">
                          PQC Overhead: +{p.overheadMs.toFixed(2)}ms (+{p.overheadPct}%)
                        </div>
                        <div className="text-slate-500">Accel: {p.hwOffload}</div>
                      </div>
                    );
                  }}
                />
                <Scatter
                  data={heatmapPoints}
                  shape={(props: any) => (
                    <HeatmapRectShape
                      {...props}
                      warnThresholdMs={warnThresholdMs}
                      critThresholdMs={critThresholdMs}
                    />
                  )}
                />
              </ScatterChart>
            </ResponsiveContainer>
          </div>

          {/* Companion Projected Production Latency Comparison Bar (Recharts) */}
          <div className="space-y-1.5">
            <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
              <span className="flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-emerald-400" />
                Projected Production Tunnel Latency (AES-GCM vs. ML-KEM-768)
              </span>
              <span className="text-slate-300 tabular-nums">
                Active Geo-Nodes: {activeNodes.length}/{GEO_NODE_PROFILES.length}
              </span>
            </div>
            <div className="w-full h-[115px]">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={liveTelemetry.perNodeComparison}
                  margin={{ top: 6, right: 12, left: -18, bottom: 0 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="countryCode"
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'ui-monospace, monospace' }}
                  />
                  <YAxis
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'ui-monospace, monospace' }}
                    unit="ms"
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'ui-monospace, monospace',
                    }}
                  />
                  <ReferenceLine
                    y={liveTelemetry.avgAesMs + critThresholdMs}
                    stroke="#ef4444"
                    strokeDasharray="4 4"
                  />
                  <Bar dataKey="aesMs" name="AES-GCM (ms)" fill="#38bdf8" radius={[3, 3, 0, 0]} />
                  <Bar dataKey="mlKemMs" name="ML-KEM-768 (ms)" fill="#f59e0b" radius={[3, 3, 0, 0]} />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
