import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Area,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import { Activity, AlertTriangle, ShieldAlert, TrendingUp } from 'lucide-react';
import {
  ComplianceIntegrityLogEntry,
  FirmwareSbomRecord,
  SupplyChainAttackVector,
} from '../utils/firmwareIntegrity';

interface PredictiveIntegrityRiskChartProps {
  records: FirmwareSbomRecord[];
  auditLog: ComplianceIntegrityLogEntry[];
}

interface TimelineRiskPoint {
  dateLabel: string;
  mismatches: number;
  spiFlashCount: number;
  otProxyCount: number;
  kernelDriftCount: number;
  vendorChainCount: number;
  predictedRiskScore: number;
  primaryVector: string;
}

const ATTACK_VECTORS: SupplyChainAttackVector[] = [
  'SPI Flash / Bootloader',
  'Unsigned OT Proxy',
  'Kernel LSM / eBPF Drift',
  'Vendor Supply Chain',
];

const BASE_14D_SERIES: Omit<TimelineRiskPoint, 'mismatches'>[] = [
  { dateLabel: 'Nov 16', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 14, primaryVector: 'Baseline Nominal' },
  { dateLabel: 'Nov 17', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 1, predictedRiskScore: 24, primaryVector: 'Vendor Supply Chain' },
  { dateLabel: 'Nov 18', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 18, primaryVector: 'Baseline Nominal' },
  { dateLabel: 'Nov 19', spiFlashCount: 0, otProxyCount: 1, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 34, primaryVector: 'Unsigned OT Proxy' },
  { dateLabel: 'Nov 20', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 1, vendorChainCount: 0, predictedRiskScore: 31, primaryVector: 'Kernel LSM / eBPF Drift' },
  { dateLabel: 'Nov 21', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 22, primaryVector: 'Baseline Nominal' },
  { dateLabel: 'Nov 22', spiFlashCount: 1, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 46, primaryVector: 'SPI Flash / Bootloader' },
  { dateLabel: 'Nov 23', spiFlashCount: 0, otProxyCount: 1, kernelDriftCount: 0, vendorChainCount: 1, predictedRiskScore: 54, primaryVector: 'Unsigned OT Proxy' },
  { dateLabel: 'Nov 24', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 38, primaryVector: 'Baseline Nominal' },
  { dateLabel: 'Nov 25', spiFlashCount: 1, otProxyCount: 1, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 63, primaryVector: 'SPI Flash / Bootloader' },
  { dateLabel: 'Nov 26', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 1, vendorChainCount: 0, predictedRiskScore: 49, primaryVector: 'Kernel LSM / eBPF Drift' },
  { dateLabel: 'Nov 27', spiFlashCount: 1, otProxyCount: 1, kernelDriftCount: 0, vendorChainCount: 1, predictedRiskScore: 76, primaryVector: 'Unsigned OT Proxy' },
  { dateLabel: 'Nov 28', spiFlashCount: 1, otProxyCount: 1, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 71, primaryVector: 'SPI Flash / Bootloader' },
];

const EXTRA_30D_PREFIX: Omit<TimelineRiskPoint, 'mismatches'>[] = [
  { dateLabel: 'Nov 02', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 12, primaryVector: 'Baseline Nominal' },
  { dateLabel: 'Nov 05', spiFlashCount: 0, otProxyCount: 1, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 26, primaryVector: 'Unsigned OT Proxy' },
  { dateLabel: 'Nov 08', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 15, primaryVector: 'Baseline Nominal' },
  { dateLabel: 'Nov 11', spiFlashCount: 1, otProxyCount: 0, kernelDriftCount: 0, vendorChainCount: 0, predictedRiskScore: 37, primaryVector: 'SPI Flash / Bootloader' },
  { dateLabel: 'Nov 14', spiFlashCount: 0, otProxyCount: 0, kernelDriftCount: 1, vendorChainCount: 0, predictedRiskScore: 29, primaryVector: 'Kernel LSM / eBPF Drift' },
];

export const PredictiveIntegrityRiskChart: React.FC<PredictiveIntegrityRiskChartProps> = ({
  records,
  auditLog,
}) => {
  const [timeframe, setTimeframe] = useState<'14d' | '30d'>('14d');
  const [vectorFilter, setVectorFilter] = useState<'ALL' | SupplyChainAttackVector>('ALL');

  const currentTamperedCount = useMemo(
    () => records.filter((r) => r.deployedObservedSha256 !== r.trustedManufacturerSha256).length,
    [records]
  );

  const sessionTamperEvents = useMemo(
    () => auditLog.filter((e) => e.eventType === 'TAMPER_DETECTED').length,
    [auditLog]
  );

  const chartData = useMemo<TimelineRiskPoint[]>(() => {
    const base =
      timeframe === '30d' ? [...EXTRA_30D_PREFIX, ...BASE_14D_SERIES] : [...BASE_14D_SERIES];

    const liveSpi = Math.max(
      currentTamperedCount > 0 ? 1 : 0,
      records.filter(
        (r) =>
          r.deployedObservedSha256 !== r.trustedManufacturerSha256 && r.assetKind === 'FIREWALL'
      ).length
    );
    const liveKernel = records.filter(
      (r) =>
        r.deployedObservedSha256 !== r.trustedManufacturerSha256 && r.assetKind === 'EDR_SENSOR'
    ).length;
    const liveOt = currentTamperedCount > 0 ? 1 : 0;
    const liveVendor = sessionTamperEvents > 1 ? 1 : 0;

    const liveRiskScore = Math.min(
      98,
      Math.max(12, 22 + currentTamperedCount * 24 + sessionTamperEvents * 8)
    );

    const livePoint: Omit<TimelineRiskPoint, 'mismatches'> = {
      dateLabel: 'Nov 29 (Live)',
      spiFlashCount: liveSpi,
      otProxyCount: liveOt,
      kernelDriftCount: liveKernel,
      vendorChainCount: liveVendor,
      predictedRiskScore: liveRiskScore,
      primaryVector:
        currentTamperedCount === 0
          ? 'All Firmware Verified'
          : liveKernel > 0
            ? 'Kernel LSM / eBPF Drift'
            : 'SPI Flash / Bootloader',
    };

    const fullSeries = [...base, livePoint];

    return fullSeries.map((pt) => {
      const filteredMismatchCount =
        vectorFilter === 'ALL'
          ? pt.spiFlashCount + pt.otProxyCount + pt.kernelDriftCount + pt.vendorChainCount
          : vectorFilter === 'SPI Flash / Bootloader'
            ? pt.spiFlashCount
            : vectorFilter === 'Unsigned OT Proxy'
              ? pt.otProxyCount
              : vectorFilter === 'Kernel LSM / eBPF Drift'
                ? pt.kernelDriftCount
                : pt.vendorChainCount;

      const adjustedRisk =
        vectorFilter === 'ALL'
          ? pt.predictedRiskScore
          : Math.min(95, Math.max(10, Math.round(pt.predictedRiskScore * 0.55 + filteredMismatchCount * 26)));

      return {
        ...pt,
        mismatches: filteredMismatchCount,
        predictedRiskScore: adjustedRisk,
      };
    });
  }, [timeframe, vectorFilter, currentTamperedCount, sessionTamperEvents, records]);

  const totalMismatchesInWindow = useMemo(
    () => chartData.reduce((sum, pt) => sum + pt.mismatches, 0),
    [chartData]
  );

  const latestRiskScore = chartData[chartData.length - 1]?.predictedRiskScore ?? 0;

  const recurringVectorsSummary = useMemo(() => {
    const spiTotal = chartData.reduce((s, p) => s + p.spiFlashCount, 0);
    const otTotal = chartData.reduce((s, p) => s + p.otProxyCount, 0);
    const kernelTotal = chartData.reduce((s, p) => s + p.kernelDriftCount, 0);
    const vendorTotal = chartData.reduce((s, p) => s + p.vendorChainCount, 0);

    return [
      {
        vector: 'SPI Flash / Bootloader' as SupplyChainAttackVector,
        incidents: spiTotal,
        targetSurface: 'Edge & OT Industrial Firewalls',
        mitigation: 'Enforce TPM 2.0 PCR-0/PCR-4 measured boot + hardware write-protect jumpers',
        severity: spiTotal >= 3 ? 'High Recurrence' : 'Moderate',
      },
      {
        vector: 'Unsigned OT Proxy' as SupplyChainAttackVector,
        incidents: otTotal,
        targetSurface: 'Modbus/DNP3 Industrial Gateways',
        mitigation: 'Replace proprietary OT stacks with auditable OpenBSD PF + Suricata OT DPI',
        severity: otTotal >= 3 ? 'High Recurrence' : 'Moderate',
      },
      {
        vector: 'Kernel LSM / eBPF Drift' as SupplyChainAttackVector,
        incidents: kernelTotal,
        targetSurface: 'Linux / BSD EDR Endpoint Sensors',
        mitigation: 'Lock Kernel IMA appraisal mode + reject unsigned LKM/eBPF bytecode',
        severity: kernelTotal >= 2 ? 'Elevated' : 'Watchlist',
      },
      {
        vector: 'Vendor Supply Chain' as SupplyChainAttackVector,
        incidents: vendorTotal,
        targetSurface: 'Third-Party Commercial Appliances',
        mitigation: 'Verify CycloneDX 1.6 SBOM + ML-DSA-65 detached signatures prior to staging',
        severity: vendorTotal >= 2 ? 'Elevated' : 'Watchlist',
      },
    ].sort((a, b) => b.incidents - a.incidents);
  }, [chartData]);

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-0.5">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <TrendingUp className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Predictive Integrity Risk</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Time-series correlation of firmware SHA-256 hash mismatches and projected supply chain attack risk to expose recurring hardware tamper vectors.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Vector Filter */}
          <select
            aria-label="Filter supply chain attack vector"
            value={vectorFilter}
            onChange={(e) => setVectorFilter(e.target.value as 'ALL' | SupplyChainAttackVector)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="ALL">All Attack Vectors</option>
            {ATTACK_VECTORS.map((vec) => (
              <option key={vec} value={vec}>
                {vec}
              </option>
            ))}
          </select>

          {/* Timeframe Segmented Control */}
          <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
            {(['14d', '30d'] as const).map((tf) => (
              <button
                key={tf}
                type="button"
                onClick={() => setTimeframe(tf)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  timeframe === tf
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tf === '14d' ? '14 Days' : '30 Days'}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Key Predictive Summary Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Hash Mismatches ({timeframe})</div>
          <div className="text-xl font-bold font-mono tabular-nums text-rose-400 mt-0.5">
            {totalMismatchesInWindow}
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {vectorFilter === 'ALL' ? 'Across 4 supply chain vectors' : vectorFilter}
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Current Predictive Risk Index</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              latestRiskScore >= 65
                ? 'text-rose-400'
                : latestRiskScore >= 40
                  ? 'text-amber-400'
                  : 'text-emerald-400'
            }`}
          >
            {latestRiskScore} / 100
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {latestRiskScore >= 65 ? 'Above SecNumCloud escalation threshold' : 'Within controlled tolerance'}
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Top Recurring Vector</div>
          <div className="text-sm font-bold font-mono text-amber-300 mt-1.5 truncate">
            {recurringVectorsSummary[0]?.vector}
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            {recurringVectorsSummary[0]?.incidents} recurring detections
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Live Fleet Drift State</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              currentTamperedCount > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {currentTamperedCount} Active
          </div>
          <div className="text-[11px] font-mono text-slate-400">
            {currentTamperedCount > 0 ? 'Immediate isolation advised' : 'Zero active mismatches'}
          </div>
        </div>
      </div>

      {/* Recharts ComposedChart: Firmware Hash Mismatches vs Predictive Supply Chain Risk */}
      <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
          <div className="flex items-center gap-2">
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span>Firmware Hash Mismatches (Bars) &amp; Projected Risk Score (Line)</span>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="text-rose-400">■ Hash Mismatches</span>
            <span>·</span>
            <span className="text-amber-400">— Predictive Risk (0–100)</span>
            <span>·</span>
            <span className="text-cyan-400">--- Escalation Threshold (65)</span>
          </div>
        </div>

        <div className="w-full h-[270px]">
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart
              data={chartData}
              margin={{ top: 12, right: 16, left: -8, bottom: 4 }}
            >
              <defs>
                <linearGradient id="predictiveRiskFill" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.28} />
                  <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
              <XAxis
                dataKey="dateLabel"
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                tickLine={false}
              />
              <YAxis
                yAxisId="left"
                allowDecimals={false}
                stroke="#64748b"
                tick={{ fill: '#f43f5e', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                tickLine={false}
                domain={[0, 'dataMax + 1']}
              />
              <YAxis
                yAxisId="right"
                orientation="right"
                domain={[0, 100]}
                stroke="#64748b"
                tick={{ fill: '#f59e0b', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                tickLine={false}
              />
              <Tooltip
                contentStyle={{
                  backgroundColor: '#0f172a',
                  borderColor: '#334155',
                  borderRadius: '0.5rem',
                  fontSize: '12px',
                  fontFamily: 'JetBrains Mono, monospace',
                  color: '#e2e8f0',
                }}
                formatter={(value: unknown, name: unknown) => {
                  const label = String(name ?? '');
                  if (label === 'mismatches') return [`${value} mismatch(es)`, 'Firmware Hash Mismatches'];
                  if (label === 'predictedRiskScore') return [`${value} / 100`, 'Predictive Integrity Risk'];
                  return [String(value), label];
                }}
                labelFormatter={(label, payload) => {
                  const row = payload?.[0]?.payload as TimelineRiskPoint | undefined;
                  return row ? `${label} · Dominant Vector: ${row.primaryVector}` : String(label);
                }}
              />
              <ReferenceLine
                yAxisId="right"
                y={65}
                stroke="#38bdf8"
                strokeDasharray="4 4"
                label={{
                  value: 'Escalation (65)',
                  position: 'insideTopRight',
                  fill: '#38bdf8',
                  fontSize: 10,
                  fontFamily: 'JetBrains Mono, monospace',
                }}
              />
              <Area
                yAxisId="right"
                type="monotone"
                dataKey="predictedRiskScore"
                stroke="none"
                fill="url(#predictiveRiskFill)"
              />
              <Bar
                yAxisId="left"
                dataKey="mismatches"
                fill="#f43f5e"
                radius={[4, 4, 0, 0]}
                maxBarSize={26}
              />
              <Line
                yAxisId="right"
                type="monotone"
                dataKey="predictedRiskScore"
                stroke="#f59e0b"
                strokeWidth={2.25}
                dot={{ r: 3.5, fill: '#0f172a', stroke: '#f59e0b', strokeWidth: 2 }}
                activeDot={{ r: 5.5, fill: '#f59e0b', stroke: '#0f172a', strokeWidth: 2 }}
              />
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Recurring Supply Chain Attack Vector Breakdown */}
      <div className="space-y-2">
        <div className="text-xs font-semibold text-slate-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0" />
          <span>Recurring Supply Chain Attack Vector Intelligence</span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950 divide-y md:divide-y-0 md:divide-x divide-slate-800">
          {recurringVectorsSummary.map((item) => (
            <button
              key={item.vector}
              type="button"
              onClick={() =>
                setVectorFilter((prev) => (prev === item.vector ? 'ALL' : item.vector))
              }
              className={`p-3.5 text-left transition-colors space-y-1.5 cursor-pointer ${
                vectorFilter === item.vector ? 'bg-slate-900' : 'hover:bg-slate-900/60'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-xs">
                <span className="font-semibold text-slate-100 truncate">{item.vector}</span>
                <span
                  className={`font-mono font-bold tabular-nums shrink-0 ${
                    item.incidents >= 3
                      ? 'text-rose-400'
                      : item.incidents >= 1
                        ? 'text-amber-300'
                        : 'text-emerald-400'
                  }`}
                >
                  {item.incidents}x
                </span>
              </div>
              <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                <AlertTriangle className="w-3 h-3 text-amber-400 shrink-0" />
                <span className="truncate">{item.targetSurface}</span>
              </div>
              <p className="text-[11px] text-slate-400 leading-relaxed">
                {item.mitigation}
              </p>
            </button>
          ))}
        </div>
      </div>
    </section>
  );
};
