import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Area,
  Line,
  BarChart,
  Bar,
  Cell,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  Activity,
  RefreshCw,
  AlertTriangle,
  Cpu,
  ShieldAlert,
  CalendarClock,
  SlidersHorizontal,
  CheckCircle2,
  BookmarkCheck,
} from 'lucide-react';
import type { FirewallAssetLifecycle } from '../types/security';
import type { RackApplianceRecord } from './PhysicalHardwareAuditView';
import { MODEL_SERIES } from './HardwareAuditAnalyticsCharts';

type StressScenario = 'BASELINE' | 'THERMAL_PEAK' | 'ZERO_DAY_SURGE';

interface MonthlyCurvePoint {
  month: number;
  label: string;
  p50FailPct: number;
  p10FailPct: number;
  p90FailPct: number;
  bandRange: [number, number];
  fleetAvgPct: number;
}

interface ApplianceSimulationResult {
  appliance: RackApplianceRecord;
  warrantyMonthsRemaining: number;
  utilizationLoadPct: number;
  historicalCveVelocity: number;
  activeCveCount: number;
  kevCount: number;
  failProb12m: number;
  failProb24m: number;
  p10Fail24m: number;
  p90Fail24m: number;
  expectedMttfMonths: number;
  riskTier: 'CRITICAL' | 'HIGH' | 'MODERATE' | 'LOW';
  driverWeights: {
    cveShockPct: number;
    usageWearPct: number;
    warrantyAgingPct: number;
  };
  monthlyCurve: MonthlyCurvePoint[];
}

// Fast seedable Mulberry32 PRNG for genuine Monte Carlo stochastic trials
function mulberry32(seed: number): () => number {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hashSeed(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return h >>> 0;
}

function estimateWarrantyMonthsRemaining(
  appliance: RackApplianceRecord,
  lifecycleAssets: FirewallAssetLifecycle[]
): number {
  const matched = lifecycleAssets.find(
    (a) =>
      a.id === appliance.linkedLifecycleId ||
      a.nodeName.toLowerCase() === appliance.hostname.toLowerCase()
  );
  if (matched?.eolDate) {
    const eolMs = Date.parse(matched.eolDate);
    const nowMs = Date.parse('2026-12-02T00:00:00Z');
    if (!Number.isNaN(eolMs)) {
      return Math.max(0, Math.round((eolMs - nowMs) / (1000 * 60 * 60 * 24 * 30.4)));
    }
  }
  const sig = `${appliance.vendor} ${appliance.hardwareModel}`.toLowerCase();
  if (sig.includes('cisco')) return 4;
  if (sig.includes('palo')) return 9;
  if (sig.includes('forti')) return 11;
  if (sig.includes('bull')) return 18;
  if (sig.includes('stormshield') || sig.includes('thales')) return 38;
  return 28;
}

function estimateUtilizationLoadPct(appliance: RackApplianceRecord): number {
  const sig = `${appliance.applianceRole} ${appliance.hardwareModel}`.toLowerCase();
  if (sig.includes('dmz') || sig.includes('ips') || sig.includes('cisco')) return 88;
  if (sig.includes('perimeter') || sig.includes('palo') || sig.includes('forti')) return 81;
  if (sig.includes('hypervisor') || sig.includes('xdp')) return 76;
  if (sig.includes('hsm') || sig.includes('vault')) return 44;
  return 62;
}

function runMonteCarloForFleet(
  appliances: RackApplianceRecord[],
  lifecycleAssets: FirewallAssetLifecycle[],
  trialCount: number,
  scenario: StressScenario,
  runSeed: number
): {
  results: ApplianceSimulationResult[];
  elapsedMs: number;
} {
  const t0 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const HORIZON = 24;
  const BATCHES = 5; // 5 independent Monte Carlo sub-ensembles to compute empirical P10 / P50 / P90 envelopes
  const trialsPerBatch = Math.max(100, Math.floor(trialCount / BATCHES));

  const scenarioThermalMult = scenario === 'THERMAL_PEAK' ? 1.38 : 1.0;
  const scenarioCveMult = scenario === 'ZERO_DAY_SURGE' ? 1.65 : 1.0;

  const rawResults = appliances.map((appliance) => {
    const warrantyMonthsRemaining = estimateWarrantyMonthsRemaining(appliance, lifecycleAssets);
    const utilizationLoadPct = estimateUtilizationLoadPct(appliance);
    const activeCveCount = appliance.sbomComponents.reduce((s, c) => s + c.cves.length, 0);
    const kevCount = appliance.sbomComponents.reduce(
      (s, c) => s + c.cves.filter((v) => v.cisaKev).length,
      0
    );

    const modelProfile = MODEL_SERIES.find((m) =>
      `${appliance.vendor} ${appliance.hardwareModel}`.toLowerCase().includes(m.matchPattern)
    );
    const historicalCveVelocity = modelProfile
      ? Number(
          (
            modelProfile.baseQuarterlyCves.reduce((a, b) => a + b, 0) /
            modelProfile.baseQuarterlyCves.length
          ).toFixed(1)
        )
      : 1.4;

    // Base monthly hazard components
    const driftPenalty = appliance.status === 'HASH_DRIFT' ? 0.022 : 0;
    const baseUsageHazard =
      (0.0022 + Math.pow(utilizationLoadPct / 100, 2.2) * 0.0075) * scenarioThermalMult;
    const baseCveShockHazard =
      (activeCveCount * 0.0052 + kevCount * 0.0095 + historicalCveVelocity * 0.0018 + driftPenalty) *
      scenarioCveMult;

    // Run 5 Monte Carlo batches for empirical percentile bounds
    const batchCumulative: number[][] = [];
    let totalTimeToFailSum = 0;
    let totalTrialsExecuted = 0;

    for (let b = 0; b < BATCHES; b++) {
      const rand = mulberry32(hashSeed(`${appliance.id}-${runSeed}-${b}-${scenario}`));
      const monthFailCounts = new Array<number>(HORIZON).fill(0);

      for (let tr = 0; tr < trialsPerBatch; tr++) {
        totalTrialsExecuted += 1;
        // Per-trial stochastic component variance (log-normal-like jitter)
        const unitWearMultiplier = 0.78 + rand() * 0.48;
        let failedMonth = HORIZON + 12; // censored beyond horizon

        for (let m = 1; m <= HORIZON; m++) {
          // Weibull aging factor increases sharply once warranty expires
          const monthsPastWarranty = Math.max(0, m - warrantyMonthsRemaining);
          const warrantyWearHazard =
            monthsPastWarranty > 0
              ? 0.0045 * Math.pow(1 + monthsPastWarranty / 6, 1.35)
              : 0.0012 * (m / Math.max(12, warrantyMonthsRemaining + 6));

          // Monthly composite hazard rate lambda_m
          const lambda =
            (baseUsageHazard * (1 + m * 0.018) + warrantyWearHazard) * unitWearMultiplier +
            baseCveShockHazard * (0.85 + rand() * 0.35);

          // Probability of failure in month m: 1 - exp(-lambda)
          const pFailMonth = 1 - Math.exp(-Math.min(0.45, lambda));
          if (rand() < pFailMonth) {
            failedMonth = m;
            for (let k = m - 1; k < HORIZON; k++) {
              monthFailCounts[k] += 1;
            }
            break;
          }
        }
        totalTimeToFailSum += failedMonth;
      }

      batchCumulative.push(monthFailCounts.map((c) => (c / trialsPerBatch) * 100));
    }

    const monthlyCurve: MonthlyCurvePoint[] = [];
    for (let m = 0; m < HORIZON; m++) {
      const vals = batchCumulative.map((bc) => bc[m]).sort((a, b) => a - b);
      const p10 = Number(vals[0].toFixed(1));
      const p50 = Number(vals[Math.floor(vals.length / 2)].toFixed(1));
      const p90 = Number(vals[vals.length - 1].toFixed(1));
      monthlyCurve.push({
        month: m + 1,
        label: `M${m + 1}`,
        p50FailPct: p50,
        p10FailPct: p10,
        p90FailPct: p90,
        bandRange: [p10, p90],
        fleetAvgPct: 0, // populated after all appliances finish
      });
    }

    const failProb12m = monthlyCurve[11]?.p50FailPct ?? 0;
    const failProb24m = monthlyCurve[23]?.p50FailPct ?? 0;
    const p10Fail24m = monthlyCurve[23]?.p10FailPct ?? 0;
    const p90Fail24m = monthlyCurve[23]?.p90FailPct ?? 0;
    const expectedMttfMonths = Number((totalTimeToFailSum / Math.max(1, totalTrialsExecuted)).toFixed(1));

    // Normalized driver weights
    const warrantyScore = Math.max(0.002, (24 - Math.min(24, warrantyMonthsRemaining)) * 0.0014);
    const totalW = baseCveShockHazard + baseUsageHazard + warrantyScore;
    const cveShockPct = Math.round((baseCveShockHazard / totalW) * 100);
    const usageWearPct = Math.round((baseUsageHazard / totalW) * 100);
    const warrantyAgingPct = Math.max(0, 100 - cveShockPct - usageWearPct);

    const riskTier: ApplianceSimulationResult['riskTier'] =
      failProb24m >= 65
        ? 'CRITICAL'
        : failProb24m >= 40
          ? 'HIGH'
          : failProb24m >= 20
            ? 'MODERATE'
            : 'LOW';

    return {
      appliance,
      warrantyMonthsRemaining,
      utilizationLoadPct,
      historicalCveVelocity,
      activeCveCount,
      kevCount,
      failProb12m,
      failProb24m,
      p10Fail24m,
      p90Fail24m,
      expectedMttfMonths,
      riskTier,
      driverWeights: {
        cveShockPct,
        usageWearPct,
        warrantyAgingPct,
      },
      monthlyCurve,
    };
  });

  // Compute fleet-wide average curve across all appliances
  for (let m = 0; m < HORIZON; m++) {
    const avg =
      rawResults.reduce((sum, r) => sum + r.monthlyCurve[m].p50FailPct, 0) /
      Math.max(1, rawResults.length);
    const rounded = Number(avg.toFixed(1));
    rawResults.forEach((r) => {
      r.monthlyCurve[m].fleetAvgPct = rounded;
    });
  }

  rawResults.sort((a, b) => b.failProb24m - a.failProb24m);

  const t1 = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    results: rawResults,
    elapsedMs: Math.max(2, Math.round(t1 - t0)),
  };
}

function getTierColor(tier: ApplianceSimulationResult['riskTier']): string {
  switch (tier) {
    case 'CRITICAL':
      return '#f43f5e';
    case 'HIGH':
      return '#f59e0b';
    case 'MODERATE':
      return '#38bdf8';
    case 'LOW':
      return '#10b981';
  }
}

interface PredictiveLifecycleEngineProps {
  appliances: RackApplianceRecord[];
  lifecycleAssets: FirewallAssetLifecycle[];
  selectedApplianceId: string;
  onSelectAppliance: (applianceId: string) => void;
  onRecordSimulationSnapshot?: (summary: string, targetScope: string) => void;
}

export const PredictiveLifecycleEngine: React.FC<PredictiveLifecycleEngineProps> = ({
  appliances,
  lifecycleAssets,
  selectedApplianceId,
  onSelectAppliance,
  onRecordSimulationSnapshot,
}) => {
  const [trialCount, setTrialCount] = useState<1000 | 2500 | 5000>(2500);
  const [scenario, setScenario] = useState<StressScenario>('BASELINE');
  const [runSeed, setRunSeed] = useState<number>(20261202);
  const [snapshotSaved, setSnapshotSaved] = useState<boolean>(false);

  const simulation = useMemo(
    () => runMonteCarloForFleet(appliances, lifecycleAssets, trialCount, scenario, runSeed),
    [appliances, lifecycleAssets, trialCount, scenario, runSeed]
  );

  const activeResult = useMemo(() => {
    return (
      simulation.results.find((r) => r.appliance.id === selectedApplianceId) ||
      simulation.results[0]
    );
  }, [simulation.results, selectedApplianceId]);

  const fleetStats = useMemo(() => {
    const criticalCount = simulation.results.filter((r) => r.failProb24m >= 60).length;
    const avg24m =
      simulation.results.reduce((s, r) => s + r.failProb24m, 0) /
      Math.max(1, simulation.results.length);
    const highestRisk = simulation.results[0];
    return {
      criticalCount,
      avg24m: Number(avg24m.toFixed(1)),
      highestRisk,
    };
  }, [simulation.results]);

  const rankingChartData = useMemo(
    () =>
      simulation.results.map((r) => ({
        id: r.appliance.id,
        hostname: r.appliance.hostname,
        shortName:
          r.appliance.hostname.length > 16
            ? `${r.appliance.hostname.slice(0, 15)}…`
            : r.appliance.hostname,
        failProb24m: r.failProb24m,
        failProb12m: r.failProb12m,
        riskTier: r.riskTier,
      })),
    [simulation.results]
  );

  const handleRerunSimulation = () => {
    setRunSeed((prev) => prev + 7919);
    setSnapshotSaved(false);
  };

  const handleLogSnapshot = () => {
    if (!activeResult) return;
    onRecordSimulationSnapshot?.(
      `Monte Carlo Predictive Lifecycle (${trialCount.toLocaleString()} trials, ${scenario}): ${activeResult.appliance.hostname} projected at ${activeResult.failProb24m}% 24-month failure risk (P10–P90: ${activeResult.p10Fail24m}%–${activeResult.p90Fail24m}%, MTTF ${activeResult.expectedMttfMonths} mo).`,
      activeResult.appliance.hostname
    );
    setSnapshotSaved(true);
  };

  return (
    <section
      aria-label="Predictive Lifecycle Monte Carlo Engine"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Simulation Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <div className="flex items-center gap-2 text-xs font-mono uppercase tracking-wider text-cyan-400">
            <Activity className="w-4 h-4" />
            <span>Stochastic Weibull + CVE Shock Monte Carlo Simulation (24-Month Horizon)</span>
          </div>
          <h2 className="text-lg font-semibold text-white mt-1">
            Predictive Lifecycle Engine
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Projects 24-month hardware &amp; firmware failure probabilities using CVE history, rack
            duty-cycle load, and remaining warranty lifespan ({trialCount.toLocaleString()} trials/unit
            computed in {simulation.elapsedMs} ms).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          {/* Stress Scenario Selector */}
          <div className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-300">
            <SlidersHorizontal className="w-3.5 h-3.5 text-slate-400" />
            <select
              aria-label="Monte Carlo stress scenario"
              value={scenario}
              onChange={(e) => {
                setScenario(e.target.value as StressScenario);
                setSnapshotSaved(false);
              }}
              className="bg-transparent text-xs text-slate-200 focus:outline-none cursor-pointer"
            >
              <option value="BASELINE" className="bg-slate-950">
                Baseline Telemetry Profile
              </option>
              <option value="THERMAL_PEAK" className="bg-slate-950">
                Peak Duty Cycle (+15% Thermal)
              </option>
              <option value="ZERO_DAY_SURGE" className="bg-slate-950">
                Zero-Day / KEV Surge Stress
              </option>
            </select>
          </div>

          {/* Trial Count Selector */}
          <div
            role="group"
            aria-label="Monte Carlo iteration count"
            className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-xs font-mono"
          >
            {([1000, 2500, 5000] as const).map((n) => (
              <button
                key={n}
                type="button"
                onClick={() => {
                  setTrialCount(n);
                  setSnapshotSaved(false);
                }}
                className={`px-2 py-1 rounded-md transition-colors cursor-pointer ${
                  trialCount === n
                    ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {n.toLocaleString()}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleRerunSimulation}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Re-Run Monte Carlo</span>
          </button>
        </div>
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Appliances Above 60% Trigger
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span
              className={`text-2xl font-bold font-mono tabular-nums ${
                fleetStats.criticalCount > 0 ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {fleetStats.criticalCount}
            </span>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              / {simulation.results.length} units
            </span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Fleet Avg 24-Mo Failure Prob
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-amber-400">
              {fleetStats.avg24m}%
            </span>
            <span className="text-[11px] font-mono text-slate-400">P50 Median</span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Highest Failure Risk Unit
          </div>
          <div className="mt-1 flex items-baseline justify-between gap-2">
            <span className="text-sm font-bold font-mono text-white truncate">
              {fleetStats.highestRisk?.appliance.hostname ?? '—'}
            </span>
            <span className="text-sm font-bold font-mono tabular-nums text-rose-400 shrink-0">
              {fleetStats.highestRisk?.failProb24m ?? 0}%
            </span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
          <div className="text-[11px] uppercase tracking-wider text-slate-400">
            Selected Unit Expected MTTF
          </div>
          <div className="mt-1 flex items-baseline justify-between">
            <span className="text-2xl font-bold font-mono tabular-nums text-cyan-400">
              {activeResult?.expectedMttfMonths ?? 0} mo
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              Warranty: {activeResult?.warrantyMonthsRemaining ?? 0}m left
            </span>
          </div>
        </div>
      </div>

      {/* Main Charts Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: 24-Month Cumulative Failure Probability Curve (P10-P90 + P50 + Fleet Baseline) */}
        <div className="xl:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <div className="text-xs font-semibold text-white flex items-center gap-2">
                <CalendarClock className="w-4 h-4 text-cyan-400" />
                <span>
                  24-Month Cumulative Failure Curve ·{' '}
                  <span className="font-mono text-cyan-300">
                    {activeResult?.appliance.hostname}
                  </span>
                </span>
              </div>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Shaded corridor shows empirical P10–P90 Monte Carlo confidence interval across{' '}
                {trialCount.toLocaleString()} stochastic runs.
              </p>
            </div>
            {activeResult && (
              <div className="text-right font-mono">
                <div
                  className="text-sm font-bold tabular-nums"
                  style={{ color: getTierColor(activeResult.riskTier) }}
                >
                  {activeResult.failProb24m}% @ M24
                </div>
                <div className="text-[10px] text-slate-400 tabular-nums">
                  P10–P90: {activeResult.p10Fail24m}%–{activeResult.p90Fail24m}%
                </div>
              </div>
            )}
          </div>

          <div className="h-[270px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart
                data={activeResult?.monthlyCurve ?? []}
                margin={{ top: 12, right: 16, left: 0, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="label"
                  stroke="#64748b"
                  tick={{ fontSize: 10.5, fill: '#94a3b8' }}
                  interval={2}
                />
                <YAxis
                  domain={[0, 100]}
                  unit="%"
                  stroke="#64748b"
                  tick={{ fontSize: 10.5, fill: '#94a3b8' }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'ui-monospace, monospace',
                  }}
                  formatter={(value: unknown, name: string | number | undefined) => {
                    if (Array.isArray(value)) {
                      return [`${value[0]}% – ${value[1]}%`, 'P10–P90 Confidence Band'];
                    }
                    return [`${value}%`, String(name ?? '')];
                  }}
                />
                <ReferenceLine
                  y={60}
                  stroke="#f43f5e"
                  strokeDasharray="4 4"
                  label={{
                    value: '60% Decommission Trigger',
                    position: 'insideTopRight',
                    fill: '#fda4af',
                    fontSize: 10,
                  }}
                />
                {activeResult &&
                  activeResult.warrantyMonthsRemaining > 0 &&
                  activeResult.warrantyMonthsRemaining <= 24 && (
                    <ReferenceLine
                      x={`M${activeResult.warrantyMonthsRemaining}`}
                      stroke="#f59e0b"
                      strokeDasharray="3 3"
                      label={{
                        value: 'Warranty EOL',
                        position: 'insideTopLeft',
                        fill: '#fcd34d',
                        fontSize: 10,
                      }}
                    />
                  )}
                <Area
                  type="monotone"
                  dataKey="bandRange"
                  name="P10–P90 Band"
                  fill={activeResult ? getTierColor(activeResult.riskTier) : '#22d3ee'}
                  fillOpacity={0.18}
                  stroke="none"
                />
                <Line
                  type="monotone"
                  dataKey="p50FailPct"
                  name="Selected Unit P50 Failure Prob"
                  stroke={activeResult ? getTierColor(activeResult.riskTier) : '#22d3ee'}
                  strokeWidth={2.4}
                  dot={false}
                />
                <Line
                  type="monotone"
                  dataKey="fleetAvgPct"
                  name="Fleet Average P50"
                  stroke="#94a3b8"
                  strokeWidth={1.5}
                  strokeDasharray="4 3"
                  dot={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>

          {/* Selected Appliance Hazard Driver Breakdown */}
          {activeResult && (
            <div className="pt-3 border-t border-slate-800 space-y-2.5">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                <span className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                  Stochastic Failure Hazard Attribution ({activeResult.appliance.hardwareModel})
                </span>
                <button
                  type="button"
                  onClick={handleLogSnapshot}
                  disabled={snapshotSaved}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-mono font-medium transition-colors cursor-pointer ${
                    snapshotSaved
                      ? 'bg-emerald-950/60 border border-emerald-700 text-emerald-300 cursor-default'
                      : 'bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300'
                  }`}
                >
                  {snapshotSaved ? (
                    <>
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      <span>Snapshot Logged to Audit Trail</span>
                    </>
                  ) : (
                    <>
                      <BookmarkCheck className="w-3.5 h-3.5" />
                      <span>Record Projection to Audit Log</span>
                    </>
                  )}
                </button>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 text-xs">
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                    <span className="flex items-center gap-1">
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                      CVE &amp; KEV Shocks
                    </span>
                    <span className="font-mono font-bold text-rose-400 tabular-nums">
                      {activeResult.driverWeights.cveShockPct}%
                    </span>
                  </div>
                  <div className="text-[10.5px] font-mono text-slate-300 mt-1 tabular-nums">
                    {activeResult.activeCveCount} open CVEs · {activeResult.kevCount} KEV ·{' '}
                    {activeResult.historicalCveVelocity}/qtr avg
                  </div>
                </div>

                <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                    <span className="flex items-center gap-1">
                      <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                      Duty-Cycle &amp; Wear
                    </span>
                    <span className="font-mono font-bold text-cyan-400 tabular-nums">
                      {activeResult.driverWeights.usageWearPct}%
                    </span>
                  </div>
                  <div className="text-[10.5px] font-mono text-slate-300 mt-1 tabular-nums">
                    {activeResult.utilizationLoadPct}% sustained load · {activeResult.appliance.datacenterCage}
                  </div>
                </div>

                <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                    <span className="flex items-center gap-1">
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                      Warranty Aging
                    </span>
                    <span className="font-mono font-bold text-amber-400 tabular-nums">
                      {activeResult.driverWeights.warrantyAgingPct}%
                    </span>
                  </div>
                  <div className="text-[10.5px] font-mono text-slate-300 mt-1 tabular-nums">
                    {activeResult.warrantyMonthsRemaining} mo remaining · 12m risk{' '}
                    {activeResult.failProb12m}%
                  </div>
                </div>
              </div>
            </div>
          )}
        </div>

        {/* Right: Fleet-Wide 24-Month Failure Probability Ranking */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
          <div>
            <h3 className="text-xs font-semibold text-white">
              Fleet 24-Month Failure Probability Ranking
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Click any bar to inspect its Monte Carlo curve &amp; synchronize with the hardware
              inventory.
            </p>
          </div>

          <div className="h-[340px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={rankingChartData}
                layout="vertical"
                margin={{ top: 4, right: 20, left: 6, bottom: 4 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                <XAxis
                  type="number"
                  domain={[0, 100]}
                  unit="%"
                  stroke="#64748b"
                  tick={{ fontSize: 10.5, fill: '#94a3b8' }}
                />
                <YAxis
                  type="category"
                  dataKey="shortName"
                  width={122}
                  stroke="#64748b"
                  tick={{ fontSize: 10, fill: '#cbd5e1', fontFamily: 'ui-monospace, monospace' }}
                />
                <Tooltip
                  cursor={{ fill: 'rgba(148, 163, 184, 0.08)' }}
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'ui-monospace, monospace',
                  }}
                  formatter={(value: unknown, name: string | number | undefined) => [
                    `${value}%`,
                    String(name ?? ''),
                  ]}
                />
                <ReferenceLine x={60} stroke="#f43f5e" strokeDasharray="4 4" />
                <Bar
                  dataKey="failProb24m"
                  name="24-Mo Failure Probability"
                  radius={[0, 4, 4, 0]}
                  onClick={(entry) => {
                    if (entry?.id) {
                      onSelectAppliance(String(entry.id));
                      setSnapshotSaved(false);
                    }
                  }}
                  className="cursor-pointer"
                >
                  {rankingChartData.map((entry) => (
                    <Cell
                      key={entry.id}
                      fill={getTierColor(entry.riskTier)}
                      fillOpacity={entry.id === activeResult?.appliance.id ? 1 : 0.72}
                      stroke={entry.id === activeResult?.appliance.id ? '#22d3ee' : 'none'}
                      strokeWidth={entry.id === activeResult?.appliance.id ? 1.5 : 0}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>
    </section>
  );
};
