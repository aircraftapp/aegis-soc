import React, { useState, useMemo } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Bar,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  Calculator,
  CalendarRange,
  Download,
  AlertTriangle,
  CheckCircle2,
  ArrowUpRight,
  ShieldAlert,
  TrendingDown,
} from 'lucide-react';
import { FirewallAssetLifecycle } from '../types/security';
import type { RackApplianceRecord } from './PhysicalHardwareAuditView';

interface AssetDecommissioningPlannerProps {
  appliances: RackApplianceRecord[];
  lifecycleAssets: FirewallAssetLifecycle[];
  selectedApplianceId: string;
  onSelectAppliance: (applianceId: string) => void;
}

type QuarterSlot = 'Q1 2027' | 'Q2 2027' | 'Q3 2027' | 'Q4 2027' | 'FY 2028 (Deferred)';

interface PlannedReplacementItem {
  applianceId: string;
  hostname: string;
  rackLocation: string;
  currentModel: string;
  recommendedReplacement: string;
  daysUntilEol: number;
  historical24mCves: number;
  activeCves: number;
  hasHashDrift: boolean;
  compositeRiskScore: number;
  estimatedCapexEur: number;
  assignedQuarter: QuarterSlot;
  fundingStatus: 'Funded' | 'Deferred (Budget Cap)' | 'Retain (Healthy)';
  rationale: string;
}

const QUARTERS: Array<'Q1 2027' | 'Q2 2027' | 'Q3 2027' | 'Q4 2027'> = [
  'Q1 2027',
  'Q2 2027',
  'Q3 2027',
  'Q4 2027',
];

function profileReplacementCandidate(
  appliance: RackApplianceRecord,
  matchedLifecycle?: FirewallAssetLifecycle
): Omit<PlannedReplacementItem, 'assignedQuarter' | 'fundingStatus'> {
  const lower = `${appliance.hostname} ${appliance.hardwareModel} ${appliance.vendor}`.toLowerCase();
  const activeCves = appliance.sbomComponents.reduce((acc, c) => acc + c.cves.length, 0);
  const kevCount = appliance.sbomComponents.reduce(
    (acc, c) => acc + c.cves.filter((v) => v.cisaKev).length,
    0
  );
  const hasHashDrift =
    appliance.expectedFirmwareSha256 !== appliance.observedFirmwareSha256 ||
    !appliance.tpmPcr0Valid ||
    !appliance.tpmPcr7Valid;

  let daysUntilEol = matchedLifecycle?.daysUntilEol ?? 760;
  let historical24mCves = 2;
  let estimatedCapexEur = 28000;
  let recommendedReplacement = 'Stormshield SN6100 (ANSSI Qualified)';

  if (lower.includes('cisco')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 68;
    historical24mCves = 42 + activeCves;
    estimatedCapexEur = 68000;
    recommendedReplacement = 'Stormshield SN6100 HA Pair (ANSSI) / OpenBSD PF';
  } else if (lower.includes('palo')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 245;
    historical24mCves = 26 + activeCves;
    estimatedCapexEur = 95000;
    recommendedReplacement = 'PA-5450 Gen2 FIPS Chassis + Hardened Mgmt Plane';
  } else if (lower.includes('forti')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 148;
    historical24mCves = 30 + activeCves;
    estimatedCapexEur = 74000;
    recommendedReplacement = 'FortiGate 3001F Hardened / Linux XDP Inline Cluster';
  } else if (lower.includes('bull')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 172;
    historical24mCves = 12 + activeCves;
    estimatedCapexEur = 52000;
    recommendedReplacement = 'BullSequana Edge Gen3 SecNumCloud Bare-Metal';
  } else if (lower.includes('freebsd') || lower.includes('netgate')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 420;
    historical24mCves = 5 + activeCves;
    estimatedCapexEur = 22000;
    recommendedReplacement = 'Netgate 8300 MAX Gen2 (TPM 2.0 Verified)';
  } else if (lower.includes('opnsense')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 510;
    historical24mCves = 4 + activeCves;
    estimatedCapexEur = 18000;
    recommendedReplacement = 'Deciso DEC4280-R2 Sovereign Branch Appliance';
  } else if (lower.includes('checkpoint')) {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 640;
    historical24mCves = 8 + activeCves;
    estimatedCapexEur = 82000;
    recommendedReplacement = 'Check Point Quantum Force 28600 Maestro';
  } else if (lower.includes('thales') || lower.includes('hsm')) {
    daysUntilEol = 1120;
    historical24mCves = 0;
    estimatedCapexEur = 64000;
    recommendedReplacement = 'Retain — Active FIPS 140-3 L3 Warranty (2029)';
  } else if (lower.includes('stormshield')) {
    daysUntilEol = 980;
    historical24mCves = 3;
    estimatedCapexEur = 48000;
    recommendedReplacement = 'Retain — ANSSI LTSB Active Support';
  } else {
    daysUntilEol = matchedLifecycle?.daysUntilEol ?? 840;
    historical24mCves = 2 + activeCves;
    estimatedCapexEur = 32000;
    recommendedReplacement = 'Retain — Within Mainstream Support Window';
  }

  // Composite Risk Score (0 - 100) combining EOL urgency, historical CVE velocity, live CVEs & digest drift
  let riskScore = 10;
  if (daysUntilEol <= 90) riskScore += 36;
  else if (daysUntilEol <= 180) riskScore += 28;
  else if (daysUntilEol <= 365) riskScore += 18;
  else if (daysUntilEol <= 540) riskScore += 10;

  riskScore += Math.min(28, Math.round(historical24mCves * 0.7));
  riskScore += kevCount * 10 + activeCves * 4;
  if (hasHashDrift) riskScore += 22;

  const compositeRiskScore = Math.max(5, Math.min(100, Math.round(riskScore)));

  let rationale = 'Within mainstream vendor SLA; monitor quarterly.';
  if (hasHashDrift) {
    rationale = 'Firmware SHA-256 drift & TPM PCR failure — immediate hardware replacement advised.';
  } else if (daysUntilEol <= 180 && historical24mCves >= 20) {
    rationale = `Approaching EOL (${daysUntilEol}d) with sustained high firmware CVE velocity (${historical24mCves} CVEs/24m).`;
  } else if (activeCves > 0 && kevCount > 0) {
    rationale = `Active CISA KEV exposure (${kevCount} KEV) and recurring management-plane advisories.`;
  } else if (daysUntilEol <= 180) {
    rationale = `Hardware warranty & EOS cutoff within 6 months (${daysUntilEol}d remaining).`;
  } else if (daysUntilEol <= 450) {
    rationale = `Approaching extended-support transition (${Math.round(daysUntilEol / 30)} months to EOL).`;
  }

  return {
    applianceId: appliance.id,
    hostname: appliance.hostname,
    rackLocation: `${appliance.datacenterCage} · ${appliance.rackUnit}`,
    currentModel: appliance.hardwareModel,
    recommendedReplacement,
    daysUntilEol,
    historical24mCves,
    activeCves,
    hasHashDrift,
    compositeRiskScore,
    estimatedCapexEur,
    rationale,
  };
}

export const AssetDecommissioningPlanner: React.FC<AssetDecommissioningPlannerProps> = ({
  appliances,
  lifecycleAssets,
  selectedApplianceId,
  onSelectAppliance,
}) => {
  const [annualBudgetEur, setAnnualBudgetEur] = useState<number>(320000);
  const [riskThreshold, setRiskThreshold] = useState<number>(40);
  const [csvExportNotice, setCsvExportNotice] = useState<string | null>(null);

  const quarterlyBudgetCap = Math.round(annualBudgetEur / 4);

  const planningResult = useMemo(() => {
    const profiled = appliances.map((a) => {
      const matched = lifecycleAssets.find(
        (la) => la.id === a.linkedLifecycleId || la.nodeName.toLowerCase() === a.hostname.toLowerCase()
      );
      return profileReplacementCandidate(a, matched);
    });

    // Sort highest risk first, breaking ties by soonest EOL
    const sorted = [...profiled].sort((a, b) => {
      if (b.compositeRiskScore !== a.compositeRiskScore) {
        return b.compositeRiskScore - a.compositeRiskScore;
      }
      return a.daysUntilEol - b.daysUntilEol;
    });

    const quarterSpend: Record<'Q1 2027' | 'Q2 2027' | 'Q3 2027' | 'Q4 2027', number> = {
      'Q1 2027': 0,
      'Q2 2027': 0,
      'Q3 2027': 0,
      'Q4 2027': 0,
    };
    const quarterRiskRetired: Record<'Q1 2027' | 'Q2 2027' | 'Q3 2027' | 'Q4 2027', number> = {
      'Q1 2027': 0,
      'Q2 2027': 0,
      'Q3 2027': 0,
      'Q4 2027': 0,
    };

    let totalAllocatedEur = 0;

    const scheduled: PlannedReplacementItem[] = sorted.map((item) => {
      if (item.compositeRiskScore < riskThreshold) {
        return {
          ...item,
          assignedQuarter: 'FY 2028 (Deferred)',
          fundingStatus: 'Retain (Healthy)',
        };
      }

      // Preferred earliest quarter based on EOL urgency
      const preferredStartIdx =
        item.hasHashDrift || item.daysUntilEol <= 90
          ? 0
          : item.daysUntilEol <= 180
          ? 0
          : item.daysUntilEol <= 300
          ? 1
          : item.daysUntilEol <= 450
          ? 2
          : 3;

      let chosenQuarter: 'Q1 2027' | 'Q2 2027' | 'Q3 2027' | 'Q4 2027' | null = null;

      // Try to place inside quarterly cap + annual budget first
      for (let q = preferredStartIdx; q < QUARTERS.length; q++) {
        const qKey = QUARTERS[q];
        const fitsAnnual = totalAllocatedEur + item.estimatedCapexEur <= annualBudgetEur;
        const fitsQuarter =
          quarterSpend[qKey] + item.estimatedCapexEur <= quarterlyBudgetCap * 1.15;
        if (fitsAnnual && fitsQuarter) {
          chosenQuarter = qKey;
          break;
        }
      }

      // Fallback: place in least-loaded quarter if annual budget still allows
      if (!chosenQuarter && totalAllocatedEur + item.estimatedCapexEur <= annualBudgetEur) {
        const leastLoaded = [...QUARTERS].sort((a, b) => quarterSpend[a] - quarterSpend[b])[0];
        chosenQuarter = leastLoaded;
      }

      if (chosenQuarter) {
        quarterSpend[chosenQuarter] += item.estimatedCapexEur;
        quarterRiskRetired[chosenQuarter] += item.compositeRiskScore;
        totalAllocatedEur += item.estimatedCapexEur;
        return {
          ...item,
          assignedQuarter: chosenQuarter,
          fundingStatus: 'Funded',
        };
      }

      return {
        ...item,
        assignedQuarter: 'FY 2028 (Deferred)',
        fundingStatus: 'Deferred (Budget Cap)',
      };
    });

    const totalCandidateRisk = scheduled
      .filter((s) => s.fundingStatus !== 'Retain (Healthy)')
      .reduce((sum, s) => sum + s.compositeRiskScore, 0);

    let cumulativeRetired = 0;
    const quarterlyChartData = QUARTERS.map((q) => {
      cumulativeRetired += quarterRiskRetired[q];
      const riskReductionPct =
        totalCandidateRisk > 0 ? Math.round((cumulativeRetired / totalCandidateRisk) * 100) : 100;
      return {
        quarter: q,
        capexK: Math.round(quarterSpend[q] / 1000),
        budgetCapK: Math.round(quarterlyBudgetCap / 1000),
        riskReductionPct,
        unitsCount: scheduled.filter((s) => s.assignedQuarter === q && s.fundingStatus === 'Funded')
          .length,
      };
    });

    const fundedItems = scheduled.filter((s) => s.fundingStatus === 'Funded');
    const deferredItems = scheduled.filter((s) => s.fundingStatus === 'Deferred (Budget Cap)');
    const retainedItems = scheduled.filter((s) => s.fundingStatus === 'Retain (Healthy)');

    return {
      scheduled,
      fundedItems,
      deferredItems,
      retainedItems,
      totalAllocatedEur,
      budgetUtilizationPct:
        annualBudgetEur > 0 ? Math.round((totalAllocatedEur / annualBudgetEur) * 100) : 0,
      quarterlyChartData,
      projectedRiskReductionPct:
        quarterlyChartData[quarterlyChartData.length - 1]?.riskReductionPct ?? 100,
    };
  }, [appliances, lifecycleAssets, annualBudgetEur, quarterlyBudgetCap, riskThreshold]);

  const handleExportCsv = () => {
    const headers = [
      'Quarter',
      'Funding Status',
      'Hostname',
      'Rack Location',
      'Current Hardware Model',
      'Recommended Replacement',
      'Composite Risk Score',
      'Days Until EOL',
      '24m CVE Load',
      'Estimated CAPEX (EUR)',
      'Rationale',
    ];
    const rows = planningResult.scheduled
      .filter((item) => item.fundingStatus !== 'Retain (Healthy)')
      .map((item) => [
        item.assignedQuarter,
        item.fundingStatus,
        item.hostname,
        item.rackLocation,
        item.currentModel,
        item.recommendedReplacement,
        String(item.compositeRiskScore),
        String(item.daysUntilEol),
        String(item.historical24mCves),
        String(item.estimatedCapexEur),
        `"${item.rationale.replace(/"/g, '""')}"`,
      ]);

    const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-12m-decommissioning-plan-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setCsvExportNotice('Exported 12-month CAPEX replacement schedule (.csv)');
    window.setTimeout(() => setCsvExportNotice(null), 4000);
  };

  const actionableItems = planningResult.scheduled.filter(
    (s) => s.fundingStatus !== 'Retain (Healthy)'
  );

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header & Budget Controls */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1.5">
          <div className="flex items-center gap-2 text-xs text-slate-400">
            <Calculator className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span className="text-cyan-400 font-semibold">Asset Decommissioning Planner</span>
            <span aria-hidden="true">·</span>
            <span>12-Month Budget-Aligned Replacement Schedule</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Automated CAPEX-Constrained Hardware Refresh Roadmap (Q1–Q4 2027)
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Combines active EOL deprecation schedules, 24-month firmware CVE velocity, and TPM/SHA-256 attestation drift to sequence high-risk rack appliance replacements within your annual hardware CAPEX envelope.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            Export 12m CAPEX CSV
          </button>
        </div>
      </div>

      {/* Budget & Threshold Controls + Summary Metrics */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-center">
        <div className="lg:col-span-5 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-4">
          <div className="space-y-2">
            <div className="flex items-center justify-between text-xs">
              <label htmlFor="annual-capex-slider" className="font-semibold text-slate-200">
                12-Month Replacement CAPEX Ceiling
              </label>
              <span className="font-mono tabular-nums text-cyan-300 font-bold">
                €{annualBudgetEur.toLocaleString()}
              </span>
            </div>
            <input
              id="annual-capex-slider"
              type="range"
              min={120000}
              max={600000}
              step={20000}
              value={annualBudgetEur}
              onChange={(e) => setAnnualBudgetEur(Number(e.target.value))}
              className="w-full accent-cyan-400 cursor-pointer"
            />
            <div className="flex flex-wrap items-center justify-between gap-1.5 pt-0.5">
              {[160000, 260000, 320000, 480000].map((preset) => (
                <button
                  key={preset}
                  type="button"
                  onClick={() => setAnnualBudgetEur(preset)}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono border transition-colors cursor-pointer ${
                    annualBudgetEur === preset
                      ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-300 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  €{preset / 1000}k
                </button>
              ))}
              <span className="text-[11px] font-mono text-slate-500 ml-auto">
                ~€{Math.round(quarterlyBudgetCap / 1000)}k / qtr
              </span>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-3 text-xs">
            <span className="text-slate-400">Decommission Risk Cutoff</span>
            <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-md p-0.5 font-mono text-[11px]">
              {[
                { label: 'Aggressive (≥35)', val: 35 },
                { label: 'Balanced (≥40)', val: 40 },
                { label: 'Critical Only (≥60)', val: 60 },
              ].map((opt) => (
                <button
                  key={opt.val}
                  type="button"
                  onClick={() => setRiskThreshold(opt.val)}
                  className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    riskThreshold === opt.val
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>
          </div>
        </div>

        {/* 3 Budget/Risk Impact KPIs */}
        <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-3 gap-4">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1">
            <div className="text-xs text-slate-400 flex items-center justify-between">
              <span>Funded 12m Replacements</span>
              <CalendarRange className="w-3.5 h-3.5 text-emerald-400" />
            </div>
            <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
              {planningResult.fundedItems.length}
              <span className="text-xs font-normal text-slate-400 ml-1.5">
                / {actionableItems.length} flagged
              </span>
            </div>
            <div className="text-[11px] text-slate-400 font-mono tabular-nums">
              Allocated: €{planningResult.totalAllocatedEur.toLocaleString()} (
              {planningResult.budgetUtilizationPct}%)
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1">
            <div className="text-xs text-slate-400 flex items-center justify-between">
              <span>Projected Risk Reduction</span>
              <TrendingDown className="w-3.5 h-3.5 text-cyan-400" />
            </div>
            <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300">
              {planningResult.projectedRiskReductionPct}%
            </div>
            <div className="text-[11px] text-slate-400">
              High-risk firmware &amp; EOL exposure retired by Q4 2027
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1">
            <div className="text-xs text-slate-400 flex items-center justify-between">
              <span>Deferred Beyond FY27</span>
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
            </div>
            <div
              className={`text-2xl font-bold font-mono tabular-nums ${
                planningResult.deferredItems.length > 0 ? 'text-amber-400' : 'text-emerald-400'
              }`}
            >
              {planningResult.deferredItems.length}
              <span className="text-xs font-normal text-slate-400 ml-1.5">units</span>
            </div>
            <div className="text-[11px] text-slate-400">
              {planningResult.deferredItems.length > 0
                ? 'Requires virtual patching or CAPEX uplift'
                : 'All high-risk hardware funded within budget'}
            </div>
          </div>
        </div>
      </div>

      {csvExportNotice && (
        <div className="flex items-center gap-2 text-xs text-emerald-400 font-medium">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{csvExportNotice}</span>
        </div>
      )}

      {/* Split View: Quarterly CAPEX & Risk Curve (Left) + Scheduled Replacement Roadmap Table (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: Quarterly CAPEX vs Risk Reduction Chart */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">
              Quarterly CAPEX Spend (€k) &amp; Risk Retired (%)
            </span>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              Target: €{Math.round(quarterlyBudgetCap / 1000)}k/qtr
            </span>
          </div>

          <div className="h-[240px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart
                data={planningResult.quarterlyChartData}
                margin={{ top: 10, right: 8, left: -14, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="quarter"
                  stroke="#64748b"
                  tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                />
                <YAxis
                  yAxisId="left"
                  stroke="#64748b"
                  unit="k"
                  tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  domain={[0, 100]}
                  unit="%"
                  stroke="#64748b"
                  tick={{ fill: '#10b981', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: '0.5rem',
                    fontSize: '12px',
                    fontFamily: 'JetBrains Mono, monospace',
                  }}
                />
                <ReferenceLine
                  yAxisId="left"
                  y={Math.round(quarterlyBudgetCap / 1000)}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                />
                <Bar
                  yAxisId="left"
                  dataKey="capexK"
                  name="Scheduled CAPEX (€k)"
                  fill="#06b6d4"
                  radius={[4, 4, 0, 0]}
                  barSize={28}
                />
                <Line
                  yAxisId="right"
                  type="monotone"
                  dataKey="riskReductionPct"
                  name="Cumulative Risk Retired (%)"
                  stroke="#10b981"
                  strokeWidth={2.5}
                  dot={{ r: 4, fill: '#020617', strokeWidth: 2 }}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right: 12-Month Budget-Aligned Replacement Table */}
        <div className="xl:col-span-7 bg-slate-950 border border-slate-800 rounded-lg overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200">
              Recommended 12-Month Hardware Decommissioning Schedule
            </span>
            <span className="font-mono text-[11px] text-slate-400">
              {planningResult.retainedItems.length} healthy units retained beyond FY27
            </span>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-900/70 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 px-3.5">Window</th>
                  <th className="py-2.5 px-3">Appliance &amp; Replacement Target</th>
                  <th className="py-2.5 px-3 text-right">Risk</th>
                  <th className="py-2.5 px-3 text-right">Est. CAPEX</th>
                  <th className="py-2.5 px-3.5 text-right">Status</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {actionableItems.map((item) => {
                  const isSelected = item.applianceId === selectedApplianceId;
                  return (
                    <tr
                      key={item.applianceId}
                      onClick={() => onSelectAppliance(item.applianceId)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-slate-800/70' : 'hover:bg-slate-900/80'
                      }`}
                    >
                      <td className="py-2.5 px-3.5 font-mono font-semibold whitespace-nowrap">
                        <span
                          className={
                            item.fundingStatus === 'Funded'
                              ? 'text-cyan-300'
                              : 'text-amber-400'
                          }
                        >
                          {item.assignedQuarter}
                        </span>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                          <span>{item.hostname}</span>
                          <span className="text-[11px] font-mono text-slate-500 font-normal">
                            ({item.rackLocation})
                          </span>
                        </div>
                        <div className="text-[11px] text-emerald-400/90 mt-0.5">
                          Target: {item.recommendedReplacement}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">{item.rationale}</div>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums whitespace-nowrap">
                        <span
                          className={`font-bold ${
                            item.compositeRiskScore >= 75
                              ? 'text-rose-400'
                              : item.compositeRiskScore >= 55
                              ? 'text-amber-400'
                              : 'text-sky-400'
                          }`}
                        >
                          {item.compositeRiskScore}/100
                        </span>
                      </td>
                      <td className="py-2.5 px-3 text-right font-mono tabular-nums text-slate-200 whitespace-nowrap">
                        €{item.estimatedCapexEur.toLocaleString()}
                      </td>
                      <td className="py-2.5 px-3.5 text-right whitespace-nowrap">
                        {item.fundingStatus === 'Funded' ? (
                          <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-emerald-400">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            Funded
                            <ArrowUpRight className="w-3 h-3 text-slate-500" />
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-[11px] font-semibold text-amber-400">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            Deferred
                          </span>
                        )}
                      </td>
                    </tr>
                  );
                })}

                {actionableItems.length === 0 && (
                  <tr>
                    <td colSpan={5} className="py-6 text-center text-slate-400">
                      No rack appliances exceed the selected risk threshold ({riskThreshold}/100).
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
};
