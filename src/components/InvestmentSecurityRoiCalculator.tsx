import React, { useMemo, useState } from 'react';
import {
  Calculator,
  Clock,
  ShieldCheck,
  TrendingUp,
  Download,
  RotateCcw,
  ArrowRight,
  Building2,
} from 'lucide-react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';

interface InvestmentSecurityRoiCalculatorProps {
  onApplyNodesToLicensing?: (nodeCount: number) => void;
}

type AssetPresetId = 'sovereign_dc' | 'energy_grid' | 'tier1_bank' | 'maritime_port';
type RoiCurrency = 'EUR' | 'USD' | 'GBP' | 'CHF';

interface AssetPreset {
  id: AssetPresetId;
  label: string;
  sectorNote: string;
  assetValueM: number;
  baselineResponseHours: number;
  aegisResponseHours: number;
  hourlyDowntimeCostEur: number;
  incidentsPerYear: number;
  avgBreachCostEur: number;
  annualBreachProbPct: number;
  breachReductionPct: number;
  protectedNodes: number;
}

const CURRENCY_CONFIG: Record<RoiCurrency, { symbol: string; mult: number; code: string }> = {
  EUR: { symbol: '€', mult: 1.0, code: 'EUR' },
  USD: { symbol: '$', mult: 1.08, code: 'USD' },
  GBP: { symbol: '£', mult: 0.85, code: 'GBP' },
  CHF: { symbol: 'CHF ', mult: 0.96, code: 'CHF' },
};

const ASSET_PRESETS: AssetPreset[] = [
  {
    id: 'sovereign_dc',
    label: 'Sovereign Data Center',
    sectorNote: 'Cloud & Colocation Asset · €180M Valuation',
    assetValueM: 180,
    baselineResponseHours: 48,
    aegisResponseHours: 0.5,
    hourlyDowntimeCostEur: 45000,
    incidentsPerYear: 3,
    avgBreachCostEur: 4400000,
    annualBreachProbPct: 22,
    breachReductionPct: 74,
    protectedNodes: 1200,
  },
  {
    id: 'energy_grid',
    label: 'Energy & Grid Utility',
    sectorNote: 'Transmission & Substations · €420M Valuation',
    assetValueM: 420,
    baselineResponseHours: 72,
    aegisResponseHours: 0.5,
    hourlyDowntimeCostEur: 95000,
    incidentsPerYear: 3,
    avgBreachCostEur: 6800000,
    annualBreachProbPct: 28,
    breachReductionPct: 76,
    protectedNodes: 2500,
  },
  {
    id: 'tier1_bank',
    label: 'Tier-1 Bank & Clearing',
    sectorNote: 'DORA-Regulated Finance · €650M Core Estate',
    assetValueM: 650,
    baselineResponseHours: 36,
    aegisResponseHours: 0.25,
    hourlyDowntimeCostEur: 140000,
    incidentsPerYear: 4,
    avgBreachCostEur: 8200000,
    annualBreachProbPct: 25,
    breachReductionPct: 78,
    protectedNodes: 4000,
  },
  {
    id: 'maritime_port',
    label: 'Port & Trade Corridor',
    sectorNote: 'Maritime Logistics & Trade Finance · €260M',
    assetValueM: 260,
    baselineResponseHours: 60,
    aegisResponseHours: 0.5,
    hourlyDowntimeCostEur: 65000,
    incidentsPerYear: 3,
    avgBreachCostEur: 5100000,
    annualBreachProbPct: 24,
    breachReductionPct: 74,
    protectedNodes: 1600,
  },
];

export const InvestmentSecurityRoiCalculator: React.FC<InvestmentSecurityRoiCalculatorProps> = ({
  onApplyNodesToLicensing,
}) => {
  const [activePresetId, setActivePresetId] = useState<AssetPresetId>('sovereign_dc');
  const [currency, setCurrency] = useState<RoiCurrency>('EUR');

  const initialPreset = ASSET_PRESETS[0];
  const [baselineResponseHours, setBaselineResponseHours] = useState<number>(
    initialPreset.baselineResponseHours
  );
  const [aegisResponseHours, setAegisResponseHours] = useState<number>(
    initialPreset.aegisResponseHours
  );
  const [hourlyDowntimeCostEur, setHourlyDowntimeCostEur] = useState<number>(
    initialPreset.hourlyDowntimeCostEur
  );
  const [incidentsPerYear, setIncidentsPerYear] = useState<number>(initialPreset.incidentsPerYear);
  const [avgBreachCostEur, setAvgBreachCostEur] = useState<number>(initialPreset.avgBreachCostEur);
  const [annualBreachProbPct, setAnnualBreachProbPct] = useState<number>(
    initialPreset.annualBreachProbPct
  );
  const [breachReductionPct, setBreachReductionPct] = useState<number>(
    initialPreset.breachReductionPct
  );
  const [protectedNodes, setProtectedNodes] = useState<number>(initialPreset.protectedNodes);

  const applyPreset = (preset: AssetPreset) => {
    setActivePresetId(preset.id);
    setBaselineResponseHours(preset.baselineResponseHours);
    setAegisResponseHours(preset.aegisResponseHours);
    setHourlyDowntimeCostEur(preset.hourlyDowntimeCostEur);
    setIncidentsPerYear(preset.incidentsPerYear);
    setAvgBreachCostEur(preset.avgBreachCostEur);
    setAnnualBreachProbPct(preset.annualBreachProbPct);
    setBreachReductionPct(preset.breachReductionPct);
    setProtectedNodes(preset.protectedNodes);
  };

  const curr = CURRENCY_CONFIG[currency];

  const formatMoney = (eurAmount: number, compact = false): string => {
    const converted = eurAmount * curr.mult;
    if (compact) {
      if (Math.abs(converted) >= 1_000_000) {
        return `${curr.symbol}${(converted / 1_000_000).toFixed(2)}M`;
      }
      if (Math.abs(converted) >= 1_000) {
        return `${curr.symbol}${Math.round(converted / 1_000).toLocaleString()}k`;
      }
    }
    return `${curr.symbol}${Math.round(converted).toLocaleString()}`;
  };

  const model = useMemo(() => {
    // 1. Reduced Incident Response Time Savings
    // Factor: operational downtime occurs during active incident response & containment window
    // Apply a conservative 25% active-disruption weighting on total response hours so numbers stay defensible for risk committees
    const disruptionWeight = 0.25;
    const hoursSavedPerIncident = Math.max(0, baselineResponseHours - aegisResponseHours);
    const totalResponseHoursSavedPerYear = hoursSavedPerIncident * incidentsPerYear;
    const effectiveDowntimeHoursSaved = totalResponseHoursSavedPerYear * disruptionWeight;
    const responseTimeSavingsEur = effectiveDowntimeHoursSaved * hourlyDowntimeCostEur;

    // 2. Prevented Breach Costs (Annualized Loss Expectancy reduction)
    const baselineAnnualizedBreachRiskEur = avgBreachCostEur * (annualBreachProbPct / 100);
    const preventedBreachSavingsEur =
      baselineAnnualizedBreachRiskEur * (breachReductionPct / 100);
    const residualBreachRiskEur = baselineAnnualizedBreachRiskEur - preventedBreachSavingsEur;

    // 3. AegisCore Annual Subscription Cost (aligned with Enterprise Licensing annual -15% tier)
    // Uses Critical Infrastructure tier for >= 1500 nodes, Sovereign Enterprise tier below
    const monthlyBaseEur = protectedNodes >= 1500 ? 11500 : 4800;
    const perNodeMonthlyEur = protectedNodes >= 1500 ? 11 : 14;
    const annualPlatformCostEur = Math.round(
      (monthlyBaseEur + protectedNodes * perNodeMonthlyEur) * 12 * 0.85
    );

    // 4. Totals & Institutional ROI Ratios
    const grossAnnualSavingsEur = responseTimeSavingsEur + preventedBreachSavingsEur;
    const netAnnualSavingsEur = grossAnnualSavingsEur - annualPlatformCostEur;
    const roiPct =
      annualPlatformCostEur > 0
        ? Math.round((netAnnualSavingsEur / annualPlatformCostEur) * 100)
        : 0;
    const benefitCostRatio =
      annualPlatformCostEur > 0 ? grossAnnualSavingsEur / annualPlatformCostEur : 0;
    const paybackMonths =
      grossAnnualSavingsEur > 0 ? (annualPlatformCostEur / grossAnnualSavingsEur) * 12 : 0;
    const threeYearNetValueEur = netAnnualSavingsEur * 3;
    const responseTimeReductionPct =
      baselineResponseHours > 0
        ? Math.round((hoursSavedPerIncident / baselineResponseHours) * 100)
        : 0;

    // 3-Year Cumulative Projection for Chart
    const chartData = [1, 2, 3].map((year) => ({
      period: `Year ${year}`,
      responseSavings: Math.round(((responseTimeSavingsEur * year) * curr.mult) / 1000),
      breachSavings: Math.round(((preventedBreachSavingsEur * year) * curr.mult) / 1000),
      platformCost: Math.round(((annualPlatformCostEur * year) * curr.mult) / 1000),
    }));

    return {
      hoursSavedPerIncident,
      totalResponseHoursSavedPerYear,
      effectiveDowntimeHoursSaved,
      responseTimeSavingsEur,
      baselineAnnualizedBreachRiskEur,
      preventedBreachSavingsEur,
      residualBreachRiskEur,
      annualPlatformCostEur,
      grossAnnualSavingsEur,
      netAnnualSavingsEur,
      roiPct,
      benefitCostRatio,
      paybackMonths,
      threeYearNetValueEur,
      responseTimeReductionPct,
      chartData,
    };
  }, [
    baselineResponseHours,
    aegisResponseHours,
    hourlyDowntimeCostEur,
    incidentsPerYear,
    avgBreachCostEur,
    annualBreachProbPct,
    breachReductionPct,
    protectedNodes,
    curr.mult,
  ]);

  const handleExportCsv = () => {
    const activePreset = ASSET_PRESETS.find((p) => p.id === activePresetId) || ASSET_PRESETS[0];
    const rows = [
      ['AegisCore Investment Security ROI Summary', ''],
      ['Profile', activePreset.label],
      ['Currency', currency],
      ['Protected Infrastructure Nodes', String(protectedNodes)],
      ['Baseline Incident Response Time (Hours)', String(baselineResponseHours)],
      ['AegisCore Autonomous Containment Time (Hours)', String(aegisResponseHours)],
      ['Incidents Per Year', String(incidentsPerYear)],
      ['Hourly Downtime Cost', formatMoney(hourlyDowntimeCostEur)],
      ['Average Major Breach Exposure', formatMoney(avgBreachCostEur)],
      ['Annual Breach Probability (%)', `${annualBreachProbPct}%`],
      ['AegisCore Risk Reduction (%)', `${breachReductionPct}%`],
      ['', ''],
      ['Annual Incident Response Savings', formatMoney(model.responseTimeSavingsEur)],
      ['Annual Prevented Breach Savings (ALE Reduction)', formatMoney(model.preventedBreachSavingsEur)],
      ['Gross Annual Operational Savings', formatMoney(model.grossAnnualSavingsEur)],
      ['Annual AegisCore Platform Investment', formatMoney(model.annualPlatformCostEur)],
      ['Net Annual Financial Benefit', formatMoney(model.netAnnualSavingsEur)],
      ['Estimated 1-Year Net ROI (%)', `${model.roiPct}%`],
      ['Benefit-to-Cost Ratio', `${model.benefitCostRatio.toFixed(1)}x`],
      ['Estimated Payback Period (Months)', `${model.paybackMonths.toFixed(1)} months`],
      ['3-Year Cumulative Net Value Protected', formatMoney(model.threeYearNetValueEur)],
    ];

    const csv = rows.map((r) => r.map((v) => `"${v.replace(/"/g, '""')}"`).join(',')).join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-Investment-Security-ROI-${activePreset.id}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">Institutional Risk &amp; Return Model</span>
            <span aria-hidden="true">·</span>
            <span>Incident Response Savings + Prevented Breach Exposure</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Calculator className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Investment Security ROI Calculator</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Estimates annual operational savings and 3-year capital protection for institutional investors by combining faster automated incident containment with reduced annualized breach loss probability.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            aria-label="ROI calculator currency"
            value={currency}
            onChange={(e) => setCurrency(e.target.value as RoiCurrency)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="EUR">EUR (€)</option>
            <option value="USD">USD ($)</option>
            <option value="GBP">GBP (£)</option>
            <option value="CHF">CHF</option>
          </select>

          <button
            type="button"
            onClick={() => {
              const current = ASSET_PRESETS.find((p) => p.id === activePresetId) || ASSET_PRESETS[0];
              applyPreset(current);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-mono text-slate-300 transition-colors whitespace-nowrap cursor-pointer"
          >
            <RotateCcw className="w-3.5 h-3.5" />
            <span>Reset Preset</span>
          </button>

          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export ROI CSV</span>
          </button>
        </div>
      </div>

      {/* Asset Class Presets */}
      <div className="space-y-2">
        <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
          <Building2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>Select Institutional Asset Profile (or customize assumptions below)</span>
        </div>
        <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-2.5">
          {ASSET_PRESETS.map((preset) => {
            const selected = preset.id === activePresetId;
            return (
              <button
                key={preset.id}
                type="button"
                onClick={() => applyPreset(preset)}
                className={`text-left p-3 rounded-lg border transition-colors cursor-pointer ${
                  selected
                    ? 'bg-cyan-950/40 border-cyan-500/80'
                    : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="text-xs font-bold text-slate-100">{preset.label}</div>
                <div className="text-[11px] text-slate-400 mt-0.5">{preset.sectorNote}</div>
              </button>
            );
          })}
        </div>
      </div>

      {/* 4 Headline ROI KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4">
          <div className="text-[11px] text-slate-400 font-sans">Annual Operational Savings</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1 tabular-nums">
            {formatMoney(model.grossAnnualSavingsEur, true)}
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-1 tabular-nums">
            Net {formatMoney(model.netAnnualSavingsEur, true)} after platform fee
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4">
          <div className="text-[11px] text-slate-400 font-sans">Estimated 1-Year Net ROI</div>
          <div
            className={`text-2xl font-bold mt-1 tabular-nums ${
              model.roiPct >= 0 ? 'text-cyan-300' : 'text-rose-400'
            }`}
          >
            {model.roiPct.toLocaleString()}%
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-1 tabular-nums">
            {model.benefitCostRatio.toFixed(1)}x benefit-to-cost multiple
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4">
          <div className="text-[11px] text-slate-400 font-sans">Capital Payback Period</div>
          <div className="text-2xl font-bold text-slate-100 mt-1 tabular-nums">
            {model.paybackMonths > 0 ? `${model.paybackMonths.toFixed(1)} mo` : '—'}
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-1 tabular-nums">
            {model.responseTimeReductionPct}% faster incident containment
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4">
          <div className="text-[11px] text-slate-400 font-sans">3-Year Net Value Protected</div>
          <div className="text-2xl font-bold text-emerald-400 mt-1 tabular-nums">
            {formatMoney(model.threeYearNetValueEur, true)}
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-1 tabular-nums">
            Platform cost: {formatMoney(model.annualPlatformCostEur, true)}/yr
          </div>
        </div>
      </div>

      {/* Main Two-Column Calculator: Left Inputs, Right Breakdown & 3-Year Chart */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left: Interactive Financial Assumptions */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-5">
          <div className="space-y-4">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-200 border-b border-slate-800 pb-2">
              <Clock className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>1. Incident Response &amp; Downtime Assumptions</span>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor="roi-baseline-hours" className="text-slate-300">
                  Current Mean Time to Contain (Hours)
                </label>
                <span className="font-mono font-semibold text-cyan-300 tabular-nums">
                  {baselineResponseHours} hrs
                </span>
              </div>
              <input
                id="roi-baseline-hours"
                type="range"
                min={6}
                max={120}
                step={2}
                value={baselineResponseHours}
                onChange={(e) => setBaselineResponseHours(Number(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor="roi-aegis-hours" className="text-slate-300">
                  AegisCore Automated Containment (Hours)
                </label>
                <span className="font-mono font-semibold text-emerald-400 tabular-nums">
                  {aegisResponseHours} hrs
                </span>
              </div>
              <input
                id="roi-aegis-hours"
                type="range"
                min={0.25}
                max={6}
                step={0.25}
                value={aegisResponseHours}
                onChange={(e) => setAegisResponseHours(Number(e.target.value))}
                className="w-full accent-emerald-400 cursor-pointer"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor="roi-downtime-cost" className="text-slate-300">
                    Downtime Cost / Hr
                  </label>
                  <span className="font-mono font-semibold text-slate-100 tabular-nums">
                    {formatMoney(hourlyDowntimeCostEur, true)}
                  </span>
                </div>
                <input
                  id="roi-downtime-cost"
                  type="range"
                  min={10000}
                  max={250000}
                  step={5000}
                  value={hourlyDowntimeCostEur}
                  onChange={(e) => setHourlyDowntimeCostEur(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor="roi-incidents-yr" className="text-slate-300">
                    Incidents / Year
                  </label>
                  <span className="font-mono font-semibold text-slate-100 tabular-nums">
                    {incidentsPerYear} / yr
                  </span>
                </div>
                <input
                  id="roi-incidents-yr"
                  type="range"
                  min={1}
                  max={12}
                  step={1}
                  value={incidentsPerYear}
                  onChange={(e) => setIncidentsPerYear(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
              </div>
            </div>
          </div>

          <div className="space-y-4 pt-2 border-t border-slate-800">
            <div className="flex items-center gap-2 text-xs font-bold text-slate-200 border-b border-slate-800 pb-2">
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>2. Prevented Breach Exposure &amp; Estate Scale</span>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor="roi-breach-cost" className="text-slate-300">
                  Average Major Breach Cost
                </label>
                <span className="font-mono font-semibold text-slate-100 tabular-nums">
                  {formatMoney(avgBreachCostEur, true)}
                </span>
              </div>
              <input
                id="roi-breach-cost"
                type="range"
                min={1000000}
                max={15000000}
                step={250000}
                value={avgBreachCostEur}
                onChange={(e) => setAvgBreachCostEur(Number(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor="roi-breach-prob" className="text-slate-300">
                    Annual Breach Prob.
                  </label>
                  <span className="font-mono font-semibold text-amber-300 tabular-nums">
                    {annualBreachProbPct}%
                  </span>
                </div>
                <input
                  id="roi-breach-prob"
                  type="range"
                  min={5}
                  max={45}
                  step={1}
                  value={annualBreachProbPct}
                  onChange={(e) => setAnnualBreachProbPct(Number(e.target.value))}
                  className="w-full accent-amber-400 cursor-pointer"
                />
              </div>

              <div className="space-y-1.5">
                <div className="flex items-center justify-between text-xs">
                  <label htmlFor="roi-risk-reduction" className="text-slate-300">
                    Risk Reduction
                  </label>
                  <span className="font-mono font-semibold text-emerald-400 tabular-nums">
                    {breachReductionPct}%
                  </span>
                </div>
                <input
                  id="roi-risk-reduction"
                  type="range"
                  min={40}
                  max={90}
                  step={2}
                  value={breachReductionPct}
                  onChange={(e) => setBreachReductionPct(Number(e.target.value))}
                  className="w-full accent-emerald-400 cursor-pointer"
                />
              </div>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center justify-between text-xs">
                <label htmlFor="roi-nodes" className="text-slate-300">
                  Protected Infrastructure Nodes / Endpoints
                </label>
                <span className="font-mono font-semibold text-cyan-300 tabular-nums">
                  {protectedNodes.toLocaleString()} nodes
                </span>
              </div>
              <input
                id="roi-nodes"
                type="range"
                min={250}
                max={10000}
                step={250}
                value={protectedNodes}
                onChange={(e) => setProtectedNodes(Number(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer"
              />
            </div>
          </div>
        </div>

        {/* Right: Transparent Financial Ledger & 3-Year Cumulative Chart */}
        <div className="xl:col-span-7 flex flex-col justify-between space-y-5">
          {/* 3-Year Cumulative Chart */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
                <TrendingUp className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>3-Year Cumulative Savings vs. Platform Investment ({curr.symbol}k)</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                Conservative 25% active downtime weight
              </span>
            </div>

            <div className="h-[235px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={model.chartData}
                  margin={{ top: 10, right: 12, left: 0, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                  <XAxis
                    dataKey="period"
                    stroke="#94a3b8"
                    fontSize={11}
                    tickLine={false}
                    axisLine={{ stroke: '#334155' }}
                  />
                  <YAxis
                    stroke="#94a3b8"
                    fontSize={11}
                    tickLine={false}
                    axisLine={false}
                    tickFormatter={(v) => `${curr.symbol}${v}k`}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '12px',
                      color: '#f1f5f9',
                    }}
                    formatter={(value, name) => [
                      `${curr.symbol}${Number(value ?? 0).toLocaleString()}k`,
                      String(name ?? ''),
                    ]}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px', paddingTop: '6px' }} />
                  <Bar
                    dataKey="responseSavings"
                    name="Incident Response Savings"
                    stackId="savings"
                    fill="#22d3ee"
                    radius={[0, 0, 0, 0]}
                  />
                  <Bar
                    dataKey="breachSavings"
                    name="Prevented Breach Savings"
                    stackId="savings"
                    fill="#34d399"
                    radius={[4, 4, 0, 0]}
                  />
                  <Bar
                    dataKey="platformCost"
                    name="AegisCore Investment"
                    fill="#64748b"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Transparent Annual Line-Item Breakdown */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2.5">
              <h3 className="text-xs font-bold text-slate-100">
                Annualized Risk-Adjusted Savings Ledger (Audit-Ready Formula)
              </h3>
              {onApplyNodesToLicensing && (
                <button
                  type="button"
                  onClick={() => onApplyNodesToLicensing(protectedNodes)}
                  className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  <span>Apply {protectedNodes.toLocaleString()} nodes to Licensing</span>
                  <ArrowRight className="w-3 h-3" />
                </button>
              )}
            </div>

            <div className="divide-y divide-slate-800/70 text-xs">
              <div className="py-2.5 flex items-center justify-between gap-4">
                <div>
                  <div className="font-semibold text-slate-200">
                    1. Faster Incident Response &amp; Avoided Downtime
                  </div>
                  <div className="text-[11px] text-slate-400 tabular-nums">
                    {model.totalResponseHoursSavedPerYear.toFixed(1)} containment hrs saved/yr × 25% active disruption ({model.effectiveDowntimeHoursSaved.toFixed(1)} hrs) × {formatMoney(hourlyDowntimeCostEur)}/hr
                  </div>
                </div>
                <div className="font-mono font-bold text-cyan-300 tabular-nums whitespace-nowrap">
                  +{formatMoney(model.responseTimeSavingsEur)}
                </div>
              </div>

              <div className="py-2.5 flex items-center justify-between gap-4">
                <div>
                  <div className="font-semibold text-slate-200">
                    2. Prevented Breach Exposure (Annualized Loss Reduction)
                  </div>
                  <div className="text-[11px] text-slate-400 tabular-nums">
                    Baseline annual risk {formatMoney(model.baselineAnnualizedBreachRiskEur)} reduced by {breachReductionPct}% (residual risk: {formatMoney(model.residualBreachRiskEur)})
                  </div>
                </div>
                <div className="font-mono font-bold text-emerald-400 tabular-nums whitespace-nowrap">
                  +{formatMoney(model.preventedBreachSavingsEur)}
                </div>
              </div>

              <div className="py-2.5 flex items-center justify-between gap-4">
                <div>
                  <div className="font-semibold text-slate-200">
                    3. Annual AegisCore Subscription Investment
                  </div>
                  <div className="text-[11px] text-slate-400 tabular-nums">
                    {protectedNodes >= 1500 ? 'Critical Infrastructure Tier' : 'Sovereign Enterprise Tier'} · {protectedNodes.toLocaleString()} nodes · Annual (-15%) billing
                  </div>
                </div>
                <div className="font-mono font-semibold text-slate-300 tabular-nums whitespace-nowrap">
                  -{formatMoney(model.annualPlatformCostEur)}
                </div>
              </div>

              <div className="pt-3 flex items-center justify-between gap-4">
                <div>
                  <div className="font-bold text-slate-100">
                    Net Annual Operational Value Protected
                  </div>
                  <div className="text-[11px] text-slate-500">
                    Excludes additional upside from lower cyber-insurance premiums and avoided NIS2/DORA regulatory fines.
                  </div>
                </div>
                <div
                  className={`font-mono text-base font-bold tabular-nums whitespace-nowrap ${
                    model.netAnnualSavingsEur >= 0 ? 'text-emerald-400' : 'text-rose-400'
                  }`}
                >
                  {model.netAnnualSavingsEur >= 0 ? '+' : ''}
                  {formatMoney(model.netAnnualSavingsEur)} / yr
                </div>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
