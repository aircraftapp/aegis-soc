import React, { useState } from 'react';
import {
  ResponsiveContainer,
  ComposedChart,
  Area,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  TrendingUp,
  ShieldCheck,
  FileDown,
  CheckCircle2,
  Scale,
  ArrowDownRight,
} from 'lucide-react';
import {
  INVESTOR_FINANCIAL_SCENARIOS,
  InvestorScenarioId,
  ArrMitigationPoint,
} from '../data/investorFinancialTrajectory';

interface ArrVsMitigationCostChartProps {
  selectedScenarioId: InvestorScenarioId;
  onSelectScenario: (id: InvestorScenarioId) => void;
  onDownloadPitchDeck: () => void;
  isExportingPdf: boolean;
  lastExportFileName: string | null;
}

interface CustomTooltipPayloadItem {
  dataKey?: string;
  payload?: ArrMitigationPoint;
}

interface CustomTooltipProps {
  active?: boolean;
  payload?: CustomTooltipPayloadItem[];
  label?: string;
}

const ArrMitigationTooltip: React.FC<CustomTooltipProps> = ({ active, payload, label }) => {
  if (!active || !payload || payload.length === 0) return null;
  const point = payload[0]?.payload;
  if (!point) return null;

  const leverageRatio =
    point.mitigationCostEurK > 0
      ? (point.arrEurK / point.mitigationCostEurK).toFixed(1)
      : '0.0';

  return (
    <div className="bg-slate-950 border border-slate-700 rounded-lg p-3.5 shadow-xl space-y-2 text-xs font-mono max-w-[280px]">
      <div className="flex items-center justify-between gap-4 border-b border-slate-800 pb-1.5">
        <span className="font-bold text-slate-100">{label}</span>
        <span className="text-[10px] text-cyan-400 tabular-nums">
          {point.protectedEndpointsK.toFixed(1)}k Endpoints
        </span>
      </div>

      <div className="space-y-1.5 tabular-nums">
        <div className="flex items-center justify-between gap-4">
          <span className="text-cyan-400">Projected ARR</span>
          <span className="font-bold text-slate-100">
            €{point.arrEurK.toLocaleString()}K
          </span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="text-rose-400">Incident Mitigation Cost</span>
          <span className="font-bold text-rose-300">
            €{point.mitigationCostEurK.toLocaleString()}K
          </span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="text-amber-400">Unprotected Breach Baseline</span>
          <span className="text-amber-300">
            €{point.unprotectedBreachCostEurK.toLocaleString()}K
          </span>
        </div>
        <div className="flex items-center justify-between gap-4 pt-1 border-t border-slate-800">
          <span className="text-emerald-400">Avoided Incident Loss</span>
          <span className="font-bold text-emerald-300">
            +€{point.avoidedLossEurK.toLocaleString()}K
          </span>
        </div>
        <div className="flex items-center justify-between gap-4">
          <span className="text-slate-400">ARR / Mitigation Leverage</span>
          <span className="text-slate-200">{leverageRatio}x</span>
        </div>
      </div>

      <div className="text-[10px] text-slate-400 pt-1.5 border-t border-slate-800 leading-snug font-sans">
        Milestone: <span className="text-slate-200">{point.milestone}</span>
      </div>
    </div>
  );
};

export const ArrVsMitigationCostChart: React.FC<ArrVsMitigationCostChartProps> = ({
  selectedScenarioId,
  onSelectScenario,
  onDownloadPitchDeck,
  isExportingPdf,
  lastExportFileName,
}) => {
  const [showUnprotectedBaseline, setShowUnprotectedBaseline] = useState<boolean>(true);
  const scenario = INVESTOR_FINANCIAL_SCENARIOS[selectedScenarioId];

  const scenarioList = Object.values(INVESTOR_FINANCIAL_SCENARIOS);
  const latestPoint = scenario.points[scenario.points.length - 1];
  const initialPoint = scenario.points[0];

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>ARR Growth vs. Security Incident Mitigation Costs</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Correlates AegisCore recurring revenue expansion with enterprise breach remediation compression—quantifying how automated Zero-Day/SBOM defense and PQC-ZTNA translate directly into enterprise value.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Scenario Selector */}
          <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
            {scenarioList.map((item) => {
              const active = item.id === selectedScenarioId;
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => onSelectScenario(item.id)}
                  className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                    active
                      ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {item.shortLabel}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={onDownloadPitchDeck}
            disabled={isExportingPdf}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap"
          >
            <FileDown className="w-4 h-4 shrink-0" />
            <span>
              {isExportingPdf ? 'Generating Deck PDF...' : 'Download Investor Pitch Deck'}
            </span>
          </button>
        </div>
      </div>

      {/* Confirmation Notice after PDF Export */}
      {lastExportFileName && (
        <div className="px-3.5 py-2.5 rounded-lg bg-emerald-950/30 border border-emerald-800 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-emerald-300">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              Branded Investor Pitch Deck generated and saved: <strong>{lastExportFileName}</strong>
            </span>
          </span>
          <span className="text-[11px] text-slate-400">
            Includes Security Impact, Adoption Pipeline &amp; B2G/SecNumCloud Readiness
          </span>
        </div>
      )}

      {/* 4 KPI Summary Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400">
            Year-3 Projected ARR
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-cyan-400">
            €{(scenario.targetYear3ArrEurK / 1000).toFixed(2)}M
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            From €{initialPoint.arrEurK}K in Q1 Y1 · {latestPoint.protectedEndpointsK.toFixed(0)}k nodes
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400 flex items-center gap-1">
            <ArrowDownRight className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            <span>Mitigation Cost Compression</span>
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-emerald-400">
            -{scenario.mitigationReductionPct.toFixed(1)}%
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            €{initialPoint.mitigationCostEurK.toLocaleString()}K -&gt; €
            {latestPoint.mitigationCostEurK.toLocaleString()}K / cohort
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400 flex items-center gap-1">
            <Scale className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>ARR-to-Mitigation Ratio</span>
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-slate-100">
            {scenario.efficiencyRatioY3}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            Q4 Y3 Value Efficacy Multiple
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400 flex items-center gap-1">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>Avoided Incident Loss</span>
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-amber-400">
            €{(scenario.annualAvoidedLossEurK / 1000).toFixed(2)}M
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            Annualized per protected cohort
          </div>
        </div>
      </div>

      {/* Chart Controls Row */}
      <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
        <div className="text-slate-300">
          <span className="font-mono text-cyan-400 font-semibold">{scenario.label}:</span>{' '}
          <span className="text-slate-400">{scenario.summary}</span>
        </div>

        <label className="inline-flex items-center gap-2 font-mono text-[11px] text-slate-300 cursor-pointer shrink-0 select-none">
          <input
            type="checkbox"
            checked={showUnprotectedBaseline}
            onChange={(e) => setShowUnprotectedBaseline(e.target.checked)}
            className="rounded border-slate-700 bg-slate-950 text-amber-400 focus:ring-0"
          />
          <span>Show Unprotected Breach Baseline (€K)</span>
        </label>
      </div>

      {/* Recharts Trend Chart */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4">
        <div className="h-[340px] w-full">
          <ResponsiveContainer width="100%" height="100%">
            <ComposedChart
              data={scenario.points}
              margin={{ top: 12, right: 20, left: 6, bottom: 4 }}
            >
              <defs>
                <linearGradient id="aegisArrGradient" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.32} />
                  <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid stroke="#1e293b" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="period"
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'monospace' }}
                tickLine={false}
              />
              <YAxis
                yAxisId="arr"
                orientation="left"
                stroke="#22d3ee"
                tick={{ fill: '#22d3ee', fontSize: 11, fontFamily: 'monospace' }}
                tickFormatter={(v: number) => `€${v}K`}
                width={64}
              />
              <YAxis
                yAxisId="cost"
                orientation="right"
                stroke="#f43f5e"
                tick={{ fill: '#fb7185', fontSize: 11, fontFamily: 'monospace' }}
                tickFormatter={(v: number) => `€${v}K`}
                width={64}
              />
              <Tooltip content={<ArrMitigationTooltip />} />
              <Legend
                wrapperStyle={{
                  fontSize: '11px',
                  fontFamily: 'monospace',
                  paddingTop: '10px',
                }}
              />
              <Area
                yAxisId="arr"
                type="monotone"
                dataKey="arrEurK"
                name="Projected ARR (€K)"
                stroke="#22d3ee"
                strokeWidth={2.5}
                fill="url(#aegisArrGradient)"
                activeDot={{ r: 5, fill: '#22d3ee', stroke: '#0f172a', strokeWidth: 2 }}
              />
              <Line
                yAxisId="cost"
                type="monotone"
                dataKey="mitigationCostEurK"
                name="Security Incident Mitigation Cost (€K)"
                stroke="#f43f5e"
                strokeWidth={2.5}
                dot={{ r: 3.5, fill: '#f43f5e', strokeWidth: 0 }}
                activeDot={{ r: 5.5, fill: '#fb7185', stroke: '#0f172a', strokeWidth: 2 }}
              />
              {showUnprotectedBaseline && (
                <Line
                  yAxisId="cost"
                  type="monotone"
                  dataKey="unprotectedBreachCostEurK"
                  name="Unprotected Breach Exposure Baseline (€K)"
                  stroke="#f59e0b"
                  strokeWidth={1.75}
                  strokeDasharray="6 4"
                  dot={false}
                />
              )}
            </ComposedChart>
          </ResponsiveContainer>
        </div>
      </div>

      {/* Footer Transparency & B2G Track */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px] font-mono text-slate-400 border-t border-slate-800 pt-3">
        <span className="text-slate-300">
          Compliance Track: <strong className="text-emerald-400">{scenario.secNumCloudTrack}</strong>
        </span>
        <span className="text-slate-500">
          Illustrative pre-seed financial &amp; risk-mitigation model; not audited historical revenue.
        </span>
      </div>
    </section>
  );
};
