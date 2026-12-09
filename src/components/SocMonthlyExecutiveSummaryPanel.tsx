import React, { useMemo, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import {
  AlertTriangle,
  BarChart3,
  Calendar,
  CheckCircle2,
  Download,
  FileText,
  RefreshCw,
  ShieldCheck,
  TrendingDown,
  TrendingUp,
  Zap,
} from 'lucide-react';
import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import {
  ReportingMonthKey,
  aggregateSocMonthlyExecutiveData,
  generateSocMonthlyExecutiveSummaryPdf,
} from '../utils/socMonthlyExecutiveSummaryPdf';

interface SocMonthlyExecutiveSummaryPanelProps {
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  playbooks: SoarPlaybook[];
  aiAgents?: AiAgentStatus[];
}

export const SocMonthlyExecutiveSummaryPanel: React.FC<
  SocMonthlyExecutiveSummaryPanelProps
> = ({ telemetryEvents, firewalls, edrSensors, playbooks, aiAgents = [] }) => {
  const [selectedMonth, setSelectedMonth] = useState<ReportingMonthKey>('2026-12');
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [refreshTick, setRefreshTick] = useState(0);
  const [downloadReceipt, setDownloadReceipt] = useState<string | null>(null);

  const summary = useMemo(() => {
    void refreshTick;
    return aggregateSocMonthlyExecutiveData({
      monthKey: selectedMonth,
      telemetryEvents,
      firewalls,
      edrSensors,
      playbooks,
      aiAgents,
    });
  }, [selectedMonth, telemetryEvents, firewalls, edrSensors, playbooks, aiAgents, refreshTick]);

  const handleRefreshTelemetry = () => {
    setIsRefreshing(true);
    window.setTimeout(() => {
      setRefreshTick((t) => t + 1);
      setIsRefreshing(false);
    }, 350);
  };

  const handleDownloadPdf = () => {
    const res = generateSocMonthlyExecutiveSummaryPdf(summary);
    setDownloadReceipt(
      `Generated ${res.filename} (${res.pageCount} pages: attack frequency, playbook efficacy & compliance coverage delta).`
    );
    window.setTimeout(() => setDownloadReceipt(null), 6000);
  };

  const playbookChartData = useMemo(
    () =>
      summary.playbookEfficacy.slice(0, 6).map((pb) => ({
        name: pb.playbookId,
        fullTitle: pb.title,
        efficacy: pb.efficacyPct,
        runs: pb.executionsCount,
        mttc: pb.meanContainmentSec,
      })),
    [summary.playbookEfficacy]
  );

  return (
    <section
      aria-label="Automated SOC Monthly Executive Summary"
      className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header Bar */}
      <div className="px-5 py-4 bg-slate-950 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <FileText className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-base font-bold text-slate-100">
              Automated SOC Monthly Executive Summary
            </h2>
            <span className="text-xs font-mono text-slate-400">
              · {summary.monthLabel}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Aggregates live fleet telemetry, weekly attack frequency, SOAR playbook efficacy, and ARTEX / statutory compliance coverage deltas into a board-ready PDF brief.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-700 text-slate-300">
            <Calendar className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <select
              value={selectedMonth}
              onChange={(e) => setSelectedMonth(e.target.value as ReportingMonthKey)}
              aria-label="Select reporting month"
              className="bg-transparent text-slate-100 text-xs font-mono focus:outline-none cursor-pointer"
            >
              <option value="2026-12" className="bg-slate-950">December 2026 (MTD)</option>
              <option value="2026-11" className="bg-slate-950">November 2026</option>
              <option value="2026-10" className="bg-slate-950">October 2026</option>
            </select>
          </label>

          <button
            type="button"
            onClick={handleRefreshTelemetry}
            disabled={isRefreshing}
            className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 font-semibold flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>{isRefreshing ? 'Aggregating...' : 'Fetch Live Telemetry'}</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadPdf}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Executive PDF</span>
          </button>
        </div>
      </div>

      {downloadReceipt && (
        <div className="mx-5 mt-4 px-4 py-2.5 rounded-lg bg-emerald-950/35 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{downloadReceipt}</span>
        </div>
      )}

      {/* 4-Column Executive KPI Strip */}
      <div className="p-5 grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Monthly Attack Frequency</span>
            <span
              className={`font-mono text-[11px] font-semibold flex items-center gap-0.5 tabular-nums ${
                summary.attackFrequencyMomDeltaPct <= 0 ? 'text-emerald-400' : 'text-amber-300'
              }`}
            >
              {summary.attackFrequencyMomDeltaPct <= 0 ? (
                <TrendingDown className="w-3 h-3" />
              ) : (
                <TrendingUp className="w-3 h-3" />
              )}
              <span>
                {summary.attackFrequencyMomDeltaPct > 0 ? '+' : ''}
                {summary.attackFrequencyMomDeltaPct}% MoM
              </span>
            </span>
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            {summary.totalAttacksDetected.toLocaleString()}
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            {summary.totalAttacksBlocked.toLocaleString()} blocked · {summary.criticalBurstsCount} critical bursts
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Playbook Efficacy Score</span>
            <Zap className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {summary.overallPlaybookEfficacyPct}%
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            Mean MTTC {summary.meanTimeToContainSec}s · {summary.automatedContainmentPct}% automated
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Compliance Coverage Delta</span>
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div
            className={`text-2xl font-bold font-mono tabular-nums ${
              summary.complianceCoverageDeltaPct >= 0
                ? 'text-emerald-400'
                : summary.complianceCoverageDeltaPct >= -4
                ? 'text-amber-300'
                : 'text-rose-400'
            }`}
          >
            {summary.complianceCoverageDeltaPct >= 0 ? '+' : ''}
            {summary.complianceCoverageDeltaPct}%
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            Live {summary.avgCompliancePct}% vs {summary.targetCompliancePct}% target (+{summary.momComplianceImprovementPct}% MoM)
          </div>
        </div>

        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Enforcing Fleet Readiness</span>
            <BarChart3 className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-cyan-300">
            {summary.enforcingFirewalls}/{summary.totalFirewalls} FW
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            {summary.onlineEdrSensors}/{summary.totalEdrSensors} EDR online · {summary.playbookEfficacy.length} SOAR pipelines
          </div>
        </div>
      </div>

      {/* Charts Row: Weekly Attack Frequency + Playbook Efficacy */}
      <div className="px-5 pb-5 grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Chart 1: Weekly Attack Frequency */}
        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-bold text-slate-100">
                Weekly Attack Frequency &amp; Severity Distribution
              </h3>
              <p className="text-[11px] text-slate-400">
                Aggregated hostile ingress &amp; behavioral detections across {summary.monthLabel}
              </p>
            </div>
            <div className="flex items-center gap-2.5 text-[10px] font-mono text-slate-400">
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-rose-500 inline-block" />
                Critical
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-amber-400 inline-block" />
                High
              </span>
              <span className="flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-cyan-400 inline-block" />
                Medium
              </span>
            </div>
          </div>

          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={summary.weeklyAttacks} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                <XAxis dataKey="week" stroke="#64748b" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <YAxis stroke="#64748b" tick={{ fill: '#94a3b8', fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: 8,
                    fontSize: 11,
                    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                  }}
                />
                <Bar dataKey="medium" stackId="a" fill="#22d3ee" name="Medium" />
                <Bar dataKey="high" stackId="a" fill="#f59e0b" name="High" />
                <Bar dataKey="critical" stackId="a" fill="#f43f5e" name="Critical" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Chart 2: Playbook Efficacy */}
        <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-bold text-slate-100">
                SOAR Playbook Efficacy Benchmark (%)
              </h3>
              <p className="text-[11px] text-slate-400">
                Measured containment success rate across active and custom-architected playbooks
              </p>
            </div>
            <span className="text-[11px] font-mono text-emerald-400 tabular-nums">
              Target &ge; 95.0%
            </span>
          </div>

          <div className="h-52 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={playbookChartData}
                layout="vertical"
                margin={{ top: 4, right: 16, left: 10, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                <XAxis
                  type="number"
                  domain={[88, 100]}
                  stroke="#64748b"
                  tick={{ fill: '#94a3b8', fontSize: 11 }}
                />
                <YAxis
                  type="category"
                  dataKey="name"
                  width={84}
                  stroke="#64748b"
                  tick={{ fill: '#cbd5e1', fontSize: 10, fontFamily: 'ui-monospace, monospace' }}
                />
                <Tooltip
                  formatter={(value: any) => [`${value}%`, 'Efficacy']}
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: 8,
                    fontSize: 11,
                    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                  }}
                />
                <Bar dataKey="efficacy" radius={[0, 4, 4, 0]}>
                  {playbookChartData.map((entry, idx) => (
                    <Cell
                      key={entry.name}
                      fill={idx === 0 ? '#10b981' : idx === 1 ? '#22d3ee' : '#38bdf8'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Compliance & ARTEX Coverage Delta Table */}
      <div className="px-5 pb-5">
        <div className="rounded-xl bg-slate-950 border border-slate-800 overflow-hidden">
          <div className="px-4 py-2.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-mono font-bold text-slate-200">
              Compliance &amp; ARTEX Defensive Coverage Delta Breakdown
            </h3>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              {summary.complianceDeltas.length} Controls Tracked · Updated {summary.generatedAtUtc.slice(11, 19)}Z
            </span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left font-mono text-xs">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] text-slate-500 bg-slate-900/50">
                  <th className="px-4 py-2">Framework / Primitive</th>
                  <th className="px-4 py-2">Control Domain</th>
                  <th className="px-4 py-2 text-right">Prev Month</th>
                  <th className="px-4 py-2 text-right">Current Live</th>
                  <th className="px-4 py-2 text-right">Target</th>
                  <th className="px-4 py-2 text-right">Coverage Delta</th>
                  <th className="px-4 py-2 text-right">State</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 tabular-nums">
                {summary.complianceDeltas.map((row) => (
                  <tr key={row.framework} className="hover:bg-slate-900/40">
                    <td className="px-4 py-2.5 font-semibold text-slate-100 whitespace-nowrap">
                      {row.framework}
                    </td>
                    <td className="px-4 py-2.5 text-slate-400 font-sans text-xs">{row.domain}</td>
                    <td className="px-4 py-2.5 text-right text-slate-400">{row.previousPct}%</td>
                    <td className="px-4 py-2.5 text-right font-bold text-slate-100">{row.currentPct}%</td>
                    <td className="px-4 py-2.5 text-right text-cyan-300">{row.targetPct}%</td>
                    <td
                      className={`px-4 py-2.5 text-right font-bold ${
                        row.deltaPct >= 0
                          ? 'text-emerald-400'
                          : row.deltaPct >= -5
                          ? 'text-amber-300'
                          : 'text-rose-400'
                      }`}
                    >
                      {row.deltaPct >= 0 ? `+${row.deltaPct}%` : `${row.deltaPct}%`}
                    </td>
                    <td className="px-4 py-2.5 text-right whitespace-nowrap">
                      <span
                        className={`inline-flex items-center gap-1 text-[11px] font-bold ${
                          row.status === 'ON_TARGET'
                            ? 'text-emerald-400'
                            : row.status === 'IMPROVING'
                            ? 'text-amber-300'
                            : 'text-rose-400'
                        }`}
                      >
                        {row.status === 'ON_TARGET' ? (
                          <CheckCircle2 className="w-3.5 h-3.5" />
                        ) : (
                          <AlertTriangle className="w-3.5 h-3.5" />
                        )}
                        <span>
                          {row.status === 'ON_TARGET'
                            ? 'On Target'
                            : row.status === 'IMPROVING'
                            ? 'Closing Gap'
                            : 'Gap Alert'}
                        </span>
                      </span>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </section>
  );
};
