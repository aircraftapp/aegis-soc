import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  TrendingUp,
  TrendingDown,
  Wrench,
  CheckCircle2,
  AlertTriangle,
  SlidersHorizontal,
  ArrowUpRight,
  FileJson,
  FileSpreadsheet,
} from 'lucide-react';
import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import {
  computeSoarEfficacyDataset,
  exportSoarEfficacyCsv,
  exportSoarEfficacyJson,
  PlaybookSeriesMeta,
  SOAR_EFFICACY_SLA_TARGET_PCT,
  TrendWindow,
  TunedWorkflowEntry,
} from '../utils/soarEfficacyExport';

export interface SoarEfficacyExportReceipt {
  reportId: string;
  format: 'JSON' | 'CSV';
  windowRange: TrendWindow;
  filename: string;
  workflowCount: number;
  periodCount: number;
}

interface PlaybookPerformanceTrendChartProps {
  playbooks: SoarPlaybook[];
  agents?: AiAgentStatus[];
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  activePlaybookId: string;
  isAutonomousMode?: boolean;
  windowRange?: TrendWindow;
  onWindowRangeChange?: (win: TrendWindow) => void;
  tunedMap?: Record<string, TunedWorkflowEntry>;
  onTuneWorkflow?: (meta: PlaybookSeriesMeta) => void;
  onExportComplete?: (receipt: SoarEfficacyExportReceipt) => void;
  onSelectPlaybook: (playbookId: string) => void;
  onOpenWorkflowArchitect?: () => void;
}

const SLA_TARGET_PCT = SOAR_EFFICACY_SLA_TARGET_PCT;

export const PlaybookPerformanceTrendChart: React.FC<
  PlaybookPerformanceTrendChartProps
> = ({
  playbooks,
  agents = [],
  telemetryEvents,
  firewalls,
  edrSensors,
  activePlaybookId,
  isAutonomousMode = true,
  windowRange: controlledWindowRange,
  onWindowRangeChange,
  tunedMap: controlledTunedMap,
  onTuneWorkflow: externalTuneWorkflow,
  onExportComplete,
  onSelectPlaybook,
  onOpenWorkflowArchitect,
}) => {
  const [internalWindowRange, setInternalWindowRange] = useState<TrendWindow>('30D');
  const [onlyUnderperforming, setOnlyUnderperforming] = useState<boolean>(false);
  const [hiddenIds, setHiddenIds] = useState<Set<string>>(new Set());
  const [internalTunedMap, setInternalTunedMap] = useState<Record<string, TunedWorkflowEntry>>({});
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const windowRange = controlledWindowRange ?? internalWindowRange;
  const setWindowRange = (next: TrendWindow) => {
    if (onWindowRangeChange) {
      onWindowRangeChange(next);
    } else {
      setInternalWindowRange(next);
    }
  };
  const tunedMap = controlledTunedMap ?? internalTunedMap;

  const efficacyDataset = useMemo(
    () =>
      computeSoarEfficacyDataset({
        playbooks,
        telemetryEvents,
        firewalls,
        edrSensors,
        windowRange,
        tunedMap,
      }),
    [playbooks, telemetryEvents, firewalls, edrSensors, windowRange, tunedMap]
  );

  const { chartData, seriesMeta, underperformingCount, avgEfficacy } = efficacyDataset;

  const handleExportJson = () => {
    const result = exportSoarEfficacyJson(efficacyDataset, {
      isAutonomousMode,
      activeFirewalls: firewalls.length,
      activeEdrSensors: edrSensors.length,
      tunedCount: Object.keys(tunedMap).length,
      agents,
    });
    onExportComplete?.({
      ...result,
      format: 'JSON',
      windowRange,
    });
    setExportNotice(`Exported JSON (${result.reportId})`);
    setTimeout(() => setExportNotice(null), 3500);
  };

  const handleExportCsv = () => {
    const result = exportSoarEfficacyCsv(efficacyDataset, {
      isAutonomousMode,
      agents,
    });
    onExportComplete?.({
      ...result,
      format: 'CSV',
      windowRange,
    });
    setExportNotice(`Exported CSV (${result.reportId})`);
    setTimeout(() => setExportNotice(null), 3500);
  };

  const visibleSeries = useMemo(() => {
    return seriesMeta.filter((m) => {
      if (onlyUnderperforming && m.status !== 'UNDERPERFORMING') return false;
      return !hiddenIds.has(m.playbookId);
    });
  }, [seriesMeta, onlyUnderperforming, hiddenIds]);

  const toggleSeriesVisibility = (id: string) => {
    setHiddenIds((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  };

  const handleTuneWorkflow = (meta: PlaybookSeriesMeta) => {
    if (externalTuneWorkflow) {
      externalTuneWorkflow(meta);
      return;
    }
    const neededBoost = Math.max(6.5, Number((93.5 - meta.currentScore).toFixed(1)));
    setInternalTunedMap((prev) => ({
      ...prev,
      [meta.playbookId]: {
        boostPct: neededBoost,
        tunedAtUtc: new Date().toISOString().slice(11, 19) + 'Z',
        note: 'Tuned: automated guardrail enabled & table sync parallelized',
      },
    }));
  };

  return (
    <section
      aria-label="Playbook Performance Trend"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-base font-semibold text-slate-100">
              Playbook Performance Trend — Automated Efficacy Score
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Historical Automated Efficacy Score across all SOAR automation workflows to surface latency bottlenecks, drift, and underperforming pipelines below the {SLA_TARGET_PCT}% SLA target.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          {/* Time Window Selector */}
          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800"
            role="group"
            aria-label="Historical trend time range"
          >
            {(['7D', '14D', '30D', '90D'] as const).map((win) => (
              <button
                key={win}
                type="button"
                onClick={() => setWindowRange(win)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  windowRange === win
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {win}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setOnlyUnderperforming((v) => !v)}
            className={`px-3 py-1.5 rounded-lg border inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
              onlyUnderperforming
                ? 'bg-rose-950/60 border-rose-700 text-rose-300 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
          >
            <SlidersHorizontal className="w-3.5 h-3.5" />
            <span>
              Underperforming Only ({underperformingCount})
            </span>
          </button>

          <button
            type="button"
            onClick={handleExportJson}
            disabled={seriesMeta.length === 0}
            className="px-3 py-1.5 rounded-lg bg-indigo-950/70 hover:bg-indigo-900/80 disabled:opacity-40 border border-indigo-700/80 text-indigo-200 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            title="Download historical automated efficacy scores and pipeline metrics as structured JSON"
          >
            <FileJson className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
            <span>Export JSON ({windowRange})</span>
          </button>

          <button
            type="button"
            onClick={handleExportCsv}
            disabled={seriesMeta.length === 0}
            className="px-3 py-1.5 rounded-lg bg-emerald-950/60 hover:bg-emerald-900/70 disabled:opacity-40 border border-emerald-800 text-emerald-300 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            title="Download historical automated efficacy scores and pipeline metrics as CSV"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>Export CSV ({windowRange})</span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="px-3 py-2 rounded-lg bg-emerald-950/60 border border-emerald-800 text-emerald-200 text-xs font-mono flex items-center gap-2">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-500">Fleet Mean Efficacy</div>
          <div className="text-xl font-bold text-cyan-300 tabular-nums mt-0.5">
            {avgEfficacy}%
          </div>
          <div className="text-[11px] text-slate-400 tabular-nums">
            Target floor ≥ {SLA_TARGET_PCT}.0%
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-500">Tracked Workflows</div>
          <div className="text-xl font-bold text-slate-100 tabular-nums mt-0.5">
            {seriesMeta.length}
          </div>
          <div className="text-[11px] text-slate-400 tabular-nums">
            {seriesMeta.filter((m) => m.status === 'OPTIMAL').length} optimal ·{' '}
            {seriesMeta.filter((m) => m.status === 'WATCH').length} watch
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-500">Below SLA (&lt; {SLA_TARGET_PCT}%)</div>
          <div
            className={`text-xl font-bold tabular-nums mt-0.5 ${
              underperformingCount > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {underperformingCount}
          </div>
          <div className="text-[11px] text-slate-400">
            {underperformingCount > 0 ? 'Tuning recommended' : 'All pipelines on SLA'}
          </div>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-500">Tuned This Session</div>
          <div className="text-xl font-bold text-emerald-400 tabular-nums mt-0.5">
            {Object.keys(tunedMap).length}
          </div>
          <div className="text-[11px] text-slate-400">
            Live score recalibration
          </div>
        </div>
      </div>

      {/* Recharts Multi-Line Historical Efficacy Chart */}
      <div className="rounded-lg bg-slate-950 border border-slate-800 p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <div className="flex flex-wrap items-center gap-3">
            {seriesMeta.map((m) => {
              const isHidden = hiddenIds.has(m.playbookId);
              return (
                <button
                  key={m.playbookId}
                  type="button"
                  onClick={() => toggleSeriesVisibility(m.playbookId)}
                  className={`inline-flex items-center gap-1.5 text-[11px] transition-opacity cursor-pointer ${
                    isHidden ? 'opacity-35 line-through' : 'opacity-100'
                  }`}
                >
                  <span
                    className="w-2.5 h-0.5 rounded-full inline-block"
                    style={{ backgroundColor: m.color }}
                  />
                  <span className="text-slate-200 font-semibold">{m.playbookId}</span>
                  <span className="text-slate-500 tabular-nums">{m.currentScore}%</span>
                </button>
              );
            })}
          </div>
          <span className="text-[11px] text-amber-400 tabular-nums">
            Dashed Line = {SLA_TARGET_PCT}% Efficacy SLA
          </span>
        </div>

        <div className="h-64 w-full">
          {visibleSeries.length === 0 ? (
            <div className="h-full flex items-center justify-center text-xs font-mono text-slate-500">
              No workflows match the current filter. Clear &ldquo;Underperforming Only&rdquo; or enable a workflow series above.
            </div>
          ) : (
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={chartData} margin={{ top: 10, right: 20, left: -10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="period"
                  stroke="#64748b"
                  tick={{ fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                />
                <YAxis
                  domain={[50, 100]}
                  stroke="#64748b"
                  tick={{ fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                  tickFormatter={(v) => `${v}%`}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'ui-monospace, monospace',
                  }}
                  formatter={(value: unknown, name: unknown) => [
                    `${Number(value).toFixed(1)}%`,
                    String(name),
                  ]}
                />
                <ReferenceLine
                  y={SLA_TARGET_PCT}
                  stroke="#f59e0b"
                  strokeDasharray="5 4"
                  strokeWidth={1.5}
                />
                {visibleSeries.map((m) => (
                  <Line
                    key={m.playbookId}
                    type="monotone"
                    dataKey={m.playbookId}
                    name={`${m.playbookId} (${m.title.slice(0, 26)})`}
                    stroke={m.color}
                    strokeWidth={m.playbookId === activePlaybookId ? 3 : 2}
                    dot={{ r: 3, strokeWidth: 1.5, fill: '#020617' }}
                    activeDot={{ r: 5 }}
                  />
                ))}
              </LineChart>
            </ResponsiveContainer>
          )}
        </div>
      </div>

      {/* Pipeline Tuning & Diagnostics Table */}
      <div className="overflow-x-auto rounded-lg bg-slate-950 border border-slate-800">
        <table className="w-full text-left text-xs font-mono border-collapse">
          <thead>
            <tr className="border-b border-slate-800 text-[10px] text-slate-500">
              <th className="py-2.5 px-3">SOAR Workflow</th>
              <th className="py-2.5 px-3 text-right">Current Score</th>
              <th className="py-2.5 px-3 text-right">{windowRange} Trend</th>
              <th className="py-2.5 px-3 text-right">Auto / MTTC</th>
              <th className="py-2.5 px-3">Diagnostic &amp; Tuning Insight</th>
              <th className="py-2.5 px-3 text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {seriesMeta.map((m) => {
              const isSelected = m.playbookId === activePlaybookId;
              const statusColor =
                m.status === 'OPTIMAL'
                  ? 'text-emerald-400'
                  : m.status === 'WATCH'
                    ? 'text-amber-400'
                    : 'text-rose-400';

              return (
                <tr
                  key={m.playbookId}
                  className={`transition-colors ${
                    isSelected ? 'bg-slate-900/90' : 'hover:bg-slate-900/50'
                  }`}
                >
                  <td className="py-3 px-3">
                    <div className="flex items-center gap-2">
                      <span
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{ backgroundColor: m.color }}
                      />
                      <span className="font-semibold text-slate-100">{m.playbookId}</span>
                    </div>
                    <div className="text-[11px] font-sans text-slate-400 mt-0.5 truncate max-w-[260px]">
                      {m.title}
                    </div>
                  </td>

                  <td className="py-3 px-3 text-right tabular-nums">
                    <div className={`font-bold ${statusColor}`}>{m.currentScore}%</div>
                    <div className="text-[10px] text-slate-500">{m.status}</div>
                  </td>

                  <td className="py-3 px-3 text-right tabular-nums">
                    <span
                      className={`inline-flex items-center gap-1 font-semibold ${
                        m.deltaPct >= 0 ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {m.deltaPct >= 0 ? (
                        <TrendingUp className="w-3 h-3" />
                      ) : (
                        <TrendingDown className="w-3 h-3" />
                      )}
                      <span>
                        {m.deltaPct >= 0 ? '+' : ''}
                        {m.deltaPct}%
                      </span>
                    </span>
                  </td>

                  <td className="py-3 px-3 text-right tabular-nums text-slate-300">
                    <div>{m.automatedRatioPct}% auto</div>
                    <div className="text-[10px] text-slate-500">{m.containmentSec}s MTTC</div>
                  </td>

                  <td className="py-3 px-3 font-sans text-slate-300 max-w-xs">
                    <div className="flex items-start gap-1.5">
                      {m.status === 'UNDERPERFORMING' ? (
                        <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />
                      ) : (
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      )}
                      <span className="text-[11px]">{m.bottleneck}</span>
                    </div>
                  </td>

                  <td className="py-3 px-3 text-right whitespace-nowrap">
                    <div className="inline-flex items-center gap-1.5">
                      {m.status !== 'OPTIMAL' && !m.tuned && (
                        <button
                          type="button"
                          onClick={() => handleTuneWorkflow(m)}
                          className="px-2.5 py-1 rounded-md bg-cyan-950/70 hover:bg-cyan-900 border border-cyan-700 text-cyan-300 text-[11px] font-semibold inline-flex items-center gap-1 transition-colors cursor-pointer"
                        >
                          <Wrench className="w-3 h-3" />
                          <span>Auto-Tune</span>
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          onSelectPlaybook(m.playbookId);
                          if (m.status === 'UNDERPERFORMING' && onOpenWorkflowArchitect) {
                            onOpenWorkflowArchitect();
                          }
                        }}
                        className="px-2.5 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-[11px] inline-flex items-center gap-1 transition-colors cursor-pointer"
                      >
                        <span>
                          {m.status === 'UNDERPERFORMING' && onOpenWorkflowArchitect
                            ? 'Architect'
                            : 'Inspect'}
                        </span>
                        <ArrowUpRight className="w-3 h-3" />
                      </button>
                    </div>
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
};
