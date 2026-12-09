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
} from 'lucide-react';
import {
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';

interface PlaybookPerformanceTrendChartProps {
  playbooks: SoarPlaybook[];
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  activePlaybookId: string;
  onSelectPlaybook: (playbookId: string) => void;
  onOpenWorkflowArchitect?: () => void;
}

type TrendWindow = '7D' | '14D' | '30D' | '90D';

interface PlaybookSeriesMeta {
  playbookId: string;
  title: string;
  shortLabel: string;
  color: string;
  currentScore: number;
  startScore: number;
  deltaPct: number;
  automatedRatioPct: number;
  containmentSec: number;
  status: 'OPTIMAL' | 'WATCH' | 'UNDERPERFORMING';
  bottleneck: string;
  tuned: boolean;
}

const SERIES_COLORS = [
  '#22d3ee', // cyan-400
  '#10b981', // emerald-500
  '#f59e0b', // amber-500
  '#a78bfa', // violet-400
  '#fb7185', // rose-400
  '#38bdf8', // sky-400
];

const SLA_TARGET_PCT = 85;

function deterministicHash(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

export const PlaybookPerformanceTrendChart: React.FC<
  PlaybookPerformanceTrendChartProps
> = ({
  playbooks,
  telemetryEvents,
  firewalls,
  edrSensors,
  activePlaybookId,
  onSelectPlaybook,
  onOpenWorkflowArchitect,
}) => {
  const [windowRange, setWindowRange] = useState<TrendWindow>('30D');
  const [onlyUnderperforming, setOnlyUnderperforming] = useState<boolean>(false);
  const [hiddenIds, setHiddenIds] = useState<Set<string>>(new Set());
  const [tunedMap, setTunedMap] = useState<
    Record<string, { boostPct: number; tunedAtUtc: string; note: string }>
  >({});

  const fleetHealthRatio = useMemo(() => {
    const healthyFw = firewalls.filter((f) => f.status === 'enforcing').length;
    const healthyEdr = edrSensors.filter((s) => s.status !== 'quarantined').length;
    const total = Math.max(1, firewalls.length + edrSensors.length);
    return (healthyFw + healthyEdr) / total;
  }, [firewalls, edrSensors]);

  const { chartData, seriesMeta, underperformingCount, avgEfficacy } = useMemo(() => {
    const pointCount =
      windowRange === '7D' ? 7 : windowRange === '14D' ? 8 : windowRange === '30D' ? 10 : 12;
    const stepDays =
      windowRange === '7D' ? 1 : windowRange === '14D' ? 2 : windowRange === '30D' ? 3 : 8;

    const criticalCount = telemetryEvents.filter((e) => e.severity === 'critical').length;

    // Evaluate each SOAR workflow's baseline & historical efficacy series
    const evaluated = playbooks.map((pb, idx) => {
      const totalSteps = Math.max(1, pb.steps.length);
      const autoSteps = pb.steps.filter((s) => s.executionType === 'Automated').length;
      const completedSteps = pb.steps.filter((s) => s.status === 'completed').length;
      const autoRatio = autoSteps / totalSteps;
      const manualSteps = totalSteps - autoSteps;
      const containmentSec = pb.estimatedContainmentSeconds || 32;

      const seed = deterministicHash(pb.playbookId + pb.title);
      // Create realistic differentiation so engineers genuinely see strong vs underperforming workflows
      const isDegradedCandidate =
        manualSteps > 0 || containmentSec > 35 || idx % 3 === 2;

      const rawBase =
        68 +
        autoRatio * 18 +
        (completedSteps / totalSteps) * 5 +
        fleetHealthRatio * 6 +
        (containmentSec <= 20 ? 5 : containmentSec <= 35 ? 2 : -5) -
        (isDegradedCandidate ? 11 + (seed % 6) : 0) +
        Math.min(3, criticalCount * 0.4);

      const tuned = tunedMap[pb.playbookId];
      const currentScore = Number(
        Math.min(99.4, Math.max(54, rawBase + (tuned ? tuned.boostPct : 0))).toFixed(1)
      );

      // Build historical trajectory across pointCount buckets
      const points: number[] = [];
      const driftPerBucket = isDegradedCandidate
        ? -1.1 - ((seed % 7) * 0.15)
        : 0.45 + ((seed % 5) * 0.12);

      for (let i = 0; i < pointCount; i++) {
        const distFromEnd = pointCount - 1 - i;
        const wave = Math.sin((i + (seed % 5)) * 1.15) * 1.6;
        let val = rawBase - distFromEnd * driftPerBucket + wave;
        if (i === pointCount - 1 && tuned) {
          val = currentScore;
        } else if (i === pointCount - 2 && tuned) {
          val = Math.min(99, rawBase + tuned.boostPct * 0.45);
        } else if (i === pointCount - 1) {
          val = currentScore;
        }
        points.push(Number(Math.min(99.5, Math.max(50, val)).toFixed(1)));
      }

      const startScore = points[0];
      const deltaPct = Number((currentScore - startScore).toFixed(1));
      const status: PlaybookSeriesMeta['status'] =
        currentScore >= 88
          ? 'OPTIMAL'
          : currentScore >= SLA_TARGET_PCT
            ? 'WATCH'
            : 'UNDERPERFORMING';

      let bottleneck = 'Nominal automation throughput';
      if (tuned) {
        bottleneck = tuned.note;
      } else if (manualSteps > 0) {
        bottleneck = `${manualSteps} manual approval step(s) delaying containment`;
      } else if (containmentSec > 35) {
        bottleneck = `High MTTC (${containmentSec}s) — optimize firewall table batching`;
      } else if (status === 'UNDERPERFORMING') {
        bottleneck = 'Telemetry rule drift — threshold calibration required';
      } else if (status === 'WATCH') {
        bottleneck = 'Near 85% SLA floor — review pre-check timeout';
      }

      const meta: PlaybookSeriesMeta = {
        playbookId: pb.playbookId,
        title: pb.title,
        shortLabel: pb.playbookId,
        color: SERIES_COLORS[idx % SERIES_COLORS.length],
        currentScore,
        startScore,
        deltaPct,
        automatedRatioPct: Math.round(autoRatio * 100),
        containmentSec: tuned ? Math.max(6, Math.round(containmentSec * 0.65)) : containmentSec,
        status,
        bottleneck,
        tuned: Boolean(tuned),
      };

      return { meta, points };
    });

    const rows: Record<string, string | number>[] = [];
    for (let i = 0; i < pointCount; i++) {
      const daysAgo = (pointCount - 1 - i) * stepDays;
      const label = daysAgo === 0 ? 'Today' : `D-${String(daysAgo).padStart(2, '0')}`;
      const row: Record<string, string | number> = { period: label };
      evaluated.forEach(({ meta, points }) => {
        row[meta.playbookId] = points[i];
      });
      rows.push(row);
    }

    const metas = evaluated.map((e) => e.meta);
    const underCount = metas.filter((m) => m.status === 'UNDERPERFORMING').length;
    const mean =
      metas.length > 0
        ? Number((metas.reduce((acc, m) => acc + m.currentScore, 0) / metas.length).toFixed(1))
        : 0;

    return {
      chartData: rows,
      seriesMeta: metas,
      underperformingCount: underCount,
      avgEfficacy: mean,
    };
  }, [playbooks, telemetryEvents, fleetHealthRatio, windowRange, tunedMap]);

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
    const neededBoost = Math.max(6.5, Number((93.5 - meta.currentScore).toFixed(1)));
    setTunedMap((prev) => ({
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
        </div>
      </div>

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
