import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';

export type TrendWindow = '7D' | '14D' | '30D' | '90D';

export interface PlaybookSeriesMeta {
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

export interface TunedWorkflowEntry {
  boostPct: number;
  tunedAtUtc: string;
  note: string;
}

export interface SoarEfficacyDataset {
  windowRange: TrendWindow;
  slaTargetPct: number;
  fleetHealthRatio: number;
  avgEfficacy: number;
  underperformingCount: number;
  seriesMeta: PlaybookSeriesMeta[];
  chartData: Record<string, string | number>[];
}

export const SOAR_EFFICACY_SLA_TARGET_PCT = 85;

const SERIES_COLORS = [
  '#22d3ee',
  '#10b981',
  '#f59e0b',
  '#a78bfa',
  '#fb7185',
  '#38bdf8',
  '#34d399',
  '#fbbf24',
  '#c084fc',
  '#f472b6',
  '#60a5fa',
  '#2dd4bf',
];

function deterministicHash(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

export function computeSoarEfficacyDataset(params: {
  playbooks: SoarPlaybook[];
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  windowRange: TrendWindow;
  tunedMap?: Record<string, TunedWorkflowEntry>;
}): SoarEfficacyDataset {
  const {
    playbooks,
    telemetryEvents,
    firewalls,
    edrSensors,
    windowRange,
    tunedMap = {},
  } = params;

  const healthyFw = firewalls.filter((f) => f.status === 'enforcing').length;
  const healthyEdr = edrSensors.filter((s) => s.status !== 'quarantined').length;
  const totalAssets = Math.max(1, firewalls.length + edrSensors.length);
  const fleetHealthRatio = (healthyFw + healthyEdr) / totalAssets;

  const pointCount =
    windowRange === '7D' ? 7 : windowRange === '14D' ? 8 : windowRange === '30D' ? 10 : 12;
  const stepDays =
    windowRange === '7D' ? 1 : windowRange === '14D' ? 2 : windowRange === '30D' ? 3 : 8;

  const criticalCount = telemetryEvents.filter((e) => e.severity === 'critical').length;

  const evaluated = playbooks.map((pb, idx) => {
    const totalSteps = Math.max(1, pb.steps.length);
    const autoSteps = pb.steps.filter((s) => s.executionType === 'Automated').length;
    const completedSteps = pb.steps.filter((s) => s.status === 'completed').length;
    const autoRatio = autoSteps / totalSteps;
    const manualSteps = totalSteps - autoSteps;
    const containmentSec = pb.estimatedContainmentSeconds || 32;

    const seed = deterministicHash(pb.playbookId + pb.title);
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

    const points: number[] = [];
    const driftPerBucket = isDegradedCandidate
      ? -1.1 - (seed % 7) * 0.15
      : 0.45 + (seed % 5) * 0.12;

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
        : currentScore >= SOAR_EFFICACY_SLA_TARGET_PCT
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
    windowRange,
    slaTargetPct: SOAR_EFFICACY_SLA_TARGET_PCT,
    fleetHealthRatio,
    avgEfficacy: mean,
    underperformingCount: underCount,
    seriesMeta: metas,
    chartData: rows,
  };
}

function triggerFileDownload(content: string, mimeType: string, filename: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(url);
}

export function exportSoarEfficacyJson(
  dataset: SoarEfficacyDataset,
  context: {
    isAutonomousMode: boolean;
    activeFirewalls: number;
    activeEdrSensors: number;
    tunedCount: number;
    agents?: AiAgentStatus[];
  }
): { reportId: string; filename: string; workflowCount: number; periodCount: number } {
  const exportedAtUtc = new Date().toISOString();
  const reportId = `SOAR-EFF-${exportedAtUtc.slice(0, 10).replace(/-/g, '')}-${exportedAtUtc.slice(11, 19).replace(/:/g, '')}`;
  const filename = `aegiscore_soar_efficacy_metrics_${dataset.windowRange.toLowerCase()}_${exportedAtUtc.slice(0, 10)}.json`;
  const agents = context.agents || [];
  const totalAgentEventsProcessed = agents.reduce((acc, a) => acc + a.eventsProcessed, 0);
  const avgAgentConfidencePct =
    agents.length > 0
      ? Number(
          (agents.reduce((acc, a) => acc + a.modelConfidence, 0) / agents.length).toFixed(1)
        )
      : null;

  const payload = {
    schema_version: 'aegiscore-soar-efficacy/1.1',
    report_id: reportId,
    exported_at_utc: exportedAtUtc,
    window_range: dataset.windowRange,
    sla_target_pct: dataset.slaTargetPct,
    fleet_summary: {
      fleet_mean_efficacy_pct: dataset.avgEfficacy,
      tracked_workflows: dataset.seriesMeta.length,
      optimal_count: dataset.seriesMeta.filter((m) => m.status === 'OPTIMAL').length,
      watch_count: dataset.seriesMeta.filter((m) => m.status === 'WATCH').length,
      underperforming_count: dataset.underperformingCount,
      tuned_in_session_count: context.tunedCount,
      fleet_health_ratio_pct: Number((dataset.fleetHealthRatio * 100).toFixed(1)),
      soar_mode: context.isAutonomousMode ? 'AUTONOMOUS_ZERO_TOUCH' : 'SUPERVISED_HUMAN_IN_LOOP',
      active_firewalls: context.activeFirewalls,
      active_edr_sensors: context.activeEdrSensors,
      active_ai_agents: agents.length,
      total_agent_events_processed: totalAgentEventsProcessed,
      mean_agent_model_confidence_pct: avgAgentConfidencePct,
    },
    ai_agent_pipeline_metrics: agents.map((a) => ({
      agent_id: a.id,
      name: a.name,
      role: a.role,
      status: a.status,
      events_processed: a.eventsProcessed,
      model_confidence_pct: a.modelConfidence,
      last_action: a.lastAction,
    })),
    pipeline_metrics: dataset.seriesMeta.map((m) => ({
      playbook_id: m.playbookId,
      title: m.title,
      status: m.status,
      current_efficacy_score_pct: m.currentScore,
      period_start_score_pct: m.startScore,
      trend_delta_pct: m.deltaPct,
      automated_step_ratio_pct: m.automatedRatioPct,
      estimated_mttc_seconds: m.containmentSec,
      bottleneck_insight: m.bottleneck,
      tuned_in_session: m.tuned,
    })),
    historical_efficacy_series: dataset.chartData.map((row) => {
      const { period, ...scores } = row;
      return {
        period: String(period),
        workflow_scores_pct: scores,
      };
    }),
  };

  triggerFileDownload(
    JSON.stringify(payload, null, 2),
    'application/json;charset=utf-8;',
    filename
  );

  return {
    reportId,
    filename,
    workflowCount: dataset.seriesMeta.length,
    periodCount: dataset.chartData.length,
  };
}

export function exportSoarEfficacyCsv(
  dataset: SoarEfficacyDataset,
  context: {
    isAutonomousMode: boolean;
    agents?: AiAgentStatus[];
  }
): { reportId: string; filename: string; workflowCount: number; periodCount: number } {
  const exportedAtUtc = new Date().toISOString();
  const reportId = `SOAR-EFF-${exportedAtUtc.slice(0, 10).replace(/-/g, '')}-${exportedAtUtc.slice(11, 19).replace(/:/g, '')}`;
  const filename = `aegiscore_soar_efficacy_metrics_${dataset.windowRange.toLowerCase()}_${exportedAtUtc.slice(0, 10)}.csv`;
  const agents = context.agents || [];
  const totalAgentEventsProcessed = agents.reduce((acc, a) => acc + a.eventsProcessed, 0);
  const avgAgentConfidencePct =
    agents.length > 0
      ? Number(
          (agents.reduce((acc, a) => acc + a.modelConfidence, 0) / agents.length).toFixed(1)
        )
      : '';

  const escapeCsv = (value: string | number | boolean) => {
    const raw = String(value ?? '');
    const safe =
      typeof value === 'string' && /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
    return `"${safe.replace(/"/g, '""')}"`;
  };

  const periods = dataset.chartData.map((row) => String(row.period));
  const headers = [
    'Report ID',
    'Exported (UTC)',
    'Time Window',
    'SOAR Mode',
    'Active AI Agents',
    'Agent Events Processed',
    'Mean Agent Confidence (%)',
    'Playbook ID',
    'Workflow Title',
    'Pipeline Status',
    'Current Efficacy (%)',
    'Start Score (%)',
    'Trend Delta (%)',
    'SLA Target (%)',
    'Automated Steps (%)',
    'MTTC (sec)',
    'Tuned In Session',
    'Diagnostic Insight',
    ...periods.map((p) => `Efficacy ${p} (%)`),
  ];

  const rows = dataset.seriesMeta.map((m) => {
    const historicalValues = dataset.chartData.map((row) => row[m.playbookId] ?? '');
    return [
      reportId,
      exportedAtUtc,
      dataset.windowRange,
      context.isAutonomousMode ? 'AUTONOMOUS' : 'SUPERVISED',
      agents.length,
      totalAgentEventsProcessed,
      avgAgentConfidencePct,
      m.playbookId,
      m.title,
      m.status,
      m.currentScore,
      m.startScore,
      m.deltaPct,
      dataset.slaTargetPct,
      m.automatedRatioPct,
      m.containmentSec,
      m.tuned ? 'YES' : 'NO',
      m.bottleneck,
      ...historicalValues,
    ]
      .map(escapeCsv)
      .join(',');
  });

  const csvContent = '\uFEFF' + [headers.map(escapeCsv).join(','), ...rows].join('\n');
  triggerFileDownload(csvContent, 'text/csv;charset=utf-8;', filename);

  return {
    reportId,
    filename,
    workflowCount: dataset.seriesMeta.length,
    periodCount: dataset.chartData.length,
  };
}
