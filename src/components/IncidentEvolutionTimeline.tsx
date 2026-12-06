import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Clock,
  Copy,
  Crosshair,
  Filter,
  ShieldCheck,
  Terminal,
  TrendingUp,
} from 'lucide-react';
import { IncidentAnalysisResult, TelemetryEvent } from '../types/security';
import { useI18n } from '../i18n/translations';
import { formatNatoDtg, formatZuluTime, normalizeToZuluStamp } from '../utils/zuluTime';

export type IncidentSeverityFilter = 'ALL' | 'HIGH_ONLY' | 'CRITICAL_ONLY' | 'MEDIUM_LOW';

interface IncidentEvolutionTimelineProps {
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  onNavigateTab?: (tab: string) => void;
  severityFilter?: IncidentSeverityFilter;
  onSeverityFilterChange?: (next: IncidentSeverityFilter) => void;
}

interface KillChainPhaseDef {
  index: number;
  id: string;
  label: string;
  shortLabel: string;
  matchKeywords: string[];
}

const KILL_CHAIN_PHASES: KillChainPhaseDef[] = [
  {
    index: 0,
    id: 'reconnaissance',
    label: 'Reconnaissance',
    shortLabel: 'Recon',
    matchKeywords: ['recon', 'scan', 'sweep', 'discovery', 'enumeration'],
  },
  {
    index: 1,
    id: 'initial_access',
    label: 'Initial Access',
    shortLabel: 'Initial Access',
    matchKeywords: ['initial', 'exploit', 'phish', 'public-facing', 't1190', 'entry'],
  },
  {
    index: 2,
    id: 'execution',
    label: 'Execution & Persistence',
    shortLabel: 'Execution',
    matchKeywords: ['execution', 'persist', 'script', 'memfd', 'shell', 't1059', 'privilege'],
  },
  {
    index: 3,
    id: 'credential_lateral',
    label: 'Credential & Lateral Movement',
    shortLabel: 'Lateral Mov.',
    matchKeywords: ['credential', 'lateral', 'ssh', 'brute', 'pam', 'pivoting', 't1110', 't1021'],
  },
  {
    index: 4,
    id: 'command_control',
    label: 'Command & Control',
    shortLabel: 'C2 Beacon',
    matchKeywords: ['command', 'control', 'c2', 'beacon', 'tunnel', 't1071', 'proxy'],
  },
  {
    index: 5,
    id: 'exfiltration',
    label: 'Collection & Exfiltration',
    shortLabel: 'Exfiltration',
    matchKeywords: ['exfil', 'collection', 'staging', 'egress', 'transfer', 't1041', 't1048'],
  },
  {
    index: 6,
    id: 'impact',
    label: 'Impact & Disruption',
    shortLabel: 'Impact',
    matchKeywords: ['impact', 'ransom', 'encrypt', 'wipe', 'dos', 'flood', 't1486', 't1498'],
  },
];

type EvolutionEventCategory = 'OBSERVED' | 'ACTIVE_VECTOR' | 'PREDICTED' | 'COUNTERMEASURE';
type EvolutionSeverity = 'critical' | 'high' | 'medium' | 'low';

interface EvolutionTimelineEvent {
  id: string;
  phaseIndex: number;
  phaseLabel: string;
  category: EvolutionEventCategory;
  severity: EvolutionSeverity;
  timestampLabel: string;
  title: string;
  subtitle: string;
  detail: string;
  metricBadgeText: string;
  technicalArtifact?: string;
  remediationCommands?: { platform: string; command: string }[];
}

function resolveKillChainPhaseIndex(rawText: string | undefined, fallbackIndex: number): number {
  if (!rawText) return fallbackIndex;
  const lower = rawText.toLowerCase();
  for (const phase of KILL_CHAIN_PHASES) {
    if (phase.matchKeywords.some((kw) => lower.includes(kw))) {
      return phase.index;
    }
  }
  return fallbackIndex;
}

export const IncidentEvolutionTimeline: React.FC<IncidentEvolutionTimelineProps> = ({
  latestAnalysis,
  telemetryEvents,
  onNavigateTab,
  severityFilter: controlledSeverityFilter,
  onSeverityFilterChange,
}) => {
  const { t } = useI18n();
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | EvolutionEventCategory>('ALL');
  const [internalSeverityFilter, setInternalSeverityFilter] = useState<IncidentSeverityFilter>('ALL');
  const [selectedPhaseFilter, setSelectedPhaseFilter] = useState<number | null>(null);
  const [expandedEventIds, setExpandedEventIds] = useState<Record<string, boolean>>({});
  const [copiedCommandKey, setCopiedCommandKey] = useState<string | null>(null);

  const severityFilter = controlledSeverityFilter ?? internalSeverityFilter;
  const setSeverityFilter = (next: IncidentSeverityFilter) => {
    if (onSeverityFilterChange) {
      onSeverityFilterChange(next);
    } else {
      setInternalSeverityFilter(next);
    }
  };

  const handleCopyCommand = (key: string, commandText: string) => {
    if (!commandText) return;
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(commandText).catch(() => {
        const ta = document.createElement('textarea');
        ta.value = commandText;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      });
    } else {
      const ta = document.createElement('textarea');
      ta.value = commandText;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedCommandKey(key);
    setTimeout(() => {
      setCopiedCommandKey((prev) => (prev === key ? null : prev));
    }, 2000);
  };

  const toggleExpanded = (id: string) => {
    setExpandedEventIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const model = latestAnalysis?.predictiveBehaviorModel;

  const { currentPhaseIndex, predictedPhaseIndex, progressPercent, predictedPercent } = useMemo(() => {
    const curIdx = resolveKillChainPhaseIndex(model?.currentKillChainPhase, 4);
    const rawNextIdx = resolveKillChainPhaseIndex(
      model?.projectedNextPhase,
      Math.min(KILL_CHAIN_PHASES.length - 1, curIdx + 1)
    );
    const predIdx = Math.max(curIdx, Math.min(KILL_CHAIN_PHASES.length - 1, rawNextIdx));
    const maxStep = KILL_CHAIN_PHASES.length - 1;
    return {
      currentPhaseIndex: curIdx,
      predictedPhaseIndex: predIdx,
      progressPercent: Math.round(((curIdx + 1) / (maxStep + 1)) * 100),
      predictedPercent: Math.round(((predIdx + 1) / (maxStep + 1)) * 100),
    };
  }, [model?.currentKillChainPhase, model?.projectedNextPhase]);

  const timelineEvents = useMemo<EvolutionTimelineEvent[]>(() => {
    const items: EvolutionTimelineEvent[] = [];
    const baseTime = latestAnalysis?.generatedAt
      ? new Date(latestAnalysis.generatedAt)
      : new Date();

    const formatOffsetZulu = (offsetMinutes: number) => {
      const dt = new Date(baseTime.getTime() + offsetMinutes * 60_000);
      return formatZuluTime(dt);
    };

    if (latestAnalysis) {
      // 1. Observed MITRE ATT&CK techniques from latestAnalysis
      (latestAnalysis.mitreAttacks || []).forEach((mitre, idx) => {
        const phaseIdx = resolveKillChainPhaseIndex(
          `${mitre.tactic} ${mitre.techniqueId} ${mitre.techniqueName}`,
          Math.min(currentPhaseIndex, idx + 1)
        );
        const mitreSeverity: EvolutionSeverity =
          phaseIdx >= 4
            ? 'critical'
            : phaseIdx >= 1
              ? 'high'
              : 'medium';
        items.push({
          id: `mitre-${mitre.techniqueId}-${idx}`,
          phaseIndex: phaseIdx,
          phaseLabel: KILL_CHAIN_PHASES[phaseIdx].label,
          category: phaseIdx === currentPhaseIndex ? 'ACTIVE_VECTOR' : 'OBSERVED',
          severity: mitreSeverity,
          timestampLabel: formatOffsetZulu(-14 + idx * 3),
          title: `${mitre.techniqueId} — ${mitre.techniqueName}`,
          subtitle: `MITRE ATT&CK · ${mitre.tactic}`,
          detail: mitre.description,
          metricBadgeText: `Confidence ${latestAnalysis.confidenceScore}%`,
          technicalArtifact: `Incident ${latestAnalysis.incidentId} · Severity ${mitreSeverity.toUpperCase()} · Mapped to ${KILL_CHAIN_PHASES[phaseIdx].label}`,
        });
      });

      // 2. Behavioral anomalies from latestAnalysis.predictiveBehaviorModel
      (model?.behavioralAnomalies || []).forEach((anom, idx) => {
        const phaseIdx = resolveKillChainPhaseIndex(
          `${anom.indicator} ${anom.observedDeviation}`,
          Math.min(currentPhaseIndex, 2 + idx)
        );
        const anomSeverity: EvolutionSeverity =
          anom.zScore >= 4.0 ? 'critical' : anom.zScore >= 3.5 ? 'high' : 'medium';
        items.push({
          id: `anomaly-${idx}-${anom.entity}`,
          phaseIndex: phaseIdx,
          phaseLabel: KILL_CHAIN_PHASES[phaseIdx].label,
          category: anom.zScore >= 4.0 ? 'ACTIVE_VECTOR' : 'OBSERVED',
          severity: anomSeverity,
          timestampLabel: formatOffsetZulu(-6 + idx * 2),
          title: anom.indicator,
          subtitle: `Entity: ${anom.entity}`,
          detail: `${anom.observedDeviation} (Baseline: ${anom.baselineProfile})`,
          metricBadgeText: `Z-Score +${anom.zScore.toFixed(2)}σ`,
          technicalArtifact: `Baseline Profile: ${anom.baselineProfile}\nObserved Deviation: ${anom.observedDeviation}`,
        });
      });

      // 3. Correlated baseline & lower-severity telemetry signals for full-spectrum triage
      const supportingTelemetry = telemetryEvents
        .filter((ev) => ev.severity === 'medium' || ev.severity === 'low')
        .slice(0, 3);
      supportingTelemetry.forEach((ev, idx) => {
        const phaseIdx = resolveKillChainPhaseIndex(
          `${ev.mitreTactic || ''} ${ev.mitreTechnique || ''} ${ev.message}`,
          Math.min(2, idx)
        );
        const mappedSev: EvolutionSeverity = ev.severity === 'medium' ? 'medium' : 'low';
        items.push({
          id: `ctx-tel-${ev.id}`,
          phaseIndex: phaseIdx,
          phaseLabel: KILL_CHAIN_PHASES[phaseIdx].label,
          category: 'OBSERVED',
          severity: mappedSev,
          timestampLabel: normalizeToZuluStamp(ev.timestamp),
          title: ev.mitreTechnique
            ? `${ev.mitreTechnique} — ${ev.device} (${ev.platform})`
            : `${ev.action} Signal on ${ev.device}`,
          subtitle: `${ev.srcIp}:${ev.srcPort} → ${ev.dstIp}:${ev.dstPort} (${ev.proto})`,
          detail: ev.message,
          metricBadgeText: `${mappedSev.toUpperCase()} Telemetry`,
          technicalArtifact: ev.process
            ? `Process: ${ev.process} (PID ${ev.pid ?? 'N/A'}) · Action: ${ev.action}`
            : `Flow: ${ev.proto} ${ev.srcIp} -> ${ev.dstIp}:${ev.dstPort} · Action: ${ev.action}`,
        });
      });

      // 4. Predicted next kill-chain evolution phase
      if (model) {
        const predSeverity: EvolutionSeverity =
          model.exfiltrationRisk === 'HIGH' && model.likelihoodOfProgression >= 85
            ? 'critical'
            : model.exfiltrationRisk === 'HIGH' || model.exfiltrationRisk === 'ELEVATED'
              ? 'high'
              : 'medium';
        items.push({
          id: 'predicted-next-phase',
          phaseIndex: predictedPhaseIndex,
          phaseLabel: KILL_CHAIN_PHASES[predictedPhaseIndex].label,
          category: 'PREDICTED',
          severity: predSeverity,
          timestampLabel: `Projected ${model.timeToProgressionWindow}`,
          title: `Predicted Escalation: ${model.projectedNextPhase}`,
          subtitle: `From ${model.currentKillChainPhase} · Exfiltration Risk ${model.exfiltrationRisk}`,
          detail:
            latestAnalysis.executiveSummary ||
            'Behavioral Markov chain forecasts imminent lateral escalation against high-value internal targets if unmitigated.',
          metricBadgeText: `${model.likelihoodOfProgression}% Probability`,
          technicalArtifact:
            model.predictedTargetAssets?.length > 0
              ? `Predicted Target Assets:\n- ${model.predictedTargetAssets.join('\n- ')}`
              : undefined,
        });
      }

      // 5. Automated multi-OS countermeasures synthesized in latestAnalysis
      const rem = latestAnalysis.automatedRemediations;
      if (rem) {
        const remediationCommands: { platform: string; command: string }[] = [
          ...(rem.openbsdPf?.commands || []).map((cmd) => ({ platform: 'OpenBSD PF', command: cmd })),
          ...(rem.freebsdIpfw?.commands || []).map((cmd) => ({ platform: 'FreeBSD IPFW', command: cmd })),
          ...(rem.linuxNftables?.commands || []).map((cmd) => ({ platform: 'Linux nftables', command: cmd })),
          ...(rem.commercialPanOs?.cliCommand || '')
            .split('\n')
            .map((line) => line.trim())
            .filter(Boolean)
            .map((cmd) => ({ platform: 'PAN-OS', command: cmd })),
        ];

        const commandsPreview = [
          rem.openbsdPf?.commands?.[0] ? `[OpenBSD PF] ${rem.openbsdPf.commands[0]}` : null,
          rem.freebsdIpfw?.commands?.[0] ? `[FreeBSD IPFW] ${rem.freebsdIpfw.commands[0]}` : null,
          rem.linuxNftables?.commands?.[0] ? `[Linux nftables] ${rem.linuxNftables.commands[0]}` : null,
          rem.edrResponse?.action
            ? `[EDR] ${rem.edrResponse.action} -> ${rem.edrResponse.targetProcessOrHost}`
            : null,
        ]
          .filter(Boolean)
          .join('\n');

        items.push({
          id: 'soar-countermeasure',
          phaseIndex: Math.min(KILL_CHAIN_PHASES.length - 1, predictedPhaseIndex),
          phaseLabel: 'Preemptive Containment',
          category: 'COUNTERMEASURE',
          severity: 'medium',
          timestampLabel: formatOffsetZulu(0),
          title: `Multi-OS SOAR Intercept & ${rem.edrResponse?.action || 'Containment'}`,
          subtitle: `${rem.openbsdPf?.action || 'Edge PF Drop'} · ${rem.edrResponse?.targetProcessOrHost || 'Fleet EDR'}`,
          detail:
            latestAnalysis.aiAgentRationale ||
            'Synchronized edge firewall table drops and kernel-level EDR isolation prepared to halt kill-chain progression prior to impact.',
          metricBadgeText: '4 Enforcement Planes',
          technicalArtifact: commandsPreview || undefined,
          remediationCommands: remediationCommands.length > 0 ? remediationCommands : undefined,
        });
      }
    } else {
      // Fallback derived from live telemetryEvents before an explicit AI analysis run
      const mixedEvents = telemetryEvents.slice(0, 6);

      mixedEvents.forEach((ev, idx) => {
        const phaseIdx = resolveKillChainPhaseIndex(
          `${ev.mitreTactic || ''} ${ev.mitreTechnique || ''} ${ev.message}`,
          Math.min(4, idx)
        );
        const evSev: EvolutionSeverity =
          ev.severity === 'critical' || ev.severity === 'high' || ev.severity === 'medium' || ev.severity === 'low'
            ? ev.severity
            : 'low';
        items.push({
          id: `tel-${ev.id}`,
          phaseIndex: phaseIdx,
          phaseLabel: KILL_CHAIN_PHASES[phaseIdx].label,
          category: evSev === 'critical' ? 'ACTIVE_VECTOR' : 'OBSERVED',
          severity: evSev,
          timestampLabel: normalizeToZuluStamp(ev.timestamp),
          title: ev.mitreTechnique
            ? `${ev.mitreTechnique} — ${ev.device} (${ev.platform})`
            : `${ev.action} Event on ${ev.device}`,
          subtitle: `${ev.srcIp}:${ev.srcPort} → ${ev.dstIp}:${ev.dstPort} (${ev.proto})`,
          detail: ev.message,
          metricBadgeText: evSev.toUpperCase(),
          technicalArtifact: ev.process
            ? `Process: ${ev.process} (PID ${ev.pid ?? 'N/A'}) · Action: ${ev.action}`
            : `Flow: ${ev.proto} ${ev.srcIp} -> ${ev.dstIp}:${ev.dstPort} · Action: ${ev.action}`,
        });
      });

      items.push({
        id: 'fallback-predicted',
        phaseIndex: 5,
        phaseLabel: KILL_CHAIN_PHASES[5].label,
        category: 'PREDICTED',
        severity: 'critical',
        timestampLabel: 'Projected < 4m',
        title: 'Predicted Escalation: Collection & Exfiltration',
        subtitle: 'Baseline Markov Forecast · Run Behavioral Forecast for live AI synthesis',
        detail:
          'Correlated high-severity edge and kernel alerts indicate imminent staging toward sovereign database subnets unless contained.',
        metricBadgeText: '88.4% Probability',
      });
    }

    return items.sort((a, b) => a.phaseIndex - b.phaseIndex);
  }, [latestAnalysis, model, telemetryEvents, currentPhaseIndex, predictedPhaseIndex]);

  const severityCounts = useMemo(
    () => ({
      all: timelineEvents.length,
      highAndCritical: timelineEvents.filter((e) => e.severity === 'critical' || e.severity === 'high').length,
      criticalOnly: timelineEvents.filter((e) => e.severity === 'critical').length,
      mediumAndLow: timelineEvents.filter((e) => e.severity === 'medium' || e.severity === 'low').length,
    }),
    [timelineEvents]
  );

  const filteredEvents = useMemo(() => {
    return timelineEvents.filter((ev) => {
      if (categoryFilter !== 'ALL' && ev.category !== categoryFilter) return false;
      if (selectedPhaseFilter !== null && ev.phaseIndex !== selectedPhaseFilter) return false;
      if (severityFilter === 'HIGH_ONLY' && ev.severity !== 'critical' && ev.severity !== 'high') return false;
      if (severityFilter === 'CRITICAL_ONLY' && ev.severity !== 'critical') return false;
      if (severityFilter === 'MEDIUM_LOW' && ev.severity !== 'medium' && ev.severity !== 'low') return false;
      return true;
    });
  }, [timelineEvents, categoryFilter, selectedPhaseFilter, severityFilter]);

  const categoryCounts = useMemo(
    () => ({
      all: timelineEvents.length,
      observed: timelineEvents.filter((e) => e.category === 'OBSERVED' || e.category === 'ACTIVE_VECTOR').length,
      predicted: timelineEvents.filter((e) => e.category === 'PREDICTED').length,
      countermeasure: timelineEvents.filter((e) => e.category === 'COUNTERMEASURE').length,
    }),
    [timelineEvents]
  );

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-xs font-mono text-cyan-400">
            <TrendingUp className="w-4 h-4 shrink-0" />
            <span className="font-semibold">Incident Evolution Timeline</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-300 tabular-nums">
              {latestAnalysis?.incidentId || 'LIVE-STREAM'}
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-300 tabular-nums">
              DTG {formatNatoDtg(latestAnalysis?.generatedAt)}
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-amber-300">
              Predicted Phase: {KILL_CHAIN_PHASES[predictedPhaseIndex].label}
            </span>
          </div>
          <h2 className="text-sm sm:text-base font-bold text-slate-100">
            {latestAnalysis?.threatClassification ||
              'Correlated Kill-Chain Progression & Forward Behavioral Forecast'}
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Chronological vertical reconstruction of MITRE ATT&amp;CK detections, statistical entity anomalies, predicted next-phase escalation, and synchronized multi-OS SOAR countermeasures from the active behavioral analysis.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Severity Level Dropdown Filter */}
          <div className="inline-flex items-center gap-1.5 bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-[11px] font-mono">
            <Filter className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <label htmlFor="timeline-severity-filter" className="text-slate-400 whitespace-nowrap">
              {t.incidentControls.severityLevelLabel}:
            </label>
            <select
              id="timeline-severity-filter"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value as IncidentSeverityFilter)}
              className="bg-slate-950 text-cyan-300 font-semibold focus:outline-none cursor-pointer pr-1"
            >
              <option value="ALL">
                {t.incidentControls.severityAll} ({severityCounts.all})
              </option>
              <option value="HIGH_ONLY">
                {t.incidentControls.severityHighOnly} ({severityCounts.highAndCritical})
              </option>
              <option value="CRITICAL_ONLY">
                {t.incidentControls.severityCriticalOnly} ({severityCounts.criticalOnly})
              </option>
              <option value="MEDIUM_LOW">
                {t.incidentControls.severityMediumLow} ({severityCounts.mediumAndLow})
              </option>
            </select>
          </div>

          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'ALL', label: `All (${categoryCounts.all})` },
                { id: 'OBSERVED', label: 'Observed' },
                { id: 'ACTIVE_VECTOR', label: 'Active' },
                { id: 'PREDICTED', label: 'Predicted' },
                { id: 'COUNTERMEASURE', label: 'SOAR' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setCategoryFilter(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  categoryFilter === tab.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab('forensics')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
            >
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
              <span>Open Forensics</span>
            </button>
          )}
        </div>
      </div>

      {/* Predicted Kill-Chain Phase Visual Progress Bar */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono tabular-nums">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <span className="text-slate-300">
              Current Phase:{' '}
              <strong className="text-cyan-300">
                {model?.currentKillChainPhase || KILL_CHAIN_PHASES[currentPhaseIndex].label}
              </strong>
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-300">
              Predicted Next:{' '}
              <strong className="text-amber-300">
                {model?.projectedNextPhase || KILL_CHAIN_PHASES[predictedPhaseIndex].label}
              </strong>
            </span>
          </div>
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px]">
            <span className="text-slate-400">
              Progression:{' '}
              <strong className="text-rose-400">
                {model?.likelihoodOfProgression ?? 88.4}%
              </strong>
            </span>
            <span aria-hidden="true" className="text-slate-700">·</span>
            <span className="text-slate-400">
              Window:{' '}
              <strong className="text-amber-300">
                {model?.timeToProgressionWindow ?? '< 3m 45s'}
              </strong>
            </span>
            {selectedPhaseFilter !== null && (
              <>
                <span aria-hidden="true" className="text-slate-700">·</span>
                <button
                  type="button"
                  onClick={() => setSelectedPhaseFilter(null)}
                  className="text-cyan-300 hover:underline cursor-pointer whitespace-nowrap"
                >
                  Clear Phase Filter
                </button>
              </>
            )}
          </div>
        </div>

        {/* Continuous Dual-Layer Progress Bar Track */}
        <div
          role="progressbar"
          aria-label="Predicted kill chain progression"
          aria-valuemin={0}
          aria-valuemax={100}
          aria-valuenow={predictedPercent}
          className="relative h-2.5 w-full rounded-full bg-slate-900 border border-slate-800 overflow-hidden"
        >
          {/* Predicted Trajectory Fill */}
          <div
            className="absolute inset-y-0 left-0 bg-amber-500/45 transition-all duration-300"
            style={{ width: `${predictedPercent}%` }}
          />
          {/* Confirmed / Observed Phase Fill */}
          <div
            className="absolute inset-y-0 left-0 bg-gradient-to-r from-cyan-500 via-cyan-400 to-rose-500 transition-all duration-300"
            style={{ width: `${progressPercent}%` }}
          />
        </div>

        {/* Interactive 7-Stage Kill Chain Step Markers */}
        <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-1.5 pt-0.5">
          {KILL_CHAIN_PHASES.map((phase) => {
            const isPast = phase.index < currentPhaseIndex;
            const isCurrent = phase.index === currentPhaseIndex;
            const isPredicted = phase.index === predictedPhaseIndex && phase.index > currentPhaseIndex;
            const isSelected = selectedPhaseFilter === phase.index;
            const eventCount = timelineEvents.filter((e) => e.phaseIndex === phase.index).length;

            return (
              <button
                key={phase.id}
                type="button"
                onClick={() =>
                  setSelectedPhaseFilter((prev) => (prev === phase.index ? null : phase.index))
                }
                className={`text-left px-2.5 py-2 rounded-md border transition-colors cursor-pointer ${
                  isSelected
                    ? 'bg-cyan-500/15 border-cyan-400/60'
                    : isCurrent
                      ? 'bg-rose-500/10 border-rose-500/40 hover:border-rose-400/60'
                      : isPredicted
                        ? 'bg-amber-500/10 border-amber-500/40 border-dashed hover:border-amber-400/60'
                        : isPast
                          ? 'bg-slate-900/90 border-slate-800 hover:border-slate-700'
                          : 'bg-slate-900/35 border-slate-800/60 opacity-65 hover:opacity-95'
                }`}
              >
                <div className="flex items-center justify-between gap-1 text-[10px] font-mono tabular-nums">
                  <span className="text-slate-500">0{phase.index + 1}</span>
                  <span
                    className={
                      isCurrent
                        ? 'text-rose-400 font-semibold'
                        : isPredicted
                          ? 'text-amber-300 font-semibold'
                          : isPast
                            ? 'text-emerald-400'
                            : 'text-slate-500'
                    }
                  >
                    {isCurrent
                      ? 'Active'
                      : isPredicted
                        ? 'Predicted'
                        : isPast
                          ? 'Observed'
                          : 'Queued'}
                  </span>
                </div>
                <div className="text-[11px] font-semibold text-slate-200 truncate mt-0.5">
                  {phase.shortLabel}
                </div>
                <div className="text-[10px] font-mono tabular-nums text-slate-500 mt-0.5">
                  {eventCount} {eventCount === 1 ? 'event' : 'events'}
                </div>
              </button>
            );
          })}
        </div>
      </div>

      {/* Vertical Timeline Feed */}
      {filteredEvents.length === 0 ? (
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-6 text-center space-y-2">
          <div className="text-xs font-medium text-slate-300">
            No timeline events match the current filter selection
          </div>
          <p className="text-[11px] text-slate-500">
            Clear the kill-chain phase or event category filter to inspect the complete incident evolution.
          </p>
          <button
            type="button"
            onClick={() => {
              setCategoryFilter('ALL');
              setSeverityFilter('ALL');
              setSelectedPhaseFilter(null);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-300 transition-colors cursor-pointer"
          >
            {t.incidentControls.resetFilters}
          </button>
        </div>
      ) : (
        <ol className="relative space-y-3.5 pl-7 before:content-[''] before:absolute before:left-[11px] before:top-3 before:bottom-3 before:w-px before:bg-slate-800">
          {filteredEvents.map((ev) => {
            const isExpanded = Boolean(expandedEventIds[ev.id]);
            const visual =
              ev.category === 'ACTIVE_VECTOR'
                ? {
                    dotClass: 'bg-rose-950 border-rose-400 text-rose-300',
                    cardBorder: 'border-rose-500/35 bg-slate-950/90',
                    labelColor: 'text-rose-400',
                    label: 'Active Vector',
                    Icon: Crosshair,
                  }
                : ev.category === 'PREDICTED'
                  ? {
                      dotClass: 'bg-amber-950 border-amber-400 text-amber-300',
                      cardBorder: 'border-amber-500/40 border-dashed bg-amber-950/15',
                      labelColor: 'text-amber-300',
                      label: 'Predicted Evolution',
                      Icon: AlertTriangle,
                    }
                  : ev.category === 'COUNTERMEASURE'
                    ? {
                        dotClass: 'bg-emerald-950 border-emerald-400 text-emerald-300',
                        cardBorder: 'border-emerald-500/35 bg-slate-950/90',
                        labelColor: 'text-emerald-400',
                        label: 'Autonomous SOAR',
                        Icon: ShieldCheck,
                      }
                    : {
                        dotClass: 'bg-slate-900 border-cyan-400/80 text-cyan-300',
                        cardBorder: 'border-slate-800 bg-slate-950/80',
                        labelColor: 'text-cyan-300',
                        label: 'Observed Event',
                        Icon: CheckCircle2,
                      };
            const NodeIcon = visual.Icon;

            return (
              <li key={ev.id} className="relative">
                {/* Vertical Rail Marker */}
                <span
                  aria-hidden="true"
                  className={`absolute -left-7 top-3.5 w-6 h-6 rounded-full border flex items-center justify-center ${visual.dotClass}`}
                >
                  <NodeIcon className="w-3.5 h-3.5" />
                </span>

                {/* Event Card */}
                <div className={`rounded-lg border p-3.5 space-y-2 transition-colors ${visual.cardBorder}`}>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
                    <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5">
                      <span className={`font-semibold ${visual.labelColor}`}>{visual.label}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span
                        className={`font-bold uppercase text-[10px] ${
                          ev.severity === 'critical'
                            ? 'text-rose-400'
                            : ev.severity === 'high'
                              ? 'text-amber-300'
                              : ev.severity === 'medium'
                                ? 'text-cyan-300'
                                : 'text-slate-400'
                        }`}
                      >
                        {ev.severity}
                      </span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="text-slate-300">
                        Phase 0{ev.phaseIndex + 1}: {ev.phaseLabel}
                      </span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className="inline-flex items-center gap-1 text-slate-400">
                        <Clock className="w-3 h-3" />
                        {ev.timestampLabel}
                      </span>
                    </div>

                    <div className="flex items-center gap-2.5">
                      <span className={`font-semibold ${visual.labelColor}`}>
                        {ev.metricBadgeText}
                      </span>
                      {(ev.technicalArtifact || (ev.remediationCommands && ev.remediationCommands.length > 0)) && (
                        <button
                          type="button"
                          onClick={() => toggleExpanded(ev.id)}
                          className="inline-flex items-center gap-1 text-slate-400 hover:text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
                        >
                          <Terminal className="w-3 h-3" />
                          <span>{isExpanded ? 'Hide Details' : 'Details'}</span>
                          {isExpanded ? (
                            <ChevronUp className="w-3 h-3" />
                          ) : (
                            <ChevronDown className="w-3 h-3" />
                          )}
                        </button>
                      )}
                    </div>
                  </div>

                  <div>
                    <h3 className="text-xs sm:text-sm font-semibold text-slate-100 leading-snug">
                      {ev.title}
                    </h3>
                    <div className="text-[11px] font-mono text-cyan-300/90 mt-0.5">
                      {ev.subtitle}
                    </div>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed">{ev.detail}</p>

                  {isExpanded && ev.remediationCommands && ev.remediationCommands.length > 0 ? (
                    <div className="mt-2 space-y-1.5">
                      {ev.remediationCommands.map((item, idx) => {
                        const cmdKey = `timeline-rem-${ev.id}-${idx}`;
                        const isCopied = copiedCommandKey === cmdKey;
                        return (
                          <div
                            key={cmdKey}
                            className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 font-mono text-[11px]"
                          >
                            <div className="overflow-x-auto whitespace-pre text-slate-200">
                              <span className="text-cyan-400 mr-1.5">[{item.platform}]</span>
                              <span>$ {item.command}</span>
                            </div>
                            <button
                              type="button"
                              onClick={() => handleCopyCommand(cmdKey, item.command)}
                              title={t.incidentControls.copyToClipboard}
                              aria-label={`${t.incidentControls.copyToClipboard}: ${item.command}`}
                              className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-mono transition-colors shrink-0 self-end sm:self-auto cursor-pointer whitespace-nowrap ${
                                isCopied
                                  ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-300 hover:text-cyan-300'
                              }`}
                            >
                              {isCopied ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3 text-cyan-400" />
                              )}
                              <span>
                                {isCopied
                                  ? t.incidentControls.copied
                                  : t.incidentControls.copyToClipboard}
                              </span>
                            </button>
                          </div>
                        );
                      })}
                    </div>
                  ) : (
                    isExpanded &&
                    ev.technicalArtifact && (
                      <pre className="mt-2 p-2.5 rounded-md bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-300 whitespace-pre-wrap overflow-x-auto leading-relaxed">
                        {ev.technicalArtifact}
                      </pre>
                    )
                  )}
                </div>
              </li>
            );
          })}
        </ol>
      )}
    </section>
  );
};
