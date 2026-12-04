import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  ArrowRight,
  Award,
  CheckCircle2,
  Compass,
  Download,
  Lock,
  Radar as RadarIcon,
  RefreshCw,
  RotateCcw,
  Search,
  Zap,
} from 'lucide-react';
import {
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts';
import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  IncidentAnalysisResult,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';

export interface CybersecurityMaturityScorecardProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  aiAgents: AiAgentStatus[];
  latestAnalysis: IncidentAnalysisResult | null;
  isAutonomousMode: boolean;
  onNavigateTab: (tab: any) => void;
  onExecuteSoarRemediation?: () => void;
}

type NistCsf2FunctionId = 'GV' | 'ID' | 'PR' | 'DE' | 'RS' | 'RC';

interface NistFunctionEvaluation {
  id: NistCsf2FunctionId;
  name: string;
  tagline: string;
  subcategories: string;
  score: number; // 0 - 100
  target: number; // 0 - 100
  tierLabel: string;
  maturityScale: number; // 1.0 - 4.0
  status: 'Adaptive' | 'Repeatable' | 'Attention';
  telemetryDrivers: {
    metric: string;
    observed: string;
    source: string;
    impact: 'Positive' | 'Warning' | 'Degraded';
  }[];
  playbookLinks: string[];
  actionLabel: string;
  targetTab: 'firewalls' | 'edr' | 'soar' | 'predictive' | 'architecture';
}

const FUNCTION_ICONS: Record<NistCsf2FunctionId, React.FC<{ className?: string }>> = {
  GV: Compass,
  ID: Search,
  PR: Lock,
  DE: RadarIcon,
  RS: Zap,
  RC: RotateCcw,
};

function deriveNistTier(score: number): {
  tierLabel: string;
  maturityScale: number;
  status: 'Adaptive' | 'Repeatable' | 'Attention';
} {
  if (score >= 90) {
    return {
      tierLabel: 'Tier 4 · Adaptive',
      maturityScale: Number((3.5 + ((score - 90) / 10) * 0.5).toFixed(2)),
      status: 'Adaptive',
    };
  }
  if (score >= 78) {
    return {
      tierLabel: 'Tier 3 · Repeatable',
      maturityScale: Number((2.6 + ((score - 78) / 12) * 0.9).toFixed(2)),
      status: 'Repeatable',
    };
  }
  if (score >= 65) {
    return {
      tierLabel: 'Tier 2 · Risk Informed',
      maturityScale: Number((1.8 + ((score - 65) / 13) * 0.8).toFixed(2)),
      status: 'Attention',
    };
  }
  return {
    tierLabel: 'Tier 1 · Partial',
    maturityScale: Number(Math.max(1.0, (score / 65) * 1.8).toFixed(2)),
    status: 'Attention',
  };
}

export const CybersecurityMaturityScorecard: React.FC<CybersecurityMaturityScorecardProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  playbooks,
  aiAgents,
  latestAnalysis,
  isAutonomousMode,
  onNavigateTab,
  onExecuteSoarRemediation,
}) => {
  const [selectedFnId, setSelectedFnId] = useState<NistCsf2FunctionId>('GV');
  const [evaluatedAtUtc, setEvaluatedAtUtc] = useState<string>(
    () => new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC'
  );
  const [isRefreshing, setIsRefreshing] = useState<boolean>(false);

  const functions = useMemo<NistFunctionEvaluation[]>(() => {
    const fwCount = Math.max(1, firewalls.length);
    const edrCount = Math.max(1, edrSensors.length);
    const pbCount = Math.max(1, playbooks.length);
    const agentCount = Math.max(1, aiAgents.length);
    const evtCount = Math.max(1, telemetryEvents.length);

    // -----------------------------------------------------------------------
    // 1. GOVERN (GV) — Policy, Risk Strategy, Autonomy Guardrails, Oversight
    // -----------------------------------------------------------------------
    const activeAgents = aiAgents.filter((a) => a.status !== 'standby').length;
    const playbooksWithApprovalOrAutoGuardrail = playbooks.filter(
      (p) => p.autoExecuteOnScore >= 70 && p.steps.length >= 3
    ).length;
    const avgAgentConfidence =
      aiAgents.length > 0
        ? Math.round(aiAgents.reduce((s, a) => s + a.modelConfidence, 0) / aiAgents.length)
        : 85;
    const gvScore = Math.max(
      45,
      Math.min(
        100,
        Math.round(
          46 +
            (activeAgents / agentCount) * 20 +
            (playbooksWithApprovalOrAutoGuardrail / pbCount) * 18 +
            (isAutonomousMode ? 10 : 4) +
            Math.round((avgAgentConfidence / 100) * 6)
        )
      )
    );
    const gvTier = deriveNistTier(gvScore);

    // -----------------------------------------------------------------------
    // 2. IDENTIFY (ID) — Asset Inventory, Telemetry Coverage & Risk Modeling
    // -----------------------------------------------------------------------
    const fwWithTables = firewalls.filter((f) => f.activeDynamicTables.length > 0).length;
    const edrWithProcessTree = edrSensors.filter((e) => e.processTree.length > 0).length;
    const distinctPlatforms = new Set(telemetryEvents.map((e) => e.platform)).size;
    const mitreMappedEvents = telemetryEvents.filter((e) => Boolean(e.mitreTechnique)).length;
    const idScore = Math.max(
      50,
      Math.min(
        100,
        Math.round(
          48 +
            (fwWithTables / fwCount) * 18 +
            (edrWithProcessTree / edrCount) * 16 +
            Math.min(10, distinctPlatforms * 2) +
            Math.round((mitreMappedEvents / evtCount) * 8)
        )
      )
    );
    const idTier = deriveNistTier(idScore);

    // -----------------------------------------------------------------------
    // 3. PROTECT (PR) — Enforcing Firewalls, EDR Shields & Blocked Flow Ratio
    // -----------------------------------------------------------------------
    const enforcingFw = firewalls.filter((f) => f.status === 'enforcing').length;
    const totalPolicyControls = edrSensors.length * 5;
    const enabledPolicyControls = edrSensors.reduce((sum, s) => {
      const p = s.preventionPolicy;
      return (
        sum +
        [
          p.blockMemfdExecution,
          p.ptraceAntiInjection,
          p.autoQuarantineOnHighScore,
          p.ransomwareCanaryShield,
          p.blockUnsignedBinaries,
        ].filter(Boolean).length
      );
    }, 0);
    const highOrCriticalEvents = telemetryEvents.filter(
      (e) => e.severity === 'critical' || e.severity === 'high'
    );
    const blockedHighEvents = highOrCriticalEvents.filter(
      (e) => e.action === 'BLOCK' || e.action === 'QUARANTINE'
    ).length;
    const blockRatio =
      highOrCriticalEvents.length > 0 ? blockedHighEvents / highOrCriticalEvents.length : 1;
    const prScore = Math.max(
      45,
      Math.min(
        100,
        Math.round(
          38 +
            (enforcingFw / fwCount) * 26 +
            (totalPolicyControls > 0 ? (enabledPolicyControls / totalPolicyControls) * 24 : 20) +
            blockRatio * 12
        )
      )
    );
    const prTier = deriveNistTier(prScore);

    // -----------------------------------------------------------------------
    // 4. DETECT (DE) — Continuous Monitoring, Packet Fidelity & FIM Integrity
    // -----------------------------------------------------------------------
    const lowLossFw = firewalls.filter((f) => f.packetLossPct < 1.0).length;
    const onlineEdr = edrSensors.filter((s) => s.status !== 'quarantined').length;
    const openHighFim = edrSensors.reduce(
      (sum, s) =>
        sum +
        s.fimEvents.filter(
          (f) => !f.remediated && (f.severity === 'critical' || f.severity === 'high')
        ).length,
      0
    );
    const totalProcessedByAgents = aiAgents.reduce((sum, a) => sum + a.eventsProcessed, 0);
    const deScore = Math.max(
      48,
      Math.min(
        100,
        Math.round(
          54 +
            (lowLossFw / fwCount) * 18 +
            (onlineEdr / edrCount) * 14 +
            (telemetryEvents.length >= 6 ? 10 : 5) +
            (latestAnalysis ? 4 : 0) -
            Math.min(14, openHighFim * 4)
        )
      )
    );
    const deTier = deriveNistTier(deScore);

    // -----------------------------------------------------------------------
    // 5. RESPOND (RS) — Playbook Speed, Execution State & Containment Posture
    // -----------------------------------------------------------------------
    const completedPlaybooks = playbooks.filter((p) => p.executionStatus === 'completed').length;
    const fastPlaybooks = playbooks.filter((p) => p.estimatedContainmentSeconds <= 30).length;
    const autoQuarantineHosts = edrSensors.filter(
      (s) => s.preventionPolicy.autoQuarantineOnHighScore
    ).length;
    const uncontainedCriticalHosts = edrSensors.filter(
      (s) => s.anomalyScore >= 75 && s.status !== 'quarantined'
    ).length;
    const activeCriticalAlertPenalty =
      latestAnalysis?.severity === 'CRITICAL' && completedPlaybooks === 0 ? 12 : 0;
    const rsScore = Math.max(
      45,
      Math.min(
        100,
        Math.round(
          52 +
            (fastPlaybooks / pbCount) * 18 +
            (autoQuarantineHosts / edrCount) * 16 +
            (completedPlaybooks > 0 ? 14 : 6) -
            uncontainedCriticalHosts * 6 -
            activeCriticalAlertPenalty
        )
      )
    );
    const rsTier = deriveNistTier(rsScore);

    // -----------------------------------------------------------------------
    // 6. RECOVER (RC) — Rollback Readiness, Gateway Uptime & Forensics
    // -----------------------------------------------------------------------
    const healthyFw = firewalls.filter((f) => f.status !== 'degraded').length;
    const playbooksWithRecoveryAndRollback = playbooks.filter(
      (p) =>
        p.steps.some((st) => st.phase === 'Recovery' || st.phase === 'Post-Incident') &&
        p.steps.every((st) => Boolean(st.rollbackAction))
    ).length;
    const sensorsWithForensics = edrSensors.filter((s) => s.forensicArtifacts.length > 0).length;
    const avgUptimeDays =
      firewalls.length > 0
        ? firewalls.reduce((s, fw) => s + fw.uptimeSeconds / 86400, 0) / firewalls.length
        : 30;
    const rcScore = Math.max(
      48,
      Math.min(
        100,
        Math.round(
          46 +
            (healthyFw / fwCount) * 22 +
            (playbooksWithRecoveryAndRollback / pbCount) * 18 +
            (sensorsWithForensics / edrCount) * 10 +
            Math.min(4, Math.round(avgUptimeDays / 15))
        )
      )
    );
    const rcTier = deriveNistTier(rcScore);

    return [
      {
        id: 'GV',
        name: 'Govern',
        tagline: 'Risk Strategy, Autonomous Guardrails & Supply-Chain Policy',
        subcategories: 'GV.OC · GV.RM · GV.RR · GV.PO · GV.SC',
        score: gvScore,
        target: 90,
        ...gvTier,
        telemetryDrivers: [
          {
            metric: 'Autonomous SOC Governance Mode',
            observed: isAutonomousMode ? 'Autonomous Enforcing' : 'Manual Approval Only',
            source: 'SOC Orchestrator',
            impact: isAutonomousMode ? 'Positive' : 'Warning',
          },
          {
            metric: 'Active AI Governance & Hunter Agents',
            observed: `${activeAgents} / ${aiAgents.length} active (avg ${avgAgentConfidence}% confidence)`,
            source: 'AI Agent Mesh',
            impact: activeAgents === aiAgents.length ? 'Positive' : 'Warning',
          },
          {
            metric: 'SOAR Playbook Guardrail Coverage',
            observed: `${playbooksWithApprovalOrAutoGuardrail} / ${playbooks.length} playbooks threshold-governed`,
            source: 'SOAR Playbook Registry',
            impact:
              playbooksWithApprovalOrAutoGuardrail === playbooks.length ? 'Positive' : 'Warning',
          },
        ],
        playbookLinks: playbooks.map((p) => `${p.playbookId} · ${p.title}`),
        actionLabel: 'Inspect Architecture & Policy',
        targetTab: 'architecture',
      },
      {
        id: 'ID',
        name: 'Identify',
        tagline: 'Asset Inventory, Process Lineage & MITRE Risk Classification',
        subcategories: 'ID.AM · ID.RA · ID.IM',
        score: idScore,
        target: 90,
        ...idTier,
        telemetryDrivers: [
          {
            metric: 'Managed Fleet Scope',
            observed: `${firewalls.length} firewalls · ${edrSensors.length} kernel EDR hosts`,
            source: 'Live Fleet Inventory',
            impact: 'Positive',
          },
          {
            metric: 'Active Dynamic Tables & Process Trees',
            observed: `${fwWithTables}/${firewalls.length} firewalls · ${edrWithProcessTree}/${edrSensors.length} EDR trees`,
            source: 'Firewall & EDR Telemetry',
            impact:
              fwWithTables === firewalls.length && edrWithProcessTree === edrSensors.length
                ? 'Positive'
                : 'Warning',
          },
          {
            metric: 'MITRE ATT&CK Mapped Events',
            observed: `${mitreMappedEvents}/${telemetryEvents.length} events across ${distinctPlatforms} platforms`,
            source: 'Telemetry Stream',
            impact: mitreMappedEvents > 0 ? 'Positive' : 'Warning',
          },
        ],
        playbookLinks: playbooks.map(
          (p) => `${p.playbookId} · MITRE ${p.mitreCoverage.slice(0, 3).join(', ')}`
        ),
        actionLabel: 'Open Behavioral Risk Model',
        targetTab: 'predictive',
      },
      {
        id: 'PR',
        name: 'Protect',
        tagline: 'Stateful Packet Filtering, Kernel Shields & Access Control',
        subcategories: 'PR.AA · PR.DS · PR.PS · PR.IR',
        score: prScore,
        target: 90,
        ...prTier,
        telemetryDrivers: [
          {
            metric: 'Enforcing Perimeter Gateways',
            observed: `${enforcingFw} / ${firewalls.length} enforcing`,
            source: 'Multi-OS Firewall Fleet',
            impact: enforcingFw === firewalls.length ? 'Positive' : 'Degraded',
          },
          {
            metric: 'Kernel EDR Prevention Policies',
            observed: `${enabledPolicyControls} / ${totalPolicyControls} hardening controls enabled`,
            source: 'EDR Prevention Engine',
            impact: enabledPolicyControls === totalPolicyControls ? 'Positive' : 'Warning',
          },
          {
            metric: 'High/Critical Flow Interception Rate',
            observed: `${Math.round(blockRatio * 100)}% blocked/quarantined (${blockedHighEvents}/${highOrCriticalEvents.length})`,
            source: 'Live Packet Telemetry',
            impact: blockRatio >= 0.7 ? 'Positive' : 'Warning',
          },
        ],
        playbookLinks: playbooks.map((p) => `${p.playbookId} · Trigger >= ${p.autoExecuteOnScore}`),
        actionLabel: 'Manage Firewall Fleet',
        targetTab: 'firewalls',
      },
      {
        id: 'DE',
        name: 'Detect',
        tagline: 'Continuous Telemetry Fidelity, Anomaly Scoring & FIM',
        subcategories: 'DE.CM · DE.AE',
        score: deScore,
        target: 90,
        ...deTier,
        telemetryDrivers: [
          {
            metric: 'Gateway Telemetry Packet Fidelity',
            observed: `${lowLossFw} / ${firewalls.length} gateways < 1.0% loss`,
            source: 'Firewall Interface Probes',
            impact: lowLossFw === firewalls.length ? 'Positive' : 'Warning',
          },
          {
            metric: 'Open High/Critical FIM Drift Events',
            observed: `${openHighFim} unremediated file hash mutations`,
            source: 'EDR File Integrity Monitor',
            impact: openHighFim === 0 ? 'Positive' : 'Degraded',
          },
          {
            metric: 'Agent Telemetry Throughput',
            observed: `${totalProcessedByAgents.toLocaleString()} events correlated (${telemetryEvents.length} live buffer)`,
            source: 'AI Log & Hunter Pipeline',
            impact: 'Positive',
          },
        ],
        playbookLinks: playbooks
          .filter((p) => p.steps.some((s) => s.phase === 'Triage & Detection'))
          .map((p) => `${p.playbookId} · Triage & Detection Active`),
        actionLabel: 'Inspect EDR & FIM Sensors',
        targetTab: 'edr',
      },
      {
        id: 'RS',
        name: 'Respond',
        tagline: 'SOAR Containment Velocity, Quarantine & Incident Reporting',
        subcategories: 'RS.MA · RS.AN · RS.CO · RS.MI',
        score: rsScore,
        target: 90,
        ...rsTier,
        telemetryDrivers: [
          {
            metric: 'Playbook Containment Readiness',
            observed: `${fastPlaybooks}/${playbooks.length} playbooks ≤ 30s containment · ${completedPlaybooks} completed`,
            source: 'SOAR Execution Engine',
            impact: completedPlaybooks > 0 ? 'Positive' : 'Warning',
          },
          {
            metric: 'Automated Host Quarantine Armed',
            observed: `${autoQuarantineHosts} / ${edrSensors.length} endpoints armed`,
            source: 'EDR Policy Baseline',
            impact: autoQuarantineHosts === edrSensors.length ? 'Positive' : 'Warning',
          },
          {
            metric: 'Uncontained High-Anomaly Hosts',
            observed: `${uncontainedCriticalHosts} host(s) ≥ 75 anomaly score`,
            source: 'Live Anomaly Telemetry',
            impact: uncontainedCriticalHosts === 0 ? 'Positive' : 'Degraded',
          },
        ],
        playbookLinks: playbooks.map(
          (p) =>
            `${p.playbookId} · ${p.estimatedContainmentSeconds}s SLA (${p.executionStatus || 'idle'})`
        ),
        actionLabel: 'Open SOAR Playbooks',
        targetTab: 'soar',
      },
      {
        id: 'RC',
        name: 'Recover',
        tagline: 'Rollback Verification, Forensic Continuity & Uptime Resilience',
        subcategories: 'RC.RP · RC.CO',
        score: rcScore,
        target: 90,
        ...rcTier,
        telemetryDrivers: [
          {
            metric: 'Non-Degraded Gateway Availability',
            observed: `${healthyFw} / ${firewalls.length} healthy (avg ${avgUptimeDays.toFixed(1)}d uptime)`,
            source: 'Firewall Health Telemetry',
            impact: healthyFw === firewalls.length ? 'Positive' : 'Degraded',
          },
          {
            metric: 'Rollback-Verified SOAR Playbooks',
            observed: `${playbooksWithRecoveryAndRollback} / ${playbooks.length} with rollback & recovery steps`,
            source: 'SOAR Playbook Definitions',
            impact:
              playbooksWithRecoveryAndRollback === playbooks.length ? 'Positive' : 'Warning',
          },
          {
            metric: 'Cryptographic Forensic Snapshots',
            observed: `${sensorsWithForensics} / ${edrSensors.length} hosts with SHA-256 triage bundles`,
            source: 'EDR Forensic Vault',
            impact: sensorsWithForensics === edrSensors.length ? 'Positive' : 'Warning',
          },
        ],
        playbookLinks: playbooks
          .filter((p) => p.steps.some((s) => s.phase === 'Recovery' || s.phase === 'Post-Incident'))
          .map((p) => `${p.playbookId} · Verified Rollback Actions`),
        actionLabel: 'Review Recovery Playbooks',
        targetTab: 'soar',
      },
    ];
  }, [firewalls, edrSensors, telemetryEvents, playbooks, aiAgents, latestAnalysis, isAutonomousMode]);

  const compositeScore = useMemo(
    () => Math.round(functions.reduce((sum, fn) => sum + fn.score, 0) / functions.length),
    [functions]
  );

  const compositeTier = useMemo(() => deriveNistTier(compositeScore), [compositeScore]);

  const selectedFn = useMemo(
    () => functions.find((f) => f.id === selectedFnId) || functions[0],
    [functions, selectedFnId]
  );

  const radarData = useMemo(
    () =>
      functions.map((f) => ({
        fn: `${f.name} (${f.id})`,
        Current: f.score,
        Target: f.target,
      })),
    [functions]
  );

  const handleRefresh = () => {
    setIsRefreshing(true);
    window.setTimeout(() => {
      setEvaluatedAtUtc(new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC');
      setIsRefreshing(false);
    }, 320);
  };

  const handleExportScorecard = () => {
    const payload = {
      framework: 'NIST Cybersecurity Framework (CSF) 2.0',
      evaluatedAtUtc,
      compositeScorePct: compositeScore,
      implementationTier: compositeTier.tierLabel,
      maturityScale4: compositeTier.maturityScale,
      liveSources: {
        firewalls: firewalls.length,
        edrSensors: edrSensors.length,
        telemetryEvents: telemetryEvents.length,
        playbooks: playbooks.length,
        aiAgents: aiAgents.length,
      },
      functions: functions.map((f) => ({
        code: f.id,
        functionName: f.name,
        subcategories: f.subcategories,
        scorePct: f.score,
        targetPct: f.target,
        tier: f.tierLabel,
        maturityScale: f.maturityScale,
        telemetryDrivers: f.telemetryDrivers,
      })),
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `AegisCore-NIST-CSF-2.0-Maturity-Scorecard-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    link.remove();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="NIST CSF 2.0 Cybersecurity Maturity Scorecard"
      className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">NIST CSF 2.0 (All 6 Core Functions)</span>
            <span aria-hidden="true">·</span>
            <span className="text-emerald-400 font-semibold">{compositeTier.tierLabel}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Updated {evaluatedAtUtc}</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Award className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Cybersecurity Maturity Scorecard — Live Telemetry &amp; Playbook Evaluation</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Dynamically scores infrastructure posture across Govern, Identify, Protect, Detect, Respond, and Recover by correlating live firewall states, EDR kernel policies, telemetry event flows, AI agents, and SOAR playbooks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRefresh}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono transition-colors whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>Recompute Live Score</span>
          </button>

          <button
            type="button"
            onClick={handleExportScorecard}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export CSF 2.0 (.json)</span>
          </button>
        </div>
      </div>

      {/* 6-Function NIST CSF 2.0 Interactive Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-3">
        {functions.map((fn) => {
          const Icon = FUNCTION_ICONS[fn.id];
          const isSelected = fn.id === selectedFn.id;
          const delta = fn.score - fn.target;
          const statusColor =
            fn.status === 'Adaptive'
              ? 'text-emerald-400'
              : fn.status === 'Repeatable'
                ? 'text-cyan-300'
                : 'text-amber-400';

          return (
            <button
              key={fn.id}
              type="button"
              onClick={() => setSelectedFnId(fn.id)}
              className={`text-left rounded-lg border p-3.5 transition-colors cursor-pointer space-y-2 ${
                isSelected
                  ? 'bg-slate-950 border-cyan-500/80'
                  : 'bg-slate-950/65 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-1.5">
                <span className="inline-flex items-center gap-1.5 text-xs font-bold text-slate-100">
                  <Icon
                    className={`w-3.5 h-3.5 shrink-0 ${
                      isSelected ? 'text-cyan-400' : 'text-slate-400'
                    }`}
                  />
                  <span>{fn.name}</span>
                </span>
                <span className="text-[10.5px] font-mono text-slate-500 font-semibold">
                  {fn.id}
                </span>
              </div>

              <div className="flex items-baseline justify-between font-mono">
                <span className="text-2xl font-bold tabular-nums text-slate-100">{fn.score}%</span>
                <span
                  className={`text-[11px] tabular-nums font-semibold ${
                    delta >= 0 ? 'text-emerald-400' : 'text-amber-400'
                  }`}
                >
                  {delta >= 0 ? `+${delta}%` : `${delta}%`}
                </span>
              </div>

              <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden">
                <div
                  className={`h-full transition-all duration-300 ${
                    fn.score >= 90
                      ? 'bg-emerald-400'
                      : fn.score >= 78
                        ? 'bg-cyan-400'
                        : 'bg-amber-400'
                  }`}
                  style={{ width: `${fn.score}%` }}
                />
              </div>

              <div className="flex items-center justify-between text-[10.5px] font-mono tabular-nums">
                <span className={`font-semibold ${statusColor}`}>{fn.status}</span>
                <span className="text-slate-500">L{fn.maturityScale.toFixed(1)}</span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Balanced 2-Column Split: 6-Axis Radar Chart + Selected Function Evidence */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: Composite Score + 6-Axis NIST CSF 2.0 Radar */}
        <div className="lg:col-span-5 bg-slate-950 border border-slate-800 rounded-lg p-4 flex flex-col justify-between">
          <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <div className="text-xs font-semibold text-slate-200">
                Composite NIST CSF 2.0 Maturity
              </div>
              <div className="text-[11px] font-mono text-cyan-400 mt-0.5">
                {compositeTier.tierLabel}
              </div>
              <div className="text-[11px] font-mono text-slate-500 mt-0.5 tabular-nums">
                {firewalls.length} FW · {edrSensors.length} EDR · {telemetryEvents.length} Events ·{' '}
                {playbooks.length} Playbooks
              </div>
            </div>

            <div className="text-right font-mono">
              <div className="text-3xl font-bold tabular-nums text-emerald-400">
                {compositeScore}%
              </div>
              <div className="text-[11px] text-slate-400 tabular-nums">
                Level {compositeTier.maturityScale.toFixed(2)} / 4.0
              </div>
            </div>
          </div>

          <div className="h-64 w-full my-2">
            <ResponsiveContainer width="100%" height="100%">
              <RadarChart data={radarData} outerRadius="70%">
                <PolarGrid stroke="#1e293b" />
                <PolarAngleAxis
                  dataKey="fn"
                  tick={{ fill: '#cbd5e1', fontSize: 10.5, fontFamily: 'monospace' }}
                />
                <PolarRadiusAxis
                  angle={90}
                  domain={[0, 100]}
                  tick={{ fill: '#64748b', fontSize: 10 }}
                  tickCount={5}
                />
                <Radar
                  name="Target Baseline (90%)"
                  dataKey="Target"
                  stroke="#475569"
                  strokeDasharray="4 4"
                  fill="#334155"
                  fillOpacity={0.14}
                />
                <Radar
                  name="Live CSF 2.0 Maturity"
                  dataKey="Current"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  fill="#06b6d4"
                  fillOpacity={0.3}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '12px',
                    fontFamily: 'monospace',
                    color: '#f1f5f9',
                  }}
                  formatter={(value) => [`${value ?? 0}%`, '']}
                />
              </RadarChart>
            </ResponsiveContainer>
          </div>

          <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 pt-2 border-t border-slate-800">
            <span>Solid Cyan: Live Infrastructure</span>
            <span>Dashed Slate: 90% Target</span>
          </div>
        </div>

        {/* Right: Selected CSF 2.0 Function Drivers & Playbook Traceability */}
        <div className="lg:col-span-7 bg-slate-950 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <div className="text-[11px] font-mono text-cyan-400">
                  NIST CSF 2.0 · {selectedFn.name} ({selectedFn.id}) · {selectedFn.subcategories}
                </div>
                <h3 className="text-sm font-bold text-slate-100 mt-0.5">{selectedFn.tagline}</h3>
              </div>
              <div className="text-right font-mono">
                <div className="text-xl font-bold tabular-nums text-slate-100">
                  {selectedFn.score}%
                </div>
                <div className="text-[11px] text-slate-400">{selectedFn.tierLabel}</div>
              </div>
            </div>

            {/* Live Telemetry Drivers Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                    <th className="py-2 pr-3 font-medium">Telemetry / Playbook Driver</th>
                    <th className="py-2 pr-3 font-medium">Live Observed State</th>
                    <th className="py-2 pr-3 font-medium">Source</th>
                    <th className="py-2 text-right font-medium">Signal</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {selectedFn.telemetryDrivers.map((drv, idx) => (
                    <tr key={idx} className="hover:bg-slate-900/50">
                      <td className="py-2.5 pr-3 text-slate-200 font-medium">{drv.metric}</td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300 tabular-nums">
                        {drv.observed}
                      </td>
                      <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                        {drv.source}
                      </td>
                      <td className="py-2.5 text-right font-mono text-[11px] whitespace-nowrap">
                        {drv.impact === 'Positive' ? (
                          <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            <span>Aligned</span>
                          </span>
                        ) : drv.impact === 'Warning' ? (
                          <span className="inline-flex items-center gap-1 text-amber-400 font-semibold">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            <span>Monitor</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            <span>Gap</span>
                          </span>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            {/* Linked SOAR Playbooks */}
            <div className="space-y-1.5 pt-1">
              <div className="text-[11px] font-mono text-slate-400">
                Contributing SOAR Playbooks ({selectedFn.playbookLinks.length})
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] font-mono">
                {selectedFn.playbookLinks.slice(0, 4).map((pb, idx) => (
                  <div
                    key={idx}
                    className="bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5 text-slate-300 truncate"
                    title={pb}
                  >
                    {pb}
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="text-slate-400">
              Scores recalculate automatically on attack injection or SOAR remediation.
            </span>

            <div className="flex items-center gap-2">
              {selectedFn.id === 'RS' && onExecuteSoarRemediation && (
                <button
                  type="button"
                  onClick={onExecuteSoarRemediation}
                  className="px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs transition-colors whitespace-nowrap cursor-pointer"
                >
                  Execute SOAR Remediation
                </button>
              )}
              <button
                type="button"
                onClick={() => onNavigateTab(selectedFn.targetTab)}
                className="inline-flex items-center gap-1 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 font-mono text-xs transition-colors whitespace-nowrap cursor-pointer"
              >
                <span>{selectedFn.actionLabel}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
