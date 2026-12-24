import React, { useState, useMemo, useEffect, useRef } from 'react';
import {
  Bot,
  Sparkles,
  CheckCircle2,
  ShieldAlert,
  Terminal,
  Zap,
  ArrowRight,
  Layers,
  AlertCircle,
  ShieldCheck,
  Check,
  Download,
  Copy,
  FileJson,
  Flame,
  Clock,
  Lock,
  Server,
  ChevronDown,
  ClipboardList,
  Loader2,
  RefreshCw,
  Cloud,
  Ticket,
  Swords,
  Shield,
  Workflow,
  BarChart3,
  FileSpreadsheet,
  Crosshair,
  Search,
} from 'lucide-react';
import {
  AiAgentStatus,
  SoarPlaybook,
  IncidentAnalysisResult,
  TelemetryEvent,
  FirewallNode,
  EdrSensor,
} from '../types/security';
import { IncidentTimeline } from './IncidentTimeline';
import { SupportTicketingWorkbench } from './SupportTicketingWorkbench';
import { RedBluePurpleConsole } from './RedBluePurpleConsole';
import { LegalEvidenceExportButton } from './LegalEvidenceExportButton';
import { AutonomousSoarImpactForecastModal } from './AutonomousSoarImpactForecastModal';
import { ArtexPlaybookRepository } from './ArtexPlaybookRepository';
import { PlaybookWorkflowArchitect } from './PlaybookWorkflowArchitect';
import { PlaybookPerformanceTrendChart } from './PlaybookPerformanceTrendChart';
import { SocMonthlyExecutiveSummaryPanel } from './SocMonthlyExecutiveSummaryPanel';
import { DarktraceAiAnalystCard } from './DarktraceAiAnalystCard';
import { AutomatedSoarResponsePlaybookPanel } from './AutomatedSoarResponsePlaybookPanel';
import { AiAgentThreatHuntRuleEngine } from './AiAgentThreatHuntRuleEngine';
import {
  computeSoarEfficacyDataset,
  exportSoarEfficacyCsv,
  exportSoarEfficacyJson,
  PlaybookSeriesMeta,
  TrendWindow,
  TunedWorkflowEntry,
} from '../utils/soarEfficacyExport';
import { useI18n } from '../i18n/translations';
import { useFirebase } from '../context/FirebaseContext';

interface ShiftIncidentBriefing {
  briefingTitle: string;
  postureLevel: string;
  executiveSummary: string;
  activeIncidentBullets: string[];
  containmentBullets: string[];
  handoverActions: string[];
  watchListIndicators: string[];
  model: string;
  shiftWindow: string;
  audience: string;
  generatedAt: string;
}

interface AiAgentSoarCenterProps {
  agents: AiAgentStatus[];
  playbooks: SoarPlaybook[];
  activePlaybookId: string;
  onSelectPlaybook: (id: string) => void;
  onExecutePlaybookStep: (stepNumber: number) => void;
  onExecuteFullPlaybook: () => void;
  onRollbackStep: (stepNumber: number) => void;
  onGenerateCustomPlaybook: (scenario: string) => void;
  onDeployArchitectedPlaybook?: (playbook: SoarPlaybook) => void;
  isExecutingPlaybook: boolean;
  isAutonomousMode: boolean;
  onToggleAutonomousMode: () => void;
  latestAnalysis?: IncidentAnalysisResult | null;
  telemetryEvents?: TelemetryEvent[];
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  onQuarantineIp?: (ip: string) => void;
  onBlockPerimeterFirewall?: (entry: {
    indicator: string;
    severity: 'critical' | 'high' | 'medium';
    reason: string;
    sourceSystem: string;
  }) => void;
  seedHuntEvent?: TelemetryEvent | null;
  onClearSeedHuntEvent?: () => void;
  onEmitHuntTelemetryEvent?: (event: TelemetryEvent) => void;
}

export const AiAgentSoarCenter: React.FC<AiAgentSoarCenterProps> = ({
  agents,
  playbooks,
  activePlaybookId,
  onSelectPlaybook,
  onExecutePlaybookStep,
  onExecuteFullPlaybook,
  onRollbackStep,
  onGenerateCustomPlaybook,
  onDeployArchitectedPlaybook,
  isExecutingPlaybook,
  isAutonomousMode,
  onToggleAutonomousMode,
  latestAnalysis,
  telemetryEvents = [],
  firewalls = [],
  edrSensors = [],
  onQuarantineIp,
  onBlockPerimeterFirewall,
  seedHuntEvent,
  onClearSeedHuntEvent,
  onEmitHuntTelemetryEvent,
}) => {
  const { lang, t } = useI18n();
  const { user, signInWithGoogle, savedBriefings, saveIncidentBriefing, supportTickets } = useFirebase();
  const [soarTab, setSoarTab] = useState<'playbooks' | 'threat_hunt_engine' | 'workflow_architect' | 'artex_repository' | 'executive_summary' | 'incident_briefing' | 'forensic_summary' | 'timeline' | 'support_tickets' | 'red_purple_blue'>('playbooks');
  const [playbookDomainFilter, setPlaybookDomainFilter] = useState<string>('ALL');
  const [playbookSearchQuery, setPlaybookSearchQuery] = useState<string>('');

  useEffect(() => {
    if (seedHuntEvent) {
      setSoarTab('threat_hunt_engine');
    }
  }, [seedHuntEvent]);
  const [selectedAgentId, setSelectedAgentId] = useState<string>(agents[0]?.id ?? '');
  const [copiedJson, setCopiedJson] = useState(false);
  const [copiedCmdKey, setCopiedCmdKey] = useState<string | null>(null);
  const [downloadNotice, setDownloadNotice] = useState<string | null>(null);
  const [isEfficacyMenuOpen, setIsEfficacyMenuOpen] = useState(false);
  const [efficacyWindowRange, setEfficacyWindowRange] = useState<TrendWindow>('30D');
  const [tunedWorkflowsMap, setTunedWorkflowsMap] = useState<Record<string, TunedWorkflowEntry>>({});
  const [efficacyExportNotice, setEfficacyExportNotice] = useState<string | null>(null);
  const [efficacyExportReceipt, setEfficacyExportReceipt] = useState<{
    reportId: string;
    format: 'JSON' | 'CSV';
    windowRange: TrendWindow;
    filename: string;
    workflowCount: number;
    periodCount: number;
  } | null>(null);
  const efficacyMenuRef = useRef<HTMLDivElement | null>(null);
  const [impactForecastModal, setImpactForecastModal] = useState<{
    isOpen: boolean;
    scope: 'FULL_PLAYBOOK' | 'SINGLE_STEP';
    stepNumber?: number;
  }>({ isOpen: false, scope: 'FULL_PLAYBOOK' });

  useEffect(() => {
    if (!isEfficacyMenuOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      if (
        efficacyMenuRef.current &&
        !efficacyMenuRef.current.contains(event.target as Node)
      ) {
        setIsEfficacyMenuOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsEfficacyMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isEfficacyMenuOpen]);

  const handleTuneWorkflow = (meta: PlaybookSeriesMeta) => {
    const neededBoost = Math.max(6.5, Number((93.5 - meta.currentScore).toFixed(1)));
    setTunedWorkflowsMap((prev) => ({
      ...prev,
      [meta.playbookId]: {
        boostPct: neededBoost,
        tunedAtUtc: new Date().toISOString().slice(11, 19) + 'Z',
        note: 'Tuned: automated guardrail enabled & table sync parallelized',
      },
    }));
  };

  const headerEfficacyDataset = useMemo(
    () =>
      computeSoarEfficacyDataset({
        playbooks,
        telemetryEvents,
        firewalls,
        edrSensors,
        windowRange: efficacyWindowRange,
        tunedMap: tunedWorkflowsMap,
      }),
    [playbooks, telemetryEvents, firewalls, edrSensors, efficacyWindowRange, tunedWorkflowsMap]
  );

  const handleExportPipelineMetrics = (format: 'json' | 'csv') => {
    const result =
      format === 'json'
        ? exportSoarEfficacyJson(headerEfficacyDataset, {
            isAutonomousMode,
            activeFirewalls: firewalls.length,
            activeEdrSensors: edrSensors.length,
            tunedCount: Object.keys(tunedWorkflowsMap).length,
            agents,
          })
        : exportSoarEfficacyCsv(headerEfficacyDataset, {
            isAutonomousMode,
            agents,
          });
    setIsEfficacyMenuOpen(false);
    setEfficacyExportReceipt({
      reportId: result.reportId,
      format: format === 'json' ? 'JSON' : 'CSV',
      windowRange: efficacyWindowRange,
      filename: result.filename,
      workflowCount: result.workflowCount,
      periodCount: result.periodCount,
    });
    setEfficacyExportNotice(`Exported ${format.toUpperCase()} (${efficacyWindowRange})`);
    setTimeout(() => setEfficacyExportNotice(null), 3500);
  };

  const openFullPlaybookForecast = () => {
    setImpactForecastModal({ isOpen: true, scope: 'FULL_PLAYBOOK' });
  };

  const openStepForecast = (stepNumber: number) => {
    setImpactForecastModal({ isOpen: true, scope: 'SINGLE_STEP', stepNumber });
  };

  const handleSelectPlaybookWithForecast = (playbookId: string) => {
    onSelectPlaybook(playbookId);
    setImpactForecastModal({ isOpen: true, scope: 'FULL_PLAYBOOK' });
  };

  const handleConfirmForecastExecution = () => {
    if (impactForecastModal.scope === 'SINGLE_STEP' && impactForecastModal.stepNumber !== undefined) {
      onExecutePlaybookStep(impactForecastModal.stepNumber);
    } else {
      onExecuteFullPlaybook();
    }
  };

  const handleCopyCliCommand = (key: string, commandText: string) => {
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
    setCopiedCmdKey(key);
    setTimeout(() => {
      setCopiedCmdKey((prev) => (prev === key ? null : prev));
    }, 2000);
  };

  // Shift-Handover Incident Briefing Generator State (Gemini API)
  const [shiftWindow, setShiftWindow] = useState<string>('Night -> Day Shift Handover (07:00 UTC)');
  const [briefingAudience, setBriefingAudience] = useState<string>('Tier-2/3 SOC Analysts');
  const [briefing, setBriefing] = useState<ShiftIncidentBriefing | null>(null);
  const [isGeneratingBriefing, setIsGeneratingBriefing] = useState<boolean>(false);
  const [briefingError, setBriefingError] = useState<string | null>(null);
  const [copiedBriefing, setCopiedBriefing] = useState<boolean>(false);
  const [isSavingBriefing, setIsSavingBriefing] = useState<boolean>(false);
  const [savedBriefingNotice, setSavedBriefingNotice] = useState<string | null>(null);

  const handleSaveBriefingToFirestore = async () => {
    if (!briefing) return;
    setSavedBriefingNotice(null);
    setBriefingError(null);
    setIsSavingBriefing(true);
    try {
      const id = await saveIncidentBriefing({
        briefingTitle: briefing.briefingTitle,
        postureLevel: briefing.postureLevel,
        shiftWindow: briefing.shiftWindow,
        audience: briefing.audience,
        executiveSummary: briefing.executiveSummary,
        activeIncidentBullets: briefing.activeIncidentBullets,
        containmentBullets: briefing.containmentBullets,
        handoverActions: briefing.handoverActions,
        watchListIndicators: briefing.watchListIndicators,
        model: briefing.model,
      });
      setSavedBriefingNotice(`Persisted to Firebase Firestore (${id})`);
    } catch (err) {
      setBriefingError(err instanceof Error ? err.message : 'Unable to save briefing to Firestore.');
    } finally {
      setIsSavingBriefing(false);
    }
  };

  const activePlaybook = playbooks.find(p => p.playbookId === activePlaybookId) || playbooks[0];
  const selectedAgent = agents.find(a => a.id === selectedAgentId) || agents[0];
  const allCompleted = activePlaybook.steps.every(s => s.status === 'completed');

  // Build Comprehensive Forensic Dossier Structure
  const forensicDossier = useMemo(() => {
    const incidentId = latestAnalysis?.incidentId || 'INC-2026-8910';
    const timestamp = new Date().toISOString();

    const chainOfEvidence = [
      {
        evidenceId: 'EVD-001-SYNFLOOD',
        timestamp: '2026-11-09T06:48:12.140Z',
        sourceDevice: 'obsd-gw-edge-alpha (OpenBSD 7.6)',
        enforcementPoint: 'pflog0 interface, rule 14 [table <bruteforce>]',
        artifactHash: 'sha256:7f4c2e1b9a7d30f4e5c6a1b2d3e4f5a6b7c8d9e0f1a2b3c4d5e6f7a8b9c0d1e2',
        mitreTechnique: { id: 'T1498.001', name: 'Network Denial of Service: Direct Flood' },
        observedTelemetry: '142 syn/sec volumetric sweep breaching stateful rate limit (flags S/SA synproxy)',
        threatActorIp: '198.51.100.187',
        confidenceScore: 96.4,
        custodyChain: 'Captured directly from kernel ring buffer; cryptographically signed via HSM'
      },
      {
        evidenceId: 'EVD-002-MEMINJECT',
        timestamp: '2026-11-09T06:48:13.205Z',
        sourceDevice: 'lin-ebpf-nft-node01 (Linux Ubuntu 24.04 LTS)',
        enforcementPoint: 'eBPF LSM tracepoint sys_enter_memfd_create',
        artifactHash: 'sha256:3d9c104ab7f29e11c8d504a39b2e10fc77a98bc431d04f210ea89b2134c01ff9',
        mitreTechnique: { id: 'T1059.004', name: 'Command and Scripting Interpreter: Unix Shell / Anonymous Memory' },
        observedTelemetry: 'Anonymous memory execution without backing filesystem binary spawned from PID:49102 (/usr/bin/python3)',
        targetSocket: '198.51.100.187:8443 (Rogue external TLS egress)',
        confidenceScore: 94.8,
        custodyChain: 'eBPF ring buffer export verified with Capsicum syscall audit log'
      },
      {
        evidenceId: 'EVD-003-C2BEACON',
        timestamp: '2026-11-09T06:48:14.012Z',
        sourceDevice: 'fbsd-router-dummynet (FreeBSD 14.1-RELEASE)',
        enforcementPoint: 'ipfw rule 50 [dummynet pipe 1]',
        artifactHash: 'sha256:88a1b2c3d4e5f60718293a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2b3c4d',
        mitreTechnique: { id: 'T1071.001', name: 'Application Layer Protocol: Web Protocols / Jittered Beaconing' },
        observedTelemetry: 'Periodic outbound HTTPS handshakes with 15% pseudorandom jitter originating from internal DB cluster',
        targetHost: '198.51.100.187:443',
        confidenceScore: 92.1,
        custodyChain: 'FreeBSD audit(4) log record sealed and stored in /var/audit/secure'
      },
      {
        evidenceId: 'EVD-004-SCADA-MODBUS',
        timestamp: '2026-11-09T06:48:14.890Z',
        sourceDevice: 'tofino-ics-scada01 (Hirschmann Tofino Industrial Firewall)',
        enforcementPoint: 'DPI Modbus/TCP inspection filter',
        artifactHash: 'sha256:e1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b1c2d3e4f5a6b7c8d9e0f1a2',
        mitreTechnique: { id: 'T0855', name: 'Unauthorized Command Message: Modbus FC05 Write Single Coil' },
        observedTelemetry: 'Probing PLC register 104 with Force Single Coil override payload attempting reactor interlock bypass',
        targetAsset: 'PLC-Reactor-Cell-02 (Purdue Level 2)',
        confidenceScore: 98.2,
        custodyChain: 'Industrial optical diode transient buffer log signed via Dilithium-3'
      }
    ];

    const impactedAssets = [
      {
        assetName: 'gateway-edge-pf01',
        platform: 'OpenBSD 7.6',
        purdueLevel: 'Level 4 (Enterprise Perimeter)',
        ipAddress: '198.51.100.1',
        role: 'Border Stateful Gateway',
        compromiseState: 'DEFENDING / RATE_LIMITED',
        quarantineAction: 'Added source 198.51.100.187 to dynamic table <bruteforce> (State killed)',
        criticality: 'TIER_1_CRITICAL'
      },
      {
        assetName: 'lin-worker-node-09',
        platform: 'Linux Ubuntu 24.04',
        purdueLevel: 'Level 3 (Application DMZ)',
        ipAddress: '10.200.4.19',
        role: 'Kubernetes Worker Pod Node',
        compromiseState: 'QUARANTINED_ISOLATED',
        quarantineAction: 'Network stack shifted to VLAN 999; PID 49102 SIGKILL; memory snapshot preserved at /var/log/aegis_forensics/snap_49102.raw',
        criticality: 'TIER_2_HIGH'
      },
      {
        assetName: 'db-core-cluster-01.internal',
        platform: 'FreeBSD 14.1',
        purdueLevel: 'Level 3.5 (Core Operations)',
        ipAddress: '10.200.1.10',
        role: 'Production PostgreSQL Cluster',
        compromiseState: 'PROTECTED / EGRESS_SHAPED',
        quarantineAction: 'ipfw table 1 blackhole enforced; dummynet bandwidth shaped to 0 Kbit/s for external sockets',
        criticality: 'TIER_1_CRITICAL'
      },
      {
        assetName: 'scada-plc-reactor-02',
        platform: 'Siemens S7-1500 / Tofino',
        purdueLevel: 'Level 2 (Industrial Cell)',
        ipAddress: '10.240.12.14',
        role: 'Reactor Actuator Controller',
        compromiseState: 'AIR_GAP_LOCKED',
        quarantineAction: 'Tofino DPI blocked unauthorized Modbus FC05 write; safety interlock intact',
        criticality: 'MISSION_CRITICAL_PHYSICAL'
      }
    ];

    const remediationHistory = activePlaybook.steps.map((step, idx) => ({
      stepIndex: step.stepNumber,
      timestamp: `2026-11-09T06:48:${14 + idx}.100Z`,
      targetPlatform: step.targetPlatform,
      actionTitle: step.name,
      commandDispatched: step.command,
      executionStatus: step.status === 'completed' ? 'SUCCESS_VERIFIED' : 'PENDING_DISPATCH',
      exitCode: step.status === 'completed' ? 0 : null,
      enforcingAgent: 'AegisCore Autonomous SOAR Orchestrator',
      validationLog: step.logOutput || '[VERIFIED] Policy active in kernel state table.'
    }));

    return {
      forensicReportMeta: {
        reportId: `FORENSIC-DOSSIER-${incidentId}`,
        incidentId,
        classification: latestAnalysis?.threatClassification || 'Multi-Vector C2 Beaconing & Lateral Memory Injection',
        severity: latestAnalysis?.severity || 'CRITICAL',
        aiConfidenceScore: latestAnalysis?.confidenceScore || 94.6,
        generatedTimestamp: timestamp,
        custodyStandard: 'NIST SP 800-86 Guide to Integrating Forensic Techniques into Incident Response',
        regulatoryAlignment: ['CISA Incident Response Playbooks', 'IEC 62443-4-2', 'Executive Order 14028'],
        cryptographicSeal: 'SHA3-256:d8a9e104f981bc20a3e49102cf9a80e1290bb4310aef71a2b904d9e0f1a2b3c4'
      },
      predictiveAssessment: latestAnalysis?.predictiveBehaviorModel || {
        currentKillChainPhase: 'Phase 5: Command & Control Establishment',
        projectedNextPhase: 'Phase 6: Encrypted Exfiltration via Port 443',
        likelihoodOfProgression: 88.4,
        timeToProgressionWindow: '< 3 minutes 45 seconds',
        exfiltrationRisk: 'HIGH'
      },
      chainOfEvidence,
      impactedAssets,
      remediationHistory
    };
  }, [latestAnalysis, activePlaybook]);

  const jsonString = useMemo(() => {
    return JSON.stringify(forensicDossier, null, 2);
  }, [forensicDossier]);

  // Handle Download JSON
  const handleDownloadJson = () => {
    const blob = new Blob([jsonString], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegis_forensic_incident_${forensicDossier.forensicReportMeta.incidentId}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setDownloadNotice(`Downloaded forensic manifest: aegis_forensic_incident_${forensicDossier.forensicReportMeta.incidentId}.json`);
    setTimeout(() => setDownloadNotice(null), 4000);
  };

  const handleCopyJson = () => {
    navigator.clipboard.writeText(jsonString);
    setCopiedJson(true);
    setTimeout(() => setCopiedJson(false), 2000);
  };

  const handleGenerateBriefing = async () => {
    setIsGeneratingBriefing(true);
    setBriefingError(null);
    try {
      const response = await fetch('/api/gemini/incident-briefing', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          shiftWindow,
          audience: briefingAudience,
          language: lang,
          latestAnalysis,
          telemetryEvents: telemetryEvents.slice(0, 20),
          playbooks,
          agents,
          isAutonomousMode,
        }),
      });

      const payload = await response.json().catch(() => ({}));
      if (!response.ok) {
        throw new Error(
          typeof payload?.error === 'string' && payload.error.trim()
            ? payload.error
            : `Briefing generation failed (HTTP ${response.status}).`
        );
      }

      setBriefing(payload as ShiftIncidentBriefing);
    } catch (err) {
      setBriefingError(
        err instanceof Error ? err.message : 'Unable to reach the Gemini briefing service.'
      );
    } finally {
      setIsGeneratingBriefing(false);
    }
  };

  const formatBriefingMarkdown = (b: ShiftIncidentBriefing): string => {
    const lines = [
      `# ${b.briefingTitle}`,
      `- **Shift Window**: ${b.shiftWindow}`,
      `- **Audience**: ${b.audience}`,
      `- **SOC Posture**: ${b.postureLevel}`,
      `- **Generated**: ${new Date(b.generatedAt).toUTCString()} (${b.model})`,
      '',
      `## Executive Summary`,
      b.executiveSummary,
      '',
      `## Active SOC Incidents`,
      ...b.activeIncidentBullets.map((item) => `- ${item}`),
      '',
      `## Containment & SOAR Status`,
      ...b.containmentBullets.map((item) => `- ${item}`),
      '',
      `## Incoming Shift Priorities`,
      ...b.handoverActions.map((item, idx) => `${idx + 1}. ${item}`),
      '',
      `## Watchlist Indicators`,
      ...b.watchListIndicators.map((item) => `- ${item}`),
    ];
    return lines.join('\n');
  };

  const handleCopyBriefingMarkdown = () => {
    if (!briefing) return;
    navigator.clipboard.writeText(formatBriefingMarkdown(briefing));
    setCopiedBriefing(true);
    setTimeout(() => setCopiedBriefing(false), 2000);
  };

  const handleDownloadBriefingMarkdown = () => {
    if (!briefing) return;
    const md = formatBriefingMarkdown(briefing);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegis_shift_briefing_${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6 font-sans">
      {/* Header and Autonomous SOAR Mode Switch */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4">
        <div>
          <h1 className="text-xl font-bold text-slate-100 flex items-center gap-2">
            <Bot className="w-5 h-5 text-cyan-400" />
            AI Agents Fleet & Autonomous SOAR Response Center
          </h1>
          <p className="text-xs text-slate-400 mt-0.5">
            Predefined autonomous actions: quarantining affected hosts, updating firewall rules dynamically, and generating forensic evidence dossiers
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {/* Autonomous Zero-Touch Mode Toggle */}
          <div className="flex items-center gap-2 bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5">
            <span className="text-xs text-slate-300 font-medium font-mono">Zero-Touch SOAR:</span>
            <button
              type="button"
              onClick={onToggleAutonomousMode}
              className={`flex items-center gap-1.5 px-2.5 py-0.5 rounded text-xs font-mono font-bold transition-colors ${
                isAutonomousMode
                  ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {isAutonomousMode ? <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" /> : <ShieldAlert className="w-3.5 h-3.5 text-slate-500" />}
              {isAutonomousMode ? 'ENABLED (Zero Delay)' : 'SUPERVISED (Human-in-Loop)'}
            </button>
          </div>

          <LegalEvidenceExportButton
            sourceModule="AI Agent SOAR Center"
            latestAnalysis={latestAnalysis || null}
            telemetryEvents={telemetryEvents}
            playbooks={playbooks}
            activePlaybookId={activePlaybookId}
            agents={agents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            isAutonomousMode={isAutonomousMode}
            variant="primary"
          />

          {/* Dedicated JSON/CSV Export Button for Historical Automated Efficacy Scores & Pipeline Metrics */}
          <div ref={efficacyMenuRef} className="relative">
            <button
              type="button"
              data-testid="soar-export-efficacy-btn"
              onClick={() => setIsEfficacyMenuOpen((prev) => !prev)}
              aria-expanded={isEfficacyMenuOpen}
              aria-haspopup="menu"
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-mono font-semibold text-emerald-200 bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 rounded-lg transition-colors whitespace-nowrap shrink-0 cursor-pointer tabular-nums focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-emerald-400"
              title="Download historical automated efficacy scores and SOAR pipeline metrics in JSON or CSV format"
            >
              <Download className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>
                {efficacyExportNotice
                  ? efficacyExportNotice
                  : `Export Efficacy JSON / CSV (${efficacyWindowRange})`}
              </span>
              <ChevronDown
                className={`w-3.5 h-3.5 text-emerald-300 shrink-0 transition-transform duration-150 ${
                  isEfficacyMenuOpen ? 'rotate-180' : ''
                }`}
              />
            </button>

            {isEfficacyMenuOpen && (
              <div
                role="menu"
                aria-label="Export historical automated efficacy scores and pipeline metrics"
                className="absolute right-0 mt-1.5 w-80 rounded-xl bg-slate-950 border border-slate-700 shadow-2xl z-40 overflow-hidden font-mono text-xs"
              >
                <div className="p-3 border-b border-slate-800 space-y-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[11px] font-semibold text-slate-200">
                      Automated Efficacy &amp; Pipeline Metrics
                    </span>
                    <span className="text-[11px] text-cyan-300 font-bold tabular-nums">
                      {headerEfficacyDataset.avgEfficacy}% mean
                    </span>
                  </div>

                  {/* Historical Time-Range Selector */}
                  <div
                    className="grid grid-cols-4 gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800 text-[11px]"
                    role="group"
                    aria-label="Select historical export window"
                  >
                    {(['7D', '14D', '30D', '90D'] as const).map((win) => (
                      <button
                        key={win}
                        type="button"
                        onClick={() => setEfficacyWindowRange(win)}
                        className={`py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                          efficacyWindowRange === win
                            ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-700/80'
                            : 'text-slate-400 hover:text-slate-200 border border-transparent'
                        }`}
                      >
                        {win}
                      </button>
                    ))}
                  </div>

                  <div className="text-[10px] text-slate-400 flex items-center justify-between tabular-nums">
                    <span>
                      {headerEfficacyDataset.seriesMeta.length} workflows · {agents.length} AI agents
                      {Object.keys(tunedWorkflowsMap).length > 0
                        ? ` · ${Object.keys(tunedWorkflowsMap).length} tuned`
                        : ''}
                    </span>
                    <span>
                      {headerEfficacyDataset.chartData.length} periods · SLA ≥ {headerEfficacyDataset.slaTargetPct}%
                    </span>
                  </div>
                </div>

                <div className="py-1 divide-y divide-slate-800/70">
                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => handleExportPipelineMetrics('json')}
                    className="w-full px-3 py-2.5 text-left text-slate-200 hover:bg-slate-900 hover:text-cyan-300 flex items-center justify-between gap-2 transition-colors cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      <FileJson className="w-4 h-4 text-indigo-400 shrink-0" />
                      <span className="truncate">
                        <span className="block font-semibold">Download JSON Payload</span>
                        <span className="block text-[10px] text-slate-500">
                          Full series, agent telemetry &amp; MTTC metrics
                        </span>
                      </span>
                    </span>
                    <span className="text-[10px] text-indigo-300 shrink-0">.json</span>
                  </button>

                  <button
                    type="button"
                    role="menuitem"
                    onClick={() => handleExportPipelineMetrics('csv')}
                    className="w-full px-3 py-2.5 text-left text-slate-200 hover:bg-slate-900 hover:text-emerald-300 flex items-center justify-between gap-2 transition-colors cursor-pointer"
                  >
                    <span className="inline-flex items-center gap-2 min-w-0">
                      <FileSpreadsheet className="w-4 h-4 text-emerald-400 shrink-0" />
                      <span className="truncate">
                        <span className="block font-semibold">Download CSV Spreadsheet</span>
                        <span className="block text-[10px] text-slate-500">
                          Tabular efficacy history &amp; SLA deltas
                        </span>
                      </span>
                    </span>
                    <span className="text-[10px] text-emerald-300 shrink-0">.csv</span>
                  </button>
                </div>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={openFullPlaybookForecast}
            disabled={isExecutingPlaybook || allCompleted}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 active:bg-cyan-500 rounded-lg shadow-sm transition-colors disabled:opacity-50 whitespace-nowrap font-mono cursor-pointer"
          >
            <Zap className="w-3.5 h-3.5" />
            {isExecutingPlaybook ? 'Executing SOAR Engine...' : allCompleted ? 'Playbook Fully Enforced' : 'Forecast & Run Playbook'}
          </button>
        </div>
      </div>

      {efficacyExportReceipt && (
        <div
          role="status"
          className="bg-slate-900 border border-emerald-800/80 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono"
        >
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-300 tabular-nums">
            <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>SOAR Efficacy {efficacyExportReceipt.format} Exported</span>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span>
              Report ID: <strong className="text-slate-100">{efficacyExportReceipt.reportId}</strong>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span>
              Window: <strong className="text-cyan-300">{efficacyExportReceipt.windowRange}</strong>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span>
              Scope:{' '}
              <strong className="text-emerald-300">
                {efficacyExportReceipt.workflowCount} workflows × {efficacyExportReceipt.periodCount} periods
              </strong>
            </span>
          </div>
          <button
            type="button"
            onClick={() => setEfficacyExportReceipt(null)}
            className="text-slate-400 hover:text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Autonomous AI Agents Grid */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        {agents.map((agent) => {
          const isSelected = agent.id === selectedAgent.id;
          return (
            <div
              key={agent.id}
              onClick={() => setSelectedAgentId(agent.id)}
              className={`p-4 rounded-xl border transition-all cursor-pointer flex flex-col justify-between space-y-3 ${
                isSelected
                  ? 'bg-slate-850 border-cyan-500/60 shadow-md ring-1 ring-cyan-500/30'
                  : 'bg-slate-900 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div>
                <div className="flex items-center justify-between">
                  <span className="text-[10px] font-mono uppercase px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-cyan-400">
                    {agent.role}
                  </span>
                  <span className="text-[10px] font-mono text-emerald-400">
                    {agent.status.toUpperCase()}
                  </span>
                </div>

                <h3 className="text-sm font-bold text-slate-100 mt-2">{agent.name}</h3>
                <p className="text-xs text-slate-400 leading-relaxed mt-1 line-clamp-2">
                  {agent.lastAction}
                </p>
              </div>

              <div className="pt-2 border-t border-slate-800 text-xs font-mono space-y-1">
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span>Processed:</span>
                  <span className="text-slate-200 tabular-nums">{agent.eventsProcessed.toLocaleString()}</span>
                </div>
                <div className="flex items-center justify-between text-[11px] text-slate-400">
                  <span>Confidence:</span>
                  <span className="text-cyan-400 tabular-nums font-semibold">{agent.modelConfidence}%</span>
                </div>
              </div>
            </div>
          );
        })}
      </div>

      {/* Darktrace AI Analyst Integration Card: Threat Model Ingestion & Auto Perimeter Firewall Blocking */}
      <DarktraceAiAnalystCard
        firewalls={firewalls}
        isAutonomousMode={isAutonomousMode}
        onTriggerPerimeterBlock={(payload) => {
          if (onBlockPerimeterFirewall) {
            onBlockPerimeterFirewall({
              indicator: payload.indicator,
              severity: payload.severity,
              reason: `Darktrace AI Analyst [${payload.modelId}] (${payload.breachScore}%): ${payload.modelName}`,
              sourceSystem:
                payload.triggerMode === 'AUTO_RESPOND'
                  ? 'Darktrace AI Analyst RESPOND'
                  : 'Darktrace AI Analyst (Operator)',
            });
          } else {
            onQuarantineIp?.(payload.indicator);
          }
        }}
      />

      {/* SOAR Navigation View Mode Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-800 pb-3 text-xs font-mono">
        <button
          type="button"
          onClick={() => setSoarTab('playbooks')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 ${
            soarTab === 'playbooks'
              ? 'bg-cyan-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Layers className="w-4 h-4" />
          <span>Playbook Orchestration ({playbooks.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('threat_hunt_engine')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 cursor-pointer whitespace-nowrap ${
            soarTab === 'threat_hunt_engine'
              ? 'bg-amber-400 text-slate-950 shadow-sm font-bold'
              : 'text-amber-300 hover:text-amber-200 hover:bg-slate-900 border border-amber-800/50'
          }`}
        >
          <Crosshair className="w-4 h-4" />
          <span>AI Threat Hunt Rule Engine</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('workflow_architect')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 cursor-pointer whitespace-nowrap ${
            soarTab === 'workflow_architect'
              ? 'bg-cyan-400 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Workflow className="w-4 h-4" />
          <span>Workflow Architect</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('artex_repository')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 cursor-pointer whitespace-nowrap ${
            soarTab === 'artex_repository'
              ? 'bg-emerald-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Shield className="w-4 h-4" />
          <span>ARTEX Playbook Repository</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('executive_summary')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 cursor-pointer whitespace-nowrap ${
            soarTab === 'executive_summary'
              ? 'bg-cyan-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <BarChart3 className="w-4 h-4" />
          <span>Monthly Executive Summary</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('incident_briefing')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 ${
            soarTab === 'incident_briefing'
              ? 'bg-cyan-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <ClipboardList className="w-4 h-4" />
          <span>Incident Briefing</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('forensic_summary')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 ${
            soarTab === 'forensic_summary'
              ? 'bg-cyan-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <FileJson className="w-4 h-4" />
          <span>Automated Forensic Summary</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('timeline')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 ${
            soarTab === 'timeline'
              ? 'bg-cyan-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Clock className="w-4 h-4" />
          <span>Incident Timeline Spine</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('support_tickets')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 ${
            soarTab === 'support_tickets'
              ? 'bg-cyan-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Ticket className="w-4 h-4" />
          <span>Support Tickets &amp; PCAP ({supportTickets.length})</span>
        </button>

        <button
          type="button"
          onClick={() => setSoarTab('red_purple_blue')}
          className={`px-3.5 py-2 rounded-lg font-semibold transition-all flex items-center gap-2 ${
            soarTab === 'red_purple_blue'
              ? 'bg-purple-500 text-slate-950 shadow-sm font-bold'
              : 'text-slate-400 hover:text-slate-200 hover:bg-slate-900'
          }`}
        >
          <Swords className="w-4 h-4" />
          <span>Red / Purple / Blue Consoles</span>
        </button>
      </div>

      {/* TAB 0: AI AGENT AUTOMATED MULTI-OS THREAT-HUNTING RULE ENGINE */}
      {soarTab === 'threat_hunt_engine' && (
        <AiAgentThreatHuntRuleEngine
          agents={agents}
          telemetryEvents={telemetryEvents}
          firewalls={firewalls}
          edrSensors={edrSensors}
          isAutonomousMode={isAutonomousMode}
          seedEvent={seedHuntEvent}
          onClearSeedEvent={onClearSeedHuntEvent}
          onQuarantineIp={onQuarantineIp}
          onBlockPerimeterFirewall={onBlockPerimeterFirewall}
          onEmitHuntTelemetryEvent={onEmitHuntTelemetryEvent}
          onTriggerPlaybookExecution={openFullPlaybookForecast}
        />
      )}

      {/* TAB 1: PLAYBOOK ORCHESTRATION */}
      {soarTab === 'playbooks' && (
        <div className="space-y-6">
          {/* Automated Critical IOC -> eBPF XDP / OpenBSD PF -> Netcool / Splunk / CISO Assistant Playbook */}
          <AutomatedSoarResponsePlaybookPanel
            onBlockPerimeterFirewall={onBlockPerimeterFirewall}
            onQuarantineIp={onQuarantineIp}
          />

          {/* Featured Multi-OS Ransomware Containment Spotlight (PB-SOAR-13) */}
          {(() => {
            const ransomPb = playbooks.find((p) => p.playbookId === 'PB-SOAR-13');
            if (!ransomPb) return null;
            const completed = ransomPb.steps.filter((s) => s.status === 'completed').length;
            return (
              <div className="bg-slate-900 border border-rose-500/50 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
                <div className="space-y-1.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                    <span className="text-rose-300 font-bold">{ransomPb.playbookId}</span>
                    <span className="text-slate-500" aria-hidden="true">·</span>
                    <span className="text-slate-200 font-sans font-semibold">Featured Multi-OS Firewall Isolation</span>
                    <span className="text-slate-500" aria-hidden="true">·</span>
                    <span className="text-emerald-300 tabular-nums">{ransomPb.estimatedContainmentSeconds}s SLA</span>
                    <span className="text-slate-500" aria-hidden="true">·</span>
                    <span className="text-slate-300 tabular-nums">{completed}/{ransomPb.steps.length} Steps Enforced</span>
                  </div>
                  <h3 className="text-base font-bold text-white leading-snug">
                    {ransomPb.title}
                  </h3>
                  <p className="text-xs text-slate-300 max-w-3xl leading-relaxed">
                    Synchronizes automated containment across OpenBSD 7.8 PF, FreeBSD 15.0 IPFW, Linux nftables/eBPF XDP, Windows Defender WFP, macOS PF anchors, Palo Alto PAN-OS, VMware NSX-T DFW, and OpenZFS WORM snapshots.
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => onSelectPlaybook(ransomPb.playbookId)}
                    className="px-3.5 py-2 rounded-lg bg-slate-850 hover:bg-slate-800 border border-slate-700 text-slate-100 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
                  >
                    Inspect 8 Multi-OS Steps
                  </button>
                  <button
                    type="button"
                    disabled={isExecutingPlaybook}
                    onClick={() => handleSelectPlaybookWithForecast(ransomPb.playbookId)}
                    className="px-4 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 whitespace-nowrap"
                  >
                    <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                    <span>Forecast &amp; Run Isolation</span>
                  </button>
                </div>
              </div>
            );
          })()}

          {/* Automated Playbooks Selector (Expanded Catalog with Domain Filter & Search) */}
          {(() => {
            const domainFilters: Array<{ id: string; label: string; matches: (pb: SoarPlaybook) => boolean }> = [
              { id: 'ALL', label: 'All Domains', matches: () => true },
              {
                id: 'NETWORK_BGP',
                label: 'Perimeter & BGP/DNS',
                matches: (pb) => pb.scenarioType === 'syn_flood_ddos' || pb.scenarioType === 'dns_exfil_bgp',
              },
              {
                id: 'C2_RANSOM',
                label: 'C2 & Ransomware',
                matches: (pb) => pb.scenarioType === 'c2_beaconing' || pb.scenarioType === 'ransomware_lateral',
              },
              {
                id: 'PAM_NHI',
                label: 'PAM & Agentic NHI',
                matches: (pb) => pb.scenarioType === 'identity_pam_nhi',
              },
              {
                id: 'CLOUD_MICROSEG',
                label: 'NSX-T / Illumio / K8s',
                matches: (pb) => pb.scenarioType === 'cloud_k8s_microseg',
              },
              {
                id: 'HSM_FIRMWARE',
                label: 'HSM & Firmware',
                matches: (pb) => pb.scenarioType === 'hsm_pqc_crypto',
              },
              {
                id: 'CRA_NIS2',
                label: 'EU CRA & NIS2',
                matches: (pb) => pb.scenarioType === 'compliance_cra_nis2',
              },
            ];

            const domainLabelMap: Record<SoarPlaybook['scenarioType'], string> = {
              c2_beaconing: 'C2 & Exfiltration',
              syn_flood_ddos: 'Perimeter DDoS',
              ransomware_lateral: 'Ransomware Lateral',
              identity_pam_nhi: 'PAM & Agentic NHI',
              cloud_k8s_microseg: 'NSX-T / K8s Microseg',
              hsm_pqc_crypto: 'HSM & TPM Custody',
              dns_exfil_bgp: 'BGP / RPKI / DNS',
              compliance_cra_nis2: 'EU CRA / NIS2',
            };

            const activeFilterDef = domainFilters.find((f) => f.id === playbookDomainFilter) || domainFilters[0];
            const q = playbookSearchQuery.trim().toLowerCase();
            const filteredPlaybooks = playbooks.filter((pb) => {
              if (!activeFilterDef.matches(pb)) return false;
              if (!q) return true;
              const haystack = `${pb.playbookId} ${pb.title} ${pb.objective} ${pb.mitreCoverage.join(' ')} ${pb.steps
                .map((s) => s.targetPlatform)
                .join(' ')}`.toLowerCase();
              return haystack.includes(q);
            });

            return (
              <div className="space-y-3">
                <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
                  <div>
                    <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                      <Layers className="w-4 h-4 text-cyan-400" />
                      Automated Incident Response Playbooks (Multi-Firewall, PAM, Cloud &amp; Sovereign Custody)
                    </h2>
                    <p className="text-xs text-slate-400">
                      Each playbook orchestrates OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables, NSX-T, Illumio, CyberArk/WALLIX, Open-Source HSM (Nitrokey NetHSM / CrypTech), and EDR sensors
                    </p>
                  </div>
                  <div className="flex items-center gap-2.5 shrink-0">
                    <div className="relative">
                      <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2" />
                      <input
                        type="text"
                        value={playbookSearchQuery}
                        onChange={(e) => setPlaybookSearchQuery(e.target.value)}
                        placeholder="Filter ID, platform, MITRE..."
                        aria-label="Filter SOAR playbooks"
                        className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 w-52"
                      />
                    </div>
                    <span className="text-xs font-mono text-cyan-400 tabular-nums whitespace-nowrap">
                      {filteredPlaybooks.length}/{playbooks.length} Playbooks
                    </span>
                  </div>
                </div>

                {/* Domain Filter Bar */}
                <div
                  role="tablist"
                  aria-label="Filter SOAR playbooks by operational domain"
                  className="inline-flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs"
                >
                  {domainFilters.map((df) => {
                    const count = playbooks.filter(df.matches).length;
                    const isActive = playbookDomainFilter === df.id;
                    return (
                      <button
                        key={df.id}
                        type="button"
                        role="tab"
                        aria-selected={isActive}
                        onClick={() => setPlaybookDomainFilter(df.id)}
                        className={`px-2.5 py-1 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 flex items-center gap-1.5 ${
                          isActive
                            ? 'bg-slate-800 text-cyan-300 font-semibold'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        <span>{df.label}</span>
                        <span className="font-mono text-[10px] text-slate-500 tabular-nums">({count})</span>
                      </button>
                    );
                  })}
                </div>

                {filteredPlaybooks.length === 0 ? (
                  <div className="p-6 text-center rounded-xl bg-slate-900 border border-slate-800 space-y-2">
                    <p className="text-xs font-mono text-slate-400">
                      No SOAR playbooks match the current domain filter and search query.
                    </p>
                    <button
                      type="button"
                      onClick={() => {
                        setPlaybookDomainFilter('ALL');
                        setPlaybookSearchQuery('');
                      }}
                      className="px-3 py-1.5 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-cyan-300 font-semibold cursor-pointer"
                    >
                      Show All Playbooks
                    </button>
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
                    {filteredPlaybooks.map((pb) => {
                      const isSelected = pb.playbookId === activePlaybook.playbookId;
                      const stepCount = pb.steps.length;
                      const completedCount = pb.steps.filter((s) => s.status === 'completed').length;
                      const domainLabel = domainLabelMap[pb.scenarioType] || 'SOAR Automated';

                      return (
                        <div
                          key={pb.playbookId}
                          onClick={() => handleSelectPlaybookWithForecast(pb.playbookId)}
                          className={`p-4 rounded-xl border cursor-pointer transition-all flex flex-col justify-between space-y-3 ${
                            isSelected
                              ? 'bg-slate-850 border-cyan-500/80 shadow-md ring-1 ring-cyan-500/40'
                              : 'bg-slate-900 border-slate-800 hover:border-slate-700'
                          }`}
                        >
                          <div>
                            <div className="flex items-center justify-between gap-2 text-xs font-mono mb-1">
                              <div className="flex items-center gap-1.5 min-w-0">
                                <span className="text-cyan-400 font-bold shrink-0">{pb.playbookId}</span>
                                <span className="text-slate-600" aria-hidden="true">·</span>
                                <span className="text-emerald-300/90 font-sans font-medium truncate">{domainLabel}</span>
                              </div>
                              <span className="text-slate-400 tabular-nums shrink-0">&ge;{pb.autoExecuteOnScore}σ</span>
                            </div>
                            <h3 className="text-sm font-bold text-slate-100 leading-snug">{pb.title}</h3>
                            <p className="text-xs text-slate-400 mt-1 leading-relaxed line-clamp-2">
                              {pb.objective}
                            </p>
                          </div>

                          <div className="pt-2 border-t border-slate-800 text-xs font-mono flex items-center justify-between gap-2">
                            <span className="text-slate-400 truncate">
                              Steps: <strong className="text-slate-200 tabular-nums">{completedCount}/{stepCount}</strong>
                              <span className="mx-1.5 text-slate-600" aria-hidden="true">·</span>
                              <span className="text-slate-500">{pb.mitreCoverage.slice(0, 2).join(', ')}</span>
                            </span>
                            <span className="text-emerald-400 tabular-nums shrink-0">{pb.estimatedContainmentSeconds}s SLA</span>
                          </div>
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>
            );
          })()}

          {/* Active Selected Playbook Execution Stepper */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <div className="flex items-center gap-2.5">
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-300">
                    {activePlaybook.playbookId}
                  </span>
                  <h2 className="text-base font-bold text-slate-100">{activePlaybook.title}</h2>
                </div>
                <p className="text-xs text-slate-400 mt-1 max-w-3xl">
                  Trigger Criteria: <span className="text-slate-300 font-mono">{activePlaybook.triggerCondition}</span>
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2.5 text-xs font-mono text-slate-400 shrink-0">
                <div>
                  Status: <span className={allCompleted ? 'text-emerald-400 font-bold' : 'text-amber-400 font-bold'}>
                    {allCompleted ? 'All Steps Enforced' : 'Awaiting Full Execution'}
                  </span>
                </div>
                <button
                  type="button"
                  onClick={openFullPlaybookForecast}
                  className="inline-flex items-center gap-1 px-2.5 py-1 bg-slate-950 hover:bg-slate-800 border border-cyan-700/70 text-cyan-300 font-semibold rounded transition-colors cursor-pointer whitespace-nowrap"
                >
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>AI Impact Forecast</span>
                </button>
                <button
                  type="button"
                  onClick={openFullPlaybookForecast}
                  disabled={isExecutingPlaybook || allCompleted}
                  className="px-3 py-1 bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold rounded shadow-sm disabled:opacity-50 cursor-pointer whitespace-nowrap"
                >
                  Dispatch All Steps
                </button>
              </div>
            </div>

            {/* Playbook Steps Stepper */}
            <div className="space-y-3">
              {activePlaybook.steps.map((step) => {
                const isCompleted = step.status === 'completed';
                const isExecuting = step.status === 'executing';

                return (
                  <div
                    key={step.stepNumber}
                    className={`p-4 rounded-xl border transition-all ${
                      isCompleted
                        ? 'bg-slate-950 border-emerald-900/60'
                        : isExecuting
                          ? 'bg-slate-850 border-cyan-500/80 shadow-md ring-1 ring-cyan-500/30'
                          : 'bg-slate-950/70 border-slate-800'
                    }`}
                  >
                    <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
                      <div className="flex items-start gap-3">
                        <div className={`w-7 h-7 rounded-lg flex items-center justify-center text-xs font-bold font-mono shrink-0 mt-0.5 ${
                          isCompleted
                            ? 'bg-emerald-950 border border-emerald-800 text-emerald-400'
                            : 'bg-slate-900 border border-slate-800 text-slate-400'
                        }`}>
                          {step.stepNumber}
                        </div>

                        <div>
                          <div className="flex items-center gap-2">
                            <span className="text-xs font-mono uppercase px-2 py-0.2 rounded bg-slate-900 border border-slate-800 text-cyan-400">
                              {step.targetPlatform}
                            </span>
                            <span className="text-sm font-bold text-slate-100">{step.name}</span>
                          </div>
                          <div className="mt-1.5 flex flex-wrap items-center gap-2">
                            <div className="font-mono text-xs text-amber-300/90 bg-slate-950/90 px-2.5 py-1 rounded border border-slate-800 inline-block break-all">
                              $ {step.command}
                            </div>
                            <button
                              type="button"
                              onClick={() => handleCopyCliCommand(`pb-step-${step.stepNumber}`, step.command)}
                              title={t.incidentControls.copyToClipboard}
                              aria-label={`${t.incidentControls.copyToClipboard}: ${step.command}`}
                              className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-[10px] font-mono transition-colors cursor-pointer whitespace-nowrap ${
                                copiedCmdKey === `pb-step-${step.stepNumber}`
                                  ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                                  : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-300 hover:text-cyan-300'
                              }`}
                            >
                              {copiedCmdKey === `pb-step-${step.stepNumber}` ? (
                                <Check className="w-3 h-3 text-emerald-400" />
                              ) : (
                                <Copy className="w-3 h-3 text-cyan-400" />
                              )}
                              <span>
                                {copiedCmdKey === `pb-step-${step.stepNumber}`
                                  ? t.incidentControls.copied
                                  : t.incidentControls.copyToClipboard}
                              </span>
                            </button>
                          </div>
                        </div>
                      </div>

                      <div className="flex items-center gap-2 shrink-0 self-end sm:self-auto font-mono text-xs">
                        {isCompleted ? (
                          <div className="flex items-center gap-2">
                            <span className="text-emerald-400 flex items-center gap-1">
                              <CheckCircle2 className="w-4 h-4" />
                              <span>Enforced</span>
                            </span>
                            <button
                              type="button"
                              onClick={() => onRollbackStep(step.stepNumber)}
                              className="px-2.5 py-1 text-[11px] rounded bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-800 transition-colors"
                            >
                              Rollback
                            </button>
                          </div>
                        ) : (
                          <button
                            type="button"
                            onClick={() => openStepForecast(step.stepNumber)}
                            disabled={isExecutingPlaybook}
                            className="px-3 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 border border-slate-700 transition-colors disabled:opacity-50 cursor-pointer"
                          >
                            Forecast &amp; Execute Step
                          </button>
                        )}
                      </div>
                    </div>

                    {step.logOutput && (
                      <div className="mt-2.5 pt-2 border-t border-slate-850 font-mono text-xs text-slate-400 flex items-center gap-2">
                        <Terminal className="w-3.5 h-3.5 text-slate-500" />
                        <span className="text-[11px] text-slate-300">{step.logOutput}</span>
                      </div>
                    )}
                  </div>
                );
              })}
            </div>
          </div>

          {/* Playbook Performance Trend — Historical Automated Efficacy Score (Recharts) */}
          <PlaybookPerformanceTrendChart
            playbooks={playbooks}
            agents={agents}
            telemetryEvents={telemetryEvents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            activePlaybookId={activePlaybookId}
            isAutonomousMode={isAutonomousMode}
            windowRange={efficacyWindowRange}
            onWindowRangeChange={setEfficacyWindowRange}
            tunedMap={tunedWorkflowsMap}
            onTuneWorkflow={handleTuneWorkflow}
            onExportComplete={setEfficacyExportReceipt}
            onSelectPlaybook={onSelectPlaybook}
            onOpenWorkflowArchitect={() => setSoarTab('workflow_architect')}
          />

          {/* Embedded ARTEX Playbook Repository below Orchestrator */}
          <ArtexPlaybookRepository
            playbooks={playbooks}
            activePlaybookId={activePlaybookId}
            telemetryEvents={telemetryEvents}
            firewalls={firewalls}
            edrSensors={edrSensors}
            isExecutingPlaybook={isExecutingPlaybook}
            onSelectPlaybookInOrchestrator={(id) => {
              onSelectPlaybook(id);
              setSoarTab('playbooks');
            }}
            onSelectPlaybookWithForecast={handleSelectPlaybookWithForecast}
            onGenerateCustomPlaybook={onGenerateCustomPlaybook}
          />
        </div>
      )}

      {/* DEDICATED TAB: DRAG-AND-DROP PLAYBOOK WORKFLOW ARCHITECT */}
      {soarTab === 'workflow_architect' && (
        <PlaybookWorkflowArchitect
          onDeployPlaybook={(newPb) => {
            if (onDeployArchitectedPlaybook) {
              onDeployArchitectedPlaybook(newPb);
            } else {
              onGenerateCustomPlaybook(newPb.title);
            }
            setSoarTab('playbooks');
          }}
        />
      )}

      {/* DEDICATED TAB: ARTEX PLAYBOOK REPOSITORY */}
      {soarTab === 'artex_repository' && (
        <ArtexPlaybookRepository
          playbooks={playbooks}
          activePlaybookId={activePlaybookId}
          telemetryEvents={telemetryEvents}
          firewalls={firewalls}
          edrSensors={edrSensors}
          isExecutingPlaybook={isExecutingPlaybook}
          onSelectPlaybookInOrchestrator={(id) => {
            onSelectPlaybook(id);
            setSoarTab('playbooks');
          }}
          onSelectPlaybookWithForecast={handleSelectPlaybookWithForecast}
          onGenerateCustomPlaybook={(scenario) => {
            onGenerateCustomPlaybook(scenario);
            setSoarTab('playbooks');
          }}
        />
      )}

      {/* DEDICATED TAB: AUTOMATED SOC MONTHLY EXECUTIVE SUMMARY */}
      {soarTab === 'executive_summary' && (
        <SocMonthlyExecutiveSummaryPanel
          telemetryEvents={telemetryEvents}
          firewalls={firewalls}
          edrSensors={edrSensors}
          playbooks={playbooks}
          aiAgents={agents}
        />
      )}

      {/* TAB 2: AUTOMATED FORENSIC SUMMARY (PARSED JSON DOSSIER) */}
      {soarTab === 'forensic_summary' && (
        <div className="space-y-5">
          {/* Top Dossier Header Card */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-3 border-b border-slate-800">
              <div>
                <div className="flex items-center gap-2">
                  <span className="p-1.5 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400">
                    <FileJson className="w-5 h-5 animate-pulse" />
                  </span>
                  <div>
                    <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
                      <span>Automated Forensic Summary & Evidence Manifest</span>
                      <span className="text-xs font-mono px-2 py-0.5 rounded bg-red-950 text-red-300 border border-red-800 font-bold uppercase">
                        {forensicDossier.forensicReportMeta.incidentId}
                      </span>
                    </h2>
                    <p className="text-xs text-slate-400 mt-0.5">
                      Synthesized post-incident chain of custody, cryptographic evidence hashes, affected enclave devices, and remediation execution logs.
                    </p>
                  </div>
                </div>
              </div>

              {/* Action Buttons: Legal Evidence Export PDF, Download JSON & Copy */}
              <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
                <LegalEvidenceExportButton
                  sourceModule="AI Agent SOAR Center"
                  latestAnalysis={latestAnalysis || null}
                  telemetryEvents={telemetryEvents}
                  playbooks={playbooks}
                  activePlaybookId={activePlaybookId}
                  agents={agents}
                  firewalls={firewalls}
                  edrSensors={edrSensors}
                  isAutonomousMode={isAutonomousMode}
                  variant="secondary"
                />

                <button
                  type="button"
                  onClick={handleCopyJson}
                  className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors flex items-center gap-1.5"
                >
                  {copiedJson ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5 text-slate-400" />}
                  <span>{copiedJson ? 'Copied JSON' : 'Copy JSON'}</span>
                </button>

                <button
                  type="button"
                  onClick={handleDownloadJson}
                  className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 active:bg-cyan-500 text-slate-950 font-bold transition-all shadow-sm flex items-center gap-1.5"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Forensic JSON</span>
                </button>
              </div>
            </div>

            {downloadNotice && (
              <div className="p-2.5 rounded-lg bg-emerald-950/80 border border-emerald-700 text-emerald-200 text-xs font-mono flex items-center gap-2 animate-fadeIn">
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>{downloadNotice}</span>
              </div>
            )}

            {/* Forensic Dossier Meta Ribbon */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 text-[11px] block">Classification:</span>
                <strong className="text-slate-100">{forensicDossier.forensicReportMeta.classification}</strong>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 text-[11px] block">Severity & Confidence:</span>
                <strong className="text-red-400">{forensicDossier.forensicReportMeta.severity} ({forensicDossier.forensicReportMeta.aiConfidenceScore}%)</strong>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 text-[11px] block">Custody Standard:</span>
                <strong className="text-cyan-300">NIST SP 800-86 Compliant</strong>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-400 text-[11px] block">Cryptographic Seal:</span>
                <strong className="text-purple-300 truncate block" title={forensicDossier.forensicReportMeta.cryptographicSeal}>
                  {forensicDossier.forensicReportMeta.cryptographicSeal.substring(0, 24)}...
                </strong>
              </div>
            </div>
          </div>

          {/* Section 1: Full Chain of Evidence */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <span>1. Verified Chain of Evidence ({forensicDossier.chainOfEvidence.length} Artifacts)</span>
              </h3>
              <span className="text-xs font-mono text-slate-400">Cryptographically Sealed Artifacts</span>
            </div>

            <div className="space-y-3">
              {forensicDossier.chainOfEvidence.map(evd => (
                <div key={evd.evidenceId} className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2 font-mono text-xs">
                  <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-1">
                    <div className="flex items-center gap-2">
                      <span className="text-cyan-400 font-bold">{evd.evidenceId}</span>
                      <span className="text-slate-500">·</span>
                      <span className="text-slate-300 font-semibold">{evd.sourceDevice}</span>
                    </div>
                    <span className="text-slate-400 text-[11px]">{evd.timestamp}</span>
                  </div>

                  <div className="text-slate-200 font-sans text-xs">
                    {evd.observedTelemetry}
                  </div>

                  <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px] pt-1 border-t border-slate-900">
                    <div>
                      <span className="text-slate-500 block">MITRE Technique:</span>
                      <span className="text-purple-300">{evd.mitreTechnique.id} - {evd.mitreTechnique.name}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">Enforcement Hook:</span>
                      <span className="text-cyan-300">{evd.enforcementPoint}</span>
                    </div>
                    <div className="sm:col-span-2">
                      <span className="text-slate-500 block">Artifact Hash:</span>
                      <span className="text-slate-400 font-mono text-[10px] truncate block">{evd.artifactHash}</span>
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Section 2: Impacted Assets & Containment State */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Server className="w-4 h-4 text-amber-400" />
                <span>2. Impacted Enclave Assets ({forensicDossier.impactedAssets.length} Devices)</span>
              </h3>
              <span className="text-xs font-mono text-slate-400">Purdue Model Tiers 1–4</span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left font-mono text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[11px]">
                    <th className="p-2.5">Asset Hostname</th>
                    <th className="p-2.5">Purdue Tier</th>
                    <th className="p-2.5">IP Address</th>
                    <th className="p-2.5">Compromise State</th>
                    <th className="p-2.5">Containment Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-850">
                  {forensicDossier.impactedAssets.map((asset, idx) => (
                    <tr key={idx} className="hover:bg-slate-850/50 transition-colors">
                      <td className="p-2.5 font-bold text-slate-200">
                        {asset.assetName}
                        <span className="block text-[10px] text-slate-500 font-normal">{asset.platform}</span>
                      </td>
                      <td className="p-2.5 text-slate-300">{asset.purdueLevel}</td>
                      <td className="p-2.5 text-amber-300">{asset.ipAddress}</td>
                      <td className="p-2.5">
                        <span className={`px-2 py-0.5 rounded text-[10px] font-bold border ${
                          asset.compromiseState.includes('QUARANTINED')
                            ? 'bg-red-950 text-red-300 border-red-800'
                            : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                        }`}>
                          {asset.compromiseState}
                        </span>
                      </td>
                      <td className="p-2.5 text-slate-400 text-[11px] max-w-xs truncate" title={asset.quarantineAction}>
                        {asset.quarantineAction}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Section 3: Remediation History */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <CheckCircle2 className="w-4 h-4 text-emerald-400" />
                <span>3. Remediation Execution History ({forensicDossier.remediationHistory.length} Steps)</span>
              </h3>
              <span className="text-xs font-mono text-emerald-400">All Exit Codes Verified (rc=0)</span>
            </div>

            <div className="space-y-2">
              {forensicDossier.remediationHistory.map(rem => (
                <div key={rem.stepIndex} className="p-3 rounded-lg bg-slate-950 border border-slate-800 font-mono text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div className="space-y-1">
                    <div className="flex items-center gap-2">
                      <span className="px-1.5 py-0.2 rounded bg-slate-900 text-cyan-400 font-bold text-[10px] border border-slate-800">
                        STEP {rem.stepIndex}
                      </span>
                      <span className="text-slate-400 text-[11px]">{rem.timestamp}</span>
                      <span className="text-slate-200 font-bold">{rem.actionTitle}</span>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <code className="text-amber-300/90 text-[11px] break-all">
                        $ {rem.commandDispatched}
                      </code>
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    <button
                      type="button"
                      onClick={() => handleCopyCliCommand(`rem-hist-${rem.stepIndex}`, rem.commandDispatched)}
                      title={t.incidentControls.copyToClipboard}
                      aria-label={`${t.incidentControls.copyToClipboard}: ${rem.commandDispatched}`}
                      className={`inline-flex items-center gap-1 px-2 py-1 rounded border text-[10px] font-mono transition-colors cursor-pointer whitespace-nowrap ${
                        copiedCmdKey === `rem-hist-${rem.stepIndex}`
                          ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                          : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-300 hover:text-cyan-300'
                      }`}
                    >
                      {copiedCmdKey === `rem-hist-${rem.stepIndex}` ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3 text-cyan-400" />
                      )}
                      <span>
                        {copiedCmdKey === `rem-hist-${rem.stepIndex}`
                          ? t.incidentControls.copied
                          : t.incidentControls.copyToClipboard}
                      </span>
                    </button>
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                      {rem.executionStatus}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Section 4: Interactive Syntax-Highlighted JSON Output */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3 font-mono text-xs">
            <div className="flex items-center justify-between pb-2 border-b border-slate-800">
              <span className="font-bold text-slate-200 flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <span>Raw Forensic JSON Structure Output</span>
              </span>
              <button
                type="button"
                onClick={handleCopyJson}
                className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
              >
                {copiedJson ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
                <span>{copiedJson ? 'Copied' : 'Copy Payload'}</span>
              </button>
            </div>

            <pre className="p-4 rounded-xl bg-slate-950 border border-slate-800/90 text-slate-300 overflow-x-auto text-[11px] leading-relaxed max-h-80 select-all font-mono">
              {jsonString}
            </pre>
          </div>
        </div>
      )}

      {/* TAB 2: GEMINI SHIFT-HANDOVER INCIDENT BRIEFING GENERATOR */}
      {soarTab === 'incident_briefing' && (
        <div className="space-y-5">
          {/* Controls & Shift Parameters */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <ClipboardList className="w-4 h-4 text-cyan-400" />
                  <span>SOC Shift-Handover Incident Briefing Generator</span>
                </h2>
                <p className="text-xs text-slate-400 mt-1">
                  Synthesizes active correlated incidents ({latestAnalysis?.incidentId || 'live stream'}), SOAR playbook state, and recent critical telemetry into concise bullet points for shift-handover meetings via Gemini API.
                </p>
              </div>

              <button
                type="button"
                onClick={() => void handleGenerateBriefing()}
                disabled={isGeneratingBriefing}
                className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50 whitespace-nowrap shrink-0 cursor-pointer"
              >
                {isGeneratingBriefing ? (
                  <Loader2 className="w-4 h-4 animate-spin" />
                ) : (
                  <Sparkles className="w-4 h-4" />
                )}
                <span>
                  {isGeneratingBriefing
                    ? 'Generating Handover Briefing...'
                    : briefing
                    ? 'Regenerate Shift Briefing'
                    : 'Generate Shift Briefing'}
                </span>
              </button>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-3 border-t border-slate-800 text-xs">
              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Shift Handover Window
                </label>
                <select
                  value={shiftWindow}
                  onChange={(e) => setShiftWindow(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 focus:outline-none focus:border-cyan-500/60"
                >
                  <option value="Night -> Day Shift Handover (07:00 UTC)">
                    Night -&gt; Day Shift (07:00 UTC)
                  </option>
                  <option value="Day -> Swing Shift Handover (15:00 UTC)">
                    Day -&gt; Swing Shift (15:00 UTC)
                  </option>
                  <option value="Swing -> Night Shift Handover (23:00 UTC)">
                    Swing -&gt; Night Shift (23:00 UTC)
                  </option>
                </select>
              </div>

              <div>
                <label className="block text-[11px] font-mono text-slate-400 mb-1">
                  Briefing Audience
                </label>
                <select
                  value={briefingAudience}
                  onChange={(e) => setBriefingAudience(e.target.value)}
                  className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-slate-200 focus:outline-none focus:border-cyan-500/60"
                >
                  <option value="Tier-2/3 SOC Analysts">Tier-2/3 SOC Analysts</option>
                  <option value="CISO & Executive Incident Command">
                    CISO &amp; Executive Incident Command
                  </option>
                  <option value="DORA / NIS2 Regulatory Escalation">
                    DORA / NIS2 Regulatory Escalation
                  </option>
                </select>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 flex flex-col justify-center font-mono">
                <span className="text-[10px] uppercase tracking-wider text-slate-500">
                  Live Telemetry Context
                </span>
                <span className="text-xs text-slate-200 mt-0.5 tabular-nums">
                  {latestAnalysis ? latestAnalysis.incidentId : 'No active incident'} ·{' '}
                  {telemetryEvents.slice(0, 20).length} recent events · {playbooks.length} playbooks
                </span>
              </div>
            </div>
          </div>

          {/* Error Display (Honest upstream propagation) */}
          {briefingError && (
            <div className="p-4 rounded-xl bg-rose-950/35 border border-rose-800/70 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="flex items-start gap-2.5 text-xs text-rose-200">
                <AlertCircle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                <div>
                  <p className="font-semibold text-rose-100">
                    Unable to generate Gemini shift briefing
                  </p>
                  <p className="text-rose-200/90 mt-0.5">{briefingError}</p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => void handleGenerateBriefing()}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 border border-rose-700/70 text-xs font-medium text-rose-200 hover:text-white shrink-0"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Retry</span>
              </button>
            </div>
          )}

          {/* Generated Briefing Document */}
          {briefing ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
              {/* Top Title + Posture + Export Actions */}
              <div className="flex flex-col md:flex-row md:items-start justify-between gap-4 pb-4 border-b border-slate-800">
                <div className="space-y-1.5">
                  <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono">
                    <span
                      className={`font-bold uppercase ${
                        briefing.postureLevel === 'CRITICAL'
                          ? 'text-rose-400'
                          : briefing.postureLevel === 'ELEVATED'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      POSTURE: {briefing.postureLevel}
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-400">{briefing.shiftWindow}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-500">
                      {new Date(briefing.generatedAt).toLocaleTimeString()} · {briefing.model}
                    </span>
                  </div>
                  <h3 className="text-base font-bold text-slate-100">
                    {briefing.briefingTitle}
                  </h3>
                  <p className="text-xs text-slate-300 leading-relaxed max-w-3xl">
                    {briefing.executiveSummary}
                  </p>
                </div>

                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  {user ? (
                    <button
                      type="button"
                      disabled={isSavingBriefing}
                      onClick={() => void handleSaveBriefingToFirestore()}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950/50 hover:bg-emerald-950 border border-emerald-700/70 text-xs font-medium text-emerald-300 transition-colors disabled:opacity-50"
                    >
                      <Cloud className="w-3.5 h-3.5" />
                      <span>{isSavingBriefing ? 'Saving...' : 'Save to Firestore'}</span>
                    </button>
                  ) : (
                    <button
                      type="button"
                      onClick={() => void signInWithGoogle()}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-cyan-300 transition-colors"
                    >
                      <Cloud className="w-3.5 h-3.5" />
                      <span>Sign in to Persist</span>
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={handleCopyBriefingMarkdown}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 transition-colors"
                  >
                    {copiedBriefing ? (
                      <Check className="w-3.5 h-3.5 text-emerald-400" />
                    ) : (
                      <Copy className="w-3.5 h-3.5 text-cyan-400" />
                    )}
                    <span>{copiedBriefing ? 'Copied Markdown' : 'Copy Brief'}</span>
                  </button>
                  <button
                    type="button"
                    onClick={handleDownloadBriefingMarkdown}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-200 transition-colors"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Download .md</span>
                  </button>
                </div>
              </div>

              {savedBriefingNotice && (
                <div className="p-2.5 rounded-lg bg-emerald-950/35 border border-emerald-800/70 text-emerald-300 text-xs font-mono flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>{savedBriefingNotice}</span>
                </div>
              )}

              {/* Structured Shift-Handover Bullet Grid */}
              <div className="grid grid-cols-1 lg:grid-cols-3 gap-5">
                <div className="bg-slate-950/70 border border-slate-800/90 rounded-lg p-4 space-y-3">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-rose-300 flex items-center gap-2">
                    <Flame className="w-3.5 h-3.5 text-rose-400" />
                    <span>Active SOC Incidents</span>
                  </h4>
                  <ul className="space-y-2 text-xs text-slate-200 leading-relaxed list-disc pl-4 marker:text-rose-400">
                    {briefing.activeIncidentBullets.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                </div>

                <div className="bg-slate-950/70 border border-slate-800/90 rounded-lg p-4 space-y-3">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-emerald-300 flex items-center gap-2">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Containment &amp; SOAR Status</span>
                  </h4>
                  <ul className="space-y-2 text-xs text-slate-200 leading-relaxed list-disc pl-4 marker:text-emerald-400">
                    {briefing.containmentBullets.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ul>
                </div>

                <div className="bg-slate-950/70 border border-slate-800/90 rounded-lg p-4 space-y-3">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-cyan-300 flex items-center gap-2">
                    <ArrowRight className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Incoming Shift Priorities</span>
                  </h4>
                  <ol className="space-y-2 text-xs text-slate-200 leading-relaxed list-decimal pl-4 marker:text-cyan-400 marker:font-mono">
                    {briefing.handoverActions.map((item, idx) => (
                      <li key={idx}>{item}</li>
                    ))}
                  </ol>
                </div>
              </div>

              {/* Watchlist Indicators with Optional Quick-Quarantine */}
              {briefing.watchListIndicators.length > 0 && (
                <div className="pt-4 border-t border-slate-800 space-y-2.5">
                  <h4 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-400">
                    Watchlist Indicators (IoCs, Hosts &amp; MITRE Techniques)
                  </h4>
                  <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2">
                    {briefing.watchListIndicators.map((indicator, idx) => {
                      const ipMatch = indicator.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
                      return (
                        <div
                          key={idx}
                          className="flex items-center justify-between gap-2 px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200"
                        >
                          <span className="truncate" title={indicator}>
                            {indicator}
                          </span>
                          {ipMatch && onQuarantineIp && (
                            <button
                              type="button"
                              onClick={() => onQuarantineIp(ipMatch[0])}
                              className="text-[10px] font-semibold text-rose-300 hover:text-rose-200 shrink-0 underline underline-offset-2"
                            >
                              Block {ipMatch[0]}
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>
          ) : (
            !isGeneratingBriefing &&
            !briefingError && (
              <div className="bg-slate-900/60 border border-dashed border-slate-800 rounded-xl p-10 text-center space-y-3">
                <ClipboardList className="w-8 h-8 text-cyan-400/70 mx-auto" />
                <div className="space-y-1 max-w-md mx-auto">
                  <p className="text-sm font-semibold text-slate-200">
                    Ready to compile shift-handover briefing
                  </p>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    Select your handover window and audience above, then click{' '}
                    <span className="text-cyan-300 font-medium">Generate Shift Briefing</span> to
                    summarize active incidents, SOAR containment steps, and next-shift priorities.
                  </p>
                </div>
              </div>
            )
          )}

          {/* Persisted Shift Briefings Archive (Firestore) */}
          {user && savedBriefings.length > 0 && (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-slate-200 font-bold flex items-center gap-2">
                  <Cloud className="w-4 h-4 text-emerald-400" />
                  <span>Saved Shift-Handover Briefings in Firestore ({savedBriefings.length})</span>
                </span>
                <span className="text-slate-500">Click to load into viewer</span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {savedBriefings.slice(0, 6).map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() =>
                      setBriefing({
                        briefingTitle: item.briefingTitle,
                        postureLevel: item.postureLevel,
                        executiveSummary: item.executiveSummary,
                        activeIncidentBullets: item.activeIncidentBullets,
                        containmentBullets: item.containmentBullets,
                        handoverActions: item.handoverActions,
                        watchListIndicators: item.watchListIndicators,
                        model: item.model,
                        shiftWindow: item.shiftWindow,
                        audience: item.audience,
                        generatedAt: item.createdAtLabel,
                      })
                    }
                    className="p-3 rounded-lg bg-slate-950 hover:bg-slate-800/80 border border-slate-800 text-left space-y-1 transition-colors"
                  >
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                      <span className="text-cyan-300 font-semibold truncate">{item.briefingTitle}</span>
                      <span className="text-slate-500 shrink-0">{item.postureLevel}</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400">
                      {item.shiftWindow} · {item.createdAtLabel}
                    </div>
                  </button>
                ))}
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: CHRONOLOGICAL INCIDENT TIMELINE */}
      {soarTab === 'timeline' && (
        <div className="space-y-4">
          <IncidentTimeline
            telemetryEvents={telemetryEvents}
            latestAnalysis={latestAnalysis}
            onQuarantineIp={onQuarantineIp}
          />
        </div>
      )}

      {/* TAB 5: ALL-LEVEL SUPPORT TICKETING & WIRESHARK / eBPF TRACEABILITY */}
      {soarTab === 'support_tickets' && (
        <SupportTicketingWorkbench
          telemetryEvents={telemetryEvents}
          latestAnalysis={latestAnalysis}
          onQuarantineIp={onQuarantineIp}
        />
      )}

      {/* TAB 6: TRI-TEAM RED / PURPLE / BLUE CYBER OPERATIONS CONSOLES */}
      {soarTab === 'red_purple_blue' && <RedBluePurpleConsole />}

      {/* Autonomous SOAR Impact Forecast Modal (Pre-Execution AI Blast Radius Prediction) */}
      <AutonomousSoarImpactForecastModal
        isOpen={impactForecastModal.isOpen}
        onClose={() => setImpactForecastModal((prev) => ({ ...prev, isOpen: false }))}
        playbook={activePlaybook}
        executionScope={impactForecastModal.scope}
        targetStepNumber={impactForecastModal.stepNumber}
        firewalls={firewalls}
        edrSensors={edrSensors}
        latestAnalysis={latestAnalysis}
        isAutonomousMode={isAutonomousMode}
        isExecutingPlaybook={isExecutingPlaybook}
        onConfirmExecute={handleConfirmForecastExecution}
      />
    </div>
  );
};
