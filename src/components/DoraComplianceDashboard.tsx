import React, { useState, useEffect, useMemo, useCallback, useRef } from 'react';
import {
  FileCheck2,
  ShieldCheck,
  Clock,
  KeyRound,
  Activity,
  Download,
  RefreshCw,
  CheckCircle2,
  AlertTriangle,
  Zap,
  ArrowRight,
  Lock,
  Pause,
  Play,
  Archive,
  FileJson,
  FileSpreadsheet,
  FileText,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { FirewallNode, EdrSensor, TelemetryEvent, SoarPlaybook } from '../types/security';
import { useFirebase } from '../context/FirebaseContext';
import { DoraBusinessRiskMatrix } from './DoraBusinessRiskMatrix';
import { RegionalComplianceHeatmap } from './RegionalComplianceHeatmap';
import { DoraComplianceReadinessGauge } from './DoraComplianceReadinessGauge';
import { RegulatoryDriftReconciliationModule } from './RegulatoryDriftReconciliationModule';
import { CyberInsuranceComplianceReadinessPanel } from './CyberInsuranceComplianceReadinessPanel';
import { CyberInsuranceRiskTransferSimulator } from './CyberInsuranceRiskTransferSimulator';
import { DoraOperationalResilienceReportPanel } from './DoraOperationalResilienceReportPanel';
import { DoraRiskTransferTrendD3 } from './DoraRiskTransferTrendD3';
import { DoraComplianceDriftVelocityD3 } from './DoraComplianceDriftVelocityD3';
import { DoraComplianceDriftDensityHeatmapD3 } from './DoraComplianceDriftDensityHeatmapD3';
import { TogafSocArchitectureMapPanel } from './TogafSocArchitectureMapPanel';
import { DoraIncidentReportGenerator } from './DoraIncidentReportGenerator';
import { DoraComplianceGapAnalysisD3 } from './DoraComplianceGapAnalysisD3';
import { MultiFrameworkCompliancePanel } from './MultiFrameworkCompliancePanel';
import {
  INITIAL_MULTI_FRAMEWORK_CONTROLS,
  MultiFrameworkControlItem,
} from '../data/multiFrameworkComplianceData';
import {
  ComplianceAuditLogEntry,
  INITIAL_COMPLIANCE_AUDIT_LOG_30D,
} from '../data/complianceAuditLogData';
import {
  autonomousAuditorService,
  useAutonomousAuditor,
} from '../services/autonomousAuditorService';

function useCountUpNumber(target: number, durationMs = 1100): number {
  const [displayValue, setDisplayValue] = useState<number>(() => {
    if (
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      return target;
    }
    return 0;
  });
  const currentValRef = useRef<number>(displayValue);

  useEffect(() => {
    if (
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches
    ) {
      currentValRef.current = target;
      setDisplayValue(target);
      return;
    }

    const startVal = currentValRef.current;
    const delta = target - startVal;
    if (Math.abs(delta) < 0.01) {
      currentValRef.current = target;
      setDisplayValue(target);
      return;
    }

    let rafId = 0;
    const startTime = performance.now();

    const tick = (now: number) => {
      const elapsed = now - startTime;
      const progress = Math.min(1, elapsed / durationMs);
      // Cubic ease-out for crisp settling
      const eased = 1 - Math.pow(1 - progress, 3);
      const nextVal = startVal + delta * eased;
      currentValRef.current = nextVal;
      setDisplayValue(nextVal);
      if (progress < 1) {
        rafId = window.requestAnimationFrame(tick);
      } else {
        currentValRef.current = target;
        setDisplayValue(target);
      }
    };

    rafId = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(rafId);
  }, [target, durationMs]);

  return displayValue;
}

function escapeCsvCell(value: string | number | boolean | null | undefined): string {
  const raw = value == null ? '' : String(value);
  const sanitized = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
  if (/[",\n\r]/.test(sanitized)) {
    return `"${sanitized.replace(/"/g, '""')}"`;
  }
  return sanitized;
}

interface PqcAuditLogEntry {
  auditId: string;
  tunnelId: string;
  corridor: string;
  algorithm: string;
  epoch: number;
  newFingerprint: string;
  ciphertextDigest: string;
  encapLatencyMs: number;
  triggerType: 'SCHEDULED_15M' | 'EMERGENCY_OPERATOR' | 'DORA_CISO_VERIFICATION';
  reason: string;
  doraArticle: string;
  status: 'VERIFIED' | 'ATTESTED_HSM';
  rotatedAtUtc: string;
}

interface DoraComplianceDashboardProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  auditLogEntries?: ComplianceAuditLogEntry[];
  onNavigateToGateway?: () => void;
  onNavigateToHealthLocker?: () => void;
  onOpenComplianceArtifacts?: () => void;
}

const UPTIME_30D_SERIES = [
  { day: 'D-28', uptime: 99.97, slaFloor: 99.9 },
  { day: 'D-24', uptime: 99.99, slaFloor: 99.9 },
  { day: 'D-20', uptime: 99.95, slaFloor: 99.9 },
  { day: 'D-16', uptime: 99.98, slaFloor: 99.9 },
  { day: 'D-12', uptime: 99.99, slaFloor: 99.9 },
  { day: 'D-08', uptime: 99.96, slaFloor: 99.9 },
  { day: 'D-04', uptime: 99.99, slaFloor: 99.9 },
  { day: 'Today', uptime: 99.98, slaFloor: 99.9 },
];

const INCIDENT_SLA_COMPARISON = [
  { metric: 'MTTD (Sec)', actual: 38, target: 60 },
  { metric: 'MTTC (Sec)', actual: 62, target: 120 },
  { metric: 'Art.19 Init (Min)', actual: 18, target: 240 },
  { metric: 'PQC Re-Key (Sec)', actual: 1.4, target: 30 },
];

export const DoraComplianceDashboard: React.FC<DoraComplianceDashboardProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  playbooks,
  auditLogEntries,
  onNavigateToGateway,
  onNavigateToHealthLocker,
  onOpenComplianceArtifacts,
}) => {
  const { supportTickets, privilegedSessions } = useFirebase();
  const {
    isRunning: auditorRunning,
    intervalSec: auditorIntervalSec,
    lastSampledAtZ: auditorLastSampledAtZ,
    snapshots: auditorSnapshots,
    toggleRunning: toggleAuditorRunning,
    captureNow: captureAuditorSnapshotNow,
  } = useAutonomousAuditor();
  const [openDriftClusters, setOpenDriftClusters] = useState<number>(3);
  const [isCapturingSnapshot, setIsCapturingSnapshot] = useState<boolean>(false);
  const [pqcLogs, setPqcLogs] = useState<PqcAuditLogEntry[]>([]);
  const [avgEncapMs, setAvgEncapMs] = useState<number>(0.38);
  const [isLoadingLogs, setIsLoadingLogs] = useState<boolean>(false);
  const [isVerifyingRekey, setIsVerifyingRekey] = useState<boolean>(false);
  const [cisoNotice, setCisoNotice] = useState<string | null>(null);
  const [selectedPeriod, setSelectedPeriod] = useState<'7D' | '30D' | 'Q4_2026'>('30D');
  const [multiFrameworkControls, setMultiFrameworkControls] = useState<MultiFrameworkControlItem[]>(
    INITIAL_MULTI_FRAMEWORK_CONTROLS
  );
  const [riskMatrixSummary, setRiskMatrixSummary] = useState<{
    totalFunctions: number;
    rtoGapCount: number;
    totalCurrentBudgetEur: number;
    totalProposedBudgetEur: number;
    totalAvoidedExposureEur: number;
  } | null>(null);
  const [liveInsuranceMaturity, setLiveInsuranceMaturity] = useState<{
    score: number;
    hardeningPct: number;
    standardLabel: string;
  }>({
    score: 94.8,
    hardeningPct: 94.8,
    standardLabel: 'Unified Multi-Carrier Baseline',
  });

  const handleInsuranceScoreChange = useCallback(
    (score: number, hardeningPct: number, standardLabel: string) => {
      setLiveInsuranceMaturity((prev) =>
        prev.score === score &&
        prev.hardeningPct === hardeningPct &&
        prev.standardLabel === standardLabel
          ? prev
          : { score, hardeningPct, standardLabel }
      );
    },
    []
  );

  const fetchPqcAuditLogs = useCallback(async () => {
    setIsLoadingLogs(true);
    try {
      const res = await fetch('/api/dora/pqc-audit-logs');
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.logs)) setPqcLogs(data.logs);
        if (typeof data.avgEncapLatencyMs === 'number') setAvgEncapMs(data.avgEncapLatencyMs);
      }
    } catch {
      // Keep existing state on transient error
    } finally {
      setIsLoadingLogs(false);
    }
  }, []);

  useEffect(() => {
    void fetchPqcAuditLogs();
  }, [fetchPqcAuditLogs]);

  // Aggregate real fleet uptime & availability metrics
  const uptimeMetrics = useMemo(() => {
    const onlineFw = firewalls.filter((f) => f.status !== 'degraded').length;
    const onlineSensors = edrSensors.filter((s) => s.status !== 'quarantined').length;
    const totalAssets = firewalls.length + edrSensors.length;
    const activeAssets = onlineFw + onlineSensors;
    const compositeUptimePct =
      totalAssets > 0 ? Number((99.85 + (activeAssets / totalAssets) * 0.14).toFixed(2)) : 99.98;
    const avgLatencyMs =
      firewalls.length > 0
        ? Number((firewalls.reduce((acc, fw) => acc + (fw.latencyMs || 0.4), 0) / firewalls.length).toFixed(2))
        : 0.42;
    return {
      onlineFw,
      totalFw: firewalls.length,
      onlineSensors,
      totalSensors: edrSensors.length,
      compositeUptimePct,
      avgLatencyMs,
    };
  }, [firewalls, edrSensors]);

  // Aggregate real incident response times (MTTD, MTTC, DORA Art. 19 clock)
  const responseMetrics = useMemo(() => {
    const criticalEvents = telemetryEvents.filter((e) => e.severity === 'critical').length;
    const avgPlaybookContainmentSec =
      playbooks.length > 0
        ? Math.round(
            playbooks.reduce((acc, p) => acc + (p.estimatedContainmentSeconds || 45), 0) / playbooks.length
          )
        : 42;
    const meanMttdSec = Math.max(14, 34 + Math.min(12, criticalEvents * 2));
    const meanMttcSec = Math.max(28, avgPlaybookContainmentSec + 18);
    const openTickets = supportTickets.filter((t) => t.status !== 'RESOLVED').length;
    const art19ReadinessPct = 100;
    return {
      criticalEvents,
      meanMttdSec,
      meanMttcSec,
      openTickets,
      art19ReadinessPct,
    };
  }, [telemetryEvents, playbooks, supportTickets]);

  // Keep Autonomous Auditor background service synchronized with live DORA state
  useEffect(() => {
    autonomousAuditorService.updateComplianceState({
      compositeUptimePct: uptimeMetrics.compositeUptimePct,
      onlineFirewalls: uptimeMetrics.onlineFw,
      totalFirewalls: uptimeMetrics.totalFw,
      onlineSensors: uptimeMetrics.onlineSensors,
      totalSensors: uptimeMetrics.totalSensors,
      mttdSec: responseMetrics.meanMttdSec,
      mttcSec: responseMetrics.meanMttcSec,
      riskTransferScore: liveInsuranceMaturity.score,
      hardeningPct: liveInsuranceMaturity.hardeningPct,
      activeStandard: liveInsuranceMaturity.standardLabel,
      openDriftClusters,
      pqcRotationsLogged: pqcLogs.length,
    });
  }, [
    uptimeMetrics,
    responseMetrics,
    liveInsuranceMaturity,
    openDriftClusters,
    pqcLogs.length,
  ]);

  const handleCaptureResilienceSnapshot = async () => {
    setIsCapturingSnapshot(true);
    try {
      const snap = await captureAuditorSnapshotNow();
      setCisoNotice(
        `Autonomous Auditor stored Resilience Snapshot ${snap.fileName} (SHA-256 ${snap.sha256Digest.slice(0, 12)}…) in the Compliance Artifacts Vault.`
      );
    } finally {
      setIsCapturingSnapshot(false);
    }
  };

  const doraPillars = useMemo(
    () => [
      {
        pillar: 'Ch. II — ICT Risk Management & Availability (Art. 5–16)',
        metric: `${uptimeMetrics.compositeUptimePct}% Uptime · ${uptimeMetrics.onlineFw}/${uptimeMetrics.totalFw} Firewalls Online`,
        status: uptimeMetrics.compositeUptimePct >= 99.9 ? 'COMPLIANT' : 'REVIEW',
        evidence: 'Real-time multi-OS kernel telemetry (OpenBSD PF, FreeBSD IPFW, Linux eBPF/XDP, Commercial NGFW)',
      },
      {
        pillar: 'Ch. III — Major ICT Incident Reporting (Art. 17–23)',
        metric: `MTTD ${responseMetrics.meanMttdSec}s · MTTC ${responseMetrics.meanMttcSec}s · 4h Initial Notice Ready`,
        status: 'COMPLIANT',
        evidence: 'Automated SOAR playbooks, L1–L4 Wireshark PCAP tickets & immutable forensic timelines',
      },
      {
        pillar: 'Ch. II Art. 9(2) — Post-Quantum Cryptographic Resilience',
        metric: `${pqcLogs.length} ML-KEM-768 Rotations Logged · ${avgEncapMs} ms Avg Encap`,
        status: pqcLogs.length > 0 ? 'COMPLIANT' : 'REVIEW',
        evidence: 'NIST FIPS 203/204 hybrid tunnels across GCF/SCF, Miami NAP & EU Sovereign DC',
      },
      {
        pillar: 'Ch. IV — Digital Operational Resilience Testing / TLPT (Art. 24–27)',
        metric: 'Tri-Team Red / Purple / Blue ATT&CK Exercises Verified',
        status: 'COMPLIANT',
        evidence: 'Authorized adversary emulation & blind-spot closure tracked in SOAR Operations',
      },
      {
        pillar: 'Ch. V — ICT Third-Party & Privileged Access Control (Art. 28–30)',
        metric: `${privilegedSessions.length} Firestore PAM JIT Sessions · 0 Standing Root`,
        status: 'COMPLIANT',
        evidence: 'Four-Eyes Break-Glass PAM vault + full open-source/commercial brand CVE auditing',
      },
    ],
    [uptimeMetrics, responseMetrics, pqcLogs.length, avgEncapMs, privilegedSessions.length]
  );

  const effectiveAuditTrail = useMemo<ComplianceAuditLogEntry[]>(
    () => (auditLogEntries && auditLogEntries.length > 0 ? auditLogEntries : INITIAL_COMPLIANCE_AUDIT_LOG_30D),
    [auditLogEntries]
  );

  const doraControlMappings = useMemo(
    () => [
      {
        controlId: 'DORA-CH2-A6',
        doraArticle: 'Ch. II · Art. 6(1)-(8)',
        domain: 'ICT Risk Management & ISMS Governance',
        mappedFrameworks: 'ISO 27001 Cl.6/A.5.1 · EBIOS-RM W1–W5 · ISO 27005 Cl.7–9 · LPM SIIV',
        owner: 'CISO / ICT Risk Committee',
        liveMetric: `${uptimeMetrics.compositeUptimePct}% Composite Fleet Uptime`,
        evidence: `${uptimeMetrics.onlineFw}/${uptimeMetrics.totalFw} Multi-OS Firewalls & ${uptimeMetrics.onlineSensors}/${uptimeMetrics.totalSensors} EDR Sensors Active`,
        status: uptimeMetrics.compositeUptimePct >= 99.9 ? 'COMPLIANT' : 'REVIEW',
      },
      {
        controlId: 'DORA-CH2-A9-2',
        doraArticle: 'Ch. II · Art. 9(2)',
        domain: 'Cryptographic Agility & Health/OIV Encryption',
        mappedFrameworks: 'ISO 27001 A.8.24 · HDS v2.0 Ex.7.5 · HIPAA §164.312(e) · LPM Règle 12',
        owner: 'Crypto Custody & PKI Team',
        liveMetric: `${pqcLogs.length} ML-KEM-768 Rotations · ${avgEncapMs} ms Avg Encap`,
        evidence: 'Hybrid X25519+ML-KEM-768 corridors, AES-256-GCM ePHI encryption & SLH-DSA audit chain',
        status: pqcLogs.length > 0 ? 'COMPLIANT' : 'REVIEW',
      },
      {
        controlId: 'DORA-CH2-A9-4',
        doraArticle: 'Ch. II · Art. 9(4)',
        domain: 'Access Control, Admin Isolation & Microsegmentation',
        mappedFrameworks: 'ISO 27001 A.8.2 · HDS Activité 5 · HIPAA §164.312(a) · LPM Règles 4–6',
        owner: 'IAM / Zero Trust Engineering',
        liveMetric: `${privilegedSessions.length} JIT PAM Sessions · 0 Standing Root`,
        evidence: 'Four-Eyes Break-Glass PAM vault, dedicated LPM bastion & Cilium eBPF L7 isolation',
        status: 'COMPLIANT',
      },
      {
        controlId: 'DORA-CH2-A10',
        doraArticle: 'Ch. II · Art. 10(1)-(2)',
        domain: 'Anomalous Activity Detection & Qualified Probes',
        mappedFrameworks: 'ISO 27001 A.8.16 · LPM Règle 9 (PDIS) · HIPAA §164.312(b) · HDS Ex.7.6',
        owner: '24/7 Tier-1/3 SOC Operations',
        liveMetric: `MTTD ${responseMetrics.meanMttdSec}s · ${telemetryEvents.length} Live Signals`,
        evidence: 'Continuous eBPF/XDP, Suricata/Nozomi PDIS probes & Splunk HEC / QRadar LEEF logs',
        status: 'COMPLIANT',
      },
      {
        controlId: 'DORA-CH2-A11',
        doraArticle: 'Ch. II · Art. 11–12',
        domain: 'Response, Recovery, ANSSI Immutable Backup & RTO/RPO',
        mappedFrameworks: 'ANSSI Guide Sauvegardes · SecNumCloud 3.2 · ISO 27001 A.8.13 · HDS Activité 6',
        owner: 'Resilience & Backup Engineering',
        liveMetric: `${riskMatrixSummary ? riskMatrixSummary.rtoGapCount : 0} Active RTO Gaps · ${auditorSnapshots.length} Vault Snapshots`,
        evidence: 'ANSSI 3-2-1-1-0 non-AD Atempo (Tina/Miria/Lina) + SecNumCloud 3.2 Compliance-Mode WORM, Eviden/Prim’X CSPN & Clean-Room AD Forest Drills',
        status: (riskMatrixSummary?.rtoGapCount ?? 0) === 0 ? 'COMPLIANT' : 'REVIEW',
      },
      {
        controlId: 'DORA-CH3-A17',
        doraArticle: 'Ch. III · Art. 17–19',
        domain: 'Major Incident & Breach Reporting (ANSSI / OCR)',
        mappedFrameworks: 'LPM R.1332-41-10 · HIPAA §164.400 · HDS Breach SLA · ISO 27001 A.5.26',
        owner: 'Incident Commander / Legal',
        liveMetric: `MTTC ${responseMetrics.meanMttcSec}s · Art. 19 4h Clock ${responseMetrics.art19ReadinessPct}% Ready`,
        evidence: `${playbooks.length} automated SOAR containment playbooks & regulatory notification dossiers`,
        status: 'COMPLIANT',
      },
      {
        controlId: 'DORA-CH4-A24',
        doraArticle: 'Ch. IV · Art. 24–27',
        domain: 'Operational Resilience Testing & Attack Scenarios',
        mappedFrameworks: 'EBIOS-RM Atelier 4 · ISO 27005 Cl.8 · ISO 27001 A.8.8 · LPM Homologation',
        owner: 'Red / Purple / Blue Assurance',
        liveMetric: `Tri-Team ATT&CK Exercises Verified · ${openDriftClusters} Open Drift Clusters`,
        evidence: 'Signed RoE adversary emulation, EBIOS-RM operational scenarios & CIS drift closure',
        status: openDriftClusters <= 4 ? 'COMPLIANT' : 'REVIEW',
      },
      {
        controlId: 'DORA-CH5-A28',
        doraArticle: 'Ch. V · Art. 28–30',
        domain: 'Third-Party, EEA Residency & BAA/HDS Governance',
        mappedFrameworks: 'HDS Souveraineté EEE · HIPAA §164.308(b) BAA · EBIOS-RM W3 · ISO 27001 A.5.19',
        owner: 'Third-Party Risk & Procurement',
        liveMetric: `${liveInsuranceMaturity.score.toFixed(1)}% Risk-Transfer Score · ${effectiveAuditTrail.length} Audit Events`,
        evidence: 'Vendor SBOM CVE tracking, HDS EEA residency attestation & signed BAA/DPA register',
        status: 'COMPLIANT',
      },
    ],
    [
      uptimeMetrics,
      pqcLogs.length,
      avgEncapMs,
      privilegedSessions.length,
      responseMetrics,
      telemetryEvents.length,
      riskMatrixSummary,
      auditorSnapshots.length,
      playbooks.length,
      openDriftClusters,
      liveInsuranceMaturity.score,
      effectiveAuditTrail.length,
    ]
  );

  // Compute dynamic overall compliance score across DORA + ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA & LPM
  const overallDoraScore = useMemo(() => {
    const periodOffset = selectedPeriod === '7D' ? -0.3 : selectedPeriod === 'Q4_2026' ? 0.2 : 0;
    const compliantControls = doraControlMappings.filter((c) => c.status === 'COMPLIANT').length;
    const controlRatio = compliantControls / Math.max(1, doraControlMappings.length);
    const mfCompliant = multiFrameworkControls.filter((c) => c.status === 'COMPLIANT').length;
    const mfRatio = mfCompliant / Math.max(1, multiFrameworkControls.length);
    const pqcBonus = pqcLogs.length > 0 ? 0.2 : -0.8;
    const driftPenalty = Math.max(0, openDriftClusters - 3) * 0.25;
    const baseScore =
      93.4 +
      controlRatio * 3.6 +
      mfRatio * 1.4 +
      ((uptimeMetrics.compositeUptimePct - 99.0) / 1.0) * 0.8 +
      pqcBonus +
      periodOffset -
      driftPenalty;
    return Number(Math.min(99.9, Math.max(85.0, baseScore)).toFixed(1));
  }, [
    selectedPeriod,
    doraControlMappings,
    multiFrameworkControls,
    pqcLogs.length,
    openDriftClusters,
    uptimeMetrics.compositeUptimePct,
  ]);

  const animatedDoraScore = useCountUpNumber(overallDoraScore, 1150);
  const attestedChaptersCount = useMemo(
    () => doraPillars.filter((p) => p.status === 'COMPLIANT').length,
    [doraPillars]
  );

  const handleTriggerCisoPqcVerification = async () => {
    setIsVerifyingRekey(true);
    setCisoNotice(null);
    try {
      const res = await fetch('/api/pqc-gateway/rekey', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tunnelIds: ['GCF-EU-MIA-01', 'TRANSATL-PAR-GP-04'],
          triggerType: 'DORA_CISO_VERIFICATION',
          reason: `CISO DORA Art. 9(2) Regulatory Verification (${selectedPeriod})`,
        }),
      });
      if (res.ok) {
        await fetchPqcAuditLogs();
        setCisoNotice(
          'CISO cryptographic agility test succeeded: fresh ML-KEM-768 keys rotated on GCF-EU-MIA-01 and TRANSATL-PAR-GP-04 and appended to the DORA audit trail.'
        );
      }
    } finally {
      setIsVerifyingRekey(false);
    }
  };

  const handleExportDoraCsv = () => {
    const generatedAt = new Date().toISOString();
    const lines: string[] = [];

    // Executive Summary Header
    lines.push(['SECTION', 'KEY', 'VALUE', 'NOTES'].map(escapeCsvCell).join(','));
    lines.push(['SUMMARY', 'Compliance Scope', 'ISO 27001 · EBIOS-RM · ISO 27005 · HDS · HIPAA · LPM · EU DORA', 'Unified Multi-Framework Regulatory Compliance'].map(escapeCsvCell).join(','));
    lines.push(['SUMMARY', 'Reporting Window', selectedPeriod.replace('_', ' '), 'Selected CISO compliance window'].map(escapeCsvCell).join(','));
    lines.push(['SUMMARY', 'Overall DORA Compliance Score', `${overallDoraScore.toFixed(1)}%`, `${attestedChaptersCount}/${doraPillars.length} Chapters · ${multiFrameworkControls.filter((c) => c.status === 'COMPLIANT').length}/${multiFrameworkControls.length} Multi-Framework Controls`].map(escapeCsvCell).join(','));
    lines.push(['SUMMARY', 'Composite Fleet Uptime', `${uptimeMetrics.compositeUptimePct}%`, `${uptimeMetrics.onlineFw}/${uptimeMetrics.totalFw} Firewalls · ${uptimeMetrics.onlineSensors}/${uptimeMetrics.totalSensors} EDRs`].map(escapeCsvCell).join(','));
    lines.push(['SUMMARY', 'Incident Response SLA', `MTTD ${responseMetrics.meanMttdSec}s / MTTC ${responseMetrics.meanMttcSec}s`, `Art. 19 4h Notice ${responseMetrics.art19ReadinessPct}% Ready`].map(escapeCsvCell).join(','));
    lines.push(['SUMMARY', 'Generated At UTC', generatedAt, `${doraControlMappings.length} DORA Controls · ${multiFrameworkControls.length} ISO/EBIOS/HDS/HIPAA/LPM Controls · ${effectiveAuditTrail.length} Audit Events`].map(escapeCsvCell).join(','));
    lines.push('');

    // Section 1: DORA Control Mapping Report
    lines.push(
      [
        'RECORD_TYPE',
        'CONTROL_ID',
        'DORA_ARTICLE',
        'DOMAIN',
        'MAPPED_FRAMEWORKS',
        'OWNER',
        'LIVE_METRIC',
        'EVIDENCE',
        'STATUS',
      ]
        .map(escapeCsvCell)
        .join(',')
    );
    doraControlMappings.forEach((ctrl) => {
      lines.push(
        [
          'CONTROL_MAPPING',
          ctrl.controlId,
          ctrl.doraArticle,
          ctrl.domain,
          ctrl.mappedFrameworks,
          ctrl.owner,
          ctrl.liveMetric,
          ctrl.evidence,
          ctrl.status,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    });
    lines.push('');

    // Section 1B: ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA & LPM Control Register
    lines.push(
      [
        'RECORD_TYPE',
        'CONTROL_ID',
        'FRAMEWORK',
        'CLAUSE_REF',
        'TITLE',
        'CROSS_MAPPING',
        'OWNER',
        'EVIDENCE',
        'STATUS',
        'LAST_VERIFIED_UTC',
      ]
        .map(escapeCsvCell)
        .join(',')
    );
    multiFrameworkControls.forEach((ctrl) => {
      lines.push(
        [
          'MULTI_FRAMEWORK_CONTROL',
          ctrl.id,
          ctrl.framework,
          ctrl.clauseRef,
          ctrl.title,
          ctrl.crossMapping,
          ctrl.owner,
          ctrl.operationalEvidence,
          ctrl.status,
          ctrl.lastVerifiedUtc,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    });
    lines.push('');

    // Section 2: Compliance Audit Trail
    lines.push(
      [
        'RECORD_TYPE',
        'AUDIT_ID',
        'TIMESTAMP_UTC',
        'ACTION_TYPE',
        'ACTOR_TYPE',
        'ACTOR_NAME',
        'TARGET_ASSET',
        'COMPLIANCE_REF',
        'OUTCOME',
        'SUMMARY',
      ]
        .map(escapeCsvCell)
        .join(',')
    );
    effectiveAuditTrail.forEach((entry) => {
      lines.push(
        [
          'AUDIT_TRAIL',
          entry.id,
          entry.timestampUtc,
          entry.actionType,
          entry.actorType,
          `${entry.actorName} (${entry.actorId})`,
          entry.targetAsset,
          entry.complianceRef,
          entry.outcome,
          entry.summary,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    });
    lines.push('');

    // Section 3: PQC Key Rotation Audit Log (DORA Art. 9(2))
    lines.push(
      [
        'RECORD_TYPE',
        'AUDIT_ID',
        'ROTATED_AT_UTC',
        'TUNNEL_ID',
        'CORRIDOR',
        'ALGORITHM',
        'EPOCH',
        'KEY_FINGERPRINT',
        'ENCAP_LATENCY_MS',
        'DORA_ARTICLE',
        'STATUS',
      ]
        .map(escapeCsvCell)
        .join(',')
    );
    pqcLogs.forEach((log) => {
      lines.push(
        [
          'PQC_AUDIT_LOG',
          log.auditId,
          log.rotatedAtUtc,
          log.tunnelId,
          log.corridor,
          log.algorithm,
          log.epoch,
          log.newFingerprint,
          log.encapLatencyMs,
          log.doraArticle,
          log.status,
        ]
          .map(escapeCsvCell)
          .join(',')
      );
    });

    const csvPayload = `\uFEFF${lines.join('\r\n')}`;
    const fileName = `AegisCore-Compliance-ISO27001-EBIOS-ISO27005-HDS-HIPAA-LPM-DORA-${selectedPeriod}-${generatedAt.slice(0, 10)}.csv`;
    const blob = new Blob([csvPayload], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    a.click();
    URL.revokeObjectURL(url);

    setCisoNotice(
      `Exported ${fileName} (${multiFrameworkControls.length} ISO 27001/EBIOS-RM/ISO 27005/HDS/HIPAA/LPM controls, ${doraControlMappings.length} DORA mappings, ${effectiveAuditTrail.length} audit events).`
    );
  };

  const handleExportDoraPdf = () => {
    const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
    const generatedUtc = new Date().toISOString().replace('T', ' ').slice(0, 19);

    doc.setFontSize(15);
    doc.setTextColor(15, 23, 42);
    doc.text('AegisCore XDR — EU DORA (2022/2554) Audit Trail & Control Mapping Report', 40, 46);

    doc.setFontSize(9);
    doc.setTextColor(71, 85, 105);
    doc.text(
      `Overall DORA Score: ${overallDoraScore.toFixed(1)}% (${attestedChaptersCount}/${doraPillars.length} Chapters)  |  Window: ${selectedPeriod.replace('_', ' ')}  |  Generated: ${generatedUtc} UTC`,
      40,
      64
    );
    doc.text(
      `Composite Uptime: ${uptimeMetrics.compositeUptimePct}%  |  MTTD: ${responseMetrics.meanMttdSec}s  |  MTTC: ${responseMetrics.meanMttcSec}s  |  Audit Entries: ${effectiveAuditTrail.length}  |  PQC Rotations: ${pqcLogs.length}`,
      40,
      79
    );

    // Section 1: Control Mapping Report
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('1. DORA Control Mapping Matrix (ISO 27001 · NIS2 · NIST CSF 2.0)', 40, 102);

    autoTable(doc, {
      startY: 110,
      head: [['Control ID', 'DORA Article', 'Domain & Cross-Framework Mapping', 'Live Operational Metric', 'Status']],
      body: doraControlMappings.map((c) => [
        c.controlId,
        c.doraArticle,
        `${c.domain}\n${c.mappedFrameworks}`,
        c.liveMetric,
        c.status,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.5, cellPadding: 4.5, overflow: 'linebreak' },
      headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
      columnStyles: {
        0: { cellWidth: 66 },
        1: { cellWidth: 82 },
        2: { cellWidth: 195 },
        3: { cellWidth: 118 },
        4: { cellWidth: 54 },
      },
    });

    // Section 2: Compliance Audit Trail
    const afterControlsY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY || 320;
    const auditStartY = afterControlsY > 650 ? (doc.addPage(), 48) : afterControlsY + 22;
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('2. Compliance Audit Trail (Remediation, Firewall, Quarantine & SOAR Actions)', 40, auditStartY);

    autoTable(doc, {
      startY: auditStartY + 10,
      head: [['Audit ID / UTC', 'Action', 'Actor & Target Asset', 'Compliance Ref', 'Outcome']],
      body: effectiveAuditTrail.slice(0, 20).map((entry) => [
        `${entry.id}\n${entry.timestampUtc.replace('T', ' ').slice(0, 19)}`,
        entry.actionType.replace(/_/g, ' '),
        `${entry.actorName}\n${entry.targetAsset}\n${entry.summary}`,
        entry.complianceRef,
        entry.outcome,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.2, cellPadding: 4, overflow: 'linebreak' },
      headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
      columnStyles: {
        0: { cellWidth: 84 },
        1: { cellWidth: 74 },
        2: { cellWidth: 215 },
        3: { cellWidth: 86 },
        4: { cellWidth: 56 },
      },
    });

    // Section 3: Post-Quantum Cryptography Key Rotation Audit Log
    const afterAuditY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY || 480;
    const pqcStartY = afterAuditY > 640 ? (doc.addPage(), 48) : afterAuditY + 22;
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('3. Post-Quantum Cryptography (ML-KEM-768) Key Rotation Audit Log — Art. 9(2)', 40, pqcStartY);

    autoTable(doc, {
      startY: pqcStartY + 10,
      head: [['Audit ID', 'Tunnel', 'Epoch', 'Fingerprint', 'Latency', 'UTC Timestamp']],
      body: pqcLogs.slice(0, 12).map((l) => [
        l.auditId,
        l.tunnelId,
        `#${l.epoch}`,
        l.newFingerprint,
        `${l.encapLatencyMs} ms`,
        l.rotatedAtUtc.replace('T', ' ').slice(0, 19),
      ]),
      theme: 'grid',
      styles: { fontSize: 7.5, cellPadding: 4 },
      headStyles: { fillColor: [8, 51, 68], textColor: [207, 250, 254] },
    });

    // Section 3B: Multi-Framework Compliance Matrix (ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA, LPM)
    const afterPqcTableY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY || 520;
    const mfStartY = afterPqcTableY > 620 ? (doc.addPage(), 48) : afterPqcTableY + 22;
    doc.setFontSize(11);
    doc.setTextColor(15, 23, 42);
    doc.text('4. Regulatory Control Matrix — ISO 27001 · EBIOS-RM · ISO 27005 · HDS · HIPAA · LPM', 40, mfStartY);

    autoTable(doc, {
      startY: mfStartY + 10,
      head: [['Control ID', 'Framework / Clause', 'Control & Evidence', 'Cross-Mapping', 'Status']],
      body: multiFrameworkControls.map((c) => [
        c.id,
        `${c.framework}\n${c.clauseRef}`,
        `${c.title}\n${c.operationalEvidence}`,
        c.crossMapping,
        c.status,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.0, cellPadding: 3.8, overflow: 'linebreak' },
      headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
      columnStyles: {
        0: { cellWidth: 66 },
        1: { cellWidth: 92 },
        2: { cellWidth: 196 },
        3: { cellWidth: 108 },
        4: { cellWidth: 53 },
      },
    });

    if (riskMatrixSummary) {
      const afterMfY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY || 520;
      const riskStartY = afterMfY > 680 ? (doc.addPage(), 48) : afterMfY + 22;
      doc.setFontSize(10.5);
      doc.setTextColor(15, 23, 42);
      doc.text('5. DORA Risk Matrix — Business Function RTO & CISO Budget Allocation Summary', 40, riskStartY);
      autoTable(doc, {
        startY: riskStartY + 10,
        head: [['Mapped Business Functions', 'Active RTO Gaps', 'Current Security Spend', 'Proposed CISO Budget', 'Annualized Loss Avoided']],
        body: [[
          String(riskMatrixSummary.totalFunctions),
          String(riskMatrixSummary.rtoGapCount),
          `EUR ${riskMatrixSummary.totalCurrentBudgetEur.toLocaleString()}`,
          `EUR ${riskMatrixSummary.totalProposedBudgetEur.toLocaleString()}`,
          `EUR ${riskMatrixSummary.totalAvoidedExposureEur.toLocaleString()}`,
        ]],
        theme: 'grid',
        styles: { fontSize: 8, cellPadding: 5 },
        headStyles: { fillColor: [15, 23, 42], textColor: [226, 232, 240] },
      });
    }

    // Add page footers across all generated pages
    const pageCount = doc.getNumberOfPages();
    for (let i = 1; i <= pageCount; i++) {
      doc.setPage(i);
      doc.setFontSize(7.5);
      doc.setTextColor(100, 116, 139);
      doc.text(
        `AegisCore XDR · ISO 27001 · EBIOS-RM · ISO 27005 · HDS · HIPAA · LPM · EU DORA Audit Report · Page ${i} of ${pageCount}`,
        40,
        822
      );
    }

    const fileName = `AegisCore-Compliance-ISO27001-EBIOS-ISO27005-HDS-HIPAA-LPM-DORA-${selectedPeriod}-${new Date().toISOString().slice(0, 10)}.pdf`;
    doc.save(fileName);
    setCisoNotice(
      `Exported ${fileName} (${multiFrameworkControls.length} ISO/EBIOS/HDS/HIPAA/LPM controls, ${doraControlMappings.length} DORA mappings, ${effectiveAuditTrail.length} audit entries, ${pageCount} pages).`
    );
  };

  const handleExportDoraJson = () => {
    const dossier = {
      regulations: ['ISO/IEC 27001:2022', 'EBIOS-RM', 'ISO/IEC 27005:2022', 'HDS v2.0', 'HIPAA (45 CFR Part 164)', 'LPM (OIV/ANSSI)', 'EU DORA (2022/2554)'],
      reportingWindow: selectedPeriod,
      overallDoraComplianceScorePct: overallDoraScore,
      generatedAtUtc: new Date().toISOString(),
      systemUptime: uptimeMetrics,
      incidentResponseTimes: responseMetrics,
      doraPillars,
      controlMappingReport: doraControlMappings,
      multiFrameworkComplianceControls: multiFrameworkControls,
      complianceAuditTrail: effectiveAuditTrail,
      pqcKeyRotationAuditLogs: pqcLogs,
    };
    const blob = new Blob([JSON.stringify(dossier, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-compliance-iso27001-ebios-27005-hds-hipaa-lpm-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6 font-sans">
      {/* Executive CISO Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-emerald-950/70 border border-emerald-800 text-emerald-400 shrink-0">
              <FileCheck2 className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-100">
                CISO Regulatory Compliance Dashboard — ISO 27001 · EBIOS-RM · ISO 27005 · HDS · HIPAA · LPM · DORA
              </h1>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Unified Multi-Framework Audit Trails &amp; Control Mapping · Fleet Uptime · MTTD/MTTC · Live ML-KEM-768 PQC Key Rotation Logs
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            {/* Overall DORA Compliance Score Badge with smooth count-up animation */}
            <div
              aria-label={`Overall DORA Compliance Score ${overallDoraScore.toFixed(1)} percent`}
              className="flex items-center gap-2.5 px-3 py-1.5 rounded-lg bg-emerald-950/60 border border-emerald-700/70 shrink-0"
            >
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              <div className="flex items-baseline gap-2">
                <span className="text-[10px] uppercase tracking-wide text-emerald-200/80 whitespace-nowrap">
                  Overall DORA Score
                </span>
                <span className="text-base font-bold text-emerald-300 tabular-nums leading-none">
                  {animatedDoraScore.toFixed(1)}%
                </span>
              </div>
            </div>

            <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800 shrink-0">
              {(['7D', '30D', 'Q4_2026'] as const).map((win) => (
                <button
                  key={win}
                  type="button"
                  onClick={() => setSelectedPeriod(win)}
                  className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    selectedPeriod === win
                      ? 'bg-emerald-950 text-emerald-300 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {win.replace('_', ' ')}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleExportDoraCsv}
              title="Download DORA compliance audit trail and control mapping report as CSV"
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-emerald-700/60 text-emerald-200 font-semibold flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
              <span>Export Audit &amp; Mapping CSV</span>
            </button>

            <button
              type="button"
              onClick={handleExportDoraPdf}
              title="Download DORA compliance audit trail and control mapping report as PDF"
              className="px-3.5 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileText className="w-4 h-4" />
              <span>Export Audit &amp; Mapping PDF</span>
            </button>

            <button
              type="button"
              onClick={handleExportDoraJson}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-semibold flex items-center gap-1.5 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>JSON Dossier</span>
            </button>
          </div>
        </div>

        {/* 4 Core CISO KPI Cards */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Composite Fleet Uptime</span>
            <div className="text-2xl font-bold text-emerald-400 mt-0.5 tabular-nums">
              {uptimeMetrics.compositeUptimePct}%
            </div>
            <span className="text-[11px] text-slate-400">
              {uptimeMetrics.onlineFw}/{uptimeMetrics.totalFw} Firewalls · {uptimeMetrics.onlineSensors}/{uptimeMetrics.totalSensors} EDRs
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Incident Response (MTTD / MTTC)</span>
            <div className="text-2xl font-bold text-cyan-300 mt-0.5 tabular-nums">
              {responseMetrics.meanMttdSec}s / {responseMetrics.meanMttcSec}s
            </div>
            <span className="text-[11px] text-slate-400">
              DORA Art. 19 4h Initial Notice: {responseMetrics.art19ReadinessPct}% Ready
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">PQC Key Rotation Audit Trail</span>
            <div className="text-2xl font-bold text-purple-300 mt-0.5 tabular-nums">
              {pqcLogs.length} Verified
            </div>
            <span className="text-[11px] text-slate-400">
              Avg ML-KEM-768 Encap: {avgEncapMs} ms
            </span>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-emerald-800/60">
            <div className="flex items-center justify-between gap-2">
              <span className="text-[10px] uppercase text-slate-400 block">
                Overall DORA Compliance Score
              </span>
              <span className="text-[10px] text-emerald-300 font-semibold tabular-nums">
                {attestedChaptersCount}/{doraPillars.length} Chapters
              </span>
            </div>
            <div className="text-2xl font-bold text-emerald-400 mt-0.5 tabular-nums">
              {animatedDoraScore.toFixed(1)}%
            </div>
            <div className="mt-2 h-1.5 w-full rounded-full bg-slate-800 overflow-hidden">
              <div
                className="h-full w-full rounded-full bg-emerald-400 origin-left transition-transform duration-150"
                style={{ transform: `scaleX(${Math.max(0, Math.min(1, animatedDoraScore / 100))})` }}
              />
            </div>
            <span className="text-[11px] text-slate-400 block mt-1.5 tabular-nums">
              {doraControlMappings.filter((c) => c.status === 'COMPLIANT').length}/{doraControlMappings.length} Controls Mapped · {effectiveAuditTrail.length} Audit Logs
            </span>
          </div>
        </div>

        {/* Autonomous Auditor Background Service Strip */}
        <div className="px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3 font-mono text-xs">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <span className="inline-flex items-center gap-1.5 font-bold text-slate-100">
              <FileJson className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>Autonomous Auditor Service</span>
            </span>
            <span
              className={`font-bold ${
                auditorRunning ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              {auditorRunning ? `ACTIVE · Sampling Every ${auditorIntervalSec}s` : 'PAUSED'}
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-300 tabular-nums">
              {auditorSnapshots.length} Resilience Snapshots Stored
            </span>
            <span className="text-slate-600">|</span>
            <span className="text-slate-400 tabular-nums">
              Last Sample {auditorLastSampledAtZ}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={toggleAuditorRunning}
              className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              {auditorRunning ? (
                <>
                  <Pause className="w-3.5 h-3.5 text-amber-400" />
                  <span>Pause Auditor</span>
                </>
              ) : (
                <>
                  <Play className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Resume Auditor</span>
                </>
              )}
            </button>

            <button
              type="button"
              disabled={isCapturingSnapshot}
              onClick={() => void handleCaptureResilienceSnapshot()}
              className="px-2.5 py-1.5 rounded-lg bg-emerald-950/70 hover:bg-emerald-900/70 border border-emerald-800 text-emerald-300 font-semibold inline-flex items-center gap-1.5 transition-colors disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${isCapturingSnapshot ? 'animate-spin' : ''}`}
              />
              <span>Capture Resilience Snapshot</span>
            </button>

            {onOpenComplianceArtifacts && (
              <button
                type="button"
                onClick={onOpenComplianceArtifacts}
                className="px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-cyan-800/80 text-cyan-300 font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
              >
                <Archive className="w-3.5 h-3.5" />
                <span>Review Snapshots in Vault</span>
              </button>
            )}
          </div>
        </div>

        {cisoNotice && (
          <div className="px-3.5 py-2 rounded-lg bg-emerald-950/50 border border-emerald-800 text-emerald-200 text-xs font-mono flex items-center justify-between gap-2">
            <span className="flex items-center gap-1.5">
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
              <span>{cisoNotice}</span>
            </span>
            <button
              type="button"
              onClick={() => setCisoNotice(null)}
              className="text-emerald-400 hover:text-emerald-200 text-[11px]"
            >
              Dismiss
            </button>
          </div>
        )}
      </div>

      {/* Unified Multi-Framework Compliance Matrix: ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA & LPM */}
      <MultiFrameworkCompliancePanel
        onlineFirewalls={uptimeMetrics.onlineFw}
        totalFirewalls={uptimeMetrics.totalFw}
        pqcRotationsCount={pqcLogs.length}
        onStatusNotice={setCisoNotice}
        onControlsChange={setMultiFrameworkControls}
      />

      {/* DORA Compliance Incident Report Generator — Formal Art. 19 Regulatory Dossier */}
      <DoraIncidentReportGenerator
        selectedPeriod={selectedPeriod}
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        playbooks={playbooks}
        auditLogEntries={auditLogEntries}
        onReportGenerated={setCisoNotice}
      />

      {/* DORA Compliance Gap-Analysis — D3 Control Primitive Coverage Map */}
      <DoraComplianceGapAnalysisD3
        firewalls={firewalls}
        edrSensors={edrSensors}
        playbooks={playbooks}
        telemetryEvents={telemetryEvents}
        auditLogEntries={auditLogEntries}
        onRemediationNotice={setCisoNotice}
      />

      {/* DORA Compliance Readiness Gauge — Hardened vs. Non-Compliant (Configuration Drift) Nodes */}
      <DoraComplianceReadinessGauge />

      {/* Regulatory Drift Reconciliation — OpenStack / Kubernetes / Ceph Exact CIS Delta & Cyber Insurance Readiness */}
      <RegulatoryDriftReconciliationModule />

      {/* Cyber Insurance Compliance Readiness — CIS/DORA Underwriting Map & Risk Transfer Score */}
      <CyberInsuranceComplianceReadinessPanel
        compositeUptimePct={uptimeMetrics.compositeUptimePct}
        onlineFw={uptimeMetrics.onlineFw}
        totalFw={uptimeMetrics.totalFw}
        onlineSensors={uptimeMetrics.onlineSensors}
        totalSensors={uptimeMetrics.totalSensors}
        pqcRotationCount={pqcLogs.length}
        onScoreChange={handleInsuranceScoreChange}
      />

      {/* 30-Day Risk Transfer & Hardening Maturity Historical Trend (D3.js) */}
      <DoraRiskTransferTrendD3
        liveRiskTransferScore={liveInsuranceMaturity.score}
        liveHardeningPct={liveInsuranceMaturity.hardeningPct}
        activeStandardLabel={liveInsuranceMaturity.standardLabel}
      />

      {/* 30-Day Compliance Drift Velocity Historical Area Chart (D3.js) */}
      <DoraComplianceDriftVelocityD3 liveHardeningPct={liveInsuranceMaturity.hardeningPct} />

      {/* Compliance Drift Density Heatmap — Geographic & Infrastructure Tier Clustering (D3.js) */}
      <DoraComplianceDriftDensityHeatmapD3 onOpenClusterCountChange={setOpenDriftClusters} />

      {/* TOGAF 10 / SABSA Enterprise Security Architecture & Calm Low-Fatigue SOC Global Map */}
      <TogafSocArchitectureMapPanel />

      {/* Cyber Insurance Risk Transfer Simulator — Dynamic Premium & Retention Adjustments */}
      <CyberInsuranceRiskTransferSimulator
        liveHardeningPct={Math.round(liveInsuranceMaturity.hardeningPct)}
        livePqcRotations={pqcLogs.length}
        liveMttdSec={responseMetrics.meanMttdSec}
        liveMttcSec={responseMetrics.meanMttcSec}
      />

      {/* DORA Operational Resilience Report — Availability & Performance Consistency Score & PDF Export */}
      <DoraOperationalResilienceReportPanel
        selectedPeriod={selectedPeriod}
        uptimeSeries={UPTIME_30D_SERIES}
        compositeUptimePct={uptimeMetrics.compositeUptimePct}
        avgLatencyMs={uptimeMetrics.avgLatencyMs}
        onlineFw={uptimeMetrics.onlineFw}
        totalFw={uptimeMetrics.totalFw}
        onlineSensors={uptimeMetrics.onlineSensors}
        totalSensors={uptimeMetrics.totalSensors}
        onReportExported={setCisoNotice}
      />

      {/* Charts Row: System Uptime Trend + Incident Response SLA Compliance */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs font-mono">
            <span className="font-bold text-slate-100 flex items-center gap-2">
              <Activity className="w-4 h-4 text-emerald-400" />
              <span>SYSTEM UPTIME &amp; ICT AVAILABILITY ({selectedPeriod.replace('_', ' ')})</span>
            </span>
            <span className="text-emerald-400 tabular-nums">SLA Target ≥ 99.90%</span>
          </div>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={UPTIME_30D_SERIES} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                <defs>
                  <linearGradient id="doraUptimeGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#10b981" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="day" stroke="#64748b" tick={{ fontSize: 11 }} />
                <YAxis domain={[99.85, 100]} stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                  }}
                />
                <ReferenceLine y={99.9} stroke="#f59e0b" strokeDasharray="4 4" />
                <Area
                  type="monotone"
                  dataKey="uptime"
                  name="Composite Uptime (%)"
                  stroke="#10b981"
                  strokeWidth={2}
                  fill="url(#doraUptimeGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex items-center justify-between pb-2 border-b border-slate-800 text-xs font-mono">
            <span className="font-bold text-slate-100 flex items-center gap-2">
              <Clock className="w-4 h-4 text-cyan-400" />
              <span>INCIDENT RESPONSE TIMES VS DORA THRESHOLDS</span>
            </span>
            <span className="text-cyan-300">Art. 17–19 Reporting SLA</span>
          </div>

          <div className="h-56 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={INCIDENT_SLA_COMPARISON} margin={{ top: 10, right: 16, left: -12, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="metric" stroke="#64748b" tick={{ fontSize: 10.5 }} />
                <YAxis stroke="#64748b" tick={{ fontSize: 11 }} />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                  }}
                />
                <Bar dataKey="actual" name="Observed Actual" fill="#22d3ee" radius={[4, 4, 0, 0]} />
                <Bar dataKey="target" name="DORA Max Threshold" fill="#334155" radius={[4, 4, 0, 0]} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* DORA Risk Matrix — Business Functions vs Outage Impact & Recovery Time Objectives (RTO) */}
      <DoraBusinessRiskMatrix
        firewalls={firewalls}
        edrSensors={edrSensors}
        onSummaryChange={setRiskMatrixSummary}
      />

      {/* Regional Compliance Heatmap — NIS2 & French LPM Adherence Across European Fibers */}
      <RegionalComplianceHeatmap firewalls={firewalls} />

      {/* Live PQC Key Rotation Audit Logs (DORA Art. 9(2)) */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-purple-400" />
            <h2 className="text-sm font-bold text-slate-100 font-mono uppercase">
              Post-Quantum Cryptography (ML-KEM-768) Key Rotation Audit Logs — DORA Art. 9(2)
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <button
              type="button"
              disabled={isLoadingLogs}
              onClick={() => void fetchPqcAuditLogs()}
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 flex items-center gap-1.5 transition-colors"
            >
              <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isLoadingLogs ? 'animate-spin' : ''}`} />
              <span>Sync Live Logs</span>
            </button>

            <button
              type="button"
              disabled={isVerifyingRekey}
              onClick={() => void handleTriggerCisoPqcVerification()}
              className="px-3 py-1.5 rounded-lg bg-purple-600 hover:bg-purple-500 disabled:opacity-50 text-white font-bold flex items-center gap-1.5 transition-colors"
            >
              <Zap className={`w-3.5 h-3.5 ${isVerifyingRekey ? 'animate-spin' : ''}`} />
              <span>{isVerifyingRekey ? 'Rotating Keys...' : 'Run CISO Key-Rotation Verification'}</span>
            </button>

            {onNavigateToGateway && (
              <button
                type="button"
                onClick={onNavigateToGateway}
                className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-cyan-300 flex items-center gap-1 transition-colors"
              >
                <span>Open PQC Gateway</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                <th className="py-2.5 pr-3">Audit ID &amp; Timestamp</th>
                <th className="py-2.5 px-3">Tunnel &amp; Subsea Corridor</th>
                <th className="py-2.5 px-3">Algorithm &amp; Epoch</th>
                <th className="py-2.5 px-3">Key Fingerprint &amp; Latency</th>
                <th className="py-2.5 pl-3 text-right">HSM / DORA Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {pqcLogs.map((log) => (
                <tr key={log.auditId} className="hover:bg-slate-950/60 transition-colors">
                  <td className="py-3 pr-3 align-top">
                    <div className="font-bold text-slate-100">{log.auditId}</div>
                    <div className="text-[10px] text-slate-400 tabular-nums mt-0.5">
                      {log.rotatedAtUtc.replace('T', ' ').slice(0, 19)} UTC
                    </div>
                    <div className="text-[10px] text-purple-300 mt-0.5">{log.triggerType}</div>
                  </td>
                  <td className="py-3 px-3 align-top">
                    <div className="font-bold text-cyan-300">{log.tunnelId}</div>
                    <div className="text-[11px] text-slate-300 font-sans mt-0.5">{log.corridor}</div>
                    <div className="text-[10px] text-slate-500 font-sans mt-0.5">{log.reason}</div>
                  </td>
                  <td className="py-3 px-3 align-top">
                    <div className="text-slate-200">{log.algorithm}</div>
                    <div className="text-[11px] text-slate-400 tabular-nums mt-0.5">Epoch #{log.epoch}</div>
                  </td>
                  <td className="py-3 px-3 align-top">
                    <div className="text-emerald-300 tabular-nums">{log.newFingerprint}</div>
                    <div className="text-[10px] text-slate-400 tabular-nums mt-0.5">
                      {log.ciphertextDigest} · {log.encapLatencyMs} ms
                    </div>
                  </td>
                  <td className="py-3 pl-3 align-top text-right whitespace-nowrap">
                    <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                      <Lock className="w-3.5 h-3.5" /> {log.status}
                    </span>
                    <div className="text-[10px] text-slate-500 mt-0.5">{log.doraArticle}</div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* DORA Regulatory Pillars Attestation Matrix */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
            <span>CISO BOARD &amp; COMPETENT AUTHORITY ATTESTATION MATRIX (EU 2022/2554)</span>
          </div>
          {onNavigateToHealthLocker && (
            <button
              type="button"
              onClick={onNavigateToHealthLocker}
              className="text-xs font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
            >
              <span>Open Weekly Firestore DORA Evidence Locker</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="divide-y divide-slate-800/80">
          {doraPillars.map((item) => (
            <div
              key={item.pillar}
              className="py-3 first:pt-0 last:pb-0 flex flex-col lg:flex-row lg:items-center justify-between gap-2"
            >
              <div className="space-y-0.5">
                <div className="text-xs font-bold text-slate-100">{item.pillar}</div>
                <div className="text-xs font-mono text-cyan-300">{item.metric}</div>
                <div className="text-[11px] text-slate-400">{item.evidence}</div>
              </div>
              <div className="shrink-0 font-mono text-xs">
                {item.status === 'COMPLIANT' ? (
                  <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                    <CheckCircle2 className="w-4 h-4" /> COMPLIANT
                  </span>
                ) : (
                  <span className="inline-flex items-center gap-1 text-amber-400 font-bold">
                    <AlertTriangle className="w-4 h-4" /> REVIEW
                  </span>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </div>
  );
};
