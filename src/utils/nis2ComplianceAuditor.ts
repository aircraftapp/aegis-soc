import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  IncidentAnalysisResult,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import { SOVEREIGN_COMPLIANCE_INTEGRATIONS } from '../data/sovereignComplianceIntegrations';

export type Nis2AuditDomain =
  | 'supply_chain'
  | 'incident_reporting'
  | 'network_management';

export type Nis2GapSeverity = 'critical' | 'warning' | 'pass';

export type Nis2EntityTier = 'essential' | 'important';

export interface Nis2AuditFinding {
  id: string;
  domain: Nis2AuditDomain;
  domainLabel: string;
  nis2Article: string;
  recyfObjective: string;
  title: string;
  severity: Nis2GapSeverity;
  affectedAssets: string[];
  observedMetric: string;
  mandatedThreshold: string;
  evidenceDetail: string;
  remediationAction: string;
  targetWorkspaceTab: 'firewalls' | 'edr' | 'soar' | 'supply_chain' | 'overview';
}

export interface Nis2DomainScore {
  domain: Nis2AuditDomain;
  label: string;
  articleRef: string;
  scorePct: number;
  criticalCount: number;
  warningCount: number;
  passCount: number;
  totalChecks: number;
}

export interface Nis2FleetAuditReport {
  auditId: string;
  auditedAtUtc: string;
  entityTier: Nis2EntityTier;
  overallScorePct: number;
  overallVerdict: 'COMPLIANT' | 'GAPS_DETECTED' | 'ACTION_REQUIRED';
  domainScores: Nis2DomainScore[];
  findings: Nis2AuditFinding[];
  fleetScanned: {
    firewalls: number;
    edrSensors: number;
    telemetryEvents: number;
    playbooks: number;
    sovereignIntegrations: number;
  };
}

export interface Nis2AuditInput {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  aiAgents: AiAgentStatus[];
  latestAnalysis: IncidentAnalysisResult | null;
  isAutonomousMode: boolean;
  entityTier: Nis2EntityTier;
  mitigatedFindingIds?: Set<string>;
}

export function runNis2FleetComplianceAudit(input: Nis2AuditInput): Nis2FleetAuditReport {
  const {
    firewalls,
    edrSensors,
    telemetryEvents,
    playbooks,
    aiAgents,
    latestAnalysis,
    isAutonomousMode,
    entityTier,
    mitigatedFindingIds = new Set<string>(),
  } = input;

  const isEssential = entityTier === 'essential';
  const findings: Nis2AuditFinding[] = [];

  const applyMitigation = (
    id: string,
    computedSeverity: Nis2GapSeverity
  ): Nis2GapSeverity => {
    if (mitigatedFindingIds.has(id) && computedSeverity !== 'pass') {
      return 'pass';
    }
    return computedSeverity;
  };

  // =========================================================================
  // DOMAIN 1: SUPPLY CHAIN SECURITY (EU NIS2 Art. 21(2)(d) · ReCyF Obj. 11)
  // =========================================================================

  // SC-01: Unsigned binary & code-integrity enforcement across EDR fleet
  const unsignedAllowedSensors = edrSensors.filter(
    (s) => !s.preventionPolicy.blockUnsignedBinaries
  );
  const unsignedRunningProcesses = edrSensors.flatMap((s) =>
    s.processTree
      .filter((p) => !p.signed && p.status === 'running')
      .map((p) => `${s.hostname}:${p.name} (PID ${p.pid})`)
  );
  const sc01Raw: Nis2GapSeverity =
    unsignedRunningProcesses.length > 0 && unsignedAllowedSensors.length > 0
      ? 'critical'
      : unsignedAllowedSensors.length > 0 || unsignedRunningProcesses.length > 0
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-SC-01',
    domain: 'supply_chain',
    domainLabel: 'Supply Chain Security',
    nis2Article: 'Art. 21(2)(d)',
    recyfObjective: 'ReCyF Obj. 11 · Software Integrity',
    title: 'Unsigned Binary & Third-Party Artifact Execution Control',
    severity: applyMitigation('NIS2-SC-01', sc01Raw),
    affectedAssets: [
      ...unsignedAllowedSensors.map((s) => s.hostname),
      ...unsignedRunningProcesses,
    ],
    observedMetric: `${edrSensors.length - unsignedAllowedSensors.length}/${edrSensors.length} enforcing signed binaries · ${unsignedRunningProcesses.length} unsigned active`,
    mandatedThreshold: '100% signed execution policy · 0 unverified active processes',
    evidenceDetail:
      unsignedAllowedSensors.length > 0 || unsignedRunningProcesses.length > 0
        ? `Detected ${unsignedAllowedSensors.length} endpoint(s) without blockUnsignedBinaries locked and ${unsignedRunningProcesses.length} unsigned running process(es), creating supply-chain trojan exposure.`
        : 'All kernel EDR sensors enforce cryptographic binary signature verification with zero unsigned processes executing.',
    remediationAction:
      'Enable blockUnsignedBinaries across all EDR prevention policies and quarantine unverified binaries.',
    targetWorkspaceTab: 'edr',
  });

  // SC-02: File Integrity Monitoring (FIM) drift on system/vendor binaries
  const openFimViolations = edrSensors.flatMap((s) =>
    s.fimEvents
      .filter((f) => !f.remediated && f.changeType !== 'VERIFIED')
      .map((f) => ({ host: s.hostname, event: f }))
  );
  const criticalFimViolations = openFimViolations.filter(
    (x) => x.event.severity === 'critical' || x.event.severity === 'high'
  );
  const sc02Raw: Nis2GapSeverity =
    criticalFimViolations.length > 0
      ? 'critical'
      : openFimViolations.length > 0
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-SC-02',
    domain: 'supply_chain',
    domainLabel: 'Supply Chain Security',
    nis2Article: 'Art. 21(2)(d) & (e)',
    recyfObjective: 'ReCyF Obj. 11 · Firmware & Package SBOM',
    title: 'Vendor Binary & Configuration File Integrity Drift (FIM)',
    severity: applyMitigation('NIS2-SC-02', sc02Raw),
    affectedAssets: openFimViolations.map((x) => `${x.host} (${x.event.path})`),
    observedMetric: `${openFimViolations.length} open FIM drift events (${criticalFimViolations.length} high/critical)`,
    mandatedThreshold: '0 unremediated high/critical hash mismatches',
    evidenceDetail:
      openFimViolations.length > 0
        ? `Observed ${openFimViolations.length} unverified file hash mutation(s) across managed servers, risking compromised vendor library injection.`
        : 'All monitored system paths and vendor binaries match signed SHA-256 baseline digests.',
    remediationAction:
      'Verify vendor SBOM hashes and baseline-restore mutated binaries in the EDR FIM console.',
    targetWorkspaceTab: 'edr',
  });

  // SC-03: Sovereign Cloud & ICT Third-Party Provider Concentration
  const connectedSncProviders = SOVEREIGN_COMPLIANCE_INTEGRATIONS.filter(
    (p) => p.category === 'iaas_paas' && p.secNumCloudStatus.startsWith('Qualified')
  );
  const commercialAppliances = firewalls.filter((fw) =>
    ['palo_alto', 'fortinet', 'cisco_firepower', 'checkpoint_quantum', 'vmware_nsxt', 'vmware_nsx_advanced'].includes(fw.type)
  );
  const openSourceSovereignFw = firewalls.filter((fw) =>
    [
      'openbsd_pf',
      'freebsd_ipfw',
      'linux_nftables',
      'stormshield_sns',
      'opnsense',
      'cilium_tetragon',
    ].includes(fw.type)
  );
  const sc03Raw: Nis2GapSeverity =
    openSourceSovereignFw.length === 0
      ? 'critical'
      : commercialAppliances.length > openSourceSovereignFw.length && isEssential
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-SC-03',
    domain: 'supply_chain',
    domainLabel: 'Supply Chain Security',
    nis2Article: 'Art. 21(2)(d)',
    recyfObjective: 'ReCyF Obj. 11 · ICT Third-Party Sovereignty',
    title: 'Multi-Vendor Perimeter Diversity & Sovereign Cloud Qualification',
    severity: applyMitigation('NIS2-SC-03', sc03Raw),
    affectedAssets:
      sc03Raw === 'pass'
        ? []
        : commercialAppliances.map((fw) => `${fw.name} (${fw.osVersion})`),
    observedMetric: `${openSourceSovereignFw.length} Open/BSD/Linux · ${commercialAppliances.length} Commercial · ${connectedSncProviders.length} SecNumCloud Cataloged`,
    mandatedThreshold: isEssential
      ? '≥ 50% sovereign/open perimeter ratio & SecNumCloud 3.2 hosting'
      : 'Documented multi-vendor exit strategy & EU data residency',
    evidenceDetail:
      sc03Raw === 'pass'
        ? 'Fleet balances auditable OpenBSD/FreeBSD/Linux packet engines alongside commercial appliances and SecNumCloud 3.2 qualified cloud connectors.'
        : 'High reliance on proprietary non-EU commercial perimeter appliances increases single-vendor CVE and extraterritorial supply-chain exposure for an Essential Entity.',
    remediationAction:
      'Maintain dual-vendor active failover (OpenBSD PF / Stormshield SNS) and stage SecNumCloud 3.2 IaaS connectors.',
    targetWorkspaceTab: 'supply_chain',
  });

  // =========================================================================
  // DOMAIN 2: INCIDENT REPORTING (EU NIS2 Art. 23 · 24h / 72h / 1-Month)
  // =========================================================================

  // IR-01: Active Critical Incident & 24h Early Warning Clock Readiness
  const criticalUnblockedAlerts = telemetryEvents.filter(
    (e) => e.severity === 'critical' && (e.action === 'ALERT' || e.action === 'PASS')
  );
  const hasActiveCriticalIncident =
    latestAnalysis?.severity === 'CRITICAL' || criticalUnblockedAlerts.length > 0;
  const completedPlaybooks = playbooks.filter((p) => p.executionStatus === 'completed');
  const ir01Raw: Nis2GapSeverity =
    hasActiveCriticalIncident && completedPlaybooks.length === 0
      ? 'critical'
      : hasActiveCriticalIncident
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-IR-01',
    domain: 'incident_reporting',
    domainLabel: 'Incident Reporting',
    nis2Article: 'Art. 23(4)(a)',
    recyfObjective: 'ReCyF Obj. 18 · 24h Early Warning',
    title: '24-Hour CSIRT / CERT-FR Early Warning Trigger & Active Containment',
    severity: applyMitigation('NIS2-IR-01', ir01Raw),
    affectedAssets: [
      ...(latestAnalysis ? [`Incident ${latestAnalysis.incidentId} (${latestAnalysis.severity})`] : []),
      ...criticalUnblockedAlerts.slice(0, 3).map((e) => `${e.device} · ${e.id}`),
    ],
    observedMetric: `${criticalUnblockedAlerts.length} uncontained critical events · ${completedPlaybooks.length}/${playbooks.length} playbooks executed`,
    mandatedThreshold: 'Early warning dispatched within 24h · Active containment initiated',
    evidenceDetail:
      ir01Raw === 'critical'
        ? `Critical incident activity detected (${latestAnalysis?.incidentId || 'live stream'}) with zero completed SOAR containment playbooks. NIS2 Art. 23(4)(a) mandates 24h CERT-FR early warning.`
        : ir01Raw === 'warning'
          ? 'Critical incident detected and containment executed; verify 24-hour early warning dossier is filed via MonEspaceNIS2.'
          : 'No uncontained critical incidents breaching the 24-hour CSIRT early-warning window.',
    remediationAction:
      'Execute synchronized SOAR containment and generate the signed 24h CERT-FR / MonEspaceNIS2 early warning report.',
    targetWorkspaceTab: 'soar',
  });

  // IR-02: 72-Hour Forensic IoC & Chain-of-Custody Completeness
  const sensorsMissingForensics = edrSensors.filter((s) => s.forensicArtifacts.length === 0);
  const playbooksWithPostIncident = playbooks.filter((p) =>
    p.steps.some((step) => step.phase === 'Post-Incident')
  );
  const ir02Raw: Nis2GapSeverity =
    sensorsMissingForensics.length > Math.ceil(edrSensors.length / 2) ||
    playbooksWithPostIncident.length === 0
      ? 'critical'
      : sensorsMissingForensics.length > 0 ||
          playbooksWithPostIncident.length < playbooks.length
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-IR-02',
    domain: 'incident_reporting',
    domainLabel: 'Incident Reporting',
    nis2Article: 'Art. 23(4)(b) & (d)',
    recyfObjective: 'ReCyF Obj. 18 · 72h IoC & 1-Month Final Report',
    title: '72-Hour Detailed Notification Evidence & Post-Incident Playbook Coverage',
    severity: applyMitigation('NIS2-IR-02', ir02Raw),
    affectedAssets: [
      ...sensorsMissingForensics.map((s) => `${s.hostname} (No Triage Snapshot)`),
      ...playbooks
        .filter((p) => !p.steps.some((st) => st.phase === 'Post-Incident'))
        .map((p) => `${p.playbookId} (Missing Post-Incident Step)`),
    ],
    observedMetric: `${edrSensors.length - sensorsMissingForensics.length}/${edrSensors.length} sensors with SHA-256 triage artifacts · ${playbooksWithPostIncident.length}/${playbooks.length} playbooks with Post-Incident phase`,
    mandatedThreshold: '100% endpoints forensic-ready · Post-Incident reporting in every playbook',
    evidenceDetail:
      ir02Raw === 'pass'
        ? 'All managed hosts maintain cryptographic forensic triage bundles and every SOAR playbook includes post-incident regulatory reporting.'
        : `${sensorsMissingForensics.length} endpoint(s) lack baseline forensic triage snapshots needed to substantiate 72-hour IoC submissions and 1-month root-cause closure.`,
    remediationAction:
      'Capture RAM/syscall triage bundles on uncovered sensors and ensure every SOAR playbook includes a Post-Incident CERT-FR export step.',
    targetWorkspaceTab: 'soar',
  });

  // IR-03: Autonomous Triage & Continuous SOC Detection Pipeline
  const activeAgentsCount = aiAgents.filter((a) => a.status !== 'standby').length;
  const ir03Raw: Nis2GapSeverity =
    !isAutonomousMode && isEssential
      ? 'warning'
      : activeAgentsCount < Math.max(1, aiAgents.length - 1)
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-IR-03',
    domain: 'incident_reporting',
    domainLabel: 'Incident Reporting',
    nis2Article: 'Art. 23(1) & Art. 21(2)(b)',
    recyfObjective: 'ReCyF Obj. 17 · 24/7 Incident Triage',
    title: 'Automated Incident Classification & Sovereign Audit Telemetry Readiness',
    severity: applyMitigation('NIS2-IR-03', ir03Raw),
    affectedAssets: !isAutonomousMode
      ? ['Autonomous SOAR Engine (Manual Approval Mode)']
      : aiAgents.filter((a) => a.status === 'standby').map((a) => a.name),
    observedMetric: `${activeAgentsCount}/${aiAgents.length} SOC agents active · Autonomous mode: ${isAutonomousMode ? 'ON' : 'OFF'}`,
    mandatedThreshold: '24/7 active log triage & automated MITRE ATT&CK severity classification',
    evidenceDetail:
      ir03Raw === 'pass'
        ? 'All autonomous ingest, behavioral modeling, threat hunting, and SOAR triage agents are actively classifying events for CSIRT escalation.'
        : 'Autonomous triage mode is paused or agents are in standby, increasing mean time to detect (MTTD) before the 24-hour NIS2 notification clock.',
    remediationAction:
      'Keep Autonomous SOAR triage enabled and verify continuous MonEspaceNIS2 / CERT-FR webhook connectivity.',
    targetWorkspaceTab: 'soar',
  });

  // =========================================================================
  // DOMAIN 3: NETWORK & SYSTEM MANAGEMENT (EU NIS2 Art. 21(2)(a)(c)(e)(h))
  // =========================================================================

  // NM-01: Firewall Enforcement Mode & Degraded Gateway Check
  const nonEnforcingFw = firewalls.filter((fw) => fw.status !== 'enforcing');
  const degradedFw = firewalls.filter((fw) => fw.status === 'degraded');
  const nm01Raw: Nis2GapSeverity =
    degradedFw.length > 0
      ? 'critical'
      : nonEnforcingFw.length > 0
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-NM-01',
    domain: 'network_management',
    domainLabel: 'Network Management',
    nis2Article: 'Art. 21(2)(a) & (e)',
    recyfObjective: 'ReCyF Obj. 14 · Perimeter Filtering Enforcement',
    title: 'Perimeter Firewall Enforcement Posture & Gateway Availability',
    severity: applyMitigation('NIS2-NM-01', nm01Raw),
    affectedAssets: nonEnforcingFw.map((fw) => `${fw.name} (${fw.status.toUpperCase()})`),
    observedMetric: `${firewalls.length - nonEnforcingFw.length}/${firewalls.length} firewalls enforcing (${degradedFw.length} degraded)`,
    mandatedThreshold: '100% perimeter gateways in active enforcing state · 0 degraded nodes',
    evidenceDetail:
      nonEnforcingFw.length > 0
        ? `${nonEnforcingFw.length} firewall(s) are not in strict enforcing mode (${degradedFw.length} degraded), exposing segmented networks to lateral ingress.`
        : 'All multi-OS and commercial firewalls are actively enforcing stateful packet filters with zero degraded nodes.',
    remediationAction:
      'Restore degraded firewalls to active enforcing mode and validate CARP/pfsync failover state.',
    targetWorkspaceTab: 'firewalls',
  });

  // NM-02: Network Telemetry Fidelity (Packet Loss & Latency SLA)
  const packetLossLimit = isEssential ? 0.5 : 1.0;
  const latencyLimitMs = isEssential ? 25 : 35;
  const highLossOrLatencyFw = firewalls.filter(
    (fw) => fw.packetLossPct > packetLossLimit || fw.latencyMs > latencyLimitMs
  );
  const nm02Raw: Nis2GapSeverity =
    highLossOrLatencyFw.some((fw) => fw.packetLossPct >= 1.5 || fw.latencyMs > 50)
      ? 'critical'
      : highLossOrLatencyFw.length > 0
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-NM-02',
    domain: 'network_management',
    domainLabel: 'Network Management',
    nis2Article: 'Art. 21(2)(c) & (e)',
    recyfObjective: 'ReCyF Obj. 15 · Network Resilience & Visibility',
    title: 'Network Throughput Stability, Packet Loss & Telemetry Blind-Spot Audit',
    severity: applyMitigation('NIS2-NM-02', nm02Raw),
    affectedAssets: highLossOrLatencyFw.map(
      (fw) => `${fw.name} (${fw.latencyMs}ms · ${fw.packetLossPct}% loss)`
    ),
    observedMetric: `${firewalls.length - highLossOrLatencyFw.length}/${firewalls.length} gateways within ≤${packetLossLimit}% loss & ≤${latencyLimitMs}ms RTT`,
    mandatedThreshold: `Packet loss ≤ ${packetLossLimit}% · Gateway latency ≤ ${latencyLimitMs} ms`,
    evidenceDetail:
      highLossOrLatencyFw.length > 0
        ? `${highLossOrLatencyFw.length} gateway(s) exceed ${entityTier === 'essential' ? 'Essential Entity' : 'Important Entity'} network stability bounds, risking dropped IDS/eBPF flow records.`
        : 'All gateways operate cleanly inside strict packet-loss and latency thresholds with zero logging blind spots.',
    remediationAction:
      'Inspect congested firewall interfaces, tune state-table limits, and verify redundant WAN uplinks.',
    targetWorkspaceTab: 'firewalls',
  });

  // NM-03: Dynamic Microsegmentation & Endpoint Kernel Hardening
  const fwWithoutDynamicTables = firewalls.filter(
    (fw) => fw.activeDynamicTables.length === 0
  );
  const unhardenedKernelSensors = edrSensors.filter(
    (s) =>
      !s.preventionPolicy.blockMemfdExecution ||
      !s.preventionPolicy.ptraceAntiInjection ||
      !s.preventionPolicy.ransomwareCanaryShield
  );
  const nm03Raw: Nis2GapSeverity =
    fwWithoutDynamicTables.length > 0 || unhardenedKernelSensors.length > 1
      ? 'critical'
      : unhardenedKernelSensors.length > 0
        ? 'warning'
        : 'pass';
  findings.push({
    id: 'NIS2-NM-03',
    domain: 'network_management',
    domainLabel: 'Network Management',
    nis2Article: 'Art. 21(2)(e) & (h)',
    recyfObjective: 'ReCyF Obj. 13 & 14 · Segmentation & Hardening',
    title: 'Dynamic Blacklist Tables & Endpoint Kernel Shield Baseline',
    severity: applyMitigation('NIS2-NM-03', nm03Raw),
    affectedAssets: [
      ...fwWithoutDynamicTables.map((fw) => `${fw.name} (0 dynamic tables)`),
      ...unhardenedKernelSensors.map((s) => `${s.hostname} (Incomplete kernel shields)`),
    ],
    observedMetric: `${firewalls.length - fwWithoutDynamicTables.length}/${firewalls.length} dynamic-table firewalls · ${edrSensors.length - unhardenedKernelSensors.length}/${edrSensors.length} hardened EDR hosts`,
    mandatedThreshold: 'Dynamic tables active on all firewalls · Full memfd/ptrace/canary shields',
    evidenceDetail:
      nm03Raw === 'pass'
        ? 'Every firewall maintains dynamic containment tables and every endpoint enforces memfd, ptrace, and ransomware canary shields.'
        : `Found ${fwWithoutDynamicTables.length} firewall(s) without dynamic tables and ${unhardenedKernelSensors.length} endpoint(s) with disabled kernel hardening controls.`,
    remediationAction:
      'Lock memfd, ptrace, and ransomware canary shields on every EDR node and push synchronized dynamic blacklist tables.',
    targetWorkspaceTab: 'edr',
  });

  // Compute domain scores
  const domainDefs: { domain: Nis2AuditDomain; label: string; articleRef: string }[] = [
    {
      domain: 'supply_chain',
      label: 'Supply Chain Security',
      articleRef: 'NIS2 Art. 21(2)(d)',
    },
    {
      domain: 'incident_reporting',
      label: 'Incident Reporting (24h/72h)',
      articleRef: 'NIS2 Art. 23(4)',
    },
    {
      domain: 'network_management',
      label: 'Network & System Management',
      articleRef: 'NIS2 Art. 21(2)(a)(e)(h)',
    },
  ];

  const domainScores: Nis2DomainScore[] = domainDefs.map((def) => {
    const items = findings.filter((f) => f.domain === def.domain);
    const criticalCount = items.filter((f) => f.severity === 'critical').length;
    const warningCount = items.filter((f) => f.severity === 'warning').length;
    const passCount = items.filter((f) => f.severity === 'pass').length;
    const weightedPoints = passCount * 100 + warningCount * 65 + criticalCount * 20;
    const scorePct = Math.round(weightedPoints / Math.max(1, items.length));
    return {
      ...def,
      scorePct,
      criticalCount,
      warningCount,
      passCount,
      totalChecks: items.length,
    };
  });

  const overallScorePct = Math.round(
    domainScores.reduce((acc, d) => acc + d.scorePct, 0) / domainScores.length
  );
  const totalCritical = domainScores.reduce((acc, d) => acc + d.criticalCount, 0);
  const totalWarning = domainScores.reduce((acc, d) => acc + d.warningCount, 0);

  const overallVerdict: Nis2FleetAuditReport['overallVerdict'] =
    totalCritical > 0
      ? 'ACTION_REQUIRED'
      : totalWarning > 0
        ? 'GAPS_DETECTED'
        : 'COMPLIANT';

  const nowIso = new Date().toISOString();
  return {
    auditId: `NIS2-AUD-${nowIso.slice(0, 10).replace(/-/g, '')}-${nowIso.slice(11, 16).replace(':', '')}`,
    auditedAtUtc: nowIso.replace('T', ' ').slice(0, 19) + ' UTC',
    entityTier,
    overallScorePct,
    overallVerdict,
    domainScores,
    findings,
    fleetScanned: {
      firewalls: firewalls.length,
      edrSensors: edrSensors.length,
      telemetryEvents: telemetryEvents.length,
      playbooks: playbooks.length,
      sovereignIntegrations: SOVEREIGN_COMPLIANCE_INTEGRATIONS.length,
    },
  };
}
