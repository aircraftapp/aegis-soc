import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  IncidentAnalysisResult,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import { PersistedLegalVaultExhibit } from '../context/FirebaseContext';

export interface LegalEvidenceExportInput {
  sourceModule: 'SOC Overview' | 'AI Agent SOAR Center' | 'Legal Evidence Vault';
  caseReference: string;
  custodianName: string;
  custodianEmail: string;
  jurisdictionStandard: string;
  isAutonomousMode?: boolean;
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  playbooks?: SoarPlaybook[];
  activePlaybookId?: string;
  agents?: AiAgentStatus[];
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  vaultExhibits?: PersistedLegalVaultExhibit[];
}

export interface SignedEvidenceAttestation {
  sealId: string;
  signedAtUtc: string;
  signerKeyId: string;
  signerAlgorithm: string;
  signerPublicKeyPem: string;
  sha256Digest: string;
  sha3Digest: string;
  ed25519SignatureBase64: string;
  hybridPqcSeal: string;
  rfc3161Imprint: string;
  sourceModule: string;
  caseReference: string;
  custodianName: string;
  custodianEmail: string;
  jurisdictionStandard: string;
  incidentId: string;
}

export interface LegalEvidencePdfResult {
  fileName: string;
  attestation: SignedEvidenceAttestation;
  counts: {
    incidentLogs: number;
    aiRationales: number;
    automatedActions: number;
    vaultExhibitsIncluded: number;
  };
}

function deterministicShortHash(input: string): string {
  let h = 0x811c9dc5;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 0x01000193);
  }
  return (h >>> 0).toString(16).padStart(8, '0');
}

function getLastTableY(doc: jsPDF, fallbackY: number): number {
  const anyDoc = doc as unknown as { lastAutoTable?: { finalY?: number } };
  return typeof anyDoc.lastAutoTable?.finalY === 'number'
    ? anyDoc.lastAutoTable.finalY
    : fallbackY;
}

function ensureRoom(doc: jsPDF, currentY: number, minSpacePt: number): number {
  const pageHeight = doc.internal.pageSize.getHeight();
  if (currentY + minSpacePt > pageHeight - 54) {
    doc.addPage();
    return 46;
  }
  return currentY;
}

export async function generateSignedLegalEvidencePdf(
  input: LegalEvidenceExportInput
): Promise<LegalEvidencePdfResult> {
  const incidentId = input.latestAnalysis?.incidentId || 'INC-2026-8910';
  const incidentLogs = input.telemetryEvents.slice(0, 45);
  const allPlaybooks = input.playbooks || [];
  const prioritizedPlaybooks = input.activePlaybookId
    ? [
        ...allPlaybooks.filter((p) => p.playbookId === input.activePlaybookId),
        ...allPlaybooks.filter((p) => p.playbookId !== input.activePlaybookId),
      ]
    : allPlaybooks;

  const automatedStepRows = prioritizedPlaybooks.flatMap((pb) =>
    pb.steps.map((step) => ({
      playbookId: pb.playbookId,
      playbookTitle: pb.title,
      stepNumber: step.stepNumber,
      targetPlatform: step.targetPlatform,
      name: step.name,
      command: step.command,
      status: (step.status || 'pending').toUpperCase(),
      logOutput: step.logOutput || 'Ready for synchronized kernel enforcement',
    }))
  );

  const remediationDirectives = input.latestAnalysis
    ? [
        {
          platform: 'OpenBSD PF',
          action: input.latestAnalysis.automatedRemediations.openbsdPf.action,
          commands: input.latestAnalysis.automatedRemediations.openbsdPf.commands.join(' ; '),
        },
        {
          platform: 'FreeBSD IPFW',
          action: input.latestAnalysis.automatedRemediations.freebsdIpfw.action,
          commands: input.latestAnalysis.automatedRemediations.freebsdIpfw.commands.join(' ; '),
        },
        {
          platform: 'Linux eBPF / nftables',
          action: input.latestAnalysis.automatedRemediations.linuxNftables.action,
          commands: input.latestAnalysis.automatedRemediations.linuxNftables.commands.join(' ; '),
        },
        {
          platform: 'Commercial PAN-OS / NGFW',
          action: input.latestAnalysis.automatedRemediations.commercialPanOs.action,
          commands: input.latestAnalysis.automatedRemediations.commercialPanOs.cliCommand,
        },
      ]
    : [];

  const mitreRationales = input.latestAnalysis?.mitreAttacks || [];
  const behavioralRationales = input.latestAnalysis?.predictiveBehaviorModel.behavioralAnomalies || [];
  const agents = input.agents || [];
  const vaultExhibits = (input.vaultExhibits || []).filter((e) => e.includeInExports !== false);

  const canonicalSnapshot = JSON.stringify({
    incidentId,
    sourceModule: input.sourceModule,
    caseReference: input.caseReference,
    jurisdictionStandard: input.jurisdictionStandard,
    classification: input.latestAnalysis?.threatClassification || 'Active Multi-Vector Enclave Incident',
    severity: input.latestAnalysis?.severity || 'CRITICAL',
    confidenceScore: input.latestAnalysis?.confidenceScore ?? 94.6,
    mitreRationales,
    behavioralRationales,
    remediationDirectives,
    automatedStepRows,
    vaultExhibits: vaultExhibits.map((ex) => ({
      evidenceId: ex.evidenceId,
      exhibitType: ex.exhibitType,
      title: ex.title,
      witnessName: ex.witnessName,
      jurisdictionRegime: ex.jurisdictionRegime,
      fileSha256: ex.fileSha256,
      envelopeSha256: ex.envelopeSha256,
      ed25519Signature: ex.ed25519Signature,
      signedAtUtc: ex.signedAtUtc,
    })),
    incidentLogs: incidentLogs.map((e) => ({
      id: e.id,
      timestamp: e.timestamp,
      device: e.device,
      severity: e.severity,
      srcIp: e.srcIp,
      dstIp: e.dstIp,
      action: e.action,
      message: e.message,
    })),
  });

  // Obtain real server-side Ed25519 + SHA-256 + SHA3-256 cryptographic signature
  const signRes = await fetch('/api/forensics/sign-evidence-pdf', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: JSON.stringify({
      sourceModule: input.sourceModule,
      caseReference: input.caseReference,
      custodianName: input.custodianName,
      custodianEmail: input.custodianEmail,
      jurisdictionStandard: input.jurisdictionStandard,
      incidentId,
      canonicalPayload: canonicalSnapshot,
    }),
  });

  if (!signRes.ok) {
    const errBody = await signRes.json().catch(() => ({}));
    throw new Error(
      typeof errBody?.error === 'string'
        ? errBody.error
        : `Forensic signing service returned HTTP ${signRes.status}`
    );
  }

  const signJson = (await signRes.json()) as { attestation: SignedEvidenceAttestation };
  const att = signJson.attestation;

  // Build formal court-ready multi-page PDF via jsPDF + autoTable
  const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const marginX = 38;
  const contentWidth = pageWidth - marginX * 2;

  // Top dark executive legal banner
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 86, 'F');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(248, 250, 252);
  doc.text('AEGISCORE XDR — SIGNED LEGAL & FORENSIC AUDIT TRAIL', marginX, 34);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.8);
  doc.setTextColor(148, 163, 184);
  doc.text(
    `Evidentiary Standard: ${att.jurisdictionStandard}  |  Source Console: ${att.sourceModule}`,
    marginX,
    52
  );
  doc.text(
    `Case / Docket Ref: ${att.caseReference}  |  Incident ID: ${att.incidentId}  |  Sealed UTC: ${att.signedAtUtc.replace('T', ' ').slice(0, 19)}Z`,
    marginX,
    67
  );

  let y = 104;

  // Cryptographic Attestation & Chain-of-Custody Box
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(148, 163, 184);
  doc.roundedRect(marginX, y, contentWidth, 128, 4, 4, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(15, 23, 42);
  doc.text('CRYPTOGRAPHIC ATTESTATION & CHAIN-OF-CUSTODY SEAL', marginX + 10, y + 16);

  doc.setFont('courier', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(30, 41, 59);
  const sealLines = [
    `Seal Identifier     : ${att.sealId}   |   Signer Key ID: ${att.signerKeyId}`,
    `Custodian           : ${att.custodianName} <${att.custodianEmail}>`,
    `Signing Algorithm   : ${att.signerAlgorithm}`,
    `SHA-256 Digest      : ${att.sha256Digest}`,
    `SHA3-256 Digest     : ${att.sha3Digest}`,
    `Ed25519 Signature   : ${att.ed25519SignatureBase64.slice(0, 68)}...`,
    `Hybrid PQC Seal     : ${att.hybridPqcSeal}`,
    `RFC 3161 TSA Imprint: ${att.rfc3161Imprint}`,
  ];
  sealLines.forEach((line, idx) => {
    doc.text(line, marginX + 10, y + 32 + idx * 11.2);
  });

  y += 144;

  // Evidentiary integrity legal note
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(7.8);
  doc.setTextColor(71, 85, 105);
  const noticeText = doc.splitTextToSize(
    'Forensic Integrity Notice: The Ed25519 signature and SHA-256/SHA3-256 digests above were computed server-side over the canonical incident telemetry, AI rationale model, and automated SOAR execution log snapshot at export time. For binding judicial proceedings in EU/French courts (eIDAS Art. 41 / CPC), co-archive this PDF with an external Qualified Trust Service Provider (QTSP) RFC 3161 timestamp or Commissaire de Justice constat.',
    contentWidth
  );
  doc.text(noticeText, marginX, y);
  y += noticeText.length * 10 + 12;

  // ============================================================================
  // SECTION 1: AI ANALYTICAL RATIONALES & PREDICTIVE KILL-CHAIN
  // ============================================================================
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('1. AI Analytical Rationales, Threat Classification & Predictive Model', marginX, y);
  y += 12;

  const summaryRows = [
    [
      'Threat Classification',
      input.latestAnalysis?.threatClassification || 'Multi-Vector Enclave Intrusion Telemetry',
    ],
    [
      'Severity & AI Confidence',
      `${input.latestAnalysis?.severity || 'CRITICAL'} (${input.latestAnalysis?.confidenceScore ?? 94.6}% model confidence)`,
    ],
    [
      'SOAR Execution Posture',
      input.isAutonomousMode === false
        ? 'SUPERVISED (Human-in-the-Loop Authorization)'
        : 'AUTONOMOUS ZERO-TOUCH ENFORCEMENT',
    ],
    [
      'Kill-Chain Trajectory',
      input.latestAnalysis
        ? `${input.latestAnalysis.predictiveBehaviorModel.currentKillChainPhase} -> ${input.latestAnalysis.predictiveBehaviorModel.projectedNextPhase} (${input.latestAnalysis.predictiveBehaviorModel.likelihoodOfProgression}% likelihood · Window: ${input.latestAnalysis.predictiveBehaviorModel.timeToProgressionWindow})`
        : 'Continuous behavioral baseline tracking active',
    ],
    [
      'Predicted Target Assets',
      input.latestAnalysis?.predictiveBehaviorModel.predictedTargetAssets.join(' | ') ||
        'Perimeter Firewalls & Core Database Enclaves',
    ],
  ];

  autoTable(doc, {
    startY: y,
    margin: { left: marginX, right: marginX },
    head: [['Forensic Dimension', 'AI Determination & Analytical Rationale']],
    body: summaryRows,
    theme: 'grid',
    styles: { fontSize: 8, cellPadding: 5, textColor: [30, 41, 59] },
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontStyle: 'bold' },
    columnStyles: { 0: { cellWidth: 135, fontStyle: 'bold' } },
  });

  y = getLastTableY(doc, y + 80) + 16;

  if (mitreRationales.length > 0) {
    y = ensureRoom(doc, y, 90);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text('1A. MITRE ATT&CK Correlation & Detection Rationale', marginX, y);
    y += 8;

    autoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX },
      head: [['Tactic', 'Technique ID', 'Technique Name', 'AI Attribution Rationale']],
      body: mitreRationales.map((m) => [m.tactic, m.techniqueId, m.techniqueName, m.description]),
      theme: 'grid',
      styles: { fontSize: 7.5, cellPadding: 4.5, textColor: [30, 41, 59] },
      headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
      columnStyles: {
        0: { cellWidth: 86 },
        1: { cellWidth: 58, font: 'courier' },
        2: { cellWidth: 120 },
      },
    });
    y = getLastTableY(doc, y + 60) + 14;
  }

  if (behavioralRationales.length > 0) {
    y = ensureRoom(doc, y, 90);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text('1B. Statistical Behavioral Anomaly Rationales (Z-Score Deviations)', marginX, y);
    y += 8;

    autoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX },
      head: [['Entity / Process', 'Baseline Profile', 'Observed Deviation', 'Z-Score', 'Indicator']],
      body: behavioralRationales.map((b) => [
        b.entity,
        b.baselineProfile,
        b.observedDeviation,
        `+${b.zScore.toFixed(2)}s`,
        b.indicator,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.4, cellPadding: 4.5, textColor: [30, 41, 59] },
      headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
      columnStyles: {
        0: { cellWidth: 96, font: 'courier' },
        3: { cellWidth: 44, font: 'courier', halign: 'right' },
      },
    });
    y = getLastTableY(doc, y + 60) + 14;
  }

  if (agents.length > 0) {
    y = ensureRoom(doc, y, 90);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text('1C. Autonomous AI Agent Fleet Decision State', marginX, y);
    y += 8;

    autoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX },
      head: [['Agent', 'Role', 'Status', 'Confidence', 'Latest Autonomous Action / Rationale']],
      body: agents.map((a) => [
        a.name,
        a.role,
        a.status.toUpperCase(),
        `${a.modelConfidence}%`,
        a.lastAction,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.4, cellPadding: 4.5, textColor: [30, 41, 59] },
      headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
      columnStyles: {
        2: { cellWidth: 52, font: 'courier' },
        3: { cellWidth: 50, font: 'courier', halign: 'right' },
      },
    });
    y = getLastTableY(doc, y + 60) + 18;
  }

  // ============================================================================
  // SECTION 2: AUTOMATED SOAR ACTIONS & KERNEL ENFORCEMENT AUDIT LOG
  // ============================================================================
  y = ensureRoom(doc, y, 110);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('2. Automated SOAR Actions & Synchronized Kernel Enforcement', marginX, y);
  y += 10;

  if (remediationDirectives.length > 0) {
    autoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX },
      head: [['Enforcement Layer', 'Automated Action Taken', 'Dispatched Kernel / Appliance Commands']],
      body: remediationDirectives.map((r) => [r.platform, r.action, r.commands]),
      theme: 'grid',
      styles: { fontSize: 7.5, cellPadding: 4.5, textColor: [30, 41, 59] },
      headStyles: { fillColor: [8, 51, 68], textColor: [207, 250, 254] },
      columnStyles: {
        0: { cellWidth: 105, fontStyle: 'bold' },
        2: { font: 'courier', fontSize: 7 },
      },
    });
    y = getLastTableY(doc, y + 70) + 14;
  }

  if (automatedStepRows.length > 0) {
    y = ensureRoom(doc, y, 100);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text('2A. SOAR Playbook Step-by-Step Execution Log', marginX, y);
    y += 8;

    autoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX },
      head: [['Playbook', 'Step', 'Target Platform', 'Dispatched Command', 'Status', 'Verification Log']],
      body: automatedStepRows.slice(0, 18).map((s) => [
        s.playbookId,
        `#${s.stepNumber}`,
        s.targetPlatform,
        s.command,
        s.status,
        s.logOutput,
      ]),
      theme: 'grid',
      styles: { fontSize: 7.1, cellPadding: 4, textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
      columnStyles: {
        0: { cellWidth: 56, font: 'courier' },
        1: { cellWidth: 28, font: 'courier', halign: 'center' },
        2: { cellWidth: 68 },
        3: { cellWidth: 138, font: 'courier', fontSize: 6.7 },
        4: { cellWidth: 56, font: 'courier' },
      },
    });
    y = getLastTableY(doc, y + 80) + 14;
  }

  if ((input.firewalls && input.firewalls.length > 0) || (input.edrSensors && input.edrSensors.length > 0)) {
    y = ensureRoom(doc, y, 90);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text('2B. Infrastructure Enforcement & Host Containment Posture at Export', marginX, y);
    y += 8;

    const postureRows = [
      ...(input.firewalls || []).slice(0, 6).map((fw) => [
        fw.name,
        `Firewall (${fw.osVersion})`,
        fw.ip,
        fw.status.toUpperCase(),
        `${fw.blockedToday.toLocaleString()} packets dropped · ${fw.activeRulesCount} rules`,
      ]),
      ...(input.edrSensors || []).slice(0, 6).map((edr) => [
        edr.hostname,
        `EDR (${edr.kernelEngine})`,
        edr.ip,
        edr.status.toUpperCase(),
        `Anomaly Score ${edr.anomalyScore}/100 · ${edr.suspiciousEvents.length} flagged syscalls`,
      ]),
    ];

    autoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX },
      head: [['Asset / Hostname', 'Control Type', 'IP Address', 'State', 'Telemetry Summary']],
      body: postureRows,
      theme: 'grid',
      styles: { fontSize: 7.3, cellPadding: 4, textColor: [30, 41, 59] },
      headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
      columnStyles: {
        0: { font: 'courier', cellWidth: 105 },
        2: { font: 'courier', cellWidth: 72 },
        3: { font: 'courier', cellWidth: 64 },
      },
    });
    y = getLastTableY(doc, y + 70) + 18;
  }

  // ============================================================================
  // SECTION 3: CHRONOLOGICAL INCIDENT TELEMETRY LOGS
  // ============================================================================
  y = ensureRoom(doc, y, 110);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(`3. Chronological Incident Telemetry Logs (${incidentLogs.length} Sealed Records)`, marginX, y);
  y += 10;

  autoTable(doc, {
    startY: y,
    margin: { left: marginX, right: marginX },
    head: [['UTC Time', 'Device / OS', 'Sev', 'Source -> Destination', 'Act', 'MITRE', 'Hash', 'Forensic Event Log']],
    body: incidentLogs.map((evt) => [
      evt.timestamp,
      `${evt.device}\n(${evt.platform})`,
      evt.severity.toUpperCase(),
      `${evt.srcIp}:${evt.srcPort} -> ${evt.dstIp}:${evt.dstPort}`,
      evt.action,
      evt.mitreTechnique || '-',
      deterministicShortHash(`${evt.id}|${evt.timestamp}|${evt.device}|${evt.message}`),
      evt.message,
    ]),
    theme: 'grid',
    styles: { fontSize: 6.7, cellPadding: 3.5, textColor: [30, 41, 59], overflow: 'linebreak' },
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
    columnStyles: {
      0: { cellWidth: 46, font: 'courier' },
      1: { cellWidth: 72, font: 'courier' },
      2: { cellWidth: 34, font: 'courier' },
      3: { cellWidth: 96, font: 'courier', fontSize: 6.2 },
      4: { cellWidth: 32, font: 'courier' },
      5: { cellWidth: 40, font: 'courier' },
      6: { cellWidth: 40, font: 'courier' },
    },
  });

  y = getLastTableY(doc, y + 90) + 20;

  // ============================================================================
  // SECTION 4: LEGAL EVIDENCE VAULT — SIGNED WITNESS STATEMENTS & SCREENSHOTS
  // ============================================================================
  y = ensureRoom(doc, y, 120);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text(
    `4. Legal Evidence Vault — Signed Witness Statements & Forensic Screenshots (${vaultExhibits.length} Attached)`,
    marginX,
    y
  );
  y += 10;

  if (vaultExhibits.length === 0) {
    doc.setFont('helvetica', 'italic');
    doc.setFontSize(8);
    doc.setTextColor(100, 116, 139);
    doc.text(
      'No external witness statements or forensic screenshots were attached from the Legal Evidence Vault for this export.',
      marginX,
      y + 8
    );
    y += 26;
  } else {
    autoTable(doc, {
      startY: y,
      margin: { left: marginX, right: marginX },
      head: [['Exhibit ID', 'Type', 'Title & Witness / Custodian', 'EU Legal Regime', 'SHA-256 Digest', 'Sealed UTC']],
      body: vaultExhibits.map((ex) => [
        ex.evidenceId,
        ex.exhibitType === 'FORENSIC_SCREENSHOT' ? 'SCREENSHOT' : 'WITNESS',
        `${ex.title}\n${ex.witnessName} (${ex.witnessRole})`,
        ex.jurisdictionRegime,
        ex.fileSha256.slice(0, 18) + '...',
        ex.signedAtUtc.replace('T', ' ').slice(0, 19) + 'Z',
      ]),
      theme: 'grid',
      styles: { fontSize: 7, cellPadding: 4, textColor: [30, 41, 59] },
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
      columnStyles: {
        0: { cellWidth: 74, font: 'courier' },
        1: { cellWidth: 58, font: 'courier' },
        4: { cellWidth: 86, font: 'courier' },
        5: { cellWidth: 76, font: 'courier' },
      },
    });
    y = getLastTableY(doc, y + 70) + 14;

    for (const ex of vaultExhibits) {
      if (ex.exhibitType === 'WITNESS_STATEMENT') {
        const statementLines = doc.splitTextToSize(
          ex.statementText || 'Sworn testimony sealed in Legal Evidence Vault.',
          contentWidth - 20
        );
        const boxHeight = Math.min(280, 74 + statementLines.slice(0, 14).length * 9.5);
        y = ensureRoom(doc, y, boxHeight + 14);

        doc.setFillColor(248, 250, 252);
        doc.setDrawColor(148, 163, 184);
        doc.roundedRect(marginX, y, contentWidth, boxHeight, 4, 4, 'FD');

        doc.setFont('helvetica', 'bold');
        doc.setFontSize(8.8);
        doc.setTextColor(15, 23, 42);
        doc.text(`[${ex.evidenceId}] SWORN WITNESS STATEMENT — ${ex.title}`, marginX + 10, y + 15);

        doc.setFont('helvetica', 'normal');
        doc.setFontSize(7.6);
        doc.setTextColor(51, 65, 85);
        doc.text(
          `Deponent: ${ex.witnessName} (${ex.witnessRole}, ${ex.organization})  |  Incident: ${ex.incidentId}  |  Regime: ${ex.jurisdictionRegime}`,
          marginX + 10,
          y + 27
        );

        doc.setFont('helvetica', 'normal');
        doc.setFontSize(8);
        doc.setTextColor(15, 23, 42);
        doc.text(statementLines.slice(0, 14), marginX + 10, y + 42);

        doc.setFont('courier', 'normal');
        doc.setFontSize(6.6);
        doc.setTextColor(71, 85, 105);
        doc.text(
          `SHA256:${ex.envelopeSha256.slice(0, 32)}... | Ed25519:${ex.ed25519Signature.slice(0, 28)}... | Key:${ex.signerKeyId}`,
          marginX + 10,
          y + boxHeight - 10
        );

        y += boxHeight + 12;
      } else {
        const hasPreview = Boolean(ex.previewDataUrl && ex.previewDataUrl.startsWith('data:image/'));
        const blockHeight = hasPreview ? 218 : 74;
        y = ensureRoom(doc, y, blockHeight + 14);

        doc.setFillColor(248, 250, 252);
        doc.setDrawColor(148, 163, 184);
        doc.roundedRect(marginX, y, contentWidth, blockHeight, 4, 4, 'FD');

        doc.setFont('helvetica', 'bold');
        doc.setFontSize(8.8);
        doc.setTextColor(15, 23, 42);
        doc.text(`[${ex.evidenceId}] FORENSIC SCREENSHOT — ${ex.title}`, marginX + 10, y + 15);

        doc.setFont('helvetica', 'normal');
        doc.setFontSize(7.5);
        doc.setTextColor(51, 65, 85);
        doc.text(
          `Custodian: ${ex.witnessName} (${ex.organization})  |  File: ${ex.fileName} (${Math.max(1, Math.round(ex.fileSizeBytes / 1024))} KB, ${ex.mimeType})`,
          marginX + 10,
          y + 27
        );

        if (ex.statementText) {
          const noteLines = doc.splitTextToSize(`Forensic Note: ${ex.statementText}`, contentWidth - 20);
          doc.text(noteLines.slice(0, 2), marginX + 10, y + 38);
        }

        if (hasPreview && ex.previewDataUrl) {
          try {
            const imgFmt = ex.previewDataUrl.includes('image/png') ? 'PNG' : 'JPEG';
            doc.addImage(ex.previewDataUrl, imgFmt, marginX + 10, y + 54, 240, 136);
          } catch {
            doc.setFont('courier', 'normal');
            doc.setFontSize(7);
            doc.text('Binary image preview omitted; verify original artifact via SHA-256 digest below.', marginX + 10, y + 72);
          }
        }

        doc.setFont('courier', 'normal');
        doc.setFontSize(6.6);
        doc.setTextColor(71, 85, 105);
        doc.text(
          `File SHA256:${ex.fileSha256.slice(0, 32)}... | Ed25519:${ex.ed25519Signature.slice(0, 28)}... | ${ex.rfc3161Imprint}`,
          marginX + 10,
          y + blockHeight - 10
        );

        y += blockHeight + 12;
      }
    }
  }

  // ============================================================================
  // SECTION 5: CUSTODIAN & LEGAL COUNSEL SIGN-OFF BLOCK
  // ============================================================================
  y = ensureRoom(doc, y, 115);
  doc.setDrawColor(148, 163, 184);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(marginX, y, contentWidth, 96, 4, 4, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(15, 23, 42);
  doc.text('5. CHAIN-OF-CUSTODY SIGN-OFF & JUDICIAL VERIFICATION', marginX + 10, y + 16);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(51, 65, 85);
  doc.text(`Forensic Custodian: ${att.custodianName} (${att.custodianEmail})`, marginX + 10, y + 34);
  doc.text('Signature: __________________________________    Date (UTC): ___________________', marginX + 10, y + 52);
  doc.text('Legal Counsel / Commissaire de Justice Counter-Sign: ___________________________', marginX + 10, y + 72);
  doc.setFont('courier', 'normal');
  doc.setFontSize(6.8);
  doc.text(`Verify Ed25519 Signature with Key ID ${att.signerKeyId} against Seal ${att.sealId}`, marginX + 10, y + 87);

  // Stamp running footer with seal ID & SHA-256 prefix on EVERY page
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p += 1) {
    doc.setPage(p);
    const pageH = doc.internal.pageSize.getHeight();
    doc.setDrawColor(203, 213, 225);
    doc.line(marginX, pageH - 34, pageWidth - marginX, pageH - 34);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.2);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `AEGISCORE SIGNED LEGAL EVIDENCE | ${att.sealId} | SHA256:${att.sha256Digest.slice(0, 16)}...`,
      marginX,
      pageH - 20
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - marginX, pageH - 20, { align: 'right' });
  }

  const safeCaseRef = att.caseReference.replace(/[^a-zA-Z0-9_-]/g, '_').slice(0, 32);
  const fileName = `AegisCore-Signed-Legal-Evidence-${safeCaseRef}-${att.incidentId}-${new Date()
    .toISOString()
    .slice(0, 10)}.pdf`;
  doc.save(fileName);

  return {
    fileName,
    attestation: att,
    counts: {
      incidentLogs: incidentLogs.length,
      aiRationales: mitreRationales.length + behavioralRationales.length + agents.length,
      automatedActions: remediationDirectives.length + automatedStepRows.length,
      vaultExhibitsIncluded: vaultExhibits.length,
    },
  };
}
