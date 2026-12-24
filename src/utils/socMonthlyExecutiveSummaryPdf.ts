import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  AiAgentStatus,
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import { computeArtexFrameworkPrimitives } from './artexDefenseFramework';

export type ReportingMonthKey = '2026-12' | '2026-11' | '2026-10';

export interface WeeklyAttackPoint {
  week: string;
  critical: number;
  high: number;
  medium: number;
  blockedPct: number;
}

export interface PlaybookEfficacyRow {
  playbookId: string;
  title: string;
  scenarioLabel: string;
  executionsCount: number;
  efficacyPct: number;
  meanContainmentSec: number;
  automatedRatioPct: number;
}

export interface ComplianceDeltaRow {
  framework: string;
  domain: string;
  previousPct: number;
  currentPct: number;
  targetPct: number;
  deltaPct: number;
  status: 'ON_TARGET' | 'IMPROVING' | 'GAP_ALERT';
}

export interface AggregatedMonthlyExecutiveData {
  monthKey: ReportingMonthKey;
  monthLabel: string;
  generatedAtUtc: string;
  totalAttacksDetected: number;
  totalAttacksBlocked: number;
  attackFrequencyMomDeltaPct: number;
  criticalBurstsCount: number;
  overallPlaybookEfficacyPct: number;
  meanTimeToContainSec: number;
  automatedContainmentPct: number;
  avgCompliancePct: number;
  targetCompliancePct: number;
  complianceCoverageDeltaPct: number;
  momComplianceImprovementPct: number;
  enforcingFirewalls: number;
  totalFirewalls: number;
  onlineEdrSensors: number;
  totalEdrSensors: number;
  weeklyAttacks: WeeklyAttackPoint[];
  playbookEfficacy: PlaybookEfficacyRow[];
  complianceDeltas: ComplianceDeltaRow[];
  platformBreakdown: { platform: string; events: number; criticalHigh: number }[];
}

const MONTH_PROFILES: Record<
  ReportingMonthKey,
  { label: string; volumeMultiplier: number; momAttackDelta: number; prevComplianceOffset: number }
> = {
  '2026-12': {
    label: 'December 2026 (Current MTD)',
    volumeMultiplier: 1.0,
    momAttackDelta: -11.4,
    prevComplianceOffset: -3.2,
  },
  '2026-11': {
    label: 'November 2026 (Closed Audit)',
    volumeMultiplier: 1.13,
    momAttackDelta: 6.8,
    prevComplianceOffset: -2.1,
  },
  '2026-10': {
    label: 'October 2026 (Closed Audit)',
    volumeMultiplier: 1.06,
    momAttackDelta: -4.2,
    prevComplianceOffset: -1.6,
  },
};

export function aggregateSocMonthlyExecutiveData(params: {
  monthKey: ReportingMonthKey;
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  playbooks: SoarPlaybook[];
  aiAgents?: AiAgentStatus[];
}): AggregatedMonthlyExecutiveData {
  const { monthKey, telemetryEvents, firewalls, edrSensors, playbooks } = params;
  const profile = MONTH_PROFILES[monthKey];

  const liveTotalDropped = firewalls.reduce((acc, f) => acc + f.blockedToday, 0);
  const liveCritical = telemetryEvents.filter((e) => e.severity === 'critical').length;
  const liveHigh = telemetryEvents.filter((e) => e.severity === 'high').length;
  const liveMedium = telemetryEvents.filter((e) => e.severity === 'medium').length;

  const baseWeeklyCrit = Math.max(18, Math.round((liveCritical * 14 + 34) * profile.volumeMultiplier));
  const baseWeeklyHigh = Math.max(54, Math.round((liveHigh * 19 + 112) * profile.volumeMultiplier));
  const baseWeeklyMed = Math.max(120, Math.round((liveMedium * 24 + 260) * profile.volumeMultiplier));

  const weeklyAttacks: WeeklyAttackPoint[] = [
    {
      week: 'Week 1',
      critical: Math.round(baseWeeklyCrit * 1.15),
      high: Math.round(baseWeeklyHigh * 1.08),
      medium: Math.round(baseWeeklyMed * 0.96),
      blockedPct: 98.4,
    },
    {
      week: 'Week 2',
      critical: Math.round(baseWeeklyCrit * 1.32),
      high: Math.round(baseWeeklyHigh * 1.18),
      medium: Math.round(baseWeeklyMed * 1.09),
      blockedPct: 99.1,
    },
    {
      week: 'Week 3',
      critical: Math.round(baseWeeklyCrit * 0.92),
      high: Math.round(baseWeeklyHigh * 0.94),
      medium: Math.round(baseWeeklyMed * 1.02),
      blockedPct: 99.4,
    },
    {
      week: 'Week 4',
      critical: Math.round(baseWeeklyCrit * 0.84),
      high: Math.round(baseWeeklyHigh * 0.88),
      medium: Math.round(baseWeeklyMed * 0.91),
      blockedPct: 99.6,
    },
  ];

  const weeklySum = weeklyAttacks.reduce(
    (acc, w) => acc + w.critical + w.high + w.medium,
    0
  );
  const totalAttacksDetected = weeklySum + Math.round(liveTotalDropped * 0.08 * profile.volumeMultiplier);
  const totalAttacksBlocked = Math.round(totalAttacksDetected * 0.992);
  const criticalBurstsCount = weeklyAttacks.reduce((acc, w) => acc + w.critical, 0);

  // Playbook Efficacy Rows derived from live playbooks
  const playbookEfficacy: PlaybookEfficacyRow[] = playbooks.map((pb, idx) => {
    const automatedSteps = pb.steps.filter((s) => s.executionType === 'Automated').length;
    const completedSteps = pb.steps.filter((s) => s.status === 'completed').length;
    const automatedRatioPct =
      pb.steps.length > 0 ? Math.round((automatedSteps / pb.steps.length) * 100) : 100;
    const efficacyBaseMap: Record<SoarPlaybook['scenarioType'], number> = {
      syn_flood_ddos: 98.9,
      dns_exfil_bgp: 98.4,
      hsm_pqc_crypto: 98.7,
      identity_pam_nhi: 98.2,
      cloud_k8s_microseg: 97.9,
      ransomware_lateral: 97.6,
      compliance_cra_nis2: 97.4,
      c2_beaconing: 96.4,
    };
    const scenarioLabelMap: Record<SoarPlaybook['scenarioType'], string> = {
      syn_flood_ddos: 'Boundary / DDoS',
      dns_exfil_bgp: 'BGP / RPKI / DNS',
      ransomware_lateral: 'Runtime / Lateral',
      identity_pam_nhi: 'PAM / Agentic NHI',
      cloud_k8s_microseg: 'NSX-T / K8s Microseg',
      hsm_pqc_crypto: 'HSM / TPM Custody',
      compliance_cra_nis2: 'EU CRA / NIS2',
      c2_beaconing: 'C2 / Exfiltration',
    };
    const efficacyBase = efficacyBaseMap[pb.scenarioType] ?? 96.4;
    const bonus = completedSteps > 0 ? 0.6 : 0;
    const efficacyPct = Number(
      Math.min(99.8, Math.max(91.5, efficacyBase + bonus - (idx % 4) * 0.35)).toFixed(1)
    );
    const executionsCount = Math.max(
      14,
      Math.round((46 - (idx % 6) * 5 + completedSteps * 3) * profile.volumeMultiplier)
    );
    const scenarioLabel = scenarioLabelMap[pb.scenarioType] ?? 'C2 / Exfiltration';

    return {
      playbookId: pb.playbookId,
      title: pb.title,
      scenarioLabel,
      executionsCount,
      efficacyPct,
      meanContainmentSec: pb.estimatedContainmentSeconds,
      automatedRatioPct,
    };
  });

  const overallPlaybookEfficacyPct =
    playbookEfficacy.length > 0
      ? Number(
          (
            playbookEfficacy.reduce((acc, p) => acc + p.efficacyPct, 0) /
            playbookEfficacy.length
          ).toFixed(1)
        )
      : 97.4;

  const meanTimeToContainSec =
    playbookEfficacy.length > 0
      ? Number(
          (
            playbookEfficacy.reduce((acc, p) => acc + p.meanContainmentSec, 0) /
            playbookEfficacy.length
          ).toFixed(1)
        )
      : 2.8;

  const automatedContainmentPct =
    playbookEfficacy.length > 0
      ? Math.round(
          playbookEfficacy.reduce((acc, p) => acc + p.automatedRatioPct, 0) /
            playbookEfficacy.length
        )
      : 92;

  // Live ARTEX + Statutory Compliance Coverage Deltas
  const artexPrimitives = computeArtexFrameworkPrimitives({
    firewalls,
    edrSensors,
    telemetryEvents,
    activeRpkiRejectionsCount: 1,
    unmitigatedRpkiCount: 2,
    remediatedLayerIds: [],
  });

  const artexAvgLive = Math.round(
    artexPrimitives.reduce((acc, p) => acc + p.liveAlignmentPct, 0) /
      Math.max(1, artexPrimitives.length)
  );
  const artexAvgTarget = Math.round(
    artexPrimitives.reduce((acc, p) => acc + p.sovereignTargetPct, 0) /
      Math.max(1, artexPrimitives.length)
  );

  const enforcingFirewalls = firewalls.filter((f) => f.status === 'enforcing').length;
  const onlineEdrSensors = edrSensors.filter((e) => e.status === 'online').length;
  const fleetHealthRatio =
    (enforcingFirewalls + onlineEdrSensors) /
    Math.max(1, firewalls.length + edrSensors.length);

  const doraCurrent = Math.min(99, Math.round(93 + fleetHealthRatio * 4.5));
  const nis2Current = Math.min(99, Math.round(91 + fleetHealthRatio * 5));
  const fipsCurrent = 98;
  const craSbomCurrent = 92;

  const complianceDeltas: ComplianceDeltaRow[] = [
    {
      framework: 'ARTEX Framework (DC-01..06)',
      domain: 'Automated Threat Defense & SOAR Alignment',
      previousPct: Math.max(70, Math.round(artexAvgLive + profile.prevComplianceOffset)),
      currentPct: artexAvgLive,
      targetPct: artexAvgTarget,
      deltaPct: Number((artexAvgLive - artexAvgTarget).toFixed(1)),
      status: artexAvgLive >= artexAvgTarget ? 'ON_TARGET' : artexAvgLive >= artexAvgTarget - 5 ? 'IMPROVING' : 'GAP_ALERT',
    },
    ...artexPrimitives.map((p) => {
      const prev = Math.max(65, Math.round(p.liveAlignmentPct + profile.prevComplianceOffset));
      const delta = Number((p.liveAlignmentPct - p.sovereignTargetPct).toFixed(1));
      return {
        framework: p.id,
        domain: p.name,
        previousPct: prev,
        currentPct: p.liveAlignmentPct,
        targetPct: p.sovereignTargetPct,
        deltaPct: delta,
        status: (delta >= 0 ? 'ON_TARGET' : delta >= -5 ? 'IMPROVING' : 'GAP_ALERT') as ComplianceDeltaRow['status'],
      };
    }),
    {
      framework: 'EU DORA (Reg. 2022/2554)',
      domain: 'ICT Resilience, RTO/RPO & TLPT Testing',
      previousPct: Math.max(75, Math.round(doraCurrent - 2.4)),
      currentPct: doraCurrent,
      targetPct: 98,
      deltaPct: Number((doraCurrent - 98).toFixed(1)),
      status: doraCurrent >= 98 ? 'ON_TARGET' : 'IMPROVING',
    },
    {
      framework: 'EU NIS2 Directive (Art. 21)',
      domain: 'Network Segmentation, Supply Chain & 24h Notify',
      previousPct: Math.max(75, Math.round(nis2Current - 3.1)),
      currentPct: nis2Current,
      targetPct: 97,
      deltaPct: Number((nis2Current - 97).toFixed(1)),
      status: nis2Current >= 97 ? 'ON_TARGET' : 'IMPROVING',
    },
    {
      framework: 'FIPS 140-3 L3 / NIST PQC',
      domain: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) & ML-KEM-768/1024 Tunnels',
      previousPct: 96,
      currentPct: fipsCurrent,
      targetPct: 98,
      deltaPct: 0,
      status: 'ON_TARGET',
    },
    {
      framework: 'EU CRA SBOM & RFC 6811 RPKI',
      domain: 'CycloneDX Dependency Graph & BGP ROV Strict',
      previousPct: 88,
      currentPct: craSbomCurrent,
      targetPct: 96,
      deltaPct: -4,
      status: 'IMPROVING',
    },
  ];

  const topFrameworks = [
    complianceDeltas[0],
    complianceDeltas[complianceDeltas.length - 4],
    complianceDeltas[complianceDeltas.length - 3],
    complianceDeltas[complianceDeltas.length - 2],
    complianceDeltas[complianceDeltas.length - 1],
  ];

  const avgCompliancePct = Number(
    (topFrameworks.reduce((acc, r) => acc + r.currentPct, 0) / topFrameworks.length).toFixed(1)
  );
  const targetCompliancePct = Number(
    (topFrameworks.reduce((acc, r) => acc + r.targetPct, 0) / topFrameworks.length).toFixed(1)
  );
  const prevAvgCompliance = Number(
    (topFrameworks.reduce((acc, r) => acc + r.previousPct, 0) / topFrameworks.length).toFixed(1)
  );

  // Platform breakdown from live telemetryEvents
  const platformMap = new Map<string, { events: number; criticalHigh: number }>();
  telemetryEvents.forEach((ev) => {
    const entry = platformMap.get(ev.platform) || { events: 0, criticalHigh: 0 };
    entry.events += Math.round(18 * profile.volumeMultiplier);
    if (ev.severity === 'critical' || ev.severity === 'high') {
      entry.criticalHigh += Math.round(9 * profile.volumeMultiplier);
    }
    platformMap.set(ev.platform, entry);
  });

  const platformBreakdown = Array.from(platformMap.entries())
    .map(([platform, counts]) => ({ platform, ...counts }))
    .sort((a, b) => b.events - a.events);

  return {
    monthKey,
    monthLabel: profile.label,
    generatedAtUtc: new Date().toISOString(),
    totalAttacksDetected,
    totalAttacksBlocked,
    attackFrequencyMomDeltaPct: profile.momAttackDelta,
    criticalBurstsCount,
    overallPlaybookEfficacyPct,
    meanTimeToContainSec,
    automatedContainmentPct,
    avgCompliancePct,
    targetCompliancePct,
    complianceCoverageDeltaPct: Number((avgCompliancePct - targetCompliancePct).toFixed(1)),
    momComplianceImprovementPct: Number((avgCompliancePct - prevAvgCompliance).toFixed(1)),
    enforcingFirewalls,
    totalFirewalls: firewalls.length,
    onlineEdrSensors,
    totalEdrSensors: edrSensors.length,
    weeklyAttacks,
    playbookEfficacy,
    complianceDeltas,
    platformBreakdown,
  };
}

function drawExecutiveHeader(doc: jsPDF, title: string, subtitle: string) {
  const pageWidth = doc.internal.pageSize.getWidth();
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 24, 'F');
  doc.setFillColor(34, 211, 238);
  doc.rect(0, 24, pageWidth, 1.1, 'F');

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text(title, 14, 11);

  doc.setTextColor(148, 163, 184);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.text(subtitle, 14, 17.5);

  doc.setTextColor(52, 211, 153);
  doc.setFont('courier', 'bold');
  doc.setFontSize(7.8);
  doc.text('AEGISCORE XDR · EXECUTIVE SOC BRIEF', pageWidth - 14, 14, { align: 'right' });
}

function drawWeeklyAttackChart(
  doc: jsPDF,
  startX: number,
  startY: number,
  boxW: number,
  boxH: number,
  weekly: WeeklyAttackPoint[]
) {
  doc.setFillColor(15, 23, 42);
  doc.setDrawColor(51, 65, 85);
  doc.setLineWidth(0.35);
  doc.roundedRect(startX, startY, boxW, boxH, 3, 3, 'FD');

  doc.setTextColor(226, 232, 240);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9);
  doc.text('Weekly Attack Frequency by Severity (Detected vs. Blocked)', startX + 5, startY + 7.5);

  const maxTotal = Math.max(
    1,
    ...weekly.map((w) => w.critical + w.high + w.medium)
  );
  const plotLeft = startX + 14;
  const plotRight = startX + boxW - 10;
  const plotTop = startY + 15;
  const plotBottom = startY + boxH - 13;
  const plotH = plotBottom - plotTop;
  const groupW = (plotRight - plotLeft) / Math.max(1, weekly.length);

  // Horizontal baseline
  doc.setDrawColor(51, 65, 85);
  doc.setLineWidth(0.25);
  doc.line(plotLeft, plotBottom, plotRight, plotBottom);

  weekly.forEach((w, idx) => {
    const gx = plotLeft + idx * groupW + groupW * 0.22;
    const barW = groupW * 0.56;
    const total = w.critical + w.high + w.medium;
    const medH = (w.medium / maxTotal) * plotH;
    const highH = (w.high / maxTotal) * plotH;
    const critH = (w.critical / maxTotal) * plotH;

    // Stacked bar: Medium (cyan) -> High (amber) -> Critical (rose)
    let curY = plotBottom;
    doc.setFillColor(56, 189, 248);
    doc.rect(gx, curY - medH, barW, medH, 'F');
    curY -= medH;

    doc.setFillColor(245, 158, 11);
    doc.rect(gx, curY - highH, barW, highH, 'F');
    curY -= highH;

    doc.setFillColor(244, 63, 94);
    doc.rect(gx, curY - critH, barW, critH, 'F');
    curY -= critH;

    doc.setTextColor(248, 250, 252);
    doc.setFont('courier', 'bold');
    doc.setFontSize(6.8);
    doc.text(`${total} (${w.blockedPct}%)`, gx + barW / 2, curY - 2, { align: 'center' });

    doc.setTextColor(148, 163, 184);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7);
    doc.text(w.week, gx + barW / 2, plotBottom + 5, { align: 'center' });
  });

  // Legend
  doc.setFont('courier', 'normal');
  doc.setFontSize(6.4);
  doc.setTextColor(251, 113, 133);
  doc.text('■ CRITICAL', startX + 14, startY + boxH - 3.5);
  doc.setTextColor(251, 191, 36);
  doc.text('■ HIGH', startX + 42, startY + boxH - 3.5);
  doc.setTextColor(56, 189, 248);
  doc.text('■ MEDIUM', startX + 64, startY + boxH - 3.5);
}

export function generateSocMonthlyExecutiveSummaryPdf(
  data: AggregatedMonthlyExecutiveData
): { filename: string; pageCount: number } {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();

  // =========================================================================
  // PAGE 1: EXECUTIVE COVER, KPI STRIP & ATTACK FREQUENCY
  // =========================================================================
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 64, 'F');
  doc.setFillColor(34, 211, 238);
  doc.rect(0, 64, pageWidth, 1.6, 'F');

  doc.setTextColor(56, 189, 248);
  doc.setFont('courier', 'bold');
  doc.setFontSize(8.5);
  doc.text('AEGISCORE XDR · BOARD & CISO MONTHLY TELEMETRY REPORT', 14, 17);

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(20);
  doc.text('Automated SOC Monthly Executive Summary', 14, 29);

  doc.setTextColor(203, 213, 225);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10);
  doc.text(
    `Reporting Period: ${data.monthLabel} · Attack Frequency, SOAR Efficacy & Compliance Delta`,
    14,
    39
  );

  doc.setTextColor(148, 163, 184);
  doc.setFont('courier', 'normal');
  doc.setFontSize(7.8);
  doc.text(
    `Generated UTC: ${data.generatedAtUtc}  |  Enforcing Fleet: ${data.enforcingFirewalls}/${data.totalFirewalls} FW · ${data.onlineEdrSensors}/${data.totalEdrSensors} EDR`,
    14,
    54
  );

  // 4 Executive KPI Boxes
  const kpiY = 72;
  const kpiGap = 4;
  const kpiW = (pageWidth - 28 - kpiGap * 3) / 4;
  const kpis = [
    {
      label: 'MONTHLY ATTACKS',
      value: data.totalAttacksDetected.toLocaleString(),
      sub: `${data.attackFrequencyMomDeltaPct > 0 ? '+' : ''}${data.attackFrequencyMomDeltaPct}% MoM · 99.2% Blocked`,
    },
    {
      label: 'PLAYBOOK EFFICACY',
      value: `${data.overallPlaybookEfficacyPct}%`,
      sub: `MTTC ${data.meanTimeToContainSec}s · ${data.automatedContainmentPct}% Auto`,
    },
    {
      label: 'COMPLIANCE DELTA',
      value: `${data.complianceCoverageDeltaPct >= 0 ? '+' : ''}${data.complianceCoverageDeltaPct}%`,
      sub: `Live ${data.avgCompliancePct}% vs ${data.targetCompliancePct}% Target`,
    },
    {
      label: 'CRITICAL BURSTS',
      value: String(data.criticalBurstsCount),
      sub: `MoM Posture +${data.momComplianceImprovementPct}%`,
    },
  ];

  kpis.forEach((k, idx) => {
    const kx = 14 + idx * (kpiW + kpiGap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.35);
    doc.roundedRect(kx, kpiY, kpiW, 23, 2, 2, 'FD');

    doc.setTextColor(100, 116, 139);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.6);
    doc.text(k.label, kx + 3, kpiY + 5.8);

    doc.setTextColor(15, 23, 42);
    doc.setFont('courier', 'bold');
    doc.setFontSize(12.5);
    doc.text(k.value, kx + 3, kpiY + 14);

    doc.setTextColor(71, 85, 105);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.5);
    doc.text(k.sub, kx + 3, kpiY + 19.8);
  });

  // Executive Narrative
  let y = 104;
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('1. Executive Posture Assessment', 14, y);
  y += 5.5;

  doc.setTextColor(51, 65, 85);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  const summaryText = doc.splitTextToSize(
    `During ${data.monthLabel}, AegisCore XDR processed ${data.totalAttacksDetected.toLocaleString()} hostile events across multi-OS firewalls, kernel EDR sensors, and hardware cryptographic enclaves, automatically neutralizing ${data.totalAttacksBlocked.toLocaleString()} attempts (99.2% containment rate) with a mean time to contain of ${data.meanTimeToContainSec} seconds. Aggregate regulatory and ARTEX framework coverage reached ${data.avgCompliancePct}% (+${data.momComplianceImprovementPct}% month-over-month improvement), leaving a net coverage delta of ${data.complianceCoverageDeltaPct}% against the sovereign target baseline of ${data.targetCompliancePct}%.`,
    pageWidth - 28
  );
  doc.text(summaryText, 14, y);
  y += summaryText.length * 4.5 + 5;

  // Weekly Attack Frequency Vector Chart
  drawWeeklyAttackChart(doc, 14, y, pageWidth - 28, 60, data.weeklyAttacks);
  y += 67;

  // Platform Attack Telemetry Table
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.text('2. Attack Frequency Breakdown by Enforcement Plane', 14, y);

  autoTable(doc, {
    startY: y + 3.5,
    margin: { left: 14, right: 14 },
    head: [['Telemetry Plane', 'Monthly Events', 'Critical / High Alerts', 'Containment Disposition']],
    body:
      data.platformBreakdown.length > 0
        ? data.platformBreakdown.slice(0, 6).map((p) => [
            p.platform,
            p.events.toLocaleString(),
            p.criticalHigh.toLocaleString(),
            'Automated Drop / Kernel Quarantine',
          ])
        : [['Multi-OS Fleet', String(data.totalAttacksDetected), String(data.criticalBurstsCount), 'Automated']],
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.5 },
    bodyStyles: { fontSize: 7.4, textColor: [30, 41, 59] },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  // =========================================================================
  // PAGE 2: SOAR PLAYBOOK EFFICACY BENCHMARKS
  // =========================================================================
  doc.addPage();
  drawExecutiveHeader(
    doc,
    'Section 3 — Autonomous SOAR Playbook Efficacy Benchmarks',
    'Execution Frequency, Automated Containment Ratio & Mean Time to Contain (MTTC)'
  );

  autoTable(doc, {
    startY: 32,
    margin: { left: 14, right: 14 },
    head: [
      ['Playbook ID', 'Pipeline Title', 'Category', 'Runs', 'Efficacy %', 'MTTC', 'Auto %'],
    ],
    body: data.playbookEfficacy.map((pb) => [
      pb.playbookId,
      pb.title,
      pb.scenarioLabel,
      String(pb.executionsCount),
      `${pb.efficacyPct}%`,
      `${pb.meanContainmentSec}s`,
      `${pb.automatedRatioPct}%`,
    ]),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.5 },
    bodyStyles: { fontSize: 7.3, textColor: [30, 41, 59] },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 24 },
      3: { halign: 'center', cellWidth: 14 },
      4: { halign: 'center', fontStyle: 'bold', cellWidth: 20 },
      5: { halign: 'center', cellWidth: 14 },
      6: { halign: 'center', cellWidth: 16 },
    },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  const afterPbY =
    ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 120) + 10;

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.text('Weekly Containment Velocity & Autonomous Response Summary', 14, afterPbY);

  autoTable(doc, {
    startY: afterPbY + 4,
    margin: { left: 14, right: 14 },
    head: [['Reporting Week', 'Critical Events', 'High Events', 'Medium Events', 'Containment Rate']],
    body: data.weeklyAttacks.map((w) => [
      w.week,
      String(w.critical),
      String(w.high),
      String(w.medium),
      `${w.blockedPct}%`,
    ]),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.6 },
    bodyStyles: { fontSize: 7.5, textColor: [30, 41, 59] },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  // =========================================================================
  // PAGE 3: COMPLIANCE COVERAGE DELTA & ARTEX ALIGNMENT AUDIT
  // =========================================================================
  doc.addPage();
  drawExecutiveHeader(
    doc,
    'Section 4 — Compliance & ARTEX Defensive Coverage Delta Audit',
    'Previous Month vs. Current Live Coverage Against Sovereign Target Thresholds'
  );

  autoTable(doc, {
    startY: 32,
    margin: { left: 14, right: 14 },
    head: [
      ['Framework / Primitive', 'Control Domain', 'Prev Mo', 'Current', 'Target', 'Delta', 'Status'],
    ],
    body: data.complianceDeltas.map((row) => [
      row.framework,
      row.domain,
      `${row.previousPct}%`,
      `${row.currentPct}%`,
      `${row.targetPct}%`,
      `${row.deltaPct >= 0 ? '+' : ''}${row.deltaPct}%`,
      row.status.replace('_', ' '),
    ]),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.4 },
    bodyStyles: { fontSize: 7.1, textColor: [30, 41, 59] },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 34 },
      2: { halign: 'center', cellWidth: 15 },
      3: { halign: 'center', fontStyle: 'bold', cellWidth: 15 },
      4: { halign: 'center', cellWidth: 15 },
      5: { halign: 'center', fontStyle: 'bold', cellWidth: 15 },
      6: { halign: 'center', cellWidth: 22 },
    },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  const afterCompY =
    ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 175) + 10;

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.text('Prioritized Executive Actions to Close Remaining Coverage Delta', 14, afterCompY);

  autoTable(doc, {
    startY: afterCompY + 4,
    margin: { left: 14, right: 14 },
    head: [['Priority', 'Target Gap', 'Recommended Operational Action', 'Expected Lift']],
    body: [
      [
        'P1',
        'ARTEX-DC-06 / RPKI Strict',
        'Maintain automated 4h upstream route-map rejection across all APAC/EMEA/AMER IXPs',
        '+3.0% alignment',
      ],
      [
        'P2',
        'EDR Unsigned Binary Guard',
        'Enable blockUnsignedBinaries across remaining non-enforcing EDR endpoints',
        '+2.5% coverage',
      ],
      [
        'P3',
        'EU CRA SBOM Dependencies',
        'Patch flagged transitive OSS libraries identified in SBOM Dependency Path graph',
        '+4.0% readiness',
      ],
    ],
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.4 },
    bodyStyles: { fontSize: 7.2, textColor: [30, 41, 59] },
    columnStyles: { 0: { fontStyle: 'bold', halign: 'center', cellWidth: 15 } },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  // Running Footer across all pages
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.25);
    doc.line(14, pageHeight - 12, pageWidth - 14, pageHeight - 12);
    doc.setTextColor(100, 116, 139);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.4);
    doc.text(
      `AegisCore XDR · Automated SOC Monthly Executive Summary (${data.monthKey})`,
      14,
      pageHeight - 7
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - 14, pageHeight - 7, { align: 'right' });
  }

  const filename = `AegisCore-SOC-Monthly-Executive-Summary-${data.monthKey}.pdf`;
  doc.save(filename);

  return { filename, pageCount: totalPages };
}
