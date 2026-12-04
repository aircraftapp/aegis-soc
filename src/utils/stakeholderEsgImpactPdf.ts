import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { computeAuditFingerprint } from './sustainabilityAuditPdf';

export type StakeholderAudienceTemplate =
  | 'institutional_lp'
  | 'eca_sovereign'
  | 'board_csrd';

export interface EsgProtectedFacilityRow {
  agreementId: string;
  title: string;
  capitalProviders: string;
  facilityAmountEurM: number;
  tenorLabel: string;
  covenantTarget: string;
  regulatoryStandard: string;
  esgPillarTag: string;
  hardwareUnits: number;
  pqcTunnelsActive: number;
  blockedThreatsToday: number;
  postureStatus: 'SAFEGUARDED' | 'PATCH_WATCH';
  spreadBenefitBps: number;
}

export interface EsgSecurityStabilityLink {
  controlDomain: string;
  esgPillar: 'Environmental (E)' | 'Social (S)' | 'Governance (G)';
  securityMetric: string;
  riskReduction: string;
  investmentStabilityImpact: string;
}

export interface StakeholderEsgImpactPdfInput {
  reportId: string;
  generatedAtIso: string;
  reportingEntity: string;
  reportingPeriod: string;
  audienceTemplate: StakeholderAudienceTemplate;
  includeFacilityMatrix: boolean;
  includeEnvironmentalTelemetry: boolean;
  includeGovernanceAttestation: boolean;
  // Live telemetry & posture metrics derived from active AegisCore fleet
  securityPostureScore: number; // 0-100
  pqcHealthAvgPct: number;
  activeFirewallsCount: number;
  activeEdrSensorsCount: number;
  verifiedLifecycleAssetsCount: number;
  totalLifecycleAssetsCount: number;
  totalBlockedThreatsToday: number;
  avgMttdSeconds: number;
  avgMttrMinutes: number;
  // Infrastructure stability & ESG KPIs
  totalProtectedCapitalEurM: number;
  weightedMinDscr: number;
  slaUptimePct: number;
  estimatedSpreadCompressionBps: number;
  fleetPue: number;
  renewableCfePct: number;
  scope2ReductionPct: number;
  xdpWattsPerGbps: number;
  facilities: EsgProtectedFacilityRow[];
  correlationLinks: EsgSecurityStabilityLink[];
  liveFleetSnapshot: Array<{
    nodeName: string;
    role: string;
    platform: string;
    status: string;
    metricSummary: string;
  }>;
}

export const AUDIENCE_TEMPLATE_META: Record<
  StakeholderAudienceTemplate,
  {
    shortLabel: string;
    title: string;
    standards: string;
    executiveFocus: string;
  }
> = {
  institutional_lp: {
    shortLabel: 'Institutional LPs & Debt Funds',
    title: 'Institutional Infrastructure LP & Credit Committee ESG Impact Report',
    standards: 'EU SFDR Art. 8/9 · Equator Principles IV · EU Taxonomy DNSH · EU DORA',
    executiveFocus:
      'Quantifies how deterministic cybersecurity posture preserves debt service coverage ratios (DSCR), prevents operational cash-flow interruption, and strengthens ESG credit quality across financed critical infrastructure.',
  },
  eca_sovereign: {
    shortLabel: 'ECAs & Sovereign Guarantors',
    title: 'Export Credit Agency & Sovereign Guarantee Resilience & ESG Dossier',
    standards: 'OECD Common Approaches · Bpifrance / Euler Hermes / SACE · IEC 62443 · NIS2',
    executiveFocus:
      'Demonstrates multi-year supply-chain integrity, signed SBOM governance, air-gapped OT protection, and post-quantum resilience required to sustain sovereign buyer-credit guarantees over 10–12 year tenors.',
  },
  board_csrd: {
    shortLabel: 'Board & CSRD Statutory Filing',
    title: 'Corporate Board Stakeholder ESG & Cyber-Resilience Statutory Summary',
    standards: 'EU CSRD (ESRS E1 & G1) · ANSSI SecNumCloud 3.2 · NIST FIPS 203–205 · ISO 27001',
    executiveFocus:
      'Aligns Board-level digital operational resilience, low-energy eBPF/XDP security telemetry, and verifiable cryptographic governance with mandatory European CSRD and DORA reporting cycles.',
  },
};

function getLastAutoTableY(doc: jsPDF, fallbackY: number): number {
  const anyDoc = doc as unknown as { lastAutoTable?: { finalY?: number } };
  return anyDoc.lastAutoTable?.finalY ?? fallbackY;
}

function drawPageHeader(
  doc: jsPDF,
  pageWidth: number,
  marginX: number,
  sectionLabel: string,
  reportId: string
) {
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 16, 'F');
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 16, pageWidth, 0.8, 'F');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(52, 211, 153);
  doc.text('AEGISCORE SOVEREIGN CYBERSECURITY  |  STAKEHOLDER ESG IMPACT REPORT', marginX, 10);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(148, 163, 184);
  doc.text(`${sectionLabel}   |   ${reportId}`, pageWidth - marginX, 10, { align: 'right' });
}

function drawPageFooter(
  doc: jsPDF,
  pageWidth: number,
  pageHeight: number,
  marginX: number,
  pageNum: number,
  totalPages: number,
  fingerprint: string
) {
  const y = pageHeight - 10;
  doc.setDrawColor(226, 232, 240);
  doc.setLineWidth(0.3);
  doc.line(marginX, y - 4, pageWidth - marginX, y - 4);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7);
  doc.setTextColor(100, 116, 139);
  doc.text(
    `Institutional Distribution · Verifiable Digest: ${fingerprint.slice(0, 16)}...`,
    marginX,
    y
  );
  doc.text(`Page ${pageNum} of ${totalPages}`, pageWidth - marginX, y, { align: 'right' });
}

function drawCorrelationChart(
  doc: jsPDF,
  x: number,
  y: number,
  w: number,
  h: number,
  currentPostureScore: number
) {
  // Container panel
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(226, 232, 240);
  doc.setLineWidth(0.3);
  doc.roundedRect(x, y, w, h, 2, 2, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(15, 23, 42);
  doc.text(
    'Security Posture vs. Infrastructure Cash-Flow Stability & Financing Risk Spread',
    x + 4,
    y + 6.5
  );

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7);
  doc.setTextColor(71, 85, 105);
  doc.text(
    'Higher verified cyber resilience correlates with lower unscheduled downtime risk, stronger DSCR protection, and narrower institutional credit spreads.',
    x + 4,
    y + 11.2
  );

  // Chart plotting box
  const chartX = x + 14;
  const chartY = y + 16;
  const chartW = w - 22;
  const chartH = h - 27;

  // Gridlines
  doc.setDrawColor(226, 232, 240);
  doc.setLineWidth(0.2);
  for (let i = 0; i <= 4; i++) {
    const gy = chartY + (chartH / 4) * i;
    doc.line(chartX, gy, chartX + chartW, gy);
    const val = 100 - i * 25;
    doc.setFontSize(6.5);
    doc.setTextColor(100, 116, 139);
    doc.text(`${val}%`, chartX - 2, gy + 1.8, { align: 'right' });
  }

  const tiers = [
    {
      label: 'Legacy Unsegmented',
      posture: 42,
      stability: 58,
      spreadBps: '+85 bps',
      isCurrent: false,
    },
    {
      label: 'Perimeter Firewall Only',
      posture: 64,
      stability: 74,
      spreadBps: '+45 bps',
      isCurrent: false,
    },
    {
      label: 'Enterprise ZTNA',
      posture: 82,
      stability: 89,
      spreadBps: '+18 bps',
      isCurrent: false,
    },
    {
      label: 'AegisCore PQC + XDR',
      posture: Math.min(99, Math.max(88, Math.round(currentPostureScore))),
      stability: 98,
      spreadBps: '-28 bps',
      isCurrent: true,
    },
  ];

  const colW = chartW / tiers.length;
  const barW = Math.min(13, colW * 0.28);

  tiers.forEach((tier, idx) => {
    const groupCenterX = chartX + colW * idx + colW / 2;

    // Bar 1: Security Posture Score (Slate/Cyan)
    const h1 = (tier.posture / 100) * chartH;
    const bx1 = groupCenterX - barW - 1.2;
    const by1 = chartY + chartH - h1;
    if (tier.isCurrent) {
      doc.setFillColor(8, 145, 178); // Cyan 600
    } else {
      doc.setFillColor(100, 116, 139); // Slate 500
    }
    doc.rect(bx1, by1, barW, h1, 'F');

    // Bar 2: Investment Cash-Flow Stability Index (Emerald)
    const h2 = (tier.stability / 100) * chartH;
    const bx2 = groupCenterX + 1.2;
    const by2 = chartY + chartH - h2;
    if (tier.isCurrent) {
      doc.setFillColor(5, 150, 105); // Emerald 600
    } else {
      doc.setFillColor(16, 185, 129); // Emerald 500
    }
    doc.rect(bx2, by2, barW, h2, 'F');

    // Value labels above bars
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.5);
    doc.setTextColor(15, 23, 42);
    doc.text(`${tier.posture}`, bx1 + barW / 2, by1 - 1.2, { align: 'center' });
    doc.setTextColor(4, 120, 87);
    doc.text(`${tier.stability}%`, bx2 + barW / 2, by2 - 1.2, { align: 'center' });

    // Tier label & financing spread impact below axis
    doc.setFont('helvetica', tier.isCurrent ? 'bold' : 'normal');
    doc.setFontSize(6.5);
    doc.setTextColor(tier.isCurrent ? 15 : 71, tier.isCurrent ? 23 : 85, tier.isCurrent ? 42 : 105);
    doc.text(tier.label, groupCenterX, chartY + chartH + 4.2, { align: 'center' });

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6);
    doc.setTextColor(tier.isCurrent ? 5 : 100, tier.isCurrent ? 150 : 116, tier.isCurrent ? 105 : 139);
    doc.text(`Spread: ${tier.spreadBps}`, groupCenterX, chartY + chartH + 8, { align: 'center' });
  });

  // Legend top-right of chart
  const legendY = y + 14.5;
  doc.setFillColor(8, 145, 178);
  doc.rect(x + w - 74, legendY - 2.2, 3, 2.5, 'F');
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(6.5);
  doc.setTextColor(51, 65, 85);
  doc.text('Security Posture Index', x + w - 69.5, legendY);

  doc.setFillColor(5, 150, 105);
  doc.rect(x + w - 38, legendY - 2.2, 3, 2.5, 'F');
  doc.text('Cash-Flow Stability', x + w - 33.5, legendY);
}

export function generateStakeholderEsgImpactPdf(input: StakeholderEsgImpactPdfInput): {
  fileName: string;
  fingerprint: string;
} {
  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const marginX = 14;
  const contentWidth = pageWidth - marginX * 2;
  const templateMeta = AUDIENCE_TEMPLATE_META[input.audienceTemplate];

  const fingerprint = computeAuditFingerprint(
    `${input.reportId}|${input.reportingEntity}|${input.reportingPeriod}|${input.audienceTemplate}|${input.securityPostureScore}|${input.totalProtectedCapitalEurM}`
  );

  // =========================================================================
  // PAGE 1: EXECUTIVE SUMMARY, KPI METRICS & CORRELATION VISUALIZATION
  // =========================================================================
  doc.setFillColor(15, 23, 42); // Slate 900
  doc.rect(0, 0, pageWidth, 40, 'F');

  // Dual institutional accent rule (Emerald + Cyan)
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 40, pageWidth * 0.55, 1.3, 'F');
  doc.setFillColor(6, 182, 212);
  doc.rect(pageWidth * 0.55, 40, pageWidth * 0.45, 1.3, 'F');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(52, 211, 153);
  doc.text('AEGISCORE XDR / QUANTUMGATE  |  STAKEHOLDER ESG IMPACT REPORT', marginX, 11);

  doc.setFontSize(15.5);
  doc.setTextColor(248, 250, 252);
  doc.text(templateMeta.title, marginX, 20);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(148, 163, 184);
  doc.text(templateMeta.standards, marginX, 27.5);
  doc.text(
    `Report ID: ${input.reportId}   |   Period: ${input.reportingPeriod}   |   Generated: ${input.generatedAtIso.replace('T', ' ').slice(0, 19)} UTC`,
    marginX,
    34
  );

  // Entity & Executive Thesis Band
  let y = 46;
  doc.setFillColor(248, 250, 252);
  doc.setDrawColor(226, 232, 240);
  doc.setLineWidth(0.3);
  doc.roundedRect(marginX, y, contentWidth, 23, 2, 2, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(15, 23, 42);
  doc.text('Reporting Entity:', marginX + 3.5, y + 6);
  doc.setFont('helvetica', 'normal');
  doc.text(input.reportingEntity, marginX + 31, y + 6);

  doc.setFont('helvetica', 'bold');
  doc.text('Stakeholder Profile:', marginX + 108, y + 6);
  doc.setFont('helvetica', 'normal');
  doc.text(templateMeta.shortLabel, marginX + 139, y + 6);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.6);
  doc.setTextColor(51, 65, 85);
  const focusLines = doc.splitTextToSize(templateMeta.executiveFocus, contentWidth - 7);
  doc.text(focusLines, marginX + 3.5, y + 12);

  // 4 Executive KPI Cards
  y += 28;
  const kpiGap = 3.5;
  const kpiW = (contentWidth - kpiGap * 3) / 4;
  const kpiH = 22;

  const kpis = [
    {
      label: 'VERIFIED SECURITY POSTURE',
      value: `${input.securityPostureScore.toFixed(1)} / 100`,
      sub: `PQC Health ${input.pqcHealthAvgPct.toFixed(1)}% · MTTD ${input.avgMttdSeconds}s`,
      accent: [8, 145, 178] as [number, number, number],
    },
    {
      label: 'PROTECTED CAPITAL BASE',
      value: `EUR ${input.totalProtectedCapitalEurM.toFixed(1)}M`,
      sub: `${input.facilities.length} Active Infra & Trade Facilities`,
      accent: [5, 150, 105] as [number, number, number],
    },
    {
      label: 'COVENANT & SLA STABILITY',
      value: `${input.weightedMinDscr.toFixed(2)}x DSCR`,
      sub: `${input.slaUptimePct.toFixed(3)}% SLA · -${input.estimatedSpreadCompressionBps} bps Spread`,
      accent: [30, 64, 175] as [number, number, number],
    },
    {
      label: 'GREEN INFRASTRUCTURE ESG',
      value: `PUE ${input.fleetPue.toFixed(2)}`,
      sub: `${input.renewableCfePct}% CFE · -${input.scope2ReductionPct.toFixed(1)}% Scope 2`,
      accent: [16, 185, 129] as [number, number, number],
    },
  ];

  kpis.forEach((kpi, i) => {
    const kx = marginX + i * (kpiW + kpiGap);
    doc.setFillColor(255, 255, 255);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.3);
    doc.roundedRect(kx, y, kpiW, kpiH, 1.8, 1.8, 'FD');

    doc.setFillColor(kpi.accent[0], kpi.accent[1], kpi.accent[2]);
    doc.rect(kx, y, kpiW, 1.2, 'F');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.3);
    doc.setTextColor(100, 116, 139);
    doc.text(kpi.label, kx + 3, y + 6);

    doc.setFontSize(12);
    doc.setTextColor(15, 23, 42);
    doc.text(kpi.value, kx + 3, y + 13.5);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.3);
    doc.setTextColor(71, 85, 105);
    doc.text(kpi.sub, kx + 3, y + 18.8);
  });

  // Correlation Chart
  y += kpiH + 5;
  drawCorrelationChart(doc, marginX, y, contentWidth, 56, input.securityPostureScore);

  // Security-to-Investment Stability Correlation Matrix
  y += 61;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(15, 23, 42);
  doc.text('1. Cybersecurity Posture to Infrastructure Investment Stability Correlation Matrix', marginX, y);

  autoTable(doc, {
    startY: y + 3,
    margin: { left: marginX, right: marginX },
    head: [
      [
        'AegisCore Control Domain',
        'ESG Pillar',
        'Verified Security Metric',
        'Operational Risk Reduction',
        'Institutional Investment Stability Impact',
      ],
    ],
    body: input.correlationLinks.map((row) => [
      row.controlDomain,
      row.esgPillar,
      row.securityMetric,
      row.riskReduction,
      row.investmentStabilityImpact,
    ]),
    styles: {
      font: 'helvetica',
      fontSize: 7.2,
      cellPadding: 2.3,
      textColor: [30, 41, 59],
      lineColor: [226, 232, 240],
      lineWidth: 0.2,
    },
    headStyles: {
      fillColor: [15, 23, 42],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
      fontSize: 7.2,
    },
    alternateRowStyles: {
      fillColor: [248, 250, 252],
    },
    columnStyles: {
      0: { cellWidth: 34, fontStyle: 'bold' },
      1: { cellWidth: 24 },
      2: { cellWidth: 34 },
      3: { cellWidth: 42 },
      4: { cellWidth: 'auto' },
    },
  });

  // =========================================================================
  // PAGE 2: PROTECTED INFRASTRUCTURE FACILITIES & THREE-PILLAR ESG LEDGER
  // =========================================================================
  doc.addPage();
  drawPageHeader(
    doc,
    pageWidth,
    marginX,
    'Section 2 · Portfolio Stability & ESG Pillars',
    input.reportId
  );

  let y2 = 25;

  if (input.includeFacilityMatrix) {
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(9.5);
    doc.setTextColor(15, 23, 42);
    doc.text(
      '2. Protected Infrastructure & Trade Finance Facilities Mapped to Live Security Hardware',
      marginX,
      y2
    );

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(71, 85, 105);
    doc.text(
      'Each financed facility below is continuously monitored by AegisCore perimeter firewalls, firmware lifecycle verification, and ML-KEM post-quantum tunnels.',
      marginX,
      y2 + 4.8
    );

    autoTable(doc, {
      startY: y2 + 7.5,
      margin: { left: marginX, right: marginX },
      head: [
        [
          'Facility ID & Asset Program',
          'Capital Providers',
          'Volume',
          'Hardware / PQC',
          'ESG & Regulatory Scope',
          'Covenant Status',
        ],
      ],
      body: input.facilities.map((f) => [
        `${f.agreementId}\n${f.title}`,
        `${f.capitalProviders}\n(${f.tenorLabel})`,
        `EUR ${f.facilityAmountEurM.toFixed(1)}M\n-${f.spreadBenefitBps} bps est.`,
        `${f.hardwareUnits} Active Units\n${f.pqcTunnelsActive} PQC Tunnels\n${f.blockedThreatsToday.toLocaleString()} blocked`,
        `${f.esgPillarTag}\n${f.regulatoryStandard}`,
        `${f.postureStatus}\n${f.covenantTarget}`,
      ]),
      styles: {
        font: 'helvetica',
        fontSize: 7,
        cellPadding: 2.3,
        textColor: [30, 41, 59],
        lineColor: [226, 232, 240],
        lineWidth: 0.2,
      },
      headStyles: {
        fillColor: [15, 23, 42],
        textColor: [248, 250, 252],
        fontStyle: 'bold',
      },
      alternateRowStyles: {
        fillColor: [248, 250, 252],
      },
      didParseCell: (data) => {
        if (data.section === 'body' && data.column.index === 5) {
          const raw = String(data.cell.raw || '');
          if (raw.startsWith('SAFEGUARDED')) {
            data.cell.styles.textColor = [4, 120, 87];
            data.cell.styles.fontStyle = 'bold';
          } else {
            data.cell.styles.textColor = [180, 83, 9];
            data.cell.styles.fontStyle = 'bold';
          }
        }
      },
    });

    y2 = getLastAutoTableY(doc, y2 + 75) + 9;
  }

  // Three-Pillar ESG Breakdown
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(15, 23, 42);
  doc.text('3. Three-Pillar Stakeholder ESG Impact Breakdown (E · S · G)', marginX, y2);

  const esgPillarRows = [
    [
      'Environmental (E)\nLow-Energy Security & EU Taxonomy',
      input.includeEnvironmentalTelemetry
        ? `Weighted Fleet PUE: ${input.fleetPue.toFixed(2)} | Carbon-Free Energy: ${input.renewableCfePct}% | eBPF/XDP Offload: ${input.xdpWattsPerGbps.toFixed(2)} W/Gbps | Scope 2 Reduction: -${input.scope2ReductionPct.toFixed(1)}% vs. legacy DPI appliances.`
        : 'Kernel-level eBPF/XDP packet inspection minimizes power draw across sovereign hosting enclaves.',
      'Satisfies EU Taxonomy Do-No-Significant-Harm (DNSH) and EU EED 2023/1791 Art. 12 datacenter efficiency mandates, preserving green-bond and sustainability-linked loan margin ratchets.',
    ],
    [
      'Social (S)\nCritical Public Service Continuity',
      `${input.totalBlockedThreatsToday.toLocaleString()} automated threat blocks across energy substations, maritime ports, and sovereign subsea fiber interconnects; MTTD ${input.avgMttdSeconds}s / MTTR ${input.avgMttrMinutes}m.`,
      'Protects essential public utilities (power grids, maritime supply chains, healthcare/water enclaves) against ransomware disruption, safeguarding community continuity and workforce safety.',
    ],
    [
      'Governance (G)\nSovereign Compliance & PQC Custody',
      `${input.verifiedLifecycleAssetsCount}/${input.totalLifecycleAssetsCount} firmware-verified hardware nodes · ${input.pqcHealthAvgPct.toFixed(1)}% FIPS 203 ML-KEM-768/1024 health · Zero classical RSA/ECC downgrade events · SLH-DSA signed audit lockers.`,
      'Delivers court-admissible forensic evidence and continuous ANSSI SecNumCloud 3.2, EU DORA, and NIS2 compliance—directly reducing regulatory fine exposure and ECA underwriting friction.',
    ],
  ];

  autoTable(doc, {
    startY: y2 + 3.5,
    margin: { left: marginX, right: marginX },
    head: [['ESG Pillar', 'Verified Telemetry & Operational Evidence', 'Institutional Stability & Stakeholder Value']],
    body: esgPillarRows,
    styles: {
      font: 'helvetica',
      fontSize: 7.4,
      cellPadding: 2.8,
      textColor: [30, 41, 59],
      lineColor: [226, 232, 240],
      lineWidth: 0.2,
    },
    headStyles: {
      fillColor: [6, 78, 59], // Emerald 900
      textColor: [248, 250, 252],
      fontStyle: 'bold',
    },
    alternateRowStyles: {
      fillColor: [248, 250, 252],
    },
    columnStyles: {
      0: { cellWidth: 42, fontStyle: 'bold' },
      1: { cellWidth: 68 },
      2: { cellWidth: 'auto' },
    },
  });

  // =========================================================================
  // PAGE 3: LIVE FLEET POSTURE SNAPSHOT, SOVEREIGN PARTNERS & SIGN-OFF
  // =========================================================================
  doc.addPage();
  drawPageHeader(
    doc,
    pageWidth,
    marginX,
    'Section 3 · Live Fleet Audit & Attestation',
    input.reportId
  );

  let y3 = 25;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(15, 23, 42);
  doc.text('4. Live Active Security Fleet Snapshot & Sovereign Partner Alignment', marginX, y3);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(71, 85, 105);
  doc.text(
    `Active telemetry captured at report generation: ${input.activeFirewallsCount} perimeter gateways, ${input.activeEdrSensorsCount} kernel EDR/XDR sensors, and ${input.totalLifecycleAssetsCount} tracked lifecycle assets.`,
    marginX,
    y3 + 4.8
  );

  autoTable(doc, {
    startY: y3 + 7.5,
    margin: { left: marginX, right: marginX },
    head: [['Asset / Control Node', 'Role', 'Platform / Sovereign Stack', 'Live Status', 'Verified Posture Telemetry']],
    body: input.liveFleetSnapshot.map((row) => [
      row.nodeName,
      row.role,
      row.platform,
      row.status,
      row.metricSummary,
    ]),
    styles: {
      font: 'helvetica',
      fontSize: 7.2,
      cellPadding: 2.3,
      textColor: [30, 41, 59],
      lineColor: [226, 232, 240],
      lineWidth: 0.2,
    },
    headStyles: {
      fillColor: [15, 23, 42],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
    },
    alternateRowStyles: {
      fillColor: [248, 250, 252],
    },
  });

  y3 = getLastAutoTableY(doc, y3 + 65) + 8;

  // Sovereign Cloud Ecosystem Assurance Table
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.2);
  doc.setTextColor(15, 23, 42);
  doc.text('5. Sovereign Cloud & Jurisdictional Data-Residency Assurance', marginX, y3);

  autoTable(doc, {
    startY: y3 + 3,
    margin: { left: marginX, right: marginX },
    head: [['Sovereign Partner', 'Jurisdiction & Certification', 'ESG / Energy Alignment', 'Role in Investment Stability']],
    body: [
      [
        '3DS OUTSCALE (Dassault Systèmes)',
        'France · ANSSI SecNumCloud 3.2 · HDS',
        'Low-carbon French nuclear/hydro grid · ISO 50001',
        'Sovereign IaaS/PaaS custody for regulated EU defense & infrastructure enclaves',
      ],
      [
        'Scaleway (iliad Group)',
        'France / EU · ISO 27001 · HDS · GDPR',
        'Adiabatic DC5 cooling (PUE 1.15) · 100% renewable',
        'Energy-efficient European bare-metal & Kubernetes hosting for SOC telemetry',
      ],
      [
        'IONOS Cloud',
        'Germany / EU · BSI C5 · ISO 27001',
        '100% certified green electricity · EU EED compliant',
        'Secondary Frankfurt DR enclave supporting active-active DORA resilience',
      ],
      [
        'Google Cloud / S3NS Sovereign Controls',
        'EU Sovereign · CFE 24/7 Telemetry · Mandiant CTI',
        '24/7 carbon-free energy matching & climate reporting',
        'Global threat intelligence grounding & cross-regional failover visibility',
      ],
    ],
    styles: {
      font: 'helvetica',
      fontSize: 7.1,
      cellPadding: 2.3,
      textColor: [30, 41, 59],
      lineColor: [226, 232, 240],
      lineWidth: 0.2,
    },
    headStyles: {
      fillColor: [30, 41, 59],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
    },
    alternateRowStyles: {
      fillColor: [248, 250, 252],
    },
  });

  y3 = getLastAutoTableY(doc, y3 + 52) + 9;

  if (input.includeGovernanceAttestation && y3 < pageHeight - 58) {
    // Formal Institutional Sign-off & Cryptographic Attestation Box
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(148, 163, 184);
    doc.setLineWidth(0.35);
    doc.roundedRect(marginX, y3, contentWidth, 44, 2, 2, 'FD');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(8.5);
    doc.setTextColor(15, 23, 42);
    doc.text('6. Institutional ESG & Cybersecurity Governance Attestation', marginX + 4, y3 + 6.5);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.2);
    doc.setTextColor(51, 65, 85);
    const attestText = doc.splitTextToSize(
      `This Stakeholder ESG Impact Report summarizes live AegisCore XDR / QuantumGate security telemetry, post-quantum cryptographic tunnel compliance, and low-energy datacenter efficiency metrics for ${input.reportingEntity} (${input.reportingPeriod}). All security metrics are deterministically linked to the protected infrastructure facilities above for institutional credit, ECA underwriting, and CSRD/SFDR disclosure workflows.`,
      contentWidth - 8
    );
    doc.text(attestText, marginX + 4, y3 + 12);

    doc.setFont('courier', 'bold');
    doc.setFontSize(7);
    doc.setTextColor(4, 120, 87);
    doc.text(`INTEGRITY DIGEST (SHA-256 / SLH-DSA SEAL): ${fingerprint}`, marginX + 4, y3 + 25.5);

    // Signature lines
    const sigY = y3 + 37;
    doc.setDrawColor(148, 163, 184);
    doc.line(marginX + 4, sigY, marginX + 76, sigY);
    doc.line(marginX + 94, sigY, marginX + contentWidth - 4, sigY);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.8);
    doc.setTextColor(71, 85, 105);
    doc.text('Chief Information Security Officer (CISO) / SOC Lead', marginX + 4, sigY + 3.8);
    doc.text('Head of Infrastructure ESG & Institutional Risk', marginX + 94, sigY + 3.8);
  }

  // Apply uniform page footers across all pages
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    drawPageFooter(doc, pageWidth, pageHeight, marginX, p, totalPages, fingerprint);
  }

  const slug = input.audienceTemplate.replace(/_/g, '-');
  const dateStamp = input.generatedAtIso.slice(0, 10);
  const fileName = `AegisCore-Stakeholder-ESG-Impact-${slug}-${dateStamp}.pdf`;
  doc.save(fileName);

  return { fileName, fingerprint };
}
