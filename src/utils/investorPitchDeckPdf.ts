import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  B2G_SECNUMCLOUD_READINESS_ROWS,
  InvestorFinancialScenario,
  PITCH_SECURITY_IMPACT_ROWS,
} from '../data/investorFinancialTrajectory';
import {
  CAPITALIZATION_STATUS,
  TARGET_MVP_BLUEPRINTS,
} from '../data/knowledgeAndEnterpriseData';

export interface PitchDeckPlanSummary {
  name: string;
  audience: string;
  baseMonthlyEur: number;
  perNodeMonthlyEur: number;
  highlights: string;
}

export interface InvestorPitchDeckPdfOptions {
  scenario: InvestorFinancialScenario;
  pciBoundary: string;
  liveInvoiceCount: number;
  liveInvoiceVolumeEur: number;
  partnerInquiryCount: number;
  plans: PitchDeckPlanSummary[];
}

const COLORS = {
  navy: [10, 18, 34] as [number, number, number],
  slate900: [15, 23, 42] as [number, number, number],
  slate800: [30, 41, 59] as [number, number, number],
  slate600: [71, 85, 105] as [number, number, number],
  slate400: [148, 163, 184] as [number, number, number],
  slate100: [241, 245, 249] as [number, number, number],
  cyan: [6, 182, 212] as [number, number, number],
  cyanDark: [8, 145, 178] as [number, number, number],
  emerald: [16, 185, 129] as [number, number, number],
  rose: [244, 63, 94] as [number, number, number],
  amber: [245, 158, 11] as [number, number, number],
  white: [255, 255, 255] as [number, number, number],
};

function drawAegisEmblem(doc: jsPDF, cx: number, cy: number, radius: number) {
  // Shield polygon emblem rendered in vector primitives
  doc.setDrawColor(...COLORS.cyan);
  doc.setFillColor(14, 34, 60);
  doc.setLineWidth(0.7);

  const pts: [number, number][] = [
    [cx, cy - radius],
    [cx + radius * 0.85, cy - radius * 0.45],
    [cx + radius * 0.72, cy + radius * 0.48],
    [cx, cy + radius],
    [cx - radius * 0.72, cy + radius * 0.48],
    [cx - radius * 0.85, cy - radius * 0.45],
  ];

  // Draw shield perimeter
  for (let i = 0; i < pts.length; i++) {
    const [x1, y1] = pts[i];
    const [x2, y2] = pts[(i + 1) % pts.length];
    doc.line(x1, y1, x2, y2);
  }

  // Inner core diamond
  doc.setDrawColor(...COLORS.emerald);
  doc.setLineWidth(0.5);
  const r2 = radius * 0.45;
  doc.line(cx, cy - r2, cx + r2, cy);
  doc.line(cx + r2, cy, cx, cy + r2);
  doc.line(cx, cy + r2, cx - r2, cy);
  doc.line(cx - r2, cy, cx, cy - r2);
}

function drawPageChrome(
  doc: jsPDF,
  pageNumber: number,
  totalPages: number,
  sectionTitle: string,
  generatedDate: string
) {
  const pageW = doc.internal.pageSize.getWidth();
  const pageH = doc.internal.pageSize.getHeight();

  // Top dark header strip
  doc.setFillColor(...COLORS.navy);
  doc.rect(0, 0, pageW, 18, 'F');
  doc.setFillColor(...COLORS.cyan);
  doc.rect(0, 18, pageW, 0.8, 'F');

  drawAegisEmblem(doc, 16, 9, 4.5);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(...COLORS.white);
  doc.text('AEGISCORE XDR  |  QUANTUMGATE v3.0', 24, 8.5);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7.5);
  doc.setTextColor(...COLORS.slate400);
  doc.text('INSTITUTIONAL INVESTOR PITCH & B2G SECNUMCLOUD BRIEF', 24, 13.5);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8);
  doc.setTextColor(...COLORS.cyan);
  doc.text(sectionTitle.toUpperCase(), pageW - 14, 10.5, { align: 'right' });

  // Bottom footer
  doc.setDrawColor(226, 232, 240);
  doc.setLineWidth(0.3);
  doc.line(14, pageH - 14, pageW - 14, pageH - 14);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(7);
  doc.setTextColor(...COLORS.slate600);
  doc.text(
    `Confidential Investor Material · Pre-Seed Illustrative Financial Model · Generated ${generatedDate}`,
    14,
    pageH - 9
  );
  doc.setFont('helvetica', 'bold');
  doc.text(`Page ${pageNumber} of ${totalPages}`, pageW - 14, pageH - 9, {
    align: 'right',
  });
}

function drawVectorArrVsMitigationChart(
  doc: jsPDF,
  scenario: InvestorFinancialScenario,
  x: number,
  y: number,
  w: number,
  h: number
) {
  // Chart container box
  doc.setFillColor(...COLORS.slate900);
  doc.roundedRect(x, y, w, h, 2, 2, 'F');

  const padL = 16;
  const padR = 14;
  const padT = 13;
  const padB = 13;
  const plotX = x + padL;
  const plotY = y + padT;
  const plotW = w - padL - padR;
  const plotH = h - padT - padB;

  // Title & Legend inside chart box
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(...COLORS.white);
  doc.text(
    `ARR Growth vs. Incident Mitigation Cost (${scenario.shortLabel})`,
    x + 5,
    y + 7.5
  );

  // Legend markers
  const legY = y + 7.5;
  doc.setFontSize(6.5);
  doc.setFillColor(...COLORS.cyan);
  doc.rect(x + w - 72, legY - 2.2, 3, 2, 'F');
  doc.setTextColor(...COLORS.slate400);
  doc.text('Projected ARR (€K)', x + w - 67.5, legY);

  doc.setFillColor(...COLORS.rose);
  doc.rect(x + w - 38, legY - 2.2, 3, 2, 'F');
  doc.text('Mitigation Cost (€K)', x + w - 33.5, legY);

  const pts = scenario.points;
  const maxArr = Math.max(...pts.map((p) => p.arrEurK), 1000);
  const maxCost = Math.max(
    ...pts.map((p) => Math.max(p.mitigationCostEurK, p.unprotectedBreachCostEurK)),
    1000
  );

  // Horizontal grid lines
  doc.setDrawColor(...COLORS.slate800);
  doc.setLineWidth(0.2);
  for (let i = 0; i <= 4; i++) {
    const gy = plotY + (plotH * i) / 4;
    doc.line(plotX, gy, plotX + plotW, gy);

    const arrTick = Math.round(maxArr * (1 - i / 4));
    const costTick = Math.round(maxCost * (1 - i / 4));

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6);
    doc.setTextColor(...COLORS.cyan);
    doc.text(`€${arrTick}`, plotX - 2, gy + 1.5, { align: 'right' });

    doc.setTextColor(...COLORS.rose);
    doc.text(`€${costTick}`, plotX + plotW + 2, gy + 1.5, { align: 'left' });
  }

  const stepX = plotW / Math.max(1, pts.length - 1);

  // Plot Unprotected Breach Baseline (amber dashed approximation)
  doc.setDrawColor(...COLORS.amber);
  doc.setLineWidth(0.45);
  for (let i = 0; i < pts.length - 1; i++) {
    const x1 = plotX + i * stepX;
    const y1 = plotY + plotH - (pts[i].unprotectedBreachCostEurK / maxCost) * plotH;
    const x2 = plotX + (i + 1) * stepX;
    const y2 = plotY + plotH - (pts[i + 1].unprotectedBreachCostEurK / maxCost) * plotH;
    if (i % 2 === 0) {
      doc.line(x1, y1, x2, y2);
    } else {
      const mx = (x1 + x2) / 2;
      const my = (y1 + y2) / 2;
      doc.line(x1, y1, mx, my);
    }
  }

  // Plot Projected ARR (cyan line + points)
  doc.setDrawColor(...COLORS.cyan);
  doc.setLineWidth(0.9);
  for (let i = 0; i < pts.length - 1; i++) {
    const x1 = plotX + i * stepX;
    const y1 = plotY + plotH - (pts[i].arrEurK / maxArr) * plotH;
    const x2 = plotX + (i + 1) * stepX;
    const y2 = plotY + plotH - (pts[i + 1].arrEurK / maxArr) * plotH;
    doc.line(x1, y1, x2, y2);
  }
  doc.setFillColor(...COLORS.cyan);
  pts.forEach((p, i) => {
    const px = plotX + i * stepX;
    const py = plotY + plotH - (p.arrEurK / maxArr) * plotH;
    doc.circle(px, py, 0.85, 'F');
  });

  // Plot Mitigation Cost (rose line + points)
  doc.setDrawColor(...COLORS.rose);
  doc.setLineWidth(0.9);
  for (let i = 0; i < pts.length - 1; i++) {
    const x1 = plotX + i * stepX;
    const y1 = plotY + plotH - (pts[i].mitigationCostEurK / maxCost) * plotH;
    const x2 = plotX + (i + 1) * stepX;
    const y2 = plotY + plotH - (pts[i + 1].mitigationCostEurK / maxCost) * plotH;
    doc.line(x1, y1, x2, y2);
  }
  doc.setFillColor(...COLORS.rose);
  pts.forEach((p, i) => {
    const px = plotX + i * stepX;
    const py = plotY + plotH - (p.mitigationCostEurK / maxCost) * plotH;
    doc.circle(px, py, 0.85, 'F');
  });

  // X-axis labels
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(5.8);
  doc.setTextColor(...COLORS.slate400);
  pts.forEach((p, i) => {
    if (i % 2 === 0 || i === pts.length - 1) {
      const px = plotX + i * stepX;
      doc.text(p.period, px, plotY + plotH + 5, { align: 'center' });
    }
  });

  doc.setFontSize(5.8);
  doc.setTextColor(...COLORS.amber);
  doc.text(
    'Amber dashed line: Unprotected enterprise breach cost baseline (€K)',
    x + 5,
    y + h - 2.8
  );
}

export function generateInvestorPitchDeckPdf(
  options: InvestorPitchDeckPdfOptions
): string {
  const {
    scenario,
    pciBoundary,
    liveInvoiceCount,
    liveInvoiceVolumeEur,
    partnerInquiryCount,
    plans,
  } = options;

  const doc = new jsPDF({
    orientation: 'portrait',
    unit: 'mm',
    format: 'a4',
  });

  const pageW = doc.internal.pageSize.getWidth();
  const isoDate = new Date().toISOString().slice(0, 10);
  const totalPages = 4;

  // =========================================================================
  // PAGE 1: COVER BANNER, EXECUTIVE SUMMARY & INVESTMENT KPIs
  // =========================================================================
  drawPageChrome(doc, 1, totalPages, 'Executive Summary', isoDate);

  // Dark Hero Block
  doc.setFillColor(...COLORS.slate900);
  doc.roundedRect(14, 24, pageW - 28, 48, 2.5, 2.5, 'F');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(18);
  doc.setTextColor(...COLORS.white);
  doc.text('AegisCore XDR / QuantumGate v3.0', 21, 37);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.setTextColor(...COLORS.cyan);
  doc.text(
    'Sovereign Multi-OS Cyber Defense, Post-Quantum ZTNA & B2G SecNumCloud Platform',
    21,
    45
  );

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(...COLORS.slate400);
  const heroSubtitle = doc.splitTextToSize(
    'Institutional briefing covering verified security impact, sovereign platform adoption pipeline, ARR growth vs. incident mitigation cost correlation, and financial readiness for European B2G procurement (Chorus Pro / ANSSI SecNumCloud 3.2) and bankable Project & Trade Finance infrastructure.',
    pageW - 42
  );
  doc.text(heroSubtitle, 21, 52);

  // 4 Executive KPI Cards
  const kpiCards = [
    {
      label: 'Y3 PROJECTED ARR',
      value: `€${(scenario.targetYear3ArrEurK / 1000).toFixed(2)}M`,
      sub: scenario.shortLabel,
      accent: COLORS.cyanDark,
    },
    {
      label: 'MITIGATION COST DROP',
      value: `-${scenario.mitigationReductionPct.toFixed(1)}%`,
      sub: 'Q1 Y1 to Q4 Y3 Cohort',
      accent: COLORS.emerald,
    },
    {
      label: 'VALUE / MITIGATION RATIO',
      value: scenario.efficiencyRatioY3,
      sub: 'ARR vs. Incident Spend',
      accent: COLORS.navy,
    },
    {
      label: 'CURRENT CAPITALIZATION',
      value: `${CAPITALIZATION_STATUS.externalInvestorsCount} External`,
      sub: '100% Founder Bootstrapped',
      accent: COLORS.slate800,
    },
  ];

  const cardGap = 3.5;
  const cardW = (pageW - 28 - cardGap * 3) / 4;
  kpiCards.forEach((card, idx) => {
    const cx = 14 + idx * (cardW + cardGap);
    const cy = 78;
    doc.setFillColor(...COLORS.slate100);
    doc.roundedRect(cx, cy, cardW, 25, 2, 2, 'F');
    doc.setFillColor(...card.accent);
    doc.rect(cx, cy, cardW, 1.8, 'F');

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.5);
    doc.setTextColor(...COLORS.slate600);
    doc.text(card.label, cx + 3.5, cy + 7.5);

    doc.setFont('helvetica', 'bold');
    doc.setFontSize(13);
    doc.setTextColor(...COLORS.navy);
    doc.text(card.value, cx + 3.5, cy + 15.5);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.5);
    doc.setTextColor(...COLORS.slate600);
    doc.text(card.sub, cx + 3.5, cy + 21.5);
  });

  // Investment Thesis Section
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(...COLORS.navy);
  doc.text('1. Sovereign Investment Thesis & Market Timing', 14, 114);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(...COLORS.slate800);
  const thesisText = doc.splitTextToSize(
    'European critical infrastructure, gigawatt AI data centers, defense enclaves, financial clearing systems, and project-finance SPVs face converging regulatory mandates: DORA (active), NIS2, ANSSI SecNumCloud 3.2 sovereignty requirements, Zero-WUE waterless sustainability, and NIST FIPS 203–206 + HQC-192 Post-Quantum Cryptography & ETSI GS QKD 014/015 migration. AegisCore consolidates OpenBSD/FreeBSD/Linux/RISC-V kernel defense, 6-Tier PQC & Optical/EuroQCI QKD blueprints, 1 GW Waterless Turnkey EPC readiness, 14-workflow Security Policy (PSSI) & MCO governance, and sovereign multi-cloud SLA monitoring (Oracle OCI EU, Microsoft Azure Bleu, Google S3NS, 3DS OUTSCALE, Scaleway, OVHcloud, IONOS) into a single EU-sovereign control plane.',
    pageW - 28
  );
  doc.text(thesisText, 14, 121);

  // Live Platform Readiness & Pre-Seed Governance Snapshot
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(...COLORS.navy);
  doc.text('2. Live Platform Telemetry & Pre-Seed Governance Transparency', 14, 152);

  autoTable(doc, {
    startY: 156,
    head: [['Governance / Platform Metric', 'Current Verified State', 'Diligence Notes']],
    body: [
      [
        'Ownership & Capitalization',
        CAPITALIZATION_STATUS.ownershipModel,
        `${CAPITALIZATION_STATUS.statusLabel} (${CAPITALIZATION_STATUS.productionClientsCount} paid production clients; zero fabricated references)`,
      ],
      [
        'Selected Financial Scenario',
        scenario.label,
        scenario.secNumCloudTrack,
      ],
      [
        'Live Sandbox Settlement Ledger',
        `${liveInvoiceCount} verified order(s) · €${liveInvoiceVolumeEur.toLocaleString()}`,
        'Server-authoritative pricing sealed with NIST FIPS 204 ML-DSA-65 receipts',
      ],
      [
        'Data Room & Partner Inquiries',
        `${partnerInquiryCount} logged session/Firestore record(s)`,
        'Design-partner pilot applications open across 4 regulated infrastructure archetypes',
      ],
      [
        'Payment & Compliance Boundary',
        pciBoundary,
        'Supports Chorus Pro B2G, SEPA Instant ISO 20022, SEPA B2B DD & SWIFT Wire',
      ],
    ],
    theme: 'grid',
    styles: { fontSize: 7.8, cellPadding: 2.8, textColor: COLORS.slate800 },
    headStyles: {
      fillColor: COLORS.navy,
      textColor: COLORS.white,
      fontStyle: 'bold',
    },
    alternateRowStyles: { fillColor: COLORS.slate100 },
    margin: { left: 14, right: 14 },
  });

  // =========================================================================
  // PAGE 2: SECURITY IMPACT & TECHNICAL DIFFERENTIATION
  // =========================================================================
  doc.addPage();
  drawPageChrome(doc, 2, totalPages, 'Security Impact & Architecture', isoDate);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(...COLORS.navy);
  doc.text('3. Measurable AegisCore Security Impact Across the Attack Surface', 14, 29);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(...COLORS.slate600);
  doc.text(
    'Every defense layer directly compresses breach dwell time, hardware tampering exposure, and post-incident remediation spend.',
    14,
    35
  );

  autoTable(doc, {
    startY: 39,
    head: [
      ['Security Domain', 'Deployed Technical Control', 'Operational Impact', 'Regulatory Mapping'],
    ],
    body: PITCH_SECURITY_IMPACT_ROWS.map((row) => [
      row.domain,
      row.mechanism,
      row.operationalImpact,
      row.complianceAlignment,
    ]),
    theme: 'grid',
    styles: { fontSize: 7.6, cellPadding: 3, textColor: COLORS.slate800 },
    headStyles: {
      fillColor: COLORS.navy,
      textColor: COLORS.white,
      fontStyle: 'bold',
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 34 },
      1: { cellWidth: 50 },
      2: { cellWidth: 56 },
      3: { cellWidth: 42 },
    },
    alternateRowStyles: { fillColor: COLORS.slate100 },
    margin: { left: 14, right: 14 },
  });

  const p2AfterTable =
    (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 138;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(...COLORS.navy);
  doc.text('4. Target Design-Partner Pipeline & Vertical Blueprints', 14, p2AfterTable + 12);

  autoTable(doc, {
    startY: p2AfterTable + 16,
    head: [['Target Archetype', 'Sector & Geography', 'Pilot Scope', 'Mandates & Objective']],
    body: TARGET_MVP_BLUEPRINTS.map((bp) => [
      bp.archetype,
      `${bp.sector} (${bp.targetGeography})`,
      bp.pilotScope,
      `${bp.mandatesAddressed} — ${bp.mvpObjective}`,
    ]),
    theme: 'grid',
    styles: { fontSize: 7.4, cellPadding: 2.8, textColor: COLORS.slate800 },
    headStyles: {
      fillColor: COLORS.slate800,
      textColor: COLORS.white,
      fontStyle: 'bold',
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 38 },
      1: { cellWidth: 38 },
      2: { cellWidth: 28 },
      3: { cellWidth: 78 },
    },
    alternateRowStyles: { fillColor: COLORS.slate100 },
    margin: { left: 14, right: 14 },
  });

  // =========================================================================
  // PAGE 3: ARR GROWTH VS. SECURITY INCIDENT MITIGATION COSTS
  // =========================================================================
  doc.addPage();
  drawPageChrome(doc, 3, totalPages, 'ARR vs. Mitigation Cost', isoDate);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(...COLORS.navy);
  doc.text('5. ARR Growth vs. Enterprise Incident Mitigation Cost Trajectory', 14, 29);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.setTextColor(...COLORS.slate600);
  const scenSummary = doc.splitTextToSize(
    `Active Scenario: ${scenario.label}. ${scenario.summary} Illustrative 12-quarter financial model demonstrating how expanding AegisCore ARR directly correlates with steep reductions in enterprise breach remediation costs.`,
    pageW - 28
  );
  doc.text(scenSummary, 14, 35);

  // Embedded Vector Trend Chart
  drawVectorArrVsMitigationChart(doc, scenario, 14, 46, pageW - 28, 66);

  // Quarterly Data Table
  autoTable(doc, {
    startY: 118,
    head: [
      [
        'Quarter',
        'Projected ARR (€K)',
        'Incident Mitigation (€K)',
        'Unprotected Baseline (€K)',
        'Avoided Loss (€K)',
        'Endpoints (K)',
        'Execution Milestone',
      ],
    ],
    body: scenario.points.map((pt) => [
      pt.period,
      `€${pt.arrEurK.toLocaleString()}`,
      `€${pt.mitigationCostEurK.toLocaleString()}`,
      `€${pt.unprotectedBreachCostEurK.toLocaleString()}`,
      `€${pt.avoidedLossEurK.toLocaleString()}`,
      `${pt.protectedEndpointsK.toFixed(1)}k`,
      pt.milestone,
    ]),
    theme: 'grid',
    styles: { fontSize: 7, cellPadding: 2.2, textColor: COLORS.slate800 },
    headStyles: {
      fillColor: COLORS.navy,
      textColor: COLORS.white,
      fontStyle: 'bold',
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 16 },
      1: { halign: 'right', cellWidth: 22 },
      2: { halign: 'right', cellWidth: 25 },
      3: { halign: 'right', cellWidth: 26 },
      4: { halign: 'right', cellWidth: 22 },
      5: { halign: 'right', cellWidth: 18 },
      6: { cellWidth: 53 },
    },
    alternateRowStyles: { fillColor: COLORS.slate100 },
    margin: { left: 14, right: 14 },
  });

  // =========================================================================
  // PAGE 4: B2G / SECNUMCLOUD FINANCIAL READINESS & LICENSING ECONOMICS
  // =========================================================================
  doc.addPage();
  drawPageChrome(doc, 4, totalPages, 'B2G & SecNumCloud Readiness', isoDate);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.setTextColor(...COLORS.navy);
  doc.text('6. Financial Readiness for B2G Procurement & ANSSI SecNumCloud 3.2', 14, 29);

  autoTable(doc, {
    startY: 34,
    head: [
      ['Readiness Pillar', 'Implemented Capability', 'Standard / Authority', 'Investor Value Driver'],
    ],
    body: B2G_SECNUMCLOUD_READINESS_ROWS.map((row) => [
      row.controlArea,
      row.implementationStatus,
      row.regulatoryStandard,
      row.investorSignificance,
    ]),
    theme: 'grid',
    styles: { fontSize: 7.6, cellPadding: 2.8, textColor: COLORS.slate800 },
    headStyles: {
      fillColor: COLORS.navy,
      textColor: COLORS.white,
      fontStyle: 'bold',
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 36 },
      1: { cellWidth: 48 },
      2: { cellWidth: 46 },
      3: { cellWidth: 52 },
    },
    alternateRowStyles: { fillColor: COLORS.slate100 },
    margin: { left: 14, right: 14 },
  });

  const p4AfterTable =
    (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 120;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(...COLORS.navy);
  doc.text('7. Enterprise & Sovereign Licensing Unit Economics', 14, p4AfterTable + 12);

  autoTable(doc, {
    startY: p4AfterTable + 16,
    head: [['Enterprise Tier', 'Target Buyer', 'Base Monthly', 'Per-Node Monthly', 'Included Modules']],
    body: plans.map((p) => [
      p.name,
      p.audience,
      `€${p.baseMonthlyEur.toLocaleString()}/mo`,
      `€${p.perNodeMonthlyEur}/node`,
      p.highlights,
    ]),
    theme: 'grid',
    styles: { fontSize: 7.4, cellPadding: 2.6, textColor: COLORS.slate800 },
    headStyles: {
      fillColor: COLORS.slate800,
      textColor: COLORS.white,
      fontStyle: 'bold',
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 40 },
      1: { cellWidth: 36 },
      2: { halign: 'right', cellWidth: 23 },
      3: { halign: 'right', cellWidth: 22 },
      4: { cellWidth: 61 },
    },
    alternateRowStyles: { fillColor: COLORS.slate100 },
    margin: { left: 14, right: 14 },
  });

  const p4Bottom =
    (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 200;

  // Closing Strategic Diligence Callout Box
  doc.setFillColor(...COLORS.slate900);
  doc.roundedRect(14, Math.min(p4Bottom + 10, 232), pageW - 28, 36, 2, 2, 'F');
  const boxY = Math.min(p4Bottom + 10, 232);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.5);
  doc.setTextColor(...COLORS.cyan);
  doc.text('STRATEGIC ALIGNMENT & CONFIDENTIAL DATA ROOM ACCESS', 20, boxY + 9);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(...COLORS.white);
  const closingCopy = doc.splitTextToSize(
    'AegisCore is currently 100% founder-bootstrapped with zero external dilution and open design-partner pilots. Institutional investors, sovereign funds, DFIs, and project-finance lenders may request full SecNumCloud 3.2 technical dossiers, SBOM cryptographic proofs, and custom SPV financial models via the Investor Data Room inside the AegisCore Enterprise Console.',
    pageW - 40
  );
  doc.text(closingCopy, 20, boxY + 16);

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.5);
  doc.setTextColor(...COLORS.emerald);
  doc.text(
    'Important Disclosure: Financial trajectories and incident mitigation models are illustrative pre-seed projections and do not represent audited historical revenues.',
    20,
    boxY + 31.5
  );

  const fileName = `AegisCore-Investor-Pitch-Deck-${scenario.id}-${isoDate}.pdf`;
  doc.save(fileName);
  return fileName;
}
