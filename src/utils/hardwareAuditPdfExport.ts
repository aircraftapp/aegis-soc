import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import type { RackApplianceRecord } from '../components/PhysicalHardwareAuditView';
import type { FirewallAssetLifecycle } from '../types/security';
import {
  QUARTERS_24M,
  MODEL_SERIES,
  deriveLifecycleSchedule,
} from '../components/HardwareAuditAnalyticsCharts';
import {
  type ImmutableComplianceAuditRecord,
  computeChainedAuditHash,
} from '../components/HardwareComplianceAuditLog';
import type { EquinixCrossConnectRecord } from '../components/EquinixFabricInterconnectAudit';

export function computeApplianceComplianceScore(appliance: RackApplianceRecord): number {
  let score = 100;
  const hashMatches = appliance.expectedFirmwareSha256 === appliance.observedFirmwareSha256;
  if (!hashMatches) score -= 38;
  if (!appliance.tpmPcr0Valid) score -= 18;
  if (!appliance.tpmPcr7Valid) score -= 12;

  for (const comp of appliance.sbomComponents) {
    for (const cve of comp.cves) {
      if (cve.cisaKev) {
        score -= 16;
      } else if (cve.severity === 'critical') {
        score -= 12;
      } else if (cve.severity === 'high') {
        score -= 9;
      } else {
        score -= 5;
      }
    }
  }

  if (appliance.status === 'QUARANTINED') {
    score -= 8;
  }

  return Math.max(0, Math.min(100, Math.round(score)));
}

export function exportApplianceIntegritySummaryPdf(
  appliances: RackApplianceRecord[],
  lastFullSweepAt: string
): { filename: string; fleetComplianceScore: number } {
  const doc = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4' });
  const generatedAt = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const docId = `AEGIS-HW-AUDIT-${new Date().toISOString().slice(0, 10).replace(/-/g, '')}`;

  const scoredAppliances = appliances.map((a) => {
    const cves = a.sbomComponents.flatMap((c) => c.cves);
    const kevCount = cves.filter((v) => v.cisaKev).length;
    const score = computeApplianceComplianceScore(a);
    return { appliance: a, cveCount: cves.length, kevCount, score };
  });

  const fleetComplianceScore =
    scoredAppliances.length > 0
      ? Math.round(
          scoredAppliances.reduce((sum, item) => sum + item.score, 0) / scoredAppliances.length
        )
      : 100;

  const verifiedCount = appliances.filter((a) => a.status === 'VERIFIED').length;
  const driftCount = appliances.filter((a) => a.status === 'HASH_DRIFT').length;
  const cveExposedCount = appliances.filter((a) => a.status === 'CVE_EXPOSED').length;
  const quarantinedCount = appliances.filter((a) => a.status === 'QUARANTINED').length;
  const totalCves = scoredAppliances.reduce((sum, item) => sum + item.cveCount, 0);
  const totalKev = scoredAppliances.reduce((sum, item) => sum + item.kevCount, 0);
  const tpmValidCount = appliances.filter((a) => a.tpmPcr0Valid && a.tpmPcr7Valid).length;

  // Header Band
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, 297, 30, 'F');

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('AegisCore SOC — Appliance Integrity Summary', 14, 13);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9);
  doc.setTextColor(148, 163, 184);
  doc.text(
    'Physical Hardware Audit Documentation · CycloneDX 1.6 / SPDX 2.3 SBOM & TPM 2.0 Attestation Report',
    14,
    20
  );
  doc.text(
    `Document ID: ${docId}  |  Generated: ${generatedAt}  |  Last Full Sweep: ${lastFullSweepAt}`,
    14,
    26
  );

  // Compliance Score Badge Box (Right)
  const scoreColor: [number, number, number] =
    fleetComplianceScore >= 85
      ? [16, 185, 129]
      : fleetComplianceScore >= 65
      ? [245, 158, 11]
      : [244, 63, 94];

  doc.setFillColor(30, 41, 59);
  doc.roundedRect(236, 5, 48, 20, 2, 2, 'F');
  doc.setFontSize(8);
  doc.setTextColor(148, 163, 184);
  doc.text('OVERALL COMPLIANCE', 260, 11, { align: 'center' });
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(15);
  doc.setTextColor(scoreColor[0], scoreColor[1], scoreColor[2]);
  doc.text(`${fleetComplianceScore} / 100`, 260, 21, { align: 'center' });

  // Executive KPI Summary Table
  autoTable(doc, {
    startY: 35,
    head: [
      [
        'Rack Appliances',
        'Verified Clean',
        'CVE Exposed',
        'Hash Drift',
        'VLAN 999 Isolated',
        'TPM 2.0 PCR0/7 OK',
        'Open CVEs (CISA KEV)',
        'Fleet Compliance Score',
      ],
    ],
    body: [
      [
        `${appliances.length} Units`,
        `${verifiedCount}`,
        `${cveExposedCount}`,
        `${driftCount}`,
        `${quarantinedCount}`,
        `${tpmValidCount} / ${appliances.length}`,
        `${totalCves} (${totalKev} KEV)`,
        `${fleetComplianceScore}%`,
      ],
    ],
    theme: 'grid',
    headStyles: {
      fillColor: [30, 41, 59],
      textColor: [226, 232, 240],
      fontSize: 8,
      fontStyle: 'bold',
    },
    bodyStyles: {
      fontSize: 9,
      fontStyle: 'bold',
      textColor: [15, 23, 42],
      halign: 'center',
    },
    margin: { left: 14, right: 14 },
  });

  // Rack Appliance Inventory & Compliance Table
  const tableStartY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY
    ? ((doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 8)
    : 58;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Rack-Mounted Security Appliances — Firmware, SBOM Sweep & Compliance Ledger', 14, tableStartY);

  autoTable(doc, {
    startY: tableStartY + 3,
    head: [
      [
        'Hostname',
        'Hardware Model & Vendor',
        'Rack Location & Serial',
        'Current Firmware',
        'Last SBOM Sweep',
        'SHA-256 & TPM',
        'CVEs (KEV)',
        'Status',
        'Score',
      ],
    ],
    body: scoredAppliances.map(({ appliance, cveCount, kevCount, score }) => {
      const digestMatch = appliance.expectedFirmwareSha256 === appliance.observedFirmwareSha256;
      const tpmOk = appliance.tpmPcr0Valid && appliance.tpmPcr7Valid;
      return [
        appliance.hostname,
        `${appliance.hardwareModel}\n${appliance.vendor}`,
        `${appliance.datacenterCage} ${appliance.rackUnit}\n${appliance.chassisSerial}`,
        `${appliance.firmwareVersion}\n(LTS: ${appliance.targetSignedFirmware})`,
        appliance.lastSweptAt || 'Pending Sweep',
        `${digestMatch ? 'SHA-256 Match' : 'HASH DRIFT'}\n${tpmOk ? 'TPM PCR0/7 OK' : 'TPM PCR FAIL'}`,
        cveCount === 0 ? '0' : `${cveCount}${kevCount > 0 ? ` (${kevCount} KEV)` : ''}`,
        appliance.status.replace('_', ' '),
        `${score}/100`,
      ];
    }),
    theme: 'striped',
    styles: {
      fontSize: 7.5,
      cellPadding: 2.2,
      textColor: [30, 41, 59],
      valign: 'middle',
    },
    headStyles: {
      fillColor: [15, 23, 42],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
      fontSize: 8,
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 32 },
      1: { cellWidth: 48 },
      2: { cellWidth: 38 },
      3: { cellWidth: 30 },
      4: { cellWidth: 30 },
      5: { cellWidth: 28 },
      6: { cellWidth: 20, halign: 'center' },
      7: { cellWidth: 24, halign: 'center' },
      8: { cellWidth: 19, halign: 'center', fontStyle: 'bold' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 8) {
        const numeric = parseInt(String(data.cell.raw || '0'), 10);
        if (numeric >= 85) {
          data.cell.styles.textColor = [4, 120, 87];
        } else if (numeric >= 60) {
          data.cell.styles.textColor = [180, 83, 9];
        } else {
          data.cell.styles.textColor = [190, 18, 60];
        }
      }
      if (data.section === 'body' && data.column.index === 7) {
        const raw = String(data.cell.raw || '');
        if (raw.includes('DRIFT')) {
          data.cell.styles.textColor = [190, 18, 60];
          data.cell.styles.fontStyle = 'bold';
        } else if (raw.includes('CVE')) {
          data.cell.styles.textColor = [180, 83, 9];
          data.cell.styles.fontStyle = 'bold';
        } else if (raw.includes('VERIFIED')) {
          data.cell.styles.textColor = [4, 120, 87];
          data.cell.styles.fontStyle = 'bold';
        }
      }
    },
    margin: { left: 14, right: 14 },
  });

  // Open CVE & Firmware Remediation Appendix (if any findings exist)
  const openFindings = appliances.flatMap((a) =>
    a.sbomComponents.flatMap((comp) =>
      comp.cves.map((cve) => ({
        hostname: a.hostname,
        rack: `${a.datacenterCage} ${a.rackUnit}`,
        component: `${comp.name} v${comp.version}`,
        cveId: cve.cveId,
        cvss: cve.cvss.toFixed(1),
        kev: cve.cisaKev ? 'YES (CISA KEV)' : 'No',
        fixedIn: cve.fixedVersion,
      }))
    )
  );

  if (openFindings.length > 0) {
    const appendixY = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY
      ? ((doc as unknown as { lastAutoTable: { finalY: number } }).lastAutoTable.finalY + 8)
      : 160;

    if (appendixY > 170) {
      doc.addPage();
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(11);
      doc.setTextColor(15, 23, 42);
      doc.text('Appendix A — Matched SBOM Firmware Vulnerabilities Requiring Remediation', 14, 18);
      autoTable(doc, {
        startY: 22,
        head: [['Appliance', 'Rack Slot', 'SBOM Component', 'CVE ID', 'CVSS', 'CISA KEV', 'Target Fix']],
        body: openFindings.map((f) => [
          f.hostname,
          f.rack,
          f.component,
          f.cveId,
          f.cvss,
          f.kev,
          f.fixedIn,
        ]),
        theme: 'grid',
        styles: { fontSize: 8, cellPadding: 2.2 },
        headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252] },
        margin: { left: 14, right: 14 },
      });
    } else {
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.setTextColor(15, 23, 42);
      doc.text('Appendix A — Matched SBOM Firmware Vulnerabilities', 14, appendixY);
      autoTable(doc, {
        startY: appendixY + 3,
        head: [['Appliance', 'Rack Slot', 'SBOM Component', 'CVE ID', 'CVSS', 'CISA KEV', 'Target Fix']],
        body: openFindings.map((f) => [
          f.hostname,
          f.rack,
          f.component,
          f.cveId,
          f.cvss,
          f.kev,
          f.fixedIn,
        ]),
        theme: 'grid',
        styles: { fontSize: 7.5, cellPadding: 2 },
        headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252] },
        margin: { left: 14, right: 14 },
      });
    }
  }

  // Footer on every page
  const pageCount = doc.getNumberOfPages();
  for (let p = 1; p <= pageCount; p++) {
    doc.setPage(p);
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `AegisCore SOC Hardware Attestation Audit · ${docId} · Compliant with NIS2 Art. 21, DORA Ch. II, SecNumCloud 3.2`,
      14,
      203
    );
    doc.text(`Page ${p} of ${pageCount}`, 283, 203, { align: 'right' });
  }

  const filename = `aegiscore-appliance-integrity-summary-${new Date().toISOString().slice(0, 10)}.pdf`;
  doc.save(filename);
  return { filename, fleetComplianceScore };
}

export interface AssetIntegrityAuditTrailOptions {
  appliances: RackApplianceRecord[];
  lifecycleAssets: FirewallAssetLifecycle[];
  complianceRecords: ImmutableComplianceAuditRecord[];
  crossConnects: EquinixCrossConnectRecord[];
  lastFullSweepAt: string;
  operatorEmail: string;
}

export function exportAssetIntegrityAndAuditTrailPdf({
  appliances,
  lifecycleAssets,
  complianceRecords,
  crossConnects,
  lastFullSweepAt,
  operatorEmail,
}: AssetIntegrityAuditTrailOptions): {
  filename: string;
  fleetComplianceScore: number;
  chainVerified: boolean;
  totalPages: number;
} {
  const doc = new jsPDF({ orientation: 'landscape', unit: 'mm', format: 'a4' });
  const generatedAt = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
  const dateSlug = new Date().toISOString().slice(0, 10);
  const docId = `AEGIS-REG-DOSSIER-${dateSlug.replace(/-/g, '')}`;

  const getLastY = (fallback: number) => {
    const y = (doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY;
    return typeof y === 'number' ? y : fallback;
  };

  // Verify SHA-256 hash chain chronologically before sealing the PDF
  const chronologicalLog = [...complianceRecords].sort((a, b) => a.seq - b.seq);
  let expectedPrev = '0000000000000000000000000000000000000000000000000000000000000000';
  let chainVerified = true;
  for (const rec of chronologicalLog) {
    if (rec.prevHash !== expectedPrev) {
      chainVerified = false;
      break;
    }
    const recomputed = computeChainedAuditHash(rec.prevHash, {
      seq: rec.seq,
      id: rec.id,
      timestampUtc: rec.timestampUtc,
      operatorEmail: rec.operatorEmail,
      operatorRole: rec.operatorRole,
      eventType: rec.eventType,
      targetScope: rec.targetScope,
      rackLocation: rec.rackLocation,
      resultSummary: rec.resultSummary,
      complianceScoreSnapshot: rec.complianceScoreSnapshot,
    });
    if (recomputed !== rec.entryHash) {
      chainVerified = false;
      break;
    }
    expectedPrev = rec.entryHash;
  }

  const scoredAppliances = appliances.map((a) => ({
    appliance: a,
    score: computeApplianceComplianceScore(a),
    cveCount: a.sbomComponents.reduce((sum, c) => sum + c.cves.length, 0),
    kevCount: a.sbomComponents.reduce(
      (sum, c) => sum + c.cves.filter((v) => v.cisaKev).length,
      0
    ),
  }));

  const fleetComplianceScore =
    scoredAppliances.length > 0
      ? Math.round(
          scoredAppliances.reduce((sum, item) => sum + item.score, 0) / scoredAppliances.length
        )
      : 100;

  const totalOpenCves = scoredAppliances.reduce((sum, i) => sum + i.cveCount, 0);
  const totalKev = scoredAppliances.reduce((sum, i) => sum + i.kevCount, 0);
  const tpmValidCount = appliances.filter((a) => a.tpmPcr0Valid && a.tpmPcr7Valid).length;
  const nominalFabricLinks = crossConnects.filter((c) => c.healthStatus === 'NOMINAL').length;
  const fabricAlerts = crossConnects.filter(
    (c) => c.healthStatus === 'PORT_SECURITY_ALERT' || c.healthStatus === 'OPTICAL_DEGRADED'
  ).length;

  // Compute live-anchored Firmware Vulnerability Trend rows
  const trendRows = MODEL_SERIES.map((series) => {
    const matched = appliances.filter((a) =>
      `${a.hostname} ${a.hardwareModel} ${a.vendor}`.toLowerCase().includes(series.matchPattern)
    );
    const liveQ4 =
      matched.length > 0
        ? matched.reduce(
            (sum, a) => sum + a.sbomComponents.reduce((s, c) => s + c.cves.length, 0),
            0
          )
        : series.baseQuarterlyCves[series.baseQuarterlyCves.length - 1];
    const quarters = [...series.baseQuarterlyCves.slice(0, -1), liveQ4];
    const total24m = quarters.reduce((acc, v) => acc + v, 0);
    return {
      series,
      quarters,
      total24m,
      liveQ4,
    };
  }).sort((a, b) => b.total24m - a.total24m);

  // Compute Lifecycle Status entries
  const lifecycleEntries = appliances
    .map((appliance) => {
      const matched = lifecycleAssets.find(
        (la) =>
          la.id === appliance.linkedLifecycleId ||
          la.nodeName.toLowerCase() === appliance.hostname.toLowerCase()
      );
      return {
        entry: deriveLifecycleSchedule(appliance, matched),
        appliance,
        score: computeApplianceComplianceScore(appliance),
      };
    })
    .sort((a, b) => a.entry.daysUntilEol - b.entry.daysUntilEol);

  // =========================================================================
  // PAGE 1: Executive Header + KPI Posture + Firmware Vulnerability Trends
  // =========================================================================
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, 297, 32, 'F');

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(16);
  doc.text('AegisCore SOC — Asset Integrity & Audit Trail Regulatory Report', 14, 13);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.5);
  doc.setTextColor(148, 163, 184);
  doc.text(
    'Consolidated Regulatory Inspection Dossier · Firmware Vulnerability Trends · Lifecycle Status · Equinix Fabric · Immutable SHA-256 Audit Log',
    14,
    20
  );
  doc.text(
    `Document ID: ${docId}  |  Compiled: ${generatedAt}  |  Issued By: ${operatorEmail}  |  Last Sweep: ${lastFullSweepAt}`,
    14,
    26.5
  );

  // Right Compliance Score Box
  const scoreColor: [number, number, number] =
    fleetComplianceScore >= 85
      ? [16, 185, 129]
      : fleetComplianceScore >= 65
      ? [245, 158, 11]
      : [244, 63, 94];

  doc.setFillColor(30, 41, 59);
  doc.roundedRect(236, 5, 48, 22, 2, 2, 'F');
  doc.setFontSize(7.5);
  doc.setTextColor(148, 163, 184);
  doc.text('FLEET COMPLIANCE', 260, 11, { align: 'center' });
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(14);
  doc.setTextColor(scoreColor[0], scoreColor[1], scoreColor[2]);
  doc.text(`${fleetComplianceScore} / 100`, 260, 19.5, { align: 'center' });
  doc.setFontSize(6.8);
  doc.setTextColor(chainVerified ? 16 : 244, chainVerified ? 185 : 63, chainVerified ? 129 : 94);
  doc.text(chainVerified ? 'AUDIT CHAIN: VERIFIED' : 'AUDIT CHAIN: ALERT', 260, 24.5, {
    align: 'center',
  });

  // Executive KPI Strip
  autoTable(doc, {
    startY: 36,
    head: [
      [
        'Rack Appliances',
        'Open CVEs (KEV)',
        'TPM 2.0 Attested',
        'EOL < 6 Months',
        'Equinix Fabric Links',
        'Immutable Audit Entries',
        'SHA-256 Hash Chain',
      ],
    ],
    body: [
      [
        `${appliances.length} Units`,
        `${totalOpenCves} (${totalKev} KEV)`,
        `${tpmValidCount} / ${appliances.length}`,
        `${lifecycleEntries.filter((e) => e.entry.daysUntilEol <= 180).length} Unit(s)`,
        `${nominalFabricLinks}/${crossConnects.length} Nominal (${fabricAlerts} Alert)`,
        `${chronologicalLog.length} Sealed`,
        chainVerified ? 'INTACT (VERIFIED)' : 'MISMATCH DETECTED',
      ],
    ],
    theme: 'grid',
    headStyles: {
      fillColor: [30, 41, 59],
      textColor: [226, 232, 240],
      fontSize: 7.5,
      fontStyle: 'bold',
    },
    bodyStyles: {
      fontSize: 8.5,
      fontStyle: 'bold',
      textColor: [15, 23, 42],
      halign: 'center',
    },
    margin: { left: 14, right: 14 },
  });

  // Section 1: Firmware Vulnerability Trends (24-Month Model CVE Velocity)
  const sec1Y = getLastY(56) + 8;
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Section 1 — Firmware Vulnerability Trends by Rack Hardware Model (24-Month CVE Velocity)', 14, sec1Y);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(71, 85, 105);
  doc.text(
    'Quarterly advisory counts anchored to live Q4 2026 CycloneDX/SPDX SBOM verification results for decommissioning prioritization.',
    14,
    sec1Y + 4.5
  );

  autoTable(doc, {
    startY: sec1Y + 7,
    head: [
      [
        'Hardware Model',
        ...QUARTERS_24M,
        '24m Total',
        'KEV Hist.',
        'Decommission Priority',
      ],
    ],
    body: trendRows.map((row) => [
      row.series.label,
      ...row.quarters.map(String),
      String(row.total24m),
      String(row.series.kevHistoryCount),
      row.series.decommissionPriority,
    ]),
    theme: 'striped',
    styles: { fontSize: 7.5, cellPadding: 2, halign: 'center', textColor: [30, 41, 59] },
    headStyles: {
      fillColor: [15, 23, 42],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
      fontSize: 7.5,
    },
    columnStyles: {
      0: { halign: 'left', fontStyle: 'bold', cellWidth: 62 },
      9: { fontStyle: 'bold' },
      11: { fontStyle: 'bold', cellWidth: 30 },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 11) {
        const val = String(data.cell.raw || '');
        if (val === 'Immediate') data.cell.styles.textColor = [190, 18, 60];
        else if (val === 'High') data.cell.styles.textColor = [180, 83, 9];
        else if (val === 'Monitor') data.cell.styles.textColor = [2, 132, 199];
        else data.cell.styles.textColor = [4, 120, 87];
      }
    },
    margin: { left: 14, right: 14 },
  });

  // Compact Vector Trend Bar Visualization beneath Section 1 Table
  const barBoxY = getLastY(125) + 6;
  const maxCveLoad = Math.max(1, ...trendRows.map((r) => r.total24m));
  doc.setDrawColor(203, 213, 225);
  doc.setFillColor(248, 250, 252);
  doc.roundedRect(14, barBoxY, 269, 44, 1.5, 1.5, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(15, 23, 42);
  doc.text('24-Month Cumulative CVE Risk Burden by Hardware Model', 18, barBoxY + 6);

  trendRows.forEach((row, idx) => {
    const y = barBoxY + 11.5 + idx * 5.2;
    const barMaxW = 148;
    const barW = Math.max(2, (row.total24m / maxCveLoad) * barMaxW);

    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.2);
    doc.setTextColor(51, 65, 85);
    doc.text(row.series.shortLabel, 18, y + 2.5);

    doc.setFillColor(226, 232, 240);
    doc.rect(72, y, barMaxW, 3.2, 'F');

    if (row.series.decommissionPriority === 'Immediate') doc.setFillColor(225, 29, 72);
    else if (row.series.decommissionPriority === 'High') doc.setFillColor(217, 119, 6);
    else if (row.series.decommissionPriority === 'Monitor') doc.setFillColor(14, 165, 233);
    else doc.setFillColor(16, 185, 129);

    doc.rect(72, y, barW, 3.2, 'F');

    doc.setFont('helvetica', 'bold');
    doc.setTextColor(15, 23, 42);
    doc.text(
      `${row.total24m} CVEs  (${row.series.decommissionPriority})`,
      224,
      y + 2.5
    );
  });

  // =========================================================================
  // PAGE 2: Section 2 — Lifecycle Status & Replacement Schedule + Section 3 — Equinix Fabric Interconnect Audit
  // =========================================================================
  doc.addPage();

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Section 2 — Rack Appliance Lifecycle Status, Firmware Warranty & Replacement Schedule', 14, 16);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(71, 85, 105);
  doc.text(
    'Ordered by soonest hardware End-of-Life (EOL) date to support NIS2 / DORA lifecycle governance and CAPEX replacement planning.',
    14,
    20.5
  );

  autoTable(doc, {
    startY: 23,
    head: [
      [
        'Appliance Hostname',
        'Hardware Model',
        'Rack Cage & Slot',
        'Firmware',
        'Warranty Status',
        'EOS / EOL Date',
        'Horizon',
        'CVEs',
        'Score',
        'Replacement Target',
      ],
    ],
    body: lifecycleEntries.map(({ entry, appliance, score }) => [
      entry.hostname,
      entry.hardwareModel,
      entry.rackLocation,
      appliance.firmwareVersion,
      entry.warrantyStatus,
      `${entry.eosDate}\n${entry.eolDate}`,
      `${entry.monthsUntilEol} mo (${entry.daysUntilEol}d)`,
      String(entry.activeCves),
      `${score}/100`,
      entry.replacementQuarter,
    ]),
    theme: 'striped',
    styles: { fontSize: 7.2, cellPadding: 2, valign: 'middle', textColor: [30, 41, 59] },
    headStyles: {
      fillColor: [15, 23, 42],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
      fontSize: 7.4,
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 32 },
      1: { cellWidth: 46 },
      2: { cellWidth: 28 },
      3: { cellWidth: 26 },
      4: { fontStyle: 'bold', cellWidth: 28 },
      5: { cellWidth: 24, halign: 'center' },
      6: { cellWidth: 22, halign: 'center' },
      7: { cellWidth: 12, halign: 'center' },
      8: { cellWidth: 16, halign: 'center', fontStyle: 'bold' },
      9: { cellWidth: 35, fontStyle: 'bold' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 4) {
        const val = String(data.cell.raw || '');
        if (val === 'Warranty Expired') data.cell.styles.textColor = [190, 18, 60];
        else if (val === 'Approaching EOL') data.cell.styles.textColor = [180, 83, 9];
        else if (val === 'Extended Support') data.cell.styles.textColor = [2, 132, 199];
        else data.cell.styles.textColor = [4, 120, 87];
      }
    },
    margin: { left: 14, right: 14 },
  });

  // Section 3: Equinix Fabric Interconnect Audit Snapshot
  const sec3Y = getLastY(115) + 8;
  const startSec3OnNewPage = sec3Y > 148;
  if (startSec3OnNewPage) {
    doc.addPage();
  }
  const fabricHeaderY = startSec3OnNewPage ? 16 : sec3Y;

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Section 3 — Equinix Fabric Interconnect & Physical Port Security Audit', 14, fabricHeaderY);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(71, 85, 105);
  doc.text(
    'Layer-1 optical DOM health, RTT fiber latency vs SLA, IEEE 802.1AE MACsec status, and QSFP transceiver serial attestation across European colocation sites.',
    14,
    fabricHeaderY + 4.5
  );

  autoTable(doc, {
    startY: fabricHeaderY + 7,
    head: [
      [
        'Circuit ID',
        'IBX Colocation Site',
        'Patch Panel Demarc',
        'Peer Target & Rate',
        'RTT / SLA',
        'Rx Optical',
        'MACsec & DOM Serial',
        'Health Status',
      ],
    ],
    body: crossConnects.map((xc) => {
      const serialOk = xc.transceiverSerialObserved === xc.transceiverSerialExpected;
      return [
        xc.circuitId,
        `${xc.ibxSiteName}\n${xc.metroCity}`,
        xc.patchPanelPort,
        `${xc.zSideTarget}\n(${xc.lineRateGbps}G · ${xc.utilizationPct}% load)`,
        `${xc.latencyMs.toFixed(2)} / ${xc.slaLatencyMs} ms`,
        `${xc.rxPowerDbm.toFixed(1)} dBm`,
        `${xc.macsecStatus}\n${serialOk ? 'DOM Serial Match' : 'SFP SERIAL MISMATCH'}`,
        xc.healthStatus.replace(/_/g, ' '),
      ];
    }),
    theme: 'striped',
    styles: { fontSize: 7.1, cellPadding: 2, valign: 'middle', textColor: [30, 41, 59] },
    headStyles: {
      fillColor: [15, 23, 42],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
      fontSize: 7.3,
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 32 },
      1: { cellWidth: 38 },
      2: { cellWidth: 34 },
      3: { cellWidth: 58 },
      4: { cellWidth: 24, halign: 'center' },
      5: { cellWidth: 20, halign: 'center' },
      6: { cellWidth: 37 },
      7: { cellWidth: 26, halign: 'center', fontStyle: 'bold' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 7) {
        const val = String(data.cell.raw || '');
        if (val.includes('ALERT')) data.cell.styles.textColor = [190, 18, 60];
        else if (val.includes('DEGRADED')) data.cell.styles.textColor = [180, 83, 9];
        else if (val.includes('LOCKED')) data.cell.styles.textColor = [126, 34, 206];
        else data.cell.styles.textColor = [4, 120, 87];
      }
    },
    margin: { left: 14, right: 14 },
  });

  // =========================================================================
  // PAGE 3+: Section 4 — Immutable Compliance Audit Log (SHA-256 Hash-Chained)
  // =========================================================================
  doc.addPage();

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.setTextColor(15, 23, 42);
  doc.text('Section 4 — Immutable Compliance Audit Log (Chronological SHA-256 Hash-Chained Ledger)', 14, 16);

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8);
  doc.setTextColor(71, 85, 105);
  doc.text(
    `Append-only operator attestation ledger (${chronologicalLog.length} sealed entries). Cryptographic chain verification status: ${
      chainVerified ? 'VERIFIED INTACT (0 tampered links)' : 'CHAIN INTEGRITY WARNING'
    }.`,
    14,
    20.5
  );

  autoTable(doc, {
    startY: 23,
    head: [
      [
        'Seq',
        'Timestamp (UTC)',
        'Operator / Role',
        'Event Type & Scope',
        'Rack / Site Location',
        'Verification & Remediation Results',
        'Score',
        'SHA-256 Chain Seal (Entry / Prev)',
      ],
    ],
    body: chronologicalLog.map((rec) => [
      `#${String(rec.seq).padStart(4, '0')}`,
      rec.timestampUtc,
      `${rec.operatorEmail}\n${rec.operatorRole}`,
      `${rec.eventType}\n${rec.targetScope}`,
      rec.rackLocation,
      rec.resultSummary,
      `${rec.complianceScoreSnapshot}%`,
      `${rec.entryHash.slice(0, 16)}...\nprev: ${rec.prevHash.slice(0, 12)}...`,
    ]),
    theme: 'grid',
    styles: { fontSize: 6.9, cellPadding: 2, valign: 'top', textColor: [30, 41, 59] },
    headStyles: {
      fillColor: [15, 23, 42],
      textColor: [248, 250, 252],
      fontStyle: 'bold',
      fontSize: 7.2,
    },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 14, halign: 'center' },
      1: { cellWidth: 28 },
      2: { cellWidth: 38 },
      3: { cellWidth: 36, fontStyle: 'bold' },
      4: { cellWidth: 32 },
      5: { cellWidth: 74 },
      6: { cellWidth: 13, halign: 'center', fontStyle: 'bold' },
      7: { cellWidth: 34, font: 'courier' },
    },
    didParseCell: (data) => {
      if (data.section === 'body' && data.column.index === 3) {
        const val = String(data.cell.raw || '');
        if (val.startsWith('HASH_DRIFT')) data.cell.styles.textColor = [190, 18, 60];
        else if (val.startsWith('CVE_DETECTED')) data.cell.styles.textColor = [180, 83, 9];
        else if (val.startsWith('AUTO_PATCH') || val.startsWith('PATCHED'))
          data.cell.styles.textColor = [4, 120, 87];
        else if (val.startsWith('QUARANTINED')) data.cell.styles.textColor = [126, 34, 206];
        else data.cell.styles.textColor = [3, 105, 161];
      }
    },
    margin: { left: 14, right: 14 },
  });

  // Final Cryptographic Attestation Seal Box
  const sealY = getLastY(150) + 8;
  const finalY = sealY > 176 ? 18 : sealY;
  if (sealY > 176) {
    doc.addPage();
  }
  const latestHash =
    chronologicalLog.length > 0
      ? chronologicalLog[chronologicalLog.length - 1].entryHash
      : expectedPrev;

  doc.setDrawColor(16, 185, 129);
  doc.setFillColor(240, 253, 244);
  doc.roundedRect(14, finalY, 269, 18, 1.5, 1.5, 'FD');

  doc.setFont('helvetica', 'bold');
  doc.setFontSize(8.5);
  doc.setTextColor(6, 95, 70);
  doc.text('Regulatory Attestation Seal — Ready for External Audit Inspection', 18, finalY + 6);

  doc.setFont('courier', 'normal');
  doc.setFontSize(7.2);
  doc.setTextColor(15, 23, 42);
  doc.text(`Head SHA-256 Digest: ${latestHash}`, 18, finalY + 11);
  doc.setFont('helvetica', 'normal');
  doc.setTextColor(51, 65, 85);
  doc.text(
    `Compiled by ${operatorEmail} at ${generatedAt} · Frameworks: EU NIS2 Directive Art. 21, DORA Reg. (EU) 2022/2554 Ch. II, ANSSI SecNumCloud v3.2`,
    18,
    finalY + 15.2
  );

  // Page Footers
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(7.5);
    doc.setTextColor(100, 116, 139);
    doc.text(
      `AegisCore SOC — Asset Integrity & Audit Trail Regulatory Dossier · ${docId} · EU NIS2 / DORA / SecNumCloud`,
      14,
      203
    );
    doc.text(`Page ${p} of ${totalPages}`, 283, 203, { align: 'right' });
  }

  const filename = `aegiscore-asset-integrity-audit-trail-${dateSlug}.pdf`;
  doc.save(filename);

  return {
    filename,
    fleetComplianceScore,
    chainVerified,
    totalPages,
  };
}

