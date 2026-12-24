import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';
import {
  ArtexControlId,
  computeArtexFrameworkPrimitives,
} from './artexDefenseFramework';
import {
  RpkiInvalidAnnouncement,
  RpkiRouteMapRejectionRequest,
} from '../components/RpkiHijackAlertCenter';

export interface ArchitectureVersionSnapshot {
  id: string;
  versionTag: string;
  title: string;
  timestampUtc: string;
  author: string;
  validator: string;
  category: 'ARTEX Framework' | 'Fleet Config' | 'Crypto & RPKI';
  validationStatus: 'Validated' | 'Rollback Snapshot';
  sha256Seal: string;
  artexAlignmentPct: number;
  enforcingFirewallsCount: number;
  activeFirewallRules: number;
  edrPolicyCoveragePct: number;
  rtoSlaLabel: string;
  artexPrimitivesTouched: ArtexControlId[];
  summary: string;
  configChanges: {
    scope: 'ARTEX Control' | 'Firewall Rule' | 'EDR Policy' | 'Crypto / HSM' | 'Routing / RPKI';
    changeType: 'ADDED' | 'MODIFIED' | 'HARDENED' | 'REVERTED';
    detail: string;
  }[];
}

export interface ArtexHandbookPdfOptions {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents?: TelemetryEvent[];
  snapshots?: ArchitectureVersionSnapshot[];
  activeSnapshot?: ArchitectureVersionSnapshot;
  activeRpkiRejections?: RpkiRouteMapRejectionRequest[];
  rpkiAnnouncements?: RpkiInvalidAnnouncement[];
}

const HANDBOOK_PLAYBOOKS = [
  {
    id: 'PB-SOAR-01',
    category: 'Internal Segmentation',
    controls: 'ARTEX-DC-03, ARTEX-DC-05',
    title: 'C2 Beaconing & In-Memory Exfiltration Lockdown',
    sla: '3.8s',
    action: 'OpenBSD PF <bruteforce> drop, XDP blacklist, PAN-OS DAG quarantine & host isolation',
  },
  {
    id: 'PB-SOAR-02',
    category: 'Boundary Defense',
    controls: 'ARTEX-DC-01, ARTEX-DC-06',
    title: 'Perimeter DDoS & Stateful SYN Flood Inoculation',
    sla: '1.9s',
    action: 'SYN cookie enforcement, Dummynet rate shaping & line-rate NIC XDP drop',
  },
  {
    id: 'PB-SOAR-03',
    category: 'Runtime Containment',
    controls: 'ARTEX-DC-02',
    title: 'EDR Ransomware & Fileless Memory Process Isolation',
    sla: '1.6s',
    action: 'eBPF LSM memfd/ptrace SIGKILL, cgroup freeze & volatile RAM forensic snapshot',
  },
  {
    id: 'PB-ARTEX-04',
    category: 'Cryptographic Custody',
    controls: 'ARTEX-DC-04',
    title: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper Isolation & HA Quorum Failover',
    sla: '3.1s',
    action: 'VLAN-9 TCP/1792 NTLS allowlist pin, retry freeze (<10) & Standby02 failover',
  },
  {
    id: 'PB-ARTEX-05',
    category: 'Internal Segmentation',
    controls: 'ARTEX-DC-05, ARTEX-DC-03',
    title: 'ZTNA East-West Micro-Segmentation & Ephemeral SVID Revocation',
    sla: '2.6s',
    action: 'Revoke static PKCS#12 leases, enforce 15m SPIFFE SVIDs & RPZ sinkhole',
  },
  {
    id: 'PB-ARTEX-06',
    category: 'Boundary Defense',
    controls: 'ARTEX-DC-06, ARTEX-DC-01',
    title: 'Regional RPKI Invalid Prefix Upstream Route-Map Rejection',
    sla: '2.2s',
    action: 'Deploy RPKI-STRICT route-map deny across APAC/EMEA/AMER border eBGP peers',
  },
];

function drawPageHeader(doc: jsPDF, pageTitle: string, subtitle: string) {
  const pageWidth = doc.internal.pageSize.getWidth();
  doc.setFillColor(15, 23, 42); // slate-900
  doc.rect(0, 0, pageWidth, 24, 'F');
  doc.setFillColor(16, 185, 129); // emerald-500 accent hairline
  doc.rect(0, 24, pageWidth, 1.2, 'F');

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11.5);
  doc.text(pageTitle, 14, 11);

  doc.setTextColor(148, 163, 184);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(8.2);
  doc.text(subtitle, 14, 17.5);

  doc.setTextColor(56, 189, 248);
  doc.setFont('courier', 'bold');
  doc.setFontSize(8);
  doc.text('AEGISCORE XDR · ARTEX HANDBOOK', pageWidth - 14, 14, { align: 'right' });
}

function drawFourTierTopologyDiagram(
  doc: jsPDF,
  startX: number,
  startY: number,
  boxW: number,
  boxH: number,
  enforcingFw: number,
  totalFw: number,
  onlineEdr: number,
  totalEdr: number,
  unmitigatedRpkiCount: number
) {
  doc.setFillColor(15, 23, 42);
  doc.setDrawColor(51, 65, 85);
  doc.setLineWidth(0.4);
  doc.roundedRect(startX, startY, boxW, boxH, 3, 3, 'FD');

  doc.setTextColor(226, 232, 240);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.2);
  doc.text('Diagram 1 — 4-Tier ARTEX Operational Topology & Multi-Plane HA Architecture', startX + 5, startY + 7.5);

  const tiers = [
    {
      title: 'TIER 0: PERIMETER',
      color: [34, 211, 238] as [number, number, number],
      nodes: [
        {
          name: 'Anycast BGP / RPKI',
          meta: unmitigatedRpkiCount > 0 ? `${unmitigatedRpkiCount} Invalid Open` : 'ROV Strict · Clean',
          ok: unmitigatedRpkiCount === 0,
        },
        { name: 'OpenBSD PF CARP', meta: 'pfsync · <bruteforce>', ok: true },
        { name: 'Palo Alto PA-5450', meta: 'DAG Quarantine · IPS', ok: true },
      ],
    },
    {
      title: 'TIER 1: SEGMENTATION',
      color: [56, 189, 248] as [number, number, number],
      nodes: [
        { name: 'FreeBSD IPFW', meta: 'Dummynet · VNET Jail', ok: true },
        { name: 'Linux eBPF / XDP', meta: '42 Mpps · 84 ns Drop', ok: true },
        { name: 'FortiGate 3600F', meta: `${enforcingFw}/${totalFw} Enforcing`, ok: enforcingFw === totalFw },
      ],
    },
    {
      title: 'TIER 2: EDR WORKLOADS',
      color: [167, 139, 250] as [number, number, number],
      nodes: [
        { name: 'eBPF LSM Sensors', meta: 'memfd / ptrace Block', ok: onlineEdr === totalEdr },
        { name: 'Capsicum & Auditd', meta: `${onlineEdr}/${totalEdr} Online Hosts`, ok: true },
        { name: 'FIM & YARA Engine', meta: 'Unsigned Binary Guard', ok: false },
      ],
    },
    {
      title: 'TIER 3: HSM & ZTNA',
      color: [16, 185, 129] as [number, number, number],
      nodes: [
        { name: 'Open-Source HSM (Nitrokey NetHSM / CrypTech)', meta: 'EU-PQC-HA01 · FIPS L3', ok: true },
        { name: 'ML-KEM-768 ZTNA', meta: '15m Ephemeral SVID', ok: true },
        { name: 'SLH-DSA WORM Log', meta: 'Dual-Region Merkle', ok: true },
      ],
    },
  ];

  const innerPadX = 6;
  const colGap = 5;
  const colW = (boxW - innerPadX * 2 - colGap * 3) / 4;
  const nodeH = 12.8;
  const nodeGap = 3.4;
  const topOffset = startY + 15;

  doc.setDrawColor(71, 85, 105);
  doc.setLineWidth(0.35);
  for (let c = 0; c < 3; c++) {
    const x1 = startX + innerPadX + c * (colW + colGap) + colW;
    const x2 = x1 + colGap;
    for (let r = 0; r < 3; r++) {
      const cy = topOffset + 6 + r * (nodeH + nodeGap) + nodeH / 2;
      doc.line(x1, cy, x2, cy);
    }
  }

  tiers.forEach((tier, cIdx) => {
    const cx = startX + innerPadX + cIdx * (colW + colGap);

    doc.setTextColor(tier.color[0], tier.color[1], tier.color[2]);
    doc.setFont('courier', 'bold');
    doc.setFontSize(6.5);
    doc.text(tier.title, cx + colW / 2, topOffset + 1.5, { align: 'center' });

    tier.nodes.forEach((node, rIdx) => {
      const ny = topOffset + 6 + rIdx * (nodeH + nodeGap);
      doc.setFillColor(30, 41, 59);
      doc.setDrawColor(node.ok ? 16 : 239, node.ok ? 185 : 68, node.ok ? 129 : 68);
      doc.setLineWidth(0.45);
      doc.roundedRect(cx, ny, colW, nodeH, 1.8, 1.8, 'FD');

      doc.setTextColor(248, 250, 252);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(7);
      doc.text(node.name, cx + 2.5, ny + 5);

      doc.setTextColor(node.ok ? 110 : 252, node.ok ? 231 : 165, node.ok ? 183 : 165);
      doc.setFont('courier', 'normal');
      doc.setFontSize(6);
      doc.text(node.meta, cx + 2.5, ny + 10);
    });
  });

  doc.setFont('courier', 'normal');
  doc.setFontSize(6.5);
  doc.setTextColor(110, 231, 183);
  doc.text('[GREEN] Full ARTEX Coverage', startX + 6, startY + boxH - 3.5);
  doc.setTextColor(252, 165, 165);
  doc.text('[RED] Coverage Gap / Active Remediation Required', startX + 64, startY + boxH - 3.5);
}

function drawArtexRadarSchematic(
  doc: jsPDF,
  startX: number,
  startY: number,
  boxW: number,
  boxH: number,
  primitives: ReturnType<typeof computeArtexFrameworkPrimitives>
) {
  doc.setFillColor(15, 23, 42);
  doc.setDrawColor(51, 65, 85);
  doc.setLineWidth(0.4);
  doc.roundedRect(startX, startY, boxW, boxH, 3, 3, 'FD');

  doc.setTextColor(226, 232, 240);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.2);
  doc.text('Diagram 2 — ARTEX Control Primitive Coverage Radar (Target vs. Live Fleet)', startX + 5, startY + 7.5);

  const cx = startX + 60;
  const cy = startY + boxH / 2 + 4;
  const radius = 29;
  const n = primitives.length;
  const angleSlice = (Math.PI * 2) / n;

  const pt = (idx: number, pct: number): [number, number] => {
    const angle = idx * angleSlice - Math.PI / 2;
    const r = (pct / 100) * radius;
    return [cx + Math.cos(angle) * r, cy + Math.sin(angle) * r];
  };

  [25, 50, 75, 100].forEach((lvl) => {
    doc.setDrawColor(lvl === 100 ? 71 : 30, lvl === 100 ? 85 : 41, lvl === 100 ? 105 : 59);
    doc.setLineWidth(0.25);
    for (let i = 0; i < n; i++) {
      const [x1, y1] = pt(i, lvl);
      const [x2, y2] = pt((i + 1) % n, lvl);
      doc.line(x1, y1, x2, y2);
    }
  });

  primitives.forEach((p, i) => {
    const [ex, ey] = pt(i, 100);
    doc.setDrawColor(51, 65, 85);
    doc.setLineWidth(0.25);
    doc.line(cx, cy, ex, ey);

    const [lx, ly] = pt(i, 124);
    doc.setTextColor(203, 213, 225);
    doc.setFont('courier', 'bold');
    doc.setFontSize(6.2);
    const align = Math.abs(lx - cx) < 4 ? 'center' : lx > cx ? 'left' : 'right';
    doc.text(`${p.shortAxisLabel} (${p.liveAlignmentPct}%)`, lx, ly + 1, { align });
  });

  doc.setDrawColor(245, 158, 11);
  doc.setLineWidth(0.55);
  for (let i = 0; i < n; i++) {
    const [x1, y1] = pt(i, primitives[i].sovereignTargetPct);
    const [x2, y2] = pt((i + 1) % n, primitives[(i + 1) % n].sovereignTargetPct);
    doc.line(x1, y1, x2, y2);
  }

  doc.setDrawColor(34, 211, 238);
  doc.setLineWidth(0.75);
  for (let i = 0; i < n; i++) {
    const [x1, y1] = pt(i, primitives[i].liveAlignmentPct);
    const [x2, y2] = pt((i + 1) % n, primitives[(i + 1) % n].liveAlignmentPct);
    doc.line(x1, y1, x2, y2);
  }

  primitives.forEach((p, i) => {
    const [lx, ly] = pt(i, p.liveAlignmentPct);
    const [tx, ty] = pt(i, p.sovereignTargetPct);
    const gap = Math.max(0, p.sovereignTargetPct - p.liveAlignmentPct);
    if (gap > 0) {
      doc.setDrawColor(239, 68, 68);
      doc.setLineWidth(1.0);
      doc.line(lx, ly, tx, ty);
    }
    doc.setFillColor(
      gap >= 10 ? 239 : gap > 0 ? 245 : 16,
      gap >= 10 ? 68 : gap > 0 ? 158 : 185,
      gap >= 10 ? 68 : gap > 0 ? 11 : 129
    );
    doc.circle(lx, ly, 1.2, 'F');
  });

  const rx = startX + 110;
  let ry = startY + 17;
  doc.setTextColor(148, 163, 184);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(7.2);
  doc.text('LIVE COVERAGE BENCHMARK SUMMARY', rx, ry);
  ry += 5.5;

  primitives.forEach((p) => {
    const delta = p.liveAlignmentPct - p.sovereignTargetPct;
    doc.setTextColor(226, 232, 240);
    doc.setFont('courier', 'bold');
    doc.setFontSize(6.6);
    doc.text(`${p.id}`, rx, ry);

    doc.setTextColor(148, 163, 184);
    doc.setFont('helvetica', 'normal');
    doc.text(p.shortAxisLabel, rx + 20, ry);

    doc.setTextColor(
      delta < -8 ? 248 : delta < 0 ? 251 : 52,
      delta < -8 ? 113 : delta < 0 ? 191 : 211,
      delta < -8 ? 113 : delta < 0 ? 36 : 153
    );
    doc.setFont('courier', 'bold');
    doc.text(
      `${p.liveAlignmentPct}% / ${p.sovereignTargetPct}% (${delta >= 0 ? `+${delta}%` : `${delta}%`})`,
      startX + boxW - 5,
      ry,
      { align: 'right' }
    );
    ry += 8.6;
  });

  doc.setFont('courier', 'normal');
  doc.setFontSize(6.2);
  doc.setTextColor(34, 211, 238);
  doc.text('CYAN: Live Fleet', rx, startY + boxH - 4);
  doc.setTextColor(245, 158, 11);
  doc.text('AMBER: Sovereign Target', rx + 28, startY + boxH - 4);
}

function drawRpkiUpstreamRejectionDiagram(
  doc: jsPDF,
  startX: number,
  startY: number,
  boxW: number,
  boxH: number,
  activeRejectionsCount: number,
  unmitigatedCount: number
) {
  doc.setFillColor(15, 23, 42);
  doc.setDrawColor(51, 65, 85);
  doc.setLineWidth(0.4);
  doc.roundedRect(startX, startY, boxW, boxH, 3, 3, 'FD');

  doc.setTextColor(226, 232, 240);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(9.2);
  doc.text(
    'Diagram 3 — Regional RPKI Hijack Detection & Automated Upstream Route-Map Rejection Pipeline',
    startX + 5,
    startY + 7.5
  );

  const stages = [
    {
      title: '1. BGP BMP Monitors',
      sub: 'APAC · EMEA · AMER IXPs',
      status: 'Live Telemetry',
      border: [34, 211, 238] as [number, number, number],
    },
    {
      title: '2. RPKI ROA Validator',
      sub: 'RFC 6811 Origin / MaxLen',
      status: `${unmitigatedCount} Invalid Detected`,
      border: unmitigatedCount > 0 ? ([239, 68, 68] as [number, number, number]) : ([16, 185, 129] as [number, number, number]),
    },
    {
      title: '3. SOC Hijack Drawer',
      sub: 'Immediate Pop-Up + AS_PATH',
      status: '1-Click Dispatch',
      border: [245, 158, 11] as [number, number, number],
    },
    {
      title: '4. Firewall Fleet BGP',
      sub: 'RPKI_HIJACK_REJECT deny 10',
      status: `${activeRejectionsCount} Active Filters`,
      border: [16, 185, 129] as [number, number, number],
    },
  ];

  const padX = 6;
  const gap = 6;
  const stageW = (boxW - padX * 2 - gap * 3) / 4;
  const stageH = 21;
  const stageY = startY + 14;

  stages.forEach((st, idx) => {
    const sx = startX + padX + idx * (stageW + gap);
    doc.setFillColor(30, 41, 59);
    doc.setDrawColor(st.border[0], st.border[1], st.border[2]);
    doc.setLineWidth(0.45);
    doc.roundedRect(sx, stageY, stageW, stageH, 2, 2, 'FD');

    doc.setTextColor(248, 250, 252);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(7.1);
    doc.text(st.title, sx + 2.5, stageY + 6);

    doc.setTextColor(148, 163, 184);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.2);
    doc.text(st.sub, sx + 2.5, stageY + 11.5);

    doc.setTextColor(st.border[0], st.border[1], st.border[2]);
    doc.setFont('courier', 'bold');
    doc.setFontSize(6.2);
    doc.text(st.status, sx + 2.5, stageY + 17.5);

    if (idx < stages.length - 1) {
      const ax1 = sx + stageW;
      const ax2 = ax1 + gap;
      const ay = stageY + stageH / 2;
      doc.setDrawColor(100, 116, 139);
      doc.setLineWidth(0.45);
      doc.line(ax1, ay, ax2, ay);
      doc.line(ax2 - 1.5, ay - 1.2, ax2, ay);
      doc.line(ax2 - 1.5, ay + 1.2, ax2, ay);
    }
  });

  doc.setFont('courier', 'normal');
  doc.setFontSize(6.4);
  doc.setTextColor(148, 163, 184);
  doc.text(
    'SLA: < 2.2s end-to-end from BMP Invalid Prefix detection to OpenBSD bgpd / FRR upstream route-map rejection with configurable TTL.',
    startX + 6,
    startY + boxH - 4
  );
}

export function generateArtexOperationalHandbookPdf(options: ArtexHandbookPdfOptions): {
  filename: string;
  pageCount: number;
  generatedAtUtc: string;
} {
  const {
    firewalls,
    edrSensors,
    telemetryEvents = [],
    snapshots = [],
    activeSnapshot,
    activeRpkiRejections = [],
    rpkiAnnouncements = [],
  } = options;

  const doc = new jsPDF({ orientation: 'portrait', unit: 'mm', format: 'a4' });
  const pageWidth = doc.internal.pageSize.getWidth();
  const pageHeight = doc.internal.pageSize.getHeight();
  const generatedAtUtc = new Date().toISOString();

  const mitigatedIds = new Set(activeRpkiRejections.map((r) => r.alertId));
  const activeRpkiRejectionsCount = activeRpkiRejections.length;
  const unmitigatedRpkiCount =
    rpkiAnnouncements.length > 0
      ? rpkiAnnouncements.filter((a) => !mitigatedIds.has(a.id)).length
      : Math.max(0, 2 - activeRpkiRejectionsCount);

  const primitives = computeArtexFrameworkPrimitives({
    firewalls,
    edrSensors,
    telemetryEvents,
    activeRpkiRejectionsCount,
    unmitigatedRpkiCount,
    remediatedLayerIds: [],
  });

  const avgAlignment = Math.round(
    primitives.reduce((acc, p) => acc + p.liveAlignmentPct, 0) / Math.max(1, primitives.length)
  );
  const avgTarget = Math.round(
    primitives.reduce((acc, p) => acc + p.sovereignTargetPct, 0) / Math.max(1, primitives.length)
  );
  const enforcingFw = firewalls.filter((f) => f.status === 'enforcing').length;
  const onlineEdr = edrSensors.filter((e) => e.status === 'online').length;
  const totalRules = firewalls.reduce((acc, f) => acc + f.activeRulesCount, 0);
  const totalPolicies = edrSensors.length * 5;

  // =========================================================================
  // PAGE 1: COVER & EXECUTIVE DEFENSIVE BENCHMARK SUMMARY
  // =========================================================================
  doc.setFillColor(15, 23, 42);
  doc.rect(0, 0, pageWidth, 72, 'F');
  doc.setFillColor(16, 185, 129);
  doc.rect(0, 72, pageWidth, 1.8, 'F');

  doc.setTextColor(52, 211, 153);
  doc.setFont('courier', 'bold');
  doc.setFontSize(9);
  doc.text('AEGISCORE XDR · SOVEREIGN TECHNICAL DOCUMENTATION', 14, 18);

  doc.setTextColor(248, 250, 252);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(22);
  doc.text('ARTEX Operational Handbook', 14, 31);

  doc.setTextColor(203, 213, 225);
  doc.setFont('helvetica', 'normal');
  doc.setFontSize(10.5);
  doc.text(
    'System Architectural Diagrams, Defensive Control Primitives (DC-01 to DC-06),',
    14,
    41
  );
  doc.text(
    'Live Multi-OS Fleet, RPKI Route-Map & Cryptographic Coverage Benchmarks',
    14,
    47
  );

  doc.setTextColor(148, 163, 184);
  doc.setFont('courier', 'normal');
  doc.setFontSize(8);
  doc.text(
    `Generated UTC: ${generatedAtUtc}  |  Active Snapshot: ${
      activeSnapshot?.versionTag || 'ARCH-v3.4.2'
    }  |  Integrity Seal: ${(activeSnapshot?.sha256Seal || 'sha256:9f4a...c821').slice(0, 26)}`,
    14,
    62
  );

  // 4-Box KPI Strip
  const kpiY = 82;
  const kpiGap = 4;
  const kpiW = (pageWidth - 28 - kpiGap * 3) / 4;
  const kpis = [
    {
      label: 'ARTEX FLEET ALIGNMENT',
      value: `${avgAlignment}%`,
      sub: `Target ${avgTarget}% (${avgAlignment - avgTarget >= 0 ? '+' : ''}${avgAlignment - avgTarget}%)`,
    },
    {
      label: 'ENFORCING FIREWALLS',
      value: `${enforcingFw}/${firewalls.length}`,
      sub: `${totalRules.toLocaleString()} Active Rules`,
    },
    {
      label: 'EDR KERNEL SENSORS',
      value: `${onlineEdr}/${edrSensors.length}`,
      sub: `${totalPolicies} Prevention Policies`,
    },
    {
      label: 'RPKI & HSM CUSTODY',
      value: `${activeRpkiRejectionsCount} Filters`,
      sub: `Open-Source HSM (NetHSM / SoftHSMv2) · ${unmitigatedRpkiCount} Open BGP`,
    },
  ];

  kpis.forEach((k, idx) => {
    const kx = 14 + idx * (kpiW + kpiGap);
    doc.setFillColor(248, 250, 252);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.35);
    doc.roundedRect(kx, kpiY, kpiW, 24, 2, 2, 'FD');

    doc.setTextColor(100, 116, 139);
    doc.setFont('helvetica', 'bold');
    doc.setFontSize(6.8);
    doc.text(k.label, kx + 3, kpiY + 6);

    doc.setTextColor(15, 23, 42);
    doc.setFont('courier', 'bold');
    doc.setFontSize(13);
    doc.text(k.value, kx + 3, kpiY + 14.5);

    doc.setTextColor(71, 85, 105);
    doc.setFont('helvetica', 'normal');
    doc.setFontSize(6.8);
    doc.text(k.sub, kx + 3, kpiY + 20.5);
  });

  // Defensive Scope & Governance Overview
  let y = 116;
  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(12);
  doc.text('1. Executive Scope & Defensive Posture Mandate', 14, y);
  y += 6;

  doc.setFont('helvetica', 'normal');
  doc.setFontSize(9.2);
  doc.setTextColor(51, 65, 85);
  const introLines = doc.splitTextToSize(
    'This operational handbook aggregates the current AegisCore XDR sovereign reference architecture, live ARTEX defensive control primitive alignments (ARTEX-DC-01 through ARTEX-DC-06), multi-OS firewall and kernel EDR benchmarks, regional RPKI upstream route-map filtering controls, and validated architectural version history. AegisCore enforces strictly defensive threat-control correlation, behavioral burst and signature detection, short-lived ZTNA ML-KEM-768 authentication, regional RPKI route-origin validation, and hardware-backed FIPS 140-3 Level 3 Open-Source HSM (Nitrokey NetHSM / CrypTech) root key custody.',
    pageWidth - 28
  );
  doc.text(introLines, 14, y);
  y += introLines.length * 4.6 + 6;

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(11);
  doc.text('2. Sovereign High-Availability & Statutory Resilience Guarantees', 14, y);
  y += 4;

  autoTable(doc, {
    startY: y,
    margin: { left: 14, right: 14 },
    head: [['Subsystem', 'HA / Security Architecture', 'Target RTO', 'Compliance Alignment']],
    body: [
      [
        'Perimeter Firewalls (PF / XDP / PAN-OS)',
        'CARP VIP + encrypted pfsync + 42 Mpps SmartNIC XDP',
        '< 1.2s / 84 ns drop',
        'NIS2 Art. 21 · DORA Art. 9',
      ],
      [
        'ARTEX Defense Control Plane (DC-01..06)',
        'Real-Time Coverage Delta Engine + Efficacy-Ranked SOAR',
        '1.6s – 3.8s containment',
        'ARTEX Defensive · MITRE ATT&CK',
      ],
      [
        'Open-Source HSM (Nitrokey NetHSM / CrypTech) Cluster (EU-PQC-HA01)',
        '4-Node European HA Quorum (FR/DE/NL/LU) · ML-KEM-1024',
        'Instant slot failover',
        'FIPS 140-3 L3 · eIDAS 2.0',
      ],
      [
        'ZTNA ML-KEM-768 & Regional RPKI Guard',
        'Continuous Device Posture + APAC/EMEA/AMER ROA Drop',
        '< 2.2s route-map reject',
        'NIST SP 800-207 · RFC 6811',
      ],
      [
        'Supply Chain SBOM & Forensic Ledger',
        'CycloneDX 1.5 Dependency Graph + SLH-DSA WORM Store',
        '0 ms data-path impact',
        'EU CRA SBOM · DORA Art. 17/25',
      ],
    ],
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 8 },
    bodyStyles: { fontSize: 7.8, textColor: [30, 41, 59] },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  // =========================================================================
  // PAGE 2: SYSTEM ARCHITECTURAL DIAGRAMS (3 VECTOR DIAGRAMS)
  // =========================================================================
  doc.addPage();
  drawPageHeader(
    doc,
    'Section 3 — Current System Architectural Diagrams',
    '4-Tier Operational Topology, ARTEX Coverage Radar & Regional RPKI BGP Rejection Pipeline'
  );

  drawFourTierTopologyDiagram(
    doc,
    14,
    31,
    pageWidth - 28,
    74,
    enforcingFw,
    firewalls.length,
    onlineEdr,
    edrSensors.length,
    unmitigatedRpkiCount
  );

  drawArtexRadarSchematic(doc, 14, 111, pageWidth - 28, 86, primitives);

  drawRpkiUpstreamRejectionDiagram(
    doc,
    14,
    203,
    pageWidth - 28,
    46,
    activeRpkiRejectionsCount,
    unmitigatedRpkiCount
  );

  doc.setTextColor(71, 85, 105);
  doc.setFont('helvetica', 'italic');
  doc.setFontSize(7.8);
  const diagramNote = doc.splitTextToSize(
    'Architecture Note: All tier links carry authenticated telemetry and enforcement control signals. Red borders or deficit radar bridges highlight live Coverage Deltas actionable via the ARTEX Gap-Analysis Overlay and RPKI Hijack Alert Drawer.',
    pageWidth - 28
  );
  doc.text(diagramNote, 14, 257);

  // =========================================================================
  // PAGE 3: ARTEX CONTROL PRIMITIVE MAPPINGS & GAP REMEDIATION
  // =========================================================================
  doc.addPage();
  drawPageHeader(
    doc,
    'Section 4 — ARTEX Control Primitive Mappings & Coverage Benchmarks',
    'Real-Time Alignment Between Framework Primitives and AegisCore Fleet Configuration'
  );

  autoTable(doc, {
    startY: 32,
    margin: { left: 14, right: 14 },
    head: [
      ['Primitive', 'Defense Category', 'Enforcement Layer', 'Live / Target', 'Delta', 'Remediation Policy'],
    ],
    body: primitives.map((p) => {
      const delta = p.liveAlignmentPct - p.sovereignTargetPct;
      return [
        p.id,
        p.name,
        p.defenseLayer,
        `${p.liveAlignmentPct}% / ${p.sovereignTargetPct}%`,
        delta >= 0 ? `+${delta}%` : `${delta}%`,
        p.remediationPolicySnippet,
      ];
    }),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.5 },
    bodyStyles: { fontSize: 7.2, textColor: [30, 41, 59] },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 22 },
      3: { halign: 'center', cellWidth: 20 },
      4: { halign: 'center', fontStyle: 'bold', cellWidth: 14 },
      5: { font: 'courier', fontSize: 6.4 },
    },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  const afterPrimY =
    ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 120) + 10;

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10.5);
  doc.text('ARTEX Playbook Repository — Automated Containment SLA Catalog', 14, afterPrimY);

  autoTable(doc, {
    startY: afterPrimY + 4,
    margin: { left: 14, right: 14 },
    head: [['Playbook', 'ARTEX Category', 'Controls', 'SLA', 'Automated Containment Scope']],
    body: HANDBOOK_PLAYBOOKS.map((pb) => [pb.id, pb.category, pb.controls, pb.sla, pb.action]),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.5 },
    bodyStyles: { fontSize: 7.4, textColor: [30, 41, 59] },
    columnStyles: {
      0: { fontStyle: 'bold', cellWidth: 22 },
      3: { halign: 'center', cellWidth: 14 },
    },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  // =========================================================================
  // PAGE 4: LIVE FLEET DEFENSIVE COVERAGE BENCHMARKS (FIREWALLS + EDR + RPKI)
  // =========================================================================
  doc.addPage();
  drawPageHeader(
    doc,
    'Section 5 — Live Multi-OS Fleet, EDR & RPKI Coverage Benchmarks',
    'Active Firewall Rulesets, Kernel EDR Prevention Policies & Upstream BGP Route-Map Filters'
  );

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text(`5.1 Perimeter & Segmentation Firewalls (${firewalls.length} Managed Nodes)`, 14, 33);

  autoTable(doc, {
    startY: 36.5,
    margin: { left: 14, right: 14 },
    head: [['Node Name', 'OS / Platform', 'IP', 'Status', 'Rules', 'Latency', 'Dynamic Tables']],
    body: firewalls.map((fw) => [
      fw.name,
      fw.osVersion,
      fw.ip,
      fw.status.toUpperCase(),
      String(fw.activeRulesCount),
      `${fw.latencyMs} ms`,
      fw.activeDynamicTables.map((t) => t.tableName).join(', '),
    ]),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.1 },
    bodyStyles: { fontSize: 6.9, textColor: [30, 41, 59] },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  const afterFwY =
    ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 110) + 8;

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text(`5.2 Kernel EDR Prevention Policy Matrix (${edrSensors.length} Sensors)`, 14, afterFwY);

  autoTable(doc, {
    startY: afterFwY + 3.5,
    margin: { left: 14, right: 14 },
    head: [['Hostname', 'OS / Kernel Engine', 'Status', 'Score', 'memfd', 'ptrace', 'AutoQ', 'Canary', 'Unsigned']],
    body: edrSensors.map((s) => [
      s.hostname,
      `${s.os} (${s.kernelEngine})`,
      s.status.toUpperCase(),
      `${s.anomalyScore}/100`,
      s.preventionPolicy.blockMemfdExecution ? 'ON' : 'OFF',
      s.preventionPolicy.ptraceAntiInjection ? 'ON' : 'OFF',
      s.preventionPolicy.autoQuarantineOnHighScore ? 'ON' : 'OFF',
      s.preventionPolicy.ransomwareCanaryShield ? 'ON' : 'OFF',
      s.preventionPolicy.blockUnsignedBinaries ? 'ON' : 'OFF',
    ]),
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7 },
    bodyStyles: { fontSize: 6.8, textColor: [30, 41, 59] },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  const afterEdrY =
    ((doc as unknown as { lastAutoTable?: { finalY: number } }).lastAutoTable?.finalY ?? 190) + 8;

  doc.setTextColor(15, 23, 42);
  doc.setFont('helvetica', 'bold');
  doc.setFontSize(10);
  doc.text(
    `5.3 Regional RPKI Upstream Route-Map Rejections & Cryptographic Benchmarks`,
    14,
    afterEdrY
  );

  const rpkiRows =
    activeRpkiRejections.length > 0
      ? activeRpkiRejections.map((r) => [
          r.routeMapName,
          r.prefix,
          `AS${r.originAsn} (exp AS${r.expectedRoaAsn})`,
          `${r.peeringPoint} (${r.region})`,
          r.targetFirewallId,
          `${r.ttlHours}h TTL ACTIVE`,
        ])
      : [
          [
            'RPKI-STRICT (Baseline)',
            'Global BGP ROV',
            'APAC / EMEA / AMER',
            'DE-CIX · SG1 · Ashburn',
            'All Edge Gateways',
            `${unmitigatedRpkiCount} Invalid Queued`,
          ],
        ];

  autoTable(doc, {
    startY: afterEdrY + 3.5,
    margin: { left: 14, right: 14 },
    head: [['Route-Map Policy', 'Prefix', 'ASN Validation', 'Peering Point', 'Target Firewall', 'Enforcement State']],
    body: rpkiRows,
    theme: 'grid',
    headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7 },
    bodyStyles: { fontSize: 6.8, textColor: [30, 41, 59] },
    alternateRowStyles: { fillColor: [248, 250, 252] },
  });

  // =========================================================================
  // PAGE 5: SYSTEM ARCHITECTURE VERSION HISTORY AUDIT TRAIL
  // =========================================================================
  if (snapshots.length > 0) {
    doc.addPage();
    drawPageHeader(
      doc,
      'Section 6 — System Architecture Version History & Audit Ledger',
      'Validated ARTEX Framework Snapshots, Fleet Configuration Changes & Rollback Checkpoints'
    );

    autoTable(doc, {
      startY: 34,
      margin: { left: 14, right: 14 },
      head: [['Version', 'Timestamp (UTC)', 'Category', 'ARTEX %', 'Validator', 'Change Summary']],
      body: snapshots.map((snap) => [
        `${snap.versionTag}${activeSnapshot?.id === snap.id ? ' [ACTIVE]' : ''}`,
        snap.timestampUtc.replace('T', ' ').slice(0, 19) + 'Z',
        snap.category,
        `${snap.artexAlignmentPct}%`,
        snap.validator,
        `${snap.title} — ${snap.summary}`,
      ]),
      theme: 'grid',
      headStyles: { fillColor: [15, 23, 42], textColor: [248, 250, 252], fontSize: 7.4 },
      bodyStyles: { fontSize: 7.1, textColor: [30, 41, 59] },
      columnStyles: {
        0: { fontStyle: 'bold', cellWidth: 26 },
        3: { halign: 'center', fontStyle: 'bold', cellWidth: 16 },
      },
      alternateRowStyles: { fillColor: [248, 250, 252] },
    });
  }

  // Stamp running footer across all pages
  const totalPages = doc.getNumberOfPages();
  for (let p = 1; p <= totalPages; p++) {
    doc.setPage(p);
    doc.setDrawColor(203, 213, 225);
    doc.setLineWidth(0.25);
    doc.line(14, pageHeight - 12, pageWidth - 14, pageHeight - 12);
    doc.setTextColor(100, 116, 139);
    doc.setFont('courier', 'normal');
    doc.setFontSize(7.5);
    doc.text(
      `AegisCore XDR · ARTEX Operational Handbook · Sovereign Defensive Architecture`,
      14,
      pageHeight - 7
    );
    doc.text(`Page ${p} of ${totalPages}`, pageWidth - 14, pageHeight - 7, { align: 'right' });
  }

  const filename = `AegisCore-ARTEX-Operational-Handbook-${generatedAtUtc.slice(0, 10)}.pdf`;
  doc.save(filename);

  return {
    filename,
    pageCount: totalPages,
    generatedAtUtc,
  };
}
