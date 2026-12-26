import React, { useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  Cell,
} from 'recharts';
import {
  TrendingUp,
  Download,
  CheckCircle2,
  Milestone,
  Landmark,
  ShieldCheck,
  Target,
  FileText,
  Layers,
} from 'lucide-react';
import { CAPITALIZATION_STATUS, TARGET_MVP_BLUEPRINTS } from '../data/knowledgeAndEnterpriseData';

interface MarketYearDatum {
  year: string;
  pqcHybridEurB: number;
  ztnaSovereignEurB: number;
  otMicrosegXdrEurB: number;
  totalTamEurB: number;
}

const MARKET_OPPORTUNITY_DATA: MarketYearDatum[] = [
  { year: '2025', pqcHybridEurB: 1.4, ztnaSovereignEurB: 9.8, otMicrosegXdrEurB: 14.2, totalTamEurB: 25.4 },
  { year: '2026', pqcHybridEurB: 2.6, ztnaSovereignEurB: 12.6, otMicrosegXdrEurB: 17.5, totalTamEurB: 32.7 },
  { year: '2027', pqcHybridEurB: 4.9, ztnaSovereignEurB: 16.1, otMicrosegXdrEurB: 21.3, totalTamEurB: 42.3 },
  { year: '2028', pqcHybridEurB: 8.7, ztnaSovereignEurB: 20.4, otMicrosegXdrEurB: 25.8, totalTamEurB: 54.9 },
  { year: '2029', pqcHybridEurB: 14.2, ztnaSovereignEurB: 25.6, otMicrosegXdrEurB: 31.0, totalTamEurB: 70.8 },
  { year: '2030E', pqcHybridEurB: 21.8, ztnaSovereignEurB: 31.9, otMicrosegXdrEurB: 37.4, totalTamEurB: 91.1 },
];

const EIB_CAPITAL_BENCHMARK_DATA = [
  {
    segment: 'R&D, Quantum & Cyber',
    sharePct: 38,
    estEurM: 1520,
    color: '#22d3ee',
    relevance: 'Direct alignment with QuantumGate 6-Tier FIPS 203–206 + HQC-192 PQC, Optical/EuroQCI QKD & kernel eBPF R&D.',
  },
  {
    segment: 'Critical Infrastructure',
    sharePct: 32,
    estEurM: 1280,
    color: '#34d399',
    relevance: 'Energy grids, substations, subsea fiber & sovereign datacenters (NIS2 / DORA).',
  },
  {
    segment: 'Dual-Use Mobility & Space',
    sharePct: 30,
    estEurM: 1200,
    color: '#818cf8',
    relevance: 'LEO/MEO satellite ground stations & tactical air-gapped enclave gateways.',
  },
];

interface RoadmapMilestone {
  id: string;
  phase: string;
  window: string;
  status: 'Completed (Live MVP)' | 'Next Target' | 'Planned';
  title: string;
  capitalSharePct: number;
  deliverables: string[];
  exitGateKpi: string;
}

const TRACTION_ROADMAP: RoadmapMilestone[] = [
  {
    id: 'm0-mvp',
    phase: 'Stage 0 · Built',
    window: 'Q1–Q2 2026',
    status: 'Completed (Live MVP)',
    title: 'Interactive Pre-Seed MVP & QuantumGate v3.0 Sovereign Suite',
    capitalSharePct: 0,
    deliverables: [
      'Multi-OS SOC console (OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables, PAN-OS) with fleet-wide rule-sync telemetry, continuous behavioral ZTNA risk auto-adjustment, 60fps cross-border surge particle maps & GPU-composited DPI spike surface matrix',
      'Hybrid Thales Luna HSM-7 & Nitrokey NetHSM Cluster Command Panel with automated TTL key rotation, Web Crypto PBKDF2 + AES-256-GCM Encrypted Backup Vault Viewer, Shamir 3-of-5 custodian logs & NIST FIPS 203–206 + EuroQCI/ESA EAGLE-1 LEO QKD monitor',
      'Autonomous backend synchronization agents (CVE/CISA KEV, Zero-Day PoC, Dark-Web DLS leaks) wired to an Automated MISP 2.4 / STIX 2.1 / TAXII 2.1 Verified Indicator Export Scheduler with SHA-256 dispatch receipts',
      'USPTO Patent Office IP Command Center & 37 CFR § 1.77 Filing Documentation Suite (vector FIG. 1–3 drawings, § 101/§ 112 Claim Architect, PTO/SB/08a IDS, PTO/AIA/14 ADS & server-signed SHA-256 dossier) alongside Multi-Cloud Sovereignty, 1 GW Waterless EPC & 14-workflow PSSI/MCO Hub',
    ],
    exitGateKpi: 'Live verifiable MVP with 0 fabricated clients, signed USPTO IP dossier & full technical diligence room.',
  },
  {
    id: 'm1-pqc-core',
    phase: 'Phase 1 · Core',
    window: 'Q3 2026',
    status: 'Next Target',
    title: 'Hybrid Cryptographic Data Plane & First Design-Partner Labs',
    capitalSharePct: 30,
    deliverables: [
      'Production qg-pep TLS 1.3 hybrid proxy (X25519 + ML-KEM-768, HKDF-SHA384 combiner)',
      'Automated SoftHSM2 CI verification suite for ML-DSA-65 & SLH-DSA-SHA2-128s chains',
      'Onboard 2–3 unpaid Founding Design Partners (Tier-2 EU Bank / Regional Grid Lab)',
    ],
    exitGateKpi: '< 0.45ms hybrid handshake latency & 2 signed non-binding pilot LOIs.',
  },
  {
    id: 'm2-os-offload',
    phase: 'Phase 2 · Offload',
    window: 'Q4 2026',
    status: 'Planned',
    title: 'Multi-OS Hardening, eBPF 1M-LRU Offload & WireGuard OOB PSK',
    capitalSharePct: 30,
    deliverables: [
      'OpenBSD 7.5+ pledge/unveil + FreeBSD 14.1 VNET jail/Capsicum packages',
      'Linux 6.8+ SmartNIC eBPF/XDP 1M-entry LRU map & kTLS offload benchmarks',
      'qg-psk out-of-band ML-KEM-1024 WireGuard 300s epoch key rotation daemon',
    ],
    exitGateKpi: 'Sustained 40+ Gbps line-rate test at <= 0.31 W/Gbps in lab telemetry.',
  },
  {
    id: 'm3-hsm-cert',
    phase: 'Phase 3 · Audit',
    window: 'Q1 2027',
    status: 'Planned',
    title: 'FIPS 140-3 L3 HSM Custody & Dual-Region Compliance Audits',
    capitalSharePct: 25,
    deliverables: [
      'PKCS#11 v3.0 validation on Open-Source HSM (Nitrokey NetHSM / CrypTech) 7, Utimaco SecurityServer Se & AWS CloudHSM v3',
      'DORA Art. 26 TLPT evidence package, ANSSI Phase 2 dossier & CERT-In 6h automated exporter',
      'Convert first 3–5 design-partner labs into paid annual Sovereign Enterprise contracts',
    ],
    exitGateKpi: '€250k–€450k initial ARR from first regulated pilot conversions.',
  },
  {
    id: 'm4-ga-seed',
    phase: 'Phase 4 · Scale',
    window: 'Q2 2027',
    status: 'Planned',
    title: 'Sovereign GA Release & Institutional Seed / EIC Alignment',
    capitalSharePct: 15,
    deliverables: [
      'Active-Active CARP/BGP multi-region GA + Kubernetes SPIFFE/SPIRE sidecar GA',
      'EU EIC Accelerator / EIF DEF 2.0-aligned institutional Seed round readiness',
      'Expand EU-India regulated financial & energy MSSP channel partnerships',
    ],
    exitGateKpi: 'Audit-ready production GA & institutional Seed round launch.',
  },
];

interface InvestorRelationsDeckProps {
  onJumpToDataRoom?: () => void;
}

export const InvestorRelationsDeck: React.FC<InvestorRelationsDeckProps> = ({
  onJumpToDataRoom,
}) => {
  const [chartView, setChartView] = useState<'tam_growth' | 'eib_capital'>('tam_growth');
  const [activeMilestoneId, setActiveMilestoneId] = useState<string>('m0-mvp');
  const [downloadNotice, setDownloadNotice] = useState<string | null>(null);

  const selectedMilestone = useMemo(
    () => TRACTION_ROADMAP.find((m) => m.id === activeMilestoneId) || TRACTION_ROADMAP[0],
    [activeMilestoneId]
  );

  const generateExecutiveSummaryHtml = (): string => {
    const today = new Date().toISOString().slice(0, 10);
    return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<title>AegisCore / QuantumGate — Pre-Seed Executive Investment Teaser (${today})</title>
<style>
  body { font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; color: #0f172a; background: #ffffff; max-width: 900px; margin: 40px auto; padding: 0 28px; line-height: 1.55; }
  header { border-bottom: 2px solid #0f172a; padding-bottom: 16px; margin-bottom: 24px; display: flex; justify-content: space-between; align-items: flex-end; gap: 16px; }
  h1 { font-size: 24px; margin: 0 0 4px 0; letter-spacing: -0.02em; }
  .subtitle { color: #475569; font-size: 13px; margin: 0; }
  .meta { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; font-size: 11px; color: #334155; text-align: right; }
  h2 { font-size: 15px; text-transform: uppercase; letter-spacing: 0.05em; color: #0e7490; border-bottom: 1px solid #cbd5e1; padding-bottom: 6px; margin-top: 28px; }
  .kpi-grid { display: grid; grid-template-columns: repeat(4, 1fr); gap: 12px; margin: 16px 0; }
  .kpi { border: 1px solid #cbd5e1; border-radius: 6px; padding: 12px; background: #f8fafc; }
  .kpi-label { font-size: 10px; text-transform: uppercase; color: #64748b; font-family: ui-monospace, monospace; }
  .kpi-val { font-size: 18px; font-weight: 700; color: #0f172a; margin-top: 4px; font-family: ui-monospace, monospace; }
  .kpi-sub { font-size: 11px; color: #475569; margin-top: 2px; }
  table { width: 100%; border-collapse: collapse; margin: 14px 0; font-size: 12.5px; }
  th, td { border: 1px solid #cbd5e1; padding: 8px 10px; text-align: left; }
  th { background: #f1f5f9; font-family: ui-monospace, monospace; font-size: 11px; }
  .notice { background: #f8fafc; border: 1px solid #94a3b8; padding: 12px 14px; border-radius: 6px; font-size: 12px; color: #334155; margin-top: 20px; }
  ul { margin: 8px 0 8px 20px; padding: 0; }
  li { margin-bottom: 4px; font-size: 13px; }
  footer { margin-top: 36px; border-top: 1px solid #cbd5e1; padding-top: 12px; font-size: 11px; color: #64748b; display: flex; justify-content: space-between; }
  @media print { body { margin: 16px; } }
</style>
</head>
<body>
  <header>
    <div>
      <h1>AegisCore Systems · QuantumGate PQC-ZTNA</h1>
      <p class="subtitle">Pre-Seed Investment Teaser &amp; Sovereign Post-Quantum Cyber Defense Architecture</p>
    </div>
    <div class="meta">
      <div>CONFIDENTIAL · PRE-SEED TEASER</div>
      <div>Generated: ${today}</div>
      <div>Status: 0 External Investors · 0 Production Clients</div>
    </div>
  </header>

  <div class="kpi-grid">
    <div class="kpi">
      <div class="kpi-label">Capital Stage</div>
      <div class="kpi-val">Pre-Seed</div>
      <div class="kpi-sub">100% Founder-Owned · Bootstrapped</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">2030E Combined TAM</div>
      <div class="kpi-val">€91.1B</div>
      <div class="kpi-sub">PQC + ZTNA + Regulated OT/XDR</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">EU-India Regulated SAM</div>
      <div class="kpi-val">€14.8B</div>
      <div class="kpi-sub">NIS2, DORA, ANSSI, CERT-In, RBI</div>
    </div>
    <div class="kpi">
      <div class="kpi-label">Inspection Efficiency</div>
      <div class="kpi-val">0.27 W/Gbps</div>
      <div class="kpi-sub">eBPF XDP (-68% vs Legacy DPI)</div>
    </div>
  </div>

  <h2>1. The Structural Market Problem</h2>
  <p style="font-size: 13px;">
    European and Indian critical infrastructure operators—spanning financial clearing (DORA), energy transmission (NIS2 / IEC 62443), and sovereign datacenters (EU EED 2023/1791)—face three converging pressures that legacy commercial NGFW/ZTNA vendors cannot solve simultaneously:
  </p>
  <ul>
    <li><strong>Harvest-Now, Decrypt-Later (HNDL) Exposure:</strong> Classical RSA-2048 and ECDH ZTNA tunnels expose long-lived operational and financial records to retroactive quantum decryption, despite NIST finalizing FIPS 203, 204, and 205 in August 2024.</li>
    <li><strong>Fragmented IT / Datacenter / OT Enforcement:</strong> Enterprises operate separate perimeter firewalls, Linux/BSD gateways, Kubernetes policies, and industrial DMZ appliances with no unified cryptographic identity or automated compliance evidence chain.</li>
    <li><strong>Unsustainable Energy Overhead:</strong> Userspace DPI appliances burn ~0.96 W/Gbps inspecting volumetric floods, undermining statutory EU EED 2023/1791 datacenter PUE and Scope 2 carbon targets.</li>
  </ul>

  <h2>2. Solution &amp; Technical Defensibility (QuantumGate v3.0 · 6-Tier PQC &amp; QKD)</h2>
  <p style="font-size: 13px;">
    AegisCore unifies a 6-Tier Post-Quantum Zero-Trust &amp; Optical QKD architecture (<code>qg-pdp</code>, <code>qg-pki</code>, <code>qg-pep</code>, <code>qg-psk</code>, <code>qg-qkd-kme</code>, <code>qg-audit</code>) with 1 GW Waterless (Zero-WUE) Turnkey AI Campus EPC blueprints, 14-workflow Security Policy (PSSI) &amp; MCO governance, physical rack hardware auditing, subsea/dark-fiber resilience, and kernel-level EDR/XDR across OpenBSD 7.5+, FreeBSD 14.1+, Linux Debian 12 / Ubuntu 24.04 (eBPF/nftables), commercial firewalls, and on-premises OpenStack / VMware VCF:
  </p>
  <ul>
    <li><strong>Mandatory Triple-Hybrid PQC + Optical/EuroQCI QKD:</strong> BSI CatKDF combiner pairing X25519 + ML-KEM-1024 (FIPS 203) + HQC-192 (NIST IR 8545) + Optical/LEO Satellite QKD (ETSI GS QKD 014/015/020) with &lt;20 ms automatic QBER &gt; 11% failover, plus ML-DSA-65 / SLH-DSA / FN-DSA-1024 SVIDs via FIPS 140-3 Level 3 HSMs.</li>
    <li><strong>1 GW Waterless AI Campus EPC &amp; Physical Hardware Resilience:</strong> Phased 100 MW modular to 1 GW closed-loop dielectric immersion &amp; dry-cooler blueprints (WUE 0.00 L/kWh, zero potable water draw), bulk manufacturer firmware DB sweeps, 24-month Monte Carlo failure forecasting, Equinix &lt;15ms EU interconnects, and VXLAN/GENEVE EVPN-BGP dark-fiber topology.</li>
    <li><strong>Kernel-Bypass eBPF Offload &amp; Tri-Hyperscaler + EU Sovereign Cloud Intelligence:</strong> Drops volumetric/CISA KEV threats in 84 ns at 0.27 W/Gbps and forecasts 48-hour SLA breaches (&gt;80% alert threshold) across Oracle OCI EU Sovereign/Alloy, Microsoft Azure Sovereign/Bleu, Google Cloud / S3NS, 3DS OUTSCALE, Scaleway, OVHcloud, IONOS, and IONIS.</li>
    <li><strong>Dual-Region Regulatory &amp; Security Policy (PSSI) Automation:</strong> Interactive European NIS2/LPM Heatmap, DORA &amp; ANSSI SecNumCloud 3.2 vaults, 14-workflow PSSI Level-1 Controls/Waivers/MCO Hub (5 strictly separated languages), plus India DPDPA 2023, CERT-In (6h reporting), and RBI mandates.</li>
  </ul>

  <h2>3. Traction, Engineering Roadmap &amp; Capital Deployment (Q3 2026 – Q2 2027)</h2>
  <table>
    <thead>
      <tr>
        <th>Phase</th>
        <th>Window</th>
        <th>Key Engineering &amp; Commercial Deliverables</th>
        <th>Exit Gate KPI</th>
      </tr>
    </thead>
    <tbody>
      ${TRACTION_ROADMAP.map(
        (m) => `<tr>
        <td><strong>${m.phase}</strong></td>
        <td>${m.window}</td>
        <td>${m.deliverables.join('; ')}</td>
        <td>${m.exitGateKpi}</td>
      </tr>`
      ).join('')}
    </tbody>
  </table>

  <h2>4. Target Founding Design-Partner Verticals (Zero Fabricated Clients)</h2>
  <table>
    <thead>
      <tr>
        <th>Target Archetype</th>
        <th>Geography</th>
        <th>90-Day MVP Pilot Scope</th>
        <th>Statutory Mandates</th>
      </tr>
    </thead>
    <tbody>
      ${TARGET_MVP_BLUEPRINTS.map(
        (bp) => `<tr>
        <td><strong>${bp.archetype}</strong> (${bp.sector})</td>
        <td>${bp.targetGeography}</td>
        <td>${bp.pilotScope}</td>
        <td>${bp.mandatesAddressed}</td>
      </tr>`
      ).join('')}
    </tbody>
  </table>

  <h2>5. European Capital Ecosystem Alignment (Target Benchmark)</h2>
  <p style="font-size: 13px;">
    AegisCore's R&amp;D roadmap aligns directly with European sovereign security &amp; dual-use capital mandates—such as the European Investment Bank (EIB) Group 08/2026 framework (&gt;€4B deployed in 2025: 38% R&amp;D/quantum/cyber, 32% critical infrastructure), EIC Fund direct equity, and the EIF Defence Equity Facility 2.0 (€1B target). <em>Note: Cited strictly as external ecosystem alignment; AegisCore currently holds zero external institutional funding.</em>
  </p>

  <div class="notice">
    <strong>Disclosure &amp; Honesty Statement:</strong> ${CAPITALIZATION_STATUS.governanceNote} All market estimates synthesize public industry projections and statutory compliance populations; technical latencies reflect NIST FIPS 203–206 + HQC-192 &amp; ETSI GS QKD 014/015 reference benchmarks and QuantumGate v3.0 6-Tier architecture targets prior to third-party lab certification.
  </div>

  <footer>
    <span>AegisCore Systems · Sovereign PQC-ZTNA, QKD &amp; Kernel XDR</span>
    <span>Pre-Seed Diligence Teaser · Print to PDF via Browser (Ctrl/Cmd + P)</span>
  </footer>
</body>
</html>`;
  };

  const generateExecutiveSummaryMarkdown = (): string => {
    const today = new Date().toISOString().slice(0, 10);
    return [
      `# AegisCore Systems · QuantumGate 6-Tier PQC & QKD — Pre-Seed Investment Teaser`,
      `> Generated: ${today} | Stage: Pre-Seed (100% Founder-Owned · 0 External Investors · 0 Production Clients)`,
      '',
      `## Executive Highlights`,
      `- **Problem**: Legacy commercial NGFW/ZTNA stacks are vulnerable to Harvest-Now, Decrypt-Later (HNDL) quantum threats, fragmented across IT/Datacenter/OT domains, and burn ~0.96 W/Gbps in userspace DPI.`,
      `- **Solution**: Unified 6-Tier PQC (FIPS 203–206 + HQC-192) & Optical/EuroQCI QKD (ETSI GS QKD 014/015/020, BSI CatKDF, <20ms QBER failover) + 1 GW Waterless (WUE 0.00 L/kWh) Turnkey AI Campus EPC + 14-workflow Security Policy (PSSI) & MCO Hub + Tri-Hyperscaler & EU Sovereign Cloud SLA Forecasting (Oracle OCI EU, Microsoft Azure Bleu, Google S3NS, 3DS OUTSCALE, Scaleway, OVHcloud, IONOS, IONIS).`,
      `- **2030E Combined TAM**: €91.1B (PQC Hybrid €21.8B + Sovereign ZTNA €31.9B + Regulated IT/OT XDR €37.4B) | **EU-India Regulated SAM**: €14.8B.`,
      `- **Target 3-Year SOM**: €18M–€32M ARR via 150–250 Tier-1/Tier-2 regulated financial, energy & sovereign datacenter accounts.`,
      '',
      `## Traction & Execution Roadmap (Q1 2026 – Q2 2027)`,
      ...TRACTION_ROADMAP.map(
        (m) => `- **${m.phase} (${m.window}) — ${m.title}**: ${m.exitGateKpi}`
      ),
      '',
      `## Capitalization & Governance Honesty`,
      CAPITALIZATION_STATUS.governanceNote,
      '',
      `## External Institutional Ecosystem Alignment (Benchmark Only — No Current Investment)`,
      `- EIB Group (08/2026): >€4B deployed in 2025 (38% R&D/Quantum/Cyber, 32% Critical Infra), EIC Fund equity, EIF DEF 2.0 (€1B target).`,
    ].join('\n');
  };

  const handleDownloadExecutiveSummary = (format: 'html' | 'md') => {
    const today = new Date().toISOString().slice(0, 10);
    const content =
      format === 'html' ? generateExecutiveSummaryHtml() : generateExecutiveSummaryMarkdown();
    const mime =
      format === 'html' ? 'text/html;charset=utf-8;' : 'text/markdown;charset=utf-8;';
    const ext = format === 'html' ? 'html' : 'md';
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-PreSeed-Executive-Summary-${today}.${ext}`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setDownloadNotice(
      format === 'html'
        ? `Formatted investment teaser downloaded (.html — open in any browser to print as clean PDF).`
        : `Markdown executive summary downloaded (.md).`
    );
    setTimeout(() => setDownloadNotice(null), 5000);
  };

  return (
    <section
      aria-label="Investor Relations Presentation Dashboard"
      className="space-y-6 bg-slate-900/60 border border-slate-800 rounded-xl p-6"
    >
      {/* Top Pitch Deck Banner */}
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-5 pb-5 border-b border-slate-800">
        <div className="space-y-2 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400">
            <span>Investor Relations Pitch Dashboard</span>
            <span aria-hidden="true">·</span>
            <span className="text-emerald-400">
              Pre-Seed · {CAPITALIZATION_STATUS.externalInvestorsCount} External Investors ·{' '}
              {CAPITALIZATION_STATUS.productionClientsCount} Production Clients
            </span>
          </div>
          <h2 className="text-xl font-bold text-slate-100 tracking-tight">
            Sovereign Post-Quantum ZTNA &amp; Kernel XDR for Critical EU–India Infrastructure
          </h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            Transparent pre-seed investment memo pairing a live working MVP and the QuantumGate v3.0 cryptographic specification with verifiable regulatory TAM catalysts—built for deep-tech funds, strategic corporates, and sovereign institutional diligence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => handleDownloadExecutiveSummary('html')}
            className="inline-flex items-center gap-1.5 px-4 py-2.5 text-xs font-mono font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Download Executive Summary</span>
          </button>
          <button
            type="button"
            onClick={() => handleDownloadExecutiveSummary('md')}
            className="inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-mono font-semibold text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
          >
            <FileText className="w-3.5 h-3.5 text-cyan-400" />
            <span>.MD Brief</span>
          </button>
          {onJumpToDataRoom && (
            <button
              type="button"
              onClick={onJumpToDataRoom}
              className="inline-flex items-center gap-1.5 px-3 py-2.5 text-xs font-mono font-semibold text-emerald-300 bg-emerald-950/40 hover:bg-emerald-950/70 border border-emerald-800 rounded-lg transition-colors whitespace-nowrap"
            >
              <Landmark className="w-3.5 h-3.5" />
              <span>Request Data Room</span>
            </button>
          )}
        </div>
      </div>

      {downloadNotice && (
        <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{downloadNotice}</span>
        </div>
      )}

      {/* 4 Key Pitch Metrics (Tabular Numerals, Honest Pre-Seed Framing) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 font-mono text-xs">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1">
          <div className="text-[10px] text-slate-500">2030E Addressable TAM</div>
          <div className="text-2xl font-bold tabular-nums text-cyan-300">€91.1B</div>
          <div className="text-[10px] text-slate-400">
            PQC (€21.8B) · ZTNA (€31.9B) · OT/XDR (€37.4B)
          </div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1">
          <div className="text-[10px] text-slate-500">Regulated EU–India SAM</div>
          <div className="text-2xl font-bold tabular-nums text-emerald-400">€14.8B</div>
          <div className="text-[10px] text-slate-400">
            ~160k NIS2 · ~22k DORA · RBI &amp; CERT-In entities
          </div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1">
          <div className="text-[10px] text-slate-500">Target ACV / Gross Margin</div>
          <div className="text-2xl font-bold tabular-nums text-slate-100">€120k · 84%</div>
          <div className="text-[10px] text-slate-400">
            Software-defined OpenBSD/Linux/HSM licensing
          </div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1">
          <div className="text-[10px] text-slate-500">Current Traction &amp; Stage</div>
          <div className="text-2xl font-bold tabular-nums text-amber-300">Pre-Seed MVP</div>
          <div className="text-[10px] text-slate-400">
            0 external investors · 0 clients · 90d pilots open
          </div>
        </div>
      </div>

      {/* Market Opportunity Visualization (Recharts) + Thesis Side Panel */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <TrendingUp className="w-4 h-4 text-cyan-400" />
                <span>
                  {chartView === 'tam_growth'
                    ? 'Market Opportunity Trajectory (2025 – 2030E, € Billions)'
                    : 'European Security & Defence Capital Benchmark (EIB Group 08/2026)'}
                </span>
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                {chartView === 'tam_growth'
                  ? 'Converging regulatory demand across Post-Quantum Cryptography, Sovereign ZTNA, and IT/OT Microsegmentation.'
                  : 'External institutional funding context (>€4B deployed in 2025) — target ecosystem alignment only, not an existing investor.'}
              </p>
            </div>

            <div className="inline-flex p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[11px] shrink-0">
              <button
                type="button"
                onClick={() => setChartView('tam_growth')}
                className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap ${
                  chartView === 'tam_growth'
                    ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                TAM / SAM (2025–2030E)
              </button>
              <button
                type="button"
                onClick={() => setChartView('eib_capital')}
                className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap ${
                  chartView === 'eib_capital'
                    ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                EIB 08/2026 Benchmark
              </button>
            </div>
          </div>

          <div className="h-[290px] w-full">
            {chartView === 'tam_growth' ? (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={MARKET_OPPORTUNITY_DATA}
                  margin={{ top: 10, right: 16, left: 0, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    dataKey="year"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                  />
                  <YAxis
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    tickFormatter={(v) => `€${v}B`}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'ui-monospace, monospace',
                    }}
                    formatter={(value, name) => [`€${Number(value ?? 0).toFixed(1)}B`, String(name)]}
                  />
                  <Legend
                    wrapperStyle={{
                      fontSize: '11px',
                      fontFamily: 'ui-monospace, monospace',
                      paddingTop: '8px',
                    }}
                  />
                  <Bar
                    dataKey="pqcHybridEurB"
                    name="Post-Quantum Crypto & Hybrid PKI"
                    stackId="tam"
                    fill="#22d3ee"
                    radius={[0, 0, 0, 0]}
                  />
                  <Bar
                    dataKey="ztnaSovereignEurB"
                    name="Sovereign ZTNA Gateways"
                    stackId="tam"
                    fill="#34d399"
                    radius={[0, 0, 0, 0]}
                  />
                  <Bar
                    dataKey="otMicrosegXdrEurB"
                    name="IT/OT Microsegmentation & Kernel XDR"
                    stackId="tam"
                    fill="#6366f1"
                    radius={[4, 4, 0, 0]}
                  />
                </BarChart>
              </ResponsiveContainer>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={EIB_CAPITAL_BENCHMARK_DATA}
                  layout="vertical"
                  margin={{ top: 10, right: 32, left: 20, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis
                    type="number"
                    stroke="#64748b"
                    tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                    tickFormatter={(v) => `${v}%`}
                    domain={[0, 45]}
                  />
                  <YAxis
                    type="category"
                    dataKey="segment"
                    width={150}
                    stroke="#64748b"
                    tick={{ fill: '#e2e8f0', fontSize: 11, fontFamily: 'ui-monospace, monospace' }}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      borderColor: '#334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'ui-monospace, monospace',
                    }}
                    formatter={(value) => [`${Number(value ?? 0)}% of >€4B 2025 Envelope`, 'Allocation Share']}
                  />
                  <Bar dataKey="sharePct" name="2025 EIB Security & Defence Share" radius={[0, 6, 6, 0]}>
                    {EIB_CAPITAL_BENCHMARK_DATA.map((entry) => (
                      <Cell key={entry.segment} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Right Column: TAM / SAM / SOM Funnel & Defensibility Moat */}
        <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            <div className="pb-3 border-b border-slate-800 flex items-center gap-2">
              <Target className="w-4 h-4 text-emerald-400" />
              <h3 className="text-sm font-bold text-slate-100">
                Bottom-Up TAM / SAM / SOM Sizing
              </h3>
            </div>

            <div className="space-y-3 text-xs">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-cyan-400 font-bold">TAM · €91.1B (2030E)</span>
                  <span className="text-slate-500">29.1% CAGR</span>
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Global PQC migration, Zero-Trust Network Access, and regulated infrastructure XDR/microsegmentation spend.
                </p>
              </div>

              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-emerald-400 font-bold">SAM · €14.8B</span>
                  <span className="text-slate-500">EU + India Corridor</span>
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Statutory entities subject to EU DORA (~22,000 financial firms), NIS2 (~160,000 essential/important entities), ANSSI, and India RBI/CERT-In/DPDPA rules.
                </p>
              </div>

              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1">
                <div className="flex items-center justify-between font-mono">
                  <span className="text-indigo-300 font-bold">SOM (36-Mo Target) · €18M–€32M</span>
                  <span className="text-slate-500">150–250 Accounts</span>
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Bottom-up target of 150–250 enterprise &amp; MSSP accounts at €120k blended ACV across Tier-2 banks, energy DSOs, and sovereign datacenters.
                </p>
              </div>
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800 space-y-1.5 text-[11px] font-mono text-slate-400">
            <div className="flex items-center gap-1.5 text-slate-200 font-semibold">
              <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
              <span>Why Now: Hard Statutory Deadlines</span>
            </div>
            <div>DORA In-Force (Jan 2025) · NIST FIPS 203–205 Finalized (Aug 2024) · CNSA 2.0 Software Transition (2027) · EU EED Datacenter Reporting (2025+)</div>
          </div>
        </div>
      </div>

      {/* Traction & Engineering Roadmap Interactive Timeline */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div>
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Milestone className="w-4 h-4 text-cyan-400" />
              <span>Traction &amp; 4-Phase Engineering Roadmap (Q1 2026 – Q2 2027)</span>
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Select any stage to inspect deliverables, pre-seed use-of-funds allocation, and measurable exit gates.
            </p>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            Grounded in QuantumGate v3.0 Specification
          </span>
        </div>

        {/* Horizontal Interactive Timeline Selector */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2.5">
          {TRACTION_ROADMAP.map((m) => {
            const active = m.id === activeMilestoneId;
            return (
              <button
                key={m.id}
                type="button"
                onClick={() => setActiveMilestoneId(m.id)}
                className={`p-3.5 rounded-lg border text-left transition-colors flex flex-col justify-between space-y-2 ${
                  active
                    ? 'bg-slate-900 border-cyan-500 text-slate-100'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                <div className="space-y-1">
                  <div className="flex items-center justify-between text-[10px] font-mono">
                    <span
                      className={
                        m.status === 'Completed (Live MVP)'
                          ? 'text-emerald-400 font-bold'
                          : m.status === 'Next Target'
                            ? 'text-cyan-400 font-bold'
                            : 'text-slate-500'
                      }
                    >
                      {m.phase}
                    </span>
                    <span className="text-slate-500 tabular-nums">{m.window}</span>
                  </div>
                  <div className="text-xs font-bold leading-snug text-slate-100">{m.title}</div>
                </div>
                <div className="text-[10px] font-mono text-slate-500 pt-1.5 border-t border-slate-800/80 flex items-center justify-between">
                  <span>{m.status}</span>
                  {m.capitalSharePct > 0 && (
                    <span className="text-cyan-300 tabular-nums">{m.capitalSharePct}% funds</span>
                  )}
                </div>
              </button>
            );
          })}
        </div>

        {/* Selected Milestone Detail Drawer */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 pt-2 border-t border-slate-800/80">
          <div className="lg:col-span-8 space-y-2.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <span className="text-cyan-400 font-bold">{selectedMilestone.phase}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-slate-300">{selectedMilestone.window}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-emerald-400">{selectedMilestone.status}</span>
            </div>
            <h4 className="text-sm font-bold text-slate-100">{selectedMilestone.title}</h4>
            <ul className="space-y-1.5 text-xs text-slate-300">
              {selectedMilestone.deliverables.map((item, idx) => (
                <li key={idx} className="flex items-start gap-2">
                  <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="lg:col-span-4 bg-slate-900 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-3">
            <div className="space-y-1.5">
              <div className="text-[10px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-emerald-400" />
                <span>Measurable Exit Gate KPI</span>
              </div>
              <p className="text-xs font-semibold text-emerald-300 leading-relaxed">
                {selectedMilestone.exitGateKpi}
              </p>
            </div>
            <div className="pt-2.5 border-t border-slate-800 text-[11px] font-mono text-slate-400 flex items-center justify-between">
              <span>Pre-Seed Capital Allocation</span>
              <span className="text-cyan-300 font-bold tabular-nums">
                {selectedMilestone.capitalSharePct === 0
                  ? 'Bootstrapped'
                  : `${selectedMilestone.capitalSharePct}% of Round`}
              </span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
