export interface MarketingArtifactDownload {
  filename: string;
  mimeType: string;
  content: string;
}

const triggerBrowserDownload = ({ filename, mimeType, content }: MarketingArtifactDownload) => {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const anchor = document.createElement('a');
  anchor.href = url;
  anchor.download = filename;
  document.body.appendChild(anchor);
  anchor.click();
  document.body.removeChild(anchor);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
};

export const downloadExecutiveOnePagerHtml = () => {
  const generatedDate = new Date().toISOString().slice(0, 10);
  const html = `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>AegisCore XDR — Executive Solution Brief (2026)</title>
  <style>
    * { box-sizing: border-box; margin: 0; padding: 0; }
    body {
      font-family: 'Inter', -apple-system, BlinkMacSystemFont, 'Segoe UI', sans-serif;
      color: #0f172a;
      background: #f8fafc;
      line-height: 1.55;
      padding: 36px 20px;
    }
    .sheet {
      max-width: 920px;
      margin: 0 auto;
      background: #ffffff;
      border: 1px solid #cbd5e1;
      border-radius: 12px;
      overflow: hidden;
    }
    header {
      background: #090e1a;
      color: #f8fafc;
      padding: 36px 40px;
      border-bottom: 3px solid #06b6d4;
    }
    .kicker {
      font-size: 11px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #22d3ee;
      font-weight: 600;
      margin-bottom: 10px;
    }
    h1 {
      font-size: 28px;
      line-height: 1.2;
      font-weight: 700;
      margin-bottom: 12px;
    }
    .subtitle {
      font-size: 14px;
      color: #cbd5e1;
      max-width: 720px;
    }
    .metrics {
      display: grid;
      grid-template-columns: repeat(4, 1fr);
      gap: 12px;
      padding: 20px 40px;
      background: #f1f5f9;
      border-bottom: 1px solid #e2e8f0;
    }
    .metric-val {
      font-size: 20px;
      font-weight: 700;
      color: #0f172a;
      font-variant-numeric: tabular-nums;
    }
    .metric-lbl {
      font-size: 11px;
      color: #475569;
      margin-top: 2px;
    }
    main { padding: 32px 40px; }
    h2 {
      font-size: 16px;
      font-weight: 700;
      color: #0f172a;
      margin-bottom: 12px;
      margin-top: 24px;
      padding-bottom: 6px;
      border-bottom: 1px solid #e2e8f0;
    }
    h2:first-child { margin-top: 0; }
    .grid-2 {
      display: grid;
      grid-template-columns: repeat(2, 1fr);
      gap: 18px;
    }
    .card {
      border: 1px solid #e2e8f0;
      border-radius: 8px;
      padding: 16px;
      background: #f8fafc;
    }
    .card h3 {
      font-size: 14px;
      font-weight: 700;
      color: #0f172a;
      margin-bottom: 6px;
    }
    .card p {
      font-size: 12.5px;
      color: #334155;
    }
    table {
      width: 100%;
      border-collapse: collapse;
      margin-top: 10px;
      font-size: 12.5px;
    }
    th, td {
      text-align: left;
      padding: 10px 12px;
      border-bottom: 1px solid #e2e8f0;
    }
    th {
      background: #f1f5f9;
      color: #334155;
      font-weight: 600;
    }
    footer {
      padding: 20px 40px;
      background: #f8fafc;
      border-top: 1px solid #e2e8f0;
      font-size: 11.5px;
      color: #475569;
      display: flex;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 8px;
    }
    @media print {
      body { background: #ffffff; padding: 0; }
      .sheet { border: none; border-radius: 0; }
    }
  </style>
</head>
<body>
  <article class="sheet">
    <header>
      <div class="kicker">AegisCore Systems · Executive Solution Brief · ${generatedDate}</div>
      <h1>Sovereign Cyber Defense for Multi-OS Firewalls, Post-Quantum HSMs &amp; Critical Infrastructure</h1>
      <p class="subtitle">
        One deterministic European command plane unifying 15,000+ multi-tenant firewalls with Pre-Flight Dry-Run policy simulation,
        Open-Source HSM (Nitrokey NetHSM / CrypTech) FIPS 140-3 L3 &amp; ML-DSA-65 cryptographic provenance, RBAC/ABAC/PAM governance, and a 20-flow verified compliance matrix.
      </p>
    </header>

    <section class="metrics">
      <div>
        <div class="metric-val">15,000+</div>
        <div class="metric-lbl">Multi-OS VRF/VNI Firewalls</div>
      </div>
      <div>
        <div class="metric-val">&lt; 1.2 s</div>
        <div class="metric-lbl">Automated SOAR Containment</div>
      </div>
      <div>
        <div class="metric-val">FIPS 140-3 L3</div>
        <div class="metric-lbl">Thales Luna HSM-7 / NetHSM Encrypted Vault</div>
      </div>
      <div>
        <div class="metric-val">20 Flows</div>
        <div class="metric-lbl">Verified Matrix of Flows &amp; USPTO IP</div>
      </div>
    </section>

    <main>
      <h2>Core Architectural Capabilities</h2>
      <div class="grid-2">
        <div class="card">
          <h3>Multi-Tenant Firewall Fleet &amp; Pre-Flight Dry-Run Simulator</h3>
          <p>
            Orchestrates OpenBSD PF, FreeBSD IPFW, Linux nftables/eBPF, VMware NSX-T 4.2, and Cilium across isolated VRFs/VNIs with VXLAN (UDP/4789) and GENEVE (UDP/6081) TLV inspection, live rule-sync status badges, and 60fps encrypted tunnel particle telemetry.
          </p>
        </div>
        <div class="card">
          <h3>Thales Luna HSM-7 / Nitrokey NetHSM Cluster &amp; Encrypted Backup Vault</h3>
          <p>
            Automated cryptographic partition key rotation, PBKDF2 + AES-256-GCM encrypted backup vault viewer with tamper-detection verification, 3-of-5 Shamir custodian recovery logs, and 4-tier NIST FIPS 204 ML-DSA-65 provenance export.
          </p>
        </div>
        <div class="card">
          <h3>Autonomous CVE / Zero-Day / Dark-Web Agents &amp; MISP/STIX/TAXII Scheduler</h3>
          <p>
            Server-side synchronization agents continuously ingest NVD/CISA KEV CVEs, Zero-Day PoCs, and Dark-Web leak feeds, dispatching verified indicators on automated MISP 2.4 / STIX 2.1 / TAXII 2.1 schedules while auto-adjusting behavioral ZTNA policies.
          </p>
        </div>
        <div class="card">
          <h3>USPTO Patent Office Documentation Suite &amp; EU Sovereign Blueprints</h3>
          <p>
            Full 35 U.S.C. § 111 / 37 C.F.R. patent filing specification, drawing reference sheets (FIG. 1–3), PTO/SB/08a IDS &amp; PTO/AIA/14 ADS packages with SHA-256 signing, alongside qualified blueprints for 3DS OUTSCALE, OVHcloud, Exoscale, and Scaleway.
          </p>
        </div>
      </div>

      <h2>Regulatory &amp; Standards Alignment</h2>
      <table>
        <thead>
          <tr>
            <th>Framework</th>
            <th>Automated AegisCore Control</th>
            <th>Board / Auditor Artifact</th>
          </tr>
        </thead>
        <tbody>
          <tr>
            <td><strong>EU NIS2 &amp; DORA (2022/2554)</strong></td>
            <td>24h/72h incident timeline, Chapter IV TLPT &amp; automated MISP/STIX/TAXII Art. 45 sharing</td>
            <td>SHA-256 sealed DORA &amp; NIS2 resilience dossier</td>
          </tr>
          <tr>
            <td><strong>ANSSI SecNumCloud 3.2 &amp; LPM OIV</strong></td>
            <td>Non-AD 3-2-1-1-0 Atempo WORM backup, sovereign HSM-7 / NetHSM vault key custody</td>
            <td>Verified Matrix of Flows (20 flows) &amp; HLD/LLD packs</td>
          </tr>
          <tr>
            <td><strong>NIST FIPS 203 / 204 / 205 &amp; ETSI QKD 014</strong></td>
            <td>Hybrid ML-KEM-1024 + X25519 tunnels, ML-DSA-65 signing, optical QKD failover</td>
            <td>JSON Cryptographic Provenance &amp; Encrypted Vault Manifest</td>
          </tr>
          <tr>
            <td><strong>PCI-DSS v4.0.1 &amp; IEC 62443</strong></td>
            <td>Purdue L0–L5 IT/DMZ/OT microsegmentation &amp; SAQ-A boundary isolation</td>
            <td>Pre-Flight Dry-Run policy proof &amp; zeroization ledger</td>
          </tr>
        </tbody>
      </table>
    </main>

    <footer>
      <span>AegisCore Systems · Sovereign European Cybersecurity Platform</span>
      <span>SecNumCloud 3.2 Ready · TOGAF 10 &amp; ArchiMate 3.2 · Print or Save as PDF</span>
    </footer>
  </article>
</body>
</html>`;

  triggerBrowserDownload({
    filename: `AegisCore-Executive-Solution-Brief-${generatedDate}.html`,
    mimeType: 'text/html;charset=utf-8',
    content: html,
  });
};

export const downloadCompetitiveBattlecardMarkdown = () => {
  const generatedDate = new Date().toISOString().slice(0, 10);
  const md = `# AegisCore XDR — CISO & Procurement Competitive Battlecard (${generatedDate})

## Executive Summary
Critical infrastructure CISOs typically operate 5 to 7 disconnected security consoles (SIEM, multi-vendor firewall manager, PAM bastion, OT/NDR sensors, PQC/HSM scripts, and manual compliance spreadsheets). AegisCore consolidates these layers into a single EU-sovereign control plane with verifiable pre-flight policy simulation and hardware-rooted cryptographic provenance.

## 5-Tool Consolidation Matrix

| Capability Dimension | Legacy Fragmented Stack (5+ Vendors) | AegisCore Sovereign Command Plane | Operational Impact |
| --- | --- | --- | --- |
| **Multi-OS Firewall Policy Push** | Separate consoles for BSD, Linux, NSX-T, appliances; blind production commits | Unified 15,000+ node VRF/VNI fleet with **Pre-Flight Dry-Run Simulator** (single + 5-payload batch) | Eliminates outage-inducing rule regressions before commit |
| **Post-Quantum & HSM Custody** | Unmonitored PKCS#11 scripts; manual cert renewals; no encrypted recovery ledger | **Thales Luna HSM-7 & Nitrokey NetHSM** automated key rotation, **PBKDF2 + AES-256-GCM Encrypted Vault Viewer** & 3-of-5 Shamir quorum logs | Immediate NIST FIPS 203/204 & SecNumCloud 3.2 audit evidence |
| **Threat Intel & Behavioral ZTNA** | Manual IOC CSV exports & static identity permissions | **Autonomous CVE / Zero-Day / Dark-Web Sync Agents**, **Scheduled MISP/STIX/TAXII Exporter** & continuous behavioral ZTNA auto-adjustment | Real-time verified indicator sharing & zero-trust containment |
| **Compliance, IP & Architecture Flows** | Annual Visio diagrams & disconnected legal IP spreadsheets | **20-Flow Verified Matrix** + ArchiMate 3.2 / SVG exports + **USPTO 35 U.S.C. § 111 Patent Documentation Suite** | Cuts NIS2, DORA & Patent Center prep by up to 70% |
| **Ransomware Survivability** | AD-joined backup catalogs exposed to wiper lateral movement | **ANSSI 3-2-1-1-0** Atempo WORM clean-room restore + **< 1.2 s** SOAR multi-OS isolation | Preserves Tier-0 recovery & unlocks 18%–35% cyber insurance credits |

## Commercial & Procurement Fast-Track
- **90-Day Pilot Program**: Read-only telemetry deployment in < 14 days; 100% of pilot fee credited toward annual enterprise license.
- **License Consolidation**: 35%–52% lower total annual spend versus separate SIEM + Firewall Manager + PAM + OT NDR + external audit tooling.
- **Sovereign Deployment**: Runs on-premises, air-gapped, or on Dassault Systèmes 3DS OUTSCALE (SecNumCloud 3.2), OVHcloud Sovereign, Exoscale, Scaleway, Google S3NS, Microsoft Bleu, and Oracle OCI EU.
- **Public & Enterprise Settlement**: SEPA Instant, SEPA B2B, Chorus Pro Factur-X B2G, SWIFT Net-30, and PCI-DSS v4.0.1 SAQ-A checkout.
`;

  triggerBrowserDownload({
    filename: `AegisCore-CISO-Battlecard-${generatedDate}.md`,
    mimeType: 'text/markdown;charset=utf-8',
    content: md,
  });
};

export const downloadTechnicalDatasheetJson = () => {
  const generatedDate = new Date().toISOString().slice(0, 10);
  const datasheet = {
    document: 'AegisCore XDR & Unified Firewall Command Center — Technical Datasheet',
    version: '2026.4-sovereign',
    generatedAt: new Date().toISOString(),
    jurisdiction: 'European Union · SecNumCloud 3.2 Aligned · Zero US CLOUD Act Exposure',
    firewallControlPlane: {
      fleetCapacity: '15,000+ multi-tenant nodes across isolated VRFs and 24-bit VNIs',
      supportedTargets: [
        'OpenBSD PF',
        'FreeBSD IPFW',
        'Linux nftables / eBPF / XDP',
        'Cilium CNI',
        'VMware NSX-T 4.2 Distributed Firewall',
        'Stormshield SNS',
        'Palo Alto PAN-OS & Fortinet FortiOS',
      ],
      overlayProtocols: ['VXLAN (RFC 7348, UDP/4789)', 'GENEVE (RFC 8926, UDP/6081 TLV Critical-bit)'],
      preFlightDryRun: {
        modes: ['Single-Packet Custom Payload Evaluation', '5-Payload Automated Regression Batch Suite'],
        checks: ['IPv4 CIDR longest-match', 'L4 protocol & port range matching', 'SPIFFE SVID identity binding', 'Default-deny shadow & conflict detection'],
      },
      containmentSla: '< 1.2 seconds cross-fleet ransomware SOAR isolation & RFC 7999 BGP RTBH (65535:666)',
    },
    cryptographyAndHsm: {
      hardwareModule: 'Thales Luna HSM-7 & Nitrokey NetHSM Hybrid Cluster (FIPS 140-3 Level 3, Common Criteria EAL4+)',
      interface: 'PKCS#11 v3.0 · Dual-HA Active/Active Cluster with Automated TTL Key Rotation & Encrypted Backup Vault Viewer',
      vaultEncryption: 'Web Crypto PBKDF2-SHA256 + AES-256-GCM Partition Backup Verification & Shamir 3-of-5 Custodian Recovery Logs',
      postQuantumStandards: ['NIST FIPS 203 (ML-KEM-1024)', 'NIST FIPS 204 (ML-DSA-65)', 'NIST FIPS 205 (SLH-DSA)', 'HQC-192 BSI CatKDF'],
      quantumKeyDistribution: 'ETSI GS QKD 014 / 015 / 020 optical fiber & ESA EAGLE-1 LEO failover (< 20 ms at QBER > 11%)',
      provenanceExport: 'SHA-256 verified JSON artifact with 4-tier ML-DSA-65 certificate chain & NIST SP 800-88 partition zeroization logs',
    },
    autonomousThreatSyncAndSharing: {
      syncAgents: ['CVE & CISA KEV Agent (NVD 2.0 / MITRE 5.0)', 'Zero-Day & Exploit PoC Agent (ZDI / Project Zero / PSIRT)', 'Dark Web & Ransomware Leak Agent (Tor DLS / IAB / Stealer Logs)'],
      automatedExportScheduler: ['MISP 2.4 Event JSON', 'STIX 2.1 Bundle JSON', 'TAXII 2.1 Push Envelope (SSRF-validated HTTPS)'],
      ztnaAutoAdjustment: 'Continuous behavioral risk scoring with automated privilege tightening & session isolation',
      visualTelemetryEngines: ['60fps Geodesic Cross-Border Surge Particle Canvas', 'High-FPS SVG Multi-Gigabit Encrypted Tunnel Streams', 'GPU-Composited CSS Telemetry Surface Spike Particles'],
    },
    governanceAndMatrixOfFlows: {
      rbacAbacPam: ['Tier-1 SOC Analyst', 'Tier-3 Incident Lead', 'CISO Executive', 'External Auditor'],
      pamIntegrations: ['WALLIX Bastion v3 (ANSSI/BSI)', 'CyberArk Privileged Cloud', 'Four-Eyes JIT Approval'],
      verifiedArchitecturalFlows: 20,
      usptoPatentDocumentationSuite: '35 U.S.C. § 111(a) / 37 C.F.R. Specification, FIG. 1–3 Vector Drawings, PTO/SB/08a IDS, PTO/AIA/14 ADS & Server-Signed SHA-256 Dossier',
    },
    complianceAndArchitectureExports: {
      frameworks: ['EU NIS2', 'EU DORA (2022/2554)', 'ANSSI SecNumCloud 3.2 & RéCyF', 'LPM OIV', 'ISO/IEC 27001', 'PCI-DSS v4.0.1', 'IEC 62443'],
      diagramFormats: ['TOGAF 10 ADM (Phases A-H)', 'Open Group ArchiMate 3.2 XML', 'Vector SVG', 'Animated GIF89a'],
    },
  };

  triggerBrowserDownload({
    filename: `AegisCore-Technical-Datasheet-${generatedDate}.json`,
    mimeType: 'application/json;charset=utf-8',
    content: JSON.stringify(datasheet, null, 2),
  });
};
