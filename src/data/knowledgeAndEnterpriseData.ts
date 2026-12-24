// ============================================================================
// Enterprise Cybersecurity KPIs, Green Data Center Per-Asset Telemetry,
// White Papers, Engineering Blog, Glossary of Terms, Academic ISBN Sources,
// Institutional Investors, Key Customers & Payment Tiers
// ============================================================================

import brandLogoImg from '../assets/images/aegiscore_brand_logo_1795427797678.jpg';
import mvpSocCommandCenterImg from '../assets/images/mvp_soc_command_center_1795427800346.jpg';
import fourDomainMicrosegImg from '../assets/images/four_domain_microsegmentation_1795427797743.jpg';
import leoGroundStationImg from '../assets/images/leo_satellite_ground_station_1795427798419.jpg';
import otSubstationRackImg from '../assets/images/industrial_ot_substation_security_1795427797324.jpg';
import greenDatacenterHallImg from '../assets/images/sovereign_datacenter_cooling_1795415075873.jpg';
import pqcHsmHardwareImg from '../assets/images/pqc_hsm_hardware_vault_1795415075749.jpg';
import subseaCableStationImg from '../assets/images/subsea_cable_landing_ops_1795415076181.jpg';
import kernelSiliconNicImg from '../assets/images/kernel_microarchitecture_silicon_1795415075449.jpg';

export const VISUAL_ASSETS = {
  brandLogo: brandLogoImg,
  mvpSocCommandCenter: mvpSocCommandCenterImg,
  fourDomainMicroseg: fourDomainMicrosegImg,
  leoGroundStation: leoGroundStationImg,
  otSubstationRack: otSubstationRackImg,
  greenDatacenterHall: greenDatacenterHallImg,
  pqcHsmHardware: pqcHsmHardwareImg,
  subseaCableStation: subseaCableStationImg,
  kernelSiliconNic: kernelSiliconNicImg,
};

// ----------------------------------------------------------------------------
// 1. Complete Enterprise Cybersecurity KPI & KRI Governance Catalog
// ----------------------------------------------------------------------------
export interface CybersecurityKpiMetric {
  id: string;
  code: string;
  name: string;
  pillar: 'Detection & Response' | 'Vulnerability & Patching' | 'Cryptography & Zero-Trust' | 'Resilience & DORA';
  currentValue: string;
  targetBenchmark: string;
  status: 'Exceeding' | 'On Target' | 'Watch';
  formula: string;
  frameworkMapping: string;
}

export const CYBERSECURITY_KPI_CATALOG: CybersecurityKpiMetric[] = [
  {
    id: 'kpi-mttd',
    code: 'MTTD',
    name: 'Mean Time to Detect (Kernel & Network)',
    pillar: 'Detection & Response',
    currentValue: '42 sec',
    targetBenchmark: '< 180 sec',
    status: 'Exceeding',
    formula: 'Σ(Alert Timestamp − Initial Compromise Telemetry) / N',
    frameworkMapping: 'NIST CSF 2.0 DE.CM · NIS2 Art. 23',
  },
  {
    id: 'kpi-mttc',
    code: 'MTTC',
    name: 'Mean Time to Contain (SOAR + Firewall Table)',
    pillar: 'Detection & Response',
    currentValue: '68 sec',
    targetBenchmark: '< 300 sec',
    status: 'Exceeding',
    formula: 'Σ(Host VLAN Isolation / PF Table Drop − Detection) / N',
    frameworkMapping: 'NIST SP 800-61 · DORA Art. 17',
  },
  {
    id: 'kpi-mttr',
    code: 'MTTR',
    name: 'Mean Time to Recover & Verified Restore',
    pillar: 'Resilience & DORA',
    currentValue: '11.4 min',
    targetBenchmark: '< 30 min',
    status: 'Exceeding',
    formula: 'Σ(Service SLA Restored − Incident Containment) / N',
    frameworkMapping: 'DORA Art. 11 · ISO 22301',
  },
  {
    id: 'kpi-fpr',
    code: 'FPR',
    name: 'False Positive Alert Ratio (High/Critical)',
    pillar: 'Detection & Response',
    currentValue: '1.8%',
    targetBenchmark: '< 5.0%',
    status: 'Exceeding',
    formula: 'Closed Benign Escalations / Total High+Critical Alerts',
    frameworkMapping: 'NIST CSF 2.0 DE.AE · SOC Quality',
  },
  {
    id: 'kpi-kev-sla',
    code: 'KEV-SLA',
    name: 'CISA KEV Mandatory Remediation SLA Attainment',
    pillar: 'Vulnerability & Patching',
    currentValue: '96.4%',
    targetBenchmark: '>= 95.0%',
    status: 'On Target',
    formula: 'KEV CVEs Patched Before CISA Due Date / Total Exposed KEVs',
    frameworkMapping: 'CISA BOD 22-01 · PCI-DSS 6.3.3',
  },
  {
    id: 'kpi-mttp',
    code: 'MTTP',
    name: 'Mean Time to Patch Critical Perimeter CVEs',
    pillar: 'Vulnerability & Patching',
    currentValue: '6.2 days',
    targetBenchmark: '< 14 days (PCI: 30d)',
    status: 'Exceeding',
    formula: 'Σ(Verified Firmware Patch Date − CVE Advisory Date) / N',
    frameworkMapping: 'PCI-DSS v4.0.1 Req. 6.3.3 · NIS2 Art. 21',
  },
  {
    id: 'kpi-eos-ratio',
    code: 'EOS-24M',
    name: '24-Month End-of-Support Hardware Exposure',
    pillar: 'Vulnerability & Patching',
    currentValue: '22.2%',
    targetBenchmark: '< 15.0%',
    status: 'Watch',
    formula: 'Assets Reaching EoS within 24m / Total Managed Appliances',
    frameworkMapping: 'DORA Art. 8 · NIST ID.AM',
  },
  {
    id: 'kpi-pqc-transit',
    code: 'PQC-TLS',
    name: 'Hybrid Post-Quantum TLS 1.3 Coverage (FIPS 203)',
    pillar: 'Cryptography & Zero-Trust',
    currentValue: '96.0%',
    targetBenchmark: '>= 95.0%',
    status: 'Exceeding',
    formula: 'X25519MLKEM768 Terminated Flows / Total Encrypted WAN Flows',
    frameworkMapping: 'NIST FIPS 203 · ANSSI PQC Phase 2',
  },
  {
    id: 'kpi-pqc-sign',
    code: 'PQC-SIG',
    name: 'ML-DSA-65 / SLH-DSA Signed Artifacts & Logs',
    pillar: 'Cryptography & Zero-Trust',
    currentValue: '98.5%',
    targetBenchmark: '100% Target',
    status: 'On Target',
    formula: 'Dual-Signed Firmware & Audit Epochs / Total Artifacts',
    frameworkMapping: 'NIST FIPS 204 & 205 · ANSSI RGS',
  },
  {
    id: 'kpi-microseg',
    code: 'ZT-SEG',
    name: '4-Domain East-West Microsegmentation Coverage',
    pillar: 'Cryptography & Zero-Trust',
    currentValue: '94.8%',
    targetBenchmark: '>= 90.0%',
    status: 'Exceeding',
    formula: 'Enforced Default-Deny Segments (IT+DC+DMZ+OT) / Total Subnets',
    frameworkMapping: 'PCI-DSS Req. 1.3 · ANSSI PA-058',
  },
  {
    id: 'kpi-edr-cov',
    code: 'EDR-COV',
    name: 'Kernel EDR Sensor Coverage & FIM Attestation',
    pillar: 'Detection & Response',
    currentValue: '99.2%',
    targetBenchmark: '>= 98.0%',
    status: 'Exceeding',
    formula: 'Active Attested Kernel Sensors / Discovered IP Endpoints',
    frameworkMapping: 'PCI-DSS Req. 11.5 · NIST DE.CM',
  },
  {
    id: 'kpi-tlpt',
    code: 'TLPT-PASS',
    name: 'DORA Ch. IV Pre-Flight Sandbox & TLPT Pass Rate',
    pillar: 'Resilience & DORA',
    currentValue: '99.8%',
    targetBenchmark: '>= 99.0%',
    status: 'Exceeding',
    formula: 'Zero-Regression Policy & Resilience Drills / Total Runs',
    frameworkMapping: 'DORA Art. 24–27 · TIBER-EU',
  },
  {
    id: 'kpi-rto-rpo',
    code: 'RTO/RPO',
    name: 'Critical Payment & SCADA Failover (RTO / RPO)',
    pillar: 'Resilience & DORA',
    currentValue: '42s / 5s',
    targetBenchmark: '< 120s / < 15s',
    status: 'Exceeding',
    formula: 'Measured Active-Active CARP / DB Failover & WAL Sync Delta',
    frameworkMapping: 'DORA Art. 11 · NIS2 Art. 21(2)(c)',
  },
  {
    id: 'kpi-xdp-energy',
    code: 'XDP-EFF',
    name: 'Security Packet Inspection Power Efficiency',
    pillar: 'Resilience & DORA',
    currentValue: '0.31 W/Gbps',
    targetBenchmark: '< 0.45 W/Gbps',
    status: 'Exceeding',
    formula: 'NIC + Kernel XDP Inspection Watts / Sustained Inspected Gbps',
    frameworkMapping: 'ISO/IEC 30134 · EU EED 2023/1791',
  },
];

// ----------------------------------------------------------------------------
// 2. Green Data Center Per-Asset Energy, Cooling & Carbon Telemetry
// ----------------------------------------------------------------------------
export interface GreenDataCenterAsset {
  id: string;
  assetName: string;
  facility: string;
  domain: 'Datacenter Spine' | 'PCI-DSS HSM Vault' | 'K8s eBPF Compute' | 'Edge Perimeter' | 'OT/ICS DMZ' | '1 GW Waterless AI Campus';
  coolingSystem: 'Direct-to-Chip Liquid (45°C)' | 'Rear-Door Heat Exchanger' | 'Closed-Loop Dry Cooler' | 'Free-Air Economizer' | 'Waterless Dielectric Immersion + Dry Cooler';
  itPowerKw: number;
  coolingOverheadKw: number;
  totalPowerKw: number;
  pue: number;
  wueLPerKwh: number;
  gridCarbonIntensityGPerKwh: number; // gCO2eq/kWh
  dailyCarbonKg: number;
  renewableCfePct: number;
  heatReuseErfPct: number;
  xdpWattsPerGbps: number;
  status: 'Optimal' | 'Warm-Water Peak' | 'Grid-Shifted';
}

export const GREEN_DATACENTER_ASSETS: GreenDataCenterAsset[] = [
  {
    id: 'dc-eu-1gw-waterless-00',
    assetName: 'ai-campus-1gw-block01 (Zero-WUE Immersion · 100 MW Skid)',
    facility: 'Sovereign 1 GW Waterless AI Campus — Modular Block 01',
    domain: '1 GW Waterless AI Campus',
    coolingSystem: 'Waterless Dielectric Immersion + Dry Cooler',
    itPowerKw: 120.0,
    coolingOverheadKw: 10.8,
    totalPowerKw: 130.8,
    pue: 1.09,
    wueLPerKwh: 0.0,
    gridCarbonIntensityGPerKwh: 44,
    dailyCarbonKg: 138.1,
    renewableCfePct: 97,
    heatReuseErfPct: 62,
    xdpWattsPerGbps: 0.24,
    status: 'Optimal',
  },
  {
    id: 'dc-fra-spine-01',
    assetName: 'dc-spine-vxlan-evpn01 (400GbE Fabric)',
    facility: 'Frankfurt Tier-III+ Sovereign Hall A',
    domain: 'Datacenter Spine',
    coolingSystem: 'Direct-to-Chip Liquid (45°C)',
    itPowerKw: 48.2,
    coolingOverheadKw: 5.8,
    totalPowerKw: 54.0,
    pue: 1.12,
    wueLPerKwh: 0.22,
    gridCarbonIntensityGPerKwh: 118,
    dailyCarbonKg: 152.9,
    renewableCfePct: 91,
    heatReuseErfPct: 48,
    xdpWattsPerGbps: 0.29,
    status: 'Optimal',
  },
  {
    id: 'dc-par-hsm-02',
    assetName: 'pci-cde-hsm-vault01 (FIPS 140-3 + PQC)',
    facility: 'Paris SecNumCloud Enclave B',
    domain: 'PCI-DSS HSM Vault',
    coolingSystem: 'Closed-Loop Dry Cooler',
    itPowerKw: 18.4,
    coolingOverheadKw: 2.6,
    totalPowerKw: 21.0,
    pue: 1.14,
    wueLPerKwh: 0.18,
    gridCarbonIntensityGPerKwh: 52, // Low-carbon French nuclear/renewable mix
    dailyCarbonKg: 26.2,
    renewableCfePct: 96,
    heatReuseErfPct: 39,
    xdpWattsPerGbps: 0.33,
    status: 'Optimal',
  },
  {
    id: 'dc-sto-k8s-03',
    assetName: 'k8s-cilium-ebpf-mesh (Worker Pod Cluster)',
    facility: 'Stockholm Hydro-Powered Hall C',
    domain: 'K8s eBPF Compute',
    coolingSystem: 'Direct-to-Chip Liquid (45°C)',
    itPowerKw: 92.6,
    coolingOverheadKw: 9.3,
    totalPowerKw: 101.9,
    pue: 1.10,
    wueLPerKwh: 0.14,
    gridCarbonIntensityGPerKwh: 34, // Nordic hydro/wind grid
    dailyCarbonKg: 83.2,
    renewableCfePct: 98,
    heatReuseErfPct: 54, // District heating export
    xdpWattsPerGbps: 0.27,
    status: 'Grid-Shifted',
  },
  {
    id: 'dc-lon-edge-04',
    assetName: 'obsd-pf-pqc-dc-edge & PA-5450 Perimeter',
    facility: 'London Docklands Carrier Cage',
    domain: 'Edge Perimeter',
    coolingSystem: 'Rear-Door Heat Exchanger',
    itPowerKw: 34.0,
    coolingOverheadKw: 6.5,
    totalPowerKw: 40.5,
    pue: 1.19,
    wueLPerKwh: 0.38,
    gridCarbonIntensityGPerKwh: 142,
    dailyCarbonKg: 138.0,
    renewableCfePct: 82,
    heatReuseErfPct: 28,
    xdpWattsPerGbps: 0.36,
    status: 'Warm-Water Peak',
  },
  {
    id: 'dc-zrh-idmz-05',
    assetName: 'obsd-pf-idmz-bastion & Optical Diode',
    facility: 'Zurich Alpine Hydro Vault',
    domain: 'OT/ICS DMZ',
    coolingSystem: 'Free-Air Economizer',
    itPowerKw: 14.8,
    coolingOverheadKw: 2.2,
    totalPowerKw: 17.0,
    pue: 1.15,
    wueLPerKwh: 0.19,
    gridCarbonIntensityGPerKwh: 41,
    dailyCarbonKg: 16.7,
    renewableCfePct: 95,
    heatReuseErfPct: 44,
    xdpWattsPerGbps: 0.31,
    status: 'Optimal',
  },
];

export interface PowerTrendPoint {
  label: string;
  itLoadKw: number;
  coolingKw: number;
  totalKw: number;
  pue: number;
  carbonGPerKwh: number;
}

export function buildGreenPowerTrendSeries(
  timeframe: '24H' | '7D' | '30D',
  assetId: string,
  carbonAwareEnabled: boolean
): PowerTrendPoint[] {
  const selected =
    assetId === 'all'
      ? GREEN_DATACENTER_ASSETS
      : GREEN_DATACENTER_ASSETS.filter((a) => a.id === assetId);

  const baseIt = selected.reduce((sum, a) => sum + a.itPowerKw, 0);
  const baseCooling = selected.reduce((sum, a) => sum + a.coolingOverheadKw, 0);
  const baseCarbon =
    selected.length > 0
      ? selected.reduce((sum, a) => sum + a.gridCarbonIntensityGPerKwh, 0) / selected.length
      : 90;

  const labels =
    timeframe === '24H'
      ? ['00:00', '02:00', '04:00', '06:00', '08:00', '10:00', '12:00', '14:00', '16:00', '18:00', '20:00', '22:00']
      : timeframe === '7D'
      ? ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
      : ['W1', 'W2', 'W3', 'W4', 'W5', 'W6', 'W7', 'W8', 'W9', 'W10', 'W11', 'W12'];

  return labels.map((label, i) => {
    const wave = Math.sin((i / Math.max(1, labels.length - 1)) * Math.PI * 1.4);
    const carbonWave = Math.cos((i / Math.max(1, labels.length - 1)) * Math.PI * 1.8);
    // When carbon-aware shifting is enabled, peak daytime power & cooling drop ~8–11% and shift into clean overnight windows
    const shiftFactor = carbonAwareEnabled ? (wave > 0.3 ? 0.91 : 1.02) : 1.04;
    const itLoadKw = Number((baseIt * (0.94 + wave * 0.08) * shiftFactor).toFixed(1));
    const coolingKw = Number((baseCooling * (0.92 + Math.max(0, wave) * 0.14) * (carbonAwareEnabled ? 0.94 : 1.06)).toFixed(1));
    const totalKw = Number((itLoadKw + coolingKw).toFixed(1));
    const pue = Number((totalKw / Math.max(1, itLoadKw)).toFixed(2));
    const carbonGPerKwh = Math.max(24, Math.round(baseCarbon * (1 + carbonWave * 0.22) * (carbonAwareEnabled ? 0.88 : 1.0)));

    return { label, itLoadKw, coolingKw, totalKw, pue, carbonGPerKwh };
  });
}

// ----------------------------------------------------------------------------
// 3. White Papers & Engineering Blog Articles (Distinct, Non-Redundant Imagery)
// ----------------------------------------------------------------------------
export interface ResearchPublication {
  id: string;
  kind: 'whitepaper' | 'blog';
  title: string;
  subtitle: string;
  authors: string;
  publishedDate: string;
  readTime: string;
  category: string;
  image: string;
  imageAlt: string;
  abstract: string;
  keyTakeaways: string[];
  sections: { heading: string; body: string }[];
  citations: string[];
}

export const RESEARCH_PUBLICATIONS: ResearchPublication[] = [
  {
    id: 'wp-ot-it-quantum-gateway',
    kind: 'whitepaper',
    title: 'Bidirectional OT & IT Quantum Gateway: ISA 62443 SL-4 Protocol Rupture with ML-KEM-1024 & ETSI GS QKD 014',
    subtitle: 'Reference Engineering Architecture (HLD-T7 / LLD-OTQ-07) for Air-Gapped SCADA/ModBus Protocol Termination, BSI CatKDF Triple-Hybrid Re-Encryption & M-of-N HSM Maintenance Quorums',
    authors: 'Uday Moorjani · Vimana Systems / AegisCore Architecture Specification (December 2026)',
    publishedDate: 'December 2026',
    readTime: '22 min read',
    category: 'OT/ICS & Quantum Gateway Architecture',
    image: VISUAL_ASSETS.pqcHsmHardware,
    imageAlt: 'Bidirectional OT and IT Quantum Gateway combining OpenBSD PF protocol rupture, FIPS 140-3 HSM, and ETSI GS QKD 014 optical link',
    abstract:
      'Industrial Control Systems (ICS/SCADA) operating on ModBus/TCP, IEC 60870-5-104, and OPC-UA cannot natively run post-quantum lattice handshakes or survive direct TCP exposure to enterprise IT SOCs. This specification defines HLD-T7 (qg-ot-rupture-qgw), a Bidirectional OT & IT Quantum Gateway deployed at Purdue Level 3.5 on hardened OpenBSD 7.6+ PF/relayd appliances that enforces zero-TCP protocol rupture while sealing sanitized OT telemetry with NIST FIPS 204 ML-DSA-87 and re-encrypting IT SOC links using BSI CatKDF Triple-Hybrid keys (X25519 + ML-KEM-1024 + ETSI GS QKD 014).',
    keyTakeaways: [
      'Strict zero-TCP bridging: OpenBSD pf(4) blocks all routed IPv4/IPv6 forwarding between Zone 0/1 OT VLAN 620 and Zone 3 IT SOC networks; every industrial frame is terminated, stripped, schema-validated, and reconstructed in pledge(2)/unveil(2) memory.',
      'Triple-Hybrid Quantum Transport (BSI CatKDF): combines classical X25519, NIST FIPS 203 ML-KEM-1024, and ETSI GS QKD 014 optical keys via HKDF-SHA384 with deterministic < 20 ms failover to ML-KEM-1024 + HQC-192 whenever QBER exceeds 11%.',
      'Cryptographically gated bidirectional maintenance: unauthorized IT→OT ModBus write function codes (FC 05/06/15/16) are structurally dropped unless accompanied by a time-bound M-of-N ML-DSA-87 HSM quorum attestation token.',
      'Full traceability from HLD-T7 down to LLD-OTQ-07 (VLAN 620/625, qg-ot-rupture-qgw daemon budgets, OpenBSD PF anchors, and ISA/IEC 62443-3-3 SL-4 / ANSSI LPM OIV / NIS2 compliance mappings).',
    ],
    sections: [
      {
        heading: '1. Why Legacy OT Firewalls & Unidirectional Diodes Are No Longer Sufficient',
        body: 'Packet-filtering OT firewalls preserve end-to-end TCP state across Purdue L3.5, allowing covert channels and protocol-smuggling attacks into Siemens and Schneider PLCs. Pure hardware optical diodes solve outbound exfiltration but fail to support audited emergency firmware maintenance or cryptographic non-repudiation against Harvest-Now, Decrypt-Later (HNDL) interception of industrial telemetry. The Bidirectional OT & IT Quantum Gateway resolves both constraints through memory-safe protocol rupture coupled with post-quantum cryptography.',
      },
      {
        heading: '2. Three-Stage OpenBSD PF + qg-ot-rupture-qgw Execution Pipeline',
        body: 'Stage 1 terminates ModBus/TCP (502), IEC-104 (2404), and OPC-UA (4840) from non-routable OT VLAN 620 locally via OpenBSD pf(4) rdr-to 127.0.0.1:15020 inside a pledge(2)/unveil(2) parser that strips raw binary framing and drops disallowed write codes (FC 05/06/15/16). Stage 2 fetches fresh 256-bit quantum key material from the ETSI GS QKD 014 KME over VLAN 220 and blends it with X25519 and ML-KEM-1024 via BSI CatKDF. Stage 3 signs the canonical JSON telemetry frame with ML-DSA-87 inside the Purdue L3.5 FIPS 140-3 L3 HSM and transmits it over port 8443 to the IT SOC/SIEM.',
      },
      {
        heading: '3. Sub-20ms QBER Optical Tap Failover & Crypto-Agility',
        body: 'Because optical QKD links are sensitive to fiber taps, attenuation, and eavesdropping (Shor-Preskill 11% QBER ceiling), qg-ot-rupture-qgw continuously monitors optical QBER from the ETSI 014/015 KMS. If QBER spikes above 11% or fiber continuity drops, the gateway atomically pivots within < 20 ms to pure ML-KEM-1024 + NIST IR 8545 HQC-192 code-based hybrid encryption—maintaining uninterrupted SCADA observability and zero PLC safety-loop disruption.',
      },
      {
        heading: '4. Controlled IT→OT Maintenance via M-of-N ML-DSA-87 HSM Quorum',
        body: 'In the reverse direction (IT → OT), the gateway operates fail-closed by default. Scheduled engineering maintenance requires a 15-minute ephemeral ticket co-signed by an M-of-N custodian quorum (e.g., 2-of-3 or 3-of-5) in the sovereign PQC HSM, verified via ML-DSA-87 before a whitelisted OPC-UA or staging command can cross the rupture buffer, with every byte committed to the SLH-DSA WORM evidence locker.',
      },
    ],
    citations: [
      'ISA/IEC 62443-3-3: System Security Requirements and Security Levels (SL-4 Zone & Conduit Isolation)',
      'NIST FIPS 203 (ML-KEM-1024), FIPS 204 (ML-DSA-87), & NIST IR 8545 (HQC-192)',
      'ETSI GS QKD 014 (REST KMS) & BSI TR-02102 CatKDF Hybrid Key Combination',
      'ANSSI LPM OIV Industrial Cybersecurity & EU NIS2 Critical Infrastructure Directives',
    ],
  },
  {
    id: 'wp-quantumgate-ztna-v3',
    kind: 'whitepaper',
    title: 'QuantumGate Project: Zero Trust Network Access with Post-Quantum Cryptography Integration (v3.0)',
    subtitle: 'Comprehensive 3-Plane Architecture Specification Across OpenBSD, FreeBSD & Linux with NIST FIPS 203/204/205, EU NIS2/DORA & India DPDPA/CERT-In Alignment',
    authors: 'AegisCore / QuantumGate Systems Engineering · Architecture Specification v3.0 (June 2026)',
    publishedDate: 'June 2026',
    readTime: '28 min read',
    category: 'ZTNA & Post-Quantum Architecture',
    image: VISUAL_ASSETS.fourDomainMicroseg,
    imageAlt: 'Three-plane QuantumGate PQC-ZTNA control, enforcement, and cryptographic fabric architecture',
    abstract:
      'Classical Zero Trust Network Access (ZTNA) perimeters rely on RSA-2048/4096 and ECDH/ECDSA (P-256, X25519), exposing regulated long-lived operational and financial sessions to Harvest-Now, Decrypt-Later (HNDL) collection. QuantumGate v3.0 defines a modular 3-plane PQC-ZTNA architecture (qg-pdp Policy Decision Point, qg-pki Hybrid CA/HSM, qg-pep Enforcement Proxy, qg-psk Out-of-Band Key Daemon, and qg-audit Tamper-Evident Ledger) natively targeting OpenBSD 7.5+, FreeBSD 14.1+, and Linux Debian 12 / Ubuntu 24.04 with eBPF/XDP and SPIFFE/SPIRE.',
    keyTakeaways: [
      'Hybrid HKDF-SHA384 key combiner (X25519 + ML-KEM-768 / P-384 + ML-KEM-1024) maintains classical security even under hypothetical lattice cryptanalysis.',
      'Exact NIST FIPS 203/204/205 footprint engineered for wire-speed: ML-KEM-768 (1,184 B pk / 1,088 B ct / ~0.04 ms), ML-DSA-65 (3,309 B sig / ~0.18 ms), and SLH-DSA-SHA2-128s (7,856 B sig) for 10+ year audit root chains.',
      'Dual-jurisdiction sovereign compliance spanning EU (NIS2 24h/72h, DORA Art. 9/17/26, eIDAS 2.0, ANSSI Phase 2) and India (DPDPA 2023, CERT-In 6-hour reporting & 180-day log retention, RBI Cyber Framework, IEC 62443).',
      'Four-phase engineering delivery roadmap from Q3 2026 cryptographic foundation through Q2 2027 HSM validation and multi-OS production hardening.',
    ],
    sections: [
      {
        heading: '1. Three-Plane Modular Architecture (qg-pdp, qg-pki, qg-pep, qg-psk, qg-audit)',
        body: 'QuantumGate separates Control Plane (qg-pdp continuous posture & OPA/Rego policy engine, qg-pki hybrid X.509/ML-DSA-65 certificate authority), Data & Enforcement Plane (qg-pep TLS 1.3 hybrid proxy + eBPF/XDP or OpenBSD pf(4)/relayd(8) enforcement, qg-psk ephemeral WireGuard PQC PSK rotator running every 300s), and Audit & Telemetry Plane (qg-audit append-only Merkle ledger sealed with FIPS 205 SLH-DSA-SHA2-128s). Zero lateral trust is granted by network segment alone.',
      },
      {
        heading: '2. Cryptographic Constructions: Hybrid KEM, RFC 9370 IKEv2 & WireGuard OOB PSK',
        body: 'Transport sessions establish shared secrets via K = HKDF-SHA384(salt, ss_X25519 || ss_ML-KEM-768 || transcript_hash). Site-to-site IPsec tunnels implement RFC 9370 multiple key exchanges (IKEv2 AKE) inside OpenBSD iked(8) and Linux strongSwan, while kernel WireGuard peers receive 256-bit ML-KEM-1024 encapsulated pre-shared keys out-of-band via qg-psk over mTLS — eliminating kernel-module ABI forks.',
      },
      {
        heading: '3. Multi-OS Hardening Profiles: OpenBSD, FreeBSD & Linux eBPF/XDP',
        body: 'Each operating system enforces least privilege natively: OpenBSD 7.5+ runs qg-pep inside pledge(2)/unveil(2) sandboxes coupled with pf(4) anchor tables, relayd(8), and CARP/pfsync HA; FreeBSD 14.1+ isolates per-tenant qg-pep instances inside VNET jails(8) with Capsicum(4) capability mode and ipfw/dummynet; Linux Debian 12 / Ubuntu 24.04 attaches 1,000,000-entry eBPF XDP LRU maps for sub-microsecond drops with AppArmor confinement and Kubernetes SPIFFE/SPIRE sidecar identity.',
      },
      {
        heading: '4. PKCS#11 v3.0 HSM Custody & EU + India Regulatory Alignment',
        body: 'Root and intermediate ML-DSA-65/SLH-DSA keys are generated and retained inside FIPS 140-3 Level 3 Hardware Security Modules (Open-Source HSM (Nitrokey NetHSM / CrypTech) 7, Utimaco SecurityServer Se, AWS CloudHSM v3, with SoftHSM2 for deterministic CI). The architecture satisfies EU NIS2 (24h early warning / 72h notification), DORA (ICT resilience & TLPT), ANSSI Phase 2 hybrid cryptography, and India CERT-In (6-hour incident reporting, NTP sync, 180-day immutable local logs), DPDPA 2023, and RBI banking security directives.',
      },
    ],
    citations: [
      'NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) — Finalized August 2024',
      'IETF RFC 9370 (May 2023): Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2)',
      'ANSSI (2023): Follow-up Position Paper on Post-Quantum Cryptography (Phase 2 Hybridization)',
      'Directive (EU) 2022/2554 (DORA), Directive (EU) 2022/2555 (NIS2), & India CERT-In Directions (April 2022) / DPDPA 2023',
    ],
  },
  {
    id: 'wp-pqc-fips-203',
    kind: 'whitepaper',
    title: 'Migrating Critical Infrastructure to NIST FIPS 203–205 Hybrid Post-Quantum Cryptography',
    subtitle: 'Architectural Blueprint for ANSSI Phase 2 Hybridization, HSM Key-Wrap & Zero-Downtime TLS 1.3 Transition',
    authors: 'Dr. Claire Moreau, Principal Cryptographer · Marcus Lindqvist, Kernel Security Lead',
    publishedDate: 'November 2026',
    readTime: '18 min read',
    category: 'Post-Quantum Cryptography',
    image: VISUAL_ASSETS.pqcHsmHardware,
    imageAlt: 'FIPS 140-3 Hardware Security Module with armored fiber optic diode cables',
    abstract:
      'State-sponsored adversaries already intercept encrypted transoceanic and WAN traffic under Harvest-Now, Decrypt-Later (HNDL) collection programs. This white paper details a production methodology for deploying NIST FIPS 203 (ML-KEM-768/1024), FIPS 204 (ML-DSA-65), and FIPS 205 (SLH-DSA-256f) in strict hybrid pairing with classical X25519 and Ed25519 across sovereign datacenters and OT/ICS boundaries.',
    keyTakeaways: [
      'Hybrid X25519MLKEM768 adds < 0.42 ms handshake overhead over 100GbE spine links while neutralizing Shor-algorithm HNDL decryption.',
      'Dual-signing firmware and compliance logs with Ed25519 + ML-DSA-65 satisfies both ANSSI Phase 2 transition rules and CNSA 2.0 readiness.',
      'Stateless hash-based SLH-DSA-SHA2-256f guarantees 10+ year non-repudiation for DORA and NIS2 forensic audit archives.',
    ],
    sections: [
      {
        heading: '1. Why Hybridization Remains Mandatory Through 2030',
        body: 'Both ANSSI (Position Paper on Post-Quantum Cryptography, 2023) and BSI TR-02102 mandate hybrid key establishment during the migration window. Combining classical X25519 ECDHE with Module-Lattice ML-KEM-768 ensures that even if a novel classical cryptanalytic shortcut emerges against structured lattices, transport confidentiality remains at least as strong as classical 128-bit elliptic-curve security.',
      },
      {
        heading: '2. Data-at-Rest Envelope Encryption in FIPS 140-3 HSMs',
        body: 'Bulk storage encryption uses AES-256-GCM (which retains 128-bit post-quantum security against Grover search). The vulnerability lies in RSA-2048/4096 Key Encryption Keys (KEKs). AegisCore wraps database and backup DEKs with dual RSA-4096-OAEP + ML-KEM-1024 inside FIPS 140-3 Level 3 HSM partitions on a 90-day automated rotation schedule.',
      },
      {
        heading: '3. MTU Fragmentation & Firewall Policy Implications',
        body: 'ML-KEM-768 ClientHello payloads expand to ~1,568 bytes, crossing standard 1,500-byte Ethernet MTU boundaries. Legacy stateful DPI firewalls frequently drop fragmented TLS ClientHello packets. Pre-flight validation inside the AegisCore virtual rule sandbox verifies TCP MSS clamping and OpenBSD PF scrub directives prior to production rollout.',
      },
    ],
    citations: [
      'NIST FIPS 203 (Aug 2024): Module-Lattice-Based Key-Encapsulation Mechanism Standard',
      'NIST FIPS 204 (Aug 2024): Module-Lattice-Based Digital Signature Standard',
      'NIST FIPS 205 (Aug 2024): Stateless Hash-Based Digital Signature Standard',
      'Aumasson, J.-P. (2024). Serious Cryptography (2nd Ed.). No Starch Press. ISBN 978-1-7185-0384-7',
    ],
  },
  {
    id: 'wp-4domain-microseg',
    kind: 'whitepaper',
    title: 'Four-Domain Zero-Trust Microsegmentation: Bridging Enterprise IT, Datacenters & Purdue OT/ICS',
    subtitle: 'Eliminating East-West Lateral Movement Across Active Directory, Kubernetes Cilium eBPF & Industrial Control Cells',
    authors: 'Henrik Solberg, Chief Systems Architect · Elena Kovacs, ICS Resilience Fellow',
    publishedDate: 'October 2026',
    readTime: '15 min read',
    category: 'Zero-Trust Architecture',
    image: VISUAL_ASSETS.kernelSiliconNic,
    imageAlt: 'Server microprocessor silicon die beside a dual-port 100GbE fiber network interface card',
    abstract:
      'Ransomware syndicates and nation-state operators rarely breach OT/ICS substations directly; they enter through corporate IT phishing, escalate across flat datacenter East-West VLANs, and pivot through poorly isolated historian jump hosts. This architectural paper presents a unified 4-domain microsegmentation control plane spanning Corporate IT, Sovereign Datacenters, Purdue Level 3.5 Industrial DMZs, and Level 0–3 Field Cells.',
    keyTakeaways: [
      'Identity-bound eBPF LSM policies enforce workload-to-workload mTLS inside Kubernetes and VXLAN/EVPN fabrics with sub-20 µs latency.',
      'PCI-DSS v4.0.1 Requirement 1.3 Cardholder Data Environments are cryptographically isolated from general compute via FreeBSD IPFW jails and HSM attestation.',
      'Protocol breaks at Purdue Level 3.5 ensure zero Layer-3 routability between Corporate IT/Datacenters and SCADA/PLC networks.',
    ],
    sections: [
      {
        heading: '1. Closing the IT-to-Datacenter Lateral Gap',
        body: 'Blocking SMB (445), WinRM (5985), and unauthenticated RDP between corporate user subnets stops credential spraying at Domain 1. Access into Domain 2 Datacenter workloads requires live TPM 2.0 hardware attestation paired with an EDR behavioral anomaly score below 40.',
      },
      {
        heading: '2. Deterministic Industrial Cell Isolation (IEC 62443 & ANSSI PA-058)',
        body: 'In Domain 4 (OT/ICS), active vulnerability scanning can trip real-time safety interlocks. AegisCore combines passive MAC OUI fingerprinting with deep packet inspection on Modbus TCP, S7comm, DNP3, and IEC 61850 GOOSE frames—dropping unauthorized write function codes (FC05/FC06/FC16) while preserving deterministic 500 ms control cycles.',
      },
    ],
    citations: [
      'NIST SP 800-82 Rev. 3 (Sep 2023): Guide to Operational Technology (OT) Security',
      'Knapp, E. D., & Langill, J. T. (2014). Industrial Network Security (2nd Ed.). Syngress. ISBN 978-0-12-420114-9',
      'PCI Security Standards Council (2024): Payment Card Industry Data Security Standard v4.0.1',
    ],
  },
  {
    id: 'wp-green-ebpf-dc',
    kind: 'whitepaper',
    title: 'Carbon-Aware Cyber Defense: Achieving PUE 1.14 and 0.31 W/Gbps Inspection Under ISO/IEC 30134',
    subtitle: 'How Kernel-Bypass eBPF XDP, Direct-to-Chip Liquid Cooling & Grid-Aware SOC Scheduling Cut Datacenter Emissions',
    authors: 'Dr. Astrid Lindholm, Sustainable Infrastructure Lead · Tomas Novak, Linux Kernel Maintainer',
    publishedDate: 'November 2026',
    readTime: '14 min read',
    category: 'Green Datacenters',
    image: VISUAL_ASSETS.greenDatacenterHall,
    imageAlt: 'Sustainable European sovereign datacenter hall with stainless steel liquid cooling manifolds',
    abstract:
      'Under the EU Energy Efficiency Directive (EU 2023/1791), datacenter operators above 500 kW must report PUE, WUE, renewable energy factor, and waste heat reuse. Yet security stacks remain an overlooked power sink. This paper quantifies how moving DDoS and C2 packet filtering from userspace DPI appliances to Linux eBPF XDP cuts inspection power draw by 68%, while carbon-aware batch scheduling reduces Scope 2 emissions by 39%.',
    keyTakeaways: [
      'Dropping volumetric floods at the NIC driver ring via eBPF XDP avoids Linux sk_buff allocation, cutting inspection energy from 0.96 W/Gbps to 0.31 W/Gbps.',
      'Direct-to-chip warm-water cooling (45°C supply) enables chiller-free heat rejection (PUE 1.10–1.14) and 42–54% Energy Reuse Factor (ERF) for municipal heating.',
      'Extending hardened OpenBSD/Linux firewall appliance lifespans from 4 to 7 years cuts Scope 3 embodied manufacturing carbon by 35%.',
    ],
    sections: [
      {
        heading: '1. The Hidden Wattage Cost of Legacy Userspace Security',
        body: 'Traditional inline IPS appliances copy every incoming packet through interrupt handlers, kernel socket buffers, and multi-threaded userspace regex engines. During a 40 Gbps SYN or UDP reflection attack, CPU cores spike to 100% thermal design power (TDP), forcing CRAC fans to ramp cubic airflow demand. eBPF XDP evaluates drop maps in nanoseconds directly in NIC DMA rings.',
      },
      {
        heading: '2. Carbon-Aware SOC Batch Orchestration',
        body: 'Real-time intrusion blocking must never be delayed. However, compute-intensive SOC tasks—fleet-wide YARA disk sweeps, unsupervised Isolation Forest retraining, and SLH-DSA compliance Merkle hashing—can be deferred by 2–6 hours into grid windows below 120 gCO₂eq/kWh, slashing Scope 2 emissions without sacrificing detection posture.',
      },
    ],
    citations: [
      'ISO/IEC 30134-2 (PUE), 30134-6 (ERF), 30134-9 (WUE): Information Technology — Data Centres KPIs',
      'Directive (EU) 2023/1791 on Energy Efficiency (Recast), Article 12 Data Centre Reporting',
      'Barroso, L. A., Hölzle, U., & Ranganathan, P. (2018). The Datacenter as a Computer (3rd Ed.). ISBN 978-1-68173-434-7',
      'Gregg, B. (2019). BPF Performance Tools. Addison-Wesley. ISBN 978-0-13-655482-0',
    ],
  },
  {
    id: 'blog-subsea-xdr',
    kind: 'blog',
    title: 'Correlating Subsea Fiber Seismic Anomalies with Regional XDR Packet Drops',
    subtitle: 'Distinguishing Physical Maritime Cable Degradation from Coordinated BGP Hijacks and RF Jamming',
    authors: 'AegisCore Threat Infrastructure Research Team',
    publishedDate: 'November 14, 2026',
    readTime: '7 min read',
    category: 'Infrastructure CTI',
    image: VISUAL_ASSETS.subseaCableStation,
    imageAlt: 'Coastal European submarine fiber-optic cable landing station and industrial switchyard at dusk',
    abstract:
      'Over 98% of intercontinental financial settlement and XDR telemetry transits submarine fiber-optic cables. When regional packet loss spikes, SOC analysts often chase phantom DDoS campaigns while missing physical anchor drags, seismic slips, or localized LEO satellite uplink jamming.',
    keyTakeaways: [
      'Correlating transoceanic cable landing station RTT with LEO constellation SNR eliminates false-positive DDoS escalations.',
      'NIS2 Article 21(2)(d) explicitly brings ICT supply-chain and physical telecom resilience into statutory risk scope.',
    ],
    sections: [
      {
        heading: 'Physical Layer Telemetry Meets L3/L7 XDR',
        body: 'By ingesting real-time landing station latency, regional seismic sensor alerts, and LEO inter-satellite link signal-to-noise ratios alongside firewall drop counters, AegisCore automatically reroutes critical SCADA and payment telemetry onto healthy transoceanic corridors before SLA thresholds breach.',
      },
    ],
    citations: [
      'Directive (EU) 2022/2555 (NIS2), Article 21(2)(d) Supply Chain & Infrastructure Security',
      'Anderson, R. (2020). Security Engineering (3rd Ed.). Wiley. ISBN 978-1-119-64278-7',
    ],
  },
  {
    id: 'blog-dora-tlpt',
    kind: 'blog',
    title: 'Surviving DORA Chapter IV: Continuous TLPT and Sandbox Verification Without Production Downtime',
    subtitle: 'Turning EU Regulation 2022/2554 Articles 24–27 from Annual Paperwork into Automated Telemetry',
    authors: 'Sébastien Laurent, Regulatory Engineering Director',
    publishedDate: 'October 29, 2026',
    readTime: '8 min read',
    category: 'Regulatory Engineering',
    image: VISUAL_ASSETS.pqcHsmHardware,
    imageAlt: 'Cryptographic HSM and optical verification appliance in enterprise rack',
    abstract:
      'Since January 17, 2025, European financial entities and critical ICT third-party providers must demonstrate measurable digital operational resilience under DORA. This engineering post explains how automated firewall sandboxing, live RTO/RPO drills, and SLH-DSA signed compliance exports convert DORA readiness into continuous telemetry.',
    keyTakeaways: [
      'DORA Chapter III requires initial major incident notification within 4 hours of classification (and no later than 24 hours from detection).',
      'Pre-flight virtual rule twins validate OpenBSD PF, FreeBSD IPFW, nftables, and PAN-OS syntax before production deployment.',
    ],
    sections: [
      {
        heading: 'From Static Spreadsheets to Live Readiness Scores',
        body: 'Auditors from ACPR, BaFin, and EBA increasingly demand cryptographic proof that failover drills and rule changes were actually executed and verified. Every sandbox run in AegisCore produces an immutable SHA-256 + SLH-DSA-256f audit record ready for immediate supervisory inspection.',
      },
    ],
    citations: [
      'Regulation (EU) 2022/2554 (DORA), Chapters II, III & IV (Articles 5–27)',
      'Hansteen, P. N. M. (2014). The Book of PF (3rd Ed.). No Starch Press. ISBN 978-1-59327-589-1',
    ],
  },
  {
    id: 'blog-ebpf-xdp-watts',
    kind: 'blog',
    title: 'Why Legacy Userspace DPI Firewalls Waste Megawatts — And How eBPF XDP Fixes It',
    subtitle: 'Benchmarking Watts per Inspected Gbps Across OpenBSD PF, Linux XDP, and Commercial NGFWs',
    authors: 'Tomas Novak, Linux Kernel & Networking Lead',
    publishedDate: 'October 11, 2026',
    readTime: '6 min read',
    category: 'Kernel Engineering',
    image: VISUAL_ASSETS.kernelSiliconNic,
    imageAlt: 'Bare server processor silicon die and high-speed 100GbE NIC hardware',
    abstract:
      'In modern 100GbE datacenters, security inspection often consumes 12–18% of total rack compute power. We benchmarked packet-drop energy consumption across userspace DPI and kernel-bypass eBPF XDP maps under volumetric flood conditions.',
    keyTakeaways: [
      'eBPF XDP drops blacklisted C2 and SYN-flood packets prior to kernel memory allocation, saving ~0.65 W per inspected Gbps.',
      'Lower firewall CPU heat loads directly improve facility PUE by reducing server fan RPM and chilled-water cooling demand.',
    ],
    sections: [
      {
        heading: 'Zero-Copy Filtering at the NIC Ring Buffer',
        body: 'Because XDP executes verified BPF bytecode inside the network driver receive routine, malicious frames never trigger context switches or cache-line thrashing. Across a 200 Gbps sovereign datacenter edge, this translates to over 1,100 MWh saved annually.',
      },
    ],
    citations: [
      'Gregg, B. (2019). BPF Performance Tools. Addison-Wesley. ISBN 978-0-13-655482-0',
      'Barroso, L. A., Hölzle, U., & Ranganathan, P. (2018). The Datacenter as a Computer (3rd Ed.). ISBN 978-1-68173-434-7',
    ],
  },
];

// ----------------------------------------------------------------------------
// 4. Automated Compliance Glossary (Regulatory Terms -> Platform Architecture)
// ----------------------------------------------------------------------------
export type ComplianceFrameworkTag =
  | 'NIS2'
  | 'DORA'
  | 'ANSSI'
  | 'NIST'
  | 'PCI-DSS'
  | 'EU EED'
  | 'India CERT-In / DPDPA';

export type GlossaryTargetTab =
  | 'architecture'
  | 'ztna'
  | 'health'
  | 'green_dc'
  | 'firewalls'
  | 'edr'
  | 'file_gateway'
  | 'topology'
  | 'lifecycle';

export interface GlossaryTerm {
  term: string;
  expansion: string;
  category: 'Cryptography (PQC)' | 'Compliance & Law' | 'Network & Kernel' | 'Green Datacenter' | 'SOC KPIs';
  frameworks: ComplianceFrameworkTag[];
  definition: string;
  standardRef: string;
  platformComponent: string;
  technicalImplementation: string;
  verificationArtifact: string;
  targetTab: GlossaryTargetTab;
  targetTabLabel: string;
}

export const GLOSSARY_TERMS: GlossaryTerm[] = [
  {
    term: 'NIS2 (Art. 21 & 23)',
    expansion: 'Network and Information Security Directive 2 (EU 2022/2555)',
    category: 'Compliance & Law',
    frameworks: ['NIS2'],
    definition: 'Binding EU cybersecurity directive requiring essential and important entities to enforce 10 baseline technical/organizational risk controls (Art. 21) and submit 24h early-warning / 72h CSIRT incident reports (Art. 23).',
    standardRef: 'Directive (EU) 2022/2555 · ENISA Technical Guidance',
    platformComponent: 'NIST & NIS2 Framework Tracker + Automated Audit Trail',
    technicalImplementation: 'Continuous maturity scoring across Identify/Protect/Detect/Respond/Recover paired with SLH-DSA-SHA2-128s signed incident telemetry and supply-chain CVE correlation.',
    verificationArtifact: 'Exportable NIST/NIS2 Maturity Report & Append-Only Audit Ledger',
    targetTab: 'health',
    targetTabLabel: 'System Health & NIS2 Tracker',
  },
  {
    term: 'DORA (Art. 9, 17 & 26)',
    expansion: 'Digital Operational Resilience Act (Regulation EU 2022/2554)',
    category: 'Compliance & Law',
    frameworks: ['DORA'],
    definition: 'Binding EU financial-sector regulation mandating continuous ICT risk governance, 4-hour major incident classification/notification, RTO/RPO resilience testing, and Threat-Led Penetration Testing (TLPT).',
    standardRef: 'Regulation (EU) 2022/2554 · ESA RTS (EU) 2024/1774',
    platformComponent: 'DORA Readiness Scorecard, Financial Impact Matrix & Evidence Locker',
    technicalImplementation: 'Aggregates live uptime, CARP/pfsync failover RTO (< 42s), virtual firewall sandbox pass rates, and weekly Firestore-synced regulatory evidence archives with terminal regulator lock.',
    verificationArtifact: 'Sealed Weekly DORA Evidence Bundle (SLH-DSA-SHA2-128s JSON)',
    targetTab: 'health',
    targetTabLabel: 'DORA Evidence Locker',
  },
  {
    term: 'ANSSI Phase 2 Hybridization',
    expansion: 'ANSSI Post-Quantum Transition & SecNumCloud v3.2 Guidance',
    category: 'Compliance & Law',
    frameworks: ['ANSSI', 'NIST'],
    definition: 'French National Cybersecurity Agency (ANSSI) transition policy requiring dual classical + post-quantum hybrid cryptography through 2030 alongside sovereign FIPS 140-3 Level 3 HSM key custody.',
    standardRef: 'ANSSI PQC Position Paper (2023) · SecNumCloud v3.2 · PA-058',
    platformComponent: 'QuantumGate qg-pep Hybrid Proxy & qg-pki PKCS#11 v3.0 HSM',
    technicalImplementation: 'Combines X25519 + ML-KEM-768 via HKDF-SHA384 for TLS 1.3 and P-384 + ML-KEM-1024 for RFC 9370 IKEv2; enforces hardware key retention on Open-Source HSM (Nitrokey NetHSM / CrypTech) 7 / Utimaco Se HSM partitions.',
    verificationArtifact: 'Hybrid Handshake Audit Log & HSM PKCS#11 Attestation Spec',
    targetTab: 'architecture',
    targetTabLabel: 'System Architecture',
  },
  {
    term: 'PQC',
    expansion: 'Post-Quantum Cryptography',
    category: 'Cryptography (PQC)',
    frameworks: ['NIST', 'ANSSI', 'DORA'],
    definition: 'Cryptographic algorithms engineered to resist both classical cryptanalysis and cryptanalytically relevant quantum computers executing Shor’s or Grover’s algorithms.',
    standardRef: 'NIST FIPS 203 / 204 / 205 (August 2024)',
    platformComponent: 'QuantumGate 3-Plane Cryptographic Fabric (qg-pki, qg-pep, qg-psk)',
    technicalImplementation: 'End-to-end hybrid ML-KEM key encapsulation, ML-DSA-65 short-lived SVID identity signing (4h TTL), and SLH-DSA-SHA2-128s tamper-evident Merkle log sealing.',
    verificationArtifact: 'FIPS 203–205 Parameter & Latency Telemetry Blueprint',
    targetTab: 'ztna',
    targetTabLabel: 'ZTNA Management Console',
  },
  {
    term: 'ML-KEM (FIPS 203)',
    expansion: 'Module-Lattice-Based Key-Encapsulation Mechanism',
    category: 'Cryptography (PQC)',
    frameworks: ['NIST', 'ANSSI', 'DORA'],
    definition: 'NIST-standardized lattice KEM (CRYSTALS-Kyber) providing quantum-resistant shared secret establishment with 1,184 B public keys and 1,088 B ciphertexts (ML-KEM-768) in ~0.04 ms.',
    standardRef: 'NIST FIPS 203 (DOI 10.6028/NIST.FIPS.203)',
    platformComponent: 'qg-pep TLS 1.3 Hybrid Terminator & qg-psk WireGuard Rotator',
    technicalImplementation: 'Negotiates X25519MLKEM768 over TLS 1.3 and encapsulates 256-bit ML-KEM-1024 out-of-band WireGuard pre-shared keys every 300 seconds via netlink.',
    verificationArtifact: 'Live ZTNA Tunnel Session Cipher & Epoch Rotation Ledger',
    targetTab: 'ztna',
    targetTabLabel: 'ZTNA Management Console',
  },
  {
    term: 'ML-DSA (FIPS 204)',
    expansion: 'Module-Lattice-Based Digital Signature Algorithm',
    category: 'Cryptography (PQC)',
    frameworks: ['NIST', 'ANSSI', 'NIS2'],
    definition: 'NIST-standardized lattice digital signature scheme (CRYSTALS-Dilithium) producing 3,309-byte quantum-resistant signatures (ML-DSA-65) in ~0.18 ms for identity and firmware authenticity.',
    standardRef: 'NIST FIPS 204 (DOI 10.6028/NIST.FIPS.204)',
    platformComponent: 'qg-pki Hybrid CA & Enterprise Firmware / Invoice Signer',
    technicalImplementation: 'Dual-signs SPIFFE/SPIRE workload SVIDs, firmware update alerts, and PCI-DSS settlement receipts with Ed25519 + ML-DSA-65 inside HSM slots.',
    verificationArtifact: 'Signed Firmware Update Dispatch & ML-DSA Receipt Hashes',
    targetTab: 'lifecycle',
    targetTabLabel: 'Asset Lifecycle & PQC',
  },
  {
    term: 'SLH-DSA (FIPS 205)',
    expansion: 'Stateless Hash-Based Digital Signature Algorithm',
    category: 'Cryptography (PQC)',
    frameworks: ['NIST', 'DORA', 'India CERT-In / DPDPA'],
    definition: 'Conservative stateless hash-based signature standard (SPHINCS+) relying exclusively on hash security—ideal for 10+ year non-repudiation of statutory compliance archives.',
    standardRef: 'NIST FIPS 205 (DOI 10.6028/NIST.FIPS.205)',
    platformComponent: 'qg-audit Immutable Ledger & DORA Evidence Locker',
    technicalImplementation: 'Seals every automated compliance scan chain and weekly DORA evidence bundle using SLH-DSA-SHA2-128s (7,856 B signature) over SHA-384 Merkle roots.',
    verificationArtifact: 'Tamper-Evident Audit Chain & Regulator Submission Proof',
    targetTab: 'health',
    targetTabLabel: 'Compliance Audit Trail',
  },
  {
    term: 'HNDL',
    expansion: 'Harvest Now, Decrypt Later',
    category: 'Cryptography (PQC)',
    frameworks: ['ANSSI', 'NIST', 'DORA'],
    definition: 'Adversary strategy of recording classically encrypted WAN/subsea traffic today to decrypt long-lived sensitive financial, defense, or OT payloads once fault-tolerant quantum machines arrive.',
    standardRef: 'ANSSI PQC Position Paper · NSA CNSA 2.0',
    platformComponent: 'OT/IT PQC File Gateway & Hybrid ZTNA Enclaves',
    technicalImplementation: 'Eliminates classical-only RSA/ECDH transport and wraps stored payload DEKs with ML-KEM-1024 + AES-256-GCM prior to cross-domain diode transfer.',
    verificationArtifact: 'PQC File Gateway Inspection & Encryption Audit',
    targetTab: 'file_gateway',
    targetTabLabel: 'OT/IT PQC File Gateway',
  },
  {
    term: 'RFC 9370 (IKEv2 AKE)',
    expansion: 'Multiple Key Exchanges in IKEv2 (Post-Quantum Site-to-Site IPsec)',
    category: 'Network & Kernel',
    frameworks: ['NIST', 'ANSSI', 'NIS2'],
    definition: 'IETF standard extending IKEv2 to perform sequential classical ECDH and post-quantum KEM key exchanges within a single IPsec security association without breaking legacy negotiation.',
    standardRef: 'IETF RFC 9370 (DOI 10.17487/RFC9370)',
    platformComponent: 'OpenBSD iked(8) & FreeBSD / Linux Regional HA Mesh',
    technicalImplementation: 'Chains P-384 ECDH with ML-KEM-1024 intermediate exchanges across Frankfurt and Paris HA gateways with 450ms BGP BFD failover.',
    verificationArtifact: 'Interactive D3 HA Clustering & Failover Topology',
    targetTab: 'architecture',
    targetTabLabel: 'System Architecture',
  },
  {
    term: 'PCI-DSS CDE',
    expansion: 'Cardholder Data Environment (PCI-DSS v4.0.1)',
    category: 'Compliance & Law',
    frameworks: ['PCI-DSS', 'DORA'],
    definition: 'Strictly segmented network zone housing payment processing systems; enforces default-deny firewall boundaries (Req. 1.3), strong encryption (Req. 3–4), 30-day critical patching (Req. 6.3.3), and immutable logging (Req. 10.2).',
    standardRef: 'PCI Security Standards Council — PCI-DSS v4.0.1 (2024)',
    platformComponent: '4-Domain Microsegmentation + FreeBSD VNET Jails + Audit Trail',
    technicalImplementation: 'Isolates payment compute inside dedicated FreeBSD 14.1 VNET jails & Cilium eBPF policies; server-side billing enforces SAQ-A zero-PAN custody.',
    verificationArtifact: 'PCI-DSS v4.0.1 Automated Scan Pass/Fail Traceability Ledger',
    targetTab: 'topology',
    targetTabLabel: '4-Domain Microsegmentation',
  },
  {
    term: 'TLPT',
    expansion: 'Threat-Led Penetration Testing (TIBER-EU)',
    category: 'Compliance & Law',
    frameworks: ['DORA'],
    definition: 'Intelligence-driven red-team resilience testing modeled on live threat tactics, required every 3 years for significant EU financial institutions under DORA Articles 26–27.',
    standardRef: 'Regulation (EU) 2022/2554 Art. 26–27 · ECB TIBER-EU',
    platformComponent: 'Virtual Rule Sandbox + DORA Readiness Scorecard',
    technicalImplementation: 'Pre-flight digital-twin simulator validates OpenBSD PF, FreeBSD IPFW, nftables, and PAN-OS rules against synthetic attack scenarios before production commit.',
    verificationArtifact: 'Zero-Regression Sandbox Verification & DORA Readiness Export',
    targetTab: 'health',
    targetTabLabel: 'DORA Readiness Scorecard',
  },
  {
    term: 'CERT-In 6h & DPDPA 2023',
    expansion: 'India CERT-In Cybersecurity Directions & Digital Personal Data Protection Act',
    category: 'Compliance & Law',
    frameworks: ['India CERT-In / DPDPA'],
    definition: 'Indian statutory directives mandating 6-hour cyber incident reporting, Stratum-1 NTP clock synchronization, 180-day local immutable log retention, and purpose-limited personal data protection.',
    standardRef: 'CERT-In Directions (28 Apr 2022) · India DPDPA 2023 · RBI',
    platformComponent: 'qg-audit WORM Ledger + Automated SOAR Telemetry',
    technicalImplementation: 'Synchronizes all firewall and EDR timestamps to Stratum-1 NTP, retains 180-day SLH-DSA signed local logs, and structures incident timelines for < 6h export.',
    verificationArtifact: '180-Day Signed Audit Chain & Rapid Incident Export Bundle',
    targetTab: 'health',
    targetTabLabel: 'Compliance Audit Trail',
  },
  {
    term: 'eBPF XDP',
    expansion: 'Extended Berkeley Packet Filter — eXpress Data Path',
    category: 'Network & Kernel',
    frameworks: ['NIS2', 'EU EED'],
    definition: 'Programmable Linux kernel packet-processing hook executing inside the NIC driver RX DMA ring prior to sk_buff allocation, delivering 84 ns volumetric drops at 0.27 W/Gbps.',
    standardRef: 'Linux Kernel 6.8+ · ISBN 978-0-13-655482-0',
    platformComponent: 'Linux Debian 12 qg-pep Gateway & SmartNIC TCAM Offload',
    technicalImplementation: 'Attaches a 1,000,000-entry per-CPU eBPF LRU map synced with live CISA KEV / Feodo C2 indicators to execute XDP_DROP before waking host CPU cores.',
    verificationArtifact: 'Interactive D3 eBPF-to-Hardware Offload Pipeline Diagram',
    targetTab: 'architecture',
    targetTabLabel: 'eBPF Offload Architecture',
  },
  {
    term: 'Purdue Model (L0–L4)',
    expansion: 'Purdue Enterprise Reference Architecture (PERA)',
    category: 'Network & Kernel',
    frameworks: ['NIS2', 'ANSSI'],
    definition: 'Industrial segmentation architecture separating Enterprise IT (L4) from Industrial DMZ (L3.5), Plant SCADA (L3), Supervisory HMI (L2), PLCs/RTUs (L1), and Physical Process (L0).',
    standardRef: 'ISA-95 · IEC 62443-3-3 · NIST SP 800-82 Rev. 3',
    platformComponent: '4-Domain Microsegmentation Topology & Multi-OS Firewalls',
    technicalImplementation: 'Enforces protocol breaks at L3.5 with zero Layer-3 routability between Corporate IT/Datacenters and SCADA/PLC networks; inspects Modbus/DNP3/S7comm write codes.',
    verificationArtifact: 'Interactive 4-Domain Purdue Topology Graph',
    targetTab: 'topology',
    targetTabLabel: '4-Domain Topology',
  },
  {
    term: 'Optical Data Diode',
    expansion: 'Hardware-Enforced Unidirectional Security Gateway',
    category: 'Network & Kernel',
    frameworks: ['ANSSI', 'NIS2'],
    definition: 'Physical network boundary pairing a transmit-only optical LED/laser with a receive-only photodiode, making reverse electrical or IP packet traversal physically impossible.',
    standardRef: 'ANSSI PA-058 · IEC 62443-3-3 SR 5.1',
    platformComponent: 'OT-to-IT & IT-to-OT PQC File Transfer Gateway',
    technicalImplementation: 'Combines unidirectional air-gap quarantine, ClamAV deep content sanitization, and ML-KEM-1024 envelope wrapping for cross-domain industrial file movement.',
    verificationArtifact: 'Signed Diode Transfer & Sanitization Audit Receipt',
    targetTab: 'file_gateway',
    targetTabLabel: 'OT/IT PQC File Gateway',
  },
  {
    term: 'PUE (ISO/IEC 30134-2)',
    expansion: 'Power Usage Effectiveness & EU EED Art. 12 Reporting',
    category: 'Green Datacenter',
    frameworks: ['EU EED'],
    definition: 'Ratio of total datacenter facility power divided by IT compute power. EU Energy Efficiency Directive (2023/1791) mandates annual reporting for facilities ≥ 500 kW; liquid-cooled halls target ≤ 1.15.',
    standardRef: 'ISO/IEC 30134-2 · Directive (EU) 2023/1791 Art. 12',
    platformComponent: 'Green Data Center Dashboard & Predictive Energy Optimization',
    technicalImplementation: 'Tracks per-asset IT vs. cooling kW via D3 telemetry, models 45°C direct-to-chip supply setpoints, and shifts deferrable YARA/ML sweeps to low-carbon grid windows.',
    verificationArtifact: 'Monthly Stakeholder Sustainability Impact Report (.md / .json)',
    targetTab: 'green_dc',
    targetTabLabel: 'Green Data Center',
  },
  {
    term: 'WUE & ERF (ISO/IEC 30134)',
    expansion: 'Water Usage Effectiveness & Energy Reuse Factor',
    category: 'Green Datacenter',
    frameworks: ['EU EED'],
    definition: 'WUE measures site water draw per IT kWh (L/kWh); ERF measures the share of datacenter waste heat exported to municipal district heating loops.',
    standardRef: 'ISO/IEC 30134-6 (ERF) · ISO/IEC 30134-9 (WUE)',
    platformComponent: 'Predictive Energy Optimization & Facility Efficiency Ledger',
    technicalImplementation: 'Engages closed-loop dry-cooler economizer bypass (< 0.18 L/kWh WUE) and tracks 42–54% warm-water heat reuse across Frankfurt, Paris, and Stockholm halls.',
    verificationArtifact: 'Per-Asset WUE/ERF & Scope 2 Carbon Ledger',
    targetTab: 'green_dc',
    targetTabLabel: 'Green Data Center',
  },
  {
    term: 'CISA KEV',
    expansion: 'Known Exploited Vulnerabilities Catalog',
    category: 'SOC KPIs',
    frameworks: ['NIST', 'NIS2', 'PCI-DSS'],
    definition: 'Authoritative CISA catalog of CVEs confirmed to be actively exploited in the wild, requiring prioritized remediation timelines (PCI-DSS Req. 6.3.3 & BOD 22-01).',
    standardRef: 'CISA BOD 22-01 (cisa.gov/known-exploited-vulnerabilities-catalog)',
    platformComponent: 'Asset Lifecycle Dashboard & Live Threat Intel Proxy',
    technicalImplementation: 'Fetches live CISA KEV metadata server-side, cross-correlates aging firewalls against 24-month EoS D3 horizons, and dispatches signed firmware update alerts.',
    verificationArtifact: '24-Month EoS Aging Distribution & CVE Remediation Audit',
    targetTab: 'lifecycle',
    targetTabLabel: 'Asset Lifecycle Dashboard',
  },
  {
    term: 'MTTD / MTTC / RTO',
    expansion: 'Mean Time to Detect, Contain & Recovery Time Objective',
    category: 'SOC KPIs',
    frameworks: ['DORA', 'NIS2', 'NIST'],
    definition: 'Core operational resilience KPIs quantifying elapsed seconds from intrusion to detection (MTTD), automated host/IP isolation (MTTC), and full failover service restoration (RTO).',
    standardRef: 'NIST SP 800-61 · DORA Art. 11 & 17',
    platformComponent: 'Kernel EDR/XDR Workbench + AI SOAR + System Health KPIs',
    technicalImplementation: 'Linux eBPF LSM and OpenBSD PF dynamic tables isolate rogue PIDs and C2 IPs in < 65s while CARP/pfsync maintains < 42s failover RTO.',
    verificationArtifact: 'Weekly DORA Evidence Locker MTTD/MTTC Performance Archive',
    targetTab: 'edr',
    targetTabLabel: 'EDR / XDR Workbench',
  },
];

// ----------------------------------------------------------------------------
// 5. Academic Bibliography (Verified ISBN-13 / DOI / RFC) & Statutory Standards
// ----------------------------------------------------------------------------
export interface AcademicSource {
  id: string;
  type: 'Book (ISBN)' | 'Standard / Regulation';
  identifierKind: 'ISBN-13' | 'DOI' | 'RFC' | 'EU CELEX' | 'Statutory';
  domainTag: 'ZTNA & PQC' | 'DORA & NIS2 Guidelines' | 'Kernel & OT/ICS' | 'Green Datacenter';
  bibtexKey: string;
  authorsOrBody: string;
  year: string;
  title: string;
  publisher: string;
  isbnOrIdentifier: string;
  relevance: string;
  referenceUrl: string;
}

export const ACADEMIC_AND_STANDARD_SOURCES: AcademicSource[] = [
  {
    id: 'src-nist-ztna',
    type: 'Standard / Regulation',
    identifierKind: 'DOI',
    domainTag: 'ZTNA & PQC',
    bibtexKey: 'rose2020nist800207',
    authorsOrBody: 'Rose, Scott; Borchert, Oliver; Mitchell, Stu & Connelly, Sean (NIST)',
    year: '2020',
    title: 'NIST Special Publication 800-207: Zero Trust Architecture',
    publisher: 'National Institute of Standards and Technology',
    isbnOrIdentifier: 'DOI 10.6028/NIST.SP.800-207',
    relevance: 'Foundational control-plane / data-plane separation (PDP/PEP) governing QuantumGate v3.0 continuous authentication and micro-perimeters.',
    referenceUrl: 'https://doi.org/10.6028/NIST.SP.800-207',
  },
  {
    id: 'src-nist-pqc',
    type: 'Standard / Regulation',
    identifierKind: 'DOI',
    domainTag: 'ZTNA & PQC',
    bibtexKey: 'nist2024fips203_205',
    authorsOrBody: 'National Institute of Standards and Technology (NIST)',
    year: '2024',
    title: 'FIPS 203 (ML-KEM), FIPS 204 (ML-DSA), FIPS 205 (SLH-DSA) & NIST CSF 2.0 (CSWP 29)',
    publisher: 'U.S. Department of Commerce',
    isbnOrIdentifier: 'DOI 10.6028/NIST.FIPS.203 · 204 · 205',
    relevance: 'Finalized post-quantum cryptography standards and Cybersecurity Framework 2.0 governance baseline implemented across qg-pki, qg-pep, and qg-audit.',
    referenceUrl: 'https://csrc.nist.gov/projects/post-quantum-cryptography',
  },
  {
    id: 'src-rfc-9370',
    type: 'Standard / Regulation',
    identifierKind: 'RFC',
    domainTag: 'ZTNA & PQC',
    bibtexKey: 'tjhai2023rfc9370',
    authorsOrBody: 'Tjhai, C. J.; Tomlinson, M.; Bartlett, G.; Fluhrer, S.; Van Geest, D.; Garcia-Morchon, O. & Smyslov, V. (IETF)',
    year: '2023',
    title: 'RFC 9370: Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2)',
    publisher: 'Internet Engineering Task Force (IETF)',
    isbnOrIdentifier: 'DOI 10.17487/RFC9370 · RFC 9370',
    relevance: 'Protocol specification for hybrid classical + ML-KEM site-to-site IPsec tunnels on OpenBSD iked(8) and Linux strongSwan gateways.',
    referenceUrl: 'https://datatracker.ietf.org/doc/rfc9370/',
  },
  {
    id: 'src-eu-dora-nis2',
    type: 'Standard / Regulation',
    identifierKind: 'EU CELEX',
    domainTag: 'DORA & NIS2 Guidelines',
    bibtexKey: 'eu2022dora_nis2',
    authorsOrBody: 'European Parliament & Council of the European Union',
    year: '2022–2023',
    title: 'DORA (Regulation EU 2022/2554), NIS2 (Directive EU 2022/2555) & Energy Efficiency Directive (EU 2023/1791)',
    publisher: 'Official Journal of the European Union (EUR-Lex)',
    isbnOrIdentifier: 'CELEX 32022R2554 · 32022L2555 · 32023L1791',
    relevance: 'Statutory financial operational resilience, essential infrastructure cybersecurity, and mandatory datacenter PUE/WUE/ERF reporting.',
    referenceUrl: 'https://eur-lex.europa.eu/eli/reg/2022/2554/oj',
  },
  {
    id: 'src-esa-dora-rts',
    type: 'Standard / Regulation',
    identifierKind: 'EU CELEX',
    domainTag: 'DORA & NIS2 Guidelines',
    bibtexKey: 'esa2024dorarts',
    authorsOrBody: 'European Supervisory Authorities (EBA, EIOPA, ESMA)',
    year: '2024',
    title: 'Commission Delegated Regulations (EU) 2024/1774 (ICT Risk RTS) & 2024/1772 (Incident Classification RTS)',
    publisher: 'Official Journal of the European Union (EUR-Lex)',
    isbnOrIdentifier: 'CELEX 32024R1774 · 32024R1772',
    relevance: 'Binding technical implementation standards defining DORA encryption policies, materiality impact thresholds, and weekly audit evidence schemas.',
    referenceUrl: 'https://eur-lex.europa.eu/eli/reg_del/2024/1774/oj',
  },
  {
    id: 'src-enisa-nis2-pqc',
    type: 'Standard / Regulation',
    identifierKind: 'DOI',
    domainTag: 'DORA & NIS2 Guidelines',
    bibtexKey: 'enisa2024nis2guidance',
    authorsOrBody: 'European Union Agency for Cybersecurity (ENISA)',
    year: '2024',
    title: 'Technical Implementation Guidance on Cybersecurity Risk Management Measures (NIS2) & PQC Integration',
    publisher: 'Publications Office of the European Union (ENISA)',
    isbnOrIdentifier: 'DOI 10.2824/415316 · ENISA-NIS2-2024',
    relevance: 'Authoritative EU technical guidelines mapping NIS2 Article 21 controls to concrete network microsegmentation, logging, and PQC migration architectures.',
    referenceUrl: 'https://www.enisa.europa.eu/publications',
  },
  {
    id: 'src-anssi-pqc',
    type: 'Standard / Regulation',
    identifierKind: 'Statutory',
    domainTag: 'DORA & NIS2 Guidelines',
    bibtexKey: 'anssi2023pqcphase2',
    authorsOrBody: 'Agence Nationale de la Sécurité des Systèmes d’Information (ANSSI)',
    year: '2023',
    title: 'ANSSI Views on the Post-Quantum Cryptography Transition (2023 Follow-up) & SecNumCloud v3.2',
    publisher: 'ANSSI (République Française)',
    isbnOrIdentifier: 'ANSSI-PQC-2023 · ANSSI-SNC-v3.2',
    relevance: 'Mandates Phase 2 hybrid classical + post-quantum pairing and FIPS 140-3 Level 3 HSM sovereign key custody.',
    referenceUrl: 'https://cyber.gouv.fr/en/publications/follow-position-paper-post-quantum-cryptography',
  },
  {
    id: 'src-aumasson',
    type: 'Book (ISBN)',
    identifierKind: 'ISBN-13',
    domainTag: 'ZTNA & PQC',
    bibtexKey: 'aumasson2024seriouscrypto',
    authorsOrBody: 'Aumasson, Jean-Philippe',
    year: '2024',
    title: 'Serious Cryptography: A Practical Introduction to Modern Encryption (2nd Edition)',
    publisher: 'No Starch Press',
    isbnOrIdentifier: 'ISBN 978-1-7185-0384-7',
    relevance: 'Modern authenticated encryption (AES-GCM), TLS 1.3 internals, HKDF combiners, and post-quantum lattice/hash-based cryptography (ML-KEM, ML-DSA, SLH-DSA).',
    referenceUrl: 'https://nostarch.com/serious-cryptography-2nd-edition',
  },
  {
    id: 'src-anderson',
    type: 'Book (ISBN)',
    identifierKind: 'ISBN-13',
    domainTag: 'DORA & NIS2 Guidelines',
    bibtexKey: 'anderson2020seceng',
    authorsOrBody: 'Anderson, Ross',
    year: '2020',
    title: 'Security Engineering: A Guide to Building Dependable Distributed Systems (3rd Edition)',
    publisher: 'John Wiley & Sons',
    isbnOrIdentifier: 'ISBN 978-1-119-64278-7',
    relevance: 'Foundational systems security, banking/payment security, hardware tamper-resistance, and critical infrastructure failure analysis.',
    referenceUrl: 'https://www.cl.cam.ac.uk/~rja14/book.html',
  },
  {
    id: 'src-schneier',
    type: 'Book (ISBN)',
    identifierKind: 'ISBN-13',
    domainTag: 'ZTNA & PQC',
    bibtexKey: 'schneier2015appliedcrypto',
    authorsOrBody: 'Schneier, Bruce',
    year: '2015',
    title: 'Applied Cryptography: Protocols, Algorithms and Source Code in C (20th Anniversary Edition)',
    publisher: 'John Wiley & Sons',
    isbnOrIdentifier: 'ISBN 978-1-119-09672-6',
    relevance: 'Classical cryptographic protocols, key management lifecycle, and cryptographic boundary design.',
    referenceUrl: 'https://www.schneier.com/books/applied-cryptography/',
  },
  {
    id: 'src-gregg',
    type: 'Book (ISBN)',
    identifierKind: 'ISBN-13',
    domainTag: 'Kernel & OT/ICS',
    bibtexKey: 'gregg2019bpf',
    authorsOrBody: 'Gregg, Brendan',
    year: '2019',
    title: 'BPF Performance Tools: Linux System and Application Observability',
    publisher: 'Addison-Wesley Professional',
    isbnOrIdentifier: 'ISBN 978-0-13-655482-0',
    relevance: 'Linux eBPF LSM, kernel tracepoints, XDP packet filtering, and low-overhead telemetry instrumentation.',
    referenceUrl: 'https://www.brendangregg.com/bpf-performance-tools-book.html',
  },
  {
    id: 'src-knapp',
    type: 'Book (ISBN)',
    identifierKind: 'ISBN-13',
    domainTag: 'Kernel & OT/ICS',
    bibtexKey: 'knapp2014industrial',
    authorsOrBody: 'Knapp, Eric D. & Langill, Joel Thomas',
    year: '2014',
    title: 'Industrial Network Security: Securing Critical Infrastructure Networks for Smart Grid, SCADA, and Other Industrial Control Systems (2nd Edition)',
    publisher: 'Syngress / Elsevier',
    isbnOrIdentifier: 'ISBN 978-0-12-420114-9',
    relevance: 'Purdue Model L0–L4 architecture, Modbus/DNP3/S7comm inspection, and ICS microsegmentation.',
    referenceUrl: 'https://www.sciencedirect.com/book/9780124201149/industrial-network-security',
  },
  {
    id: 'src-hansteen',
    type: 'Book (ISBN)',
    identifierKind: 'ISBN-13',
    domainTag: 'Kernel & OT/ICS',
    bibtexKey: 'hansteen2014pf',
    authorsOrBody: 'Hansteen, Peter N. M.',
    year: '2014',
    title: 'The Book of PF: A No-Nonsense Guide to the OpenBSD Firewall (3rd Edition)',
    publisher: 'No Starch Press',
    isbnOrIdentifier: 'ISBN 978-1-59327-589-1',
    relevance: 'Stateful OpenBSD Packet Filter (pf.conf), CARP/pfsync failover, and dynamic table quarantine enforcement.',
    referenceUrl: 'https://nostarch.com/pf3',
  },
  {
    id: 'src-barroso',
    type: 'Book (ISBN)',
    identifierKind: 'ISBN-13',
    domainTag: 'Green Datacenter',
    bibtexKey: 'barroso2018datacenter',
    authorsOrBody: 'Barroso, Luiz André; Hölzle, Urs & Ranganathan, Parthasarathy',
    year: '2018',
    title: 'The Datacenter as a Computer: Designing Warehouse-Scale Machines (3rd Edition)',
    publisher: 'Morgan & Claypool / Springer',
    isbnOrIdentifier: 'ISBN 978-1-68173-434-7 · DOI 10.1007/978-3-031-01761-2',
    relevance: 'Datacenter energy proportionality, PUE engineering, cooling overhead modeling, and hardware lifecycle efficiency.',
    referenceUrl: 'https://link.springer.com/book/10.1007/978-3-031-01761-2',
  },
  {
    id: 'src-iso-30134',
    type: 'Standard / Regulation',
    identifierKind: 'Statutory',
    domainTag: 'Green Datacenter',
    bibtexKey: 'iso30134_pcidss401',
    authorsOrBody: 'ISO / IEC JTC 1 / SC 39 · PCI SSC',
    year: '2016–2024',
    title: 'ISO/IEC 30134-2/-6/-9 (Datacenter KPIs) & PCI-DSS v4.0.1',
    publisher: 'ISO / PCI Security Standards Council',
    isbnOrIdentifier: 'ISO/IEC 30134 · PCI-DSS-4.0.1',
    relevance: 'Internationally audited methodologies for PUE/ERF/WUE calculation and cardholder network isolation.',
    referenceUrl: 'https://www.iso.org/standard/63451.html',
  },
];

// ----------------------------------------------------------------------------
// 6. Capitalization Status (Independent / No External Investors Yet) & Key Customers
// ----------------------------------------------------------------------------
export interface InvestorProfile {
  id: string;
  name: string;
  category: string;
  headquarters: string;
  roundLed: string;
  thesis: string;
}

// No external institutional investors exist as yet — 100% independently founder-funded.
export const INVESTOR_SYNDICATE: InvestorProfile[] = [];

export const CAPITALIZATION_STATUS = {
  stage: 'Pre-Seed Interactive MVP & Investor Pitch',
  ownershipModel: '100% Independent & Founder-Bootstrapped',
  externalInvestorsCount: 0,
  productionClientsCount: 0,
  statusLabel: '0 External Investors · 0 Production Clients (Design-Partner MVP Open)',
  governanceNote:
    'AegisCore is an early-stage sovereign cybersecurity startup currently 100% founder-funded with zero external investors and zero production clients to date. This platform serves as our live working MVP and technical due-diligence environment for prospective seed investors and founding design partners.',
  partnershipCriteria: [
    'Seed & sovereign deep-tech investors aligned with European cryptographic autonomy (NIST FIPS 203–205, DORA, NIS2, ANSSI)',
    'Founding design partners in finance, energy, or green colocation seeking 90-day pilot validation',
    'Direct architecture diligence, live SOC walkthrough & confidential data room available on request',
  ],
};

export interface TargetMvpBlueprint {
  id: string;
  archetype: string;
  sector: string;
  targetGeography: string;
  pilotScope: string;
  mandatesAddressed: string;
  mvpObjective: string;
  imageUrl: string;
  imageAlt: string;
}

// Startup transparency: zero named clients yet — these are target MVP pilot archetypes for design partners.
export const TARGET_MVP_BLUEPRINTS: TargetMvpBlueprint[] = [
  {
    id: 'mvp-blueprint-fin',
    archetype: 'Target Profile 01 · Regulated Financial & Clearing Networks',
    sector: 'Banking, Clearing & Payment Infrastructure',
    targetGeography: 'EU / EEA & UK Financial Entities',
    pilotScope: '90-Day MVP Pilot · 250–1,500 Nodes',
    mandatesAddressed: 'DORA (EU 2022/2554) · PCI-DSS v4.0.1 · NIST FIPS 203–205',
    mvpObjective:
      'Validate sub-minute automated containment, DORA Art. 18 financial materiality matrices, and hybrid PQC TLS 1.3 without disrupting live settlement latency.',
    imageUrl: VISUAL_ASSETS.pqcHsmHardware,
    imageAlt: 'FIPS 140-3 Hardware Security Module rack for post-quantum financial cryptography',
  },
  {
    id: 'mvp-blueprint-energy',
    archetype: 'Target Profile 02 · Critical Energy & OT/ICS Operators',
    sector: 'High-Voltage Power Transmission & Utilities',
    targetGeography: 'European Transmission & Substation Grids',
    pilotScope: '90-Day Sandbox Pilot · OT/IT DMZ',
    mandatesAddressed: 'NIS2 Essential · ANSSI PA-058 · IEC 62443',
    mvpObjective:
      'Demonstrate zero-outage pre-flight firewall rule sandboxing, Purdue Level 3.5 optical diode telemetry, and deterministic RTOS fingerprinting.',
    imageUrl: VISUAL_ASSETS.otSubstationRack,
    imageAlt: 'Ruggedized industrial DIN-rail firewall cabinet in a high-voltage electrical transmission control room',
  },
  {
    id: 'mvp-blueprint-dc',
    archetype: 'Target Profile 03 · Sovereign Green Datacenter Operators',
    sector: 'Tier-III+ Sovereign Cloud & Colocation',
    targetGeography: 'Nordic, DACH & French Sovereign Enclaves',
    pilotScope: '90-Day Energy + eBPF Pilot · Spine-Leaf',
    mandatesAddressed: 'ISO/IEC 30134 · EU EED 2023/1791 · ANSSI SecNumCloud',
    mvpObjective:
      'Benchmark kernel-bypass eBPF XDP filtering watts-per-Gbps and automated monthly Scope 2 carbon reduction reporting for EU EED compliance.',
    imageUrl: VISUAL_ASSETS.greenDatacenterHall,
    imageAlt: 'Liquid-cooled sovereign European datacenter server hall with precision power telemetry',
  },
];

// Kept empty intentionally — zero production clients exist yet.
export const KEY_CUSTOMERS: TargetMvpBlueprint[] = [];
