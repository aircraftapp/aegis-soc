// ============================================================================
// Factual Enterprise Compliance, Post-Quantum Cryptography (PQC),
// 4-Domain Microsegmentation (IT, Datacenter, DMZ, OT/ICS), and
// ISO/IEC 30134 Sustainable Datacenter Engineering Reference Data
// ============================================================================

export interface RegulatoryFrameworkSpec {
  id: 'NIST' | 'NIS2' | 'ANSSI' | 'PCI_DSS' | 'DORA';
  code: string;
  fullName: string;
  jurisdiction: string;
  effectiveVersion: string;
  keyMandates: {
    articleOrReq: string;
    requirement: string;
    aegisEnforcement: string;
    status: 'Enforced' | 'Continuous Audit' | 'Hybrid Transition';
  }[];
  readinessPct: number;
}

export const REGULATORY_FRAMEWORKS: RegulatoryFrameworkSpec[] = [
  {
    id: 'NIST',
    code: 'NIST',
    fullName: 'NIST CSF 2.0, SP 800-53 Rev. 5, SP 800-82 Rev. 3 & FIPS 203/204/205',
    jurisdiction: 'United States / Global Baseline',
    effectiveVersion: 'CSF 2.0 (2024) · FIPS 203–205 (Aug 2024)',
    readinessPct: 98,
    keyMandates: [
      {
        articleOrReq: 'GV.RM / ID.AM',
        requirement: 'Continuous hardware/firmware asset inventory, EOL tracking, and CISA KEV prioritization.',
        aegisEnforcement: 'Automated ARP/SNMP/OUI fingerprinting, 24-month EoS lifecycle forecasting, and live CISA KEV sync.',
        status: 'Enforced',
      },
      {
        articleOrReq: 'PR.DS-01 / FIPS 203–205',
        requirement: 'Protect data-in-transit and data-at-rest with standardized post-quantum cryptography.',
        aegisEnforcement: 'Hybrid X25519MLKEM768 TLS 1.3, ML-KEM-1024 envelope KEKs, and ML-DSA-65 telemetry signing.',
        status: 'Enforced',
      },
      {
        articleOrReq: 'DE.CM / RS.MI',
        requirement: 'Continuous endpoint kernel monitoring and automated host containment.',
        aegisEnforcement: 'Linux eBPF LSM, OpenBSD Capsicum, FreeBSD Audit(4), and Windows Sysmon live isolation.',
        status: 'Continuous Audit',
      },
    ],
  },
  {
    id: 'NIS2',
    code: 'NIS2',
    fullName: 'EU Directive 2022/2555 on Measures for a High Common Level of Cybersecurity',
    jurisdiction: 'European Union (Essential & Important Entities)',
    effectiveVersion: 'EU 2022/2555 (Transposed Oct 2024)',
    readinessPct: 96,
    keyMandates: [
      {
        articleOrReq: 'Article 21(2)(e) & (h)',
        requirement: 'Vulnerability handling, timely patching, and state-of-the-art cryptographic policies.',
        aegisEnforcement: 'Automated high-risk/legacy firmware update email alerts, sandboxed patching, and PQC hybrid ciphers.',
        status: 'Enforced',
      },
      {
        articleOrReq: 'Article 23(4)',
        requirement: '24-hour early warning and 72-hour formal incident notification to national CSIRT.',
        aegisEnforcement: 'One-click TLP-tagged forensic triage JSON & immutable 30-day audit trail export.',
        status: 'Continuous Audit',
      },
      {
        articleOrReq: 'Article 21(2)(d)',
        requirement: 'Supply-chain & ICT infrastructure resilience including submarine & satellite corridors.',
        aegisEnforcement: 'Real-time subsea fiber seismic-risk & LEO constellation link degradation correlation.',
        status: 'Enforced',
      },
    ],
  },
  {
    id: 'ANSSI',
    code: 'ANSSI',
    fullName: 'ANSSI RGS, SecNumCloud v3.2, PA-058 ICS & Post-Quantum Hybrid Roadmap',
    jurisdiction: 'France / Sovereign EU Infrastructure',
    effectiveVersion: 'SecNumCloud v3.2 · ANSSI PQC Guidance (2023–2025)',
    readinessPct: 97,
    keyMandates: [
      {
        articleOrReq: 'ANSSI PQC Phase 2 Hybrid',
        requirement: 'Mandatory hybridization combining classical elliptic-curve crypto with lattice-based PQC.',
        aegisEnforcement: 'Dual X25519 + ML-KEM-768 key exchange and Ed25519 + ML-DSA-65 signatures across gateways.',
        status: 'Hybrid Transition',
      },
      {
        articleOrReq: 'PA-058 / IEC 62443',
        requirement: 'Strict physical and logical partitioning between Enterprise IT, Datacenters, and OT/ICS.',
        aegisEnforcement: 'Unidirectional optical PQC file diode at Purdue Level 3.5 + east-west microsegmentation.',
        status: 'Enforced',
      },
      {
        articleOrReq: 'SecNumCloud v3.2 Req. 10',
        requirement: 'Sovereign key ownership in FIPS 140-3 HSMs with zero external telemetry leakage.',
        aegisEnforcement: 'Dedicated HSM-backed key rotation every 15 minutes with zero-trust enclave attestation.',
        status: 'Enforced',
      },
    ],
  },
  {
    id: 'PCI_DSS',
    code: 'PCI-DSS',
    fullName: 'Payment Card Industry Data Security Standard v4.0.1',
    jurisdiction: 'Global Payment & Cardholder Data Environments',
    effectiveVersion: 'v4.0.1 (Future-dated controls mandatory Mar 2025)',
    readinessPct: 95,
    keyMandates: [
      {
        articleOrReq: 'Requirement 1.2 & 1.3',
        requirement: 'Strict network security controls isolating the Cardholder Data Environment (CDE).',
        aegisEnforcement: 'Default-deny Spine-Leaf VXLAN/EVPN & Cilium eBPF L7 microsegmentation policies.',
        status: 'Enforced',
      },
      {
        articleOrReq: 'Requirement 3 & 4',
        requirement: 'Strong cryptography for stored and transmitted PAN/account data.',
        aegisEnforcement: 'AES-256-GCM at rest + Hybrid ML-KEM-768 TLS 1.3 in transit with automated key rotation.',
        status: 'Enforced',
      },
      {
        articleOrReq: 'Requirement 6.3.3 & 11.5',
        requirement: 'Patch critical vulnerabilities within 30 days and enforce File Integrity Monitoring (FIM).',
        aegisEnforcement: 'Automated Critical CVE lifecycle alerts + kernel-level FIM drift detection & baseline restore.',
        status: 'Continuous Audit',
      },
    ],
  },
  {
    id: 'DORA',
    code: 'DORA',
    fullName: 'EU Regulation 2022/2554 — Digital Operational Resilience Act',
    jurisdiction: 'EU Financial Entities & Critical ICT Third-Party Providers',
    effectiveVersion: 'EU 2022/2554 (Fully Applicable Jan 17, 2025)',
    readinessPct: 96,
    keyMandates: [
      {
        articleOrReq: 'Chapter II (Art. 5–16)',
        requirement: 'Comprehensive ICT risk management, legacy hardware tracking, and encryption governance.',
        aegisEnforcement: '24-month EoS aging distribution radar, automated patch governance, and PQC cipher enforcement.',
        status: 'Enforced',
      },
      {
        articleOrReq: 'Chapter III (Art. 17–23)',
        requirement: 'Classify major ICT incidents and maintain immutable forensic audit evidence.',
        aegisEnforcement: 'EDR volatile RAM capture, MITRE ATT&CK kill-chain classification, and SLH-DSA signed logs.',
        status: 'Continuous Audit',
      },
      {
        articleOrReq: 'Chapter IV (Art. 24–27)',
        requirement: 'Continuous operational resilience testing and Threat-Led Penetration Testing (TLPT).',
        aegisEnforcement: 'Pre-flight virtual firewall rule sandbox verifying zero service regression before rollout.',
        status: 'Enforced',
      },
    ],
  },
];

export interface PqcDataSecurityLayer {
  id: string;
  domain: 'Data in Transit' | 'Data at Rest' | 'Firmware & Artifact Signing' | 'Long-Term Regulatory Archives';
  nistStandard: string;
  algorithmSuite: string;
  hybridClassicalPair: string;
  threatMitigated: string;
  keyRotationPolicy: string;
  complianceAlignment: string[];
  enforcedCoveragePct: number;
}

export const PQC_DATA_SECURITY_LAYERS: PqcDataSecurityLayer[] = [
  {
    id: 'pqc-transit',
    domain: 'Data in Transit',
    nistStandard: 'NIST FIPS 203 (ML-KEM)',
    algorithmSuite: 'X25519MLKEM768 (Hybrid TLS 1.3 & WireGuard)',
    hybridClassicalPair: 'X25519 ECDHE + ML-KEM-768',
    threatMitigated: 'Harvest Now, Decrypt Later (HNDL) interception on subsea & WAN links',
    keyRotationPolicy: 'Ephemeral per-session + 15 min tunnel re-key',
    complianceAlignment: ['NIST FIPS 203', 'ANSSI PQC Phase 2', 'NIS2 Art. 21', 'PCI-DSS Req. 4'],
    enforcedCoveragePct: 96,
  },
  {
    id: 'pqc-rest',
    domain: 'Data at Rest',
    nistStandard: 'NIST FIPS 203 + SP 800-38D',
    algorithmSuite: 'ML-KEM-1024 Wrapped KEK + AES-256-GCM DEK',
    hybridClassicalPair: 'RSA-4096-OAEP + ML-KEM-1024 (HSM FIPS 140-3 L3)',
    threatMitigated: 'Quantum-assisted key-wrap recovery on datacenter storage & backups',
    keyRotationPolicy: '90-day automated KEK rotation via sovereign HSM',
    complianceAlignment: ['PCI-DSS Req. 3.5', 'DORA Art. 9', 'ANSSI SecNumCloud'],
    enforcedCoveragePct: 94,
  },
  {
    id: 'pqc-signing',
    domain: 'Firmware & Artifact Signing',
    nistStandard: 'NIST FIPS 204 (ML-DSA)',
    algorithmSuite: 'ML-DSA-65 / ML-DSA-87 (CRYSTALS-Dilithium)',
    hybridClassicalPair: 'Ed25519 + ML-DSA-65 Dual Attestation',
    threatMitigated: 'Supply-chain firmware tampering & forged SOC policy commands',
    keyRotationPolicy: 'Per-release signed manifests verified prior to boot/load',
    complianceAlignment: ['NIST FIPS 204', 'NIS2 Art. 21(2)(d)', 'CNSA 2.0'],
    enforcedCoveragePct: 92,
  },
  {
    id: 'pqc-archive',
    domain: 'Long-Term Regulatory Archives',
    nistStandard: 'NIST FIPS 205 (SLH-DSA)',
    algorithmSuite: 'SLH-DSA-SHA2-256f (Stateless Hash-Based SPHINCS+)',
    hybridClassicalPair: 'SHA3-512 Merkle Tree + SLH-DSA-256f',
    threatMitigated: '10-year non-repudiation integrity for DORA / NIS2 forensic audit trails',
    keyRotationPolicy: 'Immutable append-only cryptographic sealing per 24h epoch',
    complianceAlignment: ['NIST FIPS 205', 'DORA Art. 17', 'ANSSI RGS'],
    enforcedCoveragePct: 100,
  },
];

export interface MicrosegmentationDomain {
  id: 'IT' | 'DATACENTER' | 'IDMZ' | 'OT_ICS';
  label: string;
  scope: string;
  enforcementPlane: string;
  eastWestControl: string;
  pqcTunneling: string;
  complianceTags: string[];
  criticalAssets: string[];
  defaultPolicy: string;
}

export const FOUR_DOMAIN_MICROSEGMENTATION: MicrosegmentationDomain[] = [
  {
    id: 'IT',
    label: 'Enterprise IT Campus & Identity',
    scope: 'Corporate Workstations, Active Directory / Entra ID, SaaS & Remote VDI',
    enforcementPlane: 'Host EDR Agents (eBPF/Sysmon) + 802.1X NAC + ZTNA Broker',
    eastWestControl: 'Per-user & per-device identity isolation; lateral SMB/RDP/WinRM blocked between user VLANs',
    pqcTunneling: 'WireGuard + ML-KEM-768 mTLS ZTNA sessions',
    complianceTags: ['NIST CSF 2.0 PR.AA', 'NIS2 Art. 21', 'DORA Art. 9'],
    criticalAssets: ['Active Directory Domain Controllers', 'SSO / PAM Vaults', 'Engineering Workstations', 'VDI Pools'],
    defaultPolicy: 'Zero-Trust Continuous Posture Verification (TPM + EDR Score < 40)',
  },
  {
    id: 'DATACENTER',
    label: 'Sovereign & Hyperscale Datacenters',
    scope: 'Spine-Leaf VXLAN/EVPN Fabric, Kubernetes Clusters, Core Databases, PCI-DSS CDE',
    enforcementPlane: 'Cilium eBPF L7 Identity Policies + OpenBSD PF / Linux nftables / Palo Alto PA-5450',
    eastWestControl: 'Workload-to-workload mTLS & pod-level syscall allowlisting; PCI-DSS CDE strictly isolated from general compute',
    pqcTunneling: 'Hybrid X25519MLKEM768 service mesh + ML-KEM-1024 storage encryption',
    complianceTags: ['PCI-DSS v4.0.1 Req. 1.3', 'ANSSI SecNumCloud', 'DORA Ch. II', 'ISO/IEC 30134'],
    criticalAssets: ['Kubernetes Worker Fabric', 'PostgreSQL / Payment Core DBs', 'HSM Key Vaults', 'Immutable Air-Gap Backups'],
    defaultPolicy: 'Default-Deny East-West Micro-Perimeters with Sub-Millisecond eBPF XDP Filtering',
  },
  {
    id: 'IDMZ',
    label: 'IT/OT Industrial DMZ (Purdue L3.5)',
    scope: 'Cross-Domain Broker, Historian Replicas, Patch Staging, Jump Bastions',
    enforcementPlane: 'Hardware Optical Data Diode + OpenBSD PF + ClamAV/YARA/CDR Inspection',
    eastWestControl: 'Zero direct Layer-3 routing between Corporate IT/Datacenter and Plant OT subnets',
    pqcTunneling: 'ML-KEM-768 Encapsulation + ML-DSA-65 Signed File Transfer Bundles',
    complianceTags: ['ANSSI PA-058', 'NIST SP 800-82 Rev. 3', 'NIS2 Art. 21'],
    criticalAssets: ['Optical PQC File Diode', 'Read-Only Historian Mirror', 'MFA Jump Bastion', 'Staged Firmware Cache'],
    defaultPolicy: 'Protocol Break Mandatory — Unidirectional Optical Transmission Only',
  },
  {
    id: 'OT_ICS',
    label: 'OT & ICS Field Operations (Purdue L0–L3)',
    scope: 'SCADA Master, Supervisory HMI, Siemens S7 PLCs, Substation RTUs & Safety Systems',
    enforcementPlane: 'Hirschmann Tofino Xenon, Siemens SCALANCE S615, FortiGate Rugged 70F, Moxa EDR',
    eastWestControl: 'Deep Packet Inspection on Modbus TCP, S7comm, DNP3, IEC 61850; unauthorized coil/register writes dropped',
    pqcTunneling: 'OPC UA SecurityPolicy + ML-DSA-65 Firmware Integrity Verification',
    complianceTags: ['IEC 62443-3-3', 'NIST SP 800-82 Rev. 3', 'ANSSI PA-058', 'NIS2 Essential'],
    criticalAssets: ['Turbine & Substation PLCs', 'Safety Instrumented Systems (SIS)', 'Supervisory HMI Consoles', 'Field RTUs'],
    defaultPolicy: 'Deterministic Cell-Level Allowlisting — Zero Unplanned Control-Loop Latency',
  },
];

export interface SustainableDatacenterMetric {
  id: string;
  kpi: string;
  standardRef: string;
  aegisTarget: string;
  industryAverage: string;
  engineeringMechanism: string;
  carbonImpact: string;
}

export const SUSTAINABLE_DATACENTER_METRICS: SustainableDatacenterMetric[] = [
  {
    id: 'pue',
    kpi: 'Power Usage Effectiveness (PUE)',
    standardRef: 'ISO/IEC 30134-2 · EU EED 2023/1791',
    aegisTarget: '1.14',
    industryAverage: '1.56 (Uptime Institute Global Avg)',
    engineeringMechanism: 'Direct-to-chip warm-water liquid cooling (45°C supply) + hot/cold aisle containment & AI-tuned economizer airflow.',
    carbonImpact: '-27% facility overhead electricity draw',
  },
  {
    id: 'ebpf-watts',
    kpi: 'Packet Inspection Energy Efficiency',
    standardRef: 'Kernel-Bypass XDP vs Userspace DPI',
    aegisTarget: '0.31 W / Gbps',
    industryAverage: '0.96 W / Gbps (Legacy DPI Appliances)',
    engineeringMechanism: 'Linux eBPF XDP drops volumetric DDoS & C2 floods directly at the NIC driver ring before sk_buff memory allocation.',
    carbonImpact: '-68% security inspection CPU wattage during attacks',
  },
  {
    id: 'wue',
    kpi: 'Water Usage Effectiveness (WUE)',
    standardRef: 'ISO/IEC 30134-9 · Climate Neutral Pact',
    aegisTarget: '0.28 L / kWh',
    industryAverage: '1.80 L / kWh (Evaporative Towers)',
    engineeringMechanism: 'Closed-loop dry coolers and adiabatic chillers operating with zero potable water blowdown in cool climates.',
    carbonImpact: '-84% freshwater consumption per MWh',
  },
  {
    id: 'cfe',
    kpi: '24/7 Carbon-Free Energy (CFE) & Grid Shifting',
    standardRef: 'GHG Protocol Scope 2 · Carbon-Aware Computing',
    aegisTarget: '88% Hourly CFE',
    industryAverage: '46% Unmatched Grid Mix',
    engineeringMechanism: 'Shift deferrable workloads (full-fleet YARA sweeps, GMM/Isolation Forest model training, compliance hashing) to low-gCO₂/kWh renewable windows.',
    carbonImpact: '-39% marginal Scope 2 emissions on batch SOC jobs',
  },
  {
    id: 'erf-lifecycle',
    kpi: 'Waste Heat Reuse (ERF) & Scope 3 Hardware Extension',
    standardRef: 'ISO/IEC 30134-6 (ERF) · Circular IT',
    aegisTarget: '42% ERF · 7-Yr Lifecycle',
    industryAverage: '< 5% ERF · 4-Yr Refresh Cycle',
    engineeringMechanism: 'Export 45–55°C liquid-cooling return loops to municipal district heating while extending server/firewall lifespan via hardened BSD/Linux LTS patching.',
    carbonImpact: '-35% Scope 3 embodied hardware manufacturing carbon',
  },
];
