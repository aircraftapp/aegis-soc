import React, { useMemo, useState } from 'react';
import {
  RefreshCw,
  CheckCircle2,
  ShieldCheck,
  Leaf,
  FileCheck2,
  Download,
  FileText,
  ArrowUpRight,
  Building2,
  Scale,
  Clock,
  Landmark,
  RotateCcw,
} from 'lucide-react';
import { FirewallNode, EdrSensor, FirewallAssetLifecycle } from '../types/security';
import { AppNavTab } from './TopNav';

interface FullCircleEpcHubProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  lifecycleAssets: FirewallAssetLifecycle[];
  onNavigateTab?: (tab: AppNavTab) => void;
}

type EpcWorkspaceView = 'wheel' | 'programs' | 'commercial' | 'circular_export';

interface EpcGateItem {
  id: string;
  code: string;
  label: string;
  deliverable: string;
  standard: string;
  defaultVerified: boolean;
}

interface EpcCirclePhase {
  id: string;
  phaseNumber: number;
  shortLabel: string;
  title: string;
  pillar: 'Engineering' | 'Procurement' | 'Construction' | 'Commissioning' | 'Operations' | 'Assurance' | 'Circularity';
  accentHex: string;
  accentTextClass: string;
  summary: string;
  fidicMilestone: string;
  consoleModule: AppNavTab;
  consoleLabel: string;
  handoffOutput: string;
  gates: EpcGateItem[];
}

interface EpcProgramTemplate {
  id: string;
  name: string;
  sector: string;
  contractModel: string;
  capexUsdMillions: number;
  cyberScopePct: number;
  durationMonths: number;
  targetInsuranceTowerM: number;
  targetPue: string;
  circularRecoveryTargetPct: number;
  primaryStandards: string[];
  description: string;
  boqHighlights: { item: string; quantity: string; warrantyPosture: string }[];
}

const EPC_PHASES: EpcCirclePhase[] = [
  {
    id: 'concept_feasibility',
    phaseNumber: 1,
    shortLabel: '1. Feasibility',
    title: 'Concept, Threat Modeling & Bankability Feasibility (FEL-1/2)',
    pillar: 'Engineering',
    accentHex: '#38bdf8',
    accentTextClass: 'text-sky-400',
    summary:
      'Establish sovereign jurisdiction constraints, site resilience, FIDIC Silver Book risk allocation, and tier-1 cyber insurance insurability criteria before locking CAPEX.',
    fidicMilestone: 'Notice to Proceed (NTP) & Bankability Gate',
    consoleModule: 'billing',
    consoleLabel: 'Investors & Bankability',
    handoffOutput: 'Approved Basis of Design (BoD) & Cyber-Bankability Charter',
    gates: [
      {
        id: 'g1_1',
        code: 'FEL-01',
        label: 'Sovereign Jurisdiction & Data-Residency Vetting (EU / NATO / National)',
        deliverable: 'Sovereign Residency & Legal Clearance Memo',
        standard: 'SecNumCloud / NIS2 Art. 21',
        defaultVerified: true,
      },
      {
        id: 'g1_2',
        code: 'FEL-02',
        label: 'Threat & Risk Assessment (TARA) + Purdue OT/IT Zoning Baseline',
        deliverable: 'Initial TARA & Blast-Radius Model',
        standard: 'IEC 62443-3-2 / ISO 27005',
        defaultVerified: true,
      },
      {
        id: 'g1_3',
        code: 'FEL-03',
        label: 'Lender ECA & Cyber-Insurer Pre-Underwriting Alignment',
        deliverable: 'Pre-Underwriting Insurability Term Sheet',
        standard: 'FIDIC Silver Book / LMA5567',
        defaultVerified: true,
      },
      {
        id: 'g1_4',
        code: 'FEL-04',
        label: 'Circular Economy & Embodied Carbon (Scope 3) Target Lock',
        deliverable: 'Green EPC Sustainability Baseline',
        standard: 'EU CSRD / EN 50600',
        defaultVerified: true,
      },
    ],
  },
  {
    id: 'engineering_hld_lld',
    phaseNumber: 2,
    shortLabel: '2. Engineering',
    title: 'Detail Engineering: HLD / LLD, Overlay Fabrics & Security-by-Design',
    pillar: 'Engineering',
    accentHex: '#22d3ee',
    accentTextClass: 'text-cyan-400',
    summary:
      'Produce build-ready 6-tier High-Level & Low-Level Designs covering VXLAN/GENEVE/EVPN multi-tenancy, OT/IT optical diodes, FIPS 203–206 + HQC-192 PQC & Optical/EuroQCI QKD tunnels, and HA clustering.',
    fidicMilestone: 'Issued for Construction (IFC) Design Freeze',
    consoleModule: 'architecture',
    consoleLabel: '6-Tier PQC & QKD HLD/LLD',
    handoffOutput: 'Frozen IFC Blueprints, VLAN/VNI Matrix & Cryptographic/QKD LLD',
    gates: [
      {
        id: 'g2_1',
        code: 'ENG-01',
        label: '6-Tier PQC & QKD HLD & 10-Segment Port/Daemon/VNI LLD Frozen & Peer-Reviewed',
        deliverable: '6-Tier HLD/LLD Architecture Specification Pack',
        standard: 'TOGAF / SABSA / RFC 8365 / ETSI GS QKD 014',
        defaultVerified: true,
      },
      {
        id: 'g2_2',
        code: 'ENG-02',
        label: 'VXLAN (RFC 7348) / GENEVE (RFC 8926) & MACsec 802.1AE Fabric Plan',
        deliverable: 'Overlay Encapsulation & MTU Engineering Schedule',
        standard: 'IETF RFC 7348 / 8926 / IEEE 802.1AE',
        defaultVerified: true,
      },
      {
        id: 'g2_3',
        code: 'ENG-03',
        label: 'Triple-Hybrid PQC (ML-KEM-1024 / HQC-192 / ML-DSA) & Optical/EuroQCI QKD Blueprint',
        deliverable: 'BSI CatKDF Key Management, qg-qkd-kme & Open-Source HSM (NetHSM / CrypTech) Integration Spec',
        standard: 'NIST FIPS 203–206 / IR 8545 / ETSI GS QKD 014/015',
        defaultVerified: true,
      },
      {
        id: 'g2_4',
        code: 'ENG-04',
        label: 'Zero-Void Legacy OEM Warranty Coexistence Design',
        deliverable: 'Out-of-Band TAP & Non-Intrusive SIEM Telemetry Spec',
        standard: 'OEM Supportability / ISO 27001',
        defaultVerified: true,
      },
    ],
  },
  {
    id: 'sovereign_procurement',
    phaseNumber: 3,
    shortLabel: '3. Procurement',
    title: 'Sovereign Procurement, SBOM Attestation & Factory Integrity',
    pillar: 'Procurement',
    accentHex: '#818cf8',
    accentTextClass: 'text-indigo-400',
    summary:
      'Execute vendor-neutral RFPs, verify CycloneDX/SPDX SBOMs, validate hardware TPM 2.0 PCR0/7 factory hashes, and lock multi-year OEM warranties & spare-parts SLAs.',
    fidicMilestone: 'Equipment Delivery & Factory Hash Clearance',
    consoleModule: 'hardware_audit',
    consoleLabel: 'Hardware & SBOM Audit',
    handoffOutput: 'Signed Bill of Quantities (BoQ), CycloneDX SBOMs & Tamper-Evident Inventory',
    gates: [
      {
        id: 'g3_1',
        code: 'PRC-01',
        label: 'Permissive OSS (BSD / MIT / Apache-2.0) & Commercial Appliance RFP Award',
        deliverable: 'Vendor Evaluation & Multi-Source BoQ',
        standard: 'EU Public Procurement / NATO NSPA',
        defaultVerified: true,
      },
      {
        id: 'g3_2',
        code: 'PRC-02',
        label: 'CycloneDX / SPDX SBOM & Zero-Critical-CVE Intake Verification',
        deliverable: 'Signed Software & Firmware SBOM Vault',
        standard: 'EU CRA / NTIA SBOM / CISA KEV',
        defaultVerified: true,
      },
      {
        id: 'g3_3',
        code: 'PRC-03',
        label: 'TPM 2.0 PCR0/PCR7 & Manufacturer SHA-256 Firmware Attestation',
        deliverable: 'Factory-to-Site Hardware Chain-of-Custody Log',
        standard: 'NIST SP 800-161 / TCG TPM 2.0',
        defaultVerified: true,
      },
      {
        id: 'g3_4',
        code: 'PRC-04',
        label: 'Active OEM Warranty & 4-Hour Hot-Spare Logistics Contracted',
        deliverable: 'OEM Warranty Registry & RMA SLA Matrix',
        standard: 'FIDIC Supply Subcontract',
        defaultVerified: true,
      },
    ],
  },
  {
    id: 'construction_fat',
    phaseNumber: 4,
    shortLabel: '4. Construction',
    title: 'Construction, Rack Integration, Cabling & Factory Acceptance (FAT)',
    pillar: 'Construction',
    accentHex: '#a78bfa',
    accentTextClass: 'text-violet-400',
    summary:
      'Build physical racks, dual-path dark fiber / power feeds, bare-metal Multi-OS firewalls (OpenBSD/FreeBSD/Linux/NSX-T), and execute witnessed Factory Acceptance Tests (FAT).',
    fidicMilestone: 'Mechanical Completion & Witnessed FAT Sign-Off',
    consoleModule: 'firewalls',
    consoleLabel: 'Multi-OS Firewall Fleet',
    handoffOutput: 'As-Built Rack Elevations, Fiber OTDR Reports & Signed FAT Protocol',
    gates: [
      {
        id: 'g4_1',
        code: 'CON-01',
        label: 'Dual-Path Power, Waterless Zero-WUE Dielectric / Dry-Cooler & Redundant Dark Fiber Installed',
        deliverable: 'TIA-942 / EN 50600 Physical Sign-Off & OTDR Traces',
        standard: 'Uptime Tier IV / EN 50600',
        defaultVerified: true,
      },
      {
        id: 'g4_2',
        code: 'CON-02',
        label: 'Multi-OS Firewall Cluster & Hypervisor NSX-T / eBPF Provisioning',
        deliverable: 'Hardened Golden Images & CARP/VRRP HA Configs',
        standard: 'CIS Benchmarks / ANSSI BP-028',
        defaultVerified: true,
      },
      {
        id: 'g4_3',
        code: 'CON-03',
        label: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) Cluster & OT/IT Optical Diode Physical Commissioning',
        deliverable: 'FIPS 140-3 Level 3 PED Ceremony Record',
        standard: 'FIPS 140-3 / Common Criteria EAL4+',
        defaultVerified: true,
      },
      {
        id: 'g4_4',
        code: 'CON-04',
        label: 'Witnessed Factory Acceptance Test (FAT) & Punch-List Clearance',
        deliverable: 'Signed FAT Certificate (Owner + EPC Contractor)',
        standard: 'FIDIC Clause 7 / ISO 9001',
        defaultVerified: false,
      },
    ],
  },
  {
    id: 'commissioning_sat',
    phaseNumber: 5,
    shortLabel: '5. Commissioning',
    title: 'Site Acceptance Testing (SAT), Red-Team TLPT & SIEM Cutover',
    pillar: 'Commissioning',
    accentHex: '#f59e0b',
    accentTextClass: 'text-amber-400',
    summary:
      'Validate end-to-end failover, run live DORA TLPT Red-Team adversary emulation, verify Elastic/Splunk/Sentinel SIEM ingestion, and complete Site Acceptance Testing (SAT).',
    fidicMilestone: 'Provisional Acceptance Certificate (PAC / Take-Over)',
    consoleModule: 'red_team',
    consoleLabel: 'Red Team & TLPT Ops',
    handoffOutput: 'Signed SAT & PAC Certificates, Clean TLPT Report & Verified SIEM Pipeline',
    gates: [
      {
        id: 'g5_1',
        code: 'COM-01',
        label: 'End-to-End HA Failover & BGP/RPKI Convergence Load Test (<50ms)',
        deliverable: 'Site Acceptance Test (SAT) Telemetry Proof',
        standard: 'RFC 6811 / Six Sigma Cpk ≥ 1.67',
        defaultVerified: true,
      },
      {
        id: 'g5_2',
        code: 'COM-02',
        label: 'Pre-Production Red Team / DORA TLPT Adversary Emulation Passed',
        deliverable: 'Purple-Team Remediation & Zero-Critical-Finding Sign-Off',
        standard: 'EU DORA Art. 26 / TIBER-EU',
        defaultVerified: true,
      },
      {
        id: 'g5_3',
        code: 'COM-03',
        label: 'SIEM / XDR Ingestion & ANSSI / Atempo Clean-Room WORM Restore Verified',
        deliverable: 'ECS/HEC/ASIM Proof, Non-AD-Joined Atempo Tina/Miria Vault & AD Forest RTO Drill',
        standard: 'ANSSI SecNumCloud 3.2 / DORA Art. 12 / SOC 2 CC7.2',
        defaultVerified: true,
      },
      {
        id: 'g5_4',
        code: 'COM-04',
        label: 'Provisional Acceptance Certificate (PAC) Issued to EPC Consortium',
        deliverable: 'Counter-Signed PAC & Defect Liability Period Start',
        standard: 'FIDIC Clause 10 Taking-Over',
        defaultVerified: false,
      },
    ],
  },
  {
    id: 'operations_xdr',
    phaseNumber: 6,
    shortLabel: '6. O&M + XDR',
    title: 'Sovereign Handover, 24/7 XDR Operations & Autonomous SOAR',
    pillar: 'Operations',
    accentHex: '#10b981',
    accentTextClass: 'text-emerald-400',
    summary:
      'Operate the commissioned facility under 24/7 AegisCore XDR monitoring, automated ASN/BGP carrier defense, JIT PAM access, and Six Sigma SLA governance.',
    fidicMilestone: 'Defect Notification Period (DNP) & Operational SLA Run',
    consoleModule: 'soar',
    consoleLabel: 'AI SOAR Playbooks',
    handoffOutput: 'Live 24/7 SOC Telemetry, Monthly SLA Scorecards & Runbook Handover',
    gates: [
      {
        id: 'g6_1',
        code: 'OPS-01',
        label: '24/7 MDR/XDR Sensor Heartbeat & Autonomous Containment Active',
        deliverable: 'Live MTTD / MTTR Operational Dashboard',
        standard: 'NIST CSF 2.0 DE.CM / RS.MA',
        defaultVerified: true,
      },
      {
        id: 'g6_2',
        code: 'OPS-02',
        label: 'FIDO2 Phishing-Resistant MFA & Zero-Standing-Privilege PAM Enforced',
        deliverable: 'JIT Access Audit & Break-Glass Ledger',
        standard: 'NIST SP 800-207 ZTA',
        defaultVerified: true,
      },
      {
        id: 'g6_3',
        code: 'OPS-03',
        label: 'Automated ASN/BGP Origin Sweep & CISA KEV ≤14-Day Patch Cadence',
        deliverable: 'Weekly Vulnerability & Routing Hygiene Report',
        standard: 'NIS2 Art. 21(2)(e) / Cyber Essentials+',
        defaultVerified: true,
      },
      {
        id: 'g6_4',
        code: 'OPS-04',
        label: 'Operator Training & Shift-Handover Runbooks Certified',
        deliverable: 'Certified SOC & Site Engineering Roster',
        standard: 'ISO 27001 A.6.3 / ITIL v4',
        defaultVerified: true,
      },
    ],
  },
  {
    id: 'continuous_assurance',
    phaseNumber: 7,
    shortLabel: '7. Assurance',
    title: 'Continuous Control Monitoring (CCM), Audits & Cyber Insurance',
    pillar: 'Assurance',
    accentHex: '#34d399',
    accentTextClass: 'text-emerald-300',
    summary:
      'Continuously prove operational resilience to regulators, lenders, and tier-1 cyber insurers (Chubb, Beazley, AXA XL, Coalition, Munich Re) with cryptographic chains of custody.',
    fidicMilestone: 'Final Acceptance Certificate (FAC) & Annual Policy Renewal',
    consoleModule: 'cyber_insurance',
    consoleLabel: 'Cyber Insurance Hub',
    handoffOutput: 'SHA-256 Underwriting Evidence Binder, DORA/NIS2 Filings & FAC Sign-Off',
    gates: [
      {
        id: 'g7_1',
        code: 'ASR-01',
        label: 'Zero Attestation-Gap CCM Verification Across 7 Insurance Controls',
        deliverable: 'SHA-256 Sealed Broker Underwriting Binder (.json)',
        standard: 'Chubb / Beazley / Coalition Standards',
        defaultVerified: true,
      },
      {
        id: 'g7_2',
        code: 'ASR-02',
        label: 'Unified Multi-Framework Evidence (NIST 2.0, ISO 27001, SOC 2, DORA, NIS2)',
        deliverable: 'Cross-Framework Audit Evidence Locker',
        standard: 'NIST CSF 2.0 / EU DORA / ISO 27001',
        defaultVerified: true,
      },
      {
        id: 'g7_3',
        code: 'ASR-03',
        label: 'Ed25519 Forensic Chain-of-Custody & LMA5567 War-Exclusion Readiness',
        deliverable: 'Judicially Admissible Forensic Vault',
        standard: 'ISO 27037 / eIDAS / LMA5567',
        defaultVerified: true,
      },
      {
        id: 'g7_4',
        code: 'ASR-04',
        label: 'Final Acceptance Certificate (FAC) & Retention Bond Release',
        deliverable: 'Signed FAC & Lender Covenant Compliance Notice',
        standard: 'FIDIC Clause 11.9',
        defaultVerified: true,
      },
    ],
  },
  {
    id: 'circular_decommissioning',
    phaseNumber: 8,
    shortLabel: '8. Circular Loop',
    title: 'Lifecycle Refresh, ESG Repowering & Secure Decommissioning → Phase 1',
    pillar: 'Circularity',
    accentHex: '#2dd4bf',
    accentTextClass: 'text-teal-400',
    summary:
      'Close the full EPC circle: forecast hardware EOL/EOS, execute NIST SP 800-88 cryptographic sanitization, recover WEEE materials, and feed lessons learned back into Phase 1 next-gen engineering.',
    fidicMilestone: 'Circular Repowering & Next-Cycle FEL-1 Handoff',
    consoleModule: 'green_dc',
    consoleLabel: 'Green DC & Lifecycle',
    handoffOutput: 'NIST SP 800-88 Destruction Certificates, Scope-3 ESG Ledger & Next-Gen FEL-1 Brief',
    gates: [
      {
        id: 'g8_1',
        code: 'CIR-01',
        label: '18-Month Hardware EOL / EOS & Firmware Support Horizon Forecasted',
        deliverable: 'Rolling Refresh CAPEX & Migration Plan',
        standard: 'ISO 55001 Asset Management',
        defaultVerified: true,
      },
      {
        id: 'g8_2',
        code: 'CIR-02',
        label: 'Cryptographic Media Sanitization & HSM Key Zeroization Protocol',
        deliverable: 'Signed Certificates of Sanitization / Destruction',
        standard: 'NIST SP 800-88 Rev. 1 / FIPS 140-3',
        defaultVerified: true,
      },
      {
        id: 'g8_3',
        code: 'CIR-03',
        label: 'WEEE Hardware Refurbishment, Material Recovery & PUE Optimization',
        deliverable: 'Audited Circularity & Scope-3 Carbon Credit Ledger',
        standard: 'EU WEEE / CSRD / EN 50600-4',
        defaultVerified: true,
      },
      {
        id: 'g8_4',
        code: 'CIR-04',
        label: 'Closed-Loop Post-Implementation Telemetry Fed Back to Phase 1 FEL-1',
        deliverable: 'Next-Generation Architecture & Capacity Feedback Pack',
        standard: 'Six Sigma DMAIC Continuous Loop',
        defaultVerified: false,
      },
    ],
  },
];

const EPC_PROGRAM_TEMPLATES: EpcProgramTemplate[] = [
  {
    id: 'gigawatt_waterless_ai_dc',
    name: '1 GW Waterless Sovereign AI Campus (Zero-WUE Turnkey EPC · Concept/FEL-1)',
    sector: 'Hyperscale AI Factory (Oracle OCI · Microsoft Azure/Bleu · Google S3NS · EU Cloud)',
    contractModel: 'Phased FIDIC Silver Book Turnkey EPC (100 MW Modular Skids -> 1 GW Purpose-Built Campus)',
    capexUsdMillions: 8500,
    cyberScopePct: 9,
    durationMonths: 48,
    targetInsuranceTowerM: 250,
    targetPue: '1.12 · WUE 0.00 L/kWh (Closed-Loop Dielectric Immersion & Dry Coolers — Zero Water)',
    circularRecoveryTargetPct: 94,
    primaryStandards: ['EN 50600', 'Uptime Tier IV', 'SecNumCloud 3.2', 'NIST FIPS 203–206', 'ETSI QKD 014', 'EU DORA / NIS2'],
    description:
      'Project-Owner concept & FEL-1/2 turnkey masterplan for a 1 GW waterless AI campus using closed-loop dry heat-rejection and dielectric immersion (zero potable water consumption), phased from rapid containerized 100 MW blocks into permanent multi-hall buildings engineered for Oracle OCI Dedicated Region/Alloy, Microsoft Azure/Bleu, and Google Cloud/S3NS anchor tenants.',
    boqHighlights: [
      {
        item: 'Waterless Closed-Loop Dry Coolers & Two-Phase Dielectric Immersion Pods (WUE 0.00 L/kWh)',
        quantity: '10 x 100 MW Power/Cooling Blocks',
        warrantyPosture: 'Turnkey EPC Performance Guarantee (Zero Municipal Water Draw)',
      },
      {
        item: '400 kV / 225 kV Grid Interconnect Substation + Prefabricated Containerized Phase-1 Power Skids',
        quantity: '1,000 MW Dual-Redundant Feed',
        warrantyPosture: 'FEL-1/2 Land, Power & Financing Gate Tracked',
      },
      {
        item: 'Multi-OS Firewalls + Open-Source HSM (Nitrokey NetHSM / CrypTech) + PQC (FIPS 203–206) & ETSI QKD 014 Optical Backbone',
        quantity: '160 HA Pairs + 16 QKD KME Nodes',
        warrantyPosture: 'Tri-Hyperscaler (Oracle / Microsoft / Google) & SecNumCloud Ready',
      },
    ],
  },
  {
    id: 'sovereign_ai_dc',
    name: 'Sovereign Tier-IV AI & Cyber Datacenter (50 MW)',
    sector: 'Sovereign Cloud & Hyperscale Infrastructure',
    contractModel: 'FIDIC Silver Book (Lump-Sum Turnkey EPC + 5-Yr O&M)',
    capexUsdMillions: 480,
    cyberScopePct: 14,
    durationMonths: 24,
    targetInsuranceTowerM: 100,
    targetPue: '1.16 (Direct Liquid Cooling)',
    circularRecoveryTargetPct: 92,
    primaryStandards: ['EN 50600', 'SecNumCloud', 'EU DORA', 'NIS2', 'ISO 27001'],
    description:
      'End-to-end delivery of a sovereign European AI & critical-workload campus featuring dual-diverse dark fiber, OpenStack/NSX-T EVPN-VXLAN fabrics, Open-Source HSM (NetHSM / CrypTech) enclaves, and 24/7 AegisCore XDR operations.',
    boqHighlights: [
      { item: 'Multi-OS Perimeter & Spine-Leaf Firewalls (OpenBSD/Linux/NSX-T)', quantity: '48 HA Pairs', warrantyPosture: '5-Yr OEM + Zero-Void TAP' },
      { item: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) & Eviden Trustway Proteccio (PQC / ANSSI Qualified)', quantity: '8 FIPS 140-3 Nodes', warrantyPosture: 'Dual-Custody HSM Care' },
      { item: 'Atempo Tina/Miria/Lina + SecNumCloud 3.2 WORM & Offline LTO-9 Vault', quantity: '2 Sovereign Vaults + LTO-9', warrantyPosture: 'ANSSI 3-2-1-1-0 Non-AD' },
    ],
  },
  {
    id: 'subsea_telecom_5g',
    name: 'Subsea Fiber Landing Station & 5G SA Carrier Core',
    sector: 'Telecom Carrier & Transatlantic Connectivity',
    contractModel: 'FIDIC Yellow Book (Design-Build EPC + Carrier SLA)',
    capexUsdMillions: 215,
    cyberScopePct: 18,
    durationMonths: 18,
    targetInsuranceTowerM: 50,
    targetPue: '1.22 (Coastal Free-Air + Heat Recovery)',
    circularRecoveryTargetPct: 89,
    primaryStandards: ['3GPP SECAM', 'GSMA NESAS', 'NIS2', 'RFC 6811 RPKI', 'ETSI LI'],
    description:
      'Full-circle turnkey build of a cable landing station and 5G Standalone signaling core with automated RPKI/BGP hijack rejection, SEPP/GTP-U firewalls, and lawful-intercept audit vaults.',
    boqHighlights: [
      { item: 'Carrier-Grade BGP/FlowSpec Border Routers & RPKI Validators', quantity: '16 Carrier Nodes', warrantyPosture: '24/7 NBD OEM Support' },
      { item: '5G SA SEPP, Diameter & GTP-U Signaling Firewalls', quantity: '12 Active-Active', warrantyPosture: 'Zero-Void Warranty Envelope' },
      { item: 'Stratum-1 GNSS Holdover CSAC Timing & Optical TAP Matrix', quantity: '6 Redundant Shelves', warrantyPosture: '7-Yr Telco Lifecycle' },
    ],
  },
  {
    id: 'energy_grid_smr',
    name: 'Critical Energy Grid & Nuclear SMR OT/ICS Substation',
    sector: 'Energy, Utilities & Sovereign Power Generation',
    contractModel: 'EPCM + Sovereign Cyber Wrap (ECA / Multilateral Backed)',
    capexUsdMillions: 640,
    cyberScopePct: 11,
    durationMonths: 36,
    targetInsuranceTowerM: 100,
    targetPue: '1.19 (Industrial Substation Control)',
    circularRecoveryTargetPct: 94,
    primaryStandards: ['IEC 62443-3-3', 'NERC CIP', 'EU NIS2', 'ANSSI LPM', 'ISO 27019'],
    description:
      'Air-gapped Purdue Level 0–3 substation automation and telemetry corridor using unidirectional optical diodes, passive OEM-warranty-safe SCADA monitoring, and PQC-wrapped dispatch control.',
    boqHighlights: [
      { item: 'Unidirectional Hardware Optical OT/IT Data Diodes', quantity: '24 Dual-Redundant', warrantyPosture: '10-Yr Industrial Warranty' },
      { item: 'Ruggedized DIN-Rail Industrial Firewalls & Passive SPAN Sensors', quantity: '96 Substation Units', warrantyPosture: 'Zero-Void SCADA Compliance' },
      { item: 'Atempo Tina/Miria WORM Historian Backup & Air-Gapped LTO-9 Recovery Vault', quantity: '4 Sovereign Vaults', warrantyPosture: 'ANSSI Clean-Room Verified' },
    ],
  },
  {
    id: 'maritime_port_corridor',
    name: 'Smart Maritime Port & Autonomous Logistics Corridor',
    sector: 'Maritime Infrastructure & Trade Finance Assets',
    contractModel: 'PPP / Concession Turnkey EPC (DFI / Project Finance)',
    capexUsdMillions: 310,
    cyberScopePct: 13,
    durationMonths: 22,
    targetInsuranceTowerM: 50,
    targetPue: '1.24 (Shore-Power Microgrid)',
    circularRecoveryTargetPct: 90,
    primaryStandards: ['IMO MSC-FAL.1', 'ISPS Code', 'EU NIS2', 'ISO 28000', 'NIST CSF 2.0'],
    description:
      'Turnkey digital terminal integrating automated crane OT networks, AIS/GNSS anti-spoofing sensors, private 5G pier enclaves, and lender-grade cyber-bankability telemetry.',
    boqHighlights: [
      { item: 'Private 5G / Wi-Fi 7 Zero-Trust Pier Gateways (ZTNA)', quantity: '36 Rugged Nodes', warrantyPosture: 'Marine IP67 5-Yr OEM' },
      { item: 'AIS / GNSS Spoofing Detection & Maritime ECDIS Integrity Gate', quantity: '8 Terminal Clusters', warrantyPosture: 'IMO Certified Baseline' },
      { item: 'Unified SIEM/XDR & Customs Trade-Finance Evidence Vault', quantity: '2 Geo-Redundant', warrantyPosture: '24/7 MDR + CoC Sealed' },
    ],
  },
];

const FIDIC_MILESTONES = [
  {
    code: 'M1',
    stage: 'Advance Payment & FEL-2 Bankability Lock',
    phaseRef: 'Phase 1',
    payoutPct: 10,
    trigger: 'Execution of EPC Contract, Advance Payment Guarantee (APG), and Sovereign TARA Sign-Off.',
    cyberCovenant: 'Pre-Underwriting Cyber Insurance Term Sheet approved by Lender Technical Advisor (LTA).',
  },
  {
    code: 'M2',
    stage: 'Issued-for-Construction (IFC) HLD / LLD Freeze',
    phaseRef: 'Phase 2',
    payoutPct: 15,
    trigger: 'Owner & Independent Engineer approval of 6-Tier PQC & QKD HLD/LLD, VXLAN/GENEVE fabric, and Zero-WUE cooling specs.',
    cyberCovenant: 'Zero-Void Legacy OEM Warranty integration envelope signed off.',
  },
  {
    code: 'M3',
    stage: 'Major Equipment Delivery & SBOM / TPM Clearance',
    phaseRef: 'Phase 3',
    payoutPct: 25,
    trigger: 'Delivery to site of firewalls, HSMs, racks, and diodes with verified CycloneDX SBOM & TPM hashes.',
    cyberCovenant: '0 Critical CISA KEV vulnerabilities at intake; manufacturer SHA-256 matched.',
  },
  {
    code: 'M4',
    stage: 'Mechanical Completion & Witnessed FAT Sign-Off',
    phaseRef: 'Phase 4',
    payoutPct: 20,
    trigger: 'Physical installation, dual-path fiber OTDR certification, and witnessed Factory Acceptance Test.',
    cyberCovenant: 'FIPS 140-3 HSM ceremony & HA CARP/VRRP failover baseline documented.',
  },
  {
    code: 'M5',
    stage: 'Site Acceptance (SAT), TLPT & Provisional Acceptance (PAC)',
    phaseRef: 'Phase 5',
    payoutPct: 20,
    trigger: 'Full load failover, clean DORA TLPT Red-Team sign-off, and SIEM/WORM backup validation.',
    cyberCovenant: 'All 7 Cyber Insurance underwriting controls verified live via AegisCore CCM.',
  },
  {
    code: 'M6',
    stage: 'Final Acceptance (FAC) & Circular Refresh Reserve',
    phaseRef: 'Phase 7–8',
    payoutPct: 10,
    trigger: '12-month Defect Notification Period (DNP) completed with ≥99.99% uptime and audited CCM binder.',
    cyberCovenant: 'NIST SP 800-88 decommissioning protocol & circular refresh reserve funded.',
  },
];

async function computeSha256Hex(payload: string): Promise<string> {
  if (typeof window !== 'undefined' && window.crypto?.subtle) {
    const encoded = new TextEncoder().encode(payload);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', encoded);
    return Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'sha256-offline-fallback-digest';
}

function triggerFileDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

function polarToCartesian(cx: number, cy: number, radius: number, angleDeg: number) {
  const rad = ((angleDeg - 90) * Math.PI) / 180;
  return {
    x: cx + radius * Math.cos(rad),
    y: cy + radius * Math.sin(rad),
  };
}

function describeRingArc(
  cx: number,
  cy: number,
  innerR: number,
  outerR: number,
  startDeg: number,
  endDeg: number
): string {
  const outerStart = polarToCartesian(cx, cy, outerR, startDeg);
  const outerEnd = polarToCartesian(cx, cy, outerR, endDeg);
  const innerEnd = polarToCartesian(cx, cy, innerR, endDeg);
  const innerStart = polarToCartesian(cx, cy, innerR, startDeg);
  const largeArc = endDeg - startDeg > 180 ? 1 : 0;

  return [
    `M ${outerStart.x.toFixed(2)} ${outerStart.y.toFixed(2)}`,
    `A ${outerR} ${outerR} 0 ${largeArc} 1 ${outerEnd.x.toFixed(2)} ${outerEnd.y.toFixed(2)}`,
    `L ${innerEnd.x.toFixed(2)} ${innerEnd.y.toFixed(2)}`,
    `A ${innerR} ${innerR} 0 ${largeArc} 0 ${innerStart.x.toFixed(2)} ${innerStart.y.toFixed(2)}`,
    'Z',
  ].join(' ');
}

export const FullCircleEpcHub: React.FC<FullCircleEpcHubProps> = ({
  firewalls,
  edrSensors,
  lifecycleAssets,
  onNavigateTab,
}) => {
  const [activeView, setActiveView] = useState<EpcWorkspaceView>('wheel');
  const [selectedPhaseId, setSelectedPhaseId] = useState<string>(EPC_PHASES[0].id);
  const [selectedProgramId, setSelectedProgramId] = useState<string>(EPC_PROGRAM_TEMPLATES[0].id);
  const [exportBanner, setExportBanner] = useState<string | null>(null);

  // Interactive Stage-Gate completion map
  const [gateState, setGateState] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    EPC_PHASES.forEach((phase) => {
      phase.gates.forEach((g) => {
        initial[g.id] = g.defaultVerified;
      });
    });
    return initial;
  });

  const selectedProgram = useMemo(
    () =>
      EPC_PROGRAM_TEMPLATES.find((p) => p.id === selectedProgramId) ?? EPC_PROGRAM_TEMPLATES[0],
    [selectedProgramId]
  );

  const selectedPhase = useMemo(
    () => EPC_PHASES.find((p) => p.id === selectedPhaseId) ?? EPC_PHASES[0],
    [selectedPhaseId]
  );

  // Compute live AegisCore fleet metrics injected into EPC commissioning & O&M context
  const liveFleetSummary = useMemo(() => {
    const fwEnforcing = firewalls.filter((f) => f.status === 'enforcing').length;
    const edrOnline = edrSensors.filter((s) => s.status === 'online').length;
    const assetsCompliant = lifecycleAssets.filter((a) => a.patchCompliance === 'COMPLIANT').length;
    const eolWarningCount = lifecycleAssets.filter((a) => a.daysUntilEol <= 365).length;
    return {
      fwTotal: firewalls.length,
      fwEnforcing,
      edrTotal: edrSensors.length,
      edrOnline,
      assetsTotal: lifecycleAssets.length,
      assetsCompliant,
      eolWarningCount,
    };
  }, [firewalls, edrSensors, lifecycleAssets]);

  // Phase completion percentages & overall 360-degree circle readiness
  const phaseStats = useMemo(() => {
    let totalGates = 0;
    let verifiedGates = 0;
    const perPhase: Record<string, { verified: number; total: number; pct: number }> = {};

    EPC_PHASES.forEach((phase) => {
      const total = phase.gates.length;
      const verified = phase.gates.filter((g) => gateState[g.id]).length;
      totalGates += total;
      verifiedGates += verified;
      perPhase[phase.id] = {
        verified,
        total,
        pct: Math.round((verified / total) * 100),
      };
    });

    return {
      totalGates,
      verifiedGates,
      overallPct: Math.round((verifiedGates / totalGates) * 100),
      perPhase,
      completedPhasesCount: EPC_PHASES.filter((p) => perPhase[p.id].pct === 100).length,
    };
  }, [gateState]);

  const cyberCapexM = useMemo(
    () => Math.round((selectedProgram.capexUsdMillions * selectedProgram.cyberScopePct) / 100),
    [selectedProgram]
  );

  const toggleGate = (gateId: string) => {
    setGateState((prev) => ({ ...prev, [gateId]: !prev[gateId] }));
  };

  const handleMarkAllPhaseGates = (phase: EpcCirclePhase, value: boolean) => {
    setGateState((prev) => {
      const next = { ...prev };
      phase.gates.forEach((g) => {
        next[g.id] = value;
      });
      return next;
    });
  };

  const handleResetAllGates = () => {
    const initial: Record<string, boolean> = {};
    EPC_PHASES.forEach((phase) => {
      phase.gates.forEach((g) => {
        initial[g.id] = g.defaultVerified;
      });
    });
    setGateState(initial);
  };

  const handleExportMasterDossierJson = async () => {
    const generatedAtUtc = new Date().toISOString();
    const corePayload = {
      schema: 'aegiscore.full_circle_epc_dossier.v1',
      generated_at_utc: generatedAtUtc,
      epc_program: {
        name: selectedProgram.name,
        sector: selectedProgram.sector,
        contract_model: selectedProgram.contractModel,
        total_capex_usd_millions: selectedProgram.capexUsdMillions,
        cyber_assurance_scope_usd_millions: cyberCapexM,
        duration_months: selectedProgram.durationMonths,
        target_cyber_insurance_tower_usd_millions: selectedProgram.targetInsuranceTowerM,
        target_pue: selectedProgram.targetPue,
        circular_material_recovery_target_pct: selectedProgram.circularRecoveryTargetPct,
      },
      full_circle_readiness: {
        overall_completion_pct: phaseStats.overallPct,
        verified_gates: phaseStats.verifiedGates,
        total_gates: phaseStats.totalGates,
        completed_phases: phaseStats.completedPhasesCount,
        total_phases: EPC_PHASES.length,
      },
      live_operational_telemetry: liveFleetSummary,
      epc_lifecycle_phases: EPC_PHASES.map((phase) => ({
        phase_number: phase.phaseNumber,
        id: phase.id,
        title: phase.title,
        pillar: phase.pillar,
        fidic_milestone: phase.fidicMilestone,
        completion_pct: phaseStats.perPhase[phase.id].pct,
        handoff_output: phase.handoffOutput,
        gates: phase.gates.map((g) => ({
          code: g.code,
          label: g.label,
          deliverable: g.deliverable,
          standard: g.standard,
          status: gateState[g.id] ? 'VERIFIED' : 'PENDING',
        })),
      })),
      fidic_payment_milestones: FIDIC_MILESTONES.map((m) => ({
        ...m,
        estimated_tranche_usd_millions: Number(
          ((selectedProgram.capexUsdMillions * m.payoutPct) / 100).toFixed(1)
        ),
      })),
    };

    const sha256 = await computeSha256Hex(JSON.stringify(corePayload));
    const sealed = {
      ...corePayload,
      cryptographic_integrity: {
        algorithm: 'SHA-256',
        digest: sha256,
        issuer: 'AegisCore Full-Circle EPC Governance Engine',
      },
    };

    const filename = `aegiscore_full_circle_epc_${selectedProgram.id}_${generatedAtUtc.slice(0, 10)}.json`;
    triggerFileDownload(filename, JSON.stringify(sealed, null, 2), 'application/json');
    setExportBanner(`Exported SHA-256 sealed Full-Circle EPC Dossier (${filename})`);
  };

  const handleExportTurnkeyCharterMd = () => {
    const dateStr = new Date().toISOString().slice(0, 10);
    const md = [
      `# AegisCore Full-Circle EPC Turnkey Charter (${dateStr})`,
      '',
      `## Selected Program: ${selectedProgram.name}`,
      `- **Sector:** ${selectedProgram.sector}`,
      `- **Contracting Model:** ${selectedProgram.contractModel}`,
      `- **Total Program CAPEX:** $${selectedProgram.capexUsdMillions}M USD (Cyber & Assurance Scope: $${cyberCapexM}M / ${selectedProgram.cyberScopePct}%)`,
      `- **Delivery Horizon:** ${selectedProgram.durationMonths} Months · Target Cyber Insurance Tower: $${selectedProgram.targetInsuranceTowerM}M`,
      `- **Circularity & ESG Targets:** PUE ${selectedProgram.targetPue} · Hardware/WEEE Circular Recovery ${selectedProgram.circularRecoveryTargetPct}%`,
      `- **Live 360° Gate Completion:** ${phaseStats.overallPct}% (${phaseStats.verifiedGates}/${phaseStats.totalGates} stage gates verified)`,
      '',
      '## 8-Phase Closed-Loop EPC Lifecycle',
      ...EPC_PHASES.map(
        (p) =>
          `### Phase ${p.phaseNumber}: ${p.title}\n- **Completion:** ${phaseStats.perPhase[p.id].pct}% · **FIDIC Gate:** ${p.fidicMilestone}\n- **Handoff Deliverable:** ${p.handoffOutput}\n${p.gates
            .map((g) => `  - [${gateState[g.id] ? 'x' : ' '}] **${g.code}** ${g.label} (${g.standard})`)
            .join('\n')}`
      ),
      '',
      '## FIDIC Commercial & Cyber-Covenant Milestones',
      ...FIDIC_MILESTONES.map(
        (m) =>
          `- **${m.code} (${m.payoutPct}% / $${((selectedProgram.capexUsdMillions * m.payoutPct) / 100).toFixed(1)}M) — ${m.stage}:** ${m.trigger} *Cyber Covenant:* ${m.cyberCovenant}`
      ),
    ].join('\n');

    const filename = `aegiscore_epc_turnkey_charter_${selectedProgram.id}_${dateStr}.md`;
    triggerFileDownload(filename, md, 'text/markdown');
    setExportBanner(`Exported Executive EPC Turnkey Charter (${filename})`);
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-2 max-w-3xl">
            <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
              Full-Circle EPC · Closed-Loop Turnkey Infrastructure &amp; Cyber Delivery
            </div>
            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 tracking-tight">
              360° Engineering, Procurement, Construction, Operations, Assurance &amp; Circular Refresh
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Unify every phase of sovereign infrastructure delivery in one closed loop—from FEL-1 bankability and HLD/LLD engineering through SBOM-verified procurement, FAT/SAT commissioning, 24/7 XDR operations, tier-1 cyber insurance CCM, and NIST SP 800-88 circular repowering.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleExportMasterDossierJson}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs font-semibold text-cyan-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export EPC Dossier (.json)</span>
            </button>
            <button
              type="button"
              onClick={handleExportTurnkeyCharterMd}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileText className="w-3.5 h-3.5 text-emerald-400" />
              <span>Turnkey Charter (.md)</span>
            </button>
          </div>
        </div>

        {exportBanner && (
          <div className="mt-4 px-3.5 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
              <span className="truncate font-mono">{exportBanner}</span>
            </div>
            <button
              type="button"
              onClick={() => setExportBanner(null)}
              className="text-slate-400 hover:text-slate-200 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* 4 Compact Executive EPC KPIs */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 mt-5 pt-5 border-t border-slate-800">
          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              360° EPC Circle Readiness
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-cyan-300">
                {phaseStats.overallPct}%
              </span>
              <span className="text-xs text-slate-400 tabular-nums">
                {phaseStats.verifiedGates}/{phaseStats.totalGates} gates
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-400 tabular-nums">
              {phaseStats.completedPhasesCount}/{EPC_PHASES.length} phases 100% signed off
            </div>
          </div>

          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Active Turnkey Program
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-slate-100">
                ${selectedProgram.capexUsdMillions}M
              </span>
              <span className="text-xs text-emerald-400 font-mono tabular-nums">
                ${cyberCapexM}M Cyber
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-400 truncate">{selectedProgram.name}</div>
          </div>

          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Live Fleet Commissioning Proof
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-emerald-400">
                {liveFleetSummary.fwEnforcing}/{liveFleetSummary.fwTotal}
              </span>
              <span className="text-xs text-slate-400 tabular-nums">
                FW · {liveFleetSummary.edrOnline}/{liveFleetSummary.edrTotal} EDR
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-400 tabular-nums">
              {liveFleetSummary.assetsCompliant}/{liveFleetSummary.assetsTotal} hardware assets compliant
            </div>
          </div>

          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Circular ESG &amp; Insurability
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-teal-300">
                {selectedProgram.circularRecoveryTargetPct}%
              </span>
              <span className="text-xs text-slate-400 tabular-nums">
                ${selectedProgram.targetInsuranceTowerM}M Cover
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-400">
              WEEE Recovery · PUE {selectedProgram.targetPue.split(' ')[0]}
            </div>
          </div>
        </div>
      </div>

      {/* Segmented View Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-slate-800 pb-3">
        <div className="flex flex-wrap items-center gap-2">
          {(
            [
              { id: 'wheel', label: '360° Full-Circle EPC Wheel', icon: RefreshCw },
              { id: 'programs', label: 'Turnkey Program Blueprints (4)', icon: Building2 },
              { id: 'commercial', label: 'FIDIC Milestones & Warranty', icon: Landmark },
              { id: 'circular_export', label: 'Circular ESG & Decommissioning', icon: Leaf },
            ] as { id: EpcWorkspaceView; label: string; icon: React.ComponentType<{ className?: string }> }[]
          ).map((tab) => {
            const Icon = tab.icon;
            const isActive = activeView === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setActiveView(tab.id)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  isActive
                    ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                    : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        <button
          type="button"
          onClick={handleResetAllGates}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-xs text-slate-400 hover:text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
        >
          <RotateCcw className="w-3.5 h-3.5" />
          <span>Reset Gate Baseline</span>
        </button>
      </div>

      {/* VIEW 1: INTERACTIVE 360° FULL-CIRCLE EPC WHEEL & GATE INSPECTOR */}
      {activeView === 'wheel' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Interactive 360° SVG Ring */}
          <div className="xl:col-span-6 bg-slate-900/90 border border-slate-800 rounded-xl p-5 flex flex-col items-center">
            <div className="w-full flex items-center justify-between gap-2 mb-3">
              <div>
                <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                  Interactive Closed-Loop EPC Lifecycle
                </div>
                <h2 className="text-sm font-bold text-slate-100 mt-0.5">
                  Click Any Segment (Phase 1 → Phase 8 → Phase 1) to Inspect Gates
                </h2>
              </div>
              <span className="text-[11px] font-mono text-slate-400 whitespace-nowrap shrink-0">
                360° Sovereign Loop
              </span>
            </div>

            <div className="w-full max-w-[490px] aspect-square">
              <svg
                viewBox="0 0 500 500"
                className="w-full h-full select-none"
                role="img"
                aria-label="Interactive 360-degree Full-Circle EPC lifecycle diagram covering Feasibility, Engineering, Procurement, Construction, Commissioning, Operations, Assurance, and Circular Refresh"
              >
                <defs>
                  <radialGradient id="epcCenterGlow" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#0f172a" />
                    <stop offset="100%" stopColor="#020617" />
                  </radialGradient>
                </defs>

                {/* Subtle outer orbital guide ring */}
                <circle
                  cx="250"
                  cy="250"
                  r="226"
                  fill="none"
                  stroke="#1e293b"
                  strokeWidth="1.5"
                  strokeDasharray="4 6"
                />

                {/* Clockwise loop indicator ring inside */}
                <circle
                  cx="250"
                  cy="250"
                  r="116"
                  fill="none"
                  stroke="#334155"
                  strokeWidth="1"
                  strokeDasharray="3 5"
                />

                {/* 8 Equal 45-degree EPC Phase Wedges */}
                {EPC_PHASES.map((phase, idx) => {
                  const gapDeg = 3.2;
                  const startDeg = idx * 45 + gapDeg / 2;
                  const endDeg = (idx + 1) * 45 - gapDeg / 2;
                  const midDeg = idx * 45 + 22.5;
                  const isSelected = phase.id === selectedPhase.id;
                  const stat = phaseStats.perPhase[phase.id];

                  const outerRadius = isSelected ? 216 : 206;
                  const innerRadius = 128;
                  const arcPath = describeRingArc(
                    250,
                    250,
                    innerRadius,
                    outerRadius,
                    startDeg,
                    endDeg
                  );

                  // Progress sub-band on inner rim of each wedge
                  const progressEndDeg =
                    startDeg + ((endDeg - startDeg) * Math.max(stat.pct, 4)) / 100;
                  const progressPath = describeRingArc(
                    250,
                    250,
                    innerRadius,
                    innerRadius + 8,
                    startDeg,
                    progressEndDeg
                  );

                  const labelPos = polarToCartesian(250, 250, 171, midDeg);
                  const pctPos = polarToCartesian(250, 250, 152, midDeg);

                  // Small directional chevron between segments at the outer perimeter
                  const arrowPos = polarToCartesian(250, 250, 226, (idx + 1) * 45);

                  return (
                    <g
                      key={phase.id}
                      onClick={() => setSelectedPhaseId(phase.id)}
                      className="cursor-pointer"
                    >
                      <path
                        d={arcPath}
                        fill={isSelected ? `${phase.accentHex}2e` : '#0f172a'}
                        stroke={isSelected ? phase.accentHex : '#334155'}
                        strokeWidth={isSelected ? 2.4 : 1.2}
                        className="transition-all duration-200"
                      />
                      <path d={progressPath} fill={phase.accentHex} opacity={isSelected ? 0.95 : 0.72} />

                      {/* Phase label */}
                      <text
                        x={labelPos.x}
                        y={labelPos.y - 3}
                        textAnchor="middle"
                        dominantBaseline="middle"
                        fill={isSelected ? '#f8fafc' : '#cbd5e1'}
                        fontSize="11"
                        fontWeight={isSelected ? '700' : '600'}
                        fontFamily="ui-sans-serif, system-ui, sans-serif"
                      >
                        {phase.shortLabel}
                      </text>

                      {/* Phase completion % */}
                      <text
                        x={pctPos.x}
                        y={pctPos.y + 11}
                        textAnchor="middle"
                        dominantBaseline="middle"
                        fill={phase.accentHex}
                        fontSize="10"
                        fontWeight="700"
                        fontFamily="ui-monospace, SFMono-Regular, monospace"
                      >
                        {stat.pct}%
                      </text>

                      {/* Orbital node marker closing the loop */}
                      <circle
                        cx={arrowPos.x}
                        cy={arrowPos.y}
                        r={idx === 7 ? 4.5 : 3}
                        fill={idx === 7 ? '#2dd4bf' : '#475569'}
                      />
                    </g>
                  );
                })}

                {/* Center Sovereign Governance Core */}
                <circle
                  cx="250"
                  cy="250"
                  r="106"
                  fill="url(#epcCenterGlow)"
                  stroke="#334155"
                  strokeWidth="1.5"
                />
                <circle
                  cx="250"
                  cy="250"
                  r="96"
                  fill="none"
                  stroke={selectedPhase.accentHex}
                  strokeOpacity="0.45"
                  strokeWidth="1.5"
                />

                <text
                  x="250"
                  y="214"
                  textAnchor="middle"
                  fill="#94a3b8"
                  fontSize="9.5"
                  fontWeight="600"
                  letterSpacing="1.2"
                  fontFamily="ui-monospace, SFMono-Regular, monospace"
                >
                  AEGISCORE EPC CORE
                </text>
                <text
                  x="250"
                  y="246"
                  textAnchor="middle"
                  fill="#f8fafc"
                  fontSize="30"
                  fontWeight="800"
                  fontFamily="ui-monospace, SFMono-Regular, monospace"
                >
                  {phaseStats.overallPct}%
                </text>
                <text
                  x="250"
                  y="269"
                  textAnchor="middle"
                  fill={selectedPhase.accentHex}
                  fontSize="11"
                  fontWeight="700"
                  fontFamily="ui-sans-serif, system-ui, sans-serif"
                >
                  Phase {selectedPhase.phaseNumber} · {selectedPhase.pillar}
                </text>
                <text
                  x="250"
                  y="289"
                  textAnchor="middle"
                  fill="#64748b"
                  fontSize="9.5"
                  fontFamily="ui-monospace, SFMono-Regular, monospace"
                >
                  8→1 CLOSED LOOP
                </text>
              </svg>
            </div>

            {/* Quick Phase Stepper Strip */}
            <div className="w-full grid grid-cols-4 sm:grid-cols-8 gap-1.5 mt-3 pt-3 border-t border-slate-800">
              {EPC_PHASES.map((phase) => {
                const isSelected = phase.id === selectedPhase.id;
                const stat = phaseStats.perPhase[phase.id];
                return (
                  <button
                    key={phase.id}
                    type="button"
                    onClick={() => setSelectedPhaseId(phase.id)}
                    className={`px-1.5 py-1.5 rounded-md border text-center transition-colors cursor-pointer ${
                      isSelected
                        ? 'bg-slate-800 border-cyan-500/50 text-slate-100'
                        : 'bg-slate-950/60 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <div className="text-[10px] font-mono font-bold">P{phase.phaseNumber}</div>
                    <div
                      className="text-[10px] font-mono tabular-nums"
                      style={{ color: phase.accentHex }}
                    >
                      {stat.pct}%
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Right Panel: Selected Phase Stage-Gate Inspector */}
          <div className="xl:col-span-6 bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-4 border-b border-slate-800">
              <div className="space-y-1">
                <div className="flex items-center gap-2 text-xs font-mono">
                  <span style={{ color: selectedPhase.accentHex }} className="font-bold">
                    PHASE 0{selectedPhase.phaseNumber} / 08
                  </span>
                  <span className="text-slate-600">·</span>
                  <span className="text-slate-400 uppercase">{selectedPhase.pillar}</span>
                </div>
                <h3 className="text-base sm:text-lg font-bold text-slate-100">
                  {selectedPhase.title}
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">{selectedPhase.summary}</p>
              </div>

              {onNavigateTab && (
                <button
                  type="button"
                  onClick={() => onNavigateTab(selectedPhase.consoleModule)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-100 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                >
                  <span>{selectedPhase.consoleLabel}</span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
                </button>
              )}
            </div>

            {/* Phase Metadata Strip */}
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-950/75 border border-slate-800">
                <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                  FIDIC Contractual Gate
                </div>
                <div className="mt-1 font-semibold text-slate-200">
                  {selectedPhase.fidicMilestone}
                </div>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-950/75 border border-slate-800">
                <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                  Handoff to Next Circle Phase
                </div>
                <div className="mt-1 font-semibold text-emerald-300">
                  {selectedPhase.handoffOutput}
                </div>
              </div>
            </div>

            {/* Interactive Stage-Gate Verification Checklist */}
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-mono uppercase tracking-wider text-slate-400">
                  Stage-Gate Sign-Off Checklist (
                  {phaseStats.perPhase[selectedPhase.id].verified}/
                  {phaseStats.perPhase[selectedPhase.id].total} Verified)
                </div>
                <div className="flex items-center gap-2">
                  <button
                    type="button"
                    onClick={() => handleMarkAllPhaseGates(selectedPhase, true)}
                    className="text-[11px] font-semibold text-emerald-400 hover:text-emerald-300 whitespace-nowrap cursor-pointer"
                  >
                    Approve All
                  </button>
                  <span className="text-slate-700">|</span>
                  <button
                    type="button"
                    onClick={() => handleMarkAllPhaseGates(selectedPhase, false)}
                    className="text-[11px] font-semibold text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
                  >
                    Clear
                  </button>
                </div>
              </div>

              <div className="space-y-2.5">
                {selectedPhase.gates.map((gate) => {
                  const isVerified = Boolean(gateState[gate.id]);
                  return (
                    <div
                      key={gate.id}
                      onClick={() => toggleGate(gate.id)}
                      className={`p-3.5 rounded-lg border transition-colors cursor-pointer flex items-start justify-between gap-3 ${
                        isVerified
                          ? 'bg-slate-950/75 border-emerald-500/30 hover:border-emerald-500/50'
                          : 'bg-slate-950/75 border-amber-500/35 hover:border-amber-500/55'
                      }`}
                    >
                      <div className="space-y-1 min-w-0">
                        <div className="flex flex-wrap items-center gap-2">
                          <span className="font-mono text-[11px] font-bold text-cyan-400">
                            {gate.code}
                          </span>
                          <span className="text-xs font-semibold text-slate-100">{gate.label}</span>
                        </div>
                        <div className="text-[11px] text-slate-400">
                          Deliverable: <span className="text-slate-300">{gate.deliverable}</span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-500">
                          Standard: {gate.standard}
                        </div>
                      </div>

                      <span
                        className={`text-[11px] font-mono font-bold whitespace-nowrap shrink-0 mt-0.5 ${
                          isVerified ? 'text-emerald-400' : 'text-amber-400'
                        }`}
                      >
                        {isVerified ? 'VERIFIED' : 'PENDING'}
                      </span>
                    </div>
                  );
                })}
              </div>
            </div>

            {/* Next / Previous Phase Navigation */}
            <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-2">
              <button
                type="button"
                onClick={() => {
                  const idx = EPC_PHASES.findIndex((p) => p.id === selectedPhase.id);
                  const prevIdx = (idx - 1 + EPC_PHASES.length) % EPC_PHASES.length;
                  setSelectedPhaseId(EPC_PHASES[prevIdx].id);
                }}
                className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-xs font-medium text-slate-300 transition-colors cursor-pointer"
              >
                ← Previous Phase
              </button>
              <button
                type="button"
                onClick={() => {
                  const idx = EPC_PHASES.findIndex((p) => p.id === selectedPhase.id);
                  const nextIdx = (idx + 1) % EPC_PHASES.length;
                  setSelectedPhaseId(EPC_PHASES[nextIdx].id);
                }}
                className="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs font-semibold text-cyan-200 transition-colors cursor-pointer"
              >
                {selectedPhase.phaseNumber === 8
                  ? 'Close Loop → Phase 1 Feasibility'
                  : `Advance to Phase ${selectedPhase.phaseNumber + 1} →`}
              </button>
            </div>
          </div>
        </div>
      )}

      {/* VIEW 2: TURNKEY EPC PROGRAM BLUEPRINTS */}
      {activeView === 'programs' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {EPC_PROGRAM_TEMPLATES.map((prog) => {
              const isSelected = prog.id === selectedProgram.id;
              return (
                <div
                  key={prog.id}
                  onClick={() => setSelectedProgramId(prog.id)}
                  className={`p-5 rounded-xl border transition-colors cursor-pointer space-y-3 ${
                    isSelected
                      ? 'bg-slate-900 border-cyan-500/50'
                      : 'bg-slate-900/70 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div>
                      <div className="text-[11px] font-mono uppercase tracking-wider text-cyan-400">
                        {prog.sector}
                      </div>
                      <h3 className="text-base font-bold text-slate-100 mt-0.5">{prog.name}</h3>
                    </div>
                    <span
                      className={`text-xs font-mono font-bold whitespace-nowrap shrink-0 ${
                        isSelected ? 'text-emerald-400' : 'text-slate-500'
                      }`}
                    >
                      {isSelected ? 'ACTIVE' : 'SELECT'}
                    </span>
                  </div>

                  <p className="text-xs text-slate-400 leading-relaxed">{prog.description}</p>

                  <div className="grid grid-cols-3 gap-2 pt-3 border-t border-slate-800 text-xs font-mono">
                    <div>
                      <div className="text-[10px] text-slate-500">CAPEX</div>
                      <div className="text-slate-100 font-bold tabular-nums">
                        ${prog.capexUsdMillions}M
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-500">HORIZON</div>
                      <div className="text-slate-100 font-bold tabular-nums">
                        {prog.durationMonths} Mo
                      </div>
                    </div>
                    <div>
                      <div className="text-[10px] text-slate-500">CYBER COVER</div>
                      <div className="text-emerald-400 font-bold tabular-nums">
                        ${prog.targetInsuranceTowerM}M
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>

          {/* Active Program Bill of Quantities & Standards */}
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <div className="text-xs font-mono uppercase tracking-wider text-emerald-400">
                  Selected Turnkey BoQ &amp; Contracting Scope
                </div>
                <h3 className="text-base font-bold text-slate-100 mt-0.5">
                  {selectedProgram.name} — {selectedProgram.contractModel}
                </h3>
              </div>
              <div className="text-xs font-mono text-slate-400">
                Standards: {selectedProgram.primaryStandards.join(' · ')}
              </div>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Critical Infrastructure / Cyber Package</th>
                    <th className="py-3 px-4">Target Quantity</th>
                    <th className="py-3 px-4">Warranty &amp; Supportability Posture</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {selectedProgram.boqHighlights.map((row) => (
                    <tr key={row.item}>
                      <td className="py-3 px-4 font-semibold text-slate-200">{row.item}</td>
                      <td className="py-3 px-4 font-mono text-cyan-300 tabular-nums">
                        {row.quantity}
                      </td>
                      <td className="py-3 px-4 font-mono text-emerald-400">
                        {row.warrantyPosture}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* VIEW 3: FIDIC COMMERCIAL MILESTONES & OEM WARRANTY */}
      {activeView === 'commercial' && (
        <div className="space-y-5">
          <div className="bg-slate-900/90 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                  FIDIC Silver / Yellow Book Payment &amp; Cyber-Covenant Schedule
                </div>
                <h3 className="text-base font-bold text-slate-100 mt-0.5">
                  {selectedProgram.name} (${selectedProgram.capexUsdMillions}M Total CAPEX)
                </h3>
              </div>
              <span className="text-xs font-mono text-emerald-400 tabular-nums">
                100% Milestone-Backed · Cyber-Insurer Verified
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Milestone</th>
                    <th className="py-3 px-4">EPC Phase</th>
                    <th className="py-3 px-4">Tranche</th>
                    <th className="py-3 px-4">Physical / Engineering Trigger</th>
                    <th className="py-3 px-4">Mandatory Cyber &amp; Insurance Covenant</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {FIDIC_MILESTONES.map((m) => {
                    const trancheM = ((selectedProgram.capexUsdMillions * m.payoutPct) / 100).toFixed(1);
                    return (
                      <tr key={m.code} className="hover:bg-slate-800/30">
                        <td className="py-3.5 px-4 align-top">
                          <span className="font-mono font-bold text-cyan-400">{m.code}</span>
                          <div className="font-semibold text-slate-100 mt-0.5">{m.stage}</div>
                        </td>
                        <td className="py-3.5 px-4 align-top font-mono text-slate-400 whitespace-nowrap">
                          {m.phaseRef}
                        </td>
                        <td className="py-3.5 px-4 align-top font-mono whitespace-nowrap tabular-nums">
                          <div className="text-emerald-400 font-bold">${trancheM}M</div>
                          <div className="text-[11px] text-slate-500">{m.payoutPct}% CAPEX</div>
                        </td>
                        <td className="py-3.5 px-4 align-top text-slate-300 max-w-xs">{m.trigger}</td>
                        <td className="py-3.5 px-4 align-top text-emerald-300/95 max-w-xs">
                          {m.cyberCovenant}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="p-5 rounded-xl bg-slate-900/85 border border-slate-800 space-y-2">
              <div className="flex items-center gap-2 font-mono uppercase tracking-wider text-cyan-400">
                <Scale className="w-4 h-4 shrink-0" />
                <span>Performance LDs &amp; Cyber SLA</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                Delay Liquidated Damages (0.1%/day up to 10% cap) paired with mandatory SAT cyber-resilience gates—preventing contractors from handing over unpatched or unmonitored infrastructure.
              </p>
            </div>
            <div className="p-5 rounded-xl bg-slate-900/85 border border-slate-800 space-y-2">
              <div className="flex items-center gap-2 font-mono uppercase tracking-wider text-emerald-400">
                <ShieldCheck className="w-4 h-4 shrink-0" />
                <span>Zero-Void OEM Warranty Wrap</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                Legacy Cisco, Fortinet, SCADA PLC, and Open-Source HSM systems are integrated exclusively via passive optical TAPs and vendor-approved syslog/API collectors so factory warranties remain 100% intact.
              </p>
            </div>
            <div className="p-5 rounded-xl bg-slate-900/85 border border-slate-800 space-y-2">
              <div className="flex items-center gap-2 font-mono uppercase tracking-wider text-amber-400">
                <Clock className="w-4 h-4 shrink-0" />
                <span>CAR / EAR + Cyber Insurance Bridge</span>
              </div>
              <p className="text-slate-300 leading-relaxed">
                Bridges Construction All Risks (CAR) / Erection All Risks (EAR) coverage during Phase 4–5 directly into operational Cyber Insurance (Chubb, Beazley, AXA XL, Munich Re) at PAC Take-Over.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* VIEW 4: CIRCULAR ESG, DECOMMISSIONING & MASTER EXPORT */}
      {activeView === 'circular_export' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          <div className="lg:col-span-7 bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
            <div>
              <div className="text-xs font-mono uppercase tracking-wider text-teal-400">
                Phase 8 → Phase 1 Closed-Loop Sustainability &amp; Secure Decommissioning
              </div>
              <h3 className="text-base font-bold text-slate-100 mt-0.5">
                How AegisCore Closes the Full EPC Circle
              </h3>
              <p className="text-xs text-slate-400 mt-1 leading-relaxed">
                Traditional EPC ends at handover (PAC/FAC). Full-Circle EPC governs the complete 10–15 year asset life through cryptographic decommissioning, hardware recovery, and quantitative telemetry feedback into the next engineering cycle.
              </p>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3.5 text-xs">
              <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[11px] uppercase text-cyan-400">
                  NIST SP 800-88 Crypto-Sanitization
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Automated HSM key zeroization and cryptographic purge of NVMe/HDD media prior to rack de-installation, generating signed destruction certificates for ISO 27001 &amp; GDPR.
                </p>
              </div>
              <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[11px] uppercase text-emerald-400">
                  WEEE Circular Hardware Recovery ({selectedProgram.circularRecoveryTargetPct}%)
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Refurbishes chassis, copper busbars, optical transceivers, and power shelves under EU WEEE &amp; CSRD Scope-3 accounting before smelting precious metals.
                </p>
              </div>
              <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[11px] uppercase text-amber-400">
                  Live EOL / EOS Fleet Radar ({liveFleetSummary.eolWarningCount} Watchlist)
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Tracks remaining days to End-of-Life across all {liveFleetSummary.assetsTotal} managed hardware assets, triggering Phase 3 procurement 18 months ahead of obsolescence.
                </p>
              </div>
              <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
                <div className="font-mono text-[11px] uppercase text-teal-400">
                  Closed-Loop FEL-1 Design Feedback
                </div>
                <p className="text-slate-300 leading-relaxed">
                  Feeds Six Sigma MTTR, PUE ({selectedProgram.targetPue.split(' ')[0]}), and incident telemetry directly back into Phase 1 Feasibility to improve next-generation capital efficiency.
                </p>
              </div>
            </div>

            {onNavigateTab && (
              <div className="flex flex-wrap items-center gap-2.5 pt-2">
                <button
                  type="button"
                  onClick={() => onNavigateTab('lifecycle')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 cursor-pointer"
                >
                  <span>Asset Lifecycle &amp; EOL Tracker</span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigateTab('green_dc')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 cursor-pointer"
                >
                  <span>Green Data Center &amp; ESG</span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-emerald-400" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigateTab('cyber_insurance')}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 cursor-pointer"
                >
                  <span>Cyber Insurance Underwriting</span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-emerald-400" />
                </button>
              </div>
            )}
          </div>

          <div className="lg:col-span-5 bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6 flex flex-col justify-between space-y-5">
            <div className="space-y-4">
              <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                Lender, Board &amp; Consortium Deliverables
              </div>
              <h3 className="text-base font-bold text-slate-100">
                Cryptographically Sealed Full-Circle EPC Artifacts
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Export the complete 8-phase stage-gate verification ledger, selected program CAPEX/BoQ profile, FIDIC milestone covenants, and live AegisCore operational telemetry for independent engineers, ECAs, and cyber underwriters.
              </p>

              <div className="p-4 rounded-lg bg-slate-950/80 border border-slate-800 space-y-2 text-xs font-mono">
                <div className="flex justify-between">
                  <span className="text-slate-500">Program</span>
                  <span className="text-slate-200 truncate max-w-[200px]">{selectedProgram.id}</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">360° Gate Completion</span>
                  <span className="text-cyan-300 tabular-nums">{phaseStats.overallPct}%</span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-500">Seal Algorithm</span>
                  <span className="text-emerald-400">SHA-256 Digest</span>
                </div>
              </div>
            </div>

            <div className="space-y-2.5 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={handleExportMasterDossierJson}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/45 text-xs font-semibold text-cyan-100 transition-colors cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>Download Full-Circle EPC Dossier (.json)</span>
              </button>
              <button
                type="button"
                onClick={handleExportTurnkeyCharterMd}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors cursor-pointer"
              >
                <FileCheck2 className="w-4 h-4 text-emerald-400" />
                <span>Export Executive Turnkey Charter (.md)</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
