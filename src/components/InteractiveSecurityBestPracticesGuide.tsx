import React, { useMemo, useState } from 'react';
import { jsPDF } from 'jspdf';
import autoTable from 'jspdf-autotable';
import {
  ShieldCheck,
  Sparkles,
  CheckSquare,
  Square,
  FileCheck2,
  Download,
  Plus,
  AlertTriangle,
  ArrowRight,
  ChevronDown,
  ChevronUp,
  Copy,
  Check,
  Lock,
  Loader2,
  RotateCcw,
  UserCheck,
  FileSignature,
} from 'lucide-react';
import { AppNavTab } from './TopNav';

type RoleId = 'auditor' | 'soc_operator' | 'ot_engineer' | 'ciso_lead';

interface RoleOption {
  id: RoleId;
  label: string;
  shortLabel: string;
  focus: string;
  defaultScope: string;
}

interface ChecklistItem {
  id: string;
  domain: string;
  title: string;
  priority: 'CRITICAL' | 'HIGH' | 'STANDARD';
  frameworkRef: string;
  bestPracticeDetail: string;
  verificationProcedure: string;
  expectedEvidenceArtifact: string;
  recommendedConsoleModule: AppNavTab;
  completed: boolean;
  auditorNote: string;
  completedAtUtc?: string;
}

interface SignedPdfReceipt {
  sealId: string;
  fileName: string;
  signedAtUtc: string;
  algorithm: string;
  payloadSha256: string;
  signatureHex: string;
  publicKeyFingerprint: string;
  completedCount: number;
  totalCount: number;
}

interface InteractiveSecurityBestPracticesGuideProps {
  onNavigateTab?: (tab: AppNavTab) => void;
}

const ROLE_OPTIONS: RoleOption[] = [
  {
    id: 'auditor',
    label: 'Compliance Auditor (NIS2 / DORA / ANSSI)',
    shortLabel: 'Compliance Auditor',
    focus: 'Cryptographic proof collection, statutory article traceability, signed evidence retention, and hardware attestation.',
    defaultScope:
      'Audit EU NIS2 Art. 21, DORA Art. 17/25/26, ANSSI SecNumCloud 3.2 terrestrial landing points, TPM 2.0 rack firmware SBOMs, and Ed25519 chain-of-custody logs.',
  },
  {
    id: 'soc_operator',
    label: 'SOC Operator & SOAR Responder (L1–L3)',
    shortLabel: 'SOC Operator',
    focus: 'Sub-second containment playbooks, multi-OS firewall rule pushes, ZTNA micro-segmentation, and QKD/PQC tunnel vigilance.',
    defaultScope:
      'Verify SOAR containment playbooks across OpenBSD PF, Linux eBPF/nftables, and PAN-OS; inspect CISA KEV triage, ZTNA nftables rules, and QKD key rotation alerts.',
  },
  {
    id: 'ot_engineer',
    label: 'OT/ICS & Critical Infrastructure Engineer',
    shortLabel: 'OT/ICS Engineer',
    focus: 'Purdue Level 0–2 isolation, unidirectional optical diodes, segregated OT perimeter radar, and subsea/dark-fiber redundancy.',
    defaultScope:
      'Validate IEC 62443 zone separation, unidirectional IT/OT file diode integrity, Equinix Fabric <15ms EU links, and VXLAN/EVPN-BGP dark-fiber tenant isolation.',
  },
  {
    id: 'ciso_lead',
    label: 'CISO & Sovereign Cloud Governance Lead',
    shortLabel: 'CISO / Governance',
    focus: '48h sovereign cloud SLA risk, 90-day hardware warranty lifecycle governance, Monte Carlo risk forecasting, and board reporting.',
    defaultScope:
      'Review 48h predictive SLA breach readiness (Outscale, Scaleway, IONIS), ≤90-day warranty renewals, NIS2 high-risk supply-chain sourcing, and on-prem OpenStack/VCF posture.',
  },
];

const FRAMEWORK_OPTIONS = [
  'NIS2 (EU 2022/2555)',
  'DORA (EU 2022/2554)',
  'ANSSI SecNumCloud 3.2',
  'French LPM (OIV)',
  'NIST FIPS 203–205 & ETSI QKD 014',
  'IEC 62443 OT/ICS',
];

const VALID_CONSOLE_TABS: AppNavTab[] = [
  'overview',
  'soar',
  'firewalls',
  'ztna',
  'hardware_audit',
  'telemetry_matrix',
  'topology',
  'dora_compliance',
  'chain_of_custody',
  'legal_vault',
  'pqc_readiness',
  'zero_day_intel',
  'architecture',
  'edr',
];

function mapConsoleModule(raw: string): AppNavTab {
  const normalized = String(raw || '').toLowerCase().trim();
  if (VALID_CONSOLE_TABS.includes(normalized as AppNavTab)) {
    return normalized as AppNavTab;
  }
  if (normalized.includes('soar') || normalized.includes('playbook')) return 'soar';
  if (normalized.includes('ztna') || normalized.includes('nftables')) return 'ztna';
  if (normalized.includes('hardware') || normalized.includes('sbom') || normalized.includes('tpm')) return 'hardware_audit';
  if (normalized.includes('qkd') || normalized.includes('matrix')) return 'telemetry_matrix';
  if (normalized.includes('subsea') || normalized.includes('fiber') || normalized.includes('topo')) return 'topology';
  if (normalized.includes('dora') || normalized.includes('nis2') || normalized.includes('heatmap')) return 'dora_compliance';
  if (normalized.includes('custody') || normalized.includes('forensic')) return 'chain_of_custody';
  if (normalized.includes('pqc') || normalized.includes('quantum')) return 'pqc_readiness';
  if (normalized.includes('firewall')) return 'firewalls';
  if (normalized.includes('kev') || normalized.includes('zero')) return 'zero_day_intel';
  if (normalized.includes('arch') || normalized.includes('cloud')) return 'architecture';
  return 'overview';
}

function normalizePriority(raw: string): 'CRITICAL' | 'HIGH' | 'STANDARD' {
  const upper = String(raw || '').toUpperCase();
  if (upper.includes('CRIT')) return 'CRITICAL';
  if (upper.includes('HIGH')) return 'HIGH';
  return 'STANDARD';
}

function getBaselineChecklist(roleId: RoleId): {
  title: string;
  executiveGuidance: string;
  roleFocusSummary: string;
  items: ChecklistItem[];
} {
  if (roleId === 'soc_operator') {
    return {
      title: 'SOC Operator & SOAR Autonomous Defense Baseline Checklist',
      executiveGuidance:
        'Operational shift-verification baseline for L1–L3 SOC analysts governing heterogeneous multi-OS firewalls, SOAR automated containment, ZTNA micro-segmentation, and QKD/PQC encrypted links.',
      roleFocusSummary: 'Focused on sub-second threat containment, rule synchronization, and zero-downgrade cryptographic operations.',
      items: [
        {
          id: 'SOC-01',
          domain: 'SOAR Playbook Readiness',
          title: 'Verify Sub-Second Multi-OS Containment Playbook Dry-Run',
          priority: 'CRITICAL',
          frameworkRef: 'DORA Art. 17 · NIS2 Art. 21(2)(b)',
          bestPracticeDetail:
            'Confirm automated SOAR containment playbooks propagate blocklists simultaneously to OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables, and commercial PAN-OS firewalls under 1.2s without rule shadowing.',
          verificationProcedure:
            'Run Sandbox Shadowing validation and execute dry-run quarantine workflow on staging VLAN 999.',
          expectedEvidenceArtifact: 'Signed SOAR dry-run execution trace + rule convergence latency log (< 1.2s).',
          recommendedConsoleModule: 'soar',
          completed: true,
          auditorNote: 'Verified 0.84s convergence across 10 multi-OS perimeter nodes.',
          completedAtUtc: '2026-12-03T08:15:00Z',
        },
        {
          id: 'SOC-02',
          domain: 'ZTNA Micro-Segmentation',
          title: 'Validate Identity-Aware nftables Ingress Rules & PQC Fallback Guard',
          priority: 'CRITICAL',
          frameworkRef: 'ANSSI PQC Phase 2 · NIST FIPS 203',
          bestPracticeDetail:
            'Ensure zero classical RSA/ECC fallback is permitted on ML-KEM-768 / Kyber-1024 inter-site tunnels and all newly synthesized ZTNA micro-segmentation policies enforce least-privilege source identities.',
          verificationProcedure:
            'Inspect ZTNA Management Console tunnel health score and export active nftables ruleset hash.',
          expectedEvidenceArtifact: 'nftables policy snapshot + PQC zero-downgrade verification report.',
          recommendedConsoleModule: 'ztna',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'SOC-03',
          domain: 'QKD Optical Backbone',
          title: 'Inspect ETSI GS QKD 014 Heartbeat & Key Rotation Latency',
          priority: 'HIGH',
          frameworkRef: 'ETSI GS QKD 014 · LPM OIV',
          bestPracticeDetail:
            'Verify live optical QKD heartbeat stability and quantum bit error rate (QBER) across ID Quantique and Toshiba appliances feeding OpenBSD/Linux IPsec gateways.',
          verificationProcedure:
            'Review QKD Quantum Link Status widget in Flow Matrix and trigger manual epoch key rollover verification.',
          expectedEvidenceArtifact: 'QKD heartbeat telemetry log + key rotation latency histogram.',
          recommendedConsoleModule: 'telemetry_matrix',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'SOC-04',
          domain: 'Segregated IT/OT Radar & Ticketing',
          title: 'Triage Segregated IT vs. OT/ICS Perimeter Anomalies & Open SOC Tickets',
          priority: 'HIGH',
          frameworkRef: 'IEC 62443-3-3 · NIS2 Art. 23',
          bestPracticeDetail:
            'Maintain strict separation between enterprise IT alerts and industrial OT/ICS telemetry on 2D/3D topology maps, linking every critical anomaly to an auditable SOC ticket within 15 minutes.',
          verificationProcedure:
            'Audit open SOC tickets in Perimeter Radar and confirm unidirectional OT diode integrity.',
          expectedEvidenceArtifact: 'SOC ticket triage SLA ledger + OT diode health confirmation.',
          recommendedConsoleModule: 'topology',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'SOC-05',
          domain: 'Hardware & Firmware Security',
          title: 'Run Bulk Out-of-Band Firmware Inventory Scan Against Vendor PSIRTs',
          priority: 'HIGH',
          frameworkRef: 'CISA KEV · NIS2 Art. 21(2)(e)',
          bestPracticeDetail:
            'Cross-reference rack-mounted NGFWs, HSMs, and hypervisors against centralized manufacturer firmware databases and verify zero unpatched KEV advisories on edge interfaces.',
          verificationProcedure:
            'Launch Bulk Inventory Scan in Physical Hardware Audit and confirm SHA-256 firmware digests.',
          expectedEvidenceArtifact: 'Bulk OOB Firmware Scan JSON report + auto-patch staging record.',
          recommendedConsoleModule: 'hardware_audit',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'SOC-06',
          domain: 'Sovereign Cloud Continuity',
          title: 'Monitor 48-Hour Predictive Sovereign Cloud SLA Breach Forecasts',
          priority: 'STANDARD',
          frameworkRef: 'DORA Art. 28 · SecNumCloud 3.2',
          bestPracticeDetail:
            'Review predictive telemetry for 3DS OUTSCALE, Scaleway, and IONIS enclaves and pre-stage traffic failover playbooks whenever predicted breach confidence exceeds 80%.',
          verificationProcedure:
            'Check Predictive SLA Breach panel in Command Overview and validate secondary Equinix Fabric path (< 15 ms).',
          expectedEvidenceArtifact: '48h SLA forecast snapshot + Equinix cross-connect latency log.',
          recommendedConsoleModule: 'overview',
          completed: false,
          auditorNote: '',
        },
      ],
    };
  }

  if (roleId === 'ot_engineer') {
    return {
      title: 'OT/ICS & Optical Backbone Hardening Baseline Checklist',
      executiveGuidance:
        'Engineering verification guide for industrial Purdue Level 0–2 enclaves, dark-fiber VXLAN/EVPN-BGP tenant isolation, Equinix Fabric interconnects, and subsea consortium landing points.',
      roleFocusSummary: 'Focused on physical/optical separation, deterministic latency thresholds, and zero remote-takeover exposure.',
      items: [
        {
          id: 'OT-01',
          domain: 'Industrial Boundary',
          title: 'Verify Unidirectional Optical Diode Enforcement (Purdue L2 → L3)',
          priority: 'CRITICAL',
          frameworkRef: 'IEC 62443-3-2 · LPM OIV',
          bestPracticeDetail:
            'Confirm zero inbound TCP/IP control traffic can traverse from enterprise IT into industrial SCADA/PLC zones while outbound telemetry remains cryptographically signed.',
          verificationProcedure:
            'Inspect OT/ICS Perimeter Radar and validate diode packet-direction counters.',
          expectedEvidenceArtifact: 'Optical diode telemetry export + firewall deny-all verification.',
          recommendedConsoleModule: 'topology',
          completed: true,
          auditorNote: 'Zero inbound packets observed over 30-day rolling window.',
          completedAtUtc: '2026-12-03T07:50:00Z',
        },
        {
          id: 'OT-02',
          domain: 'Dark Fiber & Multi-Tenancy',
          title: 'Audit DWDM Dark Fiber Separation & VXLAN/GENEVE EVPN-BGP Paths',
          priority: 'CRITICAL',
          frameworkRef: 'SecNumCloud 3.2 · NIS2 Art. 21',
          bestPracticeDetail:
            'Verify redundant physical dark-fiber paths between primary and secondary datacenters with strict VNI/VRF tenant separation under EVPN-BGP control planes.',
          verificationProcedure:
            'Review Dark Fiber Resiliency Topology D3 view and confirm active/standby optical SNR margins.',
          expectedEvidenceArtifact: 'EVPN-BGP route-target audit + DWDM optical power verification.',
          recommendedConsoleModule: 'topology',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'OT-03',
          domain: 'Colocation Cross-Connects',
          title: 'Enforce < 15 ms European Equinix Fabric Interconnect Latency SLA',
          priority: 'HIGH',
          frameworkRef: 'DORA Art. 11 · NIS2 Art. 21(2)(c)',
          bestPracticeDetail:
            'Monitor physical port security status and cross-connect latency across Equinix colocation sites, ensuring automated threshold alerts trigger if EU inter-DC latency exceeds 15 ms.',
          verificationProcedure:
            'Inspect Equinix Fabric Interconnect sub-module in Physical Hardware Audit.',
          expectedEvidenceArtifact: 'Equinix port security attestation + 24h cross-connect RTT log.',
          recommendedConsoleModule: 'hardware_audit',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'OT-04',
          domain: 'Subsea & Space Redundancy',
          title: 'Verify EllaLink / Amitié / Grace Hopper Health & 2D LEO Stability',
          priority: 'HIGH',
          frameworkRef: 'ANSSI SecNumCloud 3.2 · DORA Art. 28',
          bestPracticeDetail:
            'Confirm subsea consortium route uptime, SecNumCloud terrestrial landing-station compliance, and secondary 2D LEO satellite fallback signal integrity.',
          verificationProcedure:
            'Inspect Subsea Consortium Health table and LEO Signal Integrity Map in Topology.',
          expectedEvidenceArtifact: 'Subsea landing-station compliance matrix + LEO signal report.',
          recommendedConsoleModule: 'topology',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'OT-05',
          domain: 'Hardware Root of Trust',
          title: 'Validate TPM 2.0 PCR0/PCR7 Measurements on Rack Edge Appliances',
          priority: 'HIGH',
          frameworkRef: 'NIST SP 800-193 · LPM OIV',
          bestPracticeDetail:
            'Verify out-of-band Redfish/IPMI boot measurements on all substation and datacenter rack appliances to detect unauthorized UEFI or BMC tampering.',
          verificationProcedure:
            'Execute TPM 2.0 attestation sweep and export CycloneDX 1.6 SBOM hashes.',
          expectedEvidenceArtifact: 'Signed TPM 2.0 PCR0/PCR7 verification digest.',
          recommendedConsoleModule: 'hardware_audit',
          completed: false,
          auditorNote: '',
        },
      ],
    };
  }

  if (roleId === 'ciso_lead') {
    return {
      title: 'CISO Sovereign Governance & Lifecycle Risk Baseline Checklist',
      executiveGuidance:
        'Executive governance checklist aligning 90-day hardware warranty renewals, Monte Carlo failure modeling, NIS2 vendor risk graphs, and 48h sovereign cloud SLA resilience.',
      roleFocusSummary: 'Focused on regulatory board accountability, CapEx lifecycle forecasting, and third-party ICT concentration risk.',
      items: [
        {
          id: 'CISO-01',
          domain: 'Regional Regulatory Adherence',
          title: 'Review European Fiber Regional NIS2 & French LPM Compliance Heatmap',
          priority: 'CRITICAL',
          frameworkRef: 'NIS2 Art. 20–21 · French LPM',
          bestPracticeDetail:
            'Confirm all European AegisCore enclave nodes meet mandatory NIS2/LPM adherence thresholds and assign formal remediation owners to any amber/red jurisdictions.',
          verificationProcedure:
            'Inspect Regional Compliance Heatmap inside DORA Compliance Dashboard.',
          expectedEvidenceArtifact: 'Regional NIS2/LPM compliance scorecard signed by CISO.',
          recommendedConsoleModule: 'dora_compliance',
          completed: true,
          auditorNote: 'Reviewed Paris, Frankfurt, and Marseille enclaves — 96.4% weighted adherence.',
          completedAtUtc: '2026-12-03T08:00:00Z',
        },
        {
          id: 'CISO-02',
          domain: 'Lifecycle & Procurement Risk',
          title: 'Action ≤90-Day Hardware Warranty Expiry Alerts & Monte Carlo Risks',
          priority: 'CRITICAL',
          frameworkRef: 'DORA Art. 8 · NIS2 Art. 21(2)(d)',
          bestPracticeDetail:
            'Review appliances flagged within 90 days of support expiry and inspect 24-month Monte Carlo failure probability projections to authorize timely procurement renewals.',
          verificationProcedure:
            'Inspect Lifecycle Status expiry warnings and Predictive Lifecycle Engine in Hardware Audit.',
          expectedEvidenceArtifact: 'Procurement renewal authorization + 24m Monte Carlo failure forecast.',
          recommendedConsoleModule: 'hardware_audit',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'CISO-03',
          domain: 'Supply Chain Sovereignty',
          title: 'Audit High-Risk Component Sourcing on Supply Chain Integrity Graph',
          priority: 'HIGH',
          frameworkRef: 'NIS2 Art. 21(2)(d) · EU Toolbox',
          bestPracticeDetail:
            'Identify rack-mounted appliances relying on vendors or geographic regions flagged high-risk in the NIS2 audit and document approved sovereign replacement paths.',
          verificationProcedure:
            'Inspect Supply Chain Integrity Graph in Physical Hardware Audit.',
          expectedEvidenceArtifact: 'High-risk vendor dependency register + mitigation plan.',
          recommendedConsoleModule: 'hardware_audit',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'CISO-04',
          domain: 'Multi-Cloud & On-Premises Resilience',
          title: 'Validate 48h Sovereign Cloud SLA Thresholds & OpenStack/VMware VCF Controls',
          priority: 'HIGH',
          frameworkRef: 'DORA Art. 28–30 · SecNumCloud 3.2',
          bestPracticeDetail:
            'Verify exit-strategy readiness and automated SOC alerting (>80% breach confidence) across 3DS OUTSCALE, Scaleway, IONIS, and on-premises OpenStack/VMware VCF private clouds.',
          verificationProcedure:
            'Review Cloud Sovereign Partner telemetry and On-Premises Cloud Security console.',
          expectedEvidenceArtifact: 'ICT third-party concentration register + SLA contingency brief.',
          recommendedConsoleModule: 'architecture',
          completed: false,
          auditorNote: '',
        },
        {
          id: 'CISO-05',
          domain: 'Board Audit Artifacts',
          title: 'Compile Signed Asset Integrity & Audit Trail PDF for Regulatory Filing',
          priority: 'STANDARD',
          frameworkRef: 'DORA Art. 19 · ANSSI Audit',
          bestPracticeDetail:
            'Generate a single cryptographically sealed PDF consolidating firmware CVE trends, lifecycle posture, and immutable audit logs prior to quarterly board review.',
          verificationProcedure:
            'Export Asset Integrity & Audit Trail PDF from Physical Hardware Audit.',
          expectedEvidenceArtifact: 'Ed25519-sealed Asset Integrity & Audit Trail PDF.',
          recommendedConsoleModule: 'hardware_audit',
          completed: false,
          auditorNote: '',
        },
      ],
    };
  }

  // Default: Compliance Auditor
  return {
    title: 'Compliance Auditor Statutory Verification Checklist (NIS2 / DORA / ANSSI)',
    executiveGuidance:
      'Structured inspection checklist for internal and external regulatory auditors validating cryptographic chain-of-custody, hardware SBOM integrity, QKD/PQC key hygiene, and SecNumCloud landing-point compliance.',
    roleFocusSummary: 'Focused on immutable forensic proof, article-by-article statutory alignment, and court-admissible evidence artifacts.',
    items: [
      {
        id: 'AUD-01',
        domain: 'Cryptographic Evidence Chain',
        title: 'Verify SHA-256 Merkle Chain & Ed25519 Signatures on Incident Records',
        priority: 'CRITICAL',
        frameworkRef: 'DORA Art. 17 · ISO/IEC 27037',
        bestPracticeDetail:
          'Confirm every security incident, SOAR remediation, and witness attestation carries an unbroken SHA-256 hash chain and valid Ed25519 signature suitable for regulatory or judicial inspection.',
        verificationProcedure:
          'Inspect Forensic Chain of Custody dashboard and verify zero hash-chain continuity breaks.',
        expectedEvidenceArtifact: 'Signed Chain-of-Custody verification PDF + public key fingerprint.',
        recommendedConsoleModule: 'chain_of_custody',
        completed: true,
        auditorNote: 'Verified Ed25519 seals on all Q4 incident dossiers with zero tampering flags.',
        completedAtUtc: '2026-12-03T08:05:00Z',
      },
      {
        id: 'AUD-02',
        domain: 'Post-Quantum & QKD Cryptography',
        title: 'Audit NIST FIPS 203/204 Hybrid Tunnels & ETSI GS QKD 014 Rotation Logs',
        priority: 'CRITICAL',
        frameworkRef: 'ANSSI PQC Phase 2 · NIST FIPS 203–204',
        bestPracticeDetail:
          'Verify that all sovereign inter-site tunnels enforce ML-KEM-768/Kyber-1024 with zero RSA/ECC fallback, and confirm ID Quantique/Toshiba QKD key rotation logs meet maximum epoch intervals.',
        verificationProcedure:
          'Review PQC Readiness Console and QKD Quantum Link Status table in Flow Matrix.',
        expectedEvidenceArtifact: 'PQC tunnel cipher-suite ledger + ETSI GS QKD 014 key rotation export.',
        recommendedConsoleModule: 'telemetry_matrix',
        completed: false,
        auditorNote: '',
      },
      {
        id: 'AUD-03',
        domain: 'Hardware SBOM & Firmware Audit',
        title: 'Inspect Bulk OOB Firmware Scan, Supply Chain Graph & ≤90d Warranty Alerts',
        priority: 'CRITICAL',
        frameworkRef: 'NIS2 Art. 21(2)(d)-(e) · DORA Art. 9',
        bestPracticeDetail:
          'Verify CycloneDX 1.6 / SPDX 2.3 hardware SBOM verification logs, confirm high-risk vendor sourcing mitigations, and verify procurement renewal tickets exist for all ≤90-day warranty assets.',
        verificationProcedure:
          'Review Physical Hardware Audit tab and export the Asset Integrity & Audit Trail PDF.',
        expectedEvidenceArtifact: 'Signed Asset Integrity & Audit Trail PDF + Bulk OOB scan report.',
        recommendedConsoleModule: 'hardware_audit',
        completed: false,
        auditorNote: '',
      },
      {
        id: 'AUD-04',
        domain: 'Subsea & Regional Compliance',
        title: 'Confirm SecNumCloud v3.2 Landing-Station & Regional NIS2/LPM Adherence',
        priority: 'HIGH',
        frameworkRef: 'ANSSI SecNumCloud 3.2 · NIS2 Art. 21',
        bestPracticeDetail:
          'Verify that international subsea routes (EllaLink, Amitié, Grace Hopper) terminate at SecNumCloud-compliant terrestrial landing stations and audit European node status on the Regional Heatmap.',
        verificationProcedure:
          'Cross-check Subsea Consortium Health table (Topology) against Regional Compliance Heatmap (DORA).',
        expectedEvidenceArtifact: 'Subsea terrestrial landing compliance table + Regional Heatmap extract.',
        recommendedConsoleModule: 'dora_compliance',
        completed: false,
        auditorNote: '',
      },
      {
        id: 'AUD-05',
        domain: 'ZTNA Policy Traceability',
        title: 'Validate Identity-to-Resource ZTNA Micro-Segmentation Policy Approvals',
        priority: 'HIGH',
        frameworkRef: 'DORA Art. 9(4)(c) · NIS2 Art. 21(2)(i)',
        bestPracticeDetail:
          'Ensure every generated nftables and firewall ingress rule traces back to an approved source identity, zero-trust posture check, and documented change ticket.',
        verificationProcedure:
          'Audit active ZTNA Micro-Segmentation Rule Builder definitions and exported nftables rules.',
        expectedEvidenceArtifact: 'ZTNA policy-to-nftables mapping export + approval audit trail.',
        recommendedConsoleModule: 'ztna',
        completed: false,
        auditorNote: '',
      },
      {
        id: 'AUD-06',
        domain: 'Third-Party Cloud Oversight',
        title: 'Verify Sovereign Cloud SLA Monitoring & Equinix <15ms Threshold Logs',
        priority: 'STANDARD',
        frameworkRef: 'DORA Art. 28 · LPM OIV',
        bestPracticeDetail:
          'Audit 48-hour predictive SLA logs for Outscale, Scaleway, and IONIS alongside Equinix Fabric interconnect latency alerts to confirm timely escalation to SOC leadership.',
        verificationProcedure:
          'Inspect Predictive SLA Breach telemetry and Equinix Fabric Interconnect alert log.',
        expectedEvidenceArtifact: 'Cloud SLA alert history + Equinix cross-connect compliance log.',
        recommendedConsoleModule: 'overview',
        completed: false,
        auditorNote: '',
      },
    ],
  };
}

function bufferToHex(buf: ArrayBuffer): string {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function signChecklistArtifact(canonicalPayload: string): Promise<{
  algorithm: string;
  payloadSha256: string;
  signatureHex: string;
  publicKeyFingerprint: string;
}> {
  const encoder = new TextEncoder();
  const data = encoder.encode(canonicalPayload);
  const hashBuf = await window.crypto.subtle.digest('SHA-256', data);
  const payloadSha256 = bufferToHex(hashBuf);

  // Try Web Crypto Ed25519 first, gracefully fall back to ECDSA P-256 SHA-256 (universally supported)
  try {
    const keyPair = (await window.crypto.subtle.generateKey(
      { name: 'Ed25519' } as AlgorithmIdentifier,
      true,
      ['sign', 'verify']
    )) as CryptoKeyPair;
    const sigBuf = await window.crypto.subtle.sign(
      { name: 'Ed25519' } as AlgorithmIdentifier,
      keyPair.privateKey,
      data
    );
    const spki = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
    const fpBuf = await window.crypto.subtle.digest('SHA-256', spki);
    return {
      algorithm: 'Ed25519 + SHA-256 (WebCrypto FIPS)',
      payloadSha256,
      signatureHex: bufferToHex(sigBuf),
      publicKeyFingerprint: bufferToHex(fpBuf).slice(0, 32).toUpperCase(),
    };
  } catch {
    const keyPair = await window.crypto.subtle.generateKey(
      { name: 'ECDSA', namedCurve: 'P-256' },
      true,
      ['sign', 'verify']
    );
    const sigBuf = await window.crypto.subtle.sign(
      { name: 'ECDSA', hash: 'SHA-256' },
      keyPair.privateKey,
      data
    );
    const spki = await window.crypto.subtle.exportKey('spki', keyPair.publicKey);
    const fpBuf = await window.crypto.subtle.digest('SHA-256', spki);
    return {
      algorithm: 'ECDSA-P256-SHA256 (WebCrypto)',
      payloadSha256,
      signatureHex: bufferToHex(sigBuf),
      publicKeyFingerprint: bufferToHex(fpBuf).slice(0, 32).toUpperCase(),
    };
  }
}

export const InteractiveSecurityBestPracticesGuide: React.FC<
  InteractiveSecurityBestPracticesGuideProps
> = ({ onNavigateTab }) => {
  const [selectedRole, setSelectedRole] = useState<RoleId>('auditor');
  const [selectedFrameworks, setSelectedFrameworks] = useState<string[]>([
    'NIS2 (EU 2022/2555)',
    'DORA (EU 2022/2554)',
    'ANSSI SecNumCloud 3.2',
  ]);
  const [environmentScope, setEnvironmentScope] = useState<string>(
    ROLE_OPTIONS[0].defaultScope
  );
  const [operatorName, setOperatorName] = useState<string>('Lead Sovereign Auditor / SOC Duty Officer');
  const [organizationName, setOrganizationName] = useState<string>('AegisCore Sovereign Enclave EU-West');

  const initialBaseline = useMemo(() => getBaselineChecklist('auditor'), []);
  const [checklistTitle, setChecklistTitle] = useState<string>(initialBaseline.title);
  const [executiveGuidance, setExecutiveGuidance] = useState<string>(
    initialBaseline.executiveGuidance
  );
  const [roleFocusSummary, setRoleFocusSummary] = useState<string>(
    initialBaseline.roleFocusSummary
  );
  const [items, setItems] = useState<ChecklistItem[]>(initialBaseline.items);
  const [provenance, setProvenance] = useState<{
    source: 'baseline' | 'ai';
    model?: string;
    generatedAtUtc?: string;
  }>({ source: 'baseline' });

  // UI filters & state
  const [statusFilter, setStatusFilter] = useState<'all' | 'remaining' | 'completed'>('all');
  const [priorityFilter, setPriorityFilter] = useState<'all' | 'CRITICAL' | 'HIGH' | 'STANDARD'>('all');
  const [expandedItemId, setExpandedItemId] = useState<string | null>(initialBaseline.items[0]?.id ?? null);
  const [isGenerating, setIsGenerating] = useState(false);
  const [generationError, setGenerationError] = useState<string | null>(null);

  // Custom item drawer
  const [showAddCustom, setShowAddCustom] = useState(false);
  const [customTitle, setCustomTitle] = useState('');
  const [customDomain, setCustomDomain] = useState('Custom Site Control');
  const [customRef, setCustomRef] = useState('Internal SOP / NIS2');
  const [customPriority, setCustomPriority] = useState<'CRITICAL' | 'HIGH' | 'STANDARD'>('HIGH');

  // Signed PDF export state
  const [isExportingPdf, setIsExportingPdf] = useState(false);
  const [signedReceipt, setSignedReceipt] = useState<SignedPdfReceipt | null>(null);
  const [copiedSeal, setCopiedSeal] = useState(false);

  const activeRoleObj = useMemo(
    () => ROLE_OPTIONS.find((r) => r.id === selectedRole) || ROLE_OPTIONS[0],
    [selectedRole]
  );

  const handleSelectRole = (roleId: RoleId) => {
    setSelectedRole(roleId);
    const roleMeta = ROLE_OPTIONS.find((r) => r.id === roleId);
    if (roleMeta) {
      setEnvironmentScope(roleMeta.defaultScope);
    }
    const baseline = getBaselineChecklist(roleId);
    setChecklistTitle(baseline.title);
    setExecutiveGuidance(baseline.executiveGuidance);
    setRoleFocusSummary(baseline.roleFocusSummary);
    setItems(baseline.items);
    setExpandedItemId(baseline.items[0]?.id ?? null);
    setProvenance({ source: 'baseline' });
    setGenerationError(null);
    setSignedReceipt(null);
  };

  const toggleFramework = (fw: string) => {
    setSelectedFrameworks((prev) =>
      prev.includes(fw)
        ? prev.length > 1
          ? prev.filter((item) => item !== fw)
          : prev
        : [...prev, fw]
    );
  };

  const handleGenerateAiChecklist = async () => {
    setIsGenerating(true);
    setGenerationError(null);
    setSignedReceipt(null);
    try {
      const res = await fetch('/api/gemini/compliance-checklist', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          role: activeRoleObj.label,
          frameworks: selectedFrameworks,
          environmentScope,
          itemCount: 8,
        }),
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data?.error || `Checklist generation failed (HTTP ${res.status}).`);
      }

      const rawItems = Array.isArray(data.items) ? data.items : [];
      if (rawItems.length === 0) {
        throw new Error('The AI generator returned an empty checklist. Please retry.');
      }

      const mappedItems: ChecklistItem[] = rawItems.map((it: any, idx: number) => ({
        id: String(it.id || `AI-${String(idx + 1).padStart(2, '0')}`),
        domain: String(it.domain || 'Security Control'),
        title: String(it.title || 'Untitled Control'),
        priority: normalizePriority(String(it.priority || 'HIGH')),
        frameworkRef: String(it.frameworkRef || selectedFrameworks[0] || 'NIS2'),
        bestPracticeDetail: String(it.bestPracticeDetail || ''),
        verificationProcedure: String(it.verificationProcedure || ''),
        expectedEvidenceArtifact: String(it.expectedEvidenceArtifact || ''),
        recommendedConsoleModule: mapConsoleModule(String(it.recommendedConsoleModule || 'overview')),
        completed: false,
        auditorNote: '',
      }));

      setChecklistTitle(String(data.checklistTitle || `${activeRoleObj.shortLabel} AI Compliance Checklist`));
      setExecutiveGuidance(String(data.executiveGuidance || ''));
      setRoleFocusSummary(String(data.roleFocusSummary || activeRoleObj.focus));
      setItems(mappedItems);
      setExpandedItemId(mappedItems[0]?.id ?? null);
      setProvenance({
        source: 'ai',
        model: String(data.model || 'gemini-4-hydrogen'),
        generatedAtUtc: String(data.generatedAtUtc || new Date().toISOString()),
      });
    } catch (err) {
      setGenerationError(
        err instanceof Error
          ? err.message
          : 'Unable to reach AI compliance checklist generator.'
      );
    } finally {
      setIsGenerating(false);
    }
  };

  const toggleItemCompletion = (id: string) => {
    setItems((prev) =>
      prev.map((item) =>
        item.id === id
          ? {
              ...item,
              completed: !item.completed,
              completedAtUtc: !item.completed ? new Date().toISOString() : undefined,
            }
          : item
      )
    );
  };

  const updateItemNote = (id: string, note: string) => {
    setItems((prev) =>
      prev.map((item) => (item.id === id ? { ...item, auditorNote: note } : item))
    );
  };

  const handleAddCustomControl = (e: React.FormEvent) => {
    e.preventDefault();
    if (!customTitle.trim()) return;
    const newItem: ChecklistItem = {
      id: `CUST-${String(items.length + 1).padStart(2, '0')}`,
      domain: customDomain.trim() || 'Custom Control',
      title: customTitle.trim(),
      priority: customPriority,
      frameworkRef: customRef.trim() || 'Internal SOP',
      bestPracticeDetail:
        'Custom operator-defined compliance control added during live assessment.',
      verificationProcedure:
        'Document verification evidence directly in the auditor note field below prior to PDF sealing.',
      expectedEvidenceArtifact: 'Signed operator attestation note',
      recommendedConsoleModule: 'overview',
      completed: false,
      auditorNote: '',
    };
    setItems((prev) => [newItem, ...prev]);
    setExpandedItemId(newItem.id);
    setCustomTitle('');
    setShowAddCustom(false);
  };

  const handleResetProgress = () => {
    setItems((prev) =>
      prev.map((item) => ({
        ...item,
        completed: false,
        auditorNote: '',
        completedAtUtc: undefined,
      }))
    );
    setSignedReceipt(null);
  };

  const stats = useMemo(() => {
    const total = items.length;
    const completed = items.filter((i) => i.completed).length;
    const criticalTotal = items.filter((i) => i.priority === 'CRITICAL').length;
    const criticalDone = items.filter((i) => i.priority === 'CRITICAL' && i.completed).length;
    const notesLogged = items.filter((i) => i.auditorNote.trim().length > 0).length;
    const pct = total > 0 ? Math.round((completed / total) * 100) : 0;
    return { total, completed, criticalTotal, criticalDone, notesLogged, pct };
  }, [items]);

  const filteredItems = useMemo(() => {
    return items.filter((item) => {
      if (statusFilter === 'completed' && !item.completed) return false;
      if (statusFilter === 'remaining' && item.completed) return false;
      if (priorityFilter !== 'all' && item.priority !== priorityFilter) return false;
      return true;
    });
  }, [items, statusFilter, priorityFilter]);

  const handleExportSignedPdf = async () => {
    setIsExportingPdf(true);
    try {
      const signedAtUtc = new Date().toISOString();
      const sealId = `AEGIS-CHK-${signedAtUtc.slice(0, 10).replace(/-/g, '')}-${Math.random()
        .toString(36)
        .slice(2, 7)
        .toUpperCase()}`;

      const canonicalPayload = JSON.stringify({
        sealId,
        signedAtUtc,
        organizationName,
        operatorName,
        role: activeRoleObj.label,
        frameworks: selectedFrameworks,
        checklistTitle,
        provenance,
        completionStats: stats,
        items: items.map((i) => ({
          id: i.id,
          domain: i.domain,
          title: i.title,
          priority: i.priority,
          frameworkRef: i.frameworkRef,
          completed: i.completed,
          completedAtUtc: i.completedAtUtc || null,
          auditorNote: i.auditorNote,
        })),
      });

      const cryptoSeal = await signChecklistArtifact(canonicalPayload);

      const doc = new jsPDF({ orientation: 'portrait', unit: 'pt', format: 'a4' });
      const pageWidth = doc.internal.pageSize.getWidth();
      const margin = 40;

      // Dark Sovereign Header Banner
      doc.setFillColor(15, 23, 42);
      doc.rect(0, 0, pageWidth, 106, 'F');
      doc.setFillColor(34, 211, 238);
      doc.rect(0, 104, pageWidth, 2, 'F');

      doc.setTextColor(34, 211, 238);
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9);
      doc.text('AEGISCORE SOVEREIGN COMMAND CENTER · SIGNED COMPLIANCE ARTIFACT', margin, 28);

      doc.setTextColor(248, 250, 252);
      doc.setFontSize(15);
      const splitTitle = doc.splitTextToSize(checklistTitle, pageWidth - margin * 2);
      doc.text(splitTitle.slice(0, 2), margin, 48);

      doc.setTextColor(148, 163, 184);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.text(
        `Seal ID: ${sealId}   |   Signed UTC: ${signedAtUtc}   |   Readiness: ${stats.pct}% (${stats.completed}/${stats.total})`,
        margin,
        90
      );

      // Metadata Summary Table
      autoTable(doc, {
        startY: 120,
        margin: { left: margin, right: margin },
        theme: 'grid',
        styles: { fontSize: 8.5, cellPadding: 5, textColor: [15, 23, 42] },
        headStyles: { fillColor: [30, 41, 59], textColor: [248, 250, 252], fontStyle: 'bold' },
        head: [['Assessment Metadata Field', 'Verified Value']],
        body: [
          ['Organization / Enclave', organizationName || 'AegisCore Sovereign Enclave'],
          ['Assessor / Operator', operatorName || activeRoleObj.label],
          ['Assigned Role Profile', activeRoleObj.label],
          ['Statutory Frameworks', selectedFrameworks.join(' · ')],
          [
            'Checklist Provenance',
            provenance.source === 'ai'
              ? `AI-Generated (${provenance.model || 'gemini-4-hydrogen'}) at ${provenance.generatedAtUtc}`
              : 'AegisCore Curated Sovereign Baseline',
          ],
          [
            'Progress Summary',
            `${stats.completed} / ${stats.total} Controls Completed (${stats.pct}%) · Critical Controls: ${stats.criticalDone}/${stats.criticalTotal} · Evidence Notes: ${stats.notesLogged}`,
          ],
        ],
      });

      const afterMetaY = (doc as any).lastAutoTable?.finalY || 260;

      // Executive Guidance
      doc.setFont('helvetica', 'bold');
      doc.setFontSize(10);
      doc.setTextColor(15, 23, 42);
      doc.text('1. Executive Compliance & Operational Scope', margin, afterMetaY + 20);
      doc.setFont('helvetica', 'normal');
      doc.setFontSize(8.5);
      doc.setTextColor(51, 65, 85);
      const guidanceLines = doc.splitTextToSize(
        `${executiveGuidance} Scope: ${environmentScope}`,
        pageWidth - margin * 2
      );
      doc.text(guidanceLines, margin, afterMetaY + 34);

      const tableStartY = afterMetaY + 38 + guidanceLines.length * 11;

      // Itemized Compliance Verification Ledger
      autoTable(doc, {
        startY: tableStartY,
        margin: { left: margin, right: margin },
        theme: 'striped',
        styles: { fontSize: 7.8, cellPadding: 5, valign: 'top', textColor: [15, 23, 42] },
        headStyles: { fillColor: [15, 23, 42], textColor: [34, 211, 238], fontStyle: 'bold' },
        columnStyles: {
          0: { cellWidth: 46, fontStyle: 'bold' },
          1: { cellWidth: 48, fontStyle: 'bold' },
          2: { cellWidth: 160 },
          3: { cellWidth: 120 },
          4: { cellWidth: 141 },
        },
        head: [['ID', 'Status', 'Control & Framework Ref', 'Verification & Evidence', 'Auditor Notes / Timestamp']],
        body: items.map((it) => [
          `${it.id}\n[${it.priority}]`,
          it.completed ? 'VERIFIED' : 'OPEN',
          `${it.title}\nDomain: ${it.domain}\nRef: ${it.frameworkRef}`,
          `${it.verificationProcedure}\nArtifact: ${it.expectedEvidenceArtifact}`,
          it.auditorNote
            ? `${it.auditorNote}${it.completedAtUtc ? `\n(${it.completedAtUtc.slice(0, 19)}Z)` : ''}`
            : it.completedAtUtc
              ? `Verified at ${it.completedAtUtc.slice(0, 19)}Z`
              : 'Pending verification',
        ]),
      });

      const afterItemsY = (doc as any).lastAutoTable?.finalY || 560;
      const sigBlockY = afterItemsY + 24 > 710 ? (doc.addPage(), 50) : afterItemsY + 20;

      // Cryptographic Seal Box
      doc.setFillColor(241, 245, 249);
      doc.setDrawColor(148, 163, 184);
      doc.roundedRect(margin, sigBlockY, pageWidth - margin * 2, 108, 4, 4, 'FD');

      doc.setFont('helvetica', 'bold');
      doc.setFontSize(9.5);
      doc.setTextColor(15, 23, 42);
      doc.text('2. Cryptographic Artifact Signature & Integrity Seal', margin + 12, sigBlockY + 18);

      doc.setFont('courier', 'normal');
      doc.setFontSize(7.5);
      doc.setTextColor(30, 41, 59);
      doc.text(`Signature Algorithm : ${cryptoSeal.algorithm}`, margin + 12, sigBlockY + 34);
      doc.text(`Public Key FP       : ${cryptoSeal.publicKeyFingerprint}`, margin + 12, sigBlockY + 46);
      doc.text(`Payload SHA-256     : ${cryptoSeal.payloadSha256}`, margin + 12, sigBlockY + 58);
      const sigWrapped = doc.splitTextToSize(
        `Digital Signature   : ${cryptoSeal.signatureHex}`,
        pageWidth - margin * 2 - 24
      );
      doc.text(sigWrapped.slice(0, 2), margin + 12, sigBlockY + 70);
      doc.setFont('helvetica', 'italic');
      doc.setFontSize(7.5);
      doc.setTextColor(71, 85, 105);
      doc.text(
        'Generated client-side via Web Crypto API for tamper-evident NIS2/DORA/ANSSI audit custody.',
        margin + 12,
        sigBlockY + 98
      );

      const fileName = `AegisCore-Signed-Checklist-${selectedRole}-${signedAtUtc.slice(0, 10)}.pdf`;
      doc.save(fileName);

      setSignedReceipt({
        sealId,
        fileName,
        signedAtUtc,
        algorithm: cryptoSeal.algorithm,
        payloadSha256: cryptoSeal.payloadSha256,
        signatureHex: cryptoSeal.signatureHex,
        publicKeyFingerprint: cryptoSeal.publicKeyFingerprint,
        completedCount: stats.completed,
        totalCount: stats.total,
      });
    } finally {
      setIsExportingPdf(false);
    }
  };

  const handleCopySeal = () => {
    if (!signedReceipt) return;
    navigator.clipboard.writeText(
      `Seal: ${signedReceipt.sealId}\nSHA-256: ${signedReceipt.payloadSha256}\nSig (${signedReceipt.algorithm}): ${signedReceipt.signatureHex}`
    );
    setCopiedSeal(true);
    setTimeout(() => setCopiedSeal(false), 2000);
  };

  return (
    <div className="space-y-6">
      {/* Configuration & AI Role-Based Checklist Generator Panel */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4 pb-5 border-b border-slate-800">
          <div className="space-y-1.5 max-w-3xl">
            <div className="text-xs font-mono text-cyan-400 font-semibold">
              Interactive Security Best Practices Guide · AI Role-Based Compliance Generator
            </div>
            <h2 className="text-lg font-bold text-slate-100">
              Generate Role-Tailored Audit &amp; SOC Checklists with Signed PDF Evidence Export
            </h2>
            <p className="text-xs text-slate-400 leading-relaxed">
              Select your operational role and statutory frameworks to generate an actionable compliance checklist tailored for auditors or SOC operators, log verification notes against live AegisCore modules, and seal your customized progress into a cryptographically signed PDF artifact.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleGenerateAiChecklist}
              disabled={isGenerating}
              className="px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-2 transition-colors whitespace-nowrap disabled:opacity-60 cursor-pointer"
            >
              {isGenerating ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Generating AI Checklist...</span>
                </>
              ) : (
                <>
                  <Sparkles className="w-3.5 h-3.5" />
                  <span>Generate AI Checklist</span>
                </>
              )}
            </button>
            <button
              type="button"
              onClick={handleExportSignedPdf}
              disabled={isExportingPdf || items.length === 0}
              className="px-4 py-2.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-2 transition-colors whitespace-nowrap disabled:opacity-60 cursor-pointer"
            >
              {isExportingPdf ? (
                <>
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  <span>Signing PDF...</span>
                </>
              ) : (
                <>
                  <FileSignature className="w-3.5 h-3.5" />
                  <span>Export Signed PDF Artifact</span>
                </>
              )}
            </button>
          </div>
        </div>

        {/* Role Selector Grid */}
        <div className="space-y-2.5">
          <div className="text-xs font-mono text-slate-400 flex items-center gap-1.5">
            <UserCheck className="w-3.5 h-3.5 text-cyan-400" />
            <span>1. Select Operational Role Profile</span>
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3">
            {ROLE_OPTIONS.map((role) => {
              const active = role.id === selectedRole;
              return (
                <button
                  key={role.id}
                  type="button"
                  onClick={() => handleSelectRole(role.id)}
                  className={`p-3.5 rounded-lg border text-left transition-colors cursor-pointer space-y-1.5 ${
                    active
                      ? 'bg-cyan-950/60 border-cyan-500/70 text-slate-100'
                      : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div className="text-xs font-bold text-slate-100">{role.shortLabel}</div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">{role.focus}</p>
                </button>
              );
            })}
          </div>
        </div>

        {/* Statutory Frameworks + Scope Inputs */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 pt-2 border-t border-slate-800/80">
          <div className="lg:col-span-6 space-y-2.5">
            <div className="text-xs font-mono text-slate-400">
              2. Statutory Frameworks &amp; Standards (multi-select)
            </div>
            <div className="flex flex-wrap gap-2">
              {FRAMEWORK_OPTIONS.map((fw) => {
                const selected = selectedFrameworks.includes(fw);
                return (
                  <button
                    key={fw}
                    type="button"
                    onClick={() => toggleFramework(fw)}
                    className={`px-3 py-1.5 rounded-lg border text-xs font-mono transition-colors cursor-pointer whitespace-nowrap ${
                      selected
                        ? 'bg-emerald-950/70 border-emerald-500/60 text-emerald-300 font-semibold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {fw}
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3 pt-2">
              <div className="space-y-1">
                <label
                  htmlFor="checklist-operator"
                  className="text-[11px] font-mono text-slate-400 block"
                >
                  Assessor / Operator Name (for PDF Seal)
                </label>
                <input
                  id="checklist-operator"
                  type="text"
                  value={operatorName}
                  onChange={(e) => setOperatorName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>
              <div className="space-y-1">
                <label
                  htmlFor="checklist-org"
                  className="text-[11px] font-mono text-slate-400 block"
                >
                  Organization / Sovereign Enclave
                </label>
                <input
                  id="checklist-org"
                  type="text"
                  value={organizationName}
                  onChange={(e) => setOrganizationName(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 focus:outline-none focus:border-cyan-500"
                />
              </div>
            </div>
          </div>

          <div className="lg:col-span-6 space-y-2">
            <label
              htmlFor="checklist-scope"
              className="text-xs font-mono text-slate-400 block"
            >
              3. Operational Environment &amp; Specific Audit / Shift Focus
            </label>
            <textarea
              id="checklist-scope"
              rows={4}
              value={environmentScope}
              onChange={(e) => setEnvironmentScope(e.target.value)}
              placeholder="Describe your firewalls, enclaves, subsea links, or audit scope..."
              className="w-full bg-slate-950 border border-slate-800 rounded-lg p-3 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 leading-relaxed"
            />
            <div className="text-[11px] font-mono text-slate-500">
              AI generation maps each control to exact statutory articles, verification procedures, and live AegisCore modules.
            </div>
          </div>
        </div>

        {generationError && (
          <div className="p-3.5 rounded-lg bg-rose-950/40 border border-rose-800 text-xs text-rose-200 flex items-start gap-2.5">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-semibold">AI Checklist Generation Unavailable</div>
              <div className="text-rose-300/90">{generationError}</div>
            </div>
          </div>
        )}

        {signedReceipt && (
          <div className="p-4 rounded-lg bg-emerald-950/30 border border-emerald-700/70 space-y-2.5 text-xs font-mono">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-emerald-300 font-bold">
                <Lock className="w-4 h-4 shrink-0" />
                <span>Signed PDF Artifact Exported · {signedReceipt.fileName}</span>
              </div>
              <button
                type="button"
                onClick={handleCopySeal}
                className="px-2.5 py-1 rounded bg-slate-950 border border-emerald-800 text-emerald-300 hover:bg-slate-900 inline-flex items-center gap-1.5 cursor-pointer"
              >
                {copiedSeal ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                <span>{copiedSeal ? 'Seal Copied' : 'Copy Hash & Signature'}</span>
              </button>
            </div>
            <div className="grid grid-cols-1 md:grid-cols-3 gap-2 text-[11px] text-slate-300">
              <div>
                <span className="text-slate-500">Seal ID: </span>
                <span className="text-slate-100">{signedReceipt.sealId}</span>
              </div>
              <div>
                <span className="text-slate-500">Algorithm: </span>
                <span className="text-cyan-300">{signedReceipt.algorithm}</span>
              </div>
              <div>
                <span className="text-slate-500">Key FP: </span>
                <span className="text-slate-100">{signedReceipt.publicKeyFingerprint}</span>
              </div>
            </div>
            <div className="text-[11px] text-slate-400 break-all">
              <span className="text-slate-500">SHA-256 Payload Digest: </span>
              {signedReceipt.payloadSha256}
            </div>
          </div>
        )}
      </section>

      {/* Progress Telemetry Strip + Active Checklist Header */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
              <span className={provenance.source === 'ai' ? 'text-cyan-400 font-semibold' : 'text-emerald-400 font-semibold'}>
                {provenance.source === 'ai'
                  ? `AI-Generated (${provenance.model})`
                  : 'Curated Sovereign Baseline'}
              </span>
              <span aria-hidden="true">·</span>
              <span>{activeRoleObj.shortLabel}</span>
              {provenance.generatedAtUtc && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="tabular-nums">{provenance.generatedAtUtc.slice(0, 19)}Z</span>
                </>
              )}
            </div>
            <h3 className="text-base font-bold text-slate-100">{checklistTitle}</h3>
            <p className="text-xs text-slate-400 leading-relaxed max-w-3xl">{executiveGuidance}</p>
          </div>

          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono shrink-0">
            <div className="bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5">
              <div className="text-[10px] text-slate-500">Readiness</div>
              <div className="text-lg font-bold text-cyan-300 tabular-nums">{stats.pct}%</div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5">
              <div className="text-[10px] text-slate-500">Verified</div>
              <div className="text-lg font-bold text-emerald-400 tabular-nums">
                {stats.completed}/{stats.total}
              </div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5">
              <div className="text-[10px] text-slate-500">Critical</div>
              <div className="text-lg font-bold text-amber-400 tabular-nums">
                {stats.criticalDone}/{stats.criticalTotal}
              </div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2.5">
              <div className="text-[10px] text-slate-500">Evidence Notes</div>
              <div className="text-lg font-bold text-slate-100 tabular-nums">{stats.notesLogged}</div>
            </div>
          </div>
        </div>

        {/* Visual Completion Bar */}
        <div className="space-y-1.5">
          <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
            <div
              className="h-full bg-gradient-to-r from-cyan-400 to-emerald-400 transition-all duration-300"
              style={{ width: `${stats.pct}%` }}
            />
          </div>
          <div className="text-[11px] font-mono text-slate-500 flex items-center justify-between">
            <span>{roleFocusSummary}</span>
            <span className="tabular-nums">{stats.completed} verified · {stats.total - stats.completed} remaining</span>
          </div>
        </div>

        {/* Filter & Custom Control Actions */}
        <div className="pt-3 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-xs">
            {(['all', 'remaining', 'completed'] as const).map((st) => (
              <button
                key={st}
                type="button"
                onClick={() => setStatusFilter(st)}
                className={`px-2.5 py-1 rounded-md border transition-colors cursor-pointer ${
                  statusFilter === st
                    ? 'bg-cyan-950 text-cyan-300 border-cyan-700 font-bold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {st === 'all' ? 'All Items' : st === 'remaining' ? 'Open' : 'Verified'}
              </button>
            ))}
            <span className="w-px h-4 bg-slate-800 mx-1" />
            {(['all', 'CRITICAL', 'HIGH', 'STANDARD'] as const).map((pr) => (
              <button
                key={pr}
                type="button"
                onClick={() => setPriorityFilter(pr)}
                className={`px-2.5 py-1 rounded-md border transition-colors cursor-pointer ${
                  priorityFilter === pr
                    ? 'bg-amber-950/60 text-amber-300 border-amber-700 font-bold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {pr === 'all' ? 'All Priorities' : pr}
              </button>
            ))}
          </div>

          <div className="flex items-center gap-2 font-mono text-xs">
            <button
              type="button"
              onClick={() => setShowAddCustom((prev) => !prev)}
              className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Custom Control</span>
            </button>
            <button
              type="button"
              onClick={handleResetProgress}
              className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-400 hover:text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset Progress</span>
            </button>
          </div>
        </div>

        {/* Inline Custom Control Form */}
        {showAddCustom && (
          <form
            onSubmit={handleAddCustomControl}
            className="p-4 rounded-lg bg-slate-950 border border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
          >
            <div className="md:col-span-4 space-y-1">
              <label className="text-[11px] font-mono text-slate-400 block">Control Title</label>
              <input
                type="text"
                required
                value={customTitle}
                onChange={(e) => setCustomTitle(e.target.value)}
                placeholder="e.g. Confirm HSM physical seal inspection"
                className="w-full bg-slate-900 border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="md:col-span-3 space-y-1">
              <label className="text-[11px] font-mono text-slate-400 block">Domain</label>
              <input
                type="text"
                value={customDomain}
                onChange={(e) => setCustomDomain(e.target.value)}
                className="w-full bg-slate-900 border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="md:col-span-2 space-y-1">
              <label className="text-[11px] font-mono text-slate-400 block">Framework Ref</label>
              <input
                type="text"
                value={customRef}
                onChange={(e) => setCustomRef(e.target.value)}
                className="w-full bg-slate-900 border border-slate-700 rounded-md px-3 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              />
            </div>
            <div className="md:col-span-1 space-y-1">
              <label className="text-[11px] font-mono text-slate-400 block">Priority</label>
              <select
                value={customPriority}
                onChange={(e) => setCustomPriority(e.target.value as 'CRITICAL' | 'HIGH' | 'STANDARD')}
                className="w-full bg-slate-900 border border-slate-700 rounded-md px-2 py-1.5 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="CRITICAL">CRITICAL</option>
                <option value="HIGH">HIGH</option>
                <option value="STANDARD">STANDARD</option>
              </select>
            </div>
            <div className="md:col-span-2 flex gap-2">
              <button
                type="submit"
                className="flex-1 px-3 py-1.5 rounded-md bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold cursor-pointer"
              >
                Add
              </button>
              <button
                type="button"
                onClick={() => setShowAddCustom(false)}
                className="px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-700 text-slate-400 text-xs font-mono cursor-pointer"
              >
                Cancel
              </button>
            </div>
          </form>
        )}
      </section>

      {/* Interactive Checklist Items */}
      <div className="space-y-3">
        {filteredItems.length === 0 ? (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-8 text-center text-xs font-mono text-slate-400">
            No controls match the active status or priority filter.
          </div>
        ) : (
          filteredItems.map((item) => {
            const isExpanded = expandedItemId === item.id;
            const priorityColor =
              item.priority === 'CRITICAL'
                ? 'text-rose-400'
                : item.priority === 'HIGH'
                  ? 'text-amber-400'
                  : 'text-slate-400';

            return (
              <article
                key={item.id}
                className={`rounded-xl border transition-colors ${
                  item.completed
                    ? 'bg-slate-900/50 border-emerald-800/50'
                    : 'bg-slate-900 border-slate-800'
                }`}
              >
                <div className="p-4 flex items-start justify-between gap-4">
                  <div className="flex items-start gap-3.5 min-w-0 flex-1">
                    <button
                      type="button"
                      onClick={() => toggleItemCompletion(item.id)}
                      aria-label={`Mark ${item.title} as ${item.completed ? 'incomplete' : 'verified'}`}
                      className="mt-0.5 text-cyan-400 hover:text-cyan-300 shrink-0 cursor-pointer"
                    >
                      {item.completed ? (
                        <CheckSquare className="w-5 h-5 text-emerald-400" />
                      ) : (
                        <Square className="w-5 h-5 text-slate-500" />
                      )}
                    </button>

                    <div className="space-y-1 min-w-0 flex-1">
                      <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
                        <span className="text-slate-200 font-bold">{item.id}</span>
                        <span aria-hidden="true">·</span>
                        <span className={`font-semibold ${priorityColor}`}>{item.priority}</span>
                        <span aria-hidden="true">·</span>
                        <span className="text-cyan-400">{item.domain}</span>
                        <span aria-hidden="true">·</span>
                        <span>{item.frameworkRef}</span>
                      </div>

                      <button
                        type="button"
                        onClick={() => setExpandedItemId(isExpanded ? null : item.id)}
                        className="text-left block w-full cursor-pointer"
                      >
                        <h4
                          className={`text-sm font-bold leading-snug ${
                            item.completed ? 'text-slate-400 line-through' : 'text-slate-100'
                          }`}
                        >
                          {item.title}
                        </h4>
                      </button>

                      {item.auditorNote && !isExpanded && (
                        <div className="text-[11px] font-mono text-emerald-400 truncate">
                          Note: {item.auditorNote}
                        </div>
                      )}
                    </div>
                  </div>

                  <div className="flex items-center gap-2 shrink-0">
                    {onNavigateTab && (
                      <button
                        type="button"
                        onClick={() => onNavigateTab(item.recommendedConsoleModule)}
                        className="hidden sm:inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono text-cyan-400 cursor-pointer whitespace-nowrap"
                      >
                        <span>Inspect Module</span>
                        <ArrowRight className="w-3 h-3" />
                      </button>
                    )}
                    <button
                      type="button"
                      onClick={() => setExpandedItemId(isExpanded ? null : item.id)}
                      aria-label={isExpanded ? 'Collapse details' : 'Expand details'}
                      className="p-1.5 rounded-md bg-slate-950 border border-slate-800 text-slate-400 hover:text-slate-100 cursor-pointer"
                    >
                      {isExpanded ? (
                        <ChevronUp className="w-4 h-4" />
                      ) : (
                        <ChevronDown className="w-4 h-4" />
                      )}
                    </button>
                  </div>
                </div>

                {isExpanded && (
                  <div className="px-4 pb-4 pt-3 border-t border-slate-800/80 space-y-4">
                    <p className="text-xs text-slate-300 leading-relaxed">
                      {item.bestPracticeDetail}
                    </p>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs">
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                        <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                          Verification Procedure
                        </div>
                        <p className="text-slate-300 leading-relaxed">
                          {item.verificationProcedure}
                        </p>
                      </div>
                      <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                        <div className="text-[11px] font-mono text-emerald-400 font-semibold">
                          Required Audit Evidence Artifact
                        </div>
                        <p className="text-slate-300 leading-relaxed">
                          {item.expectedEvidenceArtifact}
                        </p>
                      </div>
                    </div>

                    <div className="space-y-1.5">
                      <label className="text-[11px] font-mono text-slate-400 flex items-center justify-between">
                        <span>Auditor / Operator Verification Note (included in Signed PDF)</span>
                        {item.completedAtUtc && (
                          <span className="text-emerald-400 tabular-nums">
                            Verified {item.completedAtUtc.slice(0, 19)}Z
                          </span>
                        )}
                      </label>
                      <input
                        type="text"
                        value={item.auditorNote}
                        onChange={(e) => updateItemNote(item.id, e.target.value)}
                        placeholder="Record ticket ID, SHA-256 digest, or audit finding..."
                        className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500 font-mono"
                      />
                    </div>
                  </div>
                )}
              </article>
            );
          })
        )}
      </div>

      {/* Bottom Quick-Export Footer Bar */}
      <div className="bg-slate-900/70 border border-slate-800 rounded-xl px-5 py-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 text-xs text-slate-300">
          <FileCheck2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>
            Ready to archive? Export all <strong className="text-slate-100 tabular-nums">{stats.total}</strong> controls ({stats.completed} verified) with a Web Crypto cryptographic seal.
          </span>
        </div>
        <button
          type="button"
          onClick={handleExportSignedPdf}
          disabled={isExportingPdf || items.length === 0}
          className="px-4 py-2 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-60"
        >
          <Download className="w-3.5 h-3.5" />
          <span>Export Signed PDF Artifact</span>
        </button>
      </div>
    </div>
  );
};
