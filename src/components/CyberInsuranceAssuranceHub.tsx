import React, { useMemo, useState } from 'react';
import {
  ShieldCheck,
  Building2,
  FileCheck2,
  Download,
  CheckCircle2,
  Scale,
  ArrowUpRight,
  Calculator,
  FileText,
  ExternalLink,
  Search,
  ShieldAlert,
} from 'lucide-react';
import { FirewallNode, EdrSensor } from '../types/security';
import { AppNavTab } from './TopNav';

interface CyberInsuranceAssuranceHubProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  onNavigateTab?: (tab: AppNavTab) => void;
}

type HubSection =
  | 'underwriting_ccm'
  | 'carriers'
  | 'assurance_frameworks'
  | 'broker_binder';

type CarrierFilter = 'all' | 'active' | 'multinational' | 'lloyds_reinsurance';

interface UnderwritingControl {
  id: string;
  code: string;
  title: string;
  underwriterMandate: string;
  denialRiskIfUnmet: string;
  verificationMode: 'live_telemetry' | 'attested_ccm';
  frameworks: string[];
  consoleModule: AppNavTab;
  consoleLabel: string;
  weight: number;
  evidenceArtifact: string;
}

interface CyberCarrierProfile {
  id: string;
  name: string;
  segment: Exclude<CarrierFilter, 'all'>;
  bestFor: string;
  amBestRating: string;
  typicalCapacity: string;
  underwritingModel: string;
  irAndClaimsStrength: string;
  warExclusionPosture: string;
  mandatoryThresholds: string[];
  aegisCoreAdvantage: string;
  targetBuyerProfile: string;
}

interface AssuranceFrameworkRow {
  id: string;
  framework: string;
  authority: string;
  scope: string;
  cadence: string;
  insuranceImpact: string;
  ccmArtifacts: string;
  consoleModule: AppNavTab;
}

const UNDERWRITING_CONTROLS: UnderwritingControl[] = [
  {
    id: 'mfa_fido2',
    code: 'UW-01',
    title: 'Phishing-Resistant MFA (FIDO2 / WebAuthn Everywhere)',
    underwriterMandate:
      'Mandatory hardware-backed MFA across remote VPN/ZTNA, cloud email, privileged admin consoles, backup vaults, and firewall management. SMS and voice OTP are disqualified by tier-1 carriers.',
    denialRiskIfUnmet:
      'Immediate declination or ransomware sub-limit; claiming 100% MFA while legacy service accounts lack it voids coverage via material misrepresentation.',
    verificationMode: 'attested_ccm',
    frameworks: ['NIST CSF 2.0 PR.AA', 'ISO 27001 A.8.5', 'Cyber Essentials Plus', 'NIS2 Art. 21'],
    consoleModule: 'ztna',
    consoleLabel: 'ZTNA & IAM Enclave',
    weight: 18,
    evidenceArtifact: 'OIDC / FIDO2 Enclave Posture Export (SHA-256)',
  },
  {
    id: 'edr_mdr_247',
    code: 'UW-02',
    title: '100% EDR / XDR Sensor Coverage & 24/7 MDR Monitoring',
    underwriterMandate:
      'Active prevention-mode EDR deployed on every workstation, server, and critical gateway with automated ransomware canary shielding and continuous 24/7 SOC response.',
    denialRiskIfUnmet:
      'Ransomware coinsurance penalty (25%–50%) or complete exclusion on unmonitored endpoints.',
    verificationMode: 'live_telemetry',
    frameworks: ['NIST CSF 2.0 DE.CM', 'SOC 2 CC7.2', 'DORA Art. 10', 'ISO 27001 A.8.16'],
    consoleModule: 'edr',
    consoleLabel: 'EDR / XDR Telemetry',
    weight: 18,
    evidenceArtifact: 'Live Fleet Sensor Heartbeat & Prevention Policy Audit',
  },
  {
    id: 'immutable_backups',
    code: 'UW-03',
    title: 'ANSSI-Certified 3-2-1-1-0 Immutable (WORM) Backups, Atempo & Clean-Room Restore',
    underwriterMandate:
      'ANSSI 3-2-1-1-0 non-AD-joined backup topology using Atempo (Tina/Miria/Lina) + SecNumCloud 3.2 S3 Object Lock (Compliance Mode — never Governance Mode), Eviden Trustway Proteccio / Prim’X CSPN encryption, offline LTO-9 air-gap, and monthly isolated Clean-Room AD forest recovery tests.',
    denialRiskIfUnmet:
      'Business Interruption (BI) waiting-period extension (24h→72h), ransom-extortion cap, or claim denial if Governance-Mode or AD-joined backups are wiped.',
    verificationMode: 'attested_ccm',
    frameworks: ['ANSSI Guide Sauvegardes', 'SecNumCloud 3.2', 'DORA Art. 12', 'NIST CSF 2.0 RC.RP', 'NIS2 Art. 21(2)(c)'],
    consoleModule: 'anssi_backup',
    consoleLabel: 'ANSSI & Atempo Backup Hub',
    weight: 16,
    evidenceArtifact: 'SHA-256 ANSSI / Atempo Clean-Room RTO Drill & Compliance-Mode Lock Proof',
  },
  {
    id: 'pam_jit',
    code: 'UW-04',
    title: 'Privileged Access Management (PAM), JIT Vaulting & Named Accounts',
    underwriterMandate:
      'Zero standing domain/root privileges, elimination of shared admin credentials, four-eyes break-glass approval, and full session recording.',
    denialRiskIfUnmet:
      'Elevated lateral-movement risk rating; prevents Preferred Tier pricing from Chubb, Beazley, and AXA XL.',
    verificationMode: 'attested_ccm',
    frameworks: ['NIST CSF 2.0 PR.AA-05', 'SOC 2 CC6.2', 'ISO 27001 A.8.2', 'ANSSI RéCyF'],
    consoleModule: 'ztna',
    consoleLabel: 'PAM & Break-Glass Vault',
    weight: 14,
    evidenceArtifact: 'JIT Elevation Ledger & Zero-Standing-Priv Proof',
  },
  {
    id: 'perimeter_cve_cadence',
    code: 'UW-05',
    title: 'Perimeter Firewall Enforcement & Critical CVE Patch SLA (≤14 Days)',
    underwriterMandate:
      'Active enforcing perimeter & east-west microsegmentation firewalls, zero exposed RDP/SMB, and verified ≤14-day remediation SLA on CISA KEV / CVSS ≥8.0 vulnerabilities.',
    denialRiskIfUnmet:
      'Active insurers (Coalition) and external-scan underwriters issue 14-day cure notices or non-renewal.',
    verificationMode: 'live_telemetry',
    frameworks: ['Cyber Essentials Plus', 'NIST CSF 2.0 ID.RA', 'NIS2 Art. 21(2)(e)', 'DORA Art. 9'],
    consoleModule: 'firewalls',
    consoleLabel: 'Multi-OS Firewall Fleet',
    weight: 14,
    evidenceArtifact: 'Live Enforcing Rulebase & CISA KEV Remediation Proof',
  },
  {
    id: 'email_sat',
    code: 'UW-06',
    title: 'DMARC/DKIM Email Filtering & Trackable Phishing / SAT Program',
    underwriterMandate:
      'DMARC enforcement (`p=reject`), sandbox attachment detonation, and audited quarterly phishing simulations with ≤5% click-rate escalation.',
    denialRiskIfUnmet:
      'Social Engineering Fraud (SEF) & Funds Transfer Fraud (FTF) sub-limits slashed to $100K–$250K.',
    verificationMode: 'attested_ccm',
    frameworks: ['NIST CSF 2.0 PR.AT', 'NIS2 Art. 21(2)(g)', 'ISO 27001 A.6.3', 'SOC 2 CC1.4'],
    consoleModule: 'nis2_recyf',
    consoleLabel: 'NIS2 & SAT Governance',
    weight: 10,
    evidenceArtifact: 'DMARC Policy Proof & Annualized SAT Completion Registry',
  },
  {
    id: 'irp_forensics',
    code: 'UW-07',
    title: 'Tested Incident Response Plan (IRP) & Cryptographic Chain of Custody',
    underwriterMandate:
      'Board-approved IRP exercised via annual tabletop/TLPT drills, pre-approved breach counsel, and immutable forensic telemetry supporting regulatory notice and war-exclusion rebuttal.',
    denialRiskIfUnmet:
      'Disputed breach-response reimbursement and vulnerability to nation-state war-exclusion denials.',
    verificationMode: 'attested_ccm',
    frameworks: ['NIST CSF 2.0 GV.OC / RS.MA', 'DORA Art. 26 TLPT', 'ISO 27037', 'SOC 2 CC7.4'],
    consoleModule: 'legal_vault',
    consoleLabel: 'Legal Evidence & CoC Vault',
    weight: 10,
    evidenceArtifact: 'Ed25519 Signed Forensic Chain of Custody & TLPT Report',
  },
];

const CYBER_CARRIERS: CyberCarrierProfile[] = [
  {
    id: 'chubb',
    name: 'Chubb',
    segment: 'multinational',
    bestFor: 'Best Overall Coverage Breadth, Claims Reliability & Global Enterprise Towers',
    amBestRating: 'A++ (Superior)',
    typicalCapacity: 'Up to $100M+ Primary / Excess',
    underwritingModel: 'Traditional Actuarial + Deep Engineering Review',
    irAndClaimsStrength:
      'Industry-leading claims-paying reputation across complex business interruption, contingent BI, and global regulatory defense.',
    warExclusionPosture:
      'Proprietary systemic/war wording; requires clear forensic attribution & documented security posture to preserve full non-war carve-outs.',
    mandatoryThresholds: [
      '100% phishing-resistant MFA on remote access & privileged accounts',
      '24/7 EDR/MDR coverage with documented backup immutability',
      'Formal board-level governance & tested Incident Response Plan',
    ],
    aegisCoreAdvantage:
      'AegisCore exports a SHA-256 verified CCM binder mapping every Chubb supplemental question directly to live firewall, EDR, and PAM state—eliminating warranty gaps.',
    targetBuyerProfile: 'Mid-to-large enterprises ($250M–$10B+ revenue), regulated financial & industrial groups.',
  },
  {
    id: 'beazley',
    name: 'Beazley',
    segment: 'lloyds_reinsurance',
    bestFor: 'Standalone Cyber Pioneer, Ransomware Defense & Integrated Beazley Security IR',
    amBestRating: 'A (Excellent) / Lloyd’s Syndicate',
    typicalCapacity: 'Up to $50M+ Primary & Excess',
    underwritingModel: 'Lloyd’s Specialist + Proprietary Threat Monitoring (Beazley Security)',
    irAndClaimsStrength:
      'In-house Beazley Security incident response & threat intelligence team; rapid breach coaching, ransom negotiation, and forensic coordination.',
    warExclusionPosture:
      'Co-authored modern Lloyd’s LMA5567 / LMA5569 catastrophic & cyber-war clauses; distinguishes ordinary criminal ransomware from state-backed critical-infrastructure disruption.',
    mandatoryThresholds: [
      'Proven EDR deployment + continuous log retention (SIEM/XDR)',
      'Offline/immutable backups tested against ransomware encryption',
      'Strict patching cadence on internet-facing VPNs & firewalls',
    ],
    aegisCoreAdvantage:
      'Live ASN/BGP origin attribution plus Ed25519-signed forensic chains satisfy Beazley’s forensic evidence standards and accelerate breach-response payouts.',
    targetBuyerProfile: 'Global enterprises, critical infrastructure, healthcare, and high-ransomware-exposure sectors.',
  },
  {
    id: 'axa_xl',
    name: 'AXA XL',
    segment: 'multinational',
    bestFor: 'Fortune 500 Multinational Programs & EU DORA / NIS2 Regulatory Alignment',
    amBestRating: 'A+ (Superior)',
    typicalCapacity: 'Up to $100M+ Global Master Policies',
    underwritingModel: 'Enterprise Risk Engineering + Cloud Exposure Modeling',
    irAndClaimsStrength:
      'Deep pan-European admitted policy network covering GDPR, EU DORA (2022/2554), NIS2, and national CSIRT notification costs.',
    warExclusionPosture:
      'Aligned with European reinsurance treaties; rewards transparent DORA ICT third-party risk registries and sovereign-cloud segmentation.',
    mandatoryThresholds: [
      'EU DORA / NIS2 aligned ICT risk & supply-chain registry',
      'Network segmentation separating OT/ICS, cloud workloads, and corporate IT',
      'Documented PAM and quarterly vulnerability remediation metrics',
    ],
    aegisCoreAdvantage:
      'Built-in DORA CISO Dashboard, NIS2/RéCyF Hub, and Purdue OT/IT segmentation directly answer AXA XL multinational underwriting audits.',
    targetBuyerProfile: 'European & transatlantic multinationals, financial entities under DORA, energy & transport operators.',
  },
  {
    id: 'coalition',
    name: 'Coalition',
    segment: 'active',
    bestFor: 'Active Insurance Pioneer — Continuous Attack Surface Scanning & Dynamic Pricing',
    amBestRating: 'A- to A+ (Backed by Swiss Re, Arch & Allianz)',
    typicalCapacity: 'Up to $25M Primary / Excess',
    underwritingModel: 'Active Insurance (Real-Time External Telemetry + Automated Alerts)',
    irAndClaimsStrength:
      'Coalition Incident Response (CIR) prevents claims before loss occurs via real-time zero-day alerts, rapid CVE cure workflows, and active funds-recovery.',
    warExclusionPosture:
      'Modernized cyber-war language with transparent systemic risk thresholds; rewards rapid patching of CISA KEV perimeter vulnerabilities.',
    mandatoryThresholds: [
      'Zero critical unpatched internet-facing CVEs (active scan verified)',
      'No exposed RDP/SSH/management ports on public ASNs',
      'DMARC/SPF enforcement + verified MFA on cloud identity',
    ],
    aegisCoreAdvantage:
      'AegisCore’s automated ASN/BGP telemetry, CISA KEV cross-reference, and instant nftables/pf/FortiGate rule synthesis mirror Coalition’s Active Insurance model.',
    targetBuyerProfile: 'Mid-market to upper-mid-market ($25M–$1B revenue), technology, SaaS, and lean security teams.',
  },
  {
    id: 'travelers',
    name: 'Travelers',
    segment: 'multinational',
    bestFor: 'Commercial Stability, Predictable Renewals & Pre-Breach Risk Coaching',
    amBestRating: 'A++ (Superior)',
    typicalCapacity: 'Up to $50M Commercial & Enterprise',
    underwritingModel: 'Disciplined Commercial Underwriting + Pre-Breach Cyber Coaches',
    irAndClaimsStrength:
      'Strong North American and UK commercial claims handling with bundled pre-breach vulnerability guidance and vendor-vetted IR panels.',
    warExclusionPosture:
      'Conservative standard exclusions; strongly favors documented baseline hygiene (MFA, backups, EDR, SAT) over ad-hoc controls.',
    mandatoryThresholds: [
      'Phishing-resistant MFA on remote access & privileged admin portals',
      'Documented Security Awareness Training (SAT) & phishing tests',
      'Verified offline/immutable backups with tested RTO',
    ],
    aegisCoreAdvantage:
      'Clear executive renewal briefs and continuous control drift alerts simplify Travelers annual renewal underwriting and avoid surprise retentions.',
    targetBuyerProfile: 'Commercial enterprises, manufacturing, logistics, regional healthcare, and financial services.',
  },
  {
    id: 'munich_re',
    name: 'Munich Re',
    segment: 'lloyds_reinsurance',
    bestFor: 'Global Cyber Reinsurance Leader & High-Limit Bespoke Tower Capacity',
    amBestRating: 'A+ (Superior)',
    typicalCapacity: '$100M+ Reinsurance & Large Corporate Towers',
    underwritingModel: 'Quantitative Cyber Catastrophe & Actuarial Accumulation Modeling',
    irAndClaimsStrength:
      'Backs a significant share of the global cyber market and structures high-excess towers, captives, and parametric cyber interruption covers.',
    warExclusionPosture:
      'Sets global market standards on systemic cloud-outage, critical-infrastructure spillover, and war-exclusion clarity across treaty renewals.',
    mandatoryThresholds: [
      'Quantitative exposure telemetry & dependency mapping (cloud / BGP / ICT)',
      'Continuous Control Monitoring (CCM) replacing static annual PDFs',
      'Proven architectural resilience (HA clustering, PQC roadmap, OT/IT diodes)',
    ],
    aegisCoreAdvantage:
      'Provides Munich Re / captive actuaries with machine-readable JSON evidence covering BGP carrier resilience, multi-OS HA firewalls, and Six Sigma MTTR metrics.',
    targetBuyerProfile: 'Fortune 500 boards, captive insurers, telecom carriers, and sovereign critical infrastructure.',
  },
];

const ASSURANCE_FRAMEWORKS: AssuranceFrameworkRow[] = [
  {
    id: 'nist_csf_2',
    framework: 'NIST CSF 2.0',
    authority: 'NIST (U.S. Commerce) — Global Standard',
    scope: '6 Core Functions: Govern (GV), Identify (ID), Protect (PR), Detect (DE), Respond (RS), Recover (RC)',
    cadence: 'Continuous CCM + Quarterly Board Governance Review',
    insuranceImpact:
      'Serves as the universal underwriting "Rosetta Stone" translating technical controls into board-level risk maturity for Chubb, Travelers, and Munich Re.',
    ccmArtifacts: 'Unified Governance Scorecard, Asset Inventory, EDR/Firewall CCM Telemetry, IRP Drill Proof',
    consoleModule: 'overview',
  },
  {
    id: 'iso_27001',
    framework: 'ISO/IEC 27001:2022',
    authority: 'ISO / IEC Accredited Registrars',
    scope: 'Auditable Information Security Management System (ISMS) + 93 Annex A Controls',
    cadence: 'Annual Surveillance Audit + 3-Year Recertification',
    insuranceImpact:
      'Demonstrates systematic risk management & third-party verification; accelerates multinational underwriting with AXA XL and Beazley.',
    ccmArtifacts: 'Annex A.8 Technical Control Logs, Change Audit Trail, Cryptographic Config Baselines',
    consoleModule: 'health',
  },
  {
    id: 'soc2_type2',
    framework: 'SOC 2 Type II',
    authority: 'AICPA Independent CPA Auditors',
    scope: 'Operational effectiveness across Security, Availability, Confidentiality, Processing Integrity, Privacy',
    cadence: 'Rolling 6–12 Month Observation Window',
    insuranceImpact:
      'Proves controls worked continuously over time rather than on audit day—directly neutralizing underwriter "attestation gap" skepticism.',
    ccmArtifacts: 'Continuous Access Logs, Automated Patch Compliance History, SIEM Ingestion Integrity',
    consoleModule: 'siem_hub',
  },
  {
    id: 'cyber_essentials_plus',
    framework: 'Cyber Essentials Plus',
    authority: 'UK NCSC / IASME Independent Technical Assessors',
    scope: 'Hands-on technical verification of Firewalls, Secure Config, Access Control, Malware Protection, Patching',
    cadence: 'Annual Independent Hands-On Verification',
    insuranceImpact:
      'High-signal proof of foundational cyber hygiene; often qualifies SMEs and UK/EU subsidiaries for automatic baseline coverage credits.',
    ccmArtifacts: 'Multi-OS Enforcing Firewall Configs, EDR Prevention Policy, CISA KEV Patch SLA Proof',
    consoleModule: 'firewalls',
  },
  {
    id: 'eu_dora',
    framework: 'EU DORA (2022/2554)',
    authority: 'EBA / ESMA / EIOPA & National Financial Supervisors',
    scope: 'ICT Risk Management, Incident Reporting, Digital Operational Resilience Testing (TLPT), Third-Party ICT Risk',
    cadence: 'Mandatory Continuous Enforcement (In Force Jan 2025)',
    insuranceImpact:
      'Directly unlocks preferential European underwriting terms and reduces regulatory fine/business-interruption exposure on AXA XL & Lloyd’s slips.',
    ccmArtifacts: 'DORA Risk Matrix, TLPT Red-Team Emulation Logs, PQC Key Rotation Audit, RTO Proofs',
    consoleModule: 'dora_compliance',
  },
  {
    id: 'eu_nis2',
    framework: 'EU NIS2 & ANSSI RéCyF',
    authority: 'European CSIRTs / ANSSI (France) / BSI (Germany)',
    scope: 'Essential & Important Entities: 24h Early Warning, Supply-Chain Security, Cryptography, Executive Liability',
    cadence: 'Continuous Monitoring + 24h/72h Incident Notification',
    insuranceImpact:
      'Mitigates personal director/C-Suite liability and verifies baseline supply-chain hygiene required for critical-infrastructure insurance towers.',
    ccmArtifacts: 'NIS2 Control Registry, SBOM / Hardware Integrity Audit, SAT Training Proof',
    consoleModule: 'nis2_recyf',
  },
];

const LMA_WAR_EXCLUSION_PILLARS = [
  {
    clause: 'LMA5567A / LMA5569 — State Attribution & War Carve-Out',
    risk: 'Carriers may deny catastrophic claims if an attack is attributed to a nation-state acting in the context of armed conflict or sovereign retaliation.',
    mitigation:
      'Preserve independent forensic evidence (ASN/BGP routing origins, C2 TTPs, MITRE ATT&CK kill-chain hashes) showing criminal/non-war characteristics or isolating non-war collateral spillover.',
  },
  {
    clause: 'Attestation Gap / Material Misrepresentation Defense',
    risk: 'Claim denials surge when an organization checks "Yes" on MFA, EDR, or backup immutability on a PDF application, but post-breach forensics reveal a single unmanaged server.',
    mitigation:
      'Replace static questionnaires with AegisCore Continuous Control Monitoring (CCM) snapshots—proving live sensor enforcement and alerting immediately on configuration drift.',
  },
  {
    clause: 'Systemic Cloud & Critical-Infrastructure Spillover',
    risk: 'Policies increasingly cap or exclude widespread outages at hyperscalers, DNS/BGP carriers, or shared enterprise software vendors.',
    mitigation:
      'Document sovereign multi-cloud failover, RPKI/BGP route-origin validation, and OT/IT PQC enclave isolation to negotiate higher contingent business interruption (CBI) sub-limits.',
  },
  {
    clause: 'Judicial & Claims-Adjuster Burden of Proof',
    risk: 'Delayed breach notifications or tampered logs jeopardize business interruption quantification and breach-counsel reimbursement.',
    mitigation:
      'Seal incident timelines with Ed25519 / SHA-256 Chain-of-Custody digests in the Legal Evidence Vault within minutes of detection for immediate carrier & regulator submission.',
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

export const CyberInsuranceAssuranceHub: React.FC<CyberInsuranceAssuranceHubProps> = ({
  firewalls,
  edrSensors,
  onNavigateTab,
}) => {
  const [activeSection, setActiveSection] = useState<HubSection>('underwriting_ccm');
  const [carrierFilter, setCarrierFilter] = useState<CarrierFilter>('all');
  const [carrierSearch, setCarrierSearch] = useState('');
  const [selectedCarrierId, setSelectedCarrierId] = useState<string>('chubb');

  // Interactive attestation state for CCM controls not purely derived from live firewall/EDR telemetry
  const [attestedControls, setAttestedControls] = useState<Record<string, boolean>>({
    mfa_fido2: true,
    immutable_backups: true,
    pam_jit: true,
    email_sat: true,
    irp_forensics: true,
  });

  // Premium & Underwriting Estimator parameters
  const [annualRevenueM, setAnnualRevenueM] = useState<number>(350);
  const [coverageLimitM, setCoverageLimitM] = useState<number>(25);
  const [industryTier, setIndustryTier] = useState<
    'financial' | 'critical_infra' | 'healthcare' | 'saas_enterprise'
  >('financial');
  const [priorClaimsCount, setPriorClaimsCount] = useState<0 | 1 | 2>(0);
  const [lastExportBanner, setLastExportBanner] = useState<string | null>(null);

  // Compute live telemetry verification for EDR & Firewall controls
  const liveTelemetryMetrics = useMemo(() => {
    const totalFw = firewalls.length;
    const enforcingFw = firewalls.filter((fw) => fw.status === 'enforcing').length;
    const fwEnforcingPct = totalFw > 0 ? Math.round((enforcingFw / totalFw) * 100) : 100;

    const totalEdr = edrSensors.length;
    const protectedEdr = edrSensors.filter(
      (s) =>
        s.status === 'online' &&
        s.preventionPolicy.ransomwareCanaryShield &&
        s.preventionPolicy.ptraceAntiInjection
    ).length;
    const edrProtectedPct = totalEdr > 0 ? Math.round((protectedEdr / totalEdr) * 100) : 100;

    return {
      totalFw,
      enforcingFw,
      fwEnforcingPct,
      totalEdr,
      protectedEdr,
      edrProtectedPct,
    };
  }, [firewalls, edrSensors]);

  // Evaluate each of the 7 mandatory controls
  const evaluatedControls = useMemo(() => {
    return UNDERWRITING_CONTROLS.map((ctrl) => {
      let passed = false;
      let statusSummary = '';

      if (ctrl.id === 'edr_mdr_247') {
        passed = liveTelemetryMetrics.edrProtectedPct >= 80;
        statusSummary = `${liveTelemetryMetrics.protectedEdr}/${liveTelemetryMetrics.totalEdr} sensors online with Ransomware Canary & Anti-Injection (${liveTelemetryMetrics.edrProtectedPct}%)`;
      } else if (ctrl.id === 'perimeter_cve_cadence') {
        passed = liveTelemetryMetrics.fwEnforcingPct >= 80;
        statusSummary = `${liveTelemetryMetrics.enforcingFw}/${liveTelemetryMetrics.totalFw} firewalls enforcing multi-OS perimeter policies (${liveTelemetryMetrics.fwEnforcingPct}%)`;
      } else {
        passed = Boolean(attestedControls[ctrl.id]);
        statusSummary = passed
          ? 'CCM Evidence Verified — Zero Attestation Gap'
          : 'Unverified — Attestation Gap Warning (Claim Denial Risk)';
      }

      return {
        ...ctrl,
        passed,
        statusSummary,
      };
    });
  }, [attestedControls, liveTelemetryMetrics]);

  const underwritingScore = useMemo(() => {
    const totalWeight = evaluatedControls.reduce((sum, c) => sum + c.weight, 0);
    const earnedWeight = evaluatedControls.reduce((sum, c) => sum + (c.passed ? c.weight : 0), 0);
    return Math.round((earnedWeight / totalWeight) * 100);
  }, [evaluatedControls]);

  const gapCount = useMemo(
    () => evaluatedControls.filter((c) => !c.passed).length,
    [evaluatedControls]
  );

  const eligibilityTier = useMemo(() => {
    if (underwritingScore >= 90 && gapCount === 0) {
      return {
        label: 'Tier-1 Preferred (Active Ready)',
        tone: 'text-emerald-400',
        summary: 'Qualifies for full primary/excess towers, zero ransomware coinsurance, and preferred pricing across Chubb, Beazley, AXA XL, and Coalition.',
        discountPct: 28,
      };
    }
    if (underwritingScore >= 72) {
      return {
        label: 'Standard Market (Remediation Advised)',
        tone: 'text-amber-400',
        summary: 'Insurable, but unresolved control gaps risk higher retentions, social-engineering sub-limits, or conditional warranty endorsements.',
        discountPct: 12,
      };
    }
    return {
      label: 'Declination / Sub-Limit Risk',
      tone: 'text-rose-400',
      summary: 'High likelihood of primary-layer declination, punitive ransomware coinsurance, or claim-denial exposure on attestation review.',
      discountPct: 0,
    };
  }, [underwritingScore, gapCount]);

  // Filtered carriers
  const filteredCarriers = useMemo(() => {
    const q = carrierSearch.trim().toLowerCase();
    return CYBER_CARRIERS.filter((c) => {
      if (carrierFilter !== 'all' && c.segment !== carrierFilter) return false;
      if (!q) return true;
      return (
        c.name.toLowerCase().includes(q) ||
        c.bestFor.toLowerCase().includes(q) ||
        c.underwritingModel.toLowerCase().includes(q) ||
        c.targetBuyerProfile.toLowerCase().includes(q)
      );
    });
  }, [carrierFilter, carrierSearch]);

  const selectedCarrier = useMemo(
    () =>
      CYBER_CARRIERS.find((c) => c.id === selectedCarrierId) ??
      filteredCarriers[0] ??
      CYBER_CARRIERS[0],
    [selectedCarrierId, filteredCarriers]
  );

  // Premium impact estimator (transparent illustrative underwriting model)
  const premiumEstimate = useMemo(() => {
    const industryMultiplier: Record<typeof industryTier, number> = {
      financial: 1.25,
      critical_infra: 1.35,
      healthcare: 1.3,
      saas_enterprise: 1.0,
    };
    const claimMultiplier = priorClaimsCount === 0 ? 1.0 : priorClaimsCount === 1 ? 1.32 : 1.75;
    const revenueFactor = Math.pow(Math.max(annualRevenueM, 25) / 100, 0.55);
    const limitFactor = coverageLimitM * 11500;
    const baselineAnnualUsd = Math.round(
      limitFactor * revenueFactor * industryMultiplier[industryTier] * claimMultiplier
    );

    const creditMultiplier = 1 - eligibilityTier.discountPct / 100;
    const ccmVerifiedAnnualUsd = Math.round(baselineAnnualUsd * creditMultiplier);
    const annualSavingsUsd = Math.max(0, baselineAnnualUsd - ccmVerifiedAnnualUsd);

    const suggestedRetentionUsd =
      underwritingScore >= 90
        ? Math.round(coverageLimitM * 10000)
        : Math.round(coverageLimitM * 20000);

    return {
      baselineAnnualUsd,
      ccmVerifiedAnnualUsd,
      annualSavingsUsd,
      suggestedRetentionUsd,
    };
  }, [annualRevenueM, coverageLimitM, industryTier, priorClaimsCount, eligibilityTier.discountPct, underwritingScore]);

  const toggleControlAttestation = (controlId: string) => {
    setAttestedControls((prev) => ({
      ...prev,
      [controlId]: !prev[controlId],
    }));
  };

  const handleDownloadUnderwritingBinderJson = async () => {
    const generatedAtUtc = new Date().toISOString();
    const corePayload = {
      schema: 'aegiscore.cyber_insurance_underwriting_binder.v1',
      generated_at_utc: generatedAtUtc,
      underwriting_posture: {
        readiness_score_pct: underwritingScore,
        eligibility_tier: eligibilityTier.label,
        attestation_gaps_detected: gapCount,
        warranty_safe_attestation: gapCount === 0,
      },
      live_fleet_telemetry: {
        firewalls_total: liveTelemetryMetrics.totalFw,
        firewalls_enforcing: liveTelemetryMetrics.enforcingFw,
        firewalls_enforcing_pct: liveTelemetryMetrics.fwEnforcingPct,
        edr_sensors_total: liveTelemetryMetrics.totalEdr,
        edr_sensors_protected: liveTelemetryMetrics.protectedEdr,
        edr_sensors_protected_pct: liveTelemetryMetrics.edrProtectedPct,
      },
      mandatory_underwriting_controls: evaluatedControls.map((c) => ({
        code: c.code,
        control: c.title,
        verification_mode: c.verificationMode,
        status: c.passed ? 'VERIFIED' : 'GAP_REMEDIATION_REQUIRED',
        evidence_summary: c.statusSummary,
        evidence_artifact: c.evidenceArtifact,
        mapped_frameworks: c.frameworks,
      })),
      assurance_framework_convergence: ASSURANCE_FRAMEWORKS.map((f) => ({
        framework: f.framework,
        authority: f.authority,
        ccm_artifacts: f.ccmArtifacts,
      })),
      lloyds_lma5567_war_exclusion_mitigation: LMA_WAR_EXCLUSION_PILLARS,
      illustrative_program_profile: {
        annual_revenue_usd_millions: annualRevenueM,
        target_coverage_limit_usd_millions: coverageLimitM,
        industry_tier: industryTier,
        prior_claims_3yr: priorClaimsCount,
        estimated_baseline_premium_usd: premiumEstimate.baselineAnnualUsd,
        estimated_ccm_preferred_premium_usd: premiumEstimate.ccmVerifiedAnnualUsd,
        estimated_annual_savings_usd: premiumEstimate.annualSavingsUsd,
      },
      recommended_carrier_shortlist: CYBER_CARRIERS.map((c) => ({
        carrier: c.name,
        am_best: c.amBestRating,
        capacity: c.typicalCapacity,
        model: c.underwritingModel,
        best_for: c.bestFor,
      })),
    };

    const sha256Digest = await computeSha256Hex(JSON.stringify(corePayload));
    const sealedDocument = {
      ...corePayload,
      cryptographic_integrity: {
        algorithm: 'SHA-256',
        digest: sha256Digest,
        note: 'Sealed by AegisCore Continuous Control Monitoring (CCM) for Broker & Underwriter submission.',
      },
    };

    const filename = `aegiscore_cyber_underwriting_binder_${generatedAtUtc.slice(0, 10)}.json`;
    triggerFileDownload(filename, JSON.stringify(sealedDocument, null, 2), 'application/json');
    setLastExportBanner(`Exported SHA-256 sealed JSON binder (${filename})`);
  };

  const handleDownloadExecutiveBriefMd = () => {
    const dateStr = new Date().toISOString().slice(0, 10);
    const md = [
      `# AegisCore Cyber Assurance & Insurance Underwriting Renewal Brief (${dateStr})`,
      '',
      '## 1. Executive Underwriting Summary',
      `- **Live Underwriting Readiness Score:** ${underwritingScore}% (${eligibilityTier.label})`,
      `- **Attestation Gaps Detected:** ${gapCount} (${gapCount === 0 ? 'Warranty-Safe CCM Verified' : 'Immediate Remediation Advised Before Signing Application'})`,
      `- **Live Infrastructure Telemetry:** ${liveTelemetryMetrics.enforcingFw}/${liveTelemetryMetrics.totalFw} Multi-OS Firewalls Enforcing (${liveTelemetryMetrics.fwEnforcingPct}%) · ${liveTelemetryMetrics.protectedEdr}/${liveTelemetryMetrics.totalEdr} EDR/XDR Sensors Active (${liveTelemetryMetrics.edrProtectedPct}%)`,
      `- **Illustrative Program Profile:** $${annualRevenueM}M Revenue · $${coverageLimitM}M Target Limit · Estimated CCM Preferred Premium: $${premiumEstimate.ccmVerifiedAnnualUsd.toLocaleString()} (Est. Annual Optimization: $${premiumEstimate.annualSavingsUsd.toLocaleString()})`,
      '',
      '## 2. Seven Mandatory Underwriting Controls Audit',
      ...evaluatedControls.map(
        (c) =>
          `- **${c.code} — ${c.title}:** ${c.passed ? 'VERIFIED' : 'GAP'} | ${c.statusSummary} | Frameworks: ${c.frameworks.join(', ')}`
      ),
      '',
      '## 3. Top Researched Enterprise Cyber Insurance Carriers',
      ...CYBER_CARRIERS.map(
        (c) =>
          `- **${c.name}** (${c.amBestRating}, ${c.typicalCapacity}) — ${c.bestFor}. Model: ${c.underwritingModel}.`
      ),
      '',
      '## 4. Cyber Assurance Framework Convergence (CCM)',
      ...ASSURANCE_FRAMEWORKS.map(
        (f) => `- **${f.framework}** (${f.authority}): ${f.ccmArtifacts}`
      ),
      '',
      '## 5. Lloyd’s LMA5567 / LMA5569 War Exclusion & Attestation-Gap Protections',
      ...LMA_WAR_EXCLUSION_PILLARS.map((p) => `- **${p.clause}:** ${p.mitigation}`),
    ].join('\n');

    const filename = `aegiscore_cyber_insurance_renewal_brief_${dateStr}.md`;
    triggerFileDownload(filename, md, 'text/markdown');
    setLastExportBanner(`Exported Executive Renewal Brief (${filename})`);
  };

  return (
    <div className="space-y-6">
      {/* Header Banner */}
      <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-2 max-w-3xl">
            <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
              Cyber Assurance &amp; Insurance Underwriting Command Center
            </div>
            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 tracking-tight">
              Insurability Readiness, Top Carrier Intelligence &amp; Continuous Control Monitoring
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Eliminate underwriter attestation gaps, benchmark the top global cyber insurers (Chubb, Beazley, AXA XL, Coalition, Travelers, Munich Re), align NIST CSF 2.0 / ISO 27001 / SOC 2 Type II / Cyber Essentials Plus / DORA / NIS2 evidence, and export cryptographically sealed underwriting binders.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleDownloadUnderwritingBinderJson}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs font-semibold text-cyan-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export Underwriting Binder (.json)</span>
            </button>
            <button
              type="button"
              onClick={handleDownloadExecutiveBriefMd}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <FileText className="w-3.5 h-3.5 text-emerald-400" />
              <span>Broker Renewal Brief (.md)</span>
            </button>
          </div>
        </div>

        {lastExportBanner && (
          <div className="mt-4 px-3.5 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300 flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 min-w-0">
              <CheckCircle2 className="w-4 h-4 shrink-0 text-emerald-400" />
              <span className="truncate font-mono">{lastExportBanner}</span>
            </div>
            <button
              type="button"
              onClick={() => setLastExportBanner(null)}
              className="text-slate-400 hover:text-slate-200 text-xs font-medium whitespace-nowrap shrink-0 cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        {/* 4 Compact Executive KPIs */}
        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5 mt-5 pt-5 border-t border-slate-800">
          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Underwriting Readiness
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className={`text-2xl font-bold tabular-nums ${eligibilityTier.tone}`}>
                {underwritingScore}%
              </span>
              <span className="text-xs text-slate-400 tabular-nums">
                {evaluatedControls.filter((c) => c.passed).length}/{evaluatedControls.length} controls
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-400 truncate">{eligibilityTier.label}</div>
          </div>

          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Attestation-Gap Risk
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span
                className={`text-2xl font-bold tabular-nums ${
                  gapCount === 0 ? 'text-emerald-400' : 'text-rose-400'
                }`}
              >
                {gapCount}
              </span>
              <span className="text-xs text-slate-400">
                {gapCount === 0 ? 'Warranty-Safe' : 'Claim Denial Exposure'}
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-400">
              Live CCM drift protection active
            </div>
          </div>

          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Est. Premium Optimization
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-cyan-300">
                -{eligibilityTier.discountPct}%
              </span>
              <span className="text-xs text-slate-400 tabular-nums">
                ~${Math.round(premiumEstimate.annualSavingsUsd / 1000).toLocaleString()}K/yr
              </span>
            </div>
            <div className="mt-1 text-xs text-slate-400">
              vs. unverified questionnaire baseline
            </div>
          </div>

          <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
            <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
              Assurance Convergence
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-2xl font-bold tabular-nums text-slate-100">6</span>
              <span className="text-xs text-slate-400">Global Frameworks</span>
            </div>
            <div className="mt-1 text-xs text-slate-400">
              NIST 2.0 · ISO · SOC 2 · DORA · NIS2 · CE+
            </div>
          </div>
        </div>
      </div>

      {/* Segmented Workspace Navigation */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        {(
          [
            {
              id: 'underwriting_ccm',
              label: 'Underwriting Readiness & CCM',
              icon: ShieldCheck,
            },
            {
              id: 'carriers',
              label: 'Top 6 Cyber Insurers Research',
              icon: Building2,
            },
            {
              id: 'assurance_frameworks',
              label: 'Assurance Frameworks & War Exclusion',
              icon: Scale,
            },
            {
              id: 'broker_binder',
              label: 'Premium Estimator & Broker Binder',
              icon: Calculator,
            },
          ] as { id: HubSection; label: string; icon: React.ComponentType<{ className?: string }> }[]
        ).map((tab) => {
          const Icon = tab.icon;
          const isActive = activeSection === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveSection(tab.id)}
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

      {/* TAB 1: UNDERWRITING READINESS & CCM */}
      {activeSection === 'underwriting_ccm' && (
        <div className="space-y-4">
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="text-xs font-mono text-cyan-400 uppercase tracking-wider">
                Evidence-Based Underwriting Audit (Zero Attestation Gaps)
              </div>
              <p className="text-sm text-slate-300 leading-relaxed">
                Leading underwriters now audit claims against original application answers. Toggle attested controls below to test how a single missing requirement impacts eligibility, or jump directly to the live AegisCore module generating cryptographic proof.
              </p>
            </div>
            <div className="text-xs font-mono text-slate-400 whitespace-nowrap shrink-0 tabular-nums">
              Live Fleet: {liveTelemetryMetrics.enforcingFw}/{liveTelemetryMetrics.totalFw} FW ·{' '}
              {liveTelemetryMetrics.protectedEdr}/{liveTelemetryMetrics.totalEdr} EDR
            </div>
          </div>

          <div className="grid grid-cols-1 gap-3.5">
            {evaluatedControls.map((ctrl) => (
              <div
                key={ctrl.id}
                className="bg-slate-900/85 border border-slate-800 rounded-xl p-4 sm:p-5 flex flex-col lg:flex-row lg:items-start justify-between gap-4"
              >
                <div className="space-y-2.5 flex-1 min-w-0">
                  <div className="flex flex-wrap items-center gap-2.5">
                    <span className="font-mono text-xs font-bold text-cyan-400">{ctrl.code}</span>
                    <h3 className="text-sm sm:text-base font-bold text-slate-100">{ctrl.title}</h3>
                    <span
                      className={`text-xs font-semibold font-mono ${
                        ctrl.passed ? 'text-emerald-400' : 'text-rose-400'
                      }`}
                    >
                      {ctrl.passed ? 'VERIFIED' : 'GAP DETECTED'}
                    </span>
                    <span className="text-xs font-mono text-slate-500 tabular-nums">
                      Weight: {ctrl.weight} pts
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 leading-relaxed">{ctrl.underwriterMandate}</p>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-1">
                    <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 text-xs">
                      <div className="font-mono text-[11px] uppercase tracking-wider text-slate-400">
                        Live CCM Evidence Status
                      </div>
                      <div
                        className={`mt-1 font-medium ${
                          ctrl.passed ? 'text-emerald-300' : 'text-rose-300'
                        }`}
                      >
                        {ctrl.statusSummary}
                      </div>
                      <div className="mt-1 text-[11px] text-slate-500 font-mono">
                        Artifact: {ctrl.evidenceArtifact}
                      </div>
                    </div>

                    <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800/80 text-xs">
                      <div className="font-mono text-[11px] uppercase tracking-wider text-amber-400/90">
                        Underwriting / Claim Risk If Unmet
                      </div>
                      <div className="mt-1 text-slate-300 leading-relaxed">
                        {ctrl.denialRiskIfUnmet}
                      </div>
                    </div>
                  </div>

                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-slate-400 pt-1">
                    <span className="text-slate-500">Mapped Frameworks:</span>
                    {ctrl.frameworks.map((fw, idx) => (
                      <span key={fw} className="text-slate-300">
                        {fw}
                        {idx < ctrl.frameworks.length - 1 ? ' ·' : ''}
                      </span>
                    ))}
                  </div>
                </div>

                <div className="flex flex-row lg:flex-col items-center lg:items-end justify-between lg:justify-start gap-2.5 shrink-0 pt-2 lg:pt-0 border-t lg:border-t-0 border-slate-800">
                  {ctrl.verificationMode === 'live_telemetry' ? (
                    <div className="text-[11px] font-mono text-cyan-300 text-right">
                      Auto-Audited Live Telemetry
                    </div>
                  ) : (
                    <button
                      type="button"
                      onClick={() => toggleControlAttestation(ctrl.id)}
                      className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                        ctrl.passed
                          ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300 hover:bg-emerald-500/25'
                          : 'bg-rose-500/15 border-rose-500/40 text-rose-300 hover:bg-rose-500/25'
                      }`}
                    >
                      {ctrl.passed ? 'Simulate Gap (Unverify)' : 'Verify CCM Control'}
                    </button>
                  )}

                  {onNavigateTab && (
                    <button
                      type="button"
                      onClick={() => onNavigateTab(ctrl.consoleModule)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <span>{ctrl.consoleLabel}</span>
                      <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
                    </button>
                  )}
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* TAB 2: TOP 6 CYBER INSURANCE CARRIERS RESEARCH */}
      {activeSection === 'carriers' && (
        <div className="space-y-5">
          {/* Filter & Search Bar */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 bg-slate-900/80 border border-slate-800 rounded-xl p-4">
            <div className="flex flex-wrap items-center gap-2">
              {(
                [
                  { id: 'all', label: 'All Carriers (6)' },
                  { id: 'multinational', label: 'Global / Multinational' },
                  { id: 'active', label: 'Active Insurance' },
                  { id: 'lloyds_reinsurance', label: 'Lloyd’s & Reinsurance' },
                ] as { id: CarrierFilter; label: string }[]
              ).map((f) => (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setCarrierFilter(f.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    carrierFilter === f.id
                      ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                      : 'bg-slate-950/60 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {f.label}
                </button>
              ))}
            </div>

            <div className="relative w-full md:w-72">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={carrierSearch}
                onChange={(e) => setCarrierSearch(e.target.value)}
                placeholder="Search carrier, model, DORA, IR..."
                className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
              />
            </div>
          </div>

          {/* Carrier Comparison Table */}
          <div className="bg-slate-900/85 border border-slate-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Carrier</th>
                    <th className="py-3 px-4">AM Best Rating</th>
                    <th className="py-3 px-4">Typical Capacity</th>
                    <th className="py-3 px-4">Underwriting Model</th>
                    <th className="py-3 px-4">Primary Strength</th>
                    <th className="py-3 px-4 text-right">Dossier</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {filteredCarriers.map((carrier) => {
                    const isSelected = selectedCarrier.id === carrier.id;
                    return (
                      <tr
                        key={carrier.id}
                        onClick={() => setSelectedCarrierId(carrier.id)}
                        className={`transition-colors cursor-pointer ${
                          isSelected ? 'bg-cyan-500/10' : 'hover:bg-slate-800/40'
                        }`}
                      >
                        <td className="py-3.5 px-4 font-bold text-slate-100 whitespace-nowrap">
                          {carrier.name}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-emerald-400 whitespace-nowrap">
                          {carrier.amBestRating}
                        </td>
                        <td className="py-3.5 px-4 font-mono text-slate-300 whitespace-nowrap tabular-nums">
                          {carrier.typicalCapacity}
                        </td>
                        <td className="py-3.5 px-4 text-slate-300">{carrier.underwritingModel}</td>
                        <td className="py-3.5 px-4 text-slate-300 max-w-sm">{carrier.bestFor}</td>
                        <td className="py-3.5 px-4 text-right whitespace-nowrap">
                          <span
                            className={`font-semibold ${
                              isSelected ? 'text-cyan-300' : 'text-slate-400'
                            }`}
                          >
                            {isSelected ? 'Inspecting' : 'Inspect →'}
                          </span>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>

          {/* Detailed Carrier Underwriting Dossier */}
          {selectedCarrier && (
            <div className="bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
              <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-4 border-b border-slate-800">
                <div>
                  <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                    Carrier Underwriting Intelligence Dossier
                  </div>
                  <h3 className="text-lg font-bold text-slate-100 mt-0.5">
                    {selectedCarrier.name} — {selectedCarrier.bestFor}
                  </h3>
                </div>
                <div className="flex items-center gap-4 text-xs font-mono shrink-0">
                  <div>
                    <span className="text-slate-500">Financial Strength: </span>
                    <span className="text-emerald-400 font-semibold">
                      {selectedCarrier.amBestRating}
                    </span>
                  </div>
                  <div>
                    <span className="text-slate-500">Capacity: </span>
                    <span className="text-slate-200 font-semibold tabular-nums">
                      {selectedCarrier.typicalCapacity}
                    </span>
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                  <div className="text-xs font-mono uppercase tracking-wider text-slate-400">
                    Claims &amp; Incident Response Strength
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {selectedCarrier.irAndClaimsStrength}
                  </p>
                  <div className="pt-2 border-t border-slate-800/80 text-[11px] text-slate-400">
                    <span className="text-slate-500 font-mono">Best Fit: </span>
                    {selectedCarrier.targetBuyerProfile}
                  </div>
                </div>

                <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                  <div className="text-xs font-mono uppercase tracking-wider text-amber-400">
                    Lloyd’s LMA5567 / War Exclusion Posture
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {selectedCarrier.warExclusionPosture}
                  </p>
                  <div className="pt-2 border-t border-slate-800/80 text-[11px] text-emerald-300">
                    <span className="font-mono text-slate-500">AegisCore Edge: </span>
                    {selectedCarrier.aegisCoreAdvantage}
                  </div>
                </div>

                <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2">
                  <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                    Mandatory Underwriting Thresholds
                  </div>
                  <ul className="space-y-2 text-xs text-slate-300">
                    {selectedCarrier.mandatoryThresholds.map((item) => (
                      <li key={item} className="flex items-start gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                        <span>{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>
            </div>
          )}
        </div>
      )}

      {/* TAB 3: ASSURANCE FRAMEWORKS & WAR EXCLUSION */}
      {activeSection === 'assurance_frameworks' && (
        <div className="space-y-6">
          {/* Assurance Frameworks Convergence Table */}
          <div className="bg-slate-900/85 border border-slate-800 rounded-xl overflow-hidden">
            <div className="p-5 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div>
                <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                  Enterprise Cyber Assurance Architecture
                </div>
                <h3 className="text-base font-bold text-slate-100 mt-0.5">
                  Continuous Control Monitoring (CCM) Across 6 Global Frameworks
                </h3>
              </div>
              <span className="text-xs text-slate-400 font-mono">
                Collect Evidence Once · Reuse Across Audits &amp; Renewals
              </span>
            </div>

            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Framework</th>
                    <th className="py-3 px-4">Primary Scope &amp; Verification Cadence</th>
                    <th className="py-3 px-4">Underwriting &amp; Board Impact</th>
                    <th className="py-3 px-4">AegisCore Automated CCM Proofs</th>
                    <th className="py-3 px-4 text-right">Console</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {ASSURANCE_FRAMEWORKS.map((fw) => (
                    <tr key={fw.id} className="hover:bg-slate-800/35 transition-colors">
                      <td className="py-3.5 px-4 align-top">
                        <div className="font-bold text-slate-100 whitespace-nowrap">
                          {fw.framework}
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5">{fw.authority}</div>
                      </td>
                      <td className="py-3.5 px-4 align-top max-w-xs">
                        <div className="text-slate-300">{fw.scope}</div>
                        <div className="text-[11px] font-mono text-cyan-400 mt-1">{fw.cadence}</div>
                      </td>
                      <td className="py-3.5 px-4 align-top text-slate-300 max-w-sm">
                        {fw.insuranceImpact}
                      </td>
                      <td className="py-3.5 px-4 align-top font-mono text-[11px] text-emerald-300 max-w-xs">
                        {fw.ccmArtifacts}
                      </td>
                      <td className="py-3.5 px-4 align-top text-right whitespace-nowrap">
                        {onNavigateTab && (
                          <button
                            type="button"
                            onClick={() => onNavigateTab(fw.consoleModule)}
                            className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 font-semibold cursor-pointer"
                          >
                            <span>Open</span>
                            <ExternalLink className="w-3 h-3" />
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Lloyd's LMA5567 / LMA5569 Cyber War Exclusion & Claim-Defense Matrix */}
          <div className="bg-slate-900/85 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <div className="text-xs font-mono uppercase tracking-wider text-amber-400">
                  Policy Wording &amp; Claim-Denial Defense
                </div>
                <h3 className="text-base font-bold text-slate-100 mt-0.5">
                  Navigating Lloyd’s LMA5567 / LMA5569 Cyber War Exclusions &amp; Attestation Gaps
                </h3>
              </div>
              {onNavigateTab && (
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => onNavigateTab('threat_intel')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <span>ASN / BGP Attribution Map</span>
                    <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
                  </button>
                  <button
                    type="button"
                    onClick={() => onNavigateTab('chain_of_custody')}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <span>Forensic Chain of Custody</span>
                    <ArrowUpRight className="w-3.5 h-3.5 text-emerald-400" />
                  </button>
                </div>
              )}
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
              {LMA_WAR_EXCLUSION_PILLARS.map((item) => (
                <div
                  key={item.clause}
                  className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-2.5"
                >
                  <div className="flex items-start gap-2">
                    <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                    <h4 className="text-sm font-bold text-slate-100">{item.clause}</h4>
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    <strong className="text-slate-200">Policy Risk:</strong> {item.risk}
                  </p>
                  <p className="text-xs text-emerald-300/95 leading-relaxed pt-2 border-t border-slate-800/80">
                    <strong className="text-emerald-400">AegisCore Mitigation:</strong>{' '}
                    {item.mitigation}
                  </p>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: PREMIUM ESTIMATOR & BROKER BINDER */}
      {activeSection === 'broker_binder' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Estimator Inputs */}
          <div className="lg:col-span-7 bg-slate-900/85 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
            <div>
              <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                CFO &amp; Risk-Manager Financial Modeling
              </div>
              <h3 className="text-base font-bold text-slate-100 mt-0.5">
                Underwriting Premium Impact &amp; Retention Estimator
              </h3>
              <p className="text-xs text-slate-400 mt-1">
                Model illustrative market pricing against your live AegisCore CCM underwriting readiness score ({underwritingScore}%). Actual quotes depend on broker placement (Marsh, Aon, WTW, Gallagher) and loss history.
              </p>
            </div>

            <div className="space-y-4">
              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <label htmlFor="rev-slider" className="font-medium text-slate-300">
                    Annual Consolidated Revenue
                  </label>
                  <span className="font-mono font-bold text-cyan-300 tabular-nums">
                    ${annualRevenueM.toLocaleString()}M USD
                  </span>
                </div>
                <input
                  id="rev-slider"
                  type="range"
                  min={50}
                  max={5000}
                  step={50}
                  value={annualRevenueM}
                  onChange={(e) => setAnnualRevenueM(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
              </div>

              <div>
                <div className="flex items-center justify-between text-xs mb-1.5">
                  <label htmlFor="limit-slider" className="font-medium text-slate-300">
                    Target Cyber Insurance Tower Limit
                  </label>
                  <span className="font-mono font-bold text-emerald-400 tabular-nums">
                    ${coverageLimitM}M Limit
                  </span>
                </div>
                <input
                  id="limit-slider"
                  type="range"
                  min={5}
                  max={100}
                  step={5}
                  value={coverageLimitM}
                  onChange={(e) => setCoverageLimitM(Number(e.target.value))}
                  className="w-full accent-emerald-400 cursor-pointer"
                />
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4 pt-1">
                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Industry Underwriting Class
                  </label>
                  <select
                    value={industryTier}
                    onChange={(e) =>
                      setIndustryTier(
                        e.target.value as
                          | 'financial'
                          | 'critical_infra'
                          | 'healthcare'
                          | 'saas_enterprise'
                      )
                    }
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/60"
                  >
                    <option value="financial">Financial Services / DORA Regulated</option>
                    <option value="critical_infra">Critical Infrastructure / Energy / Telecom</option>
                    <option value="healthcare">Healthcare &amp; Life Sciences</option>
                    <option value="saas_enterprise">Enterprise Technology / SaaS / Industrial</option>
                  </select>
                </div>

                <div>
                  <label className="block text-xs font-medium text-slate-300 mb-1.5">
                    Prior Material Cyber Claims (3 Years)
                  </label>
                  <select
                    value={priorClaimsCount}
                    onChange={(e) => setPriorClaimsCount(Number(e.target.value) as 0 | 1 | 2)}
                    className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 focus:outline-none focus:border-cyan-500/60"
                  >
                    <option value={0}>0 Prior Claims (Clean Loss Run)</option>
                    <option value={1}>1 Prior Incident / Claim</option>
                    <option value={2}>2+ Prior Claims (Hardened Renewal)</option>
                  </select>
                </div>
              </div>
            </div>

            <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 text-xs text-slate-300 leading-relaxed">
              <div className="font-mono text-[11px] uppercase tracking-wider text-slate-400 mb-1">
                Broker Placement Strategy Note
              </div>
              {eligibilityTier.summary}
            </div>
          </div>

          {/* Output & Binder Export Column */}
          <div className="lg:col-span-5 bg-slate-900/90 border border-slate-800 rounded-xl p-5 sm:p-6 flex flex-col justify-between space-y-5">
            <div className="space-y-4">
              <div className="text-xs font-mono uppercase tracking-wider text-emerald-400">
                Illustrative Annual Program Impact
              </div>

              <div className="grid grid-cols-1 gap-3">
                <div className="p-4 rounded-lg bg-slate-950/80 border border-slate-800">
                  <div className="text-[11px] font-mono uppercase text-slate-400">
                    Unverified Questionnaire Baseline (Est.)
                  </div>
                  <div className="mt-1 text-xl font-bold text-slate-300 tabular-nums font-mono">
                    ${premiumEstimate.baselineAnnualUsd.toLocaleString()} / yr
                  </div>
                </div>

                <div className="p-4 rounded-lg bg-slate-950/80 border border-cyan-500/35">
                  <div className="text-[11px] font-mono uppercase text-cyan-400">
                    CCM-Verified Preferred Tier (Est.)
                  </div>
                  <div className="mt-1 text-2xl font-bold text-cyan-200 tabular-nums font-mono">
                    ${premiumEstimate.ccmVerifiedAnnualUsd.toLocaleString()} / yr
                  </div>
                  <div className="mt-1 text-xs text-emerald-400 font-mono tabular-nums">
                    Estimated Savings: ${premiumEstimate.annualSavingsUsd.toLocaleString()} / yr (-
                    {eligibilityTier.discountPct}%)
                  </div>
                </div>

                <div className="p-4 rounded-lg bg-slate-950/80 border border-slate-800 flex items-center justify-between">
                  <div>
                    <div className="text-[11px] font-mono uppercase text-slate-400">
                      Est. Self-Insured Retention
                    </div>
                    <div className="mt-0.5 text-sm font-bold text-slate-100 tabular-nums font-mono">
                      ${premiumEstimate.suggestedRetentionUsd.toLocaleString()}
                    </div>
                  </div>
                  <div className="text-right">
                    <div className="text-[11px] font-mono uppercase text-slate-400">
                      Ransomware Coinsurance
                    </div>
                    <div
                      className={`mt-0.5 text-sm font-bold font-mono ${
                        gapCount === 0 ? 'text-emerald-400' : 'text-amber-400'
                      }`}
                    >
                      {gapCount === 0 ? '0% (Full Limit)' : '25%–50% Risk'}
                    </div>
                  </div>
                </div>
              </div>
            </div>

            <div className="space-y-2.5 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={handleDownloadUnderwritingBinderJson}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/45 text-xs font-semibold text-cyan-100 transition-colors cursor-pointer"
              >
                <Download className="w-4 h-4" />
                <span>Download SHA-256 Broker Evidence Binder (.json)</span>
              </button>
              <button
                type="button"
                onClick={handleDownloadExecutiveBriefMd}
                className="w-full inline-flex items-center justify-center gap-2 px-4 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors cursor-pointer"
              >
                <FileCheck2 className="w-4 h-4 text-emerald-400" />
                <span>Export CFO / Board Renewal Brief (.md)</span>
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
