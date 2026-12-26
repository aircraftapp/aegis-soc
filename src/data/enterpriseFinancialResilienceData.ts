import type { FinancialInstitutionScope } from './centralBankOpsData';

// ---------------------------------------------------------------------------
// 1. DORA Art. 28-30 / Solvency II / MNC ICT Third-Party Concentration Risk (RoI)
// ---------------------------------------------------------------------------
export type IctServiceTier =
  | 'HYPERSCALER_CLOUD'
  | 'PAYMENT_NETWORK'
  | 'CORE_BANKING_ERP'
  | 'INSURANCE_CLAIMS_ACTUARIAL'
  | 'MARKET_INFRA_CCP'
  | 'CRYPTO_HSM_SECURITY';

export type ExitStrategyStatus = 'VERIFIED_72H' | 'TESTED_ANNUAL' | 'NEEDS_DRILL';

export interface IctThirdPartyProvider {
  id: string;
  providerName: string;
  leiCode: string;
  hqJurisdiction: string;
  serviceTier: IctServiceTier;
  institutionScopes: Exclude<FinancialInstitutionScope, 'ALL'>[];
  criticalImportantFunction: string;
  dependentCriticalSharePct: number;
  subcontractors4thParty: string[];
  substitutability: 'HIGH' | 'MEDIUM' | 'LOW_LOCKIN';
  exitStrategyStatus: ExitStrategyStatus;
  lastExitDrillUtc: string;
  exitRtoHours: number;
  sovereignFallbackTarget: string;
  contractualAuditRightsDoraArt30: boolean;
  regulatoryOversightTag: string;
}

export const INITIAL_ICT_PROVIDERS: IctThirdPartyProvider[] = [
  {
    id: 'ICT-001',
    providerName: 'SWIFT Alliance Cloud & Messaging Network',
    leiCode: '54930088O084S7G22910',
    hqJurisdiction: 'Belgium (EU)',
    serviceTier: 'PAYMENT_NETWORK',
    institutionScopes: ['CENTRAL_BANK', 'TIER1_BANK', 'MNC_TREASURY'],
    criticalImportantFunction: 'Cross-border ISO 20022 & FINplus interbank settlement messaging',
    dependentCriticalSharePct: 44,
    subcontractors4thParty: ['Colt Sovereign Fiber', 'BT Radianz', 'Thales HSM PKI'],
    substitutability: 'LOW_LOCKIN',
    exitStrategyStatus: 'VERIFIED_72H',
    lastExitDrillUtc: '2026-11-18 09:30 UTC',
    exitRtoHours: 2,
    sovereignFallbackTarget: 'Dual-Carrier SWIFTNet On-Premises HSM Gateway + Bilateral RTGS',
    contractualAuditRightsDoraArt30: true,
    regulatoryOversightTag: 'NBB / G10 Central Bank Oversight · DORA CTPP',
  },
  {
    id: 'ICT-002',
    providerName: 'Hyperscale Public Cloud Alpha (EU/US Multi-Region)',
    leiCode: '549300HYP3RCL0UD0011',
    hqJurisdiction: 'United States (EU Subsidiary)',
    serviceTier: 'HYPERSCALER_CLOUD',
    institutionScopes: ['TIER1_BANK', 'INSURANCE', 'MNC_TREASURY', 'NON_BANK_FI'],
    criticalImportantFunction: 'Digital banking channels, policyholder claims intake & MNC ERP analytics',
    dependentCriticalSharePct: 39,
    subcontractors4thParty: ['Equinix FR5/PA4 Colocation', 'Global CDN Edge Transit'],
    substitutability: 'MEDIUM',
    exitStrategyStatus: 'NEEDS_DRILL',
    lastExitDrillUtc: '2025-10-04 14:00 UTC',
    exitRtoHours: 36,
    sovereignFallbackTarget: '3DS OUTSCALE (SecNumCloud 3.2) + On-Premises OpenStack Sovereign Core',
    contractualAuditRightsDoraArt30: true,
    regulatoryOversightTag: 'ESA Critical ICT Third-Party Provider (CTPP) · PRA SS2/21',
  },
  {
    id: 'ICT-003',
    providerName: 'Guidewire / Core Insurance Claims & Actuarial Cloud',
    leiCode: '5493001NSURCL41MS022',
    hqJurisdiction: 'United States / Ireland (EU)',
    serviceTier: 'INSURANCE_CLAIMS_ACTUARIAL',
    institutionScopes: ['INSURANCE'],
    criticalImportantFunction: 'Policyholder underwriting, catastrophe claims disbursement & IFRS 17 reserving',
    dependentCriticalSharePct: 34,
    subcontractors4thParty: ['Hyperscale Public Cloud Alpha', 'Actuarial Catastrophe Risk Grid'],
    substitutability: 'LOW_LOCKIN',
    exitStrategyStatus: 'TESTED_ANNUAL',
    lastExitDrillUtc: '2026-08-22 11:15 UTC',
    exitRtoHours: 18,
    sovereignFallbackTarget: 'On-Premises Solvency II Warm-Standby Claims Vault (Frankfurt/Zurich)',
    contractualAuditRightsDoraArt30: true,
    regulatoryOversightTag: 'EIOPA Solvency II Outsourcing GL · DORA Art. 28',
  },
  {
    id: 'ICT-004',
    providerName: 'SAP S/4HANA Global MNC Treasury & ERP Fabric',
    leiCode: '529900T8BM49AURSDO55',
    hqJurisdiction: 'Germany (EU)',
    serviceTier: 'CORE_BANKING_ERP',
    institutionScopes: ['MNC_TREASURY', 'INSURANCE'],
    criticalImportantFunction: '42-subsidiary cash pooling, payroll, FX hedging & supplier settlements',
    dependentCriticalSharePct: 37,
    subcontractors4thParty: ['EU Sovereign Cloud Host', 'SWIFT Corporate Score Connector'],
    substitutability: 'LOW_LOCKIN',
    exitStrategyStatus: 'TESTED_ANNUAL',
    lastExitDrillUtc: '2026-09-12 08:00 UTC',
    exitRtoHours: 12,
    sovereignFallbackTarget: 'Air-Gapped On-Premises HANA Clean-Room Replica + Manual Treasury Wires',
    contractualAuditRightsDoraArt30: true,
    regulatoryOversightTag: 'NIS2 Supply Chain · SOX 404 · DORA RoI',
  },
  {
    id: 'ICT-005',
    providerName: 'LCH / Eurex / DTCC Clearing & FIX Connectivity Fabric',
    leiCode: 'F226TOH6YD6XJB17KS62',
    hqJurisdiction: 'United Kingdom / Germany / US',
    serviceTier: 'MARKET_INFRA_CCP',
    institutionScopes: ['NON_BANK_FI', 'TIER1_BANK', 'CENTRAL_BANK'],
    criticalImportantFunction: 'Intraday derivatives margining, FIX order routing & securities custody settlement',
    dependentCriticalSharePct: 31,
    subcontractors4thParty: ['IPC Financial Markets Network', 'IEEE 1588v2 PTP Atomic Clock Feed'],
    substitutability: 'LOW_LOCKIN',
    exitStrategyStatus: 'VERIFIED_72H',
    lastExitDrillUtc: '2026-12-02 06:45 UTC',
    exitRtoHours: 1.5,
    sovereignFallbackTarget: 'Secondary Cross-Connected CCP Clearing Member + Diverse Dark Fiber',
    contractualAuditRightsDoraArt30: true,
    regulatoryOversightTag: 'SEC Reg SCI · EMIR / ESMA · MiFID II RTS 25',
  },
  {
    id: 'ICT-006',
    providerName: 'Dassault Systèmes OUTSCALE & Nitrokey NetHSM Sovereign Plane',
    leiCode: '969500SOV3R31GN00088',
    hqJurisdiction: 'France / Germany (EU Sovereign)',
    serviceTier: 'CRYPTO_HSM_SECURITY',
    institutionScopes: ['CENTRAL_BANK', 'TIER1_BANK', 'INSURANCE', 'MNC_TREASURY', 'NON_BANK_FI'],
    criticalImportantFunction: 'ML-DSA-65 root signing, SecNumCloud 3.2 WORM evidence & clean-room recovery',
    dependentCriticalSharePct: 24,
    subcontractors4thParty: ['EU Tier-IV Dark Fiber (Paris PA4 / Frankfurt FR5 / Zurich ZH4)'],
    substitutability: 'HIGH',
    exitStrategyStatus: 'VERIFIED_72H',
    lastExitDrillUtc: '2026-12-14 10:00 UTC',
    exitRtoHours: 0.75,
    sovereignFallbackTarget: 'On-Premises Open-Source CrypTech / Thales Luna HA Cluster (Zero Lock-In)',
    contractualAuditRightsDoraArt30: true,
    regulatoryOversightTag: 'ANSSI SecNumCloud 3.2 · Zero CLOUD Act Exposure',
  },
];

// ---------------------------------------------------------------------------
// 2. Cross-Border Data Residency, Privacy & Sanctions Firewall Guard
// ---------------------------------------------------------------------------
export type JurisdictionCode =
  | 'EU_EEA'
  | 'INDIA_RBI'
  | 'SWITZERLAND_FINMA'
  | 'US_NYDFS_SEC'
  | 'UK_PRA_FCA'
  | 'CHINA_PIPL'
  | 'SINGAPORE_MAS'
  | 'EMBARGOED_SANCTIONS';

export const JURISDICTION_LABELS: Record<JurisdictionCode, string> = {
  EU_EEA: 'EU / EEA (GDPR · DORA · SecNumCloud)',
  INDIA_RBI: 'India (RBI Localization · DPDP 2023)',
  SWITZERLAND_FINMA: 'Switzerland (FINMA 2023/1 · FADP)',
  US_NYDFS_SEC: 'United States (NYDFS 500 · SEC · GLBA)',
  UK_PRA_FCA: 'United Kingdom (PRA SS2/21 · UK GDPR)',
  CHINA_PIPL: 'China (PIPL · MLPS 2.0 · CAC Gate)',
  SINGAPORE_MAS: 'Singapore (MAS TRM · PDPA)',
  EMBARGOED_SANCTIONS: 'Sanctioned / Embargoed ASNs (OFAC/EU/UN)',
};

export type DataClassificationId =
  | 'PAYMENT_CLEARING_LEDGER'
  | 'INSURANCE_POLICYHOLDER_PHI_PII'
  | 'MNC_ERP_TREASURY_HR'
  | 'CAPITAL_MARKETS_ORDER_BOOK';

export const DATA_CLASSIFICATION_LABELS: Record<DataClassificationId, string> = {
  PAYMENT_CLEARING_LEDGER: 'Payment & Clearing Ledger (RTGS / SWIFT / Card PAN)',
  INSURANCE_POLICYHOLDER_PHI_PII: 'Insurance Policyholder Health (PHI) & Claims PII',
  MNC_ERP_TREASURY_HR: 'MNC Global SAP Treasury, Payroll & Employee PII',
  CAPITAL_MARKETS_ORDER_BOOK: 'Capital Markets FIX Order Book & Client Custody',
};

export interface DataResidencyCorridorRule {
  id: string;
  jurisdiction: JurisdictionCode;
  regulatoryCitation: string;
  applicableSectors: Exclude<FinancialInstitutionScope, 'ALL'>[];
  localizationMandate: string;
  firewallEnforcedAction: 'ALLOW_BYOK_MTLS' | 'LOCAL_MIRROR_ONLY' | 'BLOCK_EGRESS_STRICT';
  enforcedCidrOrAsnSample: string;
  requiredCryptoControl: string;
  enforcedAcrossFleetNodes: number;
}

export const INITIAL_RESIDENCY_CORRIDORS: DataResidencyCorridorRule[] = [
  {
    id: 'RES-EU-01',
    jurisdiction: 'EU_EEA',
    regulatoryCitation: 'GDPR Ch. V (Schrems II) · DORA · SecNumCloud 3.2',
    applicableSectors: ['CENTRAL_BANK', 'TIER1_BANK', 'INSURANCE', 'MNC_TREASURY', 'NON_BANK_FI'],
    localizationMandate: 'EU citizen PII/PHI & sovereign clearing keys stay inside EEA HSM boundaries',
    firewallEnforcedAction: 'ALLOW_BYOK_MTLS',
    enforcedCidrOrAsnSample: '193.149.64.0/20 (EEA Sovereign Spine)',
    requiredCryptoControl: 'Customer-Held HYOK HSM (EU-only) + ML-KEM-1024 mTLS 1.3',
    enforcedAcrossFleetNodes: 15012,
  },
  {
    id: 'RES-IN-02',
    jurisdiction: 'INDIA_RBI',
    regulatoryCitation: 'RBI Payment Data Storage Directive (2018) · DPDP Act 2023',
    applicableSectors: ['CENTRAL_BANK', 'TIER1_BANK', 'MNC_TREASURY', 'NON_BANK_FI'],
    localizationMandate: 'End-to-end Indian payment system data stored exclusively in India (24h return for foreign leg)',
    firewallEnforcedAction: 'LOCAL_MIRROR_ONLY',
    enforcedCidrOrAsnSample: '103.21.244.0/22 (Mumbai / Hyderabad Clearing DC)',
    requiredCryptoControl: 'Tokenized Cross-Border Summary Only + Stratum-1 NTP + 180d CERT-In WORM',
    enforcedAcrossFleetNodes: 11240,
  },
  {
    id: 'RES-CH-03',
    jurisdiction: 'SWITZERLAND_FINMA',
    regulatoryCitation: 'Swiss Banking Act Art. 47 · FINMA Circular 2023/1 · revFADP',
    applicableSectors: ['CENTRAL_BANK', 'TIER1_BANK', 'INSURANCE', 'NON_BANK_FI'],
    localizationMandate: 'Swiss client-identifying data (CID) cannot transit unmasked outside CH-ZH4 / CH-GVA enclaves',
    firewallEnforcedAction: 'LOCAL_MIRROR_ONLY',
    enforcedCidrOrAsnSample: '194.209.16.0/20 (Zurich ZH4 Enclave)',
    requiredCryptoControl: 'CH-Domiciled HSM Partition + Zero-Knowledge CID Tokenization',
    enforcedAcrossFleetNodes: 9840,
  },
  {
    id: 'RES-CN-04',
    jurisdiction: 'CHINA_PIPL',
    regulatoryCitation: 'PIPL Art. 38–40 · DSL · MLPS 2.0 Level 3',
    applicableSectors: ['MNC_TREASURY', 'INSURANCE', 'TIER1_BANK'],
    localizationMandate: 'MNC China subsidiary PII & Important Data require CAC Security Assessment before outbound transfer',
    firewallEnforcedAction: 'BLOCK_EGRESS_STRICT',
    enforcedCidrOrAsnSample: '203.119.160.0/20 (CN-Subsidiary Isolation VRF)',
    requiredCryptoControl: 'Strict Egress Deny + Approved Aggregated GL Financial Summary Only',
    enforcedAcrossFleetNodes: 15012,
  },
  {
    id: 'RES-US-05',
    jurisdiction: 'US_NYDFS_SEC',
    regulatoryCitation: 'NYDFS 23 NYCRR 500 · SEC Reg S-P · GLBA Safeguards',
    applicableSectors: ['TIER1_BANK', 'INSURANCE', 'MNC_TREASURY', 'NON_BANK_FI'],
    localizationMandate: 'NPI/Policyholder records encrypted in transit/rest with MFA & 72-hour NYDFS Superintendent breach notice',
    firewallEnforcedAction: 'ALLOW_BYOK_MTLS',
    enforcedCidrOrAsnSample: '198.51.100.0/24 (US-East Financial Core)',
    requiredCryptoControl: 'FIPS 140-3 Level 3 TLS 1.3 + Automated DLP Payload Tagging',
    enforcedAcrossFleetNodes: 14120,
  },
  {
    id: 'RES-SAN-06',
    jurisdiction: 'EMBARGOED_SANCTIONS',
    regulatoryCitation: 'OFAC SDN · EU Sanctions Reg. · UNSC · HM Treasury',
    applicableSectors: ['CENTRAL_BANK', 'TIER1_BANK', 'INSURANCE', 'MNC_TREASURY', 'NON_BANK_FI'],
    localizationMandate: 'Zero-tolerance bidirectional block on embargoed ASNs, sanctioned payment endpoints & mixer exit nodes',
    firewallEnforcedAction: 'BLOCK_EGRESS_STRICT',
    enforcedCidrOrAsnSample: '185.220.101.0/24 (Sanctioned / Embargoed Transit Feed)',
    requiredCryptoControl: 'eBPF/XDP Wire-Speed Drop + BGP RTBH + Immutable Compliance Receipt',
    enforcedAcrossFleetNodes: 15012,
  },
];

export interface TransferEvaluationResult {
  verdict: 'PERMIT_ENCRYPTED_HSM' | 'RESTRICT_LOCAL_MIRROR_ONLY' | 'DENY_EGRESS_MANDATORY';
  headline: string;
  legalBasis: string;
  requiredControls: string[];
  firewallSnippet: string;
  suggestedDenyCidr: string | null;
}

export function evaluateCrossBorderTransfer(params: {
  sector: Exclude<FinancialInstitutionScope, 'ALL'>;
  source: JurisdictionCode;
  destination: JurisdictionCode;
  classification: DataClassificationId;
}): TransferEvaluationResult {
  const { sector, source, destination, classification } = params;

  if (source === 'EMBARGOED_SANCTIONS' || destination === 'EMBARGOED_SANCTIONS') {
    return {
      verdict: 'DENY_EGRESS_MANDATORY',
      headline: 'BLOCKED — Mandatory OFAC / EU / UN Sanctions Circuit Breaker',
      legalBasis: 'OFAC SDN List, EU Council Sanctions Regulations & Financial Crimes Enforcement',
      requiredControls: [
        'Drop all bidirectional traffic at perimeter OpenBSD PF / Linux eBPF XDP layer',
        'Quarantine originating workload & trigger Compliance / MLRO escalation within 15 minutes',
        'Preserve SHA-256 WORM packet metadata for statutory regulatory audit',
      ],
      firewallSnippet:
        'block drop quick on egress from any to <sanctions_embargo_asns> label "OFAC_EU_SANCTIONS_DENY"\nnft add element inet aegiscore_filter hunt_drop { 185.220.101.0/24 timeout 30d }',
      suggestedDenyCidr: '185.220.101.0/24',
    };
  }

  if (
    (source === 'INDIA_RBI' &&
      destination !== 'INDIA_RBI' &&
      classification === 'PAYMENT_CLEARING_LEDGER') ||
    (source === 'CHINA_PIPL' && destination !== 'CHINA_PIPL') ||
    (source === 'SWITZERLAND_FINMA' &&
      destination !== 'SWITZERLAND_FINMA' &&
      (classification === 'PAYMENT_CLEARING_LEDGER' ||
        classification === 'INSURANCE_POLICYHOLDER_PHI_PII'))
  ) {
    return {
      verdict: 'DENY_EGRESS_MANDATORY',
      headline: 'BLOCKED — Statutory Data Localization Violation Prevented',
      legalBasis:
        source === 'INDIA_RBI'
          ? 'RBI Payment System Data Storage Directive (2018) & India DPDP Act 2023'
          : source === 'CHINA_PIPL'
            ? 'China PIPL Art. 38–40 & CAC Cross-Border Transfer Gate'
            : 'Swiss Banking Act Art. 47 & FINMA Circular 2023/1 CID Sovereignty',
      requiredControls: [
        `Enforce strict VRF egress deny from ${source} enclave to ${destination}`,
        'Permit only pre-tokenized, anonymized aggregate GL/risk summaries over signed API',
        'Bind local HSM key custody so raw payloads cannot be decrypted outside source jurisdiction',
      ],
      firewallSnippet: `# Enforce ${source} -> ${destination} Localization Guard (${sector})\nblock drop log quick on vrf_${source.toLowerCase()} from <${classification.toLowerCase()}> to <geo_${destination.toLowerCase()}>\n# Allow only tokenized summary API on TCP 443 with mTLS + DLP inspection`,
      suggestedDenyCidr: source === 'CHINA_PIPL' ? '203.119.160.0/20' : '198.18.44.0/24',
    };
  }

  if (
    source !== destination &&
    (classification === 'INSURANCE_POLICYHOLDER_PHI_PII' ||
      classification === 'MNC_ERP_TREASURY_HR')
  ) {
    return {
      verdict: 'RESTRICT_LOCAL_MIRROR_ONLY',
      headline: 'CONDITIONAL — Pseudonymized Mirror + BYOK HSM & SCCs Required',
      legalBasis:
        'EU GDPR Chapter V (Schrems II TIA + SCCs) · Solvency II Outsourcing · UK/US Adequacy Controls',
      requiredControls: [
        'Strip/tokenize direct policyholder PHI or employee PII before leaving source VRF',
        'Mandate Customer-Held HYOK HSM keys anchored inside source jurisdiction',
        'Tunnel exclusively over mTLS 1.3 + Hybrid ML-KEM-1024 WireGuard/IPsec conduit',
      ],
      firewallSnippet: `pass out quick on wg_pqc_${source.toLowerCase()} proto tcp to <verified_scc_proxy> port 443 \\\n  user _dlp_gateway keep state label "SCC_HYOK_PSEUDONYMIZED_EGRESS"`,
      suggestedDenyCidr: null,
    };
  }

  return {
    verdict: 'PERMIT_ENCRYPTED_HSM',
    headline: 'PERMITTED — Sovereign mTLS 1.3 + PQC Conduit Validated',
    legalBasis:
      source === destination
        ? `Intra-jurisdictional sovereign flow within ${JURISDICTION_LABELS[source]}`
        : 'Mutual regulatory equivalence / authorized institutional financial rail',
    requiredControls: [
      'Enforce SPIFFE SVID mutual authentication + ML-KEM-1024 hybrid transport encryption',
      'Stream immutable Syslog-TLS & IPFIX metadata into WORM compliance vault',
      'Retain 4-eyes signed firewall snapshot in Policy Diff & Rollback timeline',
    ],
    firewallSnippet: `pass quick on vxlan20200 proto tcp from <${sector.toLowerCase()}_vrf> to <authorized_peer> port { 443, 8443 } \\\n  keep state label "VERIFIED_SOVEREIGN_FLOW"`,
    suggestedDenyCidr: null,
  };
}

// ---------------------------------------------------------------------------
// 3. Cross-Sector Cyber Resilience Stress Testing & Contagion Simulator
// ---------------------------------------------------------------------------
export interface SectorStressScenario {
  id: string;
  sector: Exclude<FinancialInstitutionScope, 'ALL'>;
  title: string;
  frameworkRef: string;
  attackVector: string;
  impactedAsset: string;
  statutoryMtdHours: number;
  reportingClockSummary: string;
  baselineRtoHours: number;
  baselineFinancialImpactUsdM: number;
  contagionNodesAtRisk: number;
  keyRegulatoryStakeholders: string[];
  recommendedContainmentSteps: string[];
}

export const SECTOR_STRESS_SCENARIOS: SectorStressScenario[] = [
  {
    id: 'STRESS-CB-01',
    sector: 'CENTRAL_BANK',
    title: 'TARGET2 / Wholesale CBDC Settlement Freeze & BGP Route Hijack',
    frameworkRef: 'BIS CPMI-IOSCO §6.2 · ECB TIBER-EU',
    attackVector: 'Coordinated upstream BGP hijacking + DDoS saturation targeting ESMIG & RTGS liquidity queues',
    impactedAsset: 'Central Bank RTGS Core & Wholesale CBDC Settlement Enclave',
    statutoryMtdHours: 2.0,
    reportingClockSummary: 'Immediate ECB / BIS FMI Oversight notification · 2-Hour Mandatory Settlement RTO',
    baselineRtoHours: 4.6,
    baselineFinancialImpactUsdM: 420,
    contagionNodesAtRisk: 3800,
    keyRegulatoryStakeholders: ['ECB Governing Council', 'BIS CPMI', 'National Treasury', 'Tier-1 Clearing Banks'],
    recommendedContainmentSteps: [
      'Engage RPKI ROA strict invalid-drop & BGP FlowSpec RTBH across all 32 edge shards',
      'Trigger CARP + pfsync active-standby cutover to secondary sovereign dark-fiber IXP',
      'Seal immutable WORM settlement cut-off ledger prior to liquidity queue replay',
    ],
  },
  {
    id: 'STRESS-BK-02',
    sector: 'TIER1_BANK',
    title: 'SWIFT Alliance Gateway Compromise & Core Treasury Wiper',
    frameworkRef: 'EU DORA Art. 19 / TLPT · SWIFT CSP v2026 · RBI CSF',
    attackVector: 'Credentialed lateral movement into SWIFT Secure Zone attempting fraudulent pacs.008 instructions',
    impactedAsset: 'FIN-DORA VRF-2020 SWIFT Alliance Access (SAA) & Core Banking Ledger',
    statutoryMtdHours: 4.0,
    reportingClockSummary: '4-Hour DORA Initial Notification · 6-Hour RBI CERT-In · 72-Hour Intermediate Report',
    baselineRtoHours: 7.5,
    baselineFinancialImpactUsdM: 285,
    contagionNodesAtRisk: 3120,
    keyRegulatoryStakeholders: ['EBA / BaFin / ACPR', 'RBI CSITE / CERT-In', 'SWIFT ISAC', 'Correspondent Banks'],
    recommendedContainmentSteps: [
      'Fire sub-850ms global deny-list quarantine across all 15,000+ nodes & freeze SAA session tokens',
      'Enforce NetHSM FIPS 140-3 dual-custody signing lock on outbound ISO 20022 payment queues',
      'Restore Tier-0 Active Directory & core ledger inside ANSSI 3-2-1-1-0 Clean-Room vault',
    ],
  },
  {
    id: 'STRESS-INS-03',
    sector: 'INSURANCE',
    title: 'Catastrophe Surge + Actuarial / Solvency II Claims Portal Ransomware',
    frameworkRef: 'Solvency II Art. 41 · EIOPA ICT GL · EU DORA · NAIC',
    attackVector: 'Supply-chain compromise via third-party claims SaaS connector encrypting policyholder claims & IFRS 17 models',
    impactedAsset: 'Policyholder Claims Enclave, Actuarial Reserve Models & Reinsurance Treaty Vault',
    statutoryMtdHours: 8.0,
    reportingClockSummary: '4-Hour DORA / EIOPA Major ICT Notice · 72-Hour GDPR Policyholder PHI Breach Filing',
    baselineRtoHours: 19.0,
    baselineFinancialImpactUsdM: 165,
    contagionNodesAtRisk: 2450,
    keyRegulatoryStakeholders: ['EIOPA / National Insurance Supervisor', 'NAIC / State DOI', 'Data Protection Authority', 'Reinsurers (Lloyd’s/Munich Re)'],
    recommendedContainmentSteps: [
      'Sever third-party SaaS VRF conduit & isolate policyholder PHI/PII enclave via eBPF default-deny',
      'Cut over to warm-standby SecNumCloud 3.2 WORM claims mirror & verified actuarial model hashes',
      'Generate signed Continuous Control Monitoring (CCM) proof for Solvency II capital adequacy review',
    ],
  },
  {
    id: 'STRESS-MNC-04',
    sector: 'MNC_TREASURY',
    title: 'Global SAP S/4HANA Treasury & 42-Subsidiary Lateral Ransomware',
    frameworkRef: 'EU NIS2 Art. 23 · SEC Form 8-K (4-Day) · GDPR / DPDP / PIPL',
    attackVector: 'Compromised APAC subsidiary M&A VPN bridge propagating SMB/Kerberoasting toward HQ SAP Treasury',
    impactedAsset: 'Global MNC SAP Treasury, Regional ERP Instances & Cross-Border Payroll Hubs',
    statutoryMtdHours: 12.0,
    reportingClockSummary: '24-Hour NIS2 Early Warning · 72-Hour GDPR / DPDP · 4-Business-Day SEC Form 8-K',
    baselineRtoHours: 28.0,
    baselineFinancialImpactUsdM: 310,
    contagionNodesAtRisk: 4680,
    keyRegulatoryStakeholders: ['Global Board Audit Committee', 'SEC (Form 8-K)', 'EU CSIRTs (NIS2)', 'Local DPAs (EU/India/China)'],
    recommendedContainmentSteps: [
      'Quarantine compromised subsidiary VRF immediately without disrupting isolated healthy regions',
      'Block cross-border PII exfiltration corridors via Jurisdiction Data Residency Firewall Guard',
      'Promote clean-room SAP HANA treasury snapshot to restore global supplier & payroll settlement',
    ],
  },
  {
    id: 'STRESS-FI-05',
    sector: 'NON_BANK_FI',
    title: 'CCP / Asset Manager FIX Order-Routing Outage & Margin-Call Dislocation',
    frameworkRef: 'SEC Reg SCI (2h RTO) · MiFID II RTS 25 · EMIR',
    attackVector: 'Volumetric FIX/FAST protocol flood + PTP clock manipulation targeting derivatives margin engine',
    impactedAsset: 'Low-Latency FIX Gateways, CCP Margin Engine & Prime Brokerage Custody Bus',
    statutoryMtdHours: 2.0,
    reportingClockSummary: 'Immediate SEC Reg SCI / ESMA Market Integrity Notice · 2-Hour Mandatory Trading RTO',
    baselineRtoHours: 4.2,
    baselineFinancialImpactUsdM: 240,
    contagionNodesAtRisk: 1960,
    keyRegulatoryStakeholders: ['SEC Division of Trading & Markets', 'ESMA / FCA', 'Clearing House Risk Committee', 'Institutional LPs'],
    recommendedContainmentSteps: [
      'Engage hardware XDP rate-limiting & malformed FIX frame drop at sub-microsecond line rate',
      'Fail over IEEE 1588v2 PTP clock distribution to authenticated sovereign GNSS/atomic stratum-1 backup',
      'Reroute institutional clearing traffic to hot-standby secondary CCP member gateway',
    ],
  },
];

export interface StressDrillOutcome {
  achievedRtoHours: number;
  meetsStatutoryMtd: boolean;
  rtoReductionPct: number;
  estimatedLossPreventedUsdM: number;
  residualImpactUsdM: number;
  contagionContainmentPct: number;
  nodesProtected: number;
}

export function computeStressDrillOutcome(
  scenario: SectorStressScenario,
  controls: {
    pqcHsmIsolation: boolean;
    cleanRoomWormCutover: boolean;
    fleetAutoQuarantine: boolean;
  }
): StressDrillOutcome {
  let rtoMultiplier = 1.0;
  let lossMultiplier = 1.0;
  let containmentPct = 42;

  if (controls.fleetAutoQuarantine) {
    rtoMultiplier *= 0.62;
    lossMultiplier *= 0.52;
    containmentPct += 24;
  }
  if (controls.cleanRoomWormCutover) {
    rtoMultiplier *= 0.48;
    lossMultiplier *= 0.46;
    containmentPct += 20;
  }
  if (controls.pqcHsmIsolation) {
    rtoMultiplier *= 0.78;
    lossMultiplier *= 0.72;
    containmentPct += 13;
  }

  const achievedRtoHours = Number(Math.max(0.35, scenario.baselineRtoHours * rtoMultiplier).toFixed(2));
  const meetsStatutoryMtd = achievedRtoHours <= scenario.statutoryMtdHours;
  const rtoReductionPct = Math.round(((scenario.baselineRtoHours - achievedRtoHours) / scenario.baselineRtoHours) * 100);
  const residualImpactUsdM = Number((scenario.baselineFinancialImpactUsdM * lossMultiplier).toFixed(1));
  const estimatedLossPreventedUsdM = Number((scenario.baselineFinancialImpactUsdM - residualImpactUsdM).toFixed(1));
  const contagionContainmentPct = Math.min(99, containmentPct);
  const nodesProtected = Math.round((scenario.contagionNodesAtRisk * contagionContainmentPct) / 100);

  return {
    achievedRtoHours,
    meetsStatutoryMtd,
    rtoReductionPct,
    estimatedLossPreventedUsdM,
    residualImpactUsdM,
    contagionContainmentPct,
    nodesProtected,
  };
}
