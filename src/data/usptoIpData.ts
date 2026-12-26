export type UsptoEntityStatus = 'MICRO' | 'SMALL' | 'LARGE';

export type UsptoFilingType =
  | 'PROVISIONAL_111B'
  | 'NON_PROVISIONAL_111A'
  | 'PCT_NATIONAL_371'
  | 'CONTINUATION_120'
  | 'DESIGN_171';

export type UsptoProsecutionStage =
  | 'DISCLOSURE_CAPTURED'
  | 'PROVISIONAL_FILED'
  | 'NON_PROVISIONAL_FILED'
  | 'NON_FINAL_OA'
  | 'FINAL_OA_OR_RCE'
  | 'NOTICE_OF_ALLOWANCE'
  | 'ISSUED_PATENT';

export interface UsptoClaimItem {
  claimNumber: number;
  type: 'INDEPENDENT_SYSTEM' | 'INDEPENDENT_METHOD' | 'INDEPENDENT_CRM' | 'DEPENDENT';
  dependsOn?: number;
  text: string;
}

export interface UsptoPatentDocket {
  docketId: string;
  title: string;
  shortScope: string;
  applicationNumber: string;
  confirmationNumber: string;
  filingType: UsptoFilingType;
  stage: UsptoProsecutionStage;
  jurisdiction: string;
  filingDateUtc: string;
  provisionalConversionDeadlineUtc?: string;
  nextStatutoryActionDateUtc: string;
  nextStatutoryActionLabel: string;
  cpcClasses: string[];
  techCenter: string;
  artUnit: string;
  examinerStatus: string;
  entityStatus: UsptoEntityStatus;
  inventors: string[];
  assignee: string;
  trackOnePrioritized: boolean;
  nonPublicationRequest: boolean;
  mappedAegisModules: string[];
  abstractText: string;
  technicalImprovement101: string;
  claims: UsptoClaimItem[];
  maintenanceSchedule?: {
    year3_5DueUtc: string;
    year7_5DueUtc: string;
    year11_5DueUtc: string;
  };
}

export type PriorArtCategory = 'US_PATENT' | 'US_PUB' | 'FOREIGN_PATENT' | 'NPL_STANDARD';

export type IdsTimingWindow =
  | 'WINDOW_1_ZERO_FEE'
  | 'WINDOW_2_RULE_97C'
  | 'WINDOW_3_RULE_97D';

export interface UsptoIdsCitation {
  id: string;
  docketIds: string[];
  category: PriorArtCategory;
  documentNumber: string;
  title: string;
  authorOrAssignee: string;
  publicationDate: string;
  countryCode: string;
  relevanceSummary: string;
  distinctionOverAegisCore: string;
  timingWindow: IdsTimingWindow;
  submittedOnSb08a: boolean;
}

export interface UsptoTrademarkRecord {
  id: string;
  markText: string;
  markType: 'STANDARD_CHARACTER' | 'DESIGN_PLUS_WORDS';
  serialNumber: string;
  registrationNumber?: string;
  niceClasses: string[];
  goodsAndServices: string;
  filingBasis: '1(a) Use in Commerce' | '1(b) Intent to Use' | '44(e) Foreign Reg';
  status: 'REGISTERED' | 'PUBLISHED_FOR_OPPOSITION' | 'OFFICE_ACTION_PENDING' | 'ITU_EXAMINED';
  firstUseCommerceDate?: string;
  nextRenewalDeadlineUtc: string;
  renewalStatute: string;
  specimenVerified: boolean;
}

export interface TradeSecretPartitionItem {
  id: string;
  assetName: string;
  aegisComponent: string;
  recommendedProtection: 'USPTO_UTILITY_PATENT' | 'DTSA_TRADE_SECRET' | 'HYBRID_PATENT_PLUS_SECRET';
  detectabilityScore: 'HIGH_EXTERNAL_OBSERVABLE' | 'MEDIUM_API_BEHAVIOR' | 'LOW_INTERNAL_BLACKBOX';
  reverseEngineeringRisk: 'HIGH' | 'MEDIUM' | 'LOW';
  statutoryBasis: string;
  rationale: string;
  accessControlsVerified: boolean;
}

export interface ClaimAuditIssue {
  code: 'SEC_101_OK' | 'SEC_101_WARN' | 'SEC_112B_INDEFINITE' | 'SEC_112F_MPF' | 'SEC_112B_PREAMBLE' | 'SEC_112B_ANTECEDENT';
  severity: 'PASS' | 'WARN' | 'HIGH';
  statute: string;
  title: string;
  detail: string;
  remediation: string;
}

export interface ClaimAuditResult {
  claimNumber: number;
  wordCount: number;
  alice101Status: 'STRONG_TECHNICAL_IMPROVEMENT' | 'NEEDS_HARDWARE_TIE' | 'ABSTRACT_RISK';
  indefiniteTermsFound: string[];
  meansPlusFunctionTriggered: boolean;
  issues: ClaimAuditIssue[];
}

/**
 * FY 2025/2026 USPTO Fee Schedule (37 C.F.R. § 1.16–1.20) in USD.
 * Small Entity = 60% reduction (40% of Large); Micro Entity (35 U.S.C. § 123) = 80% reduction (20% of Large).
 */
export const USPTO_FEE_SCHEDULE_USD = {
  provisionalFiling: { large: 325, small: 130, micro: 65, cfr: '37 C.F.R. § 1.16(d)' },
  utilityBasicFiling: { large: 350, small: 140, micro: 70, cfr: '37 C.F.R. § 1.16(a)' },
  utilitySearch: { large: 770, small: 308, micro: 154, cfr: '37 C.F.R. § 1.16(k)' },
  utilityExamination: { large: 880, small: 352, micro: 176, cfr: '37 C.F.R. § 1.16(o)' },
  excessIndependentClaimOver3: { large: 600, small: 240, micro: 120, cfr: '37 C.F.R. § 1.16(h)' },
  excessTotalClaimOver20: { large: 200, small: 80, micro: 40, cfr: '37 C.F.R. § 1.16(i)' },
  trackOnePrioritized: { large: 4515, small: 1806, micro: 903, cfr: '37 C.F.R. § 1.17(c)' },
  idsLateRule97c: { large: 280, small: 112, micro: 56, cfr: '37 C.F.R. § 1.17(p)' },
  firstRce: { large: 1500, small: 600, micro: 300, cfr: '37 C.F.R. § 1.17(e)(1)' },
  issueFeeUtility: { large: 1290, small: 516, micro: 258, cfr: '37 C.F.R. § 1.18(a)' },
  maintenance3_5Yr: { large: 2150, small: 860, micro: 430, cfr: '37 C.F.R. § 1.20(e)' },
  maintenance7_5Yr: { large: 4040, small: 1616, micro: 808, cfr: '37 C.F.R. § 1.20(f)' },
  maintenance11_5Yr: { large: 8280, small: 3312, micro: 1656, cfr: '37 C.F.R. § 1.20(g)' },
  trademarkBasePerClass: { large: 350, small: 350, micro: 350, cfr: '37 C.F.R. § 2.6(a)(1)(iii)' },
} as const;

export function getFeeForEntity(
  feeRow: { large: number; small: number; micro: number },
  entity: UsptoEntityStatus
): number {
  if (entity === 'MICRO') return feeRow.micro;
  if (entity === 'SMALL') return feeRow.small;
  return feeRow.large;
}

export interface UsptoFeeEstimateInput {
  entityStatus: UsptoEntityStatus;
  filingType: 'PROVISIONAL_111B' | 'NON_PROVISIONAL_111A';
  independentClaimsCount: number;
  totalClaimsCount: number;
  includeTrackOne: boolean;
  includeLateIds: boolean;
  includeFirstRce: boolean;
  includeIssueAndMaintenanceLifecycle: boolean;
  trademarkClassesCount: number;
}

export interface UsptoFeeLineItem {
  label: string;
  cfrCitation: string;
  amountUsd: number;
  phase: 'FILING' | 'PROSECUTION' | 'ISSUANCE_MAINTENANCE' | 'TRADEMARK';
}

export interface UsptoFeeEstimateResult {
  lineItems: UsptoFeeLineItem[];
  filingTotalUsd: number;
  prosecutionTotalUsd: number;
  lifecycleTotalUsd: number;
  trademarkTotalUsd: number;
  grandTotalUsd: number;
}

export function calculateUsptoFeeEstimate(input: UsptoFeeEstimateInput): UsptoFeeEstimateResult {
  const lineItems: UsptoFeeLineItem[] = [];
  const e = input.entityStatus;

  if (input.filingType === 'PROVISIONAL_111B') {
    lineItems.push({
      label: 'Provisional Application Filing Fee (35 U.S.C. § 111(b))',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.provisionalFiling.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.provisionalFiling, e),
      phase: 'FILING',
    });
  } else {
    lineItems.push({
      label: 'Utility Basic Filing Fee (35 U.S.C. § 111(a))',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.utilityBasicFiling.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.utilityBasicFiling, e),
      phase: 'FILING',
    });
    lineItems.push({
      label: 'Utility Search Fee',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.utilitySearch.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.utilitySearch, e),
      phase: 'FILING',
    });
    lineItems.push({
      label: 'Utility Examination Fee',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.utilityExamination.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.utilityExamination, e),
      phase: 'FILING',
    });

    const excessInd = Math.max(0, input.independentClaimsCount - 3);
    if (excessInd > 0) {
      lineItems.push({
        label: `Excess Independent Claims (${excessInd} over 3)`,
        cfrCitation: USPTO_FEE_SCHEDULE_USD.excessIndependentClaimOver3.cfr,
        amountUsd: excessInd * getFeeForEntity(USPTO_FEE_SCHEDULE_USD.excessIndependentClaimOver3, e),
        phase: 'FILING',
      });
    }

    const excessTotal = Math.max(0, input.totalClaimsCount - 20);
    if (excessTotal > 0) {
      lineItems.push({
        label: `Excess Total Claims (${excessTotal} over 20)`,
        cfrCitation: USPTO_FEE_SCHEDULE_USD.excessTotalClaimOver20.cfr,
        amountUsd: excessTotal * getFeeForEntity(USPTO_FEE_SCHEDULE_USD.excessTotalClaimOver20, e),
        phase: 'FILING',
      });
    }

    if (input.includeTrackOne) {
      lineItems.push({
        label: 'Track One Prioritized Examination (<12 mo final disposition)',
        cfrCitation: USPTO_FEE_SCHEDULE_USD.trackOnePrioritized.cfr,
        amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.trackOnePrioritized, e),
        phase: 'FILING',
      });
    }
  }

  if (input.includeLateIds) {
    lineItems.push({
      label: 'Information Disclosure Statement (Post-1st Office Action)',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.idsLateRule97c.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.idsLateRule97c, e),
      phase: 'PROSECUTION',
    });
  }

  if (input.includeFirstRce) {
    lineItems.push({
      label: 'Request for Continued Examination (1st RCE)',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.firstRce.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.firstRce, e),
      phase: 'PROSECUTION',
    });
  }

  if (input.includeIssueAndMaintenanceLifecycle && input.filingType === 'NON_PROVISIONAL_111A') {
    lineItems.push({
      label: 'Utility Issue Fee',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.issueFeeUtility.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.issueFeeUtility, e),
      phase: 'ISSUANCE_MAINTENANCE',
    });
    lineItems.push({
      label: 'Maintenance Fee — 3.5 Years',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.maintenance3_5Yr.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.maintenance3_5Yr, e),
      phase: 'ISSUANCE_MAINTENANCE',
    });
    lineItems.push({
      label: 'Maintenance Fee — 7.5 Years',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.maintenance7_5Yr.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.maintenance7_5Yr, e),
      phase: 'ISSUANCE_MAINTENANCE',
    });
    lineItems.push({
      label: 'Maintenance Fee — 11.5 Years',
      cfrCitation: USPTO_FEE_SCHEDULE_USD.maintenance11_5Yr.cfr,
      amountUsd: getFeeForEntity(USPTO_FEE_SCHEDULE_USD.maintenance11_5Yr, e),
      phase: 'ISSUANCE_MAINTENANCE',
    });
  }

  if (input.trademarkClassesCount > 0) {
    lineItems.push({
      label: `USPTO Base Trademark Application (${input.trademarkClassesCount} Nice Class${input.trademarkClassesCount > 1 ? 'es' : ''})`,
      cfrCitation: USPTO_FEE_SCHEDULE_USD.trademarkBasePerClass.cfr,
      amountUsd: input.trademarkClassesCount * USPTO_FEE_SCHEDULE_USD.trademarkBasePerClass.large,
      phase: 'TRADEMARK',
    });
  }

  const sumByPhase = (phase: UsptoFeeLineItem['phase']) =>
    lineItems.filter((item) => item.phase === phase).reduce((acc, item) => acc + item.amountUsd, 0);

  const filingTotalUsd = sumByPhase('FILING');
  const prosecutionTotalUsd = sumByPhase('PROSECUTION');
  const lifecycleTotalUsd = sumByPhase('ISSUANCE_MAINTENANCE');
  const trademarkTotalUsd = sumByPhase('TRADEMARK');

  return {
    lineItems,
    filingTotalUsd,
    prosecutionTotalUsd,
    lifecycleTotalUsd,
    trademarkTotalUsd,
    grandTotalUsd: filingTotalUsd + prosecutionTotalUsd + lifecycleTotalUsd + trademarkTotalUsd,
  };
}

const INDEFINITE_TERMS_112B = [
  'substantially',
  'approximately',
  'about',
  'virtually',
  'essentially',
  'optimal',
  'fast',
  'high-speed',
  'efficiently',
  'etc.',
  'and/or',
];

const TECHNICAL_IMPROVEMENT_ANCHORS_101 = [
  'kernel',
  'ml-kem',
  'x25519',
  'pkcs#11',
  'hsm',
  'vxlan',
  'geneve',
  'vrf',
  'nftables',
  'openbsd pf',
  'ipfw',
  'ebpf',
  'xdp',
  'sha-256',
  'ecdsa',
  'rfc-8785',
  'z-score',
  'packet',
  'cryptographic',
  'encapsulation',
  'hardware',
  'processor',
  'memory',
  'firewall',
  'latency',
  'deterministic',
  'quarantine',
  'rollback',
  'air-gap',
  'diode',
];

export function auditPatentClaimStatutes(claim: UsptoClaimItem): ClaimAuditResult {
  const normalized = claim.text.toLowerCase();
  const words = claim.text.trim().split(/\s+/).filter(Boolean);
  const issues: ClaimAuditIssue[] = [];

  // 1. 35 U.S.C. § 101 Alice/Mayo Step 2A Prong Two check
  const matchedAnchors = TECHNICAL_IMPROVEMENT_ANCHORS_101.filter((kw) => normalized.includes(kw));
  let alice101Status: ClaimAuditResult['alice101Status'] = 'STRONG_TECHNICAL_IMPROVEMENT';

  const requiredAnchors = claim.type === 'DEPENDENT' ? 1 : 3;

  if (matchedAnchors.length >= requiredAnchors) {
    issues.push({
      code: 'SEC_101_OK',
      severity: 'PASS',
      statute: '35 U.S.C. § 101 (MPEP § 2106.04(d))',
      title: 'Concrete Technological Improvement Anchored',
      detail:
        claim.type === 'DEPENDENT'
          ? `Dependent claim inherits parent technical limitations under 35 U.S.C. § 112(d) and adds ${matchedAnchors.length} concrete mechanism anchor(s) (${matchedAnchors.slice(0, 5).join(', ')}).`
          : `Claim recites ${matchedAnchors.length} concrete computer/network mechanism anchors (${matchedAnchors.slice(0, 5).join(', ')}), integrating any mathematical/policy step into a practical application under Alice Step 2A Prong Two.`,
      remediation: 'Preserve explicit nexus to kernel-space packet enforcement, cryptographic primitive execution, or memory/latency improvements in the specification.',
    });
  } else if (matchedAnchors.length >= 1) {
    alice101Status = 'NEEDS_HARDWARE_TIE';
    issues.push({
      code: 'SEC_101_WARN',
      severity: 'WARN',
      statute: '35 U.S.C. § 101 (MPEP § 2106.04(d))',
      title: 'Moderate § 101 Eligibility Cushion — Strengthen Technical Effect',
      detail: `Only ${matchedAnchors.length} hardware/protocol anchor(s) detected. Examiners in TC 2400/3600 may allege an abstract idea ("organizing human activity" or "mental process") without explicit network/kernel state transformation.`,
      remediation: 'Recite specific data structures, kernel packet-drop hooks, or deterministic cryptographic verification steps directly within the independent claim.',
    });
  } else {
    alice101Status = 'ABSTRACT_RISK';
    issues.push({
      code: 'SEC_101_WARN',
      severity: 'HIGH',
      statute: '35 U.S.C. § 101 (Alice Corp. v. CLS Bank)',
      title: 'High § 101 Rejection Risk — Abstract Functional Framing',
      detail: 'No concrete system/protocol/cryptographic architecture terms were detected in this claim.',
      remediation: 'Anchor the claim to hardware processors, kernel packet filters, cryptographic key encapsulation, or deterministic state machines.',
    });
  }

  // 2. 35 U.S.C. § 112(b) Indefinite / Relative terms check
  const indefiniteTermsFound = INDEFINITE_TERMS_112B.filter((term) => {
    const escaped = term.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    return new RegExp(`\\b${escaped}\\b`, 'i').test(claim.text);
  });

  if (indefiniteTermsFound.length > 0) {
    issues.push({
      code: 'SEC_112B_INDEFINITE',
      severity: 'WARN',
      statute: '35 U.S.C. § 112(b) (MPEP § 2173.05(b))',
      title: `Relative or Indefinite Terminology Detected (${indefiniteTermsFound.join(', ')})`,
      detail: 'Terms of degree without an objective boundary in the specification frequently trigger indefiniteness rejections under Nautilus, Inc. v. Biosig Instruments.',
      remediation: 'Replace relative modifiers with quantifiable thresholds (e.g., "exceeding 3.0 standard deviations", "within 500 milliseconds", or exact RFC/FIPS definitions).',
    });
  }

  // 3. 35 U.S.C. § 112(f) Means-Plus-Function check
  const meansPlusFunctionTriggered = /\b(means\s+for|step\s+for|module\s+for|unit\s+for)\b/i.test(claim.text);
  if (meansPlusFunctionTriggered) {
    issues.push({
      code: 'SEC_112F_MPF',
      severity: 'HIGH',
      statute: '35 U.S.C. § 112(f) (Williamson v. Citrix)',
      title: 'Means-Plus-Function / Nonce Word Triggered',
      detail: 'Phrases like "means for" or nonce words ("module for") invoke § 112(f), limiting claim scope to disclosed algorithms in the specification and risking indefiniteness if no algorithm flowchart is disclosed.',
      remediation: 'Replace with structural hardware/software language ("a processor configured to execute...", "a kernel packet-filter daemon configured to...").',
    });
  }

  // 4. Transitional phrase & dependency check
  const hasComprising = /\bcomprising\b/i.test(claim.text);
  const hasDependencyRef = /\bclaim\s+\d+\b/i.test(claim.text);
  if (claim.type !== 'DEPENDENT' && !hasComprising) {
    issues.push({
      code: 'SEC_112B_PREAMBLE',
      severity: 'WARN',
      statute: 'MPEP § 2111.03 (Transitional Phrases)',
      title: 'Missing Open-Ended Transitional Phrase ("comprising")',
      detail: 'Independent claims should use the open-ended transitional phrase "comprising" so that competitors cannot design around the claim by adding extra steps or components.',
      remediation: 'Insert "comprising:" immediately after the claim preamble.',
    });
  }
  if (claim.type === 'DEPENDENT' && !hasDependencyRef) {
    issues.push({
      code: 'SEC_112B_ANTECEDENT',
      severity: 'HIGH',
      statute: '35 U.S.C. § 112(d) (Dependent Claim Form)',
      title: 'Missing Explicit Parent Claim Reference',
      detail: 'A dependent claim must explicitly refer to an earlier claim (e.g., "The system of claim 1, wherein...") and further limit its subject matter.',
      remediation: `Begin the claim with "The system/method of claim ${claim.dependsOn ?? 1}, wherein..."`,
    });
  }

  return {
    claimNumber: claim.claimNumber,
    wordCount: words.length,
    alice101Status,
    indefiniteTermsFound,
    meansPlusFunctionTriggered,
    issues,
  };
}

export const INITIAL_USPTO_PATENT_DOCKETS: UsptoPatentDocket[] = [
  {
    docketId: 'AEGIS-PAT-2026-001',
    title: 'Hybrid Post-Quantum Key Encapsulation (ML-KEM-768/1024 + X25519) Multi-OS Tunnel Orchestration',
    shortScope: 'Automated WireGuard, OpenVPN, and strongSwan quantum-safe handshake rotation and latency telemetry.',
    applicationNumber: '19/204,812',
    confirmationNumber: '7419',
    filingType: 'NON_PROVISIONAL_111A',
    stage: 'NON_PROVISIONAL_FILED',
    jurisdiction: 'US (35 U.S.C. § 111(a) · § 287(a)) / EP / PCT',
    filingDateUtc: '2026-02-14',
    nextStatutoryActionDateUtc: '2026-08-14',
    nextStatutoryActionLabel: 'Expected First Office Action (Track One Prioritized)',
    cpcClasses: ['H04L 9/0869', 'H04L 63/0428', 'H04L 9/0825'],
    techCenter: 'TC 2400 (Networking & Multiplexing)',
    artUnit: '2436',
    examinerStatus: 'Docketed to Examiner · Track One Granted',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)', 'C. Moreau (Cryptography Lead)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: true,
    nonPublicationRequest: false,
    mappedAegisModules: ['PqcTunnelMonitorTab.tsx', 'OpenSourceVpnPqcConsole.tsx', 'PqcHybridKemFleetCard.tsx'],
    abstractText:
      'A multi-OS cryptographic tunnel orchestrator that synthesizes hybrid NIST FIPS 203 ML-KEM-768/1024 and X25519 ephemeral session keys across heterogeneous kernel dataplanes (OpenBSD iked, Linux WireGuard/Rosenpass, FreeBSD strongSwan) while dynamically rotating encapsulation keys prior to latency degradation or quantum-harvesting exposure thresholds.',
    technicalImprovement101:
      'Reduces hybrid post-quantum handshake latency overhead across multi-OS VPN peers while preventing Harvest-Now-Decrypt-Later (HNDL) exposure without packet drop during key rollover.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_SYSTEM',
        text: 'A hybrid post-quantum tunnel orchestration system comprising: a hardware processor and non-transitory memory storing instructions that cause the processor to: establish a dual-layer cryptographic handshake combining a lattice-based ML-KEM encapsulation key with an X25519 elliptic-curve Diffie-Hellman exchange across a heterogeneous fleet of OpenBSD, FreeBSD, and Linux firewall nodes; continuously sample per-tunnel handshake latency and cipher-suite lifespan metrics from kernel telemetry hooks; and automatically trigger a zero-downtime ephemeral rekey rotation across active WireGuard and IKEv2 peers whenever measured tunnel age or latency exceeds a deterministic threshold.',
      },
      {
        claimNumber: 2,
        type: 'DEPENDENT',
        dependsOn: 1,
        text: 'The system of claim 1, wherein the lattice-based ML-KEM encapsulation key dynamically escalates from ML-KEM-768 to ML-KEM-1024 in response to a cryptographic bill of materials (CBOM) threat elevation event.',
      },
      {
        claimNumber: 3,
        type: 'INDEPENDENT_METHOD',
        text: 'A computer-implemented method for quantum-resistant multi-OS tunnel orchestration, comprising: generating a composite symmetric session key via a key derivation function combining an ML-KEM shared secret and a classical X25519 secret inside a hardware security module (HSM); distributing wrapped tunnel parameters to kernel packet-filtering peers over mutually authenticated TLS 1.3 control channels; and verifying zero packet loss during active key rotation via continuous bidirectional latency probes.',
      },
    ],
    maintenanceSchedule: {
      year3_5DueUtc: '2030-08-14',
      year7_5DueUtc: '2034-08-14',
      year11_5DueUtc: '2038-08-14',
    },
  },
  {
    docketId: 'AEGIS-PAT-2026-002',
    title: 'Adaptive Volumetric Z-Score Anomaly Thresholding & Real-Time Multi-OS Firewall Quarantine Engine',
    shortScope: 'Dynamic diurnal baseline deviation detection with one-click Global Deny List enforcement and automated SOC escalation.',
    applicationNumber: '19/219,445',
    confirmationNumber: '8831',
    filingType: 'NON_PROVISIONAL_111A',
    stage: 'NON_FINAL_OA',
    jurisdiction: 'US (35 U.S.C. § 111(a) · § 287(a)) / EP',
    filingDateUtc: '2026-03-04',
    nextStatutoryActionDateUtc: '2027-02-18',
    nextStatutoryActionLabel: '3-Month Shortened Statutory Period (Response to Non-Final OA)',
    cpcClasses: ['H04L 63/0227', 'H04L 63/1425', 'H04L 63/1416'],
    techCenter: 'TC 2400 (Computer Security)',
    artUnit: '2491',
    examinerStatus: 'Non-Final Office Action Issued (§ 103 Obviousness Citation Only — § 101 Cleared)',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: false,
    nonPublicationRequest: false,
    mappedAegisModules: ['FirewallRuleHitTrendD3.tsx', 'FirewallFleetView.tsx', 'VirtualizedFirewallList.tsx'],
    abstractText:
      'A real-time network perimeter defense engine that computes diurnal rolling Z-score volumetric thresholds over per-rule packet hit streams, isolates anomalous source IP/CIDR emitters, and atomically compiles and propagates persistent drop tables across OpenBSD PF, FreeBSD IPFW, and Linux nftables nodes.',
    technicalImprovement101:
      'Eliminates static rate-limit false positives during diurnal traffic peaks while reducing mean time to kernel-level quarantine across heterogeneous firewall OS families to sub-second latency.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_SYSTEM',
        text: 'A real-time multi-OS firewall quarantine system comprising: a telemetry collector configured to ingest per-policy packet hit counters across a distributed firewall fleet; an anomaly processor configured to compute a rolling diurnal mean and standard deviation over selectable time windows and flag a volumetric surge whenever a packet-rate Z-score exceeds a configurable threshold; and a policy compiler configured to synthesize atomic persistent table drop directives for OpenBSD PF, FreeBSD IPFW, and Linux nftables kernels and propagate a matching source CIDR quarantine entry to a global deny list.',
      },
      {
        claimNumber: 2,
        type: 'DEPENDENT',
        dependsOn: 1,
        text: 'The system of claim 1, wherein the anomaly processor emits a synchronized forensic alert payload containing the peak timestamp, hit-count coordinate, and rule identifier to an immutable compliance audit ledger prior to kernel table commit.',
      },
    ],
  },
  {
    docketId: 'AEGIS-PAT-2026-003',
    title: 'RFC-8785 Canonicalized & Cryptographically Signed Firewall Policy Audit Packaging',
    shortScope: 'Deterministic client/server policy snapshot canonicalization with SHA-256 + ECDSA-P256 verifiable audit proof.',
    applicationNumber: '63/782,190',
    confirmationNumber: '3104',
    filingType: 'PROVISIONAL_111B',
    stage: 'PROVISIONAL_FILED',
    jurisdiction: 'US Provisional (35 U.S.C. § 111(b)) / PCT Pending',
    filingDateUtc: '2026-05-19',
    provisionalConversionDeadlineUtc: '2027-05-19',
    nextStatutoryActionDateUtc: '2027-05-19',
    nextStatutoryActionLabel: '12-Month Non-Provisional / PCT Conversion Deadline (35 U.S.C. § 119(e))',
    cpcClasses: ['H04L 9/3247', 'G06F 21/64', 'H04L 63/20'],
    techCenter: 'TC 2400 (Cryptography & Security)',
    artUnit: '2434',
    examinerStatus: 'Provisional Filing Receipt Issued · Non-Provisional Claim Drafting Active',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)', 'L. Dubois (Forensic Engineering)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: false,
    nonPublicationRequest: false,
    mappedAegisModules: ['firewallPolicyAuditExport.ts', 'ForensicChainOfCustodyDashboard.tsx', 'LegalEvidenceVault.tsx'],
    abstractText:
      'A deterministic forensic audit packaging apparatus that transforms live multi-vendor firewall rulesets, volumetric spike telemetry, and operator quarantine actions into RFC-8785 JSON Canonicalization Scheme (JCS) byte streams, seals the canonical digest with SHA-256 and ECDSA-P256 hardware-backed signatures, and enables offline judicial and regulatory verification.',
    technicalImprovement101:
      'Guarantees bit-for-bit cross-platform signature verification of structured security telemetry across browsers, Node.js servers, and external regulatory verifiers without serialization drift.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_METHOD',
        text: 'A computer-implemented method for generating tamper-evident firewall compliance packages, comprising: extracting an active kernel firewall ruleset and corresponding volumetric telemetry counters from a network security appliance; serializing the ruleset and telemetry into a deterministic byte representation compliant with RFC-8785 JSON Canonicalization Scheme (JCS); computing a SHA-256 cryptographic digest over the canonicalized byte stream; signing the digest with an ECDSA-P256 private key to produce an audit seal; and embedding the seal and public key fingerprint into a self-verifying JSON audit package.',
      },
      {
        claimNumber: 2,
        type: 'DEPENDENT',
        dependsOn: 1,
        text: 'The method of claim 1, further comprising chaining the SHA-256 cryptographic digest to a preceding compliance ledger block hash to establish a court-admissible forensic chain of custody.',
      },
    ],
  },
  {
    docketId: 'AEGIS-PAT-2026-004',
    title: 'Zero-Export Open-Source PKCS#11 HSM Root Custody & Multi-Tenant VXLAN/GENEVE Microsegmentation',
    shortScope: 'Vendor-neutral hardware root-of-trust attestation across Nitrokey NetHSM, CrypTech, and SoftHSMv2 vaults.',
    applicationNumber: '19/248,603',
    confirmationNumber: '6259',
    filingType: 'NON_PROVISIONAL_111A',
    stage: 'NOTICE_OF_ALLOWANCE',
    jurisdiction: 'US (35 U.S.C. § 111(a) · § 287(a)) / EP (EPC Art. 67)',
    filingDateUtc: '2026-01-12',
    nextStatutoryActionDateUtc: '2027-03-10',
    nextStatutoryActionLabel: 'Issue Fee Payment Deadline (37 C.F.R. § 1.311)',
    cpcClasses: ['H04L 63/0823', 'H04L 12/4633', 'H04L 9/0894'],
    techCenter: 'TC 2400 (Network Security)',
    artUnit: '2457',
    examinerStatus: 'Notice of Allowance Mailed · Issue Fee Ready',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: true,
    nonPublicationRequest: false,
    mappedAegisModules: ['Pkcs11ThalesHsmConsole.tsx', 'VxlanGeneveMultiTenancyGuide.tsx', 'GeneveTlvNegotiationInspector.tsx'],
    abstractText:
      'A zero-export hardware security module (HSM) custody and overlay microsegmentation architecture binding PKCS#11 non-extractable cryptographic identities directly into VXLAN/GENEVE Variable-Length Option TLVs to enforce cryptographically attested tenant isolation at line rate.',
    technicalImprovement101:
      'Eliminates private-key extraction vectors across multi-tenant SDN overlays by coupling PKCS#11 HSM attestation tokens directly into GENEVE option headers validated in kernel space.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_SYSTEM',
        text: 'A zero-export multi-tenant network microsegmentation system comprising: a PKCS#11 hardware security module storing non-extractable tenant signing keys; a control plane configured to request cryptographic tenant-isolation attestations from the PKCS#11 hardware security module without exporting raw private key material into host memory; and a virtual tunnel endpoint (VTEP) configured to encapsulate tenant network frames within GENEVE headers carrying the cryptographic attestation inside a variable-length option TLV and drop frames failing kernel-space signature verification.',
      },
    ],
    maintenanceSchedule: {
      year3_5DueUtc: '2030-09-10',
      year7_5DueUtc: '2034-09-10',
      year11_5DueUtc: '2038-09-10',
    },
  },
  {
    docketId: 'AEGIS-PAT-2026-005',
    title: 'Hyperscale 15,000+ Multi-OS Firewall Control-Plane Sharding & Zero-Leak VRF Matrix Verifier',
    shortScope: 'Deterministic regional sharding and continuous 20-flow cross-VRF compliance verification across 15,000+ heterogeneous nodes.',
    applicationNumber: '63/811,904',
    confirmationNumber: '4492',
    filingType: 'PROVISIONAL_111B',
    stage: 'PROVISIONAL_FILED',
    jurisdiction: 'US Provisional (35 U.S.C. § 111(b))',
    filingDateUtc: '2026-09-22',
    provisionalConversionDeadlineUtc: '2027-09-22',
    nextStatutoryActionDateUtc: '2027-09-22',
    nextStatutoryActionLabel: '12-Month Provisional Conversion Deadline',
    cpcClasses: ['H04L 41/0893', 'H04L 63/0263', 'H04L 45/586'],
    techCenter: 'TC 2400 (Network Configuration & Security)',
    artUnit: '2494',
    examinerStatus: 'Provisional Filing Receipt Issued',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: false,
    nonPublicationRequest: true,
    mappedAegisModules: ['hyperscaleFirewallFleet.ts', 'MatrixOfFlowsComplianceVerifier.tsx', 'SecuritySolutionsFlowMatrix.tsx'],
    abstractText:
      'A deterministic control-plane architecture partitioning 15,000+ heterogeneous firewall appliances into bounded regional shards and isolated Virtual Routing and Forwarding (VRF) domains, executing automated multi-flow security matrix audits to verify zero cross-tenant route leakage.',
    technicalImprovement101:
      'Bounds control-plane state synchronization complexity from O(N^2) to O(N/S) across 15,000+ firewalls while proving zero cross-VRF policy leakage prior to production commit.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_SYSTEM',
        text: 'A hyperscale firewall fleet verification system comprising: a control-plane sharding engine configured to partition greater than 15,000 heterogeneous firewall nodes across bounded regional shards and isolated Virtual Routing and Forwarding (VRF) domains; a deterministic flow-matrix verifier configured to evaluate source-to-destination security policies, protocol constraints, and encryption requirements across each VRF boundary; and a commit gate configured to halt fleet-wide policy propagation upon detecting a cross-VRF route leak or unencrypted payment-rail transition.',
      },
    ],
  },
  {
    docketId: 'AEGIS-PAT-2026-006',
    title: 'Sovereign Cross-Border Data Residency & Sanctions Firewall Pre-Flight Synthesizer',
    shortScope: 'Real-time jurisdictional policy evaluator synthesizing OpenBSD PF & Linux nftables geo-egress blocks for GDPR, RBI, PIPL, FINMA, and OFAC.',
    applicationNumber: '63/849,217',
    confirmationNumber: '5190',
    filingType: 'PROVISIONAL_111B',
    stage: 'DISCLOSURE_CAPTURED',
    jurisdiction: 'US Provisional Ready (35 U.S.C. § 111(b))',
    filingDateUtc: '2026-12-25',
    provisionalConversionDeadlineUtc: '2027-12-25',
    nextStatutoryActionDateUtc: '2027-01-30',
    nextStatutoryActionLabel: 'Target USPTO Patent Center Provisional Filing',
    cpcClasses: ['H04L 63/029', 'H04L 63/20', 'G06F 21/6245'],
    techCenter: 'TC 2400 (Information Security)',
    artUnit: '2492',
    examinerStatus: 'Invention Disclosure Ready for § 111(b) E-Filing',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: false,
    nonPublicationRequest: false,
    mappedAegisModules: ['CrossBorderResidencySanctionsPanel.tsx', 'enterpriseFinancialResilienceData.ts'],
    abstractText:
      'A network egress enforcement engine that maps source/destination jurisdictional metadata and data-classification tags (e.g., sovereign payment payloads, healthcare/insurance actuarial data, sanctioned ASN prefixes) directly into enforceable kernel firewall rules (OpenBSD PF and Linux nftables) prior to packet transmission.',
    technicalImprovement101:
      'Translates multi-jurisdictional data-localization statutes directly into line-rate kernel egress filtering rules rather than passive post-hoc log auditing.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_METHOD',
        text: 'A computer-implemented method for enforcing cross-border network data residency at kernel firewall boundaries, comprising: evaluating a requested network transfer tuple specifying a source jurisdiction, destination jurisdiction, destination Autonomous System Number (ASN), and data classification payload tag against a statutory residency rule graph; determining a mandatory deny-egress verdict when the transfer violates a data-localization or sanctions constraint; and automatically synthesizing and committing kernel-level OpenBSD PF and Linux nftables egress drop directives blocking the destination CIDR and ASN.',
      },
    ],
  },
  {
    docketId: 'AEGIS-PAT-2026-007',
    title: 'OT/IT Post-Quantum Air-Gap Protocol Rupture Gateway with Dual-Key QKD/CATKDF Rotation',
    shortScope: 'Hardware-enforced protocol rupture between industrial SCADA/ICS networks and IT zones using ML-KEM + QKD dual derivation.',
    applicationNumber: '19/302,118',
    confirmationNumber: '9042',
    filingType: 'PCT_NATIONAL_371',
    stage: 'NON_PROVISIONAL_FILED',
    jurisdiction: 'US (35 U.S.C. § 371) / PCT/EP2026/054112',
    filingDateUtc: '2026-06-11',
    nextStatutoryActionDateUtc: '2027-04-11',
    nextStatutoryActionLabel: 'ISA Written Opinion Review / Chapter II Demand Window',
    cpcClasses: ['H04L 63/0272', 'H04L 9/0852', 'G05B 19/4185'],
    techCenter: 'TC 2400 (Cryptography & Industrial Security)',
    artUnit: '2438',
    examinerStatus: 'PCT National Stage Entry Docketing Complete',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)', 'E. Lindqvist (OT/ICS Security)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: false,
    nonPublicationRequest: false,
    mappedAegisModules: ['OtItPqcFileGateway.tsx', 'PqcQkdResearchWorkbench.tsx', 'QkdEcosystemConsole.tsx'],
    abstractText:
      'A unidirectional optical-diode and protocol-rupture file gateway bridging OT/ICS SCADA enclaves and enterprise IT zones by terminating industrial protocols (Modbus/IEC-61850), re-serializing verified payloads, and sealing transit envelopes with combined Quantum Key Distribution (QKD) and post-quantum ML-KEM keys.',
    technicalImprovement101:
      'Prevents stateful TCP/IP covert channels and harvest-now-decrypt-later attacks across critical infrastructure OT/IT air gaps via physical protocol rupture and hybrid QKD/PQC re-keying.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_SYSTEM',
        text: 'An operational-technology to information-technology (OT/IT) protocol rupture gateway comprising: an ingress proxy terminating industrial control protocols at Layer 7 and stripping transport headers; a deterministic content disarm and reconstruction (CDR) sanitizer validating payload schemas in an isolated memory enclave; a dual-source cryptographic sealer combining a Quantum Key Distribution (QKD) key stream with an ML-KEM-1024 encapsulated secret via a concatenated key derivation function; and a unidirectional optical transmission stage forwarding the sealed payload across an air-gapped boundary.',
      },
    ],
  },
  {
    docketId: 'AEGIS-PAT-2026-008',
    title: 'Real-Time Four-Eyes Financial Payment Rail Policy Diff & Cryptographic Rollback Engine',
    shortScope: 'Dual-custody approval workflow and atomic snapshot rollback for Central Bank TARGET2, SWIFT CSP, and CBDC firewall segments.',
    applicationNumber: '63/851,042',
    confirmationNumber: '1673',
    filingType: 'PROVISIONAL_111B',
    stage: 'DISCLOSURE_CAPTURED',
    jurisdiction: 'US Provisional Ready (35 U.S.C. § 111(b))',
    filingDateUtc: '2026-12-25',
    provisionalConversionDeadlineUtc: '2027-12-25',
    nextStatutoryActionDateUtc: '2027-02-15',
    nextStatutoryActionLabel: 'Target USPTO Provisional Filing & Bank Pilot NDA Sign-Off',
    cpcClasses: ['H04L 63/102', 'H04L 41/082', 'G06Q 20/4016'],
    techCenter: 'TC 2400 (Access Control & Network Ops)',
    artUnit: '2497',
    examinerStatus: 'Invention Disclosure Captured · Ready for Filing',
    entityStatus: 'SMALL',
    inventors: ['U. Moorjani (Principal Systems Architect)'],
    assignee: 'AegisCore Systems Inc.',
    trackOnePrioritized: false,
    nonPublicationRequest: false,
    mappedAegisModules: ['CentralBankOpsCommandView.tsx', 'PolicyDiffRollbackPanel.tsx'],
    abstractText:
      'A high-assurance firewall policy lifecycle engine for financial market infrastructures that enforces cryptographically bound four-eyes dual approval on AST-level policy diffs and maintains pre-validated atomic rollback checkpoints meeting sub-2-hour systemic recovery objectives.',
    technicalImprovement101:
      'Prevents single-operator misconfiguration outages on real-time gross settlement payment rails by coupling structural firewall rule diffs with cryptographic dual-signoff and instantaneous atomic kernel rollback.',
    claims: [
      {
        claimNumber: 1,
        type: 'INDEPENDENT_METHOD',
        text: 'A computer-implemented method for atomic firewall policy change governance on financial settlement networks, comprising: parsing a candidate firewall ruleset change into a structural rule-diff tree; locking kernel commit privileges until two distinct cryptographically authenticated operator identities sign the SHA-256 digest of the rule-diff tree; snapshotting the active kernel ruleset state prior to commit; and executing an atomic sub-second rollback to the snapshotted kernel ruleset if post-commit payment-rail telemetry indicates packet loss exceeding a deterministic threshold.',
      },
    ],
  },
];

export const INITIAL_USPTO_IDS_CITATIONS: UsptoIdsCitation[] = [
  {
    id: 'IDS-001',
    docketIds: ['AEGIS-PAT-2026-001', 'AEGIS-PAT-2026-007'],
    category: 'NPL_STANDARD',
    documentNumber: 'NIST FIPS 203 (2024)',
    title: 'Module-Lattice-Based Key-Encapsulation Mechanism Standard (ML-KEM)',
    authorOrAssignee: 'National Institute of Standards and Technology (NIST)',
    publicationDate: '2024-08-13',
    countryCode: 'US',
    relevanceSummary: 'Defines underlying ML-KEM-768 and ML-KEM-1024 mathematical primitives.',
    distinctionOverAegisCore: 'FIPS 203 defines the standalone KEM algorithm only; it does not disclose AegisCore’s multi-OS kernel VPN orchestration, latency-triggered automatic rotation, or OT/IT optical diode dual-key QKD/ML-KEM protocol rupture.',
    timingWindow: 'WINDOW_1_ZERO_FEE',
    submittedOnSb08a: true,
  },
  {
    id: 'IDS-002',
    docketIds: ['AEGIS-PAT-2026-001'],
    category: 'NPL_STANDARD',
    documentNumber: 'IETF RFC 9370',
    title: 'Multiple Key Exchanges in the Internet Key Exchange Protocol Version 2 (IKEv2)',
    authorOrAssignee: 'C. Tjhai, M. Tomlinson, G. Bartlett, S. Fluhrer, D. Van Geest (IETF)',
    publicationDate: '2023-05-01',
    countryCode: 'US',
    relevanceSummary: 'Specifies hybrid key exchange framework in IKEv2.',
    distinctionOverAegisCore: 'RFC 9370 addresses wire-protocol negotiation for IKEv2 alone, whereas AEGIS-PAT-2026-001 orchestrates synchronized multi-OS rotation across WireGuard, OpenBSD iked, and Linux/FreeBSD peers driven by live kernel latency telemetry.',
    timingWindow: 'WINDOW_1_ZERO_FEE',
    submittedOnSb08a: true,
  },
  {
    id: 'IDS-003',
    docketIds: ['AEGIS-PAT-2026-002', 'AEGIS-PAT-2026-005'],
    category: 'US_PATENT',
    documentNumber: 'US 11,483,335 B2',
    title: 'Adaptive Network Firewall Anomaly Detection and Automated Blocking',
    authorOrAssignee: 'Palo Alto Networks, Inc.',
    publicationDate: '2022-10-25',
    countryCode: 'US',
    relevanceSummary: 'Discloses centralized proprietary appliance anomaly alerting and blocking.',
    distinctionOverAegisCore: 'Tied to single-vendor proprietary NGFW dataplane; lacks AegisCore’s diurnal Z-score baseline engine, multi-OS atomic compiler (OpenBSD PF + FreeBSD IPFW + Linux nftables), and 15,000+ node sharded VRF zero-leak verifier.',
    timingWindow: 'WINDOW_1_ZERO_FEE',
    submittedOnSb08a: true,
  },
  {
    id: 'IDS-004',
    docketIds: ['AEGIS-PAT-2026-003'],
    category: 'NPL_STANDARD',
    documentNumber: 'IETF RFC 8785',
    title: 'JSON Canonicalization Scheme (JCS)',
    authorOrAssignee: 'A. Rundgren, B. Jordan, S. Erdtman (IETF)',
    publicationDate: '2020-06-01',
    countryCode: 'US',
    relevanceSummary: 'General JSON deterministic serialization algorithm for cryptographic hashing.',
    distinctionOverAegisCore: 'RFC 8785 is a generic serialization spec; AEGIS-PAT-2026-003 applies deterministic JCS binding specifically to live kernel firewall rulesets, volumetric spike telemetry, and chained ECDSA-P256 forensic custody blocks.',
    timingWindow: 'WINDOW_1_ZERO_FEE',
    submittedOnSb08a: false,
  },
  {
    id: 'IDS-005',
    docketIds: ['AEGIS-PAT-2026-004'],
    category: 'NPL_STANDARD',
    documentNumber: 'IETF RFC 8926',
    title: 'Geneve: Generic Network Virtualization Encapsulation',
    authorOrAssignee: 'J. Gross, I. Ganga, T. Sridhar (IETF)',
    publicationDate: '2020-11-01',
    countryCode: 'US',
    relevanceSummary: 'Defines GENEVE encapsulation format and extensible TLV options.',
    distinctionOverAegisCore: 'RFC 8926 defines generic TLV transport structure without zero-export PKCS#11 HSM tenant attestation binding or kernel-space signature validation per VTEP frame.',
    timingWindow: 'WINDOW_1_ZERO_FEE',
    submittedOnSb08a: true,
  },
  {
    id: 'IDS-006',
    docketIds: ['AEGIS-PAT-2026-006', 'AEGIS-PAT-2026-008'],
    category: 'US_PUB',
    documentNumber: 'US 2024/0179124 A1',
    title: 'Cross-Jurisdictional Cloud Policy Compliance Auditing System',
    authorOrAssignee: 'Enterprise Compliance Systems LLC',
    publicationDate: '2024-05-30',
    countryCode: 'US',
    relevanceSummary: 'Describes post-hoc cloud storage auditing for GDPR data location.',
    distinctionOverAegisCore: 'Performs passive storage log audits after transfer occurs; does not synthesize pre-flight OpenBSD PF / Linux nftables ASN/CIDR egress blocks or four-eyes payment-rail kernel rollbacks.',
    timingWindow: 'WINDOW_2_RULE_97C',
    submittedOnSb08a: false,
  },
];

export const INITIAL_USPTO_TRADEMARKS: UsptoTrademarkRecord[] = [
  {
    id: 'TM-001',
    markText: 'AEGISCORE',
    markType: 'STANDARD_CHARACTER',
    serialNumber: '98/614,209',
    registrationNumber: '7,492,188',
    niceClasses: ['IC 009 (Downloadable Cybersecurity Software)', 'IC 042 (SaaS XDR & Firewall Orchestration)'],
    goodsAndServices:
      'Downloadable and cloud-based computer security software for multi-OS firewall orchestration, extended detection and response (XDR), post-quantum cryptographic key management, and financial regulatory compliance auditing.',
    filingBasis: '1(a) Use in Commerce',
    status: 'REGISTERED',
    firstUseCommerceDate: '2025-04-01',
    nextRenewalDeadlineUtc: '2031-04-01',
    renewalStatute: 'Section 8 Declaration of Use & Section 15 Incontestability (5th–6th Year)',
    specimenVerified: true,
  },
  {
    id: 'TM-002',
    markText: 'AEGISCORE XDR',
    markType: 'STANDARD_CHARACTER',
    serialNumber: '98/842,511',
    niceClasses: ['IC 009', 'IC 042'],
    goodsAndServices:
      'Platform-as-a-service (PaaS) and downloadable software featuring autonomous security orchestration, volumetric anomaly detection, and multi-tenant zero-trust network access control.',
    filingBasis: '1(a) Use in Commerce',
    status: 'PUBLISHED_FOR_OPPOSITION',
    firstUseCommerceDate: '2025-09-15',
    nextRenewalDeadlineUtc: '2027-01-20',
    renewalStatute: '30-Day Official Gazette Opposition Period Expiration',
    specimenVerified: true,
  },
  {
    id: 'TM-003',
    markText: 'QUANTUMGATE',
    markType: 'STANDARD_CHARACTER',
    serialNumber: '99/104,772',
    niceClasses: ['IC 009', 'IC 042'],
    goodsAndServices:
      'Post-quantum cryptographic network gateways, hybrid ML-KEM/X25519 tunnel management software, and air-gapped OT/IT protocol rupture security appliances.',
    filingBasis: '1(b) Intent to Use',
    status: 'ITU_EXAMINED',
    nextRenewalDeadlineUtc: '2027-06-30',
    renewalStatute: 'Statement of Use (SOU) or 6-Month Extension (37 C.F.R. § 2.88)',
    specimenVerified: false,
  },
  {
    id: 'TM-004',
    markText: 'AEGISCORE SOVEREIGN CYBER DEFENSE COMMAND',
    markType: 'DESIGN_PLUS_WORDS',
    serialNumber: '99/218,305',
    niceClasses: ['IC 042', 'IC 045 (Security & Regulatory Compliance Advisory)'],
    goodsAndServices:
      'Enterprise cyber defense command center software and sovereign regulatory compliance verification services for central banks, commercial financial institutions, insurers, and critical infrastructure operators.',
    filingBasis: '1(b) Intent to Use',
    status: 'OFFICE_ACTION_PENDING',
    nextRenewalDeadlineUtc: '2027-03-15',
    renewalStatute: '3-Month Office Action Response (Disclaimer of descriptive wording "CYBER DEFENSE")',
    specimenVerified: false,
  },
];

export const INITIAL_TRADE_SECRET_PARTITION: TradeSecretPartitionItem[] = [
  {
    id: 'TS-001',
    assetName: 'Hybrid ML-KEM + X25519 Multi-OS WireGuard/IKEv2 Orchestration Protocol',
    aegisComponent: 'PqcTunnelMonitorTab & OpenSourceVpnPqcConsole',
    recommendedProtection: 'USPTO_UTILITY_PATENT',
    detectabilityScore: 'HIGH_EXTERNAL_OBSERVABLE',
    reverseEngineeringRisk: 'HIGH',
    statutoryBasis: '35 U.S.C. § 101 / § 111(a) — Docket AEGIS-PAT-2026-001',
    rationale: 'Wire protocol handshakes, peer rekey timing, and public interoperability specs are observable by competitors and easily reverse-engineered; patent exclusivity is essential.',
    accessControlsVerified: true,
  },
  {
    id: 'TS-002',
    assetName: 'Unsupervised Behavioral Anomaly Hyperparameters & Adversarial Honeypot Fingerprints',
    aegisComponent: 'UnsupervisedModelTrainer & BlackOpsDefensiveHud',
    recommendedProtection: 'DTSA_TRADE_SECRET',
    detectabilityScore: 'LOW_INTERNAL_BLACKBOX',
    reverseEngineeringRisk: 'LOW',
    statutoryBasis: 'Defend Trade Secrets Act (18 U.S.C. § 1836) + RBAC Vault Custody',
    rationale: 'Publishing exact deception signatures or ML threshold weights in a patent publication (18-month § 122(b) disclosure) would aid adversaries in evading detection and is hard to police for infringement.',
    accessControlsVerified: true,
  },
  {
    id: 'TS-003',
    assetName: '15,000+ Firewall Control-Plane Sharding & Zero-Leak VRF Verifier',
    aegisComponent: 'hyperscaleFirewallFleet.ts & MatrixOfFlowsComplianceVerifier',
    recommendedProtection: 'HYBRID_PATENT_PLUS_SECRET',
    detectabilityScore: 'MEDIUM_API_BEHAVIOR',
    reverseEngineeringRisk: 'MEDIUM',
    statutoryBasis: 'USPTO Provisional AEGIS-PAT-2026-005 (Architecture) + DTSA (Shard Rebalance Weights)',
    rationale: 'Patent the externally verifiable sharding & VRF commit-gate architecture while keeping internal hash-ring tuning constants confidential under DTSA.',
    accessControlsVerified: true,
  },
  {
    id: 'TS-004',
    assetName: 'RFC-8785 Canonicalized ECDSA-P256 Firewall Audit Package Format',
    aegisComponent: 'firewallPolicyAuditExport.ts & LegalEvidenceVault',
    recommendedProtection: 'USPTO_UTILITY_PATENT',
    detectabilityScore: 'HIGH_EXTERNAL_OBSERVABLE',
    reverseEngineeringRisk: 'HIGH',
    statutoryBasis: '35 U.S.C. § 111(b) — Docket AEGIS-PAT-2026-003',
    rationale: 'Exported JSON audit artifacts and signature envelopes are inspected by external regulators and courts, making infringement readily detectable.',
    accessControlsVerified: true,
  },
  {
    id: 'TS-005',
    assetName: 'Sovereign Banking & Insurance Stress-Test Contagion Calibration Matrices',
    aegisComponent: 'CrossSectorStressTestPanel & enterpriseFinancialResilienceData.ts',
    recommendedProtection: 'DTSA_TRADE_SECRET',
    detectabilityScore: 'LOW_INTERNAL_BLACKBOX',
    reverseEngineeringRisk: 'LOW',
    statutoryBasis: '18 U.S.C. § 1836 (DTSA) + Confidentiality Watermarking',
    rationale: 'Empirical sector loss curves and contagion multipliers derived from customer telemetry create durable proprietary value without exposing methodology in a public patent.',
    accessControlsVerified: true,
  },
];

export const OSS_PATENT_GRANT_FTO_MATRIX = [
  {
    component: 'OpenSSL 3.x / liboqs (OQS Provider)',
    license: 'Apache-2.0',
    expressPatentGrant: 'Yes — Apache-2.0 Section 3 Express Grant & Defensive Retaliation',
    copyleftContaminationRisk: 'NONE',
    aegisClaimBoundary: 'AegisCore claims target multi-OS orchestration & latency-driven rotation above the raw crypto library.',
  },
  {
    component: 'OpenBSD PF / OpenBGPD / OpenIKED',
    license: 'ISC / BSD-2-Clause',
    expressPatentGrant: 'Implied License (Permissive BSD/ISC)',
    copyleftContaminationRisk: 'NONE',
    aegisClaimBoundary: 'AegisCore synthesizes configuration and atomic table commits via external control plane; zero kernel GPL taint.',
  },
  {
    component: 'Nitrokey NetHSM / OpenSearch / Falco / OpenZiti',
    license: 'Apache-2.0',
    expressPatentGrant: 'Yes — Apache-2.0 Section 3 Express Grant',
    copyleftContaminationRisk: 'NONE',
    aegisClaimBoundary: 'Strict IPC / REST / PKCS#11 interface boundary preserves clean proprietary patentability of AegisCore orchestration.',
  },
  {
    component: 'D3.js / React / Tailwind CSS / TypeScript',
    license: 'ISC / MIT / Apache-2.0',
    expressPatentGrant: 'Permissive MIT/ISC/Apache-2.0',
    copyleftContaminationRisk: 'NONE',
    aegisClaimBoundary: 'UI visualization layer strictly decoupled from backend cryptographic & firewall control-plane claims.',
  },
] as const;

export function buildUsptoProvisionalSpecMarkdown(docket: UsptoPatentDocket): string {
  const claimsBlock = docket.claims
    .map((c) => `${c.claimNumber}. ${c.text}`)
    .join('\n\n');

  return [
    `# UNITED STATES PATENT APPLICATION SPECIFICATION DRAFT`,
    `## (Prepared for USPTO Patent Center E-Filing — ${docket.filingType.replace(/_/g, ' ')})`,
    ``,
    `- **Docket ID:** ${docket.docketId}`,
    `- **Application / Serial No.:** ${docket.applicationNumber} (Confirmation: ${docket.confirmationNumber})`,
    `- **Entity Status:** ${docket.entityStatus} ENTITY (37 C.F.R. § 1.27 / 35 U.S.C. § 123)`,
    `- **Assignee:** ${docket.assignee}`,
    `- **Inventors:** ${docket.inventors.join('; ')}`,
    `- **Suggested CPC Classifications:** ${docket.cpcClasses.join(', ')}`,
    `- **Target Technology Center / Art Unit:** ${docket.techCenter} / Art Unit ${docket.artUnit}`,
    ``,
    `---`,
    ``,
    `### TITLE OF THE INVENTION`,
    `${docket.title.toUpperCase()}`,
    ``,
    `### TECHNICAL FIELD`,
    `The present disclosure relates generally to enterprise and sovereign cybersecurity systems, and more particularly to ${docket.shortScope.toLowerCase()}`,
    ``,
    `### TECHNICAL PROBLEM & § 101 TECHNOLOGICAL IMPROVEMENT`,
    `${docket.technicalImprovement101}`,
    ``,
    `### BRIEF SUMMARY`,
    `${docket.abstractText}`,
    ``,
    `### MAPPED REFERENCE IMPLEMENTATION MODULES (35 U.S.C. § 112(a) ENABLEMENT)`,
    ...docket.mappedAegisModules.map((m) => `- \`${m}\``),
    ``,
    `### CLAIMS`,
    claimsBlock,
    ``,
    `### ABSTRACT OF THE DISCLOSURE`,
    `${docket.abstractText}`,
    ``,
    `---`,
    `*Notice: Generated by AegisCore® USPTO IP Command Center for review by a USPTO-registered patent attorney or agent prior to official submission via Patent Center (patentcenter.uspto.gov).*`,
  ].join('\n');
}
