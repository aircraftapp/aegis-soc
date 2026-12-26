export type FinancialInstitutionScope =
  | 'ALL'
  | 'CENTRAL_BANK'
  | 'TIER1_BANK'
  | 'INSURANCE'
  | 'MNC_TREASURY'
  | 'NON_BANK_FI';

export const INSTITUTION_SCOPE_LABELS: Record<FinancialInstitutionScope, string> = {
  ALL: 'All Entities',
  CENTRAL_BANK: 'Central Banks & FMIs',
  TIER1_BANK: 'Tier-1 & Commercial Banks',
  INSURANCE: 'Insurance & Reinsurance',
  MNC_TREASURY: 'Multinational Corps (MNC)',
  NON_BANK_FI: 'Asset Mgrs, CCPs & FinTechs',
};

export type PaymentRailId =
  | 'TARGET2_T2S'
  | 'SWIFT_CSP'
  | 'RBI_RTGS_NEFT'
  | 'FEDWIRE_CLS'
  | 'CORE_TREASURY_CBDC'
  | 'INSURANCE_SOLVENCY_CLAIMS'
  | 'MNC_SAP_TREASURY'
  | 'FIX_CLEARING_CCP';

export const PAYMENT_RAIL_LABELS: Record<PaymentRailId, string> = {
  TARGET2_T2S: 'TARGET2 / T2S (ECB)',
  SWIFT_CSP: 'SWIFT Alliance / ISO 20022',
  RBI_RTGS_NEFT: 'RBI RTGS / NEFT / UPI',
  FEDWIRE_CLS: 'Fedwire / CLS FX Settlement',
  CORE_TREASURY_CBDC: 'Core Treasury & Wholesale CBDC',
  INSURANCE_SOLVENCY_CLAIMS: 'Insurance Solvency II & Claims Enclave',
  MNC_SAP_TREASURY: 'MNC Global SAP/ERP & Treasury',
  FIX_CLEARING_CCP: 'FIX Trading, CCP & Custody Margin',
};

// ---------------------------------------------------------------------------
// 1. Firewall Policy Diff & Rollback Timeline
// ---------------------------------------------------------------------------
export interface PolicyRuleLine {
  ruleId: string;
  action: 'ALLOW' | 'DENY' | 'RATE_LIMIT' | 'INSPECT_MTLS';
  protocol: 'TCP' | 'UDP' | 'ICMP' | 'ANY';
  source: string;
  destination: string;
  port: string;
  enclave: PaymentRailId;
  comment: string;
}

export interface PolicySnapshot {
  id: string;
  firewallId: string;
  version: string;
  timestampUtc: string;
  changeTicketId: string;
  author: string;
  approver: string;
  institutionScope: Exclude<FinancialInstitutionScope, 'ALL'>;
  summary: string;
  configSha256: string;
  isRollback?: boolean;
  rolledBackFromVersion?: string;
  rules: PolicyRuleLine[];
}

export interface PolicyDiffEntry {
  ruleId: string;
  status: 'added' | 'removed' | 'modified' | 'unchanged';
  before?: PolicyRuleLine;
  after?: PolicyRuleLine;
  changedFields?: string[];
}

export function computePolicyDiff(
  baseRules: PolicyRuleLine[],
  targetRules: PolicyRuleLine[]
): PolicyDiffEntry[] {
  const baseMap = new Map(baseRules.map((r) => [r.ruleId, r]));
  const targetMap = new Map(targetRules.map((r) => [r.ruleId, r]));
  const orderedIds: string[] = [];
  const seen = new Set<string>();

  for (const r of targetRules) {
    if (!seen.has(r.ruleId)) {
      seen.add(r.ruleId);
      orderedIds.push(r.ruleId);
    }
  }
  for (const r of baseRules) {
    if (!seen.has(r.ruleId)) {
      seen.add(r.ruleId);
      orderedIds.push(r.ruleId);
    }
  }

  return orderedIds.map((ruleId) => {
    const before = baseMap.get(ruleId);
    const after = targetMap.get(ruleId);
    if (!before && after) {
      return { ruleId, status: 'added', after };
    }
    if (before && !after) {
      return { ruleId, status: 'removed', before };
    }
    if (before && after) {
      const fields: (keyof PolicyRuleLine)[] = [
        'action',
        'protocol',
        'source',
        'destination',
        'port',
        'enclave',
        'comment',
      ];
      const changedFields = fields.filter((f) => before[f] !== after[f]);
      if (changedFields.length > 0) {
        return { ruleId, status: 'modified', before, after, changedFields };
      }
      return { ruleId, status: 'unchanged', before, after };
    }
    return { ruleId, status: 'unchanged' };
  });
}

export function deterministicSha256Hex(seed: string): string {
  let h1 = 0xdeadbeef ^ seed.length;
  let h2 = 0x41c6ce57 ^ seed.length;
  for (let i = 0; i < seed.length; i += 1) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  const part = (n: number) =>
    ((n >>> 0).toString(16).padStart(8, '0') +
      (Math.imul(n, 2246822507) >>> 0).toString(16).padStart(8, '0'));
  return `${part(h1)}${part(h2)}${part(h1 ^ h2)}${part(h1 + h2)}`.slice(0, 64);
}

export function buildInitialPolicySnapshots(
  firewallIds: string[]
): Record<string, PolicySnapshot[]> {
  const primaryId = firewallIds[0] || 'fw-openbsd-01';
  const secondaryId = firewallIds[1] || 'fw-freebsd-01';
  const tertiaryId = firewallIds[2] || 'fw-linux-xdp-01';

  const coreBaseRules: PolicyRuleLine[] = [
    {
      ruleId: 'CB-SWF-001',
      action: 'INSPECT_MTLS',
      protocol: 'TCP',
      source: '10.42.10.0/24',
      destination: '10.90.4.12/32',
      port: '48002',
      enclave: 'SWIFT_CSP',
      comment: 'SWIFT Alliance Access (SAA) mutual-TLS HSM signed corridor',
    },
    {
      ruleId: 'CB-T2S-002',
      action: 'ALLOW',
      protocol: 'TCP',
      source: '10.42.20.0/24',
      destination: '193.110.220.0/24',
      port: '443',
      enclave: 'TARGET2_T2S',
      comment: 'ECB ESMIG TARGET2 / T2S ISO 20022 settlement ingress',
    },
    {
      ruleId: 'CB-RTGS-003',
      action: 'ALLOW',
      protocol: 'TCP',
      source: '10.64.8.0/24',
      destination: '10.64.99.10/32',
      port: '8443',
      enclave: 'RBI_RTGS_NEFT',
      comment: 'RBI INFINET RTGS / NEFT liquidity settlement gateway',
    },
    {
      ruleId: 'CB-DMZ-004',
      action: 'RATE_LIMIT',
      protocol: 'TCP',
      source: '172.20.40.0/24',
      destination: '10.42.0.10/32',
      port: '443',
      enclave: 'CORE_TREASURY_CBDC',
      comment: 'Correspondent bank API gateway — 2,500 req/min burst ceiling',
    },
    {
      ruleId: 'CB-BLK-005',
      action: 'DENY',
      protocol: 'ANY',
      source: '185.220.0.0/16',
      destination: '0.0.0.0/0',
      port: 'ANY',
      enclave: 'SWIFT_CSP',
      comment: 'FS-ISAC TLP:AMBER anonymous exit relay deny block',
    },
  ];

  const rev2Rules: PolicyRuleLine[] = [
    coreBaseRules[0],
    coreBaseRules[1],
    coreBaseRules[2],
    {
      ...coreBaseRules[3],
      comment: 'Correspondent bank API gateway — tightened to 1,200 req/min post-surge',
    },
    coreBaseRules[4],
    {
      ruleId: 'CB-FX-006',
      action: 'INSPECT_MTLS',
      protocol: 'TCP',
      source: '10.42.30.0/24',
      destination: '198.18.44.0/24',
      port: '9443',
      enclave: 'FEDWIRE_CLS',
      comment: 'CLS multi-currency FX settlement PQC-TLS 1.3 inspection',
    },
  ];

  const rev3Rules: PolicyRuleLine[] = [
    coreBaseRules[0],
    {
      ...coreBaseRules[1],
      action: 'INSPECT_MTLS',
      comment: 'ECB ESMIG TARGET2 / T2S — upgraded to strict mTLS + ML-KEM-768 pinning',
    },
    coreBaseRules[2],
    {
      ...coreBaseRules[3],
      action: 'DENY',
      source: '172.20.40.0/24',
      comment: 'Emergency containment: paused correspondent subnet pending TIBER-EU review',
    },
    coreBaseRules[4],
    rev2Rules[5],
    {
      ruleId: 'CB-CBDC-007',
      action: 'INSPECT_MTLS',
      protocol: 'TCP',
      source: '10.88.1.0/24',
      destination: '10.88.50.0/24',
      port: '6443',
      enclave: 'CORE_TREASURY_CBDC',
      comment: 'Wholesale CBDC DLT validator quorum microsegmentation rule',
    },
  ];

  const makeBundle = (fwId: string, instScope: Exclude<FinancialInstitutionScope, 'ALL'>): PolicySnapshot[] => [
    {
      id: `snap-${fwId}-v4144`,
      firewallId: fwId,
      version: 'v4.14.4',
      timestampUtc: '2026-12-24T06:15:00Z',
      changeTicketId: 'CHG-CB-2026-9042',
      author: 'Claire Moreau (Lead Network Security)',
      approver: 'Dr. Henrik Lindqvist (Deputy CISO — Four-Eyes)',
      institutionScope: instScope,
      summary: 'Enforced strict mTLS on TARGET2 ESMIG, quarantined correspondent subnet 172.20.40.0/24, added Wholesale CBDC validator rule.',
      configSha256: deterministicSha256Hex(`${fwId}:v4.14.4`),
      rules: rev3Rules,
    },
    {
      id: `snap-${fwId}-v4143`,
      firewallId: fwId,
      version: 'v4.14.3',
      timestampUtc: '2026-12-22T17:40:00Z',
      changeTicketId: 'CHG-CB-2026-8988',
      author: 'Arjun Nair (Payment Rail NetOps)',
      approver: 'Claire Moreau (Lead Network Security)',
      institutionScope: instScope,
      summary: 'Added CLS FX settlement PQC inspection rule and lowered correspondent API rate limit to 1,200 req/min.',
      configSha256: deterministicSha256Hex(`${fwId}:v4.14.3`),
      rules: rev2Rules,
    },
    {
      id: `snap-${fwId}-v4142`,
      firewallId: fwId,
      version: 'v4.14.2',
      timestampUtc: '2026-12-18T09:10:00Z',
      changeTicketId: 'CHG-CB-2026-8841',
      author: 'Marcus Chen (Tier-3 SOC Lead)',
      approver: 'Elena Rossi (Head of Operational Resilience)',
      institutionScope: instScope,
      summary: 'Baseline SWIFT CSP v2026 + TARGET2 + RBI INFINET RTGS golden configuration post quarterly audit.',
      configSha256: deterministicSha256Hex(`${fwId}:v4.14.2`),
      rules: coreBaseRules,
    },
  ];

  const result: Record<string, PolicySnapshot[]> = {
    [primaryId]: makeBundle(primaryId, 'CENTRAL_BANK'),
    [secondaryId]: makeBundle(secondaryId, 'TIER1_BANK'),
    [tertiaryId]: makeBundle(tertiaryId, 'CENTRAL_BANK'),
  };

  for (const id of firewallIds) {
    if (!result[id]) {
      result[id] = makeBundle(id, id.includes('openbsd') ? 'CENTRAL_BANK' : 'TIER1_BANK');
    }
  }

  return result;
}

// ---------------------------------------------------------------------------
// 2. Global Deny List Metadata & Bulk CIDR Import / STIX 2.1 Export
// ---------------------------------------------------------------------------
export type ThreatFeedSource =
  | 'FS_ISAC'
  | 'CERT_EU'
  | 'RBI_CSITE_CERT_IN'
  | 'SWIFT_ISAC'
  | 'LOCAL_QUARANTINE';

export const THREAT_FEED_LABELS: Record<ThreatFeedSource, string> = {
  FS_ISAC: 'FS-ISAC Financial TLP:AMBER',
  CERT_EU: 'CERT-EU / ECB Cyber Desk',
  RBI_CSITE_CERT_IN: 'RBI CSITE / CERT-In',
  SWIFT_ISAC: 'SWIFT ISAC CSP Feed',
  LOCAL_QUARANTINE: 'Local SOC Quarantine',
};

export interface DenyListMeta {
  feedSource: ThreatFeedSource;
  expiresAtUtc: string | null; // null = Permanent
  ttlLabel: '24h' | '7d' | '30d' | 'Permanent';
  protectedRail: PaymentRailId | 'ALL_RAILS';
  institutionScope: FinancialInstitutionScope;
}

export function buildDefaultDenyListMeta(indicator: string): DenyListMeta {
  const lower = indicator.toLowerCase();
  if (lower.startsWith('185.220') || lower.startsWith('198.51')) {
    return {
      feedSource: 'FS_ISAC',
      expiresAtUtc: new Date(Date.now() + 7 * 24 * 3600 * 1000).toISOString(),
      ttlLabel: '7d',
      protectedRail: 'SWIFT_CSP',
      institutionScope: 'CENTRAL_BANK',
    };
  }
  if (lower.startsWith('45.') || lower.startsWith('91.')) {
    return {
      feedSource: 'CERT_EU',
      expiresAtUtc: new Date(Date.now() + 30 * 24 * 3600 * 1000).toISOString(),
      ttlLabel: '30d',
      protectedRail: 'TARGET2_T2S',
      institutionScope: 'CENTRAL_BANK',
    };
  }
  if (lower.startsWith('103.') || lower.startsWith('172.')) {
    return {
      feedSource: 'RBI_CSITE_CERT_IN',
      expiresAtUtc: new Date(Date.now() + 24 * 3600 * 1000).toISOString(),
      ttlLabel: '24h',
      protectedRail: 'RBI_RTGS_NEFT',
      institutionScope: 'TIER1_BANK',
    };
  }
  return {
    feedSource: 'LOCAL_QUARANTINE',
    expiresAtUtc: null,
    ttlLabel: 'Permanent',
    protectedRail: 'ALL_RAILS',
    institutionScope: 'ALL',
  };
}

// ---------------------------------------------------------------------------
// 3. Interactive Incident War Room & Shift Handoff
// ---------------------------------------------------------------------------
export type WarRoomStatus =
  | 'TRIAGE'
  | 'CONTAINMENT'
  | 'REGULATOR_NOTIFIED'
  | 'STABILIZED'
  | 'CLOSED';

export interface RegulatoryDeadline {
  id: string;
  regime: string;
  obligation: string;
  dueAtUtc: string;
  submitted: boolean;
  submittedAtUtc?: string;
}

export interface WarRoomTimelineNote {
  id: string;
  timestampUtc: string;
  author: string;
  role: string;
  note: string;
}

export interface WarRoomCase {
  id: string;
  title: string;
  severity: 'P1_CRITICAL' | 'P2_HIGH' | 'P3_MEDIUM';
  status: WarRoomStatus;
  institutionScope: Exclude<FinancialInstitutionScope, 'ALL'>;
  institutionName: string;
  impactedRail: PaymentRailId;
  openedAtUtc: string;
  leadAnalyst: string;
  cisoOwner: string;
  paymentOpsLiaison: string;
  linkedSourceIps: string[];
  estimatedExposureEurM: number;
  summary: string;
  deadlines: RegulatoryDeadline[];
  timeline: WarRoomTimelineNote[];
}

export function createInitialWarRoomCases(): WarRoomCase[] {
  const now = Date.now();
  const h = 3600 * 1000;
  return [
    {
      id: 'INC-CB-2026-041',
      title: 'Volumetric TLS/SYN Surge Targeting TARGET2 Liquidity Bridge',
      severity: 'P1_CRITICAL',
      status: 'CONTAINMENT',
      institutionScope: 'CENTRAL_BANK',
      institutionName: 'Eurosystem National Central Bank — Frankfurt / Paris Node',
      impactedRail: 'TARGET2_T2S',
      openedAtUtc: new Date(now - 1.4 * h).toISOString(),
      leadAnalyst: 'Marcus Chen (Tier-3 SOC Lead)',
      cisoOwner: 'Dr. Henrik Lindqvist (Chief Information Security Officer)',
      paymentOpsLiaison: 'Sophie Laurent (RTGS Settlement Director)',
      linkedSourceIps: ['185.220.101.44', '198.51.100.187'],
      estimatedExposureEurM: 480,
      summary:
        'Multi-vector L4/L7 volumetric surge (+4.8σ above 24h baseline) hitting ESMIG perimeter gateways during intraday liquidity sweep. Automated BGP RTBH & Global Deny List containment engaged; zero settlement queue loss confirmed.',
      deadlines: [
        {
          id: 'dl-ecb-2h',
          regime: 'ECB Cyber Incident Reporting',
          obligation: 'Significant Institution 2-Hour Initial Alert',
          dueAtUtc: new Date(now + 0.6 * h).toISOString(),
          submitted: false,
        },
        {
          id: 'dl-dora-4h',
          regime: 'EU DORA Art. 19(4)(a)',
          obligation: '4-Hour Major ICT Incident Initial Notification',
          dueAtUtc: new Date(now + 2.6 * h).toISOString(),
          submitted: false,
        },
        {
          id: 'dl-nis2-24h',
          regime: 'EU NIS2 Art. 23',
          obligation: '24-Hour CSIRT Early Warning Filing',
          dueAtUtc: new Date(now + 22.6 * h).toISOString(),
          submitted: false,
        },
      ],
      timeline: [
        {
          id: 'tn-1',
          timestampUtc: new Date(now - 1.4 * h).toISOString(),
          author: 'AegisCore Volumetric Engine',
          role: 'Automated Detection',
          note: 'Detected 142,800 hits/h (+4.8σ) on TARGET2 ESMIG ingress rule CB-T2S-002 from 185.220.101.44.',
        },
        {
          id: 'tn-2',
          timestampUtc: new Date(now - 1.1 * h).toISOString(),
          author: 'Marcus Chen',
          role: 'Tier-3 SOC Lead',
          note: 'Quarantined source IP 185.220.101.44 fleet-wide via Global Deny List. Verified settlement latency remains under 14ms.',
        },
        {
          id: 'tn-3',
          timestampUtc: new Date(now - 0.5 * h).toISOString(),
          author: 'Sophie Laurent',
          role: 'RTGS Settlement Director',
          note: 'Confirmed intraday liquidity queue integrity and dual-site CARP failover standby green.',
        },
      ],
    },
    {
      id: 'INC-BK-2026-039',
      title: 'Correspondent Gateway ISO 20022 pacs.008 Replay Probe',
      severity: 'P1_CRITICAL',
      status: 'REGULATOR_NOTIFIED',
      institutionScope: 'TIER1_BANK',
      institutionName: 'Tier-1 Clearing Bank — Mumbai & London Treasury Hub',
      impactedRail: 'RBI_RTGS_NEFT',
      openedAtUtc: new Date(now - 3.2 * h).toISOString(),
      leadAnalyst: 'Priya Deshmukh (Principal DFIR Analyst)',
      cisoOwner: 'Rajesh Kulkarni (Group CISO)',
      paymentOpsLiaison: 'Vikram Mehta (VP Treasury & Clearing)',
      linkedSourceIps: ['172.20.40.88', '103.84.212.19'],
      estimatedExposureEurM: 125,
      summary:
        'Anomalous high-frequency ISO 20022 pacs.008 message replay attempts detected on correspondent bank VPN ingress. Hardware HSM signature validation rejected all replayed payloads; RBI CSITE / CERT-In 6-hour filing drafted.',
      deadlines: [
        {
          id: 'dl-certin-6h',
          regime: 'RBI CSITE / CERT-In 2022 Direction',
          obligation: 'Mandatory 6-Hour Cyber Incident Notification',
          dueAtUtc: new Date(now + 2.8 * h).toISOString(),
          submitted: true,
          submittedAtUtc: new Date(now - 0.8 * h).toISOString(),
        },
        {
          id: 'dl-swift-csp',
          regime: 'SWIFT CSP / ISAC',
          obligation: 'Correspondent Counterparty IOC Advisory',
          dueAtUtc: new Date(now + 8.5 * h).toISOString(),
          submitted: false,
        },
      ],
      timeline: [
        {
          id: 'tn-4',
          timestampUtc: new Date(now - 3.2 * h).toISOString(),
          author: 'Priya Deshmukh',
          role: 'Principal DFIR Analyst',
          note: 'Flagged 64 duplicate nonces on RTGS ingress from correspondent subnet 172.20.40.0/24.',
        },
        {
          id: 'tn-5',
          timestampUtc: new Date(now - 0.8 * h).toISOString(),
          author: 'Rajesh Kulkarni',
          role: 'Group CISO',
          note: 'Submitted formal 6-hour RBI CSITE & CERT-In advisory with signed PCAP/SHA-256 digest.',
        },
      ],
    },
    {
      id: 'INC-BK-2026-036',
      title: 'SWIFT Alliance Web Platform Credential Enumeration Campaign',
      severity: 'P2_HIGH',
      status: 'STABILIZED',
      institutionScope: 'TIER1_BANK',
      institutionName: 'Pan-European Commercial & Custodian Bank',
      impactedRail: 'SWIFT_CSP',
      openedAtUtc: new Date(now - 9.5 * h).toISOString(),
      leadAnalyst: 'Lukas Weber (Senior SOC Engineer)',
      cisoOwner: 'Elena Rossi (Head of Operational Resilience)',
      paymentOpsLiaison: 'Marco Conti (SWIFT Operator Lead)',
      linkedSourceIps: ['91.240.118.172'],
      estimatedExposureEurM: 34,
      summary:
        'Targeted low-and-slow credential spray against SWIFT Alliance Web Platform jump hosts blocked by FIDO2 hardware key enforcement and mTLS client certificate pinning.',
      deadlines: [
        {
          id: 'dl-dora-72h',
          regime: 'EU DORA Art. 19(4)(b)',
          obligation: '72-Hour Intermediate Incident Report',
          dueAtUtc: new Date(now + 62.5 * h).toISOString(),
          submitted: false,
        },
      ],
      timeline: [
        {
          id: 'tn-6',
          timestampUtc: new Date(now - 8.9 * h).toISOString(),
          author: 'Lukas Weber',
          role: 'Senior SOC Engineer',
          note: 'Blocked 91.240.118.172 across all DMZ jump firewalls; rotated temporary operator tokens.',
        },
      ],
    },
  ];
}

// ---------------------------------------------------------------------------
// 4. Automated Compliance Evidence Scheduler (Central Banks + EU + NASSCOM)
// ---------------------------------------------------------------------------
export type EvidenceFramework =
  | 'EU_DORA'
  | 'EU_NIS2'
  | 'ECB_TIBER_EU'
  | 'SWIFT_CSP'
  | 'RBI_CSF_CSITE'
  | 'NASSCOM_DPDP'
  | 'BIS_CPMI_IOSCO'
  | 'SOLVENCY_II_EIOPA'
  | 'SEC_REG_SCI_MIFID'
  | 'MNC_GDPR_PIPL_DPDP';

export const EVIDENCE_FRAMEWORK_LABELS: Record<EvidenceFramework, string> = {
  EU_DORA: 'EU DORA (Reg. 2022/2554)',
  EU_NIS2: 'EU NIS2 Directive',
  ECB_TIBER_EU: 'ECB TIBER-EU TLPT',
  SWIFT_CSP: 'SWIFT CSP v2026 (CSCF)',
  RBI_CSF_CSITE: 'RBI CSF & CERT-In',
  NASSCOM_DPDP: 'NASSCOM DSCI & DPDP Act',
  BIS_CPMI_IOSCO: 'BIS CPMI-IOSCO FMI',
  SOLVENCY_II_EIOPA: 'Solvency II / EIOPA & NAIC',
  SEC_REG_SCI_MIFID: 'SEC Reg SCI & MiFID II RTS 25',
  MNC_GDPR_PIPL_DPDP: 'MNC Global GDPR / PIPL / DPDP',
};

export type EvidenceCadence = 'Daily' | 'Weekly' | 'Monthly' | 'Quarterly';

export interface ComplianceScheduleItem {
  id: string;
  controlRef: string;
  title: string;
  framework: EvidenceFramework;
  institutionScope: Exclude<FinancialInstitutionScope, 'ALL'>;
  supervisor: string;
  cadence: EvidenceCadence;
  owner: string;
  ownerRole: string;
  lastRunUtc: string;
  nextDueUtc: string;
  attested: boolean;
  attestedAtUtc?: string;
  evidenceSealSha256: string;
  artifactScope: string;
  status: 'ON_TRACK' | 'DUE_SOON' | 'OVERDUE';
}

export function createInitialComplianceSchedules(): ComplianceScheduleItem[] {
  const now = Date.now();
  const d = 24 * 3600 * 1000;
  return [
    {
      id: 'SCH-DORA-01',
      controlRef: 'DORA Art. 9 & Art. 19',
      title: 'Perimeter Firewall Policy Diff & ICT Incident SLA Ledger',
      framework: 'EU_DORA',
      institutionScope: 'TIER1_BANK',
      supervisor: 'EBA / BaFin / ACPR',
      cadence: 'Weekly',
      owner: 'Elena Rossi',
      ownerRole: 'Head of Operational Resilience',
      lastRunUtc: new Date(now - 8 * d).toISOString(),
      nextDueUtc: new Date(now - 1 * d).toISOString(),
      attested: false,
      evidenceSealSha256: deterministicSha256Hex('SCH-DORA-01:2026-12'),
      artifactScope: 'Signed firewall rulesets, 4h/72h DORA notification logs, RTO verification',
      status: 'OVERDUE',
    },
    {
      id: 'SCH-SWIFT-02',
      controlRef: 'SWIFT CSCF 1.1 & 2.7',
      title: 'Secure Zone Microsegmentation & HSM Operator Attestation',
      framework: 'SWIFT_CSP',
      institutionScope: 'CENTRAL_BANK',
      supervisor: 'SWIFT KYC-SA / National Central Bank',
      cadence: 'Monthly',
      owner: 'Claire Moreau',
      ownerRole: 'Lead Network Security',
      lastRunUtc: new Date(now - 28 * d).toISOString(),
      nextDueUtc: new Date(now + 2 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 27 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-SWIFT-02:2026-12'),
      artifactScope: 'SAA/SAG firewall rule proofs, mTLS pin inventory, 4-eyes change tickets',
      status: 'DUE_SOON',
    },
    {
      id: 'SCH-TIBER-03',
      controlRef: 'ECB TIBER-EU §4.3',
      title: 'Threat-Led Penetration Testing (TLPT) Blue-Team Telemetry Bundle',
      framework: 'ECB_TIBER_EU',
      institutionScope: 'CENTRAL_BANK',
      supervisor: 'ECB TIBER Cyber Team (TCT)',
      cadence: 'Quarterly',
      owner: 'Dr. Henrik Lindqvist',
      ownerRole: 'Chief Information Security Officer',
      lastRunUtc: new Date(now - 34 * d).toISOString(),
      nextDueUtc: new Date(now + 56 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 30 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-TIBER-03:2026-Q4'),
      artifactScope: 'MITRE ATT&CK detection coverage, TARGET2 failover drill timestamps',
      status: 'ON_TRACK',
    },
    {
      id: 'SCH-RBI-04',
      controlRef: 'RBI CSF Annex-1 & CERT-In',
      title: 'RTGS/NEFT SOC 6-Hour Reporting Readiness & Log Retention Audit (180d)',
      framework: 'RBI_CSF_CSITE',
      institutionScope: 'TIER1_BANK',
      supervisor: 'Reserve Bank of India (CSITE) / CERT-In',
      cadence: 'Weekly',
      owner: 'Rajesh Kulkarni',
      ownerRole: 'Group CISO (India GCC & Clearing)',
      lastRunUtc: new Date(now - 9 * d).toISOString(),
      nextDueUtc: new Date(now - 2 * d).toISOString(),
      attested: false,
      evidenceSealSha256: deterministicSha256Hex('SCH-RBI-04:2026-12'),
      artifactScope: 'NTP stratum-1 sync logs, 180-day immutable firewall logs, CERT-In drill proof',
      status: 'OVERDUE',
    },
    {
      id: 'SCH-NASSCOM-05',
      controlRef: 'NASSCOM DSCI DPF & DPDP §8(5)',
      title: 'Cross-Border EU-India Financial Telemetry Privacy & Safeguard Check',
      framework: 'NASSCOM_DPDP',
      institutionScope: 'TIER1_BANK',
      supervisor: 'Data Protection Board of India / EU DPA',
      cadence: 'Monthly',
      owner: 'Ananya Sharma',
      ownerRole: 'Data Protection & GRC Director',
      lastRunUtc: new Date(now - 14 * d).toISOString(),
      nextDueUtc: new Date(now + 16 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 12 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-NASSCOM-05:2026-12'),
      artifactScope: 'PII tokenization verification, SCC/TIA audit trail, breach safeguard controls',
      status: 'ON_TRACK',
    },
    {
      id: 'SCH-BIS-06',
      controlRef: 'BIS CPMI-IOSCO §6.2 (2-Hour RTO)',
      title: 'Systemic FMI 2-Hour Settlement Recovery & Clean-Room Verification',
      framework: 'BIS_CPMI_IOSCO',
      institutionScope: 'CENTRAL_BANK',
      supervisor: 'BIS CPMI / Central Bank Oversight Committee',
      cadence: 'Daily',
      owner: 'Sophie Laurent',
      ownerRole: 'RTGS Settlement Director',
      lastRunUtc: new Date(now - 0.5 * d).toISOString(),
      nextDueUtc: new Date(now + 0.5 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 0.4 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-BIS-06:2026-12-24'),
      artifactScope: 'WORM snapshot hash check, CARP active/standby switchover proof (<2h RTO)',
      status: 'DUE_SOON',
    },
    {
      id: 'SCH-NIS2-07',
      controlRef: 'EU NIS2 Art. 21(2)(d)-(f)',
      title: 'Supply-Chain Firewall Firmware SBOM & Cryptographic Posture Snapshot',
      framework: 'EU_NIS2',
      institutionScope: 'CENTRAL_BANK',
      supervisor: 'ANSSI / BSI / National CSIRT',
      cadence: 'Monthly',
      owner: 'Lukas Weber',
      ownerRole: 'Senior SOC Engineer',
      lastRunUtc: new Date(now - 18 * d).toISOString(),
      nextDueUtc: new Date(now + 12 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 17 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-NIS2-07:2026-12'),
      artifactScope: 'Signed SBOM digests, OpenBSD/FreeBSD kernel integrity, PQC cipher inventory',
      status: 'ON_TRACK',
    },
    {
      id: 'SCH-SOLV-08',
      controlRef: 'Solvency II Art. 41 & EIOPA ICT GL 14',
      title: 'Insurance Actuarial Reserve & Policyholder Claims Enclave Integrity Audit',
      framework: 'SOLVENCY_II_EIOPA',
      institutionScope: 'INSURANCE',
      supervisor: 'EIOPA / ACPR / PRA / NAIC',
      cadence: 'Monthly',
      owner: 'Camille Deschamps',
      ownerRole: 'Chief Risk & Actuarial Security Officer',
      lastRunUtc: new Date(now - 26 * d).toISOString(),
      nextDueUtc: new Date(now + 4 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 25 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-SOLV-08:2026-12'),
      artifactScope: 'IFRS 17 actuarial model hash lock, policyholder PHI/PII egress firewall rules, claims RTO proof',
      status: 'DUE_SOON',
    },
    {
      id: 'SCH-MNC-09',
      controlRef: 'GDPR Ch. V · SEC Form 8-K · PIPL Art. 38',
      title: 'MNC Cross-Border Subsidiary ERP/Treasury Data Residency & Sanctions Gate',
      framework: 'MNC_GDPR_PIPL_DPDP',
      institutionScope: 'MNC_TREASURY',
      supervisor: 'EU EDPB / SEC / Indian DPB / CAC',
      cadence: 'Monthly',
      owner: 'Marcus Vance',
      ownerRole: 'Global MNC Deputy CISO & Privacy Lead',
      lastRunUtc: new Date(now - 11 * d).toISOString(),
      nextDueUtc: new Date(now + 19 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 10 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-MNC-09:2026-12'),
      artifactScope: 'SAP S/4HANA Treasury VRF logs, regional egress deny proof, OFAC/EU sanctions ASN filter hash',
      status: 'ON_TRACK',
    },
    {
      id: 'SCH-CCP-10',
      controlRef: 'SEC Reg SCI §242.1001 & MiFID II RTS 25',
      title: 'CCP / Asset Manager FIX Order-Routing 2-Hour RTO & PTP Clock Sync Audit',
      framework: 'SEC_REG_SCI_MIFID',
      institutionScope: 'NON_BANK_FI',
      supervisor: 'SEC / ESMA / FCA',
      cadence: 'Weekly',
      owner: 'Kenji Takahashi',
      ownerRole: 'Head of Trading Infrastructure Security',
      lastRunUtc: new Date(now - 5 * d).toISOString(),
      nextDueUtc: new Date(now + 2 * d).toISOString(),
      attested: true,
      attestedAtUtc: new Date(now - 4 * d).toISOString(),
      evidenceSealSha256: deterministicSha256Hex('SCH-CCP-10:2026-12'),
      artifactScope: 'IEEE 1588v2 PTP microsecond drift logs, FIX/FAST gateway firewall diffs, 2h CCP recovery test',
      status: 'ON_TRACK',
    },
  ];
}

// ---------------------------------------------------------------------------
// 5. Custom Alert Routing & Escalation Matrix
// ---------------------------------------------------------------------------
export interface EscalationTierStep {
  tier: 'Tier-1 SOC' | 'Payment Rail Ops' | 'Bank CISO' | 'Central Bank / CERT Desk';
  channel: string;
  delayMinutes: number;
  autoPage: boolean;
}

export interface EscalationRule {
  id: string;
  name: string;
  enabled: boolean;
  institutionScope: FinancialInstitutionScope;
  targetRail: PaymentRailId | 'ALL_RAILS';
  minSeverity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  volumetricThresholdHitsPerHr: number;
  sigmaThreshold: number;
  overrideQuietHours: boolean;
  settlementWindowPriority: boolean;
  steps: EscalationTierStep[];
}

export interface QuietHoursConfig {
  enabled: boolean;
  startHourUtc: number;
  endHourUtc: number;
  bypassDuringTarget2Window: boolean; // 06:00-17:00 UTC (07:00-18:00 CET)
  bypassDuringRbiRtgsWindow: boolean; // 03:30-12:30 UTC (09:00-18:00 IST)
  bypassForCriticalSwift: boolean;
}

export const INITIAL_QUIET_HOURS: QuietHoursConfig = {
  enabled: true,
  startHourUtc: 21,
  endHourUtc: 5,
  bypassDuringTarget2Window: true,
  bypassDuringRbiRtgsWindow: true,
  bypassForCriticalSwift: true,
};

export const INITIAL_ESCALATION_RULES: EscalationRule[] = [
  {
    id: 'ESC-CB-01',
    name: 'TARGET2 / T2S Settlement Volumetric Surge',
    enabled: true,
    institutionScope: 'CENTRAL_BANK',
    targetRail: 'TARGET2_T2S',
    minSeverity: 'CRITICAL',
    volumetricThresholdHitsPerHr: 50000,
    sigmaThreshold: 3.0,
    overrideQuietHours: true,
    settlementWindowPriority: true,
    steps: [
      { tier: 'Tier-1 SOC', channel: 'Sovereign Matrix #cb-soc-p1 + PagerDuty', delayMinutes: 0, autoPage: true },
      { tier: 'Payment Rail Ops', channel: 'RTGS Liquidity Bridge Hotline', delayMinutes: 5, autoPage: true },
      { tier: 'Bank CISO', channel: 'Encrypted Signal / FIDO2 Portal', delayMinutes: 15, autoPage: true },
      { tier: 'Central Bank / CERT Desk', channel: 'ECB Cyber Reporting & CERT-EU Webhook', delayMinutes: 45, autoPage: true },
    ],
  },
  {
    id: 'ESC-SWF-02',
    name: 'SWIFT Alliance Corridor Anomaly & Replay',
    enabled: true,
    institutionScope: 'ALL',
    targetRail: 'SWIFT_CSP',
    minSeverity: 'HIGH',
    volumetricThresholdHitsPerHr: 20000,
    sigmaThreshold: 2.5,
    overrideQuietHours: true,
    settlementWindowPriority: true,
    steps: [
      { tier: 'Tier-1 SOC', channel: 'PagerDuty SWIFT-CSCF Queue', delayMinutes: 0, autoPage: true },
      { tier: 'Payment Rail Ops', channel: 'SWIFT Alliance Operations Desk', delayMinutes: 5, autoPage: true },
      { tier: 'Bank CISO', channel: 'CISO Executive SMS & Encrypted Email', delayMinutes: 20, autoPage: true },
      { tier: 'Central Bank / CERT Desk', channel: 'SWIFT ISAC & National CSIRT Feed', delayMinutes: 60, autoPage: false },
    ],
  },
  {
    id: 'ESC-RBI-03',
    name: 'RBI RTGS / NEFT / UPI High-Velocity Flood',
    enabled: true,
    institutionScope: 'TIER1_BANK',
    targetRail: 'RBI_RTGS_NEFT',
    minSeverity: 'HIGH',
    volumetricThresholdHitsPerHr: 35000,
    sigmaThreshold: 2.8,
    overrideQuietHours: true,
    settlementWindowPriority: true,
    steps: [
      { tier: 'Tier-1 SOC', channel: 'Mumbai SOC Warbridge + PagerDuty', delayMinutes: 0, autoPage: true },
      { tier: 'Payment Rail Ops', channel: 'INFINET Clearing Ops Bridge', delayMinutes: 10, autoPage: true },
      { tier: 'Bank CISO', channel: 'Group CISO Escalation Channel', delayMinutes: 25, autoPage: true },
      { tier: 'Central Bank / CERT Desk', channel: 'RBI CSITE & CERT-In 6h Portal Prep', delayMinutes: 90, autoPage: true },
    ],
  },
  {
    id: 'ESC-TR-04',
    name: 'Core Treasury & Wholesale CBDC Perimeter Probe',
    enabled: true,
    institutionScope: 'CENTRAL_BANK',
    targetRail: 'CORE_TREASURY_CBDC',
    minSeverity: 'MEDIUM',
    volumetricThresholdHitsPerHr: 15000,
    sigmaThreshold: 2.2,
    overrideQuietHours: false,
    settlementWindowPriority: false,
    steps: [
      { tier: 'Tier-1 SOC', channel: 'Sovereign Matrix #treasury-watch', delayMinutes: 0, autoPage: true },
      { tier: 'Payment Rail Ops', channel: 'DLT / Treasury Engineering Slack-Bridge', delayMinutes: 15, autoPage: false },
      { tier: 'Bank CISO', channel: 'Daily CISO Digest / Escalate on P1', delayMinutes: 60, autoPage: false },
    ],
  },
  {
    id: 'ESC-INS-05',
    name: 'Insurance Solvency II Claims & Actuarial Data Exfiltration Spike',
    enabled: true,
    institutionScope: 'INSURANCE',
    targetRail: 'INSURANCE_SOLVENCY_CLAIMS',
    minSeverity: 'HIGH',
    volumetricThresholdHitsPerHr: 18000,
    sigmaThreshold: 2.6,
    overrideQuietHours: true,
    settlementWindowPriority: false,
    steps: [
      { tier: 'Tier-1 SOC', channel: 'Insurance SOC Claims-Guard Pager', delayMinutes: 0, autoPage: true },
      { tier: 'Payment Rail Ops', channel: 'Actuarial & Policyholder Vault Ops', delayMinutes: 10, autoPage: true },
      { tier: 'Bank CISO', channel: 'Group Chief Risk Officer & CISO Bridge', delayMinutes: 25, autoPage: true },
      { tier: 'Central Bank / CERT Desk', channel: 'EIOPA / DORA 4h & GDPR 72h Filing Desk', delayMinutes: 90, autoPage: true },
    ],
  },
  {
    id: 'ESC-MNC-06',
    name: 'MNC Cross-Border SAP Treasury & Subsidiary Lateral Movement',
    enabled: true,
    institutionScope: 'MNC_TREASURY',
    targetRail: 'MNC_SAP_TREASURY',
    minSeverity: 'HIGH',
    volumetricThresholdHitsPerHr: 22000,
    sigmaThreshold: 2.7,
    overrideQuietHours: true,
    settlementWindowPriority: false,
    steps: [
      { tier: 'Tier-1 SOC', channel: 'Global MNC Follow-the-Sun SOC', delayMinutes: 0, autoPage: true },
      { tier: 'Payment Rail Ops', channel: 'Corporate Treasury & SAP Basis Lead', delayMinutes: 10, autoPage: true },
      { tier: 'Bank CISO', channel: 'MNC CISO & General Counsel (SEC 8-K)', delayMinutes: 30, autoPage: true },
    ],
  },
  {
    id: 'ESC-CCP-07',
    name: 'CCP / Asset Manager FIX Order-Book Flood & Margin Dislocation',
    enabled: true,
    institutionScope: 'NON_BANK_FI',
    targetRail: 'FIX_CLEARING_CCP',
    minSeverity: 'CRITICAL',
    volumetricThresholdHitsPerHr: 42000,
    sigmaThreshold: 2.5,
    overrideQuietHours: true,
    settlementWindowPriority: true,
    steps: [
      { tier: 'Tier-1 SOC', channel: 'Low-Latency Trading Floor SOC Alert', delayMinutes: 0, autoPage: true },
      { tier: 'Payment Rail Ops', channel: 'CCP Clearing & Margin Desk Hot-Line', delayMinutes: 3, autoPage: true },
      { tier: 'Bank CISO', channel: 'Market Infra CISO & Exchange Liaison', delayMinutes: 15, autoPage: true },
      { tier: 'Central Bank / CERT Desk', channel: 'SEC Reg SCI / ESMA Market Integrity Desk', delayMinutes: 45, autoPage: true },
    ],
  },
];
