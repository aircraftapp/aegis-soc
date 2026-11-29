export type InvestorScenarioId =
  | 'b2g_secnumcloud'
  | 'base_enterprise'
  | 'project_trade_finance';

export interface ArrMitigationPoint {
  period: string;
  arrEurK: number;
  mitigationCostEurK: number;
  unprotectedBreachCostEurK: number;
  avoidedLossEurK: number;
  protectedEndpointsK: number;
  milestone: string;
}

export interface InvestorFinancialScenario {
  id: InvestorScenarioId;
  label: string;
  shortLabel: string;
  summary: string;
  secNumCloudTrack: string;
  targetYear3ArrEurK: number;
  mitigationReductionPct: number;
  efficiencyRatioY3: string;
  annualAvoidedLossEurK: number;
  points: ArrMitigationPoint[];
}

export const INVESTOR_FINANCIAL_SCENARIOS: Record<
  InvestorScenarioId,
  InvestorFinancialScenario
> = {
  b2g_secnumcloud: {
    id: 'b2g_secnumcloud',
    label: 'B2G & SecNumCloud 3.2 Acceleration',
    shortLabel: 'B2G / SecNumCloud',
    summary:
      'Models sovereign European public-sector, OIV/OSE critical infrastructure, and SecNumCloud 3.2 qualification ramp via Chorus Pro & SEPA Instant procurement rails.',
    secNumCloudTrack: 'ANSSI SecNumCloud 3.2 Jalon 1 -> Qualification & Chorus Pro B2G',
    targetYear3ArrEurK: 6420,
    mitigationReductionPct: 76.4,
    efficiencyRatioY3: '20.7x',
    annualAvoidedLossEurK: 1580,
    points: [
      {
        period: 'Q1 Y1',
        arrEurK: 180,
        mitigationCostEurK: 1315,
        unprotectedBreachCostEurK: 1620,
        avoidedLossEurK: 305,
        protectedEndpointsK: 4.5,
        milestone: 'Pre-Seed MVP Pilots & Chorus Pro Rail',
      },
      {
        period: 'Q2 Y1',
        arrEurK: 420,
        mitigationCostEurK: 1120,
        unprotectedBreachCostEurK: 1680,
        avoidedLossEurK: 560,
        protectedEndpointsK: 10.2,
        milestone: 'Daily CISA KEV/NVD + SBOM Hash Attestation',
      },
      {
        period: 'Q3 Y1',
        arrEurK: 790,
        mitigationCostEurK: 940,
        unprotectedBreachCostEurK: 1730,
        avoidedLossEurK: 790,
        protectedEndpointsK: 19.5,
        milestone: 'SecNumCloud 3.2 Jalon 1 Audit Package',
      },
      {
        period: 'Q4 Y1',
        arrEurK: 1280,
        mitigationCostEurK: 785,
        unprotectedBreachCostEurK: 1790,
        avoidedLossEurK: 1005,
        protectedEndpointsK: 31.0,
        milestone: 'OpenBSD/FreeBSD/RISC-V Sovereign Gateways',
      },
      {
        period: 'Q1 Y2',
        arrEurK: 1890,
        mitigationCostEurK: 660,
        unprotectedBreachCostEurK: 1820,
        avoidedLossEurK: 1160,
        protectedEndpointsK: 46.5,
        milestone: 'First OIV Energy & Municipal B2G Mandates',
      },
      {
        period: 'Q2 Y2',
        arrEurK: 2560,
        mitigationCostEurK: 565,
        unprotectedBreachCostEurK: 1840,
        avoidedLossEurK: 1275,
        protectedEndpointsK: 64.0,
        milestone: 'Automated VLAN 999 IoT/OT Containment',
      },
      {
        period: 'Q3 Y2',
        arrEurK: 3340,
        mitigationCostEurK: 485,
        unprotectedBreachCostEurK: 1860,
        avoidedLossEurK: 1375,
        protectedEndpointsK: 85.0,
        milestone: 'SecNumCloud 3.2 Jalon 2 + 5-Yr WORM PGP Log',
      },
      {
        period: 'Q4 Y2',
        arrEurK: 4180,
        mitigationCostEurK: 420,
        unprotectedBreachCostEurK: 1875,
        avoidedLossEurK: 1455,
        protectedEndpointsK: 108.0,
        milestone: 'NIST FIPS 203-205 PQC Mandate Rollout',
      },
      {
        period: 'Q1 Y3',
        arrEurK: 4790,
        mitigationCostEurK: 375,
        unprotectedBreachCostEurK: 1880,
        avoidedLossEurK: 1505,
        protectedEndpointsK: 126.0,
        milestone: 'Pan-EU NIS2 & DORA Art. 26 TLPT Expansion',
      },
      {
        period: 'Q2 Y3',
        arrEurK: 5340,
        mitigationCostEurK: 345,
        unprotectedBreachCostEurK: 1885,
        avoidedLossEurK: 1540,
        protectedEndpointsK: 144.0,
        milestone: 'Multi-Tenant Sovereign MSSP Federation',
      },
      {
        period: 'Q3 Y3',
        arrEurK: 5890,
        mitigationCostEurK: 325,
        unprotectedBreachCostEurK: 1890,
        avoidedLossEurK: 1565,
        protectedEndpointsK: 162.0,
        milestone: 'Air-Gap Defense & HSM Enclave Contracts',
      },
      {
        period: 'Q4 Y3',
        arrEurK: 6420,
        mitigationCostEurK: 310,
        unprotectedBreachCostEurK: 1890,
        avoidedLossEurK: 1580,
        protectedEndpointsK: 180.0,
        milestone: 'Full B2G SecNumCloud Run-Rate Maturity',
      },
    ],
  },
  base_enterprise: {
    id: 'base_enterprise',
    label: 'Base Regulated Enterprise Adoption',
    shortLabel: 'Base Enterprise',
    summary:
      'Conservative regulated commercial enterprise adoption across EU banks, clearing networks, healthcare, and industrial OT fleets.',
    secNumCloudTrack: 'DORA + NIS2 + ISO 27001 / SecNumCloud Readiness Alignment',
    targetYear3ArrEurK: 4380,
    mitigationReductionPct: 71.2,
    efficiencyRatioY3: '11.5x',
    annualAvoidedLossEurK: 1420,
    points: [
      {
        period: 'Q1 Y1',
        arrEurK: 140,
        mitigationCostEurK: 1320,
        unprotectedBreachCostEurK: 1600,
        avoidedLossEurK: 280,
        protectedEndpointsK: 3.5,
        milestone: 'Design-Partner Sandbox Deployments',
      },
      {
        period: 'Q2 Y1',
        arrEurK: 310,
        mitigationCostEurK: 1160,
        unprotectedBreachCostEurK: 1640,
        avoidedLossEurK: 480,
        protectedEndpointsK: 7.8,
        milestone: 'Kernel EDR + Automated CVE Matching',
      },
      {
        period: 'Q3 Y1',
        arrEurK: 560,
        mitigationCostEurK: 1010,
        unprotectedBreachCostEurK: 1680,
        avoidedLossEurK: 670,
        protectedEndpointsK: 14.0,
        milestone: 'SEPA Instant & Net-30 Enterprise Billing',
      },
      {
        period: 'Q4 Y1',
        arrEurK: 890,
        mitigationCostEurK: 875,
        unprotectedBreachCostEurK: 1710,
        avoidedLossEurK: 835,
        protectedEndpointsK: 22.5,
        milestone: 'First 12 Regulated Enterprise Renewals',
      },
      {
        period: 'Q1 Y2',
        arrEurK: 1290,
        mitigationCostEurK: 755,
        unprotectedBreachCostEurK: 1735,
        avoidedLossEurK: 980,
        protectedEndpointsK: 33.0,
        milestone: 'Multi-OS Firewall Fleet Consolidation',
      },
      {
        period: 'Q2 Y2',
        arrEurK: 1740,
        mitigationCostEurK: 655,
        unprotectedBreachCostEurK: 1755,
        avoidedLossEurK: 1100,
        protectedEndpointsK: 45.0,
        milestone: 'IoT Default-Credential Auto-Quarantine',
      },
      {
        period: 'Q3 Y2',
        arrEurK: 2210,
        mitigationCostEurK: 575,
        unprotectedBreachCostEurK: 1770,
        avoidedLossEurK: 1195,
        protectedEndpointsK: 58.0,
        milestone: 'PQC Hybrid WireGuard Rollout',
      },
      {
        period: 'Q4 Y2',
        arrEurK: 2690,
        mitigationCostEurK: 510,
        unprotectedBreachCostEurK: 1785,
        avoidedLossEurK: 1275,
        protectedEndpointsK: 71.0,
        milestone: 'DORA Art. 26 Continuous Resilience Audits',
      },
      {
        period: 'Q1 Y3',
        arrEurK: 3120,
        mitigationCostEurK: 460,
        unprotectedBreachCostEurK: 1790,
        avoidedLossEurK: 1330,
        protectedEndpointsK: 84.0,
        milestone: 'Channel MSSP Partner Co-Selling',
      },
      {
        period: 'Q2 Y3',
        arrEurK: 3560,
        mitigationCostEurK: 425,
        unprotectedBreachCostEurK: 1795,
        avoidedLossEurK: 1370,
        protectedEndpointsK: 97.0,
        milestone: 'RISC-V Sovereign Appliance Refresh',
      },
      {
        period: 'Q3 Y3',
        arrEurK: 3980,
        mitigationCostEurK: 400,
        unprotectedBreachCostEurK: 1800,
        avoidedLossEurK: 1400,
        protectedEndpointsK: 110.0,
        milestone: 'Cross-Border EU FinServ Expansion',
      },
      {
        period: 'Q4 Y3',
        arrEurK: 4380,
        mitigationCostEurK: 380,
        unprotectedBreachCostEurK: 1800,
        avoidedLossEurK: 1420,
        protectedEndpointsK: 124.0,
        milestone: 'Steady-State Enterprise Margin Inflection',
      },
    ],
  },
  project_trade_finance: {
    id: 'project_trade_finance',
    label: 'Project & Trade Finance Syndication',
    shortLabel: 'Project & Trade Finance',
    summary:
      'Captures bankable SPV infrastructure corridors (subsea cables, LNG/grid ports, sovereign data centers) & ICC UCP 600 trade-finance rails requiring cyber-insured covenants.',
    secNumCloudTrack: 'SecNumCloud 3.2 + Equator Principles IV + DFI / ECA Bankability',
    targetYear3ArrEurK: 8150,
    mitigationReductionPct: 79.8,
    efficiencyRatioY3: '29.6x',
    annualAvoidedLossEurK: 1775,
    points: [
      {
        period: 'Q1 Y1',
        arrEurK: 220,
        mitigationCostEurK: 1360,
        unprotectedBreachCostEurK: 1710,
        avoidedLossEurK: 350,
        protectedEndpointsK: 6.0,
        milestone: 'SPV Technical Due Diligence Blueprint',
      },
      {
        period: 'Q2 Y1',
        arrEurK: 540,
        mitigationCostEurK: 1130,
        unprotectedBreachCostEurK: 1780,
        avoidedLossEurK: 650,
        protectedEndpointsK: 14.5,
        milestone: 'Maritime Port & Grid OT Telemetry Pilot',
      },
      {
        period: 'Q3 Y1',
        arrEurK: 1020,
        mitigationCostEurK: 925,
        unprotectedBreachCostEurK: 1840,
        avoidedLossEurK: 915,
        protectedEndpointsK: 26.0,
        milestone: 'ECA / DFI Cyber Covenant Certification',
      },
      {
        period: 'Q4 Y1',
        arrEurK: 1680,
        mitigationCostEurK: 750,
        unprotectedBreachCostEurK: 1890,
        avoidedLossEurK: 1140,
        protectedEndpointsK: 42.0,
        milestone: 'Trade Corridor SWIFT / ISO 20022 Security',
      },
      {
        period: 'Q1 Y2',
        arrEurK: 2490,
        mitigationCostEurK: 615,
        unprotectedBreachCostEurK: 1930,
        avoidedLossEurK: 1315,
        protectedEndpointsK: 62.0,
        milestone: 'Sovereign DC & Subsea SPV Financial Close',
      },
      {
        period: 'Q2 Y2',
        arrEurK: 3380,
        mitigationCostEurK: 515,
        unprotectedBreachCostEurK: 1960,
        avoidedLossEurK: 1445,
        protectedEndpointsK: 86.0,
        milestone: 'Signed SBOM Hardware Covenants for Lenders',
      },
      {
        period: 'Q3 Y2',
        arrEurK: 4320,
        mitigationCostEurK: 435,
        unprotectedBreachCostEurK: 1985,
        avoidedLossEurK: 1550,
        protectedEndpointsK: 112.0,
        milestone: 'Multi-Corridor Trade Finance Syndication',
      },
      {
        period: 'Q4 Y2',
        arrEurK: 5260,
        mitigationCostEurK: 375,
        unprotectedBreachCostEurK: 2010,
        avoidedLossEurK: 1635,
        protectedEndpointsK: 138.0,
        milestone: 'Zero-Day Darknet Pre-Emptive Shielding',
      },
      {
        period: 'Q1 Y3',
        arrEurK: 6040,
        mitigationCostEurK: 335,
        unprotectedBreachCostEurK: 2025,
        avoidedLossEurK: 1690,
        protectedEndpointsK: 162.0,
        milestone: 'Green RISC-V Edge Nodes in 14 Ports',
      },
      {
        period: 'Q2 Y3',
        arrEurK: 6790,
        mitigationCostEurK: 305,
        unprotectedBreachCostEurK: 2035,
        avoidedLossEurK: 1730,
        protectedEndpointsK: 186.0,
        milestone: 'SecNumCloud 3.2 Full Sovereign Federation',
      },
      {
        period: 'Q3 Y3',
        arrEurK: 7480,
        mitigationCostEurK: 288,
        unprotectedBreachCostEurK: 2045,
        avoidedLossEurK: 1757,
        protectedEndpointsK: 210.0,
        milestone: 'Institutional Lender Audit API Automation',
      },
      {
        period: 'Q4 Y3',
        arrEurK: 8150,
        mitigationCostEurK: 275,
        unprotectedBreachCostEurK: 2050,
        avoidedLossEurK: 1775,
        protectedEndpointsK: 235.0,
        milestone: 'Pan-EMEA Bankable Infrastructure Standard',
      },
    ],
  },
};

export interface SecurityImpactRow {
  domain: string;
  mechanism: string;
  operationalImpact: string;
  complianceAlignment: string;
}

export const PITCH_SECURITY_IMPACT_ROWS: SecurityImpactRow[] = [
  {
    domain: 'Post-Quantum Cryptography',
    mechanism: 'NIST FIPS 203 (ML-KEM), FIPS 204 (ML-DSA-65), FIPS 205 (SLH-DSA) & SP 800-227',
    operationalImpact: 'Eliminates Harvest-Now-Decrypt-Later exposure on SWIFT, SEPA & subsea links',
    complianceAlignment: 'ANSSI PQC Transition · DORA ICT Crypto',
  },
  {
    domain: 'Supply Chain SBOM & Firmware',
    mechanism: 'SHA-256 manufacturer hash verification + GNU PGP signed JSON-LD audit export',
    operationalImpact: 'Detects unauthorized firewall/EDR firmware tampering & triggers 1-click quarantine',
    complianceAlignment: 'SecNumCloud 3.2 · EU Cyber Resilience Act',
  },
  {
    domain: 'Proactive Zero-Day & Darknet Intel',
    mechanism: 'Automated daily CISA KEV + NIST NVD v2.0 + darknet hidden-service monitoring',
    operationalImpact: 'Cross-references OpenBSD, FreeBSD & Linux versions in real time before weaponization',
    complianceAlignment: 'NIS2 Art. 21 · CERT-FR / ENISA Reporting',
  },
  {
    domain: 'IoT / OT Discovery & Isolation',
    mechanism: 'RFC 1918 network range scanner, default credential auditing & VLAN 999 isolation',
    operationalImpact: 'Neutralizes exposed IP cameras, Modbus/PLC controllers & edge sensors automatically',
    complianceAlignment: 'IEC 62443 · Critical Infrastructure OIV',
  },
  {
    domain: 'Sovereign Multi-OS & RISC-V Edge',
    mechanism: 'Native OpenBSD PF, FreeBSD IPFW, Linux eBPF/nftables & low-wattage RISC-V NPUs',
    operationalImpact: 'Up to 3.4x higher TOPS/Watt efficiency under inference load with zero foreign lock-in',
    complianceAlignment: 'EU Sovereign Cloud · Green DC PUE Targets',
  },
];

export interface B2gComplianceReadinessRow {
  controlArea: string;
  implementationStatus: string;
  regulatoryStandard: string;
  investorSignificance: string;
}

export const B2G_SECNUMCLOUD_READINESS_ROWS: B2gComplianceReadinessRow[] = [
  {
    controlArea: 'Sovereign Hosting & EU SQL',
    implementationStatus: 'Scaleway EU Managed PostgreSQL + Cloud SQL Architecture Ready',
    regulatoryStandard: 'ANSSI SecNumCloud 3.2 (Immunity to Extra-EU Laws)',
    investorSignificance: 'Unlocks French & EU ministry, defense & OIV procurement',
  },
  {
    controlArea: 'B2G Public Procurement Billing',
    implementationStatus: 'Chorus Pro / Mandat Administratif + SEPA Instant ISO 20022',
    regulatoryStandard: 'DGFiP / AIFE Chorus Pro · EPC SEPA B2B',
    investorSignificance: 'Shortens government DSO and automates municipal renewals',
  },
  {
    controlArea: 'Immutable 5-Year Audit Trails',
    implementationStatus: 'GNU PGP Signed Audit Log + Offline JSON-LD SBOM Archiving',
    regulatoryStandard: 'SecNumCloud Archiving · DORA Art. 17 · ISO 27001',
    investorSignificance: 'Non-repudiable proof for statutory & cyber-insurer audits',
  },
  {
    controlArea: 'Payment & Data Boundary',
    implementationStatus: 'PCI-DSS v4.0.1 SAQ-A (Zero Raw PAN Storage) + ML-DSA-65 Receipts',
    regulatoryStandard: 'PCI-DSS v4.0.1 · ACPR / Cour des comptes Controls',
    investorSignificance: 'Minimizes compliance scope and fintech liability overhead',
  },
  {
    controlArea: 'Project & Trade Finance SPVs',
    implementationStatus: 'Cyber-Resilience Covenants & Lender Diligence Telemetry',
    regulatoryStandard: 'Equator Principles IV · ICC UCP 600 · Basel III OpRisk',
    investorSignificance: 'Lowers debt spread & satisfies DFI / ECA lender conditions',
  },
];
