export type GrcJurisdiction = 'EU' | 'NASSCOM_INDIA' | 'EU_INDIA_CORRIDOR';

export type GrcFrameworkCode =
  | 'EU_GDPR'
  | 'EU_AI_ACT'
  | 'EU_NIS2'
  | 'EU_DORA'
  | 'EU_CRA'
  | 'EU_DATA_ACT_CSRD'
  | 'NASSCOM_DSCI_DSF'
  | 'NASSCOM_DSCI_DPF'
  | 'NASSCOM_RAI'
  | 'INDIA_DPDP_2023'
  | 'CERT_IN_2022'
  | 'RBI_SEBI_CSCRF';

export type GrcControlStatus = 'COMPLIANT' | 'IN_PROGRESS' | 'GAP';

export interface GrcFrameworkDefinition {
  code: GrcFrameworkCode;
  shortName: string;
  fullName: string;
  jurisdiction: GrcJurisdiction;
  authority: string;
  legalBasis: string;
  effectiveStatus: string;
  summary: string;
  primaryCrossWalk: string;
}

export interface GrcControlRecord {
  id: string;
  framework: GrcFrameworkCode;
  jurisdiction: GrcJurisdiction;
  domain:
    | 'Governance & Board Oversight'
    | 'Data Protection & Privacy'
    | 'AI Governance & Safety'
    | 'Cyber Resilience & Incident SLA'
    | 'Third-Party & Cross-Border Corridor'
    | 'Cryptography, SBOM & Auditability';
  clauseRef: string;
  title: string;
  requirement: string;
  technicalControl: string;
  crossWalk: string;
  owner: string;
  status: GrcControlStatus;
  evidenceArtifact: string;
  lastAuditedUtc: string;
}

export type RiskTreatmentStrategy = 'MITIGATE' | 'TRANSFER' | 'ACCEPT' | 'AVOID';

export interface GrcRiskRegisterItem {
  id: string;
  title: string;
  jurisdiction: GrcJurisdiction;
  frameworksImpacted: string[];
  category:
    | 'Regulatory & Legal'
    | 'Cross-Border Transfer'
    | 'AI Model Governance'
    | 'Third-Party / GCC Concentration'
    | 'Incident Reporting SLA'
    | 'Supply Chain & SBOM';
  inherentLikelihood: 1 | 2 | 3 | 4 | 5;
  inherentImpact: 1 | 2 | 3 | 4 | 5;
  residualLikelihood: 1 | 2 | 3 | 4 | 5;
  residualImpact: 1 | 2 | 3 | 4 | 5;
  treatment: RiskTreatmentStrategy;
  mitigationPlan: string;
  riskOwner: string;
  reviewCadence: string;
  mitigated: boolean;
}

export interface RegulatoryIncidentSlaItem {
  id: string;
  jurisdiction: GrcJurisdiction;
  regulator: string;
  framework: string;
  initialDeadlineHours: number;
  initialWindowLabel: string;
  followUpWindowLabel: string;
  finalReportLabel: string;
  mandatoryLogRetention: string;
  triggerCriteria: string;
  reportingPortal: string;
  clockStandard: string;
}

export interface CrossBorderCorridorRecord {
  id: string;
  corridorName: string;
  sourceRegion: string;
  destinationRegion: string;
  dataClassification: string;
  euLegalMechanism: string;
  nasscomIndiaAlignment: string;
  doraRoiTier: 'CRITICAL_ICT' | 'IMPORTANT_ICT' | 'STANDARD';
  encryptionCustody: string;
  tiaStatus: 'APPROVED' | 'ANNUAL_REVIEW' | 'ACTION_REQUIRED';
  subProcessorCount: number;
}

export interface GovernanceCommitteeCharter {
  id: string;
  lineOfDefense: '1LoD · Operational' | '2LoD · GRC & Risk' | '3LoD · Independent Assurance' | 'Board · Executive';
  committeeName: string;
  chair: string;
  cadence: string;
  mandateBasis: string;
  keyDeliverables: string[];
  quorumStatus: 'ACTIVE' | 'SCHEDULED';
}

export interface PolicyWaiverRecord {
  id: string;
  policyRef: string;
  frameworkScope: string;
  jurisdiction: GrcJurisdiction;
  requestedBy: string;
  justification: string;
  compensatingControl: string;
  expiresOnUtc: string;
  status: 'APPROVED' | 'PENDING_CISO' | 'EXPIRED';
}

export const GRC_FRAMEWORK_DEFINITIONS: GrcFrameworkDefinition[] = [
  // European Union Governance Stack
  {
    code: 'EU_GDPR',
    shortName: 'EU GDPR',
    fullName: 'General Data Protection Regulation (EU 2016/679)',
    jurisdiction: 'EU',
    authority: 'EDPB / EU National DPAs (CNIL, BfDI, DPC)',
    legalBasis: 'Regulation (EU) 2016/679',
    effectiveStatus: 'Enforced · Active',
    summary:
      'Lawful processing, Art. 25 Privacy by Design, Art. 30 RoPA, Art. 32 technical security, Art. 33 72h breach notice, Art. 35 DPIA, and Art. 44–49 SCCs/TIAs.',
    primaryCrossWalk: 'India DPDP Act 2023 · NASSCOM-DSCI DPF · ISO/IEC 27701',
  },
  {
    code: 'EU_AI_ACT',
    shortName: 'EU AI Act',
    fullName: 'European Union Artificial Intelligence Act (EU 2024/1689)',
    jurisdiction: 'EU',
    authority: 'European AI Office & National Market Surveillance Authorities',
    legalBasis: 'Regulation (EU) 2024/1689',
    effectiveStatus: 'Phased Enforcement (2025–2027)',
    summary:
      'Risk-tier AI governance, prohibited practices ban, High-Risk AI risk management (Art. 9), data governance (Art. 10), logging (Art. 12), human oversight (Art. 14), and GPAI transparency (Art. 53).',
    primaryCrossWalk: 'NASSCOM Responsible AI & GenAI Guidelines · ISO/IEC 42001 · NIST AI RMF',
  },
  {
    code: 'EU_NIS2',
    shortName: 'EU NIS2',
    fullName: 'Network & Information Security Directive 2 (EU 2022/2555)',
    jurisdiction: 'EU',
    authority: 'ENISA / National CSIRTs (ANSSI, BSI, NCSC-NL)',
    legalBasis: 'Directive (EU) 2022/2555',
    effectiveStatus: 'Transposed · Enforced',
    summary:
      'Art. 20 management body accountability & training, Art. 21 ten baseline cyber risk controls & supply-chain hygiene, and Art. 23 24h/72h/1-month incident notification.',
    primaryCrossWalk: 'CERT-In 2022 Directions · NASSCOM-DSCI DSF · ISO/IEC 27001',
  },
  {
    code: 'EU_DORA',
    shortName: 'EU DORA',
    fullName: 'Digital Operational Resilience Act (EU 2022/2554)',
    jurisdiction: 'EU',
    authority: 'ESAs (EBA, ESMA, EIOPA) & National Competent Authorities',
    legalBasis: 'Regulation (EU) 2022/2554',
    effectiveStatus: 'Enforced (Since Jan 17, 2025)',
    summary:
      'Financial sector ICT risk governance, major incident classification/reporting, TLPT adversarial testing, and ICT Third-Party Risk Register of Information (RoI) covering offshore IT/BPM & GCC providers.',
    primaryCrossWalk: 'RBI IT Governance Master Direction 2023 · SEBI CSCRF 2024',
  },
  {
    code: 'EU_CRA',
    shortName: 'EU CRA',
    fullName: 'EU Cyber Resilience Act (EU 2024/2847)',
    jurisdiction: 'EU',
    authority: 'ENISA / European Commission Market Surveillance',
    legalBasis: 'Regulation (EU) 2024/2847',
    effectiveStatus: 'Reporting Sep 2026 · Full Dec 2027',
    summary:
      'Secure-by-design products with digital elements, machine-readable CycloneDX/SPDX SBOMs, coordinated vulnerability disclosure, and Art. 14 24h actively exploited vulnerability reporting.',
    primaryCrossWalk: 'NASSCOM Secure Software Supply Chain · OWASP CycloneDX · NIST SSDF',
  },
  {
    code: 'EU_DATA_ACT_CSRD',
    shortName: 'EU Data Act & CSRD',
    fullName: 'EU Data Act (2023/2854), eIDAS 2.0 & CSRD/ESRS Governance',
    jurisdiction: 'EU',
    authority: 'European Commission / EFRAG / National Data Coordinators',
    legalBasis: 'Reg. (EU) 2023/2854 · Dir. (EU) 2022/2464 · Reg. (EU) 2024/1183',
    effectiveStatus: 'Enforced (2025–2026)',
    summary:
      'Cloud switching & interoperability, Art. 32 safeguards against unlawful non-EEA government access, qualified eIDAS 2.0 trust seals, and ESRS G1 corporate cyber/ethics ESG disclosures.',
    primaryCrossWalk: 'NASSCOM ESG & Trusted Cloud Interoperability · Open-Source HSM',
  },

  // NASSCOM & India Digital Governance Stack
  {
    code: 'NASSCOM_DSCI_DSF',
    shortName: 'NASSCOM-DSCI DSF',
    fullName: 'NASSCOM-DSCI Security Framework (DSF v2) & GCC Assurance',
    jurisdiction: 'NASSCOM_INDIA',
    authority: 'NASSCOM / Data Security Council of India (DSCI)',
    legalBasis: 'DSCI Security Framework (16 Disciplines · IT/BPM & GCC Standard)',
    effectiveStatus: 'Industry Standard · Active',
    summary:
      'Engineering-centric 16-discipline security governance for Indian IT/BPM enterprises, Global Capability Centers (GCCs), and SaaS exporters covering visibility, risk-based controls, SOC operations, and client assurance.',
    primaryCrossWalk: 'EU NIS2 Art. 21 · ISO/IEC 27001:2022 · NIST CSF 2.0',
  },
  {
    code: 'NASSCOM_DSCI_DPF',
    shortName: 'NASSCOM-DSCI DPF',
    fullName: 'NASSCOM-DSCI Privacy Framework (DPF) & Cross-Border Assurance',
    jurisdiction: 'NASSCOM_INDIA',
    authority: 'NASSCOM / Data Security Council of India (DSCI)',
    legalBasis: 'DSCI Privacy Framework (9 Privacy Principles · DPA/SCC Ready)',
    effectiveStatus: 'Industry Standard · Active',
    summary:
      '9-principle enterprise privacy architecture (Notice, Choice & Consent, Collection Limitation, Use Limitation, Access & Correction, Security, Disclosure, Accountability, Openness) bridging India DPDP & EU GDPR.',
    primaryCrossWalk: 'EU GDPR Ch. II–V · India DPDP Act 2023 · ISO/IEC 27701',
  },
  {
    code: 'NASSCOM_RAI',
    shortName: 'NASSCOM Responsible AI',
    fullName: 'NASSCOM Responsible AI & Generative AI Guidelines',
    jurisdiction: 'NASSCOM_INDIA',
    authority: 'NASSCOM AI Council / Responsible AI Hub',
    legalBasis: 'NASSCOM Responsible AI Resource Kit & GenAI Guidelines (2023–2025)',
    effectiveStatus: 'Adopted · Active Governance',
    summary:
      'Lifecycle AI risk governance for enterprise IT/BPM & SaaS builders: risk-tiering, red-teaming, prompt/data leakage barriers, copyright/IP lineage, human oversight, and explainability audits.',
    primaryCrossWalk: 'EU AI Act (Reg. 2024/1689) · ISO/IEC 42001 · OECD AI Principles',
  },
  {
    code: 'INDIA_DPDP_2023',
    shortName: 'India DPDP Act',
    fullName: 'Digital Personal Data Protection Act, 2023 & DPDP Rules',
    jurisdiction: 'NASSCOM_INDIA',
    authority: 'MeitY / Data Protection Board of India (DPBI)',
    legalBasis: 'Act No. 22 of 2023 (Parliament of India)',
    effectiveStatus: 'Enacted · Rules Implementation',
    summary:
      'Data Fiduciary & Significant Data Fiduciary (SDF) duties, verifiable Consent Manager integration, Data Principal rights, DPO appointment, DPBI breach notice, and Section 16 cross-border transfer governance.',
    primaryCrossWalk: 'EU GDPR · NASSCOM-DSCI DPF · EU-India SCC/TIA Corridor',
  },
  {
    code: 'CERT_IN_2022',
    shortName: 'CERT-In 6h Mandate',
    fullName: 'CERT-In Cyber Security Directions (Sec. 70B IT Act)',
    jurisdiction: 'NASSCOM_INDIA',
    authority: 'Indian Computer Emergency Response Team (CERT-In / MeitY)',
    legalBasis: 'No. 20(3)/2022-CERT-In (April 28, 2022)',
    effectiveStatus: 'Legally Binding · Active',
    summary:
      'Mandatory 6-hour cyber incident reporting across 20 incident categories, 180-day rolling ICT log retention within Indian jurisdiction, synchronized NTP/IST clocks (NPL/NIC), and designated Point of Contact.',
    primaryCrossWalk: 'EU NIS2 Art. 23 · EU DORA Art. 19 · RBI/SEBI Incident SLAs',
  },
  {
    code: 'RBI_SEBI_CSCRF',
    shortName: 'RBI IT Gov & SEBI CSCRF',
    fullName: 'RBI Master Direction on IT Governance (2023) & SEBI CSCRF (2024)',
    jurisdiction: 'NASSCOM_INDIA',
    authority: 'Reserve Bank of India (RBI) & Securities and Exchange Board of India (SEBI)',
    legalBasis: 'RBI/2023-24/107 · SEBI/HO/ITD-1/CIR/P/2024/113',
    effectiveStatus: 'Enforced · Active',
    summary:
      'Board-level IT Strategy Committee, Information Security Committee, SOC / Market-SOC onboarding, Cyber Capability Index (CCI), red-teaming, VAPT, and strict third-party ICT outsourcing governance.',
    primaryCrossWalk: 'EU DORA Ch. II–V · NASSCOM-DSCI DSF · ISO/IEC 27001',
  },
];

export const INITIAL_GRC_CONTROLS: GrcControlRecord[] = [
  // EU Controls
  {
    id: 'GRC-EU-GDPR-01',
    framework: 'EU_GDPR',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    domain: 'Third-Party & Cross-Border Corridor',
    clauseRef: 'GDPR Art. 44–46 · 2021/914 SCCs',
    title: 'EU-to-India Standard Contractual Clauses (SCCs) & Transfer Impact Assessment (TIA)',
    requirement:
      'Execute Module 2/3 EU SCCs with Transfer Impact Assessments and supplementary technical safeguards (BYOK/HYOK encryption) before EU personal data flows to India GCC/IT delivery centers.',
    technicalControl:
      'Customer-managed Open-Source HSM keys (Nitrokey NetHSM v2 / CrypTech Open-HSM) pinned in EU Frankfurt/Paris enclaves + automated egress geo-fencing.',
    crossWalk: 'India DPDP Act Sec. 16 · NASSCOM-DSCI DPF Principle 7 · EU Data Act Art. 32',
    owner: 'EU DPO & Legal Privacy Counsel',
    status: 'COMPLIANT',
    evidenceArtifact: 'Signed EU-India SCC Module 2/3 Dossier + TIA v2026.4 (SHA-256 Sealed)',
    lastAuditedUtc: '2026-12-18T11:30:00Z',
  },
  {
    id: 'GRC-EU-GDPR-02',
    framework: 'EU_GDPR',
    jurisdiction: 'EU',
    domain: 'Data Protection & Privacy',
    clauseRef: 'GDPR Art. 25, 30, 32, 33',
    title: 'Record of Processing Activities (RoPA), DPIA Automation & 72h DPA Breach Playbook',
    requirement:
      'Maintain live Art. 30 RoPA across SOC telemetry pipelines, run Art. 35 DPIAs for behavioral ML analytics, and notify lead EU Supervisory Authority within 72 hours of personal data breaches.',
    technicalControl:
      'Pseudonymized SIEM log ingestion, automated PII redaction on packet captures, and 72h CNIL/BfDI breach notification workflow.',
    crossWalk: 'NASSCOM-DSCI DPF · India DPDP Act Sec. 8(6) · ISO/IEC 27701',
    owner: 'Group DPO / Privacy Engineering',
    status: 'COMPLIANT',
    evidenceArtifact: 'Live Art. 30 RoPA Ledger & Q4 2026 72h Breach Tabletop Drill Report',
    lastAuditedUtc: '2026-12-20T09:15:00Z',
  },
  {
    id: 'GRC-EU-AI-01',
    framework: 'EU_AI_ACT',
    jurisdiction: 'EU',
    domain: 'AI Governance & Safety',
    clauseRef: 'EU AI Act Art. 9, 10, 12, 14',
    title: 'High-Risk AI Inventory, Human-in-the-Loop Oversight & Immutable Decision Logging',
    requirement:
      'Classify all security ML/AI models by EU AI Act risk tier, enforce Art. 14 human override for autonomous containment actions, and preserve Art. 12 automatic event logs.',
    technicalControl:
      'Four-eyes human approval gate on SOAR autonomous quarantine actions + ML confidence breakdown + signed decision audit trail.',
    crossWalk: 'NASSCOM Responsible AI Guidelines §4 · ISO/IEC 42001 · NIST AI RMF',
    owner: 'AI Governance Officer & ML SecOps',
    status: 'COMPLIANT',
    evidenceArtifact: 'AI System Risk Register (14 Models Classified) & Art. 14 Override Test Logs',
    lastAuditedUtc: '2026-12-21T16:00:00Z',
  },
  {
    id: 'GRC-EU-AI-02',
    framework: 'EU_AI_ACT',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    domain: 'AI Governance & Safety',
    clauseRef: 'EU AI Act Art. 50 & Art. 53 (GPAI)',
    title: 'GPAI / Foundation Model Provenance, Red-Teaming & Copyright Training Disclosure',
    requirement:
      'Document model cards, adversarial red-team evaluations, hallucination/bias benchmarks, and transparent AI-generated content labeling across EU & NASSCOM IT/BPM client engagements.',
    technicalControl:
      'Automated prompt-injection firewall, red-team evaluation harness, and SBOM/AIBOM CycloneDX ML-BOM export.',
    crossWalk: 'NASSCOM GenAI Guidelines (2024–2025) · EU CRA SBOM · ISO/IEC 42001',
    owner: 'AI Safety & Red Team Lead',
    status: 'IN_PROGRESS',
    evidenceArtifact: 'CycloneDX AIBOM v1.6 Draft — 2 Third-Party Model Cards Pending Attestation',
    lastAuditedUtc: '2026-12-22T14:20:00Z',
  },
  {
    id: 'GRC-EU-NIS2-01',
    framework: 'EU_NIS2',
    jurisdiction: 'EU',
    domain: 'Governance & Board Oversight',
    clauseRef: 'NIS2 Art. 20 & Art. 21(2)',
    title: 'Board-Level Cyber Accountability, Executive Training & Supply Chain Risk Hygiene',
    requirement:
      'Management bodies must formally approve cyber risk management measures, complete recurring cybersecurity training, and enforce supply-chain security across direct ICT suppliers.',
    technicalControl:
      'Board Risk Committee quarterly sign-off ledger, permissive OSS SBOM continuous CVE scanning, and signed firewall policy audit packages.',
    crossWalk: 'RBI IT Governance Master Direction §4 · NASSCOM-DSCI DSF Discipline 1',
    owner: 'CISO & Board Audit Committee',
    status: 'COMPLIANT',
    evidenceArtifact: 'Board Resolution 2026-Q4 & Executive NIS2 Art. 20 Training Certificates',
    lastAuditedUtc: '2026-12-19T10:00:00Z',
  },
  {
    id: 'GRC-EU-DORA-01',
    framework: 'EU_DORA',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    domain: 'Third-Party & Cross-Border Corridor',
    clauseRef: 'DORA Art. 28–30 · Register of Information (RoI)',
    title: 'ICT Third-Party Register of Information (RoI) & Exit Strategy for Offshore GCCs',
    requirement:
      'Maintain ESA-compliant Register of Information (RoI) mapping critical/important functions, fourth-party subcontracting chains (including India IT/BPM GCCs), audit rights, and tested exit plans.',
    technicalControl:
      'Live sub-processor dependency graph, automated SLA/RTO drift telemetry, and sovereign multi-cloud failover blueprints.',
    crossWalk: 'RBI IT Outsourcing Direction 2023 · SEBI CSCRF Third-Party Controls · NASSCOM-DSCI DSF',
    owner: 'Third-Party Risk Management (TPRM)',
    status: 'COMPLIANT',
    evidenceArtifact: 'ESA DORA RoI Export v2026.12 (42 ICT Providers & 9 GCC Delivery Nodes)',
    lastAuditedUtc: '2026-12-21T08:45:00Z',
  },
  {
    id: 'GRC-EU-CRA-01',
    framework: 'EU_CRA',
    jurisdiction: 'EU',
    domain: 'Cryptography, SBOM & Auditability',
    clauseRef: 'EU CRA Annex I & Art. 14',
    title: 'Machine-Readable SBOM, Coordinated Vulnerability Disclosure & 24h ENISA Reporting',
    requirement:
      'Generate CycloneDX/SPDX SBOMs for all shipping security components, remediate critical CVEs without delay, and report actively exploited vulnerabilities to ENISA/CSIRT within 24 hours.',
    technicalControl:
      'Automated Anchore Grype / Trivy SBOM scanning, permissive license compliance gate, and EU CRA Art. 14 reporting pipeline.',
    crossWalk: 'CERT-In 6h Reporting · NASSCOM Secure Engineering Standard · NIST SSDF',
    owner: 'Product Security & DevSecOps',
    status: 'COMPLIANT',
    evidenceArtifact: 'CycloneDX 1.6 Signed SBOM + Zero Unpatched CISA KEV Findings',
    lastAuditedUtc: '2026-12-23T06:10:00Z',
  },
  {
    id: 'GRC-EU-DATA-01',
    framework: 'EU_DATA_ACT_CSRD',
    jurisdiction: 'EU',
    domain: 'Governance & Board Oversight',
    clauseRef: 'EU Data Act Art. 23–32 · CSRD ESRS G1',
    title: 'Cloud Switching Portability, Unlawful Access Safeguards & ESRS G1 Governance Disclosure',
    requirement:
      'Eliminate vendor lock-in with open-source portable architecture, enforce Art. 32 technical safeguards against non-EEA government access, and publish CSRD ESRS G1 cyber/ethics disclosures.',
    technicalControl:
      'Open-source BSD/Linux firewall portability, Open-Source HSM custody, and automated Stakeholder ESG / CSRD G1 audit PDF generation.',
    crossWalk: 'NASSCOM Trusted Cloud & ESG Charter · EU GDPR Art. 48',
    owner: 'Sovereign Cloud & ESG Governance Lead',
    status: 'COMPLIANT',
    evidenceArtifact: 'EU Data Act Portability Attestation & FY2026 ESRS G1 Cyber Disclosure',
    lastAuditedUtc: '2026-12-20T15:30:00Z',
  },

  // NASSCOM & India Governance Controls
  {
    id: 'GRC-NASSCOM-DSF-01',
    framework: 'NASSCOM_DSCI_DSF',
    jurisdiction: 'NASSCOM_INDIA',
    domain: 'Governance & Board Oversight',
    clauseRef: 'DSCI DSF v2 · Disciplines 1, 3, 7, 14',
    title: 'NASSCOM-DSCI 16-Discipline Security Governance & GCC Client-Isolated Enclaves',
    requirement:
      'Implement DSCI Security Framework across IT/BPM and GCC delivery units with logical tenant isolation, continuous visibility, zero-trust microsegmentation, and independent DSCI assurance reviews.',
    technicalControl:
      'Multi-tenant VRF/VNI firewall isolation, SPIFFE/SVID workload attestation, and continuous firewall hit-spike anomaly detection.',
    crossWalk: 'EU NIS2 Art. 21 · EU DORA Ch. II · ISO/IEC 27001:2022',
    owner: 'India GCC CISO / NASSCOM Assurance Lead',
    status: 'COMPLIANT',
    evidenceArtifact: 'DSCI DSF v2 Maturity Assessment (Level 4.6/5.0 Managed & Measured)',
    lastAuditedUtc: '2026-12-22T07:30:00Z',
  },
  {
    id: 'GRC-NASSCOM-DPF-01',
    framework: 'NASSCOM_DSCI_DPF',
    jurisdiction: 'NASSCOM_INDIA',
    domain: 'Data Protection & Privacy',
    clauseRef: 'DSCI DPF · 9 Privacy Principles',
    title: 'DSCI Privacy Framework Operationalization for EU & Global Enterprise Delivery',
    requirement:
      'Enforce Notice, Choice & Consent, Collection/Use Limitation, Data Quality, Security, Disclosure, and Accountability across all Indian delivery centers handling European and domestic datasets.',
    technicalControl:
      'Data lineage graph tracking, purpose-binding ABAC policies, and automated DSAR / Data Principal request fulfillment.',
    crossWalk: 'EU GDPR Art. 5 & 6 · India DPDP Act 2023 · ISO/IEC 27701',
    owner: 'India Privacy Officer / DSCI Champion',
    status: 'COMPLIANT',
    evidenceArtifact: 'DSCI DPF Annual Privacy Audit Report & Cross-Border Data Map v2026.4',
    lastAuditedUtc: '2026-12-19T12:00:00Z',
  },
  {
    id: 'GRC-NASSCOM-RAI-01',
    framework: 'NASSCOM_RAI',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    domain: 'AI Governance & Safety',
    clauseRef: 'NASSCOM Responsible AI & GenAI Guidelines §§2–6',
    title: 'Enterprise GenAI Guardrails, Client IP Non-Training Isolation & AI Ethics Board',
    requirement:
      'Prevent client confidential data from leaking into foundation model training, enforce adversarial red-teaming prior to deployment, and maintain cross-functional Responsible AI governance sign-off.',
    technicalControl:
      'Zero-retention enterprise inference routing, DLP prompt filtering, and documented bias/robustness evaluation metrics.',
    crossWalk: 'EU AI Act Art. 9, 10, 15, 50 · ISO/IEC 42001 · NIST AI RMF',
    owner: 'NASSCOM Responsible AI Council Rep',
    status: 'COMPLIANT',
    evidenceArtifact: 'Responsible AI Charter v3.1 & Client GenAI Non-Retention Attestation',
    lastAuditedUtc: '2026-12-21T11:15:00Z',
  },
  {
    id: 'GRC-IN-DPDP-01',
    framework: 'INDIA_DPDP_2023',
    jurisdiction: 'NASSCOM_INDIA',
    domain: 'Data Protection & Privacy',
    clauseRef: 'DPDP Act 2023 · Sec. 6, 8, 10, 16',
    title: 'DPDP Consent Manager Integration, Significant Data Fiduciary (SDF) DPIA & Grievance Redressal',
    requirement:
      'Capture granular, itemized, withdrawable consent via registered Consent Managers, appoint an India-resident DPO (for SDF), run annual independent data audits, and honor erasure/nomination rights.',
    technicalControl:
      'Consent artifact ledger with cryptographic receipts, automated retention purge jobs, and multilingual English + 8th Schedule notice templates.',
    crossWalk: 'EU GDPR Art. 7, 17, 35, 37 · NASSCOM-DSCI DPF Principles 1–4',
    owner: 'India Data Protection Officer (DPO)',
    status: 'IN_PROGRESS',
    evidenceArtifact: 'Consent Manager API Sandbox Verified — 8th Schedule Regional Notices 88% Complete',
    lastAuditedUtc: '2026-12-23T05:00:00Z',
  },
  {
    id: 'GRC-IN-CERTIN-01',
    framework: 'CERT_IN_2022',
    jurisdiction: 'NASSCOM_INDIA',
    domain: 'Cyber Resilience & Incident SLA',
    clauseRef: 'CERT-In Directions (2022) · Clauses (i)–(v)',
    title: 'CERT-In 6-Hour Incident Reporting SLA, 180-Day India Log Retention & NPL/NIC NTP Sync',
    requirement:
      'Report any of the 20 specified cyber incident classes to CERT-In within 6 hours of noticing/being brought to notice, retain rolling 180-day ICT logs within Indian jurisdiction, and sync clocks to NPL/NIC NTP.',
    technicalControl:
      'Automated SOC volumetric auto-alert trigger wired to 6-hour CERT-In SLA timer + immutable 180-day Mumbai/Hyderabad WORM log archive + Stratum-1 NPL/IST NTP telemetry.',
    crossWalk: 'EU NIS2 Art. 23 (24h) · EU DORA Art. 19 · RBI/SEBI 6h Incident SLA',
    owner: 'India 24/7 SOC Lead & CERT-In PoC',
    status: 'COMPLIANT',
    evidenceArtifact: 'CERT-In PoC Registration + Automated 6h Runbook Drill (Mean Dispatch: 42 min)',
    lastAuditedUtc: '2026-12-23T08:00:00Z',
  },
  {
    id: 'GRC-IN-RBI-SEBI-01',
    framework: 'RBI_SEBI_CSCRF',
    jurisdiction: 'NASSCOM_INDIA',
    domain: 'Cyber Resilience & Incident SLA',
    clauseRef: 'RBI IT Gov 2023 Ch. II–V · SEBI CSCRF 2024',
    title: 'IT Strategy Committee, Market-SOC / Continuous SOC Integration & Cyber Capability Index (CCI)',
    requirement:
      'Maintain Board IT Strategy Committee oversight, continuous SOC/Market-SOC telemetry onboarding, semi-annual VAPT & red-teaming, and Cyber Capability Index (CCI) self-assessment scoring.',
    technicalControl:
      '24/7 XDR/SIEM telemetry forwarding (Splunk/QRadar/Wazuh), automated firewall rule audit, and tri-team adversarial simulation logs.',
    crossWalk: 'EU DORA Ch. II–IV (TLPT) · NASSCOM-DSCI DSF · ISO/IEC 27001',
    owner: 'BFSI Compliance & IT Strategy Chair',
    status: 'COMPLIANT',
    evidenceArtifact: 'SEBI CSCRF CCI Score: 92.4/100 (Exemplary) · RBI IT Strategy Minutes Q4 2026',
    lastAuditedUtc: '2026-12-22T17:45:00Z',
  },
  {
    id: 'GRC-CORRIDOR-CRYPTO-01',
    framework: 'EU_DORA',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    domain: 'Cryptography, SBOM & Auditability',
    clauseRef: 'DORA Art. 9 · NIS2 Art. 21(2)(h) · RBI Crypto Standards',
    title: 'Dual-Jurisdiction Open-Source HSM Key Custody & Post-Quantum Hybrid Tunnel Governance',
    requirement:
      'Enforce sovereign cryptographic key segregation between EU EEA enclaves and India GCC processing zones using auditable open-source HSM & hybrid PQC (ML-KEM-768/1024) tunnels.',
    technicalControl:
      'Nitrokey NetHSM v2 & CrypTech Open-HSM (PKCS#11 v3.0) with strict regional key-ring isolation and ECDSA-P256 / ML-DSA signed audit exports.',
    crossWalk: 'NASSCOM-DSCI DSF Discipline 11 · EU GDPR Art. 32 · CERT-In Crypto Hygiene',
    owner: 'Principal Cryptography Architect',
    status: 'COMPLIANT',
    evidenceArtifact: 'Regional HSM Key-Ceremony Attestation (EU-FR/DE & IN-MH/KA) · Zero Key Leakage',
    lastAuditedUtc: '2026-12-23T02:15:00Z',
  },
  {
    id: 'GRC-IN-CERTIN-02',
    framework: 'CERT_IN_2022',
    jurisdiction: 'NASSCOM_INDIA',
    domain: 'Cryptography, SBOM & Auditability',
    clauseRef: 'CERT-In Directions (2022) · Clause (v) VPN/Cloud KYC',
    title: 'Zero-Trust VPN / Cloud Subscriber Metadata Retention & Access Accountability',
    requirement:
      'Maintain validated subscriber/operator identity logs, IP allocation records, and timestamped access metadata for enterprise VPN/ZTNA gateways operating in Indian jurisdictions.',
    technicalControl:
      'SPIFFE/SVID identity-bound WireGuard & ZTNA session ledger with tamper-evident SHA-256 hash chaining in Mumbai sovereign store.',
    crossWalk: 'EU NIS2 Art. 21(2)(j) · RBI Access Audit · NASSCOM-DSCI DSF',
    owner: 'ZTNA & Network Security Lead',
    status: 'GAP',
    evidenceArtifact: 'Legacy Branch IPSec Concentrator (BLR-EDGE-03) Pending Migration to ZTNA Ledger',
    lastAuditedUtc: '2026-12-23T09:10:00Z',
  },
];

export const INITIAL_GRC_RISK_REGISTER: GrcRiskRegisterItem[] = [
  {
    id: 'RSK-GRC-01',
    title: 'Multi-Jurisdiction Incident SLA Breach (CERT-In 6h vs EU DORA 4h / NIS2 24h / GDPR 72h)',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    frameworksImpacted: ['CERT-In 2022', 'EU DORA', 'EU NIS2', 'EU GDPR'],
    category: 'Incident Reporting SLA',
    inherentLikelihood: 4,
    inherentImpact: 5,
    residualLikelihood: 2,
    residualImpact: 3,
    treatment: 'MITIGATE',
    mitigationPlan:
      'Unified 6-hour master triage SLA triggers synchronized CERT-In PoC, EU CSIRT, and DPO notification drafts from AegisCore SOAR.',
    riskOwner: 'Global 24/7 SOC Director',
    reviewCadence: 'Monthly Drill',
    mitigated: true,
  },
  {
    id: 'RSK-GRC-02',
    title: 'EU ↔ India Personal Data Transfer Challenge (GDPR Art. 44–49 SCC/TIA & DPDP Sec. 16)',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    frameworksImpacted: ['EU GDPR', 'India DPDP Act 2023', 'NASSCOM-DSCI DPF'],
    category: 'Cross-Border Transfer',
    inherentLikelihood: 4,
    inherentImpact: 5,
    residualLikelihood: 2,
    residualImpact: 4,
    treatment: 'MITIGATE',
    mitigationPlan:
      'EU-pinned Open-Source HSM keys (HYOK), pseudonymized telemetry views for India GCC analysts, and annually re-attested SCCs + TIAs.',
    riskOwner: 'Group DPO & India Privacy Lead',
    reviewCadence: 'Quarterly',
    mitigated: true,
  },
  {
    id: 'RSK-GRC-03',
    title: 'Autonomous AI SOC / GenAI Model Drift or Unapproved High-Risk Processing',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    frameworksImpacted: ['EU AI Act', 'NASSCOM Responsible AI', 'ISO/IEC 42001'],
    category: 'AI Model Governance',
    inherentLikelihood: 3,
    inherentImpact: 5,
    residualLikelihood: 2,
    residualImpact: 3,
    treatment: 'MITIGATE',
    mitigationPlan:
      'Enforce EU AI Act Art. 14 human-in-the-loop gate, NASSCOM GenAI non-training isolation, and quarterly adversarial red-team evaluations.',
    riskOwner: 'AI Governance Officer',
    reviewCadence: 'Quarterly',
    mitigated: false,
  },
  {
    id: 'RSK-GRC-04',
    title: 'DORA ICT Fourth-Party Concentration Risk across India IT/BPM & GCC Sub-Processors',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    frameworksImpacted: ['EU DORA', 'RBI IT Governance', 'NASSCOM-DSCI DSF'],
    category: 'Third-Party / GCC Concentration',
    inherentLikelihood: 4,
    inherentImpact: 4,
    residualLikelihood: 2,
    residualImpact: 3,
    treatment: 'TRANSFER',
    mitigationPlan:
      'Active-active EU/India dual-region failover, ESA DORA RoI concentration caps, contractual audit clauses, and cyber insurance risk transfer.',
    riskOwner: 'TPRM & Vendor Risk Lead',
    reviewCadence: 'Semi-Annual',
    mitigated: true,
  },
  {
    id: 'RSK-GRC-05',
    title: 'DPDP Act Consent Manager & Regional Language Notice Non-Compliance Penalty Exposure',
    jurisdiction: 'NASSCOM_INDIA',
    frameworksImpacted: ['India DPDP Act 2023', 'NASSCOM-DSCI DPF'],
    category: 'Regulatory & Legal',
    inherentLikelihood: 3,
    inherentImpact: 4,
    residualLikelihood: 2,
    residualImpact: 3,
    treatment: 'MITIGATE',
    mitigationPlan:
      'Complete remaining 8th Schedule language notice packs and finalize production Consent Manager webhook attestation before DPBI enforcement cutoff.',
    riskOwner: 'India DPO',
    reviewCadence: 'Bi-Weekly',
    mitigated: false,
  },
  {
    id: 'RSK-GRC-06',
    title: 'EU CRA Unpatched Transitive OSS CVE Failing 24-Hour Exploited Vulnerability Disclosure',
    jurisdiction: 'EU',
    frameworksImpacted: ['EU CRA', 'EU NIS2', 'NASSCOM-DSCI DSF'],
    category: 'Supply Chain & SBOM',
    inherentLikelihood: 3,
    inherentImpact: 4,
    residualLikelihood: 1,
    residualImpact: 3,
    treatment: 'MITIGATE',
    mitigationPlan:
      'Continuous CycloneDX SBOM + Anchore Grype scanning in CI/CD with automated ENISA Art. 14 triage workflow and permissive OSS license guard.',
    riskOwner: 'DevSecOps & Supply Chain Lead',
    reviewCadence: 'Continuous',
    mitigated: true,
  },
];

export const REGULATORY_INCIDENT_SLAS: RegulatoryIncidentSlaItem[] = [
  {
    id: 'SLA-EU-DORA',
    jurisdiction: 'EU',
    regulator: 'EU National Competent Authority / ESAs',
    framework: 'EU DORA (Art. 19)',
    initialDeadlineHours: 4,
    initialWindowLabel: '4h from classification (max 24h from detection)',
    followUpWindowLabel: '72 hours (Intermediate Report)',
    finalReportLabel: '1 month (Root Cause & Impact)',
    mandatoryLogRetention: '5 years (Financial Audit Grade)',
    triggerCriteria: 'Major ICT-related incident impacting critical financial functions or thresholds.',
    reportingPortal: 'NCA / ESA Harmonised DORA Reporting Hub',
    clockStandard: 'UTC (Stratum-1 NTS / PTP)',
  },
  {
    id: 'SLA-IN-CERTIN',
    jurisdiction: 'NASSCOM_INDIA',
    regulator: 'CERT-In (MeitY, Govt. of India)',
    framework: 'CERT-In Directions (2022)',
    initialDeadlineHours: 6,
    initialWindowLabel: '6 hours from noticing / being notified',
    followUpWindowLabel: 'Continuous updates as forensics evolve',
    finalReportLabel: 'Post-incident RCA upon CERT-In request',
    mandatoryLogRetention: '180 days rolling (stored within India)',
    triggerCriteria: 'Any of 20 mandated cyber incident types (scanning, unauthorized access, DDoS, data breach, cloud/IoT compromise).',
    reportingPortal: 'incident@cert-in.org.in / CERT-In Portal',
    clockStandard: 'IST synced to NPL / NIC NTP servers',
  },
  {
    id: 'SLA-IN-RBI-SEBI',
    jurisdiction: 'NASSCOM_INDIA',
    regulator: 'RBI CSITE / SEBI CSCRF Market-SOC',
    framework: 'RBI Cybersecurity & SEBI CSCRF',
    initialDeadlineHours: 6,
    initialWindowLabel: '6 hours (RBI CSITE / SEBI Portal)',
    followUpWindowLabel: '24–72 hours forensic & containment update',
    finalReportLabel: 'Within 15–30 days signed RCA & Board review',
    mandatoryLogRetention: '180 days hot + 5 years archival (BFSI)',
    triggerCriteria: 'Unusual cyber incidents, core banking/market disruption, ransomware, or critical vendor breach.',
    reportingPortal: 'RBI CSITE / SEBI SI Portal & Market-SOC',
    clockStandard: 'IST (NPL/NIC NTP synchronized)',
  },
  {
    id: 'SLA-EU-NIS2',
    jurisdiction: 'EU',
    regulator: 'National CSIRT / Competent Authority (ANSSI, BSI)',
    framework: 'EU NIS2 (Art. 23)',
    initialDeadlineHours: 24,
    initialWindowLabel: '24 hours (Early Warning)',
    followUpWindowLabel: '72 hours (Incident Notification + IoCs)',
    finalReportLabel: '1 month (Final Report & Cross-Border Impact)',
    mandatoryLogRetention: '12–36 months per national transposition',
    triggerCriteria: 'Significant incident causing severe operational disruption or financial/cross-border loss.',
    reportingPortal: 'MonEspaceNIS2 / National CSIRT Portal',
    clockStandard: 'UTC (ISO 8601 / NTS)',
  },
  {
    id: 'SLA-EU-CRA',
    jurisdiction: 'EU',
    regulator: 'ENISA Single Reporting Platform & National CSIRT',
    framework: 'EU CRA (Art. 14)',
    initialDeadlineHours: 24,
    initialWindowLabel: '24 hours (Actively Exploited Vulnerability)',
    followUpWindowLabel: '72 hours (Vulnerability & Mitigation Notice)',
    finalReportLabel: '14 days post-patch (Final Severity & RCA)',
    mandatoryLogRetention: 'Product support lifecycle (min. 5 years)',
    triggerCriteria: 'Actively exploited vulnerability or severe incident impacting security of a product with digital elements.',
    reportingPortal: 'ENISA EU Single Reporting Platform',
    clockStandard: 'UTC (ISO 8601)',
  },
  {
    id: 'SLA-EU-GDPR',
    jurisdiction: 'EU',
    regulator: 'Lead EU Supervisory Authority (CNIL, BfDI, DPC)',
    framework: 'EU GDPR (Art. 33 & 34)',
    initialDeadlineHours: 72,
    initialWindowLabel: '72 hours (Supervisory Authority)',
    followUpWindowLabel: 'Without undue delay to Data Subjects (High Risk)',
    finalReportLabel: 'Phased updates + Internal Art. 33(5) Breach Register',
    mandatoryLogRetention: 'Ongoing Art. 33(5) Breach Documentation',
    triggerCriteria: 'Personal data breach likely to result in risk to rights and freedoms of natural persons.',
    reportingPortal: 'Lead DPA Online Breach Notification Portal',
    clockStandard: 'UTC / Local EEA Timestamp',
  },
  {
    id: 'SLA-IN-DPDP',
    jurisdiction: 'NASSCOM_INDIA',
    regulator: 'Data Protection Board of India (DPBI)',
    framework: 'India DPDP Act 2023 (Sec. 8(6))',
    initialDeadlineHours: 72,
    initialWindowLabel: 'Prompt intimation to DPBI & affected Data Principals',
    followUpWindowLabel: '72 hours detailed impact & mitigation filing',
    finalReportLabel: 'Closure & remedial compliance attestation',
    mandatoryLogRetention: 'Min. 1 year processing/consent logs per Rules',
    triggerCriteria: 'Any personal data breach involving unauthorized processing, disclosure, alteration, or loss of digital personal data.',
    reportingPortal: 'DPBI Digital Notification Portal',
    clockStandard: 'IST / UTC Dual Timestamp',
  },
];

export const EU_INDIA_CORRIDOR_RECORDS: CrossBorderCorridorRecord[] = [
  {
    id: 'COR-01',
    corridorName: 'EU Financial SOC Telemetry → Bengaluru GCC L2/L3 Triage',
    sourceRegion: 'EU-Central (Frankfurt / Paris EEA)',
    destinationRegion: 'India (Bengaluru GCC · NASSCOM Tier-1)',
    dataClassification: 'Pseudonymized Security Logs & IP Metadata',
    euLegalMechanism: 'EU SCC 2021/914 (Mod. 2/3) + TIA v2026.4',
    nasscomIndiaAlignment: 'NASSCOM-DSCI DSF v2 + DPF + CERT-In 180d Mirror',
    doraRoiTier: 'CRITICAL_ICT',
    encryptionCustody: 'EU-Pinned Nitrokey NetHSM v2 (HYOK) + ML-KEM-1024',
    tiaStatus: 'APPROVED',
    subProcessorCount: 2,
  },
  {
    id: 'COR-02',
    corridorName: 'European SaaS Customer Identity & Support → Pune IT/BPM Ops',
    sourceRegion: 'EU-West (Paris / Dublin EEA)',
    destinationRegion: 'India (Pune Delivery Enclave)',
    dataClassification: 'Business Contact PII & Support Tickets',
    euLegalMechanism: 'EU SCC 2021/914 (Mod. 2) + Zero-Download VDI',
    nasscomIndiaAlignment: 'NASSCOM-DSCI DPF + India DPDP Sec. 16 + ISO 27701',
    doraRoiTier: 'IMPORTANT_ICT',
    encryptionCustody: 'CrypTech Open-HSM EU Keys + Ephemeral VDI Stream',
    tiaStatus: 'APPROVED',
    subProcessorCount: 1,
  },
  {
    id: 'COR-03',
    corridorName: 'EU Industrial OT Telemetry & AI Anomaly Training → Hyderabad AI Lab',
    sourceRegion: 'EU-Central (Munich / Zurich)',
    destinationRegion: 'India (Hyderabad AI Engineering Hub)',
    dataClassification: 'Anonymized Volumetric Time-Series & Model Weights',
    euLegalMechanism: 'EU AI Act Art. 10 Data Gov + Anonymization Cert',
    nasscomIndiaAlignment: 'NASSCOM Responsible AI & GenAI Guidelines + DSF',
    doraRoiTier: 'IMPORTANT_ICT',
    encryptionCustody: 'Signed CycloneDX AIBOM + Open-Source HSM Model Signing',
    tiaStatus: 'ANNUAL_REVIEW',
    subProcessorCount: 3,
  },
  {
    id: 'COR-04',
    corridorName: 'BFSI Core Payments Resilience Testing → Mumbai Market-SOC Bridge',
    sourceRegion: 'EU-West (Luxembourg / Frankfurt)',
    destinationRegion: 'India (Mumbai BFSI Hub)',
    dataClassification: 'Synthetic TLPT Scenarios & Red-Team Telemetry',
    euLegalMechanism: 'EU DORA Art. 25 TLPT + Art. 28 RoI Schedule',
    nasscomIndiaAlignment: 'RBI IT Gov 2023 + SEBI CSCRF + CERT-In PoC',
    doraRoiTier: 'CRITICAL_ICT',
    encryptionCustody: 'Dual-Custody PKCS#11 v3.0 Open-Source HSM Quorum',
    tiaStatus: 'APPROVED',
    subProcessorCount: 2,
  },
];

export const GOVERNANCE_COMMITTEES: GovernanceCommitteeCharter[] = [
  {
    id: 'GOV-BOARD',
    lineOfDefense: 'Board · Executive',
    committeeName: 'Board Cyber Resilience, AI Ethics & IT Strategy Committee',
    chair: 'Independent Non-Executive Risk Chair & CISO',
    cadence: 'Quarterly (+ Ad-Hoc on Critical Incident)',
    mandateBasis: 'EU NIS2 Art. 20 · EU DORA Art. 5 · RBI IT Governance Master Direction §4',
    keyDeliverables: [
      'Annual Risk Appetite & Cyber Resilience Strategy sign-off',
      'EU AI Act High-Risk & NASSCOM Responsible AI charter approval',
      'DORA ICT Third-Party concentration & exit plan review',
    ],
    quorumStatus: 'ACTIVE',
  },
  {
    id: 'GOV-2LOD',
    lineOfDefense: '2LoD · GRC & Risk',
    committeeName: 'Joint EU–NASSCOM GRC, Privacy & Cross-Border Steering Council',
    chair: 'Chief Risk Officer, EU DPO & India DPO',
    cadence: 'Monthly',
    mandateBasis: 'EU GDPR Art. 37–39 · India DPDP Act Sec. 10 · NASSCOM-DSCI DPF/DSF',
    keyDeliverables: [
      'EU SCC / TIA & India DPDP Sec. 16 cross-border corridor approvals',
      'Policy waiver / exception governance & compensating control sign-off',
      'CERT-In 6h / NIS2 24h / DORA 4h unified SLA readiness audit',
    ],
    quorumStatus: 'ACTIVE',
  },
  {
    id: 'GOV-1LOD',
    lineOfDefense: '1LoD · Operational',
    committeeName: 'SecOps, DevSecOps & Open-Source Supply Chain Working Group',
    chair: 'VP Security Engineering & SOC Director',
    cadence: 'Bi-Weekly',
    mandateBasis: 'EU CRA Annex I · NASSCOM-DSCI DSF Disciplines 7–15 · SEBI CSCRF',
    keyDeliverables: [
      'Firewall volumetric anomaly tuning & continuous zero-trust verification',
      'CycloneDX SBOM / AIBOM attestation & CISA KEV remediation SLA',
      'Open-Source HSM key ceremony & PQC hybrid tunnel rotation',
    ],
    quorumStatus: 'ACTIVE',
  },
  {
    id: 'GOV-3LOD',
    lineOfDefense: '3LoD · Independent Assurance',
    committeeName: 'Independent Internal Audit, ISO/DSCI & Statutory Assurance Panel',
    chair: 'Head of Internal Audit (Reports to Board Audit Committee)',
    cadence: 'Semi-Annual + Continuous Sampling',
    mandateBasis: 'ISO/IEC 27001 Cl. 9.2 · DORA Art. 6(6) · DPDP SDF Data Auditor · DSCI Assurance',
    keyDeliverables: [
      'Independent audit of EU DORA RoI, NIS2 & RBI/SEBI CCI evidence',
      'Annual Significant Data Fiduciary (SDF) DPDP compliance audit',
      'Cryptographic verification of signed GRC & firewall audit packages',
    ],
    quorumStatus: 'SCHEDULED',
  },
];

export const INITIAL_POLICY_WAIVERS: PolicyWaiverRecord[] = [
  {
    id: 'WVR-2026-014',
    policyRef: 'POL-VPN-04 · CERT-In Clause (v) Subscriber Metadata Ledger',
    frameworkScope: 'CERT-In 2022 · NASSCOM-DSCI DSF',
    jurisdiction: 'NASSCOM_INDIA',
    requestedBy: 'Bengaluru Network Ops Lead',
    justification:
      'Legacy branch IPSec concentrator (BLR-EDGE-03) scheduled for cutover to SPIFFE/WireGuard ZTNA gateway on Jan 15, 2027.',
    compensatingControl:
      'RADIUS/syslog mirroring into Mumbai 180-day immutable WORM archive + daily IP-to-identity reconciliation.',
    expiresOnUtc: '2027-01-18',
    status: 'APPROVED',
  },
  {
    id: 'WVR-2026-019',
    policyRef: 'POL-AI-09 · Third-Party Model Card & CycloneDX AIBOM Completeness',
    frameworkScope: 'EU AI Act Art. 53 · NASSCOM Responsible AI',
    jurisdiction: 'EU_INDIA_CORRIDOR',
    requestedBy: 'Hyderabad AI Security Team',
    justification:
      'Two upstream open-weight embeddings models awaiting updated training-data copyright summary from upstream maintainers.',
    compensatingControl:
      'Models sandboxed to non-PII synthetic threat telemetry with zero customer data exposure and mandatory human review.',
    expiresOnUtc: '2027-02-01',
    status: 'PENDING_CISO',
  },
];
