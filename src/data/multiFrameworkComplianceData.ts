export type RegulatoryFrameworkId =
  | 'ISO27001'
  | 'EBIOS_RM'
  | 'ISO27005'
  | 'HDS'
  | 'HIPAA'
  | 'LPM'
  | 'EU_GDPR'
  | 'EU_AI_ACT'
  | 'NASSCOM_DSCI'
  | 'INDIA_DPDP_CERTIN';

export type ComplianceControlStatus = 'COMPLIANT' | 'IN_PROGRESS' | 'GAP';

export interface FrameworkMeta {
  id: RegulatoryFrameworkId;
  shortName: string;
  fullName: string;
  authority: string;
  scopeSummary: string;
  referenceStandard: string;
}

export interface MultiFrameworkControlItem {
  id: string;
  framework: RegulatoryFrameworkId;
  clauseRef: string;
  title: string;
  requirement: string;
  operationalEvidence: string;
  crossMapping: string;
  owner: string;
  status: ComplianceControlStatus;
  lastVerifiedUtc: string;
}

export const REGULATORY_FRAMEWORK_CATALOG: FrameworkMeta[] = [
  {
    id: 'ISO27001',
    shortName: 'ISO 27001',
    fullName: 'ISO/IEC 27001:2022 ISMS',
    authority: 'ISO / IEC',
    scopeSummary: 'Information Security Management System clauses 4–10 & Annex A (93 controls)',
    referenceStandard: 'ISO/IEC 27001:2022',
  },
  {
    id: 'EBIOS_RM',
    shortName: 'EBIOS-RM',
    fullName: 'ANSSI EBIOS Risk Manager',
    authority: 'ANSSI (France)',
    scopeSummary: '5-Workshop cyber risk method: security baseline, risk sources, strategic & operational scenarios',
    referenceStandard: 'EBIOS-RM v1.5 (ANSSI)',
  },
  {
    id: 'ISO27005',
    shortName: 'ISO 27005',
    fullName: 'ISO/IEC 27005:2022 Risk Management',
    authority: 'ISO / IEC',
    scopeSummary: 'Continuous information security risk identification, quantitative evaluation & treatment lifecycle',
    referenceStandard: 'ISO/IEC 27005:2022',
  },
  {
    id: 'HDS',
    shortName: 'HDS',
    fullName: 'Hébergeur de Données de Santé (v2.0)',
    authority: 'ANS / France',
    scopeSummary: 'French health data hosting certification (6 activities, EEA sovereign residency, ISO 27001 extension)',
    referenceStandard: 'Référentiel HDS v2.0 (2024)',
  },
  {
    id: 'HIPAA',
    shortName: 'HIPAA',
    fullName: 'HIPAA Security & Privacy Rule',
    authority: 'HHS / OCR (US)',
    scopeSummary: 'ePHI Administrative (§164.308), Physical (§164.310), Technical (§164.312) & Breach (§164.400) safeguards',
    referenceStandard: '45 CFR Part 164',
  },
  {
    id: 'LPM',
    shortName: 'LPM',
    fullName: 'Loi de Programmation Militaire (OIV)',
    authority: 'ANSSI / SGDSN',
    scopeSummary: 'SIIV homologation, qualified PDIS/PRIS probes, out-of-band admin isolation & ANSSI incident reporting',
    referenceStandard: 'Code de la défense Art. L.1332-6-1',
  },
  {
    id: 'EU_GDPR',
    shortName: 'EU GDPR',
    fullName: 'EU General Data Protection Regulation',
    authority: 'EDPB / EU National DPAs',
    scopeSummary: 'Art. 25 Privacy by Design, Art. 30 RoPA, Art. 32 Security, Art. 33 72h Breach Notice & Art. 44–49 SCCs/TIA',
    referenceStandard: 'Regulation (EU) 2016/679',
  },
  {
    id: 'EU_AI_ACT',
    shortName: 'EU AI Act',
    fullName: 'European Union Artificial Intelligence Act',
    authority: 'European AI Office',
    scopeSummary: 'Risk-tier AI classification, High-Risk Art. 9–14 risk/data/logging/human oversight & Art. 53 GPAI governance',
    referenceStandard: 'Regulation (EU) 2024/1689',
  },
  {
    id: 'NASSCOM_DSCI',
    shortName: 'NASSCOM-DSCI',
    fullName: 'NASSCOM-DSCI DSF / DPF & Responsible AI',
    authority: 'NASSCOM / DSCI (India)',
    scopeSummary: '16-discipline DSCI Security Framework, 9-principle Privacy Framework, GCC assurance & Responsible AI guidelines',
    referenceStandard: 'DSCI DSF v2 · DPF · NASSCOM RAI',
  },
  {
    id: 'INDIA_DPDP_CERTIN',
    shortName: 'DPDP & CERT-In',
    fullName: 'India DPDP Act 2023, CERT-In 6h & RBI/SEBI CSCRF',
    authority: 'MeitY / CERT-In / DPBI / RBI / SEBI',
    scopeSummary: '6-hour CERT-In incident reporting, 180-day India log retention, DPDP Consent Manager/DPO & RBI/SEBI governance',
    referenceStandard: 'DPDP Act 2023 · Sec. 70B CERT-In · SEBI CSCRF',
  },
];

export const INITIAL_MULTI_FRAMEWORK_CONTROLS: MultiFrameworkControlItem[] = [
  // ISO/IEC 27001:2022
  {
    id: 'ISO27001-A5-1',
    framework: 'ISO27001',
    clauseRef: 'Cl. 6.1 · Annex A.5.1 / A.5.2',
    title: 'ISMS Governance, Policy Lifecycle & Statement of Applicability',
    requirement: 'Maintain board-approved ISMS policies, role segregation, and continuously reconciled Statement of Applicability (SoA).',
    operationalEvidence: 'Signed SoA v2026.4 in Vault · Automated quarterly drift attestation across 93 Annex A controls.',
    crossMapping: 'ISO 27005 Cl. 6 · EBIOS-RM W1 · HDS Ex. 5.1 · HIPAA §164.316',
    owner: 'CISO / ISMS Lead',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T14:20:00Z',
  },
  {
    id: 'ISO27001-A8-2',
    framework: 'ISO27001',
    clauseRef: 'Annex A.8.2 · A.8.5',
    title: 'Privileged Access Rights & Multi-Factor Authentication',
    requirement: 'Eliminate standing administrative privileges with just-in-time elevation, four-eyes approval, and hardware FIDO2/MFA.',
    operationalEvidence: '0 standing root accounts · Break-glass PAM JIT sessions logged to immutable Firestore & SIEM.',
    crossMapping: 'HDS Ex. 7.3 · HIPAA §164.312(a)(1) · LPM Règle 4 (Admin)',
    owner: 'IAM / PAM Engineering',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T16:10:00Z',
  },
  {
    id: 'ISO27001-A8-16',
    framework: 'ISO27001',
    clauseRef: 'Annex A.8.15 · A.8.16',
    title: 'Tamper-Evident Logging & Continuous Security Monitoring',
    requirement: 'Record security telemetry centrally with synchronized UTC/NTS clocks and continuous SIEM anomaly correlation.',
    operationalEvidence: 'Splunk HEC & IBM QRadar LEEF real-time forwarding + 60s SLH-DSA Merkle audit sealing.',
    crossMapping: 'HIPAA §164.312(b) · HDS Ex. 7.6 · LPM Règle 9 (PDIS)',
    owner: '24/7 SOC Operations',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-10T02:00:00Z',
  },
  {
    id: 'ISO27001-A8-24',
    framework: 'ISO27001',
    clauseRef: 'Annex A.8.24 · A.8.20',
    title: 'Cryptographic Key Custody & Post-Quantum Network Protection',
    requirement: 'Enforce strong encryption in transit and at rest with HSM-backed key lifecycle management and rotation audit trails.',
    operationalEvidence: 'Hybrid X25519+ML-KEM-768 tunnels, AES-256-GCM at rest, FIPS 140-3 L3 HSM key custody.',
    crossMapping: 'HDS Ex. 7.5 · HIPAA §164.312(e)(2)(ii) · LPM Règle 12 (Crypto)',
    owner: 'Crypto & PKI Team',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-10T01:45:00Z',
  },

  // EBIOS-RM (ANSSI)
  {
    id: 'EBIOS-W1',
    framework: 'EBIOS_RM',
    clauseRef: 'Atelier 1 · Socle & Valeurs Métier',
    title: 'Workshop 1 — Business Values, Supporting Assets & Security Baseline',
    requirement: 'Inventory essential business values, feared events, supporting IT/OT assets, and baseline compliance gaps.',
    operationalEvidence: 'CMDB & Digital Twin topology synchronized across Linux, Windows, Proxmox, Docker, FortiGate & Cisco assets.',
    crossMapping: 'ISO 27005 Cl. 7 (Context) · ISO 27001 A.5.9 · LPM Cartographie SIIV',
    owner: 'GRC & Risk Manager',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-08T11:30:00Z',
  },
  {
    id: 'EBIOS-W2-W3',
    framework: 'EBIOS_RM',
    clauseRef: 'Ateliers 2 & 3 · Sources de Risque & Scénarios Stratégiques',
    title: 'Workshops 2 & 3 — Risk Sources, Ecosystem Exposure & Strategic Scenarios',
    requirement: 'Profile Risk Source / Target Objective (SR/OV) pairs, map third-party ecosystem threat level, and score gravity.',
    operationalEvidence: 'Active CTI threat-actor mapping, vendor SBOM supply-chain scoring & subsea transit ecosystem audit.',
    crossMapping: 'ISO 27005 Cl. 8.2 · ISO 27001 A.5.19 · DORA Ch. V',
    owner: 'Threat Intel & Risk Team',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T09:15:00Z',
  },
  {
    id: 'EBIOS-W4',
    framework: 'EBIOS_RM',
    clauseRef: 'Atelier 4 · Scénarios Opérationnels (MITRE ATT&CK)',
    title: 'Workshop 4 — Operational Attack Paths & Likelihood Calibration',
    requirement: 'Model concrete elementary attack graphs (initial access, lateral movement, exfiltration) and evaluate likelihood.',
    operationalEvidence: 'Tri-Team Red/Purple/Blue ATT&CK campaign simulations & lateral threat-path D3 telemetry graphs.',
    crossMapping: 'ISO 27005 Cl. 8.3 · LPM Homologation · DORA Art. 25 TLPT',
    owner: 'Purple Team / SecOps',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T17:40:00Z',
  },
  {
    id: 'EBIOS-W5',
    framework: 'EBIOS_RM',
    clauseRef: 'Atelier 5 · Traitement du Risque & PACS',
    title: 'Workshop 5 — Risk Treatment Plan (PACS) & Residual Risk Acceptance',
    requirement: 'Define continuous security improvement plan (PACS), track residual risk thresholds, and formalize CISO acceptance.',
    operationalEvidence: '3 open infrastructure drift remediation tickets tracked in PACS with automated SOAR closure SLA.',
    crossMapping: 'ISO 27005 Cl. 9 · ISO 27001 Cl. 6.1.3 · HDS Risk Review',
    owner: 'CISO / Risk Committee',
    status: 'IN_PROGRESS',
    lastVerifiedUtc: '2026-12-10T00:30:00Z',
  },

  // ISO/IEC 27005:2022
  {
    id: 'ISO27005-C7',
    framework: 'ISO27005',
    clauseRef: 'Clause 7 · Context & Risk Criteria',
    title: 'Risk Acceptance Criteria, Impact Scales & Appetite Thresholds',
    requirement: 'Establish formal qualitative/quantitative risk acceptance thresholds aligned with regulatory and financial tolerances.',
    operationalEvidence: 'DORA Business Risk Matrix RTO/RPO financial exposure tolerances & cyber-insurance underwriting scales active.',
    crossMapping: 'EBIOS-RM W1 · ISO 27001 Cl. 6.1.2 · HIPAA §164.308(a)(1)(ii)(A)',
    owner: 'Enterprise Risk Officer',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-08T15:00:00Z',
  },
  {
    id: 'ISO27005-C8',
    framework: 'ISO27005',
    clauseRef: 'Clause 8 · Risk Identification, Analysis & Evaluation',
    title: 'Event-Based & Asset-Based Risk Assessment (CVE & Configuration Drift)',
    requirement: 'Continuously identify threats, vulnerabilities, and consequences across infrastructure assets and rank risk levels.',
    operationalEvidence: 'Automated CISA KEV / NVD CVE scanner, OpenStack/Kubernetes CIS drift telemetry & behavioral ML scoring.',
    crossMapping: 'EBIOS-RM W2–W4 · ISO 27001 A.8.8 · LPM Règle 15',
    owner: 'Vulnerability & Risk Eng',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T20:15:00Z',
  },
  {
    id: 'ISO27005-C9',
    framework: 'ISO27005',
    clauseRef: 'Clause 9 · Risk Treatment & Residual Risk Sign-Off',
    title: 'Control Selection, Risk Transfer & Residual Risk Governance',
    requirement: 'Select modify/retain/avoid/share treatments, verify control effectiveness, and document residual risk approval.',
    operationalEvidence: 'Automated SOAR playbooks + cyber-insurance risk transfer simulator + documented CISO sign-off.',
    crossMapping: 'EBIOS-RM W5 · ISO 27001 Cl. 6.1.3 · HDS Ex. 6.1',
    owner: 'CISO / Finance Risk',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T18:50:00Z',
  },
  {
    id: 'ISO27005-C10',
    framework: 'ISO27005',
    clauseRef: 'Clause 10–11 · Continuous Risk Monitoring & Review',
    title: 'Trigger-Driven Re-Assessment & KRIs',
    requirement: 'Monitor Key Risk Indicators (KRIs) and trigger re-assessment upon architecture changes, zero-days, or incidents.',
    operationalEvidence: 'Autonomous Auditor sampling KRIs every 30s + real-time zero-day alert ingestion feeding risk ledger.',
    crossMapping: 'ISO 27001 Cl. 9.1 · EBIOS-RM W5 · DORA Art. 6',
    owner: 'SOC & GRC Operations',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-10T02:45:00Z',
  },

  // HDS v2.0 (Hébergeur de Données de Santé)
  {
    id: 'HDS-SOV',
    framework: 'HDS',
    clauseRef: 'HDS v2.0 · Exigence Souveraineté EEE',
    title: 'EEA Sovereign Health Data Residency & Non-EEA Transfer Transparency',
    requirement: 'Host all personal health data strictly inside the European Economic Area (EEA) with extraterritorial access safeguards.',
    operationalEvidence: 'EU sovereign datacenters (Paris / Frankfurt / Zurich) with customer-managed HSM keys & zero non-EEA egress.',
    crossMapping: 'ISO 27001 A.5.31 · GDPR Art. 44–49 · LPM Souveraineté',
    owner: 'Sovereign Cloud Architect',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T13:05:00Z',
  },
  {
    id: 'HDS-ACT-1-4',
    framework: 'HDS',
    clauseRef: 'HDS Activités 1–4 · Infra Physique, Virtuelle & Plateforme',
    title: 'Physical Datacenter, Virtualization & OS/Platform Hardening',
    requirement: 'Maintain ISO 27001-certified physical access controls, tenant hypervisor isolation, and hardened Linux/K8s/Proxmox layers.',
    operationalEvidence: 'Biometric tier-III EU colocation, KVM/Proxmox sVirt isolation, Cilium eBPF network policies & LUKS2 disk encryption.',
    crossMapping: 'ISO 27001 A.7 / A.8.9 · HIPAA §164.310 · ISO 27005 Cl. 8',
    owner: 'Infra & Platform Security',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T14:40:00Z',
  },
  {
    id: 'HDS-ACT-5-6',
    framework: 'HDS',
    clauseRef: 'HDS Activités 5–6 · Administration & Sauvegarde Externalisée',
    title: 'Health System Administration Traceability & Immutable External Backup',
    requirement: 'Enforce isolated administration of health platforms and encrypted, immutable, restorable off-site backups.',
    operationalEvidence: 'Veeam Hardened Linux Repo (immutable WORM) + 4-eyes PAM session recording & quarterly restore drill.',
    crossMapping: 'ISO 27001 A.8.13 · HIPAA §164.308(a)(7) · DORA Art. 12',
    owner: 'Backup & Ops Lead',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T12:20:00Z',
  },
  {
    id: 'HDS-CONTRACT',
    framework: 'HDS',
    clauseRef: 'HDS v2.0 · Clauses Contractuelles & Réversibilité',
    title: 'Client Contract SLA, Reversibility & Sub-Processor Auditability',
    requirement: 'Guarantee documented reversibility procedures, annual external audit rights, and healthcare breach notification SLAs.',
    operationalEvidence: 'Standard HDS v2.0 DPA & reversibility runbook under annual accreditation renewal audit review.',
    crossMapping: 'ISO 27001 A.5.20 · HIPAA §164.308(b) BAA · GDPR Art. 28',
    owner: 'Legal & Compliance Officer',
    status: 'IN_PROGRESS',
    lastVerifiedUtc: '2026-12-08T18:00:00Z',
  },

  // HIPAA (45 CFR Part 164)
  {
    id: 'HIPAA-308',
    framework: 'HIPAA',
    clauseRef: '45 CFR §164.308 · Administrative Safeguards',
    title: 'Security Management Process, Workforce Training & Contingency Plan',
    requirement: 'Conduct formal ePHI risk analysis, enforce workforce security awareness training, and test disaster recovery plans.',
    operationalEvidence: 'Annual ISO 27005/EBIOS ePHI risk analysis, active phishing/hygiene training tracker & tested DR failover.',
    crossMapping: 'ISO 27001 A.6.3 · ISO 27005 Cl. 8 · HDS Ex. 6.2',
    owner: 'HIPAA Security Officer',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T10:15:00Z',
  },
  {
    id: 'HIPAA-310',
    framework: 'HIPAA',
    clauseRef: '45 CFR §164.310 · Physical Safeguards',
    title: 'Facility Access Controls, Workstation Security & Media Disposal',
    requirement: 'Restrict physical access to ePHI systems, harden endpoints, and certify cryptographic media sanitization.',
    operationalEvidence: 'Hardware asset lifecycle tracker with TPM 2.0 attestation, EDR full-disk encryption & NIST 800-88 wipe logs.',
    crossMapping: 'ISO 27001 A.7.1–A.7.14 · HDS Activité 1 · LPM Physique',
    owner: 'Physical & Endpoint Sec',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-08T19:30:00Z',
  },
  {
    id: 'HIPAA-312',
    framework: 'HIPAA',
    clauseRef: '45 CFR §164.312 · Technical Safeguards (ePHI)',
    title: 'Unique User ID, Audit Controls, Integrity & Transmission Encryption',
    requirement: 'Enforce role-based ePHI access control, immutable audit trails, cryptographic integrity, and TLS 1.3+ transmission security.',
    operationalEvidence: 'mTLS 1.3 + ML-KEM-768 transit encryption, AES-256-GCM ePHI storage & real-time SIEM/QRadar audit logs.',
    crossMapping: 'ISO 27001 A.8.2/A.8.15/A.8.24 · HDS Ex. 7.5–7.6',
    owner: 'Platform Security Eng',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-10T02:15:00Z',
  },
  {
    id: 'HIPAA-400',
    framework: 'HIPAA',
    clauseRef: '45 CFR §164.400–414 · Breach Notification & BAA',
    title: '60-Day ePHI Breach Notification Readiness & Business Associate Agreements',
    requirement: 'Maintain automated incident classification, forensic evidence preservation, and signed BAAs with all ePHI sub-processors.',
    operationalEvidence: 'SOAR incident containment (MTTC < 65s), forensic chain-of-custody ledger & BAA register verified.',
    crossMapping: 'ISO 27001 A.5.26 · HDS Breach SLA · LPM Art. R.1332-41-10',
    owner: 'Privacy & Incident Lead',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T15:50:00Z',
  },

  // LPM (Loi de Programmation Militaire — OIV / ANSSI)
  {
    id: 'LPM-HOMOL',
    framework: 'LPM',
    clauseRef: 'LPM Art. L.1332-6-1 · Règles 1–3 (Homologation SIIV)',
    title: 'SIIV Cartography, Risk Analysis & Formal ANSSI Security Homologation',
    requirement: 'Declare Vital Importance Information Systems (SIIV), maintain up-to-date mapping, and renew security homologation.',
    operationalEvidence: 'SIIV asset topology & EBIOS-RM homologation dossier maintained with zero unmapped transit interfaces.',
    crossMapping: 'EBIOS-RM W1–W5 · ISO 27001 A.5.9 · ISO 27005 Cl. 7',
    owner: 'RSSI / Délégué OIV',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T11:00:00Z',
  },
  {
    id: 'LPM-ADMIN',
    framework: 'LPM',
    clauseRef: 'LPM Règles 4–6 · Cloisonnement & Administration Dédiée',
    title: 'Dedicated Out-of-Band Administration Network & Bastion Isolation',
    requirement: 'Physically or cryptographically isolate SIIV administration planes with dedicated hardened workstations and strong auth.',
    operationalEvidence: 'Air-gapped VLAN-9 management bastion, Stormshield/FortiGate admin ACLs & hardware-token PAM sessions.',
    crossMapping: 'ISO 27001 A.8.2/A.8.22 · HDS Activité 5 · NIS2 Art. 21',
    owner: 'NetSec & Bastion Team',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T16:25:00Z',
  },
  {
    id: 'LPM-PDIS',
    framework: 'LPM',
    clauseRef: 'LPM Art. L.1332-6-1 · Règle 9 (Sondes Qualifiées PDIS/PRIS)',
    title: 'ANSSI-Qualified Detection Probes (PDIS) & 6-Month Forensic Retention',
    requirement: 'Deploy qualified passive network/host detection probes across SIIV perimeters and retain tamper-proof logs.',
    operationalEvidence: 'Passive NDR/Suricata/Nozomi probes feeding SIEM + SLH-DSA WORM retention; 1 transit POP buffer tuning open.',
    crossMapping: 'ISO 27001 A.8.16 · HIPAA §164.312(b) · DORA Art. 10',
    owner: 'SOC / Detection Eng',
    status: 'IN_PROGRESS',
    lastVerifiedUtc: '2026-12-10T01:10:00Z',
  },
  {
    id: 'LPM-NOTIF',
    framework: 'LPM',
    clauseRef: 'LPM Art. R.1332-41-10 · Déclaration d’Incidents ANSSI',
    title: 'Mandatory Immediate ANSSI Incident Reporting & Crisis Cell Activation',
    requirement: 'Notify ANSSI without delay upon security incidents affecting SIIV availability, integrity, or confidentiality.',
    operationalEvidence: 'Automated ANSSI/CERT-FR notification templates, out-of-band crisis bridge & verified MTTC containment.',
    crossMapping: 'DORA Art. 19 · NIS2 Art. 23 · HIPAA §164.400',
    owner: 'Incident Commander / RSSI',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-09T19:05:00Z',
  },
  // EU GDPR
  {
    id: 'EU-GDPR-SCC-TIA',
    framework: 'EU_GDPR',
    clauseRef: 'GDPR Art. 25, 32, 33 & Art. 44–46 SCCs',
    title: 'EU Data Protection, 72h Breach Playbook & EU↔India SCC/TIA Safeguards',
    requirement: 'Maintain Art. 30 RoPA, 72h DPA breach notification workflow, and SCC + Transfer Impact Assessment with EU-pinned HSM keys.',
    operationalEvidence: 'EU-pinned Nitrokey NetHSM v2 / CrypTech Open-HSM HYOK custody + signed EU-India SCC Module 2/3 & TIA v2026.4.',
    crossMapping: 'NASSCOM-DSCI DPF · India DPDP Act 2023 · ISO/IEC 27701',
    owner: 'EU DPO & Privacy Engineering',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-20T09:15:00Z',
  },
  // EU AI Act
  {
    id: 'EU-AI-ACT-HITL',
    framework: 'EU_AI_ACT',
    clauseRef: 'EU AI Act Art. 9, 12, 14 & Art. 53',
    title: 'High-Risk AI Inventory, Human-in-the-Loop Override & CycloneDX AIBOM',
    requirement: 'Classify ML/AI models by risk tier, enforce Art. 14 human oversight for autonomous security actions, and preserve Art. 12 audit logs.',
    operationalEvidence: '14 AI models classified; four-eyes human override enforced on SOAR quarantine; 2 upstream model cards pending attestation.',
    crossMapping: 'NASSCOM Responsible AI Guidelines · ISO/IEC 42001 · EU CRA',
    owner: 'AI Governance Officer',
    status: 'IN_PROGRESS',
    lastVerifiedUtc: '2026-12-22T14:20:00Z',
  },
  // NASSCOM-DSCI (DSF / DPF / Responsible AI)
  {
    id: 'NASSCOM-DSCI-GOV',
    framework: 'NASSCOM_DSCI',
    clauseRef: 'DSCI DSF v2 · DPF 9 Principles · NASSCOM RAI',
    title: 'NASSCOM-DSCI 16-Discipline GCC Security, Privacy & Responsible GenAI Governance',
    requirement: 'Enforce DSCI DSF client-isolated VRF enclaves, DPF privacy controls, and NASSCOM Responsible AI non-training isolation across Indian IT/BPM & GCC hubs.',
    operationalEvidence: 'DSCI DSF v2 Level 4.6/5.0 maturity assessment · Zero client-data LLM training isolation · Multi-tenant VRF/VNI firewall enforcement.',
    crossMapping: 'EU NIS2 Art. 21 · EU DORA Ch. V · EU GDPR · EU AI Act',
    owner: 'India GCC CISO / NASSCOM Assurance Lead',
    status: 'COMPLIANT',
    lastVerifiedUtc: '2026-12-22T07:30:00Z',
  },
  // India DPDP Act 2023 & CERT-In 6h Directions
  {
    id: 'IN-DPDP-CERTIN-6H',
    framework: 'INDIA_DPDP_CERTIN',
    clauseRef: 'CERT-In 6h Mandate · DPDP Act Sec. 6–16 · RBI/SEBI CSCRF',
    title: 'CERT-In 6-Hour Reporting SLA, 180-Day India Log Retention & DPDP Consent Governance',
    requirement: 'Report mandated cyber incidents to CERT-In & RBI/SEBI within 6 hours, retain 180-day NPL-synced logs in India, and enforce DPDP Consent Manager workflows.',
    operationalEvidence: 'Automated 6h SOC auto-alert triage (42m drill avg) · Mumbai 180d WORM archive active · 8th Schedule DPDP notices finalizing.',
    crossMapping: 'EU DORA Art. 19 (4h) · EU NIS2 Art. 23 (24h) · EU GDPR Art. 33',
    owner: 'India SOC Lead, CERT-In PoC & India DPO',
    status: 'IN_PROGRESS',
    lastVerifiedUtc: '2026-12-23T08:00:00Z',
  },
];
