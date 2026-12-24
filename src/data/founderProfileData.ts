export interface CareerMilestone {
  id: string;
  organization: string;
  roleEn: string;
  roleFr: string;
  period: string;
  location: string;
  programmeScope?: string;
  sector: 'DEFENCE_GOV' | 'BANKING_FINANCE' | 'AEROSPACE_OT' | 'TELECOM_ENTERPRISE';
  highlightsEn: string[];
  highlightsFr: string[];
  technologies: string[];
}

export interface FounderCertification {
  year: string;
  title: string;
  locationOrBody: string;
  domain: 'SECURITY' | 'INFRASTRUCTURE';
  statusNote?: string;
}

export interface FounderEducation {
  year: string;
  degreeEn: string;
  degreeFr: string;
  detail: string;
}

export type DiligenceQaCategory =
  | 'CLEARANCE_DEFENCE'
  | 'CISO_GOVERNANCE'
  | 'SOC_THREAT_INTEL'
  | 'OT_ICS_SCADA'
  | 'PQC_SOVEREIGN'
  | 'IAM_PAM_CLOUD'
  | 'CREDENTIALS_TRANSPARENCY';

export interface FounderDiligenceQA {
  id: string;
  category: DiligenceQaCategory;
  audience: string;
  questionEn: string;
  questionFr: string;
  answerEn: string;
  answerFr: string;
  verifiedProofPoints: string[];
}

export const FOUNDER_PROFILE = {
  fullName: 'Uday Moorjani',
  company: 'Vimana Systems Ltd · AegisCore',
  headlineEn:
    'Chief Information Security Officer (CISO/vCISO) · PAM Architect · Senior Network, SOC & OT/ICS Security Architect',
  headlineFr:
    'RSSI / vCISO · Architecte PAM/IAM · Consultant Senior Réseaux, SOC & Architecte Cybersécurité OT/IT',
  address: '5 rue Camille Guérin, 51450 Bétheny, France',
  location: 'France · EU Mobility · Available Immediately',
  email: 'umoorjani.msv@gmail.com',
  phone: '+33 6 11 45 12 23',
  yearsExperience: '20+ Years',
  languages: [
    { name: 'French', level: 'Native' },
    { name: 'English', level: 'Native' },
    { name: 'Creole', level: 'Native / Bilingual' },
  ],
  summaryEn:
    'Cybersecurity executive and principal architect with 20+ years of progressive leadership across classified defence environments (Confidentiel Défense), national critical infrastructure (OIV/SIIV), Tier-1 financial institutions, aerospace, and EU judicial institutions. Cumulative programme oversight exceeds EUR 200M–300M+, including a EUR 14M zero-downtime SWIFT modernisation across four countries at BNP Paribas, a EUR 67M dual-use OT/ICS programme at Capgemini, an -85% SOC incident reduction leading 40+ engineers at Orange Cyberdefense, and appointment as sole national cybersecurity authority (vCISO) reporting directly to the Governor of Sint Maarten.',
  summaryFr:
    'Dirigeant cybersécurité (RSSI / vCISO) et architecte principal cumulant plus de 20 ans d’expérience sur des environnements classifiés Défense (Confidentiel Défense), infrastructures critiques (OIV/SIIV), banques Tier-1, aérospatial et institutions européennes. Plus de 200M–300M€ de programmes supervisés, incluant 14M€ en pleine autorité budgétaire chez BNP Paribas (zéro coupure SWIFT sur 4 pays), 67M€ OT/ICS chez Capgemini, -85 % d’incidents SOC avec 40+ ingénieurs chez Orange Cyberdefense, et mandat d’autorité nationale unique cybersécurité (vCISO) rattachée directement au Gouverneur de Sint Maarten.',
  clearanceAndDefence: {
    clearanceLevel: 'Confidentiel Défense (France) — operated in LPM/OIV classified environments',
    clearanceLevelFr: 'Confidentiel Défense (France) — interventions en environnements classifiés LPM/OIV',
    classifiedEnvironments: [
      'TDF — Télédiffusion de France (LPM/OIV classified national broadcast infrastructure)',
      'Airbus (classified aerospace programme, Toulouse)',
      'BNP Paribas BP2I (LPM/SIIV-regulated SWIFT infrastructure across 4 countries)',
      'French Ministry of Justice (Defence-Confidential privileged identity governance)',
      'Government of Sint Maarten (sole sovereign national cybersecurity authority)',
    ],
    militaryFormation:
      'Military College / Military School Diploma (Victoria, Canada, 1999) — security doctrine, operational discipline, national defence culture',
    euInstitutional:
      'Court of Justice of the European Union (CJEU, Luxembourg) — EUR 20–30M multi-datacenter 2×100 Gbps Leaf-Spine & VMware NSX-T',
    habilitationNote:
      'Formal clearance verification process available upon request per standard sponsor-to-sponsor procedures (IGI 1300 / DRSD / DGSI).',
    executiveTransparencyNote:
      'Candid scope note: large-scale direct team leadership has been concentrated (40+ engineers in a dedicated Banking/Insurance SOC) rather than spanning a multi-region global org—paired with proven multi-country governance across 4 sovereign countries (BNP Paribas) and 5 continents (VINCI, 185,000 users). CISSP and ISO 27001 Lead Implementer certifications (2024) are scheduled for renewal.',
  },
  resumes: [
    {
      id: 'cv-ciso-en-v3',
      labelEn: 'CISO / vCISO Executive Resume (EN · V3)',
      labelFr: 'CV Exécutif CISO / vCISO (EN · V3)',
      href: '/assets/aistudio/CV-Uday-MOORJANI-CISO-ATS-EN-v3.pdf',
      filename: 'CV-Uday-MOORJANI-CISO-ATS-EN-v3.pdf',
      meta: 'English · 5 pages · Defence & Sovereign CISO',
    },
    {
      id: 'cv-pam-en-v3',
      labelEn: 'PAM Architect Resume (EN · V3)',
      labelFr: 'CV Architecte PAM/IAM (EN · V3)',
      href: '/assets/aistudio/CV-Uday-MOORJANI-PAM-Architect-EN_V3_35bdf099.pdf',
      filename: 'CV-Uday-MOORJANI-PAM-Architect-EN_V3.pdf',
      meta: 'English · 3 pages · IAM/PAM Strategy',
    },
    {
      id: 'cv-rssi-fr-v2',
      labelEn: 'vCISO / RSSI Executive Resume (FR · V2)',
      labelFr: 'CV RSSI / vCISO Exécutif (FR · V2)',
      href: '/assets/aistudio/CV-Uday-MOORJANI-RSSI-ATS-FR-v2.pdf',
      filename: 'CV-Uday-MOORJANI-RSSI-ATS-FR-v2.pdf',
      meta: 'Français · Défense & OIV',
    },
    {
      id: 'cv-netsec-fr-v29',
      labelEn: 'Senior Network & SOC Consultant (FR · V2.9)',
      labelFr: 'CV Consultant Senior Réseaux & SOC (FR · V2.9)',
      href: '/assets/aistudio/CV-Uday-MOORJANI-Senior-Network-Security-Engineer-2026-FR_V2.9_40dfe7e8.pdf',
      filename: 'CV-Uday-MOORJANI-Senior-Network-Security-Engineer-2026-FR_V2.9.pdf',
      meta: 'Français · 4 pages · Réseaux & SOC',
    },
    {
      id: 'cv-ot-it-fr-v5',
      labelEn: 'Expert OT/IT Cybersecurity Architect (FR · V5)',
      labelFr: 'CV Architecte Cybersécurité OT/IT (FR · V5)',
      href: '/assets/aistudio/CV-Uday-MOORJANI-Architecte-Cybersecurite-OT-IT-FR_V5.pdf',
      filename: 'CV-Uday-MOORJANI-Architecte-Cybersecurite-OT-IT-FR_V5.pdf',
      meta: 'Français · IEC 62443 / SCADA',
    },
  ],
  keyProofMetrics: [
    {
      value: '€300M+',
      labelEn: 'Cumulative programme oversight & budget authority (VINCI €100M, Capgemini €67M, Vimana €34M+, CJEU €20–30M, BNP €14M)',
      labelFr: 'Programmes & budgets supervisés cumulés (VINCI 100M€, Capgemini 67M€, Vimana 34M€+, CJUE 20–30M€, BNP 14M€)',
    },
    {
      value: '-85%',
      labelEn: 'SOC incident reduction (250–450 → 20–50/mo in <6 mo) leading 40+ engineers across 5,000+ devices',
      labelFr: 'Réduction des incidents SOC (250–450 → 20–50/mois en <6 mois) avec 40+ ingénieurs sur 5 000+ équipements',
    },
    {
      value: '0 ms',
      labelEn: 'SWIFT downtime modernising 234 Cisco Nexus core switches across 4 countries (SLA 99.99%, BNP €14M)',
      labelFr: 'Coupure SWIFT lors de la modernisation de 234 switchs Cisco Nexus sur 4 pays (SLA 99,99 %, BNP 14M€)',
    },
    {
      value: '185,000',
      labelEn: 'Users covered in 5-continent enterprise IAM/PAM & NSX architecture (VINCI €100M programme)',
      labelFr: 'Utilisateurs couverts sur 5 continents en architecture IAM/PAM & NSX (programme VINCI 100M€)',
    },
  ],
};

export const FOUNDER_CERTIFICATIONS: FounderCertification[] = [
  {
    year: '2025',
    title: 'ANSSI Regulations — Critical Infrastructure & National Cyber Compliance',
    locationOrBody: 'Paris',
    domain: 'SECURITY',
  },
  {
    year: '2025',
    title: 'OpenBSD Advanced Implementation',
    locationOrBody: 'Luxembourg',
    domain: 'INFRASTRUCTURE',
  },
  {
    year: '2024',
    title: 'CISSP — Certified Information Systems Security Professional',
    locationOrBody: 'La Défense',
    domain: 'SECURITY',
    statusNote: 'Scheduled for renewal (disclosed on CISO CV)',
  },
  {
    year: '2024',
    title: 'ISO 27001 Lead Implementer',
    locationOrBody: 'La Défense',
    domain: 'SECURITY',
    statusNote: 'Scheduled for renewal (disclosed on CISO CV)',
  },
  {
    year: '2022',
    title: 'Nozomi Certified Network Engineer — OT/ICS/SCADA',
    locationOrBody: 'La Défense',
    domain: 'INFRASTRUCTURE',
  },
  {
    year: '2017',
    title: 'Check Point R72/R80 — Administration & Troubleshooting',
    locationOrBody: 'La Défense',
    domain: 'INFRASTRUCTURE',
  },
  {
    year: '2015',
    title: 'HPE Converged Systems — Moonshot, SDS & Networking',
    locationOrBody: 'Houston, Texas',
    domain: 'INFRASTRUCTURE',
  },
  {
    year: '2008',
    title: 'NetApp NAS/SAN — Administration & Support',
    locationOrBody: 'Montréal, Canada',
    domain: 'INFRASTRUCTURE',
  },
  {
    year: '2007',
    title: 'IBM Tivoli Netcool & SAN Technologies',
    locationOrBody: 'Noisy-le-Grand',
    domain: 'INFRASTRUCTURE',
  },
];

export const FOUNDER_EDUCATION: FounderEducation[] = [
  {
    year: '2008',
    degreeEn: 'Master’s Degree in Finance',
    degreeFr: 'Master en Finance',
    detail: 'Specialisation in Telecoms, Media & Technology Project Financing',
  },
  {
    year: '2005',
    degreeEn: 'Bachelor’s Degree in Computer Science',
    degreeFr: 'Licence en Informatique',
    detail: 'Specialisation in Telecommunications · Mumbai, India',
  },
  {
    year: '1999',
    degreeEn: 'Military School / Military College Diploma',
    degreeFr: 'Diplôme d’École Militaire',
    detail: 'Victoria, Canada · Security doctrine, operational discipline & national defence culture',
  },
];

export const FOUNDER_CAREER_TIMELINE: CareerMilestone[] = [
  {
    id: 'vimana',
    organization: 'VIMANA SYSTEMS Ltd',
    roleEn: 'vCISO, Strategic Security Advisor & Principal PAM/PQC Architect',
    roleFr: 'vCISO, Conseiller Stratégique Sécurité & Architecte Principal PAM/PQC',
    period: 'Sept 2023 → Present',
    location: 'France & EU',
    programmeScope: 'EUR 34M+ aggregate client portfolio',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'External vCISO to classified OIV defence clients: IS governance, EBIOS-RM risk management, ANSSI/LPM compliance, and COMEX-ready investment roadmaps across a EUR 34M+ aggregate portfolio.',
      'Pioneered NIST FIPS 203/204/205 Post-Quantum Cryptography (ML-KEM, ML-DSA, SLH-DSA) and sovereign Zero Trust architectures for European central bank, Luxembourg government, and classified OIV environments.',
      'Built an HSM-as-a-Service (Open-Source HSM (Nitrokey NetHSM / CrypTech)) for Post-Quantum transactional contract signatures in project finance, an OT/IT SOC with a protocol-rupture OT↔IT gateway, and a Post-Quantum enterprise messenger for cleared personnel.',
      'Deployed sovereign open-source SOC stacks (Wazuh, ELK, OpenCTI, MISP, TheHive, Suricata, OpenBSD PF, Proxmox, OpenStack) delivering ANSSI-grade detection without proprietary lock-in.',
    ],
    highlightsFr: [
      'vCISO externe auprès de clients Défense OIV classifiés : gouvernance SSI, analyses EBIOS-RM, conformité ANSSI/LPM et feuilles de route COMEX sur un portefeuille agrégé de 34M€+.',
      'Déploiement pionnier de la cryptographie post-quantique NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) et Zero Trust souverain (banque centrale européenne, gouvernement luxembourgeois, OIV).',
      'Conception d’un HSM-as-a-Service (Open-Source HSM (Nitrokey NetHSM / CrypTech)) pour signatures PQC de contrats en financement de projets, d’un SOC OT/IT avec passerelle à rupture protocolaire et d’une messagerie PQC pour personnel habilité.',
      'Déploiement de piles SOC souveraines open-source (Wazuh, ELK, OpenCTI, MISP, TheHive, Suricata, OpenBSD PF, Proxmox, OpenStack) sans dépendance propriétaire.',
    ],
    technologies: ['FIPS 203/204/205 PQC', 'Open-Source HSM (Nitrokey NetHSM / CrypTech)', 'OpenBSD PF', 'Zero Trust', 'OpenCTI', 'Wazuh/ELK', 'OpenStack', 'CyberArk'],
  },
  {
    id: 'hexagone',
    organization: 'ÉCOLE HEXAGONE (via Vimana Systems Ltd)',
    roleEn: 'Professor of Cybersecurity — Defence in Depth, PAM/Zero Trust & DevSecOps',
    roleFr: 'Professeur / Formateur Cybersécurité — Défense en Profondeur, PAM/Zero Trust & DevSecOps',
    period: 'May 2025 → Oct 2025',
    location: 'Versailles, France',
    programmeScope: 'Bachelor & Master engineering curricula',
    sector: 'TELECOM_ENTERPRISE',
    highlightsEn: [
      'Designed and delivered advanced Bachelor & Master curricula on Defence in Depth, Zero Trust, ZTNA, PAM principles, OPNsense, and state-sponsored cyber threat actors.',
      'Led hands-on DevSecOps training covering secrets management (Vault), Kubernetes, Terraform, Ansible, Prometheus/Grafana/Loki, and secure CI/CD pipelines; supervised student internship building an open-source OT/IT gateway.',
    ],
    highlightsFr: [
      'Conception et enseignement de cursus Bachelor & Master : Défense en Profondeur, Zero Trust, ZTNA, PAM, OPNsense et acteurs étatiques / menaces APT.',
      'Travaux pratiques DevSecOps : gestion de secrets (Vault), Kubernetes, Terraform, Ansible, observabilité et CI/CD sécurisé ; encadrement d’un projet de passerelle OT/IT open-source.',
    ],
    technologies: ['Zero Trust', 'ZTNA', 'OPNsense', 'Vault', 'Kubernetes', 'Terraform', 'Ansible', 'GitLab CE'],
  },
  {
    id: 'tdf',
    organization: 'TDF — Télédiffusion de France (OIV Classified)',
    roleEn: 'Cybersecurity Consultant — Classified National Defence OIV Infrastructure',
    roleFr: 'Consultant Cybersécurité — Infrastructure Critique OIV Défense (LPM)',
    period: 'Jan 2023 → Jul 2023',
    location: 'Romainville, France',
    programmeScope: 'EUR 2M post-M&A budget',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Led security operations for LPM-classified national broadcast infrastructure: sovereign SOC deployment (Wazuh, TheHive, OPNsense), CERT-FR/CERT-EU coordination, ANSSI C&A compliance reporting, and classified systems hardening.',
      'Delivered privileged access risk analysis (EBIOS-RM) and maximum operational security impact under tight post-M&A budget constraints.',
    ],
    highlightsFr: [
      'Pilotage des opérations sécurité sur infrastructure nationale classifiée LPM : SOC souverain (Wazuh, TheHive, OPNsense), coordination CERT-FR/CERT-EU, conformité C&A ANSSI et durcissement.',
      'Analyses de risques accès privilégiés (EBIOS-RM) et maintien en conditions de sécurité sous forte contrainte budgétaire post-M&A (2M€).',
    ],
    technologies: ['LPM', 'ANSSI', 'Classified Systems', 'CERT-FR/EU', 'EBIOS-RM', 'Stormshield', 'TheHive', 'OpenStack'],
  },
  {
    id: 'airliquide',
    organization: 'AIR LIQUIDE (via Capgemini)',
    roleEn: 'Enterprise Security Architect — Dual-Use OT/ICS & SCADA Security',
    roleFr: 'Enterprise Architect — Sécurité Industrielle OT/ICS & SCADA',
    period: 'Sept 2022 → Dec 2022',
    location: 'Issy-les-Moulineaux, France',
    programmeScope: 'EUR 67M global OT/ICS security programme',
    sector: 'AEROSPACE_OT',
    highlightsEn: [
      'Architected and led Nozomi Networks IDS/OT deployment across a EUR 67M dual-use OT/ICS programme: SCADA asset cartography, Modbus/DNP3/IEC 61850 industrial anomaly detection, and OT privileged account discovery.',
      'Designed IEC 62443 zone and conduit architecture, IT/OT identity segmentation, Common Criteria alignment, and structured knowledge transfer to industrial teams.',
    ],
    highlightsFr: [
      'Architecture et déploiement Nozomi Networks IDS/OT sur un programme OT/ICS mondial de 67M€ : cartographie SCADA, détection d’anomalies Modbus/DNP3/IEC 61850 et découverte des comptes privilégiés OT.',
      'Conception des zones et conduits IEC 62443, segmentation identitaire IT/OT, Critères Communs et transfert de compétences aux équipes industrielles.',
    ],
    technologies: ['Nozomi Networks', 'IEC 62443', 'Modbus/DNP3/IEC 61850', 'OT/ICS/SCADA', 'Palo Alto', 'Fortinet'],
  },
  {
    id: 'airbus',
    organization: 'AIRBUS (via Capgemini)',
    roleEn: 'IAM/PAM Security Manager — Classified Aerospace Sector',
    roleFr: 'Responsable Sécurité IAM/PAM — Secteur Aérospatial Classifié',
    period: 'Mar 2022 → Sept 2022',
    location: 'Toulouse, France',
    programmeScope: 'Classified aerospace industrial scope',
    sector: 'AEROSPACE_OT',
    highlightsEn: [
      'End-to-end ownership of IAM/PAM, MFA, SSO, and PKI certificate lifecycle security projects across classified IT and aerospace industrial environments.',
      'Led OT/IT risk assessments and board-level coordination across Airbus DSI, industrial teams, and Capgemini IAM Bundle engineers.',
    ],
    highlightsFr: [
      'Pilotage de bout en bout des projets IAM/PAM, MFA, SSO et cycle de vie PKI sur environnements IT et industriels aérospatiaux classifiés.',
      'Analyses de risques OT/IT et coordination DSI Airbus, métiers industriels et équipes IAM Capgemini.',
    ],
    technologies: ['IAM / PAM', 'MFA', 'SSO', 'PKI Lifecycle', 'Classified Aerospace Security'],
  },
  {
    id: 'cjeu',
    organization: 'Court of Justice of the European Union (CJEU)',
    roleEn: 'Network & Security Architect — Multi-Datacenter Micro-Segmentation',
    roleFr: 'Architecte Réseaux & Sécurité — Micro-Segmentation Multi-Datacenter (UE)',
    period: 'Oct 2021 → Jan 2022',
    location: 'Luxembourg',
    programmeScope: 'EUR 20–30M Central Bank co-financed',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Designed sovereign multi-datacenter VMware NSX-T (VXLAN/GENEVE) micro-segmentation and 2×100 Gbps Leaf-Spine WAN for the EU’s supreme judicial institution.',
      'Integrated identity-aware privileged access controls across Palo Alto, Check Point, and F5 BIG-IP WAF.',
    ],
    highlightsFr: [
      'Conception de l’architecture souveraine multi-datacenter VMware NSX-T (VXLAN/GENEVE) et cœur WAN 2×100 Gbps Leaf-Spine (co-financé 20–30M€).',
      'Intégration des contrôles granulaires identitaires sur Palo Alto, Check Point et F5 WAF.',
    ],
    technologies: ['VMware NSX-T', 'VXLAN/GENEVE', '2×100G Leaf-Spine', 'Palo Alto', 'Check Point', 'F5 WAF', 'BGP'],
  },
  {
    id: 'loomis',
    organization: 'LOOMIS SASU',
    roleEn: 'Interim National Head of Security — Banking Cash Infrastructure',
    roleFr: 'Responsable Sécurité National (Intérim) — Opérations Bancaires Critiques',
    period: 'May 2021 → Sept 2021',
    location: 'France (National)',
    programmeScope: 'EUR 10M national scope',
    sector: 'BANKING_FINANCE',
    highlightsEn: [
      'Interim Head of Security for national banking cash infrastructure: IS security policy, regulatory compliance, Azure Synapse security architecture, and FreeIPA/Keycloak PAM governance.',
      'Secured SWIFT/SEPA flows with VMware NSX & FortiGate and engineered an open-source SSH/SFTP MFT solution eliminating proprietary licensing costs while preserving security posture.',
    ],
    highlightsFr: [
      'Responsable sécurité national par intérim (périmètre 10M€) : politique SSI, conformité, architecture sécurité Azure Synapse et gouvernance IAM/PAM FreeIPA/Keycloak.',
      'Sécurisation des flux SWIFT/SEPA (VMware NSX, FortiGate) et ingénierie d’un MFT open-source SSH/SFTP supprimant les coûts de licences propriétaires.',
    ],
    technologies: ['SWIFT', 'SEPA', 'Azure Synapse', 'FreeIPA', 'Keycloak', 'VMware NSX', 'Open-Source MFT'],
  },
  {
    id: 'minjustice',
    organization: 'French Ministry of Justice',
    roleEn: 'IAM/PAM Project Manager — Classified Government Sector',
    roleFr: 'Chef de Projet Sécurité IAM/PAM — Ministère de la Justice',
    period: 'Oct 2020 → Dec 2020',
    location: 'Paris, France',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Directed privileged identity lifecycle governance, PAM solution evaluation, Active Directory hardening, and field-agent change management for Defence-Confidential systems.',
    ],
    highlightsFr: [
      'Pilotage de la gouvernance des identités privilégiées (PAM), durcissement Active Directory et conduite du changement en environnement Confidentiel Défense.',
    ],
    technologies: ['PAM Governance', 'Active Directory Hardening', 'Defence-Confidential Systems'],
  },
  {
    id: 'xtreme',
    organization: 'XTREME SAS',
    roleEn: 'Security Architect — Sovereign PAM, LPM SIIV & IBM QRadar SIEM Trainer',
    roleFr: 'Architecte Sécurité — PAM Souverain, LPM SIIV & Formateur IBM QRadar',
    period: 'Mar 2019 → Jan 2020',
    location: 'Paris, France',
    sector: 'BANKING_FINANCE',
    highlightsEn: [
      'Designed an open-source PAM architecture as a sovereign CyberArk alternative for military requirements alongside LPM SIIV Rule 16 NSX-T micro-segmentation.',
      'Delivered IBM QRadar SIEM training for Natixis, EDF, and Orange Cyberdéfense.',
    ],
    highlightsFr: [
      'Conception d’une solution PAM open-source alternative à CyberArk pour exigences militaires et micro-segmentation LPM SIIV (règle 16).',
      'Formateur SIEM IBM QRadar auprès de Natixis, EDF et Orange Cyberdéfense.',
    ],
    technologies: ['Open-Source PAM', 'VMware NSX-T', 'LPM SIIV', 'IBM QRadar', 'OpenStack', 'FreeBSD'],
  },
  {
    id: 'bnpparibas',
    organization: 'BNP PARIBAS BP2I / Orange Cyberdefense Dedicated SOC',
    roleEn: 'LPM/SIIV Security PM (EUR 14M Full Budget) & Banking SOC Lead (40+ Engineers)',
    roleFr: 'Chef de Projet LPM/SIIV (14M€ Autorité Totale) & Lead SOC Bancaire (40+ Ingénieurs)',
    period: 'Dec 2017 → Mar 2019',
    location: 'Paris, France (FR · LU · BE · EU)',
    programmeScope: 'EUR 14M full budget authority + EUR 20M+ dedicated SOC contract',
    sector: 'BANKING_FINANCE',
    highlightsEn: [
      'Historic first in BNP Paribas group: full budget authority over EUR 14M programme modernising 234 Cisco Nexus core switches across 4 sovereign countries with zero SWIFT downtime (SLA 99.99%) and VMware NSX-T Zero Trust (LPM SIIV Rules 16/17).',
      'Led 40+ engineer dedicated Banking/Insurance SOC (Orange Cyberdefense, EUR 20M+ contract, 5,000+ security devices): reduced monthly incidents by -85% (from 250–450 to 20–50) in under 6 months.',
      'Deployed OpenCTI threat intelligence platform with custom SBOM/ITIL integration, MISP, TheHive, and Cortex across 5,000+ devices—creating the blueprint for later defence & OIV deployments.',
    ],
    highlightsFr: [
      'Première historique au sein du groupe BNP Paribas : pleine autorité budgétaire sur 14M€ pour moderniser 234 switchs Cisco Nexus sur 4 pays sans aucune coupure SWIFT (SLA 99,99 %) et micro-segmentation NSX-T LPM SIIV.',
      'Direction d’un SOC Banque/Assurance dédié de 40+ ingénieurs (Orange Cyberdefense, contrat 20M€+, 5 000+ équipements) : réduction de -85 % des incidents mensuels (250–450 → 20–50) en moins de 6 mois.',
      'Déploiement d’une plateforme Threat Intel OpenCTI (intégration SBOM/ITIL), MISP, TheHive et Cortex sur 5 000+ équipements.',
    ],
    technologies: ['EUR 14M LPM/SIIV', '234× Cisco Nexus (0ms SWIFT)', '40+ Eng SOC (-85% Inc.)', 'OpenCTI/MISP/TheHive', 'VMware NSX-T'],
  },
  {
    id: 'sintmaarten',
    organization: 'Government of Sint Maarten',
    roleEn: 'National CISO / vCISO — Sole National Cybersecurity Authority',
    roleFr: 'RSSI National / vCISO — Autorité Nationale Unique de Cybersécurité',
    period: 'Jun 2017 → Sept 2017',
    location: 'Sint Maarten, Caribbean',
    programmeScope: 'Under USD 5M · Direct Governor reporting',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Appointed sole national cybersecurity authority reporting directly to the Governor on risk posture, investment priorities, and national incident readiness.',
      'Defined national ISO 27001 strategy and secured critical sovereign infrastructure—power grid (SCADA), central bank, and international airport—via EBIOS-RM, segmentation, and BCP under USD 5M.',
    ],
    highlightsFr: [
      'Nommé autorité nationale unique de cybersécurité avec rattachement direct au Gouverneur (stratégie, arbitrages d’investissement et préparation de crise).',
      'Refonte ISO 27001 et sécurisation des actifs souverains critiques — réseau électrique (SCADA), banque centrale et aéroport international — sous contrainte < 5M USD.',
    ],
    technologies: ['National CISO', 'Direct Governor Reporting', 'ISO 27001', 'EBIOS-RM', 'Power Grid SCADA', 'Central Bank & Airport'],
  },
  {
    id: 'vinci',
    organization: 'VINCI CONSTRUCTION SI',
    roleEn: 'Enterprise Security & IAM/PAM Architect (185,000 Users, 5 Continents)',
    roleFr: 'Architecte Sécurité Entreprise & IAM/PAM (185 000 Utilisateurs, 5 Continents)',
    period: 'Nov 2016 → May 2017',
    location: 'Paris, France (5 Continents)',
    programmeScope: 'EUR 100M enterprise security programme',
    sector: 'TELECOM_ENTERPRISE',
    highlightsEn: [
      'Designed and governed a EUR 100M enterprise security architecture programme covering 185,000 users across 5 continents: VMware NSX micro-segmentation, FreeIPA, Keycloak, Cisco Nexus 7000, F5 BIG-IP, Active Directory, and ISMS.',
    ],
    highlightsFr: [
      'Conception et gouvernance d’un programme sécurité entreprise de 100M€ couvrant 185 000 utilisateurs sur 5 continents : VMware NSX, FreeIPA, Keycloak, Cisco Nexus 7000, F5 BIG-IP et SMSI.',
    ],
    technologies: ['EUR 100M Programme', '185K Users / 5 Continents', 'VMware NSX', 'FreeIPA', 'Keycloak', 'Cisco Nexus 7000'],
  },
  {
    id: 'telecom-foundation',
    organization: 'JCDecaux · Digicel · Collectivity of Saint-Martin · Canal+ Telecom',
    roleEn: 'Cloud Security PM, Delegated Infrastructure CIO & GCN-1 Subsea Systems Engineer',
    roleFr: 'Chef de Projet Cloud, DSI Infrastructure Délégué & Ingénieur Systèmes Câble Sous-Marin GCN-1',
    period: 'Mar 2006 → Mar 2020',
    location: 'France, Caribbean & Réunion Island',
    programmeScope: 'Collectivity of Saint-Martin < EUR 3M incl. datacenter',
    sector: 'TELECOM_ENTERPRISE',
    highlightsEn: [
      'JCDecaux (2020): AWS & VMware security architecture, AWS IAM, Zscaler, Suricata IDS, and IoT/OT GDPR/NIS2 data governance.',
      'Digicel FWI (2016): Cloud IAM governance (ISO 27001/ITILv3, CloudStack, AlienVault, Splunk) for public sector and Army cloud services.',
      'Collectivity of Saint-Martin (2012–2015, < EUR 3M): Delegated Infrastructure CIO — datacenter construction, 10 GbE BGP/MPLS backbone, Smart Grid & IoT OT/SCADA protocol-break security.',
      'Canal+ Telecom (2006–2011): Supervised Global Caribbean Network (GCN-1) submarine cable network, 200+ RHEL/Ubuntu/Debian servers, Alcatel-Lucent DWDM, IBM Tivoli Netcool, Centreon/Nagios, RADIUS, and payment security.',
    ],
    highlightsFr: [
      'JCDecaux (2020) : Architecture sécurité Cloud AWS & VMware, IAM, Zscaler, Suricata IDS et gouvernance IoT/OT.',
      'Digicel (2016) : Gouvernance Cloud IAM ISO 27001 pour le secteur public et l’Armée (CloudStack, Splunk, AlienVault).',
      'Collectivité de Saint-Martin (2012–2015, < 3M€) : DSI Infrastructure délégué — construction datacenter, backbone BGP/MPLS 10 GbE et sécurité OT/SCADA Smart Grid.',
      'Canal+ Telecom (2006–2011) : Supervision du réseau de câbles sous-marins Global Caribbean Network (GCN-1), 200+ serveurs Linux, DWDM Alcatel-Lucent, IBM Tivoli Netcool, RADIUS et sécurité paiements.',
    ],
    technologies: ['GCN-1 Subsea Cable', 'AWS IAM & VMware', 'BGP/MPLS 10GbE', 'OT/SCADA Smart Grid', '200+ Linux Servers'],
  },
];

export const FOUNDER_DILIGENCE_QA: FounderDiligenceQA[] = [
  {
    id: 'qa-clearance-defence',
    category: 'CLEARANCE_DEFENCE',
    audience: 'Defence Ministries · DGA · OIV · Prime Contractors',
    questionEn: 'What security clearance and classified defence experience does the founder hold?',
    questionFr: 'Quelle habilitation de sécurité et quelle expérience en environnement classifié Défense détient le fondateur ?',
    answerEn:
      'Uday Moorjani holds Confidentiel Défense (France) background and has operated across multiple LPM/OIV classified environments: TDF (classified national broadcast telecom under LPM/ANSSI), Airbus (classified aerospace programme in Toulouse), BNP Paribas BP2I (LPM/SIIV-regulated SWIFT banking infrastructure), the French Ministry of Justice (Defence-Confidential IAM/PAM), and the Government of Sint Maarten (sovereign national security authority). He is military-educated (Military College Diploma, Victoria, Canada, 1999). Formal sponsor-to-sponsor clearance verification (IGI 1300 / RFV) is available upon request per standard procedures.',
    answerFr:
      'Uday Moorjani dispose d’un parcours en environnement Confidentiel Défense (France) avec des interventions vérifiées sur infrastructures classifiées LPM/OIV : TDF (infrastructure nationale de diffusion classifiée Défense), Airbus (programme aérospatial classifié à Toulouse), BNP Paribas BP2I (infrastructure SWIFT régulée LPM/SIIV), Ministère de la Justice (IAM/PAM Confidentiel Défense) et Gouvernement de Sint Maarten (autorité nationale de cybersécurité). Formé en École Militaire (Victoria, Canada, 1999). Une vérification formelle d’habilitation (IGI 1300 / RFV) est disponible sur demande selon les procédures réglementaires.',
    verifiedProofPoints: [
      'Confidentiel Défense (France) · LPM/OIV classified track record',
      'TDF · Airbus · BNP Paribas SIIV · French Ministry of Justice · CJEU',
      'Military College Diploma (Victoria, Canada, 1999)',
    ],
  },
  {
    id: 'qa-ciso-board',
    category: 'CISO_GOVERNANCE',
    audience: 'Boards · Governors · COMEX · Institutional Investors',
    questionEn: 'Has the founder held full CISO accountability and multi-million-euro budget authority?',
    questionFr: 'Le fondateur a-t-il exercé une pleine responsabilité RSSI/CISO et une autorité budgétaire multi-millions ?',
    answerEn:
      'Yes. Cumulative programme oversight exceeds EUR 200M–300M+ across Defence, Banking, Aerospace, Energy, and Government. He served as sole national cybersecurity authority (vCISO) for the Government of Sint Maarten—reporting directly to the Governor under a < USD 5M budget to secure the power grid, central bank, and international airport. At BNP Paribas BP2I, he achieved a historic group first by holding full budget authority over a EUR 14M LPM/SIIV infrastructure programme across four sovereign countries (France, Luxembourg, Belgium, EU), coordinating COMEX, DSI, and national regulators simultaneously. Today at Vimana Systems he advises classified OIV defence clients across an aggregate EUR 34M+ portfolio.',
    answerFr:
      'Oui. La supervision cumulée dépasse 200M–300M€ en Défense, Banque, Aérospatial, Énergie et Secteur Public. Il a exercé comme autorité nationale unique de cybersécurité (vCISO) pour le Gouvernement de Sint Maarten, rattaché directement au Gouverneur (< 5M USD) pour sécuriser réseau électrique, banque centrale et aéroport. Chez BNP Paribas BP2I, il a obtenu une première historique en pleine autorité budgétaire sur un programme LPM/SIIV de 14M€ sur 4 pays (France, Luxembourg, Belgique, UE) avec pilotage COMEX/COPIL. Via Vimana Systems, il conseille des clients OIV Défense sur un portefeuille agrégé de 34M€+.',
    verifiedProofPoints: [
      'EUR 200M–300M+ cumulative programme oversight',
      'Sole national CISO reporting directly to the Governor (Sint Maarten)',
      'EUR 14M full budget authority (BNP Paribas historic first) · EUR 34M+ Vimana portfolio',
    ],
  },
  {
    id: 'qa-soc-transformation',
    category: 'SOC_THREAT_INTEL',
    audience: 'SOC Directors · MSSPs · Banking & Insurance CISOs',
    questionEn: 'What measurable SOC transformation and threat-intelligence outcomes have been delivered?',
    questionFr: 'Quels résultats mesurables de transformation SOC et de Threat Intelligence ont été livrés ?',
    answerEn:
      'Leading a 40+ engineer dedicated Banking/Insurance SOC at Orange Cyberdefense for BNP Paribas (EUR 20M+ contract spanning 5,000+ security devices), Uday Moorjani reduced monthly security incidents by -85%—from 250–450 down to 20–50—in under six months through complete SOC process redesign, Tier-1/Tier-2 restructuring, and triage automation. He also deployed a sovereign OpenCTI threat intelligence platform with custom SBOM/ITIL integration alongside MISP, TheHive, and Cortex across those 5,000+ devices, establishing the blueprint later reused for classified OIV and defence deployments.',
    answerFr:
      'À la tête d’un SOC Banque/Assurance dédié de 40+ ingénieurs (Orange Cyberdefense pour BNP Paribas, contrat 20M€+, 5 000+ équipements), Uday Moorjani a réduit de -85 % les incidents mensuels (de 250–450 à 20–50) en moins de 6 mois grâce à la refonte complète des processus SOC, l’automatisation du triage et la restructuration N1/N2. Il y a déployé une plateforme Threat Intel souveraine OpenCTI (intégration SBOM/ITIL), MISP, TheHive et Cortex, devenue le modèle de référence pour ses déploiements Défense et OIV.',
    verifiedProofPoints: [
      '-85% monthly SOC incident reduction in < 6 months (250–450 → 20–50)',
      '40+ SOC engineers led · EUR 20M+ contract · 5,000+ security devices',
      'OpenCTI (SBOM/ITIL) · MISP · TheHive · Cortex · Wazuh · ELK · Suricata',
    ],
  },
  {
    id: 'qa-swift-zero-downtime',
    category: 'CISO_GOVERNANCE',
    audience: 'DORA Banking Committees · Clearing Houses · Central Banks',
    questionEn: 'How has zero-downtime resilience been proven on live financial clearing (SWIFT/SEPA) networks?',
    questionFr: 'Comment la résilience sans coupure a-t-elle été démontrée sur des réseaux financiers critiques (SWIFT/SEPA) ?',
    answerEn:
      'At BNP Paribas BP2I (EUR 14M LPM/SIIV programme), Uday modernised 234 Cisco Nexus core switches across France, Luxembourg, Belgium, and EU entities with zero SWIFT downtime (99.99% SLA) while deploying VMware NSX-T Zero Trust micro-segmentation compliant with LPM Rules 16 and 17. As Interim National Head of Security at Loomis SASU (EUR 10M scope), he protected SWIFT/SEPA cash-management infrastructure, designed Azure Synapse security, and engineered an open-source SSH/SFTP MFT platform that eliminated proprietary licensing costs without degrading security posture.',
    answerFr:
      'Chez BNP Paribas BP2I (programme LPM/SIIV de 14M€), Uday a modernisé 234 commutateurs cœur Cisco Nexus sur 4 pays (France, Luxembourg, Belgique, UE) avec zéro coupure sur le réseau SWIFT en production (SLA 99,99 %) tout en déployant la micro-segmentation Zero Trust VMware NSX-T (règles LPM 16/17). En tant que Responsable Sécurité National intérimaire chez Loomis SASU (10M€), il a sécurisé les flux SWIFT/SEPA, architecturé Azure Synapse et conçu un MFT open-source SSH/SFTP éliminant les coûts de licences propriétaires.',
    verifiedProofPoints: [
      '234 Cisco Nexus core switches upgraded · 0 ms SWIFT downtime (99.99% SLA)',
      'VMware NSX-T Zero Trust LPM SIIV Rules 16 & 17 across 4 sovereign countries',
      'Loomis SASU (EUR 10M): SWIFT/SEPA, Azure Synapse & open-source MFT',
    ],
  },
  {
    id: 'qa-ot-ics-scada',
    category: 'OT_ICS_SCADA',
    audience: 'Energy Grids · Industrial Operators · Dual-Use Defence Plants',
    questionEn: 'What hands-on OT/ICS/SCADA and IEC 62443 industrial cybersecurity experience backs AegisCore?',
    questionFr: 'Quelle expérience terrain OT/ICS/SCADA et IEC 62443 sous-tend l’architecture d’AegisCore ?',
    answerEn:
      'A Nozomi Certified Network Engineer (OT/ICS/SCADA, 2022), Uday directed the OT/ICS security architecture on a EUR 67M dual-use programme via Capgemini for Air Liquide—deploying Nozomi Networks IDS, mapping SCADA assets and privileged OT accounts, detecting Modbus/DNP3/IEC 61850 anomalies, and enforcing IEC 62443 zones and conduits. He also secured the national electrical power grid SCADA and airport systems for the Government of Sint Maarten, built Smart Grid/IoT protocol-break security for the Collectivity of Saint-Martin (2012–2015), and engineered a combined OT/IT SOC plus protocol-rupture OT↔IT file transfer gateway at Vimana Systems.',
    answerFr:
      'Certifié Nozomi Certified Network Engineer (OT/ICS/SCADA, 2022), Uday a conçu l’architecture sécurité OT/ICS sur un programme dual-use de 67M€ via Capgemini pour Air Liquide : déploiement Nozomi Networks IDS, cartographie SCADA et comptes privilégiés OT, détection d’anomalies Modbus/DNP3/IEC 61850 et zones/conduits IEC 62443. Il a également sécurisé le SCADA électrique et l’aéroport de Sint Maarten, le Smart Grid de la Collectivité de Saint-Martin (2012–2015) et conçu chez Vimana Systems un SOC OT/IT avec passerelle de transfert à rupture protocolaire.',
    verifiedProofPoints: [
      'EUR 67M OT/ICS programme (Capgemini / Air Liquide) · Nozomi Certified Engineer',
      'IEC 62443 zones & conduits · Modbus, DNP3 & IEC 61850 anomaly detection',
      'Built OT/IT SOC + protocol-rupture OT↔IT gateway (Vimana Systems)',
    ],
  },
  {
    id: 'qa-pqc-sovereign',
    category: 'PQC_SOVEREIGN',
    audience: 'Sovereign Cloud Buyers · ANSSI / SecNumCloud · Legal & Finance',
    questionEn: 'What real Post-Quantum Cryptography (PQC) and sovereign open-source systems has Vimana Systems built?',
    questionFr: 'Quels systèmes réels en cryptographie post-quantique (PQC) et souveraineté open-source ont été construits chez Vimana Systems ?',
    answerEn:
      'Since September 2023 at Vimana Systems Ltd (EUR 34M+ advisory portfolio), Uday has pioneered NIST FIPS 203/204/205 Post-Quantum Cryptography (ML-KEM, ML-DSA, SLH-DSA) and sovereign Zero Trust deployments for classified OIV and institutional clients. Concrete engineered artifacts include: (1) an HSM-as-a-Service (Open-Source HSM (Nitrokey NetHSM / CrypTech)) for Post-Quantum transactional contract signatures in project finance; (2) a Post-Quantum enterprise messenger for secure communications and file sharing among cleared personnel; (3) PQC storage and communications security for an Indian law firm; and (4) sovereign open-source SOC and network stacks using OpenBSD PF, FreeBSD, OpenStack, Proxmox, Wazuh, ELK, OpenCTI, MISP, TheHive, and Suricata.',
    answerFr:
      'Depuis septembre 2023 chez Vimana Systems Ltd (portefeuille conseil 34M€+), Uday déploie la cryptographie post-quantique NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) et le Zero Trust souverain pour des clients OIV et institutionnels. Réalisations concrètes : (1) un HSM-as-a-Service (Open-Source HSM (Nitrokey NetHSM / CrypTech)) pour signatures PQC de contrats en financement de projets ; (2) une messagerie d’entreprise Post-Quantique pour personnel habilité ; (3) stockage et échanges PQC pour un cabinet juridique ; et (4) des piles souveraines open-source (OpenBSD PF, FreeBSD, OpenStack, Proxmox, Wazuh, ELK, OpenCTI, MISP, TheHive, Suricata).',
    verifiedProofPoints: [
      'NIST FIPS 203/204/205 (ML-KEM, ML-DSA, SLH-DSA) for OIV & finance',
      'Open-Source PKCS#11 HSM-as-a-Service (NetHSM / SoftHSMv2) + Post-Quantum enterprise messenger',
      'Sovereign open-source stack: OpenBSD PF, OpenStack, Proxmox, Wazuh, OpenCTI',
    ],
  },
  {
    id: 'qa-iam-pam-scale',
    category: 'IAM_PAM_CLOUD',
    audience: 'Enterprise Architects · PAM Buyers · Global Industrial Groups',
    questionEn: 'Can the architecture scale across large multi-continent IAM/PAM and hybrid-cloud estates?',
    questionFr: 'L’expertise IAM/PAM et cloud hybride est-elle démontrée à grande échelle multi-continents ?',
    answerEn:
      'Yes. At VINCI Construction SI (EUR 100M programme), Uday architected IAM/PAM governance and VMware NSX micro-segmentation for 185,000 users across 5 continents using FreeIPA, Keycloak, Cisco Nexus 7000, and F5 BIG-IP. At XTREME SAS, he designed an open-source PAM alternative to CyberArk for military requirements and trained Natixis, EDF, and Orange Cyberdéfense teams on IBM QRadar. He also owned IAM/PAM, MFA, SSO, and PKI lifecycle delivery at Airbus (Toulouse) and the French Ministry of Justice, plus IAM/PAM strategy for a European central bank and Luxembourg government entities.',
    answerFr:
      'Oui. Chez VINCI Construction SI (programme 100M€), Uday a conçu l’architecture IAM/PAM et la micro-segmentation VMware NSX pour 185 000 utilisateurs sur 5 continents (FreeIPA, Keycloak, Cisco Nexus 7000, F5 BIG-IP). Chez XTREME SAS, il a conçu une alternative PAM open-source à CyberArk pour exigences militaires et formé Natixis, EDF et Orange Cyberdéfense sur IBM QRadar. Il a également piloté l’IAM/PAM, MFA, SSO et PKI chez Airbus, au Ministère de la Justice, pour une banque centrale européenne et le gouvernement luxembourgeois.',
    verifiedProofPoints: [
      '185,000 users across 5 continents (VINCI €100M programme)',
      'Sovereign open-source PAM alternative to CyberArk for military use',
      'CyberArk · FreeIPA · Keycloak · Vault · EntraID · Azure PIM · PKI/MFA/SSO',
    ],
  },
  {
    id: 'qa-cloud-dci-subsea',
    category: 'IAM_PAM_CLOUD',
    audience: 'EU Institutions · Telecom Carriers · Sovereign Cloud Operators',
    questionEn: 'What experience covers multi-datacenter SDN, OpenStack, public cloud, and submarine cable backbones?',
    questionFr: 'Quelle expérience couvre le SDN multi-datacenter, OpenStack, le cloud public et les câbles sous-marins ?',
    answerEn:
      'At the Court of Justice of the European Union (CJEU, Luxembourg, EUR 20–30M Central Bank co-financed), Uday designed a high-security multi-datacenter VMware NSX-T VXLAN/GENEVE architecture over a 2×100 Gbps Leaf-Spine WAN with Palo Alto, Check Point, and F5 WAF. Cloud engagements span AWS VPC/IAM (JCDecaux), Azure Synapse (Loomis), OpenStack (TDF, XTREME, Vimana), Apache CloudStack for public sector & Army (Digicel), and OVH/Proxmox/XEN/KVM. Earlier at Canal+ Telecom (2006–2011), he supervised the Global Caribbean Network (GCN-1) submarine cable network, Alcatel-Lucent DWDM optics, and 200+ RHEL/Ubuntu/Debian servers.',
    answerFr:
      'À la Cour de Justice de l’Union Européenne (CJUE, Luxembourg, 20–30M€ co-financés Banque Centrale), Uday a conçu une architecture souveraine multi-datacenter VMware NSX-T (VXLAN/GENEVE) sur WAN 2×100 Gbps Leaf-Spine (Palo Alto, Check Point, F5 WAF). Son expérience couvre AWS (JCDecaux), Azure Synapse (Loomis), OpenStack (TDF, XTREME, Vimana), CloudStack pour le secteur public/Armée (Digicel) et OVH/Proxmox. Chez Canal+ Telecom (2006–2011), il a supervisé le câble sous-marin Global Caribbean Network (GCN-1), le DWDM Alcatel-Lucent et 200+ serveurs Linux.',
    verifiedProofPoints: [
      'CJEU Luxembourg (EUR 20–30M): VXLAN/GENEVE + 2×100 Gbps Leaf-Spine',
      'Hybrid Cloud: AWS · Azure Synapse · OpenStack · OVH · Proxmox · CloudStack',
      'Canal+ Telecom: Global Caribbean Network (GCN-1) subsea cable & DWDM',
    ],
  },
  {
    id: 'qa-certs-education',
    category: 'CREDENTIALS_TRANSPARENCY',
    audience: 'RFP Technical Scoring Committees · Auditors · Universities',
    questionEn: 'Which certifications, degrees, and academic roles are verified—and what is their current renewal status?',
    questionFr: 'Quelles certifications, diplômes et fonctions académiques sont vérifiés, et quel est leur statut de renouvellement ?',
    answerEn:
      'Verified certifications include ANSSI Regulations (Paris, 2025), OpenBSD Advanced Implementation (Luxembourg, 2025), CISSP (2024) and ISO 27001 Lead Implementer (2024)—transparently disclosed on the CISO CV as scheduled for renewal—plus Nozomi Certified Network Engineer OT/ICS/SCADA (2022), Check Point R72/R80 (2017), HPE Converged Systems (2015), NetApp NAS/SAN (2008), and IBM Tivoli Netcool (2007). Degrees: Master’s in Finance (TMT Project Financing, 2008), Bachelor’s in Computer Science (Telecommunications, Mumbai, 2005), and Military School Diploma (Victoria, Canada, 1999). Former Professor at École Hexagone (May–Oct 2025, Bachelor & Master: Defence in Depth, Zero Trust, DevSecOps, state-sponsored threat actors). Native French, English, and Creole.',
    answerFr:
      'Certifications vérifiées : Réglementation ANSSI (Paris, 2025), OpenBSD Advanced Implementation (Luxembourg, 2025), CISSP (2024) et ISO 27001 Lead Implementer (2024) — mentionnées en toute transparence sur le CV RSSI comme devant être renouvelées — ainsi que Nozomi Certified Network Engineer OT/ICS/SCADA (2022), Check Point R72/R80 (2017), HPE (2015), NetApp (2008) et IBM Netcool (2007). Diplômes : Master en Finance (Financement de Projets TMT, 2008), Licence Informatique Télécoms (Mumbai, 2005) et Diplôme d’École Militaire (Victoria, Canada, 1999). Professeur à l’École Hexagone (mai–oct. 2025). Trilingue natif Français, Anglais, Créole.',
    verifiedProofPoints: [
      'ANSSI Regulations (2025) · OpenBSD Advanced (2025) · Nozomi OT/ICS (2022)',
      'CISSP (2024) & ISO 27001 Lead Implementer (2024) — renewal transparently disclosed',
      'Master in TMT Project Financing (2008) · BSc CS (2005) · Military Diploma (1999) · École Hexagone Prof.',
    ],
  },
  {
    id: 'qa-candid-scaling',
    category: 'CREDENTIALS_TRANSPARENCY',
    audience: 'Pre-Seed Investors · Enterprise Procurement · Due Diligence Teams',
    questionEn: 'What should diligence committees know candidly about team scale and AegisCore’s current commercial stage?',
    questionFr: 'Que doivent savoir les comités de due diligence sur la taille d’équipe et le stade commercial actuel d’AegisCore ?',
    answerEn:
      'Two facts are stated with full transparency. First, on personal leadership scope (per Uday’s CISO CV): his largest direct-report management has been concentrated—40+ engineers in a dedicated Banking/Insurance SOC—rather than spanning a multi-region global corporate hierarchy, complemented by multi-country programme governance across 4 sovereign nations (BNP Paribas) and 5 continents (VINCI). Second, on AegisCore product maturity: AegisCore is a 100% founder-owned Pre-Seed live MVP with 0 external investors and 0 production SaaS clients yet—distinct from Uday Moorjani’s 20+ year institutional consulting track record via Vimana Systems. Unpaid/low-friction 90-day design-partner pilots are open now.',
    answerFr:
      'Deux points sont présentés en toute transparence. Premièrement, sur le périmètre managérial personnel (indiqué dans le CV RSSI) : le management hiérarchique direct à grande échelle a été concentré (40+ ingénieurs dans un SOC dédié) plutôt que sur une organisation mondiale multi-régions, complété par une gouvernance multi-pays éprouvée sur 4 États (BNP Paribas) et 5 continents (VINCI). Deuxièmement, sur la maturité produit : AegisCore est un MVP Pre-Seed détenu à 100 % par son fondateur (0 investisseur externe, 0 client SaaS en production à ce jour), distinct du parcours de conseil de 20+ ans d’Uday Moorjani via Vimana Systems. Des pilotes partenaires de 90 jours sont ouverts.',
    verifiedProofPoints: [
      'Candid CV disclosure: 40+ direct SOC engineers vs. multi-region global org',
      'Multi-country governance proven across 4 nations (BNP) & 5 continents (VINCI)',
      'AegisCore Pre-Seed MVP: 0 fabricated SaaS clients · 90-day pilot SOWs open',
    ],
  },
];
