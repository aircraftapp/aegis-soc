export interface CareerMilestone {
  id: string;
  organization: string;
  roleEn: string;
  roleFr: string;
  period: string;
  location: string;
  sector: 'DEFENCE_GOV' | 'BANKING_FINANCE' | 'AEROSPACE_OT' | 'TELECOM_ENTERPRISE';
  highlightsEn: string[];
  highlightsFr: string[];
  technologies: string[];
}

export interface FounderCertification {
  year: string;
  title: string;
  locationOrBody: string;
  domain: 'SECURITY' | 'PROCESS_QUALITY' | 'INFRASTRUCTURE';
}

export interface FounderEducation {
  year: string;
  degreeEn: string;
  degreeFr: string;
  detail: string;
}

export const FOUNDER_PROFILE = {
  fullName: 'Uday Moorjani',
  company: 'Vimana Systems Ltd · AegisCore',
  headlineEn:
    'Privileged Access Management (PAM) Architect · Senior Network, SOC & Zero Trust Consultant · Six Sigma Black Belt',
  headlineFr:
    'Architecte IAM/PAM · Consultant Senior Réseaux, SOC, Zero Trust & Post-Quantique · Six Sigma Black Belt',
  location: 'France · EU Mobility',
  email: 'umoorjani.msv@gmail.com',
  phone: '+33 6 11 45 12 23',
  yearsExperience: '20+ Years',
  languages: [
    { name: 'French', level: 'Native' },
    { name: 'English', level: 'Native' },
    { name: 'Creole', level: 'Bilingual' },
  ],
  summaryEn:
    'Over 20 years of hands-on cybersecurity, network architecture, and IAM/PAM transformation across European central banks, national defence operators, aerospace, industrial OT/ICS, and EU judicial institutions. Combines CISSP, ISO 27001 Lead Implementer, ANSSI/LPM regulatory mastery, and Six Sigma Black Belt operational discipline with a Master’s in Telecom, Media & Technology Project Financing.',
  summaryFr:
    'Plus de 20 ans d’expertise en ingénierie réseau, sécurité SOC, architecture Zero Trust, IAM/PAM et cryptographie post-quantique pour des banques centrales, opérateurs d’importance vitale (OIV), l’aérospatial, l’OT/ICS industriel et les institutions européennes. Allie rigueur opérationnelle Six Sigma Black Belt, certifications CISSP / ISO 27001 / ANSSI et un Master en Financement de Projets TMT.',
  resumes: [
    {
      id: 'cv-en-v3',
      labelEn: 'Download Resume (EN · PAM Architect V3)',
      labelFr: 'Télécharger le CV (EN · Architecte PAM V3)',
      href: '/assets/aistudio/CV-Uday-MOORJANI-PAM-Architect-EN_V3_35bdf099.pdf',
      filename: 'CV-Uday-MOORJANI-PAM-Architect-EN_V3.pdf',
      meta: 'English · 3 pages · PDF',
    },
    {
      id: 'cv-fr-v29',
      labelEn: 'Download Resume (FR · Senior Network & SOC V2.9)',
      labelFr: 'Télécharger le CV (FR · Consultant Senior Réseaux & SOC V2.9)',
      href: '/assets/aistudio/CV-Uday-MOORJANI-Senior-Network-Security-Engineer-2026-FR_V2.9_40dfe7e8.pdf',
      filename: 'CV-Uday-MOORJANI-Senior-Network-Security-Engineer-2026-FR_V2.9.pdf',
      meta: 'Français · 4 pages · PDF',
    },
  ],
  keyProofMetrics: [
    {
      value: '20+ yrs',
      labelEn: 'Critical Infrastructure & Sovereign Cyber Engineering',
      labelFr: 'Ingénierie Cyber & Infrastructures Critiques',
    },
    {
      value: '185,000',
      labelEn: 'Users covered in 5-continent IAM/PAM architecture (VINCI)',
      labelFr: 'Utilisateurs couverts sur 5 continents (VINCI)',
    },
    {
      value: '0 ms',
      labelEn: 'SWIFT downtime during 234-switch Cisco Nexus upgrade (BNP Paribas)',
      labelFr: 'Coupure SWIFT lors de la migration de 234 switchs Nexus (BNP Paribas)',
    },
    {
      value: '40+ Eng.',
      labelEn: 'Banking SOC team led across 5,000+ security devices',
      labelFr: 'Ingénieurs SOC bancaire managés sur 5 000+ équipements',
    },
  ],
};

export const FOUNDER_CERTIFICATIONS: FounderCertification[] = [
  {
    year: 'Black Belt',
    title: 'Six Sigma Black Belt — DMAIC, Statistical Process Control & Operational Excellence',
    locationOrBody: 'Process Quality & Risk Reduction',
    domain: 'PROCESS_QUALITY',
  },
  {
    year: '2025',
    title: 'ANSSI Regulations & National Cyber Compliance',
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
    locationOrBody: 'ISC2 · La Défense',
    domain: 'SECURITY',
  },
  {
    year: '2024',
    title: 'ISO 27001 Lead Implementer',
    locationOrBody: 'La Défense',
    domain: 'SECURITY',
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
    title: 'NetApp NAS/SAN Administration & Support',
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
    degreeEn: 'Military School Diploma',
    degreeFr: 'Diplôme d’École Militaire',
    detail: 'Victoria, Canada',
  },
];

export const FOUNDER_CAREER_TIMELINE: CareerMilestone[] = [
  {
    id: 'vimana',
    organization: 'VIMANA SYSTEMS Ltd',
    roleEn: 'Founder & Principal Cybersecurity Expert — IAM/PAM, Zero Trust, OT/ICS & Post-Quantum',
    roleFr: 'Fondateur & Expert Cybersécurité — IAM/PAM, Zero Trust, OT/ICS & Post-Quantique',
    period: 'Sept 2023 → Present',
    location: 'France & EU',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Defined IAM/PAM strategy and Zero Trust architectures for European central bank and Luxembourg government entities.',
      'Engineered an HSM-as-a-Service (Thales Luna) for Post-Quantum contract signatures in project finance transactions.',
      'Built an OT/IT SOC and protocol-rupture file transfer gateway, plus a Post-Quantum enterprise messenger for cleared personnel.',
      'Delivered IMO, NIS2, ISA 62443, and ISO 27001 micro-segmentation for a bank and maritime fund, plus PQC legal data security for an Indian law firm.',
    ],
    highlightsFr: [
      'Définition de stratégies IAM/PAM et architectures Zero Trust pour une banque centrale européenne et le gouvernement luxembourgeois.',
      'Conception d’un HSM-as-a-Service (Thales Luna) pour signatures post-quantiques de contrats en financement de projets.',
      'Construction d’un SOC OT/IT avec passerelle à rupture protocolaire et d’une messagerie post-quantique pour personnel habilité.',
      'Micro-segmentation conforme IMO, NIS2, ISA 62443 et ISO 27001 pour une banque et un fonds maritime, et chiffrement PQC pour un cabinet d’avocats.',
    ],
    technologies: ['Post-Quantum Crypto', 'Thales Luna HSM', 'OpenBSD PF', 'Zero Trust', 'NSX-T', 'ISA 62443', 'OpenCTI', 'CyberArk'],
  },
  {
    id: 'hexagone',
    organization: 'ÉCOLE HEXAGONE',
    roleEn: 'IAM/PAM, Zero Trust & DevSecOps Instructor (Bachelor & Master)',
    roleFr: 'Formateur Réseaux, Sécurité, Zero Trust, IAM/PAM & DevSecOps',
    period: 'May 2025 → Oct 2025',
    location: 'Versailles, France',
    sector: 'TELECOM_ENTERPRISE',
    highlightsEn: [
      'Taught PAM principles, Zero Trust Architecture, ZTNA, OPNsense firewalls, and granular access governance.',
      'Led hands-on DevSecOps labs covering secrets management (Vault), Kubernetes, Terraform, Ansible, and secure CI/CD.',
    ],
    highlightsFr: [
      'Enseignement des architectures Zero Trust, ZTNA, OPNsense, gouvernance des accès privilégiés (PAM) et politiques de sécurité.',
      'Formation DevSecOps : gestion de secrets (Vault), Infrastructure as Code (Terraform, Ansible), Kubernetes et pipelines CI/CD sécurisés.',
    ],
    technologies: ['Zero Trust', 'ZTNA', 'OPNsense', 'Vault', 'Kubernetes', 'Terraform', 'Ansible', 'GitLab CE'],
  },
  {
    id: 'tdf',
    organization: 'TDF — Télédiffusion de France',
    roleEn: 'Cybersecurity Consultant — National Defence OIV Telecom',
    roleFr: 'Consultant Cybersécurité — Opérateur d’Importance Vitale (OIV Télécom)',
    period: 'Jan 2023 → Jul 2023',
    location: 'Romainville, France',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Secured classified National Defence telecom infrastructure under French Military Programming Law (LPM) and ANSSI Certification & Accreditation (C&A).',
      'Led CERT vulnerability coordination, privileged access risk analysis (EBIOS-RM), and incident investigation support.',
    ],
    highlightsFr: [
      'Support opérationnel sécurité sur infrastructures classifiées Défense (LPM) et processus de Certification & Accréditation ANSSI.',
      'Gestion des vulnérabilités CERT, analyses de risques EBIOS-RM et maintien en conditions de sécurité IT/OT.',
    ],
    technologies: ['LPM', 'ANSSI', 'Classified Systems', 'EBIOS-RM', 'Stormshield', 'TheHive', 'OpenStack'],
  },
  {
    id: 'airliquide',
    organization: 'AIR LIQUIDE (via Capgemini)',
    roleEn: 'Enterprise Architect — OT/ICS Security & Identity Segmentation',
    roleFr: 'Enterprise Architect — Sécurité OT/ICS & Segmentation IT/OT',
    period: 'Sept 2022 → Dec 2022',
    location: 'Issy-les-Moulineaux, France',
    sector: 'AEROSPACE_OT',
    highlightsEn: [
      'Deployed Nozomi Networks IDS and mapped industrial OT/ICS/SCADA & Modbus privileged accounts.',
      'Designed IT/OT identity segmentation compliant with ISA 62443 and Common Criteria with full team knowledge transfer.',
    ],
    highlightsFr: [
      'Déploiement de Nozomi Networks IDS et cartographie complète des actifs et comptes privilégiés OT/ICS/SCADA et ModBus.',
      'Architecture de segmentation IT/OT conforme ISA 62443 et Critères Communs avec transfert de compétences.',
    ],
    technologies: ['Nozomi Networks', 'ISA 62443', 'OT/ICS/SCADA', 'Modbus', 'Palo Alto', 'Fortinet'],
  },
  {
    id: 'airbus',
    organization: 'AIRBUS (via Capgemini)',
    roleEn: 'IAM/PAM Security Manager — Aerospace Industrial Sector',
    roleFr: 'Responsable Sécurité IAM/PAM — Secteur Aérospatial',
    period: 'Mar 2022 → Sept 2022',
    location: 'Toulouse, France',
    sector: 'AEROSPACE_OT',
    highlightsEn: [
      'Owned end-to-end IAM/PAM, MFA, SSO, and PKI certificate lifecycle security projects across IT and aerospace industrial plants.',
      'Coordinated business unit stakeholders and the Capgemini IAM Bundle engineering team under defence-confidential scope.',
    ],
    highlightsFr: [
      'Pilotage de bout en bout des projets sécurité IAM/PAM, MFA, SSO et PKI sur environnements IT et industriels aérospatiaux.',
      'Interface métiers Airbus et coordination des équipes sécurité dans un périmètre confidentiel défense.',
    ],
    technologies: ['IAM / PAM', 'MFA', 'SSO', 'PKI Lifecycle', 'Aerospace Industrial Security'],
  },
  {
    id: 'cjeu',
    organization: 'Court of Justice of the European Union',
    roleEn: 'Network & Security Architect — Multi-Datacenter Micro-Segmentation',
    roleFr: 'Architecte Réseaux & Sécurité — Micro-Segmentation Multi-Datacenter',
    period: 'Oct 2021 → Jan 2022',
    location: 'Luxembourg',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Architected multi-datacenter VMware NSX-T (VXLAN/GENEVE) micro-segmentation and 2×100 Gbps Leaf-Spine WAN for the EU’s supreme judicial institution.',
      'Integrated identity-aware security controls across Palo Alto, Check Point, and F5 BIG-IP WAF.',
    ],
    highlightsFr: [
      'Architecture de micro-segmentation VMware NSX-T multi-datacenter (VXLAN/GENEVE) et réseau WAN 2×100 Gbps Leaf-Spine.',
      'Intégration des contrôles granulaires sur Palo Alto, Check Point et F5 WAF.',
    ],
    technologies: ['VMware NSX-T', 'VXLAN/GENEVE', '2×100G Leaf-Spine', 'Palo Alto', 'Check Point', 'F5 WAF', 'BGP'],
  },
  {
    id: 'loomis',
    organization: 'LOOMIS SASU',
    roleEn: 'Interim National Network & IAM/PAM Security Manager',
    roleFr: 'Responsable Sécurité Réseaux & IAM/PAM (Intérim National)',
    period: 'May 2021 → Sept 2021',
    location: 'France (National)',
    sector: 'BANKING_FINANCE',
    highlightsEn: [
      'Managed national network security (FortiGate, FreeIPA, Keycloak) and VMware NSX micro-segmentation for critical SWIFT and SEPA banking flows.',
      'Delivered ISO 27001 PAM risk assessments, MITRE ATT&CK mitigation roadmaps, and HLD/LLD documentation.',
    ],
    highlightsFr: [
      'Direction intérimaire sécurité réseau nationale (FortiGate, FreeIPA, Keycloak) et micro-segmentation NSX pour flux SWIFT/SEPA.',
      'Analyses de risques ISO 27001, remédiation MITRE ATT&CK et livrables HLD/LLD.',
    ],
    technologies: ['SWIFT', 'SEPA', 'FreeIPA', 'Keycloak', 'VMware NSX', 'FortiGate', 'ISO 27001'],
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
      'Directed privileged identity lifecycle governance, PAM solution evaluation, and field-agent change management for Defence-Confidential systems.',
    ],
    highlightsFr: [
      'Pilotage du projet IAM/PAM (identités privilégiées), évaluation de solutions et conduite du changement en environnement Confidentiel Défense.',
    ],
    technologies: ['PAM Governance', 'Privileged Identity Lifecycle', 'Government Classified Systems'],
  },
  {
    id: 'xtreme',
    organization: 'XTREME SAS',
    roleEn: 'Security Architect — IAM/PAM, LPM SIIV & IBM QRadar SIEM Trainer',
    roleFr: 'Architecte Sécurité — Cloud, Zero Trust, LPM & Formateur SIEM',
    period: 'Mar 2019 → Jan 2020',
    location: 'Paris, France',
    sector: 'BANKING_FINANCE',
    highlightsEn: [
      'Designed an open-source PAM architecture as a sovereign CyberArk alternative for military requirements and LPM SIIV Rule 16 micro-segmentation.',
      'Delivered IBM QRadar SIEM training for Natixis, EDF, and Orange Cyberdéfense.',
    ],
    highlightsFr: [
      'Conception d’une solution PAM open-source alternative à CyberArk pour exigences militaires et projet LPM SIIV (règle 16).',
      'Formateur SIEM IBM QRadar auprès de Natixis, EDF et Orange Cyberdéfense.',
    ],
    technologies: ['Open-Source PAM', 'VMware NSX-T', 'LPM SIIV', 'IBM QRadar', 'SWIFT GPI', 'FreeBSD'],
  },
  {
    id: 'bnpparibas',
    organization: 'BNP PARIBAS BP2I / B2PI',
    roleEn: 'IAM/PAM Project Manager & Banking SOC Technical Lead (40+ Engineers)',
    roleFr: 'Chef de Projet Micro-Segmentation LPM & Lead SOC Bancaire (40+ Ingénieurs)',
    period: 'Dec 2017 → Mar 2019',
    location: 'Paris, France (4 Countries)',
    sector: 'BANKING_FINANCE',
    highlightsEn: [
      'Led a 40+ engineer banking SOC managing 5,000+ security devices, PKI lifecycle, and complex incident root-cause analysis.',
      'Coordinated LPM SIIV NSX-T micro-segmentation (Rules 16/17) and upgraded 234 Cisco Nexus switches across 4 countries with zero SWIFT downtime.',
    ],
    highlightsFr: [
      'Lead SOC bancaire de 40+ ingénieurs supervisant plus de 5 000 équipements de sécurité et la PKI.',
      'Pilotage de la micro-segmentation LPM SIIV et mise à niveau de 234 commutateurs Cisco Nexus sur 4 pays : zéro coupure réseau SWIFT.',
    ],
    technologies: ['LPM SIIV', 'VMware NSX-T', 'Cisco Nexus (234x)', 'SWIFT Zero-Downtime', '5,000+ Security Devices'],
  },
  {
    id: 'sintmaarten',
    organization: 'Government of Sint Maarten',
    roleEn: 'CISO (RSSI) — Public Service Delegation',
    roleFr: 'RSSI (CISO) — Délégation de Service Public',
    period: 'Jun 2017 → Sept 2017',
    location: 'Sint Maarten, Caribbean',
    sector: 'DEFENCE_GOV',
    highlightsEn: [
      'Served as Government CISO overseeing ISO 27001 policy overhaul and privileged access governance for the central bank, international airport, and electrical SCADA.',
    ],
    highlightsFr: [
      'RSSI de l’ensemble des divisions gouvernementales : refonte ISO 27001, sécurité de la banque centrale, de l’aéroport et du SCADA électrique.',
    ],
    technologies: ['ISO 27001', 'Central Bank & Airport Security', 'Electrical SCADA', 'Classified Systems'],
  },
  {
    id: 'vinci',
    organization: 'VINCI CONSTRUCTION SI',
    roleEn: 'IAM/PAM & Micro-Segmentation Consultant (185,000 Users)',
    roleFr: 'Consultant IAM/PAM & Micro-Segmentation (185 000 Utilisateurs)',
    period: 'Nov 2016 → May 2017',
    location: 'Paris, France (5 Continents)',
    sector: 'TELECOM_ENTERPRISE',
    highlightsEn: [
      'Architected enterprise IAM/PAM and VMware NSX micro-segmentation covering 185,000 users across 5 continents (FreeIPA, Keycloak, Cisco Nexus 7000, F5 BIG-IP).',
    ],
    highlightsFr: [
      'Architecture IAM/PAM et micro-segmentation VMware NSX pour 185 000 utilisateurs sur 5 continents (FreeIPA, Keycloak, Nexus 7000, F5 BIG-IP).',
    ],
    technologies: ['185K Users Global IAM', 'VMware NSX', 'FreeIPA', 'Keycloak', 'Cisco Nexus 7000', 'F5 BIG-IP'],
  },
  {
    id: 'telecom-foundation',
    organization: 'JCDecaux · Digicel · Collectivity of Saint-Martin · Canal+ Telecom',
    roleEn: 'Cloud Security PM, Delegated Infrastructure CIO & Linux/Subsea Systems Engineer',
    roleFr: 'Chef de Projet Cloud, DSI Infrastructure Délégué & Ingénieur Systèmes Linux/Câbles Sous-Marins',
    period: 'Mar 2006 → Mar 2020',
    location: 'France, Caribbean & Réunion Island',
    sector: 'TELECOM_ENTERPRISE',
    highlightsEn: [
      'JCDecaux (2020): Cloud IAM/PAM & AWS/Zscaler/Suricata security for connected IoT infrastructure.',
      'Digicel FWI (2016): Cloud IAM governance (ISO 27001/ITILv3) for public sector and Army cloud services.',
      'Collectivity of Saint-Martin (2012–2015): Delegated CIO — built datacenter, 10 GbE BGP/MPLS backbone, and Smart Grid OT/SCADA security.',
      'Canal+ Telecom (2006–2011): Administered 200+ Linux/Unix servers, Alcatel-Lucent DWDM subsea cables, RADIUS auth, and payment security.',
    ],
    highlightsFr: [
      'JCDecaux (2020) : Chef de projet sécurité Cloud AWS, Suricata IDS et Zscaler pour infrastructure IoT.',
      'Digicel (2016) : Gouvernance Cloud IAM ISO 27001 pour le secteur public et l’Armée.',
      'Collectivité de Saint-Martin (2012–2015) : DSI Infrastructure délégué — construction datacenter, backbone BGP/MPLS 10 GbE et Smart Grid OT/SCADA.',
      'Canal+ Telecom (2006–2011) : Administration 200+ serveurs, câbles sous-marins DWDM Alcatel-Lucent, RADIUS et sécurité paiements.',
    ],
    technologies: ['AWS IAM', 'BGP/MPLS', 'DWDM Subsea Cables', 'OT/SCADA Smart Grid', 'RADIUS', '200+ Linux/Unix Servers'],
  },
];
