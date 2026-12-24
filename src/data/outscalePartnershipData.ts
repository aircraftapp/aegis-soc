export interface InvestorStakeholderAssurance {
  id: 'institutional' | 'eca' | 'private';
  audience: string;
  subtitle: string;
  cyberRiskAddressed: string;
  howAegisHelps: string;
  keyAssuranceMetric: string;
}

export const INFRASTRUCTURE_STAKEHOLDER_ASSURANCES: InvestorStakeholderAssurance[] = [
  {
    id: 'institutional',
    audience: 'Institutional Investors & Commercial Lenders',
    subtitle: 'Pension Funds · Infrastructure Debt Funds · Syndicated Banks',
    cyberRiskAddressed:
      'A ransomware outage at a data center, port, or utility can halt availability payments and trigger technical loan covenant breaches.',
    howAegisHelps:
      'AegisCore isolates office networks from revenue-generating plants, contains intrusions automatically in seconds, and delivers verifiable uptime & DORA/NIS2 compliance logs directly to credit committees.',
    keyAssuranceMetric: 'Protects 1.38x–1.42x Debt-Service Cash Flows',
  },
  {
    id: 'eca',
    audience: 'Export Credit Agencies (ECAs)',
    subtitle: 'Bpifrance · Euler Hermes · SACE · Sovereign Guarantee Agencies',
    cyberRiskAddressed:
      'Cross-border equipment exports and industrial upgrades face firmware tampering, supply-chain vulnerabilities, and national-security compliance failures.',
    howAegisHelps:
      'Signed Software Bills of Materials (SBOMs), daily IoT/SCADA firmware integrity checks, and post-quantum encryption prove that financed hardware stays resilient and legally compliant over 10–15 year loan terms.',
    keyAssuranceMetric: 'Supports Up to 85% Sovereign Guarantee Eligibility',
  },
  {
    id: 'private',
    audience: 'Private Investors & Family Offices',
    subtitle: 'Infrastructure Equity · Private Credit · Sovereign Tech Co-Investors',
    cyberRiskAddressed:
      'Uninsured cyber losses, regulatory penalties (up to 2% of turnover under NIS2/DORA), and fragile trade-credit documentation erode equity returns.',
    howAegisHelps:
      'Tamper-proof audit records safeguard letters of credit and bills of lading in trade finance, while lower incident severity supports stronger cyber-insurance terms and long-term asset valuation.',
    keyAssuranceMetric: 'Audit-Ready Risk Proof Without Engineering Complexity',
  },
];

export interface OutscalePartnershipPillar {
  index: string;
  track: string;
  title: string;
  description: string;
  jointOutcome: string;
}

export type StrategicPartnerId =
  | 'outscale'
  | 'scaleway'
  | 'ionos'
  | 'ionis'
  | 'google'
  | 'microsoft'
  | 'oracle';

export interface StrategicPartnerBlueprint {
  id: StrategicPartnerId;
  shortLabel: string;
  partnerName: string;
  partnerType: string;
  partnerWebsite: string;
  websiteLabel: string;
  headlineBadge: string;
  summary: string;
  qualificationFacts: string[];
  ecosystemHeading: string;
  ecosystemSummary: string;
  complementaryEcosystemPeers: string[];
  statusDisclaimer: string;
  pillars: OutscalePartnershipPillar[];
}

export const STRATEGIC_PARTNER_BLUEPRINTS: StrategicPartnerBlueprint[] = [
  {
    id: 'outscale',
    shortLabel: '3DS OUTSCALE',
    partnerName: '3DS OUTSCALE (Dassault Systèmes)',
    partnerType: 'Sovereign Public Cloud · SecNumCloud 3.2',
    partnerWebsite: 'https://en.outscale.com',
    websiteLabel: 'Visit outscale.com',
    headlineBadge: 'SecNumCloud 3.2 Pioneer',
    summary:
      '3DS OUTSCALE—a Dassault Systèmes brand—was the first cloud operator qualified ANSSI SecNumCloud 3.2 for public cloud services, protecting European public institutions, finance, defense, and healthcare from extra-European laws like the US Cloud Act. Pairing OUTSCALE IaaS/OKS with AegisCore delivers a complete European trusted-cloud security stack.',
    qualificationFacts: [
      'First cloud operator qualified ANSSI SecNumCloud 3.2 for public cloud infrastructure (cloudgouv-eu-west-1)',
      'Immune from extra-European extraterritorial laws (e.g., US Cloud Act) under European governance',
      'Certified ISO 27001 / 27017 / 27018, HDS (Healthcare), TISAX (Automotive), and CISPE',
      'Core pillar of France’s "Cloud au Centre" public-sector doctrine with dedicated OKS Kubernetes control planes',
    ],
    ecosystemHeading: 'Complementary OUTSCALE Cybersecurity ISV Ecosystem',
    ecosystemSummary:
      'OUTSCALE’s Marketplace already hosts respected European security vendors across PAM, WAF, backup, and binary auditing. AegisCore adds the post-quantum zero-trust network, multi-OS XDR, and OT/IoT defense layer:',
    complementaryEcosystemPeers: [
      'WALLIX (Privileged Access Management)',
      'Ubika (Web Application & API Security)',
      'Atempo (Sovereign Data Protection)',
      'Moabi Solutions (Automated Binary Auditing)',
    ],
    statusDisclaimer:
      'Status: Target ISV & Marketplace Partnership Blueprint (pre-agreement strategic roadmap—not an active endorsement by Dassault Systèmes).',
    pillars: [
      {
        index: '01',
        track: 'OUTSCALE Marketplace & ISV Channel',
        title: 'Turnkey Sovereign Cyber Defense on OUTSCALE Marketplace',
        description:
          'Package AegisCore QuantumGate ZTNA, Autonomous XDR, and the SecNumCloud Compliance Artifacts Vault as ready-to-deploy appliances on the OUTSCALE Marketplace for one-click sovereign deployment.',
        jointOutcome:
          'Accelerates enterprise & B2G distribution alongside trusted European cybersecurity ISVs already operating on OUTSCALE.',
      },
      {
        index: '02',
        track: 'SecNumCloud 3.2 Principle of Composition',
        title: 'End-to-End "Path to a Trusted Cloud" Stack',
        description:
          'Leverage SecNumCloud 3.2’s compositional approach by running AegisCore’s control plane directly on OUTSCALE’s qualified IaaS, accelerating full SaaS SecNumCloud qualification.',
        jointOutcome:
          'Inherits sovereign physical data centers, ISO/HDS controls, and European legal immunity from day one.',
      },
      {
        index: '03',
        track: 'Co-Selling to Regulated Verticals (B2G, Finance, Health, Defense)',
        title: 'Post-Quantum & OT/IT Protection for Sensitive Workloads',
        description:
          'Complement OUTSCALE’s sovereign cloud perimeter with AegisCore’s ML-KEM-768 / Kyber-1024 tunnel guard, daily CISA KEV correlation, and air-gapped industrial zone isolation.',
        jointOutcome:
          'Fills the post-quantum ZTNA, multi-OS kernel EDR, and subsea route resilience layer across OUTSCALE deployments.',
      },
      {
        index: '04',
        track: 'Institutional & ECA Bankability Bundle',
        title: 'Sovereign Cloud + Cyber Assurance for Infrastructure Finance',
        description:
          'Offer project-finance sponsors, development banks, and Export Credit Agencies a pre-audited European technology bundle combining OUTSCALE’s cloud with AegisCore’s signed SBOMs and compliance archiving.',
        jointOutcome:
          'Reduces technical diligence friction and strengthens lender confidence in European digital infrastructure projects.',
      },
    ],
  },
  {
    id: 'scaleway',
    shortLabel: 'Scaleway',
    partnerName: 'Scaleway (Iliad Group)',
    partnerType: 'European Sovereign Cloud · Kapsule & Elastic Metal',
    partnerWebsite: 'https://www.scaleway.com',
    websiteLabel: 'Visit scaleway.com',
    headlineBadge: 'EU Cloud & Green DC',
    summary:
      'Scaleway (part of the French Iliad Group) provides a developer-first European public cloud, Managed Kubernetes Kapsule, and bare-metal Dedibox / Elastic Metal infrastructure across Paris (fr-par), Amsterdam (nl-ams), and Warsaw (pl-waw). Combining Scaleway’s low-PUE European data centers with AegisCore protects sovereign cloud, PostgreSQL RDB, and AI workloads.',
    qualificationFacts: [
      'European-owned cloud (Iliad Group) engineered for GDPR data residency across Paris, Amsterdam, and Warsaw',
      'Actively advancing ANSSI SecNumCloud alignment alongside ISO 27001 and HDS healthcare certifications',
      'Ultra-efficient DC5 water-cooled data centers aligned with green infrastructure financing metrics',
      'API-native Elastic Metal bare metal, Kubernetes Kapsule, Private VPCs, and Managed PostgreSQL RDB',
    ],
    ecosystemHeading: 'Scaleway Architecture Touchpoints with AegisCore',
    ecosystemSummary:
      'AegisCore already maps encrypted ML-KEM-768 WireGuard tunnels to Scaleway EU Managed PostgreSQL RDB and VPC enclaves, adding autonomous threat containment across Kapsule and Elastic Metal fleets:',
    complementaryEcosystemPeers: [
      'Kubernetes Kapsule (Managed PaaS)',
      'Elastic Metal & Dedibox (Bare Metal)',
      'Scaleway Managed RDB (PostgreSQL)',
      'Scaleway Audit Trail & Secret Manager',
    ],
    statusDisclaimer:
      'Status: Target Sovereign Cloud & Technology Partner Blueprint (pre-agreement strategic roadmap—not an active endorsement by Scaleway / Iliad Group).',
    pillars: [
      {
        index: '01',
        track: 'Bare Metal & Kernel EDR Protection',
        title: 'Hardened Security for Scaleway Elastic Metal & Dedibox',
        description:
          'Deploy AegisCore’s multi-OS kernel EDR and OpenBSD/Linux nftables orchestration directly onto Scaleway Elastic Metal servers for zero-overhead packet enforcement and memory-injection blocking.',
        jointOutcome:
          'Delivers hardware-isolated performance with military-grade host telemetry for European SaaS and fintech operators.',
      },
      {
        index: '02',
        track: 'Kapsule Kubernetes & VPC Micro-Segmentation',
        title: 'Post-Quantum Tunnels Across fr-par, nl-ams & pl-waw',
        description:
          'Encrypt inter-region Scaleway Private Network and Managed PostgreSQL RDB replication using AegisCore’s ML-KEM-768 / Kyber-1024 tunnels with instant classical-downgrade alerts.',
        jointOutcome:
          'Eliminates cross-region lateral movement and satisfies EU DORA cryptographic resilience mandates.',
      },
      {
        index: '03',
        track: 'Green Data Center & ESG Lending Synergy',
        title: 'Low-PUE Sovereign Hosting for Green Infrastructure Finance',
        description:
          'Pair Scaleway’s energy-efficient DC5 hosting with AegisCore’s Green DC telemetry and RISC-V efficiency modeling to substantiate EU Taxonomy green-loan covenants.',
        jointOutcome:
          'Lowers cloud power overhead while giving ESG lenders auditable security and energy evidence.',
      },
      {
        index: '04',
        track: 'European AI & Sovereign Data Protection',
        title: 'Defending Sovereign AI Inference & Model Weights',
        description:
          'Protect sensitive training datasets and GPU inference clusters on Scaleway with signed SBOM verification, continuous CVE/KEV correlation, and encrypted compliance archive exports.',
        jointOutcome:
          'Enables European banks and ministries to run AI workloads without surrendering data sovereignty.',
      },
    ],
  },
  {
    id: 'ionos',
    shortLabel: 'IONOS Cloud',
    partnerName: 'IONOS Cloud (United Internet EU)',
    partnerType: 'German & EU Sovereign Cloud · BSI C5 & SECA',
    partnerWebsite: 'https://cloud.ionos.com',
    websiteLabel: 'Visit cloud.ionos.com',
    headlineBadge: 'BSI C5 & EuroStack SECA',
    summary:
      'IONOS Cloud (headquartered in Germany under United Internet) is a cornerstone of Europe’s sovereign cloud ecosystem, holding German BSI C5 attestation, GDPR-strict European data centers (including Paris and Frankfurt), and co-leading the open SECA (Sovereign European Cloud API) initiative for vendor-neutral EuroStack portability.',
    qualificationFacts: [
      'BSI C5 (Cloud Computing Compliance Controls Catalog) audited and ISO 27001 / GDPR sovereign compliant',
      'European-only jurisdictions across Frankfurt (de/fra), Berlin (de/txl), and Paris (fr/par)',
      'Co-founder of SECA (Sovereign European Cloud API) preventing hyperscaler lock-in across Europe',
      'Strong French public-sector & BFSI hybrid sovereign alliances (including Softeam / Docaposte)',
    ],
    ecosystemHeading: 'IONOS Cloud API & Sovereign Stack Alignment',
    ecosystemSummary:
      'Integrating AegisCore with IONOS Cloud API v6 and Managed Kubernetes extends unified post-quantum ZTNA and automated compliance auditing across Franco-German regulated infrastructure:',
    complementaryEcosystemPeers: [
      'IONOS Cloud API v6 (Virtual Data Center)',
      'IONOS Managed Kubernetes (PaaS)',
      'SECA Open European Cloud API',
      'BSI C5 & Franco-German Hybrid Cloud',
    ],
    statusDisclaimer:
      'Status: Target European Sovereign Cloud Partner Blueprint (pre-agreement strategic roadmap—not an active endorsement by IONOS SE).',
    pillars: [
      {
        index: '01',
        track: 'Franco-German Sovereign Corridor',
        title: 'Unified SecNumCloud + BSI C5 Cross-Border Compliance',
        description:
          'Monitor IONOS Frankfurt and Paris Virtual Data Centers (VDCs) alongside French SecNumCloud enclaves from AegisCore’s single SOC console, mapping API telemetry to both ANSSI and BSI C5 rules.',
        jointOutcome:
          'Simplifies multi-country DORA and NIS2 audits for pan-European banks, insurers, and energy utilities.',
      },
      {
        index: '02',
        track: 'SECA Open Sovereign API Portability',
        title: 'Multi-Cloud Sovereign Failover Without Vendor Lock-In',
        description:
          'Use open SECA-aligned orchestration and AegisCore’s automated PQC tunnel mesh to replicate workloads seamlessly between IONOS, 3DS OUTSCALE, and Scaleway.',
        jointOutcome:
          'Directly satisfies DORA ICT exit-strategy and concentration-risk requirements mandated by European regulators.',
      },
      {
        index: '03',
        track: 'IONOS Cloud Marketplace & Channel Network',
        title: 'Co-Delivery Through European MSPs & Integrators',
        description:
          'Distribute AegisCore ZTNA gateways and autonomous XDR through IONOS Cloud’s European partner network to mid-market enterprises and regional public administrations.',
        jointOutcome:
          'Scales recurring channel adoption across Germany, France, Spain, and the UK.',
      },
      {
        index: '04',
        track: 'Export Credit & Industrial Grid Resilience',
        title: 'Trusted EU Cloud Backing Euler Hermes / Bpifrance Projects',
        description:
          'Combine IONOS Cloud’s German/French sovereign infrastructure with AegisCore’s signed SBOMs and OT substation isolation for cross-border European energy upgrades.',
        jointOutcome:
          'Strengthens ECA technical due diligence across Franco-German industrial consortia.',
      },
    ],
  },
  {
    id: 'ionis',
    shortLabel: 'IONIS Group',
    partnerName: 'IONIS Education Group (EPITA · Epitech · Campus Cyber)',
    partnerType: 'Cybersecurity Talent, R&D & Academic Alliance',
    partnerWebsite: 'https://www.ionis-group.com',
    websiteLabel: 'Visit ionis-group.com',
    headlineBadge: 'France Cyber Talent & R&D',
    summary:
      'IONIS Education Group is France’s largest private higher education group—home to premier computer science and cybersecurity engineering schools EPITA, Epitech, and IONIS-STM, with deep ties to France’s Campus Cyber and COMCYBER defense training. Partnering with IONIS builds a sovereign R&D pipeline, live red-team validation labs, and next-generation SOC talent.',
    qualificationFacts: [
      'Home to EPITA and Epitech—flagship French engineering schools training sovereign cybersecurity & systems architects',
      'Active engagement with France’s Campus Cyber ecosystem and national cyberdefense pathways (COMCYBER)',
      'Project-based engineering curriculum ideal for OpenBSD/Linux kernel security, PQC benchmarking, and SOAR labs',
      'Pan-European campus footprint enabling joint cyber-range exercises and industrial security certification',
    ],
    ecosystemHeading: 'IONIS Academic & Cyber-Range Collaboration Pillars',
    ecosystemSummary:
      'Bridging AegisCore’s live autonomous XDR sandbox with IONIS engineering schools accelerates peer-reviewed post-quantum research and builds certified AegisCore operators across Europe:',
    complementaryEcosystemPeers: [
      'EPITA (Cybersecurity & Systems Engineering)',
      'Epitech (Applied Software & AI Security)',
      'IONIS-STM (Tech & Risk Management)',
      'Campus Cyber France Ecosystem',
    ],
    statusDisclaimer:
      'Status: Target Academic & Cyber-Research Partnership Blueprint (pre-agreement strategic roadmap—not an active endorsement by IONIS Education Group).',
    pillars: [
      {
        index: '01',
        track: 'Live Cyber-Range & Sandbox Labs',
        title: 'Hands-On Autonomous SOC & Red-Team Training',
        description:
          'Provide EPITA and Epitech cybersecurity cohorts with sandboxed access to AegisCore’s Virtual Rule Sandbox, PQC downgrade simulations, and multi-OS firewall orchestration labs.',
        jointOutcome:
          'Graduates enter regulated European enterprises already fluent in AegisCore workflows and sovereign defense.',
      },
      {
        index: '02',
        track: 'Applied Post-Quantum & Kernel R&D',
        title: 'Joint Research on ML-KEM, eBPF & RISC-V Efficiency',
        description:
          'Sponsor capstone engineering projects benchmarking ML-KEM-768 / Kyber-1024 latency overhead, OpenBSD PF automation, and low-power RISC-V inference for green data centers.',
        jointOutcome:
          'Produces transparent, peer-reviewed benchmarks that strengthen investor and auditor trust.',
      },
      {
        index: '03',
        track: 'Campus Cyber & Defense Readiness',
        title: 'Threat Intelligence & Darknet Exercise Co-Innovation',
        description:
          'Collaborate within the Campus Cyber ecosystem on automated CISA KEV correlation, IoT firmware vulnerability discovery, and critical-infrastructure tabletop exercises.',
        jointOutcome:
          'Keeps AegisCore’s detection heuristics sharpened against real-world adversary TTPs.',
      },
      {
        index: '04',
        track: 'Sovereign Talent & Certification Pipeline',
        title: 'Certified AegisCore Engineers for Enterprise & B2G Clients',
        description:
          'Establish internships, apprenticeships, and a joint AegisCore Sovereign Operator credential for IONIS-STM and EPITA graduates supporting enterprise and public-sector deployments.',
        jointOutcome:
          'Solves the European SOC staffing shortage for our customers and partner MSSPs.',
      },
    ],
  },
  {
    id: 'google',
    shortLabel: 'Google Cloud / S3NS',
    partnerName: 'Google Cloud (Sovereign Controls & S3NS by Open-Source HSM (Nitrokey NetHSM))',
    partnerType: 'Hyperscale Security, Assured Workloads & SecNumCloud 3.2 via S3NS',
    partnerWebsite: 'https://cloud.google.com/sovereign-cloud',
    websiteLabel: 'Visit Google Sovereign Cloud',
    headlineBadge: 'S3NS SecNumCloud & Assured Workloads',
    summary:
      'Google Cloud enables regulated European workloads through Assured Workloads, Sovereign Controls by Partners, and S3NS—the French joint venture with Open-Source HSM (Nitrokey NetHSM) operating PREMI3NS, a Google Cloud-powered Trusted Cloud qualified ANSSI SecNumCloud 3.2. Integrating AegisCore adds unified multi-cloud XDR, post-quantum ZTNA, and OT/IoT defense across hybrid Google Cloud and S3NS estates.',
    qualificationFacts: [
      'S3NS (Open-Source HSM (Nitrokey NetHSM) + Google Cloud joint venture) delivers PREMI3NS Trusted Cloud qualified ANSSI SecNumCloud 3.2 in France',
      'Google Cloud Assured Workloads enforces EU data residency, personnel access boundaries, and service restrictions',
      'External Key Management (Cloud EKM) and Customer-Managed Encryption Keys (CMEK) preserve local cryptographic custody',
      'Enterprise-grade Google Kubernetes Engine (GKE), Cloud Audit Logs, and global threat intelligence interoperability',
    ],
    ecosystemHeading: 'Google Cloud & S3NS Integration Architecture',
    ecosystemSummary:
      'AegisCore complements Google Cloud’s Sovereign Controls and S3NS Trusted Cloud by unifying external HSM/PQC tunnels, on-premises industrial OT enclaves, and multi-cloud SecNumCloud evidence archives:',
    complementaryEcosystemPeers: [
      'S3NS PREMI3NS (Open-Source HSM (Nitrokey NetHSM) + Google Cloud)',
      'Assured Workloads (EU Sovereign Controls)',
      'Cloud EKM / CMEK (External Key Custody)',
      'GKE & Cloud Audit Logs Telemetry',
    ],
    statusDisclaimer:
      'Status: Target Cloud & Security Integration Blueprint (pre-agreement strategic roadmap—not an active endorsement by Google LLC or S3NS).',
    pillars: [
      {
        index: '01',
        track: 'S3NS Trusted Cloud & Assured Workloads Monitoring',
        title: 'Continuous Sovereign Control & Policy Verification',
        description:
          'Ingest Google Cloud Assured Workloads compliance status, Cloud Audit Logs, and `gcp.restrictServiceUsage` enforcement directly into AegisCore’s SOC dashboard.',
        jointOutcome:
          'Gives CISOs and auditors one sovereign compliance ledger spanning S3NS, OUTSCALE, Scaleway, and on-prem sites.',
      },
      {
        index: '02',
        track: 'Hybrid Cloud-to-OT Quantum-Safe Connectivity',
        title: 'ML-KEM-768 / Kyber-1024 Tunnels to GKE & Cloud VPCs',
        description:
          'Connect industrial substations, maritime ports, and core banking mainframes to Google Cloud / S3NS workloads over quantum-safe tunnels with automated classical-fallback blocking.',
        jointOutcome:
          'Bridges legacy physical infrastructure with hyperscale cloud analytics without exposing OT networks.',
      },
      {
        index: '03',
        track: 'External Key Custody (Cloud EKM) & Signed Archives',
        title: 'European HSM Key Control & SecNumCloud Evidence Vault',
        description:
          'Pair Google Cloud EKM / CMEK cryptographic boundaries with AegisCore’s AES-256-GCM Compliance Artifacts Vault, bundling signed SBOMs, tunnel certs, and daily incident reports.',
        jointOutcome:
          'Meets strict institutional, DORA, and national-security key sovereignty mandates.',
      },
      {
        index: '04',
        track: 'Multi-Cloud Resilience for Regulated Banks & Investors',
        title: 'Zero Concentration Risk Across EU & Hyperscale Clouds',
        description:
          'Enable financial institutions and infrastructure sponsors to run analytics on Google Cloud / S3NS while maintaining active sovereign failover across European cloud providers.',
        jointOutcome:
          'Directly satisfies DORA multi-cloud exit testing and lowers operational risk for institutional capital.',
      },
    ],
  },
  {
    id: 'microsoft',
    shortLabel: 'Microsoft Azure / Bleu',
    partnerName: 'Microsoft Azure (Cloud for Sovereignty & Bleu by Orange / Capgemini)',
    partnerType: 'Hyperscale Enterprise Cloud, Confidential Computing & SecNumCloud 3.2 Target (Bleu)',
    partnerWebsite: 'https://www.microsoft.com/en-us/industry/sovereignty/cloud',
    websiteLabel: 'Visit Microsoft Sovereign Cloud',
    headlineBadge: 'Bleu SecNumCloud Target & Confidential AI',
    summary:
      'Microsoft delivers regulated European cloud infrastructure through Microsoft Cloud for Sovereignty, the EU Data Boundary, and Bleu—the French trusted cloud joint venture founded by Orange and Capgemini engineered for ANSSI SecNumCloud 3.2 qualification. Pairing Azure / Bleu with AegisCore adds multi-OS kernel enforcement, PQC + QKD interconnects, and direct Microsoft Sentinel ASIM / Defender XDR correlation.',
    qualificationFacts: [
      'Bleu (Orange + Capgemini joint venture) operates dedicated French Azure regions engineered for ANSSI SecNumCloud 3.2 qualification',
      'Azure Confidential Computing (AMD SEV-SNP & Intel TDX) protects AI model weights and sensitive data in use',
      'Azure Managed HSM & Double Key Encryption (DKE) enforce European customer-controlled cryptographic custody',
      'Native interoperability with Microsoft Sentinel (ASIM), Microsoft Entra ID P2 Continuous Access Evaluation, and Azure Arc hybrid clusters',
    ],
    ecosystemHeading: 'Microsoft Azure & Bleu Sovereign Integration Architecture',
    ecosystemSummary:
      'AegisCore extends Microsoft Cloud for Sovereignty and Bleu across hybrid on-premises, OT/ICS, and multi-cloud AI campuses with quantum-safe tunnels and unified forensic custody:',
    complementaryEcosystemPeers: [
      'Bleu Cloud de Confiance (Orange + Capgemini)',
      'Microsoft Sentinel ASIM & Defender XDR',
      'Azure Confidential VMs & Managed HSM (DKE)',
      'Microsoft Entra ID P2 + Azure Arc Hybrid',
    ],
    statusDisclaimer:
      'Status: Target Cloud & Security Integration Blueprint (pre-agreement strategic roadmap—not an active endorsement by Microsoft Corporation or Bleu).',
    pillars: [
      {
        index: '01',
        track: 'Bleu Trusted Cloud & EU Data Boundary Governance',
        title: 'Continuous SecNumCloud & Sovereign Landing Zone Verification',
        description:
          'Continuously audit Azure Sovereign Landing Zone policies, EU Data Boundary residency locks, and Bleu enclave compliance directly inside AegisCore’s governance console.',
        jointOutcome:
          'Unifies Azure / Bleu compliance evidence alongside Google Cloud / S3NS, Oracle EU Sovereign, and 3DS OUTSCALE.',
      },
      {
        index: '02',
        track: 'Microsoft Sentinel ASIM & Entra ID Zero-Trust Sync',
        title: 'Bidirectional ASIM Telemetry & Hardware FIDO2 Containment',
        description:
          'Stream SHA-256 signed eBPF/XDP and OT telemetry into Microsoft Sentinel Data Collection Rules (ASIM JSON) while enforcing Entra ID P2 CAE session revocations in seconds.',
        jointOutcome:
          'Eliminates blind spots between enterprise Microsoft 365 / Azure estates and sovereign bare-metal firewalls.',
      },
      {
        index: '03',
        track: 'Quantum-Safe ExpressRoute & 1 GW AI Campus Hosting',
        title: 'PQC (ML-KEM-1024) + ETSI QKD Optical Trunks for AI Clusters',
        description:
          'Wrap Azure ExpressRoute and Bleu dark-fiber interconnects in NIST FIPS 203 ML-KEM-1024 and BSI CatKDF QKD key mixing to protect hyperscale AI training and sovereign inference traffic.',
        jointOutcome:
          'Prevents Harvest-Now-Decrypt-Later interception on high-bandwidth AI campus links.',
      },
      {
        index: '04',
        track: 'DORA Multi-Cloud Exit & Active Directory Forest Recovery',
        title: 'Non-AD Air-Gapped Clean-Room Recovery & Portability',
        description:
          'Pair Azure / Bleu production workloads with ANSSI-aligned non-AD air-gapped clean-room backups and automated DORA multi-cloud exit drills.',
        jointOutcome:
          'Satisfies Tier-1 banking, energy, and cyber-insurance underwriting resilience covenants.',
      },
    ],
  },
  {
    id: 'oracle',
    shortLabel: 'Oracle Cloud / OCI EU',
    partnerName: 'Oracle Cloud Infrastructure (OCI EU Sovereign Cloud & Dedicated Region)',
    partnerType: 'EU Sovereign Cloud, Dedicated Region / Alloy & Bare-Metal GPU Superclusters',
    partnerWebsite: 'https://www.oracle.com/cloud/sovereign-cloud/european-union/',
    websiteLabel: 'Visit Oracle EU Sovereign Cloud',
    headlineBadge: 'OCI EU Sovereign & Dedicated AI Campus',
    summary:
      'Oracle Cloud Infrastructure (OCI) EU Sovereign Cloud operates physically and logically isolated European regions (Frankfurt & Madrid) under separate EU legal entities with EU-resident operations—complemented by OCI Dedicated Region and Oracle Alloy for hosting full hyperscale services inside a Project Owner’s own 1 GW waterless AI datacenter campus.',
    qualificationFacts: [
      'OCI EU Sovereign Cloud (Frankfurt & Madrid) is operated strictly by EU legal entities and EU-resident personnel with zero data egress outside the EU',
      'OCI Dedicated Region & Oracle Alloy bring full OCI bare-metal GPU superclusters and Exadata Cloud directly inside customer-owned sovereign facilities',
      'Ultra-low-latency RDMA RoCEv2 bare-metal GPU networking engineered for gigawatt-scale sovereign AI training and national models',
      'OCI Vault FIPS 140-3 Level 3 HSMs, External Key Management, and Autonomous Database zero-trust encryption with zero hidden egress penalties',
    ],
    ecosystemHeading: 'Oracle OCI EU Sovereign & Dedicated Region Architecture',
    ecosystemSummary:
      'AegisCore wraps OCI EU Sovereign Cloud, Dedicated Region campuses, and bare-metal GPU fabrics in multi-OS perimeter defense, PQC/QKD optical encryption, and DORA/NIS2 auditability:',
    complementaryEcosystemPeers: [
      'OCI EU Sovereign Cloud (Frankfurt & Madrid)',
      'OCI Dedicated Region & Oracle Alloy',
      'OCI Bare-Metal GPU Superclusters (RDMA)',
      'OCI Vault FIPS 140-3 L3 HSM & Cloud Guard',
    ],
    statusDisclaimer:
      'Status: Target Cloud & AI Infrastructure Integration Blueprint (pre-agreement strategic roadmap—not an active endorsement by Oracle Corporation).',
    pillars: [
      {
        index: '01',
        track: 'OCI EU Sovereign Cloud & Dedicated Region Readiness',
        title: 'Turnkey 1 GW Sovereign Campus & Alloy Hosting Architecture',
        description:
          'Align purpose-built zero-water (WUE 0.00 L/kWh) sovereign datacenter halls with OCI Dedicated Region / Oracle Alloy power, cooling, physical security, and dark-fiber specifications.',
        jointOutcome:
          'Enables Project Owners to host Oracle sovereign cloud and AI factories with full EU legal and operational autonomy.',
      },
      {
        index: '02',
        track: 'Bare-Metal GPU Fabric & RDMA Micro-Segmentation',
        title: 'eBPF / XDP & EVPN-VXLAN Isolation for Multi-Tenant AI Clusters',
        description:
          'Enforce line-rate north-south and east-west tenant isolation across OCI bare-metal GPU pods and Exadata enclaves without introducing latency into RDMA compute fabrics.',
        jointOutcome:
          'Protects proprietary AI weights and regulated financial/defense datasets on shared physical campuses.',
      },
      {
        index: '03',
        track: 'Post-Quantum FastConnect & Optical QKD Key Custody',
        title: 'OCI Vault HSM + NIST FIPS 203–206 + ETSI GS QKD 014 Backbone',
        description:
          'Integrate OCI Vault FIPS 140-3 HSM custody with AegisCore’s triple-hybrid Classical + ML-KEM-1024 + QKD FastConnect optical trunks between sovereign sites.',
        jointOutcome:
          'Delivers provable long-term cryptographic sovereignty for multi-decade database and AI archives.',
      },
      {
        index: '04',
        track: 'Unified Tri-Hyperscaler + EU Sovereign Multi-Cloud Fabric',
        title: 'Interoperable Governance Across Oracle, Microsoft, Google & EU Clouds',
        description:
          'Operate a single zero-trust policy, SIEM/SOAR, and DORA/NIS2 compliance plane spanning Oracle OCI EU, Microsoft Azure/Bleu, Google Cloud/S3NS, and 3DS OUTSCALE.',
        jointOutcome:
          'Eliminates single-vendor lock-in for sovereign governments, banks, and gigawatt-scale AI campus sponsors.',
      },
    ],
  },
];

export const OUTSCALE_PARTNERSHIP_BLUEPRINT = STRATEGIC_PARTNER_BLUEPRINTS[0];
