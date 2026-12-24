export type ComplianceFrameworkId = 'secnumcloud' | 'lpm' | 'nis2';

export type IntegrationCategory =
  | 'iaas_paas'
  | 'saas_crisis'
  | 'pdis_pris_soc'
  | 'cyber_product'
  | 'csirt_reporting';

export type ConnectorLifecycleState = 'connected' | 'staged' | 'available';

export interface RegulatoryFrameworkSummary {
  id: ComplianceFrameworkId;
  name: string;
  authority: string;
  legalBasis: string;
  keyRequirements: string[];
  integrationMandate: string;
}

export interface SovereignComplianceIntegration {
  id: string;
  providerName: string;
  qualifiedServiceScope: string;
  category: IntegrationCategory;
  categoryLabel: string;
  frameworks: ComplianceFrameworkId[];
  secNumCloudStatus:
    | 'Qualified 3.2'
    | 'Qualified 3.2 (Composition)'
    | 'In Progress (Instruction)'
    | 'Aligned / Trajectory'
    | 'N/A (Cyber / Regulatory)';
  anssiQualificationOrVisa: string;
  lpmOivApplicability: string;
  nis2RecyfAlignment: string;
  jurisdictionAndOwnership: string;
  integrationProtocol: string;
  telemetryIngested: string;
  defaultState: ConnectorLifecycleState;
  officialReferenceUrl: string;
  officialReferenceLabel: string;
  architectureNote: string;
  connectorConfigSnippet: string;
}

export const REGULATORY_FRAMEWORKS: RegulatoryFrameworkSummary[] = [
  {
    id: 'secnumcloud',
    name: 'ANSSI SecNumCloud 3.2',
    authority: 'ANSSI (France)',
    legalBasis: 'Référentiel SecNumCloud v3.2 · Doctrine « Cloud au Centre »',
    keyRequirements: [
      'Service-specific qualification (IaaS, PaaS, CaaS, or SaaS) verified in ANSSI official registry — never company-wide.',
      'Legal immunity against non-EU extraterritorial laws (US CLOUD Act, FISA §702) with EU headquarters & capital governance.',
      'Strict EU data storage, administration, and operational support localization with strong cryptographic isolation.',
    ],
    integrationMandate:
      'Pin sensitive AegisCore telemetry vaults, SOAR orchestration, and crisis collaboration onto SecNumCloud 3.2 qualified services.',
  },
  {
    id: 'lpm',
    name: 'LPM (Military Programming Law · OIV)',
    authority: 'ANSSI & SGDSN (France)',
    legalBasis: 'Loi de Programmation Militaire (Art. 22) · SIIV / OIV Decrees',
    keyRequirements: [
      'Mandatory security rules, homologation, and incident reporting for Opérateurs d’Importance Vitale (OIV).',
      'Detection and incident response operated via ANSSI-qualified PDIS (SOC) and PRIS (CSIRT) providers; audits via PASSI.',
      'Deployment of ANSSI Visa de Sécurité products (CSPN, Common Criteria EAL3+/EAL4+, Qualification Élémentaire/Standard/Renforcée).',
    ],
    integrationMandate:
      'Bridge AegisCore XDR with ANSSI-qualified firewalls, EDR, NDR, PAM, encryption suites, and PDIS/PRIS escalation pipelines.',
  },
  {
    id: 'nis2',
    name: 'NIS2 Directive & ANSSI ReCyF',
    authority: 'EU Commission & ANSSI / CERT-FR',
    legalBasis: 'Directive (EU) 2022/2555 · French Projet de loi Résilience · ReCyF',
    keyRequirements: [
      'ANSSI ReCyF translates NIS2 Art. 21 into 20 auditable objectives for Essential Entities (EE) and 15 for Important Entities (EI).',
      'Mandatory cascading CERT-FR notification via MonEspaceNIS2: 24h Early Warning, 72h Detailed Assessment + IoCs, 1-Month Final Report.',
      'ICT supply-chain risk governance encouraging European sovereign cloud and strong encryption controls.',
    ],
    integrationMandate:
      'Automate 24h/72h/1-month STIX/CERT-FR evidence packaging and map every cloud & security integration directly to ReCyF controls.',
  },
];

export const SOVEREIGN_COMPLIANCE_INTEGRATIONS: SovereignComplianceIntegration[] = [
  // =========================================================================
  // 1. SOVEREIGN IaaS / PaaS (SecNumCloud 3.2 Qualified & Trajectories)
  // =========================================================================
  {
    id: 'outscale-snc',
    providerName: '3DS OUTSCALE (Dassault Systèmes)',
    qualifiedServiceScope: 'IaaS Cloud on Demand (cloudgouv-eu-west-1) · OKS Dedicated PaaS · OOS',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (IaaS)',
    lpmOivApplicability: 'OIV / SIIV Sensitive Workload Hosting & Dedicated Tenancy',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (Cloud Supply Chain) · Obj. 14 (Network Partitioning) · Obj. 17 (Logging)',
    jurisdictionAndOwnership: 'France · 100% Dassault Systèmes (EU Law, Zero CLOUD Act)',
    integrationProtocol: 'OAPI v1 (AWS4-HMAC-SHA256) · OKS v2 + X-OTP-Code MFA · OOS S3 WORM',
    telemetryIngested: 'ReadVmsHealth, ReadNets, ReadSecurityGroups, 32-day OMS ReadApiLogs',
    defaultState: 'connected',
    officialReferenceUrl: 'https://docs.outscale.com/api',
    officialReferenceLabel: 'docs.outscale.com/api',
    architectureNote:
      'Active primary sovereign cloud connector in AegisCore. Enforces dedicated host tenancy, zero 0.0.0.0/0 security group drift, and immutable OOS WORM archival.',
    connectorConfigSnippet: `connector: outscale_secnumcloud_v1
region: cloudgouv-eu-west-1
auth: AWS4-HMAC-SHA256 + X-OTP-Code
probes: [ReadVmsHealth, ReadNets, ReadSecurityGroups, ReadApiLogs]
compliance_tags: [SecNumCloud-3.2, LPM-OIV, NIS2-ReCyF]`,
  },
  {
    id: 'ovhcloud-snc',
    providerName: 'OVHcloud',
    qualifiedServiceScope: 'Hosted Private Cloud (VMware on OVHcloud) · Baremetal Pod · SNC Cloud Platform',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (Multiple IaaS Services)',
    lpmOivApplicability: 'OIV Private Infrastructure & Isolated Bare Metal Enclaves',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (ICT Supply Chain) · Obj. 15 (Continuity & Backup)',
    jurisdictionAndOwnership: 'France · European Public Company (Roubaix / Gravelines / Strasbourg)',
    integrationProtocol: 'OVHcloud APIv6 (Signed SHA1/OAuth2) · vSphere Audit · OpenStack Telemetry',
    telemetryIngested: 'Dedicated cluster health, vRack private network ACLs, IAM & KMS audit trails',
    defaultState: 'staged',
    officialReferenceUrl: 'https://api.ovh.com/',
    officialReferenceLabel: 'api.ovh.com',
    architectureNote:
      'Qualification applies strictly to designated SecNumCloud scopes (Hosted Private Cloud / Baremetal Pod / SNC Platform), not standard public cloud instances.',
    connectorConfigSnippet: `connector: ovhcloud_snc_pod
endpoint: https://eu.api.ovh.com/1.0
scope: [dedicatedCloud, vrack, me/api/log]
secnumcloud_boundary: Baremetal-Pod-FR-GRA`,
  },
  {
    id: 'cloud-temple-snc',
    providerName: 'Cloud Temple',
    qualifiedServiceScope: 'IaaS Cloud Temple · Sovereign PaaS (OpenShift / Managed Containers)',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (IaaS & PaaS)',
    lpmOivApplicability: 'Critical Industry, Banking & OIV Regulated Workloads',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (Sovereign PaaS) · Obj. 16 (Resilience & DRP)',
    jurisdictionAndOwnership: 'France · Independent French Sovereign Cloud Operator',
    integrationProtocol: 'Cloud Temple Shiva REST API (PAT/OIDC) · OpenShift Audit Webhook · Syslog-TLS',
    telemetryIngested: 'Shiva tenant compute health, OpenShift RBAC/admission logs, immutable backup proofs',
    defaultState: 'available',
    officialReferenceUrl: 'https://docs.cloud-temple.com/',
    officialReferenceLabel: 'docs.cloud-temple.com',
    architectureNote:
      'One of the few providers holding SecNumCloud 3.2 qualification across both IaaS and PaaS layers, reducing compliance inheritance gaps for containerized SOC workloads.',
    connectorConfigSnippet: `connector: cloud_temple_shiva
api_url: https://shiva.cloud-temple.com/api/v1
auth: bearer_pat_scoped
streams: [compute_health, openshift_audit, backup_compliance]`,
  },
  {
    id: 's3ns-thales-snc',
    providerName: 'S3NS (Open-Source HSM (Nitrokey NetHSM) & Google Cloud)',
    qualifiedServiceScope: 'PREMI3NS Trusted Cloud (Local Sovereign IaaS / Managed GKE · Open-Source HSM (Nitrokey NetHSM) Operated)',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (Sovereign Local Cloud) · Cloud EKM',
    lpmOivApplicability: 'OIV & Public Sector Cloud Modernization under French Governance',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (Sovereign Controls) · Obj. 12 (External Key Custody)',
    jurisdictionAndOwnership: 'France · Majority-Owned & Operated Independently by Open-Source HSM (Nitrokey NetHSM)',
    integrationProtocol: 'Assured Workloads API · GKE v1 · Cloud Audit Logs · Open-Source HSM (Nitrokey NetHSM) EKM',
    telemetryIngested: 'VPC-SC perimeter alerts, Open-Source HSM (Nitrokey NetHSM) Cloud EKM key attestations, GKE shielded node health',
    defaultState: 'connected',
    officialReferenceUrl: 'https://www.s3ns.io/',
    officialReferenceLabel: 's3ns.io',
    architectureNote:
      'Active connector in AegisCore. Separates cryptographic root-of-trust via Open-Source HSM-backed EKM and EU-resident operational personnel.',
    connectorConfigSnippet: `connector: s3ns_premi3ns_trusted
region: s3ns-fr-paris
auth: workforce_identity_federation_eu
ekm_custody: openbao_nethsm_oss_hsm`,
  },
  {
    id: 'numspot-snc',
    providerName: 'NumSpot',
    qualifiedServiceScope: 'Sovereign Public Cloud IaaS (Backed by Caisse des Dépôts, Docaposte, 3DS, Bouygues)',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (IaaS)',
    lpmOivApplicability: 'Public Administration, Health & Critical Infrastructure Enclaves',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (Trusted Cloud) · Obj. 14 (Network Isolation)',
    jurisdictionAndOwnership: 'France · Institutional French Consortium (Banque des Territoires / Docaposte)',
    integrationProtocol: 'OAPI-Compatible REST (SigV4) · Prometheus / OpenTelemetry Export',
    telemetryIngested: 'VPC routing & firewall rules, IAM access events, sovereign compute availability',
    defaultState: 'available',
    officialReferenceUrl: 'https://numspot.com/',
    officialReferenceLabel: 'numspot.com',
    architectureNote:
      'Shares API ergonomics with OUTSCALE OAPI while offering multi-provider French institutional sovereignty for DORA/NIS2 exit-strategy resilience.',
    connectorConfigSnippet: `connector: numspot_sovereign_iaas
endpoint: https://api.eu-fr-1.numspot.com/v1
auth: sigv4_mfa
sync_interval_sec: 30`,
  },
  {
    id: 'orange-cloud-avenue-snc',
    providerName: 'Orange Business — Cloud Avenue SecNum',
    qualifiedServiceScope: 'Cloud Avenue SecNum / SecNum Dynamic IaaS',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (IaaS)',
    lpmOivApplicability: 'OIV Telecom, Energy & Government Private Cloud Hosting',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (Trusted Infrastructure) · Obj. 16 (High Availability)',
    jurisdictionAndOwnership: 'France · Orange Group (French Tier-3+ Sovereign Data Centers)',
    integrationProtocol: 'Cloud Avenue API (vCloud Director REST) · NSX-T Edge Audit · Syslog-TLS',
    telemetryIngested: 'Edge gateway firewall drift, tenant VDC health, administrative access audit logs',
    defaultState: 'available',
    officialReferenceUrl: 'https://cloud.orange-business.com/',
    officialReferenceLabel: 'cloud.orange-business.com',
    architectureNote:
      'Pairs naturally with Orange Cyberdefense PDIS/PRIS services for unified OIV infrastructure + SOC compliance.',
    connectorConfigSnippet: `connector: orange_cloud_avenue_secnum
endpoint: https://api.cloudavenue.orange-business.com/v1
streams: [edge_firewall_audit, vdc_health, iam_events]`,
  },
  {
    id: 'worldline-snc',
    providerName: 'Worldline Cloud Services',
    qualifiedServiceScope: 'Worldline Sovereign IaaS / Payment-Grade Secure Hosting',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud Qualified · PCI-DSS · HDS',
    lpmOivApplicability: 'Financial Sector OIV & Critical Payment Systems (DORA + LPM)',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (ICT Third-Party) · NIS2 Banking/Financial Resilience',
    jurisdictionAndOwnership: 'France · Worldline European Sovereign Operations',
    integrationProtocol: 'Sovereign Telemetry REST API · CEF/Syslog-TLS · HSM Audit Feed',
    telemetryIngested: 'Payment enclave posture, HSM cryptographic status, access control anomalies',
    defaultState: 'available',
    officialReferenceUrl: 'https://worldline.com/',
    officialReferenceLabel: 'worldline.com',
    architectureNote:
      'Ideal sovereign integration target when AegisCore monitors banking, payment clearing, or DORA + NIS2 overlapping entities.',
    connectorConfigSnippet: `connector: worldline_sovereign_cloud
auth: mtls_client_cert
feeds: [enclave_posture, hsm_audit, perimeter_cef]`,
  },
  {
    id: 'cegedim-cloud-snc',
    providerName: 'Cegedim.cloud',
    qualifiedServiceScope: 'Cegedim Sovereign Infrastructure (HDS & SecNumCloud Aligned Enclaves)',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud Qualified Scope · HDS Certified · ISO 27001',
    lpmOivApplicability: 'Critical Healthcare Infrastructure & Sensitive Clinical Data Enclaves',
    nis2RecyfAlignment: 'NIS2 Health Sector (Annex I Essential Entity) · ReCyF Obj. 11 & 15',
    jurisdictionAndOwnership: 'France · Cegedim Group (100% French Tier-4 Data Centers)',
    integrationProtocol: 'Private API Gateway (mTLS) · Syslog RFC 5424 over TLS 1.3',
    telemetryIngested: 'Health enclave isolation telemetry, backup integrity, IAM access trails',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.cegedim.cloud/',
    officialReferenceLabel: 'cegedim.cloud',
    architectureNote:
      'Covers dual HDS (Hébergeur de Données de Santé) + NIS2 Essential Entity obligations for hospital groups and biotech operators.',
    connectorConfigSnippet: `connector: cegedim_cloud_hds_snc
transport: tls13_mtls
compliance_profile: [HDS, SecNumCloud, NIS2-Health]`,
  },
  {
    id: 'scaleway-eu',
    providerName: 'Scaleway (Iliad Group)',
    qualifiedServiceScope: 'Elastic Metal Bare Metal · Kapsule K8s · Managed RDB (fr-par DC5 / nl-ams)',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'nis2'],
    secNumCloudStatus: 'Aligned / Trajectory',
    anssiQualificationOrVisa: 'ISO 27001 · HDS · EU Sovereign (SecNumCloud Trajectory)',
    lpmOivApplicability: 'Non-SIIV Sovereign Workloads & Dedicated Bare Metal Isolation',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (EU Supply Chain) · Obj. 15 (Multi-AZ Resilience)',
    jurisdictionAndOwnership: 'France · 100% Iliad Group (EU Law, Paris DC5 Water-Cooled)',
    integrationProtocol: 'Scaleway REST API (X-Auth-Token) · Audit Trail · S3 Object Lock',
    telemetryIngested: 'Bare metal BMC/health, Kapsule Cilium policies, IAM Audit Trail events',
    defaultState: 'connected',
    officialReferenceUrl: 'https://www.scaleway.com/en/developers/api/',
    officialReferenceLabel: 'scaleway.com/developers/api',
    architectureNote:
      'Active connector in AegisCore. Provides EU-sovereign multi-cloud redundancy and single-tenant Elastic Metal hardware isolation.',
    connectorConfigSnippet: `connector: scaleway_eu_sovereign
regions: [fr-par, nl-ams]
auth: x_auth_token_iam
probes: [baremetal_servers, k8s_kapsule, audit_trail]`,
  },
  {
    id: 'bleu-trust-cloud',
    providerName: 'Bleu (Orange & Capgemini — Cloud de Confiance)',
    qualifiedServiceScope: 'Sovereign Microsoft Azure & M365 Isolated Operator (France)',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'nis2'],
    secNumCloudStatus: 'In Progress (Instruction)',
    anssiQualificationOrVisa: 'SecNumCloud 3.2 Qualification In Progress (En cours d’instruction)',
    lpmOivApplicability: 'Target Architecture for OIV / Public Sector Microsoft Workloads Post-Qualification',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (Sovereign Cloud Roadmap) · Identity & M365 Telemetry',
    jurisdictionAndOwnership: 'France · Independent French Company (Orange & Capgemini)',
    integrationProtocol: 'Sovereign Graph API · Azure Monitor Event Hub · Sentinel Connector',
    telemetryIngested: 'Entra ID sovereign sign-in logs, M365 audit events, Azure Policy compliance state',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.bleucloud.fr/',
    officialReferenceLabel: 'bleucloud.fr',
    architectureNote:
      'Track qualification milestone in ANSSI monthly registry before placing restricted LPM/SecNumCloud production workloads onto Bleu.',
    connectorConfigSnippet: `connector: bleu_sovereign_azure_preview
qualification_gate: require_anssi_snc32_issued
streams: [entra_audit, policy_compliance, sentinel_incidents]`,
  },
  {
    id: 'oracle-oci-eu-sovereign',
    providerName: 'Oracle Cloud (OCI EU Sovereign Cloud & Alloy)',
    qualifiedServiceScope: 'EU Sovereign Realm (eu-frankfurt-2 / eu-madrid-2) · Dedicated Region & Sovereign Alloy',
    category: 'iaas_paas',
    categoryLabel: 'Sovereign IaaS / PaaS',
    frameworks: ['secnumcloud', 'nis2'],
    secNumCloudStatus: 'Aligned / Trajectory',
    anssiQualificationOrVisa: 'BSI C5 · ISO 27001 · EU Sovereign Dedicated Realm (Zero US Access)',
    lpmOivApplicability: 'Sovereign Database, Exadata & Dedicated AI GPU Enclaves under EU Legal Entities',
    nis2RecyfAlignment: 'ReCyF Obj. 11 (Sovereign Cloud Supply Chain) · Obj. 12 (External HSM / OCI Vault)',
    jurisdictionAndOwnership: 'EU Legal Entities (Frankfurt / Madrid) · EU-Resident Support & Operations',
    integrationProtocol: 'OCI REST API (RSA-PSS/SHA-256) · Cloud Guard · Service Connector Hub · OCI Vault HSM',
    telemetryIngested: 'Cloud Guard posture detectors, OCI Audit logs, VCN Flow Logs, Exadata/GPU enclave telemetry',
    defaultState: 'connected',
    officialReferenceUrl: 'https://docs.oracle.com/en-us/iaas/Content/General/Concepts/eusovereigncloud.htm',
    officialReferenceLabel: 'docs.oracle.com/eusovereigncloud',
    architectureNote:
      'Active connector in AegisCore. Operates in an isolated EU commercial realm with separate EU legal entities, EU-resident operations, and sovereign FastConnect interconnects.',
    connectorConfigSnippet: `connector: oracle_oci_eu_sovereign
realm: oc19 (eu-frankfurt-2, eu-madrid-2)
auth: oci_api_key_fips140_3
streams: [cloud_guard, oci_audit, vcn_flow_logs, vault_hsm]`,
  },

  // =========================================================================
  // 2. SOVEREIGN SaaS & CRISIS COLLABORATION (SecNumCloud 3.2 / CSPN)
  // =========================================================================
  {
    id: 'oodrive-snc',
    providerName: 'Oodrive (Work · Meet · Sign)',
    qualifiedServiceScope: 'End-to-End SecNumCloud 3.2 Sovereign Document Vault & Crisis Room',
    category: 'saas_crisis',
    categoryLabel: 'Sovereign SaaS / Crisis',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (Full Stack SaaS + Infra)',
    lpmOivApplicability: 'Board / OIV Forensic Dossier Exchange & Out-of-Band Crisis Docs',
    nis2RecyfAlignment: 'ReCyF Obj. 18 (Crisis Management) · Obj. 12 (Data Confidentiality)',
    jurisdictionAndOwnership: 'France · Oodrive SAS (100% French Sovereign)',
    integrationProtocol: 'Oodrive REST API v2 · OIDC/SAML · Signed Audit Log Webhook',
    telemetryIngested: 'Evidence room access logs, forensic PDF vaulting receipts, external share audits',
    defaultState: 'staged',
    officialReferenceUrl: 'https://www.oodrive.com/',
    officialReferenceLabel: 'oodrive.com',
    architectureNote:
      'Recommended out-of-band repository for AegisCore forensic dossiers, ESG compliance PDFs, and LPM/NIS2 regulator evidence packages.',
    connectorConfigSnippet: `connector: oodrive_snc_vault
vault_target: aegiscore-crisis-dossiers
auth: oauth2_mtls
sync: [forensic_pdf_push, audit_access_logs]`,
  },
  {
    id: 'whaller-donjon-snc',
    providerName: 'Whaller Donjon',
    qualifiedServiceScope: 'Sovereign Crisis Collaboration & SOC War-Room Platform (SecNumCloud 3.2)',
    category: 'saas_crisis',
    categoryLabel: 'Sovereign SaaS / Crisis',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2 (Composition)',
    anssiQualificationOrVisa: 'ANSSI SecNumCloud 3.2 Qualified (Composition Model on Qualified IaaS)',
    lpmOivApplicability: 'OIV Out-of-Band Incident War-Room when Corporate Email/AD is Compromised',
    nis2RecyfAlignment: 'ReCyF Obj. 18 (Out-of-Band Crisis Comms) · NIS2 Art. 21(c) Business Continuity',
    jurisdictionAndOwnership: 'France · Whaller SAS (EU Hosted, Zero Extraterritorial Access)',
    integrationProtocol: 'Whaller Webhook & REST API · OIDC Federation',
    telemetryIngested: 'Automated SOAR ALERT room dispatch, crisis sphere membership audit trails',
    defaultState: 'available',
    officialReferenceUrl: 'https://whaller.com/',
    officialReferenceLabel: 'whaller.com',
    architectureNote:
      'First SaaS qualified under ANSSI’s SecNumCloud 3.2 composition model. Ideal target for dispatching AegisCore SLA & P1 incident alerts.',
    connectorConfigSnippet: `connector: whaller_donjon_warroom
trigger_on: [SLA_ALERT, CRITICAL_KILLCHAIN, NIS2_24H_CLOCK]
sphere_id: soc-crisis-cell-fr`,
  },
  {
    id: 'tixeo-private-cloud',
    providerName: 'Tixeo (TixeoPrivateCloud)',
    qualifiedServiceScope: 'End-to-End Encrypted Crisis Videoconferencing on SecNumCloud IaaS',
    category: 'saas_crisis',
    categoryLabel: 'Sovereign SaaS / Crisis',
    frameworks: ['secnumcloud', 'lpm', 'nis2'],
    secNumCloudStatus: 'Qualified 3.2 (Composition)',
    anssiQualificationOrVisa: 'ANSSI CSPN Certified & Qualified · Hosted on SecNumCloud Infrastructure',
    lpmOivApplicability: 'LPM OIV Executive Crisis Bridge & Defense-Grade Video Comms',
    nis2RecyfAlignment: 'ReCyF Obj. 18 (Crisis Management) · Obj. 12 (E2E Cryptography)',
    jurisdictionAndOwnership: 'France · Tixeo SAS (Montpellier, EU Sovereign)',
    integrationProtocol: 'Tixeo Server API · One-Click SOC War-Room Provisioning · Syslog Audit',
    telemetryIngested: 'Encrypted conference session logs, participant auth verification',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.tixeo.com/',
    officialReferenceLabel: 'tixeo.com',
    architectureNote:
      'Provides true client-to-client encryption for multi-party crisis calls when Active Directory or mainstream SaaS tools are untrusted.',
    connectorConfigSnippet: `connector: tixeo_crisis_bridge
mode: TixeoPrivateCloud-SecNumCloud
auto_spawn_on: severity_critical_oiv`,
  },
  {
    id: 'wimi-armoured',
    providerName: 'Wimi Armoured',
    qualifiedServiceScope: 'Sovereign Project & Evidence Collaboration Workspace (SecNumCloud 3.2 Track)',
    category: 'saas_crisis',
    categoryLabel: 'Sovereign SaaS / Crisis',
    frameworks: ['secnumcloud', 'nis2'],
    secNumCloudStatus: 'Aligned / Trajectory',
    anssiQualificationOrVisa: 'SecNumCloud 3.2 Aligned · Zero US CLOUD Act Exposure',
    lpmOivApplicability: 'Cross-Entity Security Audit & Governance Workspace',
    nis2RecyfAlignment: 'ReCyF Obj. 1 (Cyber Governance) · Obj. 18 (Crisis Coordination)',
    jurisdictionAndOwnership: 'France · Cloud Solutions SAS (100% French Capital & Hosting)',
    integrationProtocol: 'Wimi REST API · OIDC SSO · Audit Export Webhook',
    telemetryIngested: 'Compliance artifact uploads, external auditor access trails',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.wimi-teamwork.com/',
    officialReferenceLabel: 'wimi-teamwork.com',
    architectureNote:
      'Suited for continuous NIS2 governance workspaces, supplier questionnaires, and PASSI audit document exchange.',
    connectorConfigSnippet: `connector: wimi_armoured_governance
workspace: nis2-recyf-audit-room
auth: oidc_pkce`,
  },

  // =========================================================================
  // 3. LPM / OIV ANSSI-QUALIFIED PDIS, PRIS & MANAGED SOC PARTNERS
  // =========================================================================
  {
    id: 'orange-cyberdefense-pdis-pris',
    providerName: 'Orange Cyberdefense',
    qualifiedServiceScope: 'ANSSI-Qualified PDIS (Detection) · PRIS (Incident Response) · PASSI (Audit) · PACS',
    category: 'pdis_pris_soc',
    categoryLabel: 'ANSSI PDIS / PRIS / SOC',
    frameworks: ['lpm', 'nis2'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: 'ANSSI Qualified PDIS · PRIS · PASSI-LPM · PACS',
    lpmOivApplicability: 'Full LPM Art. 22 OIV Compliance (Managed Detection, Forensics & Statutory Audits)',
    nis2RecyfAlignment: 'ReCyF Obj. 17 (Detection/SOC) · Obj. 18 (Incident Response) · Obj. 20 (Audit)',
    jurisdictionAndOwnership: 'France · Orange Group (French Sovereign CyberSOC & CSIRT)',
    integrationProtocol: 'STIX/TAXII 2.1 · Syslog-TLS / CEF · Micro-SOC Ticket Escalation API',
    telemetryIngested: 'Bidirectional threat intel IoCs, PDIS escalation tickets, PRIS forensic artifacts',
    defaultState: 'staged',
    officialReferenceUrl: 'https://www.orangecyberdefense.com/',
    officialReferenceLabel: 'orangecyberdefense.com',
    architectureNote:
      'Holds all four major ANSSI service qualifications (PDIS, PRIS, PASSI, PACS), allowing OIVs to satisfy LPM detection and response decrees seamlessly.',
    connectorConfigSnippet: `connector: ocd_pdis_pris_bridge
stix_taxii: https://cti.orangecyberdefense.com/taxii2
escalation_sla: LPM-OIV-15min
qualifications: [PDIS, PRIS, PASSI, PACS]`,
  },
  {
    id: 'nitrokey-cryptech-oss-hsm',
    providerName: 'Nitrokey NetHSM & CrypTech Open-Source HSM',
    qualifiedServiceScope: 'Open-Source Auditable Network HSM · PKCS#11 v3.0 · SoftHSMv2 & liboqs PQC Custody',
    category: 'pdis_pris_soc',
    categoryLabel: 'Sovereign Open-Source HSM',
    frameworks: ['lpm', 'nis2', 'secnumcloud'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: '100% Open-Source Auditable Firmware (Apache-2.0 / BSD-3-Clause) · Zero Proprietary Lock-In',
    lpmOivApplicability: 'Independent Sovereign Key Custody for Defense, Energy & Critical Infrastructure',
    nis2RecyfAlignment: 'NIS2 Art. 21(2)(h) Cryptographic Custody · ReCyF Obj. 17 Auditability',
    jurisdictionAndOwnership: 'Germany / EU · Nitrokey GmbH (Berlin) & CrypTech Open Hardware Project',
    integrationProtocol: 'PKCS#11 v3.0 (`libnethsm_pkcs11.so` / `libsofthsm2.so`) · Mutual-TLS REST API',
    telemetryIngested: 'PKCS#11 slot health, Shamir M-of-N quorum ceremonies, ML-DSA-65 signing audit chains',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.nitrokey.com/products/nethsm',
    officialReferenceLabel: 'nitrokey.com/products/nethsm',
    architectureNote:
      'Eliminates closed-source HSM vendor lock-in and proprietary partnership dependencies via fully auditable open-source hardware and PKCS#11 firmware.',
    connectorConfigSnippet: `connector: nethsm_cryptech_pkcs11
pkcs11_module: /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so
quorum_policy: shamir_3_of_5
pqc_provider: openssl35_liboqs_mldsa65`,
  },
  {
    id: 'sekoia-xdr-cti',
    providerName: 'Sekoia.io',
    qualifiedServiceScope: 'Sovereign European XDR Platform & Strategic Threat Intelligence (CTI)',
    category: 'pdis_pris_soc',
    categoryLabel: 'ANSSI PDIS / PRIS / SOC',
    frameworks: ['nis2', 'lpm'],
    secNumCloudStatus: 'Aligned / Trajectory',
    anssiQualificationOrVisa: 'French Sovereign XDR/CTI · SecNumCloud-Hosted Option · MITRE/STIX Native',
    lpmOivApplicability: 'Sovereign SOC Correlation & Nation-State Attribution for OIV/OSE',
    nis2RecyfAlignment: 'ReCyF Obj. 17 (Log Correlation & Threat Hunting) · Art. 23 IoC Enrichment',
    jurisdictionAndOwnership: 'France · Sekoia.io SAS (Paris, EU Hosted)',
    integrationProtocol: 'Sekoia Intake HTTP/Syslog API · STIX/TAXII 2.1 · SOAR Playbook Webhooks',
    telemetryIngested: 'Sigma/STIX detection rules, FLINT intrusion-set intelligence, alert bi-directional sync',
    defaultState: 'staged',
    officialReferenceUrl: 'https://docs.sekoia.io/',
    officialReferenceLabel: 'docs.sekoia.io',
    architectureNote:
      'Enriches AegisCore Global CTI Map and 72h NIS2 CERT-FR incident dossiers with verified European intrusion-set intelligence.',
    connectorConfigSnippet: `connector: sekoia_io_xdr_cti
intake_url: https://intake.sekoia.io/v1/batch
taxii_collection: flint-sovereign-cti
format: ecs_stix_2_1`,
  },

  // =========================================================================
  // 4. ANSSI VISA DE SÉCURITÉ & SOVEREIGN CYBER PRODUCTS (LPM / NIS2)
  // =========================================================================
  {
    id: 'stormshield-sns',
    providerName: 'Stormshield (Airbus CyberSecurity)',
    qualifiedServiceScope: 'Stormshield Network Security (SNS) Firewalls · SES Evolution · SDS',
    category: 'cyber_product',
    categoryLabel: 'EDR / NDR / FW / PAM / Crypto',
    frameworks: ['lpm', 'nis2'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: 'ANSSI Visa de Sécurité · Common Criteria EAL4+ · Qualification Standard · EU/NATO Restricted',
    lpmOivApplicability: 'Mandatory-Grade LPM OIV Perimeter & OT/ICS Industrial Segmentation',
    nis2RecyfAlignment: 'ReCyF Obj. 14 (Network Filtering & Segmentation) · Obj. 19 (OT/IT Protection)',
    jurisdictionAndOwnership: 'France · Subsidiary of Airbus CyberSecurity',
    integrationProtocol: 'SNS REST API · SMC Central Manager · Syslog/CEF + IPS Alert Stream',
    telemetryIngested: 'Firewall policy posture, industrial Modbus/OPC-UA IPS drops, VPN IPsec tunnel health',
    defaultState: 'staged',
    officialReferenceUrl: 'https://www.stormshield.com/',
    officialReferenceLabel: 'stormshield.com',
    architectureNote:
      'Integrates alongside AegisCore OpenBSD PF / eBPF firewalls to provide ANSSI-qualified hardware perimeter filtering for OIV & OT/SCADA enclaves.',
    connectorConfigSnippet: `connector: stormshield_sns_smc
manager: https://smc.sovereign.local/api/v1
enforcement: dynamic_blacklist_sync
visa_ref: ANSSI-CC-EAL4plus-Standard`,
  },
  {
    id: 'harfanglab-edr',
    providerName: 'HarfangLab EDR',
    qualifiedServiceScope: 'HarfangLab Agent & Manager (Workstations, Linux/Windows Servers, Air-Gapped)',
    category: 'cyber_product',
    categoryLabel: 'EDR / NDR / FW / PAM / Crypto',
    frameworks: ['lpm', 'nis2'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: 'ANSSI Visa de Sécurité · CSPN Certified & ANSSI Qualification Élémentaire',
    lpmOivApplicability: 'First ANSSI-Qualified Sovereign EDR for OIV, Defense & Public Administrations',
    nis2RecyfAlignment: 'ReCyF Obj. 13 (Endpoint Protection) · Obj. 17 (Host Threat Detection)',
    jurisdictionAndOwnership: 'France · HarfangLab SAS (100% French, On-Premises or SecNumCloud)',
    integrationProtocol: 'HarfangLab REST API · JSON Webhook · YARA / Sigma / eBPF Telemetry',
    telemetryIngested: 'Kernel process trees, memory injection alerts, host quarantine triggers, IOC sweeps',
    defaultState: 'staged',
    officialReferenceUrl: 'https://harfanglab.io/',
    officialReferenceLabel: 'harfanglab.io',
    architectureNote:
      'Supports full on-premises air-gapped operation and transparent open APIs for AegisCore autonomous SOAR host isolation.',
    connectorConfigSnippet: `connector: harfanglab_edr_qualified
api_base: https://edr.sovereign.local/api/data
auth: token_scoped_soar
actions: [ingest_alerts, isolate_host, push_yara]`,
  },
  {
    id: 'gatewatcher-ndr',
    providerName: 'Gatewatcher (AionIQ / Trackwatch NDR)',
    qualifiedServiceScope: 'Sovereign Network Detection & Response (NDR) Sensors for IT & OT Networks',
    category: 'cyber_product',
    categoryLabel: 'EDR / NDR / FW / PAM / Crypto',
    frameworks: ['lpm', 'nis2'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: 'ANSSI-Aligned OIV NDR · French Sovereign Probe Architecture',
    lpmOivApplicability: 'Passive Deep Packet Inspection & Lateral Movement Detection on OIV SIIV',
    nis2RecyfAlignment: 'ReCyF Obj. 14 (Network Visibility) · Obj. 17 (Intrusion Detection)',
    jurisdictionAndOwnership: 'France · Gatewatcher SAS (Paris, Sovereign Detection Engines)',
    integrationProtocol: 'AionIQ REST API · Syslog/JSON · STIX 2.1 · PCAP Evidence Retrieval',
    telemetryIngested: 'C2 beaconing anomalies, DNS tunneling, East-West lateral flows, OT protocol anomalies',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.gatewatcher.com/',
    officialReferenceLabel: 'gatewatcher.com',
    architectureNote:
      'Complements host-based EDR with passive zero-impact network tap visibility across legacy OT/ICS and OIV air-gapped VLANs.',
    connectorConfigSnippet: `connector: gatewatcher_ndr_aioniq
stream: syslog_json_tls
enrich: [pcap_forensic_pull, stix21_indicators]`,
  },
  {
    id: 'wallix-bastion-pam',
    providerName: 'Wallix Bastion (PAM)',
    qualifiedServiceScope: 'Privileged Access Management · Session Recording · Just-in-Time Elevation',
    category: 'cyber_product',
    categoryLabel: 'EDR / NDR / FW / PAM / Crypto',
    frameworks: ['lpm', 'nis2'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: 'ANSSI CSPN Certified · ANSSI Qualification Track (Bastion)',
    lpmOivApplicability: 'LPM Mandatory Administration Partitioning & Traceable Privileged Sessions',
    nis2RecyfAlignment: 'ReCyF Obj. 8 (Admin Account Control) · Obj. 9 (Strong Auth/MFA) · Obj. 17 (Audit)',
    jurisdictionAndOwnership: 'France · Wallix Group (European Sovereign PAM Leader)',
    integrationProtocol: 'Wallix Bastion REST API · Syslog/CEF · SAML/OIDC · Session Video Audit Index',
    telemetryIngested: 'SSH/RDP admin session logs, privilege elevation approvals, credential vault access',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.wallix.com/',
    officialReferenceLabel: 'wallix.com',
    architectureNote:
      'Enforces LPM administration bastion isolation and feeds real-time privileged session anomalies directly into AegisCore IAM/PAM governance.',
    connectorConfigSnippet: `connector: wallix_bastion_pam
api_url: https://bastion.sovereign.local/api/v3.12
streams: [session_audit, approval_workflows, auth_failures]`,
  },
  {
    id: 'primx-crypto',
    providerName: "Prim'X Technologies (ZoneCentral · ZedBox)",
    qualifiedServiceScope: 'Sovereign File, Disk, Server & Cloud Collaboration Encryption Suites',
    category: 'cyber_product',
    categoryLabel: 'EDR / NDR / FW / PAM / Crypto',
    frameworks: ['lpm', 'nis2'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: 'ANSSI Visa de Sécurité · Common Criteria EAL3+/EAL4+ · ANSSI Qualified (Diffusion Restreinte)',
    lpmOivApplicability: 'Protection of Diffusion Restreinte (DR) & LPM Classified/Sensitive Information',
    nis2RecyfAlignment: 'ReCyF Obj. 12 (Cryptographic Policy) · NIS2 Art. 21(2)(h) Encryption',
    jurisdictionAndOwnership: 'France · Prim’X Technologies (Lyon, 100% French Cryptography)',
    integrationProtocol: 'Prim’X Key & Policy Audit Collector · SIEM Syslog-TLS · PKI/HSM Sync',
    telemetryIngested: 'Encryption policy coverage, unauthorized decryption attempts, key recovery audits',
    defaultState: 'available',
    officialReferenceUrl: 'https://www.primx.eu/',
    officialReferenceLabel: 'primx.eu',
    architectureNote:
      'Pairs with AegisCore Post-Quantum Cryptography (ML-KEM-768 / Kyber-1024) tunnels to enforce ANSSI-qualified encryption at rest on endpoints and file shares.',
    connectorConfigSnippet: `connector: primx_crypto_posture
suites: [ZoneCentral, Cryhod, ZedBox]
compliance_ref: ANSSI-DR-EAL4plus`,
  },
  {
    id: 'tehtris-xdr',
    providerName: 'TEHTRIS XDR Platform',
    qualifiedServiceScope: 'Autonomous Sovereign XDR (EDR · EPP · SIEM · Honeypots · SOAR)',
    category: 'cyber_product',
    categoryLabel: 'EDR / NDR / FW / PAM / Crypto',
    frameworks: ['lpm', 'nis2'],
    secNumCloudStatus: 'Aligned / Trajectory',
    anssiQualificationOrVisa: 'French Sovereign XDR · Defense / OIV / OSE Ecosystem Adopted',
    lpmOivApplicability: 'Automated Neutralization & Deception (Honeypots) for Critical Networks',
    nis2RecyfAlignment: 'ReCyF Obj. 13 (Malware Defense) · Obj. 17 (Automated Detection)',
    jurisdictionAndOwnership: 'France · TEHTRIS SAS (Bordeaux, 100% European Sovereign)',
    integrationProtocol: 'TEHTRIS REST API · Webhook · Syslog/CEF',
    telemetryIngested: 'Deception honeypot triggers, EDR neutralizations, automated playbook execution logs',
    defaultState: 'available',
    officialReferenceUrl: 'https://tehtris.com/',
    officialReferenceLabel: 'tehtris.com',
    architectureNote:
      'Provides sovereign deception sensors and automated endpoint neutralization interoperable with AegisCore SOAR workflows.',
    connectorConfigSnippet: `connector: tehtris_xdr_sovereign
endpoint: https://api.eu.tehtris.net/v2
modules: [edr, honeypot_deception, soar_sync]`,
  },

  // =========================================================================
  // 5. OFFICIAL NIS2 & LPM REGULATORY REPORTING (ANSSI / CERT-FR)
  // =========================================================================
  {
    id: 'anssi-monespacenis2-certfr',
    providerName: 'ANSSI MonEspaceNIS2 & CERT-FR CSIRT Bridge',
    qualifiedServiceScope: 'Mandatory Entity Registration · ReCyF Compliance Mapping · 24h / 72h / 1-Month Incident Reporting',
    category: 'csirt_reporting',
    categoryLabel: 'ANSSI / CERT-FR Reporting',
    frameworks: ['nis2', 'lpm'],
    secNumCloudStatus: 'N/A (Cyber / Regulatory)',
    anssiQualificationOrVisa: 'Official French National Competent Authority (ANSSI · MesServicesCyber)',
    lpmOivApplicability: 'Unified Statutory Incident Declaration Pathway (OIV LPM + NIS2 EE/EI)',
    nis2RecyfAlignment: 'NIS2 Art. 23 (24h Early Warning · 72h Detailed Notification + IoCs · 1-Month Final Report) · ReCyF 20/15 Objectives',
    jurisdictionAndOwnership: 'France · ANSSI / SGDSN (cyber.gouv.fr · cert.ssi.gouv.fr)',
    integrationProtocol: 'Structured JSON / STIX 2.1 CSIRT Dossier Export · PGP-Signed CERT-FR Dispatch',
    telemetryIngested: 'CERT-FR security advisories (RSS/JSON), automated 24h/72h/30d incident SLA countdowns',
    defaultState: 'connected',
    officialReferenceUrl: 'https://monespacenis2.cyber.gouv.fr/',
    officialReferenceLabel: 'monespacenis2.cyber.gouv.fr',
    architectureNote:
      'Active regulatory bridge in AegisCore. Tracks 24-hour early warning and 72-hour detailed notification clocks automatically upon critical incident triage.',
    connectorConfigSnippet: `connector: anssi_monespacenis2_certfr
entity_class: Essential_Entity_ReCyF_20
reporting_timers:
  early_warning_hours: 24
  detailed_ioc_hours: 72
  final_root_cause_days: 30
signing: pgp_sovereign_csirt`,
  },
];
