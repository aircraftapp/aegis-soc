import React, { useEffect, useMemo, useState } from 'react';
import { useI18n } from '../i18n/translations';
import {
  Award,
  Check,
  CheckCircle2,
  Cloud,
  Copy,
  Cpu,
  Download,
  FileCheck2,
  KeyRound,
  Layers,
  Lock,
  Network,
  Scale,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Sliders,
} from 'lucide-react';
import {
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
} from 'recharts';

type AuthorityLang = 'fr' | 'en';
type AuthorityTab = 'competences' | 'conception_preconisation' | 'projets_autorite';
type AuthorityDecision = 'VALIDE' | 'SOUS_RESERVES' | 'REFUSE';

interface TechDomainSpec {
  id: string;
  titleFr: string;
  titleEn: string;
  icon: React.ReactNode;
  accent: string;
  maturityScore: number;
  summaryFr: string;
  summaryEn: string;
  referenceModelsFr: string[];
  referenceModelsEn: string[];
  operationalStandardsFr: string[];
  operationalStandardsEn: string[];
  aegisControlsFr: string[];
  aegisControlsEn: string[];
  configBaseline: string;
}

interface PillarItem {
  stepFr: string;
  stepEn: string;
  titleFr: string;
  titleEn: string;
  detailFr: string;
  detailEn: string;
  deliverablesFr: string[];
  deliverablesEn: string[];
}

interface StrategicProjectDossier {
  id: string;
  code: string;
  sectorFr: string;
  sectorEn: string;
  titleFr: string;
  titleEn: string;
  stakeholdersFr: string;
  stakeholdersEn: string;
  riskMethodFr: string;
  riskMethodEn: string;
  regulations: string[];
  architectureChoiceFr: string;
  architectureChoiceEn: string;
  prescriptionsFr: string[];
  prescriptionsEn: string[];
  defaultDecision: AuthorityDecision;
  gates: Array<{ id: string; labelFr: string; labelEn: string; required: boolean }>;
}

const TECH_DOMAINS: TechDomainSpec[] = [
  {
    id: 'arch_sec',
    titleFr: 'Architecture sécurisée',
    titleEn: 'Secure Enterprise Architecture',
    icon: <Layers className="w-4 h-4 text-cyan-400" />,
    accent: 'text-cyan-400',
    maturityScore: 98,
    summaryFr:
      'Stratégie des architectures SI alignée métier et analyses de risques (EBIOS RM / ISO 27005), défense en profondeur à 8 couches, cloisonnement IT/OT/Sûreté et modèles de référence groupe.',
    summaryEn:
      'Enterprise IS security architecture strategy aligned with business risk (EBIOS RM / ISO 27005), 8-layer Defense-in-Depth, IT/OT/Safety segregation, and group reference blueprints.',
    referenceModelsFr: [
      'ANSSI Défense en Profondeur',
      'SABSA / TOGAF Security',
      'NIST SP 800-207 Zero-Trust',
      'Modèle Purdue IEC 62443',
    ],
    referenceModelsEn: [
      'ANSSI Defense-in-Depth Reference',
      'SABSA / TOGAF Security Architecture',
      'NIST SP 800-207 Zero-Trust',
      'IEC 62443 Purdue Model',
    ],
    operationalStandardsFr: [
      'STD-ARCH-01 : Cloisonnement strict en 4 zones (IT, Cloud Souverain, DMZ/Diode L3.5, Production OT/Sûreté)',
      'STD-ARCH-02 : Aucune exposition directe des actifs critiques sur Internet (connecteurs sortants uniquement)',
      'STD-ARCH-03 : Validation obligatoire par l’Autorité Sécurité Technique (Design Authority Gate) avant MEP',
    ],
    operationalStandardsEn: [
      'STD-ARCH-01: Strict 4-zone isolation (IT, Sovereign Cloud, L3.5 DMZ/Diode, OT Production & Safety)',
      'STD-ARCH-02: Zero direct Internet exposure for critical assets (outbound brokered connectors only)',
      'STD-ARCH-03: Mandatory Technical Security Design Authority sign-off gate prior to production release',
    ],
    aegisControlsFr: [
      'Console Défense en Profondeur (8 couches)',
      'Atelier Plans HLD/LLD',
      'Enclaves Sombres 4 Domaines',
    ],
    aegisControlsEn: [
      '8-Layer Defense-in-Depth Console',
      'HLD/LLD Blueprint Workbench',
      '4-Domain Dark Enclaves',
    ],
    configBaseline: `# STD-ARCH-01 · Zone Isolation Enforcement Policy
zone_segregation: strict_zero_trust
allowed_ot_ingress: unidirectional_optical_diode_only
design_authority_gate: mandatory_before_production
ebios_rm_review_cycle: 180d`,
  },
  {
    id: 'cloud',
    titleFr: 'Cloud Souverain & Hybride',
    titleEn: 'Sovereign & Hybrid Cloud',
    icon: <Cloud className="w-4 h-4 text-sky-400" />,
    accent: 'text-sky-400',
    maturityScore: 95,
    summaryFr:
      'Conception de Landing Zones souveraines qualifiées SecNumCloud, durcissement Kubernetes/OpenStack, gestion BYOK/HYOK hors juridictions extraterritoriales et politiques IaC conformes.',
    summaryEn:
      'SecNumCloud sovereign Landing Zones, hardened Kubernetes/OpenStack estates, BYOK/HYOK key custody outside extraterritorial jurisdictions, and Policy-as-Code enforcement.',
    referenceModelsFr: [
      'ANSSI SecNumCloud 3.2',
      'CIS Kubernetes & OpenStack',
      'ENISA EUCS High',
      'ISO/IEC 27017',
    ],
    referenceModelsEn: [
      'ANSSI SecNumCloud 3.2',
      'CIS Kubernetes & OpenStack Benchmarks',
      'ENISA EUCS High',
      'ISO/IEC 27017',
    ],
    operationalStandardsFr: [
      'STD-CLD-01 : Chiffrement au repos et en transit avec clés maîtrisées client (HYOK / HSM FIPS 140-3 L3)',
      'STD-CLD-02 : Isolation réseau inter-tenants via eBPF Cilium et certificats SPIFFE SVID à durée courte (1h)',
      'STD-CLD-03 : Interdiction des images non signées (attestation SLSA / Cosign + SBOM CycloneDX)',
    ],
    operationalStandardsEn: [
      'STD-CLD-01: Encryption at rest and in transit with customer-held keys (HYOK / FIPS 140-3 L3 HSM)',
      'STD-CLD-02: Inter-tenant network isolation via eBPF Cilium and short-lived SPIFFE SVIDs (1h TTL)',
      'STD-CLD-03: Unsigned container images denied (SLSA / Cosign attestation + CycloneDX SBOM)',
    ],
    aegisControlsFr: [
      'Panneau Déploiement Souverain UE',
      'Console On-Prem OpenStack/VCF',
      'Maillage Grafana/Prometheus/OTel',
    ],
    aegisControlsEn: [
      'Sovereign EU Deploy Panel',
      'On-Prem OpenStack/VCF Console',
      'Grafana/Prometheus/OTel Mesh',
    ],
    configBaseline: `# STD-CLD-01 · Sovereign Landing Zone Guardrails
jurisdiction_lock: EU_FR_SECNUMCLOUD
kms_custody_mode: HYOK_ONPREM_HSM_PKCS11
k8s_cni_policy: cilium_ebpf_default_deny
workload_identity: spiffe_svid_ttl_1h`,
  },
  {
    id: 'crypto',
    titleFr: 'Cryptographie & Transition PQC / QKD',
    titleEn: 'Cryptography, PQC & QKD',
    icon: <Lock className="w-4 h-4 text-purple-400" />,
    accent: 'text-purple-400',
    maturityScore: 96,
    summaryFr:
      'Définition des standards cryptographiques (ANSSI RGS, NIST FIPS 203–206, HQC), hybridation Classique + PQC + QKD (CatKDF), gouvernance PKI/HSM et inventaire CBOM contre la menace HNDL.',
    summaryEn:
      'Cryptographic standards (ANSSI RGS, NIST FIPS 203–206, HQC), triple-hybrid CatKDF (Classical + PQC + QKD), PKI/HSM governance, and CycloneDX CBOM against HNDL risk.',
    referenceModelsFr: [
      'ANSSI Avis PQC & RGS v2.0',
      'NIST FIPS 203/204/205 + HQC',
      'BSI TR-02102-1 CatKDF',
      'ETSI GS QKD 014/020',
    ],
    referenceModelsEn: [
      'ANSSI PQC Guidance & RGS v2.0',
      'NIST FIPS 203/204/205 + HQC',
      'BSI TR-02102-1 CatKDF',
      'ETSI GS QKD 014/020',
    ],
    operationalStandardsFr: [
      'STD-CRY-01 : TLS 1.3 hybride X25519MLKEM768 obligatoire sur les passerelles externes et liens inter-sites',
      'STD-CRY-02 : Clés privées PKI racine stockées exclusivement en HSM FIPS 140-3 L3 (CKA_EXTRACTABLE=FALSE)',
      'STD-CRY-03 : Inventaire CycloneDX CBOM continu et plan de remédiation Mosca X+Y>Z avant 2030',
    ],
    operationalStandardsEn: [
      'STD-CRY-01: Mandatory hybrid TLS 1.3 X25519MLKEM768 on external gateways and inter-site trunks',
      'STD-CRY-02: Root PKI private keys confined strictly to FIPS 140-3 L3 HSMs (CKA_EXTRACTABLE=FALSE)',
      'STD-CRY-03: Continuous CycloneDX CBOM tracking and Mosca X+Y>Z remediation roadmap before 2030',
    ],
    aegisControlsFr: [
      'Laboratoire Physique PQC & QKD',
      'Radar Expiration Certificats PQC & CBOM',
      'Scellement Chaîne de Preuves SLH-DSA',
    ],
    aegisControlsEn: [
      'PQC & QKD Physics Lab',
      'PQC Cert & CBOM Expiry Radar',
      'SLH-DSA Audit Custody Seals',
    ],
    configBaseline: `# STD-CRY-01 · Hybrid PQC / TLS 1.3 Baseline
tls_min_version: "1.3"
kem_groups: ["X25519MLKEM768", "SecP384r1MLKEM1024"]
signature_anchor: "ML-DSA-87 + SLH-DSA-SHA2-128s"
qkd_kme_combiner: "BSI_CatKDF_HKDF_SHA384"`,
  },
  {
    id: 'iam',
    titleFr: 'IAM, FIDO2 & PAM Souverain',
    titleEn: 'IAM, FIDO2 & Sovereign PAM',
    icon: <KeyRound className="w-4 h-4 text-emerald-400" />,
    accent: 'text-emerald-400',
    maturityScore: 97,
    summaryFr:
      'Gouvernance des identités et accès à privilèges (moindre privilège, bastion PAM, accès juste-à-temps JIT), authentification forte matérielle FIDO2/OpenOTP et validation bi-opérateur Break-Glass.',
    summaryEn:
      'Identity & privileged access governance (least privilege, PAM bastion, JIT elevation), hardware FIDO2/OpenOTP MFA, and two-person Break-Glass approval workflows.',
    referenceModelsFr: [
      'ANSSI Recommandations AD & Bastion',
      'NIST SP 800-63B AAL3',
      'ISO 27001 A.5.15–A.5.18',
      'NIS2 Art. 21(2)(i)',
    ],
    referenceModelsEn: [
      'ANSSI Active Directory & Bastion Guide',
      'NIST SP 800-63B AAL3',
      'ISO 27001 A.5.15–A.5.18',
      'NIS2 Art. 21(2)(i)',
    ],
    operationalStandardsFr: [
      'STD-IAM-01 : Authentification multifacteur résistante au phishing (FIDO2 / RCDevs OpenOTP) pour tout accès privilégié',
      'STD-IAM-02 : Passage obligatoire par bastion PAM (WALLIX / Teleport) avec enregistrement vidéo et jetons éphémères',
      'STD-IAM-03 : Procédure Break-Glass à double validation (2-Person Rule) synchronisée automatiquement en GRC',
    ],
    operationalStandardsEn: [
      'STD-IAM-01: Phishing-resistant hardware MFA (FIDO2 / RCDevs OpenOTP) mandatory for all privileged access',
      'STD-IAM-02: Mandatory PAM bastion traversal (WALLIX / Teleport) with session recording and ephemeral certs',
      'STD-IAM-03: Two-person Break-Glass approval workflow synced automatically into GRC audit trails',
    ],
    aegisControlsFr: [
      'Workflow PAM Break-Glass Bi-Opérateur',
      'Matrice RCDevs OpenOTP + WALLIX',
      'Moteur de Risque Zero-Trust PDP',
    ],
    aegisControlsEn: [
      'Two-Person Break-Glass PAM Workflow',
      'RCDevs OpenOTP + WALLIX Matrix',
      'Zero-Trust PDP Risk Engine',
    ],
    configBaseline: `# STD-IAM-02 · Dual-Custodian PAM & FIDO2 Standard
mfa_assurance_level: AAL3_FIDO2_HARDWARE_TOKEN
pam_bastion_enforcement: wallix_or_teleport_jit
break_glass_quorum: 2_of_2_distinct_custodians
session_recording_retention: 365d_worm_sealed`,
  },
  {
    id: 'network',
    titleFr: 'Sécurité réseaux et protocoles',
    titleEn: 'Network & Protocol Security',
    icon: <Network className="w-4 h-4 text-amber-400" />,
    accent: 'text-amber-400',
    maturityScore: 98,
    summaryFr:
      'Architecture périmétrique multi-OS (Linux eBPF/XDP, OpenBSD PF, FreeBSD IPFW), sécurisation BGP/RPKI ROA contre le hijacking, géofiltrage ASN, micro-segmentation et inspection protocolaire L7.',
    summaryEn:
      'Multi-OS perimeter defense (Linux eBPF/XDP, OpenBSD PF, FreeBSD IPFW), BGP/RPKI ROA hijack protection, ASN geofencing, micro-segmentation, and L7 protocol inspection.',
    referenceModelsFr: [
      'ANSSI Passerelles & Cloisonnement',
      'RFC 6811 / 8210 RPKI ROV',
      'RFC 9370 IPsec PQC',
      'MANRS Routing Security',
    ],
    referenceModelsEn: [
      'ANSSI Perimeter Gateways & Isolation',
      'RFC 6811 / 8210 RPKI ROV',
      'RFC 9370 PQC IPsec',
      'MANRS Routing Security',
    ],
    operationalStandardsFr: [
      'STD-NET-01 : Validation RPKI stricte (drop invalids) et authentification TCP-AO sur tous les pairs OpenBGPd / FRR',
      'STD-NET-02 : Filtrage périmétrique en rupture protocolaire + règles de rate-limiting ASN en PF / nftables / XDP',
      'STD-NET-03 : Chiffrement mTLS 1.3 ou IPsec RFC 9370 sur 100 % des flux inter-sites et inter-datacenter',
    ],
    operationalStandardsEn: [
      'STD-NET-01: Strict RPKI origin validation (drop invalids) and TCP-AO auth across OpenBGPd / FRR peers',
      'STD-NET-02: Protocol-break perimeter filtering plus ASN rate-limiting rules in PF / nftables / XDP',
      'STD-NET-03: Mandatory mTLS 1.3 or RFC 9370 PQC IPsec encryption on 100% of inter-site and DC flows',
    ],
    aegisControlsFr: [
      'Simulateur BGP Hijack & RPKI Replay',
      'Générateur Rate-Limit ASN PF/nftables',
      'Cluster eBPF XDP + OpenBSD PF',
    ],
    aegisControlsEn: [
      'BGP Hijack & RPKI Replay Simulator',
      'ASN PF/nftables Rate-Limit Builder',
      'eBPF XDP + OpenBSD PF Cluster',
    ],
    configBaseline: `# STD-NET-01 · OpenBGPd RPKI + PF Edge Standard
bgp_rpki_validation: enforce_drop_invalid
bgp_session_auth: tcp_ao_hmac_sha256
perimeter_asn_geofence: ee_sea_high_risk_rate_limit
east_west_transport: mtls_1_3_mandatory`,
  },
  {
    id: 'os_sec',
    titleFr: 'Sécurité des OS & Durcissement Kernel',
    titleEn: 'OS Security & Kernel Hardening',
    icon: <Cpu className="w-4 h-4 text-rose-400" />,
    accent: 'text-rose-400',
    maturityScore: 95,
    summaryFr:
      'Durcissement Linux (ANSSI Niveau Renforcé, SELinux/AppArmor, Secure Boot, TPM 2.0) et BSD (OpenBSD pledge/unveil, FreeBSD Capsicum/Jails), détection eBPF LSM temps réel et gestion SBOM/CVE.',
    summaryEn:
      'Hardened Linux (ANSSI High Profile, SELinux/AppArmor, Secure Boot, TPM 2.0) and BSD (OpenBSD pledge/unveil, FreeBSD Capsicum/Jails), real-time eBPF LSM EDR, and SBOM/CVE governance.',
    referenceModelsFr: [
      'ANSSI Guide GNU/Linux (Renforcé)',
      'CIS Benchmarks L2',
      'OpenBSD pledge(2)/unveil(2)',
      'FreeBSD Capsicum',
    ],
    referenceModelsEn: [
      'ANSSI GNU/Linux Hardening (High)',
      'CIS Benchmarks Level 2',
      'OpenBSD pledge(2)/unveil(2)',
      'FreeBSD Capsicum Sandboxing',
    ],
    operationalStandardsFr: [
      'STD-OS-01 : Profil ANSSI Renforcé + Secure Boot + attestation matérielle TPM 2.0 sur tout serveur critique',
      'STD-OS-02 : Isolation applicative par confinement système (SELinux Enforcing, pledge/unveil ou VNET Jails)',
      'STD-OS-03 : Télémétrie noyau eBPF LSM vers SIEM/Loki + patching CVE critique < 72 h (CISA KEV / CERT-FR)',
    ],
    operationalStandardsEn: [
      'STD-OS-01: ANSSI High hardening profile + UEFI Secure Boot + TPM 2.0 measured boot on critical servers',
      'STD-OS-02: Mandatory OS-level process confinement (SELinux Enforcing, pledge/unveil, or VNET Jails)',
      'STD-OS-03: Real-time eBPF LSM kernel telemetry to SIEM/Loki + critical CVE patching < 72h (CISA KEV)',
    ],
    aegisControlsFr: [
      'Capteurs Kernel EDR eBPF LSM',
      'Flotte Durcie Pare-feux Multi-OS',
      'Audit Conformité OSS SBOM & CVE',
    ],
    aegisControlsEn: [
      'Kernel EDR eBPF LSM Sensors',
      'Multi-OS Firewall Hardening Fleet',
      'OSS SBOM & CVE Compliance Audit',
    ],
    configBaseline: `# STD-OS-01 · Hardened Linux / OpenBSD Baseline
kernel.kptr_restrict = 2
kernel.unprivileged_bpf_disabled = 1
mandatory_access_control = selinux_enforcing_or_pledge
boot_integrity = uefi_secure_boot_tpm2_measured`,
  },
];

const CONCEPTION_PILLARS: PillarItem[] = [
  {
    stepFr: '01. Stratégie & Risques',
    stepEn: '01. Strategy & Risk Analysis',
    titleFr: 'Stratégie SI alignée métier & analyses de risques',
    titleEn: 'Business-aligned IS security strategy & risk analysis',
    detailFr:
      'Traduire les enjeux métiers (continuité industrielle, souveraineté, sûreté aérienne et défense) en cibles d’architecture sécurité via EBIOS Risk Manager et ISO 27005.',
    detailEn:
      'Translate business priorities (industrial continuity, digital sovereignty, aerospace safety, and defense) into target security architectures using EBIOS Risk Manager and ISO 27005.',
    deliverablesFr: [
      'Schéma Directeur Architecture Sécurité (3 ans)',
      'Cartographie Scénarios Stratégiques EBIOS RM',
      'Matrice d’Appétence aux Risques',
    ],
    deliverablesEn: [
      '3-Year Security Architecture Master Plan',
      'EBIOS RM Strategic Risk Scenario Map',
      'Enterprise Risk Appetite Matrix',
    ],
  },
  {
    stepFr: '02. Modèles de Référence',
    stepEn: '02. Reference Architectures',
    titleFr: 'Application des modèles de référence',
    titleEn: 'Enforcing proven security reference models',
    detailFr:
      'Instancier des patrons d’architecture éprouvés (ANSSI, Zero-Trust NIST 800-207, IEC 62443 Purdue, SecNumCloud, II 901) afin d’industrialiser la sécurité dès la conception (Security by Design).',
    detailEn:
      'Apply proven enterprise security patterns (ANSSI, NIST 800-207 Zero-Trust, IEC 62443 Purdue, SecNumCloud, II 901) to industrialize Security by Design across every program.',
    deliverablesFr: [
      'Patrons HLD/LLD Validés Groupe',
      'Architecture de Référence IT/OT & Cloud',
      'Matrice de Flux Autorisés',
    ],
    deliverablesEn: [
      'Group-Approved HLD/LLD Blueprints',
      'IT/OT & Sovereign Cloud Reference Patterns',
      'Authorized Network Flow Matrix',
    ],
  },
  {
    stepFr: '03. Standards Opérationnels',
    stepEn: '03. Operational Standards',
    titleFr: 'Déclinaison des politiques en standards opérationnels',
    titleEn: 'Translating security policies into operational standards',
    detailFr:
      'Convertir la PSSI en exigences techniques mesurables, profils de durcissement (PF, nftables, TLS PQC, IAM/PAM) et contrôles automatisés vérifiables en continu.',
    detailEn:
      'Convert high-level security policies into measurable engineering requirements, hardening profiles (PF, nftables, PQC TLS, IAM/PAM), and continuously verified automated controls.',
    deliverablesFr: [
      'Fiches Standards Techniques (STD-*)',
      'Baselines IaC & Policy-as-Code OPA',
      'Indicateurs KRI / KPI Architecture',
    ],
    deliverablesEn: [
      'Technical Standard Sheets (STD-*)',
      'IaC & OPA Policy-as-Code Baselines',
      'Architecture KRI / KPI Scorecards',
    ],
  },
];

const PRECONISATION_PILLARS: PillarItem[] = [
  {
    stepFr: '01. Accompagnement Projets',
    stepEn: '01. Project Architecture Advisory',
    titleFr: 'Design d’architecture, paramétrages & exigences techniques',
    titleEn: 'Architecture design support, parameterization & requirements',
    detailFr:
      'Accompagner les équipes projets IT et métiers dès le cadrage (ADR, revues HLD/LLD), définir les paramétrages précis (mTLS, HSM, RPKI, PAM, durcissement OS) et lever les risques bloquants.',
    detailEn:
      'Partner with IT and business teams from initial scoping (ADRs, HLD/LLD reviews), specify exact security parameters (mTLS, HSM, RPKI, PAM, OS hardening), and resolve blocking risks.',
    deliverablesFr: [
      'Cahier d’Exigences Techniques Sécurité',
      'Guide de Paramétrage Durci',
      'Compte-rendu de Revue d’Architecture',
    ],
    deliverablesEn: [
      'Technical Security Requirements Spec',
      'Hardened Configuration Guide',
      'Architecture Review Board Minutes',
    ],
  },
  {
    stepFr: '02. Choix de Solutions',
    stepEn: '02. Solution Selection Advisory',
    titleFr: 'Conseil sur le choix des solutions souveraines & du marché',
    titleEn: 'Objective advisory on sovereign & enterprise solutions',
    detailFr:
      'Évaluer objectivement les briques open-source durcies (OpenBSD PF, eBPF/XDP, Grafana/Loki, RCDevs, WALLIX) face aux solutions propriétaires (TCO, pérennité, absence de dépendance Cloud Act).',
    detailEn:
      'Objectively evaluate hardened open-source components (OpenBSD PF, eBPF/XDP, Grafana/Loki, RCDevs, WALLIX) alongside commercial offerings on TCO, longevity, and sovereign independence.',
    deliverablesFr: [
      'Matrice Comparative Multi-Critères',
      'Évaluation Souveraineté & Réversibilité',
      'Recommandation Cible d’Intégration',
    ],
    deliverablesEn: [
      'Multi-Criteria Solution Evaluation Matrix',
      'Sovereignty & Reversibility Assessment',
      'Target Integration Recommendation',
    ],
  },
  {
    stepFr: '03. Conformité Réglementaire',
    stepEn: '03. Regulatory Compliance',
    titleFr: 'Arbitrage & conformité réglementaire multi-référentiels',
    titleEn: 'Multi-framework statutory & regulatory compliance advisory',
    detailFr:
      'Garantir la conformité native aux exigences françaises et européennes : LPM/OIV, NIS2, DORA, SecNumCloud, II 901, EASA Part-IS (aéronautique) et RGPD avec preuves d’audit traçables.',
    detailEn:
      'Guarantee native compliance across French and EU mandates: LPM/OIV, NIS2, DORA, SecNumCloud, II 901, EASA Part-IS (aerospace), and GDPR backed by verifiable audit evidence.',
    deliverablesFr: [
      'Matrice de Traçabilité Réglementaire',
      'Dossier de Preuves Certifié (PDF / SHA-256)',
      'Avis de Conformité Autorité Technique',
    ],
    deliverablesEn: [
      'Regulatory Traceability Matrix',
      'Certified Audit Evidence Dossier (PDF / SHA-256)',
      'Technical Authority Compliance Ruling',
    ],
  },
];

const STRATEGIC_PROJECTS: StrategicProjectDossier[] = [
  {
    id: 'surete_aero',
    code: 'DA-FR-2026-01',
    sectorFr: 'Sûreté & Défense · Aéronautique (Modèle Groupe Airbus)',
    sectorEn: 'Safety & Defense · Aerospace (Airbus Group Model)',
    titleFr: 'Enclave Haute Sûreté & Ingénierie Systèmes Critiques (DR / II 901)',
    titleEn: 'High-Assurance Safety & Critical Systems Engineering Enclave (II 901)',
    stakeholdersFr: 'Direction Sûreté, Programmes Avioniques, RSSI Groupe & Autorité Technique Architecture',
    stakeholdersEn: 'Safety Directorate, Avionics Programs, Group CISO & Technical Security Authority',
    riskMethodFr: 'EBIOS RM · Scénarios Étatiques & Espionnage Industriel',
    riskMethodEn: 'EBIOS RM · Nation-State & Industrial Espionage Scenarios',
    regulations: ['II 901 / ANSSI DR', 'EASA Part-IS', 'LPM / OIV', 'NIS2 Essential Entity'],
    architectureChoiceFr:
      'Cloisonnement physique/logique strict avec rupture protocolaire par diode optique L3.5, chiffrement hybride PQC (ML-KEM-1024) + QKD inter-sites, et accès d’administration exclusivement via bastion WALLIX + FIDO2 bi-opérateur.',
    architectureChoiceEn:
      'Strict physical/logical enclave segregation with L3.5 optical diode protocol break, inter-site hybrid PQC (ML-KEM-1024) + QKD encryption, and administration strictly mediated via WALLIX bastion + two-person FIDO2.',
    prescriptionsFr: [
      'Interdiction de tout flux IP routé direct entre l’enclave ingénierie sûreté et le SI bureautique',
      'Signature cryptographique SLH-DSA / ML-DSA des livrables logiciels avioniques & traçabilité WORM',
      'Durcissement OS ANSSI Niveau Renforcé + TPM 2.0 sur l’ensemble des postes d’administration',
    ],
    prescriptionsEn: [
      'Zero direct routed IP traffic permitted between the safety engineering enclave and corporate IT',
      'SLH-DSA / ML-DSA cryptographic signing for avionics software builds with WORM audit custody',
      'ANSSI High-profile OS hardening + TPM 2.0 attestation across all privileged administration workstations',
    ],
    defaultDecision: 'VALIDE',
    gates: [
      {
        id: 'g1',
        labelFr: 'Rupture protocolaire L3.5 & zéro exposition Internet vérifiée',
        labelEn: 'L3.5 protocol break & zero Internet exposure verified',
        required: true,
      },
      {
        id: 'g2',
        labelFr: 'Double validation PAM Break-Glass + FIDO2 AAL3 active',
        labelEn: 'Two-person PAM Break-Glass + FIDO2 AAL3 enforcement active',
        required: true,
      },
      {
        id: 'g3',
        labelFr: 'Conformité II 901 & EASA Part-IS tracée dans CISO Assistant',
        labelEn: 'II 901 & EASA Part-IS compliance mapped in CISO Assistant',
        required: true,
      },
      {
        id: 'g4',
        labelFr: 'Plan de migration PQC (CycloneDX CBOM) approuvé',
        labelEn: 'PQC migration roadmap (CycloneDX CBOM) signed off',
        required: false,
      },
    ],
  },
  {
    id: 'prod_ot',
    code: 'DA-FR-2026-02',
    sectorFr: 'Production Industrielle · Usine 4.0 & Chaîne d’Assemblage',
    sectorEn: 'Industrial Production · Smart Factory & Assembly Line',
    titleFr: 'Sécurisation Réseau Production OT/SCADA & Télémaintenance Fournisseurs',
    titleEn: 'OT/SCADA Production Network Hardening & Supplier Remote Maintenance',
    stakeholdersFr: 'Direction Industrielle, Architecte Sécurité OT, Équipes Production & Clients Externes',
    stakeholdersEn: 'Industrial Operations, OT Security Architect, Plant Engineering & External Clients',
    riskMethodFr: 'EBIOS RM + IEC 62443-3-2 (Zones & Conduits)',
    riskMethodEn: 'EBIOS RM + IEC 62443-3-2 (Zones & Conduits)',
    regulations: ['IEC 62443-3-3 SL3', 'NIS2 Art. 21', 'ANSSI ICS/SCADA Guide'],
    architectureChoiceFr:
      'Déploiement de passerelles OpenBSD PF / eBPF XDP en DMZ industrielle (Niveau 3.5 Purdue), bastionisation JIT Teleport/WALLIX des mainteneurs tiers, et collecte télémétrique passive vers Grafana/Prometheus/Loki.',
    architectureChoiceEn:
      'Deployment of OpenBSD PF / eBPF XDP gateways in the industrial DMZ (Purdue Level 3.5), JIT Teleport/WALLIX bastions for third-party vendors, and passive telemetry ingestion into Grafana/Prometheus/Loki.',
    prescriptionsFr: [
      'Filtrage granulaire par liste blanche protocolaire (OPC-UA signé, Modbus filtré, blocage ASN externes à risque)',
      'Sessions de télémaintenance limitées à 2h maximum avec approbation superviseur production et enregistrement complet',
      'Détection passive d’anomalies sans impact sur la disponibilité temps réel des automates (RTO < 15 min)',
    ],
    prescriptionsEn: [
      'Granular protocol allow-listing (signed OPC-UA, filtered Modbus, high-risk external ASN blocking)',
      'Vendor remote maintenance capped at 2h max with production supervisor approval and full video capture',
      'Passive anomaly detection preserving real-time PLC availability with verified RTO < 15 minutes',
    ],
    defaultDecision: 'VALIDE',
    gates: [
      {
        id: 'g1',
        labelFr: 'Segmentation Zones/Conduits IEC 62443 validée en LLD',
        labelEn: 'IEC 62443 Zones & Conduits segmentation validated in LLD',
        required: true,
      },
      {
        id: 'g2',
        labelFr: 'Télémaintenance fournisseurs encapsulée dans bastion PAM JIT',
        labelEn: 'Supplier remote maintenance encapsulated inside JIT PAM bastion',
        required: true,
      },
      {
        id: 'g3',
        labelFr: 'Télémétrie SOC/Loki opérationnelle sans latence automate',
        labelEn: 'SOC/Loki telemetry operational with zero PLC latency impact',
        required: true,
      },
    ],
  },
  {
    id: 'cloud_etendu',
    code: 'DA-FR-2026-03',
    sectorFr: 'Secteurs Stratégiques · Cloud Souverain & Clients Externes',
    sectorEn: 'Strategic Sectors · Sovereign Cloud & External Clients',
    titleFr: 'Plateforme Collaborative Multi-Entités & Sous-Traitants (SecNumCloud)',
    titleEn: 'Multi-Entity & Supply-Chain Sovereign Cloud Platform (SecNumCloud)',
    stakeholdersFr: 'Programmes Clients Externes, Architecte Cloud Sécurité, DPO & Direction Achats',
    stakeholdersEn: 'External Client Programs, Cloud Security Architect, DPO & Procurement Leadership',
    riskMethodFr: 'EBIOS RM · Risque Chaîne d’Approvisionnement (Supply Chain)',
    riskMethodEn: 'EBIOS RM · Supply-Chain & Ecosystem Risk Analysis',
    regulations: ['SecNumCloud 3.2', 'NIS2 Supply Chain', 'DORA Critical ICT', 'GDPR'],
    architectureChoiceFr:
      'Landing Zone souveraine qualifiée SecNumCloud avec chiffrement HYOK (clés hébergées en HSM client), fédération IAM OIDC + FIDO2, et filtrage BGP/RPKI + rate-limiting ASN en bordure.',
    architectureChoiceEn:
      'SecNumCloud-qualified sovereign Landing Zone using HYOK encryption (customer-hosted HSM keys), OIDC + FIDO2 identity federation, and perimeter BGP/RPKI + ASN rate-limiting.',
    prescriptionsFr: [
      'Cloisonnement logique et cryptographique dédié par programme client externe (1 tenant = 1 clé HSM dédiée)',
      'Contrôle continu des certificats TLS 1.3 hybrides et export CBOM CycloneDX mensuel',
      'Audit automatisé des flux SIEM (Splunk / Netcool / CISO Assistant) avec preuve de conformité PDF',
    ],
    prescriptionsEn: [
      'Dedicated logical and cryptographic isolation per external client program (1 tenant = 1 dedicated HSM key)',
      'Continuous hybrid TLS 1.3 certificate auditing and monthly CycloneDX CBOM attestation',
      'Automated SIEM log assurance (Splunk / Netcool / CISO Assistant) with certified PDF evidence export',
    ],
    defaultDecision: 'SOUS_RESERVES',
    gates: [
      {
        id: 'g1',
        labelFr: 'Hébergement SecNumCloud + réversibilité contractuelle vérifiée',
        labelEn: 'SecNumCloud hosting & contractual exit reversibility verified',
        required: true,
      },
      {
        id: 'g2',
        labelFr: 'Clés HYOK non extractibles dans HSM client validées',
        labelEn: 'Non-extractable HYOK keys inside customer HSM validated',
        required: true,
      },
      {
        id: 'g3',
        labelFr: 'Test d’intrusion PASSI planifié avant ouverture externe',
        labelEn: 'Accredited PASSI penetration test scheduled prior to external launch',
        required: true,
      },
    ],
  },
];

export const FrenchEnterpriseArchitectAuthorityConsole: React.FC = () => {
  const { lang: appLang } = useI18n();
  const [lang, setLang] = useState<AuthorityLang>(() => (appLang === 'fr' ? 'fr' : 'en'));
  const [activeTab, setActiveTab] = useState<AuthorityTab>('competences');

  useEffect(() => {
    setLang(appLang === 'fr' ? 'fr' : 'en');
  }, [appLang]);

  const isFr = lang === 'fr';
  const [selectedDomainId, setSelectedDomainId] = useState<string>(TECH_DOMAINS[0].id);
  const [selectedProjectId, setSelectedProjectId] = useState<string>(STRATEGIC_PROJECTS[0].id);
  const [copiedConfig, setCopiedConfig] = useState<boolean>(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const [projectGateChecks, setProjectGateChecks] = useState<Record<string, Record<string, boolean>>>(() => {
    const initial: Record<string, Record<string, boolean>> = {};
    STRATEGIC_PROJECTS.forEach((proj) => {
      initial[proj.id] = {};
      proj.gates.forEach((g, idx) => {
        initial[proj.id][g.id] = proj.defaultDecision === 'VALIDE' ? true : idx < 2;
      });
    });
    return initial;
  });

  const [projectDecisions, setProjectDecisions] = useState<Record<string, AuthorityDecision>>(() => {
    const map: Record<string, AuthorityDecision> = {};
    STRATEGIC_PROJECTS.forEach((p) => {
      map[p.id] = p.defaultDecision;
    });
    return map;
  });

  const selectedDomain = useMemo(
    () => TECH_DOMAINS.find((d) => d.id === selectedDomainId) || TECH_DOMAINS[0],
    [selectedDomainId]
  );

  const selectedProject = useMemo(
    () => STRATEGIC_PROJECTS.find((p) => p.id === selectedProjectId) || STRATEGIC_PROJECTS[0],
    [selectedProjectId]
  );

  const radarData = useMemo(
    () =>
      TECH_DOMAINS.map((d) => ({
        domain: isFr ? d.titleFr.split(' ')[0] : d.titleEn.split(' ')[0],
        score: d.maturityScore,
      })),
    [isFr]
  );

  const getDecisionBadge = (dec: AuthorityDecision): string => {
    if (dec === 'VALIDE') return isFr ? 'VALIDÉ' : 'APPROVED';
    if (dec === 'SOUS_RESERVES') return isFr ? 'SOUS RÉSERVES' : 'CONDITIONAL';
    return isFr ? 'REFUSÉ' : 'REJECTED';
  };

  const toggleGate = (projectId: string, gateId: string) => {
    setProjectGateChecks((prev) => ({
      ...prev,
      [projectId]: {
        ...(prev[projectId] || {}),
        [gateId]: !prev[projectId]?.[gateId],
      },
    }));
  };

  const handleCopyBaseline = async () => {
    try {
      await navigator.clipboard.writeText(selectedDomain.configBaseline);
      setCopiedConfig(true);
      setTimeout(() => setCopiedConfig(false), 1800);
    } catch {
      setCopiedConfig(false);
    }
  };

  const handleExportAuthorityDossier = () => {
    const checks = projectGateChecks[selectedProject.id] || {};
    const decision = projectDecisions[selectedProject.id] || selectedProject.defaultDecision;
    const payload = {
      documentType: isFr
        ? 'DOSSIER_AUTORITE_ARCHITECTURE_SECURITE_SI'
        : 'ENTERPRISE_SECURITY_DESIGN_AUTHORITY_DOSSIER',
      role: isFr
        ? 'Architecte Cybersécurité d’Entreprise Senior — Autorité Sécurité Technique'
        : 'Senior Enterprise Cybersecurity Architect — Technical Security Design Authority',
      scope: isFr
        ? 'Activités à enjeux : Sûreté, Production Industrielle, Secteurs Stratégiques (Grands Groupes & Clients Externes)'
        : 'High-stakes operations: Safety, Industrial Production, Strategic Sectors (Aerospace Groups & External Clients)',
      exportedAtUtc: new Date().toISOString(),
      projectCode: selectedProject.code,
      projectTitle: isFr ? selectedProject.titleFr : selectedProject.titleEn,
      sector: isFr ? selectedProject.sectorFr : selectedProject.sectorEn,
      riskMethodology: isFr ? selectedProject.riskMethodFr : selectedProject.riskMethodEn,
      regulatoryAlignment: selectedProject.regulations,
      targetArchitectureChoice: isFr
        ? selectedProject.architectureChoiceFr
        : selectedProject.architectureChoiceEn,
      technicalPrescriptions: isFr
        ? selectedProject.prescriptionsFr
        : selectedProject.prescriptionsEn,
      designAuthorityDecision: getDecisionBadge(decision),
      complianceGates: selectedProject.gates.map((g) => ({
        id: g.id,
        requirement: isFr ? g.labelFr : g.labelEn,
        mandatory: g.required,
        validated: Boolean(checks[g.id]),
      })),
      sixCoreCompetencyDomains: TECH_DOMAINS.map((d) => ({
        domain: isFr ? d.titleFr : d.titleEn,
        maturityPct: d.maturityScore,
        standards: isFr ? d.operationalStandardsFr : d.operationalStandardsEn,
      })),
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = isFr
      ? `${selectedProject.code}-Autorite-Architecture-Securite.json`
      : `${selectedProject.code}-Security-Design-Authority.json`;
    a.click();
    URL.revokeObjectURL(url);
    setExportNotice(
      isFr ? `Dossier ${selectedProject.code} exporté` : `Dossier ${selectedProject.code} exported`
    );
    setTimeout(() => setExportNotice(null), 2600);
  };

  const currentDecision = projectDecisions[selectedProject.id] || selectedProject.defaultDecision;
  const currentChecks = projectGateChecks[selectedProject.id] || {};
  const passedGatesCount = selectedProject.gates.filter((g) => currentChecks[g.id]).length;

  return (
    <section
      aria-label={
        isFr
          ? 'Autorité Architecture Cybersécurité d’Entreprise Senior — Référentiel France et Secteurs Stratégiques'
          : 'Senior Enterprise Cybersecurity Architect Authority — Strategic Sectors & Design Governance'
      }
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 sm:p-6 space-y-6"
    >
      {/* Executive Header */}
      <div className="flex flex-col xl:flex-row xl:items-start justify-between gap-4 pb-5 border-b border-slate-800">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">
              {isFr
                ? 'Autorité Sécurité Technique SI · France & Europe'
                : 'Enterprise Security Design Authority · France & Europe'}
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {isFr
                ? 'Sûreté · Production · Secteurs Stratégiques (Aéronautique / OIV)'
                : 'Safety · Production · Strategic Sectors (Aerospace / CNI)'}
            </span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100 flex items-center gap-2">
            <Award className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>
              {isFr
                ? 'Gouvernance Architecte Cybersécurité d’Entreprise Senior — Conception, Préconisation & Autorité Technique'
                : 'Senior Enterprise Cybersecurity Architect Authority — Strategy, Design Advisory & Technical Sign-Off'}
            </span>
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
            {isFr
              ? 'Garantit que les choix techniques des projets IT et métiers respectent la stratégie de sécurité, les modèles de référence et la conformité réglementaire pour les grands groupes industriels (modèle Airbus) et clients externes sur les activités à forts enjeux.'
              : 'Ensures IT and business project technical choices comply with enterprise security strategy, reference models, and statutory regulations for strategic aerospace/defense groups and external clients across safety and production operations.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {/* Local FR / EN Preview Switcher */}
          <div className="inline-flex items-center p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
            <button
              type="button"
              onClick={() => setLang('fr')}
              className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
                isFr
                  ? 'bg-cyan-500/20 text-cyan-200 font-semibold border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              FR
            </button>
            <button
              type="button"
              onClick={() => setLang('en')}
              className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer ${
                !isFr
                  ? 'bg-cyan-500/20 text-cyan-200 font-semibold border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              EN
            </button>
          </div>

          <button
            type="button"
            onClick={handleExportAuthorityDossier}
            className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>
              {exportNotice ||
                (isFr ? 'Exporter Dossier Autorité (.json)' : 'Export Authority Dossier (.json)')}
            </span>
          </button>
        </div>
      </div>

      {/* Primary Section Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-xl font-mono text-xs">
        {(
          [
            {
              id: 'competences',
              label: isFr
                ? '1. Technologies & 6 Domaines de Compétences'
                : '1. 6 Core Technology & Skill Domains',
            },
            {
              id: 'conception_preconisation',
              label: isFr
                ? '2. Conception & Préconisation (Standards & Conformité)'
                : '2. Architecture Design & Technical Advisory',
            },
            {
              id: 'projets_autorite',
              label: isFr
                ? '3. Autorité Sécurité Technique — Sûreté, Production & Stratégique'
                : '3. Design Authority — Safety, Production & Strategic Projects',
            },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setActiveTab(tab.id)}
            className={`px-3.5 py-2 rounded-lg transition-colors whitespace-nowrap cursor-pointer ${
              activeTab === tab.id
                ? 'bg-slate-800 text-cyan-300 font-semibold border border-cyan-700/60'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* TAB 1: 6 Core Technologies & Skills */}
      {activeTab === 'competences' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left 4 cols: Interactive Domain Selector + Maturity Radar */}
          <div className="xl:col-span-4 space-y-4">
            <div className="space-y-1.5">
              {TECH_DOMAINS.map((domain) => {
                const active = domain.id === selectedDomain.id;
                return (
                  <button
                    key={domain.id}
                    type="button"
                    onClick={() => setSelectedDomainId(domain.id)}
                    className={`w-full text-left p-3 rounded-xl border transition-colors flex items-center justify-between gap-2 cursor-pointer ${
                      active
                        ? 'bg-slate-950 border-cyan-500/70 text-slate-100'
                        : 'bg-slate-950/60 border-slate-800 text-slate-300 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center gap-2.5 min-w-0">
                      <span className="shrink-0">{domain.icon}</span>
                      <span className="text-xs font-semibold truncate">
                        {isFr ? domain.titleFr : domain.titleEn}
                      </span>
                    </div>
                    <span className={`text-[11px] font-mono font-bold tabular-nums shrink-0 ${domain.accent}`}>
                      {domain.maturityScore}%
                    </span>
                  </button>
                );
              })}
            </div>

            <div className="rounded-xl bg-slate-950 border border-slate-800 p-3.5">
              <div className="text-[11px] font-mono text-slate-400 mb-1">
                {isFr
                  ? 'Couverture Maturité 6 Domaines SI'
                  : '6-Domain Enterprise Architecture Maturity'}
              </div>
              <div className="h-[185px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <RadarChart data={radarData} cx="50%" cy="50%" outerRadius="72%">
                    <PolarGrid stroke="#1e293b" />
                    <PolarAngleAxis
                      dataKey="domain"
                      tick={{ fill: '#cbd5e1', fontSize: 10, fontFamily: 'monospace' }}
                    />
                    <PolarRadiusAxis domain={[0, 100]} tick={false} axisLine={false} />
                    <Radar
                      dataKey="score"
                      stroke="#22d3ee"
                      fill="#22d3ee"
                      fillOpacity={0.25}
                      strokeWidth={2}
                      name={isFr ? 'Couverture %' : 'Coverage %'}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#020617',
                        border: '1px solid #334155',
                        borderRadius: '8px',
                        fontSize: '11px',
                        fontFamily: 'monospace',
                        color: '#f1f5f9',
                      }}
                    />
                  </RadarChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Right 8 cols: Detailed Domain Blueprint, Standards & Technical Baseline */}
          <div className="xl:col-span-8 rounded-xl bg-slate-950 border border-slate-800 p-5 flex flex-col justify-between space-y-5">
            <div className="space-y-4">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
                <div className="flex items-center gap-2.5">
                  {selectedDomain.icon}
                  <h3 className="text-base font-bold text-slate-100">
                    {isFr ? selectedDomain.titleFr : selectedDomain.titleEn}
                  </h3>
                </div>
                <span className="text-xs font-mono text-emerald-400 tabular-nums">
                  {isFr ? 'Alignement Stratégie SI :' : 'Strategy Alignment:'}{' '}
                  <strong>{selectedDomain.maturityScore}%</strong>
                </span>
              </div>

              <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                {isFr ? selectedDomain.summaryFr : selectedDomain.summaryEn}
              </p>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800 space-y-2">
                  <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                    {isFr ? 'Modèles de Référence & Normes' : 'Reference Models & Standards'}
                  </div>
                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {(isFr ? selectedDomain.referenceModelsFr : selectedDomain.referenceModelsEn).map((ref) => (
                      <li key={ref} className="flex items-start gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                        <span>{ref}</span>
                      </li>
                    ))}
                  </ul>
                </div>

                <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800 space-y-2">
                  <div className="text-[11px] font-mono text-purple-400 font-semibold">
                    {isFr ? 'Contrôles Live AegisCore Associés' : 'Mapped Live AegisCore Controls'}
                  </div>
                  <ul className="space-y-1.5 text-xs text-slate-300">
                    {(isFr ? selectedDomain.aegisControlsFr : selectedDomain.aegisControlsEn).map((ctrl) => (
                      <li key={ctrl} className="flex items-start gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                        <span>{ctrl}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </div>

              <div className="space-y-2">
                <div className="text-[11px] font-mono text-amber-300 font-semibold">
                  {isFr
                    ? 'Déclinaison PSSI → Standards Opérationnels Exécutables'
                    : 'Security Policy → Executable Operational Standards'}
                </div>
                <div className="space-y-1.5">
                  {(isFr
                    ? selectedDomain.operationalStandardsFr
                    : selectedDomain.operationalStandardsEn
                  ).map((std) => (
                    <div
                      key={std}
                      className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800/90 text-xs font-mono text-slate-200"
                    >
                      {std}
                    </div>
                  ))}
                </div>
              </div>
            </div>

            {/* Technical Parameterization Baseline */}
            <div className="rounded-lg bg-slate-900 border border-slate-800 overflow-hidden">
              <div className="px-3.5 py-2 border-b border-slate-800 flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-400 flex items-center gap-1.5">
                  <Sliders className="w-3.5 h-3.5 text-cyan-400" />
                  <span>
                    {isFr
                      ? 'Exigences de Paramétrage & Baseline Technique'
                      : 'Technical Parameterization & Hardening Baseline'}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={() => void handleCopyBaseline()}
                  className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
                >
                  {copiedConfig ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {copiedConfig
                      ? isFr
                        ? 'Copié'
                        : 'Copied'
                      : isFr
                        ? 'Copier'
                        : 'Copy'}
                  </span>
                </button>
              </div>
              <pre className="p-3.5 text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
                {selectedDomain.configBaseline}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: Architecture Design & Advisory */}
      {activeTab === 'conception_preconisation' && (
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-5">
          {/* Pillar A: Conception */}
          <div className="rounded-xl bg-slate-950 border border-slate-800 p-5 space-y-4">
            <div className="pb-3 border-b border-slate-800 space-y-1">
              <div className="text-xs font-mono text-cyan-400 font-semibold">
                {isFr
                  ? 'Volet A · Conception d’Architecture de Sécurité SI'
                  : 'Track A · Enterprise Security Architecture Design'}
              </div>
              <h3 className="text-base font-bold text-slate-100">
                {isFr
                  ? 'Stratégie SI, Modèles de Référence & Standards Opérationnels'
                  : 'IS Security Strategy, Reference Models & Operational Standards'}
              </h3>
            </div>

            <div className="space-y-3.5">
              {CONCEPTION_PILLARS.map((item) => (
                <div
                  key={item.stepEn}
                  className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-2"
                >
                  <div className="text-[11px] font-mono text-cyan-300 font-semibold">
                    {isFr ? item.stepFr : item.stepEn}
                  </div>
                  <div className="text-sm font-bold text-slate-100">
                    {isFr ? item.titleFr : item.titleEn}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {isFr ? item.detailFr : item.detailEn}
                  </p>
                  <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-300">
                    {(isFr ? item.deliverablesFr : item.deliverablesEn).join(' · ')}
                  </div>
                </div>
              ))}
            </div>
          </div>

          {/* Pillar B: Préconisation */}
          <div className="rounded-xl bg-slate-950 border border-slate-800 p-5 space-y-4">
            <div className="pb-3 border-b border-slate-800 space-y-1">
              <div className="text-xs font-mono text-emerald-400 font-semibold">
                {isFr
                  ? 'Volet B · Préconisation, Paramétrages & Conformité Réglementaire'
                  : 'Track B · Technical Advisory, Hardening & Regulatory Compliance'}
              </div>
              <h3 className="text-base font-bold text-slate-100">
                {isFr
                  ? 'Accompagnement Projets IT/Métiers & Arbitrage de Solutions'
                  : 'IT/Business Project Guidance & Solution Arbitration'}
              </h3>
            </div>

            <div className="space-y-3.5">
              {PRECONISATION_PILLARS.map((item) => (
                <div
                  key={item.stepEn}
                  className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 space-y-2"
                >
                  <div className="text-[11px] font-mono text-emerald-300 font-semibold">
                    {isFr ? item.stepFr : item.stepEn}
                  </div>
                  <div className="text-sm font-bold text-slate-100">
                    {isFr ? item.titleFr : item.titleEn}
                  </div>
                  <p className="text-xs text-slate-400 leading-relaxed">
                    {isFr ? item.detailFr : item.detailEn}
                  </p>
                  <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-300">
                    {(isFr ? item.deliverablesFr : item.deliverablesEn).join(' · ')}
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Technical Security Design Authority */}
      {activeTab === 'projets_autorite' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Project Dossier Selector */}
          <div className="xl:col-span-4 space-y-2.5">
            {STRATEGIC_PROJECTS.map((proj) => {
              const isSelected = proj.id === selectedProject.id;
              const dec = projectDecisions[proj.id] || proj.defaultDecision;
              return (
                <button
                  key={proj.id}
                  type="button"
                  onClick={() => setSelectedProjectId(proj.id)}
                  className={`w-full text-left p-4 rounded-xl border transition-colors space-y-1.5 cursor-pointer ${
                    isSelected
                      ? 'bg-slate-950 border-cyan-500/70'
                      : 'bg-slate-950/60 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className="text-cyan-400 font-semibold">{proj.code}</span>
                    <span
                      className={
                        dec === 'VALIDE'
                          ? 'text-emerald-400 font-semibold'
                          : dec === 'SOUS_RESERVES'
                            ? 'text-amber-400 font-semibold'
                            : 'text-rose-400 font-semibold'
                      }
                    >
                      {getDecisionBadge(dec)}
                    </span>
                  </div>
                  <div className="text-xs font-bold text-slate-100 leading-snug">
                    {isFr ? proj.titleFr : proj.titleEn}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    {isFr ? proj.sectorFr : proj.sectorEn}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Active Design Authority Sign-Off Workbench */}
          <div className="xl:col-span-8 rounded-xl bg-slate-950 border border-slate-800 p-5 space-y-5">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 pb-4 border-b border-slate-800">
              <div className="space-y-1">
                <div className="text-xs font-mono text-cyan-400">
                  {selectedProject.code} · {isFr ? selectedProject.riskMethodFr : selectedProject.riskMethodEn}
                </div>
                <h3 className="text-base font-bold text-slate-100">
                  {isFr ? selectedProject.titleFr : selectedProject.titleEn}
                </h3>
                <div className="text-xs text-slate-400">
                  {isFr ? selectedProject.stakeholdersFr : selectedProject.stakeholdersEn}
                </div>
              </div>

              <div className="inline-flex items-center gap-1 p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[11px] shrink-0">
                {(
                  [
                    {
                      id: 'VALIDE',
                      label: isFr ? 'Validé' : 'Approved',
                      activeClass: 'bg-emerald-500/20 text-emerald-300 border-emerald-500/50',
                    },
                    {
                      id: 'SOUS_RESERVES',
                      label: isFr ? 'Réserves' : 'Conditional',
                      activeClass: 'bg-amber-500/20 text-amber-300 border-amber-500/50',
                    },
                    {
                      id: 'REFUSE',
                      label: isFr ? 'Refusé' : 'Rejected',
                      activeClass: 'bg-rose-500/20 text-rose-300 border-rose-500/50',
                    },
                  ] as const
                ).map((btn) => (
                  <button
                    key={btn.id}
                    type="button"
                    onClick={() =>
                      setProjectDecisions((prev) => ({ ...prev, [selectedProject.id]: btn.id }))
                    }
                    className={`px-2.5 py-1 rounded-md border transition-colors cursor-pointer ${
                      currentDecision === btn.id
                        ? `${btn.activeClass} font-bold`
                        : 'border-transparent text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {btn.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-3">
              <div className="text-xs font-mono text-slate-400">
                <Scale className="w-3.5 h-3.5 inline mr-1.5 text-purple-400" />
                <span>{isFr ? 'Référentiels applicables : ' : 'Applicable frameworks: '}</span>
                <span className="text-slate-200">{selectedProject.regulations.join(' · ')}</span>
              </div>

              <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800 space-y-1.5">
                <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                  {isFr
                    ? 'Architecture Cible & Arbitrage Autorité Technique'
                    : 'Target Architecture & Technical Authority Arbitration'}
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {isFr ? selectedProject.architectureChoiceFr : selectedProject.architectureChoiceEn}
                </p>
              </div>

              <div className="space-y-1.5">
                <div className="text-[11px] font-mono text-amber-300 font-semibold">
                  {isFr
                    ? 'Préconisations & Exigences Techniques Opposables au Projet'
                    : 'Binding Technical Prescriptions & Project Requirements'}
                </div>
                <ul className="space-y-1.5 text-xs text-slate-300">
                  {(isFr ? selectedProject.prescriptionsFr : selectedProject.prescriptionsEn).map((item) => (
                    <li key={item} className="flex items-start gap-2">
                      <Shield className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                      <span>{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            {/* Interactive Design Authority Checklist Gates */}
            <div className="pt-3 border-t border-slate-800 space-y-2.5">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-slate-300 font-semibold flex items-center gap-1.5">
                  <FileCheck2 className="w-3.5 h-3.5 text-emerald-400" />
                  <span>
                    {isFr
                      ? 'Jalons de Conformité Design Authority'
                      : 'Design Authority Compliance Gates'}
                  </span>
                </span>
                <span className="text-cyan-300 tabular-nums">
                  {passedGatesCount}/{selectedProject.gates.length}{' '}
                  {isFr ? 'validés' : 'validated'}
                </span>
              </div>

              <div className="space-y-2">
                {selectedProject.gates.map((gate) => {
                  const checked = Boolean(currentChecks[gate.id]);
                  return (
                    <label
                      key={gate.id}
                      className="flex items-center justify-between gap-3 p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 hover:border-slate-700 cursor-pointer text-xs"
                    >
                      <span className="flex items-center gap-2.5 text-slate-200">
                        <input
                          type="checkbox"
                          checked={checked}
                          onChange={() => toggleGate(selectedProject.id, gate.id)}
                          className="accent-cyan-400 w-4 h-4 rounded cursor-pointer"
                        />
                        <span>{isFr ? gate.labelFr : gate.labelEn}</span>
                      </span>
                      <span className="text-[10px] font-mono text-slate-400 shrink-0">
                        {gate.required
                          ? isFr
                            ? 'Bloquant'
                            : 'Blocking'
                          : isFr
                            ? 'Recommandé'
                            : 'Recommended'}
                      </span>
                    </label>
                  );
                })}
              </div>

              {currentDecision === 'REFUSE' && (
                <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-800/80 text-xs text-rose-200 flex items-start gap-2">
                  <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                  <span>
                    {isFr
                      ? 'Mise en production bloquée par l’Autorité Sécurité Technique tant que les écarts d’architecture et exigences bloquantes ne sont pas levés.'
                      : 'Production release is blocked by the Technical Security Design Authority until all architectural deviations and blocking requirements are remediated.'}
                  </span>
                </div>
              )}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
