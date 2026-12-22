import React, { useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  BookOpen,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Copy,
  Database,
  FileJson,
  FileSpreadsheet,
  FolderKanban,
  GraduationCap,
  HardDrive,
  Layers,
  Network,
  Plus,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import {
  EdrSensor,
  FirewallNode,
  SoarPlaybook,
  TelemetryEvent,
} from '../types/security';
import { MultiFrameworkCompliancePanel } from './MultiFrameworkCompliancePanel';
import { AnssiNis2LpmSoftwareHub } from './AnssiNis2LpmSoftwareHub';
import { AnssiBackupRestorePanel } from './AnssiBackupRestorePanel';
import { EuCraArt14ReportingPipeline } from './EuCraArt14ReportingPipeline';
import { useI18n } from '../i18n/translations';

interface Nis2RecyfGovernanceHubProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  playbooks: SoarPlaybook[];
  onNavigateTab?: (tab: any) => void;
}

type HubSection =
  | 'perimeter_tools'
  | 'nis2_recyf'
  | 'eu_cra_art14'
  | 'multi_frameworks'
  | 'anssi_lpm_integrations'
  | 'anssi_backup_restore'
  | 'awareness_training'
  | 'alerts_incidents'
  | 'internal_audit_projects';

type PerimeterCategory =
  | 'ALL'
  | 'OS_SYSTEMS'
  | 'VIRTUALIZATION_IAC'
  | 'BACKUP_RESILIENCE'
  | 'NETWORK_FIREWALL';

type ControlStatus = 'CONFORME' | 'EN_COURS' | 'A_CORRIGER';

interface TechnicalPerimeterControl {
  id: string;
  technology:
    | 'Linux'
    | 'Windows'
    | 'Proxmox'
    | 'Docker'
    | 'Terraform'
    | 'Veeam Backup'
    | 'Cisco'
    | 'Fortinet'
    | 'FortiGate';
  category: Exclude<PerimeterCategory, 'ALL'>;
  recyfObjective: string;
  nis2Ref: string;
  scopeSummary: string;
  securityTooling: string;
  hardeningCheck: string;
  cliVerify: string;
  coveragePct: number;
  status: ControlStatus;
  owner: string;
}

interface RecyfObjectiveItem {
  code: string;
  tier: 'EE_EI' | 'EE_ONLY';
  domain: string;
  title: string;
  nis2Article: string;
  mappedTechnologies: string[];
  maturityPct: number;
  status: ControlStatus;
  evidenceSummary: string;
}

interface AwarenessCampaign {
  id: string;
  title: string;
  audience: string;
  moduleType: 'Phishing' | 'Hygiène SI' | 'Admin Infra' | 'Réponse Incident';
  enrolledUsers: number;
  completedUsers: number;
  clickRatePct?: number;
  lastSessionDate: string;
  status: 'ACTIVE' | 'TERMINEE' | 'PLANIFIEE';
}

interface OperationalAlertItem {
  id: string;
  timestampUtc: string;
  sourceTool: string;
  technology: string;
  severity: 'critical' | 'high' | 'medium';
  title: string;
  recyfRef: string;
  assignee: string;
  status: 'OUVERT' | 'EN_ANALYSE' | 'RESOLU';
}

interface InternalAuditItem {
  id: string;
  domain: string;
  scopeTech: string;
  recyfRef: string;
  auditorNote: string;
  dueDate: string;
  status: ControlStatus;
}

interface SecurityProjectItem {
  id: string;
  projectName: string;
  stack: string;
  stage: 'Cadrage & EBIOS RM' | 'Architecture Sécurisée' | 'Tests & Pentest Pré-MEP' | 'Production Homologuée';
  goNoGo: 'GO' | 'GO_SOUS_RESERVE' | 'EN_EVALUATION';
  securityDeliverable: string;
  lead: string;
}

const INITIAL_PERIMETER_CONTROLS: TechnicalPerimeterControl[] = [
  {
    id: 'PER-LIN-01',
    technology: 'Linux',
    category: 'OS_SYSTEMS',
    recyfObjective: 'RéCyF Obj. 11 · Durcissement des systèmes',
    nis2Ref: 'NIS2 Art. 21.2(a)(e)',
    scopeSummary: 'Serveurs Debian 12/13, Ubuntu 24.04 LTS & RHEL 9 — profil CIS Level 2, SELinux/AppArmor, auditd et correctifs libc6.',
    securityTooling: 'Lynis, auditd, nftables/eBPF, Wazuh/EDR, Unattended-Upgrades',
    hardeningCheck: 'SSH par clé Ed25519 uniquement, PermitRootLogin no, PAM faillock, syslog TLS vers SIEM',
    cliVerify: 'lynis audit system --quick && systemctl is-active auditd nftables && dpkg-query -W libc6',
    coveragePct: 94,
    status: 'CONFORME',
    owner: 'Équipe Systèmes Linux',
  },
  {
    id: 'PER-WIN-02',
    technology: 'Windows',
    category: 'OS_SYSTEMS',
    recyfObjective: 'RéCyF Obj. 09 · Contrôle d’accès & Active Directory',
    nis2Ref: 'NIS2 Art. 21.2(i)(j)',
    scopeSummary: 'Active Directory Tiering Model (Tier 0/1/2), postes Windows 11 & serveurs Windows 2022 durcis par GPO ANSSI.',
    securityTooling: 'PingCastle, Purple Knight, Sysmon, Defender for Endpoint, LAPS',
    hardeningCheck: 'Désactivation SMBv1/NTLMv1, Credential Guard actif, rotation mots de passe KRBTGT < 180j',
    cliVerify: 'Get-SmbServerConfiguration | Select EnableSMB1Protocol,EncryptData; Get-ADFineGrainedPasswordPolicy -Filter *',
    coveragePct: 86,
    status: 'EN_COURS',
    owner: 'Équipe IAM & Windows',
  },
  {
    id: 'PER-PVE-03',
    technology: 'Proxmox',
    category: 'VIRTUALIZATION_IAC',
    recyfObjective: 'RéCyF Obj. 10 · Cloisonnement & Administration',
    nis2Ref: 'NIS2 Art. 21.2(a)(h)',
    scopeSummary: 'Cluster Proxmox VE 8.x HA (Corosync dédié), isolation VLAN d’administration, pare-feu PVE-FW par VM et MFA TOTP/WebAuthn.',
    securityTooling: 'Proxmox VE Firewall, Proxmox Backup Server (chiffrement AES-256-GCM), MFA PAM',
    hardeningCheck: 'Interface web 8006 restreinte au bastion d’admin, certificats TLS internes, comptes root@pam verrouillés',
    cliVerify: 'pvecm status && pve-firewall status && pveum user list --output-format json-pretty',
    coveragePct: 92,
    status: 'CONFORME',
    owner: 'Équipe Virtualisation',
  },
  {
    id: 'PER-DOC-04',
    technology: 'Docker',
    category: 'VIRTUALIZATION_IAC',
    recyfObjective: 'RéCyF Obj. 12 · Sécurité des développements & conteneurs',
    nis2Ref: 'NIS2 Art. 21.2(e)',
    scopeSummary: 'Exécution Rootless / non-root, scan CVE bloquant en CI/CD, images signées Cosign et systèmes de fichiers en lecture seule.',
    securityTooling: 'Trivy, Docker Bench Security, Falco runtime, Harbor Registry',
    hardeningCheck: 'Interdiction --privileged, drop ALL capabilities, profil seccomp par défaut, rotation des secrets',
    cliVerify: 'trivy image --severity HIGH,CRITICAL --exit-code 1 registry.internal/app:prod && docker info --format "{{.SecurityOptions}}"',
    coveragePct: 84,
    status: 'EN_COURS',
    owner: 'Équipe DevSecOps',
  },
  {
    id: 'PER-TF-05',
    technology: 'Terraform',
    category: 'VIRTUALIZATION_IAC',
    recyfObjective: 'RéCyF Obj. 04 · Gestion des configurations & IaC',
    nis2Ref: 'NIS2 Art. 21.2(d)(e)',
    scopeSummary: 'Infrastructure-as-Code contrôlée (Proxmox, FortiGate, Cloud) avec analyse statique pré-merge et état distant chiffré.',
    securityTooling: 'Checkov, tfsec/Trivy IaC, TFLint, Remote State chiffré + verrouillage',
    hardeningCheck: 'Aucun secret en clair dans .tfvars, revue PR obligatoire (4 yeux), détection de dérive quotidienne',
    cliVerify: 'checkov -d ./infra/terraform --framework terraform --compact && terraform plan -detailed-exitcode',
    coveragePct: 91,
    status: 'CONFORME',
    owner: 'Équipe DevSecOps',
  },
  {
    id: 'PER-VEE-06',
    technology: 'Veeam Backup',
    category: 'BACKUP_RESILIENCE',
    recyfObjective: 'RéCyF Obj. 06 · Sauvegardes immuables & Continuité (PRA/PCA)',
    nis2Ref: 'NIS2 Art. 21.2(c)',
    scopeSummary: 'Architecture 3-2-1-1-0 avec Hardened Linux Repository immuable (XFS + chattr +i), MFA console et tests SureBackup.',
    securityTooling: 'Veeam Backup & Replication v12, Linux Hardened Repo, SureBackup, Inline Malware Detection',
    hardeningCheck: 'Immuabilité 30 jours minimum non révocable, compte hors domaine AD, exercice de restauration mensuel vérifié',
    cliVerify: 'lsattr /mnt/veeam-immutable-repo/backups/*.vbk && veeamconfig session list --last 5',
    coveragePct: 96,
    status: 'CONFORME',
    owner: 'Équipe Résilience & PRA',
  },
  {
    id: 'PER-CIS-07',
    technology: 'Cisco',
    category: 'NETWORK_FIREWALL',
    recyfObjective: 'RéCyF Obj. 10 · Architecture réseau sécurisée & NAC',
    nis2Ref: 'NIS2 Art. 21.2(a)(j)',
    scopeSummary: 'Commutateurs Cisco Catalyst IOS-XE & cœurs de réseau : 802.1X NAC, DHCP Snooping, Dynamic ARP Inspection et VRF.',
    securityTooling: 'Cisco ISE (802.1X), TACACS+ AAA, NetFlow/IPFIX, Syslog TLS',
    hardeningCheck: 'Telnet/HTTP désactivés, SSHv2 AES-256 uniquement, ports non utilisés en shutdown sur VLAN parking',
    cliVerify: 'show ip ssh; show ip dhcp snooping; show authentication sessions summary',
    coveragePct: 88,
    status: 'CONFORME',
    owner: 'Équipe Réseau & Sécurité',
  },
  {
    id: 'PER-FTN-08',
    technology: 'Fortinet',
    category: 'NETWORK_FIREWALL',
    recyfObjective: 'RéCyF Obj. 13 · Journalisation, supervision & corrélation',
    nis2Ref: 'NIS2 Art. 21.2(b) · Art. 23',
    scopeSummary: 'Console centralisée FortiManager & FortiAnalyzer : gouvernance des politiques, conservation des logs 12 mois et alertes SOC.',
    securityTooling: 'FortiManager, FortiAnalyzer, FortiGuard Threat Intelligence, SIEM Forwarding',
    hardeningCheck: 'ADOM segmentés par entité, sauvegardes automatisées des configurations, alertes temps réel vers AegisCore SOC',
    cliVerify: 'diagnose dvm device list && execute log fortianalyzer test-connectivity',
    coveragePct: 90,
    status: 'CONFORME',
    owner: 'Équipe SOC & Pare-feu',
  },
  {
    id: 'PER-FGT-09',
    technology: 'FortiGate',
    category: 'NETWORK_FIREWALL',
    recyfObjective: 'RéCyF Obj. 10 & 14 · Filtrage périmétrique & Réponse',
    nis2Ref: 'NIS2 Art. 21.2(a)(b)(h)',
    scopeSummary: 'Cluster FortiGate HA Actif-Passif : inspection SSL/TLS profonde, IPS/AV FortiGuard, VPN IPsec IKEv2 + MFA et micro-segmentation.',
    securityTooling: 'FortiOS 7.4 LTS, FortiGate IPS/AppControl, External Threat Feeds, FortiToken MFA',
    hardeningCheck: 'Zéro règle ANY/ANY, SSL-VPN remplacé par IPsec IKEv2 + ZTNA, correctifs FortiOS appliqués sous 48h (CVSS >= 7)',
    cliVerify: 'get system ha status && diagnose sys session stat && get firewall policy | grep -E "action|utm-status"',
    coveragePct: 79,
    status: 'A_CORRIGER',
    owner: 'Équipe SOC & Pare-feu',
  },
];

const INITIAL_RECYF_OBJECTIVES: RecyfObjectiveItem[] = [
  {
    code: 'RéCyF-01',
    tier: 'EE_EI',
    domain: 'Gouvernance',
    title: 'Politique de sécurité du SI (PSSI) & gestion des risques',
    nis2Article: 'Art. 21.2(a)',
    mappedTechnologies: ['Linux', 'Windows', 'Proxmox', 'FortiGate'],
    maturityPct: 92,
    status: 'CONFORME',
    evidenceSummary: 'PSSI v3.2 validée par la Direction, revue annuelle des risques EBIOS RM.',
  },
  {
    code: 'RéCyF-04',
    tier: 'EE_EI',
    domain: 'Protection',
    title: 'Cartographie des actifs, gestion des vulnérabilités & IaC',
    nis2Article: 'Art. 21.2(e)',
    mappedTechnologies: ['Terraform', 'Docker', 'Linux', 'Windows'],
    maturityPct: 86,
    status: 'EN_COURS',
    evidenceSummary: 'Inventaire CMDB + scans Trivy/Checkov intégrés ; remédiation glibc CVE-2026-136270 suivie.',
  },
  {
    code: 'RéCyF-06',
    tier: 'EE_EI',
    domain: 'Résilience',
    title: 'Continuité d’activité (PCA/PRA) & sauvegardes hors-ligne immuables',
    nis2Article: 'Art. 21.2(c)',
    mappedTechnologies: ['Veeam Backup', 'Proxmox'],
    maturityPct: 96,
    status: 'CONFORME',
    evidenceSummary: 'Veeam 3-2-1-1-0 sur Hardened Linux Repo + test SureBackup mensuel validé.',
  },
  {
    code: 'RéCyF-09',
    tier: 'EE_EI',
    domain: 'Accès & Identités',
    title: 'Authentification multi-facteurs (MFA) & comptes à privilèges',
    nis2Article: 'Art. 21.2(i)(j)',
    mappedTechnologies: ['Windows', 'Proxmox', 'FortiGate', 'Cisco'],
    maturityPct: 88,
    status: 'EN_COURS',
    evidenceSummary: 'MFA généralisée VPN/Proxmox/Veeam ; finalisation Tiering AD Windows en cours.',
  },
  {
    code: 'RéCyF-10',
    tier: 'EE_EI',
    domain: 'Réseau',
    title: 'Cloisonnement réseau, filtrage périmétrique & administration dédiée',
    nis2Article: 'Art. 21.2(a)(h)',
    mappedTechnologies: ['Cisco', 'Fortinet', 'FortiGate', 'Proxmox'],
    maturityPct: 84,
    status: 'EN_COURS',
    evidenceSummary: 'Segmentation VLAN/VRF Cisco + FortiGate HA ; migration finale SSL-VPN -> IPsec/ZTNA planifiée.',
  },
  {
    code: 'RéCyF-13',
    tier: 'EE_EI',
    domain: 'Défense',
    title: 'Journalisation, détection d’incidents & notification CERT-FR (24h/72h)',
    nis2Article: 'Art. 21.2(b) · Art. 23',
    mappedTechnologies: ['Fortinet', 'FortiGate', 'Linux', 'Windows'],
    maturityPct: 95,
    status: 'CONFORME',
    evidenceSummary: 'Corrélation FortiAnalyzer + AegisCore SIEM/SOAR avec procédures d’alerte précoce 24h.',
  },
  {
    code: 'RéCyF-15',
    tier: 'EE_EI',
    domain: 'Facteur Humain',
    title: 'Sensibilisation continue & formation cybersécurité des utilisateurs',
    nis2Article: 'Art. 21.2(g)',
    mappedTechnologies: ['Windows', 'Linux', 'Fortinet'],
    maturityPct: 91,
    status: 'CONFORME',
    evidenceSummary: 'Taux de complétion annuel 91,4 % + campagnes trimestrielles anti-phishing.',
  },
  {
    code: 'RéCyF-18',
    tier: 'EE_ONLY',
    domain: 'Audit & Contrôle',
    title: 'Audits internes périodiques, tests d’intrusion & Security by Design',
    nis2Article: 'Art. 21.2(f)',
    mappedTechnologies: ['Linux', 'Windows', 'Docker', 'Terraform', 'FortiGate'],
    maturityPct: 82,
    status: 'EN_COURS',
    evidenceSummary: 'Audit interne SI Q4 en cours ; jalons Go/No-Go sécurité systématisés sur les projets SI.',
  },
];

const INITIAL_CAMPAIGNS: AwarenessCampaign[] = [
  {
    id: 'SENS-2026-01',
    title: 'Campagne Phishing Simulé Q4 — Usurpation Factures & MFA Fatigue',
    audience: 'Tous les collaborateurs (420 utilisateurs)',
    moduleType: 'Phishing',
    enrolledUsers: 420,
    completedUsers: 392,
    clickRatePct: 2.8,
    lastSessionDate: '2026-12-02',
    status: 'ACTIVE',
  },
  {
    id: 'SENS-2026-02',
    title: 'Hygiène Cyber, Gestionnaire de Mots de Passe & VPN FortiClient',
    audience: 'Nouveaux arrivants & télétravailleurs (185 utilisateurs)',
    moduleType: 'Hygiène SI',
    enrolledUsers: 185,
    completedUsers: 174,
    lastSessionDate: '2026-11-26',
    status: 'TERMINEE',
  },
  {
    id: 'SENS-2026-03',
    title: 'Atelier Pratique : Réflexes Signalement Incident SOC / CERT-FR (24h)',
    audience: 'Managers, Direction & Assistants (68 utilisateurs)',
    moduleType: 'Réponse Incident',
    enrolledUsers: 68,
    completedUsers: 61,
    lastSessionDate: '2026-12-05',
    status: 'ACTIVE',
  },
  {
    id: 'SENS-2026-04',
    title: 'Durcissement Opérationnel : Proxmox HA, Docker Rootless, Terraform & Veeam',
    audience: 'Administrateurs Systèmes, Réseaux & DevOps (24 ingénieurs)',
    moduleType: 'Admin Infra',
    enrolledUsers: 24,
    completedUsers: 22,
    lastSessionDate: '2026-12-08',
    status: 'ACTIVE',
  },
];

const INITIAL_OPERATIONAL_ALERTS: OperationalAlertItem[] = [
  {
    id: 'ALT-SI-401',
    timestampUtc: '09:41 UTC',
    sourceTool: 'FortiGate / FortiAnalyzer',
    technology: 'FortiGate',
    severity: 'critical',
    title: 'Tentative de scan SSL-VPN + bruteforce depuis 185.220.101.44 (IPS bloqué)',
    recyfRef: 'RéCyF-13 · NIS2 Art. 23',
    assignee: 'Ingénieur Cyber SOC',
    status: 'EN_ANALYSE',
  },
  {
    id: 'ALT-SI-398',
    timestampUtc: '09:18 UTC',
    sourceTool: 'Veeam Backup & Replication',
    technology: 'Veeam Backup',
    severity: 'high',
    title: 'Alerte d’entropie anormale sur VM Windows FileSrv-02 détectée lors du job incrémental',
    recyfRef: 'RéCyF-06 · NIS2 Art. 21.2(c)',
    assignee: 'Admin Sauvegarde & SOC',
    status: 'OUVERT',
  },
  {
    id: 'ALT-SI-392',
    timestampUtc: '08:47 UTC',
    sourceTool: 'Proxmox VE / auditd',
    technology: 'Proxmox',
    severity: 'high',
    title: 'Échecs multiples d’authentification PAM sur le nœud pve-prod-03 depuis un sous-réseau non-admin',
    recyfRef: 'RéCyF-09 · NIS2 Art. 21.2(i)',
    assignee: 'Équipe Virtualisation',
    status: 'EN_ANALYSE',
  },
  {
    id: 'ALT-SI-385',
    timestampUtc: '07:55 UTC',
    sourceTool: 'Trivy / Terraform CI',
    technology: 'Docker',
    severity: 'medium',
    title: 'Image Docker interne basée sur Debian 12 exposant libc6 < 2.36-9+deb12u15 (CVE-2026-136270)',
    recyfRef: 'RéCyF-04 · NIS2 Art. 21.2(e)',
    assignee: 'Équipe DevSecOps',
    status: 'RESOLU',
  },
];

const INITIAL_AUDIT_ITEMS: InternalAuditItem[] = [
  {
    id: 'AUD-SI-01',
    domain: 'Revue des comptes à privilèges & Tiering Active Directory',
    scopeTech: 'Windows · Linux',
    recyfRef: 'RéCyF-09',
    auditorNote: 'Export PingCastle + contrôle des groupes Domain Admins & sudoers sans mot de passe.',
    dueDate: '2026-12-18',
    status: 'EN_COURS',
  },
  {
    id: 'AUD-SI-02',
    domain: 'Audit de configuration pare-feu & segmentation VLAN/VRF',
    scopeTech: 'FortiGate · Fortinet · Cisco',
    recyfRef: 'RéCyF-10',
    auditorNote: 'Revue des règles obsolètes FortiManager, inspection TLS et contrôle 802.1X Catalyst.',
    dueDate: '2026-12-22',
    status: 'EN_COURS',
  },
  {
    id: 'AUD-SI-03',
    domain: 'Test d’intégrité & restauration PRA hors-ligne (Immuabilité 3-2-1-1-0)',
    scopeTech: 'Veeam Backup · Proxmox',
    recyfRef: 'RéCyF-06',
    auditorNote: 'Restauration complète DC + ERP en bac à sable isolé SureBackup validée en 34 minutes.',
    dueDate: '2026-12-12',
    status: 'CONFORME',
  },
  {
    id: 'AUD-SI-04',
    domain: 'Revue de sécurité IaC & durcissement de la chaîne conteneurs',
    scopeTech: 'Terraform · Docker',
    recyfRef: 'RéCyF-04 · RéCyF-12',
    auditorNote: 'Validation des modules Terraform (Checkov >= 95 %) et passage complet Docker Rootless.',
    dueDate: '2026-12-28',
    status: 'A_CORRIGER',
  },
];

const INITIAL_PROJECTS: SecurityProjectItem[] = [
  {
    id: 'PRJ-SEC-01',
    projectName: 'Migration Cluster Virtualisation vers Proxmox VE 8 HA',
    stack: 'Proxmox · Linux · Cisco · Veeam Backup',
    stage: 'Tests & Pentest Pré-MEP',
    goNoGo: 'GO_SOUS_RESERVE',
    securityDeliverable: 'Matrice de flux Corosync/Admin isolée + validation sauvegarde immuable Veeam.',
    lead: 'Référent Cyber Projets',
  },
  {
    id: 'PRJ-SEC-02',
    projectName: 'Industrialisation Infra-as-Code & Conteneurisation Applicative',
    stack: 'Terraform · Docker · Linux',
    stage: 'Architecture Sécurisée',
    goNoGo: 'GO',
    securityDeliverable: 'Gates CI/CD Checkov + Trivy bloquantes et gestion centralisée des secrets.',
    lead: 'Ingénieur DevSecOps',
  },
  {
    id: 'PRJ-SEC-03',
    projectName: 'Refonte Accès Distant Zero-Trust (Sortie SSL-VPN)',
    stack: 'FortiGate · Fortinet · Windows AD',
    stage: 'Cadrage & EBIOS RM',
    goNoGo: 'EN_EVALUATION',
    securityDeliverable: 'Bascule IPsec IKEv2 + MFA FortiToken et profils ZTNA par posture poste.',
    lead: 'Architecte Réseau & Sécurité',
  },
];

export const Nis2RecyfGovernanceHub: React.FC<Nis2RecyfGovernanceHubProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  playbooks,
  onNavigateTab,
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [activeSection, setActiveSection] = useState<HubSection>('perimeter_tools');
  const [entityProfile, setEntityProfile] = useState<'EE' | 'EI'>('EE');
  const [categoryFilter, setCategoryFilter] = useState<PerimeterCategory>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [perimeterControls, setPerimeterControls] = useState<TechnicalPerimeterControl[]>(
    INITIAL_PERIMETER_CONTROLS
  );
  const [recyfObjectives, setRecyfObjectives] = useState<RecyfObjectiveItem[]>(
    INITIAL_RECYF_OBJECTIVES
  );
  const [campaigns, setCampaigns] = useState<AwarenessCampaign[]>(INITIAL_CAMPAIGNS);
  const [alerts, setAlerts] = useState<OperationalAlertItem[]>(INITIAL_OPERATIONAL_ALERTS);
  const [auditItems, setAuditItems] = useState<InternalAuditItem[]>(INITIAL_AUDIT_ITEMS);
  const [projects, setProjects] = useState<SecurityProjectItem[]>(INITIAL_PROJECTS);

  const [expandedControlId, setExpandedControlId] = useState<string | null>(
    INITIAL_PERIMETER_CONTROLS[0].id
  );
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  // Quick add project form
  const [newProjectName, setNewProjectName] = useState('');
  const [newProjectStack, setNewProjectStack] = useState('Linux · Docker · Terraform · FortiGate');

  const visibleRecyfObjectives = useMemo(() => {
    if (entityProfile === 'EE') return recyfObjectives;
    return recyfObjectives.filter((o) => o.tier === 'EE_EI');
  }, [recyfObjectives, entityProfile]);

  const filteredControls = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return perimeterControls.filter((c) => {
      const matchesCat = categoryFilter === 'ALL' || c.category === categoryFilter;
      const matchesQ =
        !q ||
        c.technology.toLowerCase().includes(q) ||
        c.scopeSummary.toLowerCase().includes(q) ||
        c.securityTooling.toLowerCase().includes(q) ||
        c.recyfObjective.toLowerCase().includes(q) ||
        c.nis2Ref.toLowerCase().includes(q);
      return matchesCat && matchesQ;
    });
  }, [perimeterControls, categoryFilter, searchQuery]);

  // Live Operational Security KPIs
  const kpis = useMemo(() => {
    const recyfScore = Math.round(
      visibleRecyfObjectives.reduce((acc, o) => acc + o.maturityPct, 0) /
        Math.max(1, visibleRecyfObjectives.length)
    );
    const perimeterScore = Math.round(
      perimeterControls.reduce((acc, c) => acc + c.coveragePct, 0) /
        Math.max(1, perimeterControls.length)
    );
    const totalEnrolled = campaigns.reduce((acc, c) => acc + c.enrolledUsers, 0);
    const totalCompleted = campaigns.reduce((acc, c) => acc + c.completedUsers, 0);
    const awarenessPct =
      totalEnrolled > 0 ? Number(((totalCompleted / totalEnrolled) * 100).toFixed(1)) : 0;
    const openAlerts = alerts.filter((a) => a.status !== 'RESOLU').length;
    const liveCriticalTelemetry = telemetryEvents.filter((e) => e.severity === 'critical').length;
    const conformedAudits = auditItems.filter((a) => a.status === 'CONFORME').length;
    return {
      recyfScore,
      perimeterScore,
      awarenessPct,
      openAlerts,
      liveCriticalTelemetry,
      conformedAudits,
    };
  }, [visibleRecyfObjectives, perimeterControls, campaigns, alerts, telemetryEvents, auditItems]);

  const cycleControlStatus = (id: string) => {
    setPerimeterControls((prev) =>
      prev.map((c) => {
        if (c.id !== id) return c;
        const nextStatus: ControlStatus =
          c.status === 'A_CORRIGER'
            ? 'EN_COURS'
            : c.status === 'EN_COURS'
              ? 'CONFORME'
              : 'A_CORRIGER';
        const nextCoverage =
          nextStatus === 'CONFORME'
            ? Math.max(92, c.coveragePct)
            : nextStatus === 'EN_COURS'
              ? 84
              : 72;
        return { ...c, status: nextStatus, coveragePct: nextCoverage };
      })
    );
  };

  const cycleRecyfStatus = (code: string) => {
    setRecyfObjectives((prev) =>
      prev.map((obj) => {
        if (obj.code !== code) return obj;
        const nextStatus: ControlStatus =
          obj.status === 'A_CORRIGER'
            ? 'EN_COURS'
            : obj.status === 'EN_COURS'
              ? 'CONFORME'
              : 'EN_COURS';
        const nextMaturity =
          nextStatus === 'CONFORME' ? Math.max(94, obj.maturityPct) : 84;
        return { ...obj, status: nextStatus, maturityPct: nextMaturity };
      })
    );
  };

  const advanceAlertStatus = (id: string) => {
    setAlerts((prev) =>
      prev.map((a) => {
        if (a.id !== id) return a;
        const next: OperationalAlertItem['status'] =
          a.status === 'OUVERT'
            ? 'EN_ANALYSE'
            : a.status === 'EN_ANALYSE'
              ? 'RESOLU'
              : 'OUVERT';
        return { ...a, status: next };
      })
    );
  };

  const advanceAuditStatus = (id: string) => {
    setAuditItems((prev) =>
      prev.map((item) => {
        if (item.id !== id) return item;
        const next: ControlStatus =
          item.status === 'A_CORRIGER'
            ? 'EN_COURS'
            : item.status === 'EN_COURS'
              ? 'CONFORME'
              : 'EN_COURS';
        return { ...item, status: next };
      })
    );
  };

  const handleLogAwarenessProgress = (id: string) => {
    setCampaigns((prev) =>
      prev.map((c) => {
        if (c.id !== id) return c;
        const nextCompleted = Math.min(c.enrolledUsers, c.completedUsers + 12);
        return {
          ...c,
          completedUsers: nextCompleted,
          status: nextCompleted >= c.enrolledUsers ? 'TERMINEE' : 'ACTIVE',
        };
      })
    );
  };

  const handleAddProject = (e: React.FormEvent) => {
    e.preventDefault();
    if (!newProjectName.trim()) return;
    const item: SecurityProjectItem = {
      id: `PRJ-SEC-0${projects.length + 1}`,
      projectName: newProjectName.trim(),
      stack: newProjectStack.trim() || 'Linux · FortiGate',
      stage: 'Cadrage & EBIOS RM',
      goNoGo: 'EN_EVALUATION',
      securityDeliverable: 'Exigences NIS2/RéCyF, revue d’architecture & checklist durcissement.',
      lead: 'Ingénieur Cybersécurité',
    };
    setProjects((prev) => [item, ...prev]);
    setNewProjectName('');
  };

  const handleCopyCli = (id: string, cmd: string) => {
    navigator.clipboard?.writeText(cmd).catch(() => undefined);
    setCopiedId(id);
    setTimeout(() => setCopiedId((prev) => (prev === id ? null : prev)), 2000);
  };

  const handleExportDossier = (format: 'json' | 'csv') => {
    const exportedAtUtc = new Date().toISOString();
    const reportId = `RECYF-NIS2-${exportedAtUtc.slice(0, 10).replace(/-/g, '')}`;

    if (format === 'json') {
      const payload = {
        report_id: reportId,
        exported_at_utc: exportedAtUtc,
        framework: 'EU NIS2 (2022/2555) & ANSSI RéCyF',
        entity_profile: entityProfile === 'EE' ? 'Entité Essentielle (RéCyF 20)' : 'Entité Importante (RéCyF 15)',
        operational_kpis: kpis,
        fleet_context: {
          firewalls_monitored: firewalls.length,
          edr_sensors_monitored: edrSensors.length,
          soar_playbooks_ready: playbooks.length,
        },
        technical_perimeter: perimeterControls,
        recyf_objectives: visibleRecyfObjectives,
        awareness_campaigns: campaigns,
        operational_alerts: alerts,
        internal_si_audit: auditItems,
        security_by_design_projects: projects,
      };
      const blob = new Blob([JSON.stringify(payload, null, 2)], {
        type: 'application/json;charset=utf-8;',
      });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore_nis2_recyf_gouvernance_${exportedAtUtc.slice(0, 10)}.json`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } else {
      const esc = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;
      const headers = [
        'Report ID',
        'Exported (UTC)',
        'Profil NIS2',
        'Technologie',
        'Objectif RéCyF',
        'Référence NIS2',
        'Couverture (%)',
        'Statut',
        'Outils de Sécurité',
        'Responsable',
      ];
      const rows = perimeterControls.map((c) =>
        [
          reportId,
          exportedAtUtc,
          entityProfile,
          c.technology,
          c.recyfObjective,
          c.nis2Ref,
          c.coveragePct,
          c.status,
          c.securityTooling,
          c.owner,
        ]
          .map(esc)
          .join(',')
      );
      const csv = '\uFEFF' + [headers.map(esc).join(','), ...rows].join('\n');
      const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore_nis2_recyf_perimetre_${exportedAtUtc.slice(0, 10)}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    }

    setExportNotice(`Export ${format.toUpperCase()} généré (${reportId})`);
    setTimeout(() => setExportNotice(null), 3500);
  };

  const renderStatusText = (status: ControlStatus) => {
    if (status === 'CONFORME') {
      return (
        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
          <span>Conforme</span>
        </span>
      );
    }
    if (status === 'EN_COURS') {
      return (
        <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
          <Activity className="w-3.5 h-3.5 shrink-0" />
          <span>En cours</span>
        </span>
      );
    }
    return (
      <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
        <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
        <span>À corriger</span>
      </span>
    );
  };

  return (
    <div className="space-y-6 font-sans">
      {/* Header Banner */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-emerald-400 font-semibold">
                ISO 27001 · EBIOS-RM · ISO 27005 · HDS · HIPAA · LPM · NIS2 / RéCyF
              </span>
              <span aria-hidden="true">·</span>
              <span>
                {isFr
                  ? 'Pilotage Opérationnel & Audit SI Interne'
                  : 'Operational Security & Internal IS Audit'}
              </span>
              <span aria-hidden="true">·</span>
              <span>{isFr ? 'Périmètre 9 Technologies' : '9-Technology Perimeter'}</span>
            </div>

            <h1 className="text-xl sm:text-2xl font-bold text-slate-100 flex items-center gap-2">
              <ClipboardCheck className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>
                {isFr
                  ? 'Centre de Gouvernance Multi-Référentiels & Sécurité Opérationnelle SI'
                  : 'Multi-Framework Governance & Operational IS Security Center'}
              </span>
            </h1>

            <p className="text-xs sm:text-sm text-slate-400 max-w-4xl leading-relaxed">
              {isFr
                ? 'Pilotage unifié de la conformité ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA, LPM, NIS2 & RéCyF, administration du périmètre technique (Linux, Windows, Proxmox, Docker, Terraform, Veeam Backup, Cisco, Fortinet, FortiGate), sensibilisation utilisateurs, suivi des alertes/incidents, audit interne et projets SI.'
                : 'Unified governance across ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA, LPM, NIS2 & ANSSI RéCyF, 9-technology perimeter hardening (Linux, Windows, Proxmox, Docker, Terraform, Veeam Backup, Cisco, Fortinet, FortiGate), user awareness, alerts/incidents, internal IS audits, and Security-by-Design projects.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
            <div
              className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg"
              role="group"
              aria-label={isFr ? 'Profil réglementaire NIS2 RéCyF' : 'NIS2 RéCyF regulatory profile'}
            >
              <button
                type="button"
                onClick={() => setEntityProfile('EE')}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  entityProfile === 'EE'
                    ? 'bg-cyan-950 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {isFr ? 'Entité Essentielle (RéCyF 20)' : 'Essential Entity (RéCyF 20)'}
              </button>
              <button
                type="button"
                onClick={() => setEntityProfile('EI')}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  entityProfile === 'EI'
                    ? 'bg-cyan-950 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {isFr ? 'Entité Importante (RéCyF 15)' : 'Important Entity (RéCyF 15)'}
              </button>
            </div>

            <button
              type="button"
              onClick={() => handleExportDossier('json')}
              className="px-3 py-1.5 rounded-lg bg-indigo-950/70 hover:bg-indigo-900/80 border border-indigo-700/80 text-indigo-200 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            >
              <FileJson className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
              <span>Export JSON</span>
            </button>

            <button
              type="button"
              onClick={() => handleExportDossier('csv')}
              className="px-3 py-1.5 rounded-lg bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 text-emerald-300 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        {exportNotice && (
          <div className="px-3.5 py-2 rounded-lg bg-emerald-950/60 border border-emerald-800 text-emerald-200 text-xs font-mono flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{exportNotice}</span>
          </div>
        )}

        {/* Operational Security KPI Strip */}
        <div className="grid grid-cols-2 md:grid-cols-3 lg:grid-cols-6 divide-y md:divide-y-0 md:divide-x divide-slate-800 bg-slate-950 border border-slate-800 rounded-lg font-mono">
          <div className="px-4 py-3">
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Conformité NIS2 / RéCyF' : 'NIS2 / RéCyF Compliance'}
            </div>
            <div className="text-xl font-bold text-emerald-400 tabular-nums mt-0.5">
              {kpis.recyfScore}%
            </div>
            <div className="text-[10px] text-slate-500">
              {isFr
                ? `Profil ${entityProfile === 'EE' ? 'EE · 20 objectifs' : 'EI · 15 objectifs'}`
                : `${entityProfile === 'EE' ? 'EE · 20 objectives' : 'EI · 15 objectives'}`}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Durcissement Périmètre' : 'Perimeter Hardening'}
            </div>
            <div className="text-xl font-bold text-cyan-300 tabular-nums mt-0.5">
              {kpis.perimeterScore}%
            </div>
            <div className="text-[10px] text-slate-500">
              {isFr ? '9 technologies auditées' : '9 audited technologies'}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Sensibilisation & Formation' : 'Awareness & Training'}
            </div>
            <div className="text-xl font-bold text-slate-100 tabular-nums mt-0.5">
              {kpis.awarenessPct}%
            </div>
            <div className="text-[10px] text-slate-500">
              {isFr ? 'Taux clic phishing 2,8 %' : 'Phishing click rate 2.8%'}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Alertes & Anomalies SI' : 'IS Alerts & Anomalies'}
            </div>
            <div
              className={`text-xl font-bold tabular-nums mt-0.5 ${
                kpis.openAlerts > 0 ? 'text-amber-300' : 'text-emerald-400'
              }`}
            >
              {kpis.openAlerts}
            </div>
            <div className="text-[10px] text-slate-500 tabular-nums">
              +{kpis.liveCriticalTelemetry} {isFr ? 'crit. flux SOC' : 'crit. SOC stream'}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Sauvegardes Veeam PRA' : 'Veeam DR Backups'}
            </div>
            <div className="text-xl font-bold text-emerald-400 tabular-nums mt-0.5">
              3-2-1-1-0
            </div>
            <div className="text-[10px] text-slate-500">
              {isFr ? 'Immuabilité XFS active' : 'XFS immutability active'}
            </div>
          </div>

          <div className="px-4 py-3">
            <div className="text-[11px] text-slate-400">
              {isFr ? 'Audit SI & Projets' : 'IS Audit & Projects'}
            </div>
            <div className="text-xl font-bold text-cyan-300 tabular-nums mt-0.5">
              {kpis.conformedAudits}/{auditItems.length}
            </div>
            <div className="text-[10px] text-slate-500 tabular-nums">
              {projects.length} {isFr ? 'projets Security by Design' : 'Security-by-Design projects'}
            </div>
          </div>
        </div>
      </div>

      {/* Section Navigation Tabs */}
      <div className="flex flex-wrap items-center gap-1.5 border-b border-slate-800 pb-3 text-xs font-mono">
        {(
          [
            ['perimeter_tools', isFr ? 'Périmètre Technique & Outils (9)' : 'Technical Perimeter & Tools (9)', Server],
            ['nis2_recyf', isFr ? 'Conformité NIS2 & RéCyF' : 'NIS2 & RéCyF Compliance', ShieldCheck],
            ['eu_cra_art14', isFr ? 'EU CRA Art. 14 · ENISA SRP (24h/72h/14j)' : 'EU CRA Art. 14 · ENISA SRP (24h/72h/14d)', ShieldAlert],
            ['multi_frameworks', 'ISO 27001 · EBIOS-RM · 27005 · HDS · HIPAA · LPM', Layers],
            ['anssi_lpm_integrations', isFr ? 'Intégrations ANSSI · NIS2 · LPM (17)' : 'ANSSI · NIS2 · LPM Integrations (17)', Shield],
            ['anssi_backup_restore', isFr ? 'Sauvegarde ANSSI · Atempo · SecNumCloud' : 'ANSSI Backup · Atempo · SecNumCloud', HardDrive],
            ['awareness_training', isFr ? 'Sensibilisation & Formation' : 'Awareness & Training', GraduationCap],
            ['alerts_incidents', isFr ? `Alertes, Incidents & Anomalies (${kpis.openAlerts})` : `Alerts, Incidents & Anomalies (${kpis.openAlerts})`, ShieldAlert],
            ['internal_audit_projects', isFr ? 'Audit SI Interne & Projets' : 'Internal IS Audit & Projects', FolderKanban],
          ] as const
        ).map(([id, label, Icon]) => (
          <button
            key={id}
            type="button"
            onClick={() => setActiveSection(id)}
            className={`px-3.5 py-2 rounded-lg font-semibold inline-flex items-center gap-2 whitespace-nowrap transition-colors cursor-pointer ${
              activeSection === id
                ? 'bg-cyan-400 text-slate-950 font-bold'
                : 'text-slate-400 hover:text-slate-100 hover:bg-slate-900'
            }`}
          >
            <Icon className="w-3.5 h-3.5 shrink-0" />
            <span>{label}</span>
          </button>
        ))}
      </div>

      {/* EU CRA ART. 14 ENISA SINGLE REPORTING PLATFORM PIPELINE */}
      {activeSection === 'eu_cra_art14' && <EuCraArt14ReportingPipeline />}

      {/* TAB 1: TECHNICAL PERIMETER & SECURITY TOOLS ADMINISTRATION */}
      {activeSection === 'perimeter_tools' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
              {(
                [
                  ['ALL', 'Tout le périmètre (9)'],
                  ['OS_SYSTEMS', 'Linux & Windows'],
                  ['VIRTUALIZATION_IAC', 'Proxmox · Docker · Terraform'],
                  ['BACKUP_RESILIENCE', 'Veeam Backup'],
                  ['NETWORK_FIREWALL', 'Cisco · Fortinet · FortiGate'],
                ] as const
              ).map(([cat, label]) => (
                <button
                  key={cat}
                  type="button"
                  onClick={() => setCategoryFilter(cat)}
                  className={`px-2.5 py-1 rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                    categoryFilter === cat
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {label}
                </button>
              ))}
            </div>

            <div className="relative min-w-[240px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filtrer Proxmox, Veeam, FortiGate, RéCyF..."
                className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs font-mono text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/90 border-b border-slate-800 text-slate-400 font-mono">
                  <tr>
                    <th className="py-2.5 px-3.5">Technologie</th>
                    <th className="py-2.5 px-3.5">Exigence RéCyF / NIS2</th>
                    <th className="py-2.5 px-3.5">Outils &amp; Mesures Administrées</th>
                    <th className="py-2.5 px-3.5 text-right">Couverture</th>
                    <th className="py-2.5 px-3.5">Statut</th>
                    <th className="py-2.5 px-3.5 text-right">Actions</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono">
                  {filteredControls.map((ctrl) => {
                    const isExpanded = expandedControlId === ctrl.id;
                    return (
                      <React.Fragment key={ctrl.id}>
                        <tr className="hover:bg-slate-900/60 transition-colors">
                          <td className="py-3 px-3.5 align-top whitespace-nowrap">
                            <div className="text-sm font-bold text-slate-100 font-sans">
                              {ctrl.technology}
                            </div>
                            <div className="text-[10px] text-slate-500 mt-0.5">{ctrl.owner}</div>
                          </td>
                          <td className="py-3 px-3.5 align-top">
                            <div className="text-cyan-300 font-semibold">{ctrl.recyfObjective}</div>
                            <div className="text-[11px] text-slate-400 mt-0.5">{ctrl.nis2Ref}</div>
                          </td>
                          <td className="py-3 px-3.5 align-top max-w-md font-sans">
                            <div className="text-slate-200 leading-snug">{ctrl.scopeSummary}</div>
                            <div className="text-[11px] font-mono text-slate-400 mt-1">
                              Outils : {ctrl.securityTooling}
                            </div>
                          </td>
                          <td className="py-3 px-3.5 align-top text-right tabular-nums whitespace-nowrap">
                            <span
                              className={`text-sm font-bold ${
                                ctrl.coveragePct >= 90
                                  ? 'text-emerald-400'
                                  : ctrl.coveragePct >= 82
                                    ? 'text-amber-300'
                                    : 'text-rose-400'
                              }`}
                            >
                              {ctrl.coveragePct}%
                            </span>
                          </td>
                          <td className="py-3 px-3.5 align-top whitespace-nowrap">
                            {renderStatusText(ctrl.status)}
                          </td>
                          <td className="py-3 px-3.5 align-top text-right whitespace-nowrap">
                            <div className="inline-flex items-center gap-1.5">
                              <button
                                type="button"
                                onClick={() =>
                                  setExpandedControlId((prev) =>
                                    prev === ctrl.id ? null : ctrl.id
                                  )
                                }
                                className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 transition-colors cursor-pointer"
                              >
                                {isExpanded ? 'Masquer CLI' : 'Contrôle CLI'}
                              </button>
                              <button
                                type="button"
                                onClick={() => cycleControlStatus(ctrl.id)}
                                className="px-2.5 py-1 rounded bg-cyan-950/70 hover:bg-cyan-900 border border-cyan-800 text-[11px] text-cyan-200 font-semibold transition-colors cursor-pointer"
                                title="Faire évoluer le statut de conformité de ce composant"
                              >
                                Basculer statut
                              </button>
                            </div>
                          </td>
                        </tr>
                        {isExpanded && (
                          <tr className="bg-slate-900/50">
                            <td colSpan={6} className="px-4 py-3">
                              <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
                                <div className="lg:col-span-6 space-y-1 font-sans text-xs">
                                  <div className="text-slate-400 font-mono text-[11px]">
                                    Point de contrôle durcissement :
                                  </div>
                                  <div className="text-slate-200">{ctrl.hardeningCheck}</div>
                                </div>
                                <div className="lg:col-span-6 space-y-1">
                                  <div className="flex items-center justify-between text-[11px] text-slate-400">
                                    <span className="inline-flex items-center gap-1">
                                      <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                                      <span>
                                        {isFr
                                          ? `Commande d’audit / vérification (${ctrl.technology})`
                                          : `Audit / verification command (${ctrl.technology})`}
                                      </span>
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => handleCopyCli(ctrl.id, ctrl.cliVerify)}
                                      className="inline-flex items-center gap-1 text-cyan-300 hover:text-cyan-200 cursor-pointer"
                                    >
                                      {copiedId === ctrl.id ? (
                                        <>
                                          <Check className="w-3 h-3 text-emerald-400" />
                                          <span className="text-emerald-400">
                                            {isFr ? 'Copié' : 'Copied'}
                                          </span>
                                        </>
                                      ) : (
                                        <>
                                          <Copy className="w-3 h-3" />
                                          <span>{isFr ? 'Copier' : 'Copy'}</span>
                                        </>
                                      )}
                                    </button>
                                  </div>
                                  <pre className="p-2.5 rounded bg-slate-950 border border-slate-800 text-[11px] text-emerald-300 overflow-x-auto whitespace-pre-wrap break-all">
                                    $ {ctrl.cliVerify}
                                  </pre>
                                </div>
                              </div>
                            </td>
                          </tr>
                        )}
                      </React.Fragment>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}

      {/* TAB 2: NIS2 & RECYF COMPLIANCE MATRIX */}
      {activeSection === 'nis2_recyf' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-base font-bold text-slate-100">
                Matrice de Conformité NIS2 &amp; ANSSI RéCyF ({visibleRecyfObjectives.length} objectifs actifs)
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Suivi des objectifs de sécurité RéCyF corrélés aux articles NIS2 (Art. 21 &amp; Art. 23) et aux équipements du SI.
              </p>
            </div>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('dora_compliance')}
                className="text-xs font-mono text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                <span>Voir aussi DORA &amp; Preuves Réglementaires</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/90 border-b border-slate-800 text-slate-400 font-mono">
                  <tr>
                    <th className="py-2.5 px-3.5">Objectif RéCyF</th>
                    <th className="py-2.5 px-3.5">Exigence &amp; Preuve</th>
                    <th className="py-2.5 px-3.5">Périmètre Technique</th>
                    <th className="py-2.5 px-3.5 text-right">Maturité</th>
                    <th className="py-2.5 px-3.5">Statut</th>
                    <th className="py-2.5 px-3.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono">
                  {visibleRecyfObjectives.map((obj) => (
                    <tr key={obj.code} className="hover:bg-slate-900/60 transition-colors">
                      <td className="py-3 px-3.5 align-top whitespace-nowrap">
                        <div className="text-cyan-300 font-bold">{obj.code}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {obj.nis2Article} · {obj.domain}
                        </div>
                      </td>
                      <td className="py-3 px-3.5 align-top font-sans max-w-md">
                        <div className="font-semibold text-slate-100">{obj.title}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {obj.evidenceSummary}
                        </div>
                      </td>
                      <td className="py-3 px-3.5 align-top text-slate-300">
                        {obj.mappedTechnologies.join(' · ')}
                      </td>
                      <td className="py-3 px-3.5 align-top text-right tabular-nums">
                        <span
                          className={`font-bold ${
                            obj.maturityPct >= 90 ? 'text-emerald-400' : 'text-amber-300'
                          }`}
                        >
                          {obj.maturityPct}%
                        </span>
                      </td>
                      <td className="py-3 px-3.5 align-top whitespace-nowrap">
                        {renderStatusText(obj.status)}
                      </td>
                      <td className="py-3 px-3.5 align-top text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => cycleRecyfStatus(obj.code)}
                          className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-cyan-300 transition-colors cursor-pointer"
                        >
                          Valider / Réviser
                        </button>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}

      {/* TAB: SAUVEGARDE & RESTAURATION CERTIFIEE ANSSI · ATEMPO · SECNUMCLOUD */}
      {activeSection === 'anssi_backup_restore' && (
        <AnssiBackupRestorePanel
          firewalls={firewalls}
          edrSensors={edrSensors}
          onNavigateTab={onNavigateTab}
        />
      )}

      {/* TAB 3: SENSIBILISATION & FORMATION UTILISATEURS */}
      {activeSection === 'awareness_training' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
                <GraduationCap className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Programme de Sensibilisation &amp; Formation des Utilisateurs (NIS2 Art. 21.2g)</span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Suivi des campagnes anti-phishing, formations aux outils de sécurité (MFA, VPN FortiClient, gestionnaire de mots de passe) et ateliers techniques administrateurs.
              </p>
            </div>
          </div>

          <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950">
            {campaigns.map((camp) => {
              const pct = Math.round((camp.completedUsers / Math.max(1, camp.enrolledUsers)) * 100);
              return (
                <div
                  key={camp.id}
                  className="p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4"
                >
                  <div className="space-y-1 max-w-2xl">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                      <span className="text-cyan-300 font-semibold">{camp.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{camp.moduleType}</span>
                      <span aria-hidden="true">·</span>
                      <span className="tabular-nums">Dernière session : {camp.lastSessionDate}</span>
                      {camp.clickRatePct !== undefined && (
                        <>
                          <span aria-hidden="true">·</span>
                          <span className="text-emerald-400 font-semibold tabular-nums">
                            Taux de clic : {camp.clickRatePct}% (Objectif &lt; 5%)
                          </span>
                        </>
                      )}
                    </div>
                    <div className="text-sm font-bold text-slate-100">{camp.title}</div>
                    <div className="text-xs text-slate-400">{camp.audience}</div>
                  </div>

                  <div className="flex flex-wrap items-center gap-4 shrink-0 font-mono text-xs">
                    <div className="w-40 space-y-1">
                      <div className="flex justify-between tabular-nums">
                        <span className="text-slate-400">Complétion</span>
                        <span className="text-slate-100 font-bold">
                          {camp.completedUsers}/{camp.enrolledUsers} ({pct}%)
                        </span>
                      </div>
                      <div className="w-full h-1.5 bg-slate-900 rounded-full overflow-hidden">
                        <div
                          className="h-full bg-emerald-400 transition-all"
                          style={{ width: `${pct}%` }}
                        />
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={camp.completedUsers >= camp.enrolledUsers}
                      onClick={() => handleLogAwarenessProgress(camp.id)}
                      className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 disabled:opacity-40 border border-slate-700 text-cyan-300 font-semibold whitespace-nowrap transition-colors cursor-pointer"
                    >
                      {camp.completedUsers >= camp.enrolledUsers
                        ? 'Cohorte 100 % formée'
                        : 'Enregistrer session (+12)'}
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </section>
      )}

      {/* TAB 4: ANALYSER, RESOUDRE ET SUIVRE LES ALERTES, INCIDENTS & ANOMALIES */}
      {activeSection === 'alerts_incidents' && (
        <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <h2 className="text-base font-bold text-slate-100">
                File Opérationnelle : Analyse, Résolution &amp; Suivi des Alertes et Anomalies SI
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Corrélation des événements FortiGate/FortiAnalyzer, Veeam Backup, Proxmox, Docker/Terraform et EDR avec escalade SOAR et notification NIS2 Art. 23.
              </p>
            </div>
            {onNavigateTab && (
              <div className="flex items-center gap-2 font-mono text-xs">
                <button
                  type="button"
                  onClick={() => onNavigateTab('soar')}
                  className="px-3 py-1.5 rounded-lg bg-cyan-950/70 hover:bg-cyan-900 border border-cyan-800 text-cyan-200 font-semibold whitespace-nowrap cursor-pointer"
                >
                  Ouvrir Playbooks SOAR
                </button>
                <button
                  type="button"
                  onClick={() => onNavigateTab('firewalls')}
                  className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 whitespace-nowrap cursor-pointer"
                >
                  Console Pare-feu
                </button>
              </div>
            )}
          </div>

          <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950">
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="bg-slate-900/90 border-b border-slate-800 text-slate-400 font-mono">
                  <tr>
                    <th className="py-2.5 px-3.5">ID / Heure</th>
                    <th className="py-2.5 px-3.5">Outil &amp; Technologie</th>
                    <th className="py-2.5 px-3.5">Description de l’alerte / anomalie</th>
                    <th className="py-2.5 px-3.5">Réf. RéCyF</th>
                    <th className="py-2.5 px-3.5">Statut</th>
                    <th className="py-2.5 px-3.5 text-right">Action</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80 font-mono">
                  {alerts.map((al) => {
                    const sevClass =
                      al.severity === 'critical'
                        ? 'text-rose-400'
                        : al.severity === 'high'
                          ? 'text-amber-300'
                          : 'text-sky-300';
                    return (
                      <tr key={al.id} className="hover:bg-slate-900/60 transition-colors">
                        <td className="py-3 px-3.5 align-top whitespace-nowrap">
                          <div className="font-bold text-slate-100">{al.id}</div>
                          <div className="text-[11px] text-slate-400 tabular-nums">
                            {al.timestampUtc}
                          </div>
                        </td>
                        <td className="py-3 px-3.5 align-top whitespace-nowrap">
                          <div className="text-cyan-300 font-semibold">{al.technology}</div>
                          <div className="text-[11px] text-slate-400">{al.sourceTool}</div>
                        </td>
                        <td className="py-3 px-3.5 align-top font-sans max-w-md">
                          <div className={`text-[11px] font-mono font-bold uppercase ${sevClass}`}>
                            {al.severity}
                          </div>
                          <div className="text-slate-200 mt-0.5">{al.title}</div>
                          <div className="text-[11px] text-slate-500 mt-0.5">
                            Assigné : {al.assignee}
                          </div>
                        </td>
                        <td className="py-3 px-3.5 align-top text-slate-300 whitespace-nowrap">
                          {al.recyfRef}
                        </td>
                        <td className="py-3 px-3.5 align-top whitespace-nowrap">
                          {al.status === 'RESOLU' ? (
                            <span className="text-emerald-400 font-semibold">Résolu</span>
                          ) : al.status === 'EN_ANALYSE' ? (
                            <span className="text-amber-300 font-semibold">En analyse</span>
                          ) : (
                            <span className="text-rose-400 font-semibold">Ouvert</span>
                          )}
                        </td>
                        <td className="py-3 px-3.5 align-top text-right whitespace-nowrap">
                          <button
                            type="button"
                            onClick={() => advanceAlertStatus(al.id)}
                            className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-cyan-300 font-semibold transition-colors cursor-pointer"
                          >
                            {al.status === 'OUVERT'
                              ? 'Prendre en charge'
                              : al.status === 'EN_ANALYSE'
                                ? 'Clôturer (Résolu)'
                                : 'Réouvrir'}
                          </button>
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          </div>
        </section>
      )}

      {/* TAB 5: AUDIT DU SI INTERNE & PROJETS SECURITY BY DESIGN */}
      {activeSection === 'internal_audit_projects' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
          {/* Left: Internal SI Audit Checklist */}
          <section className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="pb-3 border-b border-slate-800">
              <h2 className="text-base font-bold text-slate-100">
                Audit du SI Interne — Plan de Contrôle Permanent
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Préparation des preuves d’audit interne et externe sur l’ensemble des infrastructures systèmes, réseaux, sauvegardes et IaC.
              </p>
            </div>

            <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950">
              {auditItems.map((item) => (
                <div key={item.id} className="p-3.5 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-xs font-mono text-cyan-300 font-semibold">
                        {item.id} · {item.recyfRef} · {item.scopeTech}
                      </div>
                      <div className="text-sm font-semibold text-slate-100 mt-0.5">
                        {item.domain}
                      </div>
                    </div>
                    <div className="shrink-0 font-mono text-xs">
                      {renderStatusText(item.status)}
                    </div>
                  </div>
                  <p className="text-xs text-slate-400">{item.auditorNote}</p>
                  <div className="flex items-center justify-between pt-1 text-[11px] font-mono text-slate-500">
                    <span className="tabular-nums">Échéance : {item.dueDate}</span>
                    <button
                      type="button"
                      onClick={() => advanceAuditStatus(item.id)}
                      className="text-cyan-300 hover:text-cyan-200 cursor-pointer"
                    >
                      Avancer jalon d’audit
                    </button>
                  </div>
                </div>
              ))}
            </div>
          </section>

          {/* Right: Security by Design Projects Tracker */}
          <section className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="pb-3 border-b border-slate-800">
              <h2 className="text-base font-bold text-slate-100">
                Accompagnement Projets SI — Portage Sécurité (Security by Design)
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Intégration des exigences NIS2/RéCyF dès le cadrage projet, validation d’architecture et avis Go / No-Go avant mise en production.
              </p>
            </div>

            {/* Quick Register New SI Project */}
            <form onSubmit={handleAddProject} className="grid grid-cols-1 sm:grid-cols-12 gap-2 font-mono text-xs">
              <input
                type="text"
                value={newProjectName}
                onChange={(e) => setNewProjectName(e.target.value)}
                placeholder="Nouveau projet SI (ex. Déploiement bastion SSH / PAM)..."
                className="sm:col-span-6 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
              <input
                type="text"
                value={newProjectStack}
                onChange={(e) => setNewProjectStack(e.target.value)}
                placeholder="Stack (Linux, Proxmox, FortiGate...)"
                className="sm:col-span-4 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
              <button
                type="submit"
                disabled={!newProjectName.trim()}
                className="sm:col-span-2 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-40 text-slate-950 font-bold inline-flex items-center justify-center gap-1 whitespace-nowrap transition-colors cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>Ajouter</span>
              </button>
            </form>

            <div className="divide-y divide-slate-800 border border-slate-800 rounded-lg bg-slate-950">
              {projects.map((prj) => (
                <div key={prj.id} className="p-3.5 space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-xs font-mono text-cyan-300 font-semibold">
                        {prj.id} · {prj.stage}
                      </div>
                      <div className="text-sm font-semibold text-slate-100 mt-0.5">
                        {prj.projectName}
                      </div>
                    </div>
                    <span
                      className={`text-[11px] font-mono font-bold whitespace-nowrap ${
                        prj.goNoGo === 'GO'
                          ? 'text-emerald-400'
                          : prj.goNoGo === 'GO_SOUS_RESERVE'
                            ? 'text-amber-300'
                            : 'text-sky-300'
                      }`}
                    >
                      {prj.goNoGo.replace(/_/g, ' ')}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    Périmètre : {prj.stack}
                  </div>
                  <p className="text-xs text-slate-300">{prj.securityDeliverable}</p>
                </div>
              ))}
            </div>
          </section>
        </div>
      )}

      {/* TAB 6: ISO 27001, EBIOS-RM, ISO 27005, HDS, HIPAA & LPM MULTI-FRAMEWORK COMPLIANCE */}
      {activeSection === 'multi_frameworks' && (
        <MultiFrameworkCompliancePanel
          onlineFirewalls={firewalls.filter((f) => f.status !== 'degraded').length}
          totalFirewalls={firewalls.length}
          onStatusNotice={(msg) => {
            setExportNotice(msg);
            setTimeout(() => setExportNotice(null), 4000);
          }}
        />
      )}

      {/* TAB 7: ANSSI VISA, NIS2 & LPM APPROVED SOFTWARE INTEGRATIONS */}
      {activeSection === 'anssi_lpm_integrations' && <AnssiNis2LpmSoftwareHub />}
    </div>
  );
};
