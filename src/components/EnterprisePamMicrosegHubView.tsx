import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Bot,
  Check,
  CheckCircle2,
  ClipboardCheck,
  Code2,
  Copy,
  Download,
  Flame,
  KeyRound,
  Layers,
  Lock,
  Network,
  Play,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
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
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import { AppNavTab } from './TopNav';
import { PamMicrosegConnectorsPanel } from './PamMicrosegConnectorsPanel';
import { AgenticMcpNhiPamPanel } from './AgenticMcpNhiPamPanel';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

type HubTab =
  | 'connectors'
  | 'platform_matrix'
  | 'api_synthesizer'
  | 'closed_loop_soar'
  | 'nsx_avi_verifier'
  | 'agentic_mcp_nhi';
type PlatformId = 'cyberark' | 'wallix' | 'illumio' | 'nsx4' | 'avi_waf';
type ScenarioId = 'avi_sqli' | 'wallix_ot_bastion' | 'nsx_illumio_lateral' | 'conjur_k8s_exfil';

interface PlatformProfile {
  id: PlatformId;
  name: string;
  vendor: string;
  role: string;
  roleFr: string;
  apiBase: string;
  authModel: string;
  compliance: string;
  siemSoar: string;
  keyStrengths: string[];
  crossIntegration: string;
  accent: string;
  borderAccent: string;
}

const PLATFORMS: PlatformProfile[] = [
  {
    id: 'cyberark',
    name: 'CyberArk Privilege Cloud & Conjur',
    vendor: 'CyberArk',
    role: 'Enterprise PAM, JIT Access & Machine Secrets Authority',
    roleFr: 'Autorité PAM Entreprise, Accès JIT & Secrets Machines',
    apiBase: 'PVWA / Privilege Cloud REST API + Conjur REST API',
    authModel: 'OAuth 2.0 / OIDC + Native Cloud/K8s JWT Authenticators',
    compliance: 'NIST SP 800-53 · ISO 27001 · DORA · SOX · PCI-DSS 4.0',
    siemSoar: 'Syslog CEF/LEEF (Splunk, QRadar, Sentinel) · Automated credential rotation & token revocation via SOAR',
    keyStrengths: [
      'Vaults NSX Manager, vCenter, Avi Controller, and Illumio PCE root/API keys with zero hardcoded credentials',
      'Conjur issues short-lived cryptographic workload tokens to Kubernetes & VMware Tanzu microservices',
      'CyberArk Identity enforces SAML 2.0 SSO + JIT provisioning into Illumio PCE & network consoles',
    ],
    crossIntegration:
      'Triggers immediate password rotation & Conjur token revocation when Illumio/NSX/Avi flag lateral anomalies.',
    accent: 'text-sky-400',
    borderAccent: 'border-sky-800/70',
  },
  {
    id: 'wallix',
    name: 'WALLIX Bastion & WALLIX One PAM',
    vendor: 'WALLIX (EU Sovereign)',
    role: 'Agentless Sovereign PAM, OCR Session Audit & OT/ICS Remote Access',
    roleFr: 'PAM Souverain sans Agent, Audit OCR & Accès Distant OT/ICS',
    apiBase: 'WALLIX Bastion REST API v3.x',
    authModel: 'API Key / X-Auth-User + FIDO2 / RCDevs OpenOTP MFA',
    compliance: 'BSI BSZ ↔ ANSSI (CSPN Heritage) · NIS2 · DORA · LPM · ISA 62443',
    siemSoar: 'Real-time normalized session metadata, OCR keystroke logs & instant API session termination',
    keyStrengths: [
      'Franco-German BSI BSZ / ANSSI mutual recognition tailored for OIV, OES, and critical defense sectors',
      'Agentless PAM into Purdue L2/L3 OT/ICS/SCADA controllers without touching legacy PLC firmware',
      '4-eyes break-glass approvals with full SSH/RDP/HTTPS video recording and forensic audit trails',
    ],
    crossIntegration:
      'NSX DFW & Illumio VEN restrict TCP 22/3389/5986 exclusively to WALLIX Bastion egress IPs.',
    accent: 'text-emerald-400',
    borderAccent: 'border-emerald-800/70',
  },
  {
    id: 'illumio',
    name: 'Illumio Core (Zero Trust Segmentation)',
    vendor: 'Illumio',
    role: 'Hypervisor-Agnostic Host/OS Micro-Segmentation (PCE + VEN)',
    roleFr: 'Micro-Segmentation Hôte/OS Indépendante Hyperviseur (PCE + VEN)',
    apiBase: 'Policy Compute Engine (PCE) REST API v2 (/api/v2/orgs/...)',
    authModel: 'Scoped API Key:Token Pair (HTTPS JSON)',
    compliance: 'Zero Trust (NIST SP 800-207) · DORA · NIS2 · SWIFT CSP',
    siemSoar: 'Real-time Syslog traffic flows & audit events; SOAR swaps workload label to Quarantine in seconds',
    keyStrengths: [
      'Lightweight VEN programs native OS firewalls (Linux nftables/iptables, Windows WFP, Unix PF/ipf)',
      '4-dimensional label policy (Role · App · Env · Loc) independent of IP addresses or VLANs',
      'Extends identical micro-segmentation across bare-metal, legacy Unix, public cloud, and containers',
    ],
    crossIntegration:
      'Pairs with VMware NSX DFW so bare-metal & hybrid cloud workloads enforce the exact same segmentation intent.',
    accent: 'text-amber-400',
    borderAccent: 'border-amber-800/70',
  },
  {
    id: 'nsx4',
    name: 'VMware NSX-T / NSX 4.x',
    vendor: 'VMware by Broadcom',
    role: 'Hypervisor Distributed Firewall (DFW), IDS/IPS & Multi-Tenant VPC Overlay',
    roleFr: 'Pare-feu Distribué Hyperviseur (DFW), IDS/IPS & Overlay VPC Multi-Tenant',
    apiBase: 'Declarative NSX Policy API (/policy/api/v1/infra/...)',
    authModel: 'Principal Identity Cert (mTLS) / RBAC Basic / VIDM OAuth',
    compliance: 'PCI-DSS · ISO 27001 · NIS2 · DORA · SecNumCloud Aligned',
    siemSoar: 'vRealize/Aria + Syslog DFW/IDPS logs; SOAR tags compromised VM into dynamic Quarantine Security Group',
    keyStrengths: [
      'Kernel-level ESXi Distributed Firewall inspects east-west traffic at every vNIC before touching the wire',
      'Dynamic Security Groups auto-update as Avi Service Engines or backend app pools scale out/in',
      'NSX 4.x Projects/VPCs map 1:1 to Avi VRF contexts with native GENEVE/EVPN multi-tenancy',
    ],
    crossIntegration:
      'NSX 4.0+ decouples Avi UI hooks—orchestrate NSX Policy API & Avi REST API in parallel via Terraform/SOAR.',
    accent: 'text-cyan-400',
    borderAccent: 'border-cyan-800/70',
  },
  {
    id: 'avi_waf',
    name: 'VMware NSX Advanced Load Balancer (Avi)',
    vendor: 'VMware by Broadcom (Avi)',
    role: '100% API-Driven L4/L7 ADC, Distributed WAF, Bot Guard & Real-Time Analytics',
    roleFr: 'ADC L4/L7 100 % API, WAF Distribué, Anti-Bot & Analytique Temps Réel',
    apiBase: 'Avi Controller REST API (/api/wafpolicy, /api/virtualservice, /api/analytics)',
    authModel: 'Session Token + CSRF / Token Auth / Vaulted Service Account',
    compliance: 'OWASP Top 10 · PCI-DSS 4.0 WAF · API Security · DORA Resilience',
    siemSoar: 'Closed-loop per-request L7 WAF logs & threat-intel IP reputation feed push via REST API',
    keyStrengths: [
      'Distributed Service Engines enforce OWASP CRS, Positive Security Model, and API schema validation',
      'Live Threat Intelligence sync updates IP reputation and zero-day WAF signatures across all SEs',
      'Real-time L7 analytics API enables scripted false-positive tuning and instant SOAR escalation',
    ],
    crossIntegration:
      'Requires 2 automated NSX DFW rules (Client→SE VIP & SE→Backend Pool) plus Controller↔SE exclusion list.',
    accent: 'text-purple-400',
    borderAccent: 'border-purple-800/70',
  },
];

const PLATFORM_RADAR_DATA = [
  { axis: 'PAM & Secrets', cyberark: 99, wallix: 96, illumio: 45, nsx4: 40, avi: 35 },
  { axis: 'OT/ICS Sovereign', cyberark: 84, wallix: 99, illumio: 78, nsx4: 72, avi: 65 },
  { axis: 'Host Micro-Seg', cyberark: 55, wallix: 50, illumio: 99, nsx4: 82, avi: 48 },
  { axis: 'Hypervisor DFW', cyberark: 35, wallix: 35, illumio: 74, nsx4: 99, avi: 62 },
  { axis: 'L7 WAF & ADC', cyberark: 30, wallix: 42, illumio: 45, nsx4: 68, avi: 99 },
  { axis: 'API / SOAR Loop', cyberark: 96, wallix: 94, illumio: 97, nsx4: 96, avi: 99 },
];

interface ClosedLoopScenario {
  id: ScenarioId;
  title: string;
  titleFr: string;
  triggerSource: string;
  severity: 'critical' | 'high';
  totalLatencyMs: number;
  stages: Array<{
    stageNum: number;
    phase: 'DETECT' | 'REVOKE IDENTITY' | 'QUARANTINE NETWORK' | 'SEAL CUSTODY';
    platforms: string;
    endpoint: string;
    httpStatus: string;
    latencyMs: number;
    actionSummary: string;
  }>;
}

const CLOSED_LOOP_SCENARIOS: ClosedLoopScenario[] = [
  {
    id: 'avi_sqli',
    title: 'API SQLi & Credential Stuffing on Payment Gateway',
    titleFr: 'SQLi API & Credential Stuffing sur Passerelle Paiement',
    triggerSource: 'VMware Avi WAF (/api/analytics)',
    severity: 'critical',
    totalLatencyMs: 615,
    stages: [
      {
        stageNum: 1,
        phase: 'DETECT',
        platforms: 'VMware Avi ALB WAF + SIEM',
        endpoint: 'GET /api/analytics/logs?waf_status=FLAGGED&crs=942100',
        httpStatus: '200 OK · CRS 942100 MATCH',
        latencyMs: 85,
        actionSummary:
          'Avi Service Engine flags SQLi payload targeting /v2/swift/transfer and extracts stolen service token fingerprint.',
      },
      {
        stageNum: 2,
        phase: 'REVOKE IDENTITY',
        platforms: 'CyberArk Conjur + Privilege Cloud',
        endpoint: 'POST /PasswordVault/API/Accounts/4821/Change + Conjur Token Revoke',
        httpStatus: '200 OK · ROTATED',
        latencyMs: 190,
        actionSummary:
          'SOAR triggers immediate CyberArk DB credential rotation and revokes active Conjur workload JWT.',
      },
      {
        stageNum: 3,
        phase: 'QUARANTINE NETWORK',
        platforms: 'VMware NSX 4.x Policy API + OpenBSD PF',
        endpoint: 'PATCH /policy/api/v1/infra/domains/default/groups/quarantine-zone',
        httpStatus: '200 OK · ENFORCED',
        latencyMs: 210,
        actionSummary:
          'Avi WAF blocks source IP globally, NSX DFW quarantines target backend VM vNIC, and OpenBSD PF drops source ASN.',
      },
      {
        stageNum: 4,
        phase: 'SEAL CUSTODY',
        platforms: 'FreeBSD OpenZFS WORM + CISO Assistant',
        endpoint: 'POST /api/v1/custody/seal-bundle (SHA-256 + RFC 3161)',
        httpStatus: '201 CREATED · WORM LOCK',
        latencyMs: 130,
        actionSummary:
          'Avi L7 HTTP trace, CyberArk rotation receipt, and NSX DFW flow logs sealed into immutable DORA/NIS2 dossier.',
      },
    ],
  },
  {
    id: 'wallix_ot_bastion',
    title: 'Anomalous Third-Party Maintenance in Purdue L2 OT/ICS',
    titleFr: 'Maintenance Tiers Anormale en Zone OT/ICS Purdue L2',
    triggerSource: 'WALLIX Bastion OCR + Illumio PCE Flow Alert',
    severity: 'critical',
    totalLatencyMs: 540,
    stages: [
      {
        stageNum: 1,
        phase: 'DETECT',
        platforms: 'WALLIX Bastion + Illumio PCE',
        endpoint: 'GET /api/sessions/current?ocr_alert=modbus_write_fc06',
        httpStatus: '200 OK · ALERT TRIGGERED',
        latencyMs: 95,
        actionSummary:
          'WALLIX OCR flags unauthorized PLC register write during vendor RDP session; Illumio VEN spots east-west port 502 probe.',
      },
      {
        stageNum: 2,
        phase: 'REVOKE IDENTITY',
        platforms: 'WALLIX Bastion REST API v3',
        endpoint: 'DELETE /api/sessions/current/sess-98412 + Revoke JIT Target',
        httpStatus: '204 NO CONTENT · KILLED',
        latencyMs: 145,
        actionSummary:
          'SOAR kills active WALLIX Bastion session in <150ms, revokes vendor JIT authorization, and forces target password reset.',
      },
      {
        stageNum: 3,
        phase: 'QUARANTINE NETWORK',
        platforms: 'Illumio PCE REST API v2 + VMware NSX DFW',
        endpoint: 'PUT /api/v2/orgs/1/workloads/ot-jump-04 (Label -> Quarantine)',
        httpStatus: '204 NO CONTENT · ISOLATED',
        latencyMs: 185,
        actionSummary:
          'Illumio VEN flips OT jump host to Full Quarantine (blocking all Modbus/S7comm egress) while NSX isolates transit VLAN.',
      },
      {
        stageNum: 4,
        phase: 'SEAL CUSTODY',
        platforms: 'WALLIX Session Video + ANSSI/NIS2 Vault',
        endpoint: 'GET /api/audits/video/sess-98412 -> ZFS WORM Snapshot',
        httpStatus: '201 CREATED · ANSSI SEALED',
        latencyMs: 115,
        actionSummary:
          'Full signed WALLIX session video, OCR transcript, and Illumio flow graph preserved for ISA 62443 & ANSSI incident reporting.',
      },
    ],
  },
  {
    id: 'nsx_illumio_lateral',
    title: 'East-West SMB/WinRM Lateral Pivot Across Hybrid Cluster',
    titleFr: 'Pivot Latéral SMB/WinRM Est-Ouest sur Cluster Hybride',
    triggerSource: 'VMware NSX Distributed IDS/IPS + Illumio VEN',
    severity: 'high',
    totalLatencyMs: 590,
    stages: [
      {
        stageNum: 1,
        phase: 'DETECT',
        platforms: 'VMware NSX 4.x D-IDS + Illumio PCE',
        endpoint: 'GET /policy/api/v1/infra/settings/firewall/idps/events',
        httpStatus: '200 OK · LATERAL SCAN',
        latencyMs: 105,
        actionSummary:
          'NSX Distributed IDS detects Pass-the-Hash SMB sweep from VM to bare-metal database cluster monitored by Illumio VEN.',
      },
      {
        stageNum: 2,
        phase: 'REVOKE IDENTITY',
        platforms: 'CyberArk Privilege Cloud + WALLIX One',
        endpoint: 'POST /PasswordVault/API/Accounts/Reconcile + Session Lock',
        httpStatus: '200 OK · RECONCILED',
        latencyMs: 180,
        actionSummary:
          'Compromised domain admin credentials reconciled via CyberArk CPM; parallel WALLIX approvals suspended pending 4-eyes review.',
      },
      {
        stageNum: 3,
        phase: 'QUARANTINE NETWORK',
        platforms: 'VMware NSX DFW + Illumio Core PCE v2',
        endpoint: 'PUT /policy/api/v1/infra/tags/quarantine + PCE VEN Full Enforce',
        httpStatus: '200 OK · DUAL QUARANTINE',
        latencyMs: 195,
        actionSummary:
          'Unified dual-layer quarantine: NSX DFW severs hypervisor vNIC traffic while Illumio VEN blocks bare-metal host ports.',
      },
      {
        stageNum: 4,
        phase: 'SEAL CUSTODY',
        platforms: 'SIEM Correlation + OpenZFS WORM',
        endpoint: 'POST /api/v1/forensics/chain-block (NSX + Illumio Flows)',
        httpStatus: '201 CREATED · HASH CHAINED',
        latencyMs: 110,
        actionSummary:
          'Combined hypervisor & bare-metal flow graphs linked into SHA-256 forensic chain of custody.',
      },
    ],
  },
  {
    id: 'conjur_k8s_exfil',
    title: 'Compromised K8s Pod Probing Secrets & Egress API',
    titleFr: 'Pod Kubernetes Compromis Sonde les Secrets & API Egress',
    triggerSource: 'CyberArk Conjur Audit + Linux eBPF/Tetragon',
    severity: 'critical',
    totalLatencyMs: 525,
    stages: [
      {
        stageNum: 1,
        phase: 'DETECT',
        platforms: 'CyberArk Conjur + Linux eBPF KRSI',
        endpoint: 'SYSLOG CEF: Conjur 403 Secret Enumeration + Tetragon Exec Alert',
        httpStatus: '200 OK · CORRELATED',
        latencyMs: 80,
        actionSummary:
          'Conjur flags rapid unauthorized secret fetches from a Tanzu/K8s pod while Linux eBPF catches reverse-shell spawn.',
      },
      {
        stageNum: 2,
        phase: 'REVOKE IDENTITY',
        platforms: 'CyberArk Conjur REST API',
        endpoint: 'POST /policies/sovereign/policy/revoke-k8s-pod-jwt',
        httpStatus: '200 OK · JWT REVOKED',
        latencyMs: 140,
        actionSummary:
          'Conjur immediately invalidates the pod’s Kubernetes JWT authenticator identity and rotates exposed API keys.',
      },
      {
        stageNum: 3,
        phase: 'QUARANTINE NETWORK',
        platforms: 'VMware NSX 4.x Antrea/NCP + VMware Avi WAF',
        endpoint: 'PATCH /policy/api/v1/infra/domains/k8s/security-policies/pod-isolate',
        httpStatus: '200 OK · POD ISOLATED',
        latencyMs: 195,
        actionSummary:
          'NSX DFW isolates the Kubernetes namespace egress and Avi WAF drops external C2 callbacks at L7.',
      },
      {
        stageNum: 4,
        phase: 'SEAL CUSTODY',
        platforms: 'Grafana Loki + FreeBSD ZFS WORM',
        endpoint: 'POST /api/v1/worm/commit-k8s-incident',
        httpStatus: '201 CREATED · SEALED',
        latencyMs: 110,
        actionSummary:
          'Pod manifest, eBPF syscall trace, and Conjur audit trail committed to immutable WORM storage.',
      },
    ],
  },
];

interface ArchitectureCheckItem {
  id: string;
  category: string;
  title: string;
  detail: string;
  defaultVerified: boolean;
}

const NSX_AVI_PAM_CHECKLIST: ArchitectureCheckItem[] = [
  {
    id: 'nsx4_api_decoupling',
    category: 'NSX 4.x + Avi ALB',
    title: 'API-First Parallel Orchestration (No Legacy NSX Manager Avi UI Hooks)',
    detail:
      'NSX 4.0+ deprecated built-in NSX Manager UI & Policy API Avi config endpoints; orchestrate NSX Policy API (/policy/api/v1) and Avi REST API (/api) in parallel via Terraform/Ansible.',
    defaultVerified: true,
  },
  {
    id: 'avi_vrf_nsx_vpc',
    category: 'Multi-Tenancy',
    title: '1:1 Mapping Between Avi VRF Contexts and NSX 4.x Projects / VPCs',
    detail:
      'Align each Avi Virtual Routing and Forwarding (VRF) tenant directly with its corresponding NSX Project/VPC to prevent cross-tenant routing leaks.',
    defaultVerified: true,
  },
  {
    id: 'avi_dfw_two_rule',
    category: 'Micro-Segmentation',
    title: 'Two-Rule NSX DFW Enforcement per Avi Virtual Service',
    detail:
      'Automate Rule 1 (External Clients → Avi SE VIP TCP 443) and Rule 2 (Avi SE Internal Interfaces → Tagged Backend Pool Members only), denying direct client-to-backend access.',
    defaultVerified: true,
  },
  {
    id: 'avi_dfw_exclusion',
    category: 'Control-Plane Safety',
    title: 'NSX DFW Exclusion List / Infrastructure Rule for Avi Controller ↔ SE Heartbeats',
    detail:
      'Explicitly allow Avi Controller to Service Engine management traffic (TCP 22, 8443, 5098, UDP 123) in NSX DFW infrastructure rules so strict DFW policies never sever SE heartbeats.',
    defaultVerified: true,
  },
  {
    id: 'pam_bastion_only_admin',
    category: 'CyberArk & WALLIX PAM',
    title: 'Bastion-Only Administrative Plane Enforcement (NSX DFW + Illumio VEN)',
    detail:
      'Block SSH (22), RDP (3389), WinRM (5986), and vCenter/NSX/Avi admin ports from all subnets except vaulted CyberArk PSM / WALLIX Bastion egress IPs.',
    defaultVerified: true,
  },
  {
    id: 'illumio_nsx_hybrid_parity',
    category: 'Hybrid Parity',
    title: 'Unified Quarantine Label Parity Across NSX DFW & Illumio PCE v2',
    detail:
      'Ensure SOAR playbooks simultaneously apply NSX Quarantine Tags (ESXi VMs) and Illumio Quarantine Labels (bare-metal, AIX/Linux/Windows, cloud IaaS) with vaulted API keys.',
    defaultVerified: false,
  },
];

interface EnterprisePamMicrosegHubViewProps {
  onNavigateTab?: (tab: AppNavTab) => void;
}

export const EnterprisePamMicrosegHubView: React.FC<EnterprisePamMicrosegHubViewProps> = ({
  onNavigateTab,
}) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [activeTab, setActiveTab] = useState<HubTab>('connectors');
  const [selectedPlatformId, setSelectedPlatformId] = useState<PlatformId>('nsx4');

  // API Synthesizer Inputs
  const [workloadIp, setWorkloadIp] = useState<string>('10.42.18.25');
  const [nsxProject, setNsxProject] = useState<string>('eu-sovereign-banking');
  const [illumioAppLabel, setIllumioAppLabel] = useState<string>('SWIFT-Core');
  const [pamAccount, setPamAccount] = useState<string>('PAM-CORE-DB-ADMIN');
  const [aviVip, setAviVip] = useState<string>('198.51.100.80');
  const [activeApiPlatform, setActiveApiPlatform] = useState<PlatformId>('nsx4');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Closed-Loop SOAR Simulator
  const [scenarioId, setScenarioId] = useState<ScenarioId>('avi_sqli');
  const [completedStages, setCompletedStages] = useState<number>(4);
  const [isRunningSim, setIsRunningSim] = useState<boolean>(false);
  const simTimersRef = useRef<number[]>([]);

  // Architecture Verifier Checklist
  const [checkedItems, setCheckedItems] = useState<Record<string, boolean>>(() =>
    Object.fromEntries(NSX_AVI_PAM_CHECKLIST.map((item) => [item.id, item.defaultVerified]))
  );

  useEffect(() => {
    return () => {
      simTimersRef.current.forEach((t) => window.clearTimeout(t));
    };
  }, []);

  const selectedPlatform = useMemo(
    () => PLATFORMS.find((p) => p.id === selectedPlatformId) ?? PLATFORMS[0],
    [selectedPlatformId]
  );

  const activeScenario = useMemo(
    () => CLOSED_LOOP_SCENARIOS.find((s) => s.id === scenarioId) ?? CLOSED_LOOP_SCENARIOS[0],
    [scenarioId]
  );

  const handleRunClosedLoopSim = (targetScenarioId: ScenarioId = scenarioId) => {
    simTimersRef.current.forEach((t) => window.clearTimeout(t));
    simTimersRef.current = [];
    setScenarioId(targetScenarioId);
    setCompletedStages(0);
    setIsRunningSim(true);

    [1, 2, 3, 4].forEach((stage, idx) => {
      const timer = window.setTimeout(() => {
        setCompletedStages(stage);
        if (stage === 4) {
          setIsRunningSim(false);
        }
      }, (idx + 1) * 420);
      simTimersRef.current.push(timer);
    });
  };

  const apiSnippets = useMemo(() => {
    const ip = workloadIp.trim() || '10.42.18.25';
    const proj = nsxProject.trim() || 'eu-sovereign-banking';
    const app = illumioAppLabel.trim() || 'SWIFT-Core';
    const acct = pamAccount.trim() || 'PAM-CORE-DB-ADMIN';
    const vip = aviVip.trim() || '198.51.100.80';

    return {
      cyberark: `# CyberArk Privilege Cloud + Conjur REST API (Zero-Trust Rotation & Token Revoke)
# 1. Rotate compromised privileged account via Privilege Cloud REST API
curl -sS -X POST "https://vault.aegiscore.eu/PasswordVault/API/Accounts/${acct}/Change" \\
  -H "Authorization: Bearer \${CYBERARK_OAUTH_TOKEN}" \\
  -H "Content-Type: application/json" \\
  -d '{"ChangeEntireGroup": true}'

# 2. Revoke compromised workload machine identity in CyberArk Conjur
curl -sS -X POST "https://conjur.aegiscore.eu/policies/${proj}/policy/apps" \\
  -H "Authorization: Token token=\\"\${CONJUR_SHORT_LIVED_JWT}\\"" \\
  -d $'- !revoke\\n  role: !layer ${proj}/${app}-workloads\\n  member: !host ${ip}'`,

      wallix: `# WALLIX Bastion REST API v3.x (ANSSI / BSI BSZ Sovereign Session Kill & Audit)
# 1. Immediately terminate active privileged SSH/RDP/OT session
curl -sS -X DELETE "https://bastion.aegiscore.eu/api/sessions/current?target_ip=${ip}&account=${acct}" \\
  -H "X-Auth-User: soar-orchestrator" \\
  -H "X-Auth-Key: \${WALLIX_VAULTED_API_KEY}"

# 2. Revoke temporary JIT authorization & export signed OCR audit metadata
curl -sS -X PUT "https://bastion.aegiscore.eu/api/authorizations/jit-${app}" \\
  -H "X-Auth-Key: \${WALLIX_VAULTED_API_KEY}" \\
  -H "Content-Type: application/json" \\
  -d '{"is_recorded": true, "is_critical": true, "subprotocols": [], "status": "revoked"}'`,

      illumio: `# Illumio Core PCE REST API v2 (Instant VEN Host Quarantine — Bare-Metal & Cloud)
# 1. Shift workload VEN (${ip}) to Quarantine label & Full Enforcement mode
curl -sS -X PUT "https://pce.aegiscore.eu:8443/api/v2/orgs/1/workloads/wkld-${ip.replace(/\./g, '-')}" \\
  -u "\${ILLUMIO_API_KEY}:\${ILLUMIO_API_TOKEN}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "enforcement_mode": "full",
    "labels": [
      { "href": "/orgs/1/labels/role-quarantine" },
      { "href": "/orgs/1/labels/app-${app.toLowerCase()}" },
      { "href": "/orgs/1/labels/env-prod" }
    ]
  }'

# 2. Provision updated policy immediately to VEN native host firewall (nftables/WFP)
curl -sS -X POST "https://pce.aegiscore.eu:8443/api/v2/orgs/1/sec_policy" \\
  -u "\${ILLUMIO_API_KEY}:\${ILLUMIO_API_TOKEN}" \\
  -d '{"update_description": "AegisCore SOAR Emergency Quarantine ${ip}"}'`,

      nsx4: `# VMware NSX 4.x Declarative Policy API (DFW + Avi Backend Pool + Quarantine)
# Note: NSX 4.0+ decouples Avi UI hooks — manage DFW via /policy/api/v1 in parallel with Avi REST API
curl -sS -X PATCH "https://nsx-mgr.aegiscore.eu/policy/api/v1/infra/domains/${proj}/security-policies/aegis-avi-pam-dfw" \\
  -H "Authorization: Bearer \${NSX_VAULTED_TOKEN}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "category": "Application",
    "sequence_number": 10,
    "rules": [
      {
        "id": "avi-se-ingress-443",
        "source_groups": ["ANY"],
        "destination_groups": ["/infra/domains/${proj}/groups/avi-se-vip-${vip.replace(/\./g, '-')}"],
        "services": ["/infra/services/HTTPS"],
        "action": "ALLOW"
      },
      {
        "id": "avi-se-to-backend-only",
        "source_groups": ["/infra/domains/${proj}/groups/avi-service-engines"],
        "destination_groups": ["/infra/domains/${proj}/groups/app-${app}"],
        "services": ["/infra/services/HTTPS"],
        "action": "ALLOW"
      },
      {
        "id": "bastion-only-admin-lock",
        "source_groups": ["/infra/domains/${proj}/groups/cyberark-wallix-bastions"],
        "destination_groups": ["/infra/domains/${proj}/groups/app-${app}"],
        "services": ["/infra/services/SSH", "/infra/services/RDP"],
        "action": "ALLOW"
      },
      {
        "id": "emergency-quarantine-drop",
        "source_groups": ["/infra/domains/${proj}/groups/quarantine-tag-${ip.replace(/\./g, '-')}"],
        "destination_groups": ["ANY"],
        "action": "DROP",
        "logged": true
      }
    ]
  }'`,

      avi_waf: `# VMware NSX Advanced Load Balancer (Avi) REST API (Distributed WAF & Threat Sync)
# 1. Deploy OWASP CRS + Positive Security Model WAF Policy for VIP ${vip}
curl -sS -X POST "https://avi-ctrl.aegiscore.eu/api/wafpolicy" \\
  -H "X-Avi-Version: 30.2.1" \\
  -H "X-Avi-Tenant: ${proj}" \\
  -H "Authorization: Bearer \${AVI_VAULTED_TOKEN}" \\
  -H "Content-Type: application/json" \\
  -d '{
    "name": "aegis-waf-${app}",
    "mode": "WAF_MODE_ENFORCEMENT",
    "enable_app_learning": true,
    "allow_mode_delegation": false,
    "crs_overrides": [{ "enable": true, "name": "CRS_942_Application_Attack_SQLi" }],
    "positive_security_model": { "group_refs": ["/api/wafpolicypsmgroup?name=psm-${app}"] }
  }'

# 2. Query real-time L7 WAF anomalies for closed-loop SOAR correlation
curl -sS -X GET "https://avi-ctrl.aegiscore.eu/api/analytics/logs?virtualservice=${vip}&waf_flag=true&step=300" \\
  -H "X-Avi-Tenant: ${proj}" -H "Authorization: Bearer \${AVI_VAULTED_TOKEN}"`,
    };
  }, [aviVip, illumioAppLabel, nsxProject, pamAccount, workloadIp]);

  const handleCopyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleDownloadBundle = () => {
    const nowIso = new Date().toISOString();
    const bundle = {
      schema: 'AEGISCORE-PAM-MICROSEG-INTEGRATION-BUNDLE-V1',
      generatedUtc: nowIso,
      parameters: {
        workloadIp,
        nsxProject,
        illumioAppLabel,
        pamAccount,
        aviVip,
      },
      platforms: ['CyberArk Privilege Cloud & Conjur', 'WALLIX Bastion', 'Illumio Core PCE v2', 'VMware NSX 4.x Policy API', 'VMware NSX ALB (Avi WAF)'],
      apiSnippets,
      architectureChecklist: NSX_AVI_PAM_CHECKLIST.map((c) => ({
        id: c.id,
        category: c.category,
        title: c.title,
        verified: Boolean(checkedItems[c.id]),
      })),
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-pam-nsx-illumio-avi-bundle-${nowIso.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleDownloadIncidentReceipt = () => {
    const nowIso = new Date().toISOString();
    const receipt = {
      schema: 'AEGISCORE-CLOSED-LOOP-SOAR-RECEIPT-V1',
      executedUtc: nowIso,
      scenarioId: activeScenario.id,
      scenarioTitle: activeScenario.title,
      severity: activeScenario.severity,
      totalContainmentLatencyMs: activeScenario.totalLatencyMs,
      stagesCompleted: completedStages,
      stages: activeScenario.stages.slice(0, completedStages),
    };
    const blob = new Blob([JSON.stringify(receipt, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-soar-receipt-${activeScenario.id}-${nowIso.slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const pamTopologySvgRef = useRef<SVGSVGElement | null>(null);

  const verifiedCount = useMemo(
    () => NSX_AVI_PAM_CHECKLIST.filter((i) => checkedItems[i.id]).length,
    [checkedItems]
  );
  const readinessPct = Math.round((verifiedCount / NSX_AVI_PAM_CHECKLIST.length) * 100);

  return (
    <div
      data-testid="enterprise-pam-microseg-hub"
      className={`space-y-6 ${isSocLight ? 'text-slate-900' : 'text-slate-100'}`}
    >
      {/* Header Banner */}
      <div
        className={`rounded-xl border p-5 lg:p-6 flex flex-col xl:flex-row xl:items-end justify-between gap-4 ${
          isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
        }`}
      >
        <div className="space-y-2 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">
              {isFr
                ? 'Hub d’Intégration PAM & Micro-Segmentation Zero-Trust'
                : 'Enterprise PAM & Zero-Trust Micro-Segmentation Hub'}
            </span>
            <span aria-hidden="true">·</span>
            <span>CyberArk</span>
            <span aria-hidden="true">·</span>
            <span>WALLIX (ANSSI/BSI)</span>
            <span aria-hidden="true">·</span>
            <span>Illumio PCE v2</span>
            <span aria-hidden="true">·</span>
            <span>VMware NSX 4.x &amp; Avi WAF</span>
          </div>
          <h2
            className={`text-xl sm:text-2xl font-bold tracking-tight ${
              isSocLight ? 'text-slate-950' : 'text-slate-100'
            }`}
            style={{ textWrap: 'balance' }}
          >
            {isFr
              ? 'CyberArk, WALLIX, Illumio, VMware NSX-T (4.x) & NSX Advanced (Avi WAF) en Boucle Fermée'
              : 'CyberArk, WALLIX, Illumio, VMware NSX-T (4.x) & NSX Advanced (Avi WAF) Closed-Loop Fabric'}
          </h2>
          <p className={`text-xs sm:text-sm leading-relaxed ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
            {isFr
              ? 'Unifiez l’identité privilégiée (CyberArk Privilege Cloud/Conjur & WALLIX Bastion ANSSI/BSI), la micro-segmentation hôte/hyperviseur (Illumio PCE v2 & VMware NSX 4.x DFW) et le WAF L7 distribué (VMware Avi ALB) avec synthèse d’API REST et simulation SOAR temps réel.'
              : 'Unify privileged identity (CyberArk Privilege Cloud/Conjur & ANSSI/BSI-certified WALLIX Bastion), host and hypervisor micro-segmentation (Illumio PCE v2 & VMware NSX 4.x DFW), and distributed L7 WAF (VMware Avi ALB) with live REST API synthesis and closed-loop SOAR containment.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab('multi_os_lab')}
              className={`px-3.5 py-2 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors ${
                isSocLight
                  ? 'bg-slate-50 hover:bg-slate-100 border-slate-300 text-slate-800'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
              }`}
            >
              <Terminal className="w-3.5 h-3.5 text-emerald-400" />
              <span>{isFr ? 'Labo Multi-OS' : 'Multi-OS Kernel Lab'}</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleDownloadBundle}
            className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isFr ? 'Exporter Bundle 5-Plateformes (JSON)' : 'Export 5-Platform Bundle (JSON)'}</span>
          </button>
        </div>
      </div>

      {/* 5-Tab Navigation Bar */}
      <div
        role="tablist"
        aria-label={isFr ? 'Sections Hub PAM & Micro-Segmentation' : 'PAM & Micro-Segmentation Hub Sections'}
        className={`flex flex-wrap items-center gap-2 p-1.5 rounded-xl border ${
          isSocLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
        }`}
      >
        {(
          [
            {
              id: 'connectors' as const,
              icon: KeyRound,
              label: isFr
                ? '01. Connecteurs CyberArk · WALLIX · Illumio'
                : '01. CyberArk · WALLIX · Illumio Connectors',
            },
            {
              id: 'platform_matrix' as const,
              icon: Network,
              label: isFr ? '02. Matrice & Topologie 5 Plateformes' : '02. 5-Platform Matrix & Topology',
            },
            {
              id: 'api_synthesizer' as const,
              icon: Code2,
              label: isFr ? '03. Synthétiseur d’API REST & Politiques' : '03. REST API & Policy Synthesizer',
            },
            {
              id: 'closed_loop_soar' as const,
              icon: Zap,
              label: isFr ? '04. Simulateur SOAR Boucle Fermée' : '04. Closed-Loop SOAR Simulator',
            },
            {
              id: 'nsx_avi_verifier' as const,
              icon: ClipboardCheck,
              label: isFr ? '05. Vérificateur Architecture NSX 4.x + Avi' : '05. NSX 4.x + Avi Architecture Verifier',
            },
            {
              id: 'agentic_mcp_nhi' as const,
              icon: Bot,
              label: isFr ? '06. Passerelle MCP OAuth 2.1 & PAM NHI' : '06. Agentic MCP Gateway & NHI PAM',
            },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              data-testid={`pam-hub-tab-${tab.id}`}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3.5 py-2 rounded-lg text-xs font-semibold inline-flex items-center gap-2 whitespace-nowrap cursor-pointer transition-colors ${
                active
                  ? isSocLight
                    ? 'bg-white text-slate-950 shadow-sm border border-slate-300'
                    : 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/45'
                  : isSocLight
                    ? 'text-slate-600 hover:text-slate-950'
                    : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* =====================================================================
          TAB 1: LIVE CYBERARK, WALLIX & ILLUMIO PAM/MICROSEG CONNECTORS
          ===================================================================== */}
      {activeTab === 'connectors' && (
        <PamMicrosegConnectorsPanel
          onNavigateTab={onNavigateTab}
          onSelectApiPlatform={(platform) => {
            setActiveApiPlatform(platform);
            setActiveTab('api_synthesizer');
          }}
        />
      )}

      {/* =====================================================================
          TAB 2: 5-PLATFORM MATRIX, RADAR & UNIFIED TOPOLOGY
          ===================================================================== */}
      {activeTab === 'platform_matrix' && (
        <div className="space-y-6">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Unified 5-Platform Architecture SVG */}
            <div
              className={`lg:col-span-7 rounded-xl border p-5 space-y-3 ${
                isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/75 border-slate-800'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="text-sm font-bold">
                  {isFr
                    ? 'Topologie Unifiée : Identité PAM + WAF L7 + DFW Hyperviseur + VEN Hôte'
                    : 'Unified Zero-Trust Topology: PAM Identity + L7 WAF + Hypervisor DFW + Host VEN'}
                </div>
                <div className="flex items-center gap-2">
                  <span className="text-[11px] font-mono text-cyan-400">API-First Mesh</span>
                  <DiagramExportButtons
                    svgRef={pamTopologySvgRef}
                    filenameBase="aegiscore_pam_microseg_zero_trust_topology"
                    svgBackground={isSocLight ? '#f8fafc' : '#020617'}
                    svgTitle="Unified Zero-Trust Topology: CyberArk, WALLIX, VMware Avi WAF, NSX-T DFW & Illumio Core PCE"
                    compact
                    testIdPrefix="pam-topology-export"
                    getArchimateModel={(): ArchimateModelSpec => ({
                      modelId: 'aegiscore-pam-microseg-zero-trust',
                      modelName: 'Unified PAM & Zero-Trust Microsegmentation Architecture',
                      documentation:
                        'Enterprise Zero-Trust integration fabric unifying CyberArk Privilege Cloud/Conjur, WALLIX Bastion (ANSSI/BSI), VMware NSX Advanced Load Balancer (Avi WAF), VMware NSX-T 4.x Distributed Firewall, and Illumio Core PCE/VEN.',
                      viewName: '5-Platform Zero-Trust PAM & Microsegmentation Topology',
                      nodes: [
                        {
                          id: 'cyberark-privilege-cloud',
                          name: 'CyberArk Privilege Cloud & Conjur',
                          type: 'ApplicationComponent',
                          documentation: 'Secrets Vault, K8s JWT Machine ID, SAML SSO -> Illumio PCE, automatic credential rotation.',
                          x: 40,
                          y: 40,
                          w: 270,
                          h: 82,
                          fillRgb: [224, 242, 254],
                          lineRgb: [2, 132, 199],
                          properties: { Vendor: 'CyberArk', API: 'PVWA REST & Conjur v5', Role: 'Enterprise PAM & Secrets' },
                        },
                        {
                          id: 'wallix-bastion',
                          name: 'WALLIX Bastion & WALLIX One (ANSSI / BSI BSZ)',
                          type: 'ApplicationComponent',
                          documentation: 'Agentless PAM, OCR session audit, OT/ICS Purdue L2/L3, 4-Eyes JIT approval & instant kill.',
                          x: 370,
                          y: 40,
                          w: 280,
                          h: 82,
                          fillRgb: [209, 250, 229],
                          lineRgb: [5, 150, 105],
                          properties: { Vendor: 'WALLIX', API: 'Bastion REST v3', Certification: 'ANSSI CSPN / BSI BSZ' },
                        },
                        {
                          id: 'vmware-avi-waf',
                          name: 'VMware NSX Advanced Load Balancer (Avi WAF L7)',
                          type: 'Node',
                          documentation: 'Distributed L7 WAF (OWASP CRS + Positive Security Model) with real-time analytics telemetry.',
                          x: 40,
                          y: 170,
                          w: 190,
                          h: 88,
                          fillRgb: [254, 243, 199],
                          lineRgb: [217, 119, 6],
                          properties: { Layer: 'L7 Ingress WAF', Version: 'Avi 30.2.1' },
                        },
                        {
                          id: 'vmware-nsxt-dfw',
                          name: 'VMware NSX-T 4.x Distributed Firewall (Hypervisor)',
                          type: 'SystemSoftware',
                          documentation: 'Hypervisor-level L4-L7 Distributed Firewall enforcing East-West segmentation and emergency quarantine tags.',
                          x: 265,
                          y: 170,
                          w: 195,
                          h: 88,
                          fillRgb: [237, 233, 254],
                          lineRgb: [124, 58, 237],
                          properties: { Layer: 'Hypervisor DFW', API: 'NSX Policy API 4.2' },
                        },
                        {
                          id: 'illumio-pce-ven',
                          name: 'Illumio Core PCE v2 & Host VEN Microsegmentation',
                          type: 'SystemSoftware',
                          documentation: 'Host-level zero-trust ringfencing via native OS firewalls (iptables/nftables/WFP/pf) driven by label policies.',
                          x: 495,
                          y: 170,
                          w: 195,
                          h: 88,
                          fillRgb: [255, 228, 230],
                          lineRgb: [225, 29, 72],
                          properties: { Layer: 'Host VEN', API: 'Illumio PCE REST v2' },
                        },
                      ],
                      relationships: [
                        { id: 'r-cyberark-illumio', type: 'Triggering', sourceId: 'cyberark-privilege-cloud', targetId: 'illumio-pce-ven', name: 'JIT Vault Lease -> Ringfence' },
                        { id: 'r-cyberark-nsx', type: 'Serving', sourceId: 'cyberark-privilege-cloud', targetId: 'vmware-nsxt-dfw', name: 'Bastion Identity Groups' },
                        { id: 'r-wallix-illumio', type: 'Triggering', sourceId: 'wallix-bastion', targetId: 'illumio-pce-ven', name: 'Session Kill -> Quarantine' },
                        { id: 'r-avi-nsx', type: 'Flow', sourceId: 'vmware-avi-waf', targetId: 'vmware-nsxt-dfw', name: 'L7 Scrubbed Ingress' },
                        { id: 'r-nsx-illumio', type: 'Serving', sourceId: 'vmware-nsxt-dfw', targetId: 'illumio-pce-ven', name: 'Synced East-West Policy' },
                      ],
                    })}
                  />
                </div>
              </div>

              <div className="overflow-x-auto">
                <svg
                  ref={pamTopologySvgRef}
                  viewBox="0 0 680 265"
                  data-theme-aware="true"
                  className="w-full min-w-[560px] h-auto"
                  role="img"
                  aria-label="Unified integration architecture connecting CyberArk, WALLIX Bastion, VMware Avi WAF, VMware NSX 4.x Distributed Firewall, and Illumio Core PCE and VEN"
                >
                  <rect
                    x="4"
                    y="4"
                    width="672"
                    height="257"
                    rx="10"
                    fill={isSocLight ? '#f8fafc' : '#020617'}
                    stroke={isSocLight ? '#cbd5e1' : '#1e293b'}
                    strokeWidth="1.2"
                  />

                  {/* Top Identity Control Plane: CyberArk + WALLIX */}
                  <g onClick={() => setSelectedPlatformId('cyberark')} style={{ cursor: 'pointer' }}>
                    <rect
                      x="22"
                      y="18"
                      width="302"
                      height="62"
                      rx="8"
                      fill={isSocLight ? '#f0f9ff' : '#082f49'}
                      stroke={selectedPlatformId === 'cyberark' ? '#38bdf8' : '#0369a1'}
                      strokeWidth={selectedPlatformId === 'cyberark' ? '2.2' : '1.2'}
                    />
                    <text x="36" y="38" fill="#38bdf8" fontSize="10" fontFamily="monospace" fontWeight="bold">
                      CYBERARK PRIVILEGE CLOUD &amp; CONJUR
                    </text>
                    <text x="36" y="54" fill={isSocLight ? '#0f172a' : '#e2e8f0'} fontSize="9.5" fontFamily="sans-serif">
                      Secrets Vault · K8s JWT Machine ID · SAML SSO → Illumio PCE
                    </text>
                    <text x="36" y="69" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">
                      PVWA REST API · Conjur API · Automatic Credential Rotation
                    </text>
                  </g>

                  <g onClick={() => setSelectedPlatformId('wallix')} style={{ cursor: 'pointer' }}>
                    <rect
                      x="356"
                      y="18"
                      width="302"
                      height="62"
                      rx="8"
                      fill={isSocLight ? '#ecfdf5' : '#064e3b'}
                      stroke={selectedPlatformId === 'wallix' ? '#34d399' : '#047857'}
                      strokeWidth={selectedPlatformId === 'wallix' ? '2.2' : '1.2'}
                    />
                    <text x="370" y="38" fill="#34d399" fontSize="10" fontFamily="monospace" fontWeight="bold">
                      WALLIX BASTION &amp; WALLIX ONE (ANSSI / BSI BSZ)
                    </text>
                    <text x="370" y="54" fill={isSocLight ? '#0f172a' : '#e2e8f0'} fontSize="9.5" fontFamily="sans-serif">
                      Agentless PAM · OCR Session Audit · OT/ICS Purdue L2/L3
                    </text>
                    <text x="370" y="69" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">
                      Bastion REST API v3 · 4-Eyes JIT · Instant Session Kill
                    </text>
                  </g>

                  {/* Connectors from PAM Plane down to Enforcement Plane */}
                  <line x1="173" y1="80" x2="173" y2="112" stroke="#38bdf8" strokeWidth="1.6" strokeDasharray="4 3" />
                  <line x1="507" y1="80" x2="507" y2="112" stroke="#34d399" strokeWidth="1.6" strokeDasharray="4 3" />
                  <line x1="340" y1="96" x2="340" y2="112" stroke="#22d3ee" strokeWidth="1.6" strokeDasharray="4 3" />
                  <line x1="173" y1="96" x2="507" y2="96" stroke="#475569" strokeWidth="1.2" />

                  {/* Middle Enforcement Plane: Avi WAF -> NSX 4.x DFW -> Illumio Core */}
                  <g onClick={() => setSelectedPlatformId('avi_waf')} style={{ cursor: 'pointer' }}>
                    <rect
                      x="22"
                      y="112"
                      width="196"
                      height="82"
                      rx="8"
                      fill={isSocLight ? '#faf5ff' : '#2e1065'}
                      stroke={selectedPlatformId === 'avi_waf' ? '#c084fc' : '#7e22ce'}
                      strokeWidth={selectedPlatformId === 'avi_waf' ? '2.2' : '1.2'}
                    />
                    <text x="34" y="132" fill="#c084fc" fontSize="9.8" fontFamily="monospace" fontWeight="bold">
                      VMWARE AVI ALB WAF
                    </text>
                    <text x="34" y="148" fill={isSocLight ? '#0f172a' : '#e2e8f0'} fontSize="9" fontFamily="sans-serif">
                      L7 OWASP CRS · Bot &amp; API Guard
                    </text>
                    <text x="34" y="164" fill="#94a3b8" fontSize="8.3" fontFamily="monospace">
                      /api/wafpolicy · Service Engines
                    </text>
                    <text x="34" y="180" fill="#c084fc" fontSize="8.3" fontFamily="monospace">
                      Avi VRF ↔ NSX Project/VPC
                    </text>
                  </g>

                  <line x1="218" y1="153" x2="240" y2="153" stroke="#22d3ee" strokeWidth="2" className="packet-flow-stream" />

                  <g onClick={() => setSelectedPlatformId('nsx4')} style={{ cursor: 'pointer' }}>
                    <rect
                      x="242"
                      y="112"
                      width="196"
                      height="82"
                      rx="8"
                      fill={isSocLight ? '#ecfeff' : '#083344'}
                      stroke={selectedPlatformId === 'nsx4' ? '#22d3ee' : '#0891b2'}
                      strokeWidth={selectedPlatformId === 'nsx4' ? '2.2' : '1.2'}
                    />
                    <text x="254" y="132" fill="#22d3ee" fontSize="9.8" fontFamily="monospace" fontWeight="bold">
                      VMWARE NSX 4.x DFW
                    </text>
                    <text x="254" y="148" fill={isSocLight ? '#0f172a' : '#e2e8f0'} fontSize="9" fontFamily="sans-serif">
                      Hypervisor vNIC Micro-Seg &amp; IDS
                    </text>
                    <text x="254" y="164" fill="#94a3b8" fontSize="8.3" fontFamily="monospace">
                      /policy/api/v1 · Dynamic Tags
                    </text>
                    <text x="254" y="180" fill="#22d3ee" fontSize="8.3" fontFamily="monospace">
                      SE→Pool Only · Admin Bastion Lock
                    </text>
                  </g>

                  <line x1="438" y1="153" x2="460" y2="153" stroke="#f59e0b" strokeWidth="2" className="packet-flow-stream" />

                  <g onClick={() => setSelectedPlatformId('illumio')} style={{ cursor: 'pointer' }}>
                    <rect
                      x="462"
                      y="112"
                      width="196"
                      height="82"
                      rx="8"
                      fill={isSocLight ? '#fffbeb' : '#451a03'}
                      stroke={selectedPlatformId === 'illumio' ? '#fbbf24' : '#b45309'}
                      strokeWidth={selectedPlatformId === 'illumio' ? '2.2' : '1.2'}
                    />
                    <text x="474" y="132" fill="#fbbf24" fontSize="9.8" fontFamily="monospace" fontWeight="bold">
                      ILLUMIO CORE PCE + VEN
                    </text>
                    <text x="474" y="148" fill={isSocLight ? '#0f172a' : '#e2e8f0'} fontSize="9" fontFamily="sans-serif">
                      Bare-Metal, Linux/Win &amp; Cloud
                    </text>
                    <text x="474" y="164" fill="#94a3b8" fontSize="8.3" fontFamily="monospace">
                      PCE REST API v2 · 4D Labels
                    </text>
                    <text x="474" y="180" fill="#fbbf24" fontSize="8.3" fontFamily="monospace">
                      Native nftables / WFP Quarantine
                    </text>
                  </g>

                  {/* Bottom Closed-Loop Telemetry & Multi-OS Sovereign Spine */}
                  <rect
                    x="22"
                    y="212"
                    width="636"
                    height="36"
                    rx="7"
                    fill={isSocLight ? '#e2e8f0' : '#0f172a'}
                    stroke="#10b981"
                    strokeWidth="1.2"
                  />
                  <text x="36" y="229" fill="#34d399" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
                    CLOSED-LOOP SOAR + SIEM + MULTI-OS PERIMETER (OpenBSD PF · Linux XDP · FreeBSD OpenZFS WORM)
                  </text>
                  <text x="36" y="242" fill="#94a3b8" fontSize="8.3" fontFamily="monospace">
                    Splunk · QRadar · Sentinel · Loki · Automated Revoke → Dual-Quarantine → ANSSI/DORA/NIS2 Evidence Seal
                  </text>
                </svg>
              </div>
            </div>

            {/* 5-Platform Comparative Radar */}
            <div
              className={`lg:col-span-5 rounded-xl border p-5 flex flex-col justify-between space-y-3 ${
                isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/75 border-slate-800'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-sm font-bold">
                  {isFr ? 'Couverture Complémentaire (6 Axes)' : 'Complementary Coverage Profile (6 Axes)'}
                </div>
                <span className="text-[11px] font-mono text-slate-400">Zero Blind Spots</span>
              </div>
              <div className="h-[235px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <RadarChart data={PLATFORM_RADAR_DATA} cx="50%" cy="50%" outerRadius="70%">
                    <PolarGrid stroke={isSocLight ? '#cbd5e1' : '#1e293b'} />
                    <PolarAngleAxis
                      dataKey="axis"
                      tick={{ fill: isSocLight ? '#334155' : '#cbd5e1', fontSize: 9.5, fontFamily: 'monospace' }}
                    />
                    <PolarRadiusAxis angle={30} domain={[0, 100]} tick={false} axisLine={false} />
                    <Radar name="CyberArk" dataKey="cyberark" stroke="#38bdf8" fill="#38bdf8" fillOpacity={0.14} strokeWidth={1.8} />
                    <Radar name="WALLIX" dataKey="wallix" stroke="#34d399" fill="#34d399" fillOpacity={0.14} strokeWidth={1.8} />
                    <Radar name="Illumio" dataKey="illumio" stroke="#fbbf24" fill="#fbbf24" fillOpacity={0.14} strokeWidth={1.8} />
                    <Radar name="VMware NSX 4.x" dataKey="nsx4" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.14} strokeWidth={1.8} />
                    <Radar name="Avi WAF" dataKey="avi" stroke="#c084fc" fill="#c084fc" fillOpacity={0.14} strokeWidth={1.8} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: isSocLight ? '#ffffff' : '#020617',
                        border: `1px solid ${isSocLight ? '#cbd5e1' : '#334155'}`,
                        borderRadius: '8px',
                        fontSize: '11px',
                        fontFamily: 'monospace',
                      }}
                    />
                  </RadarChart>
                </ResponsiveContainer>
              </div>
              <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono pt-2 border-t border-slate-800/70">
                <span className="text-sky-400">CyberArk</span>
                <span className="text-emerald-400">WALLIX</span>
                <span className="text-amber-400">Illumio</span>
                <span className="text-cyan-400">NSX 4.x</span>
                <span className="text-purple-400">Avi WAF</span>
              </div>
            </div>
          </div>

          {/* Interactive 5-Platform Selector + Deep-Dive Inspector */}
          <div className="grid grid-cols-1 md:grid-cols-5 gap-3">
            {PLATFORMS.map((p) => {
              const active = p.id === selectedPlatform.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setSelectedPlatformId(p.id)}
                  className={`p-3.5 rounded-xl border text-left space-y-1 cursor-pointer transition-colors ${
                    active
                      ? isSocLight
                        ? 'bg-cyan-50 border-cyan-500'
                        : `bg-slate-900 ${p.borderAccent} ring-1 ring-cyan-500/40`
                      : isSocLight
                        ? 'bg-white border-slate-200 hover:border-slate-400'
                        : 'bg-slate-900/60 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className={`text-xs font-bold font-mono ${p.accent}`}>{p.vendor}</div>
                  <div className="text-xs font-semibold leading-snug">{p.name}</div>
                </button>
              );
            })}
          </div>

          <div
            className={`rounded-xl border p-5 space-y-4 ${
              isSocLight ? 'bg-white border-slate-200' : `bg-slate-900/80 ${selectedPlatform.borderAccent}`
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800/70">
              <div>
                <div className={`text-xs font-mono font-bold ${selectedPlatform.accent}`}>
                  {selectedPlatform.vendor} · {selectedPlatform.compliance}
                </div>
                <h3 className="text-base font-bold mt-0.5">{selectedPlatform.name}</h3>
                <p className="text-xs text-slate-400">
                  {isFr ? selectedPlatform.roleFr : selectedPlatform.role}
                </p>
              </div>
              <button
                type="button"
                onClick={() => {
                  setActiveApiPlatform(selectedPlatform.id);
                  setActiveTab('api_synthesizer');
                }}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Code2 className="w-3.5 h-3.5" />
                <span>{isFr ? 'Générer API REST' : 'Open REST API Payload'}</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 text-xs">
              <div className={`p-3.5 rounded-lg border space-y-1 ${isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                <div className="font-mono text-[10.5px] text-slate-400">REST API &amp; AUTH</div>
                <div className="font-mono text-cyan-300 font-semibold">{selectedPlatform.apiBase}</div>
                <div className="text-slate-400">{selectedPlatform.authModel}</div>
              </div>
              <div className={`p-3.5 rounded-lg border space-y-1 ${isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                <div className="font-mono text-[10.5px] text-slate-400">SIEM / SOAR HOOKS</div>
                <div className={isSocLight ? 'text-slate-700' : 'text-slate-200'}>{selectedPlatform.siemSoar}</div>
              </div>
              <div className={`p-3.5 rounded-lg border space-y-1 ${isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-slate-800'}`}>
                <div className="font-mono text-[10.5px] text-slate-400">CROSS-PLATFORM SYNERGY</div>
                <div className="text-emerald-300">{selectedPlatform.crossIntegration}</div>
              </div>
            </div>

            <ul className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs">
              {selectedPlatform.keyStrengths.map((st, idx) => (
                <li
                  key={idx}
                  className={`p-3 rounded-lg border leading-relaxed ${
                    isSocLight ? 'bg-slate-50 border-slate-200 text-slate-700' : 'bg-slate-950/75 border-slate-800 text-slate-300'
                  }`}
                >
                  <span className={`font-mono font-bold mr-1.5 ${selectedPlatform.accent}`}>0{idx + 1}.</span>
                  {st}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 2: LIVE REST API & POLICY SYNTHESIZER
          ===================================================================== */}
      {activeTab === 'api_synthesizer' && (
        <div className="space-y-5">
          <div
            className={`rounded-xl border p-5 space-y-4 ${
              isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-bold">
                {isFr ? 'Paramètres Dynamiques des Payloads API' : 'Live REST API & Policy Payload Parameters'}
              </div>
              <button
                type="button"
                onClick={handleDownloadBundle}
                className="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{isFr ? 'Télécharger Tous les Payloads (.json)' : 'Download All 5 API Payloads (.json)'}</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 font-mono text-xs">
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">Workload IP</span>
                <input
                  type="text"
                  value={workloadIp}
                  onChange={(e) => setWorkloadIp(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">NSX Project / VPC</span>
                <input
                  type="text"
                  value={nsxProject}
                  onChange={(e) => setNsxProject(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">Illumio App Label</span>
                <input
                  type="text"
                  value={illumioAppLabel}
                  onChange={(e) => setIllumioAppLabel(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">PAM Account / Safe</span>
                <input
                  type="text"
                  value={pamAccount}
                  onChange={(e) => setPamAccount(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">Avi Virtual Service VIP</span>
                <input
                  type="text"
                  value={aviVip}
                  onChange={(e) => setAviVip(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
            </div>
          </div>

          {/* Platform API Switcher + Live Code View */}
          <div className="flex flex-wrap items-center gap-2">
            {PLATFORMS.map((p) => {
              const active = activeApiPlatform === p.id;
              return (
                <button
                  key={p.id}
                  type="button"
                  onClick={() => setActiveApiPlatform(p.id)}
                  className={`px-3 py-1.5 rounded-lg border text-xs font-mono cursor-pointer whitespace-nowrap transition-colors ${
                    active
                      ? 'bg-cyan-950/80 border-cyan-500 text-cyan-200 font-bold'
                      : isSocLight
                        ? 'bg-white border-slate-300 text-slate-700 hover:border-slate-500'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {p.name}
                </button>
              );
            })}
          </div>

          <div
            className={`rounded-xl border p-5 space-y-3 ${
              isSocLight ? 'bg-white border-slate-300' : 'bg-slate-900/80 border-slate-800'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-xs font-mono font-bold text-cyan-400">
                {PLATFORMS.find((p) => p.id === activeApiPlatform)?.name} — REST API Payload
              </div>
              <button
                type="button"
                onClick={() => handleCopyText(`api-${activeApiPlatform}`, apiSnippets[activeApiPlatform])}
                className="inline-flex items-center gap-1.5 px-3 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer"
              >
                {copiedKey === `api-${activeApiPlatform}` ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isFr ? 'Copier le Payload' : 'Copy Payload'}</span>
                  </>
                )}
              </button>
            </div>

            <pre className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-[11.5px] font-mono text-emerald-300 overflow-x-auto leading-relaxed whitespace-pre">
              {apiSnippets[activeApiPlatform]}
            </pre>
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 3: CLOSED-LOOP ZERO-TRUST SOAR SIMULATOR
          ===================================================================== */}
      {activeTab === 'closed_loop_soar' && (
        <div className="space-y-5">
          {/* Scenario Cards */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
            {CLOSED_LOOP_SCENARIOS.map((sc) => {
              const active = sc.id === activeScenario.id;
              return (
                <button
                  key={sc.id}
                  type="button"
                  onClick={() => handleRunClosedLoopSim(sc.id)}
                  className={`p-4 rounded-xl border text-left space-y-2 cursor-pointer transition-colors ${
                    active
                      ? isSocLight
                        ? 'bg-rose-50 border-rose-400'
                        : 'bg-rose-950/35 border-rose-500/80'
                      : isSocLight
                        ? 'bg-white border-slate-200 hover:border-slate-400'
                        : 'bg-slate-900/75 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[10.5px] font-mono">
                    <span className={sc.severity === 'critical' ? 'text-rose-400 font-bold' : 'text-amber-400 font-bold'}>
                      {sc.severity.toUpperCase()}
                    </span>
                    <span className="text-emerald-400 tabular-nums">{sc.totalLatencyMs} ms MTTI</span>
                  </div>
                  <div className="text-xs font-bold leading-snug">
                    {isFr ? sc.titleFr : sc.title}
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 truncate">{sc.triggerSource}</div>
                </button>
              );
            })}
          </div>

          {/* Live 4-Stage Execution Pipeline */}
          <div
            className={`rounded-xl border p-5 space-y-4 ${
              isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 border-b border-slate-800/70">
              <div>
                <div className="text-xs font-mono text-rose-400 font-bold">
                  {isFr ? 'PLAYBOOK SOAR BOUCLE FERMÉE' : 'CLOSED-LOOP ZERO-TRUST SOAR EXECUTION'}
                </div>
                <h3 className="text-base font-bold mt-0.5">
                  {isFr ? activeScenario.titleFr : activeScenario.title}
                </h3>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleRunClosedLoopSim(activeScenario.id)}
                  disabled={isRunningSim}
                  className="px-3.5 py-2 rounded-lg bg-rose-500 hover:bg-rose-400 disabled:opacity-60 text-white text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                >
                  {isRunningSim ? <Activity className="w-3.5 h-3.5 animate-spin" /> : <Play className="w-3.5 h-3.5" />}
                  <span>{isRunningSim ? (isFr ? 'Exécution...' : 'Executing...') : isFr ? 'Relancer la Séquence' : 'Replay 4-Stage Sequence'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadIncidentReceipt}
                  className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-semibold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>{isFr ? 'Reçu SOAR (JSON)' : 'Export Receipt (JSON)'}</span>
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-4 gap-4">
              {activeScenario.stages.map((st) => {
                const done = completedStages >= st.stageNum;
                return (
                  <div
                    key={st.stageNum}
                    className={`rounded-xl border p-4 space-y-2.5 transition-all duration-200 ${
                      done
                        ? isSocLight
                          ? 'bg-emerald-50/70 border-emerald-400 opacity-100'
                          : 'bg-slate-950 border-emerald-600/80 opacity-100'
                        : isSocLight
                          ? 'bg-slate-50 border-slate-200 opacity-45'
                          : 'bg-slate-950/40 border-slate-800 opacity-45'
                    }`}
                  >
                    <div className="flex items-center justify-between text-[10.5px] font-mono">
                      <span className={done ? 'text-emerald-400 font-bold' : 'text-slate-500'}>
                        0{st.stageNum}. {st.phase}
                      </span>
                      <span className="tabular-nums text-cyan-400">{done ? `${st.latencyMs} ms` : 'PENDING'}</span>
                    </div>
                    <div className="text-xs font-bold">{st.platforms}</div>
                    <code className="block p-2 rounded bg-slate-900 border border-slate-800 text-[10px] font-mono text-cyan-300 break-all">
                      {st.endpoint}
                    </code>
                    <p className={`text-[11.5px] leading-relaxed ${isSocLight ? 'text-slate-700' : 'text-slate-300'}`}>
                      {st.actionSummary}
                    </p>
                    <div className="pt-2 border-t border-slate-800/70 text-[10.5px] font-mono flex items-center gap-1.5">
                      <CheckCircle2 className={`w-3.5 h-3.5 shrink-0 ${done ? 'text-emerald-400' : 'text-slate-600'}`} />
                      <span className={done ? 'text-emerald-300 font-semibold' : 'text-slate-500'}>
                        {done ? st.httpStatus : 'Awaiting trigger...'}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 4: NSX 4.x + AVI ALB DUAL-API ARCHITECTURE VERIFIER
          ===================================================================== */}
      {activeTab === 'nsx_avi_verifier' && (
        <div
          className={`rounded-xl border p-5 space-y-5 ${
            isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
          }`}
        >
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 pb-4 border-b border-slate-800/70">
            <div>
              <div className="text-xs font-mono text-cyan-400 font-bold">
                {isFr
                  ? 'CONTRÔLE D’ARCHITECTURE NSX 4.x + AVI ALB + PAM + ILLUMIO'
                  : 'NSX 4.x + AVI ALB + PAM + ILLUMIO ARCHITECTURE VERIFIER'}
              </div>
              <h3 className="text-base font-bold mt-0.5">
                {isFr
                  ? 'Validation API-First, Exclusions DFW Control-Plane & Verrouillage Bastion'
                  : 'API-First Decoupling, DFW Control-Plane Exclusions & Bastion-Only Admin Audit'}
              </h3>
            </div>

            <div className="flex items-center gap-3 shrink-0">
              <div className="text-right font-mono tabular-nums">
                <div className="text-lg font-bold text-emerald-400">{readinessPct}%</div>
                <div className="text-[10.5px] text-slate-400">
                  {verifiedCount}/{NSX_AVI_PAM_CHECKLIST.length} {isFr ? 'Contrôles Validés' : 'Controls Verified'}
                </div>
              </div>
              <button
                type="button"
                onClick={handleDownloadBundle}
                className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{isFr ? 'Exporter Audit JSON' : 'Export Audit JSON'}</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-3.5">
            {NSX_AVI_PAM_CHECKLIST.map((item) => {
              const checked = Boolean(checkedItems[item.id]);
              return (
                <label
                  key={item.id}
                  className={`p-4 rounded-xl border flex items-start gap-3 cursor-pointer transition-colors ${
                    checked
                      ? isSocLight
                        ? 'bg-emerald-50/70 border-emerald-400'
                        : 'bg-emerald-950/20 border-emerald-700/70'
                      : isSocLight
                        ? 'bg-slate-50 border-slate-200 hover:border-slate-400'
                        : 'bg-slate-950/75 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <input
                    type="checkbox"
                    checked={checked}
                    onChange={() =>
                      setCheckedItems((prev) => ({ ...prev, [item.id]: !prev[item.id] }))
                    }
                    className="mt-1 accent-emerald-400 w-4 h-4 shrink-0 cursor-pointer"
                  />
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-[10.5px] font-mono">
                      <span className="text-cyan-400 font-semibold">{item.category}</span>
                      <span aria-hidden="true" className="text-slate-600">·</span>
                      <span className={checked ? 'text-emerald-400 font-bold' : 'text-amber-400 font-semibold'}>
                        {checked ? (isFr ? 'CONFORME' : 'VERIFIED') : (isFr ? 'À VALIDER' : 'ACTION REQUIRED')}
                      </span>
                    </div>
                    <div className="text-xs font-bold">{item.title}</div>
                    <p className={`text-[11.5px] leading-relaxed ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
                      {item.detail}
                    </p>
                  </div>
                </label>
              );
            })}
          </div>
        </div>
      )}
      {activeTab === 'agentic_mcp_nhi' && <AgenticMcpNhiPamPanel />}
    </div>
  );
};
