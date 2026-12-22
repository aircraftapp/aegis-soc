import React, { useMemo, useState } from 'react';
import {
  Check,
  Copy,
  Download,
  GitCompare,
  KeyRound,
  Search,
  Shield,
  ShieldAlert,
  Swords,
  Terminal,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';

export type IamPamTeamView = 'all' | 'red' | 'purple' | 'blue';
export type IamPamCategory = 'ALL' | 'PAM' | 'CLOUD_IAM' | 'SSO_OIDC_SAML' | 'AD_ADCS' | 'SECRETS_VAULT';

interface IamPamZeroDayEntry {
  id: string;
  cve: string;
  cvss: string;
  severity: 'CRITICAL' | 'HIGH';
  cisaKev: boolean;
  zeroDayWild: boolean;
  category: Exclude<IamPamCategory, 'ALL'>;
  vendorProduct: string;
  mitreId: string;
  titleEn: string;
  titleFr: string;
  summaryEn: string;
  summaryFr: string;
  redTeam: {
    objectiveEn: string;
    objectiveFr: string;
    safeEmulationCmd: string;
    artifacts: string;
  };
  purpleTeam: {
    validationHypothesisEn: string;
    validationHypothesisFr: string;
    telemetrySources: string[];
    targetMttdSec: number;
  };
  blueTeam: {
    detectionRule: string;
    containmentAction: string;
    hardeningEn: string;
    hardeningFr: string;
  };
}

const IAM_PAM_ZERO_DAYS: IamPamZeroDayEntry[] = [
  {
    id: 'iam-pam-01',
    cve: 'CVE-2026-102764 / CVE-2024-12356',
    cvss: '9.3 / 9.8',
    severity: 'CRITICAL',
    cisaKev: true,
    zeroDayWild: true,
    category: 'PAM',
    vendorProduct: 'BeyondTrust PRA & Remote Support (RS)',
    mitreId: 'T1190 / T1078',
    titleEn: 'PAM Perimeter Auth-Bypass & Unauth Command Injection RCE',
    titleFr: 'Contournement d’authentification PAM & RCE par injection de commandes',
    summaryEn:
      'Zero-day auth bypass (CVE-2026-102764, UNC5221 / WARP PANDA) and pre-auth command injection (CVE-2024-12356) enabling root escalation, Sawfly webshell persistence, log wiping, and downstream vault pivoting.',
    summaryFr:
      'Zero-day d’auth-bypass (CVE-2026-102764, UNC5221 / WARP PANDA) et injection pré-auth (CVE-2024-12356) permettant élévation root, persistance webshell Sawfly, effacement de journaux et pivot vers le coffre PAM.',
    redTeam: {
      objectiveEn: 'Audit exposed PAM WebSocket/RS endpoints for unauthenticated session handshakes and outbound pivot paths (authorized RoE dry-run).',
      objectiveFr: 'Auditer l’exposition des endpoints WebSocket/RS PAM, la séparation DMZ et les chemins de pivot sortants (RoE autorisée, dry-run).',
      safeEmulationCmd: 'aegis-red-sim --authorized --iam-pam --cve CVE-2026-102764 --check-exposure https://pam-rs.lab.internal --dry-run',
      artifacts: 'Anomalous /get_portal_info or WebSocket pre-auth state transitions, unexpected child shell spawned by appliance httpd.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Verify SIEM correlates pre-auth PAM appliance HTTP anomalies with ZeroTrustBSD PF egress blocks within 15s.',
      validationHypothesisFr: 'Vérifier que le SIEM corrèle les anomalies HTTP pré-auth du bastion PAM avec le blocage sortant ZeroTrustBSD PF en < 15s.',
      telemetrySources: ['PAM Appliance Syslog', 'Suricata HTTP/WS Inspection', 'Zeek SSL/JA4', 'OpenBSD pflog0'],
      targetMttdSec: 12,
    },
    blueTeam: {
      detectionRule: 'Suricata SID:2058101 (BeyondTrust RS/PRA Pre-Auth Anomaly) + Falco/auditd unexpected shell under web daemon',
      containmentAction: 'pfctl -a ztbsd/pam_lockdown -t <pam_mgmt_allow> -T replace 10.250.0.0/24 && rotate all vaulted API/SSH keys',
      hardeningEn: 'Remove PAM portals from public internet behind mTLS ZTNA; enforce emergency CISA KEV patching within 24h and assume credential harvest on breach.',
      hardeningFr: 'Retirer les portails PAM d’Internet derrière un ZTNA mTLS ; patcher les KEV CISA sous 24h et effectuer une rotation totale des secrets en cas d’alerte.',
    },
  },
  {
    id: 'iam-pam-02',
    cve: 'CVE-2025-55241',
    cvss: '10.0',
    severity: 'CRITICAL',
    cisaKev: false,
    zeroDayWild: false,
    category: 'CLOUD_IAM',
    vendorProduct: 'Microsoft Entra ID (Legacy Azure AD Graph)',
    mitreId: 'T1550.001 / T1078.004',
    titleEn: 'Cross-Tenant Global Admin Impersonation via Unsigned Actor Tokens',
    titleFr: 'Usurpation Global Admin inter-tenant via jetons Actor non signés',
    summaryEn:
      'Flaw in actor token validation allowed unsigned wrapper tokens (alg: none) on legacy Azure AD Graph endpoints to impersonate any user—including Global Administrators—across Entra ID tenants.',
    summaryFr:
      'Faille de validation des jetons Actor permettant d’utiliser des jetons non signés (alg: none) sur les endpoints legacy Azure AD Graph pour usurper tout compte, y compris Global Administrator inter-tenant.',
    redTeam: {
      objectiveEn: 'Inventory legacy Azure AD Graph API dependencies, cross-tenant trust policies, and privileged token lifetimes without generating unsigned tokens in production.',
      objectiveFr: 'Inventorier les appels legacy Azure AD Graph API, les confiances inter-tenants et la durée de vie des jetons privilégiés (audit non destructif).',
      safeEmulationCmd: 'aegis-red-sim --authorized --cloud-iam --audit-entra-legacy-graph --tenant-inventory --read-only',
      artifacts: 'Requests to graph.windows.net with unusual appid/tid mismatches or non-interactive Global Admin reads absent from SignInLogs.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Validate Entra ID Audit Logs + Cloud App Activity detect cross-tenant privileged read/role assignments even when interactive sign-in logs are absent.',
      validationHypothesisFr: 'Valider que les journaux d’audit Entra ID détectent toute lecture/assignation privilégiée inter-tenant même en l’absence de SignInLog interactif.',
      telemetrySources: ['Entra ID AuditLogs', 'Microsoft Graph Activity Logs', 'Conditional Access Telemetry', 'CAE Revocation Events'],
      targetMttdSec: 20,
    },
    blueTeam: {
      detectionRule: 'Sigma/KQL: MicrosoftGraphActivityLogs | where RequestUri contains "graph.windows.net" or Roles contains "Global Administrator" with anomalous AppId',
      containmentAction: 'Revoke-MgUserSignInSession + enforce Continuous Access Evaluation (CAE) Strict Location + block legacy Azure AD Graph SPNs',
      hardeningEn: 'Complete migration to Microsoft Graph API, enforce phishing-resistant FIDO2/WebAuthn + PIM JIT for Tier-0 roles, and enable Token Protection.',
      hardeningFr: 'Migrer intégralement vers Microsoft Graph API, imposer FIDO2/WebAuthn + PIM JIT sur les rôles Tier-0 et activer Token Protection.',
    },
  },
  {
    id: 'iam-pam-03',
    cve: 'CVE-2026-139934',
    cvss: '9.8',
    severity: 'CRITICAL',
    cisaKev: true,
    zeroDayWild: true,
    category: 'CLOUD_IAM',
    vendorProduct: 'Microsoft Azure API Management (Classic Tiers)',
    mitreId: 'T1528 / T1098',
    titleEn: 'Unauthorized Direct Management API Secrets Access (SAS Bypass)',
    titleFr: 'Accès non autorisé aux secrets Management API (contournement SAS)',
    summaryEn:
      'Incorrect authorization in Azure APIM Classic direct Management API using legacy SharedAccessSignature (SAS) tokens rather than strict Entra ID RBAC. Actively exploited against energy sector entities (CISA KEV).',
    summaryFr:
      'Autorisation incorrecte sur l’API directe Management d’Azure APIM Classic reposant sur des jetons SAS hérités au lieu de RBAC Entra ID. Exploité activement contre le secteur énergie (CISA KEV).',
    redTeam: {
      objectiveEn: 'Enumerate APIM instances still permitting direct Management API / SAS authentication and test whether Named Values (secrets) are exposed.',
      objectiveFr: 'Recenser les instances APIM autorisant encore l’API Management directe / SAS et vérifier l’isolation des Named Values (secrets).',
      safeEmulationCmd: 'aegis-red-sim --authorized --cloud-iam --cve CVE-2026-139934 --audit-apim-sas-flag --read-only',
      artifacts: 'Direct calls to *.management.azure-api.net using SharedAccessSignature headers instead of ARM Entra ID bearer tokens.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Confirm alerts fire immediately when direct Management API is enabled or Named Values / subscription keys are enumerated.',
      validationHypothesisFr: 'Confirmer le déclenchement immédiat d’alertes dès l’activation de la Management API directe ou l’énumération des Named Values.',
      telemetrySources: ['Azure Activity Logs', 'APIM Gateway Diagnostics', 'Key Vault Access Logs', 'ZeroTrustBSD Egress IPFIX'],
      targetMttdSec: 15,
    },
    blueTeam: {
      detectionRule: 'KQL/SIEM: AzureActivity where OperationNameValue has "ApiManagement/service/namedValues/listValue" or direct management endpoint SAS usage',
      containmentAction: 'Disable APIM Direct Management API (enableClientCertificate / Entra-only ARM) + rotate all APIM Named Values & backend Key Vault secrets',
      hardeningEn: 'Enforce ARM Entra ID RBAC exclusively, migrate secrets to Key Vault Managed Identities, and restrict APIM management plane to private VNet.',
      hardeningFr: 'Imposer exclusivement RBAC Entra ID via ARM, basculer les secrets sur Key Vault avec Managed Identity et isoler le plan d’administration en VNet privé.',
    },
  },
  {
    id: 'iam-pam-04',
    cve: 'CVE-2025-6000',
    cvss: '9.1',
    severity: 'CRITICAL',
    cisaKev: false,
    zeroDayWild: false,
    category: 'SECRETS_VAULT',
    vendorProduct: 'HashiCorp Vault (CE & Enterprise)',
    mitreId: 'T1555 / T1059',
    titleEn: 'Privileged Vault Audit Device RCE via Plugin Directory Abuse',
    titleFr: 'RCE sur HashiCorp Vault via détournement sys/audit & plugin_directory',
    summaryEn:
      'A privileged root-namespace operator with write access to sys/audit can achieve host-level code execution when a plugin_directory is configured (fixed in Vault 1.20.1, 1.19.7, 1.18.12, 1.16.23).',
    summaryFr:
      'Un opérateur privilégié disposant des droits d’écriture sur sys/audit peut obtenir une exécution de code sur l’hôte lorsque plugin_directory est configuré (corrigé en 1.20.1 / 1.19.7 / 1.18.12 / 1.16.23).',
    redTeam: {
      objectiveEn: 'Review Vault HCL policies for over-permissive sys/audit, sys/plugins/catalog, and root-namespace sudo grants; verify plugin_directory mount permissions.',
      objectiveFr: 'Auditer les politiques HCL Vault sur sys/audit, sys/plugins/catalog et sudo root-namespace ; vérifier les permissions de montage de plugin_directory.',
      safeEmulationCmd: 'aegis-red-sim --authorized --vault-audit --cve CVE-2025-6000 --check-hcl-policy --check-plugin-dir-ro',
      artifacts: 'Vault audit log showing POST /v1/sys/audit/* pointing to file_path inside plugin_directory followed by plugin registration.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Verify eBPF/Falco detects any file write inside Vault plugin_directory and SIEM alerts on sys/audit reconfiguration.',
      validationHypothesisFr: 'Vérifier que Falco/eBPF détecte toute écriture dans plugin_directory et que le SIEM alerte sur toute modification de sys/audit.',
      telemetrySources: ['Vault Audit JSON Stream', 'Linux eBPF / Tetragon File LSM', 'systemd unit integrity', 'SIEM Loki/Splunk'],
      targetMttdSec: 8,
    },
    blueTeam: {
      detectionRule: 'Tetragon/Falco eBPF LSM: write() to vault plugin_directory path OR Vault audit request.path == "sys/audit/*"',
      containmentAction: 'Upgrade to Vault >= 1.20.1 + mount plugin_directory read-only (ro,noexec) + revoke root tokens & enforce quorum Control Groups',
      hardeningEn: 'Disable plugin_directory if unused, enforce dual-control Sentinel/Control Groups on sys/* paths, and run Vault with strict seccomp/pledge isolation.',
      hardeningFr: 'Désactiver plugin_directory si inutile, imposer une double validation (Control Groups) sur sys/* et isoler Vault via montage ro,noexec et eBPF LSM.',
    },
  },
  {
    id: 'iam-pam-05',
    cve: 'CVE-2025-49825 / CVE-2026-150025',
    cvss: '9.8 / 7.5',
    severity: 'CRITICAL',
    cisaKev: false,
    zeroDayWild: false,
    category: 'PAM',
    vendorProduct: 'Teleport Identity-Aware PAM Proxy',
    mitreId: 'T1078 / T1499',
    titleEn: 'Teleport Remote Authentication Bypass & TDP Desktop Proxy DoS',
    titleFr: 'Contournement d’authentification distant Teleport & DoS Proxy TDP',
    summaryEn:
      'Critical remote auth bypass in Teleport CE ≤ 17.5.1 (CVE-2025-49825) plus unbounded Teleport Desktop Protocol (TDP) memory allocation DoS in 15.0.0–19.0.2 (CVE-2026-150025).',
    summaryFr:
      'Contournement critique d’authentification distante dans Teleport CE ≤ 17.5.1 (CVE-2025-49825) et épuisement mémoire via TDP Windows Desktop Access dans 15.0.0–19.0.2 (CVE-2026-150025).',
    redTeam: {
      objectiveEn: 'Verify Teleport proxy version exposure, hardware-key MFA enforcement on SSH/K8s/DB certs, and rate-limiting on TDP desktop gateway ports.',
      objectiveFr: 'Vérifier la version exposée du proxy Teleport, l’application MFA matérielle sur certificats SSH/K8s/DB et le rate-limiting sur TDP.',
      safeEmulationCmd: 'aegis-red-sim --authorized --pam-plane --cve CVE-2025-49825 --check-teleport-version --verify-webauthn-required',
      artifacts: 'Teleport audit cert.create events lacking WebAuthn/hardware key attestation or sudden RSS memory spike on teleport-proxy.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Confirm session-recording pipeline & certificate-issuance anomaly detection alert on short-lived cert issuance without MFA attestation.',
      validationHypothesisFr: 'Confirmer que la détection d’émission de certificats éphémères sans attestation MFA déclenche une alerte en moins de 10s.',
      telemetrySources: ['Teleport Audit Stream (JSON)', 'Kubernetes API Audit', 'OpenBSD/Linux Proxy Memory Metrics', 'Zeek TLS'],
      targetMttdSec: 10,
    },
    blueTeam: {
      detectionRule: 'SIEM Rule: teleport.event == "cert.create" AND mfa_verified != true OR proxy RSS > 85% with TDP active',
      containmentAction: 'Patch Teleport > 17.5.2 / >= 19.0.3 + rotate Cluster CA (tctl auth rotate --type=user) + enforce PF rate-limit on proxy port 443/3080',
      hardeningEn: 'Require per-session hardware FIDO2 MFA, enable Device Trust attestation, and place Teleport Proxy behind ZeroTrustBSD CARP/PF edge.',
      hardeningFr: 'Exiger un MFA FIDO2 par session, activer l’attestation Device Trust et placer le proxy Teleport derrière un bord ZeroTrustBSD CARP/PF.',
    },
  },
  {
    id: 'iam-pam-06',
    cve: 'CVE-2026-18963 / CVE-2026-2092',
    cvss: '9.1 / 8.8',
    severity: 'CRITICAL',
    cisaKev: false,
    zeroDayWild: false,
    category: 'SSO_OIDC_SAML',
    vendorProduct: 'Keycloak SSO & Identity Brokering',
    mitreId: 'T1606.002 / T1556',
    titleEn: 'Keycloak Forced Password Reset & SAML Broker Assertion Injection',
    titleFr: 'Réinitialisation forcée Keycloak & injection d’assertions SAML Broker',
    summaryEn:
      'Critical flaws in keycloak-services allowing forced password resets without full validation (CVE-2026-18963), SAML broker crafted assertion injection (CVE-2026-2092), and OIDC dynamic registration SSRF (CVE-2026-1180).',
    summaryFr:
      'Failles critiques dans keycloak-services permettant la réinitialisation forcée de mot de passe (CVE-2026-18963), l’injection d’assertions SAML Broker (CVE-2026-2092) et SSRF OIDC (CVE-2026-1180).',
    redTeam: {
      objectiveEn: 'Test SAML XML signature wrapping/canonicalization strictness, OIDC Dynamic Client Registration policies, and password-reset action token flows in staging.',
      objectiveFr: 'Tester la rigueur de validation des signatures XML SAML, les politiques d’enregistrement dynamique OIDC et les flux de jetons de réinitialisation en préproduction.',
      safeEmulationCmd: 'aegis-red-sim --authorized --sso-audit --cve CVE-2026-2092 --verify-saml-encryption --check-oidc-dcr',
      artifacts: 'Keycloak UPDATE_PASSWORD / IDENTITY_PROVIDER_LOGIN events with mismatched AssertionID or outbound HTTP from realm registration endpoint.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Validate SIEM detects unprompted privileged password resets and duplicate/replayed SAML AssertionIDs across federated apps.',
      validationHypothesisFr: 'Valider que le SIEM détecte les réinitialisations privilégiées non sollicitées et les AssertionID SAML rejoués ou malformés.',
      telemetrySources: ['Keycloak Admin & Login Events', 'Reverse Proxy WAF/Suricata', 'SAML SP Logs', 'ZeroTrustBSD Egress Filter'],
      targetMttdSec: 14,
    },
    blueTeam: {
      detectionRule: 'Sigma: keycloak.event_type in ("UPDATE_PASSWORD","RESET_PASSWORD") for admin realm OR SAML broker XML schema anomaly',
      containmentAction: 'Patch Keycloak immediately + disable public OIDC Dynamic Client Registration + require encrypted & strictly signed SAML assertions',
      hardeningEn: 'Restrict /admin console to internal ZeroTrustBSD VXLAN/WireGuard enclave, block outbound SSRF via PF egress deny-by-default, and enforce WebAuthn.',
      hardeningFr: 'Restreindre /admin à l’enclave ZeroTrustBSD VXLAN/WireGuard, bloquer les SSRF sortants par PF deny-by-default et imposer WebAuthn.',
    },
  },
  {
    id: 'iam-pam-07',
    cve: 'ADCS ESC1 / ESC8 / ESC15',
    cvss: '9.8',
    severity: 'CRITICAL',
    cisaKev: true,
    zeroDayWild: true,
    category: 'AD_ADCS',
    vendorProduct: 'Active Directory Certificate Services (AD CS)',
    mitreId: 'T1649 / T1557.001',
    titleEn: 'AD CS Template SAN Impersonation, NTLM Relay & EKU Escalation',
    titleFr: 'Escalade AD CS : usurpation SAN (ESC1), relais NTLM (ESC8) & EKU (ESC15)',
    summaryEn:
      'Misconfigured certificate templates allowing requester-supplied SANs (ESC1), HTTP Web Enrollment NTLM relay (ESC8), and Application Policies/EKU abuse (ESC15) granting instant Domain Admin & Entra Connect cascade.',
    summaryFr:
      'Modèles de certificats mal configurés permettant SAN fourni par le demandeur (ESC1), relais NTLM sur HTTP Web Enrollment (ESC8) et abus Application Policies/EKU (ESC15) menant à Domain Admin et cascade Entra Connect.',
    redTeam: {
      objectiveEn: 'Run read-only Certipy/BloodHound AD CS template audit to map ESC1–ESC15 paths and verify PetitPotam/EFSRPC coercion exposure.',
      objectiveFr: 'Exécuter un audit en lecture seule Certipy/BloodHound des modèles AD CS pour cartographier ESC1–ESC15 et vérifier l’exposition aux coercitions EFSRPC.',
      safeEmulationCmd: 'aegis-red-sim --authorized --adcs-audit --check-esc1-esc8-esc15 --read-only --domain corp.sovereign.local',
      artifacts: 'Windows Event ID 4886/4887 with CT_FLAG_ENROLLEE_SUPPLIES_SUBJECT or Event 4768 PKINIT TGT for Domain Admin from non-Tier-0 workstation.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Ensure DC Event 4768 (PKINIT) + CA Event 4887 alert on abnormal SAN UPN requests and coerced DC machine authentication to HTTP /certsrv.',
      validationHypothesisFr: 'S’assurer que les événements DC 4768 (PKINIT) + CA 4887 alertent sur les requêtes SAN UPN anormales et l’authentification DC vers HTTP /certsrv.',
      telemetrySources: ['AD CS Security Logs (4886/4887)', 'DC Kerberos PKINIT (4768)', 'Zeek SMB/NTLM/HTTP', 'EDR Process Telemetry'],
      targetMttdSec: 18,
    },
    blueTeam: {
      detectionRule: 'Sigma: EventID 4887 with SubjectAlternativeName != Requester OR EventID 4768 CertIssuerName anomaly / NTLM auth to /certsrv',
      containmentAction: 'Disable HTTP Web Enrollment (/certsrv) or enforce EPA + HTTPS, revoke compromised certs via CRL/OCSP, and remove ENROLLEE_SUPPLIES_SUBJECT',
      hardeningEn: 'Enforce Strong Certificate Binding (KB5014754), disable NTLM on CA servers, isolate Tier-0 AD CS behind ZeroTrustBSD PF enclave rules.',
      hardeningFr: 'Imposer Strong Certificate Binding (KB5014754), désactiver NTLM sur les CA et isoler AD CS Tier-0 derrière des ancres PF ZeroTrustBSD.',
    },
  },
  {
    id: 'iam-pam-08',
    cve: 'WSA-2026 (WALLIX Bastion)',
    cvss: '8.4',
    severity: 'HIGH',
    cisaKev: false,
    zeroDayWild: false,
    category: 'PAM',
    vendorProduct: 'WALLIX Bastion SSH/SFTP/RDP PAM Proxy',
    mitreId: 'T1563 / T1021.004',
    titleEn: 'PAM Bastion SSH/SFTP Session Isolation & Privilege Elevation Vectors',
    titleFr: 'Vecteurs d’isolation de session SSH/SFTP & élévation sur Bastion PAM',
    summaryEn:
      'Multi-vulnerability advisories (WSA-2026 series) hardening SSH/SFTP proxy channel multiplexing, session hijacking resistance, and administrative RBAC boundaries in European sovereign PAM bastions.',
    summaryFr:
      'Avis multi-vulnérabilités (série WSA-2026) renforçant le multiplexage des canaux proxy SSH/SFTP, la résistance au détournement de session et l’étanchéité RBAC des bastions PAM souverains européens.',
    redTeam: {
      objectiveEn: 'Audit SSH proxy channel-forwarding restrictions (AllowTcpForwarding, PermitTunnel, SFTP chroot escape) and session-recording integrity.',
      objectiveFr: 'Auditer les restrictions de transfert de canaux SSH proxy (AllowTcpForwarding, PermitTunnel, évasion SFTP) et l’intégrité des enregistrements de session.',
      safeEmulationCmd: 'aegis-red-sim --authorized --pam-bastion --verify-ssh-channel-isolation --sftp-sandbox-check',
      artifacts: 'Unexpected SSH port-forwarding requests (direct-tcpip) or secondary exec channels inside an interactive PAM-proxied session.',
    },
    purpleTeam: {
      validationHypothesisEn: 'Verify Bastion session audit logs and Suricata SSH metadata detect unauthorized channel multiplexing or SFTP path traversal attempts.',
      validationHypothesisFr: 'Vérifier que les journaux de session Bastion et Suricata SSH détectent tout multiplexage non autorisé ou tentative de traversée SFTP.',
      telemetrySources: ['WALLIX Bastion Audit Syslog', 'Zeek SSH/HASSH Fingerprints', 'Target Host auth.log', 'IPFIX Flow Metadata'],
      targetMttdSec: 15,
    },
    blueTeam: {
      detectionRule: 'SIEM/Zeek: ssh.auth_success with direct-tcpip forwarding OR Bastion session channel count > 1 on restricted OT/SCADA target',
      containmentAction: 'Apply WSA-2026 patches + terminate anomalous bastion session + enforce per-target JIT approval and SSH command allowlisting',
      hardeningEn: 'Disable SSH agent/TCP forwarding on bastion profiles, stream tamper-evident session recordings off-box via mTLS, and enforce ANSSI/NIS2 Tier-0 isolation.',
      hardeningFr: 'Désactiver le forwarding SSH/agent sur les profils bastion, exporter les enregistrements hors-boîte en mTLS et appliquer l’isolation Tier-0 ANSSI/NIS2.',
    },
  },
];

interface IamPamZeroDayTriTeamPanelProps {
  activeTeamMode?: 'red' | 'purple' | 'blue';
}

export const IamPamZeroDayTriTeamPanel: React.FC<IamPamZeroDayTriTeamPanelProps> = ({
  activeTeamMode,
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [teamFilter, setTeamFilter] = useState<IamPamTeamView>('all');
  const [categoryFilter, setCategoryFilter] = useState<IamPamCategory>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  const effectiveTeam: IamPamTeamView = teamFilter;

  const filteredEntries = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return IAM_PAM_ZERO_DAYS.filter((entry) => {
      const matchesCat = categoryFilter === 'ALL' || entry.category === categoryFilter;
      const matchesQuery =
        !q ||
        entry.cve.toLowerCase().includes(q) ||
        entry.vendorProduct.toLowerCase().includes(q) ||
        entry.titleEn.toLowerCase().includes(q) ||
        entry.titleFr.toLowerCase().includes(q) ||
        entry.mitreId.toLowerCase().includes(q);
      return matchesCat && matchesQuery;
    });
  }, [categoryFilter, searchQuery]);

  const stats = useMemo(
    () => ({
      total: IAM_PAM_ZERO_DAYS.length,
      kev: IAM_PAM_ZERO_DAYS.filter((e) => e.cisaKev).length,
      zeroDay: IAM_PAM_ZERO_DAYS.filter((e) => e.zeroDayWild).length,
      critical: IAM_PAM_ZERO_DAYS.filter((e) => e.severity === 'CRITICAL').length,
    }),
    []
  );

  const handleCopyText = (id: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
  };

  const handleExportDossier = () => {
    const payload = {
      schema: 'aegiscore.iam-pam-zeroday-triteam.v1',
      generatedAtUtc: new Date().toISOString(),
      activeConsoleTeam: activeTeamMode || 'all',
      entries: filteredEntries,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-iam-pam-zeroday-triteam-${new Date().toISOString().slice(0, 10)}.json`;
    link.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      data-testid="iam-pam-zeroday-triteam-panel"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-300">
            <KeyRound className="w-4 h-4 shrink-0" />
            <span>IAM &amp; PAM Zero-Day Intelligence</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-rose-300">{stats.zeroDay} Zero-Days</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-amber-300">{stats.kev} CISA KEV</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">Red · Purple · Blue Playbooks</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            {isFr
              ? 'Matrice Zero-Day & Vulnérabilités Critiques IAM / PAM (Red · Purple · Blue Team)'
              : 'IAM & PAM Zero-Day & Critical Vulnerability Matrix (Red · Purple · Blue Team)'}
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            {isFr
              ? 'Veille consolidée 2024–2026 sur les failles critiques d’identité et d’accès privilégié (BeyondTrust PRA/RS, Entra ID, Azure APIM, HashiCorp Vault, Teleport, Keycloak, AD CS ESC1/8/15, WALLIX Bastion) avec commandes d’émulation Red Team autorisées, hypothèses de validation Purple Team et règles de détection/confinement Blue Team.'
              : 'Consolidated 2024–2026 intelligence covering critical identity and privileged-access flaws (BeyondTrust PRA/RS, Entra ID, Azure APIM, HashiCorp Vault, Teleport, Keycloak, AD CS ESC1/8/15, WALLIX Bastion) mapped to authorized Red Team checks, Purple Team validation hypotheses, and Blue Team detections/containment.'}
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportDossier}
          className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono font-semibold text-cyan-200 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
        >
          <Download className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>{isFr ? 'Exporter JSON IAM/PAM' : 'Export IAM/PAM JSON'}</span>
        </button>
      </div>

      {/* Filters Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        {/* Team Perspective Selector */}
        <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg w-fit">
          {(
            [
              { id: 'all', label: isFr ? 'Vue Tri-Équipe' : 'Tri-Team View', icon: ShieldAlert, activeCls: 'bg-slate-800 text-cyan-200 border-cyan-500/50' },
              { id: 'red', label: 'Red Team', icon: Swords, activeCls: 'bg-rose-950/80 text-rose-200 border-rose-500/60' },
              { id: 'purple', label: 'Purple Team', icon: GitCompare, activeCls: 'bg-purple-950/80 text-purple-200 border-purple-500/60' },
              { id: 'blue', label: 'Blue Team', icon: Shield, activeCls: 'bg-sky-950/80 text-sky-200 border-sky-500/60' },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = effectiveTeam === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setTeamFilter(tab.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md border text-xs font-mono transition-colors cursor-pointer whitespace-nowrap ${
                  active ? tab.activeCls : 'border-transparent text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
              </button>
            );
          })}
        </div>

        {/* Category + Search */}
        <div className="flex flex-wrap items-center gap-2">
          <select
            aria-label={isFr ? 'Filtrer par catégorie IAM/PAM' : 'Filter by IAM/PAM category'}
            value={categoryFilter}
            onChange={(e) => setCategoryFilter(e.target.value as IamPamCategory)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-400 cursor-pointer"
          >
            <option value="ALL">{isFr ? 'Toutes catégories (8)' : 'All Categories (8)'}</option>
            <option value="PAM">PAM / Bastions (BeyondTrust · Teleport · WALLIX)</option>
            <option value="CLOUD_IAM">Cloud IAM (Entra ID · Azure APIM)</option>
            <option value="SECRETS_VAULT">Secrets Vault (HashiCorp Vault)</option>
            <option value="SSO_OIDC_SAML">SSO / SAML / OIDC (Keycloak)</option>
            <option value="AD_ADCS">Active Directory / AD CS (ESC1/8/15)</option>
          </select>

          <div className="relative min-w-[220px]">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder={isFr ? 'CVE, produit, MITRE...' : 'Search CVE, vendor, MITRE...'}
              className="w-full bg-slate-950 border border-slate-800 focus:border-cyan-400 rounded-lg pl-8 pr-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none"
            />
          </div>
        </div>
      </div>

      {/* Vulnerability Matrix Cards */}
      <div className="space-y-3">
        {filteredEntries.map((entry) => (
          <article
            key={entry.id}
            className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 space-y-3"
          >
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div className="space-y-1 min-w-0">
                <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono tabular-nums">
                  <span className="font-bold text-rose-400">{entry.cve}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-slate-200 font-semibold">{entry.vendorProduct}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-cyan-300">CVSS {entry.cvss}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-slate-400">MITRE {entry.mitreId}</span>
                  {entry.zeroDayWild && (
                    <>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="text-rose-300 font-bold">ZERO-DAY IN THE WILD</span>
                    </>
                  )}
                  {entry.cisaKev && (
                    <>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="text-amber-300 font-bold">CISA KEV</span>
                    </>
                  )}
                </div>
                <h3 className="text-sm font-bold text-slate-100">
                  {isFr ? entry.titleFr : entry.titleEn}
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  {isFr ? entry.summaryFr : entry.summaryEn}
                </p>
              </div>
            </div>

            {/* Red / Purple / Blue Operational Playbook Grid */}
            <div
              className={`grid gap-3 ${
                effectiveTeam === 'all' ? 'grid-cols-1 lg:grid-cols-3' : 'grid-cols-1'
              }`}
            >
              {/* RED TEAM */}
              {(effectiveTeam === 'all' || effectiveTeam === 'red') && (
                <div className="rounded-lg bg-slate-900/90 border border-rose-900/50 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono font-bold text-rose-300">
                    <span className="inline-flex items-center gap-1.5">
                      <Swords className="w-3.5 h-3.5 shrink-0" />
                      <span>RED TEAM · {isFr ? 'Audit & Émulation RoE' : 'Authorized Audit'}</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyText(`${entry.id}-red`, entry.redTeam.safeEmulationCmd)}
                      className="text-slate-400 hover:text-rose-200 cursor-pointer"
                      title={isFr ? 'Copier la commande d’audit' : 'Copy audit command'}
                    >
                      {copiedId === `${entry.id}-red` ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    {isFr ? entry.redTeam.objectiveFr : entry.redTeam.objectiveEn}
                  </p>
                  <div className="p-2 rounded bg-slate-950 border border-slate-800 text-[10px] font-mono text-rose-200/95 flex items-start gap-1.5 overflow-x-auto">
                    <Terminal className="w-3 h-3 text-rose-400 shrink-0 mt-0.5" />
                    <code className="break-all">{entry.redTeam.safeEmulationCmd}</code>
                  </div>
                  <div className="text-[10px] text-slate-400">
                    <strong className="text-slate-300">{isFr ? 'Artefacts :' : 'Artifacts:'}</strong>{' '}
                    {entry.redTeam.artifacts}
                  </div>
                </div>
              )}

              {/* PURPLE TEAM */}
              {(effectiveTeam === 'all' || effectiveTeam === 'purple') && (
                <div className="rounded-lg bg-slate-900/90 border border-purple-900/50 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono font-bold text-purple-300">
                    <span className="inline-flex items-center gap-1.5">
                      <GitCompare className="w-3.5 h-3.5 shrink-0" />
                      <span>PURPLE TEAM · {isFr ? 'Validation & MTTD' : 'Validation & MTTD'}</span>
                    </span>
                    <span className="text-[10px] text-purple-200 tabular-nums">
                      SLA &le; {entry.purpleTeam.targetMttdSec}s
                    </span>
                  </div>
                  <p className="text-[11px] text-slate-300 leading-relaxed">
                    {isFr
                      ? entry.purpleTeam.validationHypothesisFr
                      : entry.purpleTeam.validationHypothesisEn}
                  </p>
                  <div className="text-[10px] font-mono text-purple-200/90">
                    <span className="text-slate-400 block mb-1">
                      {isFr ? 'Sources télémétrie corrélées :' : 'Correlated telemetry sources:'}
                    </span>
                    <span>{entry.purpleTeam.telemetrySources.join(' · ')}</span>
                  </div>
                </div>
              )}

              {/* BLUE TEAM */}
              {(effectiveTeam === 'all' || effectiveTeam === 'blue') && (
                <div className="rounded-lg bg-slate-900/90 border border-sky-900/50 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono font-bold text-sky-300">
                    <span className="inline-flex items-center gap-1.5">
                      <Shield className="w-3.5 h-3.5 shrink-0" />
                      <span>BLUE TEAM · {isFr ? 'Détection & Confinement' : 'Detection & Defense'}</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopyText(`${entry.id}-blue`, entry.blueTeam.containmentAction)}
                      className="text-slate-400 hover:text-sky-200 cursor-pointer"
                      title={isFr ? 'Copier le confinement' : 'Copy containment action'}
                    >
                      {copiedId === `${entry.id}-blue` ? (
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                      ) : (
                        <Copy className="w-3.5 h-3.5" />
                      )}
                    </button>
                  </div>
                  <div className="text-[10.5px] font-mono text-sky-200/95 bg-slate-950 border border-slate-800 rounded p-2">
                    <span className="text-slate-400 block text-[9.5px] uppercase">
                      {isFr ? 'Règle de détection :' : 'Detection Rule:'}
                    </span>
                    {entry.blueTeam.detectionRule}
                  </div>
                  <div className="text-[10.5px] font-mono text-emerald-300/95 bg-slate-950 border border-slate-800 rounded p-2 break-all">
                    <span className="text-slate-400 block text-[9.5px] uppercase">
                      {isFr ? 'Action de confinement :' : 'Containment:'}
                    </span>
                    {entry.blueTeam.containmentAction}
                  </div>
                  <p className="text-[11px] text-slate-400 leading-relaxed">
                    {isFr ? entry.blueTeam.hardeningFr : entry.blueTeam.hardeningEn}
                  </p>
                </div>
              )}
            </div>
          </article>
        ))}
      </div>
    </section>
  );
};
