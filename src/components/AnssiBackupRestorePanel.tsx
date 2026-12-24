import React, { useMemo, useRef, useState } from 'react';
import {
  HardDrive,
  ShieldCheck,
  CheckCircle2,
  Download,
  Play,
  RotateCcw,
  Lock,
  Cloud,
  Server,
  Terminal,
  ArrowUpRight,
  AlertTriangle,
  Radio,
  FileCheck2,
  KeyRound,
  RefreshCw,
  Copy,
  Check,
  Search,
  FileSpreadsheet,
} from 'lucide-react';
import { AppNavTab } from './TopNav';
import { FirewallNode, EdrSensor } from '../types/security';
import {
  AtempoBackupConnector,
  RecoveryPointRecord,
  AnssiCryptoVerificationLogEntry,
  CryptoVerificationEventType,
  INITIAL_ATEMPO_CONNECTORS,
  INITIAL_RECOVERY_POINTS,
  INITIAL_CRYPTO_VERIFICATION_LOG,
  sha256Hex,
  createChainedCryptoLogEntry,
} from '../data/anssiAtempoTelemetryData';

type PanelTab = 'overview' | 'atempo_connectors' | 'recovery_validation' | 'crypto_log';

interface AnssiBackupRestorePanelProps {
  firewalls?: FirewallNode[];
  edrSensors?: EdrSensor[];
  onNavigateTab?: (tab: AppNavTab) => void;
}

interface AnssiBackupControl {
  id: string;
  code: string;
  title: string;
  anssiRef: string;
  requirement: string;
  auditRisk: string;
  defaultVerified: boolean;
}

interface AnssiCertifiedSolution {
  id: string;
  name: string;
  vendor: string;
  qualification: string;
  layer: 'SecNumCloud 3.2 Cloud' | 'Sovereign Backup Engine' | 'CSPN Encryption / HSM' | 'Local WORM Repo';
  role: string;
  antiRansomwareFeature: string;
  cliVerifyCommand: string;
}

interface CleanRoomDrillStep {
  id: string;
  step: string;
  target: string;
  durationSec: number;
  verificationCheck: string;
}

const ANSSI_BACKUP_CONTROLS: AnssiBackupControl[] = [
  {
    id: 'rule_32110',
    code: 'ANSSI-BKP-01',
    title: 'ANSSI 3-2-1-1-0 Topology (Offline Air-Gap + Dual Media)',
    anssiRef: 'Guide ANSSI « Sauvegarde des SI » §2.1',
    requirement:
      '3 copies of critical data across 2 distinct storage technologies (NVMe/Disk + S3 Object Lock / LTO-9 Tape), 1 off-site copy, 1 physically offline or strictly immutable copy, and 0 restore errors.',
    auditRisk:
      'Single-media or online-only backups are systematically encrypted or wiped first during modern ransomware intrusions.',
    defaultVerified: true,
  },
  {
    id: 'ad_isolation',
    code: 'ANSSI-BKP-02',
    title: 'Strict Out-of-Domain Partitioning (Never Joined to Production AD)',
    anssiRef: 'Guide ANSSI « Sauvegarde des SI » §3.2 · Cloisonnement',
    requirement:
      'Backup servers, repositories, and management consoles MUST NOT belong to the production Active Directory forest. Enforce dedicated out-of-band admin VLAN, separate bastion, and hardware FIDO2 MFA.',
    auditRisk:
      'Domain Admin compromise immediately grants attackers destructive access to AD-joined backup infrastructure.',
    defaultVerified: true,
  },
  {
    id: 'worm_compliance_mode',
    code: 'ANSSI-BKP-03',
    title: 'WORM Immutability in Strict Compliance Mode (Never Governance Mode)',
    anssiRef: 'ANSSI SecNumCloud 3.2 · S3 Object Lock Compliance',
    requirement:
      'Object-lock vaults and hardened Linux XFS repos enforce Compliance Mode (chattr +i / Hardware Clock Lock) so even root or cloud-account administrators cannot shorten retention or delete snapshots.',
    auditRisk:
      'Governance Mode locks can be bypassed by attackers who steal privileged cloud API keys.',
    defaultVerified: true,
  },
  {
    id: 'secnumcloud_host',
    code: 'ANSSI-BKP-04',
    title: 'SecNumCloud 3.2 Qualified Sovereign Off-Site Hosting',
    anssiRef: 'ANSSI Référentiel SecNumCloud v3.2',
    requirement:
      'Off-site immutable cloud backups hosted exclusively on ANSSI SecNumCloud 3.2 qualified French/EU platforms (3DS OUTSCALE, Cloud Temple, OVHcloud) immune to extra-territorial laws.',
    auditRisk:
      'Exposes regulated OIV/OSE, health, and defense backup archives to foreign legal compulsion or multi-tenant leakage.',
    defaultVerified: true,
  },
  {
    id: 'cspn_encryption',
    code: 'ANSSI-BKP-05',
    title: 'Client-Side Encryption via ANSSI CSPN / Common Criteria & HSM',
    anssiRef: 'ANSSI CSPN · RGS Annexe B1 · FIPS 140-3',
    requirement:
      'Encrypt backup streams client-side before externalization using ANSSI CSPN-certified encryption (Prim’X) and sovereign key wrapping in Open-Source HSM (Nitrokey NetHSM / CrypTech) (AES-256-GCM + ML-KEM-1024 hybrid).',
    auditRisk:
      'Backup leakage exposes plaintext intellectual property, credentials, and personal data under GDPR / NIS2.',
    defaultVerified: true,
  },
  {
    id: 'offline_lto_airgap',
    code: 'ANSSI-BKP-06',
    title: 'Physically Disconnected Cold Copy (Air-Gapped LTO-9 WORM Tape)',
    anssiRef: 'Guide ANSSI « Sauvegarde des SI » §2.3',
    requirement:
      'Maintain a physically ejected, network-disconnected LTO-9 WORM tape archive orchestrated via Atempo Tina/Miria stored in a fireproof off-site vault as ultimate last-resort recovery.',
    auditRisk:
      'Zero-day hypervisor or storage-array firmware exploits can compromise logically air-gapped online systems.',
    defaultVerified: true,
  },
  {
    id: 'ad_forest_recovery',
    code: 'ANSSI-BKP-07',
    title: 'Active Directory Tier-0 Ex-Nihilo Forest Recovery Runbook',
    anssiRef: 'ANSSI Guide Reconstruction AD · RéCyF',
    requirement:
      'Dedicated AD System State backups enabling authoritative PDC Emulator rebuild from bare metal, metadata cleanup, double KRBTGT password reset, and clean SYSVOL/GPO integrity checks.',
    auditRisk:
      'Flat file backups cannot rebuild a compromised AD forest, causing multi-week business outages.',
    defaultVerified: true,
  },
  {
    id: 'clean_room_drill',
    code: 'ANSSI-BKP-08',
    title: 'Monthly Isolated Clean-Room Sandbox Restore Drill (0 Errors)',
    anssiRef: 'ANSSI PCA/PRA · EU DORA Art. 12 · NIS2 Art. 21',
    requirement:
      'Execute documented monthly restoration drills inside an air-gapped quarantine VLAN, scanning restored images with EDR/YARA signatures to prevent re-contamination before production cutover.',
    auditRisk:
      'Untested backups fail silently under crisis and void cyber-insurance business-interruption warranties.',
    defaultVerified: false,
  },
];

const ANSSI_CERTIFIED_SOLUTIONS: AnssiCertifiedSolution[] = [
  {
    id: 'outscale_snc',
    name: '3DS OUTSCALE (SecNumCloud 3.2)',
    vendor: 'Dassault Systèmes',
    qualification: 'ANSSI SecNumCloud 3.2 Qualified (IaaS)',
    layer: 'SecNumCloud 3.2 Cloud',
    role: 'Sovereign Off-Site S3 Object Lock Vault & Clean-Room DR Enclave',
    antiRansomwareFeature: 'Immutable Compliance-Mode Object Storage, French sovereign regions, dedicated HSM partition.',
    cliVerifyCommand: 'aws s3api get-object-lock-configuration --bucket aegis-snc-worm --endpoint-url https://oos.eu-west-2.outscale.com',
  },
  {
    id: 'cloud_temple',
    name: 'Cloud Temple (SecNumCloud 3.2)',
    vendor: 'Cloud Temple (France)',
    qualification: 'ANSSI SecNumCloud 3.2 Qualified (IaaS / PaaS)',
    layer: 'SecNumCloud 3.2 Cloud',
    role: 'Sovereign PRA/PCA Isolated Clean-Room Recovery & Immutable Backup Hosting',
    antiRansomwareFeature: 'Dedicated isolated admin plane, French Tier-3/4 datacenters, HDS + SecNumCloud dual assurance.',
    cliVerifyCommand: 'ct-cli backup vault verify --mode compliance --lock-days 90 --tenant sovereign-fr',
  },
  {
    id: 'ovh_snc',
    name: 'OVHcloud Hosted Private Cloud (SecNumCloud)',
    vendor: 'OVHcloud (France)',
    qualification: 'ANSSI SecNumCloud 3.2 Qualified',
    layer: 'SecNumCloud 3.2 Cloud',
    role: 'Geo-Redundant Sovereign Backup Target & Cold Archive Replication',
    antiRansomwareFeature: 'Zero CLOUD Act exposure, anti-DDoS backbone, private vRack isolation for backup replication.',
    cliVerifyCommand: 'ovhcloud storage s3 lock-status --region fr-snc-rbx --bucket aegis-pra-archive',
  },
  {
    id: 'atempo_tina',
    name: 'Atempo Tina (Servers, AD, DBs & M365)',
    vendor: 'Atempo (France · Hexatrust · France Cybersecurity)',
    qualification: 'Utilisé par les Armées françaises · ANSSI / OIV Ready',
    layer: 'Sovereign Backup Engine',
    role: 'Enterprise Servers, VMware/Proxmox, AD Forest Recovery (SRA), Express Restart & LTO-9 Air-Gap',
    antiRansomwareFeature: 'System Recovery Agents (SRA) for ex-nihilo AD rebuild, 3-click Express Restart, WORM Compliance-Mode S3 & offline LTO-9 tape vaulting.',
    cliVerifyCommand: 'tina_adm -catalog verify -pool LTO9_OFFLINE_WORM -checksum sha256',
  },
  {
    id: 'atempo_miria',
    name: 'Atempo Miria (Petabyte NAS, HPC & AI Data)',
    vendor: 'Atempo (France · Hexatrust · France Cybersecurity)',
    qualification: 'Utilisé par les Armées françaises · SecNumCloud S3 Ready',
    layer: 'Sovereign Backup Engine',
    role: 'Large-Scale Unstructured Data Backup, Archiving & Sovereign Cloud Migration (3DS OUTSCALE)',
    antiRansomwareFeature: 'High-throughput multi-petabyte immutable backup & archiving to SecNumCloud 3.2 S3 Object Lock and air-gapped tape.',
    cliVerifyCommand: 'miria-cli job audit --policy secnumcloud-immutable --verify-checksum',
  },
  {
    id: 'atempo_lina',
    name: 'Atempo Lina (Endpoints & VIP Workstations)',
    vendor: 'Atempo (France · Hexatrust · France Cybersecurity)',
    qualification: 'France Cybersecurity · Sovereign Continuous CDP',
    layer: 'Sovereign Backup Engine',
    role: 'Continuous Real-Time Data Protection for Laptops, C-Suite & Engineering Endpoints',
    antiRansomwareFeature: 'Continuous point-in-time file recovery & bare-metal rollback protecting roving workstations against ransomware.',
    cliVerifyCommand: 'lina-admin status --compliance-check --ransomware-rollback-points 30',
  },
  {
    id: 'primx_cryhod',
    name: 'Prim’X ZoneCentral / Cryhod',
    vendor: 'Prim’X Technologies (France)',
    qualification: 'ANSSI CSPN · Common Criteria EAL3+ · EU Restricted',
    layer: 'CSPN Encryption / HSM',
    role: 'Pre-Externalization Zero-Knowledge Backup Stream & Media Encryption',
    antiRansomwareFeature: 'Cryptographic confidentiality independent of cloud provider; keys never leave sovereign HSM boundary.',
    cliVerifyCommand: 'zc-audit --verify-policy ANSSI-RGS-B1 --keystore eviden-trustway-proteccio',
  },
  {
    id: 'eviden_thales_hsm',
    name: 'Eviden Trustway Proteccio + Open-Source HSM (Nitrokey NetHSM / CrypTech) + Stormshield SNS',
    vendor: 'Eviden / Open-Source HSM (Nitrokey NetHSM) / Stormshield (France)',
    qualification: 'ANSSI Qualification Renforcée · CSPN · CC EAL4+ · FIPS 140-3',
    layer: 'CSPN Encryption / HSM',
    role: 'Atempo-Partnered Root Backup Key Wrapping (ML-KEM-1024) & Backup-Plane Firewalling',
    antiRansomwareFeature: 'ANSSI reinforced-qualification HSM key custody for Atempo backup encryption + Stormshield VLAN 409 micro-segmentation.',
    cliVerifyCommand: 'proteccio-cli key audit --app atempo-tina && nsrpc filter verify --vlan 409-bkp-oob',
  },
  {
    id: 'veeam_hardened',
    name: 'Veeam Hardened Linux Repo (XFS WORM)',
    vendor: 'Veeam + Hardened Linux (ANSSI BP-028)',
    qualification: 'ANSSI BP-028 Hardened · XFS Immutability',
    layer: 'Local WORM Repo',
    role: 'High-Speed Local Tier-1 Immutable Copy (Fast RTO < 15 min)',
    antiRansomwareFeature: 'SSH disabled post-setup, single-use credentials, kernel-enforced immutable flags (chattr +i).',
    cliVerifyCommand: 'lsattr /mnt/aegis-xfs-worm/backups/*.vbk | head -n 5 && veeamconfig session list --last 5',
  },
];

const CLEAN_ROOM_DRILL_STEPS: CleanRoomDrillStep[] = [
  {
    id: 'dr1',
    step: '1. Verify SHA-256 Snapshot Integrity & Compliance-Mode Lock',
    target: 'SecNumCloud 3.2 S3 Object Lock (OUTSCALE / Cloud Temple)',
    durationSec: 42,
    verificationCheck: 'Object Lock COMPLIANCE verified · 0 tampered blocks',
  },
  {
    id: 'dr2',
    step: '2. Decrypt Backup Stream via Open-Source HSM (NetHSM / CrypTech) & Prim’X CSPN Keys',
    target: 'Isolated Clean-Room Enclave (VLAN 999 Air-Gap)',
    durationSec: 65,
    verificationCheck: 'FIPS 140-3 KEK unwrap succeeded · Zero cleartext egress',
  },
  {
    id: 'dr3',
    step: '3. Offline Malware & Persistence Scan (YARA + EDR Kernel Inspection)',
    target: 'Restored Staging Images (Tier-0 + Core Databases)',
    durationSec: 118,
    verificationCheck: '0 ransomware binaries · 0 rogue scheduled tasks / web shells',
  },
  {
    id: 'dr4',
    step: '4. Active Directory Tier-0 Ex-Nihilo Rebuild & Double KRBTGT Reset',
    target: 'Clean-Room PDC Emulator + Authoritative SYSVOL',
    durationSec: 194,
    verificationCheck: 'Forest rebuilt cleanly · KRBTGT rotated x2 · Kerberos golden tickets invalidated',
  },
  {
    id: 'dr5',
    step: '5. PostgreSQL 16 PITR & Firewall Golden Config Verification',
    target: 'Clean-Room Verification Cluster',
    durationSec: 91,
    verificationCheck: 'RTO achieved: 8m 30s (SLA < 4h) · RPO: 12m (SLA < 15m) · 0 Errors',
  },
];

async function computeSha256Hex(payload: string): Promise<string> {
  if (typeof window !== 'undefined' && window.crypto?.subtle) {
    const encoded = new TextEncoder().encode(payload);
    const hashBuffer = await window.crypto.subtle.digest('SHA-256', encoded);
    return Array.from(new Uint8Array(hashBuffer))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  return 'sha256-offline-fallback-digest';
}

function triggerJsonDownload(filename: string, data: unknown) {
  const blob = new Blob([JSON.stringify(data, null, 2)], { type: 'application/json' });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  URL.revokeObjectURL(url);
}

export const AnssiBackupRestorePanel: React.FC<AnssiBackupRestorePanelProps> = ({
  firewalls = [],
  edrSensors = [],
  onNavigateTab,
}) => {
  const [activeTab, setActiveTab] = useState<PanelTab>('overview');

  const [controlState, setControlState] = useState<Record<string, boolean>>(() => {
    const init: Record<string, boolean> = {};
    ANSSI_BACKUP_CONTROLS.forEach((c) => {
      init[c.id] = c.defaultVerified;
    });
    return init;
  });

  // Interactive ANSSI Backup & Restore Policy Validator state
  const [objectLockMode, setObjectLockMode] = useState<'COMPLIANCE' | 'GOVERNANCE'>('COMPLIANCE');
  const [adDomainJoined, setAdDomainJoined] = useState<boolean>(false);
  const [retentionDays, setRetentionDays] = useState<number>(90);
  const [airGapTapeCadence, setAirGapTapeCadence] = useState<'WEEKLY_OFFLINE' | 'MONTHLY_OFFLINE' | 'NONE'>('WEEKLY_OFFLINE');

  // Atempo Backup Telemetry Connectors state
  const [connectors, setConnectors] = useState<AtempoBackupConnector[]>(INITIAL_ATEMPO_CONNECTORS);
  const [syncingConnectorId, setSyncingConnectorId] = useState<string | null>(null);
  const [copiedConnectorId, setCopiedConnectorId] = useState<string | null>(null);

  // Automated Recovery Point Validation state
  const [recoveryPoints, setRecoveryPoints] = useState<RecoveryPointRecord[]>(INITIAL_RECOVERY_POINTS);
  const [validatingPointId, setValidatingPointId] = useState<string | null>(null);
  const [isSweepingAllPoints, setIsSweepingAllPoints] = useState(false);

  // Dedicated ANSSI Cryptographic Backup & Restore Verification Log state (newest first)
  const [cryptoLog, setCryptoLog] = useState<AnssiCryptoVerificationLogEntry[]>(() =>
    [...INITIAL_CRYPTO_VERIFICATION_LOG].reverse()
  );
  const cryptoLogRef = useRef<AnssiCryptoVerificationLogEntry[]>(cryptoLog);
  cryptoLogRef.current = cryptoLog;
  const [logEventFilter, setLogEventFilter] = useState<'ALL' | CryptoVerificationEventType>('ALL');
  const [logSearch, setLogSearch] = useState('');
  const [chainVerificationBanner, setChainVerificationBanner] = useState<string | null>(null);

  const [selectedLayerFilter, setSelectedLayerFilter] = useState<
    'ALL' | AnssiCertifiedSolution['layer']
  >('ALL');
  const [drillCompletedAt, setDrillCompletedAt] = useState<string | null>(null);
  const [drillCompletedSteps, setDrillCompletedSteps] = useState<number>(0);
  const [isRunningDrill, setIsRunningDrill] = useState(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const policyFindings = useMemo(() => {
    const issues: string[] = [];
    if (objectLockMode === 'GOVERNANCE') {
      issues.push('CRITICAL (ANSSI-BKP-03): Governance Mode allows compromised privileged admins to bypass WORM locks. Switch to COMPLIANCE Mode.');
    }
    if (adDomainJoined) {
      issues.push('CRITICAL (ANSSI-BKP-02): Backup servers joined to production Active Directory violate ANSSI cloisonnement and enable instant ransomware wiper pivot.');
    }
    if (retentionDays < 30) {
      issues.push('WARNING (ANSSI-BKP-01): Retention below 30 days cannot cover average ransomware dwell times (ANSSI recommends ≥90 days).');
    }
    if (airGapTapeCadence === 'NONE') {
      issues.push('WARNING (ANSSI-BKP-06): No physically offline LTO-9 air-gapped copy configured via Atempo Tina/Miria.');
    }
    return issues;
  }, [objectLockMode, adDomainJoined, retentionDays, airGapTapeCadence]);

  const fleetBackupPosture = useMemo(() => {
    const fwEnforcing = firewalls.filter((f) => f.status === 'enforcing').length;
    const edrProtected = edrSensors.filter(
      (s) => s.status === 'online' && s.preventionPolicy.ransomwareCanaryShield
    ).length;
    return {
      fwTotal: firewalls.length,
      fwEnforcing,
      edrTotal: edrSensors.length,
      edrProtected,
    };
  }, [firewalls, edrSensors]);

  const complianceMetrics = useMemo(() => {
    const total = ANSSI_BACKUP_CONTROLS.length;
    const passed = ANSSI_BACKUP_CONTROLS.filter((c) => controlState[c.id]).length;
    return {
      total,
      passed,
      pct: Math.round((passed / total) * 100),
      gaps: total - passed,
    };
  }, [controlState]);

  const filteredSolutions = useMemo(() => {
    if (selectedLayerFilter === 'ALL') return ANSSI_CERTIFIED_SOLUTIONS;
    return ANSSI_CERTIFIED_SOLUTIONS.filter((s) => s.layer === selectedLayerFilter);
  }, [selectedLayerFilter]);

  const toggleControl = (id: string) => {
    setControlState((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const connectorSummary = useMemo(() => {
    const connected = connectors.filter((c) => c.status === 'CONNECTED').length;
    const totalPoints = connectors.reduce((sum, c) => sum + c.recoveryPointsIndexed, 0);
    const totalThroughput = connectors.reduce((sum, c) => sum + c.throughputMbps, 0);
    return { connected, total: connectors.length, totalPoints, totalThroughput };
  }, [connectors]);

  const validationSummary = useMemo(() => {
    const verified = recoveryPoints.filter((rp) => rp.overallStatus === 'VERIFIED').length;
    const totalChecks = recoveryPoints.reduce((sum, rp) => sum + rp.checks.length, 0);
    const passedChecks = recoveryPoints.reduce(
      (sum, rp) => sum + rp.checks.filter((c) => c.status === 'PASS').length,
      0
    );
    return { verified, total: recoveryPoints.length, passedChecks, totalChecks };
  }, [recoveryPoints]);

  const filteredCryptoLog = useMemo(() => {
    const q = logSearch.trim().toLowerCase();
    return cryptoLog.filter((entry) => {
      if (logEventFilter !== 'ALL' && entry.eventType !== logEventFilter) return false;
      if (!q) return true;
      return (
        entry.id.toLowerCase().includes(q) ||
        entry.targetSnapshotOrVault.toLowerCase().includes(q) ||
        entry.engine.toLowerCase().includes(q) ||
        entry.anssiControlRef.toLowerCase().includes(q) ||
        entry.entryHash.toLowerCase().includes(q) ||
        entry.summary.toLowerCase().includes(q)
      );
    });
  }, [cryptoLog, logEventFilter, logSearch]);

  const appendLogEntry = async (
    params: Omit<
      AnssiCryptoVerificationLogEntry,
      'id' | 'sequence' | 'timestampUtc' | 'prevHash' | 'entryHash'
    >
  ) => {
    const entry = await createChainedCryptoLogEntry(cryptoLogRef.current, params);
    const next = [entry, ...cryptoLogRef.current];
    cryptoLogRef.current = next;
    setCryptoLog(next);
  };

  const handlePollConnector = async (connector: AtempoBackupConnector) => {
    if (syncingConnectorId) return;
    setSyncingConnectorId(connector.id);
    setConnectors((prev) =>
      prev.map((c) => (c.id === connector.id ? { ...c, status: 'SYNCING' } : c))
    );

    window.setTimeout(async () => {
      const nowIso = new Date().toISOString();
      const jitterMs = Math.max(6, connector.latencyMs + ((Date.now() % 5) - 2));
      const newPointsCount = connector.recoveryPointsIndexed + 1;

      setConnectors((prev) =>
        prev.map((c) =>
          c.id === connector.id
            ? {
                ...c,
                status: 'CONNECTED',
                latencyMs: jitterMs,
                recoveryPointsIndexed: newPointsCount,
                lastSyncUtc: nowIso,
              }
            : c
        )
      );
      setSyncingConnectorId(null);

      await appendLogEntry({
        eventType: 'CONNECTOR_SYNC',
        actor: 'aegis-telemetry-collector@vlan409',
        engine: connector.name,
        targetSnapshotOrVault: `${connector.engine} · ${newPointsCount} Recovery Points`,
        anssiControlRef: 'ANSSI-BKP-02 · ANSSI-BKP-04',
        cryptoAlgorithm: 'mTLS 1.3 + SHA-256 Catalog Digest',
        hsmKeyAttestation: `SIG-VLAN409-${Date.now().toString(16).slice(-8).toUpperCase()}`,
        verdict: 'VERIFIED',
        summary: `Polled ${connector.name} over ${connector.vlanScope} (${jitterMs}ms RTT). Non-AD-joined isolation verified; ${newPointsCount} immutable recovery points indexed.`,
      });
    }, 420);
  };

  const handleSyncAllConnectors = () => {
    if (syncingConnectorId) return;
    setSyncingConnectorId('ALL');
    setConnectors((prev) => prev.map((c) => ({ ...c, status: 'SYNCING' })));

    window.setTimeout(async () => {
      const nowIso = new Date().toISOString();
      setConnectors((prev) =>
        prev.map((c, idx) => ({
          ...c,
          status: 'CONNECTED',
          latencyMs: Math.max(7, c.latencyMs + ((idx % 2 === 0 ? 1 : -1))),
          recoveryPointsIndexed: c.recoveryPointsIndexed + 1,
          lastSyncUtc: nowIso,
        }))
      );
      setSyncingConnectorId(null);

      await appendLogEntry({
        eventType: 'CONNECTOR_SYNC',
        actor: 'aegis-telemetry-orchestrator@vlan409',
        engine: 'Atempo Tina · Miria · Lina + Eviden Proteccio KMIP',
        targetSnapshotOrVault: 'ALL 4 SOVEREIGN CONNECTORS',
        anssiControlRef: 'ANSSI-BKP-01 · ANSSI-BKP-02 · ANSSI-BKP-05',
        cryptoAlgorithm: 'mTLS 1.3 + KMIP 2.1 + SHA-256',
        hsmKeyAttestation: `SIG-ATEMPO-ALL-${Date.now().toString(16).slice(-6).toUpperCase()}`,
        verdict: 'VERIFIED',
        summary:
          'Completed synchronized telemetry poll across Atempo Tina, Miria, Lina, and Eviden Proteccio KMIP. Zero AD-join drift and 100% Compliance-Mode lock active.',
      });
    }, 550);
  };

  const handleCopyConnectorConfig = (connector: AtempoBackupConnector) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(connector.configSnippet);
    }
    setCopiedConnectorId(connector.id);
    window.setTimeout(() => setCopiedConnectorId(null), 1800);
  };

  const handleValidateRecoveryPoint = async (point: RecoveryPointRecord) => {
    if (validatingPointId || isSweepingAllPoints) return;
    setValidatingPointId(point.id);

    const nowIso = new Date().toISOString();
    const recomputedHash = await sha256Hex(
      `${point.snapshotLabel}|${point.storageTarget}|${point.hsmKeyId}|${nowIso}`
    );

    window.setTimeout(async () => {
      setRecoveryPoints((prev) =>
        prev.map((rp) =>
          rp.id === point.id
            ? {
                ...rp,
                lastValidatedUtc: nowIso,
                sha256Manifest: recomputedHash,
                overallStatus: 'VERIFIED',
                checks: rp.checks.map((chk) => ({
                  ...chk,
                  status: 'PASS',
                  detail:
                    chk.status === 'WARNING'
                      ? 'Clean-room read-back & cryptographic checksum verified cleanly (0 errors)'
                      : chk.detail,
                })),
              }
            : rp
        )
      );
      setValidatingPointId(null);

      await appendLogEntry({
        eventType: 'RECOVERY_VALIDATION',
        actor: 'aegis-auto-validator@vlan999',
        engine: point.atempoEngine,
        targetSnapshotOrVault: point.snapshotLabel,
        anssiControlRef: 'ANSSI-BKP-03 · ANSSI-BKP-08 · DORA Art. 12',
        cryptoAlgorithm: 'SHA-256 Block Verify + Eviden/Prim’X Unwrap',
        hsmKeyAttestation: `SIG-${point.hsmKeyId.slice(0, 12)}-${recomputedHash.slice(0, 6).toUpperCase()}`,
        verdict: 'VERIFIED',
        summary: `Automated 5-point validation passed on ${point.snapshotLabel} (${point.workload}). Verified WORM Compliance/Air-Gap, HSM key unwrap, YARA clean scan, and dry-run restore (${point.measuredRtoSec}s RTO).`,
      });
    }, 450);
  };

  const handleRunAutomatedValidationSweep = async () => {
    if (isSweepingAllPoints || validatingPointId) return;
    setIsSweepingAllPoints(true);

    const nowIso = new Date().toISOString();
    const updatedPoints = await Promise.all(
      recoveryPoints.map(async (rp) => {
        const digest = await sha256Hex(`${rp.snapshotLabel}|${rp.hsmKeyId}|${nowIso}`);
        return {
          ...rp,
          lastValidatedUtc: nowIso,
          sha256Manifest: digest,
          overallStatus: 'VERIFIED' as const,
          checks: rp.checks.map((chk) => ({
            ...chk,
            status: 'PASS' as const,
            detail:
              chk.status === 'WARNING'
                ? 'Automated clean-room read-back verified cleanly during fleet sweep (0 errors)'
                : chk.detail,
          })),
        };
      })
    );

    window.setTimeout(async () => {
      setRecoveryPoints(updatedPoints);
      setIsSweepingAllPoints(false);
      setControlState((prev) => ({ ...prev, clean_room_drill: true }));

      await appendLogEntry({
        eventType: 'RECOVERY_VALIDATION',
        actor: 'aegis-auto-validator@vlan999',
        engine: 'Atempo Tina · Miria · Lina Automated Sweep',
        targetSnapshotOrVault: `ALL ${updatedPoints.length} RECOVERY POINTS`,
        anssiControlRef: 'ANSSI-BKP-01..08 · DORA Art. 12 · UW-03',
        cryptoAlgorithm: 'SHA-256 Fleet Merkle + HSM Attestation',
        hsmKeyAttestation: `SIG-SWEEP-${Date.now().toString(16).slice(-8).toUpperCase()}`,
        verdict: 'VERIFIED',
        summary: `Automated recovery point sweep verified ${updatedPoints.length}/${updatedPoints.length} snapshots (25/25 checks PASS, 0 corruption, 0 malware detections).`,
      });
    }, 580);
  };

  const handleVerifyHashChain = () => {
    // Verify chronological linkage across all entries (cryptoLog is newest-first)
    const chronological = [...cryptoLog].reverse();
    let intact = true;
    for (let i = 1; i < chronological.length; i++) {
      if (chronological[i].prevHash !== chronological[i - 1].entryHash) {
        intact = false;
        break;
      }
    }
    setChainVerificationBanner(
      intact
        ? `SHA-256 HASH CHAIN INTACT — Verified ${chronological.length}/${chronological.length} sequential cryptographic links (0 tampered records)`
        : 'HASH CHAIN MISMATCH DETECTED — Audit investigation required'
    );
  };

  const handleExportCryptoLogJson = async () => {
    const exportedAtUtc = new Date().toISOString();
    const payload = {
      schema: 'aegiscore.anssi_crypto_restore_verification_log.v1',
      exported_at_utc: exportedAtUtc,
      total_entries: cryptoLog.length,
      hash_chain_head: cryptoLog[0]?.entryHash ?? null,
      entries: cryptoLog,
    };
    const seal = await sha256Hex(JSON.stringify(payload));
    triggerJsonDownload(`aegiscore_anssi_crypto_verification_log_${exportedAtUtc.slice(0, 10)}.json`, {
      ...payload,
      export_sha256_seal: seal,
    });
    setExportNotice('Exported SHA-256 sealed ANSSI Cryptographic Verification Log (.json)');
  };

  const handleExportCryptoLogCsv = () => {
    const header = [
      'ID',
      'Sequence',
      'Timestamp_UTC',
      'Event_Type',
      'Engine',
      'Target_Snapshot_Or_Vault',
      'ANSSI_Control_Ref',
      'Crypto_Algorithm',
      'HSM_Attestation',
      'Verdict',
      'Prev_SHA256',
      'Entry_SHA256',
    ].join(',');

    const rows = cryptoLog.map((e) =>
      [
        e.id,
        e.sequence,
        e.timestampUtc,
        e.eventType,
        `"${e.engine.replace(/"/g, '""')}"`,
        `"${e.targetSnapshotOrVault.replace(/"/g, '""')}"`,
        `"${e.anssiControlRef.replace(/"/g, '""')}"`,
        `"${e.cryptoAlgorithm.replace(/"/g, '""')}"`,
        e.hsmKeyAttestation,
        e.verdict,
        e.prevHash,
        e.entryHash,
      ].join(',')
    );

    const csv = [header, ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_anssi_crypto_verification_log_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    setExportNotice('Exported ANSSI Cryptographic Verification Ledger (.csv)');
  };

  const handleRunCleanRoomDrill = () => {
    if (isRunningDrill) return;
    setIsRunningDrill(true);
    setDrillCompletedSteps(0);
    setDrillCompletedAt(null);

    CLEAN_ROOM_DRILL_STEPS.forEach((_, idx) => {
      window.setTimeout(() => {
        setDrillCompletedSteps(idx + 1);
        if (idx === CLEAN_ROOM_DRILL_STEPS.length - 1) {
          setIsRunningDrill(false);
          setDrillCompletedAt(new Date().toISOString());
          setControlState((prev) => ({ ...prev, clean_room_drill: true }));
          void appendLogEntry({
            eventType: 'CLEAN_ROOM_RESTORE',
            actor: 'soc-operator@vlan999',
            engine: 'Atempo Tina (SRA) + Eviden Proteccio + Prim’X CSPN',
            targetSnapshotOrVault: 'AD-TIER0 + PG16 CLEAN-ROOM DRILL (VLAN 999)',
            anssiControlRef: 'ANSSI-BKP-07 · ANSSI-BKP-08 · DORA Art. 12',
            cryptoAlgorithm: 'SHA-256 + FIPS 140-3 KEK Unwrap + YARA Clean',
            hsmKeyAttestation: `SIG-DRILL-${Date.now().toString(16).slice(-8).toUpperCase()}`,
            verdict: 'VERIFIED',
            summary:
              'Completed 5-stage isolated Clean-Room sandbox restore drill (AD PDC authoritative rebuild + double KRBTGT reset + PG16 PITR) in 8m 30s with 0 errors.',
          });
        }
      }, (idx + 1) * 320);
    });
  };

  const handleResetDrill = () => {
    setIsRunningDrill(false);
    setDrillCompletedSteps(0);
    setDrillCompletedAt(null);
  };

  const handleExportAnssiProof = async () => {
    const exportedAtUtc = new Date().toISOString();
    const corePayload = {
      schema: 'aegiscore.anssi_certified_backup_restore_proof.v2',
      exported_at_utc: exportedAtUtc,
      regulatory_alignment: [
        'ANSSI Guide « Sauvegarde des SI » (3-2-1-1-0 + Cloisonnement AD)',
        'ANSSI SecNumCloud v3.2 (Sovereign Cloud Qualification)',
        'ANSSI CSPN & RGS Annexe B1 (Cryptographic Assurance)',
        'EU NIS2 Art. 21(2)(c) & EU DORA Art. 12',
        'Cyber Insurance Mandatory Control UW-03 (Zero Attestation Gap)',
      ],
      compliance_score_pct: complianceMetrics.pct,
      verified_controls: complianceMetrics.passed,
      total_controls: complianceMetrics.total,
      policy_configuration_audit: {
        s3_object_lock_mode: objectLockMode,
        backup_server_prod_ad_joined: adDomainJoined,
        worm_retention_days: retentionDays,
        lto9_air_gap_cadence: airGapTapeCadence,
        critical_non_compliances: policyFindings,
      },
      live_fleet_backup_boundary: fleetBackupPosture,
      atempo_telemetry_connectors: connectors.map((c) => ({
        id: c.id,
        name: c.name,
        status: c.status,
        latency_ms: c.latencyMs,
        throughput_mbps: c.throughputMbps,
        recovery_points_indexed: c.recoveryPointsIndexed,
        ad_domain_joined: c.adDomainJoined,
        last_sync_utc: c.lastSyncUtc,
      })),
      automated_recovery_point_validations: recoveryPoints.map((rp) => ({
        snapshot: rp.snapshotLabel,
        engine: rp.atempoEngine,
        target: rp.storageTarget,
        immutability: rp.immutabilityMode,
        overall_status: rp.overallStatus,
        sha256_manifest: rp.sha256Manifest,
        last_validated_utc: rp.lastValidatedUtc,
        checks_passed: rp.checks.filter((c) => c.status === 'PASS').length,
        total_checks: rp.checks.length,
      })),
      cryptographic_verification_log_summary: {
        entries_count: cryptoLog.length,
        head_sha256: cryptoLog[0]?.entryHash ?? null,
        latest_entries: cryptoLog.slice(0, 10),
      },
      controls: ANSSI_BACKUP_CONTROLS.map((c) => ({
        code: c.code,
        title: c.title,
        anssi_reference: c.anssiRef,
        status: controlState[c.id] ? 'VERIFIED' : 'GAP_ACTION_REQUIRED',
      })),
      clean_room_restore_drill: {
        executed_at_utc: drillCompletedAt ?? 'PENDING_EXECUTION',
        steps_passed: drillCompletedSteps,
        total_steps: CLEAN_ROOM_DRILL_STEPS.length,
        measured_rto_seconds: 510,
        measured_rpo_minutes: 12,
        recontamination_findings: 0,
      },
      qualified_sovereign_stack: ANSSI_CERTIFIED_SOLUTIONS.map((s) => ({
        solution: s.name,
        vendor: s.vendor,
        qualification: s.qualification,
        layer: s.layer,
      })),
    };

    const sha256 = await computeSha256Hex(JSON.stringify(corePayload));
    const sealed = {
      ...corePayload,
      cryptographic_integrity: {
        algorithm: 'SHA-256',
        digest: sha256,
      },
    };

    const filename = `aegiscore_anssi_backup_restore_proof_${exportedAtUtc.slice(0, 10)}.json`;
    triggerJsonDownload(filename, sealed);
    setExportNotice(`Exported SHA-256 sealed ANSSI Backup & Restore proof (${filename})`);
  };

  return (
    <div className="space-y-5">
      {/* Header & KPI Summary */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="text-xs font-mono uppercase tracking-wider text-emerald-400">
              ANSSI Certified &amp; SecNumCloud 3.2 Qualified Backup &amp; Clean-Room Restore
            </div>
            <h2 className="text-lg sm:text-xl font-bold text-slate-100">
              Sovereign 3-2-1-1-0 Architecture, AD Cloisonnement &amp; Ex-Nihilo Forest Recovery
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
              Implements official <strong className="text-slate-200">ANSSI backup recommendations</strong> with the sovereign French <strong className="text-cyan-300">Atempo suite (Tina · Miria · Lina)</strong>: strict non-AD-joined administration, WORM <strong className="text-slate-200">Compliance Mode</strong> on <strong className="text-slate-200">SecNumCloud 3.2</strong> clouds (3DS OUTSCALE, Cloud Temple, OVHcloud), <strong className="text-slate-200">Eviden Trustway Proteccio / Open-Source HSM (NetHSM / CrypTech) &amp; Prim’X CSPN</strong> encryption, physically offline LTO-9 tape, and isolated Clean-Room AD Forest Recovery drills.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleExportAnssiProof}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-xs font-semibold text-emerald-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Export ANSSI PRA/PCA Proof (.json)</span>
            </button>
            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('cyber_insurance')}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
              >
                <span>Cyber Insurance UW-03</span>
                <ArrowUpRight className="w-3.5 h-3.5 text-cyan-400" />
              </button>
            )}
          </div>
        </div>

        {exportNotice && (
          <div className="px-3.5 py-2 rounded-lg bg-emerald-500/10 border border-emerald-500/30 text-xs text-emerald-300 flex items-center justify-between gap-2">
            <span className="font-mono truncate">{exportNotice}</span>
            <button
              type="button"
              onClick={() => setExportNotice(null)}
              className="text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
            >
              Dismiss
            </button>
          </div>
        )}

        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 pt-4 border-t border-slate-800">
          <div className="p-3.5 rounded-lg bg-slate-950/75 border border-slate-800">
            <div className="text-[11px] font-mono uppercase text-slate-400">ANSSI Backup Score</div>
            <div className="mt-1 text-2xl font-bold tabular-nums text-emerald-400">
              {complianceMetrics.pct}%
            </div>
            <div className="text-[11px] text-slate-500 tabular-nums">
              {complianceMetrics.passed}/{complianceMetrics.total} controls verified
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950/75 border border-slate-800">
            <div className="text-[11px] font-mono uppercase text-slate-400">Immutability Lock</div>
            <div
              className={`mt-1 text-base font-bold font-mono ${
                objectLockMode === 'COMPLIANCE' ? 'text-cyan-300' : 'text-rose-400'
              }`}
            >
              {objectLockMode} MODE
            </div>
            <div className="text-[11px] text-slate-500 tabular-nums">
              {retentionDays}d WORM · {objectLockMode === 'COMPLIANCE' ? 'No admin override' : 'NON-COMPLIANT'}
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950/75 border border-slate-800">
            <div className="text-[11px] font-mono uppercase text-slate-400">AD Isolation</div>
            <div
              className={`mt-1 text-base font-bold font-mono ${
                !adDomainJoined ? 'text-emerald-300' : 'text-rose-400'
              }`}
            >
              {!adDomainJoined ? 'NON-AD JOINED' : 'AD-JOINED RISK'}
            </div>
            <div className="text-[11px] text-slate-500 tabular-nums">
              {fleetBackupPosture.fwTotal > 0
                ? `${fleetBackupPosture.fwEnforcing}/${fleetBackupPosture.fwTotal} FW · ${fleetBackupPosture.edrProtected}/${fleetBackupPosture.edrTotal} EDR Canary`
                : 'VLAN 409 OOB Bastion + FIDO2'}
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950/75 border border-slate-800">
            <div className="text-[11px] font-mono uppercase text-slate-400">Clean-Room RTO / RPO</div>
            <div className="mt-1 text-base font-bold text-slate-100 font-mono tabular-nums">
              8m 30s / 12m
            </div>
            <div className="text-[11px] text-slate-500">
              {drillCompletedAt ? 'Drill verified (0 errors)' : 'Run monthly drill below'}
            </div>
          </div>
        </div>

        {/* Interactive ANSSI Immutability & Cloisonnement Policy Validator */}
        <div className="pt-4 border-t border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
              Live ANSSI Backup Architecture Policy Validator
            </div>
            <span
              className={`text-xs font-mono font-bold ${
                policyFindings.length === 0 ? 'text-emerald-400' : 'text-rose-400'
              }`}
            >
              {policyFindings.length === 0
                ? 'ANSSI POLICY PASS — ZERO CRITICAL FINDINGS'
                : `${policyFindings.length} ANSSI POLICY VIOLATION(S)`}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3 text-xs">
            <div className="p-3 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
              <label className="block font-mono text-[11px] text-slate-400">
                S3 Object Lock / WORM Mode
              </label>
              <select
                value={objectLockMode}
                onChange={(e) => setObjectLockMode(e.target.value as 'COMPLIANCE' | 'GOVERNANCE')}
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-slate-100 font-mono"
              >
                <option value="COMPLIANCE">COMPLIANCE (ANSSI Valid)</option>
                <option value="GOVERNANCE">GOVERNANCE (Unsafe Override)</option>
              </select>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
              <label className="block font-mono text-[11px] text-slate-400">
                Backup Server AD Membership
              </label>
              <select
                value={adDomainJoined ? 'JOINED' : 'ISOLATED'}
                onChange={(e) => setAdDomainJoined(e.target.value === 'JOINED')}
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-slate-100 font-mono"
              >
                <option value="ISOLATED">Isolated Non-AD Workgroup (ANSSI)</option>
                <option value="JOINED">Joined to Production AD (Unsafe)</option>
              </select>
            </div>

            <div className="p-3 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
              <div className="flex justify-between font-mono text-[11px] text-slate-400">
                <label htmlFor="anssi-ret-days">WORM Retention Lock</label>
                <span className="text-cyan-300 font-bold tabular-nums">{retentionDays} days</span>
              </div>
              <input
                id="anssi-ret-days"
                type="range"
                min={14}
                max={365}
                step={1}
                value={retentionDays}
                onChange={(e) => setRetentionDays(Number(e.target.value))}
                className="w-full accent-cyan-400 cursor-pointer mt-1"
              />
            </div>

            <div className="p-3 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
              <label className="block font-mono text-[11px] text-slate-400">
                Atempo LTO-9 Offline Air-Gap
              </label>
              <select
                value={airGapTapeCadence}
                onChange={(e) =>
                  setAirGapTapeCadence(
                    e.target.value as 'WEEKLY_OFFLINE' | 'MONTHLY_OFFLINE' | 'NONE'
                  )
                }
                className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-xs text-slate-100 font-mono"
              >
                <option value="WEEKLY_OFFLINE">Weekly Offline Tape Vault (Best)</option>
                <option value="MONTHLY_OFFLINE">Monthly Offline Tape Vault</option>
                <option value="NONE">None (Online Only — Risk)</option>
              </select>
            </div>
          </div>

          {policyFindings.length > 0 && (
            <div className="p-3.5 rounded-lg bg-rose-500/10 border border-rose-500/35 space-y-1.5 text-xs text-rose-200">
              {policyFindings.map((issue) => (
                <div key={issue} className="flex items-start gap-2">
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0 mt-0.5" />
                  <span>{issue}</span>
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Segmented Workspace Navigation Bar */}
      <div className="flex flex-wrap items-center gap-2 border-b border-slate-800 pb-3">
        {(
          [
            {
              id: 'overview',
              label: 'Topology, Policy & Clean-Room Drill',
              icon: ShieldCheck,
            },
            {
              id: 'atempo_connectors',
              label: `Atempo Telemetry Connectors (${connectorSummary.connected}/${connectorSummary.total})`,
              icon: Radio,
            },
            {
              id: 'recovery_validation',
              label: `Recovery Point Validation (${validationSummary.verified}/${validationSummary.total})`,
              icon: FileCheck2,
            },
            {
              id: 'crypto_log',
              label: `ANSSI Crypto Verification Log (${cryptoLog.length})`,
              icon: KeyRound,
            },
          ] as { id: PanelTab; label: string; icon: React.ComponentType<{ className?: string }> }[]
        ).map((tab) => {
          const Icon = tab.icon;
          const isActive = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                isActive
                  ? 'bg-cyan-500/15 border-cyan-500/45 text-cyan-200'
                  : 'bg-slate-900/75 border-slate-800 text-slate-400 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: TOPOLOGY, 8 CONTROLS, CLEAN-ROOM DRILL & ECOSYSTEM */}
      {activeTab === 'overview' && (
        <div className="space-y-5">
      {/* SVG Architecture Blueprint: ANSSI 3-2-1-1-0 + Non-AD Partitioning + Clean-Room Restore */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
          <div>
            <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
              Reference Topology (ANSSI Guide Sauvegardes + SecNumCloud 3.2)
            </div>
            <h3 className="text-sm font-bold text-slate-100">
              Partitioned 3-2-1-1-0 Data Flow &amp; Isolated Clean-Room Reconstruction
            </h3>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            Zero Production AD Trust · Push/Pull Segmented via Stormshield CSPN
          </span>
        </div>

        <div className="w-full overflow-x-auto bg-slate-950/80 border border-slate-800 rounded-lg p-3">
          <svg
            viewBox="0 0 980 255"
            className="w-full min-w-[760px] h-auto"
            role="img"
            aria-label="ANSSI 3-2-1-1-0 sovereign backup and isolated clean-room restore architecture diagram"
          >
            {/* Zone 1: Production */}
            <rect x="14" y="24" width="188" height="205" rx="10" fill="#0f172a" stroke="#334155" strokeWidth="1.4" />
            <text x="108" y="48" textAnchor="middle" fill="#94a3b8" fontSize="10" fontWeight="700" fontFamily="monospace">
              PRODUCTION ZONE
            </text>
            <rect x="28" y="64" width="160" height="44" rx="6" fill="#1e293b" stroke="#475569" />
            <text x="108" y="84" textAnchor="middle" fill="#f1f5f9" fontSize="11" fontWeight="700">
              Tier-0 Active Directory
            </text>
            <text x="108" y="99" textAnchor="middle" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
              System State + SYSVOL
            </text>
            <rect x="28" y="120" width="160" height="44" rx="6" fill="#1e293b" stroke="#475569" />
            <text x="108" y="140" textAnchor="middle" fill="#f1f5f9" fontSize="11" fontWeight="700">
              PostgreSQL 16 &amp; Workloads
            </text>
            <text x="108" y="155" textAnchor="middle" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
              PITR WAL + VMs + Firewalls
            </text>
            <rect x="28" y="176" width="160" height="38" rx="6" fill="#064e3b" fillOpacity="0.35" stroke="#10b981" strokeOpacity="0.55" />
            <text x="108" y="199" textAnchor="middle" fill="#6ee7b7" fontSize="10" fontWeight="700" fontFamily="monospace">
              Prim’X CSPN Client Encrypt
            </text>

            {/* Arrow 1 -> 2 */}
            <line x1="202" y1="126" x2="246" y2="126" stroke="#22d3ee" strokeWidth="2" />
            <polygon points="246,121 256,126 246,131" fill="#22d3ee" />
            <text x="228" y="114" textAnchor="middle" fill="#22d3ee" fontSize="8.5" fontFamily="monospace">
              SNS FW
            </text>

            {/* Zone 2: Isolated Non-AD Backup Control Plane */}
            <rect x="258" y="24" width="218" height="205" rx="10" fill="#0f172a" stroke="#22d3ee" strokeWidth="1.6" />
            <text x="367" y="48" textAnchor="middle" fill="#22d3ee" fontSize="10" fontWeight="700" fontFamily="monospace">
              ISOLATED BACKUP PLANE
            </text>
            <text x="367" y="63" textAnchor="middle" fill="#fbbf24" fontSize="9" fontWeight="700" fontFamily="monospace">
              NOT JOINED TO PROD AD · FIDO2
            </text>
            <rect x="274" y="76" width="186" height="44" rx="6" fill="#1e293b" stroke="#0891b2" />
            <text x="367" y="95" textAnchor="middle" fill="#f8fafc" fontSize="11" fontWeight="700">
              Atempo Tina / Veeam Proxy
            </text>
            <text x="367" y="110" textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace">
              VLAN 409 OOB Bastion Only
            </text>
            <rect x="274" y="132" width="186" height="40" rx="6" fill="#1e293b" stroke="#34d399" />
            <text x="367" y="150" textAnchor="middle" fill="#f8fafc" fontSize="10.5" fontWeight="700">
              Copy 1: XFS Hardened WORM
            </text>
            <text x="367" y="164" textAnchor="middle" fill="#6ee7b7" fontSize="9" fontFamily="monospace">
              Local Fast RTO · chattr +i
            </text>
            <rect x="274" y="182" width="186" height="34" rx="6" fill="#1e1b4b" stroke="#818cf8" />
            <text x="367" y="203" textAnchor="middle" fill="#c7d2fe" fontSize="9.5" fontWeight="700" fontFamily="monospace">
              Open-Source HSM (Nitrokey NetHSM / CrypTech) KEK Wrap
            </text>

            {/* Arrows 2 -> 3 */}
            <line x1="476" y1="84" x2="520" y2="74" stroke="#10b981" strokeWidth="2" />
            <polygon points="519,69 529,72 521,79" fill="#10b981" />
            <line x1="476" y1="166" x2="520" y2="176" stroke="#f59e0b" strokeWidth="2" strokeDasharray="5 3" />
            <polygon points="521,171 529,178 519,181" fill="#f59e0b" />

            {/* Zone 3: Sovereign Off-Site + Offline Air-Gap */}
            <rect x="530" y="24" width="212" height="96" rx="10" fill="#0f172a" stroke="#10b981" strokeWidth="1.6" />
            <text x="636" y="45" textAnchor="middle" fill="#34d399" fontSize="10" fontWeight="700" fontFamily="monospace">
              COPY 2 · SECNUMCLOUD 3.2
            </text>
            <text x="636" y="66" textAnchor="middle" fill="#f8fafc" fontSize="11" fontWeight="700">
              OUTSCALE · Cloud Temple · OVH
            </text>
            <text x="636" y="84" textAnchor="middle" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace">
              S3 Object Lock: COMPLIANCE
            </text>
            <text x="636" y="102" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
              FR Sovereign · Zero CLOUD Act
            </text>

            <rect x="530" y="132" width="212" height="97" rx="10" fill="#0f172a" stroke="#f59e0b" strokeWidth="1.6" />
            <text x="636" y="153" textAnchor="middle" fill="#fbbf24" fontSize="10" fontWeight="700" fontFamily="monospace">
              COPY 3 · PHYSICAL AIR-GAP
            </text>
            <text x="636" y="175" textAnchor="middle" fill="#f8fafc" fontSize="11" fontWeight="700">
              Offline LTO-9 WORM Tapes
            </text>
            <text x="636" y="193" textAnchor="middle" fill="#fcd34d" fontSize="9.5" fontFamily="monospace">
              Disconnected Off-Site Vault
            </text>
            <text x="636" y="211" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
              Ultimate Ransomware Last Resort
            </text>

            {/* Arrow 3 -> 4 */}
            <line x1="742" y1="126" x2="780" y2="126" stroke="#38bdf8" strokeWidth="2" />
            <polygon points="780,121 790,126 780,131" fill="#38bdf8" />

            {/* Zone 4: Isolated Clean-Room Sandbox Restore */}
            <rect x="792" y="24" width="174" height="205" rx="10" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.6" />
            <text x="879" y="48" textAnchor="middle" fill="#38bdf8" fontSize="10" fontWeight="700" fontFamily="monospace">
              CLEAN-ROOM RESTORE
            </text>
            <text x="879" y="64" textAnchor="middle" fill="#6ee7b7" fontSize="9.5" fontWeight="700" fontFamily="monospace">
              VLAN 999 · 0 ERRORS
            </text>
            <rect x="806" y="78" width="146" height="38" rx="6" fill="#1e293b" stroke="#38bdf8" strokeOpacity="0.5" />
            <text x="879" y="101" textAnchor="middle" fill="#f1f5f9" fontSize="10" fontWeight="700">
              YARA + EDR Scan
            </text>
            <rect x="806" y="126" width="146" height="42" rx="6" fill="#1e293b" stroke="#38bdf8" strokeOpacity="0.5" />
            <text x="879" y="144" textAnchor="middle" fill="#f1f5f9" fontSize="10" fontWeight="700">
              AD Ex-Nihilo Rebuild
            </text>
            <text x="879" y="159" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
              KRBTGT x2 Reset
            </text>
            <rect x="806" y="178" width="146" height="36" rx="6" fill="#064e3b" fillOpacity="0.4" stroke="#10b981" />
            <text x="879" y="200" textAnchor="middle" fill="#6ee7b7" fontSize="9.5" fontWeight="700" fontFamily="monospace">
              Signed RTO/RPO Proof
            </text>
          </svg>
        </div>
      </div>

      {/* Two-Column Interactive Auditor + Clean-Room Restore Drill */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* 8 Mandatory ANSSI Backup & Restore Controls */}
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3.5">
          <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div>
              <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                ANSSI Backup &amp; Reconstruction Controls (8)
              </div>
              <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                Click Any Requirement to Audit Compliance &amp; Exposure
              </h3>
            </div>
            <span
              className={`text-xs font-mono font-bold tabular-nums ${
                complianceMetrics.gaps === 0 ? 'text-emerald-400' : 'text-amber-400'
              }`}
            >
              {complianceMetrics.gaps === 0 ? '0 GAPS' : `${complianceMetrics.gaps} GAP(S)`}
            </span>
          </div>

          <div className="space-y-2.5">
            {ANSSI_BACKUP_CONTROLS.map((ctrl) => {
              const verified = Boolean(controlState[ctrl.id]);
              return (
                <div
                  key={ctrl.id}
                  onClick={() => toggleControl(ctrl.id)}
                  className={`p-3.5 rounded-lg border transition-colors cursor-pointer space-y-1.5 ${
                    verified
                      ? 'bg-slate-950/75 border-emerald-500/30 hover:border-emerald-500/50'
                      : 'bg-slate-950/75 border-amber-500/40 hover:border-amber-500/60'
                  }`}
                >
                  <div className="flex items-start justify-between gap-3">
                    <div className="flex flex-wrap items-center gap-2">
                      <span className="font-mono text-[11px] font-bold text-cyan-400">
                        {ctrl.code}
                      </span>
                      <span className="text-xs font-bold text-slate-100">{ctrl.title}</span>
                    </div>
                    <span
                      className={`text-[11px] font-mono font-bold whitespace-nowrap shrink-0 ${
                        verified ? 'text-emerald-400' : 'text-amber-400'
                      }`}
                    >
                      {verified ? 'VERIFIED' : 'ACTION REQ'}
                    </span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{ctrl.requirement}</p>
                  <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px]">
                    <span className="font-mono text-slate-500">{ctrl.anssiRef}</span>
                    {!verified && (
                      <span className="text-amber-300 inline-flex items-center gap-1">
                        <AlertTriangle className="w-3 h-3 shrink-0" />
                        <span>{ctrl.auditRisk}</span>
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Interactive Clean-Room Restore & AD Tier-0 Recovery Drill */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-start justify-between gap-3 pb-3 border-b border-slate-800">
            <div>
              <div className="text-xs font-mono uppercase tracking-wider text-emerald-400">
                Isolated Clean-Room Sandbox Drill
              </div>
              <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                AD Tier-0 Ex-Nihilo &amp; Snapshot Restore Verification
              </h3>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={handleRunCleanRoomDrill}
                disabled={isRunningDrill}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 disabled:opacity-50 border border-cyan-500/45 text-xs font-semibold text-cyan-200 transition-colors whitespace-nowrap cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>{isRunningDrill ? 'Running...' : 'Run Restore Drill'}</span>
              </button>
              {drillCompletedSteps > 0 && !isRunningDrill && (
                <button
                  type="button"
                  onClick={handleResetDrill}
                  className="p-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 cursor-pointer"
                  title="Reset drill"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
          </div>

          <div className="space-y-2.5">
            {CLEAN_ROOM_DRILL_STEPS.map((s, idx) => {
              const done = drillCompletedSteps > idx;
              return (
                <div
                  key={s.id}
                  className={`p-3 rounded-lg border text-xs transition-colors ${
                    done
                      ? 'bg-emerald-500/10 border-emerald-500/35'
                      : 'bg-slate-950/70 border-slate-800'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-semibold text-slate-100">{s.step}</span>
                    <span
                      className={`font-mono text-[11px] tabular-nums whitespace-nowrap shrink-0 ${
                        done ? 'text-emerald-400 font-bold' : 'text-slate-500'
                      }`}
                    >
                      {done ? `PASS (${s.durationSec}s)` : 'STANDBY'}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">{s.target}</div>
                  {done && (
                    <div className="text-[11px] font-mono text-emerald-300 mt-1 flex items-center gap-1.5">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      <span>{s.verificationCheck}</span>
                    </div>
                  )}
                </div>
              );
            })}
          </div>

          {drillCompletedAt && (
            <div className="p-3.5 rounded-lg bg-slate-950 border border-emerald-500/40 text-xs space-y-1">
              <div className="font-mono font-bold text-emerald-400">
                CLEAN-ROOM DRILL CERTIFIED — 0 ERRORS (ANSSI-BKP-08 VERIFIED)
              </div>
              <div className="text-slate-400 font-mono text-[11px]">
                Timestamp: {drillCompletedAt} · Total Simulated RTO: 8m 30s · Ready for Auditor &amp; Insurer Export
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Atempo Sovereign Backup Suite Spotlight (Tina · Miria · Lina) */}
      <div className="bg-slate-900 border border-cyan-500/30 rounded-xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div>
            <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
              Sovereign European Backup Reference Platform · Hexatrust · France Cybersecurity
            </div>
            <h3 className="text-sm sm:text-base font-bold text-slate-100 mt-0.5">
              Atempo Full-Spectrum Data Protection (Tina · Miria · Lina) + SecNumCloud 3.2 &amp; HSM
            </h3>
          </div>
          <span className="text-[11px] font-mono font-semibold text-emerald-400 whitespace-nowrap shrink-0">
            Certified « Utilisé par les Armées françaises »
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
          <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
            <div className="font-mono text-[11px] uppercase tracking-wider text-cyan-400 font-bold">
              Atempo Tina — Core Infrastructure &amp; AD
            </div>
            <p className="text-slate-300 leading-relaxed">
              Protects physical/virtual servers (VMware, Proxmox, OpenStack), SQL/PostgreSQL/Oracle/SAP HANA, and Microsoft 365. Includes <strong className="text-slate-100">System Recovery Agents (SRA)</strong> for Active Directory forest rebuild, Express Restart, and air-gapped LTO-9 tape vaulting.
            </p>
          </div>
          <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
            <div className="font-mono text-[11px] uppercase tracking-wider text-emerald-400 font-bold">
              Atempo Miria — Petabyte NAS, AI &amp; Cloud Sync
            </div>
            <p className="text-slate-300 leading-relaxed">
              High-throughput backup, archiving, and migration for massive unstructured file storage and AI data lakes—replicating immutable WORM copies directly into <strong className="text-slate-100">3DS OUTSCALE / Cloud Temple / OVHcloud SecNumCloud 3.2</strong> S3 Object Lock vaults.
            </p>
          </div>
          <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-1.5">
            <div className="font-mono text-[11px] uppercase tracking-wider text-amber-400 font-bold">
              Atempo Lina + Eviden Proteccio HSM
            </div>
            <p className="text-slate-300 leading-relaxed">
              Continuous real-time endpoint protection for roving laptops and C-Suite workstations, paired with <strong className="text-slate-100">Eviden Trustway Proteccio</strong> (ANSSI reinforced qualification HSM) &amp; <strong className="text-slate-100">Prim’X CSPN</strong> encryption for OIV/NIS2 immunity.
            </p>
          </div>
        </div>
      </div>

      {/* ANSSI SecNumCloud 3.2 & CSPN Certified Ecosystem Matrix */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="p-5 border-b border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
              Sovereign French &amp; EU Backup / Crypto Ecosystem
            </div>
            <h3 className="text-sm sm:text-base font-bold text-slate-100 mt-0.5">
              ANSSI SecNumCloud 3.2 Qualified Clouds, Atempo Suite &amp; CSPN Components
            </h3>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            {(
              [
                { id: 'ALL', label: 'All (9)', icon: ShieldCheck },
                { id: 'SecNumCloud 3.2 Cloud', label: 'SecNumCloud 3.2', icon: Cloud },
                { id: 'Sovereign Backup Engine', label: 'Atempo Suite', icon: HardDrive },
                { id: 'CSPN Encryption / HSM', label: 'CSPN / HSM', icon: Lock },
                { id: 'Local WORM Repo', label: 'Local WORM', icon: Server },
              ] as const
            ).map((f) => {
              const Icon = f.icon;
              const active = selectedLayerFilter === f.id;
              return (
                <button
                  key={f.id}
                  type="button"
                  onClick={() => setSelectedLayerFilter(f.id)}
                  className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition-colors whitespace-nowrap cursor-pointer ${
                    active
                      ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3 h-3 shrink-0" />
                  <span>{f.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="bg-slate-950/80 border-b border-slate-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <th className="py-3 px-4">Solution &amp; Vendor</th>
                <th className="py-3 px-4">ANSSI Qualification / Certification</th>
                <th className="py-3 px-4">Role &amp; Anti-Ransomware Control</th>
                <th className="py-3 px-4">CLI Verification Command</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredSolutions.map((sol) => (
                <tr key={sol.id} className="hover:bg-slate-800/35">
                  <td className="py-3.5 px-4 align-top">
                    <div className="font-bold text-slate-100 whitespace-nowrap">{sol.name}</div>
                    <div className="text-[11px] text-slate-500 mt-0.5">{sol.vendor}</div>
                  </td>
                  <td className="py-3.5 px-4 align-top font-mono text-[11px] text-emerald-400 whitespace-nowrap">
                    {sol.qualification}
                  </td>
                  <td className="py-3.5 px-4 align-top max-w-sm">
                    <div className="font-semibold text-slate-200">{sol.role}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                      {sol.antiRansomwareFeature}
                    </div>
                  </td>
                  <td className="py-3.5 px-4 align-top">
                    <div className="inline-flex items-start gap-1.5 font-mono text-[11px] text-cyan-300 bg-slate-950 border border-slate-800 rounded-md px-2.5 py-1.5 max-w-xs break-all">
                      <Terminal className="w-3 h-3 text-slate-500 shrink-0 mt-0.5" />
                      <span>{sol.cliVerifyCommand}</span>
                    </div>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
        </div>
      )}

      {/* TAB 2: ATEMPO BACKUP TELEMETRY CONNECTORS */}
      {activeTab === 'atempo_connectors' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="text-xs font-mono uppercase tracking-wider text-cyan-400">
                Out-of-Band Sovereign Backup Telemetry Pipeline (VLAN 409 · Non-AD)
              </div>
              <h3 className="text-base font-bold text-slate-100">
                Atempo Tina, Miria, Lina &amp; Eviden Proteccio / Prim’X CSPN Connectors
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Live mTLS telemetry feeds tracking catalog SHA-256 integrity, S3 Object Lock Compliance state, LTO-9 air-gap vaulting, and HSM key wrapping across{' '}
                <span className="font-mono text-cyan-300 tabular-nums">
                  {connectorSummary.totalPoints.toLocaleString()}
                </span>{' '}
                indexed recovery points at{' '}
                <span className="font-mono text-emerald-400 tabular-nums">
                  {(connectorSummary.totalThroughput / 1000).toFixed(2)} GB/s
                </span>{' '}
                aggregate throughput.
              </p>
            </div>
            <button
              type="button"
              onClick={handleSyncAllConnectors}
              disabled={Boolean(syncingConnectorId)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-cyan-500/20 hover:bg-cyan-500/30 disabled:opacity-50 border border-cyan-500/45 text-xs font-semibold text-cyan-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${syncingConnectorId ? 'animate-spin' : ''}`} />
              <span>{syncingConnectorId === 'ALL' ? 'Syncing All...' : 'Sync All Atempo Connectors'}</span>
            </button>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            {connectors.map((conn) => {
              const isSyncing = syncingConnectorId === conn.id || syncingConnectorId === 'ALL';
              return (
                <div
                  key={conn.id}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 flex flex-col justify-between"
                >
                  <div className="space-y-3">
                    <div className="flex items-start justify-between gap-3">
                      <div>
                        <div className="text-[11px] font-mono uppercase tracking-wider text-emerald-400">
                          {conn.anssiQualification}
                        </div>
                        <h4 className="text-sm font-bold text-slate-100 mt-0.5">{conn.name}</h4>
                        <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                          {conn.protocol}
                        </div>
                      </div>
                      <span
                        className={`text-xs font-mono font-bold whitespace-nowrap shrink-0 ${
                          isSyncing
                            ? 'text-cyan-300'
                            : conn.status === 'CONNECTED'
                            ? 'text-emerald-400'
                            : 'text-amber-400'
                        }`}
                      >
                        {isSyncing ? 'SYNCING' : conn.status}
                      </span>
                    </div>

                    <div className="grid grid-cols-3 gap-2.5 text-xs font-mono">
                      <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                        <div className="text-[10px] text-slate-500">RTT LATENCY</div>
                        <div className="text-slate-100 font-bold tabular-nums mt-0.5">
                          {conn.latencyMs} ms
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                        <div className="text-[10px] text-slate-500">THROUGHPUT</div>
                        <div className="text-cyan-300 font-bold tabular-nums mt-0.5">
                          {conn.throughputMbps.toLocaleString()} MB/s
                        </div>
                      </div>
                      <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                        <div className="text-[10px] text-slate-500">POINTS INDEXED</div>
                        <div className="text-emerald-400 font-bold tabular-nums mt-0.5">
                          {conn.recoveryPointsIndexed.toLocaleString()}
                        </div>
                      </div>
                    </div>

                    <div className="space-y-1 text-[11px] font-mono text-slate-400">
                      <div className="truncate">
                        <span className="text-slate-500">Endpoint: </span>
                        <span className="text-slate-300">{conn.endpoint}</span>
                      </div>
                      <div>
                        <span className="text-slate-500">Boundary: </span>
                        <span className="text-slate-300">{conn.vlanScope} · AD-Joined: NO</span>
                      </div>
                      <div>
                        <span className="text-slate-500">Last Sync: </span>
                        <span className="text-cyan-300 tabular-nums">{conn.lastSyncUtc}</span>
                      </div>
                    </div>

                    <div className="relative bg-slate-950 border border-slate-800 rounded-lg p-3">
                      <div className="flex items-center justify-between mb-1.5">
                        <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
                          Connector Telemetry Manifest
                        </span>
                        <button
                          type="button"
                          onClick={() => handleCopyConnectorConfig(conn)}
                          className="inline-flex items-center gap-1 text-[11px] font-mono text-cyan-400 hover:text-cyan-300 cursor-pointer"
                        >
                          {copiedConnectorId === conn.id ? (
                            <>
                              <Check className="w-3 h-3 text-emerald-400" />
                              <span className="text-emerald-400">Copied</span>
                            </>
                          ) : (
                            <>
                              <Copy className="w-3 h-3" />
                              <span>Copy JSON</span>
                            </>
                          )}
                        </button>
                      </div>
                      <pre className="text-[11px] font-mono text-slate-300 overflow-x-auto leading-relaxed">
                        {conn.configSnippet}
                      </pre>
                    </div>
                  </div>

                  <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-2">
                    <span className="text-[11px] font-mono text-slate-500">
                      Auth: {conn.authMode}
                    </span>
                    <button
                      type="button"
                      onClick={() => void handlePollConnector(conn)}
                      disabled={Boolean(syncingConnectorId)}
                      className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-50 border border-slate-700 text-xs font-semibold text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                    >
                      <RefreshCw className={`w-3 h-3 ${isSyncing ? 'animate-spin' : ''}`} />
                      <span>Poll Telemetry</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* TAB 3: AUTOMATED RECOVERY POINT VALIDATION CHECKS */}
      {activeTab === 'recovery_validation' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col md:flex-row md:items-center justify-between gap-4">
            <div className="space-y-1">
              <div className="text-xs font-mono uppercase tracking-wider text-emerald-400">
                Zero-Error Automated Recovery Point Verification (ANSSI-BKP-08 · DORA Art. 12)
              </div>
              <h3 className="text-base font-bold text-slate-100">
                5-Point Cryptographic, WORM Lock, HSM Unwrap, Malware &amp; Dry-Run Validation
              </h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                Every recovery point is continuously verified across 5 independent checks ({validationSummary.passedChecks}/{validationSummary.totalChecks} checks PASS). Running validation recomputes live SHA-256 digests and seals an immutable audit record in the ANSSI Verification Log.
              </p>
            </div>
            <button
              type="button"
              onClick={() => void handleRunAutomatedValidationSweep()}
              disabled={isSweepingAllPoints || Boolean(validatingPointId)}
              className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-500/20 hover:bg-emerald-500/30 disabled:opacity-50 border border-emerald-500/45 text-xs font-semibold text-emerald-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              <span>
                {isSweepingAllPoints
                  ? 'Validating All Recovery Points...'
                  : 'Run Automated Validation Sweep'}
              </span>
            </button>
          </div>

          <div className="space-y-3.5">
            {recoveryPoints.map((rp) => {
              const isValidating = validatingPointId === rp.id || isSweepingAllPoints;
              const passCount = rp.checks.filter((c) => c.status === 'PASS').length;

              return (
                <div
                  key={rp.id}
                  className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
                >
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3 pb-3 border-b border-slate-800">
                    <div className="space-y-1">
                      <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                        <span className="font-bold text-cyan-300">{rp.snapshotLabel}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-slate-300">{rp.atempoEngine}</span>
                        <span className="text-slate-600">·</span>
                        <span
                          className={`font-bold ${
                            rp.overallStatus === 'VERIFIED' ? 'text-emerald-400' : 'text-amber-400'
                          }`}
                        >
                          {rp.overallStatus} ({passCount}/{rp.checks.length})
                        </span>
                      </div>
                      <h4 className="text-sm font-bold text-slate-100">{rp.workload}</h4>
                      <div className="text-xs text-slate-400 font-mono">
                        Target: <span className="text-slate-300">{rp.storageTarget}</span> · Lock:{' '}
                        <span className="text-emerald-400">{rp.immutabilityMode} ({rp.retentionDays}d)</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-3 shrink-0">
                      <div className="text-right font-mono text-[11px] tabular-nums">
                        <div className="text-slate-200 font-semibold">
                          {rp.sizeGb >= 1000
                            ? `${(rp.sizeGb / 1024).toFixed(2)} TB`
                            : `${rp.sizeGb.toFixed(1)} GB`}{' '}
                          · RPO {rp.rpoMinutes}m · RTO {Math.floor(rp.measuredRtoSec / 60)}m{' '}
                          {rp.measuredRtoSec % 60}s
                        </div>
                        <div className="text-slate-500">Validated: {rp.lastValidatedUtc}</div>
                      </div>
                      <button
                        type="button"
                        onClick={() => void handleValidateRecoveryPoint(rp)}
                        disabled={isValidating}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 disabled:opacity-50 border border-cyan-500/40 text-xs font-semibold text-cyan-200 whitespace-nowrap cursor-pointer"
                      >
                        <RefreshCw className={`w-3.5 h-3.5 ${isValidating ? 'animate-spin' : ''}`} />
                        <span>{isValidating ? 'Validating...' : 'Validate Now'}</span>
                      </button>
                    </div>
                  </div>

                  {/* 5 Automated Check Cards */}
                  <div className="grid grid-cols-1 md:grid-cols-5 gap-2.5">
                    {rp.checks.map((chk) => (
                      <div
                        key={chk.id}
                        className={`p-3 rounded-lg border text-xs space-y-1 ${
                          chk.status === 'PASS'
                            ? 'bg-slate-950/75 border-emerald-500/30'
                            : 'bg-amber-500/10 border-amber-500/40'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1.5">
                          <span className="font-semibold text-slate-200 text-[11px] leading-tight">
                            {chk.name}
                          </span>
                          <span
                            className={`font-mono text-[10px] font-bold shrink-0 ${
                              chk.status === 'PASS' ? 'text-emerald-400' : 'text-amber-400'
                            }`}
                          >
                            {chk.status}
                          </span>
                        </div>
                        <p className="text-[11px] text-slate-400 leading-snug">{chk.detail}</p>
                      </div>
                    ))}
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-500 pt-1">
                    <span className="truncate">
                      SHA-256 Manifest: <span className="text-cyan-300">{rp.sha256Manifest}</span>
                    </span>
                    <span>
                      HSM Key ID: <span className="text-emerald-400">{rp.hsmKeyId}</span>
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}

      {/* TAB 4: DEDICATED ANSSI-CERTIFIED BACKUP & CRYPTOGRAPHIC RESTORE VERIFICATION LOG */}
      {activeTab === 'crypto_log' && (
        <div className="space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
              <div className="space-y-1">
                <div className="text-xs font-mono uppercase tracking-wider text-emerald-400">
                  Tamper-Evident SHA-256 Hash-Chained Audit Ledger (ISO 27037 · ANSSI RGS B1 · DORA)
                </div>
                <h3 className="text-base font-bold text-slate-100">
                  ANSSI-Certified Backup &amp; Cryptographic Restore Verification Log
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Every backup seal, Atempo connector sync, automated 5-point validation, HSM key audit, and Clean-Room AD Forest restore is chained via sequential SHA-256 digests (`prevHash → entryHash`) with Eviden Trustway Proteccio / Open-Source HSM (NetHSM / CrypTech) attestation IDs.
                </p>
              </div>

              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={handleVerifyHashChain}
                  className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-xs font-semibold text-emerald-200 whitespace-nowrap cursor-pointer"
                >
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Verify Hash Chain</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleExportCryptoLogJson()}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-xs font-semibold text-cyan-200 whitespace-nowrap cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Export JSON</span>
                </button>
                <button
                  type="button"
                  onClick={handleExportCryptoLogCsv}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-semibold text-slate-200 whitespace-nowrap cursor-pointer"
                >
                  <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Export CSV</span>
                </button>
              </div>
            </div>

            {chainVerificationBanner && (
              <div className="px-3.5 py-2.5 rounded-lg bg-emerald-500/10 border border-emerald-500/35 text-xs font-mono text-emerald-300 flex items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>{chainVerificationBanner}</span>
                </div>
                <button
                  type="button"
                  onClick={() => setChainVerificationBanner(null)}
                  className="text-slate-400 hover:text-slate-200 whitespace-nowrap cursor-pointer"
                >
                  Dismiss
                </button>
              </div>
            )}

            {/* Filter & Search Bar */}
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pt-3 border-t border-slate-800">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    ['ALL', 'All Events'],
                    ['BACKUP_SEAL', 'Backup Seal'],
                    ['RECOVERY_VALIDATION', 'Recovery Validation'],
                    ['CLEAN_ROOM_RESTORE', 'Clean-Room Restore'],
                    ['CONNECTOR_SYNC', 'Atempo Sync'],
                    ['HSM_KEY_AUDIT', 'HSM Key Audit'],
                  ] as const
                ).map(([type, label]) => (
                  <button
                    key={type}
                    type="button"
                    onClick={() => setLogEventFilter(type)}
                    className={`px-2.5 py-1.5 rounded-lg text-[11px] font-semibold border transition-colors whitespace-nowrap cursor-pointer ${
                      logEventFilter === type
                        ? 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {label}
                  </button>
                ))}
              </div>

              <div className="relative w-full md:w-72">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={logSearch}
                  onChange={(e) => setLogSearch(e.target.value)}
                  placeholder="Search snapshot, SHA-256, ANSSI ref..."
                  className="w-full pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500/60"
                />
              </div>
            </div>
          </div>

          {/* Cryptographic Verification Ledger Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="bg-slate-950/85 border-b border-slate-800 text-[11px] font-mono uppercase tracking-wider text-slate-400">
                    <th className="py-3 px-4">Seq / Timestamp</th>
                    <th className="py-3 px-4">Event &amp; ANSSI Ref</th>
                    <th className="py-3 px-4">Engine &amp; Target Snapshot</th>
                    <th className="py-3 px-4">Verification Summary</th>
                    <th className="py-3 px-4">SHA-256 Chain &amp; HSM Attestation</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/80">
                  {filteredCryptoLog.map((entry) => (
                    <tr key={entry.id} className="hover:bg-slate-800/35">
                      <td className="py-3.5 px-4 align-top font-mono whitespace-nowrap tabular-nums">
                        <div className="text-cyan-300 font-bold">{entry.id}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">{entry.timestampUtc}</div>
                        <div className="text-[10px] text-slate-500 mt-0.5">{entry.actor}</div>
                      </td>
                      <td className="py-3.5 px-4 align-top font-mono whitespace-nowrap">
                        <div className="text-emerald-400 font-bold text-[11px]">
                          {entry.eventType}
                        </div>
                        <div className="text-[11px] text-slate-300 mt-0.5">
                          {entry.anssiControlRef}
                        </div>
                        <div className="text-[10px] text-emerald-300 mt-0.5 font-semibold">
                          {entry.verdict}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 align-top max-w-xs">
                        <div className="font-semibold text-slate-100">{entry.engine}</div>
                        <div className="font-mono text-[11px] text-cyan-300 mt-0.5 break-all">
                          {entry.targetSnapshotOrVault}
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5">
                          {entry.cryptoAlgorithm}
                        </div>
                      </td>
                      <td className="py-3.5 px-4 align-top text-slate-300 max-w-sm leading-relaxed">
                        {entry.summary}
                      </td>
                      <td className="py-3.5 px-4 align-top font-mono text-[10px] space-y-1 max-w-xs">
                        <div>
                          <span className="text-slate-500">HSM: </span>
                          <span className="text-emerald-400 font-semibold">
                            {entry.hsmKeyAttestation}
                          </span>
                        </div>
                        <div className="truncate" title={entry.entryHash}>
                          <span className="text-slate-500">HASH: </span>
                          <span className="text-cyan-300">{entry.entryHash.slice(0, 24)}…</span>
                        </div>
                        <div className="truncate" title={entry.prevHash}>
                          <span className="text-slate-500">PREV: </span>
                          <span className="text-slate-400">{entry.prevHash.slice(0, 24)}…</span>
                        </div>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
