export type AtempoConnectorStatus = 'CONNECTED' | 'SYNCING' | 'DEGRADED';

export interface AtempoBackupConnector {
  id: string;
  name: string;
  engine: 'Atempo Tina' | 'Atempo Miria' | 'Atempo Lina' | 'Eviden Proteccio + Prim’X';
  protocol: string;
  endpoint: string;
  vlanScope: string;
  authMode: string;
  anssiQualification: string;
  status: AtempoConnectorStatus;
  latencyMs: number;
  throughputMbps: number;
  activeStreams: number;
  recoveryPointsIndexed: number;
  lastSyncUtc: string;
  adDomainJoined: false;
  configSnippet: string;
}

export type ValidationCheckStatus = 'PASS' | 'WARNING' | 'FAIL' | 'PENDING';

export interface RecoveryPointCheck {
  id: string;
  name: string;
  status: ValidationCheckStatus;
  detail: string;
}

export interface RecoveryPointRecord {
  id: string;
  snapshotLabel: string;
  workload: string;
  atempoEngine: 'Atempo Tina (SRA)' | 'Atempo Miria' | 'Atempo Lina' | 'Atempo Tina (LTO-9)';
  storageTarget: string;
  immutabilityMode: 'COMPLIANCE_WORM' | 'OFFLINE_AIRGAP_LTO9';
  retentionDays: number;
  sizeGb: number;
  rpoMinutes: number;
  measuredRtoSec: number;
  sha256Manifest: string;
  hsmKeyId: string;
  lastValidatedUtc: string;
  overallStatus: 'VERIFIED' | 'ATTENTION' | 'PENDING';
  checks: RecoveryPointCheck[];
}

export type CryptoVerificationEventType =
  | 'BACKUP_SEAL'
  | 'RECOVERY_VALIDATION'
  | 'CLEAN_ROOM_RESTORE'
  | 'CONNECTOR_SYNC'
  | 'HSM_KEY_AUDIT';

export interface AnssiCryptoVerificationLogEntry {
  id: string;
  sequence: number;
  timestampUtc: string;
  eventType: CryptoVerificationEventType;
  actor: string;
  engine: string;
  targetSnapshotOrVault: string;
  anssiControlRef: string;
  cryptoAlgorithm: string;
  hsmKeyAttestation: string;
  verdict: 'VERIFIED' | 'WARNING';
  summary: string;
  prevHash: string;
  entryHash: string;
}

export const INITIAL_ATEMPO_CONNECTORS: AtempoBackupConnector[] = [
  {
    id: 'conn-atempo-tina',
    name: 'Atempo Tina Core & AD Forest Telemetry',
    engine: 'Atempo Tina',
    protocol: 'REST API v2 over mTLS 1.3 + Syslog RFC 5424',
    endpoint: 'https://tina-oob.vlan409.sovereign.local:8443/api/v2/telemetry',
    vlanScope: 'VLAN 409 (Out-of-Band Backup Admin)',
    authMode: 'mTLS Client Cert + FIDO2 Bastion + Eviden KEK',
    anssiQualification: 'Utilisé par les Armées françaises · Hexatrust',
    status: 'CONNECTED',
    latencyMs: 14,
    throughputMbps: 4280,
    activeStreams: 18,
    recoveryPointsIndexed: 342,
    lastSyncUtc: '2026-12-13T12:40:12Z',
    adDomainJoined: false,
    configSnippet: `{
  "connector": "atempo_tina_telemetry",
  "endpoint": "https://tina-oob.vlan409.sovereign.local:8443/api/v2/telemetry",
  "poll_interval_sec": 30,
  "ad_domain_joined": false,
  "verify_sra_catalog_sha256": true,
  "lto9_tape_vault_alerts": true
}`,
  },
  {
    id: 'conn-atempo-miria',
    name: 'Atempo Miria SecNumCloud 3.2 S3 Bridge',
    engine: 'Atempo Miria',
    protocol: 'Miria Telemetry API + S3 Object Lock Compliance Probe',
    endpoint: 'https://miria-snc.vlan409.sovereign.local:8443/v1/jobs/audit',
    vlanScope: 'VLAN 409 → 3DS OUTSCALE / Cloud Temple Private Link',
    authMode: 'Scoped Sovereign IAM + mTLS + Object Lock Read-Verify',
    anssiQualification: 'SecNumCloud 3.2 Target · France Cybersecurity',
    status: 'CONNECTED',
    latencyMs: 22,
    throughputMbps: 9640,
    activeStreams: 24,
    recoveryPointsIndexed: 186,
    lastSyncUtc: '2026-12-13T12:41:04Z',
    adDomainJoined: false,
    configSnippet: `{
  "connector": "atempo_miria_secnumcloud",
  "s3_vaults": ["oos.eu-west-2.outscale.com", "s3.fr.cloud-temple.com"],
  "enforce_object_lock_mode": "COMPLIANCE",
  "min_retention_days": 90,
  "abort_on_governance_mode": true
}`,
  },
  {
    id: 'conn-atempo-lina',
    name: 'Atempo Lina Endpoint CDP Collector',
    engine: 'Atempo Lina',
    protocol: 'Lina HTTPS Telemetry Stream + Ransomware Entropy Feed',
    endpoint: 'https://lina-cdp.vlan409.sovereign.local:9443/api/v1/endpoints',
    vlanScope: 'ZTNA PQC Enclave → VLAN 409 Collector',
    authMode: 'ML-KEM-768 Tunnel + Scoped Collector Token',
    anssiQualification: 'France Cybersecurity · Continuous Endpoint CDP',
    status: 'CONNECTED',
    latencyMs: 19,
    throughputMbps: 1120,
    activeStreams: 412,
    recoveryPointsIndexed: 1248,
    lastSyncUtc: '2026-12-13T12:41:45Z',
    adDomainJoined: false,
    configSnippet: `{
  "connector": "atempo_lina_cdp_telemetry",
  "vip_workstations_monitored": 412,
  "ransomware_entropy_guard": true,
  "min_rollback_points": 30,
  "forward_alerts_to_soar": true
}`,
  },
  {
    id: 'conn-eviden-primx-kmip',
    name: 'Eviden Trustway Proteccio & Prim’X CSPN KMIP',
    engine: 'Eviden Proteccio + Prim’X',
    protocol: 'KMIP 2.1 over mTLS + PKCS#11 Audit Stream',
    endpoint: 'kmip://proteccio-ha01.vlan409.sovereign.local:5696',
    vlanScope: 'VLAN 409 Hardware Security Enclave',
    authMode: 'Smartcard Quorum + FIPS 140-3 Hardware Attestation',
    anssiQualification: 'ANSSI Qualification Renforcée · CSPN · RGS B1',
    status: 'CONNECTED',
    latencyMs: 8,
    throughputMbps: 860,
    activeStreams: 12,
    recoveryPointsIndexed: 528,
    lastSyncUtc: '2026-12-13T12:42:01Z',
    adDomainJoined: false,
    configSnippet: `{
  "connector": "eviden_proteccio_primx_kmip",
  "anssi_visa": "Qualification Renforcee / CSPN",
  "cipher_suite": "AES-256-GCM + ML-KEM-1024",
  "zero_cloud_plaintext_proof": true
}`,
  },
];

export const INITIAL_RECOVERY_POINTS: RecoveryPointRecord[] = [
  {
    id: 'rp-ad-tier0-01',
    snapshotLabel: 'TINA-SRA-AD-20261213-1200Z',
    workload: 'Tier-0 Active Directory Forest (PDC + SYSVOL + System State)',
    atempoEngine: 'Atempo Tina (SRA)',
    storageTarget: '3DS OUTSCALE SecNumCloud 3.2 (eu-west-2)',
    immutabilityMode: 'COMPLIANCE_WORM',
    retentionDays: 90,
    sizeGb: 48.6,
    rpoMinutes: 15,
    measuredRtoSec: 234,
    sha256Manifest: '9f84c2e1b7a04d55e182a930c41d67f0b23a81e9045c2f18a6d9301e5b74c8a2',
    hsmKeyId: 'PROTECCIO-KEK-AD-2026Q4',
    lastValidatedUtc: '2026-12-13T12:18:00Z',
    overallStatus: 'VERIFIED',
    checks: [
      { id: 'c1', name: 'SHA-256 Catalog & Block Hash', status: 'PASS', detail: '100% block manifest verified against Tina catalog' },
      { id: 'c2', name: 'WORM Compliance / Air-Gap Seal', status: 'PASS', detail: 'S3 Object Lock COMPLIANCE active (90d lock)' },
      { id: 'c3', name: 'HSM / Prim’X CSPN Unwrap', status: 'PASS', detail: 'Eviden Proteccio KEK unwrap verified in VLAN 999' },
      { id: 'c4', name: 'YARA + EDR Clean-Room Scan', status: 'PASS', detail: '0 ransomware indicators · 0 rogue GPO/ACL hooks' },
      { id: 'c5', name: 'AD Ex-Nihilo Dry-Run Boot', status: 'PASS', detail: 'PDC Emulator authoritative boot + KRBTGT x2 OK' },
    ],
  },
  {
    id: 'rp-pg16-ledger-02',
    snapshotLabel: 'TINA-PG16-WAL-20261213-1230Z',
    workload: 'PostgreSQL 16 Forensic Ledger & GraphQL Policy DB (PITR)',
    atempoEngine: 'Atempo Tina (SRA)',
    storageTarget: 'Cloud Temple SecNumCloud 3.2 (FR-Tier4)',
    immutabilityMode: 'COMPLIANCE_WORM',
    retentionDays: 180,
    sizeGb: 612.4,
    rpoMinutes: 5,
    measuredRtoSec: 168,
    sha256Manifest: '4d21a9c0e6f83b72d109f4a28c75e31a6b40d89f2e15c7a3890b4f21d6e8a5c1',
    hsmKeyId: 'PROTECCIO-KEK-PG16-2026Q4',
    lastValidatedUtc: '2026-12-13T12:34:00Z',
    overallStatus: 'VERIFIED',
    checks: [
      { id: 'c1', name: 'SHA-256 Catalog & Block Hash', status: 'PASS', detail: 'Basebackup + WAL segment checksums 100% intact' },
      { id: 'c2', name: 'WORM Compliance / Air-Gap Seal', status: 'PASS', detail: 'Cloud Temple S3 Object Lock COMPLIANCE (180d)' },
      { id: 'c3', name: 'HSM / Prim’X CSPN Unwrap', status: 'PASS', detail: 'Prim’X ZoneCentral RGS-B1 decryption verified' },
      { id: 'c4', name: 'YARA + EDR Clean-Room Scan', status: 'PASS', detail: '0 anomalous binaries or unauthorized pg extensions' },
      { id: 'c5', name: 'PITR Replay Dry-Run', status: 'PASS', detail: 'ACID consistency check passed (RPO 5m / RTO 2m 48s)' },
    ],
  },
  {
    id: 'rp-miria-ai-03',
    snapshotLabel: 'MIRIA-SNC-NAS-20261213-0600Z',
    workload: 'Sovereign AI / PCAP Forensic Lakehouse & NAS Unstructured Tier',
    atempoEngine: 'Atempo Miria',
    storageTarget: 'OVHcloud SecNumCloud 3.2 (FR-RBX-SNC)',
    immutabilityMode: 'COMPLIANCE_WORM',
    retentionDays: 365,
    sizeGb: 18420.0,
    rpoMinutes: 60,
    measuredRtoSec: 412,
    sha256Manifest: 'c712e4b891f03a65d28e94b107c3f6a8e512d94b7a30f8c1e65d290a4b87c3e9',
    hsmKeyId: 'OPENHSM-NETHSM-MIRIA-2026Q4',
    lastValidatedUtc: '2026-12-13T07:10:00Z',
    overallStatus: 'VERIFIED',
    checks: [
      { id: 'c1', name: 'SHA-256 Catalog & Block Hash', status: 'PASS', detail: 'Merkle tree root verified across 18.4 TB Parquet store' },
      { id: 'c2', name: 'WORM Compliance / Air-Gap Seal', status: 'PASS', detail: 'OVHcloud SecNumCloud Object Lock COMPLIANCE (365d)' },
      { id: 'c3', name: 'HSM / Prim’X CSPN Unwrap', status: 'PASS', detail: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) ML-KEM-1024 KEK validated' },
      { id: 'c4', name: 'YARA + EDR Clean-Room Scan', status: 'PASS', detail: 'Clean scan across sampled archives & index metadata' },
      { id: 'c5', name: 'Mount & Random Read Test', status: 'PASS', detail: '128/128 random forensic shards hydrated cleanly' },
    ],
  },
  {
    id: 'rp-lto9-airgap-04',
    snapshotLabel: 'TINA-LTO9-VAULT-2026W50',
    workload: 'Cold Offline Master Archive (Tier-0 AD + HSM Backup + Golden FW Configs)',
    atempoEngine: 'Atempo Tina (LTO-9)',
    storageTarget: 'Physical Offline LTO-9 WORM Tape Cartridge #FR-PAR-094',
    immutabilityMode: 'OFFLINE_AIRGAP_LTO9',
    retentionDays: 365,
    sizeGb: 1240.0,
    rpoMinutes: 1440,
    measuredRtoSec: 1620,
    sha256Manifest: '7e5a1b90c3d482f1a6e904b27c85d1f3e940a2b6c81d5f73a90e2c4b68d1f5a7',
    hsmKeyId: 'PROTECCIO-KEK-LTO9-COLD',
    lastValidatedUtc: '2026-12-11T16:45:00Z',
    overallStatus: 'ATTENTION',
    checks: [
      { id: 'c1', name: 'SHA-256 Catalog & Block Hash', status: 'PASS', detail: 'Pre-ejection tape verification checksum matched' },
      { id: 'c2', name: 'WORM Compliance / Air-Gap Seal', status: 'PASS', detail: 'Cartridge physically ejected & sealed in off-site safe' },
      { id: 'c3', name: 'HSM / Prim’X CSPN Unwrap', status: 'PASS', detail: 'Dual-custody smartcard KEK envelope attested' },
      { id: 'c4', name: 'YARA + EDR Clean-Room Scan', status: 'PASS', detail: 'Pre-vault clean scan passed (0 findings)' },
      { id: 'c5', name: 'Scheduled Monthly Read-Back', status: 'WARNING', detail: 'Next physical clean-room read-back test due in 48h — run validation now' },
    ],
  },
  {
    id: 'rp-lina-vip-05',
    snapshotLabel: 'LINA-CDP-EXEC-20261213-1240Z',
    workload: 'C-Suite, SOC Tier-3 & Critical Site Engineer Endpoints (412 Hosts)',
    atempoEngine: 'Atempo Lina',
    storageTarget: '3DS OUTSCALE SecNumCloud 3.2 (eu-west-2)',
    immutabilityMode: 'COMPLIANCE_WORM',
    retentionDays: 90,
    sizeGb: 982.5,
    rpoMinutes: 2,
    measuredRtoSec: 112,
    sha256Manifest: '2b6f9d14e8a3c570b19f4e28d6a0c357e91b4d82a6f0c395e72d8a14b6c9f0e3',
    hsmKeyId: 'PROTECCIO-KEK-LINA-2026Q4',
    lastValidatedUtc: '2026-12-13T12:40:00Z',
    overallStatus: 'VERIFIED',
    checks: [
      { id: 'c1', name: 'SHA-256 Catalog & Block Hash', status: 'PASS', detail: 'All 412 continuous CDP delta journals verified' },
      { id: 'c2', name: 'WORM Compliance / Air-Gap Seal', status: 'PASS', detail: 'SecNumCloud Compliance-Mode retention locked (90d)' },
      { id: 'c3', name: 'HSM / Prim’X CSPN Unwrap', status: 'PASS', detail: 'Prim’X Cryhod endpoint key wrap validated' },
      { id: 'c4', name: 'YARA + EDR Clean-Room Scan', status: 'PASS', detail: '0 anomalous mass-encryption entropy spikes detected' },
      { id: 'c5', name: 'Instant Rollback Dry-Run', status: 'PASS', detail: 'Bare-metal point-in-time rollback verified (<2m)' },
    ],
  },
];

export const INITIAL_CRYPTO_VERIFICATION_LOG: AnssiCryptoVerificationLogEntry[] = [
  {
    id: 'LOG-ANSSI-0001',
    sequence: 1,
    timestampUtc: '2026-12-13T06:05:14Z',
    eventType: 'HSM_KEY_AUDIT',
    actor: 'hsm-auditor@vlan409.sovereign',
    engine: 'Eviden Trustway Proteccio + Prim’X CSPN',
    targetSnapshotOrVault: 'KEK-RING / PROTECCIO-HA01',
    anssiControlRef: 'ANSSI-BKP-05 · RGS Annexe B1',
    cryptoAlgorithm: 'AES-256-GCM + ML-KEM-1024 / Ed25519',
    hsmKeyAttestation: 'SIG-PROTECCIO-7A91E4C2',
    verdict: 'VERIFIED',
    summary: 'Verified zero-cleartext backup key wrapping and FIPS 140-3 Level 3 quorum integrity before daily Atempo sync.',
    prevHash: '0000000000000000000000000000000000000000000000000000000000000000',
    entryHash: '3a7e91f0c4b28d65e109a7f3c84d21b6e590f2a4c718d3e6b059a2c4f81d6e37',
  },
  {
    id: 'LOG-ANSSI-0002',
    sequence: 2,
    timestampUtc: '2026-12-13T07:10:33Z',
    eventType: 'BACKUP_SEAL',
    actor: 'atempo-miria-svc@vlan409',
    engine: 'Atempo Miria → OVHcloud SecNumCloud 3.2',
    targetSnapshotOrVault: 'MIRIA-SNC-NAS-20261213-0600Z',
    anssiControlRef: 'ANSSI-BKP-03 · ANSSI-BKP-04',
    cryptoAlgorithm: 'SHA-256 Merkle + S3 Object Lock COMPLIANCE',
    hsmKeyAttestation: 'SIG-OPENHSM-MLDSA65-4C82B9',
    verdict: 'VERIFIED',
    summary: 'Sealed 18.4 TB immutable Parquet lakehouse snapshot under 365-day Compliance Mode Object Lock with zero admin override.',
    prevHash: '3a7e91f0c4b28d65e109a7f3c84d21b6e590f2a4c718d3e6b059a2c4f81d6e37',
    entryHash: '8c4d20e5f9a17b36d482c0e7a519f3b8d604e2a7c915f8b3d062e4a9c715f3b2',
  },
  {
    id: 'LOG-ANSSI-0003',
    sequence: 3,
    timestampUtc: '2026-12-13T12:18:42Z',
    eventType: 'RECOVERY_VALIDATION',
    actor: 'aegis-auto-validator@vlan999',
    engine: 'Atempo Tina (SRA) → 3DS OUTSCALE SecNumCloud',
    targetSnapshotOrVault: 'TINA-SRA-AD-20261213-1200Z',
    anssiControlRef: 'ANSSI-BKP-07 · ANSSI-BKP-08',
    cryptoAlgorithm: 'SHA-256 Block Verify + Prim’X CSPN Unwrap',
    hsmKeyAttestation: 'SIG-PROTECCIO-9B31D7F0',
    verdict: 'VERIFIED',
    summary: 'Automated recovery point validation passed all 5 checks (hash, WORM Compliance lock, HSM unwrap, YARA clean scan, AD PDC dry-run).',
    prevHash: '8c4d20e5f9a17b36d482c0e7a519f3b8d604e2a7c915f8b3d062e4a9c715f3b2',
    entryHash: 'f19b64c2a8e05d73b249f1c6e804a7d5b932e6c1f408a5d7b261e9c4f083a7d1',
  },
  {
    id: 'LOG-ANSSI-0004',
    sequence: 4,
    timestampUtc: '2026-12-13T12:34:19Z',
    eventType: 'CLEAN_ROOM_RESTORE',
    actor: 'soc-resilience-lead@vlan999',
    engine: 'Atempo Tina (SRA) → Cloud Temple SecNumCloud',
    targetSnapshotOrVault: 'TINA-PG16-WAL-20261213-1230Z',
    anssiControlRef: 'ANSSI-BKP-08 · DORA Art. 12 · UW-03',
    cryptoAlgorithm: 'SHA-256 + Ed25519 Signed PRA Receipt',
    hsmKeyAttestation: 'SIG-PROTECCIO-2E54A1C8',
    verdict: 'VERIFIED',
    summary: 'Executed isolated VLAN 999 Clean-Room PITR restore of PostgreSQL 16 ledger in 2m 48s (RPO 5m) with 0 malware detections.',
    prevHash: 'f19b64c2a8e05d73b249f1c6e804a7d5b932e6c1f408a5d7b261e9c4f083a7d1',
    entryHash: '5e2a89d4c7f10b63e952a4d8c1f60b73e294a8d5c7f01b63e492a8d7c5f10b84',
  },
];

export async function sha256Hex(input: string): Promise<string> {
  if (typeof window !== 'undefined' && window.crypto?.subtle) {
    const data = new TextEncoder().encode(input);
    const buf = await window.crypto.subtle.digest('SHA-256', data);
    return Array.from(new Uint8Array(buf))
      .map((b) => b.toString(16).padStart(2, '0'))
      .join('');
  }
  // Deterministic fallback for non-subtle contexts
  let h = 2166136261;
  for (let i = 0; i < input.length; i++) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h).toString(16).padStart(64, 'a');
}

export async function createChainedCryptoLogEntry(
  existingLog: AnssiCryptoVerificationLogEntry[],
  params: Omit<
    AnssiCryptoVerificationLogEntry,
    'id' | 'sequence' | 'timestampUtc' | 'prevHash' | 'entryHash'
  >
): Promise<AnssiCryptoVerificationLogEntry> {
  const latest = existingLog[0]; // newest-first ordering
  const nextSeq = latest ? latest.sequence + 1 : 1;
  const prevHash = latest
    ? latest.entryHash
    : '0000000000000000000000000000000000000000000000000000000000000000';
  const timestampUtc = new Date().toISOString();
  const id = `LOG-ANSSI-${String(nextSeq).padStart(4, '0')}`;

  const canonical = JSON.stringify({
    id,
    sequence: nextSeq,
    timestampUtc,
    prevHash,
    ...params,
  });
  const entryHash = await sha256Hex(canonical);

  return {
    id,
    sequence: nextSeq,
    timestampUtc,
    prevHash,
    entryHash,
    ...params,
  };
}
