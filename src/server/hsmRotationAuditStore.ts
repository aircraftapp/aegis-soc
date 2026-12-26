import crypto from 'crypto';

export type ServerHsmVendor = 'THALES_LUNA_HSM7' | 'NITROKEY_NETHSM';
export type ServerHsmHashAlgorithm = 'SHA-256' | 'SHA-512';
export type ServerHsmAuditEventType =
  | 'AUTO_KEY_ROTATION'
  | 'MANUAL_KEY_ROTATION'
  | 'ENCRYPTED_BACKUP_EXPORT'
  | 'SLOT_ZEROIZATION';
export type ServerHsmCipherMechanism =
  | 'CKM_ML_KEM_KEY_PAIR_GEN'
  | 'CKM_ML_DSA_KEY_PAIR_GEN'
  | 'CKM_AES_KEY_WRAP_KWP'
  | 'CKM_SLH_DSA_KEY_PAIR_GEN';

export interface ServerHsmAuditEntry {
  auditId: string;
  timestampUtc: string;
  eventType: ServerHsmAuditEventType;
  nodeId: string;
  hostname: string;
  vendor: ServerHsmVendor;
  vendorDisplay: string;
  partitionLabel: string;
  slotId: string;
  mechanism: ServerHsmCipherMechanism;
  previousEpoch: number;
  newEpoch: number;
  previousFingerprint: string;
  newFingerprint: string;
  triggerSource: string;
  quorumWitness: string;
  zeroizedRetiredSlot: boolean;
  latencyMs: number;
  sha256Proof: string;
  sha512Proof: string;
  chainPrevHash: string;
  chainPrevSha512: string;
  cliCommand: string;
  status: 'VERIFIED' | 'ATTESTED' | 'ARCHIVED';
  summary: string;
}

export interface ServerHsmAuditEntryCheck {
  auditId: string;
  algorithm: ServerHsmHashAlgorithm;
  recomputedDigest: string;
  digestMatches: boolean;
  chainLinkMatches: boolean;
  valid: boolean;
}

export interface ServerHsmAuditVerificationReport {
  algorithm: ServerHsmHashAlgorithm;
  verifiedAtUtc: string;
  totalEntries: number;
  verifiedCount: number;
  tamperedCount: number;
  chainIntact: boolean;
  latencyMs: number;
  verifiedBy: 'SERVER_NODE_CRYPTO';
  byAuditId: Record<string, ServerHsmAuditEntryCheck>;
}

export const SERVER_GENESIS_SHA256 = '0'.repeat(64);
export const SERVER_GENESIS_SHA512 = '0'.repeat(128);

const ALLOWED_VENDORS = new Set<ServerHsmVendor>(['THALES_LUNA_HSM7', 'NITROKEY_NETHSM']);
const ALLOWED_EVENTS = new Set<ServerHsmAuditEventType>([
  'AUTO_KEY_ROTATION',
  'MANUAL_KEY_ROTATION',
  'ENCRYPTED_BACKUP_EXPORT',
  'SLOT_ZEROIZATION',
]);
const ALLOWED_MECHANISMS = new Set<ServerHsmCipherMechanism>([
  'CKM_ML_KEM_KEY_PAIR_GEN',
  'CKM_ML_DSA_KEY_PAIR_GEN',
  'CKM_AES_KEY_WRAP_KWP',
  'CKM_SLH_DSA_KEY_PAIR_GEN',
]);
const ALLOWED_STATUSES = new Set(['VERIFIED', 'ATTESTED', 'ARCHIVED']);

function canonicalAuditString(
  entry: Omit<
    ServerHsmAuditEntry,
    'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
  >,
  prevHash: string
): string {
  return [
    entry.auditId,
    entry.timestampUtc,
    entry.eventType,
    entry.nodeId,
    entry.vendor,
    entry.partitionLabel,
    entry.slotId,
    entry.mechanism,
    String(entry.previousEpoch),
    String(entry.newEpoch),
    entry.previousFingerprint,
    entry.newFingerprint,
    entry.quorumWitness,
    String(entry.zeroizedRetiredSlot),
    prevHash,
  ].join('|');
}

export function computeServerAuditDigest(
  entry: Omit<
    ServerHsmAuditEntry,
    'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
  >,
  prevHash: string,
  algorithm: ServerHsmHashAlgorithm
): string {
  const hashName = algorithm === 'SHA-512' ? 'sha512' : 'sha256';
  return crypto
    .createHash(hashName)
    .update(canonicalAuditString(entry, prevHash), 'utf8')
    .digest('hex');
}

const SEED_CORE_ENTRIES: Array<
  Omit<
    ServerHsmAuditEntry,
    'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
  >
> = [
  {
    auditId: 'HSM-AUD-2026-9039',
    timestampUtc: '2026-12-25T14:00:00Z',
    eventType: 'ENCRYPTED_BACKUP_EXPORT',
    nodeId: 'CLUSTER-ALL',
    hostname: 'hybrid-quorum.aegiscore.sec',
    vendor: 'THALES_LUNA_HSM7',
    vendorDisplay: 'Hybrid Luna-7 + NetHSM',
    partitionLabel: 'ALL_6_PARTITIONS',
    slotId: '0x0001..0x0103',
    mechanism: 'CKM_AES_KEY_WRAP_KWP',
    previousEpoch: 18,
    newEpoch: 18,
    previousFingerprint: 'sha256:snapshot-pre-export',
    newFingerprint: 'sha256:6b21a9e40d8c...f471e905',
    triggerSource: 'Scheduled Sovereign Cold Escrow',
    quorumWitness: '3-of-5 Dual-Vendor Quorum',
    zeroizedRetiredSlot: false,
    latencyMs: 285,
    cliCommand:
      'lunacm -c "partition backup -all" && nitropy nethsm backup --encrypted-wrap aes256-gcm',
    status: 'ARCHIVED',
    summary:
      'Full 6-partition AES-256-GCM + Shamir 3-of-5 wrapped backup package exported to cold vault.',
  },
  {
    auditId: 'HSM-AUD-2026-9040',
    timestampUtc: '2026-12-25T16:12:04Z',
    eventType: 'MANUAL_KEY_ROTATION',
    nodeId: 'LUNA7-PAR-01',
    hostname: 'luna7-eu-par01.aegiscore.sec',
    vendor: 'THALES_LUNA_HSM7',
    vendorDisplay: 'Thales Luna HSM-7',
    partitionLabel: 'LUNA_PQC_ROOT_PAR01',
    slotId: '0x0001',
    mechanism: 'CKM_ML_KEM_KEY_PAIR_GEN',
    previousEpoch: 17,
    newEpoch: 18,
    previousFingerprint: 'sha256:44e701bc9a3f...88d1f02a',
    newFingerprint: 'sha256:9f41e8c2a01b...48d7e19c',
    triggerSource: 'Crypto Officer PED Ceremony',
    quorumWitness: '3-of-5 Thales PED',
    zeroizedRetiredSlot: true,
    latencyMs: 164,
    cliCommand:
      'lunacm -c "partition keygen -slot 0x0001 -mech CKM_ML_KEM_KEY_PAIR_GEN -epoch 18"',
    status: 'ATTESTED',
    summary:
      'Root ML-KEM-1024 KEK promoted to epoch v18 and replicated across EU-HYBRID-HA01.',
  },
  {
    auditId: 'HSM-AUD-2026-9041',
    timestampUtc: '2026-12-25T16:45:31Z',
    eventType: 'AUTO_KEY_ROTATION',
    nodeId: 'LUNA7-NYC-03',
    hostname: 'luna7-us-nyc03.aegiscore.sec',
    vendor: 'THALES_LUNA_HSM7',
    vendorDisplay: 'Thales Luna HSM-7',
    partitionLabel: 'LUNA_FED_KWP_NYC03',
    slotId: '0x0003',
    mechanism: 'CKM_AES_KEY_WRAP_KWP',
    previousEpoch: 21,
    newEpoch: 22,
    previousFingerprint: 'sha256:88c219a0fe14...13a9b774',
    newFingerprint: 'sha256:1a7f3309d4c0...72b5e811',
    triggerSource: 'Auto-Rotation Daemon (Scheduled)',
    quorumWitness: '3-of-5 Thales PED',
    zeroizedRetiredSlot: true,
    latencyMs: 118,
    cliCommand:
      'lunacm -c "partition rotate -slot 0x0003 -label KWP-AES256-TUNNEL-EDGE -epoch 22 -zeroize-prev"',
    status: 'ATTESTED',
    summary:
      'Zero-downtime Luna HSM-7 partition key rotation attested across US-TRANSAT-HA02.',
  },
  {
    auditId: 'HSM-AUD-2026-9042',
    timestampUtc: '2026-12-25T16:58:10Z',
    eventType: 'AUTO_KEY_ROTATION',
    nodeId: 'NETHSM-AMS-05',
    hostname: 'nethsm-nl-ams05.aegiscore.sec',
    vendor: 'NITROKEY_NETHSM',
    vendorDisplay: 'Nitrokey NetHSM',
    partitionLabel: 'NETHSM_WG_EDGE_AMS05',
    slotId: '0x0102',
    mechanism: 'CKM_AES_KEY_WRAP_KWP',
    previousEpoch: 18,
    newEpoch: 19,
    previousFingerprint: 'sha256:0a84d2c155be...c910a442',
    newFingerprint: 'sha256:7e19c3b884fa...e652a709',
    triggerSource: 'Auto-Rotation Daemon (TTL Threshold)',
    quorumWitness: '3-of-5 Shamir M-of-N',
    zeroizedRetiredSlot: true,
    latencyMs: 142,
    cliCommand:
      'nitropy nethsm key-generate --namespace NETHSM_WG_EDGE_AMS05 --mechanism AES256-KWP --epoch 19',
    status: 'VERIFIED',
    summary:
      'Automated WireGuard session KWP epoch rotation completed with retired slot zeroization.',
  },
];

let auditLedgerNewestFirst: ServerHsmAuditEntry[] = [];
let initialized = false;

function initLedgerIfNeeded() {
  if (initialized) return;
  initialized = true;
  let prev256 = SERVER_GENESIS_SHA256;
  let prev512 = SERVER_GENESIS_SHA512;
  const sealedChronological: ServerHsmAuditEntry[] = [];

  for (const core of SEED_CORE_ENTRIES) {
    const sha256Proof = computeServerAuditDigest(core, prev256, 'SHA-256');
    const sha512Proof = computeServerAuditDigest(core, prev512, 'SHA-512');
    sealedChronological.push({
      ...core,
      chainPrevHash: prev256,
      chainPrevSha512: prev512,
      sha256Proof,
      sha512Proof,
    });
    prev256 = sha256Proof;
    prev512 = sha512Proof;
  }

  auditLedgerNewestFirst = sealedChronological.reverse();
}

export function verifyHsmAuditEntriesOnServer(
  algorithm: ServerHsmHashAlgorithm = 'SHA-512',
  customEntries?: ServerHsmAuditEntry[]
): ServerHsmAuditVerificationReport {
  initLedgerIfNeeded();
  const startedAt = Date.now();
  const list = Array.isArray(customEntries) && customEntries.length > 0
    ? customEntries
    : auditLedgerNewestFirst;

  const chronological = [...list].reverse();
  const is512 = algorithm === 'SHA-512';
  let expectedPrev = is512 ? SERVER_GENESIS_SHA512 : SERVER_GENESIS_SHA256;
  let verifiedCount = 0;
  let tamperedCount = 0;
  const byAuditId: Record<string, ServerHsmAuditEntryCheck> = {};

  for (const entry of chronological) {
    const storedPrev = is512
      ? entry.chainPrevSha512 || SERVER_GENESIS_SHA512
      : entry.chainPrevHash || SERVER_GENESIS_SHA256;
    const storedDigest = is512 ? entry.sha512Proof : entry.sha256Proof;
    const chainLinkMatches = storedPrev === expectedPrev;
    const {
      sha256Proof: _p256,
      sha512Proof: _p512,
      chainPrevHash: _c256,
      chainPrevSha512: _c512,
      ...core
    } = entry;
    const recomputedDigest = computeServerAuditDigest(core, storedPrev, algorithm);
    const digestMatches = recomputedDigest === storedDigest;
    const valid = digestMatches && chainLinkMatches;

    if (valid) verifiedCount += 1;
    else tamperedCount += 1;

    byAuditId[entry.auditId] = {
      auditId: entry.auditId,
      algorithm,
      recomputedDigest,
      digestMatches,
      chainLinkMatches,
      valid,
    };

    expectedPrev = storedDigest || '';
  }

  return {
    algorithm,
    verifiedAtUtc: new Date().toISOString(),
    totalEntries: list.length,
    verifiedCount,
    tamperedCount,
    chainIntact: tamperedCount === 0 && list.length > 0,
    latencyMs: Math.max(1, Date.now() - startedAt),
    verifiedBy: 'SERVER_NODE_CRYPTO',
    byAuditId,
  };
}

export function getHsmAuditLedgerState(algorithm: ServerHsmHashAlgorithm = 'SHA-256') {
  initLedgerIfNeeded();
  return {
    entries: auditLedgerNewestFirst.slice(0, 60),
    verificationSha256: verifyHsmAuditEntriesOnServer('SHA-256'),
    verificationSha512: verifyHsmAuditEntriesOnServer('SHA-512'),
    activeVerification: verifyHsmAuditEntriesOnServer(algorithm),
    serverTimestamp: new Date().toISOString(),
  };
}

export function appendHsmAuditEntryOnServer(input: Record<string, unknown>): {
  entry?: ServerHsmAuditEntry;
  error?: string;
} {
  initLedgerIfNeeded();

  const vendor = String(input.vendor || '') as ServerHsmVendor;
  if (!ALLOWED_VENDORS.has(vendor)) {
    return { error: 'Invalid HSM vendor (expected THALES_LUNA_HSM7 or NITROKEY_NETHSM).' };
  }

  const eventType = String(input.eventType || '') as ServerHsmAuditEventType;
  if (!ALLOWED_EVENTS.has(eventType)) {
    return { error: 'Invalid HSM audit eventType.' };
  }

  const mechanism = String(input.mechanism || 'CKM_ML_KEM_KEY_PAIR_GEN') as ServerHsmCipherMechanism;
  if (!ALLOWED_MECHANISMS.has(mechanism)) {
    return { error: 'Invalid cryptographic mechanism.' };
  }

  const statusRaw = String(input.status || 'VERIFIED');
  const status = (ALLOWED_STATUSES.has(statusRaw) ? statusRaw : 'VERIFIED') as
    | 'VERIFIED'
    | 'ATTESTED'
    | 'ARCHIVED';

  const partitionLabel = String(input.partitionLabel || '').trim().slice(0, 80);
  if (!partitionLabel) {
    return { error: 'partitionLabel is required.' };
  }

  const auditId =
    String(input.auditId || '').trim().slice(0, 48) ||
    `HSM-AUD-${new Date().getUTCFullYear()}-${Math.floor(1000 + Math.random() * 9000)}`;

  const core: Omit<
    ServerHsmAuditEntry,
    'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
  > = {
    auditId,
    timestampUtc: String(input.timestampUtc || new Date().toISOString()).slice(0, 40),
    eventType,
    nodeId: String(input.nodeId || 'HSM-NODE').trim().slice(0, 48),
    hostname: String(input.hostname || 'hsm.aegiscore.sec').trim().slice(0, 96),
    vendor,
    vendorDisplay: String(
      input.vendorDisplay || (vendor === 'THALES_LUNA_HSM7' ? 'Thales Luna HSM-7' : 'Nitrokey NetHSM')
    ).slice(0, 64),
    partitionLabel,
    slotId: String(input.slotId || '0x0001').trim().slice(0, 32),
    mechanism,
    previousEpoch: Math.max(0, Math.round(Number(input.previousEpoch ?? 0))),
    newEpoch: Math.max(0, Math.round(Number(input.newEpoch ?? 1))),
    previousFingerprint: String(input.previousFingerprint || 'sha256:genesis').slice(0, 96),
    newFingerprint: String(input.newFingerprint || 'sha256:rotated').slice(0, 96),
    triggerSource: String(input.triggerSource || 'Automated HSM Policy').slice(0, 96),
    quorumWitness: String(input.quorumWitness || '3-of-5 Quorum').slice(0, 64),
    zeroizedRetiredSlot: Boolean(input.zeroizedRetiredSlot),
    latencyMs: Math.max(1, Math.min(30000, Math.round(Number(input.latencyMs ?? 120)))),
    cliCommand: String(input.cliCommand || '').slice(0, 240),
    status,
    summary: String(input.summary || 'HSM key partition event recorded.').slice(0, 260),
  };

  const head = auditLedgerNewestFirst[0];
  const prev256 = head?.sha256Proof ?? SERVER_GENESIS_SHA256;
  const prev512 = head?.sha512Proof ?? SERVER_GENESIS_SHA512;

  const sha256Proof = computeServerAuditDigest(core, prev256, 'SHA-256');
  const sha512Proof = computeServerAuditDigest(core, prev512, 'SHA-512');

  const sealedEntry: ServerHsmAuditEntry = {
    ...core,
    chainPrevHash: prev256,
    chainPrevSha512: prev512,
    sha256Proof,
    sha512Proof,
  };

  auditLedgerNewestFirst = [sealedEntry, ...auditLedgerNewestFirst].slice(0, 80);
  return { entry: sealedEntry };
}
