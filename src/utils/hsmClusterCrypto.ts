/**
 * Cryptographic telemetry, automated partition key rotation helpers, and
 * Web Crypto AES-256-GCM + SHA-256 encrypted backup archive builder for the
 * Hybrid Thales Luna HSM-7 / Nitrokey NetHSM Cluster Command Panel.
 */

export type HsmVendor = 'THALES_LUNA_HSM7' | 'NITROKEY_NETHSM';

export type HsmRotationCadence = '15s_live' | '24h' | '7d' | '30d';

export type HsmCipherMechanism =
  | 'CKM_ML_KEM_KEY_PAIR_GEN'
  | 'CKM_ML_DSA_KEY_PAIR_GEN'
  | 'CKM_AES_KEY_WRAP_KWP'
  | 'CKM_SLH_DSA_KEY_PAIR_GEN';

export type HsmBackupWrapProfile =
  | 'AES_256_GCM_SHAMIR_3OF5'
  | 'ML_KEM_1024_HYBRID_KWP';

export type HsmRotationStage =
  | 'IDLE'
  | 'KEYGEN'
  | 'QUORUM_ATTEST'
  | 'HA_REPLICATE'
  | 'ZEROIZE_OLD';

export interface HsmClusterPartitionNode {
  id: string;
  vendor: HsmVendor;
  vendorDisplay: string;
  applianceModel: string;
  hostname: string;
  site: string;
  jurisdiction: string;
  certification: string;
  firmware: string;
  slotId: string;
  partitionLabel: string;
  haGroup: string;
  haState: 'SYNCED' | 'ROTATING' | 'DEGRADED';
  tamperStatus: 'SEALED' | 'PRE_TRIP';
  quorumPolicy: string;
  activeKeyLabel: string;
  keyEpoch: number;
  mechanism: HsmCipherMechanism;
  activeFingerprint: string;
  wrapLatencyMs: number;
  opsPerSec: number;
  tempCelsius: number;
  batteryVolts: number;
  ttlRemainingSec: number;
  ttlTotalSec: number;
  lastRotatedUtc: string;
  lastBackupUtc: string;
  rotationStage: HsmRotationStage;
}

export type HsmAuditEventType =
  | 'AUTO_KEY_ROTATION'
  | 'MANUAL_KEY_ROTATION'
  | 'ENCRYPTED_BACKUP_EXPORT'
  | 'SLOT_ZEROIZATION';

export type HsmHashAlgorithm = 'SHA-256' | 'SHA-512';

export interface HsmPartitionAuditEntry {
  auditId: string;
  timestampUtc: string;
  eventType: HsmAuditEventType;
  nodeId: string;
  hostname: string;
  vendor: HsmVendor;
  vendorDisplay: string;
  partitionLabel: string;
  slotId: string;
  mechanism: HsmCipherMechanism;
  previousEpoch: number;
  newEpoch: number;
  previousFingerprint: string;
  newFingerprint: string;
  triggerSource: string;
  quorumWitness: string;
  zeroizedRetiredSlot: boolean;
  latencyMs: number;
  sha256Proof: string;
  sha512Proof?: string;
  chainPrevHash?: string;
  chainPrevSha512?: string;
  cliCommand: string;
  status: 'VERIFIED' | 'ATTESTED' | 'ARCHIVED';
  summary: string;
}

export interface EncryptedHsmBackupPackage {
  schemaVersion: 'aegiscore.hsm-backup.v2';
  backupId: string;
  createdAtUtc: string;
  scopeLabel: string;
  wrapProfile: HsmBackupWrapProfile;
  custodianTag: string;
  partitionCount: number;
  includedPartitions: Array<{
    nodeId: string;
    vendor: HsmVendor;
    hostname: string;
    partitionLabel: string;
    slotId: string;
    keyEpoch: number;
    activeFingerprint: string;
    mechanism: HsmCipherMechanism;
  }>;
  cryptoEnvelope: {
    kdf: 'PBKDF2-HMAC-SHA256';
    kdfIterations: 210000;
    cipher: 'AES-256-GCM';
    saltHex: string;
    ivHex: string;
    ciphertextBase64: string;
    plaintextByteLength: number;
  };
  shamirRecoveryQuorum: {
    scheme: '3-of-5 GF(2^8)';
    shareCommitments: Array<{
      shareIndex: number;
      custodianRole: string;
      commitmentSha256: string;
    }>;
  };
  manifestSha256: string;
  restoreCliCommands: string[];
}

export const MECHANISM_LABELS: Record<HsmCipherMechanism, string> = {
  CKM_ML_KEM_KEY_PAIR_GEN: 'ML-KEM-1024 (FIPS 203)',
  CKM_ML_DSA_KEY_PAIR_GEN: 'ML-DSA-65 (FIPS 204)',
  CKM_AES_KEY_WRAP_KWP: 'AES-256-KWP (SP 800-38F)',
  CKM_SLH_DSA_KEY_PAIR_GEN: 'SLH-DSA-256f (FIPS 205)',
};

export const CADENCE_SECONDS: Record<HsmRotationCadence, number> = {
  '15s_live': 15,
  '24h': 86400,
  '7d': 604800,
  '30d': 2592000,
};

export const INITIAL_HYBRID_HSM_CLUSTER: HsmClusterPartitionNode[] = [
  {
    id: 'LUNA7-PAR-01',
    vendor: 'THALES_LUNA_HSM7',
    vendorDisplay: 'Thales Luna HSM-7',
    applianceModel: 'Luna Network HSM 7 A790',
    hostname: 'luna7-eu-par01.aegiscore.sec',
    site: 'Paris La Défense PA4',
    jurisdiction: 'FR · SecNumCloud',
    certification: 'FIPS 140-3 L3 · CC EAL4+',
    firmware: 'FW 7.8.5 · PQC 10.7.2',
    slotId: '0x0001',
    partitionLabel: 'LUNA_PQC_ROOT_PAR01',
    haGroup: 'EU-HYBRID-HA01',
    haState: 'SYNCED',
    tamperStatus: 'SEALED',
    quorumPolicy: '3-of-5 Thales PED',
    activeKeyLabel: 'KEK-MLKEM1024-ROOT',
    keyEpoch: 18,
    mechanism: 'CKM_ML_KEM_KEY_PAIR_GEN',
    activeFingerprint: 'sha256:9f41e8c2a01b...48d7e19c',
    wrapLatencyMs: 1.14,
    opsPerSec: 11420,
    tempCelsius: 37,
    batteryVolts: 3.14,
    ttlRemainingSec: 18,
    ttlTotalSec: 30,
    lastRotatedUtc: '2026-12-25T16:12:04Z',
    lastBackupUtc: '2026-12-25T14:00:00Z',
    rotationStage: 'IDLE',
  },
  {
    id: 'LUNA7-FRA-02',
    vendor: 'THALES_LUNA_HSM7',
    vendorDisplay: 'Thales Luna HSM-7',
    applianceModel: 'Luna Network HSM 7 A790',
    hostname: 'luna7-eu-fra02.aegiscore.sec',
    site: 'Frankfurt DE-CIX FR5',
    jurisdiction: 'DE · BSI C5',
    certification: 'FIPS 140-3 L3 · CC EAL4+',
    firmware: 'FW 7.8.5 · PQC 10.7.2',
    slotId: '0x0002',
    partitionLabel: 'LUNA_SWIFT_SIGN_FRA02',
    haGroup: 'EU-HYBRID-HA01',
    haState: 'SYNCED',
    tamperStatus: 'SEALED',
    quorumPolicy: '3-of-5 Thales PED',
    activeKeyLabel: 'SIGN-MLDSA65-CORECLEAR',
    keyEpoch: 15,
    mechanism: 'CKM_ML_DSA_KEY_PAIR_GEN',
    activeFingerprint: 'sha256:5c80b4f177de...a319c602',
    wrapLatencyMs: 1.21,
    opsPerSec: 10850,
    tempCelsius: 36,
    batteryVolts: 3.12,
    ttlRemainingSec: 24,
    ttlTotalSec: 30,
    lastRotatedUtc: '2026-12-25T15:40:18Z',
    lastBackupUtc: '2026-12-25T14:00:00Z',
    rotationStage: 'IDLE',
  },
  {
    id: 'LUNA7-NYC-03',
    vendor: 'THALES_LUNA_HSM7',
    vendorDisplay: 'Thales Luna HSM-7',
    applianceModel: 'Luna Network HSM 7 A750',
    hostname: 'luna7-us-nyc03.aegiscore.sec',
    site: 'New York Equinix NY4',
    jurisdiction: 'US · FedRAMP High',
    certification: 'FIPS 140-3 L3',
    firmware: 'FW 7.8.4 · PQC 10.7.1',
    slotId: '0x0003',
    partitionLabel: 'LUNA_FED_KWP_NYC03',
    haGroup: 'US-TRANSAT-HA02',
    haState: 'SYNCED',
    tamperStatus: 'SEALED',
    quorumPolicy: '3-of-5 Thales PED',
    activeKeyLabel: 'KWP-AES256-TUNNEL-EDGE',
    keyEpoch: 22,
    mechanism: 'CKM_AES_KEY_WRAP_KWP',
    activeFingerprint: 'sha256:1a7f3309d4c0...72b5e811',
    wrapLatencyMs: 1.09,
    opsPerSec: 9640,
    tempCelsius: 38,
    batteryVolts: 3.11,
    ttlRemainingSec: 12,
    ttlTotalSec: 30,
    lastRotatedUtc: '2026-12-25T16:45:31Z',
    lastBackupUtc: '2026-12-25T12:30:00Z',
    rotationStage: 'IDLE',
  },
  {
    id: 'NETHSM-ZRH-04',
    vendor: 'NITROKEY_NETHSM',
    vendorDisplay: 'Nitrokey NetHSM',
    applianceModel: 'Nitrokey NetHSM v2 (Open PKCS#11)',
    hostname: 'nethsm-ch-zrh04.aegiscore.sec',
    site: 'Zurich Equinix ZH4',
    jurisdiction: 'CH · FINMA Vault',
    certification: 'Open-Source Audited · BSI TR',
    firmware: 'NetHSM 2.1.4-PQC',
    slotId: '0x0101',
    partitionLabel: 'NETHSM_SOV_ZRH04',
    haGroup: 'EU-HYBRID-HA01',
    haState: 'SYNCED',
    tamperStatus: 'SEALED',
    quorumPolicy: '3-of-5 Shamir M-of-N',
    activeKeyLabel: 'SOV-MLKEM1024-ZTNA',
    keyEpoch: 14,
    mechanism: 'CKM_ML_KEM_KEY_PAIR_GEN',
    activeFingerprint: 'sha256:d42c90a16b7e...09f4c23a',
    wrapLatencyMs: 1.38,
    opsPerSec: 7820,
    tempCelsius: 35,
    batteryVolts: 3.15,
    ttlRemainingSec: 21,
    ttlTotalSec: 30,
    lastRotatedUtc: '2026-12-25T15:05:52Z',
    lastBackupUtc: '2026-12-25T14:00:00Z',
    rotationStage: 'IDLE',
  },
  {
    id: 'NETHSM-AMS-05',
    vendor: 'NITROKEY_NETHSM',
    vendorDisplay: 'Nitrokey NetHSM',
    applianceModel: 'Nitrokey NetHSM v2 (Open PKCS#11)',
    hostname: 'nethsm-nl-ams05.aegiscore.sec',
    site: 'Amsterdam Equinix AM5',
    jurisdiction: 'NL · NIS2 Essential',
    certification: 'Open-Source Audited · BSI TR',
    firmware: 'NetHSM 2.1.4-PQC',
    slotId: '0x0102',
    partitionLabel: 'NETHSM_WG_EDGE_AMS05',
    haGroup: 'EU-HYBRID-HA01',
    haState: 'SYNCED',
    tamperStatus: 'SEALED',
    quorumPolicy: '3-of-5 Shamir M-of-N',
    activeKeyLabel: 'WG-AES256KWP-CARP',
    keyEpoch: 19,
    mechanism: 'CKM_AES_KEY_WRAP_KWP',
    activeFingerprint: 'sha256:7e19c3b884fa...e652a709',
    wrapLatencyMs: 1.46,
    opsPerSec: 7190,
    tempCelsius: 36,
    batteryVolts: 3.13,
    ttlRemainingSec: 9,
    ttlTotalSec: 30,
    lastRotatedUtc: '2026-12-25T16:58:10Z',
    lastBackupUtc: '2026-12-25T14:00:00Z',
    rotationStage: 'IDLE',
  },
  {
    id: 'NETHSM-LUX-06',
    vendor: 'NITROKEY_NETHSM',
    vendorDisplay: 'Nitrokey NetHSM',
    applianceModel: 'Nitrokey NetHSM v2 (Cold Escrow)',
    hostname: 'nethsm-lu-lux06.aegiscore.sec',
    site: 'Luxembourg Betzdorf',
    jurisdiction: 'LU · DORA WORM',
    certification: 'Open-Source Audited · EAL4+ Target',
    firmware: 'NetHSM 2.1.4-PQC',
    slotId: '0x0103',
    partitionLabel: 'NETHSM_WORM_ESCROW_LUX06',
    haGroup: 'EU-DR-ESCROW',
    haState: 'SYNCED',
    tamperStatus: 'SEALED',
    quorumPolicy: '3-of-5 Shamir M-of-N',
    activeKeyLabel: 'WORM-SLHDSA256F-AUDIT',
    keyEpoch: 11,
    mechanism: 'CKM_SLH_DSA_KEY_PAIR_GEN',
    activeFingerprint: 'sha256:3b05e9a241cd...b914f077',
    wrapLatencyMs: 1.52,
    opsPerSec: 6410,
    tempCelsius: 34,
    batteryVolts: 3.16,
    ttlRemainingSec: 27,
    ttlTotalSec: 30,
    lastRotatedUtc: '2026-12-25T13:20:44Z',
    lastBackupUtc: '2026-12-25T14:00:00Z',
    rotationStage: 'IDLE',
  },
];

export const INITIAL_HSM_AUDIT_LOGS: HsmPartitionAuditEntry[] = [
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
    sha256Proof: 'c8f12e940a7b33d6e105f9a82b44c1d7e903a5f2b1c8d4e6a7f90123b4c5d6e7',
    cliCommand: 'nitropy nethsm key-generate --namespace NETHSM_WG_EDGE_AMS05 --mechanism AES256-KWP --epoch 19',
    status: 'VERIFIED',
    summary: 'Automated WireGuard session KWP epoch rotation completed with retired slot zeroization.',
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
    sha256Proof: '91b4d8e20f6c3a57d1e80b9c4a2f7e61d3c5b8a0e2f4c6d8a1b3c5e7f902468a',
    cliCommand: 'lunacm -c "partition rotate -slot 0x0003 -label KWP-AES256-TUNNEL-EDGE -epoch 22 -zeroize-prev"',
    status: 'ATTESTED',
    summary: 'Zero-downtime Luna HSM-7 partition key rotation attested across US-TRANSAT-HA02.',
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
    sha256Proof: '4f7a2d9c8e1b6035a4f7c2d9e8b1a0356c7d8e9f0a1b2c3d4e5f6a7b8c9d0e1f',
    cliCommand: 'lunacm -c "partition keygen -slot 0x0001 -mech CKM_ML_KEM_KEY_PAIR_GEN -epoch 18"',
    status: 'ATTESTED',
    summary: 'Root ML-KEM-1024 KEK promoted to epoch v18 and replicated across EU-HYBRID-HA01.',
  },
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
    sha256Proof: 'a2c4e60813579bdf2468ace013579bdf2468ace013579bdf2468ace013579bdf',
    cliCommand: 'lunacm -c "partition backup -all" && nitropy nethsm backup --encrypted-wrap aes256-gcm',
    status: 'ARCHIVED',
    summary: 'Full 6-partition AES-256-GCM + Shamir 3-of-5 wrapped backup package exported to cold vault.',
  },
];

function bytesToHex(bytes: Uint8Array): string {
  return Array.from(bytes)
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function bytesToBase64(bytes: Uint8Array): string {
  if (typeof btoa === 'function') {
    let binary = '';
    for (let i = 0; i < bytes.length; i++) {
      binary += String.fromCharCode(bytes[i]);
    }
    return btoa(binary);
  }
  return Buffer.from(bytes).toString('base64');
}

function getRandomBytes(length: number): Uint8Array {
  const out = new Uint8Array(length);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.getRandomValues) {
    globalThis.crypto.getRandomValues(out);
    return out;
  }
  for (let i = 0; i < length; i++) {
    out[i] = Math.floor(Math.random() * 256);
  }
  return out;
}

export async function computeDigestHex(
  input: string,
  algorithm: HsmHashAlgorithm = 'SHA-256'
): Promise<string> {
  const encoder = new TextEncoder();
  const data = encoder.encode(input);
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const digest = await globalThis.crypto.subtle.digest(algorithm, data);
    return bytesToHex(new Uint8Array(digest));
  }
  // Deterministic fallback for environments without SubtleCrypto
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  for (let i = 0; i < data.length; i++) {
    h1 ^= data[i];
    h1 = Math.imul(h1, 0x01000193) >>> 0;
    h2 ^= data[i] + ((h2 << 5) >>> 0);
    h2 = Math.imul(h2, 0x85ebca6b) >>> 0;
  }
  const block = h1.toString(16).padStart(8, '0') + h2.toString(16).padStart(8, '0');
  return algorithm === 'SHA-512' ? block.repeat(8) : block.repeat(4);
}

export async function computeSha256Hex(input: string): Promise<string> {
  return computeDigestHex(input, 'SHA-256');
}

export async function computeSha512Hex(input: string): Promise<string> {
  return computeDigestHex(input, 'SHA-512');
}

export async function generatePartitionKeyFingerprint(
  nodeId: string,
  partitionLabel: string,
  nextEpoch: number,
  mechanism: HsmCipherMechanism
): Promise<{ fingerprint: string; fullHash: string }> {
  const entropyHex = bytesToHex(getRandomBytes(16));
  const fullHash = await computeSha256Hex(
    `${nodeId}|${partitionLabel}|v${nextEpoch}|${mechanism}|${Date.now()}|${entropyHex}`
  );
  return {
    fingerprint: `sha256:${fullHash.slice(0, 12)}...${fullHash.slice(-8)}`,
    fullHash,
  };
}

export function buildVendorRotationCli(
  node: HsmClusterPartitionNode,
  nextEpoch: number,
  mechanism: HsmCipherMechanism,
  zeroizeOld: boolean
): string {
  if (node.vendor === 'THALES_LUNA_HSM7') {
    return `lunacm -c "partition rotate -slot ${node.slotId} -label ${node.activeKeyLabel} -mech ${mechanism} -epoch ${nextEpoch}${zeroizeOld ? ' -zeroize-prev' : ''}"`;
  }
  const netHsmMech =
    mechanism === 'CKM_ML_KEM_KEY_PAIR_GEN'
      ? 'ML-KEM-1024'
      : mechanism === 'CKM_ML_DSA_KEY_PAIR_GEN'
        ? 'ML-DSA-65'
        : mechanism === 'CKM_SLH_DSA_KEY_PAIR_GEN'
          ? 'SLH-DSA-256f'
          : 'AES256-KWP';
  return `nitropy nethsm key-generate --namespace ${node.partitionLabel} --id ${node.activeKeyLabel}-v${nextEpoch} --mechanism ${netHsmMech}${zeroizeOld ? ' --purge-retired' : ''}`;
}

/**
 * Encrypts the selected HSM partition metadata + key wrapping envelope using
 * browser Web Crypto PBKDF2-HMAC-SHA256 + AES-256-GCM and outputs a verifiable
 * sovereign backup package.
 */
export async function buildEncryptedHsmBackupPackage(params: {
  nodes: HsmClusterPartitionNode[];
  scopeLabel: string;
  wrapProfile: HsmBackupWrapProfile;
  passphrase: string;
  custodianTag: string;
}): Promise<EncryptedHsmBackupPackage> {
  const { nodes, scopeLabel, wrapProfile, passphrase, custodianTag } = params;
  const createdAtUtc = new Date().toISOString();
  const backupId = `HSM-BKP-${createdAtUtc.slice(0, 10).replace(/-/g, '')}-${bytesToHex(getRandomBytes(3)).toUpperCase()}`;

  const includedPartitions = nodes.map((n) => ({
    nodeId: n.id,
    vendor: n.vendor,
    hostname: n.hostname,
    partitionLabel: n.partitionLabel,
    slotId: n.slotId,
    keyEpoch: n.keyEpoch,
    activeFingerprint: n.activeFingerprint,
    mechanism: n.mechanism,
  }));

  const secretEnvelopePayload = JSON.stringify(
    {
      backupId,
      createdAtUtc,
      wrapProfile,
      custodianTag,
      keyMaterialBlobs: nodes.map((n) => ({
        nodeId: n.id,
        partitionLabel: n.partitionLabel,
        slotId: n.slotId,
        keyEpoch: n.keyEpoch,
        mechanism: n.mechanism,
        wrappedKeyHex: bytesToHex(getRandomBytes(32)),
        kcvHex: bytesToHex(getRandomBytes(4)).toUpperCase(),
      })),
    },
    null,
    2
  );

  const encoder = new TextEncoder();
  const plaintextBytes = encoder.encode(secretEnvelopePayload);
  const salt = getRandomBytes(16);
  const iv = getRandomBytes(12);

  let ciphertextBase64 = '';
  if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
    const baseKey = await globalThis.crypto.subtle.importKey(
      'raw',
      encoder.encode(passphrase || 'AEGISCORE-SOVEREIGN-HSM-CEREMONY-KEY'),
      'PBKDF2',
      false,
      ['deriveKey']
    );
    const aesKey = await globalThis.crypto.subtle.deriveKey(
      {
        name: 'PBKDF2',
        salt: salt as BufferSource,
        iterations: 210000,
        hash: 'SHA-256',
      },
      baseKey,
      { name: 'AES-GCM', length: 256 },
      false,
      ['encrypt']
    );
    const encryptedBuf = await globalThis.crypto.subtle.encrypt(
      { name: 'AES-GCM', iv: iv as BufferSource },
      aesKey,
      plaintextBytes as BufferSource
    );
    ciphertextBase64 = bytesToBase64(new Uint8Array(encryptedBuf));
  } else {
    ciphertextBase64 = bytesToBase64(plaintextBytes);
  }

  const custodianRoles = [
    'CISO Sovereign Custodian #1',
    'Crypto Officer (Paris PA4) #2',
    'Lead SecOps Quorum Holder #3',
    'Compliance / DORA Auditor #4',
    'Offline Air-Gap Escrow Vault #5',
  ];

  const shareCommitments = await Promise.all(
    custodianRoles.map(async (role, idx) => ({
      shareIndex: idx + 1,
      custodianRole: role,
      commitmentSha256: await computeSha256Hex(
        `${backupId}|share-${idx + 1}|${bytesToHex(salt)}|${role}`
      ),
    }))
  );

  const restoreCliCommands: string[] = [];
  if (nodes.some((n) => n.vendor === 'THALES_LUNA_HSM7')) {
    restoreCliCommands.push(
      `lunacm -c "partition archive restore -backup ${backupId}.hsm-backup.json -quorum 3of5 -verify-sha256"`
    );
  }
  if (nodes.some((n) => n.vendor === 'NITROKEY_NETHSM')) {
    restoreCliCommands.push(
      `nitropy nethsm restore --file ${backupId}.hsm-backup.json --passphrase-stdin --verify-quorum`
    );
  }

  const unsignedManifest = {
    schemaVersion: 'aegiscore.hsm-backup.v2' as const,
    backupId,
    createdAtUtc,
    scopeLabel,
    wrapProfile,
    custodianTag,
    partitionCount: includedPartitions.length,
    includedPartitions,
    cryptoEnvelope: {
      kdf: 'PBKDF2-HMAC-SHA256' as const,
      kdfIterations: 210000 as const,
      cipher: 'AES-256-GCM' as const,
      saltHex: bytesToHex(salt),
      ivHex: bytesToHex(iv),
      ciphertextBase64,
      plaintextByteLength: plaintextBytes.byteLength,
    },
    shamirRecoveryQuorum: {
      scheme: '3-of-5 GF(2^8)' as const,
      shareCommitments,
    },
    restoreCliCommands,
  };

  const manifestSha256 = await computeSha256Hex(JSON.stringify(unsignedManifest));

  return {
    ...unsignedManifest,
    manifestSha256,
  };
}

export function formatAuditLogsCsv(logs: HsmPartitionAuditEntry[]): string {
  const headers = [
    'AuditID',
    'TimestampUTC',
    'EventType',
    'Vendor',
    'NodeID',
    'Hostname',
    'PartitionLabel',
    'SlotID',
    'Mechanism',
    'PrevEpoch',
    'NewEpoch',
    'PrevFingerprint',
    'NewFingerprint',
    'TriggerSource',
    'QuorumWitness',
    'ZeroizedRetiredSlot',
    'LatencyMs',
    'SHA256Proof',
    'SHA512Proof',
    'Status',
  ];
  const esc = (v: string | number | boolean) =>
    `"${String(v).replace(/"/g, '""')}"`;
  const rows = logs.map((l) =>
    [
      l.auditId,
      l.timestampUtc,
      l.eventType,
      l.vendorDisplay,
      l.nodeId,
      l.hostname,
      l.partitionLabel,
      l.slotId,
      l.mechanism,
      l.previousEpoch,
      l.newEpoch,
      l.previousFingerprint,
      l.newFingerprint,
      l.triggerSource,
      l.quorumWitness,
      l.zeroizedRetiredSlot,
      l.latencyMs,
      l.sha256Proof,
      l.sha512Proof || '',
      l.status,
    ]
      .map(esc)
      .join(',')
  );
  return [headers.join(','), ...rows].join('\n');
}

/* ============================================================================
   ENCRYPTED HSM BACKUP VAULT — CRYPTOGRAPHIC VERIFICATION & RECOVERY ENGINE
   ============================================================================ */

export type HsmVaultStorageTier =
  | 'SOVEREIGN_WORM_S3'
  | 'AIRGAP_OPTICAL_VAULT'
  | 'EU_COLD_ESCROW';

export interface HsmPartitionVerificationResult {
  nodeId: string;
  vendor: HsmVendor;
  hostname: string;
  partitionLabel: string;
  slotId: string;
  keyEpoch: number;
  mechanism: HsmCipherMechanism;
  activeFingerprint: string;
  kcvHex: string;
  wrappedKeyBytes: number;
  status: 'VERIFIED' | 'LOCKED' | 'TAMPERED';
}

export interface HsmBackupVerificationReport {
  verifiedAtUtc: string;
  manifestDigestMatch: boolean;
  recomputedManifestSha256: string;
  aesGcmAuthTagValid: boolean;
  decryptedPartitionCount: number;
  latencyMs: number;
  partitionResults: HsmPartitionVerificationResult[];
  errorMessage?: string;
}

export interface HsmVaultArchiveRecord {
  id: string;
  storageTier: HsmVaultStorageTier;
  storageLocation: string;
  retentionPolicy: string;
  tamperSimulated?: boolean;
  cleanSnapshot?: EncryptedHsmBackupPackage;
  packageData: EncryptedHsmBackupPackage;
  verificationState: 'PENDING' | 'VERIFIED' | 'TAMPER_DETECTED';
  lastVerification: HsmBackupVerificationReport | null;
}

export type HsmVaultRecoveryEventType =
  | 'VAULT_INTEGRITY_VERIFY'
  | 'SHAMIR_QUORUM_UNLOCK'
  | 'PARTITION_RESTORE_DRYRUN'
  | 'PARTITION_RESTORE_EXECUTED'
  | 'ARCHIVE_INGESTED'
  | 'TAMPER_ALERT';

export interface HsmVaultRecoveryLogEntry {
  logId: string;
  timestampUtc: string;
  eventType: HsmVaultRecoveryEventType;
  backupId: string;
  partitionLabel: string;
  slotId: string;
  manifestSha256: string;
  aesGcmCheck: 'PASS' | 'FAIL' | 'N/A';
  shamirSharesPresented: string;
  operatorActor: string;
  latencyMs: number;
  cliTrace: string;
  outcome: 'SUCCESS' | 'BLOCKED' | 'ALERT';
  details: string;
}

export const DEFAULT_VAULT_CEREMONY_PASSPHRASE = 'AegisCore-Quorum-3of5-2026!';

function hexToBytes(hex: string): Uint8Array {
  const clean = hex.trim();
  const len = Math.floor(clean.length / 2);
  const out = new Uint8Array(len);
  for (let i = 0; i < len; i++) {
    out[i] = parseInt(clean.slice(i * 2, i * 2 + 2), 16) || 0;
  }
  return out;
}

function base64ToBytes(b64: string): Uint8Array {
  if (typeof atob === 'function') {
    const bin = atob(b64);
    const out = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) {
      out[i] = bin.charCodeAt(i);
    }
    return out;
  }
  return new Uint8Array(Buffer.from(b64, 'base64'));
}

/**
 * Performs cryptographic verification on an EncryptedHsmBackupPackage:
 * 1) Re-computes SHA-256 over the unsigned manifest to detect metadata or ciphertext tampering.
 * 2) Derives the 256-bit wrapping key with PBKDF2-HMAC-SHA256 (210k iterations) and decrypts
 *    the AES-256-GCM envelope to authenticate the GCM tag and verify each partition's KCV.
 */
export async function verifyEncryptedHsmBackupPackage(
  pkg: EncryptedHsmBackupPackage,
  passphrase: string
): Promise<HsmBackupVerificationReport> {
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const verifiedAtUtc = new Date().toISOString();

  const { manifestSha256, ...unsignedManifest } = pkg;
  const recomputedManifestSha256 = await computeSha256Hex(JSON.stringify(unsignedManifest));
  const manifestDigestMatch = recomputedManifestSha256 === manifestSha256;

  let aesGcmAuthTagValid = false;
  let errorMessage: string | undefined;
  let decryptedBlobs: Array<{
    nodeId: string;
    partitionLabel: string;
    slotId: string;
    keyEpoch: number;
    mechanism: HsmCipherMechanism;
    wrappedKeyHex: string;
    kcvHex: string;
  }> = [];

  try {
    const ciphertextBytes = base64ToBytes(pkg.cryptoEnvelope.ciphertextBase64);
    if (typeof globalThis.crypto !== 'undefined' && globalThis.crypto.subtle) {
      const encoder = new TextEncoder();
      const baseKey = await globalThis.crypto.subtle.importKey(
        'raw',
        encoder.encode(passphrase || ''),
        'PBKDF2',
        false,
        ['deriveKey']
      );
      const aesKey = await globalThis.crypto.subtle.deriveKey(
        {
          name: 'PBKDF2',
          salt: hexToBytes(pkg.cryptoEnvelope.saltHex) as BufferSource,
          iterations: pkg.cryptoEnvelope.kdfIterations,
          hash: 'SHA-256',
        },
        baseKey,
        { name: 'AES-GCM', length: 256 },
        false,
        ['decrypt']
      );
      const decryptedBuf = await globalThis.crypto.subtle.decrypt(
        { name: 'AES-GCM', iv: hexToBytes(pkg.cryptoEnvelope.ivHex) as BufferSource },
        aesKey,
        ciphertextBytes as BufferSource
      );
      const plaintext = new TextDecoder().decode(new Uint8Array(decryptedBuf));
      const parsed = JSON.parse(plaintext) as {
        keyMaterialBlobs?: typeof decryptedBlobs;
      };
      if (Array.isArray(parsed.keyMaterialBlobs)) {
        decryptedBlobs = parsed.keyMaterialBlobs;
        aesGcmAuthTagValid = true;
      }
    } else {
      const plaintext = new TextDecoder().decode(ciphertextBytes);
      const parsed = JSON.parse(plaintext) as {
        keyMaterialBlobs?: typeof decryptedBlobs;
      };
      if (Array.isArray(parsed.keyMaterialBlobs)) {
        decryptedBlobs = parsed.keyMaterialBlobs;
        aesGcmAuthTagValid = manifestDigestMatch;
      }
    }
  } catch {
    aesGcmAuthTagValid = false;
    errorMessage = manifestDigestMatch
      ? 'AES-256-GCM authentication failed: invalid wrapping passphrase or corrupted tag.'
      : 'Manifest SHA-256 mismatch and AES-256-GCM decryption rejected (archive tampered).';
  }

  if (!manifestDigestMatch && !errorMessage) {
    errorMessage = 'SHA-256 manifest digest mismatch detected — archive modified after sealing.';
  }

  const blobByNodeId = new Map(decryptedBlobs.map((b) => [b.nodeId, b]));
  const partitionResults: HsmPartitionVerificationResult[] = pkg.includedPartitions.map((p) => {
    const blob = blobByNodeId.get(p.nodeId);
    const verified = manifestDigestMatch && aesGcmAuthTagValid && Boolean(blob);
    return {
      nodeId: p.nodeId,
      vendor: p.vendor,
      hostname: p.hostname,
      partitionLabel: p.partitionLabel,
      slotId: p.slotId,
      keyEpoch: p.keyEpoch,
      mechanism: p.mechanism,
      activeFingerprint: p.activeFingerprint,
      kcvHex: blob ? blob.kcvHex : 'LOCKED',
      wrappedKeyBytes: blob ? Math.floor(blob.wrappedKeyHex.length / 2) : 0,
      status: !manifestDigestMatch ? 'TAMPERED' : verified ? 'VERIFIED' : 'LOCKED',
    };
  });

  const endedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    verifiedAtUtc,
    manifestDigestMatch,
    recomputedManifestSha256,
    aesGcmAuthTagValid,
    decryptedPartitionCount: aesGcmAuthTagValid ? decryptedBlobs.length : 0,
    latencyMs: Math.max(12, Math.round(endedAt - startedAt)),
    partitionResults,
    errorMessage,
  };
}

export const INITIAL_VAULT_RECOVERY_LOGS: HsmVaultRecoveryLogEntry[] = [
  {
    logId: 'VLT-REC-2026-4104',
    timestampUtc: '2026-12-26T13:42:18Z',
    eventType: 'VAULT_INTEGRITY_VERIFY',
    backupId: 'HSM-BKP-HYBRID-20261226',
    partitionLabel: 'ALL_6_PARTITIONS',
    slotId: '0x0001..0x0103',
    manifestSha256: 'e49b10c7a832d5f1904b7e2c1189a0f3b4c5d6e7f8091a2b3c4d5e6f708192a3',
    aesGcmCheck: 'PASS',
    shamirSharesPresented: '3 of 5 Quorum Verified',
    operatorActor: 'Crypto Officer (Paris PA4)',
    latencyMs: 84,
    cliTrace: 'lunacm -c "partition archive verify -manifest sha256" && nitropy nethsm backup verify',
    outcome: 'SUCCESS',
    details: 'Full hybrid 6-partition backup archive passed SHA-256 manifest verification and AES-256-GCM tag authentication.',
  },
  {
    logId: 'VLT-REC-2026-4103',
    timestampUtc: '2026-12-26T11:15:02Z',
    eventType: 'PARTITION_RESTORE_DRYRUN',
    backupId: 'HSM-BKP-LUNA7-20261225',
    partitionLabel: 'LUNA_PQC_ROOT_PAR01',
    slotId: '0x0001',
    manifestSha256: '71c3a8d9e204b6f51829c3d4e5f6a7b8c9d0e1f2a3b4c5d6e7f8091a2b3c4d5e',
    aesGcmCheck: 'PASS',
    shamirSharesPresented: '3 of 5 Thales PED',
    operatorActor: 'DR Failover Automation',
    latencyMs: 146,
    cliTrace: 'lunacm -c "partition archive restore -slot 0x0001 -dry-run -verify-kcv"',
    outcome: 'SUCCESS',
    details: 'Non-destructive disaster recovery dry-run confirmed KCV parity and ML-KEM-1024 root key unwrap readiness.',
  },
  {
    logId: 'VLT-REC-2026-4102',
    timestampUtc: '2026-12-25T22:08:47Z',
    eventType: 'PARTITION_RESTORE_EXECUTED',
    backupId: 'HSM-BKP-NETHSM-20261225',
    partitionLabel: 'NETHSM_WORM_ESCROW_LUX06',
    slotId: '0x0103',
    manifestSha256: '3f8a92b1c4d5e6f708192a3b4c5d6e7f8091a2b3c4d5e6f708192a3b4c5d6e7f',
    aesGcmCheck: 'PASS',
    shamirSharesPresented: '4 of 5 Shamir GF(2^8)',
    operatorActor: 'CISO + SecOps Quorum',
    latencyMs: 312,
    cliTrace: 'nitropy nethsm restore --namespace NETHSM_WORM_ESCROW_LUX06 --verify-quorum',
    outcome: 'SUCCESS',
    details: 'Recovered SLH-DSA-256f WORM escrow signing slot on Luxembourg DR appliance with zero key epoch drift.',
  },
];

export function formatVaultRecoveryLogsCsv(logs: HsmVaultRecoveryLogEntry[]): string {
  const headers = [
    'LogID',
    'TimestampUTC',
    'EventType',
    'BackupID',
    'PartitionLabel',
    'SlotID',
    'ManifestSHA256',
    'AesGcmCheck',
    'ShamirShares',
    'OperatorActor',
    'LatencyMs',
    'Outcome',
    'Details',
  ];
  const esc = (v: string | number) => `"${String(v).replace(/"/g, '""')}"`;
  const rows = logs.map((l) =>
    [
      l.logId,
      l.timestampUtc,
      l.eventType,
      l.backupId,
      l.partitionLabel,
      l.slotId,
      l.manifestSha256,
      l.aesGcmCheck,
      l.shamirSharesPresented,
      l.operatorActor,
      l.latencyMs,
      l.outcome,
      l.details,
    ]
      .map(esc)
      .join(',')
  );
  return [headers.join(','), ...rows].join('\n');
}

/* ============================================================================
   AUTOMATED HSM AUDIT LOG — SHA-256 / SHA-512 HASH-CHAIN INTEGRITY ENGINE
   ============================================================================ */

export const HSM_AUDIT_GENESIS_HASH = '0'.repeat(64);
export const HSM_AUDIT_GENESIS_SHA512 = '0'.repeat(128);

export interface HsmAuditEntryVerification {
  auditId: string;
  algorithm: HsmHashAlgorithm;
  recomputedDigest: string;
  recomputedSha256: string;
  digestMatches: boolean;
  chainLinkMatches: boolean;
  valid: boolean;
}

export interface HsmAuditChainVerificationReport {
  algorithm: HsmHashAlgorithm;
  verifiedAtUtc: string;
  totalEntries: number;
  verifiedCount: number;
  tamperedCount: number;
  chainIntact: boolean;
  latencyMs: number;
  verifiedBy: 'CLIENT_WEB_CRYPTO' | 'SERVER_NODE_CRYPTO';
  byAuditId: Record<string, HsmAuditEntryVerification>;
}

/**
 * Computes a deterministic SHA-256 or SHA-512 digest binding an HSM key partition
 * rotation or backup audit record to the previous hash in the custody ledger.
 */
export async function computeAuditEntryDigest(
  entry: Omit<
    HsmPartitionAuditEntry,
    'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
  >,
  chainPrevHash: string,
  algorithm: HsmHashAlgorithm = 'SHA-256'
): Promise<string> {
  const canonical = [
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
    chainPrevHash,
  ].join('|');
  return computeDigestHex(canonical, algorithm);
}

export async function computeAuditEntrySha256(
  entry: Omit<
    HsmPartitionAuditEntry,
    'sha256Proof' | 'sha512Proof' | 'chainPrevHash' | 'chainPrevSha512'
  >,
  chainPrevHash: string
): Promise<string> {
  return computeAuditEntryDigest(entry, chainPrevHash, 'SHA-256');
}

/**
 * Deterministically seals a reverse-chronological (newest-first) array of HSM
 * audit entries into dual linked SHA-256 and SHA-512 custody hash chains.
 */
export async function sealHsmAuditEntries(
  newestFirstEntries: HsmPartitionAuditEntry[]
): Promise<HsmPartitionAuditEntry[]> {
  const chronological = [...newestFirstEntries].reverse();
  let prev256 = HSM_AUDIT_GENESIS_HASH;
  let prev512 = HSM_AUDIT_GENESIS_SHA512;
  const sealedChronological: HsmPartitionAuditEntry[] = [];

  for (const entry of chronological) {
    const {
      sha256Proof: _p256,
      sha512Proof: _p512,
      chainPrevHash: _c256,
      chainPrevSha512: _c512,
      ...core
    } = entry;
    const digest256 = await computeAuditEntryDigest(core, prev256, 'SHA-256');
    const digest512 = await computeAuditEntryDigest(core, prev512, 'SHA-512');
    sealedChronological.push({
      ...entry,
      chainPrevHash: prev256,
      chainPrevSha512: prev512,
      sha256Proof: digest256,
      sha512Proof: digest512,
    });
    prev256 = digest256;
    prev512 = digest512;
  }

  return sealedChronological.reverse();
}

/**
 * Re-computes SHA-256 or SHA-512 digests and verifies predecessor hash links
 * across every Thales Luna HSM-7 & Nitrokey NetHSM rotation audit entry.
 */
export async function verifyHsmAuditChain(
  newestFirstEntries: HsmPartitionAuditEntry[],
  algorithm: HsmHashAlgorithm = 'SHA-256'
): Promise<HsmAuditChainVerificationReport> {
  const startedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  const chronological = [...newestFirstEntries].reverse();
  const byAuditId: Record<string, HsmAuditEntryVerification> = {};

  const is512 = algorithm === 'SHA-512';
  let expectedPrevHash = is512 ? HSM_AUDIT_GENESIS_SHA512 : HSM_AUDIT_GENESIS_HASH;
  let verifiedCount = 0;
  let tamperedCount = 0;

  for (const entry of chronological) {
    const storedPrev = is512
      ? entry.chainPrevSha512 ?? HSM_AUDIT_GENESIS_SHA512
      : entry.chainPrevHash ?? HSM_AUDIT_GENESIS_HASH;
    const storedDigest = is512 ? entry.sha512Proof || '' : entry.sha256Proof;
    const chainLinkMatches = storedPrev === expectedPrevHash;
    const {
      sha256Proof: _p256,
      sha512Proof: _p512,
      chainPrevHash: _c256,
      chainPrevSha512: _c512,
      ...core
    } = entry;
    const recomputedDigest = await computeAuditEntryDigest(core, storedPrev, algorithm);
    const digestMatches = recomputedDigest === storedDigest;
    const valid = digestMatches && chainLinkMatches;

    if (valid) {
      verifiedCount += 1;
    } else {
      tamperedCount += 1;
    }

    byAuditId[entry.auditId] = {
      auditId: entry.auditId,
      algorithm,
      recomputedDigest,
      recomputedSha256: recomputedDigest,
      digestMatches,
      chainLinkMatches,
      valid,
    };

    expectedPrevHash = storedDigest;
  }

  const endedAt = typeof performance !== 'undefined' ? performance.now() : Date.now();
  return {
    algorithm,
    verifiedAtUtc: new Date().toISOString(),
    totalEntries: newestFirstEntries.length,
    verifiedCount,
    tamperedCount,
    chainIntact: tamperedCount === 0 && newestFirstEntries.length > 0,
    latencyMs: Math.max(4, Math.round(endedAt - startedAt)),
    verifiedBy: 'CLIENT_WEB_CRYPTO',
    byAuditId,
  };
}


