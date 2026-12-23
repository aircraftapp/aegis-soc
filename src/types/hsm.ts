export type Pkcs11Mechanism =
  | 'CKM_ML_KEM_KEY_PAIR_GEN'
  | 'CKM_ML_DSA_KEY_PAIR_GEN'
  | 'CKM_SLH_DSA_KEY_PAIR_GEN'
  | 'CKM_AES_KEY_WRAP_KWP'
  | 'CKM_EC_EDWARDS_KEY_PAIR_GEN';

export type HsmRotationTrigger =
  | 'SCHEDULED_90D'
  | 'PED_QUORUM_CEREMONY'
  | 'TAMPER_FAILOVER'
  | 'MANUAL_OPERATOR';

export type HsmRotationStatus = 'ATTESTED' | 'DUAL_CUSTODY_VERIFIED' | 'HA_SYNC_PENDING';

export type HsmZeroizationTrigger =
  | 'FIPS_TAMPER_MESH_TEST'
  | 'KEY_EPOCH_SCRUB'
  | 'PED_EMERGENCY_ZEROIZE'
  | 'DECOMMISSION_PURGE';

export interface ThalesHsm7Node {
  nodeId: string;
  hostname: string;
  location: string;
  role: string;
  model: string;
  firmware: string;
  slotId: string;
  partitionLabel: string;
  fipsLevel: string;
  haState: 'SYNCED' | 'NTLS_DRIFT' | 'ROTATING' | 'ZEROIZING';
  pedQuorum: string;
  tempCelsius: number;
  batteryVolts: number;
  wrapLatencyMs: number;
  opsPerSec: number;
  activeKeyLabel: string;
  activeFingerprint: string;
  rotationCount: number;
  lastRotatedUtc: string;
  mlDsa65CertSerial: string;
  mlDsa65ChainVerified: boolean;
  zeroizationMeshArmed: boolean;
  zeroizationEventCount: number;
  stateTransitionTick?: number;
}

export interface HsmKeyRotationAuditEntry {
  id: string;
  ownerId: string;
  logId: string;
  hsmNodeId: string;
  hsmHostname: string;
  slotId: string;
  keyLabel: string;
  pkcs11Mechanism: Pkcs11Mechanism;
  algorithmSuite: string;
  previousFingerprint: string;
  newFingerprint: string;
  rotationTrigger: HsmRotationTrigger;
  quorumAttestation: string;
  actorEmail: string;
  status: HsmRotationStatus;
  occurredAtUtc: string;
  persistedInFirestore: boolean;
}

export interface MlDsa65CertificateTier {
  tierIndex: number;
  role: 'ROOT_CA' | 'ISSUING_CA' | 'HSM_PARTITION_EK' | 'LEAF_SIGNER';
  subjectCn: string;
  issuerCn: string;
  algorithm: 'ML-DSA-87 (FIPS 204)' | 'ML-DSA-65 (FIPS 204)';
  oid: string;
  serialHex: string;
  publicKeyBytes: number;
  signatureBytes: number;
  notBeforeUtc: string;
  notAfterUtc: string;
  ocspStatus: 'GOOD_STAPLED' | 'OFFLINE_AIRGAP_ROOT';
  fingerprintSha256: string;
}

export interface HsmPartitionZeroizationLog {
  zeroizeId: string;
  hsmNodeId: string;
  hsmHostname: string;
  slotId: string;
  partitionLabel: string;
  trigger: HsmZeroizationTrigger;
  sanitizationMethod: string;
  nistStandard: string;
  clearedKeyHandles: number;
  residualEntropyBits: string;
  witnessQuorum: string;
  actorEmail: string;
  occurredAtUtc: string;
  verifiedSha256: string;
  outcome: 'VERIFIED_ZEROIZED' | 'STANDBY_DRILL_PASSED';
}
