import crypto from 'crypto';
import {
  appendHsmAuditEntryOnServer,
  type ServerHsmAuditEntry,
  type ServerHsmCipherMechanism,
} from './hsmRotationAuditStore.ts';

export type MultiTenantHsmProvider =
  | 'THALES_LUNA_HSM7'
  | 'NITROKEY_NETHSM'
  | 'CRYPTECH_ALPHA'
  | 'SOFTHSM_V2_FIPS';

export type TenantIsolationTier =
  | 'DEDICATED_SLOT_FIPS_L3'
  | 'DEDICATED_PARTITION_HA'
  | 'AIRGAPPED_QUORUM_SLOT';

export type TenantSlotStatus = 'ACTIVE' | 'ZEROIZED';

export type MtlsCertKeyAlgorithm =
  | 'ECDSA_P384'
  | 'ED25519'
  | 'ML_DSA_65_HYBRID'
  | 'RSA_4096';

export interface HsmApplianceChassis {
  applianceId: string;
  hostname: string;
  provider: MultiTenantHsmProvider;
  providerLabel: string;
  openSource: boolean;
  licenseOrCertification: string;
  region: string;
  maxSlots: number;
  slotPrefixHex: number;
  firmwareVersion: string;
  pkcs11Version: string;
  tamperMeshActive: boolean;
}

export interface TenantHsmSlotAllocation {
  tenantId: string;
  tenantName: string;
  sector: string;
  jurisdiction: string;
  vrfVni: string;
  hsmProvider: MultiTenantHsmProvider;
  hsmProviderLabel: string;
  hsmApplianceId: string;
  hostname: string;
  slotId: string;
  slotNumeric: number;
  partitionLabel: string;
  isolationTier: TenantIsolationTier;
  kekDomainId: string;
  mtlsClientCaSubject: string;
  mtlsCertSerial: string;
  mtlsCertFingerprintSha256: string;
  mtlsCertAlgorithm: MtlsCertKeyAlgorithm;
  mtlsCertEpoch: number;
  mtlsCertValidityDays: number;
  mtlsCertExpiresAtUtc: string;
  mtlsLastRotatedUtc: string;
  mtlsAutoRotateEnabled: boolean;
  mechanism: ServerHsmCipherMechanism;
  keyEpoch: number;
  activeFingerprint: string;
  quorumPolicy: string;
  status: TenantSlotStatus;
  createdAtUtc: string;
  lastRotatedUtc: string;
  opsQuotaPerSec: number;
  openSourceStack: boolean;
  isolationAttestationSha256: string;
}

export interface TenantMtlsRotationReceipt {
  rotationId: string;
  tenantId: string;
  tenantName: string;
  hsmProvider: MultiTenantHsmProvider;
  hsmApplianceId: string;
  slotId: string;
  partitionLabel: string;
  previousSerial: string;
  newSerial: string;
  previousCertEpoch: number;
  newCertEpoch: number;
  subject: string;
  keyAlgorithm: MtlsCertKeyAlgorithm;
  fingerprintSha256: string;
  expiresAtUtc: string;
  previousSerialRevoked: boolean;
  validationSource: 'CLIENT_X509_PEM' | 'HSM_ISSUED_CSR_SIGN';
  cliCommand: string;
  rotatedAtUtc: string;
  auditId?: string;
}

export interface MultiTenantHsmSummary {
  totalTenants: number;
  activeTenants: number;
  zeroizedTenants: number;
  totalAllocatedSlots: number;
  uniqueSlotCollisions: number;
  crossTenantKekIsolationVerified: boolean;
  commercialHsmTenants: number;
  openSourceHsmTenants: number;
  aggregateOpsQuotaPerSec: number;
  verifiedAtUtc: string;
}

export const HSM_APPLIANCE_CHASSIS: HsmApplianceChassis[] = [
  {
    applianceId: 'LUNA7-PAR-01',
    hostname: 'luna7-eu-par01.aegiscore.sec',
    provider: 'THALES_LUNA_HSM7',
    providerLabel: 'Thales Luna HSM-7 (A790)',
    openSource: false,
    licenseOrCertification: 'FIPS 140-3 Level 3 / CC EAL4+',
    region: 'EU-West (Paris)',
    maxSlots: 16,
    slotPrefixHex: 0x0010,
    firmwareVersion: 'Luna 7.8.4-PQC',
    pkcs11Version: 'PKCS#11 v3.0',
    tamperMeshActive: true,
  },
  {
    applianceId: 'LUNA7-FRA-02',
    hostname: 'luna7-eu-fra02.aegiscore.sec',
    provider: 'THALES_LUNA_HSM7',
    providerLabel: 'Thales Luna HSM-7 (A790)',
    openSource: false,
    licenseOrCertification: 'FIPS 140-3 Level 3 / BSI TR-02102',
    region: 'EU-Central (Frankfurt)',
    maxSlots: 16,
    slotPrefixHex: 0x0020,
    firmwareVersion: 'Luna 7.8.4-PQC',
    pkcs11Version: 'PKCS#11 v3.0',
    tamperMeshActive: true,
  },
  {
    applianceId: 'LUNA7-NYC-03',
    hostname: 'luna7-us-nyc03.aegiscore.sec',
    provider: 'THALES_LUNA_HSM7',
    providerLabel: 'Thales Luna HSM-7 (A790)',
    openSource: false,
    licenseOrCertification: 'FIPS 140-3 Level 3 / FedRAMP High',
    region: 'US-East (New York)',
    maxSlots: 16,
    slotPrefixHex: 0x0030,
    firmwareVersion: 'Luna 7.8.4-PQC',
    pkcs11Version: 'PKCS#11 v3.0',
    tamperMeshActive: true,
  },
  {
    applianceId: 'NETHSM-AMS-04',
    hostname: 'nethsm-eu-ams04.aegiscore.sec',
    provider: 'NITROKEY_NETHSM',
    providerLabel: 'Nitrokey NetHSM (Open-Source Rust)',
    openSource: true,
    licenseOrCertification: 'Apache-2.0 / MIT Open Firmware',
    region: 'EU-West (Amsterdam)',
    maxSlots: 16,
    slotPrefixHex: 0x0110,
    firmwareVersion: 'NetHSM v2.6.0-oss',
    pkcs11Version: 'PKCS#11 v3.0 + REST',
    tamperMeshActive: true,
  },
  {
    applianceId: 'CRYPTECH-LUX-05',
    hostname: 'cryptech-eu-lux05.aegiscore.sec',
    provider: 'CRYPTECH_ALPHA',
    providerLabel: 'CrypTech Alpha (Open-Hardware FPGA)',
    openSource: true,
    licenseOrCertification: 'BSD-3-Clause Open Hardware & Verilog TRNG',
    region: 'EU-Central (Luxembourg)',
    maxSlots: 12,
    slotPrefixHex: 0x0210,
    firmwareVersion: 'CrypTech Alpha Rev03-PQC',
    pkcs11Version: 'PKCS#11 v2.40 / libhal',
    tamperMeshActive: true,
  },
  {
    applianceId: 'SOFTHSM-ZRH-06',
    hostname: 'softhsm-ch-zrh06.aegiscore.sec',
    provider: 'SOFTHSM_V2_FIPS',
    providerLabel: 'SoftHSMv2 + OpenSC + OpenSSL 3.5',
    openSource: true,
    licenseOrCertification: 'BSD-2-Clause / LGPL-2.1 Sovereign Enclave',
    region: 'CH-Central (Zurich)',
    maxSlots: 24,
    slotPrefixHex: 0x0310,
    firmwareVersion: 'SoftHSM 2.6.1 / pkcs11-provider 1.0',
    pkcs11Version: 'PKCS#11 v3.0',
    tamperMeshActive: true,
  },
];

const ALLOWED_PROVIDERS = new Set<MultiTenantHsmProvider>([
  'THALES_LUNA_HSM7',
  'NITROKEY_NETHSM',
  'CRYPTECH_ALPHA',
  'SOFTHSM_V2_FIPS',
]);

const ALLOWED_TIERS = new Set<TenantIsolationTier>([
  'DEDICATED_SLOT_FIPS_L3',
  'DEDICATED_PARTITION_HA',
  'AIRGAPPED_QUORUM_SLOT',
]);

const ALLOWED_MECHANISMS = new Set<ServerHsmCipherMechanism>([
  'CKM_ML_KEM_KEY_PAIR_GEN',
  'CKM_ML_DSA_KEY_PAIR_GEN',
  'CKM_AES_KEY_WRAP_KWP',
  'CKM_SLH_DSA_KEY_PAIR_GEN',
]);

const ALLOWED_MTLS_ALGORITHMS = new Set<MtlsCertKeyAlgorithm>([
  'ECDSA_P384',
  'ED25519',
  'ML_DSA_65_HYBRID',
  'RSA_4096',
]);

function makeCertSerial(seed: string): string {
  return crypto.createHash('sha256').update(seed).digest('hex').slice(0, 24).toUpperCase();
}

function makeCertFingerprint256(seed: string): string {
  const hex = crypto.createHash('sha256').update(seed).digest('hex').toUpperCase();
  return hex.match(/.{1,2}/g)?.slice(0, 16).join(':') || hex.slice(0, 32);
}

function addDaysIso(baseIso: string, days: number): string {
  const ms = new Date(baseIso).getTime() + days * 86400 * 1000;
  return new Date(ms).toISOString();
}

function parseAndValidatePublicClientCertPem(rawPem?: string): {
  parsed?: {
    subject: string;
    serialNumber: string;
    fingerprint256: string;
    expiresAtUtc: string;
  };
  error?: string;
} {
  const trimmed = String(rawPem || '').trim();
  if (!trimmed) return {};
  if (/PRIVATE KEY/i.test(trimmed)) {
    return {
      error:
        'Private key material is strictly prohibited. Supply only a public X.509 client certificate PEM (-----BEGIN CERTIFICATE-----).',
    };
  }
  if (!trimmed.includes('-----BEGIN CERTIFICATE-----')) {
    return { error: 'Invalid PEM format. Expected -----BEGIN CERTIFICATE----- block.' };
  }
  try {
    const cert = new crypto.X509Certificate(trimmed);
    const expiryMs = Date.parse(cert.validTo);
    if (Number.isFinite(expiryMs) && expiryMs < Date.now()) {
      return { error: `Supplied X.509 client certificate expired on ${cert.validTo}.` };
    }
    return {
      parsed: {
        subject: cert.subject.replace(/\n/g, ', ').slice(0, 140),
        serialNumber: cert.serialNumber.toUpperCase(),
        fingerprint256: cert.fingerprint256,
        expiresAtUtc: Number.isFinite(expiryMs)
          ? new Date(expiryMs).toISOString()
          : addDaysIso(new Date().toISOString(), 90),
      },
    };
  } catch {
    return { error: 'Unable to parse X.509 client certificate PEM.' };
  }
}

function formatSlotHex(slotNumeric: number): string {
  return `0x${slotNumeric.toString(16).padStart(4, '0')}`;
}

function computeIsolationAttestation(
  tenantId: string,
  applianceId: string,
  slotId: string,
  kekDomainId: string,
  epoch: number
): string {
  return crypto
    .createHash('sha256')
    .update(`AEGIS_MT_HSM_ISOLATION|${tenantId}|${applianceId}|${slotId}|${kekDomainId}|${epoch}`)
    .digest('hex');
}

function makeFingerprint(seed: string): string {
  const digest = crypto.createHash('sha256').update(seed).digest('hex');
  return `sha256:${digest.slice(0, 12)}...${digest.slice(-8)}`;
}

let tenantSlots: TenantHsmSlotAllocation[] = [];

function initTenantSlotsIfNeeded() {
  if (tenantSlots.length > 0) return;

  const seedRaw: Array<
    Omit<
      TenantHsmSlotAllocation,
      | 'isolationAttestationSha256'
      | 'mtlsCertSerial'
      | 'mtlsCertFingerprintSha256'
      | 'mtlsCertAlgorithm'
      | 'mtlsCertEpoch'
      | 'mtlsCertValidityDays'
      | 'mtlsCertExpiresAtUtc'
      | 'mtlsLastRotatedUtc'
      | 'mtlsAutoRotateEnabled'
    >
  > = [
    {
      tenantId: 'TENANT-FIN-01',
      tenantName: 'EuroClear Sovereign Treasury',
      sector: 'Financial Clearing & SWIFT',
      jurisdiction: 'EU-FR (DORA / EBA)',
      vrfVni: 'VRF-FIN-10401 / VNI 10401',
      hsmProvider: 'THALES_LUNA_HSM7',
      hsmProviderLabel: 'Thales Luna HSM-7 (A790)',
      hsmApplianceId: 'LUNA7-PAR-01',
      hostname: 'luna7-eu-par01.aegiscore.sec',
      slotId: '0x0011',
      slotNumeric: 0x0011,
      partitionLabel: 'PART_TENANT_EUROCLEAR_01',
      isolationTier: 'DEDICATED_SLOT_FIPS_L3',
      kekDomainId: 'KEK-DOM-FR-10401-A9',
      mtlsClientCaSubject: 'CN=euroclear-hsm-client.aegiscore.sec, O=EuroClear Treasury, C=FR',
      mechanism: 'CKM_ML_KEM_KEY_PAIR_GEN',
      keyEpoch: 14,
      activeFingerprint: makeFingerprint('TENANT-FIN-01:14:LUNA7-PAR-01'),
      quorumPolicy: '3-of-5 M-of-N PED Quorum',
      status: 'ACTIVE',
      createdAtUtc: '2026-09-12T08:15:00Z',
      lastRotatedUtc: '2026-12-26T04:00:00Z',
      opsQuotaPerSec: 4200,
      openSourceStack: false,
    },
    {
      tenantId: 'TENANT-DEF-02',
      tenantName: 'NordShield Aerospace Systems',
      sector: 'Defense & Classified Avionics',
      jurisdiction: 'EU-DE (BSI / NATO Restricted)',
      vrfVni: 'VRF-DEF-20812 / VNI 20812',
      hsmProvider: 'THALES_LUNA_HSM7',
      hsmProviderLabel: 'Thales Luna HSM-7 (A790)',
      hsmApplianceId: 'LUNA7-FRA-02',
      hostname: 'luna7-eu-fra02.aegiscore.sec',
      slotId: '0x0021',
      slotNumeric: 0x0021,
      partitionLabel: 'PART_TENANT_NORDSHIELD_02',
      isolationTier: 'AIRGAPPED_QUORUM_SLOT',
      kekDomainId: 'KEK-DOM-DE-20812-C4',
      mtlsClientCaSubject: 'CN=nordshield-hsm-client.aegiscore.sec, O=NordShield Defense, C=DE',
      mechanism: 'CKM_SLH_DSA_KEY_PAIR_GEN',
      keyEpoch: 9,
      activeFingerprint: makeFingerprint('TENANT-DEF-02:9:LUNA7-FRA-02'),
      quorumPolicy: '4-of-5 Air-Gapped Dual-Custody',
      status: 'ACTIVE',
      createdAtUtc: '2026-10-03T11:40:00Z',
      lastRotatedUtc: '2026-12-25T22:30:00Z',
      opsQuotaPerSec: 3600,
      openSourceStack: false,
    },
    {
      tenantId: 'TENANT-BIO-03',
      tenantName: 'HelixGen Clinical Genomics',
      sector: 'Healthcare & HIPAA Biobank',
      jurisdiction: 'US-NY (HIPAA / NIST 800-53)',
      vrfVni: 'VRF-BIO-30920 / VNI 30920',
      hsmProvider: 'THALES_LUNA_HSM7',
      hsmProviderLabel: 'Thales Luna HSM-7 (A790)',
      hsmApplianceId: 'LUNA7-NYC-03',
      hostname: 'luna7-us-nyc03.aegiscore.sec',
      slotId: '0x0031',
      slotNumeric: 0x0031,
      partitionLabel: 'PART_TENANT_HELIXGEN_03',
      isolationTier: 'DEDICATED_PARTITION_HA',
      kekDomainId: 'KEK-DOM-US-30920-E2',
      mtlsClientCaSubject: 'CN=helixgen-hsm-client.aegiscore.sec, O=HelixGen Clinical, C=US',
      mechanism: 'CKM_AES_KEY_WRAP_KWP',
      keyEpoch: 11,
      activeFingerprint: makeFingerprint('TENANT-BIO-03:11:LUNA7-NYC-03'),
      quorumPolicy: '3-of-5 HA Partition Quorum',
      status: 'ACTIVE',
      createdAtUtc: '2026-10-18T15:20:00Z',
      lastRotatedUtc: '2026-12-26T06:15:00Z',
      opsQuotaPerSec: 3100,
      openSourceStack: false,
    },
    {
      tenantId: 'TENANT-ENG-04',
      tenantName: 'GridPulse Sovereign Energy',
      sector: 'Critical Power Grid & IEC 62443',
      jurisdiction: 'EU-NL (NIS2 Critical Infra)',
      vrfVni: 'VRF-ENG-41205 / VNI 41205',
      hsmProvider: 'NITROKEY_NETHSM',
      hsmProviderLabel: 'Nitrokey NetHSM (Open-Source Rust)',
      hsmApplianceId: 'NETHSM-AMS-04',
      hostname: 'nethsm-eu-ams04.aegiscore.sec',
      slotId: '0x0111',
      slotNumeric: 0x0111,
      partitionLabel: 'PART_TENANT_GRIDPULSE_04',
      isolationTier: 'DEDICATED_SLOT_FIPS_L3',
      kekDomainId: 'KEK-DOM-NL-41205-F8',
      mtlsClientCaSubject: 'CN=gridpulse-nethsm.aegiscore.sec, O=GridPulse SCADA, C=NL',
      mechanism: 'CKM_ML_DSA_KEY_PAIR_GEN',
      keyEpoch: 17,
      activeFingerprint: makeFingerprint('TENANT-ENG-04:17:NETHSM-AMS-04'),
      quorumPolicy: '3-of-5 Open-Source Operator Quorum',
      status: 'ACTIVE',
      createdAtUtc: '2026-11-01T09:05:00Z',
      lastRotatedUtc: '2026-12-26T09:45:00Z',
      opsQuotaPerSec: 1850,
      openSourceStack: true,
    },
    {
      tenantId: 'TENANT-GOV-05',
      tenantName: 'LuxTrust Open-Crypto Registry',
      sector: 'Sovereign PKI & DNSSEC Root',
      jurisdiction: 'EU-LU (eIDAS Qualified)',
      vrfVni: 'VRF-GOV-51908 / VNI 51908',
      hsmProvider: 'CRYPTECH_ALPHA',
      hsmProviderLabel: 'CrypTech Alpha (Open-Hardware FPGA)',
      hsmApplianceId: 'CRYPTECH-LUX-05',
      hostname: 'cryptech-eu-lux05.aegiscore.sec',
      slotId: '0x0211',
      slotNumeric: 0x0211,
      partitionLabel: 'PART_TENANT_LUXTRUST_05',
      isolationTier: 'AIRGAPPED_QUORUM_SLOT',
      kekDomainId: 'KEK-DOM-LU-51908-B1',
      mtlsClientCaSubject: 'CN=luxtrust-cryptech.aegiscore.sec, O=LuxTrust OpenPKI, C=LU',
      mechanism: 'CKM_ML_DSA_KEY_PAIR_GEN',
      keyEpoch: 7,
      activeFingerprint: makeFingerprint('TENANT-GOV-05:7:CRYPTECH-LUX-05'),
      quorumPolicy: '3-of-5 FPGA Open-Hardware Quorum',
      status: 'ACTIVE',
      createdAtUtc: '2026-11-19T13:50:00Z',
      lastRotatedUtc: '2026-12-26T11:20:00Z',
      opsQuotaPerSec: 1200,
      openSourceStack: true,
    },
  ];

  tenantSlots = seedRaw.map((item, idx) => {
    const mtlsValidityDays = item.hsmProvider === 'THALES_LUNA_HSM7' ? 90 : 60;
    const mtlsAlgorithm: MtlsCertKeyAlgorithm =
      item.hsmProvider === 'NITROKEY_NETHSM'
        ? 'ED25519'
        : idx % 2 === 0
          ? 'ML_DSA_65_HYBRID'
          : 'ECDSA_P384';
    const mtlsEpoch = Math.max(2, Math.floor(item.keyEpoch / 2));
    return {
      ...item,
      mtlsCertSerial: makeCertSerial(`SERIAL|${item.tenantId}|${mtlsEpoch}|${item.slotId}`),
      mtlsCertFingerprintSha256: makeCertFingerprint256(
        `FP256|${item.tenantId}|${mtlsEpoch}|${item.mtlsClientCaSubject}`
      ),
      mtlsCertAlgorithm: mtlsAlgorithm,
      mtlsCertEpoch: mtlsEpoch,
      mtlsCertValidityDays: mtlsValidityDays,
      mtlsCertExpiresAtUtc: addDaysIso(item.lastRotatedUtc, mtlsValidityDays),
      mtlsLastRotatedUtc: item.lastRotatedUtc,
      mtlsAutoRotateEnabled: true,
      isolationAttestationSha256: computeIsolationAttestation(
        item.tenantId,
        item.hsmApplianceId,
        item.slotId,
        item.kekDomainId,
        item.keyEpoch
      ),
    };
  });
}

function computeSummary(): MultiTenantHsmSummary {
  const active = tenantSlots.filter((t) => t.status === 'ACTIVE');
  const zeroized = tenantSlots.filter((t) => t.status === 'ZEROIZED');
  const slotKeySet = new Set(tenantSlots.map((t) => `${t.hsmApplianceId}:${t.slotId}`));
  const kekSet = new Set(tenantSlots.map((t) => t.kekDomainId));
  const uniqueSlotCollisions = tenantSlots.length - slotKeySet.size;
  const crossTenantKekIsolationVerified =
    uniqueSlotCollisions === 0 && kekSet.size === tenantSlots.length;

  return {
    totalTenants: tenantSlots.length,
    activeTenants: active.length,
    zeroizedTenants: zeroized.length,
    totalAllocatedSlots: tenantSlots.length,
    uniqueSlotCollisions,
    crossTenantKekIsolationVerified,
    commercialHsmTenants: tenantSlots.filter((t) => !t.openSourceStack).length,
    openSourceHsmTenants: tenantSlots.filter((t) => t.openSourceStack).length,
    aggregateOpsQuotaPerSec: active.reduce((sum, t) => sum + t.opsQuotaPerSec, 0),
    verifiedAtUtc: new Date().toISOString(),
  };
}

export function getMultiTenantHsmState() {
  initTenantSlotsIfNeeded();
  const appliancesWithOccupancy = HSM_APPLIANCE_CHASSIS.map((chassis) => {
    const allocated = tenantSlots.filter((t) => t.hsmApplianceId === chassis.applianceId);
    return {
      ...chassis,
      allocatedSlotsCount: allocated.length,
      activeSlotsCount: allocated.filter((t) => t.status === 'ACTIVE').length,
      availableSlotsCount: Math.max(0, chassis.maxSlots - allocated.length),
    };
  });

  return {
    appliances: appliancesWithOccupancy,
    tenants: tenantSlots,
    summary: computeSummary(),
    serverTimestamp: new Date().toISOString(),
  };
}

export interface AllocateTenantHsmSlotInput {
  tenantName?: string;
  sector?: string;
  jurisdiction?: string;
  hsmProvider?: string;
  hsmApplianceId?: string;
  isolationTier?: string;
  mechanism?: string;
  opsQuotaPerSec?: number;
  mtlsCertAlgorithm?: string;
  mtlsCertValidityDays?: number;
  mtlsAutoRotateEnabled?: boolean;
  clientCertPem?: string;
}

export function allocateTenantHsmSlot(input: AllocateTenantHsmSlotInput): {
  allocation?: TenantHsmSlotAllocation;
  auditEntry?: ServerHsmAuditEntry;
  error?: string;
} {
  initTenantSlotsIfNeeded();

  const tenantName = String(input.tenantName || '').trim().slice(0, 72);
  if (tenantName.length < 2) {
    return { error: 'Tenant name must be at least 2 characters.' };
  }

  const sector = String(input.sector || 'Enterprise Cloud Security').trim().slice(0, 64);
  const jurisdiction = String(input.jurisdiction || 'EU-FR (ISO 27001 / NIS2)').trim().slice(0, 48);

  const providerRaw = String(input.hsmProvider || 'THALES_LUNA_HSM7') as MultiTenantHsmProvider;
  if (!ALLOWED_PROVIDERS.has(providerRaw)) {
    return { error: 'Unsupported HSM provider selected.' };
  }

  const tierRaw = String(input.isolationTier || 'DEDICATED_SLOT_FIPS_L3') as TenantIsolationTier;
  if (!ALLOWED_TIERS.has(tierRaw)) {
    return { error: 'Unsupported cryptographic isolation tier.' };
  }

  const mechRaw = String(input.mechanism || 'CKM_ML_KEM_KEY_PAIR_GEN') as ServerHsmCipherMechanism;
  if (!ALLOWED_MECHANISMS.has(mechRaw)) {
    return { error: 'Unsupported PKCS#11 cryptographic mechanism.' };
  }

  // Pick requested appliance if it matches provider, otherwise least-loaded matching appliance
  let appliance = HSM_APPLIANCE_CHASSIS.find(
    (a) => a.applianceId === input.hsmApplianceId && a.provider === providerRaw
  );
  if (!appliance) {
    const candidates = HSM_APPLIANCE_CHASSIS.filter((a) => a.provider === providerRaw);
    candidates.sort((a, b) => {
      const countA = tenantSlots.filter((t) => t.hsmApplianceId === a.applianceId).length;
      const countB = tenantSlots.filter((t) => t.hsmApplianceId === b.applianceId).length;
      return countA - countB;
    });
    appliance = candidates[0];
  }

  if (!appliance) {
    return { error: 'No eligible HSM appliance chassis available for provider.' };
  }

  const usedOnChassis = new Set(
    tenantSlots
      .filter((t) => t.hsmApplianceId === appliance.applianceId)
      .map((t) => t.slotNumeric)
  );
  if (usedOnChassis.size >= appliance.maxSlots) {
    return { error: `Appliance ${appliance.applianceId} has reached its maximum isolated slot capacity.` };
  }

  // Strictly allocate the lowest unused hardware slot offset to guarantee zero slot collisions
  let nextSlotNumeric = appliance.slotPrefixHex + 1;
  while (usedOnChassis.has(nextSlotNumeric)) {
    nextSlotNumeric += 1;
  }

  const slotId = formatSlotHex(nextSlotNumeric);
  const seqNum = tenantSlots.length + 1;
  const slug = tenantName
    .toUpperCase()
    .replace(/[^A-Z0-9]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 14) || 'TENANT';
  const tenantId = `TENANT-${slug.slice(0, 4)}-${String(seqNum).padStart(2, '0')}`;
  const vni = 60000 + seqNum * 137;
  const vrfVni = `VRF-${slug.slice(0, 4)}-${vni} / VNI ${vni}`;
  const partitionLabel = `PART_TENANT_${slug}_${String(seqNum).padStart(2, '0')}`;
  const kekRandom = crypto.randomBytes(2).toString('hex').toUpperCase();
  const kekDomainId = `KEK-DOM-${jurisdiction.slice(0, 2).toUpperCase()}-${vni}-${kekRandom}`;
  const nowUtc = new Date().toISOString();
  const opsQuota = Math.max(
    400,
    Math.min(10000, Math.round(Number(input.opsQuotaPerSec ?? (appliance.openSource ? 1600 : 3500))))
  );

  const mtlsAlgorithmRaw = String(input.mtlsCertAlgorithm || 'ML_DSA_65_HYBRID') as MtlsCertKeyAlgorithm;
  const mtlsCertAlgorithm: MtlsCertKeyAlgorithm = ALLOWED_MTLS_ALGORITHMS.has(mtlsAlgorithmRaw)
    ? mtlsAlgorithmRaw
    : 'ML_DSA_65_HYBRID';
  const mtlsValidityDays = Math.max(
    7,
    Math.min(365, Math.round(Number(input.mtlsCertValidityDays ?? 90)))
  );
  const certCheck = parseAndValidatePublicClientCertPem(input.clientCertPem);
  if (certCheck.error) {
    return { error: certCheck.error };
  }

  const defaultSubject = `CN=${slug.toLowerCase()}-hsm-client.aegiscore.sec, O=${tenantName}, OU=Isolated-Slot-${slotId}`;
  const mtlsClientCaSubject = certCheck.parsed?.subject || defaultSubject;
  const mtlsCertSerial =
    certCheck.parsed?.serialNumber ||
    makeCertSerial(`SERIAL|${tenantId}|1|${slotId}|${nowUtc}`);
  const mtlsCertFingerprintSha256 =
    certCheck.parsed?.fingerprint256 ||
    makeCertFingerprint256(`FP256|${tenantId}|1|${mtlsClientCaSubject}|${nowUtc}`);
  const mtlsCertExpiresAtUtc =
    certCheck.parsed?.expiresAtUtc || addDaysIso(nowUtc, mtlsValidityDays);

  const allocation: TenantHsmSlotAllocation = {
    tenantId,
    tenantName,
    sector,
    jurisdiction,
    vrfVni,
    hsmProvider: appliance.provider,
    hsmProviderLabel: appliance.providerLabel,
    hsmApplianceId: appliance.applianceId,
    hostname: appliance.hostname,
    slotId,
    slotNumeric: nextSlotNumeric,
    partitionLabel,
    isolationTier: tierRaw,
    kekDomainId,
    mtlsClientCaSubject,
    mtlsCertSerial,
    mtlsCertFingerprintSha256,
    mtlsCertAlgorithm,
    mtlsCertEpoch: 1,
    mtlsCertValidityDays: mtlsValidityDays,
    mtlsCertExpiresAtUtc,
    mtlsLastRotatedUtc: nowUtc,
    mtlsAutoRotateEnabled: input.mtlsAutoRotateEnabled !== false,
    mechanism: mechRaw,
    keyEpoch: 1,
    activeFingerprint: makeFingerprint(`${tenantId}:1:${appliance.applianceId}:${slotId}:${nowUtc}`),
    quorumPolicy:
      tierRaw === 'AIRGAPPED_QUORUM_SLOT'
        ? '4-of-5 Air-Gapped Dual-Custody'
        : appliance.openSource
          ? '3-of-5 Open-Source Operator Quorum'
          : '3-of-5 M-of-N PED Quorum',
    status: 'ACTIVE',
    createdAtUtc: nowUtc,
    lastRotatedUtc: nowUtc,
    opsQuotaPerSec: opsQuota,
    openSourceStack: appliance.openSource,
    isolationAttestationSha256: computeIsolationAttestation(
      tenantId,
      appliance.applianceId,
      slotId,
      kekDomainId,
      1
    ),
  };

  tenantSlots = [allocation, ...tenantSlots];

  const auditResult = appendHsmAuditEntryOnServer({
    eventType: 'MANUAL_KEY_ROTATION',
    nodeId: appliance.applianceId,
    hostname: appliance.hostname,
    vendor: appliance.provider === 'THALES_LUNA_HSM7' ? 'THALES_LUNA_HSM7' : 'NITROKEY_NETHSM',
    vendorDisplay: appliance.providerLabel,
    partitionLabel,
    slotId,
    mechanism: mechRaw,
    previousEpoch: 0,
    newEpoch: 1,
    previousFingerprint: 'sha256:unallocated-hardware-slot',
    newFingerprint: allocation.activeFingerprint,
    triggerSource: `Multi-Tenant Slot Allocator (${tenantId})`,
    quorumWitness: allocation.quorumPolicy,
    zeroizedRetiredSlot: false,
    latencyMs: appliance.openSource ? 96 : 64,
    cliCommand:
      appliance.provider === 'THALES_LUNA_HSM7'
        ? `lunacm -c "partition create -name ${partitionLabel} -slot ${slotId} -domain ${kekDomainId}"`
        : appliance.provider === 'NITROKEY_NETHSM'
          ? `nitropy nethsm keys generate --namespace ${tenantId.toLowerCase()} --slot ${slotId} --mechanism ${mechRaw}`
          : `pkcs11-tool --module libcryptech-pkcs11.so --init-token --slot ${slotId} --label ${partitionLabel}`,
    status: 'ATTESTED',
    summary: `Allocated isolated multi-tenant HSM slot ${slotId} on ${appliance.applianceId} for ${tenantName} (${kekDomainId}) with zero cross-tenant KEK overlap.`,
  });

  return {
    allocation,
    auditEntry: auditResult.entry,
  };
}

export function rotateTenantHsmSlot(
  tenantId: string,
  input: { mechanism?: string; reason?: string }
): {
  allocation?: TenantHsmSlotAllocation;
  auditEntry?: ServerHsmAuditEntry;
  error?: string;
} {
  initTenantSlotsIfNeeded();

  const idx = tenantSlots.findIndex((t) => t.tenantId === tenantId);
  if (idx === -1) {
    return { error: `Tenant HSM slot '${tenantId}' not found.` };
  }

  const current = tenantSlots[idx];
  if (current.status === 'ZEROIZED') {
    return { error: `Tenant slot ${current.slotId} (${current.tenantName}) has been zeroized and cannot be rotated.` };
  }

  const mechanism =
    input.mechanism && ALLOWED_MECHANISMS.has(input.mechanism as ServerHsmCipherMechanism)
      ? (input.mechanism as ServerHsmCipherMechanism)
      : current.mechanism;
  const nowUtc = new Date().toISOString();
  const nextEpoch = current.keyEpoch + 1;
  const prevFingerprint = current.activeFingerprint;
  const nextFingerprint = makeFingerprint(
    `${current.tenantId}:${nextEpoch}:${current.hsmApplianceId}:${current.slotId}:${nowUtc}`
  );

  const updated: TenantHsmSlotAllocation = {
    ...current,
    mechanism,
    keyEpoch: nextEpoch,
    activeFingerprint: nextFingerprint,
    lastRotatedUtc: nowUtc,
    isolationAttestationSha256: computeIsolationAttestation(
      current.tenantId,
      current.hsmApplianceId,
      current.slotId,
      current.kekDomainId,
      nextEpoch
    ),
  };

  tenantSlots = tenantSlots.map((item, i) => (i === idx ? updated : item));

  const reason = String(input.reason || 'Isolated per-tenant cryptographic epoch rotation').slice(0, 120);
  const auditResult = appendHsmAuditEntryOnServer({
    eventType: 'MANUAL_KEY_ROTATION',
    nodeId: current.hsmApplianceId,
    hostname: current.hostname,
    vendor: current.hsmProvider === 'THALES_LUNA_HSM7' ? 'THALES_LUNA_HSM7' : 'NITROKEY_NETHSM',
    vendorDisplay: current.hsmProviderLabel,
    partitionLabel: current.partitionLabel,
    slotId: current.slotId,
    mechanism,
    previousEpoch: current.keyEpoch,
    newEpoch: nextEpoch,
    previousFingerprint: prevFingerprint,
    newFingerprint: nextFingerprint,
    triggerSource: `Tenant Slot Rotation (${current.tenantId})`,
    quorumWitness: current.quorumPolicy,
    zeroizedRetiredSlot: true,
    latencyMs: current.openSourceStack ? 112 : 74,
    cliCommand:
      current.hsmProvider === 'THALES_LUNA_HSM7'
        ? `lunacm -c "slot set -slot ${current.slotId} && partition rotate -mech ${mechanism} -zeroize-retired"`
        : `nitropy nethsm keys rotate --namespace ${current.tenantId.toLowerCase()} --slot ${current.slotId} --zeroize-previous`,
    status: 'VERIFIED',
    summary: `Rotated isolated tenant slot ${current.slotId} (${current.tenantName}) from epoch v${current.keyEpoch} to v${nextEpoch}. Reason: ${reason}. Zero impact on sibling tenants.`,
  });

  return {
    allocation: updated,
    auditEntry: auditResult.entry,
  };
}

export function zeroizeTenantHsmSlot(
  tenantId: string,
  reason?: string
): {
  allocation?: TenantHsmSlotAllocation;
  auditEntry?: ServerHsmAuditEntry;
  error?: string;
} {
  initTenantSlotsIfNeeded();

  const idx = tenantSlots.findIndex((t) => t.tenantId === tenantId);
  if (idx === -1) {
    return { error: `Tenant HSM slot '${tenantId}' not found.` };
  }

  const current = tenantSlots[idx];
  if (current.status === 'ZEROIZED') {
    return { error: `Tenant slot ${current.slotId} is already zeroized.` };
  }

  const nowUtc = new Date().toISOString();
  const prevFingerprint = current.activeFingerprint;
  const zeroizedFingerprint = 'sha256:000000000000...nist80088-purged';
  const cleanReason = String(reason || 'Tenant offboarding cryptographic shred (NIST SP 800-88 Rev.1)').slice(
    0,
    140
  );

  const updated: TenantHsmSlotAllocation = {
    ...current,
    status: 'ZEROIZED',
    activeFingerprint: zeroizedFingerprint,
    lastRotatedUtc: nowUtc,
    opsQuotaPerSec: 0,
    isolationAttestationSha256: computeIsolationAttestation(
      current.tenantId,
      current.hsmApplianceId,
      current.slotId,
      `${current.kekDomainId}:ZEROIZED`,
      current.keyEpoch
    ),
  };

  tenantSlots = tenantSlots.map((item, i) => (i === idx ? updated : item));

  const auditResult = appendHsmAuditEntryOnServer({
    eventType: 'SLOT_ZEROIZATION',
    nodeId: current.hsmApplianceId,
    hostname: current.hostname,
    vendor: current.hsmProvider === 'THALES_LUNA_HSM7' ? 'THALES_LUNA_HSM7' : 'NITROKEY_NETHSM',
    vendorDisplay: current.hsmProviderLabel,
    partitionLabel: current.partitionLabel,
    slotId: current.slotId,
    mechanism: current.mechanism,
    previousEpoch: current.keyEpoch,
    newEpoch: current.keyEpoch,
    previousFingerprint: prevFingerprint,
    newFingerprint: zeroizedFingerprint,
    triggerSource: `Tenant Cryptographic Shred (${current.tenantId})`,
    quorumWitness: current.quorumPolicy,
    zeroizedRetiredSlot: true,
    latencyMs: 58,
    cliCommand:
      current.hsmProvider === 'THALES_LUNA_HSM7'
        ? `lunacm -c "slot set -slot ${current.slotId} && partition zeroize -force -nist800-88"`
        : `nitropy nethsm namespaces delete --namespace ${current.tenantId.toLowerCase()} --zeroize-slot ${current.slotId}`,
    status: 'ATTESTED',
    summary: `Zeroized isolated tenant slot ${current.slotId} (${current.tenantName}) per NIST SP 800-88 Rev.1. Reason: ${cleanReason}. Sibling partitions unaffected.`,
  });

  return {
    allocation: updated,
    auditEntry: auditResult.entry,
  };
}

export interface RotateTenantMtlsCertInput {
  keyAlgorithm?: string;
  validityDays?: number;
  certCn?: string;
  clientCertPem?: string;
  revokePreviousSerial?: boolean;
  autoRotateEnabled?: boolean;
  reason?: string;
}

export function rotateTenantMtlsCertificate(
  tenantId: string,
  input: RotateTenantMtlsCertInput
): {
  allocation?: TenantHsmSlotAllocation;
  receipt?: TenantMtlsRotationReceipt;
  auditEntry?: ServerHsmAuditEntry;
  error?: string;
} {
  initTenantSlotsIfNeeded();

  const idx = tenantSlots.findIndex((t) => t.tenantId === tenantId);
  if (idx === -1) {
    return { error: `Tenant HSM slot '${tenantId}' not found.` };
  }

  const current = tenantSlots[idx];
  if (current.status === 'ZEROIZED') {
    return {
      error: `Tenant slot ${current.slotId} (${current.tenantName}) is zeroized and cannot rotate mTLS client certificates.`,
    };
  }

  const certCheck = parseAndValidatePublicClientCertPem(input.clientCertPem);
  if (certCheck.error) {
    return { error: certCheck.error };
  }

  const algoRaw = String(input.keyAlgorithm || current.mtlsCertAlgorithm) as MtlsCertKeyAlgorithm;
  if (!ALLOWED_MTLS_ALGORITHMS.has(algoRaw)) {
    return { error: 'Unsupported mTLS certificate key algorithm.' };
  }

  const validityDays = Math.max(
    7,
    Math.min(365, Math.round(Number(input.validityDays ?? current.mtlsCertValidityDays ?? 90)))
  );
  const nowUtc = new Date().toISOString();
  const nextCertEpoch = current.mtlsCertEpoch + 1;
  const previousSerial = current.mtlsCertSerial;
  const revokePreviousSerial = input.revokePreviousSerial !== false;

  const customCn = String(input.certCn || '').trim().replace(/[^a-zA-Z0-9.-]/g, '').slice(0, 64);
  const newSubject =
    certCheck.parsed?.subject ||
    (customCn
      ? `CN=${customCn}, O=${current.tenantName}, OU=Isolated-Slot-${current.slotId}`
      : current.mtlsClientCaSubject);
  const newSerial =
    certCheck.parsed?.serialNumber ||
    makeCertSerial(`MTLS_ROTATE|${current.tenantId}|${nextCertEpoch}|${algoRaw}|${nowUtc}`);
  const newFingerprintSha256 =
    certCheck.parsed?.fingerprint256 ||
    makeCertFingerprint256(`MTLS_FP|${current.tenantId}|${newSerial}|${newSubject}`);
  const newExpiresAtUtc = certCheck.parsed?.expiresAtUtc || addDaysIso(nowUtc, validityDays);

  const cliCommand =
    current.hsmProvider === 'THALES_LUNA_HSM7'
      ? `vtl createCert -n ${current.hostname} -c "${newSubject}" && lunacm -c "client assignPartition -client ${current.tenantId.toLowerCase()} -partition ${current.partitionLabel} -slot ${current.slotId}"`
      : `nitropy nethsm --host https://${current.hostname}:8443 system config tls-cert-rotate --namespace ${current.tenantId.toLowerCase()} --slot ${current.slotId} --alg ${algoRaw}`;

  const updated: TenantHsmSlotAllocation = {
    ...current,
    mtlsClientCaSubject: newSubject,
    mtlsCertSerial: newSerial,
    mtlsCertFingerprintSha256: newFingerprintSha256,
    mtlsCertAlgorithm: algoRaw,
    mtlsCertEpoch: nextCertEpoch,
    mtlsCertValidityDays: validityDays,
    mtlsCertExpiresAtUtc: newExpiresAtUtc,
    mtlsLastRotatedUtc: nowUtc,
    mtlsAutoRotateEnabled:
      typeof input.autoRotateEnabled === 'boolean'
        ? input.autoRotateEnabled
        : current.mtlsAutoRotateEnabled,
    isolationAttestationSha256: computeIsolationAttestation(
      current.tenantId,
      current.hsmApplianceId,
      current.slotId,
      `${current.kekDomainId}:MTLS-v${nextCertEpoch}`,
      current.keyEpoch
    ),
  };

  tenantSlots = tenantSlots.map((item, i) => (i === idx ? updated : item));

  const reason = String(input.reason || 'Scheduled mTLS client certificate rotation').slice(0, 120);
  const auditResult = appendHsmAuditEntryOnServer({
    eventType: 'MANUAL_KEY_ROTATION',
    nodeId: current.hsmApplianceId,
    hostname: current.hostname,
    vendor: current.hsmProvider === 'THALES_LUNA_HSM7' ? 'THALES_LUNA_HSM7' : 'NITROKEY_NETHSM',
    vendorDisplay: current.hsmProviderLabel,
    partitionLabel: current.partitionLabel,
    slotId: current.slotId,
    mechanism: current.mechanism,
    previousEpoch: current.mtlsCertEpoch,
    newEpoch: nextCertEpoch,
    previousFingerprint: `mtls:${previousSerial.slice(0, 14)}`,
    newFingerprint: `mtls:${newSerial.slice(0, 14)}`,
    triggerSource: `HSM mTLS Cert Wizard (${current.tenantId})`,
    quorumWitness: current.quorumPolicy,
    zeroizedRetiredSlot: revokePreviousSerial,
    latencyMs: current.openSourceStack ? 84 : 52,
    cliCommand,
    status: 'ATTESTED',
    summary: `Rotated mTLS client X.509 certificate for ${current.tenantName} on slot ${current.slotId} (${algoRaw}, v${current.mtlsCertEpoch} -> v${nextCertEpoch}, serial ${newSerial.slice(0, 12)}). ${revokePreviousSerial ? 'Previous serial revoked via CRL/OCSP.' : 'Grace overlap active.'} Reason: ${reason}.`,
  });

  const receipt: TenantMtlsRotationReceipt = {
    rotationId: `MTLS-ROT-${Date.now().toString(36).toUpperCase()}`,
    tenantId: current.tenantId,
    tenantName: current.tenantName,
    hsmProvider: current.hsmProvider,
    hsmApplianceId: current.hsmApplianceId,
    slotId: current.slotId,
    partitionLabel: current.partitionLabel,
    previousSerial,
    newSerial,
    previousCertEpoch: current.mtlsCertEpoch,
    newCertEpoch: nextCertEpoch,
    subject: newSubject,
    keyAlgorithm: algoRaw,
    fingerprintSha256: newFingerprintSha256,
    expiresAtUtc: newExpiresAtUtc,
    previousSerialRevoked: revokePreviousSerial,
    validationSource: certCheck.parsed ? 'CLIENT_X509_PEM' : 'HSM_ISSUED_CSR_SIGN',
    cliCommand,
    rotatedAtUtc: nowUtc,
    auditId: auditResult.entry?.auditId,
  };

  return {
    allocation: updated,
    receipt,
    auditEntry: auditResult.entry,
  };
}

