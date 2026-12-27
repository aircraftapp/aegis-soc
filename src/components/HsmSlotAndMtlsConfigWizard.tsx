import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowLeft,
  ArrowRight,
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  FileKey2,
  KeyRound,
  Lock,
  RefreshCw,
  Server,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  Terminal,
} from 'lucide-react';

type WizardMode = 'AUTO_KEYGEN' | 'ALLOCATE_SLOT' | 'ROTATE_MTLS';
type WizardProvider = 'THALES_LUNA_HSM7' | 'NITROKEY_NETHSM';
type AutoKeygenProvider =
  | 'THALES_LUNA_HSM7'
  | 'NITROKEY_NETHSM'
  | 'CRYPTECH_ALPHA_OPEN'
  | 'SOFTHSM_V2_PKCS11';
type WizardIsolationTier =
  | 'DEDICATED_SLOT_FIPS_L3'
  | 'DEDICATED_PARTITION_HA'
  | 'AIRGAPPED_QUORUM_SLOT';
type WizardMechanism =
  | 'CKM_ML_KEM_KEY_PAIR_GEN'
  | 'CKM_ML_DSA_KEY_PAIR_GEN'
  | 'CKM_AES_KEY_WRAP_KWP'
  | 'CKM_SLH_DSA_KEY_PAIR_GEN';
type MtlsAlgo = 'ML_DSA_65_HYBRID' | 'ECDSA_P384' | 'ED25519' | 'RSA_4096';
type AutomatedKeygenProfile =
  | 'PQC_ML_KEM_1024_HYBRID'
  | 'PQC_ML_DSA_65_SIGNING'
  | 'FIPS_AES_256_KWP_MASTER'
  | 'ECDSA_P384_FIPS_ROOT';
type AutomatedKeygenMtlsMode =
  | 'SERVER_MANAGED_MTLS_CA'
  | 'CLIENT_X509_PEM'
  | 'PROXY_MTLS_HEADER';

interface WizardApplianceDto {
  applianceId: string;
  hostname: string;
  provider: string;
  providerLabel: string;
  openSource: boolean;
  licenseOrCertification: string;
  region: string;
  maxSlots: number;
  firmwareVersion: string;
  pkcs11Version: string;
  allocatedSlotsCount: number;
  availableSlotsCount: number;
}

interface WizardTenantDto {
  tenantId: string;
  tenantName: string;
  sector: string;
  jurisdiction: string;
  vrfVni: string;
  hsmProvider: string;
  hsmProviderLabel: string;
  hsmApplianceId: string;
  hostname: string;
  slotId: string;
  partitionLabel: string;
  isolationTier: WizardIsolationTier;
  kekDomainId: string;
  mtlsClientCaSubject: string;
  mtlsCertSerial: string;
  mtlsCertFingerprintSha256: string;
  mtlsCertAlgorithm: MtlsAlgo;
  mtlsCertEpoch: number;
  mtlsCertValidityDays: number;
  mtlsCertExpiresAtUtc: string;
  mtlsLastRotatedUtc: string;
  mtlsAutoRotateEnabled: boolean;
  mechanism: WizardMechanism;
  keyEpoch: number;
  status: 'ACTIVE' | 'ZEROIZED';
  opsQuotaPerSec: number;
}

interface MtlsRotationReceiptDto {
  rotationId: string;
  tenantId: string;
  tenantName: string;
  hsmProvider: string;
  hsmApplianceId: string;
  slotId: string;
  partitionLabel: string;
  previousSerial: string;
  newSerial: string;
  previousCertEpoch: number;
  newCertEpoch: number;
  subject: string;
  keyAlgorithm: MtlsAlgo;
  fingerprintSha256: string;
  expiresAtUtc: string;
  previousSerialRevoked: boolean;
  validationSource: 'CLIENT_X509_PEM' | 'HSM_ISSUED_CSR_SIGN';
  cliCommand: string;
  rotatedAtUtc: string;
  auditId?: string;
}

interface AutomatedKeygenStageLogDto {
  stage: string;
  status: 'PASSED';
  durationMs: number;
  detail: string;
}

interface AutomatedKeygenReceiptDto {
  keygenId: string;
  generatedAtUtc: string;
  keyProfile: AutomatedKeygenProfile;
  keyHandle: string;
  keyCheckValueSha256: string;
  publicKeySpkiPem: string | null;
  publicKeySha256: string;
  attestationSha512: string;
  entropySource: string;
  privateKeyExportable: false;
  mtlsVerification: {
    verified: true;
    mode: AutomatedKeygenMtlsMode;
    tlsProtocol: 'TLSv1.3';
    cipherSuite: 'TLS_AES_256_GCM_SHA384';
    subject: string;
    issuer: string;
    serialNumber: string;
    fingerprintSha256: string;
    caPinned: boolean;
    verifiedAtUtc: string;
  };
  stages: AutomatedKeygenStageLogDto[];
  allocation: WizardTenantDto;
  auditId?: string;
}

interface HsmSlotAndMtlsConfigWizardProps {
  compact?: boolean;
  refreshSignal?: number;
  onWizardCommitted?: (notice: string) => void;
}

const AUTO_KEYGEN_STEPS = [
  '1. Tenant & HSM Chassis',
  '2. Cryptographic Key Profile',
  '3. mTLS Verification Gate',
  '4. Verify & Generate Key',
];

const ALLOCATE_STEPS = [
  '1. Hardware & Tenant',
  '2. Slot Isolation & PQC',
  '3. mTLS Certificate Policy',
  '4. Review & Provision',
];

const ROTATE_STEPS = [
  '1. Select Tenant Slot',
  '2. Certificate Policy',
  '3. Public X.509 PEM',
  '4. Review & Rotate',
];

const AUTO_KEYGEN_PROFILES: Array<{
  id: AutomatedKeygenProfile;
  title: string;
  standard: string;
  outputType: string;
  detail: string;
}> = [
  {
    id: 'PQC_ML_KEM_1024_HYBRID',
    title: 'ML-KEM-1024 + X25519 Hybrid KEM',
    standard: 'NIST FIPS 203 · RFC 9180',
    outputType: 'SPKI Public Key PEM + KCV',
    detail:
      'Post-quantum key encapsulation keypair for cross-border TLS 1.3 and sovereign tenant KEK wrapping.',
  },
  {
    id: 'PQC_ML_DSA_65_SIGNING',
    title: 'ML-DSA-65 + Ed25519 Hybrid Signing',
    standard: 'NIST FIPS 204 · RFC 8032',
    outputType: 'SPKI Public Key PEM + KCV',
    detail:
      'High-assurance digital signature keypair for STIX bundle sealing, firmware attestation, and audit signing.',
  },
  {
    id: 'FIPS_AES_256_KWP_MASTER',
    title: 'AES-256-KWP Master Wrapping Key',
    standard: 'NIST SP 800-38F · PKCS#11 v3.0',
    outputType: 'Non-Exportable KCV Digest Only',
    detail:
      'Hardware-resident symmetric master key with CKA_EXTRACTABLE=FALSE for isolated envelope encryption.',
  },
  {
    id: 'ECDSA_P384_FIPS_ROOT',
    title: 'ECDSA P-384 + SLH-DSA Root Key',
    standard: 'FIPS 186-5 · NIST FIPS 205',
    outputType: 'SPKI Public Key PEM + KCV',
    detail:
      'Long-lived tenant subordinate CA root keypair bound to dedicated hardware slot custody.',
  },
];

const AUTO_KEYGEN_PROVIDERS: Array<{
  id: AutoKeygenProvider;
  label: string;
  badge: string;
  detail: string;
}> = [
  {
    id: 'THALES_LUNA_HSM7',
    label: 'Thales Luna HSM-7',
    badge: 'FIPS 140-3 Level 3',
    detail: 'Dedicated A790 hardware slots in Paris, Frankfurt, and New York with sub-2.5 ms latency.',
  },
  {
    id: 'NITROKEY_NETHSM',
    label: 'Nitrokey NetHSM',
    badge: 'Open-Source Rust',
    detail: 'Auditable Apache-2.0 Rust HSM appliance with isolated namespaces and native REST + PKCS#11.',
  },
  {
    id: 'CRYPTECH_ALPHA_OPEN',
    label: 'CrypTech Alpha FPGA',
    badge: 'BSD-3 Open Hardware',
    detail: 'Auditable FPGA open hardware security module with transparent Verilog TRNG and Verilog AES/SHA cores.',
  },
  {
    id: 'SOFTHSM_V2_PKCS11',
    label: 'SoftHSMv2 PKCS#11',
    badge: 'OpenDNSSEC Sandbox',
    detail: 'Isolated PKCS#11 v2.40 software token slot for staging tenant mTLS and CI cryptographic validation.',
  },
];

const MTLS_ALGO_LABELS: Record<MtlsAlgo, string> = {
  ML_DSA_65_HYBRID: 'ML-DSA-65 Hybrid (NIST FIPS 204)',
  ECDSA_P384: 'ECDSA P-384 (CNSA 1.0 / FIPS 186-5)',
  ED25519: 'Ed25519 (RFC 8032 / NetHSM Native)',
  RSA_4096: 'RSA-4096 PSS (Legacy Enterprise)',
};

const MECH_LABELS: Record<WizardMechanism, string> = {
  CKM_ML_KEM_KEY_PAIR_GEN: 'ML-KEM-1024 Key Encapsulation (FIPS 203)',
  CKM_ML_DSA_KEY_PAIR_GEN: 'ML-DSA-65 Digital Signature (FIPS 204)',
  CKM_AES_KEY_WRAP_KWP: 'AES-256-KWP Key Wrap (SP 800-38F)',
  CKM_SLH_DSA_KEY_PAIR_GEN: 'SLH-DSA-256f Stateless Hash Sig (FIPS 205)',
};

const TIER_LABELS: Record<WizardIsolationTier, string> = {
  DEDICATED_SLOT_FIPS_L3: 'Dedicated Hardware Slot · FIPS 140-3 Level 3',
  DEDICATED_PARTITION_HA: 'Dedicated HA Partition · Active-Active Sync',
  AIRGAPPED_QUORUM_SLOT: 'Air-Gapped 4-of-5 Dual-Custody Quorum Slot',
};

export const HsmSlotAndMtlsConfigWizard: React.FC<HsmSlotAndMtlsConfigWizardProps> = ({
  compact = false,
  refreshSignal = 0,
  onWizardCommitted,
}) => {
  const [mode, setMode] = useState<WizardMode>('AUTO_KEYGEN');
  const [step, setStep] = useState<number>(0);

  // Live backend inventory
  const [appliances, setAppliances] = useState<WizardApplianceDto[]>([]);
  const [tenants, setTenants] = useState<WizardTenantDto[]>([]);
  const [loading, setLoading] = useState<boolean>(true);
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  // Mode 0: Automated Cryptographic Key Generation + mTLS Verification State
  const [autoProvider, setAutoProvider] = useState<AutoKeygenProvider>('THALES_LUNA_HSM7');
  const [autoApplianceId, setAutoApplianceId] = useState<string>('LUNA7-PAR-01');
  const [autoTenantName, setAutoTenantName] = useState<string>('');
  const [autoSector, setAutoSector] = useState<string>('Central Clearing & Sovereign Custody');
  const [autoJurisdiction, setAutoJurisdiction] = useState<string>('EU-FR (DORA / eIDAS2)');
  const [autoKeyProfile, setAutoKeyProfile] = useState<AutomatedKeygenProfile>('PQC_ML_KEM_1024_HYBRID');
  const [autoIsolationTier, setAutoIsolationTier] = useState<WizardIsolationTier>('DEDICATED_SLOT_FIPS_L3');
  const [autoOpsQuota, setAutoOpsQuota] = useState<number>(4000);
  const [autoMtlsMode, setAutoMtlsMode] = useState<AutomatedKeygenMtlsMode>('SERVER_MANAGED_MTLS_CA');
  const [autoMtlsAlgo, setAutoMtlsAlgo] = useState<MtlsAlgo>('ML_DSA_65_HYBRID');
  const [autoMtlsValidityDays, setAutoMtlsValidityDays] = useState<number>(90);
  const [autoMtlsAutoRotate, setAutoMtlsAutoRotate] = useState<boolean>(true);
  const [autoClientCertPem, setAutoClientCertPem] = useState<string>('');
  const [autoKeygenReceipt, setAutoKeygenReceipt] = useState<AutomatedKeygenReceiptDto | null>(null);

  // Mode 1: Hardware Slot Allocation Wizard State
  const [provider, setProvider] = useState<WizardProvider>('THALES_LUNA_HSM7');
  const [applianceId, setApplianceId] = useState<string>('LUNA7-PAR-01');
  const [tenantName, setTenantName] = useState<string>('');
  const [sector, setSector] = useState<string>('Sovereign Banking & Clearing');
  const [jurisdiction, setJurisdiction] = useState<string>('EU-FR (DORA / SecNumCloud)');
  const [isolationTier, setIsolationTier] = useState<WizardIsolationTier>('DEDICATED_SLOT_FIPS_L3');
  const [mechanism, setMechanism] = useState<WizardMechanism>('CKM_ML_KEM_KEY_PAIR_GEN');
  const [opsQuotaPerSec, setOpsQuotaPerSec] = useState<number>(3500);
  const [allocMtlsAlgo, setAllocMtlsAlgo] = useState<MtlsAlgo>('ML_DSA_65_HYBRID');
  const [allocMtlsValidityDays, setAllocMtlsValidityDays] = useState<number>(90);
  const [allocAutoRotate, setAllocAutoRotate] = useState<boolean>(true);
  const [allocClientCertPem, setAllocClientCertPem] = useState<string>('');
  const [allocatedResult, setAllocatedResult] = useState<{
    allocation: WizardTenantDto;
    auditId?: string;
  } | null>(null);

  // Mode 2: mTLS Client Certificate Rotation Wizard State
  const [selectedTenantId, setSelectedTenantId] = useState<string>('');
  const [rotMtlsAlgo, setRotMtlsAlgo] = useState<MtlsAlgo>('ML_DSA_65_HYBRID');
  const [rotValidityDays, setRotValidityDays] = useState<number>(90);
  const [rotCertCn, setRotCertCn] = useState<string>('');
  const [rotRevokePrevious, setRotRevokePrevious] = useState<boolean>(true);
  const [rotAutoRotate, setRotAutoRotate] = useState<boolean>(true);
  const [rotReason, setRotReason] = useState<string>(
    'Scheduled 90-day mTLS client X.509 rotation & CRL rollover'
  );
  const [rotClientCertPem, setRotClientCertPem] = useState<string>('');
  const [rotationReceipt, setRotationReceipt] = useState<MtlsRotationReceiptDto | null>(null);

  const loadInventory = useCallback(async () => {
    setLoading(true);
    try {
      const res = await fetch('/api/hsm/tenants');
      const data = await res.json();
      if (res.ok && data?.ok) {
        const loadedAppliances: WizardApplianceDto[] = Array.isArray(data.appliances)
          ? data.appliances
          : [];
        const loadedTenants: WizardTenantDto[] = Array.isArray(data.tenants) ? data.tenants : [];
        setAppliances(loadedAppliances);
        setTenants(loadedTenants);
        const firstActive = loadedTenants.find(
          (t) =>
            t.status === 'ACTIVE' &&
            (t.hsmProvider === 'THALES_LUNA_HSM7' || t.hsmProvider === 'NITROKEY_NETHSM')
        );
        setSelectedTenantId((prev) =>
          prev && loadedTenants.some((t) => t.tenantId === prev && t.status === 'ACTIVE')
            ? prev
            : firstActive?.tenantId || ''
        );
      }
    } catch {
      // Keep current state on transient poll failure
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadInventory();
  }, [loadInventory, refreshSignal]);

  const autoKeygenAppliances = useMemo(
    () => appliances.filter((a) => a.provider === autoProvider),
    [appliances, autoProvider]
  );

  useEffect(() => {
    if (
      autoKeygenAppliances.length > 0 &&
      !autoKeygenAppliances.some((a) => a.applianceId === autoApplianceId)
    ) {
      setAutoApplianceId(autoKeygenAppliances[0].applianceId);
    }
  }, [autoKeygenAppliances, autoApplianceId]);

  const selectedAutoChassis = useMemo(
    () =>
      autoKeygenAppliances.find((a) => a.applianceId === autoApplianceId) ||
      autoKeygenAppliances[0] ||
      null,
    [autoKeygenAppliances, autoApplianceId]
  );

  const wizardAppliances = useMemo(
    () => appliances.filter((a) => a.provider === provider),
    [appliances, provider]
  );

  useEffect(() => {
    if (wizardAppliances.length > 0 && !wizardAppliances.some((a) => a.applianceId === applianceId)) {
      setApplianceId(wizardAppliances[0].applianceId);
    }
  }, [wizardAppliances, applianceId]);

  const activeEligibleTenants = useMemo(
    () =>
      tenants.filter(
        (t) =>
          t.status === 'ACTIVE' &&
          (t.hsmProvider === 'THALES_LUNA_HSM7' || t.hsmProvider === 'NITROKEY_NETHSM')
      ),
    [tenants]
  );

  const selectedTenant = useMemo(
    () => activeEligibleTenants.find((t) => t.tenantId === selectedTenantId) || null,
    [activeEligibleTenants, selectedTenantId]
  );

  const selectedChassis = useMemo(
    () => wizardAppliances.find((a) => a.applianceId === applianceId) || wizardAppliances[0] || null,
    [wizardAppliances, applianceId]
  );

  const hasPrivateKeyWarning = useMemo(() => {
    const pem =
      mode === 'AUTO_KEYGEN'
        ? autoClientCertPem
        : mode === 'ALLOCATE_SLOT'
          ? allocClientCertPem
          : rotClientCertPem;
    return /PRIVATE KEY/i.test(pem);
  }, [mode, autoClientCertPem, allocClientCertPem, rotClientCertPem]);

  const previewCliCommand = useMemo(() => {
    if (mode === 'AUTO_KEYGEN') {
      const slug =
        autoTenantName
          .trim()
          .toUpperCase()
          .replace(/[^A-Z0-9]+/g, '_')
          .replace(/^_+|_+$/g, '')
          .slice(0, 14) || 'NEW_TENANT';
      const host = selectedAutoChassis?.hostname || 'luna7-eu-par01.aegiscore.sec';
      if (autoProvider === 'THALES_LUNA_HSM7') {
        return `vtl verifyClient -h ${host} -mtls ${autoMtlsMode} && lunacm -c "partition create -name PART_TENANT_${slug} -tier ${autoIsolationTier} && keygen -profile ${autoKeyProfile} -extractable false"`;
      }
      if (autoProvider === 'NITROKEY_NETHSM') {
        return `nitropy nethsm --host https://${host}:8443 namespaces add --namespace tenant-${slug.toLowerCase()} && nitropy nethsm keys generate --profile ${autoKeyProfile} --non-extractable && nitropy nethsm system config tls-cert-pin --mode ${autoMtlsMode}`;
      }
      if (autoProvider === 'CRYPTECH_ALPHA_OPEN') {
        return `cryptech_hsm_admin --host ${host} slot-allocate --tenant ${slug.toLowerCase()} && cryptech_keygen --profile ${autoKeyProfile} --mtls-gate ${autoMtlsMode}`;
      }
      return `softhsm2-util --init-token --free --label PART_TENANT_${slug} && pkcs11-tool --keygen --profile ${autoKeyProfile} --mtls-verify ${autoMtlsMode}`;
    }

    if (mode === 'ALLOCATE_SLOT') {
      const slug =
        tenantName
          .trim()
          .toUpperCase()
          .replace(/[^A-Z0-9]+/g, '_')
          .replace(/^_+|_+$/g, '')
          .slice(0, 14) || 'NEW_TENANT';
      const host = selectedChassis?.hostname || 'luna7-eu-par01.aegiscore.sec';
      if (provider === 'THALES_LUNA_HSM7') {
        return `lunacm -c "partition create -name PART_TENANT_${slug} -mech ${mechanism} -tier ${isolationTier}" && vtl addClient -n ${slug.toLowerCase()} -h ${host} -alg ${allocMtlsAlgo} -days ${allocMtlsValidityDays}`;
      }
      return `nitropy nethsm --host https://${host}:8443 namespaces add --namespace tenant-${slug.toLowerCase()} && nitropy nethsm keys generate --mechanism ${mechanism} && nitropy nethsm system config tls-cert-pin --alg ${allocMtlsAlgo} --days ${allocMtlsValidityDays}`;
    }

    if (!selectedTenant) return '';
    if (selectedTenant.hsmProvider === 'THALES_LUNA_HSM7') {
      return `vtl createCert -n ${selectedTenant.hostname} -alg ${rotMtlsAlgo} -days ${rotValidityDays} && lunacm -c "client assignPartition -client ${selectedTenant.tenantId.toLowerCase()} -partition ${selectedTenant.partitionLabel} -slot ${selectedTenant.slotId}"`;
    }
    return `nitropy nethsm --host https://${selectedTenant.hostname}:8443 system config tls-cert-rotate --namespace ${selectedTenant.tenantId.toLowerCase()} --slot ${selectedTenant.slotId} --alg ${rotMtlsAlgo} --days ${rotValidityDays}`;
  }, [
    mode,
    autoTenantName,
    selectedAutoChassis,
    autoProvider,
    autoMtlsMode,
    autoIsolationTier,
    autoKeyProfile,
    tenantName,
    selectedChassis,
    provider,
    mechanism,
    isolationTier,
    allocMtlsAlgo,
    allocMtlsValidityDays,
    selectedTenant,
    rotMtlsAlgo,
    rotValidityDays,
  ]);

  const canAdvance = useMemo(() => {
    if (hasPrivateKeyWarning) return false;
    if (mode === 'AUTO_KEYGEN') {
      if (step === 0) return autoTenantName.trim().length >= 2 && Boolean(selectedAutoChassis);
      if (step === 2 && autoMtlsMode === 'CLIENT_X509_PEM') {
        return autoClientCertPem.includes('-----BEGIN CERTIFICATE-----');
      }
      return true;
    }
    if (mode === 'ALLOCATE_SLOT') {
      if (step === 0) return tenantName.trim().length >= 2 && Boolean(selectedChassis);
      return true;
    }
    if (step === 0) return Boolean(selectedTenant);
    return true;
  }, [
    hasPrivateKeyWarning,
    mode,
    step,
    autoTenantName,
    selectedAutoChassis,
    autoMtlsMode,
    autoClientCertPem,
    tenantName,
    selectedChassis,
    selectedTenant,
  ]);

  const handleSwitchMode = (nextMode: WizardMode) => {
    setMode(nextMode);
    setStep(0);
    setErrorMsg(null);
    setAutoKeygenReceipt(null);
    setAllocatedResult(null);
    setRotationReceipt(null);
  };

  const handleCopy = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => undefined);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 1800);
  };

  const handleDownloadJson = (filename: string, payload: unknown) => {
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleDownloadText = (filename: string, content: string, mime = 'application/x-pem-file') => {
    const blob = new Blob([content], { type: `${mime};charset=utf-8` });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  const handleCommitAutoKeygen = async () => {
    if (hasPrivateKeyWarning) {
      setErrorMsg('Private key blocks cannot be submitted. Provide only a public X.509 certificate PEM.');
      return;
    }
    if (autoMtlsMode === 'CLIENT_X509_PEM' && !autoClientCertPem.includes('-----BEGIN CERTIFICATE-----')) {
      setErrorMsg('Paste a valid public X.509 certificate PEM (-----BEGIN CERTIFICATE-----) to verify mTLS.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/hsm/tenants/automated-keygen', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantName: autoTenantName.trim(),
          sector: autoSector.trim(),
          jurisdiction: autoJurisdiction.trim(),
          hsmProvider: autoProvider,
          hsmApplianceId: selectedAutoChassis?.applianceId,
          isolationTier: autoIsolationTier,
          keyProfile: autoKeyProfile,
          opsQuotaPerSec: autoOpsQuota,
          mtlsMode: autoMtlsMode,
          mtlsCertAlgorithm: autoMtlsAlgo,
          mtlsCertValidityDays: autoMtlsValidityDays,
          mtlsAutoRotateEnabled: autoMtlsAutoRotate,
          clientCertPem: autoMtlsMode === 'CLIENT_X509_PEM' ? autoClientCertPem.trim() : undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok || !data?.receipt) {
        throw new Error(data?.error || 'Automated cryptographic key generation failed.');
      }
      if (data.state) {
        setAppliances(data.state.appliances ?? []);
        setTenants(data.state.tenants ?? []);
      }
      const rcpt = data.receipt as AutomatedKeygenReceiptDto;
      setAutoKeygenReceipt(rcpt);
      setSelectedTenantId(rcpt.allocation.tenantId);
      onWizardCommitted?.(
        `Automated Keygen verified mTLS (${rcpt.mtlsVerification.mode}) and provisioned ${rcpt.keyProfile} key handle ${rcpt.keyHandle} on isolated slot ${rcpt.allocation.slotId} (${rcpt.allocation.tenantName}).`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Automated cryptographic key generation failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCommitAllocate = async () => {
    if (hasPrivateKeyWarning) {
      setErrorMsg('Private key blocks cannot be submitted. Provide only a public X.509 certificate PEM.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/hsm/tenants/allocate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantName: tenantName.trim(),
          sector: sector.trim(),
          jurisdiction: jurisdiction.trim(),
          hsmProvider: provider,
          hsmApplianceId: selectedChassis?.applianceId,
          isolationTier,
          mechanism,
          opsQuotaPerSec,
          mtlsCertAlgorithm: allocMtlsAlgo,
          mtlsCertValidityDays: allocMtlsValidityDays,
          mtlsAutoRotateEnabled: allocAutoRotate,
          clientCertPem: allocClientCertPem.trim() || undefined,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok || !data?.allocation) {
        throw new Error(data?.error || 'Hardware HSM slot provisioning failed.');
      }
      if (data.state) {
        setAppliances(data.state.appliances ?? []);
        setTenants(data.state.tenants ?? []);
      }
      const alloc = data.allocation as WizardTenantDto;
      setAllocatedResult({
        allocation: alloc,
        auditId: data.auditEntry?.auditId,
      });
      setSelectedTenantId(alloc.tenantId);
      onWizardCommitted?.(
        `Wizard provisioned isolated ${provider === 'THALES_LUNA_HSM7' ? 'Thales Luna HSM-7' : 'Nitrokey NetHSM'} slot ${alloc.slotId} (${alloc.tenantName}) with mTLS cert ${alloc.mtlsCertSerial.slice(0, 12)}.`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Provisioning failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const handleCommitMtlsRotation = async () => {
    if (!selectedTenant) {
      setErrorMsg('Select an active tenant hardware slot first.');
      return;
    }
    if (hasPrivateKeyWarning) {
      setErrorMsg('Private key blocks cannot be submitted. Provide only a public X.509 certificate PEM.');
      return;
    }
    setSubmitting(true);
    setErrorMsg(null);
    try {
      const res = await fetch(
        `/api/hsm/tenants/${encodeURIComponent(selectedTenant.tenantId)}/mtls-rotate`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            keyAlgorithm: rotMtlsAlgo,
            validityDays: rotValidityDays,
            certCn: rotCertCn.trim() || undefined,
            clientCertPem: rotClientCertPem.trim() || undefined,
            revokePreviousSerial: rotRevokePrevious,
            autoRotateEnabled: rotAutoRotate,
            reason: rotReason.trim() || undefined,
          }),
        }
      );
      const data = await res.json();
      if (!res.ok || !data?.ok || !data?.receipt) {
        throw new Error(data?.error || 'mTLS client certificate rotation failed.');
      }
      if (data.state) {
        setAppliances(data.state.appliances ?? []);
        setTenants(data.state.tenants ?? []);
      }
      const rcpt = data.receipt as MtlsRotationReceiptDto;
      setRotationReceipt(rcpt);
      onWizardCommitted?.(
        `Wizard rotated mTLS client certificate for ${rcpt.tenantName} on slot ${rcpt.slotId} (v${rcpt.previousCertEpoch} → v${rcpt.newCertEpoch}, serial ${rcpt.newSerial.slice(0, 12)}).`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'mTLS certificate rotation failed.');
    } finally {
      setSubmitting(false);
    }
  };

  const stepLabels =
    mode === 'AUTO_KEYGEN'
      ? AUTO_KEYGEN_STEPS
      : mode === 'ALLOCATE_SLOT'
        ? ALLOCATE_STEPS
        : ROTATE_STEPS;

  return (
    <section
      data-testid="hsm-slot-mtls-config-wizard"
      className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Top Header + Workflow Mode Switch */}
      <div
        className={`flex flex-col xl:flex-row xl:items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/70 ${
          compact ? 'px-4 py-3' : 'px-5 py-4'
        }`}
      >
        <div className="min-w-0">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400">
            <SlidersHorizontal className="w-3.5 h-3.5 shrink-0" />
            <span>Automated HSM Key Generation · Isolated Tenant Slots · mTLS Verification</span>
          </div>
          <h3 className="text-sm font-bold text-slate-100 mt-1">
            Automated Cryptographic Key Generation &amp; Multi-Tenant HSM Slot Configuration Wizard
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Verify mutual TLS client identity, assign collision-free isolated HSM slots to new enterprise tenants, and generate non-extractable hardware keypairs with SHA-512 attestation receipts.
          </p>
        </div>

        <div className="inline-flex flex-wrap bg-slate-950 border border-slate-800 rounded-lg p-0.5 shrink-0 gap-0.5">
          <button
            type="button"
            data-testid="wizard-mode-auto-keygen-btn"
            onClick={() => handleSwitchMode('AUTO_KEYGEN')}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer inline-flex items-center gap-1.5 ${
              mode === 'AUTO_KEYGEN'
                ? 'bg-indigo-500/20 text-indigo-200 border border-indigo-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>Automated Keygen (mTLS)</span>
          </button>
          <button
            type="button"
            data-testid="wizard-mode-allocate-btn"
            onClick={() => handleSwitchMode('ALLOCATE_SLOT')}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer inline-flex items-center gap-1.5 ${
              mode === 'ALLOCATE_SLOT'
                ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <Server className="w-3.5 h-3.5" />
            <span>Allocate Hardware Slot</span>
          </button>
          <button
            type="button"
            data-testid="wizard-mode-rotate-mtls-btn"
            onClick={() => handleSwitchMode('ROTATE_MTLS')}
            className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer inline-flex items-center gap-1.5 ${
              mode === 'ROTATE_MTLS'
                ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <FileKey2 className="w-3.5 h-3.5" />
            <span>Rotate mTLS Client Cert</span>
          </button>
        </div>
      </div>

      {/* 4-Step Progress Bar */}
      <div className="px-5 py-3 border-b border-slate-800 bg-slate-900/40 grid grid-cols-2 md:grid-cols-4 gap-2">
        {stepLabels.map((label, idx) => {
          const isCurrent = step === idx;
          const isCompleted =
            idx < step ||
            (mode === 'AUTO_KEYGEN' && Boolean(autoKeygenReceipt)) ||
            (mode === 'ALLOCATE_SLOT' && Boolean(allocatedResult)) ||
            (mode === 'ROTATE_MTLS' && Boolean(rotationReceipt));
          return (
            <button
              key={label}
              type="button"
              onClick={() => {
                if (idx <= step) {
                  setStep(idx);
                  setErrorMsg(null);
                }
              }}
              className={`px-3 py-2 rounded-lg border text-left text-xs font-mono transition-colors flex items-center justify-between gap-2 ${
                isCurrent
                  ? 'border-cyan-500/60 bg-cyan-950/40 text-cyan-200 font-semibold'
                  : isCompleted
                    ? 'border-emerald-800/70 bg-emerald-950/20 text-emerald-300 cursor-pointer'
                    : 'border-slate-800 bg-slate-950 text-slate-500'
              }`}
            >
              <span className="truncate">{label}</span>
              {isCompleted && !isCurrent && <Check className="w-3.5 h-3.5 text-emerald-400 shrink-0" />}
            </button>
          );
        })}
      </div>

      {/* Validation / Safeguard Alerts */}
      {(errorMsg || hasPrivateKeyWarning) && (
        <div className="mx-5 mt-4 px-3.5 py-2.5 rounded-lg border border-rose-500/40 bg-rose-950/40 text-xs text-rose-200 flex items-center gap-2">
          <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
          <span>
            {hasPrivateKeyWarning
              ? 'Private key material detected and blocked. Only public X.509 certificate PEM blocks (-----BEGIN CERTIFICATE-----) are permitted.'
              : errorMsg}
          </span>
        </div>
      )}

      {/* Wizard Body */}
      <div className={compact ? 'p-4 space-y-4' : 'p-5 space-y-5'}>
        {mode === 'AUTO_KEYGEN' ? (
          autoKeygenReceipt ? (
            /* Automated Key Generation + mTLS Attestation Receipt */
            <div
              data-testid="wizard-auto-keygen-receipt"
              className="rounded-lg border border-emerald-700/60 bg-emerald-950/20 p-4 space-y-4"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                  <div>
                    <h4 className="text-sm font-bold text-emerald-200">
                      mTLS Verified &amp; Isolated HSM Keypair Generated ({autoKeygenReceipt.keygenId})
                    </h4>
                    <p className="text-xs text-slate-300">
                      {autoKeygenReceipt.allocation.tenantName} · {autoKeygenReceipt.allocation.hsmApplianceId} · Slot {autoKeygenReceipt.allocation.slotId} · Handle {autoKeygenReceipt.keyHandle}
                    </p>
                  </div>
                </div>
                <div className="flex flex-wrap items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() =>
                      handleDownloadJson(
                        `hsm-auto-keygen-${autoKeygenReceipt.allocation.tenantId}-${autoKeygenReceipt.keygenId}.json`,
                        autoKeygenReceipt
                      )
                    }
                    className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Download Attestation JSON</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAutoKeygenReceipt(null);
                      setAutoTenantName('');
                      setAutoClientCertPem('');
                      setStep(0);
                    }}
                    className="px-3 py-1.5 rounded-lg bg-indigo-600 hover:bg-indigo-500 text-xs font-semibold text-white whitespace-nowrap cursor-pointer"
                  >
                    Onboard Another Tenant
                  </button>
                </div>
              </div>

              {/* 4 Verified Execution Stages */}
              <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                {autoKeygenReceipt.stages.map((st) => (
                  <div
                    key={st.stage}
                    className="bg-slate-950/90 border border-slate-800 rounded-lg p-3 flex items-start justify-between gap-2"
                  >
                    <div className="min-w-0">
                      <div className="text-xs font-semibold text-emerald-300 flex items-center gap-1.5">
                        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                        <span className="truncate">{st.stage}</span>
                      </div>
                      <p className="text-[11px] font-mono text-slate-400 mt-1 leading-relaxed">
                        {st.detail}
                      </p>
                    </div>
                    <span className="text-[10px] font-mono text-cyan-300 tabular-nums shrink-0">
                      {st.durationMs} ms
                    </span>
                  </div>
                ))}
              </div>

              {/* Key & mTLS Proof Metrics */}
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-[10px] text-slate-500">Isolated Slot &amp; KEK Domain</div>
                  <div className="text-cyan-300 font-bold mt-1">
                    Slot {autoKeygenReceipt.allocation.slotId} · {autoKeygenReceipt.allocation.partitionLabel}
                  </div>
                  <div className="text-[11px] text-amber-300 mt-1 truncate">
                    {autoKeygenReceipt.allocation.kekDomainId}
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-[10px] text-slate-500">HSM Key Handle &amp; KCV</div>
                  <div className="text-indigo-300 font-bold mt-1 truncate">
                    {autoKeygenReceipt.keyHandle}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">
                    KCV {autoKeygenReceipt.keyCheckValueSha256} · Private Export: FALSE
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-[10px] text-slate-500">mTLS Verification Proof</div>
                  <div className="text-emerald-300 font-bold mt-1">
                    {autoKeygenReceipt.mtlsVerification.tlsProtocol} · {autoKeygenReceipt.mtlsVerification.mode}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1 truncate" title={autoKeygenReceipt.mtlsVerification.subject}>
                    Serial {autoKeygenReceipt.mtlsVerification.serialNumber.slice(0, 14)} · CA Pin: {autoKeygenReceipt.mtlsVerification.caPinned ? 'YES' : 'PEM'}
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-[10px] text-slate-500">SHA-512 Custody Attestation</div>
                  <div
                    className="text-slate-200 font-bold mt-1 truncate"
                    title={autoKeygenReceipt.attestationSha512}
                  >
                    {autoKeygenReceipt.attestationSha512.slice(0, 22)}...
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">
                    Audit ID: {autoKeygenReceipt.auditId || 'Chained SHA-512'}
                  </div>
                </div>
              </div>

              {/* Public Key SPKI PEM Artifact (or Non-Extractable Symmetric Notice) */}
              {autoKeygenReceipt.publicKeySpkiPem ? (
                <div className="rounded-lg border border-slate-800 bg-slate-950 p-3 space-y-2">
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                    <span className="inline-flex items-center gap-1.5 text-slate-200">
                      <Lock className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Generated SPKI Public Key PEM (Private Key Sealed in HSM Hardware)</span>
                    </span>
                    <div className="flex items-center gap-1.5">
                      <button
                        type="button"
                        onClick={() => handleCopy('auto-pub-pem', autoKeygenReceipt.publicKeySpkiPem || '')}
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'auto-pub-pem' ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'auto-pub-pem' ? 'Copied' : 'Copy PEM'}</span>
                      </button>
                      <button
                        type="button"
                        onClick={() =>
                          handleDownloadText(
                            `${autoKeygenReceipt.allocation.tenantId}-${autoKeygenReceipt.keyHandle}-public.pem`,
                            autoKeygenReceipt.publicKeySpkiPem || ''
                          )
                        }
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
                      >
                        <Download className="w-3 h-3" />
                        <span>Download .pem</span>
                      </button>
                    </div>
                  </div>
                  <pre className="text-[11px] font-mono text-emerald-200 overflow-x-auto bg-slate-900/70 border border-slate-800 rounded p-2.5 max-h-36">
                    <code>{autoKeygenReceipt.publicKeySpkiPem}</code>
                  </pre>
                </div>
              ) : (
                <div className="rounded-lg border border-amber-800/50 bg-amber-950/20 px-3.5 py-2.5 text-xs font-mono text-amber-200 flex items-center gap-2">
                  <Lock className="w-4 h-4 text-amber-400 shrink-0" />
                  <span>
                    Symmetric AES-256-KWP master key sealed inside slot {autoKeygenReceipt.allocation.slotId} with CKA_EXTRACTABLE=FALSE. Only Key Check Value ({autoKeygenReceipt.keyCheckValueSha256}) is emitted.
                  </span>
                </div>
              )}
            </div>
          ) : (
            <>
              {/* AUTO KEYGEN STEP 0: Tenant & HSM Chassis */}
              {step === 0 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-2.5">
                    {AUTO_KEYGEN_PROVIDERS.map((opt) => {
                      const active = autoProvider === opt.id;
                      const freeSlots = appliances
                        .filter((a) => a.provider === opt.id)
                        .reduce((sum, a) => sum + a.availableSlotsCount, 0);
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setAutoProvider(opt.id)}
                          className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                            active
                              ? 'border-indigo-500/70 bg-indigo-950/30'
                              : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-bold text-slate-100">{opt.label}</span>
                            <span className="text-[10px] font-mono text-cyan-300 tabular-nums shrink-0">
                              {freeSlots} free
                            </span>
                          </div>
                          <div className="text-[10px] font-mono text-indigo-300 mt-1">{opt.badge}</div>
                          <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">{opt.detail}</p>
                        </button>
                      );
                    })}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Target HSM Chassis</span>
                      <select
                        value={autoApplianceId}
                        onChange={(e) => setAutoApplianceId(e.target.value)}
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-indigo-500"
                      >
                        {autoKeygenAppliances.map((a) => (
                          <option key={a.applianceId} value={a.applianceId}>
                            {a.applianceId} · {a.region} ({a.availableSlotsCount} slots free)
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">New Enterprise Tenant Name</span>
                      <input
                        type="text"
                        data-testid="wizard-auto-tenant-name-input"
                        value={autoTenantName}
                        onChange={(e) => setAutoTenantName(e.target.value)}
                        placeholder="e.g. Nordic Reserve Clearing AG"
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-indigo-500"
                      />
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Industry Sector</span>
                      <input
                        type="text"
                        value={autoSector}
                        onChange={(e) => setAutoSector(e.target.value)}
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-indigo-500"
                      />
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Regulatory Jurisdiction</span>
                      <input
                        type="text"
                        value={autoJurisdiction}
                        onChange={(e) => setAutoJurisdiction(e.target.value)}
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-indigo-500"
                      />
                    </label>
                  </div>
                </div>
              )}

              {/* AUTO KEYGEN STEP 1: Cryptographic Key Profile & Isolation */}
              {step === 1 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {AUTO_KEYGEN_PROFILES.map((profile) => {
                      const active = autoKeyProfile === profile.id;
                      return (
                        <button
                          key={profile.id}
                          type="button"
                          onClick={() => setAutoKeyProfile(profile.id)}
                          className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                            active
                              ? 'border-indigo-500/70 bg-indigo-950/30'
                              : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-bold text-slate-100">{profile.title}</span>
                            <span className="text-[10px] font-mono text-emerald-300 shrink-0">
                              {profile.outputType}
                            </span>
                          </div>
                          <div className="text-[10px] font-mono text-cyan-300 mt-1">
                            {profile.standard} · CKA_EXTRACTABLE=FALSE
                          </div>
                          <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{profile.detail}</p>
                        </button>
                      );
                    })}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Cryptographic Isolation Tier</span>
                      <select
                        value={autoIsolationTier}
                        onChange={(e) => setAutoIsolationTier(e.target.value as WizardIsolationTier)}
                        className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-indigo-500"
                      >
                        {(Object.keys(TIER_LABELS) as WizardIsolationTier[]).map((t) => (
                          <option key={t} value={t}>
                            {TIER_LABELS[t]}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                        <span>Dedicated Slot Throughput Quota</span>
                        <span className="text-indigo-300 font-bold tabular-nums">
                          {autoOpsQuota.toLocaleString()} ops/s
                        </span>
                      </div>
                      <input
                        type="range"
                        min={500}
                        max={8000}
                        step={250}
                        value={autoOpsQuota}
                        onChange={(e) => setAutoOpsQuota(Number(e.target.value))}
                        className="mt-3 w-full accent-indigo-400 cursor-pointer"
                      />
                    </label>
                  </div>
                </div>
              )}

              {/* AUTO KEYGEN STEP 2: mTLS Verification Gate */}
              {step === 2 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                    {(
                      [
                        {
                          id: 'SERVER_MANAGED_MTLS_CA' as AutomatedKeygenMtlsMode,
                          title: 'Server-Managed Sovereign CA',
                          detail:
                            'Automatically verifies tenant identity and issues a CA-pinned TLS 1.3 client certificate bound to the isolated slot.',
                        },
                        {
                          id: 'CLIENT_X509_PEM' as AutomatedKeygenMtlsMode,
                          title: 'Client Public X.509 PEM',
                          detail:
                            'Validates a pasted public X.509 certificate PEM with native crypto.X509Certificate and blocks any private key upload.',
                        },
                        {
                          id: 'PROXY_MTLS_HEADER' as AutomatedKeygenMtlsMode,
                          title: 'Ingress Proxy mTLS Headers',
                          detail:
                            'Verifies upstream reverse-proxy TLS 1.3 client certificate headers (x-ssl-client-verify) before keygen.',
                        },
                      ] as const
                    ).map((mOpt) => {
                      const active = autoMtlsMode === mOpt.id;
                      return (
                        <button
                          key={mOpt.id}
                          type="button"
                          onClick={() => setAutoMtlsMode(mOpt.id)}
                          className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                            active
                              ? 'border-emerald-500/70 bg-emerald-950/25'
                              : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                          }`}
                        >
                          <div className="text-xs font-bold text-slate-100">{mOpt.title}</div>
                          <p className="text-[11px] text-slate-400 mt-1 leading-relaxed">{mOpt.detail}</p>
                        </button>
                      );
                    })}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">mTLS Certificate Algorithm</span>
                      <select
                        value={autoMtlsAlgo}
                        onChange={(e) => setAutoMtlsAlgo(e.target.value as MtlsAlgo)}
                        className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                      >
                        {(Object.keys(MTLS_ALGO_LABELS) as MtlsAlgo[]).map((alg) => (
                          <option key={alg} value={alg}>
                            {MTLS_ALGO_LABELS[alg]}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">mTLS Validity Window</span>
                      <select
                        value={autoMtlsValidityDays}
                        onChange={(e) => setAutoMtlsValidityDays(Number(e.target.value))}
                        className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                      >
                        {[30, 60, 90, 180, 365].map((days) => (
                          <option key={days} value={days}>
                            {days} days (TLS 1.3 strict mTLS)
                          </option>
                        ))}
                      </select>
                    </label>

                    <div className="flex items-end">
                      <label className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 w-full cursor-pointer">
                        <input
                          type="checkbox"
                          checked={autoMtlsAutoRotate}
                          onChange={(e) => setAutoMtlsAutoRotate(e.target.checked)}
                          className="accent-emerald-400"
                        />
                        <span>Auto-rotate mTLS cert 14 days pre-expiry</span>
                      </label>
                    </div>
                  </div>

                  {autoMtlsMode === 'CLIENT_X509_PEM' && (
                    <label className="block">
                      <span className="text-[11px] font-mono text-emerald-300">
                        Required Public Client X.509 Certificate PEM (Public Certificate Only — Private Keys Blocked)
                      </span>
                      <textarea
                        rows={4}
                        data-testid="wizard-auto-client-cert-pem"
                        value={autoClientCertPem}
                        onChange={(e) => setAutoClientCertPem(e.target.value)}
                        placeholder="-----BEGIN CERTIFICATE-----&#10;(Paste CA-signed public client X.509 PEM for native verification)&#10;-----END CERTIFICATE-----"
                        className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                      />
                    </label>
                  )}
                </div>
              )}

              {/* AUTO KEYGEN STEP 3: Review & Execute */}
              {step === 3 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">New Enterprise Tenant</div>
                      <div className="text-slate-100 font-semibold mt-1">{autoTenantName}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {autoSector} · {autoJurisdiction}
                      </div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">Isolated HSM Chassis</div>
                      <div className="text-cyan-300 font-semibold mt-1">
                        {selectedAutoChassis?.applianceId}
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {selectedAutoChassis?.providerLabel}
                      </div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">Cryptographic Key Profile</div>
                      <div className="text-indigo-300 font-semibold mt-1">{autoKeyProfile}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                        Non-extractable · {autoOpsQuota.toLocaleString()} ops/s
                      </div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">mTLS Verification Gate</div>
                      <div className="text-emerald-300 font-semibold mt-1">{autoMtlsMode}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {autoMtlsAlgo} · {autoMtlsValidityDays}d TTL
                      </div>
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                      <span className="inline-flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 text-indigo-400" />
                        <span>Automated HSM Key Generation &amp; mTLS Verification Pipeline</span>
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('auto-cli', previewCliCommand)}
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'auto-cli' ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'auto-cli' ? 'Copied' : 'Copy CLI'}</span>
                      </button>
                    </div>
                    <pre className="text-[11px] font-mono text-indigo-200 overflow-x-auto bg-slate-950 border border-slate-800 rounded p-2.5">
                      <code>{previewCliCommand}</code>
                    </pre>
                  </div>
                </div>
              )}
            </>
          )
        ) : mode === 'ALLOCATE_SLOT' ? (
          allocatedResult ? (
            /* Allocation Success Receipt */
            <div
              data-testid="wizard-allocate-receipt"
              className="rounded-lg border border-emerald-700/60 bg-emerald-950/20 p-4 space-y-4"
            >
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                <div className="flex items-center gap-2">
                  <CheckCircle2 className="w-5 h-5 text-emerald-400 shrink-0" />
                  <div>
                    <h4 className="text-sm font-bold text-emerald-200">
                      Isolated Hardware Slot Allocated &amp; mTLS Profile Bound
                    </h4>
                    <p className="text-xs text-slate-300">
                      {allocatedResult.allocation.tenantName} · {allocatedResult.allocation.hsmApplianceId} · Slot {allocatedResult.allocation.slotId}
                    </p>
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() =>
                      handleDownloadJson(
                        `hsm-slot-${allocatedResult.allocation.tenantId}-${allocatedResult.allocation.slotId}.json`,
                        allocatedResult
                      )
                    }
                    className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5 text-cyan-400" />
                    <span>Download Receipt</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => {
                      setAllocatedResult(null);
                      setTenantName('');
                      setAllocClientCertPem('');
                      setStep(0);
                    }}
                    className="px-3 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white whitespace-nowrap cursor-pointer"
                  >
                    Provision Another Slot
                  </button>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-[10px] text-slate-500">Assigned Hardware Slot</div>
                  <div className="text-cyan-300 font-bold mt-1">
                    {allocatedResult.allocation.slotId} · {allocatedResult.allocation.partitionLabel}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">
                    {allocatedResult.allocation.vrfVni}
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-[10px] text-slate-500">Isolated KEK Domain</div>
                  <div className="text-amber-300 font-bold mt-1">
                    {allocatedResult.allocation.kekDomainId}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">
                    Audit ID: {allocatedResult.auditId || 'Chained SHA-512'}
                  </div>
                </div>
                <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <div className="text-[10px] text-slate-500">Bound mTLS Client Certificate</div>
                  <div className="text-emerald-300 font-bold mt-1 truncate">
                    Serial {allocatedResult.allocation.mtlsCertSerial.slice(0, 14)}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1">
                    {allocatedResult.allocation.mtlsCertAlgorithm} · Expires{' '}
                    {allocatedResult.allocation.mtlsCertExpiresAtUtc.slice(0, 10)}
                  </div>
                </div>
              </div>
            </div>
          ) : (
            <>
              {/* ALLOCATE STEP 0 */}
              {step === 0 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                    {(
                      [
                        {
                          id: 'THALES_LUNA_HSM7' as WizardProvider,
                          title: 'Thales Luna HSM-7 (A790 Cluster)',
                          meta: 'FIPS 140-3 Level 3 · PKCS#11 v3.0 · Hardware PED Quorum',
                          detail:
                            'Dedicated FIPS Level 3 partitions across Paris, Frankfurt, and New York chassis with sub-2.5 ms transaction SLA.',
                        },
                        {
                          id: 'NITROKEY_NETHSM' as WizardProvider,
                          title: 'Nitrokey NetHSM (Open-Source Rust)',
                          meta: 'Apache-2.0 / MIT · Isolated Namespaces · Native REST + PKCS#11',
                          detail:
                            'Auditable open-source Rust hardware security module in Amsterdam for sovereign vendor diversity and zero lock-in.',
                        },
                      ] as const
                    ).map((opt) => {
                      const active = provider === opt.id;
                      return (
                        <button
                          key={opt.id}
                          type="button"
                          onClick={() => setProvider(opt.id)}
                          className={`text-left p-4 rounded-lg border transition-colors cursor-pointer ${
                            active
                              ? 'border-cyan-500/70 bg-cyan-950/30'
                              : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                          }`}
                        >
                          <div className="text-xs font-bold text-slate-100">{opt.title}</div>
                          <div className="text-[11px] font-mono text-cyan-300 mt-1">{opt.meta}</div>
                          <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">{opt.detail}</p>
                        </button>
                      );
                    })}
                  </div>

                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3">
                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Target Hardware Chassis</span>
                      <select
                        value={applianceId}
                        onChange={(e) => setApplianceId(e.target.value)}
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        {wizardAppliances.map((a) => (
                          <option key={a.applianceId} value={a.applianceId}>
                            {a.applianceId} · {a.region} ({a.availableSlotsCount} slots free)
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Enterprise Tenant Name</span>
                      <input
                        type="text"
                        data-testid="wizard-tenant-name-input"
                        value={tenantName}
                        onChange={(e) => setTenantName(e.target.value)}
                        placeholder="e.g. Sovereign Clearing Corp"
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      />
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Industry Sector</span>
                      <input
                        type="text"
                        value={sector}
                        onChange={(e) => setSector(e.target.value)}
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      />
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Regulatory Jurisdiction</span>
                      <input
                        type="text"
                        value={jurisdiction}
                        onChange={(e) => setJurisdiction(e.target.value)}
                        className="mt-1 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      />
                    </label>
                  </div>
                </div>
              )}

              {/* ALLOCATE STEP 1 */}
              {step === 1 && (
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                  <label className="block">
                    <span className="text-[11px] font-mono text-slate-400">Cryptographic Isolation Tier</span>
                    <select
                      value={isolationTier}
                      onChange={(e) => setIsolationTier(e.target.value as WizardIsolationTier)}
                      className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      {(Object.keys(TIER_LABELS) as WizardIsolationTier[]).map((t) => (
                        <option key={t} value={t}>
                          {TIER_LABELS[t]}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className="block">
                    <span className="text-[11px] font-mono text-slate-400">Primary PKCS#11 PQC Mechanism</span>
                    <select
                      value={mechanism}
                      onChange={(e) => setMechanism(e.target.value as WizardMechanism)}
                      className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      {(Object.keys(MECH_LABELS) as WizardMechanism[]).map((m) => (
                        <option key={m} value={m}>
                          {MECH_LABELS[m]}
                        </option>
                      ))}
                    </select>
                  </label>

                  <label className="block">
                    <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                      <span>Hardware Slot Ops Quota</span>
                      <span className="text-cyan-300 font-bold tabular-nums">
                        {opsQuotaPerSec.toLocaleString()} ops/s
                      </span>
                    </div>
                    <input
                      type="range"
                      min={500}
                      max={8000}
                      step={250}
                      value={opsQuotaPerSec}
                      onChange={(e) => setOpsQuotaPerSec(Number(e.target.value))}
                      className="mt-3 w-full accent-cyan-400 cursor-pointer"
                    />
                  </label>
                </div>
              )}

              {/* ALLOCATE STEP 2 */}
              {step === 2 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">mTLS Client Certificate Algorithm</span>
                      <select
                        value={allocMtlsAlgo}
                        onChange={(e) => setAllocMtlsAlgo(e.target.value as MtlsAlgo)}
                        className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        {(Object.keys(MTLS_ALGO_LABELS) as MtlsAlgo[]).map((alg) => (
                          <option key={alg} value={alg}>
                            {MTLS_ALGO_LABELS[alg]}
                          </option>
                        ))}
                      </select>
                    </label>

                    <label className="block">
                      <span className="text-[11px] font-mono text-slate-400">Certificate Validity Window</span>
                      <select
                        value={allocMtlsValidityDays}
                        onChange={(e) => setAllocMtlsValidityDays(Number(e.target.value))}
                        className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                      >
                        {[30, 60, 90, 180, 365].map((days) => (
                          <option key={days} value={days}>
                            {days} days (TLS 1.3 strict mTLS)
                          </option>
                        ))}
                      </select>
                    </label>

                    <div className="flex items-end">
                      <label className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 w-full cursor-pointer">
                        <input
                          type="checkbox"
                          checked={allocAutoRotate}
                          onChange={(e) => setAllocAutoRotate(e.target.checked)}
                          className="accent-emerald-400"
                        />
                        <span>Auto-rotate 14 days before expiry</span>
                      </label>
                    </div>
                  </div>

                  <label className="block">
                    <span className="text-[11px] font-mono text-slate-400">
                      Optional Existing Public Client X.509 Certificate PEM (Public Certificate Only — Never Paste Private Keys)
                    </span>
                    <textarea
                      rows={3}
                      value={allocClientCertPem}
                      onChange={(e) => setAllocClientCertPem(e.target.value)}
                      placeholder="Leave blank to auto-issue HSM-bound CSR certificate, or paste -----BEGIN CERTIFICATE-----..."
                      className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                    />
                  </label>
                </div>
              )}

              {/* ALLOCATE STEP 3: Review & Provision */}
              {step === 3 && (
                <div className="space-y-4">
                  <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-3 text-xs font-mono">
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">Tenant &amp; Sector</div>
                      <div className="text-slate-100 font-semibold mt-1">{tenantName}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{sector} · {jurisdiction}</div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">Hardware Chassis</div>
                      <div className="text-cyan-300 font-semibold mt-1">{selectedChassis?.applianceId}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">{selectedChassis?.providerLabel}</div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">Partition &amp; Mechanism</div>
                      <div className="text-amber-300 font-semibold mt-1">{mechanism}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5 tabular-nums">
                        {opsQuotaPerSec.toLocaleString()} ops/s quota
                      </div>
                    </div>
                    <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                      <div className="text-[10px] text-slate-500">mTLS Certificate Policy</div>
                      <div className="text-emerald-300 font-semibold mt-1">{allocMtlsAlgo}</div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {allocMtlsValidityDays}d TTL · {allocAutoRotate ? 'Auto-renew ON' : 'Manual renewal'}
                      </div>
                    </div>
                  </div>

                  <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 space-y-2">
                    <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                      <span className="inline-flex items-center gap-1.5">
                        <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                        <span>Generated Hardware Provisioning CLI Preview</span>
                      </span>
                      <button
                        type="button"
                        onClick={() => handleCopy('alloc-cli', previewCliCommand)}
                        className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                      >
                        {copiedKey === 'alloc-cli' ? (
                          <Check className="w-3 h-3 text-emerald-400" />
                        ) : (
                          <Copy className="w-3 h-3" />
                        )}
                        <span>{copiedKey === 'alloc-cli' ? 'Copied' : 'Copy CLI'}</span>
                      </button>
                    </div>
                    <pre className="text-[11px] font-mono text-cyan-200 overflow-x-auto bg-slate-950 border border-slate-800 rounded p-2.5">
                      <code>{previewCliCommand}</code>
                    </pre>
                  </div>
                </div>
              )}
            </>
          )
        ) : /* MODE 2: mTLS CLIENT CERTIFICATE ROTATION WIZARD */
        rotationReceipt ? (
          <div
            data-testid="wizard-mtls-rotation-receipt"
            className="rounded-lg border border-emerald-700/60 bg-emerald-950/20 p-4 space-y-4"
          >
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-5 h-5 text-emerald-400 shrink-0" />
                <div>
                  <h4 className="text-sm font-bold text-emerald-200">
                    mTLS Client Certificate Rotated &amp; Hardware Trust Store Updated
                  </h4>
                  <p className="text-xs text-slate-300">
                    {rotationReceipt.tenantName} · {rotationReceipt.hsmApplianceId} · Slot {rotationReceipt.slotId} · Epoch v{rotationReceipt.previousCertEpoch} → v{rotationReceipt.newCertEpoch}
                  </p>
                </div>
              </div>
              <div className="flex items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() =>
                    handleDownloadJson(
                      `mtls-rotation-${rotationReceipt.tenantId}-v${rotationReceipt.newCertEpoch}.json`,
                      rotationReceipt
                    )
                  }
                  className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                >
                  <Download className="w-3.5 h-3.5 text-emerald-400" />
                  <span>Download Receipt</span>
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setRotationReceipt(null);
                    setRotClientCertPem('');
                    setStep(0);
                  }}
                  className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-xs font-semibold text-white whitespace-nowrap cursor-pointer"
                >
                  Rotate Another Tenant
                </button>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                <div className="text-[10px] text-slate-500">Serial Transition</div>
                <div className="text-slate-400 line-through truncate mt-1">
                  {rotationReceipt.previousSerial}
                </div>
                <div className="text-emerald-300 font-bold truncate mt-0.5">
                  {rotationReceipt.newSerial}
                </div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                <div className="text-[10px] text-slate-500">SHA-256 Fingerprint &amp; Expiry</div>
                <div className="text-cyan-300 truncate mt-1" title={rotationReceipt.fingerprintSha256}>
                  {rotationReceipt.fingerprintSha256}
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  {rotationReceipt.keyAlgorithm} · Valid until {rotationReceipt.expiresAtUtc.slice(0, 10)}
                </div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3">
                <div className="text-[10px] text-slate-500">Revocation &amp; Custody Audit</div>
                <div className="text-amber-300 font-semibold mt-1">
                  {rotationReceipt.previousSerialRevoked ? 'Prior Serial Revoked (OCSP/CRL)' : 'Grace Overlap Active'}
                </div>
                <div className="text-[11px] text-slate-400 mt-0.5">
                  Audit ID: {rotationReceipt.auditId || 'SHA-512 Chained'}
                </div>
              </div>
            </div>
          </div>
        ) : (
          <>
            {/* ROTATE STEP 0: Select Tenant Slot */}
            {step === 0 && (
              <div className="space-y-3">
                {loading ? (
                  <div className="py-6 text-xs font-mono text-slate-400">
                    Loading active Thales Luna HSM-7 and Nitrokey NetHSM slots...
                  </div>
                ) : activeEligibleTenants.length === 0 ? (
                  <div className="py-6 text-xs font-mono text-slate-400">
                    No active Thales Luna HSM-7 or Nitrokey NetHSM tenant slots available. Switch to Allocate Hardware Slot first.
                  </div>
                ) : (
                  <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                    {activeEligibleTenants.map((tenant) => {
                      const active = selectedTenantId === tenant.tenantId;
                      return (
                        <button
                          key={tenant.tenantId}
                          type="button"
                          onClick={() => {
                            setSelectedTenantId(tenant.tenantId);
                            setRotMtlsAlgo(tenant.mtlsCertAlgorithm);
                            setRotValidityDays(tenant.mtlsCertValidityDays);
                            setRotAutoRotate(tenant.mtlsAutoRotateEnabled);
                          }}
                          className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                            active
                              ? 'border-emerald-500/70 bg-emerald-950/25'
                              : 'border-slate-800 bg-slate-900/50 hover:border-slate-700'
                          }`}
                        >
                          <div className="flex items-center justify-between gap-2">
                            <span className="text-xs font-bold text-slate-100 truncate">
                              {tenant.tenantName}
                            </span>
                            <span className="text-[11px] font-mono text-cyan-300 font-bold shrink-0">
                              Slot {tenant.slotId}
                            </span>
                          </div>
                          <div className="text-[11px] font-mono text-slate-400 mt-1">
                            {tenant.hsmApplianceId} · {tenant.hsmProvider === 'THALES_LUNA_HSM7' ? 'Thales Luna-7' : 'Nitrokey NetHSM'}
                          </div>
                          <div className="text-[10px] font-mono text-emerald-300/90 mt-1 tabular-nums">
                            mTLS Cert v{tenant.mtlsCertEpoch} · {tenant.mtlsCertAlgorithm} · Expires {tenant.mtlsCertExpiresAtUtc.slice(0, 10)}
                          </div>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>
            )}

            {/* ROTATE STEP 1: Certificate Policy */}
            {step === 1 && (
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <label className="block">
                  <span className="text-[11px] font-mono text-slate-400">Replacement Signature Algorithm</span>
                  <select
                    value={rotMtlsAlgo}
                    onChange={(e) => setRotMtlsAlgo(e.target.value as MtlsAlgo)}
                    className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                  >
                    {(Object.keys(MTLS_ALGO_LABELS) as MtlsAlgo[]).map((alg) => (
                      <option key={alg} value={alg}>
                        {MTLS_ALGO_LABELS[alg]}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block">
                  <span className="text-[11px] font-mono text-slate-400">New Certificate Validity Window</span>
                  <select
                    value={rotValidityDays}
                    onChange={(e) => setRotValidityDays(Number(e.target.value))}
                    className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                  >
                    {[30, 60, 90, 180, 365].map((days) => (
                      <option key={days} value={days}>
                        {days} days
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block">
                  <span className="text-[11px] font-mono text-slate-400">
                    Optional Custom Client CN (Host FQDN)
                  </span>
                  <input
                    type="text"
                    value={rotCertCn}
                    onChange={(e) => setRotCertCn(e.target.value)}
                    placeholder="Keep existing subject CN or enter e.g. treasury-mtls-v2.aegiscore.sec"
                    className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <label className="block">
                  <span className="text-[11px] font-mono text-slate-400">Rotation Audit Reason</span>
                  <input
                    type="text"
                    value={rotReason}
                    onChange={(e) => setRotReason(e.target.value)}
                    className="mt-1.5 w-full px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-emerald-500"
                  />
                </label>

                <label className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rotRevokePrevious}
                    onChange={(e) => setRotRevokePrevious(e.target.checked)}
                    className="accent-emerald-400"
                  />
                  <span>Immediately revoke previous serial in HSM trust store (CRL/OCSP)</span>
                </label>

                <label className="flex items-center gap-2.5 px-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 cursor-pointer">
                  <input
                    type="checkbox"
                    checked={rotAutoRotate}
                    onChange={(e) => setRotAutoRotate(e.target.checked)}
                    className="accent-emerald-400"
                  />
                  <span>Keep automated pre-expiry mTLS rotation enabled</span>
                </label>
              </div>
            )}

            {/* ROTATE STEP 2: Optional Public X.509 PEM */}
            {step === 2 && (
              <div className="space-y-3">
                <p className="text-xs text-slate-400">
                  Leave empty to have the {selectedTenant?.hsmApplianceId} hardware slot sign a fresh internal CSR, or paste a CA-issued public client certificate PEM for native X.509 verification. Private keys are never accepted.
                </p>
                <textarea
                  rows={5}
                  value={rotClientCertPem}
                  onChange={(e) => setRotClientCertPem(e.target.value)}
                  placeholder="-----BEGIN CERTIFICATE-----&#10;(Optional CA-signed public client X.509 certificate PEM)&#10;-----END CERTIFICATE-----"
                  className="w-full px-3 py-2.5 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-emerald-500"
                />
              </div>
            )}

            {/* ROTATE STEP 3: Review & Execute */}
            {step === 3 && selectedTenant && (
              <div className="space-y-4">
                <div className="grid grid-cols-1 md:grid-cols-3 gap-3 text-xs font-mono">
                  <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-[10px] text-slate-500">Target Tenant Slot</div>
                    <div className="text-slate-100 font-semibold mt-1">{selectedTenant.tenantName}</div>
                    <div className="text-[11px] text-cyan-300 mt-0.5">
                      {selectedTenant.hsmApplianceId} · Slot {selectedTenant.slotId}
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-[10px] text-slate-500">Certificate Epoch Transition</div>
                    <div className="text-emerald-300 font-semibold mt-1 tabular-nums">
                      v{selectedTenant.mtlsCertEpoch} → v{selectedTenant.mtlsCertEpoch + 1} · {rotMtlsAlgo}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      TTL {rotValidityDays}d · {rotRevokePrevious ? 'Revoke old serial' : 'Grace overlap'}
                    </div>
                  </div>
                  <div className="p-3 rounded-lg bg-slate-900/70 border border-slate-800">
                    <div className="text-[10px] text-slate-500">Current Serial Being Replaced</div>
                    <div className="text-amber-300 truncate mt-1">{selectedTenant.mtlsCertSerial}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {rotClientCertPem.trim() ? 'Uploaded Public X.509 PEM' : 'HSM CSR Signing'}
                    </div>
                  </div>
                </div>

                <div className="rounded-lg border border-slate-800 bg-slate-900/60 p-3 space-y-2">
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                    <span className="inline-flex items-center gap-1.5">
                      <Terminal className="w-3.5 h-3.5 text-emerald-400" />
                      <span>Vendor mTLS Trust Store Rotation CLI</span>
                    </span>
                    <button
                      type="button"
                      onClick={() => handleCopy('rot-cli', previewCliCommand)}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 inline-flex items-center gap-1 cursor-pointer"
                    >
                      {copiedKey === 'rot-cli' ? (
                        <Check className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <Copy className="w-3 h-3" />
                      )}
                      <span>{copiedKey === 'rot-cli' ? 'Copied' : 'Copy CLI'}</span>
                    </button>
                  </div>
                  <pre className="text-[11px] font-mono text-emerald-200 overflow-x-auto bg-slate-950 border border-slate-800 rounded p-2.5">
                    <code>{previewCliCommand}</code>
                  </pre>
                </div>
              </div>
            )}
          </>
        )}

        {/* Wizard Stepper Navigation Footer */}
        {!autoKeygenReceipt && !allocatedResult && !rotationReceipt && (
          <div className="pt-3 border-t border-slate-800 flex items-center justify-between gap-3">
            <button
              type="button"
              disabled={step === 0 || submitting}
              onClick={() => {
                setStep((s) => Math.max(0, s - 1));
                setErrorMsg(null);
              }}
              className="px-3.5 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 disabled:opacity-40 border border-slate-700 text-xs font-medium text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <ArrowLeft className="w-3.5 h-3.5" />
              <span>Previous Step</span>
            </button>

            <div className="text-[11px] font-mono text-slate-500 tabular-nums">
              Step {step + 1} of 4
            </div>

            {step < 3 ? (
              <button
                type="button"
                data-testid="wizard-next-step-btn"
                disabled={!canAdvance}
                onClick={() => {
                  setStep((s) => Math.min(3, s + 1));
                  setErrorMsg(null);
                }}
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 disabled:opacity-40 text-xs font-semibold text-white inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <span>Continue</span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            ) : mode === 'AUTO_KEYGEN' ? (
              <button
                type="button"
                data-testid="wizard-commit-auto-keygen-btn"
                disabled={submitting || hasPrivateKeyWarning}
                onClick={() => void handleCommitAutoKeygen()}
                className="px-4 py-2 rounded-lg bg-indigo-600 hover:bg-indigo-500 disabled:opacity-40 text-xs font-semibold text-white inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <Cpu className={`w-3.5 h-3.5 ${submitting ? 'animate-spin' : ''}`} />
                <span>{submitting ? 'Verifying mTLS & Generating Key...' : 'Verify mTLS & Generate HSM Keypair'}</span>
              </button>
            ) : mode === 'ALLOCATE_SLOT' ? (
              <button
                type="button"
                data-testid="wizard-commit-allocate-btn"
                disabled={submitting || hasPrivateKeyWarning}
                onClick={() => void handleCommitAllocate()}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-xs font-semibold text-white inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <KeyRound className={`w-3.5 h-3.5 ${submitting ? 'animate-spin' : ''}`} />
                <span>{submitting ? 'Provisioning Slot...' : 'Provision Slot & Bind mTLS'}</span>
              </button>
            ) : (
              <button
                type="button"
                data-testid="wizard-commit-rotate-mtls-btn"
                disabled={submitting || hasPrivateKeyWarning || !selectedTenant}
                onClick={() => void handleCommitMtlsRotation()}
                className="px-4 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 disabled:opacity-40 text-xs font-semibold text-white inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${submitting ? 'animate-spin' : ''}`} />
                <span>{submitting ? 'Rotating mTLS Cert...' : 'Execute mTLS Cert Rotation'}</span>
              </button>
            )}
          </div>
        )}
      </div>
    </section>
  );
};

export default HsmSlotAndMtlsConfigWizard;
