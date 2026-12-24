import * as openpgp from 'openpgp';
import { EdrSensor, FirewallAssetLifecycle } from '../types/security';

export interface SbomPackageComponent {
  name: string;
  version: string;
  license: string;
  purl: string;
  supplier: string;
  cpe?: string;
}

export interface FirmwareSbomRecord {
  assetId: string;
  assetName: string;
  assetKind: 'FIREWALL' | 'EDR_SENSOR';
  platform: string;
  hardwareModel: string;
  firmwareVersion: string;
  bomFormat: 'CycloneDX 1.6' | 'SPDX 2.3';
  bomSerialNumber: string;
  manufacturer: string;
  signingKeyAuthority: string;
  trustedManufacturerSha256: string;
  deployedObservedSha256: string;
  tpmPcrBaseline: string;
  lastVerifiedUtc: string;
  tamperDetail?: string;
  isQuarantined?: boolean;
  quarantinedAtUtc?: string;
  isolationPlaybookId?: string;
  isolationSummary?: string;
  components: SbomPackageComponent[];
}

export interface QuarantineAssetRequest {
  assetId: string;
  assetName: string;
  assetKind: 'FIREWALL' | 'EDR_SENSOR';
  platform: string;
  hardwareModel: string;
  firmwareVersion: string;
  trustedSha256: string;
  observedSha256: string;
  tamperDetail?: string;
}

export interface QuarantineExecutionResult {
  playbookId: string;
  executedAtUtc: string;
  vlanId: string;
  executedSteps: {
    stepNumber: number;
    phase: string;
    name: string;
    command: string;
    result: string;
  }[];
}

// Deterministic 64-char hex digest generator for realistic vendor SBOM reference hashes
export function deterministicHexHash(seed: string): string {
  let h1 = 0x811c9dc5;
  let h2 = 0x9e3779b9;
  let h3 = 0x85ebca6b;
  let h4 = 0xc2b2ae35;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 0x01000193) >>> 0;
    h2 = Math.imul(h2 ^ (ch + i), 0x85ebca6b) >>> 0;
    h3 = Math.imul(h3 ^ (ch * 31), 0xc2b2ae35) >>> 0;
    h4 = Math.imul(h4 ^ (ch + 17), 0x27d4eb2f) >>> 0;
  }
  const part = (v: number) => v.toString(16).padStart(8, '0');
  return `${part(h1)}${part(h2)}${part(h3)}${part(h4)}${part(h1 ^ h3)}${part(h2 ^ h4)}${part(h1 ^ h4)}${part(h2 ^ h3)}`;
}

export async function computeWebCryptoSha256(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

export function buildComponentsForPlatform(platform: string, firmware: string): SbomPackageComponent[] {
  const lower = platform.toLowerCase();
  if (lower.includes('openbsd')) {
    return [
      { name: 'openbsd-kernel-pf', version: '7.6-MP', license: 'ISC', purl: 'pkg:generic/openbsd/kernel@7.6', supplier: 'OpenBSD Foundation' },
      { name: 'openssh', version: '9.9p1', license: 'BSD-2-Clause', purl: 'pkg:generic/openssh@9.9p1', supplier: 'OpenBSD Project' },
      { name: 'libressl', version: '4.0.0', license: 'ISC', purl: 'pkg:generic/libressl@4.0.0', supplier: 'OpenBSD Project' },
      { name: 'suricata-ot-dpi', version: '7.0.7', license: 'GPL-2.0-only', purl: 'pkg:generic/suricata@7.0.7', supplier: 'OISF' },
      { name: 'wireguard-pqc-kem', version: '1.0.2026', license: 'MIT', purl: 'pkg:generic/wireguard-pqc@1.0.2026', supplier: 'AegisCore Sovereign' },
    ];
  }
  if (lower.includes('freebsd')) {
    return [
      { name: 'freebsd-kernel-ipfw', version: '14.1-RELEASE-p6', license: 'BSD-2-Clause', purl: 'pkg:generic/freebsd/kernel@14.1-p6', supplier: 'The FreeBSD Project' },
      { name: 'openssl-mlkem', version: '3.3.2', license: 'Apache-2.0', purl: 'pkg:generic/openssl@3.3.2', supplier: 'OpenSSL Software Foundation' },
      { name: 'netmap-dummynet', version: '14.1', license: 'BSD-2-Clause', purl: 'pkg:generic/freebsd/netmap@14.1', supplier: 'The FreeBSD Project' },
      { name: 'zeek-icsnpp', version: '6.2.1', license: 'BSD-3-Clause', purl: 'pkg:generic/zeek@6.2.1', supplier: 'Zeek Project / CISA ICSNPP' },
    ];
  }
  if (lower.includes('linux') || lower.includes('ebpf') || lower.includes('ubuntu') || lower.includes('debian') || lower.includes('rhel')) {
    return [
      { name: 'linux-kernel', version: firmware.includes('6.11') ? '6.11.2' : '6.8.12-lts', license: 'GPL-2.0-only', purl: 'pkg:generic/linux/kernel@6.11.2', supplier: 'Linux Kernel Organization' },
      { name: 'libbpf-xdp', version: '1.4.6', license: 'LGPL-2.1-only', purl: 'pkg:generic/libbpf@1.4.6', supplier: 'Linux BPF Maintainers' },
      { name: 'nftables', version: '1.1.0', license: 'GPL-2.0-only', purl: 'pkg:generic/netfilter/nftables@1.1.0', supplier: 'Netfilter Core Team' },
      { name: 'openssl', version: '3.2.2', license: 'Apache-2.0', purl: 'pkg:generic/openssl@3.2.2', supplier: 'OpenSSL Software Foundation' },
      { name: 'glibc', version: '2.39', license: 'LGPL-2.1-or-later', purl: 'pkg:generic/gnu/glibc@2.39', supplier: 'GNU Project' },
    ];
  }
  if (lower.includes('palo alto') || lower.includes('pan-os')) {
    return [
      { name: 'pan-os-core', version: '11.1.2-h3', license: 'Commercial', purl: 'pkg:vendor/paloaltonetworks/pan-os@11.1.2-h3', supplier: 'Palo Alto Networks' },
      { name: 'globalprotect-gw', version: '11.1.2', license: 'Commercial', purl: 'pkg:vendor/paloaltonetworks/globalprotect@11.1.2', supplier: 'Palo Alto Networks' },
      { name: 'openssl-fips', version: '3.0.14', license: 'Apache-2.0', purl: 'pkg:generic/openssl@3.0.14', supplier: 'OpenSSL Software Foundation' },
      { name: 'openssh', version: '9.6p1', license: 'BSD-2-Clause', purl: 'pkg:generic/openssh@9.6p1', supplier: 'OpenBSD Project' },
    ];
  }
  if (lower.includes('forti')) {
    return [
      { name: 'fortios-kernel', version: firmware.includes('7.6') ? '7.6.2' : '7.4.3', license: 'Commercial', purl: 'pkg:vendor/fortinet/fortios@7.4.3', supplier: 'Fortinet Inc.' },
      { name: 'sslvpnd-daemon', version: firmware.includes('7.6') ? '7.6.2' : '7.4.3', license: 'Commercial', purl: 'pkg:vendor/fortinet/sslvpnd@7.4.3', supplier: 'Fortinet Inc.' },
      { name: 'zlib', version: '1.3.1', license: 'Zlib', purl: 'pkg:generic/zlib@1.3.1', supplier: 'Jean-loup Gailly & Mark Adler' },
    ];
  }
  if (lower.includes('cisco')) {
    return [
      { name: 'cisco-ftd-engine', version: '7.4.2', license: 'Commercial', purl: 'pkg:vendor/cisco/ftd@7.4.2', supplier: 'Cisco Systems' },
      { name: 'snort3-ips', version: '3.1.82.0', license: 'GPL-2.0-only', purl: 'pkg:generic/snort@3.1.82.0', supplier: 'Cisco Talos' },
      { name: 'openssl', version: '3.0.13', license: 'Apache-2.0', purl: 'pkg:generic/openssl@3.0.13', supplier: 'OpenSSL Software Foundation' },
    ];
  }
  if (
    lower.includes('nethsm') ||
    lower.includes('cryptech') ||
    lower.includes('softhsm') ||
    lower.includes('open-source hsm') ||
    lower.includes('hsm')
  ) {
    return [
      { name: 'nethsm-os-firmware', version: '2.1.4-oss', license: 'Apache-2.0', purl: 'pkg:github/Nitrokey/nethsm@2.1.4', supplier: 'Nitrokey GmbH (Open Source)' },
      { name: 'softhsmv2-pkcs11-module', version: '2.6.1', license: 'BSD-2-Clause', purl: 'pkg:github/softhsm/SoftHSMv2@2.6.1', supplier: 'OpenDNSSEC / SoftHSMv2' },
      { name: 'cryptech-fpga-trng-core', version: '3.2.0', license: 'BSD-3-Clause', purl: 'pkg:generic/cryptech/alpha-fpga@3.2.0', supplier: 'CrypTech Open Hardware Project' },
      { name: 'liboqs-pqc-provider', version: '0.12.0', license: 'MIT', purl: 'pkg:github/open-quantum-safe/oqs-provider@0.12.0', supplier: 'Open Quantum Safe (LF PQCA)' },
      { name: 'openssl-pkcs11-provider', version: '3.5.0', license: 'Apache-2.0', purl: 'pkg:generic/openssl@3.5.0', supplier: 'OpenSSL Software Foundation' },
    ];
  }
  return [
    { name: 'industrial-rtos-core', version: firmware.slice(0, 18), license: 'Commercial', purl: `pkg:vendor/industrial/firmware@${firmware.replace(/\s+/g, '-')}`, supplier: 'Industrial OEM' },
    { name: 'modbus-dpi-enforcer', version: '3.5.0', license: 'Commercial', purl: 'pkg:vendor/industrial/modbus-dpi@3.5.0', supplier: 'Industrial OEM' },
    { name: 'busybox', version: '1.36.1', license: 'GPL-2.0-only', purl: 'pkg:generic/busybox@1.36.1', supplier: 'BusyBox Project' },
    { name: 'dropbear-ssh', version: '2024.85', license: 'MIT', purl: 'pkg:generic/dropbear@2024.85', supplier: 'Matt Johnston' },
  ];
}

export function inferManufacturer(platform: string): { manufacturer: string; authority: string } {
  const lower = platform.toLowerCase();
  if (lower.includes('openbsd')) return { manufacturer: 'OpenBSD Foundation', authority: 'signify-openbsd76-base.pub + ML-DSA-65' };
  if (lower.includes('freebsd')) return { manufacturer: 'The FreeBSD Project', authority: 'FreeBSD Security Officer PGP + ML-DSA-65' };
  if (lower.includes('linux') || lower.includes('ebpf') || lower.includes('ubuntu') || lower.includes('rhel')) {
    return { manufacturer: 'Linux Kernel Org / AegisCore', authority: 'Sigstore Cosign + Kernel IMA X.509' };
  }
  if (lower.includes('windows')) return { manufacturer: 'Microsoft / AegisCore EDR', authority: 'UEFI Secure Boot DB + TPM 2.0 PCR7' };
  if (lower.includes('palo alto')) return { manufacturer: 'Palo Alto Networks', authority: 'PAN-OS Code Signing Root CA v4' };
  if (lower.includes('forti')) return { manufacturer: 'Fortinet Inc.', authority: 'Fortinet Firmware Signing Authority' };
  if (lower.includes('cisco')) return { manufacturer: 'Cisco Systems', authority: 'Cisco Abraxas Hardware Trust Anchor' };
  if (lower.includes('moxa')) return { manufacturer: 'Moxa Inc.', authority: 'Moxa IEC 62443 Secure Boot Root' };
  if (lower.includes('thales') || lower.includes('luna')) {
    return { manufacturer: 'Open-Source HSM (Nitrokey NetHSM) Trusted Cyber Technologies', authority: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) FIPS 140-3 L3 Hardware Root CA + PED' };
  }
  return { manufacturer: 'Belden / Hirschmann (Legacy Monitored)', authority: 'Vendor Hardware Signing Key (Proprietary)' };
}

export function buildInitialFirmwareSbomRecords(
  assets: FirewallAssetLifecycle[],
  edrSensors: EdrSensor[] = []
): FirmwareSbomRecord[] {
  const fwRecords: FirmwareSbomRecord[] = assets.map((asset, idx) => {
    const { manufacturer, authority } = inferManufacturer(asset.platform);
    const trustedHash = deterministicHexHash(`${asset.id}:${asset.currentFirmware}:TRUSTED_OEM_V1`);
    // Flag Moxa industrial OT asset by default to demonstrate live unauthorized firmware modification detection
    const isInitiallyTampered = asset.id === 'lc-moxa-ot-01';
    const observedHash = isInitiallyTampered
      ? deterministicHexHash(`${asset.id}:${asset.currentFirmware}:ROGUE_BOOTLOADER_PATCH`)
      : trustedHash;

    return {
      assetId: asset.id,
      assetName: asset.nodeName,
      assetKind: 'FIREWALL',
      platform: asset.platform,
      hardwareModel: asset.hardwareModel,
      firmwareVersion: asset.currentFirmware,
      bomFormat: idx % 2 === 0 ? 'CycloneDX 1.6' : 'SPDX 2.3',
      bomSerialNumber: `urn:uuid:aegis-sbom-fw-${asset.id}`,
      manufacturer,
      signingKeyAuthority: authority,
      trustedManufacturerSha256: trustedHash,
      deployedObservedSha256: observedHash,
      tpmPcrBaseline: isInitiallyTampered ? 'PCR0 OK · PCR4 DRIFT' : 'PCR0+PCR4 MATCHED',
      lastVerifiedUtc: '2026-12-07T02:15:00Z',
      tamperDetail: isInitiallyTampered
        ? 'Unsigned 14 KB delta detected in /sbin/modbus-proxy and SPI flash boot partition (TPM PCR-4 mismatch against Moxa Secure Boot manifest).'
        : undefined,
      isQuarantined: false,
      components: buildComponentsForPlatform(asset.platform, asset.currentFirmware),
    };
  });

  const edrRecords: FirmwareSbomRecord[] = edrSensors.map((sensor) => {
    const { manufacturer, authority } = inferManufacturer(sensor.os);
    const trustedHash = deterministicHexHash(`${sensor.id}:${sensor.kernelEngine}:EDR_AGENT_V3`);
    return {
      assetId: sensor.id,
      assetName: sensor.hostname,
      assetKind: 'EDR_SENSOR',
      platform: `${sensor.os} (${sensor.kernelEngine})`,
      hardwareModel: `Endpoint Sensor · ${sensor.ip}`,
      firmwareVersion: `AegisEDR ${sensor.agentVersion || 'v3.4.2'} (${sensor.kernelEngine})`,
      bomFormat: 'CycloneDX 1.6',
      bomSerialNumber: `urn:uuid:aegis-sbom-edr-${sensor.id}`,
      manufacturer,
      signingKeyAuthority: authority,
      trustedManufacturerSha256: trustedHash,
      deployedObservedSha256: trustedHash,
      tpmPcrBaseline: 'IMA + PCR7 MATCHED',
      lastVerifiedUtc: '2026-12-07T02:15:00Z',
      isQuarantined: sensor.status === 'quarantined',
      components: buildComponentsForPlatform(sensor.os, sensor.kernelEngine),
    };
  });

  return [...fwRecords, ...edrRecords];
}

export function buildIsolationPlaybookSteps(req: QuarantineAssetRequest) {
  const safeHost = req.assetName.replace(/[^a-zA-Z0-9._-]/g, '');
  const isEdr = req.assetKind === 'EDR_SENSOR';
  return [
    {
      stepNumber: 1,
      phase: 'Triage & Detection' as const,
      name: 'Seal Firmware Hash Mismatch & TPM PCR-4 Evidence',
      targetPlatform: req.platform,
      command: `aegis-attest --device ${safeHost} --expected-sha256 ${req.trustedSha256.slice(0, 16)} --observed-sha256 ${req.observedSha256.slice(0, 16)} --seal-custody`,
      result: `[SEALED] Cryptographic tamper evidence recorded for ${safeHost} (SHA-256 delta logged to Forensic Chain of Custody).`,
    },
    {
      stepNumber: 2,
      phase: 'Containment' as const,
      name: isEdr
        ? 'Enforce Host-Level EDR Network Quarantine (VLAN 999)'
        : 'Isolate Hardware Appliance to Quarantine VLAN 999 & Peer Block',
      targetPlatform: isEdr ? 'AegisEDR Kernel LSM / nftables' : 'OpenBSD PF / Linux nftables Core',
      command: isEdr
        ? `aegis-edr isolate --host ${safeHost} --vlan 999 --allow-control-plane-only`
        : `pfctl -t <quarantined_hardware> -T add ${safeHost} && nft add element inet aegis quarantined_nodes { ${safeHost} }`,
      result: `[ISOLATED] ${safeHost} severed from production IT/OT fabric and pinned to Quarantine VLAN 999.`,
    },
    {
      stepNumber: 3,
      phase: 'Containment' as const,
      name: 'Revoke WireGuard PQC Tunnel & mTLS Hardware Certificates',
      targetPlatform: 'Zero-Trust PKI & WireGuard Gateway',
      command: `aegis-pki revoke --cn ${safeHost} --reason firmware_tamper && wg set wg0 peer ${safeHost} remove`,
      result: `[REVOKED] Active WireGuard PQC peer session and hardware mTLS client certificate invalidated immediately.`,
    },
    {
      stepNumber: 4,
      phase: 'Eradication' as const,
      name: 'Capture Out-of-Band SPI Flash & Volatile RAM Forensic Dump',
      targetPlatform: 'Forensic Vault Collector',
      command: `aegis-forensics dump-spi --target ${safeHost} --out /var/forensics/tamper-${safeHost}.bin --sign-ed25519`,
      result: `[CAPTURED] Immutable SPI flash image archived for court-admissible forensic analysis; awaiting golden image re-flash.`,
    },
  ];
}

export type IntegrityAuditEventType =
  | 'RESCAN_SWEEP'
  | 'TAMPER_DETECTED'
  | 'QUARANTINE_ISOLATION'
  | 'GOLDEN_RESTORE'
  | 'ADMIN_ATTESTATION';

export type SupplyChainAttackVector =
  | 'SPI Flash / Bootloader'
  | 'Unsigned OT Proxy'
  | 'Kernel LSM / eBPF Drift'
  | 'Vendor Supply Chain';

export interface ComplianceIntegrityLogEntry {
  id: string;
  sequenceNumber: number;
  eventType: IntegrityAuditEventType;
  targetScope: string;
  devicesCheckedCount: number;
  mismatchesDetectedCount: number;
  verdict: 'VERIFIED' | 'TAMPERED' | 'QUARANTINED' | 'ATTESTED';
  attackVector?: SupplyChainAttackVector;
  summary: string;
  authorizedBy: string;
  signerRole: string;
  signedAuthorizationTimestampUtc: string;
  userSignatureHex: string;
  secNumCloudControlRef: string;
  retentionUntilIso: string;
  previousRecordHash: string;
  recordSha256Hash: string;
  // GNU PGP (OpenPGP RFC 4880 / Ed25519) cryptographic signature metadata
  pgpSignatureStatus?: 'VERIFIED' | 'UNSIGNED' | 'INVALID';
  pgpKeyFingerprint?: string;
  pgpKeyId?: string;
  pgpSignerUid?: string;
  pgpSignedAtUtc?: string;
  pgpSignedMessageArmored?: string;
}

export interface GnuPgpAuditorKeyBundle {
  signerName: string;
  signerEmail: string;
  fingerprint: string;
  keyId: string;
  publicKeyArmored: string;
  privateKey: openpgp.PrivateKey;
  publicKey: openpgp.Key;
  createdAtUtc: string;
}

export function buildComplianceCanonicalPayload(
  entry: Omit<ComplianceIntegrityLogEntry, 'recordSha256Hash'>
): string {
  return [
    entry.sequenceNumber,
    entry.eventType,
    entry.targetScope,
    entry.devicesCheckedCount,
    entry.mismatchesDetectedCount,
    entry.verdict,
    entry.authorizedBy,
    entry.signedAuthorizationTimestampUtc,
    entry.userSignatureHex,
    entry.previousRecordHash,
    entry.summary,
  ].join('|');
}

export function buildInitialComplianceHistoryLog(defaultOperator = 'secops-ciso@aegiscore.eu'): ComplianceIntegrityLogEntry[] {
  const genesisPrev = '0000000000000000000000000000000000000000000000000000000000000000';
  const rawSeeds: Omit<
    ComplianceIntegrityLogEntry,
    'previousRecordHash' | 'recordSha256Hash' | 'userSignatureHex' | 'retentionUntilIso'
  >[] = [
    {
      id: 'sec-log-001',
      sequenceNumber: 1,
      eventType: 'RESCAN_SWEEP',
      targetScope: 'All Managed Firewalls & EDR Sensors (Fleet Baseline)',
      devicesCheckedCount: 12,
      mismatchesDetectedCount: 0,
      verdict: 'VERIFIED',
      summary: 'Scheduled SecNumCloud nightly SBOM SHA-256 verification sweep passed across all OpenBSD, FreeBSD, Linux, and OT appliances.',
      authorizedBy: defaultOperator,
      signerRole: 'CISO · SecNumCloud Lead Auditor',
      signedAuthorizationTimestampUtc: '2026-11-26T02:00:14Z',
      secNumCloudControlRef: 'SecNumCloud 3.2 §12.4 / §19.6',
    },
    {
      id: 'sec-log-002',
      sequenceNumber: 2,
      eventType: 'TAMPER_DETECTED',
      targetScope: 'fw-ot-moxa-substation-01 (Moxa EDR-G9010)',
      devicesCheckedCount: 12,
      mismatchesDetectedCount: 1,
      verdict: 'TAMPERED',
      attackVector: 'Unsigned OT Proxy',
      summary: 'Observed runtime firmware digest diverged from Moxa Secure Boot SBOM manifest (/sbin/modbus-proxy +14 KB delta, TPM PCR-4 drift).',
      authorizedBy: 'aegis-attestation-daemon@aegiscore.eu',
      signerRole: 'Automated TPM 2.0 Attestation Engine',
      signedAuthorizationTimestampUtc: '2026-11-27T08:14:32Z',
      secNumCloudControlRef: 'SecNumCloud 3.2 §12.4 · NIS2 Art. 21(2)(d)',
    },
    {
      id: 'sec-log-003',
      sequenceNumber: 3,
      eventType: 'ADMIN_ATTESTATION',
      targetScope: 'EU Sovereign Scaleway Enclave — Quarterly Firmware Archive',
      devicesCheckedCount: 12,
      mismatchesDetectedCount: 1,
      verdict: 'ATTESTED',
      summary: 'Administrator acknowledged OT substation firmware mismatch, initiated forensic evidence preservation, and sealed WORM compliance archive.',
      authorizedBy: defaultOperator,
      signerRole: 'CISO · SecNumCloud Lead Auditor',
      signedAuthorizationTimestampUtc: '2026-11-27T11:45:09Z',
      secNumCloudControlRef: 'SecNumCloud 3.2 §19.6 (5-Year WORM)',
    },
    {
      id: 'sec-log-004',
      sequenceNumber: 4,
      eventType: 'RESCAN_SWEEP',
      targetScope: 'All Managed Firewalls & EDR Sensors (Pre-Shift Integrity Check)',
      devicesCheckedCount: 12,
      mismatchesDetectedCount: 1,
      verdict: 'TAMPERED',
      attackVector: 'SPI Flash / Bootloader',
      summary: 'Full fleet SHA-256 verification confirmed 11 verified assets and 1 persistent SPI flash mismatch on fw-ot-moxa-substation-01 awaiting isolation.',
      authorizedBy: defaultOperator,
      signerRole: 'CISO · SecNumCloud Lead Auditor',
      signedAuthorizationTimestampUtc: '2026-11-29T10:30:00Z',
      secNumCloudControlRef: 'SecNumCloud 3.2 §12.4 / §19.6',
    },
  ];

  const chained: ComplianceIntegrityLogEntry[] = [];
  let prevHash = genesisPrev;

  for (const seed of rawSeeds) {
    const retentionDate = new Date(seed.signedAuthorizationTimestampUtc);
    retentionDate.setUTCFullYear(retentionDate.getUTCFullYear() + 5);
    const userSignatureHex = `MLDSA65-${deterministicHexHash(
      `${seed.authorizedBy}|${seed.signedAuthorizationTimestampUtc}|${seed.targetScope}`
    ).slice(0, 32)}`;

    const unsignedRecord: Omit<ComplianceIntegrityLogEntry, 'recordSha256Hash'> = {
      ...seed,
      userSignatureHex,
      retentionUntilIso: retentionDate.toISOString().slice(0, 10),
      previousRecordHash: prevHash,
    };

    const recordSha256Hash = deterministicHexHash(
      buildComplianceCanonicalPayload(unsignedRecord)
    );
    chained.push({
      ...unsignedRecord,
      recordSha256Hash,
    });
    prevHash = recordSha256Hash;
  }

  return chained;
}

export async function createSignedComplianceLogEntry(params: {
  previousEntries: ComplianceIntegrityLogEntry[];
  eventType: IntegrityAuditEventType;
  targetScope: string;
  devicesCheckedCount: number;
  mismatchesDetectedCount: number;
  verdict: ComplianceIntegrityLogEntry['verdict'];
  attackVector?: SupplyChainAttackVector;
  summary: string;
  authorizedBy: string;
  signerRole?: string;
  secNumCloudControlRef?: string;
}): Promise<ComplianceIntegrityLogEntry> {
  const nowIso = new Date().toISOString();
  const retentionDate = new Date(nowIso);
  retentionDate.setUTCFullYear(retentionDate.getUTCFullYear() + 5);

  const lastEntry = params.previousEntries[params.previousEntries.length - 1];
  const previousRecordHash = lastEntry
    ? lastEntry.recordSha256Hash
    : '0000000000000000000000000000000000000000000000000000000000000000';
  const sequenceNumber = lastEntry ? lastEntry.sequenceNumber + 1 : 1;

  const sigDigest = await computeWebCryptoSha256(
    `SIGN:${params.authorizedBy}|${nowIso}|${params.targetScope}|${params.eventType}|${previousRecordHash}`
  );
  const userSignatureHex = `ECDSA-SHA256-${sigDigest.slice(0, 32)}`;

  const unsignedRecord: Omit<ComplianceIntegrityLogEntry, 'recordSha256Hash'> = {
    id: `sec-log-${String(sequenceNumber).padStart(3, '0')}-${Date.now().toString(36)}`,
    sequenceNumber,
    eventType: params.eventType,
    targetScope: params.targetScope,
    devicesCheckedCount: params.devicesCheckedCount,
    mismatchesDetectedCount: params.mismatchesDetectedCount,
    verdict: params.verdict,
    attackVector: params.attackVector,
    summary: params.summary,
    authorizedBy: params.authorizedBy,
    signerRole: params.signerRole || 'CISO · SecNumCloud Lead Auditor',
    signedAuthorizationTimestampUtc: nowIso,
    userSignatureHex,
    secNumCloudControlRef: params.secNumCloudControlRef || 'SecNumCloud 3.2 §12.4 / §19.6',
    retentionUntilIso: retentionDate.toISOString().slice(0, 10),
    previousRecordHash,
  };

  const recordSha256Hash = await computeWebCryptoSha256(
    buildComplianceCanonicalPayload(unsignedRecord)
  );

  return {
    ...unsignedRecord,
    recordSha256Hash,
  };
}

export async function verifyComplianceHistoryChain(
  entries: ComplianceIntegrityLogEntry[]
): Promise<{
  valid: boolean;
  checkedCount: number;
  brokenAtSequence?: number;
  chainRootDigest: string;
}> {
  const genesisPrev = '0000000000000000000000000000000000000000000000000000000000000000';
  let expectedPrev = genesisPrev;

  for (let i = 0; i < entries.length; i++) {
    const entry = entries[i];
    if (entry.previousRecordHash !== expectedPrev) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequenceNumber,
        chainRootDigest: expectedPrev,
      };
    }

    const { recordSha256Hash, ...unsigned } = entry;
    const payload = buildComplianceCanonicalPayload(unsigned);
    const deterministicExpected = deterministicHexHash(payload);
    const webCryptoExpected = await computeWebCryptoSha256(payload);

    if (recordSha256Hash !== deterministicExpected && recordSha256Hash !== webCryptoExpected) {
      return {
        valid: false,
        checkedCount: i + 1,
        brokenAtSequence: entry.sequenceNumber,
        chainRootDigest: recordSha256Hash,
      };
    }
    expectedPrev = recordSha256Hash;
  }

  const rootDigest = await computeWebCryptoSha256(
    entries.map((e) => e.recordSha256Hash).join(':') || genesisPrev
  );

  return {
    valid: true,
    checkedCount: entries.length,
    chainRootDigest: rootDigest,
  };
}

export async function generateGnuPgpAuditorKeypair(
  signerName: string,
  signerEmail: string
): Promise<GnuPgpAuditorKeyBundle> {
  const { privateKey: privateKeyArmored, publicKey: publicKeyArmored } = await openpgp.generateKey({
    type: 'ecc',
    curve: 'ed25519Legacy',
    userIDs: [{ name: signerName, email: signerEmail }],
    format: 'armored',
  });

  const privateKey = await openpgp.readPrivateKey({ armoredKey: privateKeyArmored });
  const publicKey = await openpgp.readKey({ armoredKey: publicKeyArmored });
  const fingerprint = publicKey.getFingerprint().toUpperCase();
  const keyId = publicKey.getKeyID().toHex().toUpperCase();

  return {
    signerName,
    signerEmail,
    fingerprint,
    keyId,
    publicKeyArmored,
    privateKey,
    publicKey,
    createdAtUtc: new Date().toISOString(),
  };
}

export function formatEntryForGnuPgpSigning(entry: ComplianceIntegrityLogEntry): string {
  return [
    'AEGISCORE SECNUMCLOUD 3.2 IMMUTABLE FIRMWARE AUDIT RECORD',
    `Sequence: #${String(entry.sequenceNumber).padStart(3, '0')}`,
    `EventType: ${entry.eventType}`,
    `Verdict: ${entry.verdict}`,
    `TargetScope: ${entry.targetScope}`,
    `DevicesChecked: ${entry.devicesCheckedCount}`,
    `MismatchesDetected: ${entry.mismatchesDetectedCount}`,
    `AuthorizedBy: ${entry.authorizedBy} (${entry.signerRole})`,
    `AuthorizationTimestampUTC: ${entry.signedAuthorizationTimestampUtc}`,
    `SecNumCloudControl: ${entry.secNumCloudControlRef}`,
    `RetentionUntil: ${entry.retentionUntilIso}`,
    `PreviousRecordSHA256: ${entry.previousRecordHash}`,
    `RecordSHA256: ${entry.recordSha256Hash}`,
    `Summary: ${entry.summary}`,
  ].join('\n');
}

export async function signComplianceEntryWithGnuPgp(
  entry: ComplianceIntegrityLogEntry,
  keyBundle: GnuPgpAuditorKeyBundle
): Promise<ComplianceIntegrityLogEntry> {
  const cleartext = formatEntryForGnuPgpSigning(entry);
  const unsignedMessage = await openpgp.createCleartextMessage({ text: cleartext });
  const armoredSigned = (await openpgp.sign({
    message: unsignedMessage,
    signingKeys: keyBundle.privateKey,
  })) as string;

  // Cryptographically verify immediately using openpgp.verify
  const verified = await verifyComplianceEntryGnuPgp(
    { ...entry, pgpSignedMessageArmored: armoredSigned },
    keyBundle.publicKey
  );

  return {
    ...entry,
    pgpSignatureStatus: verified.valid ? 'VERIFIED' : 'INVALID',
    pgpKeyFingerprint: keyBundle.fingerprint,
    pgpKeyId: keyBundle.keyId,
    pgpSignerUid: `${keyBundle.signerName} <${keyBundle.signerEmail}>`,
    pgpSignedAtUtc: new Date().toISOString(),
    pgpSignedMessageArmored: armoredSigned,
  };
}

export async function verifyComplianceEntryGnuPgp(
  entry: ComplianceIntegrityLogEntry,
  publicKey: openpgp.Key
): Promise<{ valid: boolean; keyId?: string; reason?: string }> {
  if (!entry.pgpSignedMessageArmored) {
    return { valid: false, reason: 'No GNU PGP signature attached.' };
  }
  try {
    const signedMessage = await openpgp.readCleartextMessage({
      cleartextMessage: entry.pgpSignedMessageArmored,
    });
    const verificationResult = await openpgp.verify({
      message: signedMessage,
      verificationKeys: publicKey,
    });
    const primarySig = verificationResult.signatures[0];
    if (!primarySig) {
      return { valid: false, reason: 'Signature packet missing.' };
    }
    await primarySig.verified;
    return {
      valid: true,
      keyId: primarySig.keyID.toHex().toUpperCase(),
    };
  } catch (err) {
    return {
      valid: false,
      reason: err instanceof Error ? err.message : 'OpenPGP verification failed.',
    };
  }
}

export function buildVerifiedSbomJsonLd(params: {
  entry: ComplianceIntegrityLogEntry;
  sbomRecords: FirmwareSbomRecord[];
  pgpKeyBundle: GnuPgpAuditorKeyBundle | null;
}) {
  const { entry, sbomRecords, pgpKeyBundle } = params;
  const filedAtUtc = new Date().toISOString();

  return {
    '@context': [
      'https://www.w3.org/2018/credentials/v1',
      'https://cyclonedx.org/schema/bom-1.6.schema.json',
      {
        secnumcloud: 'https://cyber.gouv.fr/secnumcloud/3.2#',
        aegis: 'https://aegiscore.eu/ns/sovereign-sbom/v3#',
      },
    ],
    '@type': ['VerifiableCredential', 'secnumcloud:FirmwareIntegrityFiling', 'aegis:VerifiedSbomDocument'],
    id: `urn:uuid:aegiscore-secnumcloud-sbom-${entry.id}`,
    issuer: {
      id: `mailto:${entry.authorizedBy}`,
      name: entry.authorizedBy,
      role: entry.signerRole,
      gnuPgpFingerprint: entry.pgpKeyFingerprint || pgpKeyBundle?.fingerprint || null,
      gnuPgpKeyId: entry.pgpKeyId || pgpKeyBundle?.keyId || null,
    },
    issuanceDate: entry.signedAuthorizationTimestampUtc,
    filedOfflineAtUtc: filedAtUtc,
    regulatoryFramework: {
      standard: 'ANSSI SecNumCloud v3.2',
      controlReference: entry.secNumCloudControlRef,
      wormRetentionUntil: entry.retentionUntilIso,
      jurisdiction: 'European Union (CLOUD Act Exempt)',
    },
    credentialSubject: {
      auditSequenceNumber: entry.sequenceNumber,
      eventType: entry.eventType,
      targetScope: entry.targetScope,
      verdict: entry.verdict,
      devicesCheckedCount: entry.devicesCheckedCount,
      mismatchesDetectedCount: entry.mismatchesDetectedCount,
      summary: entry.summary,
      verifiedHash: {
        algorithm: 'SHA-256',
        recordSha256Hash: entry.recordSha256Hash,
        previousRecordHash: entry.previousRecordHash,
      },
      sbomManifest: {
        bomFormat: 'CycloneDX',
        specVersion: '1.6',
        components: sbomRecords.map((rec) => ({
          assetId: rec.assetId,
          assetName: rec.assetName,
          assetKind: rec.assetKind,
          hardwareModel: rec.hardwareModel,
          firmwareVersion: rec.firmwareVersion,
          manufacturer: rec.manufacturer,
          signingKeyAuthority: rec.signingKeyAuthority,
          trustedManufacturerSha256: rec.trustedManufacturerSha256,
          observedRuntimeSha256: rec.deployedObservedSha256,
          integrityStatus:
            rec.deployedObservedSha256 === rec.trustedManufacturerSha256 ? 'VERIFIED' : 'TAMPERED',
          tpmPcrBaseline: rec.tpmPcrBaseline,
          quarantined: Boolean(rec.isQuarantined),
          packages: rec.components.map((pkg) => ({
            name: pkg.name,
            version: pkg.version,
            purl: pkg.purl,
            license: pkg.license,
            supplier: pkg.supplier,
          })),
        })),
      },
    },
    proof: {
      type: 'OpenPGPSignature2024',
      created: entry.pgpSignedAtUtc || entry.signedAuthorizationTimestampUtc,
      proofPurpose: 'assertionMethod',
      verificationMethod: entry.pgpKeyFingerprint
        ? `openpgp4fpr:${entry.pgpKeyFingerprint}`
        : `sha256-attestation:${entry.userSignatureHex}`,
      signatureStatus: entry.pgpSignatureStatus || 'UNSIGNED',
      userAuthorizationSeal: entry.userSignatureHex,
      pgpSignedMessageArmored: entry.pgpSignedMessageArmored || null,
      auditorPublicKeyArmored: pgpKeyBundle?.publicKeyArmored || null,
    },
  };
}



