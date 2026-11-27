import React, { useCallback, useMemo, useState } from 'react';
import {
  ShieldAlert,
  ShieldCheck,
  PackageCheck,
  RefreshCw,
  Download,
  CheckCircle2,
  AlertTriangle,
  Search,
  Wrench,
  Fingerprint,
  Cpu,
  Shield,
  FileCode2,
} from 'lucide-react';
import { EdrSensor, FirewallAssetLifecycle } from '../types/security';

interface SbomPackageComponent {
  name: string;
  version: string;
  license: string;
  purl: string;
  supplier: string;
  cpe?: string;
}

interface FirmwareSbomRecord {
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
  components: SbomPackageComponent[];
}

interface SupplyChainSbomModuleProps {
  assets: FirewallAssetLifecycle[];
  edrSensors?: EdrSensor[];
}

// Deterministic 64-char hex digest generator for initial realistic vendor hashes
function deterministicHexHash(seed: string): string {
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

async function computeWebCryptoSha256(payload: string): Promise<string> {
  const bytes = new TextEncoder().encode(payload);
  const digest = await crypto.subtle.digest('SHA-256', bytes);
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

function buildComponentsForPlatform(platform: string, firmware: string): SbomPackageComponent[] {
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
  return [
    { name: 'industrial-rtos-core', version: firmware.slice(0, 18), license: 'Commercial', purl: `pkg:vendor/industrial/firmware@${firmware.replace(/\s+/g, '-')}`, supplier: 'Industrial OEM' },
    { name: 'modbus-dpi-enforcer', version: '3.5.0', license: 'Commercial', purl: 'pkg:vendor/industrial/modbus-dpi@3.5.0', supplier: 'Industrial OEM' },
    { name: 'busybox', version: '1.36.1', license: 'GPL-2.0-only', purl: 'pkg:generic/busybox@1.36.1', supplier: 'BusyBox Project' },
    { name: 'dropbear-ssh', version: '2024.85', license: 'MIT', purl: 'pkg:generic/dropbear@2024.85', supplier: 'Matt Johnston' },
  ];
}

function inferManufacturer(platform: string): { manufacturer: string; authority: string } {
  const lower = platform.toLowerCase();
  if (lower.includes('openbsd')) return { manufacturer: 'OpenBSD Foundation', authority: 'signify-openbsd76-base.pub + ML-DSA-65' };
  if (lower.includes('freebsd')) return { manufacturer: 'The FreeBSD Project', authority: 'FreeBSD Security Officer PGP + ML-DSA-65' };
  if (lower.includes('linux') || lower.includes('ebpf')) return { manufacturer: 'Linux Kernel Org / AegisCore', authority: 'Sigstore Cosign + Kernel IMA X.509' };
  if (lower.includes('palo alto')) return { manufacturer: 'Palo Alto Networks', authority: 'PAN-OS Code Signing Root CA v4' };
  if (lower.includes('forti')) return { manufacturer: 'Fortinet Inc.', authority: 'Fortinet Firmware Signing Authority' };
  if (lower.includes('cisco')) return { manufacturer: 'Cisco Systems', authority: 'Cisco Abraxas Hardware Trust Anchor' };
  if (lower.includes('moxa')) return { manufacturer: 'Moxa Inc.', authority: 'Moxa IEC 62443 Secure Boot Root' };
  return { manufacturer: 'Belden / Hirschmann (Legacy Monitored)', authority: 'Vendor Hardware Signing Key (Proprietary)' };
}

export const SupplyChainSbomModule: React.FC<SupplyChainSbomModuleProps> = ({
  assets,
  edrSensors = [],
}) => {
  const initialRecords = useMemo<FirmwareSbomRecord[]>(() => {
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
        lastVerifiedUtc: '2026-11-27T11:45:00Z',
        tamperDetail: isInitiallyTampered
          ? 'Unsigned 14 KB delta detected in /sbin/modbus-proxy and SPI flash boot partition (TPM PCR-4 mismatch against Moxa Secure Boot manifest).'
          : undefined,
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
        firmwareVersion: `AegisEDR v3.4.2 (${sensor.kernelEngine})`,
        bomFormat: 'CycloneDX 1.6',
        bomSerialNumber: `urn:uuid:aegis-sbom-edr-${sensor.id}`,
        manufacturer,
        signingKeyAuthority: authority,
        trustedManufacturerSha256: trustedHash,
        deployedObservedSha256: trustedHash,
        tpmPcrBaseline: 'IMA + PCR7 MATCHED',
        lastVerifiedUtc: '2026-11-27T11:45:00Z',
        components: buildComponentsForPlatform(sensor.os, sensor.kernelEngine),
      };
    });

    return [...fwRecords, ...edrRecords];
  }, [assets, edrSensors]);

  const [records, setRecords] = useState<FirmwareSbomRecord[]>(initialRecords);
  const [selectedAssetId, setSelectedAssetId] = useState<string>(
    initialRecords.find((r) => r.deployedObservedSha256 !== r.trustedManufacturerSha256)?.assetId ||
      initialRecords[0]?.assetId ||
      ''
  );
  const [kindFilter, setKindFilter] = useState<'ALL' | 'FIREWALL' | 'EDR_SENSOR' | 'FLAGGED'>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [isVerifying, setIsVerifying] = useState(false);
  const [lastBatchProof, setLastBatchProof] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<{ type: 'ok' | 'warn'; text: string } | null>(null);
  const [manualHashInput, setManualHashInput] = useState('');
  const [manualCheckResult, setManualCheckResult] = useState<{
    verdict: 'MATCH' | 'MISMATCH';
    detail: string;
  } | null>(null);

  const selectedRecord = useMemo(
    () => records.find((r) => r.assetId === selectedAssetId) || records[0],
    [records, selectedAssetId]
  );

  const tamperedCount = useMemo(
    () => records.filter((r) => r.deployedObservedSha256 !== r.trustedManufacturerSha256).length,
    [records]
  );

  const totalPackagesCount = useMemo(
    () => records.reduce((sum, r) => sum + r.components.length, 0),
    [records]
  );

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return records.filter((r) => {
      const isTampered = r.deployedObservedSha256 !== r.trustedManufacturerSha256;
      if (kindFilter === 'FIREWALL' && r.assetKind !== 'FIREWALL') return false;
      if (kindFilter === 'EDR_SENSOR' && r.assetKind !== 'EDR_SENSOR') return false;
      if (kindFilter === 'FLAGGED' && !isTampered) return false;
      if (!q) return true;
      return (
        r.assetName.toLowerCase().includes(q) ||
        r.platform.toLowerCase().includes(q) ||
        r.manufacturer.toLowerCase().includes(q) ||
        r.components.some((c) => c.name.toLowerCase().includes(q))
      );
    });
  }, [records, kindFilter, searchQuery]);

  const handleVerifyAllHashes = useCallback(async () => {
    setIsVerifying(true);
    setStatusBanner(null);
    try {
      const nowIso = new Date().toISOString();
      const canonicalSummary = records
        .map((r) => `${r.assetId}|${r.trustedManufacturerSha256}|${r.deployedObservedSha256}|${nowIso}`)
        .join('\n');
      const batchDigest = await computeWebCryptoSha256(canonicalSummary);

      setRecords((prev) => prev.map((r) => ({ ...r, lastVerifiedUtc: nowIso })));
      setLastBatchProof(batchDigest);

      const mismatches = records.filter(
        (r) => r.deployedObservedSha256 !== r.trustedManufacturerSha256
      );
      if (mismatches.length > 0) {
        setStatusBanner({
          type: 'warn',
          text: `SHA-256 verification completed across ${records.length} assets: ${mismatches.length} unauthorized firmware/hardware modification(s) flagged (${mismatches.map((m) => m.assetName).join(', ')}).`,
        });
      } else {
        setStatusBanner({
          type: 'ok',
          text: `All ${records.length} firewall & EDR firmware images matched trusted manufacturer SHA-256 hashes (0 modifications detected).`,
        });
      }
    } finally {
      setIsVerifying(false);
    }
  }, [records]);

  const handleSimulateModification = (assetId: string) => {
    const nowIso = new Date().toISOString();
    setRecords((prev) =>
      prev.map((r) => {
        if (r.assetId !== assetId) return r;
        return {
          ...r,
          deployedObservedSha256: deterministicHexHash(`${r.assetId}:UNAUTHORIZED_IMPLANT:${Date.now()}`),
          tpmPcrBaseline: 'PCR0 OK · PCR4 DRIFT',
          lastVerifiedUtc: nowIso,
          tamperDetail:
            'Unauthorized firmware modification detected: runtime SPI flash / kernel module digest diverged from signed manufacturer hash.',
        };
      })
    );
    setSelectedAssetId(assetId);
    setStatusBanner({
      type: 'warn',
      text: `Unauthorized firmware modification flagged on ${records.find((r) => r.assetId === assetId)?.assetName || assetId}. Manufacturer hash verification failed.`,
    });
  };

  const handleRestoreTrustedImage = (assetId: string) => {
    const nowIso = new Date().toISOString();
    setRecords((prev) =>
      prev.map((r) => {
        if (r.assetId !== assetId) return r;
        return {
          ...r,
          deployedObservedSha256: r.trustedManufacturerSha256,
          tpmPcrBaseline: r.assetKind === 'EDR_SENSOR' ? 'IMA + PCR7 MATCHED' : 'PCR0+PCR4 MATCHED',
          lastVerifiedUtc: nowIso,
          tamperDetail: undefined,
        };
      })
    );
    setStatusBanner({
      type: 'ok',
      text: `Signed manufacturer golden image re-flashed and verified on ${records.find((r) => r.assetId === assetId)?.assetName || assetId}.`,
    });
  };

  const handleVerifyManualHash = () => {
    if (!selectedRecord) return;
    const cleaned = manualHashInput.trim().toLowerCase();
    if (!cleaned) {
      setManualCheckResult(null);
      return;
    }
    if (cleaned === selectedRecord.trustedManufacturerSha256.toLowerCase()) {
      setManualCheckResult({
        verdict: 'MATCH',
        detail: `Exact SHA-256 match with ${selectedRecord.manufacturer} trusted manifest (${selectedRecord.signingKeyAuthority}).`,
      });
    } else {
      setManualCheckResult({
        verdict: 'MISMATCH',
        detail: `Hash mismatch! Submitted digest does not match trusted ${selectedRecord.manufacturer} release hash — do not deploy.`,
      });
    }
  };

  const handleExportCycloneDxSbom = (target?: FirmwareSbomRecord) => {
    const scope = target ? [target] : records;
    const cycloneDx = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: target ? target.bomSerialNumber : `urn:uuid:aegiscore-fleet-sbom-${Date.now()}`,
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'AegisCore XDR', name: 'Supply Chain SBOM Verifier', version: '3.0' }],
        complianceStandards: ['EU Cyber Resilience Act (CRA)', 'EU NIS2 Art. 21(2)(d)', 'EU DORA Art. 28', 'ANSSI SecNumCloud 3.2', 'NIST SP 800-161'],
      },
      components: scope.map((rec) => ({
        type: rec.assetKind === 'FIREWALL' ? 'device-driver' : 'application',
        'bom-ref': rec.assetId,
        name: rec.assetName,
        version: rec.firmwareVersion,
        supplier: { name: rec.manufacturer },
        hashes: [
          { alg: 'SHA-256', content: rec.trustedManufacturerSha256 },
        ],
        properties: [
          { name: 'aegis:observed_sha256', value: rec.deployedObservedSha256 },
          { name: 'aegis:integrity_status', value: rec.deployedObservedSha256 === rec.trustedManufacturerSha256 ? 'VERIFIED' : 'UNAUTHORIZED_MODIFICATION' },
          { name: 'aegis:tpm_pcr_state', value: rec.tpmPcrBaseline },
          { name: 'aegis:signing_authority', value: rec.signingKeyAuthority },
        ],
        components: rec.components.map((pkg) => ({
          type: 'library',
          name: pkg.name,
          version: pkg.version,
          purl: pkg.purl,
          supplier: { name: pkg.supplier },
          licenses: [{ license: { id: pkg.license } }],
        })),
      })),
    };

    const blob = new Blob([JSON.stringify(cycloneDx, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = target
      ? `sbom-cyclonedx-${target.assetName}.json`
      : `aegiscore-fleet-sbom-cyclonedx-1.6.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div>
          <div className="text-[11px] font-mono text-slate-400">
            EU Cyber Resilience Act (CRA) · NIST SP 800-161 · CycloneDX 1.6 / SPDX 2.3 · TPM 2.0 Attestation
          </div>
          <h2 className="text-base font-bold text-slate-100 mt-0.5 flex items-center gap-2">
            <PackageCheck className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Supply Chain Security Module — Firmware SBOM &amp; Hardware Integrity Verification</span>
          </h2>
          <p className="text-xs text-slate-400 mt-0.5 max-w-3xl">
            Tracks Software Bill of Materials (SBOM) packages across every deployed firewall and EDR sensor and verifies live hardware/firmware SHA-256 digests against trusted manufacturer release hashes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            disabled={isVerifying}
            onClick={() => void handleVerifyAllHashes()}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-60 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isVerifying ? 'animate-spin' : ''}`} />
            <span>{isVerifying ? 'Verifying Hashes...' : 'Verify All Firmware Hashes'}</span>
          </button>

          <button
            type="button"
            onClick={() => handleExportCycloneDxSbom()}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 transition-colors whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Fleet SBOM (JSON)</span>
          </button>
        </div>
      </div>

      {/* Verification Status Banner */}
      {statusBanner && (
        <div
          className={`p-3.5 rounded-xl border text-xs flex items-start gap-2.5 ${
            statusBanner.type === 'ok'
              ? 'bg-emerald-950/40 border-emerald-800 text-emerald-200'
              : 'bg-rose-950/50 border-rose-800 text-rose-200'
          }`}
        >
          {statusBanner.type === 'ok' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
          )}
          <div className="space-y-0.5 min-w-0">
            <div>{statusBanner.text}</div>
            {lastBatchProof && (
              <div className="font-mono text-[10px] text-slate-400 truncate">
                WebCrypto Attestation Root SHA-256: {lastBatchProof}
              </div>
            )}
          </div>
        </div>
      )}

      {/* Flat Hairline KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-xl bg-slate-950 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Attested Firmware Images</div>
          <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-0.5">
            {records.length}
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            {assets.length} Firewalls · {edrSensors.length} EDR Sensors
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Trusted Hash Integrity</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              tamperedCount === 0 ? 'text-emerald-400' : 'text-rose-400'
            }`}
          >
            {records.length - tamperedCount} / {records.length} Verified
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            {tamperedCount === 0 ? 'Zero hardware drift' : `${tamperedCount} unauthorized modification`}
          </div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Tracked SBOM Packages</div>
          <div className="text-xl font-bold font-mono tabular-nums text-cyan-300 mt-0.5">
            {totalPackagesCount}
          </div>
          <div className="text-[11px] font-mono text-slate-500">CycloneDX 1.6 · SPDX 2.3 PURLs</div>
        </div>

        <div className="p-3.5">
          <div className="text-[11px] text-slate-400">Unauthorized Modifications</div>
          <div
            className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
              tamperedCount > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {tamperedCount} Flagged
          </div>
          <div className="text-[11px] font-mono text-slate-500">TPM 2.0 PCR-0 / PCR-4 / IMA</div>
        </div>
      </div>

      {/* Filter & Search Bar */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg text-xs font-mono">
          {[
            { id: 'ALL', label: `All (${records.length})` },
            { id: 'FIREWALL', label: `Firewalls (${assets.length})` },
            { id: 'EDR_SENSOR', label: `EDR Sensors (${edrSensors.length})` },
            { id: 'FLAGGED', label: `Flagged (${tamperedCount})` },
          ].map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setKindFilter(tab.id as typeof kindFilter)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                kindFilter === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative min-w-[230px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter asset, vendor, or SBOM package..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60"
          />
        </div>
      </div>

      {/* Main Split: Left Firmware Hash Verification Roster | Right Selected SBOM Manifest & Hash Verifier */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left 6 Cols: Fleet Firmware Integrity Table */}
        <div className="xl:col-span-6 border border-slate-800 rounded-xl bg-slate-950 overflow-hidden">
          <div className="overflow-x-auto font-mono text-xs">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[11px] text-slate-400">
                  <th className="py-2.5 px-3">Asset &amp; Type</th>
                  <th className="py-2.5 px-3">SBOM</th>
                  <th className="py-2.5 px-3">TPM / Hash Status</th>
                  <th className="py-2.5 px-3 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80">
                {filteredRecords.length === 0 ? (
                  <tr>
                    <td colSpan={4} className="py-6 px-4 text-center text-slate-400 font-sans">
                      No firmware assets match the active filter.
                    </td>
                  </tr>
                ) : (
                  filteredRecords.map((rec) => {
                    const isTampered =
                      rec.deployedObservedSha256 !== rec.trustedManufacturerSha256;
                    const isSelected = selectedRecord?.assetId === rec.assetId;
                    return (
                      <tr
                        key={rec.assetId}
                        onClick={() => {
                          setSelectedAssetId(rec.assetId);
                          setManualCheckResult(null);
                        }}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? 'bg-slate-800/80'
                            : isTampered
                              ? 'bg-rose-950/20 hover:bg-rose-950/35'
                              : 'hover:bg-slate-900/70'
                        }`}
                      >
                        <td className="py-2.5 px-3">
                          <div className="flex items-center gap-2">
                            {rec.assetKind === 'FIREWALL' ? (
                              <Shield className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                            ) : (
                              <Cpu className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                            )}
                            <span className="font-semibold text-slate-100 truncate max-w-[175px]">
                              {rec.assetName}
                            </span>
                          </div>
                          <div className="text-[10px] text-slate-400 mt-0.5 truncate max-w-[200px]">
                            {rec.firmwareVersion}
                          </div>
                        </td>

                        <td className="py-2.5 px-3 whitespace-nowrap text-[11px] text-slate-300 tabular-nums">
                          <div>{rec.bomFormat}</div>
                          <div className="text-[10px] text-slate-500">{rec.components.length} pkgs</div>
                        </td>

                        <td className="py-2.5 px-3 whitespace-nowrap">
                          {isTampered ? (
                            <div className="text-rose-400 font-semibold flex items-center gap-1">
                              <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                              <span>HASH MISMATCH</span>
                            </div>
                          ) : (
                            <div className="text-emerald-400 font-semibold flex items-center gap-1">
                              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                              <span>VERIFIED</span>
                            </div>
                          )}
                          <div className="text-[10px] text-slate-500">{rec.tpmPcrBaseline}</div>
                        </td>

                        <td className="py-2.5 px-3 text-right whitespace-nowrap">
                          {isTampered ? (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleRestoreTrustedImage(rec.assetId);
                              }}
                              className="px-2 py-1 rounded bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-[10px] font-semibold transition-colors"
                            >
                              Restore Golden
                            </button>
                          ) : (
                            <button
                              type="button"
                              onClick={(e) => {
                                e.stopPropagation();
                                handleSimulateModification(rec.assetId);
                              }}
                              className="px-2 py-1 rounded bg-slate-900 hover:bg-rose-950 border border-slate-700 hover:border-rose-700 text-slate-300 hover:text-rose-300 text-[10px] transition-colors"
                            >
                              Test Drift
                            </button>
                          )}
                        </td>
                      </tr>
                    );
                  })
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right 6 Cols: Deep-Dive SBOM Package Tree & Manufacturer Hash Comparator */}
        {selectedRecord && (
          <div className="xl:col-span-6 border border-slate-800 rounded-xl bg-slate-950 p-4 space-y-4">
            {(() => {
              const isTampered =
                selectedRecord.deployedObservedSha256 !== selectedRecord.trustedManufacturerSha256;
              return (
                <>
                  <div className="flex flex-wrap items-start justify-between gap-2 pb-3 border-b border-slate-800">
                    <div className="space-y-0.5 min-w-0">
                      <div className="text-[11px] font-mono text-slate-400">
                        {selectedRecord.bomFormat} · {selectedRecord.manufacturer} · {selectedRecord.signingKeyAuthority}
                      </div>
                      <h3 className="text-sm font-bold text-slate-100 truncate">
                        {selectedRecord.assetName} — {selectedRecord.firmwareVersion}
                      </h3>
                    </div>

                    <button
                      type="button"
                      onClick={() => handleExportCycloneDxSbom(selectedRecord)}
                      className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-cyan-300 shrink-0"
                    >
                      <FileCode2 className="w-3.5 h-3.5" />
                      <span>Download SBOM</span>
                    </button>
                  </div>

                  {/* Tamper Alert Callout when Hash Mismatch */}
                  {isTampered && (
                    <div className="p-3.5 rounded-lg bg-rose-950/50 border border-rose-800 space-y-2 text-xs">
                      <div className="flex items-center justify-between gap-2">
                        <span className="font-mono font-bold text-rose-300 flex items-center gap-1.5">
                          <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                          UNAUTHORIZED FIRMWARE / HARDWARE MODIFICATION DETECTED
                        </span>
                      </div>
                      <p className="text-rose-200/90 leading-relaxed">
                        {selectedRecord.tamperDetail}
                      </p>
                      <button
                        type="button"
                        onClick={() => handleRestoreTrustedImage(selectedRecord.assetId)}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs transition-colors"
                      >
                        <Wrench className="w-3.5 h-3.5" />
                        <span>Quarantine Node &amp; Re-Flash Signed Manufacturer Image</span>
                      </button>
                    </div>
                  )}

                  {/* Cryptographic Hash Comparison Block */}
                  <div className="space-y-2 font-mono text-[11px]">
                    <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                      <div className="text-[10px] text-slate-400 flex items-center justify-between">
                        <span>Trusted Manufacturer Reference SHA-256</span>
                        <span className="text-emerald-400">Signed Release</span>
                      </div>
                      <div className="text-slate-100 break-all mt-0.5 tabular-nums">
                        {selectedRecord.trustedManufacturerSha256}
                      </div>
                    </div>

                    <div
                      className={`p-2.5 rounded-lg border ${
                        isTampered
                          ? 'bg-rose-950/30 border-rose-800'
                          : 'bg-slate-900 border-emerald-900/70'
                      }`}
                    >
                      <div className="text-[10px] text-slate-400 flex items-center justify-between">
                        <span>Observed Runtime Hardware / Firmware SHA-256</span>
                        <span className={isTampered ? 'text-rose-400 font-bold' : 'text-emerald-400 font-semibold'}>
                          {isTampered ? 'DIVERGENT HASH (TAMPERED)' : 'EXACT BITWISE MATCH'}
                        </span>
                      </div>
                      <div
                        className={`break-all mt-0.5 tabular-nums ${
                          isTampered ? 'text-rose-300' : 'text-emerald-300'
                        }`}
                      >
                        {selectedRecord.deployedObservedSha256}
                      </div>
                    </div>
                  </div>

                  {/* Manual Firmware Image Hash Verifier */}
                  <div className="space-y-1.5 pt-1">
                    <label className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                      <Fingerprint className="w-3.5 h-3.5 text-cyan-400" />
                      <span>Verify Candidate Firmware Image SHA-256 Against Trusted Hash</span>
                    </label>
                    <div className="flex items-center gap-2">
                      <input
                        type="text"
                        value={manualHashInput}
                        onChange={(e) => setManualHashInput(e.target.value)}
                        placeholder="Paste 64-char SHA-256 digest to check before flashing..."
                        className="flex-1 bg-slate-900 border border-slate-800 rounded-lg px-3 py-1.5 text-[11px] font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
                      />
                      <button
                        type="button"
                        onClick={handleVerifyManualHash}
                        className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-medium text-slate-100 whitespace-nowrap"
                      >
                        Check Hash
                      </button>
                    </div>
                    {manualCheckResult && (
                      <div
                        className={`text-[11px] font-mono ${
                          manualCheckResult.verdict === 'MATCH'
                            ? 'text-emerald-400'
                            : 'text-rose-400'
                        }`}
                      >
                        {manualCheckResult.detail}
                      </div>
                    )}
                  </div>

                  {/* Embedded SBOM Component Inventory */}
                  <div className="space-y-2 pt-1">
                    <div className="text-[11px] font-mono text-slate-400 flex items-center justify-between">
                      <span>Embedded SBOM Software Components ({selectedRecord.components.length})</span>
                      <span>Verified {selectedRecord.lastVerifiedUtc.slice(11, 19)} UTC</span>
                    </div>
                    <div className="overflow-x-auto border border-slate-800 rounded-lg">
                      <table className="w-full text-left border-collapse font-mono text-[11px]">
                        <thead>
                          <tr className="bg-slate-900 border-b border-slate-800 text-[10px] text-slate-400">
                            <th className="py-2 px-2.5">Component</th>
                            <th className="py-2 px-2.5">Version</th>
                            <th className="py-2 px-2.5">License</th>
                            <th className="py-2 px-2.5">Supplier</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {selectedRecord.components.map((pkg) => (
                            <tr key={pkg.purl} className="hover:bg-slate-900/50">
                              <td className="py-1.5 px-2.5 text-slate-100 font-semibold">{pkg.name}</td>
                              <td className="py-1.5 px-2.5 text-cyan-300 tabular-nums">{pkg.version}</td>
                              <td className="py-1.5 px-2.5 text-slate-300">{pkg.license}</td>
                              <td className="py-1.5 px-2.5 text-slate-400 truncate max-w-[150px]">
                                {pkg.supplier}
                              </td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </>
              );
            })()}
          </div>
        )}
      </div>
    </section>
  );
};
