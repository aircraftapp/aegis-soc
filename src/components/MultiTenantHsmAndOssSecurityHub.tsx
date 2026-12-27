import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  Copy,
  Cpu,
  Download,
  KeyRound,
  Layers,
  Lock,
  Plus,
  RefreshCw,
  Search,
  Server,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Trash2,
} from 'lucide-react';

export type MultiTenantHsmProvider =
  | 'THALES_LUNA_HSM7'
  | 'NITROKEY_NETHSM'
  | 'CRYPTECH_ALPHA'
  | 'SOFTHSM_V2_FIPS';

export type TenantIsolationTier =
  | 'DEDICATED_SLOT_FIPS_L3'
  | 'DEDICATED_PARTITION_HA'
  | 'AIRGAPPED_QUORUM_SLOT';

export type TenantCipherMechanism =
  | 'CKM_ML_KEM_KEY_PAIR_GEN'
  | 'CKM_ML_DSA_KEY_PAIR_GEN'
  | 'CKM_AES_KEY_WRAP_KWP'
  | 'CKM_SLH_DSA_KEY_PAIR_GEN';

interface HsmApplianceDto {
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
  allocatedSlotsCount: number;
  activeSlotsCount: number;
  availableSlotsCount: number;
}

interface TenantSlotDto {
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
  mtlsCertSerial?: string;
  mtlsCertAlgorithm?: string;
  mtlsCertEpoch?: number;
  mtlsCertExpiresAtUtc?: string;
  mechanism: TenantCipherMechanism;
  keyEpoch: number;
  activeFingerprint: string;
  quorumPolicy: string;
  status: 'ACTIVE' | 'ZEROIZED';
  createdAtUtc: string;
  lastRotatedUtc: string;
  opsQuotaPerSec: number;
  openSourceStack: boolean;
  isolationAttestationSha256: string;
}

interface MultiTenantHsmSummaryDto {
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

interface OpenSourceSecuritySolution {
  id: string;
  name: string;
  category: 'OPEN_SOURCE_HSM' | 'KERNEL_FIREWALL_BGP' | 'PQC_CRYPTO_TUNNEL';
  categoryLabel: string;
  license: string;
  standards: string[];
  throughputMetric: string;
  roleInAegisCore: string;
  summary: string;
  blueprintFilename: string;
  blueprintLang: string;
  blueprintContent: string;
}

const OPEN_SOURCE_SECURITY_SOLUTIONS: OpenSourceSecuritySolution[] = [
  {
    id: 'nitrokey-nethsm',
    name: 'Nitrokey NetHSM (Open-Source Rust HSM)',
    category: 'OPEN_SOURCE_HSM',
    categoryLabel: 'Open-Source Hardware HSM',
    license: 'Apache-2.0 / MIT',
    standards: ['PKCS#11 v3.0', 'REST OpenAPI 3', 'RFC 8446 TLS 1.3', 'ISO 27001'],
    throughputMetric: '1,850 sig/s · Multi-Namespace',
    roleInAegisCore: 'Vendor-diverse secondary quorum signer & sovereign multi-tenant namespace HSM',
    summary:
      'Fully auditable Rust firmware running on hardened hardware with isolated per-tenant namespaces, encrypted backup blobs, and native PKCS#11 + REST management.',
    blueprintFilename: 'nethsm-multitenant-provision.sh',
    blueprintLang: 'bash',
    blueprintContent: `#!/usr/bin/env bash
# Nitrokey NetHSM Multi-Tenant Namespace & Isolated Slot Provisioning
set -euo pipefail

NETHSM_HOST="https://nethsm-eu-ams04.aegiscore.sec:8443"
TENANT_NS="tenant-gridpulse-04"

# 1. Create cryptographically isolated tenant namespace
nitropy nethsm --host "$NETHSM_HOST" namespaces add --namespace "$TENANT_NS"

# 2. Provision operator with least-privilege RBAC bound only to tenant namespace
nitropy nethsm --host "$NETHSM_HOST" users add \\
  --user-id "$TENANT_NS~operator01" \\
  --role Operator \\
  --real-name "GridPulse SCADA Key Custodian"

# 3. Generate hardware-backed signing key inside tenant namespace (non-exportable)
nitropy nethsm --host "$NETHSM_HOST" keys generate \\
  --key-id "$TENANT_NS~mldsa-root-v17" \\
  --type Curve25519 \\
  --mechanisms EdDSA_Signature

# 4. Export encrypted sovereign backup wrapped with AES-256-GCM
nitropy nethsm --host "$NETHSM_HOST" system backup \\
  --output "/vault/escrow/\${TENANT_NS}-backup.bin"`,
  },
  {
    id: 'cryptech-alpha',
    name: 'CrypTech Alpha (Open-Hardware FPGA HSM)',
    category: 'OPEN_SOURCE_HSM',
    categoryLabel: 'Open-Hardware FPGA HSM',
    license: 'BSD-3-Clause',
    standards: ['PKCS#11 v2.40', 'NIST SP 800-90B TRNG', 'DNSSEC RFC 4035'],
    throughputMetric: '1,200 ops/s · Auditable Verilog',
    roleInAegisCore: 'Zero-black-box silicon root of trust for DNSSEC, RPKI CAs, and sovereign PKI',
    summary:
      'Open-source hardware schematics and auditable FPGA Verilog cores (avalanche noise TRNG, ChaCha, SHA-512, ModExp) eliminating proprietary closed-silicon backdoors.',
    blueprintFilename: 'cryptech-alpha-pkcs11-slot.conf',
    blueprintLang: 'ini',
    blueprintContent: `# CrypTech Alpha Open-Hardware FPGA HSM — Isolated Tenant Slot Profile
[cryptech_hal]
rpc_device = /dev/ttyUSB0
muxd_socket = /var/run/cryptech-muxd.sock
fpga_bitstream_sha256 = 8f31c9a0e4b17d62a40f9c2d11e7b84591a3c0f8e12b74d603e2f5b19c4d0a82
trng_avalanche_entropy_check = strict

[pkcs11_tenant_slot]
slot_id = 0x0211
token_label = PART_TENANT_LUXTRUST_05
so_pin_policy = dual_custody_wheel_m_of_n
kek_wrapping = AES_256_KEY_WRAP_RFC5649
export_private_keys = false
zeroize_on_tamper_mesh = immediate`,
  },
  {
    id: 'softhsmv2-opensc',
    name: 'SoftHSMv2 + OpenSC + OpenSSL 3.5 pkcs11-provider',
    category: 'OPEN_SOURCE_HSM',
    categoryLabel: 'Open-Source PKCS#11 Enclave',
    license: 'BSD-2-Clause / LGPL-2.1',
    standards: ['PKCS#11 v3.0', 'OASIS KMIP 2.1', 'FIPS 203 / 204'],
    throughputMetric: '4,800 ops/s · CI/CD Parity',
    roleInAegisCore: 'Isolated software HSM slots for staging validation, automated DR tests, and air-gapped CI signing',
    summary:
      'Provides identical PKCS#11 v3.0 URI semantics to Thales Luna HSM-7 and Nitrokey NetHSM via OpenSSL 3.5 pkcs11-provider, enabling deterministic multi-tenant CI testing.',
    blueprintFilename: 'openssl-pkcs11-tenant-enclave.cnf',
    blueprintLang: 'ini',
    blueprintContent: `# OpenSSL 3.5 pkcs11-provider + SoftHSMv2 Isolated Tenant Slot Configuration
openssl_conf = openssl_init

[openssl_init]
providers = provider_sect

[provider_sect]
default = default_sect
pkcs11 = pkcs11_sect

[default_sect]
activate = 1

[pkcs11_sect]
module = /usr/lib/x86_64-linux-gnu/ossl-modules/pkcs11.so
pkcs11-module-path = /usr/lib/softhsm/libsofthsm2.so
pkcs11-module-token-pin = file:/run/secrets/tenant-slot-0x0311.pin
pkcs11-module-quirks = no-deinit
activate = 1`,
  },
  {
    id: 'openbsd-pf-openbgpd-rpki',
    name: 'OpenBSD PF + OpenBGPD + rpki-client',
    category: 'KERNEL_FIREWALL_BGP',
    categoryLabel: 'Firewall & BGP Route-Leak Defense',
    license: 'ISC License',
    standards: ['RFC 6811 RPKI-OV', 'RFC 8210 RTR v1', 'RFC 9234 OTC', 'IEEE 802.1AE'],
    throughputMetric: '40 Gbps CARP/pfsync · RPKI Drop-Invalid',
    roleInAegisCore: 'Edge stateful inspection and cryptographic BGP route-leak & prefix-hijack containment',
    summary:
      'Memory-safe, privilege-separated OpenBGPD paired with rpki-client cryptographically validates RPKI ROAs and RFC 9234 Only-to-Customer attributes to reject hijacked prefixes instantly.',
    blueprintFilename: 'openbgpd-rpki-leak-containment.conf',
    blueprintLang: 'conf',
    blueprintContent: `# OpenBGPD + rpki-client — RPKI ROA & RFC 9234 Route-Leak Containment
AS 64512
router-id 198.51.100.1

# Cryptographically validated RPKI Route Origin Authorizations (rpki-client)
include "/var/db/rpki-client/openbgpd"

# RFC 9234 BGP Roles & Only-to-Customer (OTC) leak prevention
group "TRANSIT-UPSTREAMS" {
    role customer
    announce IPv4 unicast
    announce IPv6 unicast
    enforce neighbor-as yes
    max-prefix 1100000 restart 15
    neighbor 203.0.113.1 {
        remote-as 3356
        descr "TIER1-TRANSIT-EU-FRANKFURT"
    }
}

# Drop RPKI INVALID origin hijacks immediately before FIB installation
deny quick from any ovs invalid
deny quick from any max-as-len 64
deny quick from any prefix 0.0.0.0/0
allow from any ovs valid`,
  },
  {
    id: 'ebpf-xdp-suricata-zeek',
    name: 'Linux eBPF / XDP + Suricata 7 + Zeek',
    category: 'KERNEL_FIREWALL_BGP',
    categoryLabel: 'Line-Rate DDoS Scrubbing & NDR',
    license: 'GPLv2 / BSD-3-Clause',
    standards: ['RFC 8955 BGP FlowSpec', 'ISO 27035', 'STIX 2.1 IOC Sync'],
    throughputMetric: '100+ Mpps XDP_DROP · 84 ns Latency',
    roleInAegisCore: 'NIC-driver volumetric DDoS packet dropping with deep protocol telemetry & JA4 fingerprinting',
    summary:
      'Drops volumetric SYN/UDP/DNS amplification floods inside the NIC RX ring before Linux sk_buff allocation while mirroring suspicious sessions to Suricata 7 and Zeek for STIX 2.1 extraction.',
    blueprintFilename: 'xdp-ddos-scrubbing-policy.yaml',
    blueprintLang: 'yaml',
    blueprintContent: `# AegisCore Linux eBPF/XDP Scrubbing + Suricata 7 Inline Telemetry Policy
apiVersion: aegiscore.sec/v2
kind: XdpScrubbingPolicy
metadata:
  name: cross-border-ddos-edge-mitigation
  interfaces: ["eth0-ixp-ams", "eth1-ixp-fra", "eth2-ixp-nyc"]
spec:
  xdpMode: native_drv
  dropActions:
    - name: syn_cookie_flood_guard
      protocol: tcp
      flags: ["SYN"]
      rateLimitPpsPerSrc: 2500
      action: XDP_DROP_WITH_SYNPROXY
    - name: udp_amplification_filter
      protocol: udp
      srcPorts: [53, 123, 1900, 11211]
      maxPacketBytes: 512
      action: XDP_DROP
  flowspecExport:
    enabled: true
    bgpCommunity: "64512:666"
    autoWithdrawAfterSec: 900
  suricataAfXdp:
    ringThreads: 16
    emitStix21Bundle: true`,
  },
  {
    id: 'wireguard-strongswan-pqc',
    name: 'WireGuard + strongSwan (RFC 9370) + OpenSSL 3.5 PQC',
    category: 'PQC_CRYPTO_TUNNEL',
    categoryLabel: 'Post-Quantum Encrypted Mesh',
    license: 'GPLv2 / Apache-2.0',
    standards: ['NIST FIPS 203 ML-KEM', 'NIST FIPS 204 ML-DSA', 'RFC 9370 IKEv2'],
    throughputMetric: '25 Gbps/Node · Hybrid ML-KEM-1024',
    roleInAegisCore: 'Harvest-now-decrypt-later resistant inter-DC and tenant VRF encryption mesh',
    summary:
      'Combines minimal-attack-surface WireGuard kernel tunnels with strongSwan RFC 9370 multi-key exchange (X25519 + ML-KEM-1024) backed by hardware HSM signing keys.',
    blueprintFilename: 'strongswan-rfc9370-pqc-tenant.conf',
    blueprintLang: 'conf',
    blueprintContent: `# strongSwan swanctl.conf — RFC 9370 Hybrid Post-Quantum Tenant VRF Tunnel
connections {
    tenant-euroclear-pqc-vrf {
        version = 2
        local_addrs  = 198.51.100.10
        remote_addrs = 198.51.100.42
        proposals = aes256gcm16-prfsha384-x25519-ke1_mlkem1024

        local {
            auth = pubkey
            certs = tenant-euroclear-hsm-slot0x0011.pem
            id = "CN=euroclear-hsm-client.aegiscore.sec"
        }
        remote {
            auth = pubkey
            id = "CN=euroclear-dr-peer.aegiscore.sec"
        }
        children {
            vrf-fin-10401 {
                local_ts  = 10.104.0.0/16
                remote_ts = 10.105.0.0/16
                esp_proposals = aes256gcm16-x25519-ke1_mlkem1024
                rekey_time = 3600s
            }
        }
    }
}`,
  },
];

const PROVIDER_LABELS: Record<MultiTenantHsmProvider, string> = {
  THALES_LUNA_HSM7: 'Thales Luna HSM-7 (FIPS 140-3 L3)',
  NITROKEY_NETHSM: 'Nitrokey NetHSM (Open-Source Rust)',
  CRYPTECH_ALPHA: 'CrypTech Alpha (Open-Hardware FPGA)',
  SOFTHSM_V2_FIPS: 'SoftHSMv2 + OpenSC (Open-Source PKCS#11)',
};

const TIER_LABELS: Record<TenantIsolationTier, string> = {
  DEDICATED_SLOT_FIPS_L3: 'Dedicated Slot · FIPS L3',
  DEDICATED_PARTITION_HA: 'Dedicated Partition · HA',
  AIRGAPPED_QUORUM_SLOT: 'Air-Gapped Quorum Slot',
};

const MECHANISM_SHORT: Record<TenantCipherMechanism, string> = {
  CKM_ML_KEM_KEY_PAIR_GEN: 'ML-KEM-1024 (FIPS 203)',
  CKM_ML_DSA_KEY_PAIR_GEN: 'ML-DSA-65 (FIPS 204)',
  CKM_AES_KEY_WRAP_KWP: 'AES-256-KWP (SP 800-38F)',
  CKM_SLH_DSA_KEY_PAIR_GEN: 'SLH-DSA-256f (FIPS 205)',
};

interface MultiTenantHsmAndOssSecurityHubProps {
  compact?: boolean;
  refreshSignal?: number;
  onAuditLedgerUpdated?: (notice: string) => void;
}

export const MultiTenantHsmAndOssSecurityHub: React.FC<MultiTenantHsmAndOssSecurityHubProps> = ({
  compact = false,
  refreshSignal = 0,
  onAuditLedgerUpdated,
}) => {
  const [activeTab, setActiveTab] = useState<'MULTITENANT' | 'OSS_SOLUTIONS'>('MULTITENANT');
  const [appliances, setAppliances] = useState<HsmApplianceDto[]>([]);
  const [tenants, setTenants] = useState<TenantSlotDto[]>([]);
  const [summary, setSummary] = useState<MultiTenantHsmSummaryDto | null>(null);
  const [loading, setLoading] = useState<boolean>(true);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);

  // Filters & selection
  const [providerFilter, setProviderFilter] = useState<'ALL' | 'COMMERCIAL' | 'OPEN_SOURCE'>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedTenantId, setSelectedTenantId] = useState<string | null>(null);
  const [busyTenantId, setBusyTenantId] = useState<string | null>(null);
  const [confirmZeroizeId, setConfirmZeroizeId] = useState<string | null>(null);

  // Allocation form state
  const [showAllocateForm, setShowAllocateForm] = useState<boolean>(false);
  const [newTenantName, setNewTenantName] = useState<string>('');
  const [newSector, setNewSector] = useState<string>('Sovereign Cloud & FinTech');
  const [newJurisdiction, setNewJurisdiction] = useState<string>('EU-FR (NIS2 / DORA)');
  const [newProvider, setNewProvider] = useState<MultiTenantHsmProvider>('THALES_LUNA_HSM7');
  const [newApplianceId, setNewApplianceId] = useState<string>('');
  const [newTier, setNewTier] = useState<TenantIsolationTier>('DEDICATED_SLOT_FIPS_L3');
  const [newMechanism, setNewMechanism] = useState<TenantCipherMechanism>('CKM_ML_KEM_KEY_PAIR_GEN');
  const [allocating, setAllocating] = useState<boolean>(false);

  // OSS Solutions Hub state
  const [ossCategory, setOssCategory] = useState<
    'ALL' | 'OPEN_SOURCE_HSM' | 'KERNEL_FIREWALL_BGP' | 'PQC_CRYPTO_TUNNEL'
  >('ALL');
  const [selectedOssId, setSelectedOssId] = useState<string>(OPEN_SOURCE_SECURITY_SOLUTIONS[0].id);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const fetchMultiTenantState = useCallback(async () => {
    setLoading(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/hsm/tenants');
      const data = await res.json();
      if (!res.ok || !data?.ok) {
        throw new Error(data?.error || 'Failed to load multi-tenant HSM slot state.');
      }
      setAppliances(Array.isArray(data.appliances) ? data.appliances : []);
      setTenants(Array.isArray(data.tenants) ? data.tenants : []);
      setSummary(data.summary ?? null);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to reach multi-tenant HSM controller.');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void fetchMultiTenantState();
  }, [fetchMultiTenantState, refreshSignal]);

  const eligibleAppliances = useMemo(
    () => appliances.filter((a) => a.provider === newProvider),
    [appliances, newProvider]
  );

  useEffect(() => {
    if (eligibleAppliances.length > 0 && !eligibleAppliances.some((a) => a.applianceId === newApplianceId)) {
      setNewApplianceId(eligibleAppliances[0].applianceId);
    }
  }, [eligibleAppliances, newApplianceId]);

  const filteredTenants = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return tenants.filter((t) => {
      if (providerFilter === 'COMMERCIAL' && t.openSourceStack) return false;
      if (providerFilter === 'OPEN_SOURCE' && !t.openSourceStack) return false;
      if (!q) return true;
      return (
        t.tenantName.toLowerCase().includes(q) ||
        t.tenantId.toLowerCase().includes(q) ||
        t.slotId.toLowerCase().includes(q) ||
        t.hsmApplianceId.toLowerCase().includes(q) ||
        t.kekDomainId.toLowerCase().includes(q) ||
        t.vrfVni.toLowerCase().includes(q) ||
        t.sector.toLowerCase().includes(q)
      );
    });
  }, [tenants, providerFilter, searchQuery]);

  const handleAllocateTenantSlot = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!newTenantName.trim()) {
      setErrorMsg('Enter an enterprise tenant name before allocating a hardware HSM slot.');
      return;
    }
    setAllocating(true);
    setErrorMsg(null);
    try {
      const res = await fetch('/api/hsm/tenants/allocate', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          tenantName: newTenantName.trim(),
          sector: newSector.trim(),
          jurisdiction: newJurisdiction.trim(),
          hsmProvider: newProvider,
          hsmApplianceId: newApplianceId || undefined,
          isolationTier: newTier,
          mechanism: newMechanism,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok) {
        throw new Error(data?.error || 'Tenant HSM slot allocation failed.');
      }
      if (data.state) {
        setAppliances(data.state.appliances ?? []);
        setTenants(data.state.tenants ?? []);
        setSummary(data.state.summary ?? null);
      } else {
        await fetchMultiTenantState();
      }
      const alloc = data.allocation as TenantSlotDto;
      setSelectedTenantId(alloc.tenantId);
      setNewTenantName('');
      setShowAllocateForm(false);
      const msg = `Allocated dedicated non-overlapping HSM slot ${alloc.slotId} on ${alloc.hsmApplianceId} for ${alloc.tenantName} (${alloc.kekDomainId}).`;
      setStatusBanner(msg);
      onAuditLedgerUpdated?.(msg);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Allocation request failed.');
    } finally {
      setAllocating(false);
    }
  };

  const handleRotateTenantSlot = async (tenant: TenantSlotDto) => {
    setBusyTenantId(tenant.tenantId);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/hsm/tenants/${encodeURIComponent(tenant.tenantId)}/rotate`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          mechanism: tenant.mechanism,
          reason: `Operator-initiated isolated slot rotation on ${tenant.slotId}`,
        }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok) {
        throw new Error(data?.error || 'Isolated tenant slot rotation failed.');
      }
      if (data.state) {
        setAppliances(data.state.appliances ?? []);
        setTenants(data.state.tenants ?? []);
        setSummary(data.state.summary ?? null);
      }
      const updated = data.allocation as TenantSlotDto;
      const msg = `Rotated isolated slot ${updated.slotId} (${updated.tenantName}) to epoch v${updated.keyEpoch}. Zero cross-tenant impact.`;
      setStatusBanner(msg);
      onAuditLedgerUpdated?.(msg);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Tenant rotation failed.');
    } finally {
      setBusyTenantId(null);
    }
  };

  const handleZeroizeTenantSlot = async (tenant: TenantSlotDto) => {
    setBusyTenantId(tenant.tenantId);
    setConfirmZeroizeId(null);
    setErrorMsg(null);
    try {
      const res = await fetch(`/api/hsm/tenants/${encodeURIComponent(tenant.tenantId)}/zeroize`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          reason: 'Enterprise tenant cryptographic offboarding (NIST SP 800-88 Rev.1)',
        }),
      });
      const data = await res.json();
      if (!res.ok || !data?.ok) {
        throw new Error(data?.error || 'Tenant slot zeroization failed.');
      }
      if (data.state) {
        setAppliances(data.state.appliances ?? []);
        setTenants(data.state.tenants ?? []);
        setSummary(data.state.summary ?? null);
      }
      const msg = `Zeroized tenant slot ${tenant.slotId} (${tenant.tenantName}) per NIST SP 800-88 Rev.1. Sibling HSM slots remain intact.`;
      setStatusBanner(msg);
      onAuditLedgerUpdated?.(msg);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Tenant zeroization failed.');
    } finally {
      setBusyTenantId(null);
    }
  };

  const filteredOssSolutions = useMemo(
    () =>
      ossCategory === 'ALL'
        ? OPEN_SOURCE_SECURITY_SOLUTIONS
        : OPEN_SOURCE_SECURITY_SOLUTIONS.filter((s) => s.category === ossCategory),
    [ossCategory]
  );

  const selectedOss = useMemo(
    () =>
      filteredOssSolutions.find((s) => s.id === selectedOssId) ??
      filteredOssSolutions[0] ??
      OPEN_SOURCE_SECURITY_SOLUTIONS[0],
    [filteredOssSolutions, selectedOssId]
  );

  const handleCopyText = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => undefined);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
  };

  const handleDownloadBlueprint = (solution: OpenSourceSecuritySolution) => {
    const blob = new Blob([solution.blueprintContent], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = solution.blueprintFilename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      data-testid="multitenant-hsm-oss-hub"
      className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden shadow-lg"
    >
      {/* Header Bar */}
      <div
        className={`flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 bg-slate-900/70 ${
          compact ? 'px-4 py-3' : 'px-5 py-4'
        }`}
      >
        <div className="min-w-0">
          <div className="flex items-center gap-2 flex-wrap">
            <Layers className="w-4 h-4 text-cyan-400 shrink-0" />
            <h3 className="text-sm font-bold text-slate-100 tracking-tight">
              Multi-Tenant Cryptographic Key Partitioning &amp; Open-Source HSM Security Stack
            </h3>
            <span className="text-[10px] font-mono uppercase tracking-wider px-2 py-0.5 rounded bg-emerald-500/10 text-emerald-300 border border-emerald-500/30">
              Hardware Slot Isolation · Zero Shared KEK
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-1">
            Independent PKCS#11 hardware slot allocation across Thales Luna HSM-7, Nitrokey NetHSM, CrypTech Alpha FPGA, and SoftHSMv2 with deployable open-source security blueprints.
          </p>
        </div>

        <div className="flex items-center gap-2 flex-wrap shrink-0">
          <div className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5">
            <button
              type="button"
              data-testid="tab-multitenant-hsm-slots"
              onClick={() => setActiveTab('MULTITENANT')}
              className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'MULTITENANT'
                  ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Multi-Tenant HSM Slots ({tenants.length})
            </button>
            <button
              type="button"
              data-testid="tab-oss-security-solutions"
              onClick={() => setActiveTab('OSS_SOLUTIONS')}
              className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                activeTab === 'OSS_SOLUTIONS'
                  ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              HSM &amp; Open-Source Solutions ({OPEN_SOURCE_SECURITY_SOLUTIONS.length})
            </button>
          </div>
        </div>
      </div>

      {/* Feedback Banner */}
      {(statusBanner || errorMsg) && (
        <div
          className={`px-5 py-2.5 text-xs flex items-center justify-between gap-3 border-b ${
            errorMsg
              ? 'bg-rose-950/40 border-rose-500/30 text-rose-200'
              : 'bg-emerald-950/30 border-emerald-500/30 text-emerald-200'
          }`}
        >
          <div className="flex items-center gap-2 min-w-0">
            {errorMsg ? (
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            )}
            <span className="truncate">{errorMsg || statusBanner}</span>
          </div>
          <button
            type="button"
            onClick={() => {
              setErrorMsg(null);
              setStatusBanner(null);
            }}
            className="text-[11px] font-mono text-slate-400 hover:text-slate-200 shrink-0 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {activeTab === 'MULTITENANT' ? (
        <div className={compact ? 'p-4 space-y-4' : 'p-5 space-y-5'}>
          {/* 4-Column Tabular KPI Strip */}
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
            <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                Isolated Enterprise Tenants
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-xl font-bold font-mono text-slate-100 tabular-nums">
                  {summary?.activeTenants ?? 0}
                </span>
                <span className="text-xs font-mono text-slate-400 tabular-nums">
                  / {summary?.totalTenants ?? 0} total
                </span>
              </div>
              <div className="text-[11px] text-emerald-400 mt-1 font-mono">
                {summary?.zeroizedTenants ?? 0} NIST 800-88 purged
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                Dedicated HSM Slot Isolation
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-xl font-bold font-mono text-cyan-300 tabular-nums">
                  {summary?.totalAllocatedSlots ?? 0} Slots
                </span>
                <span className="text-xs font-mono text-emerald-400 tabular-nums">
                  {summary?.uniqueSlotCollisions ?? 0} collisions
                </span>
              </div>
              <div className="text-[11px] text-slate-400 mt-1 font-mono">
                Strict non-overlapping PKCS#11 IDs
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                Cross-Tenant KEK Boundary
              </div>
              <div className="mt-1 flex items-center gap-1.5">
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
                <span className="text-sm font-bold font-mono text-emerald-300">
                  {summary?.crossTenantKekIsolationVerified ? 'VERIFIED ZERO-LEAK' : 'AUDIT REQUIRED'}
                </span>
              </div>
              <div className="text-[11px] text-slate-400 mt-1 font-mono">
                Independent KEK &amp; VRF/VNI per tenant
              </div>
            </div>

            <div className="bg-slate-900/70 border border-slate-800 rounded-lg p-3">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                Commercial + Open-Source Mix
              </div>
              <div className="mt-1 flex items-baseline gap-2">
                <span className="text-xl font-bold font-mono text-amber-300 tabular-nums">
                  {summary?.commercialHsmTenants ?? 0} / {summary?.openSourceHsmTenants ?? 0}
                </span>
                <span className="text-xs font-mono text-slate-400">FIPS / OSS</span>
              </div>
              <div className="text-[11px] text-cyan-300 mt-1 font-mono tabular-nums">
                {(summary?.aggregateOpsQuotaPerSec ?? 0).toLocaleString()} ops/s quota
              </div>
            </div>
          </div>

          {/* Visual Hardware Chassis Slot-Isolation Map (Interactive SVG) */}
          <div className="bg-slate-900/50 border border-slate-800 rounded-lg p-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 mb-3">
              <div>
                <h4 className="text-xs font-bold uppercase tracking-wider text-slate-200 flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-cyan-400" />
                  Hardware Chassis Independent Slot-Isolation Map
                </h4>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  Click any allocated hardware slot cell to highlight its tenant partition, VRF/VNI binding, and SHA-256 isolation attestation.
                </p>
              </div>
              <div className="flex items-center gap-3 text-[10px] font-mono text-slate-400 shrink-0">
                <span className="flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-cyan-500/30 border border-cyan-400" />
                  Thales Luna HSM-7
                </span>
                <span className="flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500/30 border border-emerald-400" />
                  Open-Source HSM
                </span>
                <span className="flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-slate-800 border border-slate-700" />
                  Zeroized / Free
                </span>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-3 gap-3">
              {appliances.map((chassis) => {
                const chassisTenants = tenants.filter((t) => t.hsmApplianceId === chassis.applianceId);
                return (
                  <div
                    key={chassis.applianceId}
                    className={`rounded-lg border p-3 ${
                      chassis.openSource
                        ? 'bg-emerald-950/15 border-emerald-500/30'
                        : 'bg-slate-950 border-slate-800'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-bold font-mono text-slate-100 truncate">
                          {chassis.applianceId}
                        </div>
                        <div className="text-[10px] text-slate-400 truncate">
                          {chassis.providerLabel} · {chassis.region}
                        </div>
                      </div>
                      <span
                        className={`text-[9px] font-mono uppercase px-1.5 py-0.5 rounded border shrink-0 ${
                          chassis.openSource
                            ? 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                            : 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30'
                        }`}
                      >
                        {chassis.openSource ? 'OPEN-SOURCE' : 'FIPS 140-3 L3'}
                      </span>
                    </div>

                    {/* Visual Hardware Slot Rail */}
                    <div className="mt-2.5 grid grid-cols-2 gap-1.5">
                      {chassisTenants.map((slot) => {
                        const isSelected = selectedTenantId === slot.tenantId;
                        const isZeroized = slot.status === 'ZEROIZED';
                        return (
                          <button
                            key={slot.tenantId}
                            type="button"
                            onClick={() =>
                              setSelectedTenantId(isSelected ? null : slot.tenantId)
                            }
                            className={`text-left px-2 py-1.5 rounded border transition-colors cursor-pointer ${
                              isZeroized
                                ? 'bg-slate-900/80 border-slate-700 text-slate-500 line-through'
                                : isSelected
                                  ? 'bg-amber-500/20 border-amber-400 text-amber-100'
                                  : chassis.openSource
                                    ? 'bg-emerald-500/10 border-emerald-500/35 text-emerald-100 hover:bg-emerald-500/20'
                                    : 'bg-cyan-500/10 border-cyan-500/35 text-cyan-100 hover:bg-cyan-500/20'
                            }`}
                          >
                            <div className="flex items-center justify-between gap-1">
                              <span className="text-[10px] font-mono font-bold">
                                SLOT {slot.slotId}
                              </span>
                              <span className="text-[9px] font-mono opacity-80">
                                v{slot.keyEpoch}
                              </span>
                            </div>
                            <div className="text-[10px] truncate mt-0.5">{slot.tenantName}</div>
                          </button>
                        );
                      })}
                      {/* Remaining unallocated isolated slot indicator */}
                      <div className="px-2 py-1.5 rounded border border-dashed border-slate-800 bg-slate-950/60 flex flex-col justify-center">
                        <div className="text-[10px] font-mono text-slate-400 tabular-nums">
                          +{chassis.availableSlotsCount} Free Slots
                        </div>
                        <div className="text-[9px] font-mono text-slate-500 truncate">
                          {chassis.pkcs11Version}
                        </div>
                      </div>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Controls Toolbar + Provisioning Form Toggle */}
          <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex items-center gap-2 flex-wrap">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Filter tenant, slot 0x..., KEK domain..."
                  className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60 w-64"
                />
              </div>
              <div className="inline-flex bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-[11px]">
                {(['ALL', 'COMMERCIAL', 'OPEN_SOURCE'] as const).map((mode) => (
                  <button
                    key={mode}
                    type="button"
                    onClick={() => setProviderFilter(mode)}
                    className={`px-2.5 py-1 rounded-md font-medium whitespace-nowrap shrink-0 cursor-pointer ${
                      providerFilter === mode
                        ? 'bg-slate-800 text-slate-100'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {mode === 'ALL'
                      ? 'All HSMs'
                      : mode === 'COMMERCIAL'
                        ? 'Thales Luna-7'
                        : 'Open-Source HSMs'}
                  </button>
                ))}
              </div>
            </div>

            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => void fetchMultiTenantState()}
                disabled={loading}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
              >
                <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
                Sync Slots
              </button>
              <button
                type="button"
                data-testid="toggle-allocate-tenant-hsm-btn"
                onClick={() => setShowAllocateForm((prev) => !prev)}
                className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                {showAllocateForm ? 'Close Slot Allocator' : 'Allocate Independent Tenant Slot'}
              </button>
            </div>
          </div>

          {/* Live Tenant HSM Slot Allocation Form */}
          {showAllocateForm && (
            <form
              onSubmit={handleAllocateTenantSlot}
              data-testid="allocate-tenant-hsm-form"
              className="bg-slate-900/90 border border-cyan-500/35 rounded-lg p-4 space-y-3"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-xs font-bold text-cyan-200 flex items-center gap-1.5">
                  <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
                  Provision Isolated Multi-Tenant Cryptographic Slot (Zero Shared KEK)
                </div>
                <span className="text-[10px] font-mono text-slate-400">
                  POST /api/hsm/tenants/allocate · Auto-chains SHA-256 / SHA-512 audit ledger
                </span>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                <label className="block">
                  <span className="text-[10px] font-mono uppercase text-slate-400">
                    Enterprise Tenant Name
                  </span>
                  <input
                    type="text"
                    required
                    value={newTenantName}
                    onChange={(e) => setNewTenantName(e.target.value)}
                    placeholder="e.g. Alpine Sovereign Bank AG"
                    className="mt-1 w-full px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <label className="block">
                  <span className="text-[10px] font-mono uppercase text-slate-400">
                    Industry Sector
                  </span>
                  <input
                    type="text"
                    value={newSector}
                    onChange={(e) => setNewSector(e.target.value)}
                    className="mt-1 w-full px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <label className="block">
                  <span className="text-[10px] font-mono uppercase text-slate-400">
                    Jurisdiction / Compliance
                  </span>
                  <input
                    type="text"
                    value={newJurisdiction}
                    onChange={(e) => setNewJurisdiction(e.target.value)}
                    className="mt-1 w-full px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                  />
                </label>

                <label className="block">
                  <span className="text-[10px] font-mono uppercase text-slate-400">
                    HSM Hardware / Open-Source Provider
                  </span>
                  <select
                    value={newProvider}
                    onChange={(e) => setNewProvider(e.target.value as MultiTenantHsmProvider)}
                    className="mt-1 w-full px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                  >
                    {(Object.keys(PROVIDER_LABELS) as MultiTenantHsmProvider[]).map((prov) => (
                      <option key={prov} value={prov}>
                        {PROVIDER_LABELS[prov]}
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block">
                  <span className="text-[10px] font-mono uppercase text-slate-400">
                    Target HSM Chassis
                  </span>
                  <select
                    value={newApplianceId}
                    onChange={(e) => setNewApplianceId(e.target.value)}
                    className="mt-1 w-full px-3 py-1.5 rounded bg-slate-950 border border-slate-700 text-xs text-slate-100 focus:outline-none focus:border-cyan-400"
                  >
                    {eligibleAppliances.map((a) => (
                      <option key={a.applianceId} value={a.applianceId}>
                        {a.applianceId} ({a.region} · {a.availableSlotsCount} free)
                      </option>
                    ))}
                  </select>
                </label>

                <label className="block">
                  <span className="text-[10px] font-mono uppercase text-slate-400">
                    Isolation Tier &amp; Mechanism
                  </span>
                  <div className="mt-1 grid grid-cols-2 gap-1.5">
                    <select
                      value={newTier}
                      onChange={(e) => setNewTier(e.target.value as TenantIsolationTier)}
                      className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-[11px] text-slate-100"
                    >
                      {(Object.keys(TIER_LABELS) as TenantIsolationTier[]).map((t) => (
                        <option key={t} value={t}>
                          {TIER_LABELS[t]}
                        </option>
                      ))}
                    </select>
                    <select
                      value={newMechanism}
                      onChange={(e) => setNewMechanism(e.target.value as TenantCipherMechanism)}
                      className="px-2 py-1.5 rounded bg-slate-950 border border-slate-700 text-[11px] text-slate-100"
                    >
                      {(Object.keys(MECHANISM_SHORT) as TenantCipherMechanism[]).map((m) => (
                        <option key={m} value={m}>
                          {MECHANISM_SHORT[m]}
                        </option>
                      ))}
                    </select>
                  </div>
                </label>
              </div>

              <div className="flex items-center justify-end gap-2 pt-1">
                <button
                  type="button"
                  onClick={() => setShowAllocateForm(false)}
                  className="px-3 py-1.5 rounded bg-slate-800 hover:bg-slate-700 text-xs text-slate-300 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={allocating}
                  data-testid="submit-allocate-tenant-hsm-btn"
                  className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 disabled:opacity-50 text-xs font-semibold text-white cursor-pointer"
                >
                  <Lock className="w-3.5 h-3.5" />
                  {allocating ? 'Allocating Hardware Slot...' : 'Commit Isolated HSM Slot'}
                </button>
              </div>
            </form>
          )}

          {/* Tenant HSM Slot Allocation Registry Table */}
          <div className="border border-slate-800 rounded-lg overflow-x-auto">
            <table className="w-full text-left border-collapse min-w-[820px]">
              <thead>
                <tr className="bg-slate-900/90 border-b border-slate-800 text-[10px] font-mono uppercase tracking-wider text-slate-400">
                  <th className="px-3 py-2.5">Enterprise Tenant &amp; VRF/VNI</th>
                  <th className="px-3 py-2.5">HSM Chassis &amp; Slot</th>
                  <th className="px-3 py-2.5">KEK Domain &amp; Isolation</th>
                  <th className="px-3 py-2.5">PQC Mechanism &amp; Epoch</th>
                  <th className="px-3 py-2.5">Status</th>
                  <th className="px-3 py-2.5 text-right">Isolated Slot Ops</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {filteredTenants.map((tenant) => {
                  const isSelected = selectedTenantId === tenant.tenantId;
                  const isBusy = busyTenantId === tenant.tenantId;
                  const isZeroized = tenant.status === 'ZEROIZED';
                  return (
                    <tr
                      key={tenant.tenantId}
                      onClick={() => setSelectedTenantId(isSelected ? null : tenant.tenantId)}
                      className={`transition-colors cursor-pointer ${
                        isSelected
                          ? 'bg-cyan-950/30'
                          : 'bg-slate-950 hover:bg-slate-900/60'
                      }`}
                    >
                      <td className="px-3 py-2.5">
                        <div className="font-semibold text-slate-100">{tenant.tenantName}</div>
                        <div className="text-[10px] font-mono text-slate-400 mt-0.5">
                          {tenant.tenantId} · {tenant.vrfVni}
                        </div>
                        <div className="text-[10px] text-slate-500">
                          {tenant.sector} · {tenant.jurisdiction}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 font-mono">
                        <div className="flex items-center gap-1.5">
                          <span className="px-1.5 py-0.5 rounded bg-cyan-500/15 border border-cyan-500/35 text-cyan-200 text-[11px] font-bold">
                            {tenant.slotId}
                          </span>
                          <span className="text-slate-200 text-[11px]">{tenant.hsmApplianceId}</span>
                        </div>
                        <div className="text-[10px] text-slate-400 mt-0.5 truncate max-w-[210px]">
                          {tenant.partitionLabel}
                        </div>
                        <div className="text-[10px] text-emerald-400/90">
                          {tenant.openSourceStack ? 'Open-Source HSM' : 'Thales FIPS 140-3 L3'}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 font-mono">
                        <div className="text-[11px] text-amber-200">{tenant.kekDomainId}</div>
                        <div className="text-[10px] text-slate-400 mt-0.5">
                          {TIER_LABELS[tenant.isolationTier]}
                        </div>
                        {tenant.mtlsCertSerial && (
                          <div className="text-[10px] text-emerald-300/90 mt-0.5 truncate max-w-[195px]">
                            mTLS v{tenant.mtlsCertEpoch ?? 1} · {tenant.mtlsCertSerial.slice(0, 12)}
                          </div>
                        )}
                      </td>

                      <td className="px-3 py-2.5 font-mono">
                        <div className="text-[11px] text-slate-200">
                          {MECHANISM_SHORT[tenant.mechanism]}
                        </div>
                        <div className="text-[10px] text-cyan-300 mt-0.5 tabular-nums">
                          Epoch v{tenant.keyEpoch} · {tenant.opsQuotaPerSec.toLocaleString()} ops/s
                        </div>
                        <div className="text-[9px] text-slate-500 truncate max-w-[170px]">
                          {tenant.activeFingerprint}
                        </div>
                      </td>

                      <td className="px-3 py-2.5 font-mono">
                        <span
                          className={`inline-block px-2 py-0.5 rounded text-[10px] font-bold border ${
                            isZeroized
                              ? 'bg-rose-500/10 text-rose-300 border-rose-500/30'
                              : 'bg-emerald-500/10 text-emerald-300 border-emerald-500/30'
                          }`}
                        >
                          {tenant.status}
                        </span>
                      </td>

                      <td
                        className="px-3 py-2.5 text-right"
                        onClick={(e) => e.stopPropagation()}
                      >
                        {isZeroized ? (
                          <span className="text-[10px] font-mono text-slate-500">
                            NIST 800-88 Purged
                          </span>
                        ) : (
                          <div className="inline-flex items-center gap-1.5">
                            <button
                              type="button"
                              disabled={isBusy}
                              onClick={() => void handleRotateTenantSlot(tenant)}
                              className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/35 text-[11px] font-semibold text-cyan-200 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
                            >
                              <RefreshCw className={`w-3 h-3 ${isBusy ? 'animate-spin' : ''}`} />
                              Rotate Slot
                            </button>
                            {confirmZeroizeId === tenant.tenantId ? (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => void handleZeroizeTenantSlot(tenant)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-600 hover:bg-rose-500 text-[11px] font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer"
                              >
                                Confirm Purge
                              </button>
                            ) : (
                              <button
                                type="button"
                                disabled={isBusy}
                                onClick={() => setConfirmZeroizeId(tenant.tenantId)}
                                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-rose-950/60 border border-slate-700 hover:border-rose-500/40 text-[11px] text-slate-300 hover:text-rose-200 whitespace-nowrap shrink-0 cursor-pointer"
                                title="NIST SP 800-88 Rev.1 isolated tenant slot zeroization"
                              >
                                <Trash2 className="w-3 h-3" />
                                Zeroize
                              </button>
                            )}
                          </div>
                        )}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      ) : (
        /* TAB 2: HSM & Open-Source Security Solutions Stack */
        <div className={compact ? 'p-4 space-y-4' : 'p-5 space-y-5'}>
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-1.5 flex-wrap">
              {(
                [
                  { id: 'ALL', label: 'All Open-Source Solutions (6)' },
                  { id: 'OPEN_SOURCE_HSM', label: 'Open-Source HSMs (3)' },
                  { id: 'KERNEL_FIREWALL_BGP', label: 'Firewall / XDP / BGP RPKI (2)' },
                  { id: 'PQC_CRYPTO_TUNNEL', label: 'PQC Tunnels (1)' },
                ] as const
              ).map((cat) => (
                <button
                  key={cat.id}
                  type="button"
                  onClick={() => setOssCategory(cat.id)}
                  className={`px-3 py-1.5 rounded-lg text-xs font-medium border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    ossCategory === cat.id
                      ? 'bg-emerald-500/15 text-emerald-200 border-emerald-500/40'
                      : 'bg-slate-900 text-slate-400 border-slate-800 hover:text-slate-200'
                  }`}
                >
                  {cat.label}
                </button>
              ))}
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              Auditable open-source cryptography &amp; zero-lock-in sovereign defense
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
            {/* Solution Cards List */}
            <div className="lg:col-span-5 space-y-2.5">
              {filteredOssSolutions.map((sol) => {
                const active = selectedOss.id === sol.id;
                return (
                  <button
                    key={sol.id}
                    type="button"
                    onClick={() => setSelectedOssId(sol.id)}
                    className={`w-full text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                      active
                        ? 'bg-emerald-950/25 border-emerald-500/50'
                        : 'bg-slate-900/60 border-slate-800 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="text-xs font-bold text-slate-100">{sol.name}</div>
                        <div className="text-[10px] font-mono text-emerald-300 mt-0.5">
                          {sol.categoryLabel} · {sol.license}
                        </div>
                      </div>
                      <Cpu className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
                    </div>
                    <p className="text-[11px] text-slate-400 mt-1.5 leading-relaxed">
                      {sol.summary}
                    </p>
                    <div className="mt-2 flex items-center justify-between gap-2 text-[10px] font-mono text-cyan-300">
                      <span>{sol.throughputMetric}</span>
                      <span className="text-slate-500">{sol.standards[0]}</span>
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Deployable Configuration Blueprint Inspector */}
            <div className="lg:col-span-7 bg-slate-900/70 border border-slate-800 rounded-lg p-4 flex flex-col">
              <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <div className="flex items-center gap-2 flex-wrap">
                    <Terminal className="w-4 h-4 text-emerald-400 shrink-0" />
                    <h4 className="text-sm font-bold text-slate-100">{selectedOss.name}</h4>
                  </div>
                  <p className="text-xs text-slate-400 mt-1">{selectedOss.roleInAegisCore}</p>
                </div>
                <div className="flex items-center gap-1.5 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleCopyText(selectedOss.id, selectedOss.blueprintContent)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-[11px] font-medium text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    {copiedKey === selectedOss.id ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5" />
                        Copy Config
                      </>
                    )}
                  </button>
                  <button
                    type="button"
                    onClick={() => handleDownloadBlueprint(selectedOss)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-emerald-600 hover:bg-emerald-500 text-[11px] font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer"
                  >
                    <Download className="w-3.5 h-3.5" />
                    Download {selectedOss.blueprintFilename.split('.').pop()?.toUpperCase()}
                  </button>
                </div>
              </div>

              <div className="mt-3 flex flex-wrap gap-1.5">
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-emerald-300">
                  License: {selectedOss.license}
                </span>
                {selectedOss.standards.map((std) => (
                  <span
                    key={std}
                    className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300"
                  >
                    {std}
                  </span>
                ))}
              </div>

              <div className="mt-3 flex-1 flex flex-col">
                <div className="flex items-center justify-between px-3 py-1.5 bg-slate-950 border border-b-0 border-slate-800 rounded-t-lg text-[10px] font-mono text-slate-400">
                  <span>{selectedOss.blueprintFilename}</span>
                  <span className="uppercase">{selectedOss.blueprintLang}</span>
                </div>
                <pre className="flex-1 p-3.5 bg-slate-950 border border-slate-800 rounded-b-lg text-[11px] font-mono text-emerald-200/95 overflow-x-auto leading-relaxed">
                  <code>{selectedOss.blueprintContent}</code>
                </pre>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};

export default MultiTenantHsmAndOssSecurityHub;
