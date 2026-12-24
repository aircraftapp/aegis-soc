import React, { useState, useMemo, useRef, useEffect } from 'react';
import {
  Server,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Play,
  Square,
  RefreshCw,
  Download,
  Search,
  Cpu,
  HardDrive,
  Lock,
  CheckCircle2,
  XCircle,
  FileCode2,
  Clock,
  ExternalLink,
  Layers,
  Fingerprint,
  FileText,
  FileCheck2,
  DownloadCloud,
  Database,
} from 'lucide-react';
import { FirewallNode, FirewallAssetLifecycle } from '../types/security';
import { AppNavTab } from './TopNav';
import { HardwareAuditAnalyticsCharts } from './HardwareAuditAnalyticsCharts';
import { BulkFirmwareInventoryScan } from './BulkFirmwareInventoryScan';
import { AssetDecommissioningPlanner } from './AssetDecommissioningPlanner';
import {
  exportApplianceIntegritySummaryPdf,
  exportAssetIntegrityAndAuditTrailPdf,
  computeApplianceComplianceScore,
} from '../utils/hardwareAuditPdfExport';
import {
  FirmwareAutoPatchModal,
  SignedVendorFirmwarePackage,
} from './FirmwareAutoPatchModal';
import {
  HardwareComplianceAuditLog,
  ImmutableComplianceAuditRecord,
  ComplianceAuditEventType,
  computeChainedAuditHash,
} from './HardwareComplianceAuditLog';
import {
  EquinixFabricInterconnectAudit,
  INITIAL_EQUINIX_CROSS_CONNECTS,
  EquinixCrossConnectRecord,
} from './EquinixFabricInterconnectAudit';
import { SupplyChainIntegrityGraph } from './SupplyChainIntegrityGraph';
import { PredictiveLifecycleEngine } from './PredictiveLifecycleEngine';
import { useFirebase } from '../context/FirebaseContext';

export type HardwareAuditStatus =
  | 'VERIFIED'
  | 'CVE_EXPOSED'
  | 'HASH_DRIFT'
  | 'QUARANTINED'
  | 'SWEEPING'
  | 'PENDING_SWEEP';

export interface SbomCveFinding {
  cveId: string;
  cvss: number;
  severity: 'critical' | 'high' | 'medium';
  cisaKev: boolean;
  summary: string;
  fixedVersion: string;
}

export interface SbomComponentEntry {
  id: string;
  name: string;
  version: string;
  fixedVersion?: string;
  purl: string;
  componentType: 'firmware' | 'operating-system' | 'library' | 'bootloader' | 'bmc';
  license: string;
  sha256: string;
  cves: SbomCveFinding[];
}

export interface RackApplianceRecord {
  id: string;
  linkedFirewallId?: string;
  linkedLifecycleId?: string;
  hostname: string;
  vendor: string;
  hardwareModel: string;
  applianceRole: string;
  datacenterCage: 'PAR-DC4-R01' | 'MRS-DC2-R04' | 'FRA-DC1-R02';
  rackUnit: string;
  chassisSerial: string;
  bmcFirmware: string;
  uefiVersion: string;
  firmwareVersion: string;
  targetSignedFirmware: string;
  sbomFormat: 'CycloneDX 1.6' | 'SPDX 2.3';
  expectedFirmwareSha256: string;
  observedFirmwareSha256: string;
  tpmPcr0Valid: boolean;
  tpmPcr7Valid: boolean;
  tpmPcr0Digest: string;
  tpmPcr7Digest: string;
  status: HardwareAuditStatus;
  baselineTargetStatus: 'VERIFIED' | 'CVE_EXPOSED' | 'HASH_DRIFT';
  lastSweptAt: string | null;
  sweepCount: number;
  sbomComponents: SbomComponentEntry[];
}

interface SweepAuditLogEntry {
  id: string;
  timestamp: string;
  applianceHostname: string;
  rackLocation: string;
  eventType: 'SWEEP_STARTED' | 'VERIFIED' | 'CVE_DETECTED' | 'HASH_DRIFT' | 'PATCHED' | 'QUARANTINED' | 'SWEEP_COMPLETED';
  detail: string;
}

interface PhysicalHardwareAuditViewProps {
  firewalls: FirewallNode[];
  lifecycleAssets: FirewallAssetLifecycle[];
  onNavigateTab: (tab: AppNavTab) => void;
  onQuarantineAsset?: (assetId: string) => void;
}

function deterministicHex(seed: string, length: number): string {
  let h1 = 0xdeadbeef ^ seed.length;
  let h2 = 0x41c6ce57 ^ seed.length;
  for (let i = 0; i < seed.length; i++) {
    const ch = seed.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  let out = '';
  let n1 = (h1 >>> 0) + 1;
  let n2 = (h2 >>> 0) + 1;
  while (out.length < length) {
    n1 = Math.imul(n1 ^ (n1 >>> 16), 2246822507) >>> 0;
    n2 = Math.imul(n2 ^ (n2 >>> 13), 3266489909) >>> 0;
    out += (n1 ^ n2).toString(16).padStart(8, '0');
  }
  return out.slice(0, length);
}

function buildInitialRackAppliances(
  firewalls: FirewallNode[],
  lifecycleAssets: FirewallAssetLifecycle[]
): RackApplianceRecord[] {
  const cages: Array<'PAR-DC4-R01' | 'MRS-DC2-R04' | 'FRA-DC1-R02'> = [
    'PAR-DC4-R01',
    'MRS-DC2-R04',
    'FRA-DC1-R02',
  ];

  const rackTemplates: Record<
    string,
    {
      vendor: string;
      hardwareModel: string;
      applianceRole: string;
      bmcFirmware: string;
      uefiVersion: string;
      sbomFormat: 'CycloneDX 1.6' | 'SPDX 2.3';
      baselineTargetStatus: 'VERIFIED' | 'CVE_EXPOSED' | 'HASH_DRIFT';
      sbomComponents: SbomComponentEntry[];
    }
  > = {
    openbsd_pf: {
      vendor: 'Sovereign Silicon / OpenBSD',
      hardwareModel: 'Supermicro SYS-111C-NR (1U Hardened)',
      applianceRole: 'Edge Stateful Packet Filter (PF)',
      bmcFirmware: 'ASPEED AST2600 v1.04.12',
      uefiVersion: 'UEFI 2.9 · Coreboot-Hardened 4.22',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'obsd-kern',
          name: 'openbsd-kernel',
          version: '7.6-stable-p4',
          purl: 'pkg:generic/openbsd/kernel@7.6-stable-p4',
          componentType: 'operating-system',
          license: 'ISC',
          sha256: deterministicHex('openbsd-kernel-7.6', 64),
          cves: [],
        },
        {
          id: 'obsd-libressl',
          name: 'libressl',
          version: '4.0.0',
          purl: 'pkg:generic/openbsd/libressl@4.0.0',
          componentType: 'library',
          license: 'ISC',
          sha256: deterministicHex('libressl-4.0.0', 64),
          cves: [],
        },
        {
          id: 'obsd-openssh',
          name: 'openssh',
          version: '9.9p1',
          purl: 'pkg:generic/openbsd/openssh@9.9p1',
          componentType: 'library',
          license: 'BSD-2-Clause',
          sha256: deterministicHex('openssh-9.9p1', 64),
          cves: [],
        },
        {
          id: 'obsd-bmc',
          name: 'openbmc-ast2600-signed',
          version: '1.04.12',
          purl: 'pkg:firmware/aspeed/ast2600@1.04.12',
          componentType: 'bmc',
          license: 'Apache-2.0',
          sha256: deterministicHex('openbmc-ast2600-1.04.12', 64),
          cves: [],
        },
      ],
    },
    freebsd_ipfw: {
      vendor: 'Netgate / FreeBSD Foundation',
      hardwareModel: 'Netgate 8300 MAX (1U Rack)',
      applianceRole: 'Core Traffic Shaper & IPFW/dummynet',
      bmcFirmware: 'AMI MegaRAC SP-X v13.4.1',
      uefiVersion: 'UEFI 2.8 · Signed Boot v3.11',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'fbsd-kern',
          name: 'freebsd-kernel',
          version: '14.2-RELEASE-p2',
          purl: 'pkg:generic/freebsd/kernel@14.2-RELEASE-p2',
          componentType: 'operating-system',
          license: 'BSD-2-Clause',
          sha256: deterministicHex('freebsd-kernel-14.2', 64),
          cves: [],
        },
        {
          id: 'fbsd-openssl',
          name: 'openssl',
          version: '3.0.15',
          purl: 'pkg:generic/openssl/openssl@3.0.15',
          componentType: 'library',
          license: 'Apache-2.0',
          sha256: deterministicHex('openssl-3.0.15', 64),
          cves: [],
        },
        {
          id: 'fbsd-strongswan',
          name: 'strongswan',
          version: '5.9.14',
          purl: 'pkg:generic/strongswan/strongswan@5.9.14',
          componentType: 'library',
          license: 'GPL-2.0',
          sha256: deterministicHex('strongswan-5.9.14', 64),
          cves: [],
        },
      ],
    },
    linux_nftables: {
      vendor: 'Dell PowerEdge / Linux eBPF',
      hardwareModel: 'Dell PowerEdge R660xs (1U Bare-Metal)',
      applianceRole: 'High-Velocity XDP / nftables Enforcer',
      bmcFirmware: 'iDRAC9 v7.10.50.00',
      uefiVersion: 'BIOS 2.3.4 · Intel Boot Guard Active',
      sbomFormat: 'SPDX 2.3',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'lin-kern',
          name: 'linux-kernel-lts',
          version: '6.6.64-hardened',
          purl: 'pkg:generic/kernel/linux@6.6.64-hardened',
          componentType: 'operating-system',
          license: 'GPL-2.0',
          sha256: deterministicHex('linux-6.6.64', 64),
          cves: [],
        },
        {
          id: 'lin-libbpf',
          name: 'libbpf',
          version: '1.4.6',
          purl: 'pkg:generic/libbpf/libbpf@1.4.6',
          componentType: 'library',
          license: 'LGPL-2.1',
          sha256: deterministicHex('libbpf-1.4.6', 64),
          cves: [],
        },
        {
          id: 'lin-nft',
          name: 'nftables',
          version: '1.1.1',
          purl: 'pkg:generic/netfilter/nftables@1.1.1',
          componentType: 'library',
          license: 'GPL-2.0',
          sha256: deterministicHex('nftables-1.1.1', 64),
          cves: [],
        },
      ],
    },
    palo_alto: {
      vendor: 'Palo Alto Networks',
      hardwareModel: 'PA-5450 Modular Chassis (4U)',
      applianceRole: 'Enterprise Perimeter NGFW',
      bmcFirmware: 'PAN-BMC v4.2.1-h3',
      uefiVersion: 'PAN-UEFI 2024.11-Signed',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'CVE_EXPOSED',
      sbomComponents: [
        {
          id: 'pan-os',
          name: 'pan-os-management-plane',
          version: '11.1.4-h1',
          fixedVersion: '11.1.4-h7',
          purl: 'pkg:firmware/paloaltonetworks/pan-os@11.1.4-h1',
          componentType: 'firmware',
          license: 'Proprietary',
          sha256: deterministicHex('pan-os-11.1.4-h1', 64),
          cves: [
            {
              cveId: 'CVE-2024-0012',
              cvss: 9.8,
              severity: 'critical',
              cisaKev: true,
              summary: 'Authentication bypass in PAN-OS management web interface allowing unauthenticated admin privilege execution.',
              fixedVersion: '11.1.4-h7',
            },
            {
              cveId: 'CVE-2024-9474',
              cvss: 7.2,
              severity: 'high',
              cisaKev: true,
              summary: 'Privilege escalation in PAN-OS management portal enabling root command execution.',
              fixedVersion: '11.1.4-h7',
            },
          ],
        },
        {
          id: 'pan-openssl',
          name: 'openssl-fips-module',
          version: '3.0.13',
          purl: 'pkg:generic/openssl/openssl-fips@3.0.13',
          componentType: 'library',
          license: 'Apache-2.0',
          sha256: deterministicHex('pan-openssl-3.0.13', 64),
          cves: [],
        },
        {
          id: 'pan-grub',
          name: 'grub2-verified-boot',
          version: '2.12-pan2',
          purl: 'pkg:generic/gnu/grub2@2.12-pan2',
          componentType: 'bootloader',
          license: 'GPL-3.0',
          sha256: deterministicHex('pan-grub-2.12', 64),
          cves: [],
        },
      ],
    },
    fortinet: {
      vendor: 'Fortinet',
      hardwareModel: 'FortiGate 3000F (2U NP7 ASIC)',
      applianceRole: 'High-Throughput Data Center Firewall',
      bmcFirmware: 'FortiBMC v2.08.1',
      uefiVersion: 'FortiBIOS 05000018',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'CVE_EXPOSED',
      sbomComponents: [
        {
          id: 'fg-os',
          name: 'fortios-firmware',
          version: '7.4.4',
          fixedVersion: '7.4.6',
          purl: 'pkg:firmware/fortinet/fortios@7.4.4',
          componentType: 'firmware',
          license: 'Proprietary',
          sha256: deterministicHex('fortios-7.4.4', 64),
          cves: [
            {
              cveId: 'CVE-2024-55591',
              cvss: 9.6,
              severity: 'critical',
              cisaKev: true,
              summary: 'Authentication bypass using an alternate path in Node.js websocket management module.',
              fixedVersion: '7.4.6',
            },
          ],
        },
        {
          id: 'fg-np7',
          name: 'np7-asic-microcode',
          version: '3.2.11',
          purl: 'pkg:firmware/fortinet/np7-microcode@3.2.11',
          componentType: 'firmware',
          license: 'Proprietary',
          sha256: deterministicHex('np7-3.2.11', 64),
          cves: [],
        },
        {
          id: 'fg-ssl',
          name: 'openssl-embedded',
          version: '3.0.12',
          fixedVersion: '3.0.15',
          purl: 'pkg:generic/openssl/openssl@3.0.12',
          componentType: 'library',
          license: 'Apache-2.0',
          sha256: deterministicHex('fg-openssl-3.0.12', 64),
          cves: [
            {
              cveId: 'CVE-2024-5535',
              cvss: 6.5,
              severity: 'medium',
              cisaKev: false,
              summary: 'SSL_select_next_proto buffer overread when called with empty supported client protocols buffer.',
              fixedVersion: '3.0.15',
            },
          ],
        },
      ],
    },
    cisco_firepower: {
      vendor: 'Cisco Systems',
      hardwareModel: 'Cisco Secure Firewall 4225 (1U)',
      applianceRole: 'DMZ & Snort3 IPS Inspection Appliance',
      bmcFirmware: 'Cisco CIMC v4.3(2.240018)',
      uefiVersion: 'FXOS-UEFI 2.14.1',
      sbomFormat: 'SPDX 2.3',
      baselineTargetStatus: 'HASH_DRIFT',
      sbomComponents: [
        {
          id: 'csc-ftd',
          name: 'cisco-ftd-image',
          version: '7.4.2-172',
          fixedVersion: '7.4.2.1-30',
          purl: 'pkg:firmware/cisco/ftd@7.4.2-172',
          componentType: 'firmware',
          license: 'Proprietary',
          sha256: deterministicHex('cisco-ftd-7.4.2-tampered', 64),
          cves: [
            {
              cveId: 'CVE-2024-20353',
              cvss: 8.6,
              severity: 'high',
              cisaKev: true,
              summary: 'Web services denial-of-service & persistent firmware implant vector via unsigned ROMMON override.',
              fixedVersion: '7.4.2.1-30',
            },
          ],
        },
        {
          id: 'csc-snort',
          name: 'snort3-engine',
          version: '3.1.82.0',
          purl: 'pkg:generic/cisco/snort3@3.1.82.0',
          componentType: 'library',
          license: 'GPL-2.0',
          sha256: deterministicHex('snort3-3.1.82', 64),
          cves: [],
        },
        {
          id: 'csc-rommon',
          name: 'cisco-rommon-bootloader',
          version: '1.1.18-UNVERIFIED',
          fixedVersion: '1.1.19-SIGNED',
          purl: 'pkg:firmware/cisco/rommon@1.1.18',
          componentType: 'bootloader',
          license: 'Proprietary',
          sha256: deterministicHex('rommon-drift-hash', 64),
          cves: [],
        },
      ],
    },
    stormshield_sns: {
      vendor: 'Stormshield (Airbus CyberSecurity)',
      hardwareModel: 'Stormshield SN6100 (2U ANSSI Qualified)',
      applianceRole: 'SecNumCloud / LPM Sovereign Perimeter',
      bmcFirmware: 'SNS-BMC v3.8.2-ANSSI',
      uefiVersion: 'SNS-UEFI 4.7.3-CSPN',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'sns-os',
          name: 'stormshield-sns-os',
          version: '4.7.3-LTSB',
          purl: 'pkg:firmware/stormshield/sns@4.7.3-LTSB',
          componentType: 'operating-system',
          license: 'Proprietary',
          sha256: deterministicHex('stormshield-4.7.3', 64),
          cves: [],
        },
        {
          id: 'sns-ipsec',
          name: 'sns-ikev2-anssi-crypto',
          version: '2.9.4',
          purl: 'pkg:generic/stormshield/ikev2-crypto@2.9.4',
          componentType: 'library',
          license: 'Proprietary',
          sha256: deterministicHex('sns-ikev2-2.9.4', 64),
          cves: [],
        },
      ],
    },
    opnsense: {
      vendor: 'Deciso / OPNsense Business',
      hardwareModel: 'DEC4280 (1U Rackmount)',
      applianceRole: 'Sovereign Open-Source Branch Gateway',
      bmcFirmware: 'Deciso IPMI v2.14',
      uefiVersion: 'AMI Aptio V · 5.27',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'opn-core',
          name: 'opnsense-business-core',
          version: '24.10.2',
          purl: 'pkg:generic/opnsense/core@24.10.2',
          componentType: 'operating-system',
          license: 'BSD-2-Clause',
          sha256: deterministicHex('opnsense-24.10.2', 64),
          cves: [],
        },
        {
          id: 'opn-suricata',
          name: 'suricata-ids',
          version: '7.0.7',
          purl: 'pkg:generic/oisf/suricata@7.0.7',
          componentType: 'library',
          license: 'GPL-2.0',
          sha256: deterministicHex('suricata-7.0.7', 64),
          cves: [],
        },
      ],
    },
    checkpoint_quantum: {
      vendor: 'Check Point Software',
      hardwareModel: 'Quantum Force 28000 (3U)',
      applianceRole: 'Maestro Hyperscale Threat Prevention',
      bmcFirmware: 'LOM-BMC v3.92',
      uefiVersion: 'CP-UEFI R82-Build-19',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'cp-gaia',
          name: 'checkpoint-gaia-os',
          version: 'R81.20-JHF-T78',
          purl: 'pkg:firmware/checkpoint/gaia@R81.20-T78',
          componentType: 'operating-system',
          license: 'Proprietary',
          sha256: deterministicHex('gaia-r81.20-t78', 64),
          cves: [],
        },
        {
          id: 'cp-tls',
          name: 'openssl-cp-hardened',
          version: '3.0.15-cp1',
          purl: 'pkg:generic/openssl/openssl@3.0.15-cp1',
          componentType: 'library',
          license: 'Apache-2.0',
          sha256: deterministicHex('cp-openssl-3.0.15', 64),
          cves: [],
        },
      ],
    },
    cilium_tetragon: {
      vendor: 'Isovalent / Bare-Metal Kubernetes',
      hardwareModel: 'HPE ProLiant DL360 Gen11 (1U)',
      applianceRole: 'eBPF Cilium / Tetragon Host Enforcer',
      bmcFirmware: 'HPE iLO 6 v1.62',
      uefiVersion: 'HPE U54 v2.18 · Silicon Root of Trust',
      sbomFormat: 'SPDX 2.3',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'cil-agent',
          name: 'cilium-ebpf-agent',
          version: '1.16.4',
          purl: 'pkg:golang/github.com/cilium/cilium@1.16.4',
          componentType: 'library',
          license: 'Apache-2.0',
          sha256: deterministicHex('cilium-1.16.4', 64),
          cves: [],
        },
        {
          id: 'cil-tet',
          name: 'tetragon-ebpf-sensor',
          version: '1.2.1',
          purl: 'pkg:golang/github.com/cilium/tetragon@1.2.1',
          componentType: 'library',
          license: 'Apache-2.0',
          sha256: deterministicHex('tetragon-1.2.1', 64),
          cves: [],
        },
      ],
    },
    vmware_nsxt: {
      vendor: 'VMware by Broadcom (NSX-T Data Center)',
      hardwareModel: 'Dell PowerEdge R760xs NSX Edge Transport Node (2U)',
      applianceRole: 'NSX-T 4.2 Distributed Firewall & Tier-0 BGP/Geneve Edge',
      bmcFirmware: 'iDRAC9 v7.10.50.00',
      uefiVersion: 'Dell BIOS 2.4.4 · TPM 2.0 Measured Boot',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'nsxt-edge',
          name: 'vmware-nsxt-edge-dataplane',
          version: '4.2.1.0',
          purl: 'pkg:generic/vmware/nsxt-edge@4.2.1.0',
          componentType: 'operating-system',
          license: 'Proprietary',
          sha256: deterministicHex('nsxt-edge-4.2.1', 64),
          cves: [],
        },
        {
          id: 'nsxt-dpdk',
          name: 'dpdk-geneve-fastpath',
          version: '23.11.2',
          purl: 'pkg:generic/dpdk/dpdk@23.11.2',
          componentType: 'library',
          license: 'BSD-3-Clause',
          sha256: deterministicHex('nsxt-dpdk-23.11.2', 64),
          cves: [],
        },
      ],
    },
    vmware_nsx_advanced: {
      vendor: 'VMware by Broadcom (NSX Advanced ATP & Avi ALB)',
      hardwareModel: 'HPE ProLiant DL380 Gen11 NSX-ALB Service Engine (2U)',
      applianceRole: 'NSX Advanced Distributed IDS/IPS, NDR & L7 Avi WAF Cluster',
      bmcFirmware: 'HPE iLO 6 v1.64',
      uefiVersion: 'HPE U54 v2.20 · Silicon Root of Trust',
      sbomFormat: 'CycloneDX 1.6',
      baselineTargetStatus: 'VERIFIED',
      sbomComponents: [
        {
          id: 'nsx-atp',
          name: 'nsx-atp-distributed-ids-ips',
          version: '4.2.1-atp',
          purl: 'pkg:generic/vmware/nsx-atp@4.2.1',
          componentType: 'library',
          license: 'Proprietary',
          sha256: deterministicHex('nsx-atp-4.2.1', 64),
          cves: [],
        },
        {
          id: 'nsx-alb',
          name: 'avi-service-engine-waf',
          version: '30.2.2',
          purl: 'pkg:generic/vmware/nsx-alb-avi@30.2.2',
          componentType: 'operating-system',
          license: 'Proprietary',
          sha256: deterministicHex('nsx-alb-30.2.2', 64),
          cves: [],
        },
      ],
    },
  };

  const derived: RackApplianceRecord[] = firewalls.map((fw, idx) => {
    const tpl = rackTemplates[fw.type] || rackTemplates.linux_nftables;
    const matchedLifecycle = lifecycleAssets.find(
      (a) =>
        a.nodeName.toLowerCase() === fw.name.toLowerCase() ||
        a.platform.toLowerCase().includes(fw.type.split('_')[0].toLowerCase())
    );
    const cage = cages[idx % cages.length];
    const uSlotStart = 4 + idx * 3;
    const expectedSha = deterministicHex(`expected-${fw.id}-${fw.osVersion}`, 64);
    const isDrift = tpl.baselineTargetStatus === 'HASH_DRIFT';
    const observedSha = isDrift
      ? deterministicHex(`drifted-tamper-${fw.id}-${fw.osVersion}`, 64)
      : expectedSha;

    const isQuarantined = matchedLifecycle?.updateCycleStatus === 'Quarantined (VLAN 999)';

    return {
      id: `rack-${fw.id}`,
      linkedFirewallId: fw.id,
      linkedLifecycleId: matchedLifecycle?.id,
      hostname: fw.name,
      vendor: tpl.vendor,
      hardwareModel: matchedLifecycle?.hardwareModel || tpl.hardwareModel,
      applianceRole: tpl.applianceRole,
      datacenterCage: cage,
      rackUnit: `U${String(uSlotStart).padStart(2, '0')}-U${String(uSlotStart + 1).padStart(2, '0')}`,
      chassisSerial: `SN-${fw.type.slice(0, 3).toUpperCase()}-${202400 + idx * 137}`,
      bmcFirmware: tpl.bmcFirmware,
      uefiVersion: tpl.uefiVersion,
      firmwareVersion: matchedLifecycle?.currentFirmware || fw.osVersion,
      targetSignedFirmware: matchedLifecycle?.targetLtsFirmware || `${fw.osVersion}-LTS`,
      sbomFormat: tpl.sbomFormat,
      expectedFirmwareSha256: expectedSha,
      observedFirmwareSha256: observedSha,
      tpmPcr0Valid: !isDrift,
      tpmPcr7Valid: !isDrift,
      tpmPcr0Digest: deterministicHex(`pcr0-${fw.id}-${isDrift ? 'bad' : 'ok'}`, 40),
      tpmPcr7Digest: deterministicHex(`pcr7-${fw.id}-${isDrift ? 'bad' : 'ok'}`, 40),
      status: isQuarantined ? 'QUARANTINED' : tpl.baselineTargetStatus,
      baselineTargetStatus: tpl.baselineTargetStatus,
      lastSweptAt: '2026-12-01 22:00 UTC',
      sweepCount: 1,
      sbomComponents: tpl.sbomComponents,
    };
  });

  // Dedicated rack-mounted HSM & Sovereign Bare-Metal BMC appliances
  const hsmExpected = deterministicHex('thales-luna-7.8.4-fips', 64);
  const bmcExpected = deterministicHex('outscale-bm-bmc-4.12.0', 64);

  derived.push(
    {
      id: 'rack-hsm-thales-01',
      hostname: 'hsm-sovereign-par01',
      vendor: 'Open-Source HSM (Nitrokey NetHSM) CPL (ANSSI Qualification)',
      hardwareModel: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) A790 (1U)',
      applianceRole: 'Root PKI & Post-Quantum Key Vault (FIPS 140-3 L3)',
      datacenterCage: 'PAR-DC4-R01',
      rackUnit: 'U38',
      chassisSerial: 'SN-THL-790441',
      bmcFirmware: 'HSM-TamperMesh v7.8.4',
      uefiVersion: 'Tamper-Sealed Secure Boot 4.1',
      firmwareVersion: '7.8.4-FIPS',
      targetSignedFirmware: '7.8.4-FIPS',
      sbomFormat: 'CycloneDX 1.6',
      expectedFirmwareSha256: hsmExpected,
      observedFirmwareSha256: hsmExpected,
      tpmPcr0Valid: true,
      tpmPcr7Valid: true,
      tpmPcr0Digest: deterministicHex('pcr0-hsm-01', 40),
      tpmPcr7Digest: deterministicHex('pcr7-hsm-01', 40),
      status: 'VERIFIED',
      baselineTargetStatus: 'VERIFIED',
      lastSweptAt: '2026-12-01 22:00 UTC',
      sweepCount: 1,
      sbomComponents: [
        {
          id: 'hsm-fw',
          name: 'nethsm-cryptech-oss-firmware',
          version: '7.8.4',
          purl: 'pkg:firmware/nitrokey/nethsm-os@2.1.4',
          componentType: 'firmware',
          license: 'Proprietary',
          sha256: deterministicHex('luna-k7-7.8.4', 64),
          cves: [],
        },
        {
          id: 'hsm-pqc',
          name: 'ml-kem-1024-module',
          version: '1.2.0-fips203',
          purl: 'pkg:generic/open-quantum-safe/liboqs-ml-kem-1024@0.12.0',
          componentType: 'library',
          license: 'Proprietary',
          sha256: deterministicHex('ml-kem-1024-1.2.0', 64),
          cves: [],
        },
      ],
    },
    {
      id: 'rack-bmc-outscale-01',
      hostname: 'bm-hypervisor-mrs04',
      vendor: 'Outscale / Atos BullSequana',
      hardwareModel: 'BullSequana Edge 2U SecNumCloud Node',
      applianceRole: 'Sovereign Compute Hypervisor & IPMI Plane',
      datacenterCage: 'MRS-DC2-R04',
      rackUnit: 'U40-U41',
      chassisSerial: 'SN-BUL-882109',
      bmcFirmware: 'OpenBMC v2.14.0-outscale',
      uefiVersion: 'EDK2 Tianocore 2024.08',
      firmwareVersion: '2.14.0-outscale',
      targetSignedFirmware: '2.15.2-outscale',
      sbomFormat: 'SPDX 2.3',
      expectedFirmwareSha256: bmcExpected,
      observedFirmwareSha256: bmcExpected,
      tpmPcr0Valid: true,
      tpmPcr7Valid: true,
      tpmPcr0Digest: deterministicHex('pcr0-bm-mrs04', 40),
      tpmPcr7Digest: deterministicHex('pcr7-bm-mrs04', 40),
      status: 'CVE_EXPOSED',
      baselineTargetStatus: 'CVE_EXPOSED',
      lastSweptAt: '2026-12-01 22:00 UTC',
      sweepCount: 1,
      sbomComponents: [
        {
          id: 'bm-edk2',
          name: 'tianocore-edk2-uefi',
          version: '2024.08',
          fixedVersion: '2024.11-sec',
          purl: 'pkg:firmware/tianocore/edk2@2024.08',
          componentType: 'bootloader',
          license: 'BSD-2-Clause-Patent',
          sha256: deterministicHex('edk2-2024.08', 64),
          cves: [
            {
              cveId: 'CVE-2024-38796',
              cvss: 7.8,
              severity: 'high',
              cisaKev: false,
              summary: 'UEFI PXE boot TCP/IP stack out-of-bounds read during pre-OS network initialization.',
              fixedVersion: '2024.11-sec',
            },
          ],
        },
        {
          id: 'bm-bmc',
          name: 'openbmc-redfish-daemon',
          version: '2.14.0',
          purl: 'pkg:generic/openbmc/bmcweb@2.14.0',
          componentType: 'bmc',
          license: 'Apache-2.0',
          sha256: deterministicHex('bmcweb-2.14.0', 64),
          cves: [],
        },
      ],
    }
  );

  return derived;
}

export const PhysicalHardwareAuditView: React.FC<PhysicalHardwareAuditViewProps> = ({
  firewalls,
  lifecycleAssets,
  onNavigateTab,
  onQuarantineAsset,
}) => {
  const { user } = useFirebase();
  const operatorEmail = user?.email || 'soc-admin@aegiscore.eu';
  const operatorRole = user?.email ? 'Authenticated SOC Administrator' : 'Hardware Audit Officer';

  const [appliances, setAppliances] = useState<RackApplianceRecord[]>(() =>
    buildInitialRackAppliances(firewalls, lifecycleAssets)
  );
  const [selectedId, setSelectedId] = useState<string>(() => {
    const initial = buildInitialRackAppliances(firewalls, lifecycleAssets);
    const flagged = initial.find((a) => a.status === 'HASH_DRIFT' || a.status === 'CVE_EXPOSED');
    return flagged ? flagged.id : initial[0]?.id || '';
  });

  const [statusFilter, setStatusFilter] = useState<string>('ALL');
  const [cageFilter, setCageFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');

  const [isSweeping, setIsSweeping] = useState<boolean>(false);
  const [sweepProgressCount, setSweepProgressCount] = useState<number>(0);
  const [sweepTotalCount, setSweepTotalCount] = useState<number>(0);
  const [activeSweepLabel, setActiveSweepLabel] = useState<string>('');
  const [lastFullSweepAt, setLastFullSweepAt] = useState<string>('2026-12-01 22:00 UTC');
  const [exportConfirmation, setExportConfirmation] = useState<string | null>(null);
  const [autoPatchTarget, setAutoPatchTarget] = useState<RackApplianceRecord | null>(null);
  const [postSweepPromptVisible, setPostSweepPromptVisible] = useState<boolean>(false);
  const [crossConnects, setCrossConnects] = useState<EquinixCrossConnectRecord[]>(
    () => INITIAL_EQUINIX_CROSS_CONNECTS
  );

  const [complianceRecords, setComplianceRecords] = useState<ImmutableComplianceAuditRecord[]>(() => {
    const genesis = '0000000000000000000000000000000000000000000000000000000000000000';
    const seedPayloads: Array<Omit<ImmutableComplianceAuditRecord, 'prevHash' | 'entryHash'>> = [
      {
        seq: 1,
        id: 'audit-seed-1',
        timestampUtc: '2026-12-01 22:00:03 UTC',
        operatorEmail: 'secops-lead@aegiscore.eu',
        operatorRole: 'Lead Hardware Auditor',
        eventType: 'SINGLE_SWEEP',
        targetScope: 'hsm-sovereign-par01',
        rackLocation: 'PAR-DC4-R01 (Equinix PA4) · U38',
        resultSummary: 'FIPS 140-3 L3 HSM firmware digest & TPM 2.0 PCR0/PCR7 verified clean (0 CVEs).',
        complianceScoreSnapshot: 84,
      },
      {
        seq: 2,
        id: 'audit-seed-2',
        timestampUtc: '2026-12-01 22:00:09 UTC',
        operatorEmail: 'secops-lead@aegiscore.eu',
        operatorRole: 'Lead Hardware Auditor',
        eventType: 'CVE_DETECTED',
        targetScope: 'fw-paloalto-01',
        rackLocation: 'PAR-DC4-R01 (Equinix PA4) · U13-U14',
        resultSummary: 'CycloneDX 1.6 BOM matched 2 CISA KEV advisories (CVE-2024-0012, CVE-2024-9474) on PAN-OS 11.1.4-h1.',
        complianceScoreSnapshot: 81,
      },
      {
        seq: 3,
        id: 'audit-seed-3',
        timestampUtc: '2026-12-01 22:00:14 UTC',
        operatorEmail: 'secops-lead@aegiscore.eu',
        operatorRole: 'Lead Hardware Auditor',
        eventType: 'HASH_DRIFT',
        targetScope: 'fw-cisco-ftd-01',
        rackLocation: 'FRA-DC1-R02 (Equinix FR5) · U19-U20',
        resultSummary: 'Observed ROMMON bootloader SHA-256 diverged from signed Cisco golden manifest; TPM PCR0 attestation failed.',
        complianceScoreSnapshot: 79,
      },
    ];

    const chained: ImmutableComplianceAuditRecord[] = [];
    let prev = genesis;
    for (const p of seedPayloads) {
      const entryHash = computeChainedAuditHash(prev, p);
      chained.push({ ...p, prevHash: prev, entryHash });
      prev = entryHash;
    }
    return chained;
  });

  const appendComplianceRecord = (
    eventType: ComplianceAuditEventType,
    targetScope: string,
    rackLocation: string,
    resultSummary: string,
    fleetSnapshot: RackApplianceRecord[],
    timestampUtc: string
  ) => {
    const avgScore =
      fleetSnapshot.length > 0
        ? Math.round(
            fleetSnapshot.reduce((sum, a) => sum + computeApplianceComplianceScore(a), 0) /
              fleetSnapshot.length
          )
        : 100;

    setComplianceRecords((prev) => {
      const last = prev.length > 0 ? prev[prev.length - 1] : null;
      const nextSeq = last ? last.seq + 1 : 1;
      const prevHash =
        last?.entryHash || '0000000000000000000000000000000000000000000000000000000000000000';
      const base: Omit<ImmutableComplianceAuditRecord, 'prevHash' | 'entryHash'> = {
        seq: nextSeq,
        id: `audit-${nextSeq}-${Date.now()}`,
        timestampUtc,
        operatorEmail,
        operatorRole,
        eventType,
        targetScope,
        rackLocation,
        resultSummary,
        complianceScoreSnapshot: avgScore,
      };
      const entryHash = computeChainedAuditHash(prevHash, base);
      return [...prev, { ...base, prevHash, entryHash }];
    });
  };

  const handleUpdateCrossConnects = (
    next: EquinixCrossConnectRecord[],
    auditEvent?: {
      targetScope: string;
      rackLocation: string;
      resultSummary: string;
      eventType: 'SINGLE_SWEEP' | 'FULL_SWEEP' | 'QUARANTINED' | 'PATCHED';
    }
  ) => {
    setCrossConnects(next);
    if (auditEvent) {
      appendComplianceRecord(
        auditEvent.eventType,
        auditEvent.targetScope,
        auditEvent.rackLocation,
        auditEvent.resultSummary,
        appliances,
        formatUtcNow()
      );
    }
  };

  const sweepTimersRef = useRef<number[]>([]);

  const clearSweepTimers = () => {
    sweepTimersRef.current.forEach((t) => window.clearTimeout(t));
    sweepTimersRef.current = [];
  };

  useEffect(() => {
    return () => {
      clearSweepTimers();
    };
  }, []);

  const formatUtcNow = () => {
    const now = new Date();
    return `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
  };

  const evaluateApplianceStatus = (item: RackApplianceRecord): HardwareAuditStatus => {
    if (item.status === 'QUARANTINED') return 'QUARANTINED';
    if (item.observedFirmwareSha256 !== item.expectedFirmwareSha256 || !item.tpmPcr0Valid || !item.tpmPcr7Valid) {
      return 'HASH_DRIFT';
    }
    const totalCves = item.sbomComponents.reduce((acc, c) => acc + c.cves.length, 0);
    if (totalCves > 0) return 'CVE_EXPOSED';
    return 'VERIFIED';
  };

  const handleInitiateFullSweep = () => {
    if (isSweeping) return;
    clearSweepTimers();

    const snapshot = [...appliances];
    const startTs = formatUtcNow();

    setIsSweeping(true);
    setPostSweepPromptVisible(false);
    setSweepTotalCount(snapshot.length);
    setSweepProgressCount(0);
    setActiveSweepLabel('Initializing out-of-band Redfish/IPMI & TPM 2.0 attestation channels...');

    setAppliances((prev) =>
      prev.map((a) => (a.status === 'QUARANTINED' ? a : { ...a, status: 'PENDING_SWEEP' }))
    );

    const stepDelayMs = 340;
    snapshot.forEach((target, index) => {
      const startStepTimer = window.setTimeout(() => {
        setActiveSweepLabel(
          `Probing ${target.datacenterCage} ${target.rackUnit} · ${target.hostname} (${target.sbomFormat} + TPM PCR0/PCR7)`
        );
        setAppliances((prev) =>
          prev.map((item) =>
            item.id === target.id && item.status !== 'QUARANTINED'
              ? { ...item, status: 'SWEEPING' }
              : item
          )
        );
      }, index * stepDelayMs);

      const finishStepTimer = window.setTimeout(() => {
        const verifiedAt = formatUtcNow();
        const computedStatus = evaluateApplianceStatus(target);
        const cveCount = target.sbomComponents.reduce((acc, c) => acc + c.cves.length, 0);

        setAppliances((prev) =>
          prev.map((item) => {
            if (item.id !== target.id) return item;
            const nextStatus = item.status === 'QUARANTINED' ? 'QUARANTINED' : evaluateApplianceStatus(item);
            return {
              ...item,
              status: nextStatus,
              lastSweptAt: verifiedAt,
              sweepCount: item.sweepCount + 1,
            };
          })
        );

        setSweepProgressCount(index + 1);

        if (computedStatus === 'HASH_DRIFT' || computedStatus === 'CVE_EXPOSED') {
          appendComplianceRecord(
            computedStatus === 'HASH_DRIFT' ? 'HASH_DRIFT' : 'CVE_DETECTED',
            target.hostname,
            `${target.datacenterCage} · ${target.rackUnit}`,
            computedStatus === 'HASH_DRIFT'
              ? `Firmware SHA-256 mismatch & TPM PCR failure detected during ${target.sbomFormat} sweep.`
              : `${cveCount} known CVE(s) matched inside ${target.sbomFormat} manifest (${target.firmwareVersion}). Signed vendor update available.`,
            snapshot,
            verifiedAt
          );
        }

        if (index === snapshot.length - 1) {
          const endTs = formatUtcNow();
          const verifiedTotal = snapshot.filter((s) => evaluateApplianceStatus(s) === 'VERIFIED').length;
          const cveTotal = snapshot.filter((s) => evaluateApplianceStatus(s) === 'CVE_EXPOSED').length;
          const driftTotal = snapshot.filter((s) => evaluateApplianceStatus(s) === 'HASH_DRIFT').length;

          setIsSweeping(false);
          setActiveSweepLabel('');
          setLastFullSweepAt(endTs);
          if (cveTotal > 0 || driftTotal > 0) {
            setPostSweepPromptVisible(true);
          }

          appendComplianceRecord(
            'FULL_SWEEP',
            `ALL RACK APPLIANCES (${snapshot.length} Units)`,
            'Equinix PA4 · Interxion MRS1/2 · Equinix FR5',
            `Full SBOM & TPM sweep completed: ${verifiedTotal} verified clean, ${cveTotal} CVE-exposed, ${driftTotal} hash drift.`,
            snapshot,
            endTs
          );
        }
      }, index * stepDelayMs + 240);

      sweepTimersRef.current.push(startStepTimer, finishStepTimer);
    });
  };

  const handleAbortSweep = () => {
    clearSweepTimers();
    setIsSweeping(false);
    setActiveSweepLabel('');
    setAppliances((prev) =>
      prev.map((item) =>
        item.status === 'SWEEPING' || item.status === 'PENDING_SWEEP'
          ? { ...item, status: evaluateApplianceStatus(item) }
          : item
      )
    );
  };

  const handleSweepSingleAppliance = (applianceId: string) => {
    if (isSweeping) return;
    const target = appliances.find((a) => a.id === applianceId);
    if (!target) return;

    setAppliances((prev) =>
      prev.map((a) =>
        a.id === applianceId && a.status !== 'QUARANTINED' ? { ...a, status: 'SWEEPING' } : a
      )
    );

    const timer = window.setTimeout(() => {
      const verifiedAt = formatUtcNow();
      const computed = evaluateApplianceStatus(target);
      const cveCount = target.sbomComponents.reduce((acc, c) => acc + c.cves.length, 0);

      setAppliances((prev) =>
        prev.map((a) =>
          a.id === applianceId
            ? {
                ...a,
                status: a.status === 'QUARANTINED' ? 'QUARANTINED' : evaluateApplianceStatus(a),
                lastSweptAt: verifiedAt,
                sweepCount: a.sweepCount + 1,
              }
            : a
        )
      );

      if (computed === 'CVE_EXPOSED' || computed === 'HASH_DRIFT') {
        setPostSweepPromptVisible(true);
      }

      appendComplianceRecord(
        'SINGLE_SWEEP',
        target.hostname,
        `${target.datacenterCage} · ${target.rackUnit}`,
        computed === 'HASH_DRIFT'
          ? `Manual single-node sweep confirmed firmware digest drift & TPM PCR failure on ${target.hostname}.`
          : computed === 'CVE_EXPOSED'
          ? `Manual single-node sweep identified ${cveCount} unpatched CVE(s) in ${target.sbomFormat} manifest.`
          : `Manual single-node sweep verified SHA-256 golden digest & TPM 2.0 PCR0/PCR7 integrity (0 CVEs).`,
        appliances,
        verifiedAt
      );
    }, 480);

    sweepTimersRef.current.push(timer);
  };

  const handleCompleteAutoPatch = (
    applianceId: string,
    pkg: SignedVendorFirmwarePackage
  ) => {
    const target = appliances.find((a) => a.id === applianceId);
    if (!target) return;
    const nowTs = formatUtcNow();

    const updatedFleet = appliances.map((a) => {
      if (a.id !== applianceId) return a;
      const patchedComponents = a.sbomComponents.map((comp) => ({
        ...comp,
        version: comp.fixedVersion || comp.version,
        sha256: deterministicHex(`patched-${comp.id}-${comp.fixedVersion || comp.version}`, 64),
        cves: [],
      }));
      return {
        ...a,
        firmwareVersion: pkg.targetVersion,
        expectedFirmwareSha256: pkg.signedSha256,
        observedFirmwareSha256: pkg.signedSha256,
        tpmPcr0Valid: true,
        tpmPcr7Valid: true,
        tpmPcr0Digest: deterministicHex(`pcr0-clean-${a.id}-${pkg.targetVersion}`, 40),
        tpmPcr7Digest: deterministicHex(`pcr7-clean-${a.id}-${pkg.targetVersion}`, 40),
        status: 'VERIFIED' as HardwareAuditStatus,
        baselineTargetStatus: 'VERIFIED' as const,
        lastSweptAt: nowTs,
        sweepCount: a.sweepCount + 1,
        sbomComponents: patchedComponents,
      };
    });

    setAppliances(updatedFleet);

    const remainingFlagged = updatedFleet.filter(
      (a) => a.status === 'CVE_EXPOSED' || a.status === 'HASH_DRIFT'
    ).length;
    if (remainingFlagged === 0) {
      setPostSweepPromptVisible(false);
    }

    appendComplianceRecord(
      'AUTO_PATCH_DEPLOYED',
      target.hostname,
      `${target.datacenterCage} · ${target.rackUnit}`,
      `Staged auto-patch deployed ${pkg.packageFilename} (${pkg.targetVersion}) from ${pkg.vendorName} repo; ${pkg.resolvedCveIds.length} CVE(s) remediated & TPM PCR0/PCR7 re-attested.`,
      updatedFleet,
      nowTs
    );
  };

  const handleToggleQuarantine = (applianceId: string) => {
    const target = appliances.find((a) => a.id === applianceId);
    if (!target) return;
    const nowTs = formatUtcNow();
    const willQuarantine = target.status !== 'QUARANTINED';

    if (willQuarantine && target.linkedLifecycleId && onQuarantineAsset) {
      onQuarantineAsset(target.linkedLifecycleId);
    }

    const updatedFleet = appliances.map((a) => {
      if (a.id !== applianceId) return a;
      if (willQuarantine) {
        return { ...a, status: 'QUARANTINED' as HardwareAuditStatus };
      }
      const restoredStatus: HardwareAuditStatus =
        a.observedFirmwareSha256 !== a.expectedFirmwareSha256 || !a.tpmPcr0Valid
          ? 'HASH_DRIFT'
          : a.sbomComponents.some((c) => c.cves.length > 0)
          ? 'CVE_EXPOSED'
          : 'VERIFIED';
      return { ...a, status: restoredStatus };
    });

    setAppliances(updatedFleet);

    appendComplianceRecord(
      willQuarantine ? 'QUARANTINED' : 'SINGLE_SWEEP',
      target.hostname,
      `${target.datacenterCage} · ${target.rackUnit}`,
      willQuarantine
        ? `Isolated rack switch port to Quarantine VLAN 999 pending signed firmware rollout.`
        : `Released rack switch port from VLAN 999 quarantine; resumed baseline hardware attestation.`,
      updatedFleet,
      nowTs
    );
  };

  const handleExportCycloneDx = (singleAppliance?: RackApplianceRecord) => {
    const targets = singleAppliance ? [singleAppliance] : appliances;
    const payload = {
      bomFormat: 'CycloneDX',
      specVersion: '1.6',
      serialNumber: `urn:uuid:aegiscore-hw-sbom-${Date.now()}`,
      version: 1,
      metadata: {
        timestamp: new Date().toISOString(),
        tools: [{ vendor: 'AegisCore SOC', name: 'Physical Hardware SBOM Verifier', version: '3.0' }],
        scope: singleAppliance ? singleAppliance.hostname : 'All Rack-Mounted Appliances',
      },
      appliances: targets.map((a) => ({
        hostname: a.hostname,
        vendor: a.vendor,
        hardwareModel: a.hardwareModel,
        rackLocation: `${a.datacenterCage} ${a.rackUnit}`,
        chassisSerial: a.chassisSerial,
        firmwareVersion: a.firmwareVersion,
        auditStatus: a.status,
        firmwareDigestIntegrity: {
          expectedSha256: a.expectedFirmwareSha256,
          observedSha256: a.observedFirmwareSha256,
          match: a.expectedFirmwareSha256 === a.observedFirmwareSha256,
        },
        tpmAttestation: {
          pcr0Valid: a.tpmPcr0Valid,
          pcr7Valid: a.tpmPcr7Valid,
          pcr0Digest: a.tpmPcr0Digest,
          pcr7Digest: a.tpmPcr7Digest,
        },
        components: a.sbomComponents.map((c) => ({
          type: c.componentType,
          name: c.name,
          version: c.version,
          purl: c.purl,
          licenses: [{ license: { id: c.license } }],
          hashes: [{ alg: 'SHA-256', content: c.sha256 }],
          vulnerabilities: c.cves,
        })),
      })),
    };

    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = singleAppliance
      ? `sbom-${singleAppliance.hostname}-cyclonedx.json`
      : `aegiscore-rack-hardware-sbom-audit.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportConfirmation(
      singleAppliance
        ? `Exported CycloneDX 1.6 manifest for ${singleAppliance.hostname}`
        : `Exported full rack SBOM audit (${targets.length} appliances)`
    );
    window.setTimeout(() => setExportConfirmation(null), 4000);
  };

  const metrics = useMemo(() => {
    const total = appliances.length;
    const verified = appliances.filter((a) => a.status === 'VERIFIED').length;
    const hashDrift = appliances.filter((a) => a.status === 'HASH_DRIFT').length;
    const cveExposed = appliances.filter((a) => a.status === 'CVE_EXPOSED').length;
    const quarantined = appliances.filter((a) => a.status === 'QUARANTINED').length;
    const tpmAttested = appliances.filter((a) => a.tpmPcr0Valid && a.tpmPcr7Valid).length;
    const totalCves = appliances.reduce(
      (sum, a) => sum + a.sbomComponents.reduce((s, c) => s + c.cves.length, 0),
      0
    );
    const kevCount = appliances.reduce(
      (sum, a) =>
        sum +
        a.sbomComponents.reduce((s, c) => s + c.cves.filter((v) => v.cisaKev).length, 0),
      0
    );
    const totalComponents = appliances.reduce((sum, a) => sum + a.sbomComponents.length, 0);

    return {
      total,
      verified,
      hashDrift,
      cveExposed,
      quarantined,
      tpmAttested,
      tpmPct: total > 0 ? Math.round((tpmAttested / total) * 100) : 100,
      totalCves,
      kevCount,
      totalComponents,
    };
  }, [appliances]);

  const filteredAppliances = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return appliances.filter((a) => {
      if (statusFilter !== 'ALL' && a.status !== statusFilter) return false;
      if (cageFilter !== 'ALL' && a.datacenterCage !== cageFilter) return false;
      if (!q) return true;
      const matchesMeta =
        a.hostname.toLowerCase().includes(q) ||
        a.vendor.toLowerCase().includes(q) ||
        a.hardwareModel.toLowerCase().includes(q) ||
        a.chassisSerial.toLowerCase().includes(q) ||
        a.rackUnit.toLowerCase().includes(q) ||
        a.datacenterCage.toLowerCase().includes(q);
      const matchesCveOrPkg = a.sbomComponents.some(
        (c) =>
          c.name.toLowerCase().includes(q) ||
          c.cves.some((v) => v.cveId.toLowerCase().includes(q))
      );
      return matchesMeta || matchesCveOrPkg;
    });
  }, [appliances, statusFilter, cageFilter, searchQuery]);

  const selectedAppliance = useMemo(
    () => appliances.find((a) => a.id === selectedId) || filteredAppliances[0] || appliances[0],
    [appliances, selectedId, filteredAppliances]
  );

  const selectedCveCount = selectedAppliance
    ? selectedAppliance.sbomComponents.reduce((acc, c) => acc + c.cves.length, 0)
    : 0;

  const renderStatusLabel = (status: HardwareAuditStatus) => {
    switch (status) {
      case 'VERIFIED':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-emerald-400">
            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
            Verified
          </span>
        );
      case 'CVE_EXPOSED':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-amber-400">
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            CVE Exposed
          </span>
        );
      case 'HASH_DRIFT':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-rose-400">
            <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
            Hash Drift
          </span>
        );
      case 'QUARANTINED':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-purple-400">
            <Lock className="w-3.5 h-3.5 shrink-0" />
            VLAN 999 Isolated
          </span>
        );
      case 'SWEEPING':
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-semibold text-cyan-400">
            <RefreshCw className="w-3.5 h-3.5 shrink-0 animate-spin" />
            Attesting...
          </span>
        );
      default:
        return (
          <span className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-400">
            <Clock className="w-3.5 h-3.5 shrink-0" />
            Queued
          </span>
        );
    }
  };

  const sweepPct =
    sweepTotalCount > 0 ? Math.round((sweepProgressCount / sweepTotalCount) * 100) : 0;

  return (
    <div className="space-y-6">
      {/* Header & Manual SBOM Sweep Command Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-6">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <span className="text-emerald-400 font-semibold uppercase tracking-wider">
                Physical Hardware Audit
              </span>
              <span aria-hidden="true">·</span>
              <span>CycloneDX 1.6 / SPDX 2.3 SBOM Verification</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">TPM 2.0 PCR0/PCR7 Attestation</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-100">
              Rack-Mounted Appliance Firmware Integrity &amp; SBOM Sweep
            </h1>
            <p className="text-sm text-slate-400 max-w-3xl">
              Manually initiate out-of-band Redfish/IPMI firmware digest attestation and Software Bill of Materials (SBOM) CVE verification across all sovereign rack-mounted security appliances, HSMs, and bare-metal enforcers.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5 shrink-0">
            {!isSweeping ? (
              <button
                type="button"
                onClick={handleInitiateFullSweep}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
              >
                <Play className="w-4 h-4 fill-current" />
                Initiate SBOM Verification Sweep
              </button>
            ) : (
              <button
                type="button"
                onClick={handleAbortSweep}
                className="inline-flex items-center gap-2 px-4 py-2.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/40 text-rose-300 font-semibold text-xs transition-colors cursor-pointer"
              >
                <Square className="w-3.5 h-3.5 fill-current" />
                Abort Active Sweep ({sweepProgressCount}/{sweepTotalCount})
              </button>
            )}

            <button
              type="button"
              onClick={() => {
                document
                  .getElementById('bulk-inventory-scan-section')
                  ?.scrollIntoView({ behavior: 'smooth', block: 'start' });
              }}
              className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Database className="w-4 h-4 text-cyan-300" />
              Bulk Inventory Scan
            </button>

            <button
              type="button"
              onClick={() => {
                const { filename, fleetComplianceScore, chainVerified, totalPages } =
                  exportAssetIntegrityAndAuditTrailPdf({
                    appliances,
                    lifecycleAssets,
                    complianceRecords,
                    crossConnects,
                    lastFullSweepAt,
                    operatorEmail,
                  });
                setExportConfirmation(
                  `Compiled ${filename} (${totalPages} pages · Fleet Score ${fleetComplianceScore}/100 · SHA-256 Chain ${
                    chainVerified ? 'Verified' : 'Warning'
                  })`
                );
                window.setTimeout(() => setExportConfirmation(null), 6000);
              }}
              className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <FileCheck2 className="w-4 h-4 text-cyan-300" />
              Asset Integrity &amp; Audit Trail PDF
            </button>

            <button
              type="button"
              onClick={() => {
                const { filename, fleetComplianceScore } = exportApplianceIntegritySummaryPdf(
                  appliances,
                  lastFullSweepAt
                );
                setExportConfirmation(
                  `Downloaded ${filename} (Overall Fleet Compliance Score: ${fleetComplianceScore}/100)`
                );
                window.setTimeout(() => setExportConfirmation(null), 5000);
              }}
              className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-100 font-medium text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <FileText className="w-4 h-4 text-amber-400" />
              Appliance Integrity PDF
            </button>

            <button
              type="button"
              onClick={() => handleExportCycloneDx()}
              className="inline-flex items-center gap-2 px-3.5 py-2.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 font-medium text-xs transition-colors cursor-pointer whitespace-nowrap"
            >
              <Download className="w-4 h-4 text-cyan-400" />
              Export CycloneDX Audit
            </button>

            <button
              type="button"
              onClick={() => onNavigateTab('lifecycle')}
              className="inline-flex items-center gap-1.5 px-3 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-cyan-300 font-medium text-xs transition-colors cursor-pointer"
            >
              <span>Asset Lifecycle</span>
              <ExternalLink className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Live Sweep Progress Strip */}
        {(isSweeping || exportConfirmation) && (
          <div className="mt-5 pt-4 border-t border-slate-800 space-y-2.5">
            {isSweeping && (
              <>
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
                  <div className="flex items-center gap-2 text-cyan-300 font-mono">
                    <RefreshCw className="w-3.5 h-3.5 animate-spin shrink-0" />
                    <span>{activeSweepLabel}</span>
                  </div>
                  <span className="font-mono tabular-nums text-slate-300 font-semibold">
                    {sweepProgressCount} / {sweepTotalCount} Appliances ({sweepPct}%)
                  </span>
                </div>
                <div className="w-full h-2 bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                  <div
                    className="h-full bg-emerald-400 transition-all duration-300"
                    style={{ width: `${sweepPct}%` }}
                  />
                </div>
              </>
            )}
            {exportConfirmation && (
              <div className="flex items-center gap-2 text-xs text-emerald-400 font-medium">
                <CheckCircle2 className="w-4 h-4 shrink-0" />
                <span>{exportConfirmation}</span>
              </div>
            )}
          </div>
        )}

        {/* Auto-Patch Staged Deployment Prompt Banner when CVE-Vulnerable Appliances are Detected */}
        {!isSweeping && (postSweepPromptVisible || metrics.cveExposed + metrics.hashDrift > 0) && (
          <div className="mt-5 pt-4 border-t border-slate-800 flex flex-col md:flex-row md:items-center justify-between gap-3">
            <div className="flex items-start gap-2.5 text-xs">
              <DownloadCloud className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
              <div>
                <span className="font-semibold text-amber-300">
                  Firmware Auto-Patch Available for {metrics.cveExposed + metrics.hashDrift} Vulnerable Appliance(s):
                </span>{' '}
                <span className="text-slate-300">
                  Signed manufacturer LTS updates are ready to pull and deploy via a 4-stage hitless canary plan.
                </span>
              </div>
            </div>
            <div className="flex flex-wrap items-center gap-2 shrink-0">
              {appliances
                .filter((a) => a.status === 'CVE_EXPOSED' || a.status === 'HASH_DRIFT')
                .slice(0, 3)
                .map((flagged) => (
                  <button
                    key={flagged.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(flagged.id);
                      setAutoPatchTarget(flagged);
                    }}
                    className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-200 text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap"
                  >
                    <DownloadCloud className="w-3.5 h-3.5" />
                    Auto-Patch {flagged.hostname}
                  </button>
                ))}
            </div>
          </div>
        )}
      </div>

      {/* Top KPI Summary Row */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Rack Appliances Audited</span>
            <Server className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            {metrics.total}
            <span className="text-xs font-normal text-slate-400 ml-2">
              units · {metrics.totalComponents} SBOM pkgs
            </span>
          </div>
          <div className="text-xs text-slate-400">
            3 Sovereign Cages · Last sweep {lastFullSweepAt}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Firmware Digest Integrity</span>
            <ShieldCheck className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            <span className="text-emerald-400">{metrics.verified}</span>
            <span className="text-sm font-normal text-slate-500"> / {metrics.total} Verified</span>
          </div>
          <div className="text-xs text-slate-400">
            {metrics.hashDrift > 0 ? (
              <span className="text-rose-400 font-semibold">
                {metrics.hashDrift} SHA-256 firmware drift detected
              </span>
            ) : (
              <span className="text-emerald-400">All golden digests match manufacturer signatures</span>
            )}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>SBOM CVE Exposure</span>
            <AlertTriangle className="w-4 h-4 text-amber-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            <span className={metrics.totalCves > 0 ? 'text-amber-400' : 'text-emerald-400'}>
              {metrics.totalCves}
            </span>
            <span className="text-xs font-normal text-slate-400 ml-2">
              CVEs across {metrics.cveExposed + metrics.hashDrift} unit(s)
            </span>
          </div>
          <div className="text-xs text-slate-400">
            {metrics.kevCount > 0 ? (
              <span className="text-rose-400 font-semibold">
                {metrics.kevCount} Active CISA KEV Exploited Advisories
              </span>
            ) : (
              <span className="text-emerald-400">0 CISA KEV active vulnerabilities</span>
            )}
          </div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>TPM 2.0 Hardware Attestation</span>
            <Fingerprint className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="text-2xl font-bold font-mono tabular-nums text-slate-100">
            {metrics.tpmPct}%
            <span className="text-xs font-normal text-slate-400 ml-2">
              ({metrics.tpmAttested}/{metrics.total} PCR0+PCR7)
            </span>
          </div>
          <div className="text-xs text-slate-400">
            {metrics.quarantined > 0
              ? `${metrics.quarantined} unit isolated on VLAN 999`
              : 'Measured Boot & Secure Boot PCRs active'}
          </div>
        </div>
      </div>

      {/* Firmware Vulnerability Trend & Lifecycle Status Analytics (Recharts) */}
      <HardwareAuditAnalyticsCharts
        appliances={appliances}
        lifecycleAssets={lifecycleAssets}
        selectedApplianceId={selectedAppliance?.id || selectedId}
        onSelectAppliance={setSelectedId}
        onNotifyProcurement={(targetScope, rackLocation, summary) => {
          appendComplianceRecord(
            'SINGLE_SWEEP',
            targetScope,
            rackLocation,
            summary,
            appliances,
            formatUtcNow()
          );
          setExportConfirmation(summary);
          window.setTimeout(() => setExportConfirmation(null), 6000);
        }}
      />

      {/* Bulk Inventory Scan against Centralized Manufacturer Firmware Databases */}
      <BulkFirmwareInventoryScan
        appliances={appliances}
        selectedApplianceId={selectedAppliance?.id || selectedId}
        onSelectAppliance={setSelectedId}
        onTriggerAutoPatch={(appliance) => setAutoPatchTarget(appliance)}
        onRecordBulkScan={(targetScope, rackLocation, summary) => {
          appendComplianceRecord(
            'FULL_SWEEP',
            targetScope,
            rackLocation,
            summary,
            appliances,
            formatUtcNow()
          );
        }}
      />

      {/* 12-Month Budget-Aligned Asset Decommissioning Planner */}
      <AssetDecommissioningPlanner
        appliances={appliances}
        lifecycleAssets={lifecycleAssets}
        selectedApplianceId={selectedAppliance?.id || selectedId}
        onSelectAppliance={setSelectedId}
      />

      {/* Main Split Workspace: Rack Appliance Table (Left) + SBOM & CVE Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Rack-Mounted Appliance Fleet Inventory */}
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
          <div className="p-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-center gap-2">
              <HardDrive className="w-4 h-4 text-cyan-400 shrink-0" />
              <h2 className="text-sm font-semibold text-slate-100">
                Rack-Mounted Hardware Inventory
              </h2>
              <span className="text-xs font-mono tabular-nums text-slate-400">
                ({filteredAppliances.length} shown)
              </span>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <div className="relative">
                <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder="Search host, serial, CVE..."
                  className="pl-8 pr-3 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60 w-48"
                />
              </div>

              <select
                value={cageFilter}
                onChange={(e) => setCageFilter(e.target.value)}
                aria-label="Filter by data center cage"
                className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-300 focus:outline-none focus:border-cyan-500/60"
              >
                <option value="ALL">All European Cages</option>
                <option value="PAR-DC4-R01">PAR-DC4-R01 · Equinix PA4 (Paris)</option>
                <option value="MRS-DC2-R04">MRS-DC2-R04 · Interxion MRS1/2 (Marseille)</option>
                <option value="FRA-DC1-R02">FRA-DC1-R02 · Equinix FR5 (Frankfurt)</option>
              </select>

              <select
                value={statusFilter}
                onChange={(e) => setStatusFilter(e.target.value)}
                aria-label="Filter by integrity status"
                className="px-2.5 py-1.5 bg-slate-950 border border-slate-800 rounded-lg text-xs text-slate-300 focus:outline-none focus:border-cyan-500/60"
              >
                <option value="ALL">All Statuses</option>
                <option value="VERIFIED">Verified</option>
                <option value="CVE_EXPOSED">CVE Exposed</option>
                <option value="HASH_DRIFT">Hash Drift</option>
                <option value="QUARANTINED">VLAN 999 Isolated</option>
              </select>
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                  <th className="py-2.5 px-4">Rack Slot &amp; Appliance</th>
                  <th className="py-2.5 px-3">Firmware / SBOM</th>
                  <th className="py-2.5 px-3">TPM 2.0</th>
                  <th className="py-2.5 px-3">CVEs</th>
                  <th className="py-2.5 px-3">Integrity Status</th>
                  <th className="py-2.5 px-4 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/80 text-xs">
                {filteredAppliances.map((item) => {
                  const isSelected = selectedAppliance?.id === item.id;
                  const cveCount = item.sbomComponents.reduce((acc, c) => acc + c.cves.length, 0);
                  const hasKev = item.sbomComponents.some((c) => c.cves.some((v) => v.cisaKev));

                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedId(item.id)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-slate-800/75' : 'hover:bg-slate-800/40'
                      }`}
                    >
                      <td className="py-3 px-4">
                        <div className="font-semibold text-slate-100">{item.hostname}</div>
                        <div className="text-[11px] text-slate-400 font-mono tabular-nums mt-0.5">
                          {item.datacenterCage} · {item.rackUnit} · {item.chassisSerial}
                        </div>
                        <div className="text-[11px] text-slate-500 truncate max-w-[230px]">
                          {item.hardwareModel}
                        </div>
                      </td>

                      <td className="py-3 px-3">
                        <div className="font-mono text-slate-200">{item.firmwareVersion}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {item.sbomFormat} · {item.sbomComponents.length} pkgs
                        </div>
                      </td>

                      <td className="py-3 px-3">
                        {item.tpmPcr0Valid && item.tpmPcr7Valid ? (
                          <span className="text-emerald-400 font-mono text-[11px]">PCR0/7 OK</span>
                        ) : (
                          <span className="text-rose-400 font-mono font-semibold text-[11px]">
                            PCR FAIL
                          </span>
                        )}
                      </td>

                      <td className="py-3 px-3 font-mono tabular-nums">
                        {cveCount === 0 ? (
                          <span className="text-emerald-400">0</span>
                        ) : (
                          <div className="flex flex-col">
                            <span className="text-amber-400 font-semibold">{cveCount} CVE</span>
                            {hasKev && (
                              <span className="text-[10px] text-rose-400 font-semibold">
                                CISA KEV
                              </span>
                            )}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-3 whitespace-nowrap">
                        {renderStatusLabel(item.status)}
                      </td>

                      <td className="py-3 px-4 text-right">
                        <button
                          type="button"
                          disabled={isSweeping || item.status === 'SWEEPING'}
                          onClick={(e) => {
                            e.stopPropagation();
                            handleSweepSingleAppliance(item.id);
                          }}
                          className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 disabled:opacity-40 border border-slate-700 text-slate-200 text-[11px] font-medium transition-colors cursor-pointer"
                        >
                          <RefreshCw
                            className={`w-3 h-3 ${item.status === 'SWEEPING' ? 'animate-spin text-cyan-400' : 'text-emerald-400'}`}
                          />
                          Sweep
                        </button>
                      </td>
                    </tr>
                  );
                })}

                {filteredAppliances.length === 0 && (
                  <tr>
                    <td colSpan={6} className="py-8 text-center text-slate-400 text-xs">
                      No rack-mounted appliances match the current filter criteria.
                    </td>
                  </tr>
                )}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: Appliance SBOM & Cryptographic Attestation Inspector */}
        {selectedAppliance && (
          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
            {/* Appliance Title & Status */}
            <div className="flex items-start justify-between gap-3 pb-4 border-b border-slate-800">
              <div className="space-y-1 min-w-0">
                <div className="flex items-center gap-2 text-xs text-slate-400 font-mono">
                  <span>{selectedAppliance.datacenterCage}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedAppliance.rackUnit}</span>
                  <span aria-hidden="true">·</span>
                  <span>{selectedAppliance.chassisSerial}</span>
                </div>
                <h2 className="text-lg font-bold text-slate-100 truncate">
                  {selectedAppliance.hostname}
                </h2>
                <p className="text-xs text-slate-400">
                  {selectedAppliance.vendor} · {selectedAppliance.hardwareModel}
                </p>
              </div>
              <div className="shrink-0 pt-1">{renderStatusLabel(selectedAppliance.status)}</div>
            </div>

            {/* Hardware & Boot Metadata */}
            <div className="grid grid-cols-2 gap-3 text-xs">
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">Out-of-Band BMC / IPMI</div>
                <div className="font-mono text-slate-200">{selectedAppliance.bmcFirmware}</div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">UEFI / Bootloader</div>
                <div className="font-mono text-slate-200">{selectedAppliance.uefiVersion}</div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">Active Firmware vs LTS</div>
                <div className="font-mono text-slate-200">
                  {selectedAppliance.firmwareVersion}{' '}
                  <span className="text-slate-500">/ {selectedAppliance.targetSignedFirmware}</span>
                </div>
              </div>
              <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
                <div className="text-slate-500">Last Verified Sweep</div>
                <div className="font-mono tabular-nums text-slate-200">
                  {selectedAppliance.lastSweptAt || 'Pending'} ({selectedAppliance.sweepCount}x)
                </div>
              </div>
            </div>

            {/* Firmware SHA-256 Digest & TPM 2.0 PCR Comparison */}
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-3">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                  <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Firmware Digest &amp; TPM 2.0 Attestation</span>
                </div>
                {selectedAppliance.expectedFirmwareSha256 ===
                selectedAppliance.observedFirmwareSha256 ? (
                  <span className="text-[11px] font-semibold text-emerald-400">
                    SHA-256 Digest Match
                  </span>
                ) : (
                  <span className="text-[11px] font-semibold text-rose-400">
                    Digest Mismatch Detected
                  </span>
                )}
              </div>

              <div className="space-y-2 text-[11px] font-mono">
                <div>
                  <div className="text-slate-500 mb-0.5">Manufacturer Signed Golden SHA-256</div>
                  <div className="text-slate-300 break-all bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800">
                    {selectedAppliance.expectedFirmwareSha256}
                  </div>
                </div>
                <div>
                  <div className="text-slate-500 mb-0.5">Observed Rack Appliance SHA-256</div>
                  <div
                    className={`break-all px-2.5 py-1.5 rounded border ${
                      selectedAppliance.expectedFirmwareSha256 ===
                      selectedAppliance.observedFirmwareSha256
                        ? 'text-emerald-300 bg-slate-900 border-slate-800'
                        : 'text-rose-300 bg-rose-950/30 border-rose-500/40'
                    }`}
                  >
                    {selectedAppliance.observedFirmwareSha256}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2 pt-1 text-[11px] font-mono">
                <div className="flex items-center justify-between bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800">
                  <span className="text-slate-400">TPM PCR0</span>
                  {selectedAppliance.tpmPcr0Valid ? (
                    <span className="text-emerald-400 flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" /> Valid
                    </span>
                  ) : (
                    <span className="text-rose-400 flex items-center gap-1 font-semibold">
                      <XCircle className="w-3 h-3" /> Tampered
                    </span>
                  )}
                </div>
                <div className="flex items-center justify-between bg-slate-900 px-2.5 py-1.5 rounded border border-slate-800">
                  <span className="text-slate-400">TPM PCR7</span>
                  {selectedAppliance.tpmPcr7Valid ? (
                    <span className="text-emerald-400 flex items-center gap-1">
                      <CheckCircle2 className="w-3 h-3" /> Valid
                    </span>
                  ) : (
                    <span className="text-rose-400 flex items-center gap-1 font-semibold">
                      <XCircle className="w-3 h-3" /> Unverified
                    </span>
                  )}
                </div>
              </div>
            </div>

            {/* Remediation & Control Actions */}
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                disabled={isSweeping}
                onClick={() => handleSweepSingleAppliance(selectedAppliance.id)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 border border-slate-700 text-slate-100 text-xs font-medium transition-colors cursor-pointer"
              >
                <RefreshCw className="w-3.5 h-3.5 text-emerald-400" />
                Verify Appliance
              </button>

              {(selectedAppliance.status === 'CVE_EXPOSED' ||
                selectedAppliance.status === 'HASH_DRIFT' ||
                selectedCveCount > 0) && (
                <button
                  type="button"
                  onClick={() => setAutoPatchTarget(selectedAppliance)}
                  className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500 hover:bg-emerald-400 text-slate-950 text-xs font-semibold transition-colors cursor-pointer"
                >
                  <DownloadCloud className="w-3.5 h-3.5" />
                  Firmware Auto-Patch (Staged)
                </button>
              )}

              <button
                type="button"
                onClick={() => handleToggleQuarantine(selectedAppliance.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border text-xs font-medium transition-colors cursor-pointer ${
                  selectedAppliance.status === 'QUARANTINED'
                    ? 'bg-purple-500/20 hover:bg-purple-500/30 border-purple-500/40 text-purple-200'
                    : 'bg-slate-950 hover:bg-rose-950/40 border-slate-700 hover:border-rose-500/40 text-slate-300 hover:text-rose-300'
                }`}
              >
                <Lock className="w-3.5 h-3.5" />
                {selectedAppliance.status === 'QUARANTINED'
                  ? 'Release VLAN 999'
                  : 'Isolate Port (VLAN 999)'}
              </button>

              <button
                type="button"
                onClick={() => handleExportCycloneDx(selectedAppliance)}
                className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 text-xs font-medium transition-colors cursor-pointer"
              >
                <FileCode2 className="w-3.5 h-3.5 text-cyan-400" />
                BOM JSON
              </button>
            </div>

            {/* SBOM Component Manifest & Matched CVEs */}
            <div className="space-y-2.5">
              <div className="flex items-center justify-between">
                <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                  <Layers className="w-3.5 h-3.5 text-cyan-400" />
                  <span>
                    {selectedAppliance.sbomFormat} Software Bill of Materials (
                    {selectedAppliance.sbomComponents.length} Components)
                  </span>
                </div>
                <span className="text-[11px] font-mono text-slate-400">
                  {selectedCveCount === 0
                    ? '0 CVEs matched'
                    : `${selectedCveCount} CVE(s) matched`}
                </span>
              </div>

              <div className="space-y-2">
                {selectedAppliance.sbomComponents.map((comp) => (
                  <div
                    key={comp.id}
                    className={`rounded-lg border p-3 space-y-2 ${
                      comp.cves.length > 0
                        ? 'bg-amber-950/15 border-amber-500/30'
                        : 'bg-slate-950 border-slate-800'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="text-xs font-semibold text-slate-100 font-mono">
                            {comp.name}
                          </span>
                          <span className="text-xs font-mono text-cyan-400">v{comp.version}</span>
                          <span className="text-[11px] text-slate-500">· {comp.componentType}</span>
                          <span className="text-[11px] text-slate-500">· {comp.license}</span>
                        </div>
                        <div className="text-[11px] font-mono text-slate-500 truncate mt-0.5">
                          {comp.purl}
                        </div>
                      </div>
                      <span
                        className={`text-[11px] font-semibold shrink-0 ${
                          comp.cves.length > 0 ? 'text-amber-400' : 'text-emerald-400'
                        }`}
                      >
                        {comp.cves.length > 0 ? `${comp.cves.length} CVE` : 'Clean'}
                      </span>
                    </div>

                    {comp.cves.length > 0 && (
                      <div className="space-y-1.5 pt-1.5 border-t border-slate-800/80">
                        {comp.cves.map((cve) => (
                          <div
                            key={cve.cveId}
                            className="bg-slate-900/90 border border-slate-800 rounded p-2.5 space-y-1 text-xs"
                          >
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex items-center gap-2 font-mono">
                                <span className="font-bold text-rose-400">{cve.cveId}</span>
                                <span className="text-slate-300 tabular-nums">
                                  CVSS {cve.cvss.toFixed(1)}
                                </span>
                                {cve.cisaKev && (
                                  <span className="text-[10px] font-bold uppercase tracking-wider text-rose-300">
                                    · CISA KEV
                                  </span>
                                )}
                              </div>
                              <span className="text-[11px] font-mono text-emerald-400">
                                Fixed in {cve.fixedVersion}
                              </span>
                            </div>
                            <p className="text-[11px] text-slate-300 leading-relaxed">
                              {cve.summary}
                            </p>
                          </div>
                        ))}
                      </div>
                    )}
                  </div>
                ))}
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Supply Chain Integrity Graph — D3 Component Sourcing & NIS2 High-Risk Provenance */}
      <SupplyChainIntegrityGraph
        appliances={appliances}
        selectedApplianceId={selectedAppliance?.id || selectedId}
        onSelectAppliance={setSelectedId}
        onFlagSupplyChainMitigation={(summary, targetScope) =>
          appendComplianceRecord(
            'SINGLE_SWEEP',
            targetScope,
            'EU NIS2 Art. 21(2)(d) Supply Chain Review',
            summary,
            appliances,
            formatUtcNow()
          )
        }
      />

      {/* Predictive Lifecycle Engine — 24-Month Monte Carlo Failure Probability Projection */}
      <PredictiveLifecycleEngine
        appliances={appliances}
        lifecycleAssets={lifecycleAssets}
        selectedApplianceId={selectedAppliance?.id || selectedId}
        onSelectAppliance={setSelectedId}
        onRecordSimulationSnapshot={(summary, targetScope) =>
          appendComplianceRecord(
            'SINGLE_SWEEP',
            targetScope,
            'Monte Carlo 24-Month Reliability Engine',
            summary,
            appliances,
            formatUtcNow()
          )
        }
      />

      {/* Equinix Fabric Interconnect Auditing Sub-Module */}
      <EquinixFabricInterconnectAudit
        crossConnects={crossConnects}
        onUpdateCrossConnects={handleUpdateCrossConnects}
      />

      {/* Immutable Compliance Audit Log */}
      <HardwareComplianceAuditLog records={complianceRecords} />

      {/* Firmware Auto-Patch Staged Deployment Modal */}
      {autoPatchTarget && (
        <FirmwareAutoPatchModal
          appliance={autoPatchTarget}
          onClose={() => setAutoPatchTarget(null)}
          onCompleteStagedDeployment={handleCompleteAutoPatch}
        />
      )}
    </div>
  );
};
