import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  BookOpen,
  Check,
  Copy,
  Download,
  FileCode2,
  FileText,
  Film,
  Layers,
  Play,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { encodeAnimatedGif } from '../lib/gifEncoder';

type PlateId =
  | 'stix_taxii_mesh'
  | 'luna_hsm7_mtls'
  | 'multios_overlay'
  | 'pqc_qkd_combiner'
  | 'multitenant_hsm_oss'
  | 'ddos_bgp_leak_containment';
type DocId = 'adr_001' | 'icd_002' | 'runbook_003' | 'spec_004' | 'spec_005' | 'spec_006';

interface PlateNodeSpec {
  id: string;
  label: string;
  sublabel: string;
  x: number;
  y: number;
  w: number;
  h: number;
  accent: string;
  tier: string;
}

interface PlateEdgeSpec {
  from: string;
  to: string;
  label: string;
  color: string;
}

interface ArchitecturePlateSpec {
  id: PlateId;
  code: string;
  title: string;
  subtitle: string;
  standards: string;
  nodes: PlateNodeSpec[];
  edges: PlateEdgeSpec[];
  caption: string;
}

interface ArchitectureDocumentSpec {
  id: DocId;
  docNumber: string;
  category: string;
  title: string;
  version: string;
  status: string;
  standards: string[];
  executiveSummary: string;
  sections: Array<{
    heading: string;
    body: string;
    bullets: string[];
  }>;
  interfaceMatrix: Array<{
    interfaceName: string;
    protocol: string;
    authControls: string;
    slaTarget: string;
  }>;
}

const ARCHITECTURE_PLATES: ArchitecturePlateSpec[] = [
  {
    id: 'stix_taxii_mesh',
    code: 'PLATE 01',
    title: 'STIX/TAXII 2.1 Federated Correlation & Verified Egress Pipeline',
    subtitle: 'Automated CVE / Zero-Day / Dark-Web Agents -> Dynamic AND/OR Correlator -> Public HTTPS Guard -> External TAXII 2.1',
    standards: 'OASIS STIX 2.1 · OASIS TAXII 2.1 · MISP 2.4 · RFC 9110 · FIPS 180-4 SHA-256/512',
    caption: 'End-to-end threat intelligence ingestion, verification, indicator correlation, and signed external TAXII 2.1 delivery.',
    nodes: [
      { id: 'agents', label: 'CVE / 0-Day / Dark-Web Agents', sublabel: 'CISA KEV · NVD · OTX · Tor Feeds', x: 32, y: 54, w: 196, h: 72, accent: '#38bdf8', tier: 'INGEST' },
      { id: 'fim', label: 'EDR/XDR FIM Anomaly Collector', sublabel: 'eBPF / Capsicum / Sysmon SHA-256', x: 32, y: 174, w: 196, h: 72, accent: '#f59e0b', tier: 'HOST FIM' },
      { id: 'corr', label: 'Dynamic Query & Correlation Engine', sublabel: 'Multi-Clause AND/OR · CVE Pivot · TLP', x: 286, y: 114, w: 224, h: 76, accent: '#22d3ee', tier: 'CORRELATE' },
      { id: 'guard', label: 'Outbound DNS & HTTPS Guard', sublabel: 'Public IPv4/IPv6 Check · TLS 1.3 · Retry', x: 568, y: 54, w: 204, h: 72, accent: '#10b981', tier: 'EGRESS GUARD' },
      { id: 'ledger', label: 'Dual SHA-256 / SHA-512 Ledger', sublabel: 'SSE Live Stream · Signed WORM Archive', x: 568, y: 174, w: 204, h: 72, accent: '#a78bfa', tier: 'ATTESTATION' },
      { id: 'taxii', label: 'External TAXII 2.1 / MISP Peers', sublabel: 'OASIS Collections · SIEM ECS / Splunk', x: 824, y: 114, w: 164, h: 76, accent: '#34d399', tier: 'FEDERATION' },
    ],
    edges: [
      { from: 'agents', to: 'corr', label: 'Verified IOCs', color: '#38bdf8' },
      { from: 'fim', to: 'corr', label: 'FIM File SCOs', color: '#f59e0b' },
      { from: 'corr', to: 'guard', label: 'STIX 2.1 Bundle', color: '#22d3ee' },
      { from: 'corr', to: 'ledger', label: 'Dual Digest Seal', color: '#a78bfa' },
      { from: 'guard', to: 'taxii', label: 'HTTPS POST 2.1', color: '#10b981' },
      { from: 'ledger', to: 'taxii', label: 'Audit Receipt', color: '#34d399' },
    ],
  },
  {
    id: 'luna_hsm7_mtls',
    code: 'PLATE 02',
    title: 'Thales Luna HSM-7 & Nitrokey NetHSM mTLS Key Rotation & Recovery Mesh',
    subtitle: 'TLS 1.3 mTLS X.509 Verification -> PKCS#11 v3.0 Slot Rollover -> HA NTLS Replication -> Shamir 3-of-5 Recovery Suite',
    standards: 'FIPS 140-3 Level 3 · PKCS#11 v3.0 · RFC 8446 TLS 1.3 · NIST SP 800-88 Rev. 1 · NIST FIPS 203/204',
    caption: 'Hardware-backed sovereign root-of-trust lifecycle with automated remote mTLS rotation, thermal/latency telemetry, and recovery drills.',
    nodes: [
      { id: 'client', label: 'SOC Automation / Operator API', sublabel: 'POST /api/hsm/luna7/remote-rotate', x: 32, y: 114, w: 196, h: 76, accent: '#38bdf8', tier: 'CONTROL API' },
      { id: 'mtls', label: 'TLS 1.3 & mTLS X.509 Verifier', sublabel: 'CA Pin · Expiry · SHA-256 Fingerprint', x: 282, y: 54, w: 214, h: 72, accent: '#10b981', tier: 'AUTH GATE' },
      { id: 'audit', label: 'SHA-256 / SHA-512 Custody Chain', sublabel: 'Tamper-Evident Server & Web Crypto Proof', x: 282, y: 174, w: 214, h: 72, accent: '#a78bfa', tier: 'AUDIT LEDGER' },
      { id: 'luna', label: 'Thales Luna HSM-7 HA Cluster', sublabel: 'PAR01 · FRA02 · NYC03 (< 2.5ms SLA)', x: 552, y: 54, w: 216, h: 72, accent: '#22d3ee', tier: 'FIPS 140-3 L3' },
      { id: 'nethsm', label: 'Nitrokey NetHSM Sovereign Pool', sublabel: 'AMS04 · LUX05 · Hybrid PQC Backup', x: 552, y: 174, w: 216, h: 72, accent: '#fbbf24', tier: 'SOVEREIGN EU' },
      { id: 'vault', label: 'Shamir 3-of-5 Vault & Drills', sublabel: 'AES-256-GCM · PBKDF2 210k · Zeroize', x: 822, y: 114, w: 166, h: 76, accent: '#34d399', tier: 'DR & RECOVERY' },
    ],
    edges: [
      { from: 'client', to: 'mtls', label: 'X.509 mTLS', color: '#10b981' },
      { from: 'mtls', to: 'luna', label: 'PKCS#11 Rotate', color: '#22d3ee' },
      { from: 'luna', to: 'nethsm', label: 'HA NTLS Sync', color: '#fbbf24' },
      { from: 'luna', to: 'audit', label: 'Epoch Proof', color: '#a78bfa' },
      { from: 'luna', to: 'vault', label: 'KWP Backup', color: '#34d399' },
      { from: 'nethsm', to: 'vault', label: 'Quorum Verify', color: '#38bdf8' },
    ],
  },
  {
    id: 'multios_overlay',
    code: 'PLATE 03',
    title: 'Multi-OS Kernel Firewall & VXLAN / GENEVE / SR-MPLS Overlay Data Plane',
    subtitle: '100GbE Anycast BGP / RPKI -> 84ns eBPF XDP -> OpenBSD PF CARP & FreeBSD IPFW -> Purdue L3.5 OT Protocol Rupture',
    standards: 'RFC 6811 RPKI · RFC 7348 VXLAN · RFC 8926 GENEVE · RFC 8402 SR-MPLS · ISA/IEC 62443 SL-4',
    caption: 'Zero-single-point-of-failure multi-OS enforcement plane isolating enterprise VRFs and industrial OT zones at line rate.',
    nodes: [
      { id: 'bgp', label: 'Anycast BGP / RPKI Spine', sublabel: '100GbE ECMP · 150ms BFD · ROA Check', x: 32, y: 114, w: 194, h: 76, accent: '#f43f5e', tier: 'WAN EDGE' },
      { id: 'xdp', label: 'Linux eBPF / XDP Drop Ring', sublabel: '1M LRU Map · 42 Mpps · 84 ns Drop', x: 280, y: 54, w: 210, h: 72, accent: '#22d3ee', tier: 'NIC OFFLOAD' },
      { id: 'bsd', label: 'OpenBSD PF + FreeBSD VNET', sublabel: 'CARP VIP · pfsync(4) · Capsicum(4)', x: 280, y: 174, w: 210, h: 72, accent: '#38bdf8', tier: 'BSD KERNEL' },
      { id: 'overlay', label: 'VXLAN / GENEVE / SR-MPLS Fabric', sublabel: '24-bit VNI · Critical TLV · BGP EVPN', x: 546, y: 114, w: 222, h: 76, accent: '#a78bfa', tier: 'OVERLAY' },
      { id: 'otgw', label: 'Purdue L3.5 OT Quantum Gateway', sublabel: 'Zero-TCP Rupture · Modbus / IEC-104', x: 822, y: 54, w: 166, h: 72, accent: '#10b981', tier: 'OT SCADA' },
      { id: 'siem', label: 'SIEM / SOAR Telemetry Bus', sublabel: 'ECS 8.11 · Splunk HEC · RTBH', x: 822, y: 174, w: 166, h: 72, accent: '#fbbf24', tier: 'SOC OPS' },
    ],
    edges: [
      { from: 'bgp', to: 'xdp', label: 'Line-Rate Scrub', color: '#f43f5e' },
      { from: 'bgp', to: 'bsd', label: 'CARP Active-HA', color: '#38bdf8' },
      { from: 'xdp', to: 'overlay', label: 'Clean Flows', color: '#22d3ee' },
      { from: 'bsd', to: 'overlay', label: 'Stateful VRF', color: '#a78bfa' },
      { from: 'overlay', to: 'otgw', label: 'Conduit Allowlist', color: '#10b981' },
      { from: 'overlay', to: 'siem', label: 'OTLP / IPFIX', color: '#fbbf24' },
    ],
  },
  {
    id: 'pqc_qkd_combiner',
    code: 'PLATE 04',
    title: 'Post-Quantum (FIPS 203–206 + HQC) & ETSI GS QKD 014 Optical Key Combiner',
    subtitle: 'DV/CV/TF-QKD Optical Fiber + EuroQCI LEO -> BSI CatKDF Triple-Hybrid -> RFC 9370 WireGuard / IKEv2 & WORM Evidence',
    standards: 'NIST FIPS 203/204/205/206 · NIST IR 8545 HQC · ETSI GS QKD 014/015 · BSI TR-02102 CatKDF · RFC 9370',
    caption: 'Defense-in-depth quantum-safe key establishment blending physics-based QKD entropy with lattice and code-based PQC.',
    nodes: [
      { id: 'fiber', label: 'Metro DV-QKD & TF-QKD Fiber', sublabel: '1550nm Dark Fiber · 4.8 Mbps SKR', x: 32, y: 54, w: 204, h: 72, accent: '#ec4899', tier: 'OPTICAL QKD' },
      { id: 'leo', label: 'EuroQCI / EAGLE-1 LEO Link', sublabel: '1,200km Sovereign Optical Downlink', x: 32, y: 174, w: 204, h: 72, accent: '#a78bfa', tier: 'SPACE QKD' },
      { id: 'kms', label: 'ETSI GS QKD 014/015 KMS', sublabel: 'QBER < 2.1% · Auto-Failover > 11%', x: 292, y: 114, w: 208, h: 76, accent: '#22d3ee', tier: 'KEY MANAGER' },
      { id: 'catkdf', label: 'BSI CatKDF Triple Combiner', sublabel: 'X25519 + ML-KEM-1024 + QKD + HQC', x: 556, y: 114, w: 214, h: 76, accent: '#10b981', tier: 'HYBRID KDF' },
      { id: 'tunnels', label: 'RFC 9370 IKEv2 / WireGuard', sublabel: '300s OOB PSK · ML-DSA-65 Auth', x: 822, y: 54, w: 166, h: 72, accent: '#38bdf8', tier: 'PQC TUNNELS' },
      { id: 'worm', label: 'SLH-DSA WORM Evidence Vault', sublabel: '60s Merkle Seal · 7-Yr DORA Audit', x: 822, y: 174, w: 166, h: 72, accent: '#fbbf24', tier: 'CUSTODY' },
    ],
    edges: [
      { from: 'fiber', to: 'kms', label: 'QKD Key Pool', color: '#ec4899' },
      { from: 'leo', to: 'kms', label: 'LEO Key Sync', color: '#a78bfa' },
      { from: 'kms', to: 'catkdf', label: 'ETSI 014 REST', color: '#22d3ee' },
      { from: 'catkdf', to: 'tunnels', label: '256-bit Hybrid Key', color: '#10b981' },
      { from: 'catkdf', to: 'worm', label: 'SLH-DSA Seal', color: '#fbbf24' },
    ],
  },
  {
    id: 'multitenant_hsm_oss',
    code: 'PLATE 05',
    title: 'Multi-Tenant Independent HSM Slot Allocation & Open-Source Security Stack',
    subtitle: 'Tenant VRF/VNI Isolation -> Zero-Overlap PKCS#11 Allocator -> Thales Luna-7 + Nitrokey NetHSM + CrypTech Alpha FPGA -> SHA-512 Custody',
    standards: 'FIPS 140-3 Level 3 · PKCS#11 v3.0 · NIST SP 800-88 Rev. 1 · BSD-3-Clause CrypTech · Apache-2.0 NetHSM · OpenBSD ISC',
    caption: 'Strictly isolated enterprise tenant key partitions with zero shared KEK domains across commercial FIPS and auditable open-source HSM hardware.',
    nodes: [
      { id: 'tenants', label: 'Isolated Enterprise Tenants', sublabel: 'Dedicated VRF/VNI · mTLS Client CA', x: 32, y: 114, w: 196, h: 76, accent: '#38bdf8', tier: 'MULTI-TENANT' },
      { id: 'allocator', label: 'Zero-Collision Slot Allocator', sublabel: 'POST /api/hsm/tenants/allocate · KEK', x: 282, y: 114, w: 212, h: 76, accent: '#22d3ee', tier: 'CONTROL PLANE' },
      { id: 'luna_slots', label: 'Thales Luna HSM-7 Dedicated Slots', sublabel: '0x0011 · 0x0021 · 0x0031 (FIPS L3)', x: 548, y: 44, w: 220, h: 68, accent: '#06b6d4', tier: 'COMMERCIAL HSM' },
      { id: 'oss_hsm', label: 'Nitrokey NetHSM & CrypTech FPGA', sublabel: '0x0111 · 0x0211 · SoftHSMv2 Enclave', x: 548, y: 124, w: 220, h: 68, accent: '#10b981', tier: 'OPEN-SOURCE HSM' },
      { id: 'oss_sec', label: 'OpenBSD PF + eBPF/XDP + PQC', sublabel: 'OpenBGPD · Suricata 7 · strongSwan', x: 548, y: 204, w: 220, h: 68, accent: '#fbbf24', tier: 'OSS DEFENSE' },
      { id: 'custody', label: 'Per-Tenant SHA-512 & 800-88 Shred', sublabel: 'Independent Rotate · Zero Sibling Impact', x: 822, y: 114, w: 168, h: 76, accent: '#a78bfa', tier: 'ATTESTATION' },
    ],
    edges: [
      { from: 'tenants', to: 'allocator', label: 'VRF + mTLS', color: '#38bdf8' },
      { from: 'allocator', to: 'luna_slots', label: 'Slot 0x0011+', color: '#06b6d4' },
      { from: 'allocator', to: 'oss_hsm', label: 'Slot 0x0111+', color: '#10b981' },
      { from: 'allocator', to: 'oss_sec', label: 'RFC 9370 KEK', color: '#fbbf24' },
      { from: 'luna_slots', to: 'custody', label: 'Epoch Seal', color: '#a78bfa' },
      { from: 'oss_hsm', to: 'custody', label: '800-88 Purge', color: '#34d399' },
    ],
  },
  {
    id: 'ddos_bgp_leak_containment',
    code: 'PLATE 06',
    title: 'Global Cross-Border DDoS Scrubbing & RPKI BGP Route-Leak Containment Plane',
    subtitle: 'Cross-Border Botnet / Hijack Streams -> 84ns eBPF XDP & BGP FlowSpec -> OpenBGPD RPKI ROA + RFC 9234 OTC -> Live Geo-Heatmap Telemetry',
    standards: 'RFC 6811 RPKI-OV · RFC 8210 RTR · RFC 8955 BGP FlowSpec · RFC 9234 BGP OTC · ISO/IEC 27035',
    caption: 'Real-time autonomous containment of volumetric cross-border DDoS surges and RPKI-invalid BGP route leaks with live geo-vector streaming.',
    nodes: [
      { id: 'ddos_src', label: 'Cross-Border Volumetric DDoS', sublabel: 'SYN / UDP Amp / HTTP2 · 1.24 Tbps', x: 32, y: 54, w: 202, h: 72, accent: '#f43f5e', tier: 'DDOS SURGE' },
      { id: 'bgp_leak', label: 'BGP Route Leak / Prefix Hijack', sublabel: 'RPKI INVALID · Sub-Prefix /24 Leak', x: 32, y: 174, w: 202, h: 72, accent: '#f59e0b', tier: 'BGP ANOMALY' },
      { id: 'xdp_scrub', label: 'Anycast eBPF/XDP + FlowSpec', sublabel: '84 ns NIC Drop · RFC 8955 Scrubbing', x: 290, y: 54, w: 214, h: 72, accent: '#22d3ee', tier: 'L3/L4 SCRUB' },
      { id: 'rpki_gate', label: 'OpenBGPD + rpki-client Validator', sublabel: 'RFC 6811 Drop-Invalid · RFC 9234 OTC', x: 290, y: 174, w: 214, h: 72, accent: '#10b981', tier: 'RPKI GATE' },
      { id: 'correlator', label: 'Geo-Vector Stream Correlator', sublabel: 'AS-Path Diff · Mpps Rate · STIX 2.1', x: 560, y: 114, w: 210, h: 76, accent: '#a78bfa', tier: 'TELEMETRY' },
      { id: 'geo_ui', label: '3D Globe & 2D Geo-Heatmap UI', sublabel: 'Live DDoS + BGP Particle Vector Arcs', x: 822, y: 114, w: 168, h: 76, accent: '#38bdf8', tier: 'SOC COMMAND' },
    ],
    edges: [
      { from: 'ddos_src', to: 'xdp_scrub', label: '1.24 Tbps', color: '#f43f5e' },
      { from: 'bgp_leak', to: 'rpki_gate', label: 'ROA Check', color: '#f59e0b' },
      { from: 'xdp_scrub', to: 'correlator', label: 'XDP Drops', color: '#22d3ee' },
      { from: 'rpki_gate', to: 'correlator', label: 'OTC Reject', color: '#10b981' },
      { from: 'correlator', to: 'geo_ui', label: 'Vector Stream', color: '#a78bfa' },
    ],
  },
];

const ARCHITECTURE_DOCS: ArchitectureDocumentSpec[] = [
  {
    id: 'adr_001',
    docNumber: 'ADR-001',
    category: 'Data Plane & Kernel Architecture',
    title: 'Multi-OS Heterogeneous Firewall Control Plane & eBPF/XDP Hardware Offload',
    version: 'v3.4 · Approved',
    status: 'Production Baseline',
    standards: ['RFC 6811 (RPKI)', 'RFC 7348 (VXLAN)', 'RFC 8926 (GENEVE)', 'ISO/IEC 27001 A.8.20', 'ANSSI RéCyF'],
    executiveSummary:
      'Establishes a monoculture-resistant perimeter architecture combining OpenBSD PF (CARP/pfsync), FreeBSD IPFW/VNET, and Linux eBPF/XDP so that no single kernel vulnerability can compromise dual-homed sovereign gateways.',
    sections: [
      {
        heading: '1. Context & Threat Model',
        body: 'Single-vendor perimeter firewalls create correlated zero-day blast radii. Volumetric floods exceeding 40 Gbps exhaust userspace inspection threads and destabilize east-west VXLAN/GENEVE tenant isolation.',
        bullets: [
          'Enforce heterogeneous kernel enforcement across OpenBSD 7.6+, FreeBSD 14.1, and Linux 6.8+ eBPF XDP.',
          'Terminate volumetric drops at the NIC driver XDP ring (84 ns latency, 42 Mpps) before socket buffer allocation.',
          'Maintain encrypted pfsync(4) and CARP VIP failover under 1.2 seconds with zero TCP session resets.',
        ],
      },
      {
        heading: '2. Overlay & Purdue L3.5 Isolation Guarantees',
        body: 'All multi-tenant underlay packets are verified against BGP EVPN Type-5 route targets and 24-bit VNI allowlists. Industrial OT telemetry crosses a zero-TCP protocol-rupture proxy in Purdue Level 3.5.',
        bullets: [
          'Inspect GENEVE critical-bit TLV security context headers at line rate (UDP/6081).',
          'Enforce strict unidirectional or M-of-N HSM-signed maintenance conduits toward OT PLCs (ISA/IEC 62443 SL-4).',
          'Export deterministic SHA-256 signed SIEM compliance bundles for Elastic ECS 8.11, Splunk HEC, Sentinel, and QRadar.',
        ],
      },
    ],
    interfaceMatrix: [
      { interfaceName: 'Anycast BGP / BFD Edge', protocol: 'BGP-4 + TCP-AO + RPKI RTR', authControls: 'GTSM TTL=255 + ROA Strict', slaTarget: '< 450 ms drain' },
      { interfaceName: 'CARP / pfsync HA Bus', protocol: 'IPsec / WireGuard Dedicated NIC', authControls: 'ML-KEM-1024 OOB PSK', slaTarget: '< 1.2 s failover' },
      { interfaceName: 'VXLAN / GENEVE Underlay', protocol: 'UDP 4789 / UDP 6081 + EVPN', authControls: 'VTEP Geo-IP + VNI Policy', slaTarget: '84 ns XDP drop' },
    ],
  },
  {
    id: 'icd_002',
    docNumber: 'ICD-002',
    category: 'Cryptographic Custody & HSM Interface Control',
    title: 'Thales Luna HSM-7 & Nitrokey NetHSM Remote mTLS REST API and Audit Ledger Specification',
    version: 'v2.8 · Ratified',
    status: 'FIPS 140-3 Level 3 Aligned',
    standards: ['FIPS 140-3 Level 3', 'PKCS#11 v3.0', 'RFC 8446 (TLS 1.3)', 'RFC 5280 (X.509)', 'NIST SP 800-88 Rev. 1'],
    executiveSummary:
      'Defines the authenticated control-plane contract for automated remote partition key rotation, real-time hardware performance monitoring, encrypted Shamir 3-of-5 backup vaults, and dual SHA-256/SHA-512 hash-chained audit logging.',
    sections: [
      {
        heading: '1. Mutual TLS & Certificate Verification Contract',
        body: 'Remote key rotation calls to POST /api/hsm/luna7/remote-rotate require TLS 1.3 (or explicitly negotiated TLS 1.2+) paired with X.509 client certificate verification or server-managed bearer tokens.',
        bullets: [
          'Inbound client X.509 certificates are parsed via native crypto.X509Certificate with strict NotBefore/NotAfter checks.',
          'When LUNA_HSM_CA_CERT_PEM is configured, client signatures are verified against the pinned sovereign Issuing CA.',
          'Private key material is never accepted in browser forms or serialized into API responses.',
        ],
      },
      {
        heading: '2. Partition Performance SLA & Recovery Drills',
        body: 'Hardware ASIC throughput, die thermal envelope (65°C max), tamper-mesh battery rail (3.30V nominal), and per-partition transaction latency are continuously sampled against a 2.50 ms FIPS 140-3 SLA ceiling.',
        bullets: [
          'Retired key slots undergo NIST SP 800-88 cryptographic zeroization immediately after HA NTLS slot replication.',
          'Every rotation appends an immutable entry chained with both SHA-256 and SHA-512 digests.',
          'Automated recovery drills validate PBKDF2-HMAC-SHA256 (210k iterations) + AES-256-GCM archives and Shamir 3-of-5 quorum reconstruction.',
        ],
      },
    ],
    interfaceMatrix: [
      { interfaceName: 'GET /api/hsm/luna7/mtls-status', protocol: 'HTTPS / TLS 1.3 JSON', authControls: 'Boolean posture only (zero secrets)', slaTarget: '< 25 ms p95' },
      { interfaceName: 'POST /api/hsm/luna7/remote-rotate', protocol: 'HTTPS / mTLS X.509 / PKCS#11', authControls: 'X.509 CA Pin + Partition Allowlist', slaTarget: '< 2.50 ms HSM wrap' },
      { interfaceName: 'GET /api/hsm/audit-logs', protocol: 'HTTPS JSON (SHA-256 / SHA-512)', authControls: 'Dual hash-chain verification', slaTarget: '100% tamper detection' },
    ],
  },
  {
    id: 'runbook_003',
    docNumber: 'RUNBOOK-003',
    category: 'Threat Intelligence & Federation Operations',
    title: 'STIX/TAXII 2.1 Federated Indicator Sharing, Dynamic Correlation & FIM Bundle Runbook',
    version: 'v2.3 · Active',
    status: 'SOC Operational Standard',
    standards: ['OASIS STIX 2.1', 'OASIS TAXII 2.1', 'MISP 2.4 Core', 'FIRST TLP 2.0', 'NIS2 Art. 23 CSIRT'],
    executiveSummary:
      'Specifies how AegisCore synchronizes CVE, zero-day, and dark-web intelligence agents, correlates indicators across live TAXII 2.1 egress streams using dynamic AND/OR queries, and packages active IOCs plus host FIM anomalies into one-click STIX 2.1 bundles.',
    sections: [
      {
        heading: '1. Dynamic Query Correlation & Pivoting',
        body: 'Analysts compose multi-clause AND/OR expressions across protocol, target host, TLP marking, IOC type, severity, confidence score, CVE references, and latency metrics directly inside the live SSE telemetry viewer.',
        bullets: [
          'Real-time cross-push indicator clustering surfaces overlapping IOCs and shared CVEs across external TAXII peers.',
          'One-click indicator pivoting isolates every push frame, HTTP status code, and SHA-512 receipt containing a target artifact.',
          'Filtered correlation sets export immediately to audited JSON with the compiled query expression embedded.',
        ],
      },
      {
        heading: '2. Unified STIX 2.1 Indicators + FIM Export & Egress Guard',
        body: 'Host File Integrity Monitoring drift events are mapped into STIX 2.1 file Cyber-Observable Objects (SCOs), observed-data, infrastructure, and indicator relationships alongside active perimeter IOCs.',
        bullets: [
          'Outbound TAXII 2.1 pushes enforce public HTTPS-only DNS resolution checks before opening any socket.',
          'Failed external deliveries automatically preserve a dual SHA-256/SHA-512 signed archive receipt for zero data loss.',
          'All TLP 2.0 markings (TLP:RED through TLP:CLEAR) are attached via canonical OASIS marking-definition UUIDs.',
        ],
      },
    ],
    interfaceMatrix: [
      { interfaceName: 'GET /api/threat-sharing/telemetry-feed/stream', protocol: 'Server-Sent Events (SSE)', authControls: 'Read-only sanitized telemetry frames', slaTarget: '< 150 ms push notify' },
      { interfaceName: 'POST /api/threat-sharing/schedules/sync-all', protocol: 'HTTPS TAXII 2.1 / MISP JSON', authControls: 'Public DNS guard + Server Bearer Token', slaTarget: '3x backoff retry' },
      { interfaceName: 'Client One-Click STIX 2.1 Export', protocol: 'application/stix+json (v2.1)', authControls: 'Web Crypto SHA-256 bundle digest', slaTarget: 'Instant local generation' },
    ],
  },
  {
    id: 'spec_004',
    docNumber: 'SPEC-004',
    category: 'Post-Quantum & QKD Cryptography',
    title: 'Crypto-Agile NIST FIPS 203–206, HQC-192 & ETSI GS QKD 014 Optical Hybrid Architecture',
    version: 'v3.0 · Target Architecture',
    status: 'ANSSI / BSI / CNSA 2.0 Roadmap',
    standards: ['NIST FIPS 203 (ML-KEM)', 'NIST FIPS 204 (ML-DSA)', 'NIST FIPS 205 (SLH-DSA)', 'NIST IR 8545 (HQC)', 'ETSI GS QKD 014'],
    executiveSummary:
      'Documents the three-wave migration from classical RSA/ECDH to hybrid post-quantum key encapsulation and physics-based QKD optical key distribution with sub-20 ms automated fallback when Quantum Bit Error Rate (QBER) exceeds 11%.',
    sections: [
      {
        heading: '1. BSI CatKDF Triple-Hybrid Key Establishment',
        body: 'Eliminates single-assumption cryptographic risk by combining classical X25519 ECDH, lattice-based ML-KEM-1024 (with code-based HQC-192 backup), and ETSI GS QKD 014 optical keys through a domain-separated KDF.',
        bullets: [
          'Metro dark-fiber DV-QKD/CV-QKD delivers 4.8 Mbps secret key rate under 2.1% nominal QBER.',
          'Long-haul 400–600 km spans utilize untrusted-relay Twin-Field QKD and EuroQCI LEO optical ground stations.',
          'If fiber tampering pushes QBER above 11%, tunnels fail over seamlessly to pure ML-KEM-1024 + X25519 in < 20 ms.',
        ],
      },
      {
        heading: '2. Long-Term Evidence Signing & CBOM Governance',
        body: 'Forensic WORM evidence lockers seal 60-second Merkle roots with stateless hash-based SLH-DSA-SHA2-128s signatures to guarantee 7-year regulatory non-repudiation even under future quantum cryptanalysis.',
        bullets: [
          'Generates CycloneDX 1.6 Cryptographic Bills of Materials (CBOM) across every firewall, HSM, and workload SVID.',
          'Rotates WireGuard and RFC 9370 IKEv2 out-of-band pre-shared keys every 300 seconds via hardware entropy.',
        ],
      },
    ],
    interfaceMatrix: [
      { interfaceName: 'ETSI GS QKD 014 Key Delivery', protocol: 'REST HTTPS mTLS (enc_keys)', authControls: 'SAE Mutual Certs + QBER Monitor', slaTarget: '< 20 ms PQC failover' },
      { interfaceName: 'RFC 9370 IKEv2 / WireGuard PSK', protocol: 'P-384 + ML-KEM-1024 + HQC', authControls: 'ML-DSA-65 Peer Attestation', slaTarget: '300 s key epoch' },
      { interfaceName: 'WORM Merkle Evidence Seal', protocol: 'SLH-DSA-SHA2-128s', authControls: 'Dual-region immutable Object Lock', slaTarget: '60 s batch seal' },
    ],
  },
  {
    id: 'spec_005',
    docNumber: 'SPEC-005',
    category: 'Multi-Tenant HSM & Open-Source Cryptography',
    title: 'Multi-Tenant Cryptographic Key Partitioning, Independent HSM Slot Allocation & Open-Source Security Stack',
    version: 'v1.0 · Ratified',
    status: 'Production Multi-Tenant Standard',
    standards: ['FIPS 140-3 Level 3', 'PKCS#11 v3.0', 'NIST SP 800-88 Rev. 1', 'ISO/IEC 27017', 'Apache-2.0 / BSD-3-Clause'],
    executiveSummary:
      'Establishes strict cryptographic isolation for enterprise tenants by binding each tenant VRF/VNI to a dedicated, non-overlapping hardware HSM slot and independent KEK domain across both Thales Luna HSM-7 and auditable open-source HSM platforms (Nitrokey NetHSM, CrypTech Alpha FPGA, SoftHSMv2).',
    sections: [
      {
        heading: '1. Zero-Collision Hardware Slot Allocation & KEK Isolation',
        body: 'No two enterprise tenants ever share a PKCS#11 slot ID, key-encryption-key (KEK) domain, or mTLS client issuing CA subject. Each tenant allocation is mathematically attested via SHA-256 and chained into the dual SHA-256/SHA-512 server audit ledger.',
        bullets: [
          'Commercial FIPS 140-3 Level 3 tier allocates isolated hardware slots (0x0011+, 0x0021+, 0x0031+) on Thales Luna HSM-7 chassis.',
          'Open-source sovereign tier allocates isolated namespaces/slots (0x0111+, 0x0211+, 0x0311+) on Nitrokey NetHSM, CrypTech Alpha FPGA, and SoftHSMv2.',
          'Per-tenant key rotation and NIST SP 800-88 Rev. 1 slot zeroization execute atomically without disrupting any sibling tenant partition.',
        ],
      },
      {
        heading: '2. Open-Source Sovereign Defense-in-Depth Stack',
        body: 'Eliminates single-vendor black-box lock-in by integrating open-hardware FPGA roots of trust, OpenBSD PF/OpenBGPD/rpki-client perimeter enforcement, Linux eBPF/XDP + Suricata 7 scrubbing, and WireGuard + strongSwan RFC 9370 post-quantum tunnels.',
        bullets: [
          'CrypTech Alpha FPGA provides auditable Verilog avalanche TRNG and ModExp cores under BSD-3-Clause.',
          'Nitrokey NetHSM delivers memory-safe Rust firmware with native multi-tenant namespaces and encrypted backup escrow.',
          'OpenSSL 3.5 pkcs11-provider unifies PKCS#11 v3.0 URIs across production Luna-7 hardware and SoftHSMv2 CI validation pipelines.',
        ],
      },
    ],
    interfaceMatrix: [
      { interfaceName: 'GET /api/hsm/tenants', protocol: 'HTTPS JSON', authControls: 'Sanitized slot occupancy & zero-collision proof', slaTarget: '< 20 ms p95' },
      { interfaceName: 'POST /api/hsm/tenants/allocate', protocol: 'HTTPS JSON -> PKCS#11 v3.0', authControls: 'Strict provider/tier/mech allowlist + SHA-512 audit', slaTarget: '0 slot collisions' },
      { interfaceName: 'POST /api/hsm/tenants/:id/rotate|zeroize', protocol: 'HTTPS JSON -> HSM Slot Ops', authControls: 'Isolated tenant scope + NIST SP 800-88 purge', slaTarget: '0 sibling impact' },
    ],
  },
  {
    id: 'spec_006',
    docNumber: 'SPEC-006',
    category: 'Global Edge Telemetry & Routing Security',
    title: 'Cross-Border Volumetric DDoS Scrubbing & RPKI BGP Route-Leak Containment Architecture',
    version: 'v1.2 · Active',
    status: 'Edge Operations Standard',
    standards: ['RFC 6811 (RPKI-OV)', 'RFC 8210 (RTR)', 'RFC 8955 (BGP FlowSpec)', 'RFC 9234 (BGP OTC)', 'ISO/IEC 27035'],
    executiveSummary:
      'Specifies how AegisCore detects, visualizes, and autonomously mitigates cross-border volumetric DDoS surges and RPKI-invalid BGP route leaks across its 3D Globe and 2D Geo-Heatmap command plane.',
    sections: [
      {
        heading: '1. Real-Time Vector Particle Stream Telemetry',
        body: 'Active cross-border DDoS surges (TCP SYN, DNS/UDP amplification, HTTP/2 Rapid Reset) and BGP prefix hijacks / transit route leaks are projected simultaneously on both the orthographic 3D globe and 2D world map as directional multi-particle streams.',
        bullets: [
          'Crimson solid vector streams encode live cross-border DDoS throughput (Gbps / Mpps) and active scrubbing actions.',
          'Amber dashed vector streams encode BGP route leaks with originating ASN, leaked prefix, and RPKI ROA validation status.',
          'Operators toggle DDoS and BGP leak overlays independently and click any stream to inspect ASN path and mitigation posture.',
        ],
      },
      {
        heading: '2. Autonomous eBPF/XDP & OpenBGPD Containment',
        body: 'Volumetric floods are dropped at the NIC driver ring via native eBPF/XDP before sk_buff allocation while OpenBGPD + rpki-client enforce strict RPKI drop-invalid and RFC 9234 Only-to-Customer (OTC) leak rejection.',
        bullets: [
          'RFC 8955 BGP FlowSpec rules withdraw malicious source flows upstream within 450 ms of anomaly confirmation.',
          'All confirmed hostile source ASNs and prefixes are automatically exported into STIX 2.1 indicator bundles.',
        ],
      },
    ],
    interfaceMatrix: [
      { interfaceName: 'OpenBGPD + rpki-client RTR', protocol: 'RFC 8210 RPKI-to-Router', authControls: 'Cryptographic ROA Origin Validation', slaTarget: '100% INVALID drop' },
      { interfaceName: 'eBPF / XDP Edge Scrubbing', protocol: 'Native XDP_DROP + FlowSpec', authControls: 'Signed eBPF bytecode + rate-limit maps', slaTarget: '84 ns drop latency' },
      { interfaceName: 'Global Geo-Heatmap Stream', protocol: 'SVG + D3 Orthographic/Mercator', authControls: 'Interactive stream inspector & filters', slaTarget: '60 fps particle flow' },
    ],
  },
];

function escapeHtml(text: string): string {
  return text
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function buildDocumentMarkdown(doc: ArchitectureDocumentSpec): string {
  const lines: string[] = [
    `# ${doc.docNumber}: ${doc.title}`,
    '',
    `- **Category**: ${doc.category}`,
    `- **Version**: ${doc.version}`,
    `- **Status**: ${doc.status}`,
    `- **Normative Standards**: ${doc.standards.join(' | ')}`,
    '',
    '## Executive Summary',
    doc.executiveSummary,
    '',
  ];

  for (const sec of doc.sections) {
    lines.push(`## ${sec.heading}`);
    lines.push(sec.body);
    lines.push('');
    for (const b of sec.bullets) {
      lines.push(`- ${b}`);
    }
    lines.push('');
  }

  lines.push('## Interface & SLA Verification Matrix');
  lines.push('| Interface | Protocol | Authentication & Controls | SLA Target |');
  lines.push('| --- | --- | --- | --- |');
  for (const row of doc.interfaceMatrix) {
    lines.push(`| ${row.interfaceName} | ${row.protocol} | ${row.authControls} | ${row.slaTarget} |`);
  }
  return lines.join('\n');
}

function buildDocumentHtml(doc: ArchitectureDocumentSpec): string {
  const sectionsHtml = doc.sections
    .map(
      (s) => `
      <section style="margin-top:20px;">
        <h2 style="font-size:16px;color:#0f172a;border-bottom:1px solid #cbd5e1;padding-bottom:6px;">${escapeHtml(s.heading)}</h2>
        <p style="font-size:13px;line-height:1.6;color:#334155;">${escapeHtml(s.body)}</p>
        <ul style="font-size:13px;line-height:1.6;color:#1e293b;">
          ${s.bullets.map((b) => `<li>${escapeHtml(b)}</li>`).join('')}
        </ul>
      </section>`
    )
    .join('');

  const rowsHtml = doc.interfaceMatrix
    .map(
      (r) => `<tr>
        <td style="padding:8px;border:1px solid #cbd5e1;font-weight:600;">${escapeHtml(r.interfaceName)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;">${escapeHtml(r.protocol)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;">${escapeHtml(r.authControls)}</td>
        <td style="padding:8px;border:1px solid #cbd5e1;font-family:monospace;">${escapeHtml(r.slaTarget)}</td>
      </tr>`
    )
    .join('');

  return `<!doctype html>
<html lang="en">
<head>
  <meta charset="utf-8" />
  <title>${escapeHtml(doc.docNumber)} — ${escapeHtml(doc.title)}</title>
</head>
<body style="font-family:system-ui,-apple-system,sans-serif;max-width:920px;margin:32px auto;padding:0 24px;color:#0f172a;">
  <div style="font-family:monospace;font-size:12px;color:#0284c7;">AegisCore Architecture Dossier · ${escapeHtml(doc.docNumber)} · ${escapeHtml(doc.version)}</div>
  <h1 style="font-size:24px;margin:8px 0 4px;">${escapeHtml(doc.title)}</h1>
  <div style="font-size:12px;color:#475569;margin-bottom:18px;">${escapeHtml(doc.category)} · ${escapeHtml(doc.standards.join(' · '))}</div>
  <p style="font-size:14px;line-height:1.65;background:#f8fafc;border:1px solid #e2e8f0;padding:14px;border-radius:8px;">${escapeHtml(doc.executiveSummary)}</p>
  ${sectionsHtml}
  <h2 style="font-size:16px;margin-top:24px;border-bottom:1px solid #cbd5e1;padding-bottom:6px;">Interface &amp; SLA Verification Matrix</h2>
  <table style="width:100%;border-collapse:collapse;font-size:12px;margin-top:10px;">
    <thead>
      <tr style="background:#f1f5f9;">
        <th style="text-align:left;padding:8px;border:1px solid #cbd5e1;">Interface</th>
        <th style="text-align:left;padding:8px;border:1px solid #cbd5e1;">Protocol</th>
        <th style="text-align:left;padding:8px;border:1px solid #cbd5e1;">Authentication &amp; Controls</th>
        <th style="text-align:left;padding:8px;border:1px solid #cbd5e1;">SLA Target</th>
      </tr>
    </thead>
    <tbody>${rowsHtml}</tbody>
  </table>
</body>
</html>`;
}

export const ArchitectureGraphicsAndDocsStudio: React.FC = () => {
  const [activePlateId, setActivePlateId] = useState<PlateId>('stix_taxii_mesh');
  const [viewMediaMode, setViewMediaMode] = useState<'svg' | 'gif'>('svg');
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>(null);
  const [gifPreviewUrl, setGifPreviewUrl] = useState<string | null>(null);
  const [gifSizeKb, setGifSizeKb] = useState<number>(0);
  const [isRenderingGif, setIsRenderingGif] = useState<boolean>(false);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const [activeDocId, setActiveDocId] = useState<DocId>('adr_001');
  const [docSearch, setDocSearch] = useState<string>('');
  const [copiedMd, setCopiedMd] = useState<boolean>(false);

  const svgRef = useRef<SVGSVGElement | null>(null);

  const activePlate = useMemo(
    () => ARCHITECTURE_PLATES.find((p) => p.id === activePlateId) || ARCHITECTURE_PLATES[0],
    [activePlateId]
  );

  const activeDoc = useMemo(
    () => ARCHITECTURE_DOCS.find((d) => d.id === activeDocId) || ARCHITECTURE_DOCS[0],
    [activeDocId]
  );

  const filteredDocs = useMemo(() => {
    const q = docSearch.trim().toLowerCase();
    if (!q) return ARCHITECTURE_DOCS;
    return ARCHITECTURE_DOCS.filter(
      (d) =>
        d.docNumber.toLowerCase().includes(q) ||
        d.title.toLowerCase().includes(q) ||
        d.category.toLowerCase().includes(q) ||
        d.executiveSummary.toLowerCase().includes(q) ||
        d.standards.some((s) => s.toLowerCase().includes(q))
    );
  }, [docSearch]);

  const nodeById = useMemo(() => {
    const map = new Map<string, PlateNodeSpec>();
    activePlate.nodes.forEach((n) => map.set(n.id, n));
    return map;
  }, [activePlate]);

  const flashNotice = useCallback((msg: string) => {
    setStatusNotice(msg);
    window.setTimeout(() => setStatusNotice(null), 3800);
  }, []);

  // Render genuine animated GIF89a frames onto offscreen canvas for the active plate
  const renderPlateGifBlob = useCallback((plate: ArchitecturePlateSpec): Blob => {
    const width = 680;
    const height = 270;
    const scaleX = width / 1020;
    const scaleY = height / 300;
    const canvas = document.createElement('canvas');
    canvas.width = width;
    canvas.height = height;
    const ctx = canvas.getContext('2d')!;
    const frames: ImageData[] = [];
    const totalFrames = 14;
    const nMap = new Map(plate.nodes.map((n) => [n.id, n]));

    for (let f = 0; f < totalFrames; f++) {
      const t = f / totalFrames;
      ctx.fillStyle = '#020617';
      ctx.fillRect(0, 0, width, height);

      // Subtle architectural grid
      ctx.strokeStyle = '#0f172a';
      ctx.lineWidth = 1;
      for (let gx = 0; gx < width; gx += 34) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
        ctx.stroke();
      }
      for (let gy = 0; gy < height; gy += 34) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
        ctx.stroke();
      }

      // Top title ribbon
      ctx.fillStyle = '#0f172a';
      ctx.fillRect(0, 0, width, 28);
      ctx.fillStyle = '#22d3ee';
      ctx.font = 'bold 11px monospace';
      ctx.fillText(`${plate.code} · ${plate.title.slice(0, 62)}`, 12, 18);
      ctx.fillStyle = '#94a3b8';
      ctx.font = '10px monospace';
      ctx.fillText(`GIF89a F${String(f + 1).padStart(2, '0')}/${totalFrames}`, width - 102, 18);

      // Edges + animated traveling packets
      plate.edges.forEach((edge, eIdx) => {
        const src = nMap.get(edge.from);
        const dst = nMap.get(edge.to);
        if (!src || !dst) return;
        const x1 = (src.x + src.w) * scaleX;
        const y1 = (src.y + src.h / 2) * scaleY + 12;
        const x2 = dst.x * scaleX;
        const y2 = (dst.y + dst.h / 2) * scaleY + 12;

        ctx.strokeStyle = edge.color;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.moveTo(x1, y1);
        ctx.lineTo(x2, y2);
        ctx.stroke();

        // Traveling telemetry pulse dot along edge
        const phase = (t + eIdx * 0.19) % 1;
        const px = x1 + (x2 - x1) * phase;
        const py = y1 + (y2 - y1) * phase;
        ctx.fillStyle = '#ffffff';
        ctx.beginPath();
        ctx.arc(px, py, 3.2, 0, Math.PI * 2);
        ctx.fill();
        ctx.fillStyle = edge.color;
        ctx.beginPath();
        ctx.arc(px, py, 5.2, 0, Math.PI * 2);
        ctx.globalAlpha = 0.35;
        ctx.fill();
        ctx.globalAlpha = 1;
      });

      // Nodes
      plate.nodes.forEach((node) => {
        const nx = node.x * scaleX;
        const ny = node.y * scaleY + 12;
        const nw = node.w * scaleX;
        const nh = node.h * scaleY;

        ctx.fillStyle = '#0f172a';
        ctx.fillRect(nx, ny, nw, nh);
        ctx.strokeStyle = node.accent;
        ctx.lineWidth = 1.4;
        ctx.strokeRect(nx, ny, nw, nh);

        ctx.fillStyle = node.accent;
        ctx.font = 'bold 8px monospace';
        ctx.fillText(node.tier, nx + 6, ny + 12);

        ctx.fillStyle = '#f1f5f9';
        ctx.font = 'bold 9.5px sans-serif';
        ctx.fillText(node.label.slice(0, 26), nx + 6, ny + 26);

        ctx.fillStyle = '#94a3b8';
        ctx.font = '8px monospace';
        ctx.fillText(node.sublabel.slice(0, 28), nx + 6, ny + 40);
      });

      // Footer standards strip
      ctx.fillStyle = '#64748b';
      ctx.font = '9px monospace';
      ctx.fillText(plate.standards.slice(0, 92), 12, height - 8);

      frames.push(ctx.getImageData(0, 0, width, height));
    }

    return encodeAnimatedGif(frames, 12);
  }, []);

  // Re-render live GIF preview whenever user switches to GIF mode or changes plate while in GIF mode
  useEffect(() => {
    if (viewMediaMode !== 'gif') return;
    setIsRenderingGif(true);
    const blob = renderPlateGifBlob(activePlate);
    const url = URL.createObjectURL(blob);
    setGifPreviewUrl(url);
    setGifSizeKb(Math.max(1, Math.round(blob.size / 1024)));
    setIsRenderingGif(false);
    return () => {
      URL.revokeObjectURL(url);
    };
  }, [activePlate, renderPlateGifBlob, viewMediaMode]);

  const handleDownloadPlateSvg = () => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const cloned = svgEl.cloneNode(true) as SVGSVGElement;
    cloned.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    const serialized = new XMLSerializer().serializeToString(cloned);
    const blob = new Blob([serialized], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-${activePlate.id}-${new Date().toISOString().slice(0, 10)}.svg`;
    a.click();
    URL.revokeObjectURL(url);
    flashNotice(`Downloaded ${activePlate.code} vector graphic (.svg).`);
  };

  const handleDownloadPlateGif = () => {
    setIsRenderingGif(true);
    try {
      const blob = renderPlateGifBlob(activePlate);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-${activePlate.id}-animated-${new Date().toISOString().slice(0, 10)}.gif`;
      a.click();
      URL.revokeObjectURL(url);
      flashNotice(`Encoded & downloaded ${activePlate.code} animated GIF89a (${Math.round(blob.size / 1024)} KB).`);
    } finally {
      setIsRenderingGif(false);
    }
  };

  const handleDownloadDocMarkdown = () => {
    const md = buildDocumentMarkdown(activeDoc);
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-${activeDoc.docNumber}-${new Date().toISOString().slice(0, 10)}.md`;
    a.click();
    URL.revokeObjectURL(url);
    flashNotice(`Downloaded ${activeDoc.docNumber} Markdown specification (.md).`);
  };

  const handleDownloadDocHtml = () => {
    const html = buildDocumentHtml(activeDoc);
    const blob = new Blob([html], { type: 'text/html;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-${activeDoc.docNumber}-Dossier-${new Date().toISOString().slice(0, 10)}.html`;
    a.click();
    URL.revokeObjectURL(url);
    flashNotice(`Downloaded ${activeDoc.docNumber} print-ready HTML dossier (.html).`);
  };

  const inspectedNode = selectedNodeId ? nodeById.get(selectedNodeId) : activePlate.nodes[0];

  return (
    <section
      data-testid="architecture-graphics-docs-studio"
      className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden space-y-0"
    >
      {/* Studio Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400">
            <Layers className="w-3.5 h-3.5 shrink-0" />
            <span>Vector SVG Plates · Animated GIF89a Studio · Architecture Decision Records</span>
          </div>
          <h2 className="text-base font-bold text-slate-100 mt-1">
            Architecture Graphics Studio (SVG &amp; GIF89a) &amp; Engineering Documentation Library
          </h2>
          <p className="text-xs text-slate-400 mt-0.5">
            Interactive animated vector blueprints with real browser-side GIF89a binary rendering alongside downloadable ADRs, Interface Control Documents, and operational runbooks.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex items-center rounded-lg border border-slate-800 bg-slate-900 p-0.5 text-xs font-mono">
            <button
              type="button"
              onClick={() => setViewMediaMode('svg')}
              className={`px-3 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                viewMediaMode === 'svg'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Interactive SVG
            </button>
            <button
              type="button"
              data-testid="preview-plate-gif-mode-btn"
              onClick={() => setViewMediaMode('gif')}
              className={`px-3 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap inline-flex items-center gap-1 ${
                viewMediaMode === 'gif'
                  ? 'bg-slate-800 text-indigo-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Play className="w-3 h-3" />
              <span>Animated GIF89a</span>
            </button>
          </div>

          <button
            type="button"
            onClick={handleDownloadPlateSvg}
            className="px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export SVG</span>
          </button>

          <button
            type="button"
            disabled={isRenderingGif}
            onClick={handleDownloadPlateGif}
            className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 text-slate-950 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Film className="w-3.5 h-3.5" />
            <span>{isRenderingGif ? 'Encoding GIF…' : 'Export GIF89a'}</span>
          </button>
        </div>
      </div>

      {statusNotice && (
        <div className="mx-5 mt-3 rounded-lg border border-emerald-800/80 bg-emerald-950/40 px-3 py-2 text-xs font-mono text-emerald-300">
          {statusNotice}
        </div>
      )}

      {/* Plate Selector Tabs */}
      <div className="px-5 py-3 border-b border-slate-800 bg-slate-900/40 flex flex-wrap items-center gap-2">
        {ARCHITECTURE_PLATES.map((plate) => {
          const active = plate.id === activePlate.id;
          return (
            <button
              key={plate.id}
              type="button"
              onClick={() => {
                setActivePlateId(plate.id);
                setSelectedNodeId(null);
              }}
              className={`px-3 py-1.5 rounded-lg border text-xs font-mono transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                active
                  ? 'border-cyan-600/80 bg-cyan-950/60 text-cyan-200 font-semibold'
                  : 'border-slate-800 bg-slate-950 text-slate-400 hover:text-slate-200 hover:border-slate-700'
              }`}
            >
              {plate.code} · {plate.title.split(' ').slice(0, 3).join(' ')}
            </button>
          );
        })}
      </div>

      {/* Main Graphics Viewport (Vector SVG or Rendered GIF89a Playback) */}
      <div className="px-5 py-4 border-b border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-slate-100">{activePlate.title}</h3>
            <p className="text-xs text-slate-400 mt-0.5">{activePlate.subtitle}</p>
          </div>
          <div className="text-[11px] font-mono text-slate-500">{activePlate.standards}</div>
        </div>

        {viewMediaMode === 'svg' ? (
          <div className="w-full overflow-x-auto rounded-lg border border-slate-800 bg-slate-950 p-2">
            <svg
              ref={svgRef}
              viewBox="0 0 1020 300"
              className="w-full min-w-[720px] h-auto"
              role="img"
              aria-label={activePlate.title}
            >
              <defs>
                <pattern id="aegis-arch-grid" width="32" height="32" patternUnits="userSpaceOnUse">
                  <path d="M 32 0 L 0 0 0 32" fill="none" stroke="rgba(148,163,184,0.07)" strokeWidth="1" />
                </pattern>
                <marker id="aegis-arrow-cyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 8 5 L 0 9 z" fill="#38bdf8" />
                </marker>
              </defs>

              <rect width="1020" height="300" fill="#020617" />
              <rect width="1020" height="300" fill="url(#aegis-arch-grid)" />

              {/* Edges with native SVG SMIL animated flow packets */}
              {activePlate.edges.map((edge, idx) => {
                const src = nodeById.get(edge.from);
                const dst = nodeById.get(edge.to);
                if (!src || !dst) return null;
                const x1 = src.x + src.w;
                const y1 = src.y + src.h / 2;
                const x2 = dst.x;
                const y2 = dst.y + dst.h / 2;
                const midX = (x1 + x2) / 2;
                const pathD = `M ${x1} ${y1} C ${midX} ${y1}, ${midX} ${y2}, ${x2} ${y2}`;
                const pathId = `edge-path-${activePlate.id}-${idx}`;
                return (
                  <g key={pathId}>
                    <path
                      id={pathId}
                      d={pathD}
                      fill="none"
                      stroke={edge.color}
                      strokeWidth="1.8"
                      strokeOpacity="0.65"
                      markerEnd="url(#aegis-arrow-cyan)"
                    />
                    <circle r="3.6" fill="#f8fafc">
                      <animateMotion dur={`${2.4 + (idx % 3) * 0.5}s`} repeatCount="indefinite" path={pathD} />
                    </circle>
                    <circle r="6.5" fill={edge.color} opacity="0.28">
                      <animateMotion dur={`${2.4 + (idx % 3) * 0.5}s`} repeatCount="indefinite" path={pathD} />
                    </circle>
                    <rect
                      x={midX - 42}
                      y={(y1 + y2) / 2 - 11}
                      width="84"
                      height="16"
                      rx="3"
                      fill="#020617"
                      stroke="rgba(51,65,85,0.85)"
                      strokeWidth="0.8"
                    />
                    <text
                      x={midX}
                      y={(y1 + y2) / 2}
                      textAnchor="middle"
                      fill="#cbd5e1"
                      fontSize="9"
                      fontFamily="monospace"
                    >
                      {edge.label}
                    </text>
                  </g>
                );
              })}

              {/* Nodes */}
              {activePlate.nodes.map((node) => {
                const isSelected = inspectedNode?.id === node.id;
                return (
                  <g
                    key={node.id}
                    onClick={() => setSelectedNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={node.x}
                      y={node.y}
                      width={node.w}
                      height={node.h}
                      rx="8"
                      fill={isSelected ? '#0f172a' : '#0b1220'}
                      stroke={node.accent}
                      strokeWidth={isSelected ? '2' : '1.2'}
                    />
                    <text
                      x={node.x + 12}
                      y={node.y + 18}
                      fill={node.accent}
                      fontSize="9.5"
                      fontFamily="monospace"
                      fontWeight="700"
                    >
                      {node.tier}
                    </text>
                    <text
                      x={node.x + 12}
                      y={node.y + 38}
                      fill="#f1f5f9"
                      fontSize="11.5"
                      fontFamily="sans-serif"
                      fontWeight="600"
                    >
                      {node.label}
                    </text>
                    <text
                      x={node.x + 12}
                      y={node.y + 56}
                      fill="#94a3b8"
                      fontSize="9.5"
                      fontFamily="monospace"
                    >
                      {node.sublabel}
                    </text>
                  </g>
                );
              })}

              <text x="16" y="286" fill="#64748b" fontSize="10" fontFamily="monospace">
                {activePlate.code} · {activePlate.caption}
              </text>
            </svg>
          </div>
        ) : (
          <div className="rounded-lg border border-slate-800 bg-slate-950 p-4 flex flex-col items-center gap-3">
            {gifPreviewUrl ? (
              <img
                src={gifPreviewUrl}
                alt={`Animated GIF89a rendering of ${activePlate.title}`}
                referrerPolicy="no-referrer"
                className="w-full max-w-3xl rounded-md border border-slate-800"
              />
            ) : (
              <div className="py-12 text-xs font-mono text-slate-400">
                Encoding 14-frame GIF89a animation…
              </div>
            )}
            <div className="text-[11px] font-mono text-slate-400 tabular-nums">
              Live browser-encoded GIF89a · 14 frames · 680×270 px · {gifSizeKb} KB · Infinite loop
            </div>
          </div>
        )}

        {/* Selected Node Detail Strip */}
        {inspectedNode && (
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-300 bg-slate-900/50 border border-slate-800 rounded-lg px-3.5 py-2">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold" style={{ color: inspectedNode.accent }}>
                {inspectedNode.tier}
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-slate-100 font-sans font-semibold">{inspectedNode.label}</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="text-slate-400">{inspectedNode.sublabel}</span>
            </div>
            <span className="text-[11px] text-slate-500">Click any architecture node to inspect</span>
          </div>
        )}
      </div>

      {/* Engineering Architecture Documentation Library */}
      <div className="px-5 py-4 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-cyan-400 shrink-0" />
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Enterprise Architecture Documents (ADRs, ICDs &amp; Technical Specifications)
              </h3>
              <p className="text-xs text-slate-400">
                Normative engineering records aligned with RFC, IEEE, ISO, NIST, and OASIS standards — exportable as Markdown or print-ready HTML dossiers.
              </p>
            </div>
          </div>

          <div className="relative w-full md:w-64">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={docSearch}
              onChange={(e) => setDocSearch(e.target.value)}
              placeholder="Filter docs, RFCs, ISO, NIST..."
              aria-label="Filter architecture documentation library"
              className="w-full rounded-lg border border-slate-800 bg-slate-900 pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          {/* Left Document Catalog */}
          <div className="lg:col-span-4 border border-slate-800 rounded-lg divide-y divide-slate-800 bg-slate-900/40 overflow-hidden">
            {filteredDocs.map((doc) => {
              const isSelected = doc.id === activeDoc.id;
              return (
                <button
                  key={doc.id}
                  type="button"
                  onClick={() => setActiveDocId(doc.id)}
                  className={`w-full text-left px-3.5 py-3 transition-colors cursor-pointer ${
                    isSelected ? 'bg-slate-800/80' : 'hover:bg-slate-900/70'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                    <span className={isSelected ? 'text-cyan-300 font-semibold' : 'text-slate-400'}>
                      {doc.docNumber}
                    </span>
                    <span className="text-slate-500">{doc.version}</span>
                  </div>
                  <div className="text-xs font-semibold text-slate-100 mt-1 leading-snug">
                    {doc.title}
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1 truncate">
                    {doc.category}
                  </div>
                </button>
              );
            })}
            {filteredDocs.length === 0 && (
              <div className="p-4 text-xs text-slate-400 text-center">
                No architecture documents match &ldquo;{docSearch}&rdquo;.
              </div>
            )}
          </div>

          {/* Right Document Reader */}
          <div className="lg:col-span-8 border border-slate-800 rounded-lg bg-slate-900/35 p-4 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-3 border-b border-slate-800 pb-3">
              <div>
                <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-cyan-300">
                  <span>{activeDoc.docNumber}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-emerald-400">{activeDoc.status}</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-slate-400">{activeDoc.version}</span>
                </div>
                <h4 className="text-sm font-bold text-slate-100 mt-1">{activeDoc.title}</h4>
                <div className="text-[11px] font-mono text-slate-400 mt-1">
                  {activeDoc.standards.join(' · ')}
                </div>
              </div>

              <div className="flex flex-wrap items-center gap-1.5 shrink-0">
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard?.writeText(buildDocumentMarkdown(activeDoc));
                    setCopiedMd(true);
                    setTimeout(() => setCopiedMd(false), 1800);
                  }}
                  className="px-2.5 py-1.5 rounded-md border border-slate-700 bg-slate-950 hover:bg-slate-800 text-slate-200 text-[11px] font-mono inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  {copiedMd ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedMd ? 'Copied MD' : 'Copy MD'}</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadDocMarkdown}
                  className="px-2.5 py-1.5 rounded-md border border-slate-700 bg-slate-950 hover:bg-slate-800 text-slate-200 text-[11px] font-mono inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  <FileCode2 className="w-3 h-3 text-cyan-400" />
                  <span>.md</span>
                </button>
                <button
                  type="button"
                  onClick={handleDownloadDocHtml}
                  className="px-2.5 py-1.5 rounded-md border border-cyan-700/80 bg-cyan-950/60 hover:bg-cyan-900/70 text-cyan-200 text-[11px] font-mono inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                >
                  <FileText className="w-3 h-3 text-cyan-300" />
                  <span>HTML Dossier</span>
                </button>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed">
              {activeDoc.executiveSummary}
            </p>

            <div className="space-y-3">
              {activeDoc.sections.map((sec) => (
                <div key={sec.heading} className="space-y-1.5">
                  <h5 className="text-xs font-semibold text-slate-100">{sec.heading}</h5>
                  <p className="text-xs text-slate-400 leading-relaxed">{sec.body}</p>
                  <ul className="space-y-1 text-xs text-slate-300 pl-4 list-disc">
                    {sec.bullets.map((b, i) => (
                      <li key={i}>{b}</li>
                    ))}
                  </ul>
                </div>
              ))}
            </div>

            <div className="space-y-2 pt-2 border-t border-slate-800">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>Interface Control &amp; SLA Verification Matrix</span>
              </div>
              <div className="overflow-x-auto border border-slate-800 rounded-lg">
                <table className="w-full text-left border-collapse text-[11px] font-mono">
                  <thead>
                    <tr className="bg-slate-950 border-b border-slate-800 text-slate-400">
                      <th className="py-2 px-3">Interface</th>
                      <th className="py-2 px-3">Protocol</th>
                      <th className="py-2 px-3">Controls</th>
                      <th className="py-2 px-3 text-right">Target SLA</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-slate-800/80">
                    {activeDoc.interfaceMatrix.map((row) => (
                      <tr key={row.interfaceName}>
                        <td className="py-2 px-3 text-slate-100 font-semibold">{row.interfaceName}</td>
                        <td className="py-2 px-3 text-cyan-300">{row.protocol}</td>
                        <td className="py-2 px-3 text-slate-300 font-sans">{row.authControls}</td>
                        <td className="py-2 px-3 text-right text-emerald-400 tabular-nums whitespace-nowrap">
                          {row.slaTarget}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};

export default ArchitectureGraphicsAndDocsStudio;
