import React, { useMemo, useRef, useState } from 'react';
import {
  CheckCircle2,
  Cpu,
  Database,
  Download,
  FileJson,
  FileText,
  GitBranch,
  KeyRound,
  Layers,
  Lock,
  Network,
  Search,
  Server,
  ShieldCheck,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { EdrSensor, FirewallNode } from '../types/security';

type DesignViewMode = 'hld' | 'lld' | 'traceability';
type LldSectionTab = 'network_overlay' | 'daemons_kernel' | 'crypto_sequences' | 'siem_warranty';

interface HldTierSpec {
  id: string;
  code: string;
  title: string;
  zone: string;
  summary: string;
  components: string[];
  trustBoundary: string;
  slaTarget: string;
  compliance: string[];
  y: number;
  accent: string;
}

const HLD_TIERS: HldTierSpec[] = [
  {
    id: 'tier-1-ingress',
    code: 'HLD-T1',
    title: 'External Ingress, Anycast BGP & Global CTI Perimeter',
    zone: 'Untrusted WAN / Internet DFZ (RFC 6811 RPKI)',
    summary:
      'Dual-homed 100GbE Anycast BGP/ECMP edge routers with 150ms BFD peer withdrawal, RPKI ROA validation, automated ASN/carrier origin lookup, and volumetric XDP scrubbing.',
    components: [
      'Dual Spine FRR/OpenBGPD Routers (AS65100)',
      'RPKI rpki-client RTR Validator (15m sync)',
      'Automated ASN & Upstream Carrier Telemetry Engine',
      '100GbE SmartNIC TCAM Pre-Filter (28 ns)',
    ],
    trustBoundary: 'WAN Edge -> DMZ Perimeter (Strict GTSM TTL=255 + TCP-AO BGP Auth)',
    slaTarget: '200 Gbps aggregate · 450 ms BFD drain · 99.995% edge uptime',
    compliance: ['NIS2 Art. 21(2)(c)', 'DORA Art. 11', 'RFC 6811 / 8205'],
    y: 26,
    accent: '#f43f5e',
  },
  {
    id: 'tier-2-enforcement',
    code: 'HLD-T2',
    title: 'Multi-OS Firewall HA & Multi-Tenant Overlay Fabric',
    zone: 'Enforcing Data Plane (VXLAN · GENEVE · BGP EVPN · SRv6 · eBPF)',
    summary:
      'Active-Active / CARP HA policy enforcement uniting OpenBSD PF, FreeBSD IPFW/VNET, Linux eBPF/XDP, and VMware NSX-T 4.2 across EVPN-VXLAN, GENEVE TLV, and SRv6 uSID overlays.',
    components: [
      'OpenBSD 7.5+ pf(4) CARP + pfsync(4) Cluster',
      'Debian 12 eBPF/XDP 1M-LRU Drop Ring (42 Mpps)',
      'FreeBSD 14.1 VNET Jails + Capsicum(4)',
      'VMware NSX-T 4.2 DFW + BGP EVPN Type-5 / GENEVE TLV',
    ],
    trustBoundary: 'Perimeter DMZ -> Tenant Micro-Segments / Purdue OT Level 3.5 Diode',
    slaTarget: '84 ns XDP drop · < 1.2s CARP failover · 0.27 W/Gbps',
    compliance: ['ANSSI RéCyF', 'LPM OIV', 'IEC 62443-3-3', 'PCI-DSS v4.0.1'],
    y: 112,
    accent: '#38bdf8',
  },
  {
    id: 'tier-3-control',
    code: 'HLD-T3',
    title: 'Zero-Trust IAM/PAM, PQC Control Plane & HSM Custody',
    zone: 'Sovereign Control Quorum (FIPS 140-3 L3 + NIST FIPS 203–205)',
    summary:
      '3-node Raft Policy Decision Point (OPA/Rego), 4-tier Post-Quantum PKI backed by Thales Luna Network HSM 7 HA, SPIFFE/SPIRE workload SVIDs, and 2-of-3 Break-Glass PAM.',
    components: [
      'qg-pdp 3-Node Raft Quorum (85K decisions/sec)',
      'qg-pki + Dual Thales Luna Network HSM 7 (PKCS#11 v3.0)',
      'qg-psk OOB ML-KEM-1024 WireGuard Rotator (300s)',
      'IdP SCIM/OIDC Federation + JIT PAM Session Vault',
    ],
    trustBoundary: 'Control Plane -> Data Plane (mTLS ML-DSA-65 + 1h X.509 SVIDs)',
    slaTarget: '1.8 ms policy eval · 0.18 ms HSM sign · 180s PEP cache survival',
    compliance: ['NIST FIPS 203/204/205', 'ANSSI Phase 2 PQC', 'NIST SP 800-207'],
    y: 198,
    accent: '#a855f7',
  },
  {
    id: 'tier-4-mediation',
    code: 'HLD-T4',
    title: 'Warranty-Safe Legacy Bridge, SOAR & SIEM Mediation Bus',
    zone: 'Zero-Void Telemetry & Autonomous Containment Fabric',
    summary:
      'Unifies brownfield OEM-warranted appliances (Cisco, Fortinet, Juniper, IBM z/OS, OT PLCs) via passive TAP/Syslog-TLS/Data-Diode with next-gen OTLP/eBPF into SHA-256 SIEM exports.',
    components: [
      'Zero-Void Legacy Collector (Syslog-TLS / IPFIX / SNMPv3 / Optical TAP)',
      'ARTEX Defensive Control Correlation & SOAR Engine',
      'SIEM JSON Compliance Exporter (ECS 8.11 · Splunk HEC · Sentinel · QRadar)',
      'Out-of-Band EDL & BGP RTBH / EVPN RT-5 Broker',
    ],
    trustBoundary: 'Legacy OEM Zone -> SOC Analytics (Read-Only / Unidirectional Diode)',
    slaTarget: '0 OEM kernel modifications · < 15s EDL/BGP rollback SLA',
    compliance: ['NIS2 24h/72h CSIRT', 'DORA Art. 17', 'ISO 27001 A.8.15'],
    y: 284,
    accent: '#10b981',
  },
  {
    id: 'tier-5-persistence',
    code: 'HLD-T5',
    title: 'Dual Persistence, GraphQL API & WORM Evidence Locker',
    zone: 'ACID Forensic Ledger & Multi-Device SOC State',
    summary:
      'Firebase Firestore with Eight-Pillar security rules for real-time operator presence paired with PostgreSQL 16 + Drizzle ORM, GraphQL API, and SLH-DSA Merkle WORM audit storage.',
    components: [
      'Firebase Firestore + Google OAuth (Eight-Pillar Rules)',
      'PostgreSQL 16 + Drizzle ORM ACID Forensic Ledger',
      'Unified Express API + /api/graphql SDL Endpoint',
      'qg-audit SLH-DSA-SHA2-128s WORM Merkle Evidence Locker',
    ],
    trustBoundary: 'Application Tier -> Encrypted Storage (TLS 1.3 + KEK HSM Wrapping)',
    slaTarget: '250K signed events/sec · 72h NVMe outage buffer · 7-yr WORM',
    compliance: ['DORA Art. 25', 'CERT-In 180d', 'GDPR Sovereign EU'],
    y: 370,
    accent: '#f59e0b',
  },
];

const LLD_NETWORK_MATRIX = [
  {
    segment: 'Anycast BGP Underlay',
    vlanOrVni: 'VLAN 100–102 / AS65100',
    cidrOrPrefix: '10.250.0.0/24 · fc00:aeg0::/48',
    protocolPort: 'TCP/179 (TCP-AO) · UDP/3784 (BFD 150ms)',
    crypto: 'RPKI RTR TLS (TCP/8283) · GTSM TTL=255',
    failSafe: '3 missed BFD frames (450ms) withdraws ECMP VIP',
  },
  {
    segment: 'CARP + pfsync HA Link',
    vlanOrVni: 'VLAN 4090 (Dedicated Sync)',
    cidrOrPrefix: '172.31.254.0/29 (Point-to-Point)',
    protocolPort: 'IP Proto 112 (CARP) · IP Proto 240 (pfsync)',
    crypto: 'IPsec ESP AES-256-GCM transport between HA peers',
    failSafe: 'Hot-Standby promotes in < 1.2s with full state table',
  },
  {
    segment: 'Multi-Tenant EVPN-VXLAN',
    vlanOrVni: 'L3 VNI 10440 · L2 VNIs 20001–20400',
    cidrOrPrefix: '10.40.0.0/16 · RT 65100:10440',
    protocolPort: 'UDP/4789 (VXLAN) · MP-BGP EVPN RT-2/RT-5',
    crypto: 'IEEE 802.1AE MACsec (AES-256-GCM-XPN) on leaf uplinks',
    failSafe: 'EVPN RT-5 prefix withdraw isolates compromised tenant VRF',
  },
  {
    segment: 'GENEVE Security Overlay',
    vlanOrVni: 'VNI 0x28c8 · TLV Class 0x0108',
    cidrOrPrefix: '10.44.0.0/16 (NSX-T / OVN TEP Pool)',
    protocolPort: 'UDP/6081 (GENEVE Option-TLV Type 0x81 C=1)',
    crypto: 'NSX Federation TLS 1.3 + TPM 2.0 host attestation',
    failSafe: 'Fail-closed drop on unrecognized Critical (C=1) TLV (RFC 8926 §3.5)',
  },
  {
    segment: 'SRv6 uSID Next-Gen Fabric',
    vlanOrVni: 'uSID Block fc00:aeg1::/32',
    cidrOrPrefix: 'fc00:aeg1:0100::/48 (End.DT4 / Drop-SID)',
    protocolPort: 'IPv6 Next-Header 43 (SRH RFC 8754 / 8986)',
    crypto: 'WireGuard OOB ML-KEM-1024 PSK (UDP/51820, 300s)',
    failSafe: 'Atomic route swap to Drop-SID vrftable 999 in < 50ms',
  },
  {
    segment: 'Control Quorum & HSM Bus',
    vlanOrVni: 'VLAN 200 (Management Enclave)',
    cidrOrPrefix: '10.200.10.0/24',
    protocolPort: 'TCP/443 (PQC TLS) · TCP/1792 (NTLS HSM) · TCP/4222 (NATS)',
    crypto: 'X25519MLKEM768 + ML-DSA-65 mTLS · PKCS#11 v3.0',
    failSafe: '180s local PEP policy cache survives Raft leader election',
  },
  {
    segment: 'Legacy OEM & OT Mediation',
    vlanOrVni: 'VLAN 350 (Purdue L3.5 DMZ)',
    cidrOrPrefix: '10.35.0.0/24 (Unidirectional Diode)',
    protocolPort: 'TCP/6514 (Syslog-TLS) · UDP/4739 (IPFIX) · UDP/161 (SNMPv3)',
    crypto: 'TLS 1.3 Mutual Auth + SNMPv3 AuthPriv (SHA-256/AES-128)',
    failSafe: 'Optical TAP & diode guarantee zero write-back to OEM/PLC assets',
  },
  {
    segment: 'SIEM & Persistence Tier',
    vlanOrVni: 'VLAN 210 (SOC Data Lake)',
    cidrOrPrefix: '10.210.0.0/24',
    protocolPort: 'TCP/9200 (Elastic) · TCP/8088 (Splunk HEC) · TCP/5432 (PG16)',
    crypto: 'TLS 1.3 + SHA-256 JSON Payload Seal + SLH-DSA Merkle Anchor',
    failSafe: '72h encrypted NVMe ring buffer replays logs on SIEM outage',
  },
];

const LLD_DAEMON_SPECS = [
  {
    component: 'qg-pep (Edge Enforcement)',
    runtime: 'OpenBSD 7.5+ (pledge/unveil) & Linux 6.8+ (eBPF/XDP)',
    interfaceApi: 'Netlink BPF Map API · pfctl anchor /dev/pf · OpenSSL 3.3 OQS',
    memoryBudget: '1M LRU flow entries (~192 MB pinned BPF map)',
    latencyBudget: '84 ns XDP_DROP · 0.42 ms X25519MLKEM768 handshake',
    concurrency: 'Per-CPU lockless XDP rings + RSS queue affinity',
  },
  {
    component: 'qg-pdp (Policy & Risk Engine)',
    runtime: 'Go / Rust 3-Node Raft Cluster · OPA/Rego WASM',
    interfaceApi: 'gRPC mTLS /v1/evaluate · SPIFFE Workload API',
    memoryBudget: '512 MB resident policy bundle + 64 MB risk graph cache',
    latencyBudget: '1.8 ms p99 policy decision · 0.1 ms PEP local cache hit',
    concurrency: '85,000 decisions/sec cluster-wide (stateless read replicas)',
  },
  {
    component: 'qg-pki (4-Tier PQC CA)',
    runtime: 'Online Issuing CA + Air-Gapped ML-DSA-87 Root Ceremony',
    interfaceApi: 'ACMEv2 mTLS · PKCS#11 v3.0 (Thales Luna HSM 7 HA)',
    memoryBudget: '256 MB (zero private key material in host RAM)',
    latencyBudget: '0.18 ms ML-DSA-65 signature · 15m OCSP staple refresh',
    concurrency: '36,000 PQC signatures/sec across 3-HSM HA pool',
  },
  {
    component: 'qg-psk (OOB Quantum Rotator)',
    runtime: 'Hardened Systemd/rc.d Daemon · explicit_bzero() heap scrub',
    interfaceApi: 'WireGuard Netlink (WG_CMD_SET_DEVICE) · iked(8) control sock',
    memoryBudget: '32 MB locked mlockall() pages (zero swap)',
    latencyBudget: '0.06 ms ML-KEM-1024 encaps · 300s zero-drop rekey',
    concurrency: 'Up to 10,000 peer tunnels rotated per 5-minute epoch',
  },
  {
    component: 'server.ts (Unified Control API)',
    runtime: 'Node.js / Express + Drizzle ORM (PG16) + Vite SPA',
    interfaceApi: 'REST /api/live-security/asn-bgp · POST /api/graphql · SSE',
    memoryBudget: '512 MB container ceiling · pooled pg.Pool (max 20 conns)',
    latencyBudget: '< 45 ms GraphQL resolver · < 180 ms live RIPEstat BGP proxy',
    concurrency: 'Non-blocking async I/O + deterministic fallback snapshot cache',
  },
  {
    component: 'qg-audit (WORM Evidence Signer)',
    runtime: 'Append-Only Log Aggregator + Dual-Region S3 Object Lock',
    interfaceApi: 'NATS JetStream mTLS · NTS RFC 8915 Time Sync',
    memoryBudget: '1 GB batch window + 72h encrypted NVMe spool',
    latencyBudget: '4.2 ms async Merkle commit · 60s SLH-DSA-128s root seal',
    concurrency: '250,000 signed telemetry events/sec sustained',
  },
];

const LLD_CRYPTO_SPECS = [
  {
    primitive: 'Edge TLS 1.3 Key Exchange',
    algorithm: 'Hybrid X25519 + NIST FIPS 203 ML-KEM-768',
    keyOrSigSize: '1,184 B pubkey · 1,088 B ciphertext',
    rotation: 'Ephemeral per-handshake · 0-RTT strictly disabled',
    custody: 'HSM / TPM 2.0 sealed STEK rotated every 4h',
  },
  {
    primitive: 'Service-to-Service & JWT Auth',
    algorithm: 'Hybrid ECDSA P-384 + NIST FIPS 204 ML-DSA-65',
    keyOrSigSize: '1,952 B pubkey · 3,309 B signature',
    rotation: '1h SPIFFE SVIDs · 3m normal / 30s elevated-risk JWT',
    custody: 'Thales Luna HSM 7 (CKA_EXTRACTABLE=FALSE)',
  },
  {
    primitive: 'WAN / OT Tunnel Transport',
    algorithm: 'WireGuard Noise_IKpsk2 + OOB ML-KEM-1024 PSK & RFC 9370 IKEv2',
    keyOrSigSize: '1,568 B pubkey · 256-bit HKDF-SHA384 PSK',
    rotation: '300 seconds out-of-band Netlink injection + explicit_bzero()',
    custody: 'Ephemeral HSM-seeded entropy · zero disk persistence',
  },
  {
    primitive: 'Forensic Log & SIEM Integrity',
    algorithm: 'SHA-256 / SHA-384 Merkle Tree + NIST FIPS 205 SLH-DSA-SHA2-128s',
    keyOrSigSize: '7,856 B stateless hash-based signature',
    rotation: 'Signed every 60s + per-export SIEM JSON payload digest',
    custody: 'Dedicated HSM audit signing slot + WORM Object Lock',
  },
];

const TRACEABILITY_ROWS = [
  {
    hldId: 'HLD-T1',
    hldCapability: 'Anycast BGP & Automated ASN Origin Detection',
    lldId: 'LLD-NET-01',
    lldArtifact: 'FRR/OpenBGPD AS65100 + /api/live-security/asn-bgp + RPKI RTR',
    failureSafe: 'Falls back to authoritative BGP snapshot & withdraws VIP in 450ms',
    verification: 'Automated BGP Sweep Matrix + Interactive World Map Peer Arcs',
  },
  {
    hldId: 'HLD-T2',
    hldCapability: 'Multi-OS Firewall HA & Multi-Tenant Overlay Isolation',
    lldId: 'LLD-DAT-02',
    lldArtifact: 'CARP/pfsync VLAN 4090 · XDP 1M LRU · EVPN RT-5 · GENEVE TLV 0x0108 · SRv6 uSID',
    failureSafe: 'Fail-closed Critical (C=1) TLV drop + < 1.2s CARP stateful takeover',
    verification: 'RFC 7348/8926 Wire Inspector + Matrix of Flows Compliance Verifier',
  },
  {
    hldId: 'HLD-T3',
    hldCapability: 'Zero-Trust IAM/PAM & Post-Quantum Key Custody',
    lldId: 'LLD-CTL-03',
    lldArtifact: 'qg-pdp Raft Quorum · Thales Luna HSM 7 PKCS#11 v3.0 · 2-of-3 Break-Glass',
    failureSafe: '180s local PEP allowlist cache + secondary HSM slot auto-failover',
    verification: 'Thales Luna HSM Matrix + IAM/PAM Session Audit Transcripts',
  },
  {
    hldId: 'HLD-T4',
    hldCapability: 'Warranty-Safe Legacy OEM & Next-Gen SIEM Ingestion',
    lldId: 'LLD-MED-04',
    lldArtifact: 'Syslog-TLS 6514 · Optical TAP · Data-Diode · ECS/HEC/ASIM/QRadar JSON',
    failureSafe: 'Zero OEM kernel edits + < 15s EDL/RTBH rollback without appliance reboot',
    verification: 'SHA-256 SIEM JSON Compliance Receipt (`ZERO_VOID_COMPLIANT`)',
  },
  {
    hldId: 'HLD-T5',
    hldCapability: 'Dual Persistence & Statutory WORM Evidence Vault',
    lldId: 'LLD-PER-05',
    lldArtifact: 'Firestore Eight-Pillar Rules + PostgreSQL 16 Drizzle + SLH-DSA Merkle',
    failureSafe: '72h NVMe encrypted spool reconciles Merkle chain after WAN partition',
    verification: 'GraphQL SDL Playground + DORA/NIS2 Evidence Locker Audit Hash',
  },
];

interface ArchitectureHldLldBlueprintPanelProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

export const ArchitectureHldLldBlueprintPanel: React.FC<
  ArchitectureHldLldBlueprintPanelProps
> = ({ firewalls, edrSensors }) => {
  const { isSocLight } = useTheme();
  const [viewMode, setViewMode] = useState<DesignViewMode>('hld');
  const [selectedTierId, setSelectedTierId] = useState<string>(HLD_TIERS[1].id);
  const [lldTab, setLldTab] = useState<LldSectionTab>('network_overlay');
  const [traceSearch, setTraceSearch] = useState<string>('');
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const hldSvgRef = useRef<SVGSVGElement | null>(null);

  const selectedTier = useMemo(
    () => HLD_TIERS.find((t) => t.id === selectedTierId) || HLD_TIERS[0],
    [selectedTierId]
  );

  const filteredTraceRows = useMemo(() => {
    const q = traceSearch.trim().toLowerCase();
    if (!q) return TRACEABILITY_ROWS;
    return TRACEABILITY_ROWS.filter(
      (r) =>
        r.hldId.toLowerCase().includes(q) ||
        r.hldCapability.toLowerCase().includes(q) ||
        r.lldId.toLowerCase().includes(q) ||
        r.lldArtifact.toLowerCase().includes(q) ||
        r.verification.toLowerCase().includes(q)
    );
  }, [traceSearch]);

  const svgPal = useMemo(() => {
    if (isSocLight) {
      return {
        bg: '#f8fafc',
        grid: '#e2e8f0',
        cardBg: '#ffffff',
        cardSelected: '#eff6ff',
        border: '#cbd5e1',
        textPrimary: '#0f172a',
        textSecondary: '#334155',
        textMuted: '#64748b',
        arrow: '#0284c7',
      };
    }
    return {
      bg: '#020617',
      grid: '#0f172a',
      cardBg: '#0b1224',
      cardSelected: '#0f1f3d',
      border: '#1e293b',
      textPrimary: '#f1f5f9',
      textSecondary: '#cbd5e1',
      textMuted: '#94a3b8',
      arrow: '#38bdf8',
    };
  }, [isSocLight]);

  const showNotice = (msg: string) => {
    setExportNotice(msg);
    setTimeout(() => setExportNotice(null), 3200);
  };

  const handleDownloadHldSvg = () => {
    const svg = hldSvgRef.current;
    if (!svg) return;
    const raw = new XMLSerializer().serializeToString(svg);
    const withNs = raw.includes('xmlns=')
      ? raw
      : raw.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
    const blob = new Blob([withNs], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_hld_5tier_architecture_${new Date().toISOString().slice(0, 10)}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showNotice('Downloaded HLD 5-Tier Architecture vector blueprint (.svg).');
  };

  const handleDownloadMarkdownPack = () => {
    const md = [
      '# AegisCore XDR — High-Level Design (HLD) & Low-Level Design (LLD) Specification',
      `Exported UTC: ${new Date().toISOString()}`,
      `Live Fleet Baseline: ${firewalls.length} Firewall Gateways · ${edrSensors.length} Kernel EDR Sensors`,
      '',
      '## Part 1: High-Level Design (HLD) — 5-Tier Reference Architecture',
      ...HLD_TIERS.map(
        (t) =>
          `### ${t.code}: ${t.title}\n- **Zone:** ${t.zone}\n- **Summary:** ${t.summary}\n- **Core Components:** ${t.components.join('; ')}\n- **Trust Boundary:** ${t.trustBoundary}\n- **SLA Target:** ${t.slaTarget}\n- **Compliance:** ${t.compliance.join(', ')}\n`
      ),
      '## Part 2: Low-Level Design (LLD) — Network, Overlay, Ports & Cryptography',
      '| Segment | VLAN / VNI / ASN | CIDR / Prefix | Protocols & Ports | Crypto / Auth | Fail-Safe Behavior |',
      '| :--- | :--- | :--- | :--- | :--- | :--- |',
      ...LLD_NETWORK_MATRIX.map(
        (n) =>
          `| ${n.segment} | ${n.vlanOrVni} | ${n.cidrOrPrefix} | ${n.protocolPort} | ${n.crypto} | ${n.failSafe} |`
      ),
      '',
      '## Part 3: Low-Level Design (LLD) — Daemons & Kernel Internals',
      ...LLD_DAEMON_SPECS.map(
        (d) =>
          `- **${d.component}** (${d.runtime}) — API: ${d.interfaceApi} | Memory: ${d.memoryBudget} | Latency: ${d.latencyBudget} | Concurrency: ${d.concurrency}`
      ),
      '',
      '## Part 4: HLD -> LLD Traceability Matrix',
      ...TRACEABILITY_ROWS.map(
        (r) =>
          `- **${r.hldId} (${r.hldCapability}) -> ${r.lldId}**: ${r.lldArtifact} | Fail-Safe: ${r.failureSafe} | Verification: ${r.verification}`
      ),
    ].join('\n');

    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_hld_lld_architecture_pack_${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showNotice('Downloaded complete HLD & LLD engineering specification (.md).');
  };

  const handleDownloadJsonSpec = () => {
    const payload = {
      schema_version: 'aegiscore.hld_lld_architecture.v1',
      exported_at_utc: new Date().toISOString(),
      fleet_context: {
        firewalls_count: firewalls.length,
        edr_sensors_count: edrSensors.length,
      },
      hld_tiers: HLD_TIERS,
      lld_network_overlay_matrix: LLD_NETWORK_MATRIX,
      lld_daemons_kernel: LLD_DAEMON_SPECS,
      lld_cryptography: LLD_CRYPTO_SPECS,
      hld_to_lld_traceability: TRACEABILITY_ROWS,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_hld_lld_spec_${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showNotice('Exported structured HLD & LLD architecture specification (.json).');
  };

  return (
    <section
      aria-label="High-Level Design (HLD) and Low-Level Design (LLD) Architecture Workbench"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 space-y-5"
    >
      {/* Header & Mode Switcher */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="text-cyan-400 font-bold inline-flex items-center gap-1.5">
              <Layers className="w-4 h-4 shrink-0" />
              <span>Enterprise Architecture · High-Level Design (HLD) &amp; Low-Level Design (LLD)</span>
            </span>
            <span className="text-slate-600" aria-hidden="true">
              ·
            </span>
            <span className="text-[11px] text-emerald-400">
              5 HLD Tiers · 8 LLD Network/Overlay Segments · Full Traceability
            </span>
          </div>
          <p className="text-xs text-slate-400 max-w-4xl">
            Complete system design documentation spanning executive 5-tier trust boundaries (HLD) down to exact VLANs, VXLAN/GENEVE VNIs, SRv6 uSID blocks, BGP ASNs, eBPF/XDP maps, PKCS#11 HSM primitives, and OEM warranty-safe SIEM pipelines (LLD).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div
            className="inline-flex items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
            role="tablist"
            aria-label="Switch between HLD, LLD, and Traceability Matrix"
          >
            {(
              [
                { id: 'hld', label: 'HLD · High-Level Design' },
                { id: 'lld', label: 'LLD · Low-Level Design' },
                { id: 'traceability', label: 'HLD → LLD Traceability' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={viewMode === tab.id}
                onClick={() => setViewMode(tab.id)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  viewMode === tab.id
                    ? 'bg-cyan-950 text-cyan-200 font-bold border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleDownloadMarkdownPack}
            className="px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <FileText className="w-3.5 h-3.5 shrink-0" />
            <span>Export HLD/LLD (.md)</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadJsonSpec}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <FileJson className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="p-2.5 rounded-lg bg-emerald-950/40 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{exportNotice}</span>
        </div>
      )}

      {/* VIEW 1: HIGH-LEVEL DESIGN (HLD) */}
      {viewMode === 'hld' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
          {/* Interactive 5-Tier HLD Vector Diagram */}
          <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
            <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between gap-2 text-xs font-mono">
              <span className="text-slate-200 font-semibold">
                HLD 5-Tier Reference Architecture &amp; Trust Boundaries (Click Any Tier to Inspect)
              </span>
              <button
                type="button"
                onClick={handleDownloadHldSvg}
                className="text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5 shrink-0" />
                <span>Download SVG</span>
              </button>
            </div>

            <div className="p-3 flex-1 flex items-center justify-center">
              <svg
                ref={hldSvgRef}
                data-theme-aware="true"
                viewBox="0 0 920 468"
                className="w-full h-auto block select-none"
                role="img"
                aria-label="AegisCore XDR High-Level Design 5-Tier Enterprise Architecture Diagram"
              >
                <defs>
                  <pattern id="hld-grid" width="24" height="24" patternUnits="userSpaceOnUse">
                    <path
                      d="M 24 0 L 0 0 0 24"
                      fill="none"
                      stroke={svgPal.grid}
                      strokeWidth="0.7"
                    />
                  </pattern>
                  <marker
                    id="hldArrowDown"
                    viewBox="0 0 10 10"
                    refX="8"
                    refY="5"
                    markerWidth="6"
                    markerHeight="6"
                    orient="auto"
                  >
                    <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={svgPal.arrow} />
                  </marker>
                </defs>

                <rect width="920" height="468" fill={svgPal.bg} />
                <rect width="920" height="468" fill="url(#hld-grid)" />

                {/* Inter-Tier Trust Boundary Connectors */}
                {[0, 1, 2, 3].map((i) => {
                  const y1 = HLD_TIERS[i].y + 68;
                  const y2 = HLD_TIERS[i + 1].y - 2;
                  return (
                    <g key={`conn-${i}`}>
                      <line
                        x1="280"
                        y1={y1}
                        x2="280"
                        y2={y2}
                        stroke={svgPal.arrow}
                        strokeWidth="1.5"
                        strokeDasharray="4 3"
                        markerEnd="url(#hldArrowDown)"
                      />
                      <line
                        x1="640"
                        y1={y1}
                        x2="640"
                        y2={y2}
                        stroke={svgPal.arrow}
                        strokeWidth="1.5"
                        strokeDasharray="4 3"
                        markerEnd="url(#hldArrowDown)"
                      />
                    </g>
                  );
                })}

                {/* 5 Interactive HLD Tier Layers */}
                {HLD_TIERS.map((tier) => {
                  const isSelected = tier.id === selectedTier.id;
                  return (
                    <g
                      key={tier.id}
                      onClick={() => setSelectedTierId(tier.id)}
                      style={{ cursor: 'pointer' }}
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect ${tier.code} ${tier.title}`}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedTierId(tier.id);
                        }
                      }}
                    >
                      <rect
                        x={24}
                        y={tier.y}
                        width={872}
                        height={68}
                        rx={9}
                        fill={isSelected ? svgPal.cardSelected : svgPal.cardBg}
                        stroke={isSelected ? tier.accent : svgPal.border}
                        strokeWidth={isSelected ? 2 : 1.2}
                      />
                      <text
                        x={40}
                        y={tier.y + 23}
                        fontSize="11"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight={800}
                        fill={tier.accent}
                      >
                        {tier.code}
                      </text>
                      <text
                        x={106}
                        y={tier.y + 23}
                        fontSize="12.5"
                        fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
                        fontWeight={700}
                        fill={svgPal.textPrimary}
                      >
                        {tier.title}
                      </text>
                      <text
                        x={880}
                        y={tier.y + 22}
                        textAnchor="end"
                        fontSize="9.5"
                        fontFamily="JetBrains Mono, monospace"
                        fill={svgPal.textMuted}
                      >
                        {tier.slaTarget}
                      </text>
                      <text
                        x={40}
                        y={tier.y + 44}
                        fontSize="10"
                        fontFamily="JetBrains Mono, monospace"
                        fill={svgPal.textSecondary}
                      >
                        {tier.components.join('  ·  ').slice(0, 122)}
                      </text>
                      <text
                        x={40}
                        y={tier.y + 59}
                        fontSize="9"
                        fontFamily="JetBrains Mono, monospace"
                        fill={svgPal.textMuted}
                      >
                        Trust Boundary: {tier.trustBoundary}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </div>

          {/* Right Inspector: Selected HLD Tier Detail & Non-Functional Requirements */}
          <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
                <div>
                  <div className="text-[11px] font-mono text-cyan-400 font-bold">
                    {selectedTier.code} · {selectedTier.zone}
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-0.5">{selectedTier.title}</h3>
                </div>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{selectedTier.summary}</p>

              <div className="space-y-1.5">
                <div className="text-[11px] font-mono text-slate-400 font-semibold">
                  Core Subsystems in Tier
                </div>
                <ul className="space-y-1.5 text-xs font-mono text-slate-200">
                  {selectedTier.components.map((comp) => (
                    <li key={comp} className="flex items-start gap-2">
                      <span className="text-cyan-400 shrink-0">-</span>
                      <span>{comp}</span>
                    </li>
                  ))}
                </ul>
              </div>

              <div className="pt-2.5 border-t border-slate-800 space-y-2 text-xs font-mono">
                <div>
                  <div className="text-[10.5px] text-slate-400">Trust Boundary</div>
                  <div className="text-slate-100 mt-0.5">{selectedTier.trustBoundary}</div>
                </div>
                <div>
                  <div className="text-[10.5px] text-slate-400">Non-Functional SLA Target</div>
                  <div className="text-emerald-400 mt-0.5 tabular-nums">{selectedTier.slaTarget}</div>
                </div>
                <div>
                  <div className="text-[10.5px] text-slate-400">Statutory &amp; Regulatory Mapping</div>
                  <div className="text-slate-200 mt-0.5">{selectedTier.compliance.join(' · ')}</div>
                </div>
              </div>
            </div>

            <button
              type="button"
              onClick={() => setViewMode('lld')}
              className="w-full py-2 px-3 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-mono font-semibold cursor-pointer transition-colors"
            >
              Drill Down to LLD Implementation Specs →
            </button>
          </div>
        </div>
      )}

      {/* VIEW 2: LOW-LEVEL DESIGN (LLD) */}
      {viewMode === 'lld' && (
        <div className="space-y-4">
          <div
            className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
            role="tablist"
            aria-label="Select Low-Level Design specification domain"
          >
            {(
              [
                { id: 'network_overlay', label: 'Network, VLANs, VXLAN/GENEVE & SRv6', icon: Network },
                { id: 'daemons_kernel', label: 'Daemons, eBPF Maps & Runtime Budgets', icon: Cpu },
                { id: 'crypto_sequences', label: 'PQC Cryptography & Key Rotation', icon: KeyRound },
                { id: 'siem_warranty', label: 'Warranty-Safe SIEM & Rollback State', icon: ShieldCheck },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  role="tab"
                  aria-selected={lldTab === tab.id}
                  onClick={() => setLldTab(tab.id)}
                  className={`px-3 py-1.5 rounded-md inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
                    lldTab === tab.id
                      ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-800'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>

          {lldTab === 'network_overlay' && (
            <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                    <th className="py-2.5 px-3 font-medium">LLD Segment</th>
                    <th className="py-2.5 px-3 font-medium">VLAN / VNI / ASN</th>
                    <th className="py-2.5 px-3 font-medium">CIDR / IPv6 Block</th>
                    <th className="py-2.5 px-3 font-medium">Protocols &amp; Ports</th>
                    <th className="py-2.5 px-3 font-medium">Transport Crypto / Auth</th>
                    <th className="py-2.5 px-3 font-medium">Deterministic Fail-Safe</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/75">
                  {LLD_NETWORK_MATRIX.map((row) => (
                    <tr key={row.segment} className="hover:bg-slate-900/50 transition-colors">
                      <td className="py-2.5 px-3 text-slate-100 font-semibold whitespace-nowrap">
                        {row.segment}
                      </td>
                      <td className="py-2.5 px-3 text-cyan-300 tabular-nums">{row.vlanOrVni}</td>
                      <td className="py-2.5 px-3 text-slate-300 tabular-nums">{row.cidrOrPrefix}</td>
                      <td className="py-2.5 px-3 text-indigo-300">{row.protocolPort}</td>
                      <td className="py-2.5 px-3 text-slate-300">{row.crypto}</td>
                      <td className="py-2.5 px-3 text-emerald-300">{row.failSafe}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {lldTab === 'daemons_kernel' && (
            <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                    <th className="py-2.5 px-3 font-medium">Daemon / Process</th>
                    <th className="py-2.5 px-3 font-medium">OS Runtime &amp; Sandbox</th>
                    <th className="py-2.5 px-3 font-medium">Kernel / Wire Interface</th>
                    <th className="py-2.5 px-3 font-medium">Memory Budget</th>
                    <th className="py-2.5 px-3 font-medium">Latency SLA</th>
                    <th className="py-2.5 px-3 font-medium">Concurrency Model</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/75">
                  {LLD_DAEMON_SPECS.map((row) => (
                    <tr key={row.component} className="hover:bg-slate-900/50 transition-colors">
                      <td className="py-2.5 px-3 text-slate-100 font-semibold whitespace-nowrap">
                        {row.component}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{row.runtime}</td>
                      <td className="py-2.5 px-3 text-cyan-300">{row.interfaceApi}</td>
                      <td className="py-2.5 px-3 text-slate-300 tabular-nums">{row.memoryBudget}</td>
                      <td className="py-2.5 px-3 text-emerald-300 tabular-nums">{row.latencyBudget}</td>
                      <td className="py-2.5 px-3 text-slate-300">{row.concurrency}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {lldTab === 'crypto_sequences' && (
            <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
              <table className="w-full text-left border-collapse text-xs font-mono">
                <thead>
                  <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                    <th className="py-2.5 px-3 font-medium">Security Primitive</th>
                    <th className="py-2.5 px-3 font-medium">Algorithm Suite</th>
                    <th className="py-2.5 px-3 font-medium">Key / Signature Footprint</th>
                    <th className="py-2.5 px-3 font-medium">Rotation Cadence</th>
                    <th className="py-2.5 px-3 font-medium">Hardware Custody</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/75">
                  {LLD_CRYPTO_SPECS.map((row) => (
                    <tr key={row.primitive} className="hover:bg-slate-900/50 transition-colors">
                      <td className="py-2.5 px-3 text-slate-100 font-semibold whitespace-nowrap">
                        {row.primitive}
                      </td>
                      <td className="py-2.5 px-3 text-cyan-300">{row.algorithm}</td>
                      <td className="py-2.5 px-3 text-slate-300 tabular-nums">{row.keyOrSigSize}</td>
                      <td className="py-2.5 px-3 text-emerald-300">{row.rotation}</td>
                      <td className="py-2.5 px-3 text-slate-300">{row.custody}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}

          {lldTab === 'siem_warranty' && (
            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
                <div className="text-xs font-mono font-bold text-emerald-400 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 shrink-0" />
                  <span>LLD SIEM Compliance Payload Contract (`ThreatIntelFeed`)</span>
                </div>
                <pre className="text-[11px] font-mono text-cyan-200 overflow-x-auto leading-relaxed">
{`{
  "warranty_safe_siem_ingestion": {
    "oem_warranty_status": "ZERO_VOID_COMPLIANT",
    "ingestion_mode": "PASSIVE_TAP_AND_CERTIFIED_API_ONLY",
    "appliance_kernel_modification": false
  },
  "overlay_fabric_containment": {
    "active_fabric_profile": "EVPN_VXLAN | GENEVE_TLV | SRV6_USID | EBPF_NATIVE",
    "vxlan_vni_scope": 10440,
    "geneve_quarantine_tlv": { "option_class": "0x0108", "critical_bit_c": 1 },
    "evpn_route_type_5": { "rfc": "RFC 9136", "action": "WITHDRAW_AND_RTBH_DROP" }
  },
  "automated_bgp_carrier_telemetry": { "enriched_count": 6, "records": [...] }
}`}
                </pre>
              </div>

              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3 text-xs">
                <div className="text-xs font-mono font-bold text-cyan-400 flex items-center gap-1.5">
                  <Database className="w-3.5 h-3.5 shrink-0" />
                  <span>LLD Deterministic Rollback &amp; Dual-DB Consistency</span>
                </div>
                <ul className="space-y-2 text-slate-300 font-mono text-[11px] leading-relaxed">
                  <li>
                    <strong className="text-slate-100">1. Legacy OEM Appliances:</strong> Zero agent binaries. Quarantine pushes solely through native HTTPS EDL URL or eBGP RTBH community; revoking EDL restores baseline in &lt; 15s with zero reboot.
                  </li>
                  <li>
                    <strong className="text-slate-100">2. Software-Defined Overlays:</strong> Atomic eBPF map swap (&lt; 1s), OpenBSD `pfctl` anchor flush (&lt; 2s), or NSX-T NSGroup revision restore (&lt; 8s).
                  </li>
                  <li>
                    <strong className="text-slate-100">3. Persistence Split:</strong> Firebase Firestore handles real-time multi-device SOC presence &amp; procurement/BGP/SIEM receipts (enforced by Eight-Pillar `firestore.rules`), while PostgreSQL 16 + Drizzle ORM handles ACID forensic ledgers &amp; GraphQL resolvers.
                  </li>
                </ul>
              </div>
            </div>
          )}
        </div>
      )}

      {/* VIEW 3: HLD -> LLD TRACEABILITY MATRIX */}
      {viewMode === 'traceability' && (
        <div className="space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="text-xs font-mono text-slate-300 flex items-center gap-1.5">
              <GitBranch className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>End-to-End HLD Capability to LLD Artifact &amp; Fail-Safe Traceability</span>
            </div>
            <div className="relative min-w-[230px]">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={traceSearch}
                onChange={(e) => setTraceSearch(e.target.value)}
                placeholder="Filter HLD-T2, EVPN, HSM, SIEM..."
                aria-label="Filter HLD to LLD traceability matrix"
                className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-8 pr-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>
          </div>

          <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
            <table className="w-full text-left border-collapse text-xs font-mono">
              <thead>
                <tr className="border-b border-slate-800 text-slate-400 text-[11px] bg-slate-900/60">
                  <th className="py-2.5 px-3 font-medium">HLD Tier</th>
                  <th className="py-2.5 px-3 font-medium">HLD Capability</th>
                  <th className="py-2.5 px-3 font-medium">LLD Ref</th>
                  <th className="py-2.5 px-3 font-medium">LLD Technical Artifact</th>
                  <th className="py-2.5 px-3 font-medium">Fail-Safe Recovery</th>
                  <th className="py-2.5 px-3 font-medium">Verification Proof</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/75">
                {filteredTraceRows.map((row) => (
                  <tr key={row.lldId} className="hover:bg-slate-900/50 transition-colors">
                    <td className="py-2.5 px-3 text-cyan-300 font-bold whitespace-nowrap">
                      {row.hldId}
                    </td>
                    <td className="py-2.5 px-3 text-slate-100 font-sans font-semibold">
                      {row.hldCapability}
                    </td>
                    <td className="py-2.5 px-3 text-indigo-300 whitespace-nowrap">{row.lldId}</td>
                    <td className="py-2.5 px-3 text-slate-300">{row.lldArtifact}</td>
                    <td className="py-2.5 px-3 text-emerald-300">{row.failureSafe}</td>
                    <td className="py-2.5 px-3 text-slate-400">{row.verification}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </section>
  );
};
