import React, { useMemo, useRef, useState } from 'react';
import {
  Cpu,
  Download,
  Layers,
  Network,
  RefreshCw,
  Server,
  Shield,
  ShieldAlert,
  Zap,
  CheckCircle2,
  Lock,
  KeyRound,
  FileCode2,
} from 'lucide-react';
import { FirewallNode, EdrSensor } from '../types/security';
import { SovereignEuDeploymentPanel } from './SovereignEuDeploymentPanel';
import { SecuritySolutionsFlowMatrix } from './SecuritySolutionsFlowMatrix';
import { DefenseInDepthQualitiesConsole } from './DefenseInDepthQualitiesConsole';
import { FrenchEnterpriseArchitectAuthorityConsole } from './FrenchEnterpriseArchitectAuthorityConsole';
import { EnterpriseNetworkSecurityStackConsole } from './EnterpriseNetworkSecurityStackConsole';
import { OnPremCloudSecurityConsole } from './OnPremCloudSecurityConsole';
import { ComputePerformanceProfiler } from './ComputePerformanceProfiler';
import { DigitalTwinTopologyExplorer } from './DigitalTwinTopologyExplorer';
import { ComplianceDigitalTwinArchitecturesLibrary } from './ComplianceDigitalTwinArchitecturesLibrary';
import { GraphqlSchemaExplorerPlayground } from './GraphqlSchemaExplorerPlayground';
import { DataLineageGraphPanel } from './DataLineageGraphPanel';
import { ArtexOperationalTopologyMapD3 } from './ArtexOperationalTopologyMapD3';
import { SystemArchitectureForceTopologyD3 } from './SystemArchitectureForceTopologyD3';
import { ArchitectureHldLldBlueprintPanel } from './ArchitectureHldLldBlueprintPanel';
import { ArchitectureGraphicsAndDocsStudio } from './ArchitectureGraphicsAndDocsStudio';
import {
  INITIAL_ARCHITECTURE_SNAPSHOTS,
  SystemArchitectureVersionHistoryPanel,
} from './SystemArchitectureVersionHistoryPanel';
import {
  ArchitectureVersionSnapshot,
  generateArtexOperationalHandbookPdf,
} from '../utils/artexOperationalHandbookPdf';
import { useI18n } from '../i18n/translations';

interface SystemArchitectureViewProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  onNavigateToZtna?: () => void;
  onNavigateToFirewalls?: () => void;
}

type DiagramScope = 'all' | 'graphics_docs' | 'fr_enterprise_authority' | 'network_dc_referentiel' | 'hld_lld' | 'force_topology' | 'ha_clustering' | 'ztna_gateway' | 'ebpf_offload' | 'sovereign_eu_deploy' | 'compute_profiler' | 'graphql_playground' | 'data_lineage' | 'artex_defense_plane' | 'version_history';
type FailoverScenario = 'nominal' | 'primary_node_down' | 'control_partition';
type PacketFlowClass = 'ddos_drop' | 'pqc_tls' | 'wg_oob_psk' | 'edr_lsm_block';

interface HaNodeSpec {
  id: string;
  label: string;
  sublabel: string;
  plane: 'Ingress' | 'Enforcement HA' | 'Control Quorum' | 'Audit & Enclaves';
  osRuntime: string;
  haMechanism: string;
  cryptoSuite: string;
  latencyBudget: string;
  throughputCeiling: string;
  failoverBehavior: string;
  complianceRefs: string[];
}

interface ZtnaDaemonSpec {
  id: string;
  daemon: string;
  title: string;
  plane: 'Control Plane' | 'Data Plane' | 'Management & HSM Plane';
  protocol: string;
  keyCustody: string;
  slaMetric: string;
  description: string;
  investorMoat: string;
}

interface OffloadStageSpec {
  id: string;
  stageNum: string;
  title: string;
  layer: 'Hardware Silicon' | 'NIC Driver (XDP)' | 'Linux Kernel' | 'Sandboxed Userspace';
  latencyNs: string;
  powerDraw: string;
  ebpfHook: string;
  mechanism: string;
  flows: PacketFlowClass[];
  terminalFor?: PacketFlowClass[];
}

const HA_CLUSTER_NODES: HaNodeSpec[] = [
  {
    id: 'anycast-edge',
    label: 'Anycast BGP / ECMP Edge',
    sublabel: 'Dual 100GbE Spine · BFD 150ms Health',
    plane: 'Ingress',
    osRuntime: 'Dual Spine Routers (FRR / Bird2 BGP + BFD)',
    haMechanism: 'ECMP Anycast VIP with 150ms BFD peer withdrawal',
    cryptoSuite: 'RPKI Route Origin Validation + TCP-AO BGP Auth',
    latencyBudget: '< 12 µs L3 forwarding',
    throughputCeiling: '200 Gbps aggregate dual-homed',
    failoverBehavior:
      'Drains failed gateway VIP within 3 missed BFD frames (450ms) with zero manual intervention.',
    complianceRefs: ['NIS2 Art. 21(2)(c)', 'DORA Art. 11'],
  },
  {
    id: 'qg-pep-primary',
    label: 'qg-pep-fra-01 (Primary)',
    sublabel: 'OpenBSD 7.6+ · pf(4) · CARP · MPLS mpe(4)/ldpd(8)',
    plane: 'Enforcement HA',
    osRuntime: 'OpenBSD 7.6+ hardened kernel · pledge(2) / unveil(2) · MPLS rdomain',
    haMechanism: 'CARP VIP Master + encrypted pfsync(4) state replication + MPLS LDP',
    cryptoSuite: 'Hybrid TLS 1.3 (X25519 + ML-KEM-768) · ML-DSA-65 mTLS',
    latencyBudget: '0.42 ms PQC handshake · 68 µs proxy',
    throughputCeiling: '40 Gbps TLS 1.3 + 28 Mpps pf(4) filtering',
    failoverBehavior:
      'If Primary halts or NIC drops, CARP demotes skew and Hot-Standby promotes in < 1.2s with full TCP state and synced MPLS L3VPN sessions.',
    complianceRefs: ['NIST FIPS 203/204', 'ANSSI Phase 2', 'DORA Art. 9'],
  },
  {
    id: 'qg-pep-standby',
    label: 'qg-pep-fra-02 (Hot-Standby)',
    sublabel: 'Debian 12 · eBPF/XDP 1M LRU · SmartNIC TCAM',
    plane: 'Enforcement HA',
    osRuntime: 'Debian 12 / Ubuntu 24.04 LTS · Kernel 6.8+ eBPF XDP',
    haMechanism: 'Active-Active ECMP / CARP Standby · Conntrack + XDP map sync',
    cryptoSuite: 'Hybrid TLS 1.3 (X25519 + ML-KEM-768) · kTLS AES-GCM offload',
    latencyBudget: '84 ns XDP drop · 0.39 ms PQC handshake',
    throughputCeiling: '100 Gbps line-rate · 42 Mpps XDP_DROP per NIC',
    failoverBehavior:
      'Absorbs 100% of Frankfurt ingress traffic automatically on Primary failure; sustains sub-millisecond SLA.',
    complianceRefs: ['PCI-DSS v4.0.1 Req. 1.3', 'EU EED 2023/1791 (0.27 W/Gbps)'],
  },
  {
    id: 'qg-pep-regional',
    label: 'qg-pep-par-03 (Regional HA)',
    sublabel: 'FreeBSD 14.1 · CARP · ng_mpls/FRR · VNET Jail(8)',
    plane: 'Enforcement HA',
    osRuntime: 'FreeBSD 14.1-RELEASE · VNET Jail(8) · ng_mpls · Capsicum(4)',
    haMechanism: 'CARP VIP + Cross-Region Anycast Failover + SR-MPLS TI-LFA + RFC 9370 Mesh',
    cryptoSuite: 'RFC 9370 IKEv2 AKE (P-384 + ML-KEM-1024) + WireGuard OOB PSK',
    latencyBudget: '0.51 ms regional failover · 95 µs ipfw/dummynet',
    throughputCeiling: '25 Gbps IPsec/WireGuard & MPLS L3VPN multi-tenant enclaves',
    failoverBehavior:
      'Serves Paris SecNumCloud enclave directly and backs up Frankfurt region under catastrophic site loss.',
    complianceRefs: ['ANSSI SecNumCloud', 'DORA Art. 17', 'IEC 62443'],
  },
  {
    id: 'qg-pdp-quorum',
    label: 'qg-pdp Raft Quorum (3 Nodes)',
    sublabel: 'OPA/Rego Policy · Continuous Risk Engine',
    plane: 'Control Quorum',
    osRuntime: '3-Node Raft Consensus Cluster (FR / DE / SE Zones)',
    haMechanism: 'Raft N/2+1 leader election (< 800ms) + 180s local PEP cache',
    cryptoSuite: 'SPIFFE/SPIRE SVID mTLS · Ed25519 + ML-DSA-65 signed bundles',
    latencyBudget: '1.8 ms policy evaluation · 0.1 ms cache hit',
    throughputCeiling: '85,000 posture decisions/sec cluster-wide',
    failoverBehavior:
      'During Control-Plane partition, PEPs enforce fail-safe cached allowlists for verified sessions while blocking new privilege escalations.',
    complianceRefs: ['NIST SP 800-207 (ZTA)', 'NIS2 Art. 21(2)(i)'],
  },
  {
    id: 'qg-pki-hsm',
    label: 'qg-pki + Dual FIPS 140-3 L3 HSM',
    sublabel: 'PKCS#11 v3.0 · Open-Source HSM (Nitrokey NetHSM / CrypTech) 7 / Utimaco Se',
    plane: 'Control Quorum',
    osRuntime: 'Dual Active-Active FIPS 140-3 Level 3 HSM Partitions',
    haMechanism: 'HSM HA Group automatic slot failover + offline Root CA',
    cryptoSuite: 'ML-DSA-65 (3,309 B) · ML-KEM-1024 KEK · SLH-DSA-128s Root',
    latencyBudget: '0.18 ms ML-DSA-65 sign · 4h leaf cert TTL',
    throughputCeiling: '36,000 PQC signatures/sec across 3-HSM HA pool',
    failoverBehavior:
      'Secondary HSM partition absorbs PKCS#11 signing seamlessly; issued 4h SVIDs keep data plane running if CA goes offline.',
    complianceRefs: ['NIST FIPS 204/205', 'eIDAS 2.0', 'RBI Cyber Framework'],
  },
  {
    id: 'qg-audit-ledger',
    label: 'qg-audit Dual-Region WORM Ledger',
    sublabel: 'SLH-DSA-SHA2-128s Merkle · 180d CERT-In / DORA',
    plane: 'Audit & Enclaves',
    osRuntime: 'WORM Append-Only Log Store + Encrypted NVMe 72h Buffer',
    haMechanism: 'Synchronous dual-region write quorum + NTS RFC 8915 clock sync',
    cryptoSuite: 'SHA-384 Merkle trees signed every 60s with FIPS 205 SLH-DSA',
    latencyBudget: '4.2 ms async batch commit · zero data-path block',
    throughputCeiling: '250,000 signed telemetry events/sec',
    failoverBehavior:
      'Local NVMe ring buffer holds 72h of signed logs if WAN uplink severs, then reconciles Merkle chain automatically.',
    complianceRefs: ['DORA Art. 17/25', 'PCI-DSS Req. 10.2', 'CERT-In 180d & 6h'],
  },
];

const ZTNA_DAEMONS: ZtnaDaemonSpec[] = [
  {
    id: 'ztna-pdp',
    daemon: 'qg-pdp',
    title: 'Policy Decision Point & 0–100 Risk Engine',
    plane: 'Control Plane',
    protocol: 'TLS 1.3 X25519MLKEM768 · ML-DSA-65 Signed JWT (3m TTL)',
    keyCustody: 'FIPS 140-3 L3 HSM (PKCS#11 v3.0 · CKA_EXTRACTABLE=FALSE)',
    slaMetric: '1.8 ms decision · 50K tokens/sec HA target',
    description:
      'Evaluates identity, hardware TPM 2.0 attestation, eBPF EDR host health, and UEBA anomalies continuously. Issues short-lived ML-DSA-65 JWT access grants bound to PEP session nonces (30s TTL for elevated risk).',
    investorMoat:
      'Eliminates VPN credential replay and lateral movement while remaining vendor-neutral across OpenBSD, FreeBSD, and Linux.',
  },
  {
    id: 'ztna-pki',
    daemon: 'qg-pki',
    title: '4-Tier Post-Quantum PKI & SPIFFE/SPIRE CA',
    plane: 'Control Plane',
    protocol: 'Air-Gapped ML-DSA-87 Root (20y) · ACME mTLS & 1h SVIDs',
    keyCustody: 'Offline PCIe HSM Ceremony (Root) + Online HA HSM (Issuing)',
    slaMetric: '15m OCSP staple · Zero classical downgrade',
    description:
      'Issues dual-algorithm ECDSA P-384 + ML-DSA-65 certificates satisfying ANSSI Phase 2 hybridization alongside automated 1-hour SPIFFE/SPIRE X.509 SVIDs for Kubernetes and bare-metal microservices.',
    investorMoat:
      'Turnkey FIPS 204/205 PKI automation solves the #1 enterprise blocker for EU NIS2, DORA, and CNSA 2.0 quantum transitions.',
  },
  {
    id: 'ztna-pep',
    daemon: 'qg-pep',
    title: 'Hybrid PQC-ZTNA Policy Enforcement Gateway',
    plane: 'Data Plane',
    protocol: 'OpenSSL 3.3 + OQS-Provider · X25519MLKEM768 · 0-RTT Disabled',
    keyCustody: 'HSM / TPM 2.0 · 4h ML-KEM-1024 STEK Rotation',
    slaMetric: '0.42 ms PQC handshake · 1M LRU sessions',
    description:
      'Terminates hybrid post-quantum TLS 1.3 at the edge, validates ML-DSA-65 mTLS certs and bearer JWTs, and tags admitted sessions directly into OpenBSD pf(4) identity tables or Linux eBPF/XDP maps.',
    investorMoat:
      'Hardware-agnostic software gateway delivers commercial NGFW security at 68% lower inspection wattage (0.27–0.31 W/Gbps).',
  },
  {
    id: 'ztna-psk',
    daemon: 'qg-psk',
    title: 'WireGuard PQC-PSK & RFC 9370 IKEv2 Rotator',
    plane: 'Data Plane',
    protocol: 'Noise_IKpsk2 OOB ML-KEM-1024 PSK (300s) · iked(8) AKE',
    keyCustody: 'HSM-derived ephemeral PSK + explicit_bzero() post-inject',
    slaMetric: '0.06 ms ML-KEM encaps · Zero packet drop on rekey',
    description:
      'Rotates 256-bit post-quantum WireGuard pre-shared keys every 300s out-of-band via Netlink without modifying Linux/FreeBSD kernel WireGuard, defeating Harvest-Now-Decrypt-Later on WAN/OT uplinks.',
    investorMoat:
      'Upgrades existing WireGuard & IPsec estates to quantum-safe transport immediately without waiting on multi-year kernel rewrites.',
  },
  {
    id: 'ztna-audit',
    daemon: 'qg-audit',
    title: 'SLH-DSA Merkle Audit Ledger & CryptoPolicy Bus',
    plane: 'Management & HSM Plane',
    protocol: '60s SHA-384 Merkle Batches · FIPS 205 SLH-DSA-SHA2-128s',
    keyCustody: 'Dedicated Offline/HA HSM Signer + NATS JetStream mTLS',
    slaMetric: '180d–5yr tamper-evident retention · 6h CERT-In hook',
    description:
      'Seals every access grant, firewall rule push, and EDR isolation into hash-based SLH-DSA signed Merkle roots immune to lattice breakthroughs, while distributing zero-downtime CryptoPolicy hot-swaps.',
    investorMoat:
      'Provides cryptographic non-repudiation built specifically for DORA Art. 17/25, NIS2 24h/72h, and India CERT-In 6h regulatory audits.',
  },
];

const EBPF_OFFLOAD_STAGES: OffloadStageSpec[] = [
  {
    id: 'stage-phy',
    stageNum: '01',
    title: '100GbE QSFP28 PHY & SmartNIC TCAM',
    layer: 'Hardware Silicon',
    latencyNs: '28 ns',
    powerDraw: '0.19 W/Gbps',
    ebpfHook: 'XDP_OFFLOAD (SmartNIC NPU / ConnectX TCAM)',
    mechanism:
      'NIC ASIC verifies checksums, runs RSS multi-queue steering, and drops pre-synced CISA KEV / volumetric attack tuples directly in silicon TCAM before PCIe DMA transfer.',
    flows: ['ddos_drop', 'pqc_tls', 'wg_oob_psk', 'edr_lsm_block'],
  },
  {
    id: 'stage-xdp',
    stageNum: '02',
    title: 'eBPF XDP Driver Ring & 1M LRU Map',
    layer: 'NIC Driver (XDP)',
    latencyNs: '84 ns',
    powerDraw: '0.27 W/Gbps',
    ebpfHook: 'XDP_DRV → XDP_DROP (42 Mpps) | XDP_PASS',
    mechanism:
      'Evaluates per-CPU BPF_MAP_TYPE_LRU_HASH session tables and SYN-cookie verdicts directly on DMA RX ring buffers before Linux allocates sk_buff kernel structs.',
    flows: ['ddos_drop', 'pqc_tls', 'wg_oob_psk', 'edr_lsm_block'],
    terminalFor: ['ddos_drop'],
  },
  {
    id: 'stage-tc-wg',
    stageNum: '03',
    title: 'eBPF TC Ingress + Kernel WireGuard / kTLS',
    layer: 'Linux Kernel',
    latencyNs: '1.4 µs',
    powerDraw: '0.31 W/Gbps',
    ebpfHook: 'BPF_PROG_TYPE_SCHED_CLS + wg_set_device()',
    mechanism:
      'Executes stateful conntrack, AES-NI / ChaCha20-Poly1305 symmetric crypto offload, and applies 300s ML-KEM-1024 out-of-band WireGuard PSK rekeys entirely in kernel space.',
    flows: ['pqc_tls', 'wg_oob_psk', 'edr_lsm_block'],
    terminalFor: ['wg_oob_psk'],
  },
  {
    id: 'stage-lsm',
    stageNum: '04',
    title: 'eBPF LSM Kernel EDR & Socket Attestation',
    layer: 'Linux Kernel',
    latencyNs: '2.1 µs',
    powerDraw: '0.34 W/Gbps',
    ebpfHook: 'BPF_PROG_TYPE_LSM → -EPERM Quarantine (VLAN 999)',
    mechanism:
      'Hooks bprm_check_security, socket_connect, and memfd_create synchronously to block fileless payloads, verify SPIFFE cgroup identity, and auto-write XDP drop entries.',
    flows: ['pqc_tls', 'edr_lsm_block'],
    terminalFor: ['edr_lsm_block'],
  },
  {
    id: 'stage-pep',
    stageNum: '05',
    title: 'qg-pep Userspace Hybrid PQC TLS 1.3 Proxy',
    layer: 'Sandboxed Userspace',
    latencyNs: '420 µs / 68 µs kTLS',
    powerDraw: '0.44 W/Gbps',
    ebpfHook: 'AppArmor / pledge(2) / Capsicum(4) → kTLS TX/RX Push',
    mechanism:
      'Completes X25519+ML-KEM-768 HKDF-SHA384 handshake and ML-DSA-65 client cert validation in a syscall-locked sandbox, then pushes AES-256-GCM session keys back to kTLS/SmartNIC.',
    flows: ['pqc_tls'],
    terminalFor: ['pqc_tls'],
  },
];

const PACKET_FLOW_META: Record<
  PacketFlowClass,
  {
    label: string;
    verdict: string;
    totalLatency: string;
    cpuSavedVsLegacy: string;
    summary: string;
    color: string;
  }
> = {
  ddos_drop: {
    label: 'Volumetric DDoS / CISA KEV Block',
    verdict: 'XDP_DROP at Stage 02 (Zero sk_buff Allocation)',
    totalLatency: '112 ns',
    cpuSavedVsLegacy: '-82% CPU · -68% W/Gbps',
    summary:
      'Malicious SYN/UDP flood or known C2 IP is dropped directly inside the NIC RX DMA ring via the 1M-entry eBPF LRU map before waking the Linux TCP stack or userspace DPI.',
    color: '#fb7185',
  },
  pqc_tls: {
    label: 'Hybrid TLS 1.3 (X25519 + ML-KEM-768)',
    verdict: 'Verified -> kTLS Hardware Offload Return Path',
    totalLatency: '423 µs handshake · 69 µs bulk',
    cpuSavedVsLegacy: '-41% TLS CPU via kTLS + AES-NI',
    summary:
      'Passes SmartNIC, XDP, and eBPF LSM posture checks, completes hybrid X25519+ML-KEM-768 and ML-DSA-65 auth in sandboxed qg-pep, then hands symmetric session keys back to kernel kTLS/NIC.',
    color: '#22d3ee',
  },
  wg_oob_psk: {
    label: 'WireGuard Site-to-Site (ML-KEM-1024 PSK)',
    verdict: '100% Kernel Fast-Path Forward (Zero Copy)',
    totalLatency: '1.51 µs',
    cpuSavedVsLegacy: '-64% vs Userspace IPsec Proxy',
    summary:
      'Never crosses into userspace: qg-psk rotates 256-bit ML-KEM-1024 encapsulated pre-shared keys every 300s out-of-band, delivering post-quantum confidentiality at wire speed.',
    color: '#34d399',
  },
  edr_lsm_block: {
    label: 'Fileless memfd_create / Rogue Socket',
    verdict: 'BPF_LSM -EPERM + Auto-VLAN 999 Isolation',
    totalLatency: '3.61 µs',
    cpuSavedVsLegacy: 'Zero userspace ptrace race window',
    summary:
      'Intercepted synchronously inside Linux eBPF LSM before the rogue process opens an outbound socket; writes an XDP drop entry automatically and seals a signed qg-audit Merkle record.',
    color: '#fbbf24',
  },
};

const HA_GUARANTEES_TABLE = [
  {
    subsystem: 'Perimeter ZTNA Gateways (qg-pep)',
    haTopology: 'Active-Active BGP ECMP + OpenBSD/FreeBSD CARP/pfsync',
    rto: '< 1.2s (CARP) / 450ms (BFD)',
    rpo: '0 packets dropped (stateful sync)',
    compliance: 'DORA Art. 11 · NIS2 Art. 21',
  },
  {
    subsystem: 'Sovereign MPLS / SR-MPLS L3VPN Backbone',
    haTopology: 'OpenBSD ldpd(8)/mpe(4) + FRR SR-MPLS TI-LFA + Linux mpls_router (0x8847 Edge Guard)',
    rto: '< 50ms TI-LFA path protection',
    rpo: 'Per-tenant VRF / rdomain isolation (zero label leak)',
    compliance: 'RFC 5036 · RFC 8660 · ANSSI SecNumCloud',
  },
  {
    subsystem: 'Policy Decision Quorum (qg-pdp)',
    haTopology: '3-Node Raft Consensus + 180s Local PEP Cache',
    rto: '< 800ms leader re-election',
    rpo: '0 policy drift (linearizable Raft)',
    compliance: 'NIST SP 800-207 · PCI-DSS Req. 1.3',
  },
  {
    subsystem: 'Hybrid PKI & Key Custody (qg-pki)',
    haTopology: 'Active-Active FIPS 140-3 L3 HSM (PKCS#11 v3.0)',
    rto: 'Instant slot failover (4h SVID buffer)',
    rpo: '0 key loss (M-of-N HSM quorum)',
    compliance: 'NIST FIPS 203–205 · ANSSI Phase 2',
  },
  {
    subsystem: 'Kernel Packet Offload (eBPF XDP)',
    haTopology: 'SmartNIC TCAM + 1M-Entry Per-CPU LRU Map',
    rto: '0 ms (atomic BPF map swap)',
    rpo: '42 Mpps sustained line-rate drop',
    compliance: 'EU EED 2023/1791 (0.27 W/Gbps)',
  },
  {
    subsystem: 'Forensic Compliance Ledger (qg-audit)',
    haTopology: 'Dual-Region WORM + Local NVMe 72h Buffer',
    rto: '0 ms data-path impact (async Merkle)',
    rpo: '0 log loss (SLH-DSA-SHA2-128s sealed)',
    compliance: 'CERT-In 180d/6h · DORA Art. 17/25',
  },
  {
    subsystem: 'ARTEX Automated Defense Control Plane (DC-01..DC-06)',
    haTopology: 'Real-Time Coverage Delta Engine + D3 Operational Topology + SOAR Playbook Repository',
    rto: '1.6s – 3.8s automated containment SLA',
    rpo: 'Continuous rule & EDR preventionPolicy audit',
    compliance: 'ARTEX Defensive Controls · MITRE ATT&CK · NIS2',
  },
  {
    subsystem: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) & Regional RPKI / SBOM Fabric',
    haTopology: '4-Node European Open-Source HSM (NetHSM / SoftHSMv2) HA Quorum + APAC/EMEA/AMER RPKI Validators + CycloneDX 1.5 Graph',
    rto: '< 2.2s route-map reject · instant HSM HA slot failover',
    rpo: 'Zero key zeroization · full hardware-to-OSS lineage',
    compliance: 'FIPS 140-3 L3 · EU CRA SBOM · RFC 6811 RPKI',
  },
];

export const SystemArchitectureView: React.FC<SystemArchitectureViewProps> = ({
  firewalls,
  edrSensors,
  onNavigateToZtna,
  onNavigateToFirewalls,
}) => {
  const { lang, t } = useI18n();
  const isFr = lang === 'fr';
  const [diagramScope, setDiagramScope] = useState<DiagramScope>('all');
  const [failoverScenario, setFailoverScenario] = useState<FailoverScenario>('nominal');
  const [packetFlowClass, setPacketFlowClass] = useState<PacketFlowClass>('pqc_tls');
  const [selectedHaNodeId, setSelectedHaNodeId] = useState<string>('qg-pep-standby');
  const [selectedZtnaDaemonId, setSelectedZtnaDaemonId] = useState<string>('ztna-pep');
  const [selectedOffloadStageId, setSelectedOffloadStageId] = useState<string>('stage-xdp');
  const [exportFeedback, setExportFeedback] = useState<string | null>(null);
  const [archSnapshots, setArchSnapshots] = useState<ArchitectureVersionSnapshot[]>(
    INITIAL_ARCHITECTURE_SNAPSHOTS
  );
  const [activeArchSnapshotId, setActiveArchSnapshotId] = useState<string>(
    INITIAL_ARCHITECTURE_SNAPSHOTS[0].id
  );

  const activeArchSnapshot = useMemo(
    () => archSnapshots.find((s) => s.id === activeArchSnapshotId) || archSnapshots[0],
    [archSnapshots, activeArchSnapshotId]
  );

  const handleRevertToSnapshot = (target: ArchitectureVersionSnapshot) => {
    const rollbackEntry: ArchitectureVersionSnapshot = {
      ...target,
      id: `snap-rb-${Date.now().toString(36)}`,
      versionTag: `${target.versionTag}-RB`,
      title: `Reverted to ${target.versionTag} — ${target.title}`,
      timestampUtc: new Date().toISOString(),
      author: 'SOC Auditor · Rollback Enforcement',
      validationStatus: 'Rollback Snapshot',
      sha256Seal: `sha256:${Math.random().toString(16).slice(2, 10)}${target.sha256Seal.slice(15, 39)}`,
      configChanges: [
        {
          scope: 'ARTEX Control',
          changeType: 'REVERTED',
          detail: `Restored validated architectural state ${target.versionTag} (ARTEX alignment ${target.artexAlignmentPct}%, ${target.activeFirewallRules} firewall rules).`,
        },
        ...target.configChanges,
      ],
    };
    setArchSnapshots((prev) => [rollbackEntry, ...prev]);
    setActiveArchSnapshotId(rollbackEntry.id);
    showFeedback(
      `Architecture state reverted to validated baseline ${target.versionTag} (${rollbackEntry.versionTag}).`
    );
  };

  const handleCaptureNewSnapshot = (title: string, summary: string) => {
    const totalRules = firewalls.reduce((acc, f) => acc + f.activeRulesCount, 0);
    const enforcingCount = firewalls.filter((f) => f.status === 'enforcing').length;
    const enabledPolicies = edrSensors.reduce(
      (acc, s) =>
        acc +
        [
          s.preventionPolicy.blockMemfdExecution,
          s.preventionPolicy.ptraceAntiInjection,
          s.preventionPolicy.autoQuarantineOnHighScore,
          s.preventionPolicy.ransomwareCanaryShield,
          s.preventionPolicy.blockUnsignedBinaries,
        ].filter(Boolean).length,
      0
    );
    const edrPct = Math.round((enabledPolicies / Math.max(1, edrSensors.length * 5)) * 100);
    const nextPatch = archSnapshots.length + 1;
    const newSnap: ArchitectureVersionSnapshot = {
      id: `snap-live-${Date.now().toString(36)}`,
      versionTag: `ARCH-v3.4.${nextPatch}`,
      title,
      timestampUtc: new Date().toISOString(),
      author: 'SOC Auditor · Live Capture',
      validator: 'Automated Integrity Seal',
      category: 'ARTEX Framework',
      validationStatus: 'Validated',
      sha256Seal: `sha256:${Date.now().toString(16)}c4e91f0b77a32d88e41c`,
      artexAlignmentPct: activeArchSnapshot?.artexAlignmentPct ?? 95,
      enforcingFirewallsCount: enforcingCount,
      activeFirewallRules: totalRules,
      edrPolicyCoveragePct: edrPct,
      rtoSlaLabel: '1.6s – 3.8s',
      artexPrimitivesTouched: ['ARTEX-DC-01', 'ARTEX-DC-02', 'ARTEX-DC-03', 'ARTEX-DC-04'],
      summary,
      configChanges: [
        {
          scope: 'Firewall Rule',
          changeType: 'HARDENED',
          detail: `Captured ${enforcingCount}/${firewalls.length} enforcing firewalls (${totalRules} active rules).`,
        },
        {
          scope: 'EDR Policy',
          changeType: 'HARDENED',
          detail: `Captured live kernel prevention policy coverage at ${edrPct}% across ${edrSensors.length} sensors.`,
        },
      ],
    };
    setArchSnapshots((prev) => [newSnap, ...prev]);
    setActiveArchSnapshotId(newSnap.id);
    showFeedback(`Captured validated snapshot ${newSnap.versionTag} into architecture history.`);
  };

  const handleDownloadArtexHandbookPdf = () => {
    const result = generateArtexOperationalHandbookPdf({
      firewalls,
      edrSensors,
      snapshots: archSnapshots,
      activeSnapshot: activeArchSnapshot,
    });
    showFeedback(
      `Downloaded ${result.filename} (${result.pageCount} pages: diagrams, ARTEX primitives & coverage benchmarks).`
    );
  };

  const haSvgRef = useRef<SVGSVGElement | null>(null);
  const ztnaSvgRef = useRef<SVGSVGElement | null>(null);
  const ebpfSvgRef = useRef<SVGSVGElement | null>(null);

  const selectedHaNode = useMemo(
    () => HA_CLUSTER_NODES.find((n) => n.id === selectedHaNodeId) || HA_CLUSTER_NODES[2],
    [selectedHaNodeId]
  );

  const selectedZtnaDaemon = useMemo(
    () => ZTNA_DAEMONS.find((d) => d.id === selectedZtnaDaemonId) || ZTNA_DAEMONS[2],
    [selectedZtnaDaemonId]
  );

  const selectedOffloadStage = useMemo(
    () => EBPF_OFFLOAD_STAGES.find((s) => s.id === selectedOffloadStageId) || EBPF_OFFLOAD_STAGES[1],
    [selectedOffloadStageId]
  );

  const liveStats = useMemo(() => {
    const enforcingFw = firewalls.filter((f) => f.status === 'enforcing').length;
    const healthySensors = edrSensors.filter((s) => s.status === 'online').length;
    return {
      enforcingFw,
      totalFw: firewalls.length,
      healthySensors,
      totalSensors: edrSensors.length,
    };
  }, [firewalls, edrSensors]);

  const showFeedback = (msg: string) => {
    setExportFeedback(msg);
    setTimeout(() => setExportFeedback(null), 4000);
  };

  const handleDownloadSvg = (ref: React.RefObject<SVGSVGElement | null>, filename: string) => {
    if (!ref.current) return;
    const serializer = new XMLSerializer();
    let source = serializer.serializeToString(ref.current);
    if (!source.includes('xmlns="http://www.w3.org/2000/svg"')) {
      source = source.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
    }
    const blob = new Blob([source], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `${filename}-${new Date().toISOString().slice(0, 10)}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showFeedback(`High-resolution vector blueprint (${filename}.svg) downloaded for investor deck.`);
  };

  const handleExportMermaid = () => {
    const mermaidDoc = `%% AegisCore / QuantumGate v3.0 — Investor Architecture Blueprint (HA Clustering, PQC-ZTNA & eBPF Offload)
flowchart TB
  subgraph INGRESS["Ingress Fabric (Dual 100GbE Anycast BGP / BFD 150ms)"]
    EDGE["Anycast BGP / ECMP Spine Routers"]
  end

  subgraph HA_DATA["Data & Enforcement Plane (Active-Active HA Clustering)"]
    PEP1["qg-pep-fra-01 (OpenBSD 7.5+ pf/relayd/pledge · CARP Master)"]
    PEP2["qg-pep-fra-02 (Debian 12 eBPF/XDP 1M LRU · Hot-Standby)"]
    PEP3["qg-pep-par-03 (FreeBSD 14.1 VNET Jail/Capsicum · Regional HA)"]
    PEP1 <-->|"CARP VIP + pfsync State (<1.2s)"| PEP2
    PEP2 <-->|"RFC 9370 IKEv2 AKE Mesh"| PEP3
  end

  subgraph ZTNA_CONTROL["Control & Post-Quantum Cryptography Plane"]
    PDP["qg-pdp 3-Node Raft Quorum (OPA/Rego · 0-100 Risk · 3m ML-DSA-65 JWT)"]
    PKI["qg-pki 4-Tier PQC CA + Dual FIPS 140-3 L3 HSM (PKCS#11 v3.0)"]
    PSK["qg-psk OOB Rotator (ML-KEM-1024 WireGuard PSK · 300s)"]
  end

  subgraph EBPF_OFFLOAD["eBPF-to-Hardware Offload Pipeline (Linux 6.8+)"]
    PHY["01. 100GbE QSFP28 PHY & SmartNIC TCAM (28 ns · 0.19 W/Gbps)"]
    XDP["02. eBPF XDP Driver Ring 1M LRU (84 ns · 42 Mpps XDP_DROP)"]
    TC["03. eBPF TC Ingress + Kernel WireGuard / AES-NI (1.4 us)"]
    LSM["04. eBPF LSM Kernel EDR (2.1 us · VLAN 999 Isolation)"]
    USER["05. Sandboxed qg-pep Hybrid TLS 1.3 (X25519+ML-KEM-768)"]
    PHY --> XDP --> TC --> LSM --> USER
    USER -.->|"kTLS AES-256-GCM Hardware Crypto Offload"| PHY
  end

  subgraph OT_IT_QUANTUM_GW["HLD-T7 · Bidirectional OT & IT Quantum Gateway (Purdue L3.5 · ISA 62443 SL-4)"]
    OTQGW["qg-ot-rupture-qgw (OpenBSD PF/relayd Protocol Break · BSI CatKDF ML-KEM-1024 + ETSI QKD 014 · ML-DSA-87)"]
  end

  subgraph AUDIT_ENCLAVES["Forensic Audit & 4-Domain Dark Enclaves"]
    AUDIT["qg-audit Dual-Region WORM Ledger (60s SLH-DSA-128s Merkle · 180d CERT-In/DORA)"]
    ENCLAVE["Domains 1-4: Corporate IT · K8s/CDE · L3.5 Quantum Protocol Rupture DMZ · OT/ICS PLCs"]
  end

  EDGE --> PEP1 & PEP2 & PEP3
  PEP1 & PEP2 --> PDP
  PEP2 --> PKI
  PEP3 --> PSK
  PDP --> AUDIT
  PEP1 & PEP2 <-->|"Zero-TCP Protocol Rupture + CatKDF"| OTQGW
  OTQGW <-->|"Sanitized FC03/04 · M-of-N HSM Maintenance"| ENCLAVE
`;
    const blob = new Blob([mermaidDoc], { type: 'text/plain;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-System-Architecture-${new Date().toISOString().slice(0, 10)}.mmd`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    showFeedback('Mermaid (.mmd) multi-plane architecture specification downloaded.');
  };

  const activePacketMeta = PACKET_FLOW_META[packetFlowClass];

  // Helpers for HA failover scenario styling
  const isPrimaryFailed = failoverScenario === 'primary_node_down';
  const isControlPartitioned = failoverScenario === 'control_partition';

  // Helper for eBPF offload flow illumination
  const isStageActive = (stageId: string) =>
    EBPF_OFFLOAD_STAGES.find((s) => s.id === stageId)?.flows.includes(packetFlowClass) ?? false;
  const isStageTerminal = (stageId: string) =>
    EBPF_OFFLOAD_STAGES.find((s) => s.id === stageId)?.terminalFor?.includes(packetFlowClass) ?? false;

  return (
    <div className="space-y-6">
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400">
            <span>
              {isFr
                ? 'QuantumGate v3.0 · Plans d’Architecture HLD / LLD (PQC & QKD)'
                : 'QuantumGate v3.0 · Architect & Investor HLD / LLD Blueprints (PQC & QKD)'}
            </span>
            <span aria-hidden="true">·</span>
            <span>
              {isFr
                ? 'NIST FIPS 203–206 · HQC-192 · ETSI GS QKD 014/015 · EuroQCI'
                : 'NIST FIPS 203–206 · HQC-192 · ETSI GS QKD 014/015 · EuroQCI'}
            </span>
          </div>
          <h1 className="text-xl font-bold text-slate-100 mt-1 flex items-center gap-2">
            <Layers className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>
              {isFr
                ? 'Architecture Système : Clusters HA, PQC-ZTNA, QKD Optique/Spatial & Offload eBPF'
                : 'System Architecture: HA Clustering, PQC-ZTNA, Optical/Space QKD & eBPF Hardware Offload'}
            </span>
          </h1>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            {isFr
              ? 'Plans d’ingénierie interactifs détaillant les clusters haute disponibilité, les passerelles ZTNA post-quantiques, la distribution quantique de clés (DV/CV/TF-QKD, ETSI 014/015, EuroQCI, BSI CatKDF) et l’offload matériel eBPF/SmartNIC.'
              : 'Interactive engineering blueprints mapping high-availability clustering nodes, three-plane post-quantum ZTNA gateways, optical and EuroQCI LEO Quantum Key Distribution (DV/CV/TF-QKD, ETSI 014/015, BSI CatKDF), and nanosecond eBPF-to-SmartNIC hardware offload paths.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex flex-wrap p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-xs">
            {(
              [
                { id: 'all', label: isFr ? 'Tous les plans (14)' : 'All Blueprints (14)' },
                {
                  id: 'graphics_docs',
                  label: isFr ? 'Studio SVG / GIF & Docs' : 'SVG / GIF & Architecture Docs',
                },
                {
                  id: 'fr_enterprise_authority',
                  label: isFr ? 'Autorité Architecte SI (FR)' : 'Enterprise Security Authority',
                },
                {
                  id: 'network_dc_referentiel',
                  label: isFr ? 'FW / F5 / LAN DC & Référentiels' : 'FW / F5 / DC LAN & Product Catalog',
                },
                {
                  id: 'hld_lld',
                  label: isFr ? 'Plans HLD & LLD (PQC + QKD)' : 'HLD & LLD Blueprints (PQC + QKD)',
                },
                { id: 'force_topology', label: isFr ? '00. Topologie Force (D3)' : '00. Live Force Topology (D3)' },
                { id: 'ha_clustering', label: isFr ? '01. Clustering HA' : '01. HA Clustering' },
                { id: 'ztna_gateway', label: isFr ? '02. Passerelle PQC-ZTNA' : '02. PQC-ZTNA Gateway' },
                { id: 'ebpf_offload', label: isFr ? '03. Offload eBPF' : '03. eBPF Offload' },
                {
                  id: 'sovereign_eu_deploy',
                  label: isFr ? '04. Déploiement Souverain UE (.zip + PQC)' : '04. Sovereign EU Deploy (.zip + PQC)',
                },
                { id: 'compute_profiler', label: t.gpuOps.profilerTabLabel },
                { id: 'graphql_playground', label: isFr ? '06. Architecte GraphQL' : '06. GraphQL Query Architect' },
                { id: 'data_lineage', label: isFr ? '07. Lignage de données' : '07. Data Lineage Graph' },
                { id: 'artex_defense_plane', label: isFr ? '08. Plan Défense ARTEX' : '08. ARTEX Defense Plane' },
                { id: 'version_history', label: isFr ? '09. Historique Versions' : '09. Version History' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setDiagramScope(opt.id)}
                className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  diagramScope === opt.id
                    ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleDownloadArtexHandbookPdf}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-semibold text-white bg-emerald-600 hover:bg-emerald-500 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isFr ? 'Manuel ARTEX (PDF)' : 'ARTEX Handbook (PDF)'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportMermaid}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
          >
            <FileCode2 className="w-3.5 h-3.5" />
            <span>{isFr ? 'Exporter Mermaid (.mmd)' : 'Export Mermaid (.mmd)'}</span>
          </button>
        </div>
      </div>

      {exportFeedback && (
        <div className="p-3 rounded-lg bg-emerald-950/30 border border-emerald-800 text-xs font-mono text-emerald-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 shrink-0" />
          <span>{exportFeedback}</span>
        </div>
      )}

      {/* Upgraded Vector SVG, Animated GIF89a Plates & Engineering Architecture Documents */}
      {(diagramScope === 'all' || diagramScope === 'graphics_docs') && (
        <ArchitectureGraphicsAndDocsStudio />
      )}

      {/* Fleet Architecture Readiness Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-slate-400">Active Enforcing Gateways</span>
            <span className="w-2 h-2 rounded-full bg-emerald-400 conn-indicator-nominal shrink-0" title="Live enforcing link state" />
          </div>
          <div className="text-xl font-bold tabular-nums text-emerald-400">
            {liveStats.enforcingFw}/{liveStats.totalFw}
          </div>
          <div className="text-[10px] text-slate-500">OpenBSD PF · FreeBSD · Linux eBPF · PAN-OS</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-slate-400">HA Failover SLA (CARP / BFD)</span>
            <span className="w-2 h-2 rounded-full bg-cyan-400 conn-indicator-cyan shrink-0" title="BFD peer quorum nominal" />
          </div>
          <div className="text-xl font-bold tabular-nums text-cyan-300">&lt; 1.2s / 450ms</div>
          <div className="text-[10px] text-slate-500">Stateful pfsync + Anycast ECMP drain</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-slate-400">XDP Early-Drop Efficiency</span>
            <span className="w-2 h-2 rounded-full bg-emerald-400 conn-indicator-nominal shrink-0" title="eBPF datapath active" />
          </div>
          <div className="text-xl font-bold tabular-nums text-emerald-400">84 ns · 0.27 W/Gbps</div>
          <div className="text-[10px] text-slate-500">42 Mpps NIC ring drop · 0 sk_buff alloc</div>
        </div>
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1">
          <div className="flex items-center justify-between">
            <span className="text-[10px] text-slate-400">Protected Kernel EDR Nodes</span>
            <span
              className={`w-2 h-2 rounded-full shrink-0 ${
                liveStats.healthySensors < liveStats.totalSensors
                  ? 'bg-amber-400 conn-indicator-warning'
                  : 'bg-emerald-400 conn-indicator-nominal'
              }`}
              title="EDR sensor fleet link state"
            />
          </div>
          <div className="text-xl font-bold tabular-nums text-slate-100">
            {liveStats.healthySensors}/{liveStats.totalSensors}
          </div>
          <div className="text-[10px] text-slate-500">eBPF LSM · Capsicum · TPM 2.0 attested</div>
        </div>
      </div>

      {/* Autorité Architecture Cybersécurité d'Entreprise Senior (France · Sûreté, Production & Secteurs Stratégiques) */}
      {(diagramScope === 'all' || diagramScope === 'fr_enterprise_authority') && (
        <FrenchEnterpriseArchitectAuthorityConsole />
      )}

      {/* Référentiel Expert Firewall (Palo Alto, Fortinet, Check Point), F5 BIG-IP, LAN DC (Cisco, Arista, OSPF/BGP, VXLAN/EVPN), Docs & Reporting */}
      {(diagramScope === 'all' || diagramScope === 'network_dc_referentiel') && (
        <EnterpriseNetworkSecurityStackConsole />
      )}

      {/* High-Level Design (HLD) & Low-Level Design (LLD) Enterprise Architecture Workbench */}
      {(diagramScope === 'all' || diagramScope === 'hld_lld') && (
        <ArchitectureHldLldBlueprintPanel firewalls={firewalls} edrSensors={edrSensors} />
      )}

      {/* Interactive D3.js Force-Directed Network Topology Graph (Firewalls <-> DMZ Gateways <-> EDR Nodes) */}
      {(diagramScope === 'all' || diagramScope === 'force_topology') && (
        <SystemArchitectureForceTopologyD3 firewalls={firewalls} edrSensors={edrSensors} />
      )}

      {/* GraphQL Schema Explorer & Interactive Query Testing Playground */}
      {(diagramScope === 'all' || diagramScope === 'graphql_playground') && (
        <GraphqlSchemaExplorerPlayground />
      )}

      {/* Interactive D3.js Data Lineage Graph (GraphQL <-> PostgreSQL <-> Firestore) */}
      {(diagramScope === 'all' || diagramScope === 'data_lineage') && (
        <DataLineageGraphPanel />
      )}

      {/* ARTEX Defensive Control Plane & Operational Topology Blueprint */}
      {(diagramScope === 'all' || diagramScope === 'artex_defense_plane') && (
        <ArtexOperationalTopologyMapD3 firewalls={firewalls} edrSensors={edrSensors} />
      )}

      {/* System Architecture Version History & Validated Snapshot Rollback Ledger */}
      {(diagramScope === 'all' || diagramScope === 'version_history') && (
        <SystemArchitectureVersionHistoryPanel
          firewalls={firewalls}
          edrSensors={edrSensors}
          snapshots={archSnapshots}
          activeSnapshotId={activeArchSnapshotId}
          onSelectActiveSnapshot={(snap) => setActiveArchSnapshotId(snap.id)}
          onRevertToSnapshot={handleRevertToSnapshot}
          onCaptureNewSnapshot={handleCaptureNewSnapshot}
        />
      )}

      {/* ===================================================================
          DIAGRAM 01: HIGH-AVAILABILITY CLUSTERING & FAILOVER TOPOLOGY
          =================================================================== */}
      {(diagramScope === 'all' || diagramScope === 'ha_clustering') && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <div className="text-[10px] font-mono text-cyan-400">
                  Blueprint 01 · Active-Active Multi-OS Clustering
                </div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                  <Network className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>High-Availability Clustering Nodes &amp; Multi-Region Failover Topology</span>
                </h2>
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <div className="flex flex-wrap items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
                  {(
                    [
                      { id: 'nominal', label: 'Nominal Active-Active' },
                      { id: 'primary_node_down', label: 'Simulate Primary Failure' },
                      { id: 'control_partition', label: 'Control Partition' },
                    ] as const
                  ).map((sc) => (
                    <button
                      key={sc.id}
                      type="button"
                      onClick={() => setFailoverScenario(sc.id)}
                      className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap ${
                        failoverScenario === sc.id
                          ? sc.id === 'nominal'
                            ? 'bg-emerald-950 text-emerald-300 font-bold border border-emerald-800'
                            : 'bg-amber-950 text-amber-300 font-bold border border-amber-800'
                          : 'text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {sc.label}
                    </button>
                  ))}
                </div>
                <button
                  type="button"
                  onClick={() => handleDownloadSvg(haSvgRef, 'AegisCore-HA-Clustering-Blueprint')}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-mono text-slate-300 hover:text-cyan-300 bg-slate-950 border border-slate-800 rounded-lg transition-colors whitespace-nowrap"
                  title="Download HA Clustering Blueprint as Vector SVG"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>SVG</span>
                </button>
              </div>
            </div>

            {/* Failover Telemetry Status Strip */}
            <div className="px-3.5 py-2.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono flex flex-wrap items-center justify-between gap-2">
              <span className="text-slate-300">
                Cluster State:{' '}
                <strong className={failoverScenario === 'nominal' ? 'text-emerald-400' : 'text-amber-300'}>
                  {failoverScenario === 'nominal'
                    ? 'All 3 regional PEPs + 3-Node Raft Quorum + Active-Active HSM healthy (0 packet loss).'
                    : isPrimaryFailed
                      ? 'qg-pep-fra-01 OFFLINE — CARP + BGP BFD shifted 100% ingress to qg-pep-fra-02 (eBPF/XDP) in 450ms.'
                      : 'Control plane partitioned — PEPs enforcing 180s fail-safe cached OPA policies & 4h ML-DSA SVIDs.'}
                </strong>
              </span>
              {failoverScenario !== 'nominal' && (
                <button
                  type="button"
                  onClick={() => setFailoverScenario('nominal')}
                  className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 whitespace-nowrap"
                >
                  <RefreshCw className="w-3 h-3" />
                  <span>Restore Nominal</span>
                </button>
              )}
            </div>

            {/* High-Fidelity Custom React SVG: HA Clustering & Failover */}
            <div className="w-full overflow-x-auto bg-slate-950 border border-slate-800 rounded-lg p-3">
              <svg
                ref={haSvgRef}
                width={1060}
                height={520}
                viewBox="0 0 1060 520"
                preserveAspectRatio="xMidYMid meet"
                className="block w-full h-auto aspect-[1060/520] min-w-[760px] select-none"
                role="img"
                aria-label="High-availability multi-region clustering and failover architecture diagram"
              >
                <defs>
                  <pattern id="haGrid" width="24" height="24" patternUnits="userSpaceOnUse">
                    <circle cx="1" cy="1" r="0.85" fill="#1e293b" />
                  </pattern>
                  <marker id="haArrowCyan" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#22d3ee" />
                  </marker>
                  <marker id="haArrowEmerald" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#34d399" />
                  </marker>
                  <marker id="haArrowAmber" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#fbbf24" />
                  </marker>
                  <marker id="haArrowPurple" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#a78bfa" />
                  </marker>
                  <marker id="haArrowMuted" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#475569" />
                  </marker>
                </defs>

                <rect x="0" y="0" width="1060" height="520" rx="8" fill="#020617" />
                <rect x="0" y="0" width="1060" height="520" rx="8" fill="url(#haGrid)" />

                {/* Architectural Zone Bands */}
                <rect x="16" y="14" width="1028" height="84" rx="8" fill="#0f172a" fillOpacity="0.65" stroke="#1e293b" />
                <text x="28" y="31" fill="#38bdf8" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  ZONE 1 · DUAL-HOMED ANYCAST BGP / ECMP INGRESS FABRIC (200 GBPS)
                </text>

                <rect x="16" y="114" width="1028" height="128" rx="8" fill="#083344" fillOpacity="0.22" stroke="#164e63" strokeOpacity="0.7" />
                <text x="28" y="131" fill="#22d3ee" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  ZONE 2 · ACTIVE-ACTIVE MULTI-OS HA ENFORCEMENT CLUSTER (CARP + PFSYNC + RFC 9370 MESH)
                </text>

                <rect x="16" y="258" width="1028" height="118" rx="8" fill="#1e1b4b" fillOpacity="0.24" stroke="#312e81" strokeOpacity="0.75" />
                <text x="28" y="275" fill="#a78bfa" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  ZONE 3 · CONTROL QUORUM &amp; ACTIVE-ACTIVE FIPS 140-3 L3 HSM ROOT OF TRUST
                </text>

                <rect x="16" y="392" width="1028" height="112" rx="8" fill="#064e3b" fillOpacity="0.18" stroke="#065f46" strokeOpacity="0.7" />
                <text x="28" y="409" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  ZONE 4 · IMMUTABLE SLH-DSA AUDIT LEDGER &amp; 4-DOMAIN PROTECTED ENCLAVES
                </text>

                {/* Connectors: Ingress -> HA PEPs */}
                <path
                  d="M 420 84 C 330 105, 200 105, 195 144"
                  fill="none"
                  stroke={isPrimaryFailed ? '#475569' : '#22d3ee'}
                  strokeWidth={isPrimaryFailed ? 1.3 : 2}
                  strokeDasharray={isPrimaryFailed ? '5 4' : undefined}
                  className={isPrimaryFailed ? '' : 'packet-flow-stream'}
                  markerEnd={isPrimaryFailed ? 'url(#haArrowMuted)' : 'url(#haArrowCyan)'}
                />
                <text x="268" y="109" fill={isPrimaryFailed ? '#64748b' : '#cbd5e1'} fontSize="9" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  {isPrimaryFailed ? 'BFD DRAINED (450ms)' : 'BGP ECMP Primary'}
                </text>

                <path
                  d="M 530 84 L 530 144"
                  fill="none"
                  stroke={isPrimaryFailed ? '#fbbf24' : '#22d3ee'}
                  strokeWidth={isPrimaryFailed ? 3 : 2}
                  className={isPrimaryFailed ? 'packet-flow-stream-fast' : 'packet-flow-stream'}
                  markerEnd={isPrimaryFailed ? 'url(#haArrowAmber)' : 'url(#haArrowCyan)'}
                />
                <text x="530" y="109" fill={isPrimaryFailed ? '#fbbf24' : '#cbd5e1'} fontSize="9" fontFamily="ui-monospace, monospace" fontWeight={isPrimaryFailed ? '700' : '400'} textAnchor="middle">
                  {isPrimaryFailed ? '100% FAILOVER TAKEOVER' : 'ECMP Active-Active'}
                </text>

                <path
                  d="M 640 84 C 740 105, 860 105, 865 144"
                  fill="none"
                  stroke="#22d3ee"
                  strokeWidth="2"
                  className="packet-flow-stream"
                  markerEnd="url(#haArrowCyan)"
                />
                <text x="795" y="109" fill="#cbd5e1" fontSize="9" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  Paris Regional Ingress
                </text>

                {/* Horizontal HA State Sync Links */}
                <line
                  x1="340"
                  y1="186"
                  x2="384"
                  y2="186"
                  stroke={isPrimaryFailed ? '#fb7185' : '#34d399'}
                  strokeWidth="2"
                  strokeDasharray="5 3"
                  className={isPrimaryFailed ? 'packet-flow-stream-degraded' : 'packet-flow-stream'}
                  markerEnd={isPrimaryFailed ? 'url(#haArrowMuted)' : 'url(#haArrowEmerald)'}
                />
                <text x="362" y="176" fill={isPrimaryFailed ? '#fb7185' : '#34d399'} fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  CARP
                </text>
                <text x="362" y="200" fill="#94a3b8" fontSize="8" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  pfsync
                </text>

                <line
                  x1="676"
                  y1="186"
                  x2="720"
                  y2="186"
                  stroke={isPrimaryFailed ? '#fbbf24' : '#34d399'}
                  strokeWidth={isPrimaryFailed ? 2.6 : 2}
                  strokeDasharray="5 3"
                  className={isPrimaryFailed ? 'packet-flow-stream-fast' : 'packet-flow-stream'}
                  markerEnd={isPrimaryFailed ? 'url(#haArrowAmber)' : 'url(#haArrowEmerald)'}
                />
                <text x="698" y="176" fill={isPrimaryFailed ? '#fbbf24' : '#34d399'} fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  RFC9370
                </text>
                <text x="698" y="200" fill="#94a3b8" fontSize="8" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  PQC Mesh
                </text>

                {/* Enforcement -> Control Quorum Links */}
                <path
                  d="M 195 228 L 265 288"
                  fill="none"
                  stroke={isPrimaryFailed || isControlPartitioned ? '#475569' : '#a78bfa'}
                  strokeWidth="1.6"
                  strokeDasharray={isPrimaryFailed || isControlPartitioned ? '4 4' : 'none'}
                  markerEnd={isPrimaryFailed || isControlPartitioned ? 'url(#haArrowMuted)' : 'url(#haArrowPurple)'}
                />
                <path
                  d="M 510 228 L 365 288"
                  fill="none"
                  stroke={isControlPartitioned ? '#475569' : '#a78bfa'}
                  strokeWidth="1.8"
                  strokeDasharray={isControlPartitioned ? '4 4' : 'none'}
                  markerEnd={isControlPartitioned ? 'url(#haArrowMuted)' : 'url(#haArrowPurple)'}
                />
                <path
                  d="M 555 228 L 690 288"
                  fill="none"
                  stroke={isControlPartitioned ? '#475569' : '#a78bfa'}
                  strokeWidth="1.8"
                  strokeDasharray={isControlPartitioned ? '4 4' : 'none'}
                  markerEnd={isControlPartitioned ? 'url(#haArrowMuted)' : 'url(#haArrowPurple)'}
                />
                <path
                  d="M 865 228 L 810 288"
                  fill="none"
                  stroke={isControlPartitioned ? '#475569' : '#a78bfa'}
                  strokeWidth="1.8"
                  strokeDasharray={isControlPartitioned ? '4 4' : 'none'}
                  markerEnd={isControlPartitioned ? 'url(#haArrowMuted)' : 'url(#haArrowPurple)'}
                />

                {/* Control / Data -> Audit & Enclaves */}
                <path
                  d="M 285 362 L 285 422"
                  fill="none"
                  stroke={isControlPartitioned ? '#fbbf24' : '#34d399'}
                  strokeWidth="1.8"
                  strokeDasharray={isControlPartitioned ? '4 3' : 'none'}
                  markerEnd={isControlPartitioned ? 'url(#haArrowAmber)' : 'url(#haArrowEmerald)'}
                />
                <text x="295" y="384" fill="#94a3b8" fontSize="8.5" fontFamily="ui-monospace, monospace">
                  {isControlPartitioned ? '72h NVMe Ring Buffer' : '60s SLH-DSA Merkle Commit'}
                </text>

                <path
                  d="M 530 228 C 530 340, 620 382, 725 422"
                  fill="none"
                  stroke={isPrimaryFailed ? '#fbbf24' : '#22d3ee'}
                  strokeWidth={isPrimaryFailed ? 2.6 : 1.9}
                  markerEnd={isPrimaryFailed ? 'url(#haArrowAmber)' : 'url(#haArrowCyan)'}
                />
                <path
                  d="M 920 228 C 960 320, 940 385, 860 422"
                  fill="none"
                  stroke="#22d3ee"
                  strokeWidth="1.9"
                  markerEnd="url(#haArrowCyan)"
                />

                {/* NODE: Anycast Edge */}
                <g onClick={() => setSelectedHaNodeId('anycast-edge')} className="cursor-pointer">
                  <rect
                    x="370"
                    y="38"
                    width="320"
                    height="48"
                    rx="7"
                    fill={selectedHaNodeId === 'anycast-edge' ? '#0f172a' : '#020617'}
                    stroke={selectedHaNodeId === 'anycast-edge' ? '#ffffff' : '#38bdf8'}
                    strokeWidth={selectedHaNodeId === 'anycast-edge' ? 2.2 : 1.4}
                  />
                  <text x="384" y="58" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                    Anycast BGP / ECMP Spine Edge
                  </text>
                  <text x="676" y="57" fill="#34d399" fontSize="9" fontWeight="700" fontFamily="ui-monospace, monospace" textAnchor="end">
                    ACTIVE
                  </text>
                  <text x="384" y="75" fill="#94a3b8" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    Dual 100GbE · BFD 150ms · RPKI + TCP-AO
                  </text>
                </g>

                {/* NODE: Primary PEP Frankfurt-01 */}
                <g onClick={() => setSelectedHaNodeId('qg-pep-primary')} className="cursor-pointer">
                  <rect
                    x="48"
                    y="146"
                    width="290"
                    height="82"
                    rx="8"
                    fill={isPrimaryFailed ? '#4c0519' : selectedHaNodeId === 'qg-pep-primary' ? '#0f172a' : '#020617'}
                    stroke={isPrimaryFailed ? '#fb7185' : selectedHaNodeId === 'qg-pep-primary' ? '#ffffff' : '#22d3ee'}
                    strokeWidth={selectedHaNodeId === 'qg-pep-primary' ? 2.2 : 1.5}
                    strokeDasharray={isPrimaryFailed ? '6 3' : 'none'}
                  />
                  <text x="62" y="168" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                    qg-pep-fra-01 (Primary)
                  </text>
                  <text x="326" y="167" fill={isPrimaryFailed ? '#fb7185' : '#34d399'} fontSize="9" fontWeight="700" fontFamily="ui-monospace, monospace" textAnchor="end">
                    {isPrimaryFailed ? 'NODE DOWN' : 'CARP MASTER'}
                  </text>
                  <text x="62" y="186" fill="#22d3ee" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    OpenBSD 7.5+ · pf(4) · relayd(8) · pledge(2)
                  </text>
                  <text x="62" y="203" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    X25519+ML-KEM-768 · 40 Gbps · 28 Mpps
                  </text>
                  <text x="62" y="218" fill="#64748b" fontSize="8.5" fontFamily="ui-monospace, monospace">
                    Zone: Frankfurt-AZ1 · FIPS 203/204
                  </text>
                </g>

                {/* NODE: Hot-Standby PEP Frankfurt-02 */}
                <g onClick={() => setSelectedHaNodeId('qg-pep-standby')} className="cursor-pointer">
                  <rect
                    x="386"
                    y="146"
                    width="288"
                    height="82"
                    rx="8"
                    fill={selectedHaNodeId === 'qg-pep-standby' ? '#0f172a' : '#020617'}
                    stroke={isPrimaryFailed ? '#fbbf24' : selectedHaNodeId === 'qg-pep-standby' ? '#ffffff' : '#22d3ee'}
                    strokeWidth={selectedHaNodeId === 'qg-pep-standby' || isPrimaryFailed ? 2.4 : 1.5}
                  />
                  <text x="400" y="168" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                    qg-pep-fra-02 (Hot-Standby)
                  </text>
                  <text x="662" y="167" fill={isPrimaryFailed ? '#fbbf24' : '#34d399'} fontSize="9" fontWeight="700" fontFamily="ui-monospace, monospace" textAnchor="end">
                    {isPrimaryFailed ? 'PROMOTED' : 'ACTIVE-ACTIVE'}
                  </text>
                  <text x="400" y="186" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    Debian 12 · eBPF/XDP 1M LRU · kTLS NIC
                  </text>
                  <text x="400" y="203" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    84 ns Drop · 100 Gbps · 0.27 W/Gbps
                  </text>
                  <text x="400" y="218" fill="#64748b" fontSize="8.5" fontFamily="ui-monospace, monospace">
                    Zone: Frankfurt-AZ2 · SmartNIC Offload
                  </text>
                </g>

                {/* NODE: Regional HA PEP Paris-03 */}
                <g onClick={() => setSelectedHaNodeId('qg-pep-regional')} className="cursor-pointer">
                  <rect
                    x="722"
                    y="146"
                    width="290"
                    height="82"
                    rx="8"
                    fill={selectedHaNodeId === 'qg-pep-regional' ? '#0f172a' : '#020617'}
                    stroke={selectedHaNodeId === 'qg-pep-regional' ? '#ffffff' : '#22d3ee'}
                    strokeWidth={selectedHaNodeId === 'qg-pep-regional' ? 2.2 : 1.5}
                  />
                  <text x="736" y="168" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                    qg-pep-par-03 (Regional HA)
                  </text>
                  <text x="1000" y="167" fill="#34d399" fontSize="9" fontWeight="700" fontFamily="ui-monospace, monospace" textAnchor="end">
                    ACTIVE
                  </text>
                  <text x="736" y="186" fill="#22d3ee" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    FreeBSD 14.1 · VNET Jail(8) · Capsicum(4)
                  </text>
                  <text x="736" y="203" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    RFC 9370 IKEv2 + WireGuard ML-KEM PSK
                  </text>
                  <text x="736" y="218" fill="#64748b" fontSize="8.5" fontFamily="ui-monospace, monospace">
                    Zone: Paris SecNumCloud · OT/ICS Link
                  </text>
                </g>

                {/* NODE: 3-Node Raft Quorum */}
                <g onClick={() => setSelectedHaNodeId('qg-pdp-quorum')} className="cursor-pointer">
                  <rect
                    x="80"
                    y="290"
                    width="410"
                    height="72"
                    rx="8"
                    fill={selectedHaNodeId === 'qg-pdp-quorum' ? '#0f172a' : '#020617'}
                    stroke={isControlPartitioned ? '#fbbf24' : selectedHaNodeId === 'qg-pdp-quorum' ? '#ffffff' : '#a78bfa'}
                    strokeWidth={selectedHaNodeId === 'qg-pdp-quorum' ? 2.2 : 1.5}
                  />
                  <text x="96" y="312" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                    qg-pdp 3-Node Raft Consensus Quorum (FR / DE / SE)
                  </text>
                  <text x="476" y="311" fill={isControlPartitioned ? '#fbbf24' : '#34d399'} fontSize="9" fontWeight="700" fontFamily="ui-monospace, monospace" textAnchor="end">
                    {isControlPartitioned ? 'CACHED 180s TTL' : 'QUORUM 3/3'}
                  </text>
                  <text x="96" y="330" fill="#c4b5fd" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    OPA/Rego Policy · 0–100 Continuous Risk · 85K decisions/sec
                  </text>
                  <text x="96" y="348" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    Leader re-election &lt; 800ms · Signed ML-DSA-65 JWT (3m TTL)
                  </text>
                </g>

                {/* NODE: Dual FIPS 140-3 HSM */}
                <g onClick={() => setSelectedHaNodeId('qg-pki-hsm')} className="cursor-pointer">
                  <rect
                    x="570"
                    y="290"
                    width="410"
                    height="72"
                    rx="8"
                    fill={selectedHaNodeId === 'qg-pki-hsm' ? '#0f172a' : '#020617'}
                    stroke={isControlPartitioned ? '#fbbf24' : selectedHaNodeId === 'qg-pki-hsm' ? '#ffffff' : '#a78bfa'}
                    strokeWidth={selectedHaNodeId === 'qg-pki-hsm' ? 2.2 : 1.5}
                  />
                  <text x="586" y="312" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                    qg-pki + Dual Active-Active FIPS 140-3 L3 HSM
                  </text>
                  <text x="966" y="311" fill={isControlPartitioned ? '#fbbf24' : '#34d399'} fontSize="9" fontWeight="700" fontFamily="ui-monospace, monospace" textAnchor="end">
                    {isControlPartitioned ? '4h SVID BUFFER' : 'HSM HA SYNC'}
                  </text>
                  <text x="586" y="330" fill="#c4b5fd" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    PKCS#11 v3.0 · Open-Source HSM (Nitrokey NetHSM / CrypTech) 7 / Utimaco Se · CKA_EXTRACTABLE=FALSE
                  </text>
                  <text x="586" y="348" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    ML-DSA-87 Offline Root · SPIFFE SVIDs · 300s ML-KEM-1024 PSK
                  </text>
                </g>

                {/* NODE: Dual-Region Audit Ledger */}
                <g onClick={() => setSelectedHaNodeId('qg-audit-ledger')} className="cursor-pointer">
                  <rect
                    x="80"
                    y="424"
                    width="410"
                    height="66"
                    rx="8"
                    fill={selectedHaNodeId === 'qg-audit-ledger' ? '#0f172a' : '#020617'}
                    stroke={selectedHaNodeId === 'qg-audit-ledger' ? '#ffffff' : '#34d399'}
                    strokeWidth={selectedHaNodeId === 'qg-audit-ledger' ? 2.2 : 1.5}
                  />
                  <text x="96" y="446" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                    qg-audit Dual-Region WORM Merkle Ledger
                  </text>
                  <text x="476" y="445" fill="#34d399" fontSize="9" fontWeight="700" fontFamily="ui-monospace, monospace" textAnchor="end">
                    SEALED
                  </text>
                  <text x="96" y="464" fill="#6ee7b7" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    SLH-DSA-SHA2-128s (FIPS 205) · 60s Merkle Batch · NTS Stratum-1
                  </text>
                  <text x="96" y="480" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    180d CERT-In · DORA Art. 17/25 · 72h Local NVMe Buffer
                  </text>
                </g>

                {/* NODE: 4-Domain Enclaves */}
                <rect x="570" y="424" width="410" height="66" rx="8" fill="#020617" stroke="#10b981" strokeWidth="1.4" />
                <text x="586" y="446" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="system-ui, sans-serif">
                  4-Domain Dark Protected Enclaves (Zero Public IPs)
                </text>
                <text x="586" y="464" fill="#67e8f9" fontSize="9.5" fontFamily="ui-monospace, monospace">
                  [D1] Enterprise IT · [D2] Sovereign K8s/CDE · [D3] L3.5 Diode · [D4] OT/ICS
                </text>
                <text x="586" y="480" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                  Outbound-Only App Connectors · &lt; 20 µs East-West Cilium / VLAN 999
                </text>
              </svg>
            </div>
          </div>

          {/* Right HA Node Inspector */}
          <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-5">
            <div className="space-y-4">
              <div className="pb-3 border-b border-slate-800 space-y-1">
                <div className="text-[10px] font-mono text-cyan-400">
                  Selected HA Node · {selectedHaNode.plane}
                </div>
                <h3 className="text-base font-bold text-slate-100">{selectedHaNode.label}</h3>
                <div className="text-xs font-mono text-slate-400">{selectedHaNode.sublabel}</div>
              </div>

              <dl className="space-y-3 text-xs">
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">OS &amp; Sandbox Runtime</dt>
                  <dd className="text-slate-200 font-medium mt-0.5">{selectedHaNode.osRuntime}</dd>
                </div>
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">HA Clustering Mechanism</dt>
                  <dd className="text-slate-200 mt-0.5">{selectedHaNode.haMechanism}</dd>
                </div>
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">Post-Quantum Cryptography</dt>
                  <dd className="text-cyan-300 font-mono text-[11px] mt-0.5">{selectedHaNode.cryptoSuite}</dd>
                </div>
                <div className="grid grid-cols-2 gap-3 pb-2.5 border-b border-slate-800/80 font-mono">
                  <div>
                    <dt className="text-[10px] text-slate-500">Latency Budget</dt>
                    <dd className="text-emerald-400 font-semibold tabular-nums mt-0.5">
                      {selectedHaNode.latencyBudget}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[10px] text-slate-500">Throughput Ceiling</dt>
                    <dd className="text-slate-200 font-semibold tabular-nums mt-0.5">
                      {selectedHaNode.throughputCeiling}
                    </dd>
                  </div>
                </div>
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">Failover Guarantee</dt>
                  <dd className="text-slate-300 leading-relaxed mt-0.5">{selectedHaNode.failoverBehavior}</dd>
                </div>
                <div>
                  <dt className="text-[10px] font-mono text-slate-500">Mapped Regulatory Controls</dt>
                  <dd className="text-slate-300 font-mono text-[11px] mt-1">
                    {selectedHaNode.complianceRefs.join(' · ')}
                  </dd>
                </div>
              </dl>
            </div>

            <div className="pt-3 border-t border-slate-800 flex flex-wrap gap-2">
              {onNavigateToZtna && (
                <button
                  type="button"
                  onClick={onNavigateToZtna}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-mono font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap"
                >
                  <Lock className="w-3.5 h-3.5" />
                  <span>Open ZTNA Console</span>
                </button>
              )}
              {onNavigateToFirewalls && (
                <button
                  type="button"
                  onClick={onNavigateToFirewalls}
                  className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-mono font-semibold text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
                >
                  <Shield className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Inspect Firewalls</span>
                </button>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================
          DIAGRAM 02: QUANTUMGATE PQC-ZTNA GATEWAY & 3-PLANE CRYPTOGRAPHY
          =================================================================== */}
      {(diagramScope === 'all' || diagramScope === 'ztna_gateway') && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <div className="text-[10px] font-mono text-emerald-400">
                  Blueprint 02 · NIST SP 800-207 + FIPS 203 / 204 / 205
                </div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                  <KeyRound className="w-4 h-4 text-emerald-400 shrink-0" />
                  <span>QuantumGate PQC-ZTNA Gateway &amp; 3-Plane Cryptographic Isolation</span>
                </h2>
              </div>

              <div className="flex items-center gap-2">
                <span className="text-[11px] font-mono text-slate-400 hidden sm:inline">
                  Click any daemon to inspect protocol &amp; investor moat
                </span>
                <button
                  type="button"
                  onClick={() => handleDownloadSvg(ztnaSvgRef, 'AegisCore-PQC-ZTNA-Gateway-Blueprint')}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-mono text-slate-300 hover:text-cyan-300 bg-slate-950 border border-slate-800 rounded-lg transition-colors whitespace-nowrap"
                  title="Download ZTNA Gateway Blueprint as Vector SVG"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>SVG</span>
                </button>
              </div>
            </div>

            <div className="w-full overflow-x-auto bg-slate-950 border border-slate-800 rounded-lg p-3">
              <svg
                ref={ztnaSvgRef}
                width={1060}
                height={440}
                viewBox="0 0 1060 440"
                preserveAspectRatio="xMidYMid meet"
                className="block w-full h-auto aspect-[1060/440] min-w-[760px] select-none"
                role="img"
                aria-label="QuantumGate post-quantum ZTNA gateway and 3-plane cryptographic architecture diagram"
              >
                <defs>
                  <pattern id="ztnaGrid" width="24" height="24" patternUnits="userSpaceOnUse">
                    <circle cx="1" cy="1" r="0.85" fill="#1e293b" />
                  </pattern>
                  <marker id="ztArrowCyan" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#22d3ee" />
                  </marker>
                  <marker id="ztArrowEmerald" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#34d399" />
                  </marker>
                  <marker id="ztArrowAmber" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#fbbf24" />
                  </marker>
                </defs>

                <rect x="0" y="0" width="1060" height="440" rx="8" fill="#020617" />
                <rect x="0" y="0" width="1060" height="440" rx="8" fill="url(#ztnaGrid)" />

                {/* 3 Planes */}
                <rect x="16" y="14" width="1028" height="118" rx="8" fill="#0f172a" fillOpacity="0.7" stroke="#1e293b" />
                <text x="28" y="32" fill="#38bdf8" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  CONTROL PLANE — CONTINUOUS POSTURE ATTESTATION, RISK ENGINE &amp; 4-TIER PQC PKI
                </text>

                <rect x="16" y="148" width="1028" height="150" rx="8" fill="#064e3b" fillOpacity="0.18" stroke="#065f46" strokeOpacity="0.8" />
                <text x="28" y="166" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  DATA PLANE — HYBRID TLS 1.3 (X25519 + ML-KEM-768), KERNEL ENFORCEMENT &amp; DARK CONNECTORS
                </text>

                <rect x="16" y="314" width="1028" height="110" rx="8" fill="#451a03" fillOpacity="0.18" stroke="#78350f" strokeOpacity="0.7" />
                <text x="28" y="332" fill="#fbbf24" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  MANAGEMENT &amp; HSM ROOT PLANE — PKCS#11 v3.0 KEY CUSTODY &amp; SLH-DSA MERKLE AUDIT
                </text>

                {/* Horizontal Data Path Arrows */}
                <line x1="188" y1="230" x2="246" y2="230" stroke="#34d399" strokeWidth="2.2" markerEnd="url(#ztArrowEmerald)" />
                <text x="217" y="218" fill="#6ee7b7" fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  ML-KEM
                </text>
                <text x="217" y="244" fill="#94a3b8" fontSize="8" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  TLS 1.3
                </text>

                <line x1="516" y1="230" x2="574" y2="230" stroke="#34d399" strokeWidth="2.2" markerEnd="url(#ztArrowEmerald)" />
                <text x="545" y="218" fill="#6ee7b7" fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  pf / XDP
                </text>
                <text x="545" y="244" fill="#94a3b8" fontSize="8" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  Tagged
                </text>

                <line x1="824" y1="230" x2="868" y2="230" stroke="#22d3ee" strokeWidth="2.2" className="packet-flow-stream" markerEnd="url(#ztArrowCyan)" />
                <text x="846" y="218" fill="#67e8f9" fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  mTLS
                </text>

                {/* Vertical Control <-> Data Links */}
                <line x1="382" y1="118" x2="382" y2="184" stroke="#22d3ee" strokeWidth="1.8" strokeDasharray="5 3" className="packet-flow-stream" markerEnd="url(#ztArrowCyan)" />
                <text x="390" y="143" fill="#67e8f9" fontSize="8.5" fontFamily="ui-monospace, monospace">
                  ML-DSA-65 JWT (3m TTL)
                </text>

                <line x1="700" y1="118" x2="700" y2="184" stroke="#22d3ee" strokeWidth="1.8" strokeDasharray="5 3" className="packet-flow-stream" markerEnd="url(#ztArrowCyan)" />
                <text x="708" y="143" fill="#67e8f9" fontSize="8.5" fontFamily="ui-monospace, monospace">
                  SPIFFE SVIDs + OCSP
                </text>

                {/* Data -> Management Audit / HSM Links */}
                <line x1="382" y1="278" x2="382" y2="344" stroke="#fbbf24" strokeWidth="1.8" strokeDasharray="4 3" className="packet-flow-stream" markerEnd="url(#ztArrowAmber)" />
                <text x="390" y="308" fill="#fcd34d" fontSize="8.5" fontFamily="ui-monospace, monospace">
                  NATS JetStream Telemetry
                </text>

                <line x1="700" y1="278" x2="700" y2="344" stroke="#fbbf24" strokeWidth="1.8" strokeDasharray="4 3" className="packet-flow-stream" markerEnd="url(#ztArrowAmber)" />
                <text x="708" y="308" fill="#fcd34d" fontSize="8.5" fontFamily="ui-monospace, monospace">
                  PKCS#11 v3.0 HSM Sign
                </text>

                {/* Control Plane Node 1: qg-pdp */}
                <g onClick={() => setSelectedZtnaDaemonId('ztna-pdp')} className="cursor-pointer">
                  <rect
                    x="248"
                    y="44"
                    width="270"
                    height="72"
                    rx="8"
                    fill={selectedZtnaDaemonId === 'ztna-pdp' ? '#083344' : '#020617'}
                    stroke={selectedZtnaDaemonId === 'ztna-pdp' ? '#ffffff' : '#22d3ee'}
                    strokeWidth={selectedZtnaDaemonId === 'ztna-pdp' ? 2.2 : 1.5}
                  />
                  <text x="262" y="65" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="ui-monospace, monospace">
                    qg-pdp · Policy Decision Point
                  </text>
                  <text x="262" y="83" fill="#22d3ee" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    0–100 Continuous Risk (Auth · EDR · UEBA)
                  </text>
                  <text x="262" y="101" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    Issues 3m ML-DSA-65 JWT · 50K tokens/sec
                  </text>
                </g>

                {/* Control Plane Node 2: qg-pki */}
                <g onClick={() => setSelectedZtnaDaemonId('ztna-pki')} className="cursor-pointer">
                  <rect
                    x="576"
                    y="44"
                    width="280"
                    height="72"
                    rx="8"
                    fill={selectedZtnaDaemonId === 'ztna-pki' ? '#083344' : '#020617'}
                    stroke={selectedZtnaDaemonId === 'ztna-pki' ? '#ffffff' : '#22d3ee'}
                    strokeWidth={selectedZtnaDaemonId === 'ztna-pki' ? 2.2 : 1.5}
                  />
                  <text x="590" y="65" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="ui-monospace, monospace">
                    qg-pki · 4-Tier PQC CA &amp; SPIRE
                  </text>
                  <text x="590" y="83" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    Offline ML-DSA-87 Root · Dual Hybrid Certs
                  </text>
                  <text x="590" y="101" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    1h Workload SVIDs · 15m OCSP Stapling
                  </text>
                </g>

                {/* Untrusted Endpoint */}
                <rect x="34" y="186" width="152" height="90" rx="8" fill="#020617" stroke="#64748b" strokeWidth="1.4" />
                <text x="48" y="208" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                  User / Workload
                </text>
                <text x="48" y="226" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                  Untrusted Network
                </text>
                <text x="48" y="244" fill="#22d3ee" fontSize="9" fontFamily="ui-monospace, monospace">
                  + FIDO2 / TPM 2.0
                </text>
                <text x="48" y="261" fill="#34d399" fontSize="9" fontFamily="ui-monospace, monospace">
                  + ML-DSA-65 mTLS
                </text>

                {/* Data Plane Node 1: qg-pep */}
                <g onClick={() => setSelectedZtnaDaemonId('ztna-pep')} className="cursor-pointer">
                  <rect
                    x="248"
                    y="186"
                    width="268"
                    height="90"
                    rx="8"
                    fill={selectedZtnaDaemonId === 'ztna-pep' ? '#064e3b' : '#020617'}
                    stroke={selectedZtnaDaemonId === 'ztna-pep' ? '#ffffff' : '#34d399'}
                    strokeWidth={selectedZtnaDaemonId === 'ztna-pep' ? 2.2 : 1.6}
                  />
                  <text x="262" y="207" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="ui-monospace, monospace">
                    qg-pep · ZTNA Gateway PEP
                  </text>
                  <text x="262" y="225" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    X25519MLKEM768 (IANA 0x11EC) · 0-RTT Off
                  </text>
                  <text x="262" y="243" fill="#cbd5e1" fontSize="9" fontFamily="ui-monospace, monospace">
                    OpenBSD pf(4) Tags / Linux eBPF 1M LRU
                  </text>
                  <text x="262" y="261" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    4h ML-KEM-1024 STEK · 0.42 ms Handshake
                  </text>
                </g>

                {/* Data Plane Node 2: qg-psk */}
                <g onClick={() => setSelectedZtnaDaemonId('ztna-psk')} className="cursor-pointer">
                  <rect
                    x="576"
                    y="186"
                    width="248"
                    height="90"
                    rx="8"
                    fill={selectedZtnaDaemonId === 'ztna-psk' ? '#064e3b' : '#020617'}
                    stroke={selectedZtnaDaemonId === 'ztna-psk' ? '#ffffff' : '#34d399'}
                    strokeWidth={selectedZtnaDaemonId === 'ztna-psk' ? 2.2 : 1.6}
                  />
                  <text x="590" y="207" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="ui-monospace, monospace">
                    qg-psk · PQC Tunnel Mesh
                  </text>
                  <text x="590" y="225" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    WireGuard ML-KEM-1024 OOB PSK
                  </text>
                  <text x="590" y="243" fill="#cbd5e1" fontSize="9" fontFamily="ui-monospace, monospace">
                    300s Rotation · RFC 9370 IKEv2
                  </text>
                  <text x="590" y="261" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    Outbound-Only Dark Connector
                  </text>
                </g>

                {/* Dark Enclave Target */}
                <rect x="870" y="186" width="156" height="90" rx="8" fill="#020617" stroke="#0e7490" strokeWidth="1.5" />
                <text x="884" y="208" fill="#67e8f9" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                  Dark Enclaves
                </text>
                <text x="884" y="226" fill="#cbd5e1" fontSize="9" fontFamily="ui-monospace, monospace">
                  No Public Listeners
                </text>
                <text x="884" y="244" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                  IT · K8s CDE · DMZ
                </text>
                <text x="884" y="261" fill="#34d399" fontSize="9" fontFamily="ui-monospace, monospace">
                  OT/ICS Purdue L0–L3
                </text>

                {/* Management & HSM Plane Node: qg-audit */}
                <g onClick={() => setSelectedZtnaDaemonId('ztna-audit')} className="cursor-pointer">
                  <rect
                    x="248"
                    y="346"
                    width="608"
                    height="62"
                    rx="8"
                    fill={selectedZtnaDaemonId === 'ztna-audit' ? '#451a03' : '#020617'}
                    stroke={selectedZtnaDaemonId === 'ztna-audit' ? '#ffffff' : '#fbbf24'}
                    strokeWidth={selectedZtnaDaemonId === 'ztna-audit' ? 2.2 : 1.5}
                  />
                  <text x="264" y="369" fill="#f8fafc" fontSize="12" fontWeight="700" fontFamily="ui-monospace, monospace">
                    qg-audit + CryptoPolicy Agility Bus + FIPS 140-3 Level 3 HSM (PKCS#11 v3.0)
                  </text>
                  <text x="264" y="390" fill="#fcd34d" fontSize="9.5" fontFamily="ui-monospace, monospace">
                    60s SHA-384 Merkle Batches Signed by FIPS 205 SLH-DSA-SHA2-128s · Zero-Downtime Algorithm Hot-Swap
                  </text>
                </g>
              </svg>
            </div>
          </div>

          {/* Right ZTNA Daemon Inspector */}
          <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
            <div className="space-y-4">
              <div className="pb-3 border-b border-slate-800 space-y-1">
                <div className="text-[10px] font-mono text-emerald-400">
                  {selectedZtnaDaemon.plane} · {selectedZtnaDaemon.daemon}
                </div>
                <h3 className="text-base font-bold text-slate-100">{selectedZtnaDaemon.title}</h3>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{selectedZtnaDaemon.description}</p>

              <dl className="space-y-3 text-xs">
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">Wire Protocol &amp; PQC Suite</dt>
                  <dd className="text-cyan-300 font-mono text-[11px] mt-0.5">{selectedZtnaDaemon.protocol}</dd>
                </div>
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">Key Custody Boundary</dt>
                  <dd className="text-emerald-400 font-mono text-[11px] mt-0.5">{selectedZtnaDaemon.keyCustody}</dd>
                </div>
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">Target Performance SLA</dt>
                  <dd className="text-slate-200 font-mono tabular-nums font-semibold mt-0.5">
                    {selectedZtnaDaemon.slaMetric}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] font-mono text-amber-400">Investor Technical Moat</dt>
                  <dd className="text-slate-300 leading-relaxed mt-0.5">{selectedZtnaDaemon.investorMoat}</dd>
                </div>
              </dl>
            </div>

            <div className="pt-3 border-t border-slate-800 flex flex-wrap gap-1.5 font-mono text-[10px]">
              {ZTNA_DAEMONS.map((d) => (
                <button
                  key={d.id}
                  type="button"
                  onClick={() => setSelectedZtnaDaemonId(d.id)}
                  className={`px-2.5 py-1 rounded border transition-colors ${
                    selectedZtnaDaemonId === d.id
                      ? 'bg-emerald-950 border-emerald-500 text-emerald-200 font-bold'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {d.daemon}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================
          DIAGRAM 03: eBPF-TO-HARDWARE OFFLOAD DATA PATH
          =================================================================== */}
      {(diagramScope === 'all' || diagramScope === 'ebpf_offload') && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <div className="text-[10px] font-mono text-cyan-400">
                  Blueprint 03 · Silicon-to-Sandbox Packet Execution Pipeline
                </div>
                <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                  <Cpu className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>eBPF-to-Hardware Offload Path (100GbE SmartNIC → XDP → Kernel LSM → kTLS)</span>
                </h2>
              </div>

              <button
                type="button"
                onClick={() => handleDownloadSvg(ebpfSvgRef, 'AegisCore-eBPF-Hardware-Offload-Blueprint')}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 text-[11px] font-mono text-slate-300 hover:text-cyan-300 bg-slate-950 border border-slate-800 rounded-lg transition-colors whitespace-nowrap self-start sm:self-auto"
                title="Download eBPF Hardware Offload Blueprint as Vector SVG"
              >
                <Download className="w-3.5 h-3.5" />
                <span>SVG</span>
              </button>
            </div>

            {/* Interactive Packet Class Switcher */}
            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2 font-mono text-[11px]">
              {(Object.keys(PACKET_FLOW_META) as PacketFlowClass[]).map((key) => {
                const meta = PACKET_FLOW_META[key];
                const active = packetFlowClass === key;
                return (
                  <button
                    key={key}
                    type="button"
                    onClick={() => setPacketFlowClass(key)}
                    className={`p-2.5 rounded-lg border text-left transition-colors ${
                      active
                        ? 'bg-slate-800 border-cyan-500 text-slate-100 font-bold'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <div className="truncate">{meta.label}</div>
                    <div className="text-[10px] font-normal mt-0.5 tabular-nums" style={{ color: meta.color }}>
                      {meta.totalLatency}
                    </div>
                  </button>
                );
              })}
            </div>

            {/* Active Flow Verdict Banner */}
            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 text-xs">
              <div className="flex flex-wrap items-center justify-between gap-2 font-mono">
                <span className="font-bold" style={{ color: activePacketMeta.color }}>
                  {activePacketMeta.verdict}
                </span>
                <span className="text-emerald-400 font-semibold tabular-nums">
                  {activePacketMeta.cpuSavedVsLegacy}
                </span>
              </div>
              <p className="text-slate-300 leading-relaxed">{activePacketMeta.summary}</p>
            </div>

            {/* High-Fidelity Custom React SVG: eBPF-to-Hardware Offload Pipeline */}
            <div className="w-full overflow-x-auto bg-slate-950 border border-slate-800 rounded-lg p-3">
              <svg
                ref={ebpfSvgRef}
                width={1060}
                height={420}
                viewBox="0 0 1060 420"
                preserveAspectRatio="xMidYMid meet"
                className="block w-full h-auto aspect-[1060/420] min-w-[760px] select-none"
                role="img"
                aria-label="eBPF to hardware offload packet execution pipeline diagram"
              >
                <defs>
                  <pattern id="ebpfGrid" width="24" height="24" patternUnits="userSpaceOnUse">
                    <circle cx="1" cy="1" r="0.85" fill="#1e293b" />
                  </pattern>
                  <marker id="ebpfArrowActive" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill={activePacketMeta.color} />
                  </marker>
                  <marker id="ebpfArrowMuted" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#475569" />
                  </marker>
                  <marker id="ebpfArrowEmerald" viewBox="0 0 10 10" refX="8.5" refY="5" markerWidth="6.5" markerHeight="6.5" orient="auto">
                    <path d="M 0 1 L 9 5 L 0 9 z" fill="#34d399" />
                  </marker>
                </defs>

                <rect x="0" y="0" width="1060" height="420" rx="8" fill="#020617" />
                <rect x="0" y="0" width="1060" height="420" rx="8" fill="url(#ebpfGrid)" />

                {/* 4 Execution Boundary Columns */}
                <rect x="16" y="16" width="236" height="340" rx="8" fill="#0f172a" fillOpacity="0.68" stroke="#1e293b" />
                <text x="28" y="36" fill="#94a3b8" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  L0 · HARDWARE SILICON
                </text>

                <rect x="268" y="16" width="244" height="340" rx="8" fill="#083344" fillOpacity="0.28" stroke="#164e63" strokeOpacity="0.7" />
                <text x="280" y="36" fill="#22d3ee" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  L1 · NIC DRIVER RING (XDP)
                </text>

                <rect x="528" y="16" width="246" height="340" rx="8" fill="#1e1b4b" fillOpacity="0.25" stroke="#312e81" strokeOpacity="0.75" />
                <text x="540" y="36" fill="#a78bfa" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  L2 · LINUX KERNEL (TC / LSM)
                </text>

                <rect x="790" y="16" width="254" height="340" rx="8" fill="#064e3b" fillOpacity="0.2" stroke="#065f46" strokeOpacity="0.75" />
                <text x="802" y="36" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  L3 · SANDBOXED USERSPACE
                </text>

                {/* Connectors between Stages */}
                {/* 01 -> 02 */}
                <line
                  x1="238"
                  y1="126"
                  x2="282"
                  y2="126"
                  stroke={activePacketMeta.color}
                  strokeWidth="2.5"
                  markerEnd="url(#ebpfArrowActive)"
                />
                <text x="260" y="114" fill="#e2e8f0" fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  DMA RX
                </text>

                {/* 02 -> 03 */}
                <line
                  x1="498"
                  y1="126"
                  x2="542"
                  y2="126"
                  stroke={isStageActive('stage-tc-wg') ? activePacketMeta.color : '#334155'}
                  strokeWidth={isStageActive('stage-tc-wg') ? 2.5 : 1.4}
                  strokeDasharray={isStageActive('stage-tc-wg') ? undefined : '4 4'}
                  className={isStageActive('stage-tc-wg') ? 'packet-flow-stream-fast' : ''}
                  markerEnd={isStageActive('stage-tc-wg') ? 'url(#ebpfArrowActive)' : 'url(#ebpfArrowMuted)'}
                />
                <text x="520" y="114" fill={isStageActive('stage-tc-wg') ? '#e2e8f0' : '#475569'} fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  XDP_PASS
                </text>

                {/* 03 -> 04 (vertical) */}
                <line
                  x1="651"
                  y1="186"
                  x2="651"
                  y2="222"
                  stroke={isStageActive('stage-lsm') ? activePacketMeta.color : '#334155'}
                  strokeWidth={isStageActive('stage-lsm') ? 2.5 : 1.4}
                  strokeDasharray={isStageActive('stage-lsm') ? undefined : '4 4'}
                  className={isStageActive('stage-lsm') ? 'packet-flow-stream-fast' : ''}
                  markerEnd={isStageActive('stage-lsm') ? 'url(#ebpfArrowActive)' : 'url(#ebpfArrowMuted)'}
                />
                <text x="660" y="208" fill={isStageActive('stage-lsm') ? '#e2e8f0' : '#475569'} fontSize="8.5" fontFamily="ui-monospace, monospace">
                  sk_buff → LSM
                </text>

                {/* 04 -> 05 */}
                <path
                  d="M 760 282 C 782 282, 782 206, 804 206"
                  fill="none"
                  stroke={isStageActive('stage-pep') ? activePacketMeta.color : '#334155'}
                  strokeWidth={isStageActive('stage-pep') ? 2.5 : 1.4}
                  strokeDasharray={isStageActive('stage-pep') ? undefined : '4 4'}
                  className={isStageActive('stage-pep') ? 'packet-flow-stream-fast' : ''}
                  markerEnd={isStageActive('stage-pep') ? 'url(#ebpfArrowActive)' : 'url(#ebpfArrowMuted)'}
                />
                <text x="783" y="256" fill={isStageActive('stage-pep') ? '#e2e8f0' : '#475569'} fontSize="8.5" fontFamily="ui-monospace, monospace" textAnchor="middle">
                  Socket
                </text>

                {/* kTLS Return Hardware Crypto Offload Bus */}
                <path
                  d="M 918 270 L 918 386 L 134 386 L 134 190"
                  fill="none"
                  stroke={packetFlowClass === 'pqc_tls' ? '#34d399' : '#334155'}
                  strokeWidth={packetFlowClass === 'pqc_tls' ? 2.3 : 1.2}
                  strokeDasharray="6 3"
                  className={packetFlowClass === 'pqc_tls' ? 'packet-flow-stream' : ''}
                  markerEnd={packetFlowClass === 'pqc_tls' ? 'url(#ebpfArrowEmerald)' : 'url(#ebpfArrowMuted)'}
                />
                <rect x="260" y="372" width="540" height="26" rx="5" fill="#020617" stroke={packetFlowClass === 'pqc_tls' ? '#065f46' : '#1e293b'} />
                <text x="530" y="389" fill={packetFlowClass === 'pqc_tls' ? '#34d399' : '#64748b'} fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700" textAnchor="middle">
                  kTLS AES-256-GCM Session Key Push → SmartNIC Hardware Crypto Offload (68 µs Fast-Path)
                </text>

                {/* STAGE 01: SmartNIC PHY & TCAM */}
                <g onClick={() => setSelectedOffloadStageId('stage-phy')} className="cursor-pointer">
                  <rect
                    x="30"
                    y="66"
                    width="208"
                    height="120"
                    rx="8"
                    fill={selectedOffloadStageId === 'stage-phy' ? '#0f172a' : '#020617'}
                    stroke={selectedOffloadStageId === 'stage-phy' ? '#ffffff' : activePacketMeta.color}
                    strokeWidth={selectedOffloadStageId === 'stage-phy' ? 2.2 : 1.7}
                  />
                  <text x="42" y="86" fill={activePacketMeta.color} fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    STAGE 01
                  </text>
                  <text x="226" y="86" fill="#cbd5e1" fontSize="9.5" fontFamily="ui-monospace, monospace" textAnchor="end">
                    28 ns
                  </text>
                  <text x="42" y="108" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    100GbE QSFP28 PHY
                  </text>
                  <text x="42" y="124" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    &amp; SmartNIC TCAM
                  </text>
                  <text x="42" y="146" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    XDP_OFFLOAD · RSS Queues
                  </text>
                  <text x="42" y="164" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    Energy: 0.19 W/Gbps
                  </text>
                </g>

                {/* STAGE 02: eBPF XDP Driver Ring */}
                <g onClick={() => setSelectedOffloadStageId('stage-xdp')} className="cursor-pointer">
                  <rect
                    x="284"
                    y="66"
                    width="212"
                    height="120"
                    rx="8"
                    fill={selectedOffloadStageId === 'stage-xdp' ? '#0f172a' : '#020617'}
                    stroke={selectedOffloadStageId === 'stage-xdp' ? '#ffffff' : activePacketMeta.color}
                    strokeWidth={selectedOffloadStageId === 'stage-xdp' ? 2.2 : 1.7}
                  />
                  <text x="296" y="86" fill={activePacketMeta.color} fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    STAGE 02
                  </text>
                  <text x="484" y="86" fill="#cbd5e1" fontSize="9.5" fontFamily="ui-monospace, monospace" textAnchor="end">
                    84 ns
                  </text>
                  <text x="296" y="108" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    eBPF XDP Driver Ring
                  </text>
                  <text x="296" y="124" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    &amp; 1M LRU Drop Map
                  </text>
                  <text x="296" y="146" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    42 Mpps XDP_DROP · 0 sk_buff
                  </text>
                  <text x="296" y="164" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    Energy: 0.27 W/Gbps
                  </text>
                  {isStageTerminal('stage-xdp') && (
                    <text x="296" y="179" fill={activePacketMeta.color} fontSize="9" fontFamily="ui-monospace, monospace" fontWeight="700">
                      FINAL VERDICT · XDP_DROP
                    </text>
                  )}
                </g>

                {/* Early-drop waste heat avoidance callout under Stage 02 */}
                <rect x="284" y="218" width="212" height="114" rx="8" fill="#020617" stroke="#1e293b" strokeDasharray="4 3" />
                <text x="296" y="240" fill="#fb7185" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  XDP_DROP BYPASS TARGET
                </text>
                <text x="296" y="260" fill="#cbd5e1" fontSize="9.5" fontFamily="system-ui, sans-serif">
                  Drops CISA KEV, SYN floods &amp;
                </text>
                <text x="296" y="275" fill="#cbd5e1" fontSize="9.5" fontFamily="system-ui, sans-serif">
                  Feodo C2 packets in NIC DMA ring.
                </text>
                <text x="296" y="298" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                  -82% CPU · -68% Inspection W
                </text>
                <text x="296" y="316" fill="#64748b" fontSize="8.5" fontFamily="ui-monospace, monospace">
                  vs. 0.96 W/Gbps Legacy DPI
                </text>

                {/* STAGE 03: eBPF TC + Kernel WireGuard */}
                <g
                  onClick={() => setSelectedOffloadStageId('stage-tc-wg')}
                  className="cursor-pointer"
                  opacity={isStageActive('stage-tc-wg') ? 1 : 0.42}
                >
                  <rect
                    x="544"
                    y="66"
                    width="214"
                    height="120"
                    rx="8"
                    fill={selectedOffloadStageId === 'stage-tc-wg' ? '#0f172a' : '#020617'}
                    stroke={
                      selectedOffloadStageId === 'stage-tc-wg'
                        ? '#ffffff'
                        : isStageActive('stage-tc-wg')
                          ? activePacketMeta.color
                          : '#334155'
                    }
                    strokeWidth={selectedOffloadStageId === 'stage-tc-wg' ? 2.2 : 1.7}
                  />
                  <text x="556" y="86" fill={isStageActive('stage-tc-wg') ? activePacketMeta.color : '#64748b'} fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    STAGE 03
                  </text>
                  <text x="746" y="86" fill="#cbd5e1" fontSize="9.5" fontFamily="ui-monospace, monospace" textAnchor="end">
                    1.4 µs
                  </text>
                  <text x="556" y="108" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    eBPF TC Ingress +
                  </text>
                  <text x="556" y="124" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    Kernel WireGuard / kTLS
                  </text>
                  <text x="556" y="146" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    300s ML-KEM-1024 PSK Inject
                  </text>
                  <text x="556" y="164" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    Energy: 0.31 W/Gbps
                  </text>
                  {isStageTerminal('stage-tc-wg') && (
                    <text x="556" y="179" fill={activePacketMeta.color} fontSize="9" fontFamily="ui-monospace, monospace" fontWeight="700">
                      FINAL VERDICT · KERNEL FWD
                    </text>
                  )}
                </g>

                {/* STAGE 04: eBPF LSM Kernel EDR */}
                <g
                  onClick={() => setSelectedOffloadStageId('stage-lsm')}
                  className="cursor-pointer"
                  opacity={isStageActive('stage-lsm') ? 1 : 0.42}
                >
                  <rect
                    x="544"
                    y="224"
                    width="214"
                    height="116"
                    rx="8"
                    fill={selectedOffloadStageId === 'stage-lsm' ? '#0f172a' : '#020617'}
                    stroke={
                      selectedOffloadStageId === 'stage-lsm'
                        ? '#ffffff'
                        : isStageActive('stage-lsm')
                          ? activePacketMeta.color
                          : '#334155'
                    }
                    strokeWidth={selectedOffloadStageId === 'stage-lsm' ? 2.2 : 1.7}
                  />
                  <text x="556" y="244" fill={isStageActive('stage-lsm') ? activePacketMeta.color : '#64748b'} fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    STAGE 04
                  </text>
                  <text x="746" y="244" fill="#cbd5e1" fontSize="9.5" fontFamily="ui-monospace, monospace" textAnchor="end">
                    2.1 µs
                  </text>
                  <text x="556" y="266" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    eBPF LSM Kernel EDR
                  </text>
                  <text x="556" y="282" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    &amp; Socket Attestation
                  </text>
                  <text x="556" y="303" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    memfd_create · VLAN 999 Block
                  </text>
                  {isStageTerminal('stage-lsm') ? (
                    <text x="556" y="324" fill={activePacketMeta.color} fontSize="9" fontFamily="ui-monospace, monospace" fontWeight="700">
                      FINAL VERDICT · -EPERM ISOLATE
                    </text>
                  ) : (
                    <text x="556" y="324" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                      Energy: 0.34 W/Gbps
                    </text>
                  )}
                </g>

                {/* STAGE 05: Sandboxed qg-pep Userspace */}
                <g
                  onClick={() => setSelectedOffloadStageId('stage-pep')}
                  className="cursor-pointer"
                  opacity={isStageActive('stage-pep') ? 1 : 0.42}
                >
                  <rect
                    x="806"
                    y="142"
                    width="224"
                    height="128"
                    rx="8"
                    fill={selectedOffloadStageId === 'stage-pep' ? '#0f172a' : '#020617'}
                    stroke={
                      selectedOffloadStageId === 'stage-pep'
                        ? '#ffffff'
                        : isStageActive('stage-pep')
                          ? activePacketMeta.color
                          : '#334155'
                    }
                    strokeWidth={selectedOffloadStageId === 'stage-pep' ? 2.2 : 1.7}
                  />
                  <text x="818" y="162" fill={isStageActive('stage-pep') ? activePacketMeta.color : '#64748b'} fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    STAGE 05
                  </text>
                  <text x="1018" y="162" fill="#cbd5e1" fontSize="9.5" fontFamily="ui-monospace, monospace" textAnchor="end">
                    420 µs
                  </text>
                  <text x="818" y="184" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    qg-pep Sandboxed
                  </text>
                  <text x="818" y="200" fill="#f8fafc" fontSize="11.5" fontWeight="700" fontFamily="system-ui, sans-serif">
                    Hybrid PQC TLS 1.3
                  </text>
                  <text x="818" y="222" fill="#94a3b8" fontSize="9" fontFamily="ui-monospace, monospace">
                    X25519+ML-KEM-768 · ML-DSA-65
                  </text>
                  <text x="818" y="239" fill="#34d399" fontSize="9.5" fontFamily="ui-monospace, monospace" fontWeight="700">
                    AppArmor / pledge(2)
                  </text>
                  {isStageTerminal('stage-pep') && (
                    <text x="818" y="257" fill={activePacketMeta.color} fontSize="9" fontFamily="ui-monospace, monospace" fontWeight="700">
                      FINAL VERDICT · kTLS OFFLOAD
                    </text>
                  )}
                </g>
              </svg>
            </div>
          </div>

          {/* Right Offload Stage Inspector */}
          <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
            <div className="space-y-4">
              <div className="pb-3 border-b border-slate-800 space-y-1">
                <div className="text-[10px] font-mono text-cyan-400">
                  Pipeline Stage {selectedOffloadStage.stageNum} · {selectedOffloadStage.layer}
                </div>
                <h3 className="text-base font-bold text-slate-100">{selectedOffloadStage.title}</h3>
              </div>

              <dl className="space-y-3 text-xs">
                <div className="grid grid-cols-2 gap-3 pb-2.5 border-b border-slate-800/80 font-mono">
                  <div>
                    <dt className="text-[10px] text-slate-500">Stage Latency</dt>
                    <dd className="text-cyan-300 font-bold tabular-nums mt-0.5">
                      {selectedOffloadStage.latencyNs}
                    </dd>
                  </div>
                  <div>
                    <dt className="text-[10px] text-slate-500">Inspection Power</dt>
                    <dd className="text-emerald-400 font-bold tabular-nums mt-0.5">
                      {selectedOffloadStage.powerDraw}
                    </dd>
                  </div>
                </div>
                <div className="pb-2.5 border-b border-slate-800/80">
                  <dt className="text-[10px] font-mono text-slate-500">Kernel / Silicon Hook</dt>
                  <dd className="text-cyan-300 font-mono text-[11px] mt-0.5">
                    {selectedOffloadStage.ebpfHook}
                  </dd>
                </div>
                <div>
                  <dt className="text-[10px] font-mono text-slate-500">Engineering Mechanism</dt>
                  <dd className="text-slate-300 leading-relaxed mt-1">{selectedOffloadStage.mechanism}</dd>
                </div>
              </dl>
            </div>

            <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-2 text-[11px] font-mono">
              <div className="flex items-center gap-1.5 text-emerald-400 font-semibold">
                <Zap className="w-3.5 h-3.5" />
                <span>Why Investors &amp; CISOs Care About XDP Offload</span>
              </div>
              <p className="text-slate-400 font-sans text-xs leading-relaxed">
                Legacy commercial NGFW appliances process attack traffic in userspace at ~0.96 W/Gbps, collapsing under 40 Gbps volumetric bursts. Offloading verified drop maps to SmartNIC TCAM and XDP rings cuts power draw by 68% while maintaining zero-jitter industrial SCADA forwarding.
              </p>
            </div>
          </div>
        </div>
      )}

      {/* HA Architecture Guarantees & SLA Reference Table */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Server className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-bold text-slate-100">
              High-Availability Clustering Guarantees &amp; Statutory Resilience Mapping
            </h2>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            Verified Target Architecture · Zero Single Point of Failure
          </span>
        </div>

        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                <th className="py-3 px-4">Subsystem</th>
                <th className="py-3 px-3">HA Clustering Topology</th>
                <th className="py-3 px-3">Target RTO</th>
                <th className="py-3 px-3">State / Data RPO</th>
                <th className="py-3 px-3">Regulatory Alignment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {HA_GUARANTEES_TABLE.map((row) => (
                <tr key={row.subsystem} className="hover:bg-slate-850/60 transition-colors">
                  <td className="py-3 px-4 font-sans font-semibold text-slate-100">{row.subsystem}</td>
                  <td className="py-3 px-3 text-slate-300 font-sans text-xs">{row.haTopology}</td>
                  <td className="py-3 px-3 text-cyan-300 tabular-nums font-semibold whitespace-nowrap">
                    {row.rto}
                  </td>
                  <td className="py-3 px-3 text-emerald-400 tabular-nums">{row.rpo}</td>
                  <td className="py-3 px-3 text-slate-400 text-[11px]">{row.compliance}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>

      {/* Sovereign EU Data Center .zip Packaging & PQC Deployment Workbench */}
      {(diagramScope === 'all' || diagramScope === 'sovereign_eu_deploy') && (
        <SovereignEuDeploymentPanel />
      )}

      {/* Compute Performance Profiler — Synthetic GPU Inference Stress Test */}
      {(diagramScope === 'all' || diagramScope === 'compute_profiler') && (
        <ComputePerformanceProfiler firewalls={firewalls} edrSensors={edrSensors} />
      )}

      {/* Digital Twin Topology Explorer (Interactive 3D-Projected D3.js OpenStack Cluster Graph) */}
      <DigitalTwinTopologyExplorer />

      {/* Compliance & Digital Twin Reference System Architectures Library (10 D3 Blueprints) */}
      <ComplianceDigitalTwinArchitecturesLibrary />

      {/* Enhanced 8-Layer Defense-in-Depth Architecture & 12 Security Qualities */}
      <DefenseInDepthQualitiesConsole />

      {/* Security Solutions Network Flow & Feature-Set Matrix */}
      <SecuritySolutionsFlowMatrix firewalls={firewalls} />

      {/* On-Premises Private Cloud Security (OpenStack & VMware VCF / NSX-T) */}
      <OnPremCloudSecurityConsole />

      {/* Explicit Pre-Seed Architecture Honesty Note */}
      <div className="flex items-start gap-2.5 text-xs text-slate-400 px-1">
        <ShieldAlert className="w-4 h-4 text-slate-500 shrink-0 mt-0.5" />
        <p>
          Latency, throughput, and wattage figures reflect documented NIST FIPS 203/204/205 reference benchmarks, Linux kernel eBPF XDP studies, and QuantumGate v3.0 architecture targets for pre-seed lab validation ahead of third-party hardware certification.
        </p>
      </div>
    </div>
  );
};
