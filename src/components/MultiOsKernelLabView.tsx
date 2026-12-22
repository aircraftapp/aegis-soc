import React, { useMemo, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Check,
  Copy,
  Cpu,
  Download,
  Eye,
  Flame,
  HardDrive,
  KeyRound,
  Layers,
  Lock,
  Network,
  Play,
  Radar,
  Search,
  Server,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar as RechartsRadar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import { AppNavTab } from './TopNav';

type OsKey = 'openbsd' | 'freebsd' | 'linux';
type LabTab = 'capability_lab' | 'config_synthesizer' | 'monoculture_blueprint';
type DomainFilter =
  | 'all'
  | 'firewall_io'
  | 'kernel_security'
  | 'routing_crypto'
  | 'virtualization'
  | 'storage_worm'
  | 'observability';

type MissionProfileId =
  | 'perimeter_ddos_bgp'
  | 'covert_tap_tarpit'
  | 'pqc_trunk_worm'
  | 'micro_enclave_sandbox';

type TopologyId = 'three_tier_gateway' | 'covert_deception_mesh' | 'pqc_crypto_fabric';
type AttackSimId = 'none' | 'linux_zero_day' | 'volumetric_flood' | 'bgp_hndl_tap' | 'lateral_escape';

interface OsCapabilityRow {
  id: string;
  domain: Exclude<DomainFilter, 'all'>;
  domainLabel: string;
  domainLabelFr: string;
  capability: string;
  openbsd: {
    primitive: string;
    baseline: string;
    detail: string;
    command: string;
  };
  freebsd: {
    primitive: string;
    baseline: string;
    detail: string;
    command: string;
  };
  linux: {
    primitive: string;
    baseline: string;
    detail: string;
    command: string;
  };
  architectNote: string;
}

const OS_CAPABILITY_MATRIX: OsCapabilityRow[] = [
  {
    id: 'packet_filtering',
    domain: 'firewall_io',
    domainLabel: 'Firewall & Packet I/O',
    domainLabelFr: 'Pare-feu & I/O Paquets',
    capability: 'Stateful Filtering, Line-Rate Drop & Offload',
    openbsd: {
      primitive: 'PF + CARP/pfsync + tcplro',
      baseline: 'OpenBSD 7.6–7.8',
      detail:
        'Cleanest stateful syntax with inline anchor tables, reduced TCP pfsync state chatter, SYN proxy, passive OS fingerprinting, and software LRO (tcplro in 7.8).',
      command: 'pfctl -t blackops_drop -T add 185.220.101.44 && ifconfig ix0 tcplro',
    },
    freebsd: {
      primitive: 'PF / IPFW + dummynet + netmap',
      baseline: 'FreeBSD 14.2–15.x',
      detail:
        'Multi-core PF + native IPFW/dummynet for precision bandwidth tarpits & delay emulation, plus zero-copy netmap NIC ring access for 25–40 Mpps capture/forwarding.',
      command: 'ipfw pipe 66 config bw 8Kbit/s delay 450ms && ipfw add 100 pipe 66 ip from table(66) to any',
    },
    linux: {
      primitive: 'eBPF / XDP + nftables Flowtables',
      baseline: 'Linux 6.12–6.14+',
      detail:
        'Drop hostile flows at NIC driver level via XDP before sk_buff allocation (42.8 Mpps), paired with atomic nftables inet sets, flowtable offload, and lower RTNL contention.',
      command: 'nft add element inet aegis_filter blocked_asns { 185.220.101.0/24 timeout 24h }',
    },
    architectNote:
      'Place Linux XDP/nftables at outer scrubbers for volumetric floods, OpenBSD PF at sovereign protocol-rupture boundaries, and FreeBSD dummynet for adversary tarpits.',
  },
  {
    id: 'kernel_mitigations',
    domain: 'kernel_security',
    domainLabel: 'Kernel Hardening & Sandboxing',
    domainLabelFr: 'Durcissement Noyau & Sandboxing',
    capability: 'Runtime Sandboxing & Exploit Mitigations',
    openbsd: {
      primitive: 'pledge + unveil + KARL + retguard + -fret-clean',
      baseline: 'OpenBSD 7.6–7.8',
      detail:
        'Per-boot kernel relinking (KARL), caller-cleaned return stacks (-fret-clean), retguard + ARM64 PAC/BTI against ROP, W^X, and pervasive pledge/unveil in base daemons.',
      command: 'pledge("stdio inet rpath", NULL); unveil("/etc/pf.tables", "r");',
    },
    freebsd: {
      primitive: 'Capsicum + MAC + Pkgbase',
      baseline: 'FreeBSD 14.2–15.x',
      detail:
        'Capability-mode sandboxing (cap_enter) strips global namespace access from worker processes (OpenSSH, unbound); FreeBSD 15 Pkgbase enables reproducible OS supply-chain updates.',
      command: 'cap_enter(); cap_rights_limit(fd, cap_rights_init(&rights, CAP_READ));',
    },
    linux: {
      primitive: 'Landlock + IPE + KRSI (eBPF LSM) + SELinux',
      baseline: 'Linux 6.12–6.14+',
      detail:
        'Unprivileged Landlock sandboxing, Integrity Policy Enforcement (IPE 6.12+) verifying dm-verity execution, AT_EXECVE_CHECK (6.14), SELinux xperms, and eBPF KRSI (Tetragon).',
      command: 'sysctl -w kernel.kptr_restrict=2 kernel.unprivileged_bpf_disabled=1',
    },
    architectNote:
      'Heterogeneous exploit mitigations ensure a single memory-corruption chain cannot jump across Linux, OpenBSD, and FreeBSD enclaves.',
  },
  {
    id: 'routing_vpn_pqc',
    domain: 'routing_crypto',
    domainLabel: 'Routing, VPN & PQC Crypto',
    domainLabelFr: 'Routage, VPN & Crypto PQC',
    capability: 'BGP/RPKI, IPsec/WireGuard & Post-Quantum Tunnels',
    openbsd: {
      primitive: 'OpenBGPD + rpki-client + iked + wg(4) + rport',
      baseline: 'OpenBSD 7.6–7.8',
      detail:
        'IXP route-server grade OpenBGPD, privilege-separated IKEv2 (iked), IPv6 IPsec-only forwarding (=2), rdomains/rport L3 VRF pipes, and OpenSSH PQC hybrid KEX.',
      command: 'bgpctl show rib table Loc-RIB invalid && ikectl active',
    },
    freebsd: {
      primitive: 'kTLS (TLS 1.3 RX/TX) + FRRouting + IPsec/wg',
      baseline: 'FreeBSD 14.2–15.x',
      detail:
        'In-kernel TLS 1.3 transmit/receive offload (kTLS) drastically cuts CPU overhead for encrypted proxies/CDNs; CUBIC default congestion control and native WireGuard.',
      command: 'sysctl kern.ipc.tls.enable=1 net.inet.tcp.cc.algorithm=cubic',
    },
    linux: {
      primitive: 'IPsec IP-TFS/AGGFRAG + WireGuard + MACsec + SRv6',
      baseline: 'Linux 6.12–6.14+',
      detail:
        'IP-TFS traffic-analysis resistant IPsec (6.14), native WireGuard & L2 MACsec offload, full SRv6/MPLS/VXLAN-EVPN via FRRouting, and TCP RACK-TLP fast loss recovery.',
      command: 'ip xfrm state add src 10.0.1.1 dst 10.0.2.1 proto esp spi 0x66 mode iptfs',
    },
    architectNote:
      'Pair OpenBSD OpenBGPD/RPKI + iked with Linux IPsec IP-TFS and FreeBSD kTLS to harden both routing control planes and encrypted transport against HNDL taps.',
  },
  {
    id: 'virtualization_enclaves',
    domain: 'virtualization',
    domainLabel: 'Virtualization & Enclaves',
    domainLabelFr: 'Virtualisation & Enclaves',
    capability: 'Confidential VMs, Jails & Micro-Isolation',
    openbsd: {
      primitive: 'vmm / vmd + AMD SEV-ES',
      baseline: 'OpenBSD 7.7–7.8',
      detail:
        'Minimal audited native hypervisor supporting AMD SEV-ES encrypted guest memory & register state, shielding covert guests even from a compromised host admin.',
      command: 'vmctl start -c -m 2G -d /var/vmm/enclave.qcow2 blackops-gw',
    },
    freebsd: {
      primitive: 'VNET Jails + bhyve + OCI/Podman',
      baseline: 'FreeBSD 14.2–15.x',
      detail:
        'Each VNET jail owns a private IP stack, routing table, and PF/IPFW ruleset with near-zero overhead; bhyve provides Type-2 PCIe passthrough alongside official OCI container images.',
      command: 'jail -c name=canary_ssh vnet persist path=/zroot/jails/canary_ssh',
    },
    linux: {
      primitive: 'KVM/QEMU + Firecracker + SEV-SNP / TDX + sched_ext',
      baseline: 'Linux 6.12–6.14+',
      detail:
        'Hardware-attested Confidential Computing (AMD SEV-SNP / Intel TDX), millisecond Firecracker microVMs, cgroups v2, and BPF sched_ext (6.12+) custom deterministic schedulers.',
      command: 'virsh start --console sovereign-xdp-worker && bpftool struct_ops show',
    },
    architectNote:
      'Use FreeBSD VNET jails for dense multi-tenant canary decoys, OpenBSD SEV-ES VMs for key custody, and Linux Firecracker/sched_ext for elastic compute.',
  },
  {
    id: 'storage_worm',
    domain: 'storage_worm',
    domainLabel: 'Storage & WORM Forensics',
    domainLabelFr: 'Stockage & Forensique WORM',
    capability: 'Immutable Snapshots, Encryption & Async I/O',
    openbsd: {
      primitive: 'softraid CRYPTO + immutable chflags + pflog0',
      baseline: 'OpenBSD 7.6–7.8',
      detail:
        'Full-disk AES-XTS softraid encryption, kernel-enforced append-only/immutable flags (schg/sappnd at securelevel=2), and deterministic binary pflog0 packet custody.',
      command: 'chflags sappnd /var/log/pflog && bioctl -c C -l sd0a softraid0',
    },
    freebsd: {
      primitive: 'OpenZFS 2.2+ + bectl Boot Envs + Native AES-GCM',
      baseline: 'FreeBSD 14.2–15.x',
      detail:
        'End-to-end checksummed OpenZFS with atomic snapshots, air-gapped zfs send/recv replication, instant OS rollback via bectl, and automated boot key loading (15.x).',
      command: 'zfs snapshot -r zroot/worm@forensic-$(date -u +%Y%m%dT%H%MZ) && zfs hold custody zroot/worm@forensic',
    },
    linux: {
      primitive: 'dm-verity + IMA/EVM + io_uring FUSE + Device-Mem TCP',
      baseline: 'Linux 6.12–6.14+',
      detail:
        'Cryptographically verified read-only rootfs (dm-verity + TPM 2.0 IMA), ultra-low-overhead io_uring (including FUSE in 6.14), and zero-copy Device Memory TCP ingest.',
      command: 'veritysetup verify /dev/nvme0n1p2 /dev/nvme0n1p3 $ROOT_HASH',
    },
    architectNote:
      'Ship OpenBSD pflog0 captures and Linux eBPF telemetry directly into a FreeBSD OpenZFS read-only snapshot vault for tamper-evident NIS2/DORA custody.',
  },
  {
    id: 'observability_tracing',
    domain: 'observability',
    domainLabel: 'Observability & Tracing',
    domainLabelFr: 'Observabilité & Traçage',
    capability: 'Live Kernel Inspection & Zero-Overhead Telemetry',
    openbsd: {
      primitive: 'systat pf + tcpdump + btrace(8) + pflog',
      baseline: 'OpenBSD 7.6–7.8',
      detail:
        'Real-time fragment reassembly & state counters in systat/pfctl, lightweight kernel btrace probes, and native privilege-separated tcpdump packet capture.',
      command: 'systat states && tcpdump -n -e -ttt -i pflog0',
    },
    freebsd: {
      primitive: 'DTrace + OpenBSM auditd + pmcstat',
      baseline: 'FreeBSD 14.2–15.x',
      detail:
        'Safe live production kernel & userland dynamic tracing with DTrace across x86_64 and aarch64, plus C2-grade OpenBSM security audit trails.',
      command: "dtrace -n 'syscall::execve:entry { printf(\"%s -> %s\", execname, copyinstr(arg0)); }'",
    },
    linux: {
      primitive: 'eBPF (Tetragon / Cilium / bpftrace) + Perf + OTel',
      baseline: 'Linux 6.12–6.14+',
      detail:
        'Programmable kernel kprobes/tracepoints/LSM hooks with new 6.14 BPF kfuncs, streaming structured syscall/network telemetry directly to Prometheus, Loki, and OpenTelemetry.',
      command: 'bpftrace -e \'tracepoint:syscalls:sys_enter_execve { printf("%s %s\\n", comm, str(args->filename)); }\'',
    },
    architectNote:
      'Correlate Linux eBPF execution graphs, FreeBSD DTrace I/O probes, and OpenBSD pflog drops inside a single unified SIEM/Loki pipeline.',
  },
];

const KERNEL_RADAR_DATA = [
  { metric: 'XDP/Packet Drop', openbsd: 80, freebsd: 89, linux: 99 },
  { metric: 'Default Hardening', openbsd: 99, freebsd: 88, linux: 84 },
  { metric: 'ZFS / WORM Vault', openbsd: 76, freebsd: 99, linux: 86 },
  { metric: 'BGP / RPKI Edge', openbsd: 98, freebsd: 90, linux: 93 },
  { metric: 'Enclave Isolation', openbsd: 95, freebsd: 96, linux: 94 },
  { metric: 'Live Tracing', openbsd: 82, freebsd: 95, linux: 98 },
];

const THROUGHPUT_DATA = [
  { os: 'Linux eBPF/XDP', mpps: 42.8, latencyUs: 140, color: '#22d3ee' },
  { os: 'FreeBSD netmap/IPFW', mpps: 29.6, latencyUs: 220, color: '#34d399' },
  { os: 'OpenBSD PF + tcplro', mpps: 18.4, latencyUs: 310, color: '#a78bfa' },
];

interface TopologyConfig {
  id: TopologyId;
  title: string;
  titleFr: string;
  subtitle: string;
  tiers: Array<{
    tierNum: string;
    os: OsKey;
    osBadge: string;
    role: string;
    primitives: string;
    linkProto: string;
    accent: string;
  }>;
  monocultureBenefit: string;
}

const TOPOLOGIES: TopologyConfig[] = [
  {
    id: 'three_tier_gateway',
    title: 'Three-Tier Defense-in-Depth Gateway',
    titleFr: 'Passerelle Défense en Profondeur 3 Niveaux',
    subtitle: 'Linux XDP/nftables Outer Scrubber → OpenBSD PF/OpenBGPD Protocol Rupture → FreeBSD VNET/ZFS Vault',
    tiers: [
      {
        tierNum: 'TIER 1 · OUTER SCRUB',
        os: 'linux',
        osBadge: 'Linux 6.14 · eBPF/XDP',
        role: '42.8 Mpps Volumetric DDoS & ASN Drop',
        primitives: 'XDP Driver Drop · nftables Atomic Sets · TCP RACK-TLP · Landlock',
        linkProto: 'L2 Tagged Transit · MACsec',
        accent: '#22d3ee',
      },
      {
        tierNum: 'TIER 2 · PROTOCOL RUPTURE',
        os: 'openbsd',
        osBadge: 'OpenBSD 7.8 · PF + OpenBGPD',
        role: 'Hardened Stateful Inspection & BGP/RPKI',
        primitives: 'PF Inline Anchors · CARP/pfsync · KARL/retguard · pledge/unveil',
        linkProto: 'Unidirectional Optical SPAN / IPSec',
        accent: '#a78bfa',
      },
      {
        tierNum: 'TIER 3 · IMMUTABLE VAULT',
        os: 'freebsd',
        osBadge: 'FreeBSD 15 · VNET + OpenZFS',
        role: 'Decryption Enclave & WORM Custody',
        primitives: 'VNET Jails · Capsicum · kTLS 1.3 · OpenZFS AES-GCM + bectl',
        linkProto: 'Air-Gapped ZFS Send / OTLP',
        accent: '#34d399',
      },
    ],
    monocultureBenefit:
      'Zero shared kernel codebase across Tier 1, Tier 2, and Tier 3: a Linux Netfilter/eBPF CVE cannot traverse OpenBSD PF, and an OpenBSD userland probe cannot tamper with FreeBSD ZFS WORM holds.',
  },
  {
    id: 'covert_deception_mesh',
    title: 'Covert Passive Tap & Deception Mesh',
    titleFr: 'Sonde Passive Furtive & Maillage de Déception',
    subtitle: 'OpenBSD Optical SPAN Sensor → FreeBSD dummynet Tarpit & Canary Jails → Linux eBPF/Tetragon Collector',
    tiers: [
      {
        tierNum: 'TIER 1 · EMCON-3 TAP',
        os: 'openbsd',
        osBadge: 'OpenBSD 7.8 · pflog0 SPAN',
        role: 'Zero-Emission Dark-Fiber Sensor',
        primitives: 'Silent PF Anchor · No RST/ICMP Echo · schg/sappnd Logs · SEV-ES',
        linkProto: 'Optical Tap Mirror · Zero TX',
        accent: '#a78bfa',
      },
      {
        tierNum: 'TIER 2 · CANARY TARPIT',
        os: 'freebsd',
        osBadge: 'FreeBSD 15 · IPFW + VNET',
        role: '8 Kbit/s Tarpit & Honey-SSH Jails',
        primitives: 'ipfw dummynet Delay/BW Cap · Isolated VNET Decoys · DTrace Hooks',
        linkProto: 'Isolated Sinkhole VLAN 66',
        accent: '#34d399',
      },
      {
        tierNum: 'TIER 3 · XDR CORRELATION',
        os: 'linux',
        osBadge: 'Linux 6.14 · eBPF/Tetragon',
        role: 'Real-Time Syscall & SOC Ingestion',
        primitives: 'KRSI eBPF LSM · io_uring Pipeline · Grafana/Loki/Prometheus OTLP',
        linkProto: 'mTLS 1.3 PQC Telemetry Sink',
        accent: '#22d3ee',
      },
    ],
    monocultureBenefit:
      'Adversaries probing the OpenBSD dark-fiber edge receive zero RF/TCP reflection, get bogged down inside FreeBSD VNET canary tarpits, and have every keystroke correlated by Linux eBPF.',
  },
  {
    id: 'pqc_crypto_fabric',
    title: 'Post-Quantum Multi-OS Crypto Fabric',
    titleFr: 'Tissu Cryptographique Post-Quantique Multi-OS',
    subtitle: 'OpenBSD iked/OpenSSH PQC → Linux IPsec IP-TFS/WireGuard → FreeBSD kTLS & ZFS-Encrypted WORM',
    tiers: [
      {
        tierNum: 'TIER 1 · PQC IDENTITY EDGE',
        os: 'openbsd',
        osBadge: 'OpenBSD 7.8 · iked + OpenSSH',
        role: 'ML-KEM-1024 / IKEv2 Bastion & KEX',
        primitives: 'OpenSSH Hybrid PQC · iked Privilege Separation · LibreSSL · rport',
        linkProto: 'IKEv2 + ML-KEM-1024 Handshake',
        accent: '#a78bfa',
      },
      {
        tierNum: 'TIER 2 · TRAFFIC-MASKED WAN',
        os: 'linux',
        osBadge: 'Linux 6.14 · IP-TFS + WG',
        role: 'Traffic-Analysis Resistant Backbone',
        primitives: 'IPsec IP-TFS/AGGFRAG · WireGuard · MACsec L2 · IPE dm-verity',
        linkProto: 'Constant-Rate Padded ESP Trunk',
        accent: '#22d3ee',
      },
      {
        tierNum: 'TIER 3 · QUANTUM ARCHIVE',
        os: 'freebsd',
        osBadge: 'FreeBSD 15 · kTLS + OpenZFS',
        role: 'Offloaded TLS 1.3 & Long-Term WORM',
        primitives: 'kTLS RX/TX Offload · ZFS Native Encryption · ETSI QKD Key Rotation',
        linkProto: 'Immutable SHA-256 Custody Vault',
        accent: '#34d399',
      },
    ],
    monocultureBenefit:
      'Defeats Harvest-Now-Decrypt-Later (HNDL) adversaries with constant-rate Linux IP-TFS padding, OpenBSD PQC key negotiation, and FreeBSD hardware-offloaded kTLS + ZFS encrypted custody.',
  },
];

interface AttackSimulationOutcome {
  id: Exclude<AttackSimId, 'none'>;
  label: string;
  labelFr: string;
  vector: string;
  stoppedAtTier: 0 | 1 | 2;
  tierStatuses: [string, string, string];
  summary: string;
}

const ATTACK_SIMULATIONS: AttackSimulationOutcome[] = [
  {
    id: 'linux_zero_day',
    label: 'Linux Netfilter / eBPF 0-Day',
    labelFr: 'Zero-Day Noyau Linux Netfilter',
    vector: 'Crafted IPv6 extension-header exploit targeting Linux kernel memory',
    stoppedAtTier: 1,
    tierStatuses: [
      'CONTAINED: IPE dm-verity blocks binary drop; alert fired via KRSI',
      'IMMUNE & BLOCKED: Different kernel (OpenBSD PF + KARL/retguard); malformed frame dropped silently',
      'UNTOUCHED: FreeBSD VNET/ZFS custody vault sealed behind protocol rupture',
    ],
    summary:
      'Kernel monoculture eliminated: even if Tier 1 experiences a Linux-specific kernel bug, the payload fails completely against OpenBSD’s independent BSD network stack and KARL/retguard memory layout.',
  },
  {
    id: 'volumetric_flood',
    label: '40 Mpps SYN / UDP Carpet Bomb',
    labelFr: 'DDoS Volumétrique 40 Mpps',
    vector: 'Multi-vector botnet flood from 14 hostile ASNs saturating 100G ingress',
    stoppedAtTier: 0,
    tierStatuses: [
      'SCRUBBED AT NIC: Linux XDP drops 40.4 Mpps pre-sk_buff (<0.15ms P99)',
      'NOMINAL: OpenBSD PF SYN-proxy sees <1% residual load; CARP master steady',
      'NOMINAL: FreeBSD kTLS & OpenZFS telemetry ingestion completely unaffected',
    ],
    summary:
      'Linux XDP absorbs the entire volumetric flood at driver ring level before stateful firewalls or storage enclaves ever experience CPU or state-table pressure.',
  },
  {
    id: 'bgp_hndl_tap',
    label: 'BGP Hijack + HNDL Fiber Tap',
    labelFr: 'Détournement BGP + Écoute HNDL',
    vector: 'RPKI-invalid /24 announcement combined with passive optical fiber capture',
    stoppedAtTier: 1,
    tierStatuses: [
      'MASKED: Linux IPsec IP-TFS constant-rate padding hides flow burst metadata',
      'REJECTED: OpenBSD OpenBGPD + rpki-client drops invalid /24; iked rotates ML-KEM-1024',
      'SEALED: FreeBSD ZFS immutable snapshot logs incident hash for ANSSI/DORA audit',
    ],
    summary:
      'OpenBSD rpki-client neutralizes the routing hijack while Linux IP-TFS + PQC ML-KEM-1024 ensures any tapped ciphertext remains mathematically unbreakable against future quantum computers.',
  },
  {
    id: 'lateral_escape',
    label: 'DMZ Bastion Breakout Attempt',
    labelFr: 'Tentative d’évasion Bastion DMZ',
    vector: 'Stolen SSH credential attempting privilege escalation and lateral pivot',
    stoppedAtTier: 1,
    tierStatuses: [
      'TRACED: Linux eBPF Tetragon flags anomalous execve chain & isolates container',
      'SANDBOXED: OpenBSD pledge/unveil kills unauthorized syscall; diverted to decoy',
      'TRAPPED: FreeBSD Capsicum + VNET canary jail throttles attacker to 8 Kbit/s via dummynet',
    ],
    summary:
      'Defense-in-depth containment: pledge/unveil halts syscall abuse on OpenBSD while FreeBSD VNET + Capsicum traps the session in a bandwidth-starved forensic canary with DTrace recording.',
  },
];

interface MultiOsKernelLabViewProps {
  onNavigateTab?: (tab: AppNavTab) => void;
}

export const MultiOsKernelLabView: React.FC<MultiOsKernelLabViewProps> = ({ onNavigateTab }) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [activeTab, setActiveTab] = useState<LabTab>('capability_lab');
  const [domainFilter, setDomainFilter] = useState<DomainFilter>('all');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedRowId, setSelectedRowId] = useState<string>('packet_filtering');

  // Config Synthesizer State
  const [missionProfile, setMissionProfile] = useState<MissionProfileId>('perimeter_ddos_bgp');
  const [protectedCidr, setProtectedCidr] = useState<string>('198.51.100.0/24');
  const [bgpAsn, setBgpAsn] = useState<string>('64512');
  const [mgmtCidr, setMgmtCidr] = useState<string>('10.250.0.0/24');
  const [pqcMode, setPqcMode] = useState<'mlkem_qkd' | 'hybrid_x25519'>('mlkem_qkd');
  const [tarpitKbps, setTarpitKbps] = useState<string>('8');
  const [copiedOs, setCopiedOs] = useState<string | null>(null);

  // 3-Tier Monoculture Blueprint State
  const [selectedTopologyId, setSelectedTopologyId] = useState<TopologyId>('three_tier_gateway');
  const [activeSimId, setActiveSimId] = useState<AttackSimId>('linux_zero_day');
  const [selectedTierIdx, setSelectedTierIdx] = useState<number>(1);

  const filteredMatrix = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return OS_CAPABILITY_MATRIX.filter((row) => {
      const matchesDomain = domainFilter === 'all' || row.domain === domainFilter;
      if (!matchesDomain) return false;
      if (!q) return true;
      const haystack = [
        row.capability,
        row.domainLabel,
        row.openbsd.primitive,
        row.openbsd.detail,
        row.freebsd.primitive,
        row.freebsd.detail,
        row.linux.primitive,
        row.linux.detail,
      ]
        .join(' ')
        .toLowerCase();
      return haystack.includes(q);
    });
  }, [domainFilter, searchQuery]);

  const selectedRow = useMemo(
    () => OS_CAPABILITY_MATRIX.find((r) => r.id === selectedRowId) ?? OS_CAPABILITY_MATRIX[0],
    [selectedRowId]
  );

  const synthesizedConfigs = useMemo(() => {
    const cleanCidr = protectedCidr.trim() || '198.51.100.0/24';
    const cleanAsn = bgpAsn.replace(/[^\d]/g, '') || '64512';
    const cleanMgmt = mgmtCidr.trim() || '10.250.0.0/24';
    const cleanTarpit = tarpitKbps.replace(/[^\d]/g, '') || '8';
    const pqcLabel =
      pqcMode === 'mlkem_qkd'
        ? 'ML-KEM-1024 + ETSI-QKD-014 (CatKDF)'
        : 'X25519MLKEM768 Hybrid (NIST FIPS 203)';

    if (missionProfile === 'covert_tap_tarpit') {
      return {
        openbsd: `# OpenBSD 7.8 — EMCON-3 Passive SPAN & Silent PF Anchor
# /etc/pf.conf (zero RST/ICMP emission, append-only pflog0 custody)
set block-policy drop
set skip on lo0
table <blackops_emcon> persist file "/etc/pf.tables/blackops_emcon.txt"

anchor "blackops_emcon" {
  block drop in log (all, to pflog0) quick from <blackops_emcon> to ${cleanCidr}
}
pass in on ix1 proto tcp from ${cleanMgmt} to self port 22 keep state (max-src-conn 4)

# Kernel hardening & immutable log custody (/etc/sysctl.conf)
net.inet.ip.forwarding=0
net.inet6.ip6.forwarding=2
kern.securelevel=2
# Run: chflags sappnd /var/log/pflog && ifconfig ix0 -arp up`,
        freebsd: `# FreeBSD 15 — IPFW dummynet ${cleanTarpit} Kbit/s Tarpit + VNET Canary Jail
# /etc/rc.firewall.blackops
ipfw -q pipe 66 config bw ${cleanTarpit}Kbit/s delay 450ms plr 0.05
ipfw -q table 66 create type addr
ipfw -q add 00100 pipe 66 tcp from "table(66)" to ${cleanCidr} 22,443 in

# /etc/jail.conf.d/canary_ssh.conf (VNET + Capsicum sandboxed decoy)
canary_ssh {
  host.hostname = "canary-gw.local";
  path = "/zroot/jails/canary_ssh";
  vnet;
  vnet.interface = "epair66b";
  exec.start = "/bin/sh /etc/rc";
  persist;
}
# Live DTrace beacon probe:
# dtrace -n 'syscall::execve:entry /jailname == "canary_ssh"/ { printf("%Y %s", walltimestamp, copyinstr(arg0)); }'`,
        linux: `# Linux 6.14 — eBPF KRSI (Tetragon) + nftables Silent Mirror
# /etc/nftables.d/covert_sinkhole.nft
table inet aegis_blackops {
  set recon_sources { type ipv4_addr; flags interval, timeout; timeout 24h; }
  chain prerouting {
    type filter hook prerouting priority -150; policy accept;
    ip saddr @recon_sources counter dup to 198.18.0.66 device "eth_span0" drop
  }
}

# Kernel hardening & eBPF runtime telemetry (/etc/sysctl.d/99-aegis.conf)
kernel.kptr_restrict = 2
kernel.unprivileged_bpf_disabled = 1
net.ipv4.conf.all.rp_filter = 1
# Load Tetragon TracingPolicy for silent execve/connect capture -> OTLP Loki`,
      };
    }

    if (missionProfile === 'pqc_trunk_worm') {
      return {
        openbsd: `# OpenBSD 7.8 — PQC IKEv2 (iked) + OpenSSH Hybrid KEX (${pqcLabel})
# /etc/iked.conf
ikev2 "sovereign_pqc_trunk" active esp \\
  from ${cleanCidr} to 10.100.0.0/16 \\
  local egress peer 203.0.113.10 \\
  ikesa enc aes-256-gcm prf hmac-sha2-384 group sntrup761x25519 \\
  childsa enc aes-256-gcm group sntrup761x25519 \\
  srcid "aegis-obsd-gw.eu" dstid "aegis-peer-gw.eu"

# /etc/ssh/sshd_config (NIST FIPS 203 hybrid KEX)
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512
Ciphers chacha20-poly1305@openssh.com,aes256-gcm@openssh.com
PermitRootLogin no`,
        freebsd: `# FreeBSD 15 — kTLS 1.3 Offload + OpenZFS AES-GCM WORM Evidence Vault
# /etc/sysctl.conf
kern.ipc.tls.enable=1
kern.ipc.tls.ifnet.permitted=1
net.inet.tcp.cc.algorithm=cubic

# Create encrypted WORM forensic archive & atomic boot environment
zfs create -o encryption=aes-256-gcm -o keyformat=raw -o keylocation=file:///root/qkd.key \\
  -o compression=zstd -o atime=off zroot/worm_custody
zfs snapshot zroot/worm_custody@seal-$(date -u +%Y%m%dT%H%MZ)
zfs hold aegis_worm_lock zroot/worm_custody@seal-$(date -u +%Y%m%dT%H%MZ)
bectl create pre-pqc-cutover`,
        linux: `# Linux 6.14 — IPsec IP-TFS Traffic-Analysis Resistance + IPE dm-verity
# Constant-rate padded ESP tunnel (defeats HNDL traffic-pattern analysis)
ip xfrm state add src 198.51.100.1 dst 203.0.113.10 proto esp spi 0x00aeg066 \\
  aead 'rfc4106(gcm(aes))' 0x9f4ac218e70b6d33a1f48c295eb074d69f4ac218e70b6d33a1f48c295eb074d6 128 \\
  mode iptfs dir out

# Enable Integrity Policy Enforcement (Linux 6.12+ IPE) & verify rootfs
cat /sys/kernel/security/ipe/policies/aegis_sovereign/active
# Policy: op=EXECUTE boot_verified=TRUE dmverity_signature=TRUE action=ALLOW
# Crypto Profile: ${pqcLabel}`,
      };
    }

    if (missionProfile === 'micro_enclave_sandbox') {
      return {
        openbsd: `# OpenBSD 7.8 — AMD SEV-ES Encrypted VM + pledge/unveil Hardening
# /etc/vm.conf
vm "sovereign-pam-enclave" {
  memory 4G
  disk "/var/vmm/pam-enclave.qcow2"
  interface { switch "enclave_sw" lladdr fe:e1:ba:d0:66:01 }
  enable
}

# /etc/pf.conf (rdomain 4 isolated enclave routing table)
pass in on vether4 rtable 4 proto tcp from ${cleanMgmt} to ${cleanCidr} port 443 keep state
block drop log all`,
        freebsd: `# FreeBSD 15 — Capsicum + VNET Multi-Tenant Micro-Enclave + Pkgbase
# /etc/jail.conf.d/sovereign_enclave.conf
sovereign_enclave {
  vnet;
  vnet.interface = "epair10b";
  enforce_statfs = 2;
  allow.raw_sockets = 0;
  allow.mount = 0;
  path = "/zroot/jails/sovereign_enclave";
}

# Verify reproducible OS base integrity via FreeBSD 15 Pkgbase
pkg check -s -a
# Verify Capsicum capability sandboxing on active daemons
procstat -c $(pgrep -f sshd)`,
        linux: `# Linux 6.14 — Landlock + sched_ext Deterministic Scheduler + SELinux xperms
# Enforce strict kernel & unprivileged sandbox sysctls
sysctl -w kernel.yama.ptrace_scope=2
sysctl -w kernel.unprivileged_userns_clone=0
sysctl -w fs.protected_hardlinks=1 fs.protected_symlinks=1

# Load BPF sched_ext low-latency packet worker scheduler (Linux 6.12+)
scx_lavd --autopower &
bpftool struct_ops show

# Verify SELinux enforcing + AT_EXECVE_CHECK script guard (Linux 6.14)
getenforce && cat /proc/sys/fs/execve_check`,
      };
    }

    // Default: perimeter_ddos_bgp
    return {
      openbsd: `# OpenBSD 7.8 — Sovereign BGP/RPKI Perimeter + CARP/pfsync + Software LRO
# /etc/bgpd.conf (AS${cleanAsn} with mandatory RPKI ROV via rpki-client)
AS ${cleanAsn}
router-id 198.51.100.1
roa-set { include "/var/db/rpki-client/openbgpd" }
deny from any ovs invalid
allow from any prefix ${cleanCidr}

# /etc/pf.conf (inline anchor table + SYN proxy + CARP HA)
set limit states 500000
table <hostile_asns> persist file "/etc/pf.tables/hostile_asns.txt"
block drop in quick on egress from <hostile_asns>
pass in on egress proto tcp to ${cleanCidr} port 443 synproxy state
pass on pfsync0 proto pfsync
# Enable OpenBSD 7.8 Software LRO on ingress NIC:
# ifconfig ix0 tcplro`,
      freebsd: `# FreeBSD 15 — High-Throughput PF/IPFW + kTLS 1.3 + OpenZFS Snapshot Rollback
# /etc/pf.conf (FreeBSD multi-core PF + VNET gateway)
table <asn_blocklist> persist file "/var/db/pf/asn_blocklist.txt"
set skip on lo0
block drop in quick from <asn_blocklist> to ${cleanCidr}
pass in proto tcp from ${cleanMgmt} to self port 22 keep state

# Enable kTLS 1.3 RX/TX offload & CUBIC congestion control
sysctl kern.ipc.tls.enable=1 net.inet.tcp.cc.algorithm=cubic
# Pre-deployment atomic rollback point (bectl):
bectl create pre-edge-policy-$(date -u +%Y%m%d)`,
      linux: `# Linux 6.14 — 42.8 Mpps XDP/nftables Atomic Drop + Flowtable Offload + RACK-TLP
# /etc/nftables.d/aegis_perimeter.nft
table inet aegis_edge {
  flowtable fastpath { hook ingress priority 0; devices = { eth0, eth1 }; }
  set hostile_cidrs { type ipv4_addr; flags interval, timeout; timeout 12h; }
  chain ingress_scrub {
    type filter hook ingress device "eth0" priority -500; policy accept;
    ip saddr @hostile_cidrs counter drop
  }
  chain forward {
    type filter hook forward priority 0; policy drop;
    ip protocol { tcp, udp } flow add @fastpath
    ip daddr ${cleanCidr} tcp dport 443 ct state new,established accept
  }
}
# Enable Linux 6.14 TCP RACK-TLP fast recovery & CAKE QoS:
sysctl -w net.ipv4.tcp_recovery=1
tc qdisc replace dev eth0 root cake bandwidth 10Gbit diffserv4 nat`,
    };
  }, [bgpAsn, mgmtCidr, missionProfile, pqcMode, protectedCidr, tarpitKbps]);

  const activeTopology = useMemo(
    () => TOPOLOGIES.find((t) => t.id === selectedTopologyId) ?? TOPOLOGIES[0],
    [selectedTopologyId]
  );

  const activeSimulation = useMemo(
    () => ATTACK_SIMULATIONS.find((s) => s.id === activeSimId) ?? null,
    [activeSimId]
  );

  const handleCopyConfig = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedOs(key);
    window.setTimeout(() => setCopiedOs(null), 1600);
  };

  const handleDownloadFullBundle = () => {
    const nowIso = new Date().toISOString();
    const content = `#!/usr/bin/env sh
# ==============================================================================
# AegisCore XDR — Unified OpenBSD 7.8 + FreeBSD 15 + Linux 6.14 Deployment Bundle
# Mission Profile : ${missionProfile}
# Protected CIDR  : ${protectedCidr}
# Local BGP ASN   : AS${bgpAsn}
# Management CIDR : ${mgmtCidr}
# Generated UTC   : ${nowIso}
# ==============================================================================

OS_NAME="$(uname -s)"
echo "[AegisCore Multi-OS] Detected kernel: $OS_NAME"

case "$OS_NAME" in
  OpenBSD)
cat <<'EOF_OPENBSD'
${synthesizedConfigs.openbsd}
EOF_OPENBSD
    ;;
  FreeBSD)
cat <<'EOF_FREEBSD'
${synthesizedConfigs.freebsd}
EOF_FREEBSD
    ;;
  Linux)
cat <<'EOF_LINUX'
${synthesizedConfigs.linux}
EOF_LINUX
    ;;
  *)
    echo "Unsupported OS: $OS_NAME" >&2
    exit 1
    ;;
esac
`;
    const blob = new Blob([content], { type: 'text/x-shellscript;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-multi-os-${missionProfile}-${nowIso.slice(0, 10)}.sh`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div
      data-testid="multi-os-kernel-lab-view"
      className={`space-y-6 ${isSocLight ? 'text-slate-900' : 'text-slate-100'}`}
    >
      {/* Header Banner */}
      <div
        className={`rounded-xl border p-5 lg:p-6 flex flex-col xl:flex-row xl:items-end justify-between gap-4 ${
          isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
        }`}
      >
        <div className="space-y-2 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">
              {isFr ? 'Laboratoire Noyau Multi-OS Souverain' : 'Sovereign Multi-OS Kernel Command Lab'}
            </span>
            <span aria-hidden="true">·</span>
            <span>OpenBSD 7.6–7.8</span>
            <span aria-hidden="true">·</span>
            <span>FreeBSD 14.2–15.x</span>
            <span aria-hidden="true">·</span>
            <span>Linux 6.12–6.14+</span>
          </div>
          <h2
            className={`text-xl sm:text-2xl font-bold tracking-tight ${
              isSocLight ? 'text-slate-950' : 'text-slate-100'
            }`}
            style={{ textWrap: 'balance' }}
          >
            {isFr
              ? 'OpenBSD, FreeBSD & Linux : Matrice Noyau, Synthétiseur de Configurations & Architecture Anti-Monoculture 3 Niveaux'
              : 'OpenBSD, FreeBSD & Linux: Kernel Capability Matrix, Config Synthesizer & 3-Tier Monoculture-Elimination Blueprint'}
          </h2>
          <p className={`text-xs sm:text-sm leading-relaxed ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
            {isFr
              ? 'Explorez chaque primitive noyau (PF, pledge/unveil, KARL, SEV-ES, Capsicum, VNET Jails, OpenZFS, kTLS, DTrace, eBPF/XDP, sched_ext, Landlock, IPE, IP-TFS), générez des configurations prêtes pour la production et simulez le confinement Zero-Day sur 3 OS hétérogènes.'
              : 'Inspect every kernel security and networking primitive (PF, pledge/unveil, KARL, SEV-ES, Capsicum, VNET Jails, OpenZFS, kTLS, DTrace, eBPF/XDP, sched_ext, Landlock, IPE, IP-TFS), synthesize production hardening configs, and simulate live zero-day containment across 3 independent OS kernels.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab('firewalls')}
              className={`px-3.5 py-2 rounded-lg border text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors ${
                isSocLight
                  ? 'bg-slate-50 hover:bg-slate-100 border-slate-300 text-slate-800'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
              }`}
            >
              <Shield className="w-3.5 h-3.5 text-cyan-400" />
              <span>{isFr ? 'Flotte Pare-Feux' : 'Live Firewall Fleet'}</span>
            </button>
          )}
          <button
            type="button"
            onClick={handleDownloadFullBundle}
            className="px-4 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>{isFr ? 'Télécharger Bundle 3-OS (.sh)' : 'Export 3-OS Bundle (.sh)'}</span>
          </button>
        </div>
      </div>

      {/* Primary Module Switcher (All 3 Requested Suites) */}
      <div
        role="tablist"
        aria-label={isFr ? 'Modules Multi-OS' : 'Multi-OS Lab Modules'}
        className={`flex flex-wrap items-center gap-2 p-1.5 rounded-xl border ${
          isSocLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-950 border-slate-800'
        }`}
      >
        {(
          [
            {
              id: 'capability_lab' as const,
              icon: Cpu,
              label: isFr ? '01. Laboratoire Capacités & Noyaux' : '01. Multi-OS Capability & Kernel Lab',
            },
            {
              id: 'config_synthesizer' as const,
              icon: Terminal,
              label: isFr ? '02. Synthétiseur Durcissement & Configs' : '02. Hardening & Config Synthesizer',
            },
            {
              id: 'monoculture_blueprint' as const,
              icon: Layers,
              label: isFr ? '03. Blueprint Anti-Monoculture 3 Niveaux' : '03. 3-Tier Monoculture-Elimination Blueprint',
            },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTab === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              role="tab"
              aria-selected={active}
              data-testid={`multi-os-tab-${tab.id}`}
              onClick={() => setActiveTab(tab.id)}
              className={`px-3.5 py-2 rounded-lg text-xs font-semibold inline-flex items-center gap-2 whitespace-nowrap cursor-pointer transition-colors ${
                active
                  ? isSocLight
                    ? 'bg-white text-slate-950 shadow-sm border border-slate-300'
                    : 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/45'
                  : isSocLight
                    ? 'text-slate-600 hover:text-slate-950'
                    : 'text-slate-400 hover:text-slate-100'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* =====================================================================
          TAB 1: MULTI-OS CAPABILITY & KERNEL LAB
          ===================================================================== */}
      {activeTab === 'capability_lab' && (
        <div className="space-y-6">
          {/* Comparative Charts Row */}
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Radar Chart: Kernel Strength Profile */}
            <div
              className={`lg:col-span-6 rounded-xl border p-5 space-y-3 ${
                isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/75 border-slate-800'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-sm font-bold">
                  {isFr ? 'Profil Comparatif Multi-OS (6 Axes)' : 'Comparative Multi-OS Capability Profile (6 Axes)'}
                </div>
                <div className="flex items-center gap-3 text-[11px] font-mono">
                  <span className="text-purple-400">OpenBSD 7.8</span>
                  <span className="text-emerald-400">FreeBSD 15</span>
                  <span className="text-cyan-400">Linux 6.14</span>
                </div>
              </div>
              <div className="h-[245px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <RadarChart data={KERNEL_RADAR_DATA} cx="50%" cy="50%" outerRadius="72%">
                    <PolarGrid stroke={isSocLight ? '#cbd5e1' : '#1e293b'} />
                    <PolarAngleAxis
                      dataKey="metric"
                      tick={{ fill: isSocLight ? '#334155' : '#cbd5e1', fontSize: 10, fontFamily: 'monospace' }}
                    />
                    <PolarRadiusAxis angle={30} domain={[0, 100]} tick={false} axisLine={false} />
                    <RechartsRadar name="OpenBSD 7.8" dataKey="openbsd" stroke="#a78bfa" fill="#a78bfa" fillOpacity={0.2} strokeWidth={2} />
                    <RechartsRadar name="FreeBSD 15" dataKey="freebsd" stroke="#34d399" fill="#34d399" fillOpacity={0.2} strokeWidth={2} />
                    <RechartsRadar name="Linux 6.14" dataKey="linux" stroke="#22d3ee" fill="#22d3ee" fillOpacity={0.2} strokeWidth={2} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: isSocLight ? '#ffffff' : '#020617',
                        border: `1px solid ${isSocLight ? '#cbd5e1' : '#334155'}`,
                        borderRadius: '8px',
                        fontSize: '11px',
                        fontFamily: 'monospace',
                      }}
                    />
                  </RadarChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* Bar Chart: Line-Rate Data Plane & Key Takeaways */}
            <div
              className={`lg:col-span-6 rounded-xl border p-5 flex flex-col justify-between space-y-3 ${
                isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/75 border-slate-800'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <div className="text-sm font-bold">
                  {isFr ? 'Débit Paquets Noyau Mesuré (Mpps)' : 'Measured Kernel Packet Drop Throughput (Mpps)'}
                </div>
                <span className="text-[11px] font-mono text-cyan-400 tabular-nums">100GbE Line-Rate Lab</span>
              </div>
              <div className="h-[175px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart data={THROUGHPUT_DATA} layout="vertical" margin={{ top: 4, right: 24, left: 10, bottom: 4 }}>
                    <CartesianGrid strokeDasharray="3 3" stroke={isSocLight ? '#e2e8f0' : '#1e293b'} horizontal={false} />
                    <XAxis type="number" tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }} axisLine={false} tickLine={false} />
                    <YAxis type="category" dataKey="os" width={132} tick={{ fill: isSocLight ? '#1e293b' : '#cbd5e1', fontSize: 10.5, fontFamily: 'monospace' }} axisLine={false} tickLine={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: isSocLight ? '#ffffff' : '#020617',
                        border: `1px solid ${isSocLight ? '#cbd5e1' : '#334155'}`,
                        borderRadius: '8px',
                        fontSize: '11px',
                        fontFamily: 'monospace',
                      }}
                      formatter={(val) => [`${val ?? 0} Mpps`, 'Throughput']}
                    />
                    <Bar dataKey="mpps" radius={[0, 6, 6, 0]} barSize={22}>
                      {THROUGHPUT_DATA.map((d) => (
                        <Cell key={d.os} fill={d.color} />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
              <div
                className={`pt-3 border-t grid grid-cols-3 gap-2 text-[11px] font-mono tabular-nums ${
                  isSocLight ? 'border-slate-200' : 'border-slate-800'
                }`}
              >
                <div>
                  <div className="text-purple-400 font-bold">OpenBSD 7.8</div>
                  <div className="text-slate-400">Edge · BGP · SEV-ES</div>
                </div>
                <div>
                  <div className="text-emerald-400 font-bold">FreeBSD 15</div>
                  <div className="text-slate-400">ZFS · VNET · kTLS</div>
                </div>
                <div>
                  <div className="text-cyan-400 font-bold">Linux 6.14</div>
                  <div className="text-slate-400">XDP · KRSI · IP-TFS</div>
                </div>
              </div>
            </div>
          </div>

          {/* Filter Bar + Interactive Matrix */}
          <div
            className={`rounded-xl border p-5 space-y-4 ${
              isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/75 border-slate-800'
            }`}
          >
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              <div className="flex flex-wrap items-center gap-1.5">
                {(
                  [
                    { id: 'all', label: isFr ? 'Tous les domaines' : 'All Domains' },
                    { id: 'firewall_io', label: isFr ? 'Pare-feu & I/O' : 'Firewall & I/O' },
                    { id: 'kernel_security', label: isFr ? 'Sécurité Noyau' : 'Kernel Hardening' },
                    { id: 'routing_crypto', label: isFr ? 'Routage & PQC' : 'Routing & PQC' },
                    { id: 'virtualization', label: isFr ? 'Enclaves & VM' : 'Enclaves & VMs' },
                    { id: 'storage_worm', label: isFr ? 'ZFS & WORM' : 'Storage & WORM' },
                    { id: 'observability', label: isFr ? 'Traçage' : 'Observability' },
                  ] as const
                ).map((dom) => (
                  <button
                    key={dom.id}
                    type="button"
                    onClick={() => setDomainFilter(dom.id)}
                    className={`px-2.5 py-1 rounded-md border text-xs font-mono cursor-pointer whitespace-nowrap transition-colors ${
                      domainFilter === dom.id
                        ? isSocLight
                          ? 'bg-cyan-100 border-cyan-500 text-cyan-900 font-bold'
                          : 'bg-cyan-950/80 border-cyan-600/80 text-cyan-200 font-bold'
                        : isSocLight
                          ? 'bg-slate-50 border-slate-300 text-slate-600 hover:text-slate-950'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {dom.label}
                  </button>
                ))}
              </div>

              <div className="relative w-full lg:w-72">
                <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
                <input
                  type="text"
                  value={searchQuery}
                  onChange={(e) => setSearchQuery(e.target.value)}
                  placeholder={isFr ? 'Filtrer pledge, ZFS, XDP, kTLS...' : 'Search pledge, ZFS, XDP, kTLS...'}
                  className={`w-full pl-8 pr-3 py-1.5 rounded-lg border text-xs font-mono focus:outline-none focus:ring-1 focus:ring-cyan-500 ${
                    isSocLight
                      ? 'bg-white border-slate-300 text-slate-900'
                      : 'bg-slate-950 border-slate-700 text-slate-100'
                  }`}
                />
              </div>
            </div>

            {/* Matrix Table */}
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr
                    className={`border-b font-mono text-[11px] ${
                      isSocLight ? 'border-slate-200 text-slate-600' : 'border-slate-800 text-slate-400'
                    }`}
                  >
                    <th className="py-2.5 px-3 font-semibold">{isFr ? 'Domaine' : 'Domain'}</th>
                    <th className="py-2.5 px-3 font-semibold text-purple-400">OpenBSD 7.6–7.8</th>
                    <th className="py-2.5 px-3 font-semibold text-emerald-400">FreeBSD 14.2–15.x</th>
                    <th className="py-2.5 px-3 font-semibold text-cyan-400">Linux 6.12–6.14+</th>
                  </tr>
                </thead>
                <tbody className={`divide-y ${isSocLight ? 'divide-slate-200' : 'divide-slate-800/80'}`}>
                  {filteredMatrix.map((row) => {
                    const isSelected = selectedRow.id === row.id;
                    return (
                      <tr
                        key={row.id}
                        onClick={() => setSelectedRowId(row.id)}
                        className={`cursor-pointer transition-colors ${
                          isSelected
                            ? isSocLight
                              ? 'bg-cyan-50/80'
                              : 'bg-cyan-950/35'
                            : isSocLight
                              ? 'hover:bg-slate-50'
                              : 'hover:bg-slate-950/60'
                        }`}
                      >
                        <td className="py-3 px-3 align-top">
                          <div className="font-semibold">{isFr ? row.domainLabelFr : row.domainLabel}</div>
                          <div className="text-[11px] text-slate-400 mt-0.5">{row.capability}</div>
                        </td>
                        <td className="py-3 px-3 align-top font-mono text-[11.5px] text-purple-300 font-semibold">
                          {row.openbsd.primitive}
                        </td>
                        <td className="py-3 px-3 align-top font-mono text-[11.5px] text-emerald-300 font-semibold">
                          {row.freebsd.primitive}
                        </td>
                        <td className="py-3 px-3 align-top font-mono text-[11.5px] text-cyan-300 font-semibold">
                          {row.linux.primitive}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>

            {/* Deep-Dive Kernel Inspector for Selected Matrix Row */}
            <div
              className={`rounded-xl border p-4 space-y-4 ${
                isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950/90 border-slate-800'
              }`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/70">
                <div className="text-xs font-mono font-bold text-cyan-400">
                  {isFr ? 'INSPECTEUR NOYAU' : 'KERNEL PRIMITIVE INSPECTOR'} · {selectedRow.capability}
                </div>
                <span className="text-[11px] text-slate-400">{selectedRow.architectNote}</span>
              </div>

              <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
                {(
                  [
                    { key: 'openbsd', label: 'OpenBSD', accent: 'text-purple-400', data: selectedRow.openbsd },
                    { key: 'freebsd', label: 'FreeBSD', accent: 'text-emerald-400', data: selectedRow.freebsd },
                    { key: 'linux', label: 'Linux', accent: 'text-cyan-400', data: selectedRow.linux },
                  ] as const
                ).map((item) => (
                  <div
                    key={item.key}
                    className={`rounded-lg border p-3.5 space-y-2.5 flex flex-col justify-between ${
                      isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
                    }`}
                  >
                    <div className="space-y-1.5">
                      <div className="flex items-center justify-between text-xs font-mono">
                        <span className={`font-bold ${item.accent}`}>{item.label}</span>
                        <span className="text-slate-500">{item.data.baseline}</span>
                      </div>
                      <div className="text-xs font-semibold">{item.data.primitive}</div>
                      <p className={`text-[11.5px] leading-relaxed ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
                        {item.data.detail}
                      </p>
                    </div>
                    <div className="space-y-1">
                      <div className="flex items-center justify-between text-[10px] font-mono text-slate-500">
                        <span>{isFr ? 'Commande / Primitives' : 'CLI / Syscall Primitive'}</span>
                        <button
                          type="button"
                          onClick={() => handleCopyConfig(`row-${item.key}`, item.data.command)}
                          className="inline-flex items-center gap-1 text-cyan-400 hover:text-cyan-300 cursor-pointer"
                        >
                          {copiedOs === `row-${item.key}` ? <Check className="w-3 h-3" /> : <Copy className="w-3 h-3" />}
                          <span>{copiedOs === `row-${item.key}` ? 'Copied' : 'Copy'}</span>
                        </button>
                      </div>
                      <pre className="p-2 rounded bg-slate-950 border border-slate-800 text-[10.5px] font-mono text-emerald-300 overflow-x-auto whitespace-pre-wrap break-all">
                        {item.data.command}
                      </pre>
                    </div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 2: OPENBSD / FREEBSD / LINUX HARDENING & CONFIG SYNTHESIZER
          ===================================================================== */}
      {activeTab === 'config_synthesizer' && (
        <div className="space-y-5">
          {/* Mission Profile & Parameters */}
          <div
            className={`rounded-xl border p-5 space-y-4 ${
              isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/75 border-slate-800'
            }`}
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="text-sm font-bold">
                {isFr ? 'Profil de Mission & Paramètres d’Infrastructure' : 'Mission Profile & Infrastructure Parameters'}
              </div>
              <button
                type="button"
                onClick={handleDownloadFullBundle}
                className="px-3.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-bold inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Download className="w-3.5 h-3.5" />
                <span>{isFr ? 'Télécharger Script Multi-OS (.sh)' : 'Download Unified Multi-OS Script (.sh)'}</span>
              </button>
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-2.5">
              {(
                [
                  {
                    id: 'perimeter_ddos_bgp',
                    title: isFr ? 'Périmètre DDoS & BGP/RPKI' : 'Perimeter DDoS & BGP/RPKI Edge',
                    sub: 'XDP · OpenBGPD · PF CARP · kTLS',
                    icon: ShieldCheck,
                  },
                  {
                    id: 'covert_tap_tarpit',
                    title: isFr ? 'Sonde Passive & Tarpit Black Ops' : 'Covert Passive Tap & Tarpit',
                    sub: 'EMCON-3 pflog0 · dummynet · KRSI',
                    icon: Radar,
                  },
                  {
                    id: 'pqc_trunk_worm',
                    title: isFr ? 'Dorsale PQC & Coffre WORM' : 'PQC Trunk & WORM Custody Vault',
                    sub: 'iked PQC · IP-TFS · ZFS AES-GCM',
                    icon: KeyRound,
                  },
                  {
                    id: 'micro_enclave_sandbox',
                    title: isFr ? 'Micro-Enclave & Sandbox Noyau' : 'Micro-Enclave & Kernel Sandbox',
                    sub: 'SEV-ES · VNET Capsicum · sched_ext',
                    icon: Lock,
                  },
                ] as const
              ).map((prof) => {
                const Icon = prof.icon;
                const active = missionProfile === prof.id;
                return (
                  <button
                    key={prof.id}
                    type="button"
                    onClick={() => setMissionProfile(prof.id)}
                    className={`p-3 rounded-lg border text-left space-y-1 cursor-pointer transition-colors ${
                      active
                        ? isSocLight
                          ? 'bg-cyan-50 border-cyan-500 text-slate-950'
                          : 'bg-cyan-950/50 border-cyan-500/80 text-slate-100'
                        : isSocLight
                          ? 'bg-slate-50 border-slate-200 text-slate-700 hover:border-slate-400'
                          : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-600'
                    }`}
                  >
                    <div className="flex items-center gap-1.5 text-xs font-bold">
                      <Icon className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>{prof.title}</span>
                    </div>
                    <div className="text-[10.5px] font-mono text-slate-400">{prof.sub}</div>
                  </button>
                );
              })}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 pt-2 font-mono text-xs">
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">{isFr ? 'CIDR Protégé' : 'Protected CIDR'}</span>
                <input
                  type="text"
                  value={protectedCidr}
                  onChange={(e) => setProtectedCidr(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">{isFr ? 'ASN Local BGP' : 'Local BGP ASN'}</span>
                <input
                  type="text"
                  value={bgpAsn}
                  onChange={(e) => setBgpAsn(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">{isFr ? 'CIDR Admin' : 'Admin Mgmt CIDR'}</span>
                <input
                  type="text"
                  value={mgmtCidr}
                  onChange={(e) => setMgmtCidr(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">{isFr ? 'Profil Crypto PQC' : 'PQC Crypto Mode'}</span>
                <select
                  value={pqcMode}
                  onChange={(e) => setPqcMode(e.target.value as 'mlkem_qkd' | 'hybrid_x25519')}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                >
                  <option value="mlkem_qkd">ML-KEM-1024 + QKD</option>
                  <option value="hybrid_x25519">X25519MLKEM768</option>
                </select>
              </label>
              <label className="space-y-1">
                <span className="text-[11px] text-slate-400 block">{isFr ? 'Débit Tarpit (Kbit/s)' : 'Tarpit Cap (Kbit/s)'}</span>
                <input
                  type="text"
                  value={tarpitKbps}
                  onChange={(e) => setTarpitKbps(e.target.value)}
                  className="w-full px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-950 text-slate-100"
                />
              </label>
            </div>
          </div>

          {/* 3-Column Simultaneous Production Config Output */}
          <div className="grid grid-cols-1 xl:grid-cols-3 gap-4">
            {(
              [
                {
                  key: 'openbsd',
                  title: 'OpenBSD 7.8 Configuration',
                  subtitle: 'pf.conf · bgpd.conf · iked.conf · vm.conf',
                  accent: 'text-purple-400',
                  border: 'border-purple-800/60',
                  code: synthesizedConfigs.openbsd,
                },
                {
                  key: 'freebsd',
                  title: 'FreeBSD 15 Configuration',
                  subtitle: 'ipfw/dummynet · VNET jail.conf · OpenZFS · kTLS',
                  accent: 'text-emerald-400',
                  border: 'border-emerald-800/60',
                  code: synthesizedConfigs.freebsd,
                },
                {
                  key: 'linux',
                  title: 'Linux 6.14 Configuration',
                  subtitle: 'nftables/XDP · IP-TFS · IPE · sched_ext · Tetragon',
                  accent: 'text-cyan-400',
                  border: 'border-cyan-800/60',
                  code: synthesizedConfigs.linux,
                },
              ] as const
            ).map((pane) => (
              <div
                key={pane.key}
                className={`rounded-xl border p-4 flex flex-col justify-between space-y-3 ${
                  isSocLight ? 'bg-white border-slate-300' : `bg-slate-900/80 ${pane.border}`
                }`}
              >
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className={`text-sm font-bold font-mono ${pane.accent}`}>{pane.title}</div>
                    <div className="text-[11px] text-slate-400 font-mono">{pane.subtitle}</div>
                  </div>
                  <button
                    type="button"
                    onClick={() => handleCopyConfig(`synth-${pane.key}`, pane.code)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer shrink-0"
                  >
                    {copiedOs === `synth-${pane.key}` ? (
                      <>
                        <Check className="w-3.5 h-3.5 text-emerald-400" />
                        <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3.5 h-3.5 text-cyan-400" />
                        <span>{isFr ? 'Copier' : 'Copy'}</span>
                      </>
                    )}
                  </button>
                </div>

                <pre className="flex-1 p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed whitespace-pre">
                  {pane.code}
                </pre>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* =====================================================================
          TAB 3: 3-TIER MONOCULTURE-ELIMINATION BLUEPRINT & EXPLOIT SIMULATOR
          ===================================================================== */}
      {activeTab === 'monoculture_blueprint' && (
        <div className="space-y-5">
          {/* Topology Selector */}
          <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
            {TOPOLOGIES.map((topo) => {
              const active = topo.id === activeTopology.id;
              return (
                <button
                  key={topo.id}
                  type="button"
                  onClick={() => setSelectedTopologyId(topo.id)}
                  className={`p-4 rounded-xl border text-left space-y-1.5 cursor-pointer transition-colors ${
                    active
                      ? isSocLight
                        ? 'bg-cyan-50 border-cyan-500'
                        : 'bg-cyan-950/40 border-cyan-500/80'
                      : isSocLight
                        ? 'bg-white border-slate-200 hover:border-slate-400'
                        : 'bg-slate-900/75 border-slate-800 hover:border-slate-600'
                  }`}
                >
                  <div className="text-xs font-bold text-cyan-400 font-mono">
                    {isFr ? topo.titleFr : topo.title}
                  </div>
                  <div className={`text-xs leading-relaxed ${isSocLight ? 'text-slate-600' : 'text-slate-300'}`}>
                    {topo.subtitle}
                  </div>
                </button>
              );
            })}
          </div>

          {/* Interactive 3-Tier Heterogeneous SVG + Live Attack Containment Simulator */}
          <div
            className={`rounded-xl border p-5 space-y-5 ${
              isSocLight ? 'bg-white border-slate-200' : 'bg-slate-900/80 border-slate-800'
            }`}
          >
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-3 border-b border-slate-800/80">
              <div>
                <h3 className="text-base font-bold">
                  {isFr ? activeTopology.titleFr : activeTopology.title}
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">{activeTopology.monocultureBenefit}</p>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                {ATTACK_SIMULATIONS.map((sim) => {
                  const active = activeSimId === sim.id;
                  return (
                    <button
                      key={sim.id}
                      type="button"
                      onClick={() => setActiveSimId(sim.id)}
                      className={`px-2.5 py-1.5 rounded-lg border text-[11px] font-mono inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap transition-colors ${
                        active
                          ? 'bg-rose-950/80 border-rose-500 text-rose-200 font-bold'
                          : isSocLight
                            ? 'bg-slate-50 border-slate-300 text-slate-700 hover:border-rose-400'
                            : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-rose-700'
                      }`}
                    >
                      <Play className="w-3 h-3 text-rose-400 shrink-0" />
                      <span>{isFr ? sim.labelFr : sim.label}</span>
                    </button>
                  );
                })}
              </div>
            </div>

            {/* Interactive SVG Pipeline Diagram */}
            <div className="overflow-x-auto">
              <svg
                viewBox="0 0 960 215"
                data-theme-aware="true"
                className="w-full min-w-[700px] h-auto"
                role="img"
                aria-label="3-Tier Heterogeneous OpenBSD, FreeBSD, and Linux Monoculture Elimination Architecture"
              >
                <rect
                  x="4"
                  y="4"
                  width="952"
                  height="207"
                  rx="12"
                  fill={isSocLight ? '#f8fafc' : '#020617'}
                  stroke={isSocLight ? '#cbd5e1' : '#1e293b'}
                  strokeWidth="1.2"
                />

                {/* Ingress Arrow */}
                <text x="20" y="98" fill="#f43f5e" fontSize="10" fontFamily="monospace" fontWeight="bold">
                  HOSTILE
                </text>
                <text x="20" y="112" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                  INGRESS
                </text>
                <line
                  x1="78"
                  y1="104"
                  x2="118"
                  y2="104"
                  stroke="#f43f5e"
                  strokeWidth="2.5"
                  className="packet-flow-stream-fast"
                />

                {activeTopology.tiers.map((tier, idx) => {
                  const x = 122 + idx * 276;
                  const isStoppedHere = activeSimulation?.stoppedAtTier === idx;
                  const isProtectedBehind =
                    activeSimulation !== null && idx > activeSimulation.stoppedAtTier;
                  const isSelected = selectedTierIdx === idx;

                  return (
                    <g
                      key={tier.tierNum}
                      onClick={() => setSelectedTierIdx(idx)}
                      style={{ cursor: 'pointer' }}
                    >
                      <rect
                        x={x}
                        y="24"
                        width="242"
                        height="164"
                        rx="10"
                        fill={
                          isSocLight
                            ? isSelected
                              ? '#ecfeff'
                              : '#ffffff'
                            : isSelected
                              ? '#0f172a'
                              : '#091124'
                        }
                        stroke={
                          isStoppedHere
                            ? '#f43f5e'
                            : isProtectedBehind
                              ? '#10b981'
                              : tier.accent
                        }
                        strokeWidth={isSelected || isStoppedHere ? '2.2' : '1.4'}
                      />
                      <text
                        x={x + 14}
                        y="46"
                        fill={tier.accent}
                        fontSize="10"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {tier.tierNum}
                      </text>
                      <text
                        x={x + 14}
                        y="67"
                        fill={isSocLight ? '#0f172a' : '#f1f5f9'}
                        fontSize="12.5"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {tier.osBadge}
                      </text>
                      <text
                        x={x + 14}
                        y="88"
                        fill={isSocLight ? '#334155' : '#cbd5e1'}
                        fontSize="10.5"
                        fontFamily="sans-serif"
                      >
                        {tier.role}
                      </text>
                      <text
                        x={x + 14}
                        y="112"
                        fill="#94a3b8"
                        fontSize="9.2"
                        fontFamily="monospace"
                      >
                        {tier.primitives.slice(0, 36)}
                      </text>
                      <text
                        x={x + 14}
                        y="126"
                        fill="#94a3b8"
                        fontSize="9.2"
                        fontFamily="monospace"
                      >
                        {tier.primitives.slice(36, 74)}
                      </text>

                      {/* Containment Status Bar */}
                      <rect
                        x={x + 12}
                        y="146"
                        width="218"
                        height="28"
                        rx="6"
                        fill={
                          isStoppedHere
                            ? 'rgba(244, 63, 94, 0.16)'
                            : isProtectedBehind
                              ? 'rgba(16, 185, 129, 0.16)'
                              : 'rgba(34, 211, 238, 0.12)'
                        }
                      />
                      <text
                        x={x + 22}
                        y="164"
                        fill={
                          isStoppedHere
                            ? '#fb7185'
                            : isProtectedBehind
                              ? '#34d399'
                              : tier.accent
                        }
                        fontSize="10"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {isStoppedHere
                          ? 'BLAST RADIUS HALTED HERE'
                          : isProtectedBehind
                            ? 'ENCLAVE SEALED & UNAFFECTED'
                            : 'INSPECTED & FILTERED'}
                      </text>

                      {/* Connector to next tier */}
                      {idx < 2 && (
                        <>
                          <line
                            x1={x + 244}
                            y1="104"
                            x2={x + 274}
                            y2="104"
                            stroke={isStoppedHere ? '#10b981' : '#22d3ee'}
                            strokeWidth="2.2"
                            className={isStoppedHere ? '' : 'packet-flow-stream'}
                          />
                          <polygon
                            points={`${x + 275},104 ${x + 267},99 ${x + 267},109`}
                            fill={isStoppedHere ? '#10b981' : '#22d3ee'}
                          />
                        </>
                      )}
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Active Exploit Simulation Telemetry Readout */}
            {activeSimulation && (
              <div
                className={`rounded-xl border p-4 space-y-3 ${
                  isSocLight ? 'bg-slate-50 border-slate-200' : 'bg-slate-950 border-rose-900/60'
                }`}
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 text-xs font-mono font-bold text-rose-400">
                    <Flame className="w-4 h-4 shrink-0" />
                    <span>
                      {isFr ? 'SIMULATION ZERO-DAY ACTIVE :' : 'ACTIVE EXPLOIT SIMULATION:'}{' '}
                      {isFr ? activeSimulation.labelFr : activeSimulation.label}
                    </span>
                  </div>
                  <span className="text-[11px] font-mono text-emerald-400 font-semibold">
                    {isFr ? 'Zéro propagation inter-noyau' : 'Zero Cross-Kernel Propagation Verified'}
                  </span>
                </div>
                <div className="text-xs text-slate-400 font-mono">
                  {isFr ? 'Vecteur :' : 'Vector:'} {activeSimulation.vector}
                </div>

                <div className="grid grid-cols-1 lg:grid-cols-3 gap-3 text-xs">
                  {activeTopology.tiers.map((tier, idx) => (
                    <div
                      key={tier.tierNum}
                      className={`p-3 rounded-lg border space-y-1 ${
                        idx === activeSimulation.stoppedAtTier
                          ? isSocLight
                            ? 'bg-rose-50 border-rose-300'
                            : 'bg-rose-950/35 border-rose-700/70'
                          : isSocLight
                            ? 'bg-white border-slate-200'
                            : 'bg-slate-900/90 border-slate-800'
                      }`}
                    >
                      <div className="font-mono text-[10.5px] font-bold" style={{ color: tier.accent }}>
                        {tier.osBadge}
                      </div>
                      <div className={`text-[11.5px] leading-relaxed ${isSocLight ? 'text-slate-700' : 'text-slate-200'}`}>
                        {activeSimulation.tierStatuses[idx]}
                      </div>
                    </div>
                  ))}
                </div>

                <div className="pt-2 border-t border-slate-800/70 text-xs text-emerald-300 font-medium">
                  {activeSimulation.summary}
                </div>
              </div>
            )}
          </div>
        </div>
      )}
    </div>
  );
};
