import React, { useMemo, useState } from 'react';
import {
  BookOpen,
  Check,
  Copy,
  Cpu,
  Globe,
  Layers,
  Network,
  Server,
  Shield,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';

type SubTabId = 'ebpf_xdp' | 'os_matrix' | 'commercial_replacement' | 'config_lab';
type OsProfileId = 'ubuntu' | 'debian' | 'openbsd' | 'freebsd';
type ConfigSnippetId =
  | 'openbgpd_rpki'
  | 'openbsd_pf_carp'
  | 'openbsd_carp_mpls'
  | 'linux_ebpf_xdp'
  | 'freebsd_netmap_ipfw'
  | 'debian_nftables_frr';
type AttackBenchmarkId = 'syn_flood' | 'udp_amp' | 'l3_malformed' | 'l7_syscall';

const CONFIG_SNIPPETS: Record<
  ConfigSnippetId,
  { label: string; platform: string; filename: string; code: string }
> = {
  openbgpd_rpki: {
    label: 'OpenBGPd + rpki-client',
    platform: 'OpenBSD 7.6+ (Native Base)',
    filename: '/etc/bgpd.conf',
    code: `# OpenBSD OpenBGPd — Sovereign Edge Router replacing Cisco ASR / Juniper MX
# Validates origins natively via rpki-client (RFC 6810 / RFC 8210) & RFC 7999 RTBH
AS 64512
router-id 198.51.100.1
fib-update yes

# RPKI Validated ROA Payload table populated by rpki-client(8)
include "/var/db/rpki-client/openbgpd"

# High-risk regional ASN geofencing list (Eastern Europe & Southeast Asia)
as-set "GEO_HIGH_RISK_EE_SEA" {
  49505 44477 202425 51167 210558 48666
  132203 45899 7713 136907 131445 138997
}

network 198.51.100.0/24
network 2001:db8:aeg1::/48

group "UPSTREAM-TRANSIT" {
  remote-as 1299
  announce IPv4 unicast
  announce IPv6 unicast
  neighbor 203.0.113.1 {
    descr "Arelion Tier-1 Transit (FRA1)"
    tcp md5sig password "REDACTED_ENV_SECRET"
    enforce neighbor-as yes
  }
}

# Strict RPKI ROV + Regional ASN Geofencing + RFC 7999 Blackhole
deny from any ovs invalid
deny from any AS as-set "GEO_HIGH_RISK_EE_SEA"
match from any community 65535:666 set { nexthop blackhole }
allow from group "UPSTREAM-TRANSIT" ovs valid`,
  },
  openbsd_pf_carp: {
    label: 'OpenBSD PF + CARP/pfsync',
    platform: 'OpenBSD 7.6+ Stateful HA Cluster',
    filename: '/etc/pf.conf',
    code: `# OpenBSD PF — Zero-License Active/Passive HA Firewall replacing FortiGate / PAN-OS
ext_if = "ix0"
int_if = "ix1"
sync_if = "ix2"

table <geo_asn_ee_sea> persist file "/etc/pf.tables/geo_asn_ee_sea.cidr"
table <bruteforce> persist

set skip on lo0
set block-policy drop
set state-policy if-bound
set optimization aggressive
match in all scrub (no-df random-id max-mss 1440)

# Real-time stateful failover (CARP virtual IP + pfsync kernel state replication)
pass quick on $sync_if proto pfsync keep state (no-sync)
pass quick on { $ext_if $int_if } proto carp keep state (no-sync)

# Deterministic perimeter drop for high-risk regional ASNs & dynamic offenders
block drop in quick on $ext_if from { <geo_asn_ee_sea>, <bruteforce> } to any
block drop out quick on $ext_if from any to <geo_asn_ee_sea>

# Stateful inspection with adaptive rate-limiting into <bruteforce>
pass in on $ext_if proto tcp to ($ext_if) port 443 \\
  keep state (max-src-conn 120, max-src-conn-rate 40/10, overload <bruteforce> flush global)
pass out on $ext_if all keep state`,
  },
  openbsd_carp_mpls: {
    label: 'OpenBSD CARP + MPLS (mpe0/ldpd)',
    platform: 'OpenBSD 7.6+ Stateful HA + Native MPLS L3VPN PE',
    filename: '/etc/hostname.carp0 · hostname.mpe0 · /etc/ldpd.conf',
    code: `# OpenBSD 7.6+ — CARP + pfsync Stateful HA + Native Kernel MPLS PE (mpe0 / ldpd)
# 1) /etc/sysctl.conf — Enable IP + MPLS forwarding and atomic CARP preemption
net.inet.ip.forwarding=1
net.inet.ip.mforwarding=1
net.mpls.ttl=255
net.inet.carp.allow=1
net.inet.carp.preempt=1

# 2) /etc/hostname.carp0 (Primary: advskew 0 · Standby: advskew 100)
inet 198.51.100.1 255.255.255.0 198.51.100.255 vhid 1 carpdev ix0 advskew 0 pass "REDACTED_CARP_SECRET"

# 3) /etc/hostname.pfsync0 (Dedicated VLAN 4090 HA state mirror over IPsec ESP)
up syncdev ix2 syncpeer 172.31.254.2

# 4) /etc/hostname.ix3 (MPLS-enabled core trunk — EtherType 0x8847)
inet 10.250.10.1 255.255.255.252 mpls up

# 5) /etc/hostname.mpe0 (MPLS PE L3VPN interface bound to isolated tenant rdomain 10)
rdomain 10
mplslabel 10042
inet 10.40.10.1 255.255.255.0
up

# 6) /etc/ldpd.conf — Native RFC 5036 Label Distribution Protocol
router-id 10.255.0.1
address-family ipv4 {
  interface ix3
  transport-address 10.255.0.1
}

# Verify CARP election & MPLS Label Forwarding Table (LFIB):
# ifconfig carp0 && ldpctl show fib && route -T 10 show -mpls`,
  },
  linux_ebpf_xdp: {
    label: 'Linux eBPF / XDP (C)',
    platform: 'Ubuntu 24.04 LTS / Debian 12–13 (Kernel 6.1–6.8+)',
    filename: 'xdp_aegiscore_filter.c',
    code: `// Linux Native eBPF/XDP — Drops volumetric floods & blocked CIDRs BEFORE sk_buff allocation
// Benchmarks: 26–40 Mpps per core on Intel E810 / Mellanox ConnectX-6 (Native/Offloaded XDP)
#include <linux/bpf.h>
#include <linux/if_ether.h>
#include <linux/ip.h>
#include <bpf/bpf_helpers.h>

struct lpm_key {
    __u32 prefixlen;
    __u32 ipv4_be;
};

struct {
    __uint(type, BPF_MAP_TYPE_LPM_TRIE);
    __uint(max_entries, 131072);
    __uint(map_flags, BPF_F_NO_PREALLOC);
    __type(key, struct lpm_key);
    __type(value, __u64); // Drop packet counter
} geo_asn_blocklist SEC(".maps");

SEC("xdp")
int xdp_aegiscore_drop(struct xdp_md *ctx) {
    void *data     = (void *)(long)ctx->data;
    void *data_end = (void *)(long)ctx->data_end;

    struct ethhdr *eth = data;
    if ((void *)(eth + 1) > data_end) return XDP_PASS;
    if (eth->h_proto != __constant_htons(ETH_P_IP)) return XDP_PASS;

    struct iphdr *ip = (void *)(eth + 1);
    if ((void *)(ip + 1) > data_end) return XDP_PASS;

    struct lpm_key key = { .prefixlen = 32, .ipv4_be = ip->saddr };
    __u64 *hits = bpf_map_lookup_elem(&geo_asn_blocklist, &key);
    if (hits) {
        __sync_fetch_and_add(hits, 1);
        return XDP_DROP; // Instant NIC driver ring drop — zero kernel sk_buff overhead
    }
    return XDP_PASS;
}
char LICENSE[] SEC("license") = "Dual BSD/GPL";`,
  },
  freebsd_netmap_ipfw: {
    label: 'FreeBSD IPFW + netmap + BIRD',
    platform: 'FreeBSD 14.x (100GbE / BSDRP / OPNsense Lineage)',
    filename: '/etc/ipfw.rules & /etc/rc.conf',
    code: `# FreeBSD 14.x — High-Throughput 100GbE Multi-Core Router/Firewall (netmap + IPFW + BIRD2)
# /etc/rc.conf excerpts:
gateway_enable="YES"
ipv6_gateway_enable="YES"
firewall_enable="YES"
firewall_script="/etc/ipfw.rules"
bird_enable="YES"
# Multi-queue NIC tuning (Chelsio T6 / Intel ice / Mellanox mlx5en)
# /boot/loader.conf: net.isr.bindthreads=1, net.isr.maxthreads=-1

# /etc/ipfw.rules — Line-rate lookup tables + dummynet traffic shaping
ipfw -q -f flush
ipfw table geo_ee_sea create type addr
ipfw table geo_ee_sea add 185.220.101.0/24
ipfw table geo_ee_sea add 45.154.255.0/24
ipfw table geo_ee_sea add 103.112.16.0/24

# Fast radix-tree drop before stateful tracking
ipfw add 100 deny ip from "table(geo_ee_sea)" to any in via ix0
ipfw add 110 deny ip from any to "table(geo_ee_sea)" out via ix0

# Dummynet weighted fair queuing & SYN-rate shaping
ipfw pipe 10 config bw 10Gbit/s queue 256Kbytes
ipfw add 200 check-state :default
ipfw add 300 allow tcp from any to me 443 setup limit src-addr 64 keep-state :default`,
  },
  debian_nftables_frr: {
    label: 'Debian/Ubuntu nftables + FRR',
    platform: 'Debian 12–13 / Ubuntu 24.04 LTS + FRRouting 10',
    filename: '/etc/nftables.conf + /etc/frr/frr.conf',
    code: `# Debian 12/13 & Ubuntu 24.04 LTS — Atomic nftables + FRRouting ECMP/BGP/IS-IS
# /etc/nftables.conf (Layer 2 stateful filter behind Layer 1 eBPF/XDP)
table inet aegiscore_edge {
  set geo_asn_ee_sea {
    type ipv4_addr
    flags interval, timeout
    timeout 24h
    elements = { 185.220.101.0/24, 45.154.255.0/24, 103.112.16.0/24, 113.161.72.0/24 }
  }
  chain ingress_filter {
    type filter hook prerouting priority raw; policy accept;
    ip saddr @geo_asn_ee_sea counter drop
  }
  chain forward_stateful {
    type filter hook forward priority filter; policy drop;
    ct state established,related accept
    ct state invalid drop
    iifname "eth_lan" oifname "eth_wan" accept
  }
}

! /etc/frr/frr.conf — Multi-Protocol ECMP + RPKI + BGP RTBH
router bgp 64512
 bgp router-id 198.51.100.2
 maximum-paths 8
 neighbor 203.0.113.1 remote-as 1299
 neighbor 203.0.113.1 bfd
 !
 address-family ipv4 unicast
  neighbor 203.0.113.1 route-map RM_RPKI_GEO_IN in
 exit-address-family`,
  },
};

const TCO_TIERS = {
  '10G': {
    label: '10 Gbps Edge HA Pair (2 Nodes)',
    commercialCapex: 68_000,
    commercial5YrSub: 112_000,
    ossHardwareCapex: 11_500,
    oss5YrSupport: 14_000,
    recommendedHardware: '2x AMD EPYC 4004 / Intel Xeon E + Intel E810-XXVDA2 (25GbE)',
    recommendedStack: 'OpenBSD 7.6 (PF + OpenBGPd + rpki-client + CARP) or Debian 12 (eBPF/XDP + FRR)',
  },
  '40G': {
    label: '40 Gbps Datacenter Border HA Pair',
    commercialCapex: 185_000,
    commercial5YrSub: 295_000,
    ossHardwareCapex: 26_000,
    oss5YrSupport: 28_000,
    recommendedHardware: '2x AMD EPYC 9124 + Dual Mellanox ConnectX-6 Dx (100GbE)',
    recommendedStack: 'FreeBSD 14 (netmap + PF/IPFW + BIRD2) or Ubuntu 24.04 (Native XDP + Cilium + FRR)',
  },
  '100G': {
    label: '100 Gbps Carrier / IXP Scrubbing Cluster (4 Nodes)',
    commercialCapex: 640_000,
    commercial5YrSub: 890_000,
    ossHardwareCapex: 88_000,
    oss5YrSupport: 72_000,
    recommendedHardware: '4x Dual-Socket EPYC 9354 + SmartNIC Offloaded XDP / Intel E810-CQDA2',
    recommendedStack: 'Ubuntu/Debian (Offloaded eBPF/XDP + FRR/ExaBGP FlowSpec) + OpenBSD OpenBGPd Route Servers',
  },
} as const;

export const EbpfBsdOpenBgpdReplacementHub: React.FC = () => {
  const { t } = useI18n();
  const eb = t.ebpfBsdHub;

  const [activeSubTab, setActiveSubTab] = useState<SubTabId>('ebpf_xdp');
  const [selectedOs, setSelectedOs] = useState<OsProfileId>('ubuntu');
  const [selectedSnippet, setSelectedSnippet] = useState<ConfigSnippetId>('openbgpd_rpki');
  const [attackBenchmark, setAttackBenchmark] = useState<AttackBenchmarkId>('syn_flood');
  const [tcoTier, setTcoTier] = useState<keyof typeof TCO_TIERS>('40G');
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const handleCopy = (key: string, text: string) => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1800);
  };

  const benchmarkData = useMemo(() => {
    const map: Record<
      AttackBenchmarkId,
      {
        title: string;
        packetRate: string;
        ebpfXdpThroughputRetained: number;
        nftablesThroughputRetained: number;
        iptablesThroughputRetained: number;
        ebpfCpuLoad: string;
        nftablesCpuLoad: string;
        summary: string;
      }
    > = {
      syn_flood: {
        title: eb.benchSynFlood,
        packetRate: '128K – 24M pps TCP SYN',
        ebpfXdpThroughputRetained: 95,
        nftablesThroughputRetained: 67,
        iptablesThroughputRetained: 34,
        ebpfCpuLoad: '6% CPU (Zero sk_buff)',
        nftablesCpuLoad: '74% CPU (Conntrack pressure)',
        summary: eb.benchSynSummary,
      },
      udp_amp: {
        title: eb.benchUdpAmp,
        packetRate: '10M – 40M pps DNS/NTP/CLDAP',
        ebpfXdpThroughputRetained: 97,
        nftablesThroughputRetained: 58,
        iptablesThroughputRetained: 22,
        ebpfCpuLoad: '4% CPU (XDP_DROP in NIC ring)',
        nftablesCpuLoad: '88% CPU (SoftIRQ saturation)',
        summary: eb.benchUdpSummary,
      },
      l3_malformed: {
        title: eb.benchMalformed,
        packetRate: '18M pps Bogons / Spoofed Geo-ASN',
        ebpfXdpThroughputRetained: 98,
        nftablesThroughputRetained: 76,
        iptablesThroughputRetained: 49,
        ebpfCpuLoad: '3% CPU (BPF LPM Trie O(1))',
        nftablesCpuLoad: '52% CPU (Prerouting raw hook)',
        summary: eb.benchMalformedSummary,
      },
      l7_syscall: {
        title: eb.benchL7Syscall,
        packetRate: 'Runtime Container / Kernel Telemetry',
        ebpfXdpThroughputRetained: 96,
        nftablesThroughputRetained: 40,
        iptablesThroughputRetained: 15,
        ebpfCpuLoad: '2.5% CPU (Cilium + Tetragon LSM)',
        nftablesCpuLoad: 'N/A (No syscall visibility)',
        summary: eb.benchL7Summary,
      },
    };
    return map[attackBenchmark];
  }, [attackBenchmark, eb]);

  const osProfiles = useMemo(
    () => ({
      ubuntu: {
        name: 'Ubuntu 24.04 LTS (Linux 6.8+ HWE)',
        role: eb.osUbuntuRole,
        dataplane: 'Native / Offloaded eBPF + XDP (0x8847 MPLS Guard), TC hooks, nftables, mpls_router, AF_XDP',
        routing: 'FRRouting (BGP/OSPF/IS-IS/EVPN/SR-MPLS/LDP/SRv6), BIRD 2, ExaBGP (FlowSpec), Cilium BGP',
        ha: 'Keepalived (VRRP) / UCARP + conntrackd + ECMP Anycast + SR-MPLS TI-LFA (<50ms)',
        security: 'Landlock LSM, AppArmor, eBPF LSM (Tetragon), Cilium Identity Microsegmentation, WireGuard',
        replaces: 'Palo Alto PA-5400, Cisco Firepower, Commercial DDoS Scrubbers, Cloud WAF/CNI',
        strengths: [
          eb.osUbuntuS1,
          eb.osUbuntuS2,
          eb.osUbuntuS3,
        ],
        deepCapabilities: [
          { title: 'Driver-Level XDP & AF_XDP', spec: 'Drops 26–42 Mpps volumetric floods before sk_buff allocation; zero-copy Suricata IDS.' },
          { title: 'Native MPLS & SRv6 Data Plane', spec: 'mpls_router, mpls_iptunnel, and native IPv6 seg6 SRv6 uSID forwarding with FRR 10.' },
          { title: 'Unified inet nftables', spec: 'Atomic dual-stack IPv4/IPv6 rulesets with timeout sets, flowtables, and 0x8847 edge drops.' },
          { title: 'Cilium & Tetragon eBPF LSM', spec: 'Kubernetes CNI, identity-based L7 microsegmentation, and real-time syscall containment.' },
          { title: 'Landlock LSM Sandboxing', spec: 'Unprivileged self-sandboxing for daemons to restrict filesystem & TCP/network scopes.' },
          { title: 'FIPS / Livepatch & WireGuard', spec: 'Kernel WireGuard PQC-PSK tunnels, kTLS offload, and zero-reboot enterprise patching.' },
        ],
      },
      debian: {
        name: 'Debian 12/13 (Bookworm / Trixie · Linux 6.8+)',
        role: eb.osDebianRole,
        dataplane: 'Minimal Hardened Linux Kernel + eBPF/XDP (`xdp-tools`), `nftables`, `mpls_router`, `bpftool`',
        routing: 'FRRouting 10 (BGP/SR-MPLS/LDP/SRv6/IS-IS), BIRD 2, OpenBGPd Portable, GoBGP',
        ha: 'Keepalived VRRP / UCARP + conntrackd + BFD + TI-LFA (<50ms failover)',
        security: 'Reproducible builds, Landlock LSM, minimal attack surface, SEC-hardened sysctl, IPSec/WireGuard',
        replaces: 'Cisco IOS-XE / ASR WAN Routers, Juniper vSRX, Proprietary SD-WAN Appliances',
        strengths: [
          eb.osDebianS1,
          eb.osDebianS2,
          eb.osDebianS3,
        ],
        deepCapabilities: [
          { title: 'VyOS / Sovereign Edge Foundation', spec: 'Reproducible minimal packages with zero bloat for carrier BGP/MPLS/SRv6 routers.' },
          { title: 'FRRouting 10 Full Carrier Suite', spec: 'MP-BGP EVPN, LDP, SR-MPLS TI-LFA, IS-IS, OSPF, PIM-SM, and RFC 8955 FlowSpec.' },
          { title: 'Atomic nftables + XDP Split', spec: 'Pairs stateless XDP_DROP ring filtering with stateful nftables conntrack + conntrackd HA.' },
          { title: 'Linux VRF & Network Namespaces', spec: 'Hardware-backed multi-tenant L3VPN VRF routing tables isolated per customer enclave.' },
          { title: 'Landlock & Seccomp-BPF', spec: 'Tight kernel syscall & path confinement for untrusted edge collectors and proxies.' },
          { title: '10-Year LTS Deterministic Ops', spec: 'Predictable ABI stability for air-gapped sovereign, defense, and OT gateway appliances.' },
        ],
      },
      openbsd: {
        name: 'OpenBSD 7.6 / 7.7 (Base-Integrated Security)',
        role: eb.osOpenBsdRole,
        dataplane: 'Native PF (anchor tables, fragment tracking), Kernel MPLS (mpe/mpw), rport(4), HFSC/FQ-CoDel, rdomains',
        routing: 'OpenBGPd (VPNv4/L3VPN) + ldpd(8) MPLS + rpki-client (ROA/ASPA) + OpenOSPFD + bgplgd + relayd',
        ha: 'CARP (Common Address Redundancy Protocol) + pfsync(4) low-chatter state sync (<1.2s)',
        security: 'pledge(2), unveil(2), -fret-clean, ARM64 BTI/PAC, privilege separation, iked(8) IKEv2, vmd(8)',
        replaces: 'Fortinet FortiGate, Cisco ASA/ASR MPLS PE Edge, Check Point Perimeter, IXP Route Servers',
        strengths: [
          eb.osOpenBsdS1,
          eb.osOpenBsdS2,
          eb.osOpenBsdS3,
        ],
        deepCapabilities: [
          { title: 'PF + CARP + pfsync HA Trio', spec: 'Zero-drop active/standby VIP failover with anchor-scoped tables and low-chatter TCP state sync.' },
          { title: 'Native MPLS (ldpd + mpe/mpw)', spec: 'Base-integrated RFC 5036 LDP, L3VPN mpe(4) per-rdomain PE routing, and L2 mpw(4) pseudowires.' },
          { title: 'rport(4) & rdomain(4) VRF', spec: 'Direct L3 point-to-point routing between isolated rdomains with zero Ethernet overhead.' },
          { title: 'OpenBGPd + rpki-client', spec: 'Audited carrier BGP + RPKI ROA/ASPA cryptographic route validation powering top global IXPs.' },
          { title: 'iked(8), relayd(8) & wg(4)', spec: 'Native IKEv2 IPsec, L7 TLS load-balancing/WAF, and in-kernel WireGuard in base OS.' },
          { title: 'Compiler & Syscall Hardening', spec: 'pledge(2)/unveil(2) sandboxing, -fret-clean, ARM64 BTI/PAC ROP defense, and vmd(8) hypervisor.' },
        ],
      },
      freebsd: {
        name: 'FreeBSD 14.2 (High-Throughput SMP & VNET)',
        role: eb.osFreeBsdRole,
        dataplane: 'SMP-locked PF, IPFW + dummynet, ng_mpls, netmap/VALE (14.88+ Mpps), kTLS, VNET Jails',
        routing: 'FRRouting (SR-MPLS/LDP/EVPN), BIRD 2, OpenBGPd + rpki-client, BSDRP & OPNsense',
        ha: 'CARP + pfsync + LAGG/LACP + ECMP Radix Multipath + OpenZFS 2.2.6 Boot Environments',
        security: 'Capsicum capability sandbox, kTLS hardware offload, ZFS atomic rollback (bectl), VNET isolation',
        replaces: 'Juniper MX / SRX Carrier MPLS Routers, Cisco Nexus/ASR 100GbE, Commercial CGNAT/UTM',
        strengths: [
          eb.osFreeBsdS1,
          eb.osFreeBsdS2,
          eb.osFreeBsdS3,
        ],
        deepCapabilities: [
          { title: 'VNET (VIMAGE) Jails', spec: 'Independent per-tenant TCP/IP stacks, routing tables, epair NICs, and pf/ipfw rulesets.' },
          { title: 'netmap & VALE Zero-Copy I/O', spec: 'Bypasses kernel mbuf overhead for 14.88+ Mpps/core routing, IDS, and virtual switching.' },
          { title: 'SMP PF + IPFW/Dummynet', spec: 'Multi-core RSS packet scaling with deterministic dummynet shaping and CARP/pfsync HA.' },
          { title: 'kTLS Hardware Offload', spec: 'Moves TLS 1.3 encryption into the kernel with AES-NI / NIC crypto offload for 100G+ proxies.' },
          { title: 'Capsicum Sandboxing', spec: 'Capability-mode process confinement locking network daemons out of global namespaces.' },
          { title: 'OpenZFS 2.2.6 Boot Envs', spec: 'Atomic OS/config snapshots via bectl for instant <15s rollback on failed upgrades.' },
        ],
      },
    }),
    [eb]
  );

  const commercialReplacements = useMemo(
    () => [
      {
        commercial: 'Cisco ASR 9000 / IOS-XR & Catalyst Edge',
        category: eb.catEdgeRouter,
        replacement: 'OpenBSD + OpenBGPd + MPLS (ldpd/mpe0) + CARP  /  Debian + FRR SR-MPLS + ECMP',
        whyBetter: eb.repCiscoWhy,
        savings: '~86%',
      },
      {
        commercial: 'Juniper MX Series / SRX Carrier Firewall',
        category: eb.catCarrierFw,
        replacement: 'FreeBSD 14 + netmap + PF/IPFW + ng_mpls/FRR + VNET + CARP/pfsync',
        whyBetter: eb.repJuniperWhy,
        savings: '~84%',
      },
      {
        commercial: 'Palo Alto PA-5400 / PAN-OS Enterprise NGFW',
        category: eb.catNgfw,
        replacement: 'Ubuntu 24.04 + eBPF/XDP + nftables + Suricata AF_XDP + Cilium Tetragon',
        whyBetter: eb.repPaloAltoWhy,
        savings: '~82%',
      },
      {
        commercial: 'Fortinet FortiGate / Check Point Perimeter HA',
        category: eb.catPerimeterHa,
        replacement: 'OpenBSD PF + CARP/pfsync + iked + relayd  /  FreeBSD OPNsense + FRR',
        whyBetter: eb.repFortinetWhy,
        savings: '~88%',
      },
      {
        commercial: 'Arbor / Radware Hardware DDoS Scrubber',
        category: eb.catDdosScrubber,
        replacement: 'Ubuntu/Debian Native & Offloaded eBPF XDP (XDP_DROP) + BGP FlowSpec (RFC 8955)',
        whyBetter: eb.repDdosWhy,
        savings: '~89%',
      },
      {
        commercial: 'IXP Commercial Route Server & RPKI Validator',
        category: eb.catIxpRs,
        replacement: 'OpenBSD OpenBGPd + rpki-client + bgplgd  /  Linux BIRD 2 + Routinator',
        whyBetter: eb.repIxpWhy,
        savings: '~91%',
      },
    ],
    [eb]
  );

  const activeTco = TCO_TIERS[tcoTier];
  const commercialTotal = activeTco.commercialCapex + activeTco.commercial5YrSub;
  const ossTotal = activeTco.ossHardwareCapex + activeTco.oss5YrSupport;
  const savingsAmount = commercialTotal - ossTotal;
  const savingsPercent = Math.round((savingsAmount / commercialTotal) * 100);
  const currentOs = osProfiles[selectedOs];
  const currentSnippet = CONFIG_SNIPPETS[selectedSnippet];

  return (
    <div className="space-y-6">
      {/* Executive Header & KPI Strip */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-cyan-400 font-semibold">{eb.kicker}</span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-400">Ubuntu · Debian · OpenBSD · FreeBSD</span>
            </div>
            <h2 className="text-lg sm:text-xl font-bold text-slate-100 flex items-center gap-2">
              <Cpu className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>{eb.title}</span>
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 max-w-4xl leading-relaxed">
              {eb.subtitle}
            </p>
          </div>

          <div className="inline-flex flex-wrap p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs gap-1 shrink-0 self-start">
            {(
              [
                { id: 'ebpf_xdp', label: eb.subTabEbpf, icon: Zap },
                { id: 'os_matrix', label: eb.subTabOsMatrix, icon: Server },
                { id: 'commercial_replacement', label: eb.subTabReplacement, icon: ShieldCheck },
                { id: 'config_lab', label: eb.subTabConfigLab, icon: Terminal },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setActiveSubTab(tab.id)}
                  className={`px-3 py-1.5 rounded-md inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors ${
                    activeSubTab === tab.id
                      ? 'bg-cyan-400 text-slate-950 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>
        </div>

        {/* 4-Column Tabular KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-4 font-mono tabular-nums">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{eb.kpiEbpfDrop}</div>
            <div className="text-xl font-bold text-cyan-300 mt-1">26–40 Mpps</div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              Pre-sk_buff · Native/Offloaded XDP
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{eb.kpiOpenBgpd}</div>
            <div className="text-xl font-bold text-emerald-400 mt-1">RFC 6810 · 8210</div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              OpenBGPd + rpki-client · Zero-License
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{eb.kpiHaFailover}</div>
            <div className="text-xl font-bold text-slate-100 mt-1">&lt; 15 ms</div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              CARP + pfsync · VRRP + conntrackd
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
            <div className="text-[11px] text-slate-400">{eb.kpiTcoSavings}</div>
            <div className="text-xl font-bold text-amber-300 mt-1">78% – 91%</div>
            <div className="text-[11px] text-slate-500 mt-0.5">
              5-Yr CapEx + OpEx vs. Proprietary
            </div>
          </div>
        </div>
      </div>

      {/* SUB-TAB 1: eBPF & XDP DEEP-DIVE */}
      {activeSubTab === 'ebpf_xdp' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          {/* Left 7 Cols: 4-Stage Layered Defense Pipeline */}
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Layers className="w-4 h-4 text-cyan-400" />
                  <span>{eb.pipelineTitle}</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">{eb.pipelineSubtitle}</p>
              </div>
              <span className="text-[11px] font-mono text-emerald-400 shrink-0">
                Linux 6.1–6.8+ (Ubuntu · Debian)
              </span>
            </div>

            <div className="space-y-3">
              {[
                {
                  stage: 'L1',
                  name: eb.stage1Name,
                  hook: 'NIC Driver RX Ring (XDP_DROP / XDP_TX / XDP_REDIRECT)',
                  desc: eb.stage1Desc,
                  accent: 'text-cyan-300',
                },
                {
                  stage: 'L2',
                  name: eb.stage2Name,
                  hook: 'eBPF TC Ingress/Egress + nftables inet prerouting/forward',
                  desc: eb.stage2Desc,
                  accent: 'text-emerald-400',
                },
                {
                  stage: 'L3',
                  name: eb.stage3Name,
                  hook: 'Cilium eBPF CNI + Tetragon Kernel LSM / Kprobes',
                  desc: eb.stage3Desc,
                  accent: 'text-amber-300',
                },
                {
                  stage: 'L4',
                  name: eb.stage4Name,
                  hook: 'AF_XDP Zero-Copy Socket + Suricata eBPF Bypass + BGP FlowSpec',
                  desc: eb.stage4Desc,
                  accent: 'text-rose-400',
                },
              ].map((layer) => (
                <div
                  key={layer.stage}
                  className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-xs">
                    <span className={`font-bold ${layer.accent}`}>
                      {layer.stage} · {layer.name}
                    </span>
                    <span className="text-[11px] text-slate-400">{layer.hook}</span>
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">{layer.desc}</p>
                </div>
              ))}
            </div>
          </div>

          {/* Right 5 Cols: Interactive eBPF/XDP vs nftables vs iptables Benchmark Comparison */}
          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="pb-3 border-b border-slate-800">
              <h3 className="text-sm font-bold text-slate-100">{eb.benchmarkTitle}</h3>
              <p className="text-xs text-slate-400 mt-0.5">{eb.benchmarkSubtitle}</p>
            </div>

            <div className="grid grid-cols-2 gap-1.5 font-mono text-[11px]">
              {(
                [
                  { id: 'syn_flood', label: eb.benchSynFlood },
                  { id: 'udp_amp', label: eb.benchUdpAmp },
                  { id: 'l3_malformed', label: eb.benchMalformed },
                  { id: 'l7_syscall', label: eb.benchL7Syscall },
                ] as const
              ).map((item) => (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setAttackBenchmark(item.id)}
                  className={`px-2.5 py-2 rounded-lg border text-left cursor-pointer transition-colors ${
                    attackBenchmark === item.id
                      ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {item.label}
                </button>
              ))}
            </div>

            <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3.5 font-mono text-xs tabular-nums">
              <div className="flex items-center justify-between text-[11px] text-slate-400">
                <span className="text-slate-200 font-semibold">{benchmarkData.title}</span>
                <span className="text-cyan-300">{benchmarkData.packetRate}</span>
              </div>

              {[
                {
                  label: 'Native eBPF / XDP',
                  pct: benchmarkData.ebpfXdpThroughputRetained,
                  bar: 'bg-cyan-400',
                  meta: benchmarkData.ebpfCpuLoad,
                },
                {
                  label: 'Linux nftables (Stateful)',
                  pct: benchmarkData.nftablesThroughputRetained,
                  bar: 'bg-amber-400',
                  meta: benchmarkData.nftablesCpuLoad,
                },
                {
                  label: 'Legacy iptables',
                  pct: benchmarkData.iptablesThroughputRetained,
                  bar: 'bg-rose-500',
                  meta: 'High lock contention',
                },
              ].map((row) => (
                <div key={row.label} className="space-y-1">
                  <div className="flex items-center justify-between text-[11px]">
                    <span className="text-slate-200">{row.label}</span>
                    <span className="text-slate-100 font-bold">{row.pct}% throughput retained</span>
                  </div>
                  <div className="h-2 rounded-full bg-slate-900 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${row.bar}`}
                      style={{ width: `${row.pct}%` }}
                    />
                  </div>
                  <div className="text-[10px] text-slate-500">{row.meta}</div>
                </div>
              ))}

              <p className="text-xs font-sans text-slate-300 pt-2 border-t border-slate-800 leading-relaxed">
                {benchmarkData.summary}
              </p>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 2: OS ARCHITECTURE MATRIX (UBUNTU, DEBIAN, OPENBSD, FREEBSD) */}
      {activeSubTab === 'os_matrix' && (
        <div className="space-y-5">
          <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
            {(
              [
                { id: 'ubuntu', label: 'Ubuntu 24.04 LTS', tag: 'eBPF/XDP · Cilium · FRR' },
                { id: 'debian', label: 'Debian 12 / 13', tag: 'Hardened · nftables · VyOS' },
                { id: 'openbsd', label: 'OpenBSD 7.6+', tag: 'PF · OpenBGPd · CARP' },
                { id: 'freebsd', label: 'FreeBSD 14.x', tag: 'netmap · IPFW · BIRD2' },
              ] as const
            ).map((os) => (
              <button
                key={os.id}
                type="button"
                onClick={() => setSelectedOs(os.id)}
                className={`p-3.5 rounded-xl border text-left cursor-pointer transition-colors ${
                  selectedOs === os.id
                    ? 'bg-slate-900 border-cyan-500/60 text-slate-100'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:border-slate-700 hover:text-slate-200'
                }`}
              >
                <div className="font-bold text-sm">{os.label}</div>
                <div className="text-[11px] text-cyan-400 mt-1">{os.tag}</div>
              </button>
            ))}
          </div>

          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 pb-4 border-b border-slate-800">
              <div>
                <h3 className="text-base font-bold text-slate-100">{currentOs.name}</h3>
                <p className="text-xs text-slate-400 mt-0.5">{currentOs.role}</p>
              </div>
              <span className="text-xs font-mono text-emerald-400">
                {eb.replacesLabel}: {currentOs.replaces}
              </span>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="font-mono text-[11px] text-cyan-400">{eb.fieldDataplane}</div>
                <div className="text-slate-200 leading-relaxed">{currentOs.dataplane}</div>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="font-mono text-[11px] text-emerald-400">{eb.fieldRouting}</div>
                <div className="text-slate-200 leading-relaxed">{currentOs.routing}</div>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="font-mono text-[11px] text-amber-300">{eb.fieldHa}</div>
                <div className="text-slate-200 leading-relaxed">{currentOs.ha}</div>
              </div>
              <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
                <div className="font-mono text-[11px] text-rose-400">{eb.fieldSecurity}</div>
                <div className="text-slate-200 leading-relaxed">{currentOs.security}</div>
              </div>
            </div>

            <div className="space-y-2">
              <div className="text-xs font-mono font-semibold text-slate-300">
                {eb.keyStrengthsTitle}
              </div>
              <ul className="grid grid-cols-1 md:grid-cols-3 gap-3">
                {currentOs.strengths.map((s) => (
                  <li
                    key={s}
                    className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300 leading-relaxed flex items-start gap-2"
                  >
                    <Shield className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                    <span>{s}</span>
                  </li>
                ))}
              </ul>
            </div>

            <div className="space-y-2.5 pt-2 border-t border-slate-800">
              <div className="flex items-center justify-between gap-2 text-xs font-mono">
                <span className="font-semibold text-cyan-300">
                  Production Capabilities &amp; Kernel Modules ({currentOs.name})
                </span>
                <span className="text-[11px] text-slate-500">
                  {currentOs.deepCapabilities.length} audited subsystems
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
                {currentOs.deepCapabilities.map((cap) => (
                  <div
                    key={cap.title}
                    className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1"
                  >
                    <div className="text-xs font-semibold text-slate-100">{cap.title}</div>
                    <div className="text-[11px] text-slate-400 leading-relaxed">{cap.spec}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 3: COMMERCIAL FIREWALL & ROUTER REPLACEMENT BLUEPRINTS + TCO */}
      {activeSubTab === 'commercial_replacement' && (
        <div className="space-y-6">
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
              <span className="text-sm font-bold text-slate-100 inline-flex items-center gap-2">
                <Network className="w-4 h-4 text-cyan-400" />
                <span>{eb.replacementMatrixTitle}</span>
              </span>
              <span className="text-[11px] font-mono text-emerald-400">
                OpenBSD · FreeBSD · Ubuntu · Debian
              </span>
            </div>
            <div className="overflow-x-auto">
              <table className="w-full text-left text-xs">
                <thead className="text-[11px] font-mono text-slate-400 border-b border-slate-800 bg-slate-950/60">
                  <tr>
                    <th className="py-2.5 px-4 font-medium">{eb.colCommercial}</th>
                    <th className="py-2.5 px-3 font-medium">{eb.colCategory}</th>
                    <th className="py-2.5 px-3 font-medium">{eb.colReplacement}</th>
                    <th className="py-2.5 px-3 font-medium">{eb.colAdvantages}</th>
                    <th className="py-2.5 px-4 font-medium text-right">{eb.colSavings}</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {commercialReplacements.map((row) => (
                    <tr key={row.commercial} className="hover:bg-slate-800/30 transition-colors">
                      <td className="py-3 px-4 font-semibold text-slate-100 align-top whitespace-nowrap">
                        {row.commercial}
                      </td>
                      <td className="py-3 px-3 font-mono text-[11px] text-slate-400 align-top whitespace-nowrap">
                        {row.category}
                      </td>
                      <td className="py-3 px-3 font-mono text-[11px] text-cyan-300 align-top">
                        {row.replacement}
                      </td>
                      <td className="py-3 px-3 text-slate-300 align-top leading-snug">
                        {row.whyBetter}
                      </td>
                      <td className="py-3 px-4 font-mono font-bold text-emerald-400 text-right align-top tabular-nums whitespace-nowrap">
                        {row.savings}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>

          {/* Interactive 5-Year TCO Replacement Calculator */}
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-100">{eb.tcoCalculatorTitle}</h3>
                <p className="text-xs text-slate-400 mt-0.5">{activeTco.label}</p>
              </div>
              <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs gap-1">
                {(['10G', '40G', '100G'] as const).map((tier) => (
                  <button
                    key={tier}
                    type="button"
                    onClick={() => setTcoTier(tier)}
                    className={`px-3 py-1.5 rounded-md cursor-pointer transition-colors ${
                      tcoTier === tier
                        ? 'bg-cyan-400 text-slate-950 font-semibold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tier} Edge
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono tabular-nums">
              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[11px] text-slate-400">{eb.tcoCommercialTotal}</div>
                <div className="text-2xl font-bold text-rose-400 mt-1">
                  ${commercialTotal.toLocaleString()}
                </div>
                <div className="text-[11px] text-slate-500 mt-1">
                  CapEx ${activeTco.commercialCapex.toLocaleString()} + 5y Sub $
                  {activeTco.commercial5YrSub.toLocaleString()}
                </div>
              </div>

              <div className="p-4 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[11px] text-slate-400">{eb.tcoOssTotal}</div>
                <div className="text-2xl font-bold text-cyan-300 mt-1">
                  ${ossTotal.toLocaleString()}
                </div>
                <div className="text-[11px] text-slate-500 mt-1">
                  White-box ${activeTco.ossHardwareCapex.toLocaleString()} + Ops $
                  {activeTco.oss5YrSupport.toLocaleString()}
                </div>
              </div>

              <div className="p-4 rounded-lg bg-slate-950 border border-emerald-800/70">
                <div className="text-[11px] text-emerald-400">{eb.tcoNetSavings}</div>
                <div className="text-2xl font-bold text-emerald-400 mt-1">
                  ${savingsAmount.toLocaleString()} ({savingsPercent}%)
                </div>
                <div className="text-[11px] text-slate-400 mt-1">
                  Zero throughput licenses · Full source audit
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 text-xs font-mono text-slate-300 pt-1">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-500 block text-[11px]">Hardware Spec:</span>
                <span>{activeTco.recommendedHardware}</span>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-slate-500 block text-[11px]">Recommended OS &amp; Stack:</span>
                <span className="text-cyan-300">{activeTco.recommendedStack}</span>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* SUB-TAB 4: PRODUCTION CONFIG LAB + ACADEMIC/RFC REFERENCES */}
      {activeSubTab === 'config_lab' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
          <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
              <div>
                <h3 className="text-sm font-bold text-slate-100">{eb.configLabTitle}</h3>
                <p className="text-xs font-mono text-slate-400 mt-0.5">
                  {currentSnippet.platform} · {currentSnippet.filename}
                </p>
              </div>
              <button
                type="button"
                onClick={() => handleCopy(selectedSnippet, currentSnippet.code)}
                className="text-xs font-mono text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === selectedSnippet ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy Config</span>
                  </>
                )}
              </button>
            </div>

            <div className="flex flex-wrap gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
              {(Object.keys(CONFIG_SNIPPETS) as ConfigSnippetId[]).map((key) => (
                <button
                  key={key}
                  type="button"
                  onClick={() => setSelectedSnippet(key)}
                  className={`px-2.5 py-1.5 rounded-md whitespace-nowrap cursor-pointer transition-colors ${
                    selectedSnippet === key
                      ? 'bg-cyan-400 text-slate-950 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {CONFIG_SNIPPETS[key].label}
                </button>
              ))}
            </div>

            <pre className="rounded-lg bg-slate-950 border border-slate-800 p-4 text-[11px] font-mono text-slate-200 overflow-x-auto leading-relaxed max-h-[440px]">
              {currentSnippet.code}
            </pre>
          </div>

          <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3.5">
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 pb-2 border-b border-slate-800">
              <BookOpen className="w-4 h-4 text-cyan-400" />
              <span>{eb.referencesTitle}</span>
            </h3>
            <div className="space-y-2.5 text-xs">
              {[
                {
                  code: 'DOI 10.1145/3281411.3281443',
                  title: 'Høiland-Jørgensen et al. (CoNEXT 2018) — The eXpress Data Path (XDP)',
                  note: 'Foundational paper proving line-rate programmable packet processing inside Linux NIC drivers.',
                },
                {
                  code: 'DOI 10.1145/2342356.2342396',
                  title: 'L. Rizzo (USENIX ATC 2012) — netmap: A Novel Framework for Fast Packet I/O',
                  note: 'Zero-copy 14.88 Mpps FreeBSD packet I/O architecture powering high-speed BSD routers.',
                },
                {
                  code: 'IETF RFC 4271 · RFC 6810 · RFC 8210',
                  title: 'BGP-4 & RPKI-to-Router Protocol (OpenBGPd + rpki-client)',
                  note: 'Cryptographic Route Origin Validation (ROV) natively integrated into OpenBSD base.',
                },
                {
                  code: 'IETF RFC 7999 · RFC 8955',
                  title: 'BGP BLACKHOLE Community (65535:666) & BGP FlowSpec',
                  note: 'Automated upstream volumetric DDoS & high-risk ASN geofencing discard signaling.',
                },
                {
                  code: 'ISBN 978-1-59327-589-1',
                  title: 'Peter N. M. Hansteen — The Book of PF (3rd Edition, No Starch Press)',
                  note: 'Definitive engineering guide to OpenBSD/FreeBSD PF, CARP, pfsync, and HFSC queuing.',
                },
                {
                  code: 'ISBN 978-1-098-14200-1',
                  title: 'Liz Rice — Learning eBPF (O’Reilly Media)',
                  note: 'Comprehensive reference on Linux eBPF verifier, XDP, Cilium, and kernel observability.',
                },
              ].map((ref) => (
                <div
                  key={ref.code}
                  className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1"
                >
                  <div className="font-mono text-[11px] text-cyan-400 font-semibold flex items-center gap-1.5">
                    <Globe className="w-3 h-3 shrink-0" />
                    <span>{ref.code}</span>
                  </div>
                  <div className="font-semibold text-slate-200">{ref.title}</div>
                  <div className="text-[11px] text-slate-400 leading-snug">{ref.note}</div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
