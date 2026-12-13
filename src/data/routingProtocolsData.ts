export type ProtocolCategory =
  | 'IGP_LINK_STATE'
  | 'IGP_DISTANCE_HYBRID'
  | 'EGP_OVERLAY'
  | 'MPLS_SR_TE'
  | 'IEEE_L2_SDN'
  | 'RESILIENCY_MULTICAST';

export interface RouterProtocolSpec {
  id: string;
  name: string;
  shortName: string;
  category: ProtocolCategory;
  categoryLabel: string;
  rfcs: string[];
  encapsulation: string;
  algorithm: string;
  metric: string;
  adminDistance: {
    cisco: string;
    juniper: string;
    huawei: string;
    frr: string;
  };
  convergenceClass: string;
  ecmpSupport: string;
  ipv6Support: string;
  securityMechanisms: string[];
  primaryUseCase: string;
  strengths: string[];
  tradeOffs: string[];
  packetTypes: string[];
  cliVendor: string;
  cliSnippet: string;
}

export interface EcmpMechanismSpec {
  id: 'modulo' | 'rfc2992' | 'resilient_hrw' | 'wcmp_ucmp' | 'dlb_flowlet';
  name: string;
  rfcOrStandard: string;
  hashBasis: string;
  churnOnLinkDropPct: number;
  elephantCollisionRisk: 'HIGH' | 'MEDIUM' | 'LOW';
  polarizationRisk: 'HIGH' | 'MEDIUM' | 'LOW';
  bestFor: string;
  summary: string;
}

export interface IsisTlvSpec {
  tlvCode: number;
  name: string;
  rfc: string;
  pduScope: string;
  purpose: string;
}

export interface IsisVsOspfRow {
  dimension: string;
  isis: string;
  ospf: string;
}

export interface RoutingSecurityControl {
  id: string;
  code: string;
  title: string;
  standardRef: string;
  targetProtocols: string;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM';
  defaultEnabled: boolean;
  threatMitigated: string;
  enforcementRule: string;
}

export const PROTOCOL_CATEGORY_LABELS: Record<ProtocolCategory, string> = {
  IGP_LINK_STATE: 'IGP · Link-State',
  IGP_DISTANCE_HYBRID: 'IGP · Distance-Vector & Fabric',
  EGP_OVERLAY: 'EGP · BGP & Overlays',
  MPLS_SR_TE: 'MPLS · Segment Routing & TE',
  IEEE_L2_SDN: 'IEEE 802.1 · L2 Fabrics & SDN',
  RESILIENCY_MULTICAST: 'Fast Failover · FHRP & Multicast',
};

export const ROUTER_PROTOCOLS: RouterProtocolSpec[] = [
  {
    id: 'isis',
    name: 'IS-IS (Intermediate System to Intermediate System)',
    shortName: 'IS-IS',
    category: 'IGP_LINK_STATE',
    categoryLabel: 'IGP · Link-State',
    rfcs: ['ISO/IEC 10589', 'RFC 1195', 'RFC 5305', 'RFC 5308', 'RFC 5310', 'RFC 8667', 'RFC 9352'],
    encapsulation: 'Layer 2 CLNS (IEEE 802.3 LLC 0xFEFE03, NLPID 0x83)',
    algorithm: 'Dijkstra SPF (Two-Level L1/L2 LSDB)',
    metric: 'Wide Metric (24-bit link / 32-bit prefix, default 10 per link)',
    adminDistance: { cisco: '115', juniper: '15 (L1) / 18 (L2)', huawei: '15', frr: '115' },
    convergenceClass: '<50 ms with TI-LFA + BFD (100–300 ms classic SPF)',
    ecmpSupport: 'Native ECMP (up to 64–128 paths) + UCMP via SR-TE / Flex-Algo',
    ipv6Support: 'Native single-instance Multi-Topology (TLV 236 / RFC 5308)',
    securityMechanisms: ['RFC 5310 HMAC-SHA-256 / SHA-512', 'L2 Non-IP Control Plane Isolation', 'Keychain Hitless Rotation', 'LSP Flooding Rate-Limit'],
    primaryUseCase: 'Tier-1 ISP backbones, 5G carrier transport, hyperscale SR-MPLS/SRv6 underlays',
    strengths: [
      'Runs directly over Layer 2 (no IP header), inherently immune to remote IP-routed control-plane injection.',
      'Modular TLV architecture lets IS-IS adopt IPv6, SR-MPLS, SRv6, and Flex-Algo without rewriting core PDUs.',
      'Single routing daemon carries both IPv4 and IPv6 simultaneously with rapid sub-50ms TI-LFA fast reroute.',
    ],
    tradeOffs: [
      'Requires NSAP/NET addressing discipline (Area ID + System ID + NSEL 00).',
      'Fewer enterprise campus engineers trained on IS-IS compared to OSPF.',
    ],
    packetTypes: ['L1/L2 LAN IIH (Hello)', 'P2P IIH', 'L1/L2 LSP (Link State PDU)', 'CSNP (Complete Sequence Numbers)', 'PSNP (Partial Sequence Numbers)'],
    cliVendor: 'FRRouting / SONiC',
    cliSnippet: `router isis CORE-BACKBONE
 net 49.0001.1921.6800.1001.00
 is-type level-2-only
 metric-style wide
 log-adjacency-changes
 area-password md5-or-hmac-keychain ANSSI-ISIS-SHA256
 segment-routing on
 segment-routing global-block 16000 23999
 segment-routing node-msd 8
 fast-reroute ti-lfa node-protection
!
interface eth0
 ip router isis CORE-BACKBONE
 ipv6 router isis CORE-BACKBONE
 isis network point-to-point
 isis bfd`,
  },
  {
    id: 'ospfv2',
    name: 'OSPFv2 (Open Shortest Path First v2)',
    shortName: 'OSPFv2',
    category: 'IGP_LINK_STATE',
    categoryLabel: 'IGP · Link-State',
    rfcs: ['RFC 2328', 'RFC 3101 (NSSA)', 'RFC 5709 (HMAC-SHA)', 'RFC 7474'],
    encapsulation: 'IPv4 Protocol 89 (Multicast 224.0.0.5 / 224.0.0.6)',
    algorithm: 'Dijkstra SPF (Area 0 Backbone + Standard/Stub/NSSA Areas)',
    metric: 'Cost = Reference Bandwidth / Interface Bandwidth',
    adminDistance: { cisco: '110', juniper: '10 (Int) / 150 (Ext)', huawei: '10 (Int) / 150 (Ext)', frr: '110' },
    convergenceClass: '<50 ms with LFA/RLFA + BFD (200–500 ms standard SPF)',
    ecmpSupport: 'Native ECMP (equal-cost parallel paths)',
    ipv6Support: 'IPv4 only (use OSPFv3 for IPv6)',
    securityMechanisms: ['RFC 5709 / 7474 Cryptographic HMAC-SHA-256', 'Passive-Interface Default', 'GTSM / TTL=1 Link-Local Enforcement', 'CoPP Rate-Limiting'],
    primaryUseCase: 'Enterprise campuses, multi-vendor WANs, firewall/DMZ internal peering',
    strengths: [
      'Universal multi-vendor interoperability across every router, L3 switch, and BSD/Linux firewall.',
      'Rich area summarization and traffic control via Stub, Totally Stubby, and NSSA area types.',
    ],
    tradeOffs: [
      'IPv4-only; requires running a second separate protocol (OSPFv3) or RFC 5838 multi-AF for dual-stack.',
      'Mandatory hub-and-spoke Area 0 topology can complicate large M&A network integrations.',
    ],
    packetTypes: ['Type 1 Hello', 'Type 2 DBD (Database Description)', 'Type 3 LSR', 'Type 4 LSU (LSA 1–5, 7, 9–11)', 'Type 5 LSAck'],
    cliVendor: 'Cisco IOS-XR / FRR',
    cliSnippet: `router ospf 100
 router-id 10.255.0.1
 auto-cost reference-bandwidth 100000
 passive-interface default
 no passive-interface eth0
 maximum-paths 16
 bfd all-interfaces
 area 0 authentication message-digest`,
  },
  {
    id: 'ospfv3',
    name: 'OSPFv3 (IPv6 & Multi-Address-Family OSPF)',
    shortName: 'OSPFv3',
    category: 'IGP_LINK_STATE',
    categoryLabel: 'IGP · Link-State',
    rfcs: ['RFC 5340', 'RFC 5838 (Address Families)', 'RFC 4552 (IPsec)', 'RFC 7166 (Auth Trailer)'],
    encapsulation: 'IPv6 Protocol 89 (Link-Local Multicast FF02::5 / FF02::6)',
    algorithm: 'Dijkstra SPF (Topology decoupled from Prefix LSAs)',
    metric: 'Interface Bandwidth Cost (16-bit link / 24-bit external)',
    adminDistance: { cisco: '110', juniper: '10 / 150', huawei: '10 / 150', frr: '110' },
    convergenceClass: '<50 ms with BFD + LFA/TI-LFA',
    ecmpSupport: 'Native ECMP across IPv6 and IPv4 AFs',
    ipv6Support: 'Native IPv6 + IPv4 via RFC 5838 Instance IDs',
    securityMechanisms: ['RFC 4552 IPsec ESP/AH', 'RFC 7166 Authentication Trailer (HMAC-SHA-256)', 'Link-Local Source Enforcement'],
    primaryUseCase: 'Dual-stack enterprise cores and IPv6-native federal/sovereign backbones',
    strengths: [
      'Decouples router topology (LSA 1/2) from IP prefixes (LSA 8/9), avoiding full SPF runs on prefix flaps.',
      'Supports IPsec and HMAC-SHA-256 Authentication Trailers natively.',
    ],
    tradeOffs: [
      'IPsec manual keying complexity historically slowed deployment before RFC 7166 Auth Trailer adoption.',
    ],
    packetTypes: ['Hello', 'DBD', 'LSR', 'LSU (Router, Network, Inter-Area, Link LSA-8, Intra-Area Prefix LSA-9)', 'LSAck'],
    cliVendor: 'Juniper Junos',
    cliSnippet: `set protocols ospf3 area 0.0.0.0 interface xe-0/0/0.0 interface-type p2p
set protocols ospf3 area 0.0.0.0 interface xe-0/0/0.0 bfd-liveness-detection minimum-interval 50
set protocols ospf3 realm ipv4-unicast area 0.0.0.0 interface xe-0/0/0.0`,
  },
  {
    id: 'openfabric',
    name: 'OpenFabric (IS-IS Optimized for Spine-Leaf Fabrics)',
    shortName: 'OpenFabric',
    category: 'IGP_LINK_STATE',
    categoryLabel: 'IGP · Link-State',
    rfcs: ['draft-white-openfabric', 'ISO 10589 Base'],
    encapsulation: 'Layer 2 CLNS (IS-IS Framing)',
    algorithm: 'Tiered Dijkstra SPF with Optimized Flooding Reduction',
    metric: 'Tier-Aware Spine/Leaf Hop & Bandwidth Metric',
    adminDistance: { cisco: 'N/A', juniper: 'N/A', huawei: 'N/A', frr: '115' },
    convergenceClass: '<50 ms fabric convergence with zero flooding storms',
    ecmpSupport: 'Massive ECMP across Clos tiers (64–256-way)',
    ipv6Support: 'Native IPv4 & IPv6 dual-stack',
    securityMechanisms: ['IS-IS RFC 5310 HMAC-SHA256', 'L2 Only (Zero IP Attack Surface)'],
    primaryUseCase: 'Hyperscale Linux/FRRouting Spine-Leaf data center fabrics seeking zero-touch IS-IS',
    strengths: [
      'Eliminates traditional IS-IS mesh LSP flooding storms in dense Clos fabrics via automatic tier discovery.',
      'Minimal configuration overhead compared to eBGP per-switch ASN allocation.',
    ],
    tradeOffs: [
      'Primarily supported in FRRouting / open-source NOS ecosystems rather than legacy proprietary chassis.',
    ],
    packetTypes: ['OpenFabric Hello (Tier TLV)', 'Optimized LSP', 'CSNP / PSNP'],
    cliVendor: 'FRRouting',
    cliSnippet: `router openfabric DC-CLOS
 net 49.0001.1000.0000.0001.00
 fabric-tier 1
 set-overload-bit on-startup 60
!
interface swp1
 ip router openfabric DC-CLOS
 ipv6 router openfabric DC-CLOS`,
  },
  {
    id: 'eigrp',
    name: 'EIGRP (Enhanced Interior Gateway Routing Protocol)',
    shortName: 'EIGRP',
    category: 'IGP_DISTANCE_HYBRID',
    categoryLabel: 'IGP · Distance-Vector & Fabric',
    rfcs: ['RFC 7868 (Informational)'],
    encapsulation: 'IP Protocol 88 (Multicast 224.0.0.10 / FF02::A, RTP)',
    algorithm: 'DUAL (Diffusing Update Algorithm — Feasible Successors)',
    metric: '64-bit Wide Composite Metric (Throughput, Latency, K1–K6)',
    adminDistance: { cisco: '90 (Int) / 170 (Ext)', juniper: '170', huawei: '90', frr: '90' },
    convergenceClass: '<50 ms when Feasible Successor exists in Topology Table',
    ecmpSupport: 'Native ECMP + Unequal-Cost Multi-Path (UCMP via variance)',
    ipv6Support: 'Native Named-Mode IPv4 & IPv6 Address Families',
    securityMechanisms: ['HMAC-SHA-256 Neighbor Auth', 'Stub Router Query Scoping', 'Passive-Interface Default'],
    primaryUseCase: 'Cisco-standardized enterprise campuses, DMVPN overlays, and unequal-cost WAN links',
    strengths: [
      'Pre-computes loop-free backup paths (Feasible Successors) for near-instant local failover.',
      'Natively supports Unequal-Cost Load Balancing (UCMP) via the variance multiplier.',
    ],
    tradeOffs: [
      'Limited multi-vendor adoption outside Cisco despite RFC 7868 publication; Stuck-in-Active (SIA) risk if query boundaries are unconfigured.',
    ],
    packetTypes: ['Hello', 'Update (Reliable RTP)', 'Query', 'Reply', 'ACK'],
    cliVendor: 'Cisco IOS-XE (Named Mode)',
    cliSnippet: `router eigrp ENTERPRISE-CORE
 address-family ipv4 unicast autonomous-system 65000
  af-interface default
   passive-interface
  af-interface GigabitEthernet0/0
   no passive-interface
   authentication mode hmac-sha-256 0 <SECRET>
  topology base
   variance 2
   maximum-paths 8`,
  },
  {
    id: 'rift',
    name: 'RIFT (Routing in Fat Trees)',
    shortName: 'RIFT',
    category: 'IGP_DISTANCE_HYBRID',
    categoryLabel: 'IGP · Distance-Vector & Fabric',
    rfcs: ['RFC 9692 (Standards Track, 2025)'],
    encapsulation: 'UDP Ports 914 / 915 (LIE Hello & TIE Exchange over IPv4/IPv6)',
    algorithm: 'Hybrid: Link-State Northbound + Distance-Vector Southbound',
    metric: 'Hop/Bandwidth + Automatic Prefix Disaggregation on Link Cuts',
    adminDistance: { cisco: 'N/A', juniper: '18', huawei: 'N/A', frr: 'Experimental' },
    convergenceClass: '<50 ms with automatic blackhole-free negative disaggregation',
    ecmpSupport: 'Native Massive ECMP + Bandwidth-Weighted Spine Balancing',
    ipv6Support: 'Native IPv4 & IPv6 (IPv4 over IPv6 next-hops)',
    securityMechanisms: ['Envelope HMAC-SHA-256 / ChaCha20 Auth', 'Nonce Replay Protection', 'TTL=1/255 Link Validation'],
    primaryUseCase: 'Hyperscale Clos / Fat-Tree AI & cloud data center fabrics with zero-touch provisioning (ZTP)',
    strengths: [
      'Zero-touch automatic topology & level discovery with minimal FIB/RIB state at leaf switches (only default northbound).',
      'Automatically disaggregates specific prefixes only when a spine-to-leaf link fails, eliminating silent blackholes.',
    ],
    tradeOffs: [
      'Purpose-built strictly for Clos/Fat-Tree topologies; not intended for arbitrary WAN meshes.',
    ],
    packetTypes: ['LIE (Link Information Element)', 'TIE (Topology Information Element)', 'TIDE', 'TIRE'],
    cliVendor: 'Juniper Junos / RIFT-Python',
    cliSnippet: `set protocols rift node-level auto
set protocols rift interface et-0/0/0.0 authentication-key-chain RIFT-SHA256
set protocols rift overload-timeout 60`,
  },
  {
    id: 'babel',
    name: 'Babel (Loop-Avoiding Distance-Vector Mesh Protocol)',
    shortName: 'Babel',
    category: 'IGP_DISTANCE_HYBRID',
    categoryLabel: 'IGP · Distance-Vector & Fabric',
    rfcs: ['RFC 8966', 'RFC 8967 (MAC Auth)', 'RFC 8968 (DTLS)', 'RFC 9229 (IPv4-via-IPv6)'],
    encapsulation: 'UDP Port 6696 (IPv6 Link-Local FF02::1:6)',
    algorithm: 'Loop-Free Feasibility Distance-Vector (Seqno-Protected Bellman-Ford)',
    metric: 'Dynamic 2-out-of-3 ETX (Packet Loss) + RTT Delay Extension (RFC 9616)',
    adminDistance: { cisco: 'N/A', juniper: 'N/A', huawei: 'N/A', frr: '100' },
    convergenceClass: 'Sub-second on wired / adaptive seconds on lossy wireless',
    ecmpSupport: 'Limited (primarily single best RTT/ETX path; multi-path via overlay)',
    ipv6Support: 'IPv6-native control plane carrying IPv4 & IPv6 routes (RFC 9229)',
    securityMechanisms: ['RFC 8967 HMAC-SHA256 / BLAKE2s MAC Auth', 'RFC 8968 DTLS', 'Replay Protection via PC/Index'],
    primaryUseCase: 'WireGuard SD-WAN meshes, tactical wireless/MANET links, community networks, Bird2/FRR overlays',
    strengths: [
      'Handles heterogeneous links (fiber + Starlink/5G + Wi-Fi mesh) using real-time RTT and packet-loss metrics.',
      'Guaranteed transient loop avoidance without heavyweight LSDB synchronization.',
    ],
    tradeOffs: [
      'Not designed for massive multi-thousand-router ISP core topologies.',
    ],
    packetTypes: ['Hello', 'IHU (I Heard You)', 'Update', 'Route Request', 'Seqno Request'],
    cliVendor: 'BIRD 2 / FRRouting',
    cliSnippet: `protocol babel wg_mesh {
  ipv4 { import all; export where source = RTS_DEVICE; };
  ipv6 { import all; export where source = RTS_DEVICE; };
  interface "wg*" {
    type tunnel;
    rtt cost 96;
    rtt min 10 ms;
    rtt max 120 ms;
    authentication mac;
  };
}`,
  },
  {
    id: 'rip',
    name: 'RIPv2 & RIPng (Routing Information Protocol)',
    shortName: 'RIPv2 / RIPng',
    category: 'IGP_DISTANCE_HYBRID',
    categoryLabel: 'IGP · Distance-Vector & Fabric',
    rfcs: ['RFC 2453 (RIPv2)', 'RFC 2080 (RIPng)', 'RFC 4822 (Crypto Auth)'],
    encapsulation: 'UDP Port 520 (224.0.0.9) / UDP Port 521 (FF02::9)',
    algorithm: 'Classic Bellman-Ford Distance-Vector (Split Horizon + Poison Reverse)',
    metric: 'Hop Count (1–15; 16 = Unreachable Infinity)',
    adminDistance: { cisco: '120', juniper: '100', huawei: '100', frr: '120' },
    convergenceClass: 'Slow (30s update, 180s invalid, 240s flush timers)',
    ecmpSupport: 'Basic equal-hop ECMP (typically 4–8 paths)',
    ipv6Support: 'Separate RIPng daemon (RFC 2080)',
    securityMechanisms: ['RFC 4822 HMAC-SHA1 (RIPv2)', 'IPsec ESP/AH (RIPng)'],
    primaryUseCase: 'Legacy stub edge appliances, simple lab topologies, isolated small branches',
    strengths: [
      'Trivial memory and CPU footprint; supported on virtually every legacy embedded OS.',
    ],
    tradeOffs: [
      'Hard 15-hop diameter ceiling, slow convergence, and bandwidth-blind hop metric make it obsolete for production cores.',
    ],
    packetTypes: ['Request (Cmd 1)', 'Response (Cmd 2)'],
    cliVendor: 'FRRouting',
    cliSnippet: `router ripng
 network eth0
 passive-interface default
 no passive-interface eth0`,
  },
  {
    id: 'bgp4',
    name: 'BGP-4 (Border Gateway Protocol v4)',
    shortName: 'BGP-4',
    category: 'EGP_OVERLAY',
    categoryLabel: 'EGP · BGP & Overlays',
    rfcs: ['RFC 4271', 'RFC 6793 (4-Byte ASN)', 'RFC 7938 (Clos DC BGP)', 'RFC 7454 (Security)'],
    encapsulation: 'TCP Port 179 (Unicast Peer Sessions)',
    algorithm: 'Path-Vector Best-Path Decision Process (Weight → LocalPref → AS_PATH → Origin → MED → eBGP/iBGP → IGP)',
    metric: 'Policy Attributes (Local Preference, AS_PATH, MED, Communities)',
    adminDistance: { cisco: '20 (eBGP) / 200 (iBGP)', juniper: '170', huawei: '255', frr: '20 / 200' },
    convergenceClass: 'Sub-second with BFD + BGP PIC Edge (10s–90s default hold timer)',
    ecmpSupport: 'BGP Multipath (eBGP / iBGP / eiBGP + Add-Path RFC 7911 + Link-BW UCMP)',
    ipv6Support: 'Via MP-BGP (RFC 4760)',
    securityMechanisms: ['RPKI ROV (RFC 6811)', 'BGPsec (RFC 8205)', 'TCP-AO (RFC 5925)', 'GTSM TTL=255 (RFC 5082)', 'Max-Prefix Limits', 'ASPA (Autonomous System Provider Auth)'],
    primaryUseCase: 'Global Internet inter-AS routing, IXP peering, multi-homed enterprise edges, RFC 7938 DC fabrics',
    strengths: [
      'Scales to >1,000,000 global IPv4 + >220,000 IPv6 prefixes with granular business & traffic policy control.',
      'Dominates hyperscale Spine-Leaf data centers (RFC 7938 eBGP-only) due to clean blast-radius isolation.',
    ],
    tradeOffs: [
      'Historically vulnerable to route hijacks and route leaks unless RPKI ROV, IRR filtering, and ASPA are strictly enforced.',
    ],
    packetTypes: ['OPEN', 'UPDATE', 'NOTIFICATION', 'KEEPALIVE', 'ROUTE-REFRESH (RFC 2918)'],
    cliVendor: 'FRRouting / OpenBGPD',
    cliSnippet: `router bgp 65100
 bgp router-id 198.51.100.1
 bgp log-neighbor-changes
 bgp bestpath as-path multipath-relax
 neighbor UPSTREAM peer-group
 neighbor UPSTREAM ttl-security hops 1
 neighbor UPSTREAM bfd
 neighbor 203.0.113.1 remote-as 64500
 neighbor 203.0.113.1 peer-group UPSTREAM
 address-family ipv4 unicast
  maximum-paths 16
  neighbor UPSTREAM route-map RPKI-ROV-IN in
  neighbor UPSTREAM maximum-prefix 1200000 90 restart 5`,
  },
  {
    id: 'mp_bgp_evpn',
    name: 'MP-BGP & EVPN (Ethernet VPN over VXLAN / MPLS / SRv6)',
    shortName: 'MP-BGP / EVPN',
    category: 'EGP_OVERLAY',
    categoryLabel: 'EGP · BGP & Overlays',
    rfcs: ['RFC 4760 (MP-BGP)', 'RFC 7432 (EVPN)', 'RFC 8365 (NVO3/VXLAN)', 'RFC 9135 (IRB)'],
    encapsulation: 'TCP Port 179 (AFI 25 / SAFI 70 L2VPN EVPN)',
    algorithm: 'Control-Plane MAC/IP Advertisement + Multi-Homed All-Active ESI ECMP',
    metric: 'BGP Path Attributes + Route Distinguishers (RD) / Route Targets (RT)',
    adminDistance: { cisco: '20 / 200', juniper: '170', huawei: '255', frr: '20 / 200' },
    convergenceClass: '<50 ms Mass-Withdraw on ESI failure + ARP/ND Suppression',
    ecmpSupport: 'All-Active Multi-Homing ECMP across VTEPs + Symmetric IRB ECMP',
    ipv6Support: 'Native IPv6 underlay and dual-stack tenant EVPN overlays',
    securityMechanisms: ['TCP-AO (RFC 5925)', 'MAC Mobility Dampening (anti-spoof)', 'ARP/ND Suppression', 'VNI/VRF Tenant Isolation'],
    primaryUseCase: 'Multi-tenant sovereign cloud fabrics, Data Center Interconnect (DCI), L2/L3 microsegmentation',
    strengths: [
      'Replaces flood-and-learn Ethernet switching with deterministic BGP control-plane MAC/IP learning.',
      'Enables active-active multi-homing (ESI) without legacy Spanning Tree Protocol (STP) blocked links.',
    ],
    tradeOffs: [
      'Higher control-plane design complexity (VNI, RD, RT, Symmetric vs. Asymmetric IRB, MTU overhead).',
    ],
    packetTypes: ['Route Type 1 (Ethernet Auto-Discovery)', 'Type 2 (MAC/IP Advertisement)', 'Type 3 (Inclusive Multicast)', 'Type 4 (Ethernet Segment)', 'Type 5 (IP Prefix)'],
    cliVendor: 'FRRouting / SONiC',
    cliSnippet: `router bgp 65100
 address-family l2vpn evpn
  neighbor SPINES activate
  advertise-all-vni
  advertise-svi-ip
  dup-addr-detection max-moves 5 time 180`,
  },
  {
    id: 'bgp_flowspec',
    name: 'BGP FlowSpec (Automated DDoS & Traffic Filtering Control Plane)',
    shortName: 'BGP FlowSpec',
    category: 'EGP_OVERLAY',
    categoryLabel: 'EGP · BGP & Overlays',
    rfcs: ['RFC 8955 (IPv4 FlowSpec)', 'RFC 8956 (IPv6 FlowSpec)', 'RFC 9117 (Validation)'],
    encapsulation: 'TCP Port 179 (AFI 1/2, SAFI 133/134)',
    algorithm: '12-Component L3/L4 Match NLRI + Extended Community Traffic Action',
    metric: 'BGP Policy + Unicast RPF Validation (RFC 8955 §6)',
    adminDistance: { cisco: 'Policy FIB', juniper: 'inetflow.0', huawei: 'FlowSpec', frr: 'Policy PBR' },
    convergenceClass: 'Seconds across entire carrier/enterprise perimeter simultaneously',
    ecmpSupport: 'Redirect-to-VRF / Scrubbing Center over ECMP',
    ipv6Support: 'Full IPv6 FlowSpec (RFC 8956)',
    securityMechanisms: ['Strict RFC 8955 §6 Validation (Origin Match)', 'TCP-AO', 'Rate-Limit / Drop / VRF-Redirect Guardrails'],
    primaryUseCase: 'Real-time volumetric DDoS mitigation (DNS/NTP/CLDAP/UDP amplification) pushed from SOC/SOAR to border routers',
    strengths: [
      'Pushes surgical L3/L4 drop or rate-limit rules directly into border router TCAM/hardware ASICs without blackholing legitimate traffic.',
    ],
    tradeOffs: [
      'Hardware TCAM scale limits on edge routers; misconfigured FlowSpec rules can inadvertently drop production traffic.',
    ],
    packetTypes: ['MP_REACH_NLRI SAFI 133/134 (Src/Dst Prefix, Proto, Ports, TCP Flags, Packet Length, DSCP, Fragment)'],
    cliVendor: 'ExaBGP / Cisco IOS-XR',
    cliSnippet: `flow route ddos-ntp-amp {
  match {
    destination 198.51.100.0/24;
    protocol udp;
    source-port =123;
    packet-length >400;
  }
  then {
    rate-limit 0;
  }
}`,
  },
  {
    id: 'lisp',
    name: 'LISP (Locator/ID Separation Protocol)',
    shortName: 'LISP',
    category: 'EGP_OVERLAY',
    categoryLabel: 'EGP · BGP & Overlays',
    rfcs: ['RFC 9300 (Data Plane)', 'RFC 9301 (Control Plane)', 'RFC 9303 (LISP-SEC)'],
    encapsulation: 'UDP Port 4341 (Data Plane) / UDP Port 4342 (Control Plane)',
    algorithm: 'Pull-Based Map-Request / Map-Reply (EID-to-RLOC Resolution)',
    metric: 'RLOC Priority & Weight (Weighted Traffic Engineering)',
    adminDistance: { cisco: '210', juniper: 'N/A', huawei: 'N/A', frr: 'N/A' },
    convergenceClass: 'Sub-second with RLOC Probing & Pub/Sub notifications',
    ecmpSupport: 'Weighted ECMP / UCMP via RLOC Priority + Weight',
    ipv6Support: 'Native IPv4-over-IPv6 and IPv6-over-IPv4 mobility',
    securityMechanisms: ['RFC 9303 LISP-SEC Cryptographic Map-Reply Auth', 'Map-Register HMAC-SHA256'],
    primaryUseCase: 'Campus SD-Access fabrics, workload/VM seamless IP mobility, multi-homed ingress TE without PI BGP bloat',
    strengths: [
      'Pull-based mapping keeps edge router FIB tables tiny compared to push-based BGP EVPN.',
    ],
    tradeOffs: [
      'First-packet resolution latency if Map-Cache is cold; strongest ecosystem is Cisco SD-Access.',
    ],
    packetTypes: ['Map-Request', 'Map-Reply', 'Map-Register', 'Map-Notify', 'Encapsulated Control Message'],
    cliVendor: 'Cisco IOS-XE',
    cliSnippet: `router lisp
 locator-table default
 instance-id 4099
  service ipv4
   eid-table vrf CORP-FABRIC
   map-resolver 10.0.0.10
   map-server 10.0.0.10 key 6 <HMAC-KEY>`,
  },
  {
    id: 'sr_mpls',
    name: 'Segment Routing over MPLS (SR-MPLS & TI-LFA)',
    shortName: 'SR-MPLS',
    category: 'MPLS_SR_TE',
    categoryLabel: 'MPLS · Segment Routing & TE',
    rfcs: ['RFC 8402', 'RFC 8660', 'RFC 8667 (IS-IS SR)', 'RFC 8665 (OSPF SR)', 'RFC 9350 (Flex-Algo)'],
    encapsulation: 'MPLS Label Stack (SRGB Node-SIDs + Adjacency-SIDs)',
    algorithm: 'Source-Routed Segment Stack + Flex-Algo Constrained SPF + TI-LFA',
    metric: 'IGP Metric, TE Delay/Latency Metric, or Affinity Constraints',
    adminDistance: { cisco: 'IGP / 20 (SR-TE)', juniper: 'IGP / 14', huawei: 'IGP', frr: 'IGP' },
    convergenceClass: '<50 ms guaranteed (TI-LFA 100% topology coverage)',
    ecmpSupport: 'Native Anycast-SID & Prefix-SID ECMP + SR-TE Weighted UCMP',
    ipv6Support: 'Carries IPv4/IPv6/VPNv4/EVPN over MPLS data plane',
    securityMechanisms: ['Inherited IGP Crypto (IS-IS RFC 5310)', 'Trusted Domain Perimeter Label Drop', 'PCE-P TLS (RFC 8253)'],
    primaryUseCase: 'Replacing legacy LDP & RSVP-TE in telecom, financial, and sovereign backbones with stateless TE',
    strengths: [
      'Eliminates LDP and RSVP-TE per-flow state in the core — zero transit signaling overhead.',
      'Flex-Algo enables low-latency slicing (e.g., Algo 128 = min-delay, Algo 129 = avoid high-risk links) natively inside IS-IS/OSPF.',
    ],
    tradeOffs: [
      'Deep MPLS label stacks require hardware Maximum SID Depth (MSD) awareness on older ASICs.',
    ],
    packetTypes: ['Prefix-SID Sub-TLV', 'Adjacency-SID Sub-TLV', 'SRGB Capability TLV', 'PCEP / BGP-SRTE Policy'],
    cliVendor: 'Cisco IOS-XR',
    cliSnippet: `router isis CORE
 segment-routing mpls
 segment-routing global-block 16000 23999
 interface Loopback0
  address-family ipv4 unicast
   prefix-sid index 101
 interface HundredGigE0/0/0/0
  address-family ipv4 unicast
   fast-reroute per-prefix
   fast-reroute per-prefix ti-lfa`,
  },
  {
    id: 'srv6',
    name: 'SRv6 (Segment Routing over IPv6 & uSID)',
    shortName: 'SRv6 / uSID',
    category: 'MPLS_SR_TE',
    categoryLabel: 'MPLS · Segment Routing & TE',
    rfcs: ['RFC 8754 (SRH)', 'RFC 8986 (Network Programming)', 'RFC 9352 (IS-IS SRv6)', 'RFC 9800 (Compressed uSID)'],
    encapsulation: 'Native IPv6 + Segment Routing Header (Routing Header Type 4)',
    algorithm: 'IPv6 Source Routing (128-bit SIDs or 16-bit Compressed uSIDs)',
    metric: 'IGP / Flex-Algo / Low-Latency / Sovereign Path Slicing',
    adminDistance: { cisco: 'IGP', juniper: 'IGP', huawei: 'IGP', frr: 'IGP' },
    convergenceClass: '<50 ms with SRv6 TI-LFA',
    ecmpSupport: 'Native IPv6 Flow-Label + 5-Tuple ECMP across standard IPv6 fabrics',
    ipv6Support: '100% Native IPv6 Data Plane (zero MPLS required)',
    securityMechanisms: ['RFC 8754 HMAC TLV in SRH', 'Domain Boundary ACL Filtering of Locator Block', 'IS-IS RFC 5310'],
    primaryUseCase: 'Next-gen 5G Core/Cloud unified networks, service function chaining (firewalls/scrubbers), hyperscale WANs',
    strengths: [
      'Unifies transport, VPN service (End.DT4/DT6), and firewall service chaining into pure IPv6 packets.',
      'Compressed uSID packs up to 6 hops inside a single 128-bit IPv6 destination address without SRH overhead.',
    ],
    tradeOffs: [
      'Requires IPv6-capable transit ASICs and strict edge filtering so external hosts cannot inject internal SRv6 SIDs.',
    ],
    packetTypes: ['IPv6 SRH (Type 4)', 'IS-IS TLV 27 (SRv6 Locator)', 'End / End.X / End.DT4 / End.DT6 / uN Behaviors'],
    cliVendor: 'Linux Kernel 6.x / FRRouting',
    cliSnippet: `segment-routing
 srv6
  locators
   locator SOVEREIGN-EU
    prefix 2001:db8:ae01::/48 block-len 32 node-len 16 func-bits 16
!
router isis CORE
 segment-routing srv6
  locator SOVEREIGN-EU`,
  },
  {
    id: 'mpls_ldp',
    name: 'MPLS LDP (Label Distribution Protocol)',
    shortName: 'MPLS LDP',
    category: 'MPLS_SR_TE',
    categoryLabel: 'MPLS · Segment Routing & TE',
    rfcs: ['RFC 5036', 'RFC 7552 (IPv6 LDP)', 'RFC 5443 (LDP-IGP Sync)'],
    encapsulation: 'UDP Port 646 (Discovery) + TCP Port 646 (Session)',
    algorithm: 'Downstream Unsolicited Label Binding Following IGP Shortest Path',
    metric: 'Follows underlying IGP (OSPF / IS-IS) best path',
    adminDistance: { cisco: 'Label Plane', juniper: '9', huawei: 'Label Plane', frr: 'Label Plane' },
    convergenceClass: 'Depends on IGP + LDP-IGP Sync (RFC 5443)',
    ecmpSupport: 'Native Label ECMP (Entropy Label RFC 6790 / Flow-Aware Hashing)',
    ipv6Support: 'Dual-Stack LDP (RFC 7552)',
    securityMechanisms: ['TCP-AO (RFC 5925) / MD5 Session Auth', 'GTSM (RFC 5082)', 'Label Allocation Filtering'],
    primaryUseCase: 'Legacy & brownfield MPLS L3VPN / VPLS service provider cores transitioning to SR-MPLS',
    strengths: [
      'Simple plug-and-play label binding over existing OSPF or IS-IS cores.',
    ],
    tradeOffs: [
      'Additional protocol state to synchronize with IGP; lacks native traffic engineering (must pair with RSVP-TE) — increasingly superseded by SR-MPLS/SRv6.',
    ],
    packetTypes: ['Hello', 'Initialization', 'KeepAlive', 'Label Mapping', 'Label Withdraw', 'Notification'],
    cliVendor: 'Cisco IOS-XR',
    cliSnippet: `mpls ldp
 router-id Loopback0
 igp sync delay on-session-up 10
 session protection
 interface GigabitEthernet0/0/0/0`,
  },
  {
    id: 'rsvp_te',
    name: 'RSVP-TE (Resource Reservation Protocol — Traffic Engineering)',
    shortName: 'RSVP-TE',
    category: 'MPLS_SR_TE',
    categoryLabel: 'MPLS · Segment Routing & TE',
    rfcs: ['RFC 3209', 'RFC 4090 (FRR)', 'RFC 5151'],
    encapsulation: 'IP Protocol 46 (RSVP Signaling)',
    algorithm: 'Constrained Shortest Path First (CSPF) + Stateful Bandwidth Reservation',
    metric: 'Explicit Bandwidth, Link Color/Affinity, TE Metric, SRLG Exclusion',
    adminDistance: { cisco: 'AutoRoute', juniper: '7', huawei: 'TE Tunnel', frr: 'N/A' },
    convergenceClass: '<50 ms via Facility/One-to-One Fast Reroute (RFC 4090)',
    ecmpSupport: 'Unequal-Cost Multi-Path across parallel TE tunnels via bandwidth weights',
    ipv6Support: 'Carries IPv6 via 6PE/6VPE',
    securityMechanisms: ['RFC 2747 HMAC-SHA Cryptographic Integrity', 'Soft-State Refresh Reduction (RFC 2961)'],
    primaryUseCase: 'Strict hard-QoS bandwidth admission control on optical/subsea carrier WANs',
    strengths: [
      'Enforces true per-hop bandwidth admission control (CAC) in the control plane.',
    ],
    tradeOffs: [
      'O(N²) full-mesh tunnel signaling state in transit core routers causes high control-plane scale burden compared to stateless SR-TE.',
    ],
    packetTypes: ['Path (ERO/Label Request)', 'Resv (RRO/Label Allocation)', 'PathTear', 'ResvTear', 'PathErr'],
    cliVendor: 'Juniper Junos',
    cliSnippet: `set protocols mpls label-switched-path PARIS-TO-FRANKFURT to 10.255.0.2
set protocols mpls label-switched-path PARIS-TO-FRANKFURT bandwidth 10g
set protocols mpls label-switched-path PARIS-TO-FRANKFURT link-protection`,
  },
  {
    id: 'bfd',
    name: 'BFD (Bidirectional Forwarding Detection)',
    shortName: 'BFD',
    category: 'RESILIENCY_MULTICAST',
    categoryLabel: 'Fast Failover · FHRP & Multicast',
    rfcs: ['RFC 5880', 'RFC 5881 (Single-Hop)', 'RFC 5883 (Multi-Hop)', 'RFC 7130 (Micro-BFD over LAG)', 'RFC 8562 (Multipoint)'],
    encapsulation: 'UDP Port 3784 (Single-Hop) / 3785 (Echo) / 4784 (Multi-Hop)',
    algorithm: 'Hardware-Offloaded Sub-Second Liveness State Machine (Down/Init/Up)',
    metric: 'Tx/Rx Intervals (e.g., 3.3ms–50ms × Multiplier 3 = 10ms–150ms detection)',
    adminDistance: { cisco: 'Client Trigger', juniper: 'Client Trigger', huawei: 'Client Trigger', frr: 'Client Trigger' },
    convergenceClass: '10 ms – 150 ms deterministic failure detection',
    ecmpSupport: 'Micro-BFD (RFC 7130) validates individual LAG/ECMP member links independently',
    ipv6Support: 'Native IPv4 & IPv6 single-hop and multi-hop',
    securityMechanisms: ['GTSM TTL=255 (RFC 5881 §5)', 'Meticulous Keyed SHA-1 / Meticulous Isaac Auth', 'Hardware Offload Separation'],
    primaryUseCase: 'Coupled with IS-IS, OSPF, BGP, Static Routes, and Firewall HA clusters for sub-second failover',
    strengths: [
      'Uniform millisecond failure detection decoupled from heavy routing protocol hellos, often offloaded to line-card ASICs.',
    ],
    tradeOffs: [
      'Aggressive timers (<15ms) on CPU-bound virtual routers without hardware offload can trigger false-positive flaps.',
    ],
    packetTypes: ['Control Packet (Async / Demand)', 'Echo Packet'],
    cliVendor: 'FRRouting',
    cliSnippet: `bfd
 profile FAST-CORE
  detect-multiplier 3
  transmit-interval 50
  receive-interval 50
  minimum-ttl 254`,
  },
  {
    id: 'vrrp',
    name: 'VRRPv3 / HSRP / GLBP / CARP (First-Hop Redundancy Protocols)',
    shortName: 'VRRPv3 / CARP',
    category: 'RESILIENCY_MULTICAST',
    categoryLabel: 'Fast Failover · FHRP & Multicast',
    rfcs: ['RFC 5798 (VRRPv3)', 'RFC 9568 (VRRPv3 Updated 2024)', 'OpenBSD CARP'],
    encapsulation: 'IP Protocol 112 (224.0.0.18 / FF02::12) · CARP IP Proto 112',
    algorithm: 'Priority Election (Master/Backup) + Virtual MAC (00:00:5E:00:01:xx)',
    metric: 'Priority (1–254, default 100) + Interface/BFD Track Decrement',
    adminDistance: { cisco: 'Gateway HA', juniper: 'Gateway HA', huawei: 'Gateway HA', frr: 'vrrpd / keepalived' },
    convergenceClass: '<1s with VRRPv3 centisecond timers (or <100ms with BFD)',
    ecmpSupport: 'Active-Active via Multi-Group VRRP, GLBP, or EVPN Anycast Gateway',
    ipv6Support: 'Native IPv4 & IPv6 in VRRPv3 (RFC 9568) and OpenBSD CARP',
    securityMechanisms: ['CARP HMAC-SHA1/256 + Anti-Replay Counter', 'TTL=255 Verification', 'VLAN Control Plane Isolation'],
    primaryUseCase: 'High-availability default gateway failover on OpenBSD PF / FreeBSD / Linux firewalls and campus VLANs',
    strengths: [
      'Transparent default-gateway failover for hosts without running dynamic routing on endpoints.',
    ],
    tradeOffs: [
      'Single-group VRRP/HSRP is active-standby; modern data centers replace FHRP with EVPN Distributed Anycast Gateways.',
    ],
    packetTypes: ['VRRP Advertisement (Type 1)', 'CARP Advertisement'],
    cliVendor: 'OpenBSD CARP / Keepalived',
    cliSnippet: `# OpenBSD PF Active-Active Firewall HA (CARP + pfsync)
ifconfig carp0 create
ifconfig carp0 vhid 10 advskew 0 pass <STRONG-KEY> 10.10.0.1/24
ifconfig pfsync0 syncdev em2 syncpeer 10.254.0.2 up`,
  },
  {
    id: 'pim_sm',
    name: 'PIM-SM & PIM-SSM (Protocol Independent Multicast)',
    shortName: 'PIM-SM / SSM',
    category: 'RESILIENCY_MULTICAST',
    categoryLabel: 'Fast Failover · FHRP & Multicast',
    rfcs: ['RFC 7761 (PIM-SM)', 'RFC 4607 (SSM)', 'RFC 4610 (Anycast-RP)', 'RFC 5059 (BSR)'],
    encapsulation: 'IP Protocol 103 (Multicast 224.0.0.13 / FF02::D)',
    algorithm: 'Reverse Path Forwarding (RPF) Check against Unicast RIB + Shared (*,G) / Shortest-Path (S,G) Trees',
    metric: 'Unicast IGP / BGP RPF Metric (Highest IP Tie-Break or Multicast ECMP Hash)',
    adminDistance: { cisco: 'RPF via RIB', juniper: 'RPF via inet.2', huawei: 'RPF via RIB', frr: 'pimd' },
    convergenceClass: '<100 ms with MoFRR (Multicast-only Fast Reroute RFC 7431)',
    ecmpSupport: 'ECMP RPF Split (RFC 2991 / S,G Hash Splitting across equal-cost upstream links)',
    ipv6Support: 'Full IPv6 Multicast with MLDv2 (RFC 3810)',
    securityMechanisms: ['IPsec ESP/AH for PIM Control (RFC 5796)', 'RP Filtering & Register ACLs', 'IGMPv3/MLDv2 SSM Source Pinning'],
    primaryUseCase: 'Financial low-latency market data feeds, IPTV broadcast distribution, EVPN BUM underlay replication',
    strengths: [
      'Protocol-independent: leverages any unicast protocol (IS-IS, OSPF, BGP) for RPF loop prevention.',
      'PIM-SSM eliminates Rendezvous Point (RP) complexity and RP spoofing risks entirely.',
    ],
    tradeOffs: [
      'Stateful (*,G)/(S,G) entries across routers require disciplined RPF consistency with ECMP unicast tables.',
    ],
    packetTypes: ['Hello', 'Join/Prune', 'Register / Register-Stop', 'Assert', 'Bootstrap'],
    cliVendor: 'FRRouting (pimd)',
    cliSnippet: `router pim
 rp 10.255.0.254 239.0.0.0/8
 ecmp
 ecmp rebalance
!
interface eth0
 ip pim
 ip igmp version 3`,
  },
  {
    id: 'bgp_ls',
    name: 'BGP-LS (BGP Link-State Topology Export)',
    shortName: 'BGP-LS',
    category: 'IEEE_L2_SDN',
    categoryLabel: 'IEEE 802.1 · L2 Fabrics & SDN',
    rfcs: ['RFC 9552 (DOI: 10.17487/RFC9552)', 'RFC 9085 (SR BGP-LS)', 'RFC 9514 (SRv6 BGP-LS)'],
    encapsulation: 'TCP Port 179 (AFI 16388 / SAFI 71)',
    algorithm: 'Northbound Link-State & Traffic Engineering Database (TED) Streaming',
    metric: 'Exports IS-IS / OSPF Metrics, TE Latency, Bandwidth & SR SIDs',
    adminDistance: { cisco: 'SDN Export', juniper: 'lsdist.0', huawei: 'BGP-LS', frr: 'BGP-LS' },
    convergenceClass: 'Real-time incremental topology push to SDN / PCE controllers',
    ecmpSupport: 'Exposes full multi-path IGP/SR graph for global controller path computation',
    ipv6Support: 'Native IPv4 & IPv6 Node/Link/Prefix/SRv6 NLRI',
    securityMechanisms: ['TCP-AO (RFC 5925)', 'Read-Only Controller Session Isolation', 'GTSM'],
    primaryUseCase: 'Streaming live IS-IS and OSPF topology graphs to centralized SDN/PCE controllers and SOC telemetry engines',
    strengths: [
      'Avoids forcing SDN controllers to join every IGP area directly — single BGP-LS session exports entire multi-area IS-IS/OSPF graph.',
    ],
    tradeOffs: [
      'Topology visibility is strictly northbound; requires PCEP or BGP-SRTE to push paths back southbound.',
    ],
    packetTypes: ['Node NLRI', 'Link NLRI', 'IPv4/IPv6 Topology Prefix NLRI', 'SRv6 SID NLRI'],
    cliVendor: 'Cisco IOS-XR',
    cliSnippet: `router isis CORE
 distribute link-state instance-id 100
!
router bgp 65100
 address-family link-state link-state
  neighbor 10.255.255.10 activate`,
  },
  {
    id: 'pcep',
    name: 'PCEP (Path Computation Element Communication Protocol)',
    shortName: 'PCEP',
    category: 'IEEE_L2_SDN',
    categoryLabel: 'IEEE 802.1 · L2 Fabrics & SDN',
    rfcs: ['RFC 5440 (DOI: 10.17487/RFC5440)', 'RFC 8231 (Stateful PCE)', 'RFC 8253 (PCEPS TLS)', 'RFC 8664 (SR-PCE)'],
    encapsulation: 'TCP Port 4189 (Protected by TLS 1.3 via RFC 8253)',
    algorithm: 'Centralized Constrained Multi-Domain Path Computation (PCE ↔ PCC)',
    metric: 'Global End-to-End Delay, Jitter, Disjoint SRLG, Bandwidth & Sovereign Affinity',
    adminDistance: { cisco: 'SR-TE / 20', juniper: 'PCE LSP', huawei: 'PCEP', frr: 'pathd (PCEP)' },
    convergenceClass: 'Sub-second re-optimization & disjoint backup path instantiation',
    ecmpSupport: 'Supports weighted ECMP/UCMP across multiple PCE-instantiated SR-TE candidate paths',
    ipv6Support: 'Full IPv4, SR-MPLS, and SRv6 path computation',
    securityMechanisms: ['RFC 8253 TLS Mutual Authentication (PCEPS)', 'TCP-AO', 'Management VRF Isolation'],
    primaryUseCase: 'Multi-domain sovereign WAN slicing, guaranteed disjoint subsea cable paths, and automated congestion avoidance',
    strengths: [
      'Computes mathematically optimal disjoint paths across multiple IS-IS/OSPF areas where distributed headends lack full visibility.',
    ],
    tradeOffs: [
      'Requires redundant active-active PCE controller clusters so policy updates survive controller maintenance.',
    ],
    packetTypes: ['Open', 'Keepalive', 'PCReq', 'PCRep', 'PCRpt (Stateful Report)', 'PCUpd', 'PCInitiate'],
    cliVendor: 'FRRouting (pathd)',
    cliSnippet: `segment-routing
 traffic-eng
  pcep
   pce SOVEREIGN-PCE-01
    address ip 10.255.255.10 port 4189
    precedence 10`,
  },
  {
    id: 'ieee_8021aq_spb',
    name: 'IEEE 802.1aq SPB (Shortest Path Bridging — IS-IS L2 Fabric)',
    shortName: 'IEEE 802.1aq SPB',
    category: 'IEEE_L2_SDN',
    categoryLabel: 'IEEE 802.1 · L2 Fabrics & SDN',
    rfcs: ['IEEE Std 802.1aq-2012 (DOI: 10.1109/IEEESTD.2012.6231597)', 'RFC 6329 (IS-IS SPB)'],
    encapsulation: 'IEEE 802.1ah MAC-in-MAC (SPBM) + IS-IS L2 Control Plane',
    algorithm: 'IS-IS Dijkstra SPF computing symmetric active-active L2 shortest-path trees',
    metric: 'IS-IS Link Metric + 16 Pre-Defined Equal-Cost Tie-Breaker ECT Algorithms',
    adminDistance: { cisco: 'N/A', juniper: 'N/A', huawei: 'SPBM', frr: 'L2 Fabric' },
    convergenceClass: '<100 ms L2 fabric convergence with zero Spanning Tree blocked ports',
    ecmpSupport: 'Up to 16-way Layer 2 Equal-Cost Multi-Path (ECT Algorithms)',
    ipv6Support: 'Protocol-agnostic L2 Ethernet transport (carries IPv4, IPv6, OT, FCoE)',
    securityMechanisms: ['IS-IS RFC 5310 HMAC Auth', 'I-SID Tenant Isolation (16M services)', 'RPFC Reverse Path Forwarding Check'],
    primaryUseCase: 'Campus & hospital/airport Ethernet fabrics replacing Spanning Tree with single-protocol IS-IS automation',
    strengths: [
      'Eliminates Spanning Tree Protocol completely while requiring provisioning only at fabric edges (I-SID edge attachment).',
    ],
    tradeOffs: [
      'Smaller vendor ecosystem (Extreme/Alcatel-Lucent Enterprise) compared to BGP EVPN-VXLAN in cloud data centers.',
    ],
    packetTypes: ['IS-IS SPB-Inst Sub-TLV', 'SPBM-SI Sub-TLV', 'MAC-in-MAC 802.1ah B-MAC Frames'],
    cliVendor: 'Extreme VOSS / Fabric Connect',
    cliSnippet: `spbm
router isis
 spbm 1
 spbm 1 b-vid 4051-4052 primary 4051
 spbm 1 nick-name 1.00.01
 manual-area 49.0001
 exit`,
  },
  {
    id: 'trill',
    name: 'TRILL (Transparent Interconnection of Lots of Links)',
    shortName: 'TRILL (RBridge)',
    category: 'IEEE_L2_SDN',
    categoryLabel: 'IEEE 802.1 · L2 Fabrics & SDN',
    rfcs: ['RFC 6325 (DOI: 10.17487/RFC6325)', 'RFC 7177 (TRILL IS-IS)', 'RFC 7780'],
    encapsulation: 'EtherType 0x22F3 (TRILL Header with Hop Count) + IS-IS Control Plane',
    algorithm: 'IS-IS Link-State Routing across Layer 2 Routing Bridges (RBridges)',
    metric: 'IS-IS Link Cost + Hop Count TTL Loop Mitigation',
    adminDistance: { cisco: 'FabricPath', juniper: 'N/A', huawei: 'TRILL', frr: 'L2 Fabric' },
    convergenceClass: 'Sub-second IS-IS link-state L2 failover',
    ecmpSupport: 'Native multi-path Layer 2 ECMP across RBridge spines',
    ipv6Support: 'Transparent Ethernet frame encapsulation (IPv4 & IPv6 agnostic)',
    securityMechanisms: ['TRILL Hop-Count TTL Loop Guard', 'IS-IS Cryptographic Auth (RFC 5310)'],
    primaryUseCase: 'Legacy enterprise Layer 2 Clos fabrics (e.g., Cisco FabricPath / Huawei CloudEngine) transitioning to EVPN',
    strengths: [
      'Pioneered by Radia Perlman to bring IS-IS shortest-path ECMP and TTL protection to Layer 2 Ethernet domains.',
    ],
    tradeOffs: [
      'Largely superseded in greenfield data centers by IP-underlay BGP EVPN-VXLAN.',
    ],
    packetTypes: ['TRILL Unicast Frame', 'TRILL Multi-Destination Distribution Tree Frame', 'TRILL IS-IS LSP'],
    cliVendor: 'IETF TRILL / Cisco FabricPath',
    cliSnippet: `feature-set fabricpath
vlan 100
 mode fabricpath
interface Ethernet1/1
 switchport mode fabricpath`,
  },
  {
    id: 'ieee_8021q_mstp',
    name: 'IEEE 802.1Q / 802.1w RSTP / 802.1s MSTP (Ethernet Bridging)',
    shortName: 'IEEE 802.1Q / MSTP',
    category: 'IEEE_L2_SDN',
    categoryLabel: 'IEEE 802.1 · L2 Fabrics & SDN',
    rfcs: ['IEEE Std 802.1Q-2022 (DOI: 10.1109/IEEESTD.2022.10004498)'],
    encapsulation: 'IEEE 802.3 Ethernet (BPDU Multicast MAC 01:80:C2:00:00:00)',
    algorithm: 'Distributed Root Bridge Election + Loop-Free Spanning Tree (Per-Instance MSTI)',
    metric: 'Port Path Cost (200,000 for 100M, 20,000 for 1G, 2,000 for 10G, 200 for 100G)',
    adminDistance: { cisco: 'L2 Control', juniper: 'L2 Control', huawei: 'L2 Control', frr: 'mstpd' },
    convergenceClass: '<1s with RSTP/MSTP Proposal-Agreement handshake (30–50s legacy 802.1D)',
    ecmpSupport: 'No true L2 ECMP (blocks redundant links per tree; MSTP balances VLAN groups across trees)',
    ipv6Support: 'L2 Ethernet standard (VLAN/QoS agnostic to L3)',
    securityMechanisms: ['BPDU Guard', 'Root Guard', 'Loop Guard', 'Dynamic ARP Inspection & DHCP Snooping'],
    primaryUseCase: 'Access-layer enterprise switching, industrial OT rings, and L2 loop prevention safety net',
    strengths: [
      'Universal zero-configuration loop safety across every Ethernet switch ever manufactured.',
    ],
    tradeOffs: [
      'Blocks redundant links in active-standby rather than utilizing full ECMP bisection bandwidth.',
    ],
    packetTypes: ['Configuration BPDU', 'RST BPDU', 'MST BPDU', 'TCN (Topology Change Notification)'],
    cliVendor: 'Cisco IOS-XE / Linux mstpd',
    cliSnippet: `spanning-tree mode mst
spanning-tree mst configuration
 name SOVEREIGN-ACCESS
 revision 1
 instance 1 vlan 10-50
 instance 2 vlan 51-100
spanning-tree portfast edge bpduguard default`,
  },
  {
    id: 'ieee_8021ax_lacp',
    name: 'IEEE 802.1AX Link Aggregation & LACP (LAG)',
    shortName: 'IEEE 802.1AX LACP',
    category: 'IEEE_L2_SDN',
    categoryLabel: 'IEEE 802.1 · L2 Fabrics & SDN',
    rfcs: ['IEEE Std 802.1AX-2020 (DOI: 10.1109/IEEESTD.2020.9105034)', 'RFC 7130 (Micro-BFD)'],
    encapsulation: 'Slow Protocols EtherType 0x8809 (Multicast 01:80:C2:00:00:02)',
    algorithm: 'Dynamic Actor/Partner Key Negotiation + L2/L3/L4 Deterministic Member Hashing',
    metric: 'System Priority + Port Priority (Active/Standby Member Selection)',
    adminDistance: { cisco: 'L2 Bundle', juniper: 'ae0 LACP', huawei: 'Eth-Trunk', frr: 'bond / team' },
    convergenceClass: '1s (Fast LACP) / <50ms when paired with Micro-BFD (RFC 7130)',
    ecmpSupport: 'Complements L3 ECMP by aggregating parallel physical links beneath a single L3 next-hop',
    ipv6Support: 'L2 EtherChannel / Bond (supports IPv4/IPv6 5-tuple hash)',
    securityMechanisms: ['LACP Active-Only Negotiation', 'Individual Link Micro-BFD Validation'],
    primaryUseCase: 'Server-to-ToR dual-homing (MLAG/EVPN-ESI), firewall cluster trunks, and router-to-router bandwidth bundling',
    strengths: [
      'Transparently increases link bandwidth and provides instant link-level redundancy without triggering IGP SPF recalculation.',
    ],
    tradeOffs: [
      'Single-flow throughput remains capped at one physical member link speed; requires careful hash seed alignment with L3 ECMP.',
    ],
    packetTypes: ['LACPDU (Subtype 0x01)', 'Marker PDU (Subtype 0x02)'],
    cliVendor: 'Linux / OpenBSD trunk(4)',
    cliSnippet: `# OpenBSD LACP trunk interface for HA Firewall
ifconfig trunk0 trunkproto lacp trunkport ix0 trunkport ix1 up
ifconfig trunk0 inet 10.254.1.1/30`,
  },
  {
    id: 'ieee_8021ae_macsec',
    name: 'IEEE 802.1AE MACsec & 802.1X MKA (Wire-Speed L2 Encryption)',
    shortName: 'IEEE 802.1AE MACsec',
    category: 'IEEE_L2_SDN',
    categoryLabel: 'IEEE 802.1 · L2 Fabrics & SDN',
    rfcs: ['IEEE Std 802.1AE-2018 (DOI: 10.1109/IEEESTD.2018.8585421)', 'IEEE 802.1X-2020 (MKA)'],
    encapsulation: 'SecTAG EtherType 0x88E5 + 16-byte ICV (AES-GCM-256 / XPN)',
    algorithm: 'Hardware PHY AES-256-GCM Authenticated Encryption + MKA Key Agreement',
    metric: 'Zero-Overhead Line-Rate Cryptography (<1 µs latency at 100G/400G)',
    adminDistance: { cisco: 'L2 Crypto', juniper: 'L2 Crypto', huawei: 'L2 Crypto', frr: 'ip macsec' },
    convergenceClass: 'Hitless SAK (Secure Association Key) rollover with Extended Packet Numbering (XPN)',
    ecmpSupport: 'Encrypts every parallel ECMP / IS-IS / BGP fiber link independently at line rate',
    ipv6Support: 'Encrypts all Layer 2 frames (IS-IS CLNS, ARP, IPv4, IPv6, MPLS)',
    securityMechanisms: ['AES-256-GCM-XPN', 'Strict Replay Window Protection', 'Post-Quantum Pre-Shared CAK Support (ANSSI)'],
    primaryUseCase: 'Protecting dark-fiber DCI interconnects, military/sovereign Clos fabrics, and unencrypted IS-IS/BGP transit links',
    strengths: [
      'Encrypts Layer 2 control protocols (IS-IS, LACP, ARP, LLDP) and user traffic at 400 Gbps wire speed without IPsec MTU/CPU penalties.',
    ],
    tradeOffs: [
      'Hop-by-hop encryption requires MACsec-capable PHYs on both ends of each fiber span (or WAN MACsec clear-tag mode).',
    ],
    packetTypes: ['MACsec SecTAG Frame (0x88E5)', 'EAPOL-MKA Key Agreement (0x888E)'],
    cliVendor: 'Cisco IOS-XR / Linux iproute2',
    cliSnippet: `macsec-policy SOVEREIGN-400G
 cipher-suite gcm-aes-xpn-256
 key-server-priority 0
 window-size 64
 security-policy must-secure`,
  },
  {
    id: 'olsrv2',
    name: 'OLSRv2 (Optimized Link State Routing v2 — Tactical MANET)',
    shortName: 'OLSRv2 (MANET)',
    category: 'IGP_DISTANCE_HYBRID',
    categoryLabel: 'IGP · Distance-Vector & Fabric',
    rfcs: ['RFC 7181 (DOI: 10.17487/RFC7181)', 'RFC 6130 (NHDP)', 'RFC 7183 (Security)'],
    encapsulation: 'UDP Port 269 (MANET Multicast 224.0.0.109 / FF02::6D)',
    algorithm: 'Proactive Link-State with Multipoint Relays (MPR) Flooding Optimization',
    metric: 'Directional Link Quality / ETX / Radio Datarate Metric (RFC 7181 §7)',
    adminDistance: { cisco: 'N/A', juniper: 'N/A', huawei: 'N/A', frr: 'olsrd2' },
    convergenceClass: 'Proactive sub-second to seconds in mobile radio topologies',
    ecmpSupport: 'Multi-path capable via MPR redundant relays',
    ipv6Support: 'Native IPv4 & IPv6 dual-stack (RFC 5444 packet format)',
    securityMechanisms: ['RFC 7183 HMAC-SHA-256 & Timestamp Anti-Replay TLVs'],
    primaryUseCase: 'Defense tactical mesh radios, maritime/drone autonomous relays, emergency crisis-sector ad-hoc networks',
    strengths: [
      'Multipoint Relays (MPRs) drastically cut broadcast flooding overhead across congested wireless/satellite links.',
    ],
    tradeOffs: [
      'Proactive topology control overhead rises in ultra-high-mobility meshes where reactive routing may use less airtime.',
    ],
    packetTypes: ['NHDP HELLO (RFC 6130)', 'TC (Topology Control) Message'],
    cliVendor: 'OONF olsrd2 (Linux)',
    cliSnippet: `[interface=wlan0]
  hello_interval 2.0
[olsrv2]
  tc_interval 5.0
  mpr_willingness 7`,
  },
];

export const ECMP_MECHANISMS: EcmpMechanismSpec[] = [
  {
    id: 'modulo',
    name: 'Classic Modulo-N 5-Tuple Hash',
    rfcOrStandard: 'Legacy ASIC Implementation',
    hashBasis: 'hash(SrcIP, DstIP, SrcPort, DstPort, Proto) % N',
    churnOnLinkDropPct: 75,
    elephantCollisionRisk: 'HIGH',
    polarizationRisk: 'HIGH',
    bestFor: 'Small static topologies with uniform short-lived mice flows',
    summary:
      'Computes a CRC/Jenkins/SipHash over the 5-tuple and takes modulo N. Simple in hardware, but removing 1 of 4 links changes N from 4 to 3 — remapping up to 75% of all healthy flows and breaking stateful firewalls/TCP.',
  },
  {
    id: 'rfc2992',
    name: 'RFC 2992 Hash-Threshold ECMP',
    rfcOrStandard: 'IETF RFC 2991 & RFC 2992',
    hashBasis: 'Divides full 32-bit key space into N contiguous regions',
    churnOnLinkDropPct: 38,
    elephantCollisionRisk: 'HIGH',
    polarizationRisk: 'MEDIUM',
    bestFor: 'Standard enterprise & carrier IP routing with moderate link churn',
    summary:
      'Partitions the hash key space into N equal threshold intervals rather than modulo arithmetic, roughly halving flow disruption during topology changes compared to naive modulo-N.',
  },
  {
    id: 'resilient_hrw',
    name: 'Resilient Hashing (Consistent / HRW)',
    rfcOrStandard: 'RFC 2992 §2 / OpenFlow & Modern Merchant Silicon',
    hashBasis: 'Highest Random Weight (Rendezvous) or Indirection Table (e.g., 1024-entry macro-table)',
    churnOnLinkDropPct: 25,
    elephantCollisionRisk: 'MEDIUM',
    polarizationRisk: 'LOW',
    bestFor: 'ECMP in front of stateful firewalls (AegisCore/PF), L4 load balancers, Anycast VIPs',
    summary:
      'When 1 of 4 uplinks fails, ONLY the 25% of flows hashed to the failed path are reassigned; the remaining 75% stay pinned to their exact original firewall/load-balancer node, preserving TCP sessions.',
  },
  {
    id: 'wcmp_ucmp',
    name: 'WCMP / UCMP (Weighted / Unequal-Cost Multi-Path)',
    rfcOrStandard: 'BGP Link Bandwidth (draft-ietf-idr-link-bandwidth) · EIGRP Variance · SR-TE',
    hashBasis: 'Weighted ECMP bucket replication proportional to link speed (e.g., 400G : 100G = 4:1)',
    churnOnLinkDropPct: 28,
    elephantCollisionRisk: 'MEDIUM',
    polarizationRisk: 'LOW',
    bestFor: 'Asymmetric WAN uplinks, degraded Clos tiers (partial link loss), mixed 100G/400G fabrics',
    summary:
      'Replicates next-hop entries in the hardware ECMP group proportionally to available capacity so a 400G link carries 4× the flows of a 100G link instead of saturating the smaller link first.',
  },
  {
    id: 'dlb_flowlet',
    name: 'DLB (Dynamic Load Balancing & Flowlet Switching)',
    rfcOrStandard: 'Broadcom Tomahawk 5 / Arista / NVIDIA Spectrum-X / UEC Adaptive Routing',
    hashBasis: 'Real-time Egress Queue Depth + Port Utilization + Inter-Packet Flowlet Gap (>50–200µs)',
    churnOnLinkDropPct: 12,
    elephantCollisionRisk: 'LOW',
    polarizationRisk: 'LOW',
    bestFor: 'AI/ML GPU clusters (RoCEv2 / RDMA), storage NVMe-oF, high-entropy elephant flows',
    summary:
      'Monitors instantaneous ASIC queue depth and link congestion. During micro-pauses between packet bursts (flowlets), dynamically steers elephant flows onto uncongested spines without causing TCP/RDMA packet reordering.',
  },
];

export const ISIS_TLVS: IsisTlvSpec[] = [
  { tlvCode: 1, name: 'Area Addresses', rfc: 'ISO 10589', pduScope: 'IIH, LSP', purpose: 'Advertises 1–3 OSI Area IDs for L1 intra-area adjacency matching.' },
  { tlvCode: 10, name: 'Authentication (HMAC-SHA / Cleartext)', rfc: 'RFC 5304 / RFC 5310', pduScope: 'IIH, LSP, CSNP, PSNP', purpose: 'Cryptographic HMAC-SHA-256/512 control-plane integrity & replay protection.' },
  { tlvCode: 22, name: 'Extended IS Reachability (Wide Metrics)', rfc: 'RFC 5305', pduScope: 'LSP', purpose: 'Carries 24-bit wide link metrics (up to 16,777,215) plus TE & SR Adjacency-SID sub-TLVs.' },
  { tlvCode: 27, name: 'SRv6 Locator', rfc: 'RFC 9352', pduScope: 'LSP', purpose: 'Advertises IPv6 Segment Routing locator prefixes, Flex-Algo association, and End SIDs.' },
  { tlvCode: 129, name: 'Protocols Supported (NLPID)', rfc: 'RFC 1195 / 5308', pduScope: 'IIH, LSP', purpose: 'Signals supported network layers: 0xCC (IPv4), 0x8E (IPv6), 0x81 (CLNP).' },
  { tlvCode: 132, name: 'IPv4 Interface Address', rfc: 'RFC 1195', pduScope: 'IIH, LSP', purpose: 'Carries IPv4 interface address for next-hop calculation on L2 CLNS frames.' },
  { tlvCode: 135, name: 'Extended IPv4 Reachability', rfc: 'RFC 5305', pduScope: 'LSP', purpose: 'Carries IPv4 prefixes with 32-bit wide metrics, Up/Down route-leaking bit, and SR Prefix-SIDs.' },
  { tlvCode: 229, name: 'Multi-Topology (MT-ISIS)', rfc: 'RFC 5120', pduScope: 'IIH, LSP', purpose: 'Separates independent topologies (e.g., MT-0 IPv4 Unicast vs. MT-2 IPv6 Unicast).' },
  { tlvCode: 232, name: 'IPv6 Interface Address', rfc: 'RFC 5308', pduScope: 'IIH, LSP', purpose: 'Carries IPv6 link-local (in IIH) or global interface address (in LSP).' },
  { tlvCode: 236, name: 'IPv6 IP Reachability', rfc: 'RFC 5308', pduScope: 'LSP', purpose: 'Advertises native IPv6 prefixes, external/up-down flags, and SR Prefix-SID sub-TLVs.' },
  { tlvCode: 242, name: 'IS-IS Router Capability', rfc: 'RFC 7981 / RFC 8667', pduScope: 'LSP', purpose: 'Carries TE Router ID, SRGB label range, SR Algorithms (SPF/Flex-Algo), and Node MSD.' },
];

export const ISIS_VS_OSPF_MATRIX: IsisVsOspfRow[] = [
  { dimension: 'Encapsulation & Layer', isis: 'Layer 2 CLNS directly over Ethernet/PPP (no IP header)', ospf: 'Layer 3 IP Protocol 89 (224.0.0.5/6 or FF02::5/6)' },
  { dimension: 'Area Boundary Location', isis: 'Inside the router (router belongs to 1 Area; links cross areas)', ospf: 'On the ABR router (interfaces belong to specific areas)' },
  { dimension: 'Backbone Design', isis: 'Contiguous chain of L2 / L1-L2 routers (no rigid Area 0)', ospf: 'Mandatory Area 0 backbone; all other areas must connect to Area 0' },
  { dimension: 'Multi-Access Election', isis: 'DIS only (preemptive, 0 backup; sends CSNP every 10s)', ospf: 'DR + BDR (non-preemptive; reliable flooding via LSAck)' },
  { dimension: 'Extensibility Model', isis: 'Modular TLV / Sub-TLV encoding (IPv4/IPv6/SR-MPLS/SRv6 in 1 daemon)', ospf: 'Fixed LSA types (required OSPFv3 rewrite for IPv6)' },
  { dimension: 'Default Metric Width', isis: '24-bit Wide Metric (RFC 5305, default flat 10 per link)', ospf: '16-bit Bandwidth-derived Cost (requires auto-cost tuning for 100G/400G)' },
  { dimension: 'Control-Plane Attack Surface', isis: 'Lower — cannot be targeted via remote IP packets', ospf: 'Requires strict GTSM/TTL=1, passive-interface & CoPP against IP spoofing' },
];

export const ROUTING_SECURITY_CONTROLS: RoutingSecurityControl[] = [
  {
    id: 'rpki_rov',
    code: 'RTG-SEC-01',
    title: 'RPKI Route Origin Validation (Drop Invalid Prefixes)',
    standardRef: 'RFC 6480 · RFC 6811 · RFC 8210 (RTR) · MANRS',
    targetProtocols: 'eBGP-4 / MP-BGP',
    severity: 'CRITICAL',
    defaultEnabled: true,
    threatMitigated: 'Prefix hijacking and accidental origin ASN leaks on global Internet peering.',
    enforcementRule: 'Validate all received eBGP routes against dual local RPKI validators (Routinator/StayRTR); hard-drop RPKI-Invalid prefixes.',
  },
  {
    id: 'bgpsec_aspa',
    code: 'RTG-SEC-02',
    title: 'ASPA (Autonomous System Provider Auth) & BGPsec Path Validation',
    standardRef: 'RFC 8205 (BGPsec) · draft-ietf-sidrops-aspa-verification',
    targetProtocols: 'eBGP-4 / Tier-1 Transit',
    severity: 'HIGH',
    defaultEnabled: true,
    threatMitigated: 'Route leaks (valley-free violations) and forged AS_PATH prepending attacks.',
    enforcementRule: 'Publish ASPA objects at RIR (RIPE/ARIN) and verify customer-to-provider valley-free path integrity on transit edges.',
  },
  {
    id: 'tcp_ao',
    code: 'RTG-SEC-03',
    title: 'TCP-AO Cryptographic Session Authentication (Replace Legacy MD5)',
    standardRef: 'RFC 5925 · RFC 5926 · NIST SP 800-189',
    targetProtocols: 'BGP-4 · MP-BGP · MPLS LDP',
    severity: 'CRITICAL',
    defaultEnabled: true,
    threatMitigated: 'TCP RST injection, BGP session hijacking, and legacy MD5 collision/brute-force attacks.',
    enforcementRule: 'Migrate all BGP and LDP sessions from RFC 2385 MD5 to TCP-AO (HMAC-SHA-256-96 or AES-128-CMAC) with zero-downtime keychains.',
  },
  {
    id: 'gtsm_ttl',
    code: 'RTG-SEC-04',
    title: 'GTSM (Generalized TTL Security Mechanism — TTL 255)',
    standardRef: 'RFC 5082 · RFC 5881 §5',
    targetProtocols: 'eBGP Single-Hop · BFD · VRRP',
    severity: 'CRITICAL',
    defaultEnabled: true,
    threatMitigated: 'Remote multi-hop CPU exhaustion and control-plane packet spoofing attacks.',
    enforcementRule: 'Transmit control packets with TTL=255 and drop any single-hop peer packet arriving with TTL < 254 in hardware ASIC.',
  },
  {
    id: 'isis_ospf_hmac',
    code: 'RTG-SEC-05',
    title: 'IGP Cryptographic Authentication (IS-IS HMAC-SHA256 / OSPFv3 AT)',
    standardRef: 'RFC 5310 (IS-IS) · RFC 5709 / 7166 (OSPFv2/v3)',
    targetProtocols: 'IS-IS · OSPFv2 · OSPFv3 · EIGRP · RIFT',
    severity: 'CRITICAL',
    defaultEnabled: true,
    threatMitigated: 'Rogue router adjacency injection, fake LSP/LSA blackholing, and lateral routing pivot.',
    enforcementRule: 'Enforce HMAC-SHA-256 authentication across all IGP IIH/LSP/Hello packets and set passive-interface default on access/server VLANs.',
  },
  {
    id: 'flowspec_ddos',
    code: 'RTG-SEC-06',
    title: 'BGP FlowSpec Automated DDoS Guardrails & RFC 8955 Validation',
    standardRef: 'RFC 8955 · RFC 8956 · RFC 9117',
    targetProtocols: 'BGP FlowSpec · Border Firewalls',
    severity: 'HIGH',
    defaultEnabled: true,
    threatMitigated: 'Volumetric L3/L4 DDoS saturation and unauthorized third-party FlowSpec rule injection.',
    enforcementRule: 'Accept FlowSpec rules strictly from authenticated SOC/SOAR route reflectors passing RFC 8955 §6 origin validation with TCAM caps.',
  },
  {
    id: 'ecmp_stateful_resilience',
    code: 'RTG-SEC-07',
    title: 'Symmetric Resilient ECMP & Non-Polarized Seeds for Firewall Clusters',
    standardRef: 'RFC 2991 · RFC 2992 · ANSSI Network Segmentation',
    targetProtocols: 'Clos ECMP · Firewall Clusters · Anycast',
    severity: 'HIGH',
    defaultEnabled: true,
    threatMitigated: 'Asymmetric firewall bypass, TCP state drop during link churn, and spine polarization congestion.',
    enforcementRule: 'Enable Resilient Hashing (HRW) with symmetric 5-tuple hashing and unique per-tier seeds across all ECMP paths fronting stateful firewalls.',
  },
  {
    id: 'srv6_boundary_acl',
    code: 'RTG-SEC-08',
    title: 'SRv6 / MPLS Trusted-Domain Boundary Filtering & CoPP',
    standardRef: 'RFC 8754 §5.1 · ANSSI Backbone Hardening',
    targetProtocols: 'SRv6 · SR-MPLS · Control-Plane Policing',
    severity: 'CRITICAL',
    defaultEnabled: true,
    threatMitigated: 'External source-routing injection into internal SRv6 locators or MPLS core label spoofing.',
    enforcementRule: 'Drop all externally sourced packets targeting internal SRv6 locator prefixes or carrying MPLS labels at untrusted peering edges.',
  },
];

/** Deterministic 32-bit FNV-1a hash helper for the interactive ECMP simulator */
export function fnv1a32(input: string, seedOffset = 0): number {
  let hash = (0x811c9dc5 ^ (seedOffset * 2654435761)) >>> 0;
  for (let i = 0; i < input.length; i++) {
    hash ^= input.charCodeAt(i);
    hash = Math.imul(hash, 0x01000193) >>> 0;
  }
  return hash >>> 0;
}

/** Convert an IPv4 loopback like "192.168.1.1" into an IS-IS System ID "1921.6800.1001" */
export function ipv4ToIsisSystemId(ipv4: string): string {
  const parts = ipv4.trim().split('.');
  if (parts.length !== 4 || parts.some((p) => !/^\d+$/.test(p) || Number(p) > 255)) {
    return '1921.6800.1001';
  }
  const padded = parts.map((p) => p.padStart(3, '0')).join('');
  return `${padded.slice(0, 4)}.${padded.slice(4, 8)}.${padded.slice(8, 12)}`;
}
