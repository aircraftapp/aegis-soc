import React, { useMemo, useState } from 'react';
import {
  Activity,
  Calculator,
  Check,
  Copy,
  Globe,
  Layers,
  Network,
  Route,
  ShieldCheck,
  Sliders,
  Terminal,
  Zap,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';

type NetEngToolTab = 'cidr_vlsm' | 'srv6_sr' | 'mtu_mss' | 'qos_dscp' | 'dnssec_anycast';

// ============================================================================
// Pure Bitwise IPv4 & IPv6 CIDR / VLSM / Supernet Utilities
// ============================================================================

function parseIpv4(ip: string): number | null {
  const parts = ip.trim().split('.');
  if (parts.length !== 4) return null;
  let result = 0;
  for (const p of parts) {
    if (!/^\d+$/.test(p)) return null;
    const n = Number(p);
    if (n < 0 || n > 255) return null;
    result = (result * 256 + n) >>> 0;
  }
  return result >>> 0;
}

function intToIpv4(num: number): string {
  const u = num >>> 0;
  return [(u >>> 24) & 255, (u >>> 16) & 255, (u >>> 8) & 255, u & 255].join('.');
}

function intToBinaryIpv4(num: number): string {
  const u = num >>> 0;
  return [24, 16, 8, 0]
    .map((shift) => ((u >>> shift) & 255).toString(2).padStart(8, '0'))
    .join('.');
}

function prefixToMask(prefix: number): number {
  if (prefix <= 0) return 0;
  if (prefix >= 32) return 0xffffffff >>> 0;
  return (0xffffffff << (32 - prefix)) >>> 0;
}

function classifyIpv4(num: number): string {
  const a = (num >>> 24) & 255;
  const b = (num >>> 16) & 255;
  const c = (num >>> 8) & 255;
  if (a === 10) return 'RFC 1918 Private (10.0.0.0/8)';
  if (a === 172 && b >= 16 && b <= 31) return 'RFC 1918 Private (172.16.0.0/12)';
  if (a === 192 && b === 168) return 'RFC 1918 Private (192.168.0.0/16)';
  if (a === 100 && b >= 64 && b <= 127) return 'RFC 6598 CGNAT (100.64.0.0/10)';
  if (a === 127) return 'RFC 1122 Loopback';
  if (a === 169 && b === 254) return 'RFC 3927 Link-Local';
  if (a >= 224 && a <= 239) return 'RFC 5771 Multicast';
  if ((a === 192 && b === 0 && c === 2) || (a === 198 && b === 51 && c === 100) || (a === 203 && b === 0 && c === 113)) {
    return 'RFC 5737 Documentation / Test-Net';
  }
  return 'Global Unicast Routable';
}

interface ParsedIpv4Cidr {
  ipInt: number;
  prefix: number;
  maskInt: number;
  wildcardInt: number;
  networkInt: number;
  broadcastInt: number;
  firstHostInt: number;
  lastHostInt: number;
  totalAddresses: number;
  usableHosts: number;
  classification: string;
}

function analyzeIpv4Cidr(cidrStr: string): ParsedIpv4Cidr | null {
  const [ipPart, prefPart] = cidrStr.trim().split('/');
  if (!ipPart || prefPart === undefined) return null;
  const ipInt = parseIpv4(ipPart);
  if (ipInt === null || !/^\d+$/.test(prefPart)) return null;
  const prefix = Number(prefPart);
  if (prefix < 0 || prefix > 32) return null;

  const maskInt = prefixToMask(prefix);
  const wildcardInt = (~maskInt) >>> 0;
  const networkInt = (ipInt & maskInt) >>> 0;
  const broadcastInt = (networkInt | wildcardInt) >>> 0;
  const totalAddresses = Math.pow(2, 32 - prefix);
  const usableHosts =
    prefix === 32 ? 1 : prefix === 31 ? 2 : Math.max(0, totalAddresses - 2);
  const firstHostInt =
    prefix >= 31 ? networkInt : (networkInt + 1) >>> 0;
  const lastHostInt =
    prefix >= 31 ? broadcastInt : (broadcastInt - 1) >>> 0;

  return {
    ipInt,
    prefix,
    maskInt,
    wildcardInt,
    networkInt,
    broadcastInt,
    firstHostInt,
    lastHostInt,
    totalAddresses,
    usableHosts,
    classification: classifyIpv4(networkInt),
  };
}

function computeSummarySupernet(a: ParsedIpv4Cidr, b: ParsedIpv4Cidr): {
  relation: 'IDENTICAL' | 'A_CONTAINS_B' | 'B_CONTAINS_A' | 'DISJOINT';
  summaryCidr: string;
} {
  let relation: 'IDENTICAL' | 'A_CONTAINS_B' | 'B_CONTAINS_A' | 'DISJOINT' = 'DISJOINT';
  if (a.networkInt === b.networkInt && a.prefix === b.prefix) {
    relation = 'IDENTICAL';
  } else if (a.networkInt <= b.networkInt && a.broadcastInt >= b.broadcastInt) {
    relation = 'A_CONTAINS_B';
  } else if (b.networkInt <= a.networkInt && b.broadcastInt >= a.broadcastInt) {
    relation = 'B_CONTAINS_A';
  }

  const minNet = Math.min(a.networkInt, b.networkInt) >>> 0;
  const maxBcast = Math.max(a.broadcastInt, b.broadcastInt) >>> 0;
  const diff = (minNet ^ maxBcast) >>> 0;
  let commonBits = 32;
  for (let bit = 31; bit >= 0; bit--) {
    if (((diff >>> bit) & 1) === 1) {
      commonBits = 31 - bit;
      break;
    }
  }
  const sumMask = prefixToMask(commonBits);
  const sumNet = (minNet & sumMask) >>> 0;
  return { relation, summaryCidr: `${intToIpv4(sumNet)}/${commonBits}` };
}

// ============================================================================
// SRv6 / SR-MPLS Hop Definitions
// ============================================================================

interface SrHopSpec {
  id: string;
  node: string;
  roleEn: string;
  roleFr: string;
  srv6Sid: string;
  srv6Behavior: string;
  mplsLabel: number;
  enabled: boolean;
  latencyMs: number;
}

const INITIAL_SR_HOPS: SrHopSpec[] = [
  {
    id: 'pe1',
    node: 'PE-Paris-Edge01',
    roleEn: 'SRv6 Headend Encap (H.Encaps.Red)',
    roleFr: 'Tête de Tunnel SRv6 (H.Encaps.Red)',
    srv6Sid: 'fc00:0:a1::1',
    srv6Behavior: 'H.Encaps.Red',
    mplsLabel: 16001,
    enabled: true,
    latencyMs: 1.2,
  },
  {
    id: 'p1',
    node: 'P-Core-Lyon02',
    roleEn: 'Core Transit Endpoint (End)',
    roleFr: 'Transit Cœur Backbone (End)',
    srv6Sid: 'fc00:0:b2::1',
    srv6Behavior: 'End',
    mplsLabel: 16012,
    enabled: true,
    latencyMs: 4.8,
  },
  {
    id: 'fw_sfc',
    node: 'ZeroTrustBSD-DPI-SFC',
    roleEn: 'Inline PF + Suricata Service Chain (End.AS)',
    roleFr: 'Chaîne de Service PF + Suricata (End.AS)',
    srv6Sid: 'fc00:0:f9::443',
    srv6Behavior: 'End.AS (Service Chain)',
    mplsLabel: 24096,
    enabled: true,
    latencyMs: 1.9,
  },
  {
    id: 'ti_lfa',
    node: 'P-Frankfurt-Repair03',
    roleEn: 'TI-LFA Protection Adjacency (End.X)',
    roleFr: 'Adjacence de Protection TI-LFA (End.X)',
    srv6Sid: 'fc00:0:c3::e4',
    srv6Behavior: 'End.X (Adj-SID)',
    mplsLabel: 16033,
    enabled: false,
    latencyMs: 6.1,
  },
  {
    id: 'pe2',
    node: 'PE-Frankfurt-VRF10',
    roleEn: 'Egress VRF Decap & Table Lookup (End.DT4)',
    roleFr: 'Sortie VRF Decap & Routage Table (End.DT4)',
    srv6Sid: 'fc00:0:d4::dt4',
    srv6Behavior: 'End.DT4 (VRF-10)',
    mplsLabel: 80010,
    enabled: true,
    latencyMs: 2.1,
  },
];

// ============================================================================
// QoS / DiffServ Queue Definitions
// ============================================================================

interface QosClassSpec {
  id: string;
  name: string;
  dscp: string;
  codepoint: number;
  pct: number;
  ecn: boolean;
  descEn: string;
  descFr: string;
}

const INITIAL_QOS_CLASSES: QosClassSpec[] = [
  {
    id: 'ctrl',
    name: 'Network Control (BGP/BFD/CARP)',
    dscp: 'CS6',
    codepoint: 48,
    pct: 10,
    ecn: false,
    descEn: 'Strict priority queue for routing keepalives, BFD 50ms & CARP HA.',
    descFr: 'File prioritaire stricte pour BGP, BFD 50ms et battements CARP.',
  },
  {
    id: 'ef',
    name: 'Real-Time Voice & Tele-Control',
    dscp: 'EF',
    codepoint: 46,
    pct: 15,
    ecn: false,
    descEn: 'Low-jitter LLQ for VoIP, OT/ICS SCADA commands & live sync.',
    descFr: 'File faible gigue LLQ pour VoIP, commandes SCADA et synchro temps réel.',
  },
  {
    id: 'af41',
    name: 'SOC Telemetry (IPFIX / gRPC)',
    dscp: 'AF41',
    codepoint: 34,
    pct: 20,
    ecn: true,
    descEn: 'Guaranteed SIEM/IPFIX/Suricata delivery during DDoS saturation.',
    descFr: 'Livraison garantie SIEM/IPFIX/Suricata même sous saturation DDoS.',
  },
  {
    id: 'af21',
    name: 'Mission Apps & TLS Enclaves',
    dscp: 'AF21',
    codepoint: 18,
    pct: 35,
    ecn: true,
    descEn: 'Business APIs, database replication & ZTNA enclaves with FQ-CoDel.',
    descFr: 'APIs critiques, réplication BDD et enclaves ZTNA avec FQ-CoDel.',
  },
  {
    id: 'be',
    name: 'Default Best Effort & Bulk',
    dscp: 'BE / CS1',
    codepoint: 0,
    pct: 20,
    ecn: true,
    descEn: 'General traffic & backups subject to aggressive WRED/ECN drop.',
    descFr: 'Trafic général et sauvegardes soumis à WRED/ECN sous congestion.',
  },
];

// ============================================================================
// DNSSEC / Anycast PoP Definitions
// ============================================================================

interface AnycastPop {
  id: string;
  city: string;
  asn: string;
  bgpPrefix: string;
  rttMs: number;
  qps: number;
  healthy: boolean;
}

const INITIAL_ANYCAST_POPS: AnycastPop[] = [
  { id: 'par', city: 'Paris IX (FR)', asn: 'AS65100', bgpPrefix: '198.51.100.53/32', rttMs: 4.2, qps: 42800, healthy: true },
  { id: 'fra', city: 'Frankfurt DE-CIX (DE)', asn: 'AS65100', bgpPrefix: '198.51.100.53/32', rttMs: 9.8, qps: 51200, healthy: true },
  { id: 'ams', city: 'Amsterdam AMS-IX (NL)', asn: 'AS65100', bgpPrefix: '198.51.100.53/32', rttMs: 11.4, qps: 38900, healthy: true },
  { id: 'lon', city: 'London LINX (UK)', asn: 'AS65100', bgpPrefix: '198.51.100.53/32', rttMs: 13.6, qps: 31400, healthy: true },
];

export const NetworkEngineeringLabPanel: React.FC = () => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [activeTool, setActiveTool] = useState<NetEngToolTab>('cidr_vlsm');
  const [copiedId, setCopiedId] = useState<string | null>(null);

  // Tool 1: CIDR / VLSM / Supernet state
  const [cidrInput, setCidrInput] = useState('10.240.0.0/20');
  const [splitTargetPrefix, setSplitTargetPrefix] = useState(22);
  const [compareCidrB, setCompareCidrB] = useState('10.240.16.0/20');

  // Tool 2: SRv6 / SR-MPLS state
  const [srHops, setSrHops] = useState<SrHopSpec[]>(INITIAL_SR_HOPS);
  const [srPlane, setSrPlane] = useState<'srv6' | 'sr_mpls'>('srv6');

  // Tool 3: MTU / MSS Encapsulation state
  const [baseMtu, setBaseMtu] = useState(1500);
  const [ipVersion, setIpVersion] = useState<'ipv4' | 'ipv6'>('ipv4');
  const [vlanTags, setVlanTags] = useState<0 | 1 | 2>(1);
  const [encapWireGuard, setEncapWireGuard] = useState(true);
  const [encapIpsec, setEncapIpsec] = useState(false);
  const [encapVxlan, setEncapVxlan] = useState(true);
  const [encapGreL2tp, setEncapGreL2tp] = useState(false);
  const [mplsLabelDepth, setMplsLabelDepth] = useState(0);
  const [srv6SidDepth, setSrv6SidDepth] = useState(0);

  // Tool 4: QoS / DiffServ state
  const [linkSpeedMbps, setLinkSpeedMbps] = useState(10000);
  const [qosClasses, setQosClasses] = useState<QosClassSpec[]>(INITIAL_QOS_CLASSES);
  const [qosOsTarget, setQosOsTarget] = useState<'openbsd_pf' | 'linux_tc' | 'freebsd_ipfw'>('openbsd_pf');

  // Tool 5: DNSSEC / DoT / Anycast state
  const [dnsDomain, setDnsDomain] = useState('edge.zerotrustbsd.eu');
  const [dnsTransport, setDnsTransport] = useState<'dot' | 'doh' | 'doq'>('dot');
  const [simulateDnssecTamper, setSimulateDnssecTamper] = useState(false);
  const [anycastPops, setAnycastPops] = useState<AnycastPop[]>(INITIAL_ANYCAST_POPS);

  const handleCopy = (id: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => {});
    setCopiedId(id);
    window.setTimeout(() => setCopiedId((curr) => (curr === id ? null : curr)), 1800);
  };

  // --- Tool 1 Computations ---
  const parsedCidr = useMemo(() => analyzeIpv4Cidr(cidrInput), [cidrInput]);
  const parsedCompareB = useMemo(() => analyzeIpv4Cidr(compareCidrB), [compareCidrB]);

  const vlsmSubnets = useMemo(() => {
    if (!parsedCidr) return [];
    const target = Math.min(30, Math.max(parsedCidr.prefix + 1, splitTargetPrefix));
    const count = Math.min(16, Math.pow(2, target - parsedCidr.prefix));
    const step = Math.pow(2, 32 - target);
    const list: Array<{ cidr: string; first: string; last: string; hosts: number }> = [];
    for (let i = 0; i < count; i++) {
      const net = (parsedCidr.networkInt + i * step) >>> 0;
      const bcast = (net + step - 1) >>> 0;
      list.push({
        cidr: `${intToIpv4(net)}/${target}`,
        first: intToIpv4((net + 1) >>> 0),
        last: intToIpv4((bcast - 1) >>> 0),
        hosts: Math.max(0, step - 2),
      });
    }
    return list;
  }, [parsedCidr, splitTargetPrefix]);

  const supernetResult = useMemo(() => {
    if (!parsedCidr || !parsedCompareB) return null;
    return computeSummarySupernet(parsedCidr, parsedCompareB);
  }, [parsedCidr, parsedCompareB]);

  const vlsmConfigSnippet = useMemo(() => {
    if (!parsedCidr) return '# Enter a valid IPv4 CIDR (e.g. 10.240.0.0/20)';
    return [
      `# OpenBSD PF Enclave Subnet Table (${intToIpv4(parsedCidr.networkInt)}/${parsedCidr.prefix})`,
      `table <enclave_vlsm> persist { ${vlsmSubnets.slice(0, 8).map((s) => s.cidr).join(', ')} }`,
      ``,
      `# FRRouting / BGP Prefix-List`,
      ...vlsmSubnets
        .slice(0, 6)
        .map((s, idx) => `ip prefix-list ENCLAVE-OUT seq ${(idx + 1) * 10} permit ${s.cidr}`),
    ].join('\n');
  }, [parsedCidr, vlsmSubnets]);

  // --- Tool 2 Computations (SRv6 / SR-MPLS) ---
  const activeSrHops = useMemo(() => srHops.filter((h) => h.enabled), [srHops]);
  const srTotalLatencyMs = useMemo(
    () => activeSrHops.reduce((sum, h) => sum + h.latencyMs, 0),
    [activeSrHops]
  );
  const srhOverheadBytes = useMemo(() => {
    if (srPlane === 'srv6') {
      // Outer IPv6 (40B) + SRH base (8B) + 16B per SID
      return 40 + 8 + activeSrHops.length * 16;
    }
    return activeSrHops.length * 4;
  }, [activeSrHops.length, srPlane]);

  const srConfigSnippet = useMemo(() => {
    if (srPlane === 'srv6') {
      const segs = activeSrHops.map((h) => h.srv6Sid).join(',');
      return [
        `# Linux iproute2 SRv6 Encapsulation (RFC 8986 — H.Encaps.Red)`,
        `ip -6 route replace 10.80.0.0/16 encap seg6 mode encap.red \\`,
        `    segs ${segs || 'fc00:0:d4::dt4'} dev eth0`,
        ``,
        `# FRRouting SRv6 Locator & Policy`,
        `segment-routing`,
        ` srv6`,
        `  locators`,
        `   locator EU-SOVEREIGN`,
        `    prefix fc00:0:a1::/48 block-len 32 node-len 16 func-bits 16`,
      ].join('\n');
    }
    const labels = activeSrHops.map((h) => h.mplsLabel).join('/');
    return [
      `# Linux / FRRouting SR-MPLS Explicit Label Stack`,
      `ip route replace 10.80.0.0/16 encap mpls ${labels || '16001/80010'} via 10.255.0.2 dev eth0`,
      ``,
      `# FRR IS-IS Segment Routing Global Block (SRGB)`,
      `router isis CORE`,
      ` segment-routing on`,
      ` segment-routing global-block 16000 23999`,
      ` segment-routing prefix 198.51.100.1/32 index 1`,
    ].join('\n');
  }, [activeSrHops, srPlane]);

  // --- Tool 3 Computations (MTU / MSS) ---
  const mtuBreakdown = useMemo(() => {
    const outerIpHdr = ipVersion === 'ipv4' ? 20 : 40;
    const vlanBytes = vlanTags * 4;
    const wgBytes = encapWireGuard ? (ipVersion === 'ipv4' ? 60 : 80) : 0;
    const ipsecBytes = encapIpsec ? (ipVersion === 'ipv4' ? 58 : 78) : 0;
    const vxlanBytes = encapVxlan ? (ipVersion === 'ipv4' ? 50 : 70) : 0;
    const greL2tpBytes = encapGreL2tp ? 32 : 0;
    const mplsBytes = mplsLabelDepth * 4;
    const srv6Bytes = srv6SidDepth > 0 ? 40 + 8 + srv6SidDepth * 16 : 0;

    const totalEncapOverhead =
      vlanBytes + wgBytes + ipsecBytes + vxlanBytes + greL2tpBytes + mplsBytes + srv6Bytes;
    const effectiveInnerMtu = Math.max(576, baseMtu - totalEncapOverhead);
    const tcpHdr = 20;
    const innerIpv4Mss = Math.max(536, effectiveInnerMtu - 20 - tcpHdr);
    const innerIpv6Mss = Math.max(1220, effectiveInnerMtu - 40 - tcpHdr);
    const efficiencyPct = Math.max(
      0,
      Math.min(100, ((effectiveInnerMtu - outerIpHdr - tcpHdr) / baseMtu) * 100)
    );

    return {
      vlanBytes,
      wgBytes,
      ipsecBytes,
      vxlanBytes,
      greL2tpBytes,
      mplsBytes,
      srv6Bytes,
      totalEncapOverhead,
      effectiveInnerMtu,
      innerIpv4Mss,
      innerIpv6Mss,
      efficiencyPct,
    };
  }, [
    baseMtu,
    encapGreL2tp,
    encapIpsec,
    encapVxlan,
    encapWireGuard,
    ipVersion,
    mplsLabelDepth,
    srv6SidDepth,
    vlanTags,
  ]);

  const mtuClampSnippet = useMemo(() => {
    const targetMss = ipVersion === 'ipv4' ? mtuBreakdown.innerIpv4Mss : mtuBreakdown.innerIpv6Mss;
    return [
      `# 1. OpenBSD PF TCP MSS Clamping (/etc/pf.conf)`,
      `match on { wg0, vxlan4096 } scrub (no-df random-id max-mss ${targetMss})`,
      ``,
      `# 2. Linux nftables Forward Chain MSS Clamp`,
      `nft add rule inet filter forward tcp flags syn / syn,rst tcp option maxseg size set ${targetMss}`,
      ``,
      `# 3. FreeBSD Interface MTU + WireGuard Alignment`,
      `ifconfig wg0 mtu ${mtuBreakdown.effectiveInnerMtu} up`,
    ].join('\n');
  }, [ipVersion, mtuBreakdown.effectiveInnerMtu, mtuBreakdown.innerIpv4Mss, mtuBreakdown.innerIpv6Mss]);

  // --- Tool 4 Computations (QoS / DiffServ) ---
  const totalQosPct = useMemo(
    () => qosClasses.reduce((acc, c) => acc + c.pct, 0),
    [qosClasses]
  );

  const qosConfigSnippet = useMemo(() => {
    if (qosOsTarget === 'openbsd_pf') {
      return [
        `# OpenBSD PF HFSC / FQ-CoDel Queueing (/etc/pf.conf — ${linkSpeedMbps} Mbps)`,
        `queue root_ce on $ext_if bandwidth ${linkSpeedMbps}M max ${linkSpeedMbps}M qlimit 1024`,
        ...qosClasses.map((q) => {
          const bw = Math.max(1, Math.round((linkSpeedMbps * q.pct) / 100));
          return `  queue q_${q.id} parent root_ce bandwidth ${bw}M max ${linkSpeedMbps}M${q.id === 'be' ? ' default' : ''}`;
        }),
        ``,
        `# Classify by DSCP Codepoint`,
        `match out on $ext_if tos cs6 set queue q_ctrl`,
        `match out on $ext_if tos ef set queue q_ef`,
        `match out on $ext_if tos af41 set queue q_af41`,
      ].join('\n');
    }
    if (qosOsTarget === 'linux_tc') {
      return [
        `# Linux tc CAKE DiffServ4 + ECN (${linkSpeedMbps} Mbps)`,
        `tc qdisc replace dev eth0 root cake bandwidth ${linkSpeedMbps}mbit diffserv4 dual-srchost nat ecn`,
        `# Verify per-tin drops & ECN marks`,
        `tc -s qdisc show dev eth0`,
      ].join('\n');
    }
    return [
      `# FreeBSD ipfw + dummynet Weighted Queues (${linkSpeedMbps} Mbps)`,
      `ipfw pipe 1 config bw ${linkSpeedMbps}Mbit/s queue 128 gred 0.002/10/30/0.1`,
      ...qosClasses.map(
        (q, idx) =>
          `ipfw queue ${(idx + 1) * 10} config pipe 1 weight ${Math.max(1, q.pct)} # ${q.dscp} (${q.pct}%)`
      ),
    ].join('\n');
  }, [linkSpeedMbps, qosClasses, qosOsTarget]);

  // --- Tool 5 Computations (DNSSEC / Anycast) ---
  const activeAnycastPops = useMemo(
    () => anycastPops.filter((p) => p.healthy),
    [anycastPops]
  );
  const bestPop = useMemo(() => {
    if (activeAnycastPops.length === 0) return null;
    return [...activeAnycastPops].sort((a, b) => a.rttMs - b.rttMs)[0];
  }, [activeAnycastPops]);

  const unboundSnippet = useMemo(() => {
    const port = dnsTransport === 'dot' ? 853 : dnsTransport === 'doh' ? 443 : 853;
    return [
      `# OpenBSD / FreeBSD Unbound Sovereign Resolver (/var/unbound/etc/unbound.conf)`,
      `server:`,
      `    interface: 198.51.100.53@${port}   # BGP Anycast /32`,
      `    auto-trust-anchor-file: "/var/unbound/db/root.key"  # Strict DNSSEC`,
      `    qname-minimisation: yes`,
      `    harden-dnssec-stripped: yes`,
      `    tls-service-key: "/etc/ssl/private/${dnsDomain}.key"`,
      `    tls-service-pem: "/etc/ssl/${dnsDomain}.fullchain.pem"`,
      dnsTransport === 'doh'
        ? `    http-endpoint: "/dns-query"`
        : dnsTransport === 'doq'
          ? `    quic-port: 853`
          : `    tls-port: 853`,
      `rpz:`,
      `    name: "ztbsd-threat-sinkhole.rpz"`,
      `    rpz-action-override: nxdomain`,
    ].join('\n');
  }, [dnsDomain, dnsTransport]);

  return (
    <div data-testid="network-engineering-lab-panel" className="space-y-5">
      {/* Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-300">
            <Calculator className="w-4 h-4 shrink-0" />
            <span>SOVEREIGN NETWORK ENGINEERING LAB</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">CIDR/VLSM · SRv6 · MTU/MSS · QoS · DNSSEC Anycast</span>
          </div>
          <h2 className="text-lg font-semibold text-slate-100">
            {isFr
              ? 'Atelier d’Ingénierie Réseau Avancé (CIDR, SRv6, MTU/MSS, QoS & DNSSEC)'
              : 'Advanced Network Engineering Lab (CIDR/VLSM, SRv6, MTU/MSS, QoS & DNSSEC)'}
          </h2>
          <p className="text-xs text-slate-400 leading-relaxed">
            {isFr
              ? 'Outils déterministes de calcul et synthèse de configuration pour réseaux opérateurs et souverains : découpage VLSM/supernet, pile de segments SRv6/SR-MPLS, calcul de surcharge MTU/MSS multi-tunnels, file DiffServ/QoS et résolution DNSSEC Anycast.'
              : 'Deterministic calculation and configuration synthesis tools for carrier and sovereign networks: bitwise CIDR/VLSM/supernet planner, SRv6/SR-MPLS SID stack builder, multi-encapsulation MTU/MSS clamp calculator, DiffServ QoS shaper, and DNSSEC/Anycast diagnostics.'}
          </p>
        </div>
      </div>

      {/* Sub-Tool Selector Bar */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-900 border border-slate-800 rounded-xl w-fit max-w-full">
        {(
          [
            { id: 'cidr_vlsm', labelEn: 'CIDR · VLSM · Supernet', labelFr: 'CIDR · VLSM · Supernet', icon: Calculator },
            { id: 'srv6_sr', labelEn: 'SRv6 & SR-MPLS Path', labelFr: 'Chemin SRv6 & SR-MPLS', icon: Route },
            { id: 'mtu_mss', labelEn: 'MTU / MSS Encap Calc', labelFr: 'Calcul MTU / MSS', icon: Layers },
            { id: 'qos_dscp', labelEn: 'QoS · DiffServ · ECN', labelFr: 'QoS · DiffServ · ECN', icon: Sliders },
            { id: 'dnssec_anycast', labelEn: 'DNSSEC · DoT · Anycast', labelFr: 'DNSSEC · DoT · Anycast', icon: Globe },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          const active = activeTool === tab.id;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTool(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer ${
                active
                  ? 'bg-cyan-950/90 text-cyan-200 border border-cyan-600/70 font-semibold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{isFr ? tab.labelFr : tab.labelEn}</span>
            </button>
          );
        })}
      </div>

      {/* =================================================================== */}
      {/* TOOL 1: CIDR / VLSM / SUPERNET CALCULATOR                           */}
      {/* =================================================================== */}
      {activeTool === 'cidr_vlsm' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'Préfixe IPv4 Primaire (CIDR)' : 'Primary IPv4 CIDR'}
                </label>
                <input
                  type="text"
                  value={cidrInput}
                  onChange={(e) => setCidrInput(e.target.value)}
                  placeholder="10.240.0.0/20"
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none"
                />
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'Découpage VLSM (Préfixe)' : 'VLSM Split Target'}
                </label>
                <select
                  value={splitTargetPrefix}
                  onChange={(e) => setSplitTargetPrefix(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none"
                >
                  {[21, 22, 23, 24, 25, 26, 27, 28, 29, 30].map((p) => (
                    <option key={p} value={p}>
                      /{p} ({Math.max(0, Math.pow(2, 32 - p) - 2)} hosts)
                    </option>
                  ))}
                </select>
              </div>

              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'Comparer / Agréger Avec' : 'Compare / Summarize With'}
                </label>
                <input
                  type="text"
                  value={compareCidrB}
                  onChange={(e) => setCompareCidrB(e.target.value)}
                  placeholder="10.240.16.0/20"
                  className="w-full bg-slate-950 border border-slate-700 focus:border-cyan-400 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none"
                />
              </div>
            </div>

            {parsedCidr ? (
              <>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-[10px] font-mono text-slate-500">NETWORK</div>
                    <div className="text-xs font-mono font-bold text-cyan-300 tabular-nums mt-0.5">
                      {intToIpv4(parsedCidr.networkInt)}/{parsedCidr.prefix}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-[10px] font-mono text-slate-500">BROADCAST</div>
                    <div className="text-xs font-mono font-bold text-slate-200 tabular-nums mt-0.5">
                      {intToIpv4(parsedCidr.broadcastInt)}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-[10px] font-mono text-slate-500">NETMASK / WILDCARD</div>
                    <div className="text-xs font-mono font-bold text-slate-200 tabular-nums mt-0.5">
                      {intToIpv4(parsedCidr.maskInt)}
                    </div>
                    <div className="text-[10px] font-mono text-slate-500 tabular-nums">
                      WC: {intToIpv4(parsedCidr.wildcardInt)}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                    <div className="text-[10px] font-mono text-slate-500">USABLE HOSTS</div>
                    <div className="text-xs font-mono font-bold text-emerald-300 tabular-nums mt-0.5">
                      {parsedCidr.usableHosts.toLocaleString()}
                    </div>
                    <div className="text-[10px] font-mono text-slate-500 truncate">
                      {intToIpv4(parsedCidr.firstHostInt)} – {intToIpv4(parsedCidr.lastHostInt)}
                    </div>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-slate-400">
                    BIN: <span className="text-cyan-300">{intToBinaryIpv4(parsedCidr.networkInt)}</span>
                  </span>
                  <span className="text-emerald-300">{parsedCidr.classification}</span>
                </div>

                {supernetResult && (
                  <div className="p-3 rounded-lg bg-cyan-950/30 border border-cyan-800/60 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                    <span className="text-slate-300">
                      {isFr ? 'Relation & Supernet Agrégé :' : 'Overlap & Summary Supernet:'}{' '}
                      <strong className="text-cyan-200">{supernetResult.summaryCidr}</strong>
                    </span>
                    <span className="text-[11px] text-amber-300 font-bold">
                      {supernetResult.relation}
                    </span>
                  </div>
                )}

                <div className="overflow-x-auto max-h-60 overflow-y-auto">
                  <table className="w-full text-left font-mono text-[11px] border-collapse">
                    <thead>
                      <tr className="border-b border-slate-800 text-slate-400 text-[10px] uppercase">
                        <th className="py-1.5 pr-3">Subnet #{vlsmSubnets.length}</th>
                        <th className="py-1.5 px-2">First Host</th>
                        <th className="py-1.5 px-2">Last Host</th>
                        <th className="py-1.5 pl-2 text-right">Usable</th>
                      </tr>
                    </thead>
                    <tbody className="divide-y divide-slate-800/70">
                      {vlsmSubnets.map((s) => (
                        <tr key={s.cidr} className="hover:bg-slate-800/40">
                          <td className="py-1.5 pr-3 text-cyan-300 font-semibold tabular-nums">{s.cidr}</td>
                          <td className="py-1.5 px-2 text-slate-300 tabular-nums">{s.first}</td>
                          <td className="py-1.5 px-2 text-slate-300 tabular-nums">{s.last}</td>
                          <td className="py-1.5 pl-2 text-right text-emerald-300 tabular-nums">{s.hosts}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                </div>
              </>
            ) : (
              <div className="p-3 rounded-lg bg-rose-950/40 border border-rose-800/60 text-xs font-mono text-rose-200">
                {isFr
                  ? 'CIDR IPv4 invalide. Exemple attendu : 10.240.0.0/20'
                  : 'Invalid IPv4 CIDR format. Expected example: 10.240.0.0/20'}
              </div>
            )}
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  PF Table &amp; FRR Prefix-List Export
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('vlsm', vlsmConfigSnippet)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'vlsm' ? (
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
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-300/95 overflow-x-auto leading-relaxed">
              {vlsmConfigSnippet}
            </pre>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TOOL 2: SRv6 / SR-MPLS SEGMENT ROUTING PATH & SID BUILDER           */}
      {/* =================================================================== */}
      {activeTool === 'srv6_sr' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div>
                <h3 className="text-sm font-semibold text-slate-100">
                  {isFr
                    ? 'Constructeur de Pile SID (SRv6 RFC 8986 / SR-MPLS)'
                    : 'Segment Routing SID Stack & Service-Chain Builder'}
                </h3>
                <p className="text-[11px] text-slate-400 mt-0.5">
                  {isFr
                    ? 'Activez ou désactivez les sauts (Service Chain DPI, TI-LFA Repair) pour recalculer la liste de segments et la surcharge SRH.'
                    : 'Toggle explicit hops (Inline DPI Service Chain, TI-LFA Repair) to synthesize the live SID list and SRH encapsulation overhead.'}
                </p>
              </div>
              <div className="grid grid-cols-2 gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                {(
                  [
                    { id: 'srv6', label: 'SRv6 (IPv6)' },
                    { id: 'sr_mpls', label: 'SR-MPLS' },
                  ] as const
                ).map((mode) => (
                  <button
                    key={mode.id}
                    type="button"
                    onClick={() => setSrPlane(mode.id)}
                    className={`px-2.5 py-1 rounded text-[11px] font-mono cursor-pointer transition-colors ${
                      srPlane === mode.id
                        ? 'bg-cyan-950 text-cyan-200 border border-cyan-600/70 font-semibold'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    {mode.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="grid grid-cols-3 gap-2.5">
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">ACTIVE SEGMENTS</div>
                <div className="text-base font-mono font-bold text-cyan-300 tabular-nums">
                  {activeSrHops.length} SIDs
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">HEADER OVERHEAD</div>
                <div className="text-base font-mono font-bold text-amber-300 tabular-nums">
                  {srhOverheadBytes} B
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">PATH LATENCY</div>
                <div className="text-base font-mono font-bold text-emerald-300 tabular-nums">
                  {srTotalLatencyMs.toFixed(1)} ms
                </div>
              </div>
            </div>

            <div className="space-y-2">
              {srHops.map((hop, idx) => (
                <div
                  key={hop.id}
                  className={`p-3 rounded-lg border flex items-center justify-between gap-3 transition-colors ${
                    hop.enabled
                      ? 'bg-slate-950 border-slate-700'
                      : 'bg-slate-950/40 border-slate-800/70 opacity-60'
                  }`}
                >
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                      <span className="text-slate-500">#{idx + 1}</span>
                      <span className="font-bold text-slate-100">{hop.node}</span>
                      <span className="text-cyan-300">
                        {srPlane === 'srv6' ? hop.srv6Sid : `Label ${hop.mplsLabel}`}
                      </span>
                      <span className="text-[10px] text-emerald-300">{hop.srv6Behavior}</span>
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {isFr ? hop.roleFr : hop.roleEn} · {hop.latencyMs} ms
                    </div>
                  </div>
                  <button
                    type="button"
                    onClick={() =>
                      setSrHops((prev) =>
                        prev.map((item) =>
                          item.id === hop.id ? { ...item, enabled: !item.enabled } : item
                        )
                      )
                    }
                    className={`px-2.5 py-1 rounded text-[11px] font-mono font-semibold border cursor-pointer shrink-0 ${
                      hop.enabled
                        ? 'bg-emerald-950/75 border-emerald-600/70 text-emerald-200'
                        : 'bg-slate-900 border-slate-700 text-slate-400'
                    }`}
                  >
                    {hop.enabled ? 'IN PATH' : 'BYPASS'}
                  </button>
                </div>
              ))}
            </div>
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  {srPlane === 'srv6' ? 'Linux iproute2 + FRR SRv6' : 'Linux + FRR SR-MPLS'}
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('srv6', srConfigSnippet)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'srv6' ? (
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
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200/95 overflow-x-auto leading-relaxed">
              {srConfigSnippet}
            </pre>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TOOL 3: MTU / MSS & MULTI-ENCAPSULATION OVERHEAD CALCULATOR         */}
      {/* =================================================================== */}
      {activeTool === 'mtu_mss' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'MTU Physique Lien' : 'Underlay Link MTU'}
                </label>
                <select
                  value={baseMtu}
                  onChange={(e) => setBaseMtu(Number(e.target.value))}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100"
                >
                  <option value={1500}>1500 B (Standard Ethernet)</option>
                  <option value={1492}>1492 B (PPPoE Fiber)</option>
                  <option value={1600}>1600 B (Baby Jumbo)</option>
                  <option value={9000}>9000 B (DC Jumbo Frame)</option>
                </select>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  Transport IP
                </label>
                <div className="grid grid-cols-2 gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                  {(['ipv4', 'ipv6'] as const).map((v) => (
                    <button
                      key={v}
                      type="button"
                      onClick={() => setIpVersion(v)}
                      className={`py-1 rounded text-[11px] font-mono uppercase cursor-pointer ${
                        ipVersion === v
                          ? 'bg-cyan-950 text-cyan-200 border border-cyan-600/70 font-semibold'
                          : 'text-slate-400 border border-transparent'
                      }`}
                    >
                      {v}
                    </button>
                  ))}
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  802.1Q / QinQ Tags
                </label>
                <div className="grid grid-cols-3 gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                  {([0, 1, 2] as const).map((n) => (
                    <button
                      key={n}
                      type="button"
                      onClick={() => setVlanTags(n)}
                      className={`py-1 rounded text-[11px] font-mono cursor-pointer ${
                        vlanTags === n
                          ? 'bg-cyan-950 text-cyan-200 border border-cyan-600/70 font-semibold'
                          : 'text-slate-400 border border-transparent'
                      }`}
                    >
                      {n === 0 ? 'None' : n === 1 ? '1Q (4B)' : 'QinQ'}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2">
              {[
                { label: 'WireGuard', active: encapWireGuard, toggle: () => setEncapWireGuard((v) => !v), bytes: mtuBreakdown.wgBytes },
                { label: 'IPsec IKEv2', active: encapIpsec, toggle: () => setEncapIpsec((v) => !v), bytes: mtuBreakdown.ipsecBytes },
                { label: 'VXLAN', active: encapVxlan, toggle: () => setEncapVxlan((v) => !v), bytes: mtuBreakdown.vxlanBytes },
                { label: 'GRE / L2TPv3', active: encapGreL2tp, toggle: () => setEncapGreL2tp((v) => !v), bytes: mtuBreakdown.greL2tpBytes },
              ].map((enc) => (
                <button
                  key={enc.label}
                  type="button"
                  onClick={enc.toggle}
                  className={`p-2.5 rounded-lg border text-left font-mono cursor-pointer transition-colors ${
                    enc.active
                      ? 'bg-cyan-950/60 border-cyan-600/70 text-cyan-200'
                      : 'bg-slate-950 border-slate-800 text-slate-400'
                  }`}
                >
                  <div className="text-xs font-bold">{enc.label}</div>
                  <div className="text-[10px] tabular-nums mt-0.5">
                    {enc.active ? `+${enc.bytes} B` : 'OFF'}
                  </div>
                </button>
              ))}
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div className="space-y-1">
                <div className="flex justify-between text-[10px] font-mono text-slate-400">
                  <span>MPLS LABEL STACK DEPTH</span>
                  <span className="text-slate-200 tabular-nums">
                    {mplsLabelDepth} labels ({mtuBreakdown.mplsBytes} B)
                  </span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={6}
                  value={mplsLabelDepth}
                  onChange={(e) => setMplsLabelDepth(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
              </div>
              <div className="space-y-1">
                <div className="flex justify-between text-[10px] font-mono text-slate-400">
                  <span>SRv6 SRH SID DEPTH</span>
                  <span className="text-slate-200 tabular-nums">
                    {srv6SidDepth} SIDs ({mtuBreakdown.srv6Bytes} B)
                  </span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={6}
                  value={srv6SidDepth}
                  onChange={(e) => setSrv6SidDepth(Number(e.target.value))}
                  className="w-full accent-cyan-400 cursor-pointer"
                />
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 pt-1">
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">TOTAL OVERHEAD</div>
                <div className="text-base font-mono font-bold text-amber-300 tabular-nums">
                  {mtuBreakdown.totalEncapOverhead} B
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">EFFECTIVE MTU</div>
                <div className="text-base font-mono font-bold text-cyan-300 tabular-nums">
                  {mtuBreakdown.effectiveInnerMtu} B
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">SAFE TCP MSS</div>
                <div className="text-base font-mono font-bold text-emerald-300 tabular-nums">
                  {ipVersion === 'ipv4' ? mtuBreakdown.innerIpv4Mss : mtuBreakdown.innerIpv6Mss} B
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
                <div className="text-[10px] font-mono text-slate-500">GOODPUT RATIO</div>
                <div className="text-base font-mono font-bold text-slate-100 tabular-nums">
                  {mtuBreakdown.efficiencyPct.toFixed(1)}%
                </div>
              </div>
            </div>
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  PF / nftables / FreeBSD MSS Clamping
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('mtu', mtuClampSnippet)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'mtu' ? (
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
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-300/95 overflow-x-auto leading-relaxed">
              {mtuClampSnippet}
            </pre>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TOOL 4: QoS / DIFFSERV DSCP QUEUEING & SHAPER                       */}
      {/* =================================================================== */}
      {activeTool === 'qos_dscp' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-3">
              <div className="flex flex-wrap items-center gap-3">
                <div>
                  <label className="block text-[10px] font-mono text-slate-400 uppercase">
                    {isFr ? 'Capacité Lien' : 'Interface Bandwidth'}
                  </label>
                  <select
                    value={linkSpeedMbps}
                    onChange={(e) => setLinkSpeedMbps(Number(e.target.value))}
                    className="mt-1 bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1 text-xs font-mono text-slate-100"
                  >
                    <option value={100}>100 Mbps</option>
                    <option value={1000}>1 Gbps (1000 Mbps)</option>
                    <option value={10000}>10 Gbps (10000 Mbps)</option>
                    <option value={100000}>100 Gbps Backbone</option>
                  </select>
                </div>
                <div>
                  <div className="text-[10px] font-mono text-slate-400 uppercase">
                    {isFr ? 'Allocation Totale' : 'Total Allocation'}
                  </div>
                  <div
                    className={`mt-1.5 text-sm font-mono font-bold tabular-nums ${
                      totalQosPct === 100
                        ? 'text-emerald-400'
                        : totalQosPct > 100
                          ? 'text-rose-400'
                          : 'text-amber-300'
                    }`}
                  >
                    {totalQosPct}% {totalQosPct > 100 ? '(OVERBOOKED)' : ''}
                  </div>
                </div>
              </div>

              <div className="grid grid-cols-3 gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                {(
                  [
                    { id: 'openbsd_pf', label: 'OpenBSD PF' },
                    { id: 'linux_tc', label: 'Linux CAKE' },
                    { id: 'freebsd_ipfw', label: 'FreeBSD ipfw' },
                  ] as const
                ).map((os) => (
                  <button
                    key={os.id}
                    type="button"
                    onClick={() => setQosOsTarget(os.id)}
                    className={`px-2 py-1 rounded text-[11px] font-mono cursor-pointer ${
                      qosOsTarget === os.id
                        ? 'bg-cyan-950 text-cyan-200 border border-cyan-600/70 font-semibold'
                        : 'text-slate-400 border border-transparent'
                    }`}
                  >
                    {os.label}
                  </button>
                ))}
              </div>
            </div>

            <div className="space-y-2.5">
              {qosClasses.map((q) => {
                const guaranteedMbps = Math.round((linkSpeedMbps * q.pct) / 100);
                return (
                  <div
                    key={q.id}
                    className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                      <div className="flex items-center gap-2">
                        <span className="px-1.5 py-0.5 rounded bg-cyan-950 border border-cyan-700/70 text-cyan-200 text-[10px] font-bold">
                          {q.dscp} ({q.codepoint})
                        </span>
                        <span className="font-semibold text-slate-100">{q.name}</span>
                      </div>
                      <span className="text-emerald-300 font-bold tabular-nums">
                        {q.pct}% · {guaranteedMbps.toLocaleString()} Mbps
                      </span>
                    </div>
                    <input
                      type="range"
                      min={5}
                      max={60}
                      step={5}
                      value={q.pct}
                      onChange={(e) => {
                        const val = Number(e.target.value);
                        setQosClasses((prev) =>
                          prev.map((item) => (item.id === q.id ? { ...item, pct: val } : item))
                        );
                      }}
                      className="w-full accent-cyan-400 cursor-pointer"
                    />
                    <div className="text-[11px] text-slate-400">
                      {isFr ? q.descFr : q.descEn}
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <Terminal className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  Generated QoS / Shaper Policy
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('qos', qosConfigSnippet)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'qos' ? (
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
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-cyan-200/95 overflow-x-auto leading-relaxed">
              {qosConfigSnippet}
            </pre>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* TOOL 5: DNSSEC / DoT / DoH / DoQ & BGP ANYCAST RESOLVER             */}
      {/* =================================================================== */}
      {activeTool === 'dnssec_anycast' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
          <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-4">
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  {isFr ? 'Zone / FQDN Souverain' : 'Target Zone / FQDN'}
                </label>
                <input
                  type="text"
                  value={dnsDomain}
                  onChange={(e) => setDnsDomain(e.target.value)}
                  className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-1.5 text-xs font-mono text-slate-100"
                />
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  Encrypted Transport
                </label>
                <div className="grid grid-cols-3 gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg">
                  {(['dot', 'doh', 'doq'] as const).map((tr) => (
                    <button
                      key={tr}
                      type="button"
                      onClick={() => setDnsTransport(tr)}
                      className={`py-1 rounded text-[11px] font-mono uppercase cursor-pointer ${
                        dnsTransport === tr
                          ? 'bg-cyan-950 text-cyan-200 border border-cyan-600/70 font-semibold'
                          : 'text-slate-400 border border-transparent'
                      }`}
                    >
                      {tr}
                    </button>
                  ))}
                </div>
              </div>
              <div className="space-y-1">
                <label className="text-[10px] font-mono text-slate-400 uppercase">
                  DNSSEC RRSIG Test
                </label>
                <button
                  type="button"
                  onClick={() => setSimulateDnssecTamper((v) => !v)}
                  className={`w-full py-1.5 rounded-lg border text-xs font-mono font-semibold cursor-pointer ${
                    simulateDnssecTamper
                      ? 'bg-rose-950/75 border-rose-600/80 text-rose-200'
                      : 'bg-emerald-950/60 border-emerald-600/70 text-emerald-200'
                  }`}
                >
                  {simulateDnssecTamper ? 'BOGUS (SERVFAIL)' : 'SECURE (AD=1)'}
                </button>
              </div>
            </div>

            {/* DNSSEC Chain of Trust */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 font-mono text-[11px]">
              <div className="p-3 rounded-lg bg-slate-950 border border-emerald-800/60">
                <div className="text-[10px] text-slate-500">1. ROOT TRUST ANCHOR</div>
                <div className="text-emerald-300 font-bold mt-0.5">. (KSK-20326)</div>
                <div className="text-[10px] text-slate-400 mt-0.5">DS → .eu Verified</div>
              </div>
              <div className="p-3 rounded-lg bg-slate-950 border border-emerald-800/60">
                <div className="text-[10px] text-slate-500">2. TLD DELEGATION</div>
                <div className="text-emerald-300 font-bold mt-0.5">.eu (ECDSAP256SHA256)</div>
                <div className="text-[10px] text-slate-400 mt-0.5">DS Digest SHA-256 OK</div>
              </div>
              <div
                className={`p-3 rounded-lg bg-slate-950 border ${
                  simulateDnssecTamper ? 'border-rose-700/80' : 'border-emerald-800/60'
                }`}
              >
                <div className="text-[10px] text-slate-500">3. AUTHORITATIVE RRSIG</div>
                <div
                  className={`font-bold mt-0.5 truncate ${
                    simulateDnssecTamper ? 'text-rose-400' : 'text-emerald-300'
                  }`}
                >
                  {simulateDnssecTamper ? 'RRSIG MISMATCH → DROP' : `${dnsDomain} VALID`}
                </div>
                <div className="text-[10px] text-slate-400 mt-0.5">
                  DANE TLSA + CAA Enforced
                </div>
              </div>
            </div>

            {/* BGP Anycast PoP Health Matrix */}
            <div className="space-y-2">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-slate-300 font-semibold flex items-center gap-1.5">
                  <Activity className="w-3.5 h-3.5 text-cyan-400" />
                  <span>
                    {isFr
                      ? 'Points de Présence BGP Anycast (198.51.100.53/32)'
                      : 'BGP Anycast Edge PoPs (198.51.100.53/32)'}
                  </span>
                </span>
                <span className="text-emerald-300 text-[11px]">
                  {bestPop
                    ? `${isFr ? 'Route active' : 'Active PoP'}: ${bestPop.city} (${bestPop.rttMs}ms)`
                    : 'ALL POPS WITHDRAWN'}
                </span>
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                {anycastPops.map((pop) => (
                  <div
                    key={pop.id}
                    className={`p-3 rounded-lg border flex items-center justify-between gap-2 font-mono text-xs ${
                      pop.healthy
                        ? 'bg-slate-950 border-slate-800'
                        : 'bg-rose-950/25 border-rose-800/70'
                    }`}
                  >
                    <div>
                      <div className="font-bold text-slate-100">{pop.city}</div>
                      <div className="text-[10px] text-slate-400 tabular-nums mt-0.5">
                        RTT {pop.rttMs}ms · {pop.qps.toLocaleString()} qps · {pop.asn}
                      </div>
                    </div>
                    <button
                      type="button"
                      onClick={() =>
                        setAnycastPops((prev) =>
                          prev.map((p) =>
                            p.id === pop.id ? { ...p, healthy: !p.healthy } : p
                          )
                        )
                      }
                      className={`px-2 py-1 rounded text-[10px] font-bold border cursor-pointer ${
                        pop.healthy
                          ? 'bg-emerald-950/75 border-emerald-600/70 text-emerald-200'
                          : 'bg-rose-950/75 border-rose-600/70 text-rose-200'
                      }`}
                    >
                      {pop.healthy ? 'BGP ANNOUNCE' : 'WITHDRAWN'}
                    </button>
                  </div>
                ))}
              </div>
            </div>
          </div>

          <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                <ShieldCheck className="w-4 h-4 text-cyan-400" />
                <h3 className="text-xs font-mono font-bold text-slate-100">
                  Unbound DNSSEC + {dnsTransport.toUpperCase()} + RPZ
                </h3>
              </div>
              <button
                type="button"
                onClick={() => handleCopy('dns', unboundSnippet)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer"
              >
                {copiedId === 'dns' ? (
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
            <pre className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-emerald-300/95 overflow-x-auto leading-relaxed">
              {unboundSnippet}
            </pre>
            <div className="text-[11px] font-mono text-slate-400 bg-slate-950/70 border border-slate-800 rounded-lg px-3 py-2 flex items-center gap-2">
              <Zap className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span className="truncate">
                $ kdig{' '}
                {dnsTransport === 'dot'
                  ? '+tls'
                  : dnsTransport === 'doh'
                    ? '+https'
                    : dnsTransport === 'doq'
                      ? '+quic'
                      : '+notcp'}{' '}
                +dnssec @198.51.100.53 {dnsDomain} AAAA
              </span>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
