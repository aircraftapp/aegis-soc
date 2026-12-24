import React, { useMemo, useState } from 'react';
import {
  BookOpen,
  Download,
  FileSpreadsheet,
  Search,
  ShieldCheck,
} from 'lucide-react';

type StandardBody = 'ALL' | 'IETF_RFC' | 'IEEE_802';
type StandardPlane =
  | 'ALL'
  | 'OVERLAY_DATA'
  | 'CONTROL_ROUTING'
  | 'SECURITY_PQC'
  | 'L1_L2_FABRIC';

interface NetworkStandardEntry {
  id: string;
  body: 'IETF_RFC' | 'IEEE_802';
  code: string;
  title: string;
  plane: Exclude<StandardPlane, 'ALL'>;
  planeLabel: string;
  layerOrPort: string;
  keyMechanism: string;
  aegisCoreRole: string;
  securityControl: string;
}

const NETWORK_STANDARDS_CATALOG: NetworkStandardEntry[] = [
  // Overlay Data Plane & Encapsulation (IETF RFCs)
  {
    id: 'rfc-7348',
    body: 'IETF_RFC',
    code: 'RFC 7348',
    title: 'VXLAN — Virtual eXtensible Local Area Network',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'UDP 4789 · 8B Fixed',
    keyMechanism: '24-bit VNI (16.7M segments), I-flag=1, MAC-in-UDP L2 overlay over L3 ECMP fabric',
    aegisCoreRole: 'Primary physical spine-leaf ToR hardware ASIC multi-tenant encapsulation',
    securityControl: 'Block UDP/4789 on tenant access ports; validate I-flag=1; wrap underlay in IPsec/PQC',
  },
  {
    id: 'rfc-8926',
    body: 'IETF_RFC',
    code: 'RFC 8926',
    title: 'GENEVE — Generic Network Virtualization Encapsulation',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'UDP 6081 · 8B + 0–252B TLVs',
    keyMechanism: 'Ver, 6-bit Opt Len, O (OAM) & C (Critical) flags, 16-bit EtherType, 24-bit VNI, variable 4B-aligned TLVs',
    aegisCoreRole: 'VMware NSX-T 4.2, Cilium eBPF, OVN-Kubernetes & inline ZTNA/NGFW service chaining',
    securityControl: 'Fail-closed drop on unrecognized C=1 TLVs; trap O=1 OAM frames; block tenant UDP/6081',
  },
  {
    id: 'rfc-8927',
    body: 'IETF_RFC',
    code: 'RFC 8927',
    title: 'Geneve Applicability & Security Considerations',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'NVE / Transit Guidance',
    keyMechanism: 'Defines NVE parser budgets, transit device TLV inspection boundaries, and fragmentation trade-offs',
    aegisCoreRole: 'Guides SmartNIC/DPU TLV parser caps (64B–252B) and GWLB zero-NAT inspection pools',
    securityControl: 'Prevent TLV option-exhaustion DoS and enforce underlay tunnel authentication',
  },
  {
    id: 'rfc-7637',
    body: 'IETF_RFC',
    code: 'RFC 7637',
    title: 'NVGRE — Network Virtualization Using Generic Routing Encapsulation',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'IP Proto 47 (GRE)',
    keyMechanism: '24-bit Tenant Network Identifier (TNI/VSID) embedded inside GRE Key field',
    aegisCoreRole: 'Legacy Microsoft/Hyper-V overlay migration benchmarking against VXLAN/GENEVE',
    securityControl: 'Lacks native UDP source-port ECMP entropy; prefer VXLAN/GENEVE on Clos fabrics',
  },
  {
    id: 'rfc-8300',
    body: 'IETF_RFC',
    code: 'RFC 8300',
    title: 'NSH — Network Service Header (Service Function Chaining)',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'EtherType 0x894F / VXLAN-GPE',
    keyMechanism: 'Service Path ID (SPI), Service Index (SI), and Context Headers for ordered IDS/FW chaining',
    aegisCoreRole: 'Carrier NFV / 5G Gi-LAN security service chaining alongside GENEVE TLV pipelines',
    securityControl: 'Cryptographically authenticate SPI/SI hops to prevent service-chain bypass',
  },
  {
    id: 'rfc-8986',
    body: 'IETF_RFC',
    code: 'RFC 8986',
    title: 'SRv6 Network Programming (Segment Routing over IPv6)',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'IPv6 SRH (Next Hdr 43)',
    keyMechanism: '128-bit Locator:Function:Arguments SIDs encoding VPN isolation and TI-LFA traffic engineering',
    aegisCoreRole: 'Carrier backbone & inter-DC underlay steering beneath multi-tenant VXLAN/GENEVE fabrics',
    securityControl: 'Drop external packets destined to internal SRv6 SID blocks at AS border (RFC 8754)',
  },
  {
    id: 'rfc-6935-6936',
    body: 'IETF_RFC',
    code: 'RFC 6935 / 6936',
    title: 'IPv6 UDP Zero-Checksum Applicability for Tunneling',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'IPv6 + UDP 4789 / 6081',
    keyMechanism: 'Specifies strict conditions under which VXLAN/GENEVE over IPv6 may omit outer UDP checksums',
    aegisCoreRole: 'Dual-stack IPv6 underlay verification for high-throughput NIC hardware offload',
    securityControl: 'Require inner L4 checksums and controlled underlay domains before enabling IPv6 zero-checksum',
  },
  {
    id: 'rfc-8200-8201',
    body: 'IETF_RFC',
    code: 'RFC 8200 / 8201',
    title: 'IPv6 Specification & Path MTU Discovery (PMTUD)',
    plane: 'OVERLAY_DATA',
    planeLabel: 'Overlay Data Plane',
    layerOrPort: 'L3 IPv6 · ICMPv6 PTB',
    keyMechanism: 'Forbids in-flight router fragmentation in IPv6; mandates PMTUD & jumbo MTU budgeting (9000B)',
    aegisCoreRole: 'Prevents silent blackholing when stacking PQC + GENEVE TLVs (+82B to +334B overhead)',
    securityControl: 'Allow rate-limited ICMPv6 Packet Too Big (Type 2) on VTEP underlays; enforce TCP MSS clamping',
  },

  // Control Plane & Routing Fabric (IETF RFCs)
  {
    id: 'rfc-7432',
    body: 'IETF_RFC',
    code: 'RFC 7432',
    title: 'BGP MPLS-Based Ethernet VPN (EVPN)',
    plane: 'CONTROL_ROUTING',
    planeLabel: 'Control Plane & Routing',
    layerOrPort: 'MP-BGP TCP 179 · AFI 25 / SAFI 70',
    keyMechanism: 'Route Types 1–4 (Ethernet Auto-Discovery, MAC/IP, Inclusive Multicast, Ethernet Segment)',
    aegisCoreRole: 'Deterministic control plane replacing VXLAN flood-and-learn across multi-DC fabrics',
    securityControl: 'Suppresses ARP storms, blocks rogue MAC mobility spoofing, enforces per-VRF Route Targets',
  },
  {
    id: 'rfc-8365',
    body: 'IETF_RFC',
    code: 'RFC 8365',
    title: 'Network Virtualization Overlay (NVO) Using EVPN',
    plane: 'CONTROL_ROUTING',
    planeLabel: 'Control Plane & Routing',
    layerOrPort: 'BGP EVPN → VXLAN / GENEVE',
    keyMechanism: 'Binds BGP Encapsulation Extended Community (RFC 9012) to VXLAN (8) and GENEVE (19) data planes',
    aegisCoreRole: 'Unifies physical VXLAN leaf switches with cloud GENEVE hypervisors in one control plane',
    securityControl: 'Authenticates VTEP peering with TCP-AO (RFC 5925) and filters unauthorized VNI exports',
  },
  {
    id: 'rfc-9135-9136',
    body: 'IETF_RFC',
    code: 'RFC 9135 / 9136',
    title: 'EVPN Integrated Routing & Bridging (IRB) & Type-5 IP Prefix Routes',
    plane: 'CONTROL_ROUTING',
    planeLabel: 'Control Plane & Routing',
    layerOrPort: 'L3-VNI · EVPN Type-5',
    keyMechanism: 'Distributed Anycast Gateways and symmetric IRB inter-subnet routing across isolated tenant VRFs',
    aegisCoreRole: 'Multi-VRF Banking / Healthcare / OT tenant separation with firewall hairpinning at Border Leaf',
    securityControl: 'Default-deny inter-VRF route leaking; enforce NGFW inspection on every VRF boundary',
  },
  {
    id: 'rfc-5880-8971',
    body: 'IETF_RFC',
    code: 'RFC 5880 / 8971',
    title: 'BFD & Bidirectional Forwarding Detection for VXLAN',
    plane: 'CONTROL_ROUTING',
    planeLabel: 'Control Plane & Routing',
    layerOrPort: 'UDP 3784 / 4784 inside VXLAN',
    keyMechanism: 'Sub-50ms VTEP-to-VTEP liveness probing over management VNI to trigger rapid ECMP/EVPN reconvergence',
    aegisCoreRole: 'Detects silent dark-fiber or leaf VTEP blackholes within milliseconds across Paris–Frankfurt DCI',
    securityControl: 'Authenticate BFD sessions and bound probe rate to prevent CPU control-plane exhaustion',
  },
  {
    id: 'rfc-6811-8205',
    body: 'IETF_RFC',
    code: 'RFC 6811 / 8205 / 5082',
    title: 'RPKI Route Origin Validation, BGPsec & GTSM (TTL=255)',
    plane: 'CONTROL_ROUTING',
    planeLabel: 'Control Plane & Routing',
    layerOrPort: 'eBGP Inter-AS / DCI',
    keyMechanism: 'Cryptographic ROA prefix validation, AS-path signatures, and TTL=255 peer hop enforcement',
    aegisCoreRole: 'Protects inter-DC VTEP underlay prefixes and Border Leaf peering from BGP hijacks',
    securityControl: 'Drop RPKI-Invalid prefixes automatically and reject eBGP packets with TTL < 255',
  },
  {
    id: 'rfc-7938',
    body: 'IETF_RFC',
    code: 'RFC 7938',
    title: 'Use of BGP for Routing in Large-Scale Data Centers',
    plane: 'CONTROL_ROUTING',
    planeLabel: 'Control Plane & Routing',
    layerOrPort: 'Clos Spine-Leaf eBGP',
    keyMechanism: 'Private 4-byte ASN per ToR leaf, multi-path ECMP underlay, and deterministic blast-radius isolation',
    aegisCoreRole: 'Underlay routing architecture supporting 4-way/8-way ECMP for VXLAN/GENEVE flows',
    securityControl: 'Strict prefix-list limits per leaf ASN and uRPF Strict Mode on every spine link',
  },

  // Underlay Encryption, Zero Trust & PQC (IETF RFCs)
  {
    id: 'rfc-4303-7296',
    body: 'IETF_RFC',
    code: 'RFC 4303 / 7296',
    title: 'IPsec ESP & IKEv2 Underlay Tunnel Encryption',
    plane: 'SECURITY_PQC',
    planeLabel: 'Encryption & PQC',
    layerOrPort: 'ESP Proto 50 · UDP 500/4500',
    keyMechanism: 'AEAD AES-256-GCM confidentiality, anti-replay sequence windows, and mutual X.509 authentication',
    aegisCoreRole: 'Encrypts cleartext VXLAN/GENEVE overlay frames across WAN, multi-cloud, and subsea links',
    securityControl: 'Mandatory for SecNumCloud, DORA, and HDS since VXLAN/GENEVE provide zero native encryption',
  },
  {
    id: 'rfc-9370',
    body: 'IETF_RFC',
    code: 'RFC 9370',
    title: 'Multiple Key Exchanges in IKEv2 (Hybrid Post-Quantum)',
    plane: 'SECURITY_PQC',
    planeLabel: 'Encryption & PQC',
    layerOrPort: 'IKEv2 + ML-KEM-1024 (FIPS 203)',
    keyMechanism: 'Combines classical ECDH with NIST ML-KEM-768/1024 key encapsulation to defeat HNDL attacks',
    aegisCoreRole: 'QuantumGate PQC underlay mesh protecting inter-region VXLAN/GENEVE DCI tunnels',
    securityControl: 'Fail-closed kill-switch blocks tunnel bring-up if classical downgrade is detected',
  },
  {
    id: 'rfc-8446',
    body: 'IETF_RFC',
    code: 'RFC 8446',
    title: 'TLS 1.3 — Control-Plane & SDN mTLS Transport',
    plane: 'SECURITY_PQC',
    planeLabel: 'Encryption & PQC',
    layerOrPort: 'TCP 443 / 6641 / 6642',
    keyMechanism: '1-RTT forward-secret encrypted handshake with mandatory mutual certificate authentication',
    aegisCoreRole: 'Secures OVN Northbound/Southbound DB, NSX Manager Policy API, and Cilium Hubble telemetry',
    securityControl: 'Pin HSM-backed CA roots (Open-Source HSM (Nitrokey NetHSM / CrypTech) 7) and rotate SPIFFE SVIDs every 60 minutes',
  },

  // IEEE 802 Layer-1 / Layer-2 & Data Center Bridging Standards
  {
    id: 'ieee-8021q',
    body: 'IEEE_802',
    code: 'IEEE 802.1Q',
    title: 'Bridges and Bridged Networks (VLAN Tagging)',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'EtherType 0x8100 · 4B Tag',
    keyMechanism: '12-bit VID (4,094 max VLANs), 3-bit PCP QoS priority, and 1-bit Drop Eligible Indicator',
    aegisCoreRole: 'Local access-port tenant demarcation mapped into 24-bit VXLAN/GENEVE VNIs at Leaf VTEPs',
    securityControl: 'Enforce VTEP VLAN-to-VNI binding validation and strip untrusted inner 802.1Q tags (RFC 7348 §6.1)',
  },
  {
    id: 'ieee-8021ad',
    body: 'IEEE_802',
    code: 'IEEE 802.1ad',
    title: 'Provider Bridges (QinQ Double VLAN Tagging)',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'S-TAG 0x88A8 + C-TAG 0x8100',
    keyMechanism: 'Stacks Service Provider outer VLAN over Customer inner VLAN for carrier Ethernet handoffs',
    aegisCoreRole: 'Enterprise & telecom demarcation before entering VXLAN/EVPN border leaf fabric',
    securityControl: 'Guard against VLAN double-tagging hopping by explicitly terminating S-TAG at border leaf',
  },
  {
    id: 'ieee-8021ae',
    body: 'IEEE_802',
    code: 'IEEE 802.1AE',
    title: 'MACsec — Media Access Control Security (256-Bit GCM-XPN)',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'EtherType 0x88E5 · +32B Overhead',
    keyMechanism: 'Wire-speed hop-by-hop L2 AES-256-GCM encryption & integrity with Extended Packet Numbering',
    aegisCoreRole: 'Encrypts every spine-leaf and DWDM Dark Fiber physical link carrying VXLAN/GENEVE traffic',
    securityControl: 'Neutralizes passive optical fiber taps on inter-DC leased dark fiber with zero latency jitter',
  },
  {
    id: 'ieee-8021x',
    body: 'IEEE_802',
    code: 'IEEE 802.1X',
    title: 'Port-Based Network Access Control & MKA (MACsec Key Agreement)',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'EAPOL 0x888E · MKA',
    keyMechanism: 'Mutual cryptographic port authentication and automated SAK key rotation for IEEE 802.1AE MACsec',
    aegisCoreRole: 'Prevents rogue switch or physical tap insertion on ToR spine-leaf and DCI ports',
    securityControl: 'Zero-trust physical port admission paired with QKD-injected PSK entropy where available',
  },
  {
    id: 'ieee-8021ax',
    body: 'IEEE_802',
    code: 'IEEE 802.1AX',
    title: 'Link Aggregation Control Protocol (LACP / EVPN ESI-LAG)',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'Slow Protocols 0x8809',
    keyMechanism: 'Active-active multi-link bundling across dual Leaf VTEPs (EVPN All-Active Multi-Homing)',
    aegisCoreRole: 'Eliminates single-leaf failure for bare-metal hypervisors, NGFW clusters, and HSM appliances',
    securityControl: 'Pair with EVPN Split-Horizon filtering (Type-1/Type-4) to prevent BUM packet loops',
  },
  {
    id: 'ieee-8021qbb-qaz',
    body: 'IEEE_802',
    code: 'IEEE 802.1Qbb / Qaz',
    title: 'Data Center Bridging — PFC & Enhanced Transmission Selection',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'L2 Lossless CoS / ECN',
    keyMechanism: 'Per-priority pause frames (PFC) and bandwidth guarantees for lossless RDMA / RoCEv2 & storage',
    aegisCoreRole: 'Protects Ceph/NVMe-oF storage and AI GPU cluster VXLAN overlays from congestion tail-drops',
    securityControl: 'Enable PFC Watchdog timers on ToR switches to stop malicious pause-frame deadlock storms',
  },
  {
    id: 'ieee-8021ab',
    body: 'IEEE_802',
    code: 'IEEE 802.1AB',
    title: 'LLDP — Link Layer Discovery Protocol',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'EtherType 0x88CC',
    keyMechanism: 'Advertises chassis ID, port ID, and management capabilities between adjacent fabric switches',
    aegisCoreRole: 'Drives automated BGP Unnumbered underlay peering and live topology drift verification',
    securityControl: 'Disable LLDP TX on untrusted tenant/DMZ ports to block infrastructure fingerprinting',
  },
  {
    id: 'ieee-8023bs-df',
    body: 'IEEE_802',
    code: 'IEEE 802.3bs / ck / df',
    title: '200GbE / 400GbE / 800GbE High-Speed Ethernet PHY',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'Layer 1 · PAM4 / RS-FEC',
    keyMechanism: 'High-density 100G-per-lane optical/copper physical transceivers with Forward Error Correction',
    aegisCoreRole: 'Physical spine-leaf fabric and ZR/ZR+ coherent optics carrying multi-tenant VXLAN/GENEVE',
    securityControl: 'Monitor optical DOM Rx/Tx power & FEC bit-error spikes for early fiber-tap intrusion detection',
  },
  {
    id: 'ieee-1588v2',
    body: 'IEEE_802',
    code: 'IEEE 1588v2 (PTP)',
    title: 'Precision Time Protocol (Sub-Microsecond Fabric Sync)',
    plane: 'L1_L2_FABRIC',
    planeLabel: 'IEEE 802 L1/L2 Fabric',
    layerOrPort: 'UDP 319/320 · EtherType 0x88F7',
    keyMechanism: 'Hardware-timestamped grandmaster clock synchronization across switches, VTEPs, and telecom nodes',
    aegisCoreRole: 'Anchors GENEVE INT telemetry timestamps, forensic PCAP ordering, and 5G O-RAN fronthaul',
    securityControl: 'Enable IEEE 1588-2019 Prong A TLV authentication to stop GNSS/PTP clock-spoofing attacks',
  },
];

export const OverlayRfcIeeeStandardsMatrix: React.FC = () => {
  const [bodyFilter, setBodyFilter] = useState<StandardBody>('ALL');
  const [planeFilter, setPlaneFilter] = useState<StandardPlane>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  const filteredStandards = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return NETWORK_STANDARDS_CATALOG.filter((item) => {
      if (bodyFilter !== 'ALL' && item.body !== bodyFilter) return false;
      if (planeFilter !== 'ALL' && item.plane !== planeFilter) return false;
      if (!q) return true;
      return (
        item.code.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.keyMechanism.toLowerCase().includes(q) ||
        item.aegisCoreRole.toLowerCase().includes(q) ||
        item.securityControl.toLowerCase().includes(q)
      );
    });
  }, [bodyFilter, planeFilter, searchQuery]);

  const counts = useMemo(() => {
    const rfcCount = NETWORK_STANDARDS_CATALOG.filter((s) => s.body === 'IETF_RFC').length;
    const ieeeCount = NETWORK_STANDARDS_CATALOG.filter((s) => s.body === 'IEEE_802').length;
    return { total: NETWORK_STANDARDS_CATALOG.length, rfcCount, ieeeCount };
  }, []);

  const handleExportCsv = () => {
    const escapeCsv = (val: string) => {
      const safe = /^[=+\-@\t\r]/.test(val) ? `'${val}` : val;
      return `"${safe.replace(/"/g, '""')}"`;
    };
    const headers = [
      'Standards Body',
      'Specification Code',
      'Title',
      'Architecture Plane',
      'Layer / Port / Overhead',
      'Key Protocol Mechanism',
      'AegisCore Multi-Tenant Role',
      'SOC Security Control',
    ];
    const rows = filteredStandards.map((s) =>
      [
        s.body === 'IETF_RFC' ? 'IETF RFC' : 'IEEE 802 / 1588',
        s.code,
        s.title,
        s.planeLabel,
        s.layerOrPort,
        s.keyMechanism,
        s.aegisCoreRole,
        s.securityControl,
      ]
        .map(escapeCsv)
        .join(',')
    );
    const csv = '\uFEFF' + [headers.map(escapeCsv).join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_rfc_ieee_overlay_standards_${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportNotice(`Exported ${filteredStandards.length} standards`);
    setTimeout(() => setExportNotice(null), 3000);
  };

  return (
    <section
      aria-label="IETF RFC and IEEE Standards Reference Matrix"
      className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <BookOpen className="w-4 h-4 shrink-0" />
            <span>
              Normative Standards Library · {counts.rfcCount} IETF RFC Specifications · {counts.ieeeCount} IEEE 802 / 1588 Standards
            </span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100">
            IETF RFC &amp; IEEE Multi-Tenant Overlay, Fabric &amp; Security Standards Matrix
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Authoritative reference across overlay encapsulation (<strong className="text-slate-200">RFC 7348, 8926, 8927, 7637, 8300, 8986</strong>), EVPN/BGP control planes (<strong className="text-slate-200">RFC 7432, 8365, 9135/9136, 8971, 6811</strong>), underlay encryption &amp; PQC (<strong className="text-slate-200">RFC 4303/7296, 9370, 8446</strong>), and Layer-1/2 fabric standards (<strong className="text-slate-200">IEEE 802.1Q, 802.1ad, 802.1AE MACsec, 802.1X, 802.1AX, 802.1Qbb/Qaz, 802.3bs/df, 1588v2</strong>).
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportCsv}
          className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 text-emerald-300 text-xs font-mono font-semibold whitespace-nowrap shrink-0 transition-colors cursor-pointer"
        >
          <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span>{exportNotice ? exportNotice : `Export Standards CSV (${filteredStandards.length})`}</span>
        </button>
      </div>

      {/* Filter & Search Toolbar */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-0.5 rounded-lg bg-slate-900 border border-slate-800">
            {(
              [
                { id: 'ALL', label: `All (${counts.total})` },
                { id: 'IETF_RFC', label: `IETF RFCs (${counts.rfcCount})` },
                { id: 'IEEE_802', label: `IEEE Standards (${counts.ieeeCount})` },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setBodyFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  bodyFilter === opt.id
                    ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-800/80'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter standards by architectural plane"
            value={planeFilter}
            onChange={(e) => setPlaneFilter(e.target.value as StandardPlane)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="ALL">All Architectural Planes</option>
            <option value="OVERLAY_DATA">Overlay Data Plane (VXLAN · GENEVE · SRv6 · NSH)</option>
            <option value="CONTROL_ROUTING">Control Plane &amp; Routing (EVPN · BGP · BFD · RPKI)</option>
            <option value="SECURITY_PQC">Underlay Encryption &amp; PQC (IPsec · IKEv2 · TLS 1.3)</option>
            <option value="L1_L2_FABRIC">IEEE 802 L1/L2 Fabric (802.1Q · MACsec · LACP · DCB · PTP)</option>
          </select>
        </div>

        <div className="relative min-w-[240px]">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search RFC, IEEE, MACsec, EVPN..."
            aria-label="Search IETF RFC and IEEE standards"
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Standards Table */}
      <div className="overflow-x-auto rounded-xl bg-slate-950 border border-slate-800">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 font-mono text-[10px] text-slate-500">
              <th className="py-2.5 px-3">Standard</th>
              <th className="py-2.5 px-3">Specification &amp; Protocol Mechanism</th>
              <th className="py-2.5 px-3">Layer / Port</th>
              <th className="py-2.5 px-3">AegisCore Role &amp; SOC Enforcement Control</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {filteredStandards.map((item) => (
              <tr key={item.id} className="hover:bg-slate-900/50 transition-colors align-top">
                <td className="py-3 px-3 whitespace-nowrap font-mono">
                  <div
                    className={`font-bold ${
                      item.body === 'IETF_RFC' ? 'text-cyan-300' : 'text-emerald-300'
                    }`}
                  >
                    {item.code}
                  </div>
                  <div className="text-[10px] text-slate-500 mt-0.5">{item.planeLabel}</div>
                </td>
                <td className="py-3 px-3 max-w-md space-y-1">
                  <div className="font-semibold text-slate-100">{item.title}</div>
                  <div className="text-[11px] text-slate-400 leading-relaxed">
                    {item.keyMechanism}
                  </div>
                </td>
                <td className="py-3 px-3 font-mono text-[11px] text-purple-300 whitespace-nowrap tabular-nums">
                  {item.layerOrPort}
                </td>
                <td className="py-3 px-3 max-w-md space-y-1">
                  <div className="text-[11px] text-slate-300 leading-relaxed">
                    {item.aegisCoreRole}
                  </div>
                  <div className="text-[11px] text-emerald-300/90 flex items-start gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                    <span>{item.securityControl}</span>
                  </div>
                </td>
              </tr>
            ))}
            {filteredStandards.length === 0 && (
              <tr>
                <td colSpan={4} className="py-8 text-center text-xs font-mono text-slate-500">
                  No RFC or IEEE standards match &ldquo;{searchQuery}&rdquo;. Clear filters to inspect all {counts.total} specifications.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>

      {/* Documentation Cross-Reference Line */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
        <span>
          Documentation synced with <strong className="text-slate-200">docs/OVERLAY_RFC_IEEE_STANDARDS_GUIDE.md</strong> &amp; <strong className="text-slate-200">README.md</strong>
        </span>
        <span className="inline-flex items-center gap-1 text-cyan-400">
          <Download className="w-3 h-3 shrink-0" />
          <span>CSV export includes formula-safe SOC control mapping</span>
        </span>
      </div>
    </section>
  );
};
