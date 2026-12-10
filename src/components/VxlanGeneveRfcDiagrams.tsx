import React, { useMemo, useRef, useState } from 'react';
import {
  Binary,
  CheckCircle2,
  Cpu,
  Download,
  Layers,
  Lock,
  Network,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';

type ProtocolViewMode = 'COMPARE' | 'VXLAN' | 'GENEVE';
type GraphicTab = 'BIT_HEADERS' | 'WIRE_STACK' | 'VTEP_DATAPATH';
type UnderlayIpVersion = 'IPv4' | 'IPv6';
type GenevePayloadProto = '0x6558' | '0x0800' | '0x86DD' | '0x8847';
type VxlanBumMode = 'EVPN_RFC8365' | 'HER_UNICAST' | 'MULTICAST_RFC7348';

interface VxlanFrameLayerRow {
  id: string;
  layer: string;
  offsetRange: string;
  bytesLabel: string;
  specRef: string;
  wireHex: string;
  detail: string;
  tone: 'cyan' | 'emerald' | 'slate' | 'amber';
}

const VXLAN_BUM_MODES: Record<
  VxlanBumMode,
  {
    id: VxlanBumMode;
    shortLabel: string;
    title: string;
    spec: string;
    underlayReq: string;
    arpStormRisk: string;
    scaleProfile: string;
    socVerdict: string;
    mechanics: string;
  }
> = {
  EVPN_RFC8365: {
    id: 'EVPN_RFC8365',
    shortLabel: 'BGP EVPN (RFC 8365)',
    title: 'MP-BGP EVPN Control Plane with Local ARP/ND Suppression',
    spec: 'RFC 7432 · RFC 8365 · RFC 9135/9136',
    underlayReq: 'Pure L3 ECMP IP Underlay (No PIM Multicast required)',
    arpStormRisk: 'Minimal (Local VTEP Proxy-ARP replies suppress flooding)',
    scaleProfile: 'Deterministic >100k MAC/IP endpoints · Sub-second MAC mobility',
    socVerdict: 'Recommended Sovereign Standard — blocks rogue MAC spoofing & silent VTEP injection',
    mechanics:
      'VTEPs exchange MAC/IP bindings via EVPN Route Type-2 and inter-VRF prefixes via Type-5 over authenticated MP-BGP. Unknown unicast flooding is disabled and BUM replication lists are constructed via Type-3 IMET routes.',
  },
  HER_UNICAST: {
    id: 'HER_UNICAST',
    shortLabel: 'Head-End Replication (HER)',
    title: 'Ingress Unicast Head-End Replication (Multicast-Free Underlay)',
    spec: 'RFC 7348 + RFC 8365 Type-3 IMET / Static Flood List',
    underlayReq: 'Standard L3 Unicast IP Underlay (Cloud / WAN Friendly)',
    arpStormRisk: 'Moderate (Ingress VTEP serializes N unicast copies per BUM frame)',
    scaleProfile: 'Medium (Optimal up to ~64–128 VTEPs per L2 VNI)',
    socVerdict: 'Acceptable for Cloud / DCI bridges when paired with strict VTEP peer allowlists',
    mechanics:
      'For every broadcast or unknown-unicast frame, the ingress VTEP clones the encapsulated VXLAN packet into individual unicast UDP/4789 flows addressed to each remote VTEP participating in the VNI.',
  },
  MULTICAST_RFC7348: {
    id: 'MULTICAST_RFC7348',
    shortLabel: 'IP Multicast (RFC 7348 §4.2)',
    title: 'Classic Data-Plane Flood-and-Learn via Underlay PIM-SM Multicast',
    spec: 'IETF RFC 7348 §4.1–§4.2 · IGMPv2/v3 · PIM-SM',
    underlayReq: 'Full Spine-Leaf PIM-SM / BiDir-PIM & Rendezvous Points',
    arpStormRisk: 'High (Broadcast storms & MAC-move thrashing propagate across VNI)',
    scaleProfile: 'Legacy (Limited by underlay multicast state & RP convergence)',
    socVerdict: 'Legacy Only — disable data-plane flood-and-learn on regulated PCI / SecNumCloud fabrics',
    mechanics:
      'Each VNI maps to an underlay IP multicast group (e.g., 239.1.10.10). VTEPs join the group via IGMP and learn remote inner-MAC → outer-VTEP mappings dynamically from decapsulated source headers.',
  },
};

interface RfcFieldSpec {
  id: string;
  protocol: 'VXLAN' | 'GENEVE' | 'SHARED';
  name: string;
  shortLabel: string;
  bits: string;
  offset: string;
  rfcRef: string;
  wireValue: string;
  binaryValue: string;
  normativeRule: string;
  securityNote: string;
}

interface GeneveTlvPreset {
  id: string;
  optionClass: string;
  typeHex: string;
  critical: boolean;
  lengthWords: number; // Length field (5-bit) = 4-byte multiples of Variable Option Data
  label: string;
  summary: string;
  sampleHex: string;
}

const GENEVE_TLV_PRESETS: GeneveTlvPreset[] = [
  {
    id: 'tlv-ztna-sg',
    optionClass: '0x0104',
    typeHex: '0x81',
    critical: true,
    lengthWords: 1, // 4B header + 4B data = 8B total
    label: 'ZTNA Security Group Tag (NSX / eBPF)',
    summary: 'Carries cryptographic workload security-group ID (SG=0x0401 PCI-CDE). C=1 forces drop if peer cannot enforce.',
    sampleHex: '0x00000401',
  },
  {
    id: 'tlv-spiffe-id',
    optionClass: '0x0102',
    typeHex: '0x82',
    critical: true,
    lengthWords: 2, // 4B header + 8B data = 12B total
    label: 'SPIFFE / mTLS Workload Digest',
    summary: '64-bit truncated SPIFFE identity hash verified inline by Cilium eBPF / OVN micro-segmentation hooks.',
    sampleHex: '0x7F4C2E1B9A7D30F4',
  },
  {
    id: 'tlv-sovereign-zone',
    optionClass: '0x0108',
    typeHex: '0x04',
    critical: false,
    lengthWords: 1, // 4B header + 4B data = 8B total
    label: 'SecNumCloud / EU Geo-Fence Zone',
    summary: 'Advisory compliance residency tag (FR-PA4 / DE-FR5) for audit logging and sovereign path validation.',
    sampleHex: '0x45554652',
  },
  {
    id: 'tlv-int-telemetry',
    optionClass: '0x0100',
    typeHex: '0x09',
    critical: false,
    lengthWords: 3, // 4B header + 12B data = 16B total
    label: 'In-Band Network Telemetry (INT-MD)',
    summary: 'Switch hop ID, ingress timestamp, and queue depth metadata for microsecond latency diagnostics.',
    sampleHex: '0x001A4B90C2F1...',
  },
];

const GENEVE_PROTOCOL_TYPES: Record<
  GenevePayloadProto,
  { name: string; etherType: string; description: string }
> = {
  '0x6558': {
    name: 'Transparent Ethernet Bridging (TEB)',
    etherType: '0x6558',
    description: 'Standard L2 Ethernet frame encapsulation (equivalent to VXLAN L2 mode).',
  },
  '0x0800': {
    name: 'Direct IPv4 Payload (L3)',
    etherType: '0x0800',
    description: 'Encapsulates L3 IPv4 directly without inner 14-byte Ethernet header.',
  },
  '0x86DD': {
    name: 'Direct IPv6 Payload (L3)',
    etherType: '0x86DD',
    description: 'Encapsulates L3 IPv6 directly for cloud-native dual-stack L3 overlays.',
  },
  '0x8847': {
    name: 'MPLS Unicast Label Stack',
    etherType: '0x8847',
    description: 'Carries MPLS / SR-MPLS label stacks over UDP/IP underlays.',
  },
};

export const VxlanGeneveRfcDiagrams: React.FC = () => {
  const { isSocLight } = useTheme();
  const [protocolView, setProtocolView] = useState<ProtocolViewMode>('COMPARE');
  const [graphicTab, setGraphicTab] = useState<GraphicTab>('BIT_HEADERS');
  const [underlayIp, setUnderlayIp] = useState<UnderlayIpVersion>('IPv4');
  const [includeOuterVlan, setIncludeOuterVlan] = useState<boolean>(false);
  const [includePqcTunnel, setIncludePqcTunnel] = useState<boolean>(false);
  const [geneveProto, setGeneveProto] = useState<GenevePayloadProto>('0x6558');
  const [geneveOamFlag, setGeneveOamFlag] = useState<boolean>(false);
  const [sampleVni, setSampleVni] = useState<number>(10010);
  const [enabledTlvIds, setEnabledTlvIds] = useState<string[]>([
    'tlv-ztna-sg',
    'tlv-sovereign-zone',
  ]);
  const [selectedFieldId, setSelectedFieldId] = useState<string>('geneve-optlen');
  const [bumMode, setBumMode] = useState<VxlanBumMode>('EVPN_RFC8365');
  const [exportFeedback, setExportFeedback] = useState<string | null>(null);

  const svgExportRef = useRef<SVGSVGElement | null>(null);

  const activeTlvs = useMemo(
    () => GENEVE_TLV_PRESETS.filter((t) => enabledTlvIds.includes(t.id)),
    [enabledTlvIds]
  );

  // Per RFC 8926 §3.4 & §3.5:
  // Each TLV option = 4-byte option header + (lengthWords * 4) bytes data = (1 + lengthWords) 4-byte words.
  // GENEVE Opt Len (6-bit) = total length of all options in 4-byte multiples (max 63 -> 252 bytes).
  const geneveOptLenWords = useMemo(
    () => activeTlvs.reduce((sum, tlv) => sum + 1 + tlv.lengthWords, 0),
    [activeTlvs]
  );
  const geneveOptionsBytes = geneveOptLenWords * 4;
  const geneveHasCritical = useMemo(
    () => activeTlvs.some((t) => t.critical),
    [activeTlvs]
  );

  // Exact RFC overhead byte math
  const overheadMath = useMemo(() => {
    const outerEth = includeOuterVlan ? 18 : 14;
    const outerIp = underlayIp === 'IPv4' ? 20 : 40;
    const outerUdp = 8;
    const pqcOuter = includePqcTunnel ? 32 : 0; // WireGuard + ML-KEM AEAD session overhead
    const vxlanHdr = 8;
    const geneveBaseHdr = 8;
    const innerL2Reduction = geneveProto === '0x6558' ? 0 : -14;

    const vxlanTotal = outerEth + outerIp + outerUdp + vxlanHdr + pqcOuter;
    const geneveTotal =
      outerEth + outerIp + outerUdp + geneveBaseHdr + geneveOptionsBytes + pqcOuter;
    const geneveEffectiveDelta = geneveTotal + innerL2Reduction;

    return {
      outerEth,
      outerIp,
      outerUdp,
      pqcOuter,
      vxlanHdr,
      geneveBaseHdr,
      geneveOptionsBytes,
      vxlanTotal,
      geneveTotal,
      vxlanMtu1500: Math.max(576, 1500 - vxlanTotal),
      geneveMtu1500: Math.max(576, 1500 - geneveEffectiveDelta),
      vxlanMtu9000: 9000 - vxlanTotal,
      geneveMtu9000: 9000 - geneveEffectiveDelta,
    };
  }, [includeOuterVlan, underlayIp, includePqcTunnel, geneveOptionsBytes, geneveProto]);

  const vniHex = `0x${sampleVni.toString(16).toUpperCase().padStart(6, '0')}`;
  const vniBytesSpaced = `${vniHex.slice(2, 4)} ${vniHex.slice(4, 6)} ${vniHex.slice(6, 8)}`;
  const vniBin = sampleVni.toString(2).padStart(24, '0');
  const optLenBin = geneveOptLenWords.toString(2).padStart(6, '0');

  // Detailed byte-offset table for RFC 7348 VXLAN Full-Frame Encapsulation
  const vxlanFullFrameRows = useMemo<VxlanFrameLayerRow[]>(() => {
    const rows: VxlanFrameLayerRow[] = [];
    let cursor = 0;

    if (includePqcTunnel) {
      rows.push({
        id: 'pqc-aead',
        layer: 'Outer PQC Underlay Tunnel (AEAD)',
        offsetRange: `${String(cursor).padStart(2, '0')}–${String(cursor + 31).padStart(2, '0')}`,
        bytesLabel: '32 B',
        specRef: 'RFC 9370 / ML-KEM-1024',
        wireHex: 'Type 0x04 · SPI/Counter · Poly1305/GCM Tag (16B)',
        detail:
          'Optional post-quantum authenticated encryption wrapper shielding underlay VTEP IPs and inner VXLAN frames across untrusted DCI/WAN links.',
        tone: 'emerald',
      });
      cursor += 32;
    }

    const ethLen = includeOuterVlan ? 18 : 14;
    rows.push({
      id: 'outer-eth',
      layer: includeOuterVlan ? 'Outer Ethernet + IEEE 802.1Q Tag' : 'Outer Ethernet II Header',
      offsetRange: `${String(cursor).padStart(2, '0')}–${String(cursor + ethLen - 1).padStart(2, '0')}`,
      bytesLabel: `${ethLen} B`,
      specRef: includeOuterVlan ? 'IEEE 802.3 + 802.1Q' : 'IEEE 802.3',
      wireHex: includeOuterVlan
        ? `DstMAC(6B) SrcMAC(6B) 81 00 00 64 ${underlayIp === 'IPv4' ? '08 00' : '86 DD'}`
        : `DstMAC(6B) SrcMAC(6B) ${underlayIp === 'IPv4' ? '08 00' : '86 DD'}`,
      detail:
        'Next-hop spine/leaf fabric L2 header rewritten at every L3 hop. Optional 802.1Q tag (0x8100) carries underlay transport VLAN ID.',
      tone: 'slate',
    });
    cursor += ethLen;

    const ipLen = underlayIp === 'IPv4' ? 20 : 40;
    rows.push({
      id: 'outer-ip',
      layer: `Outer ${underlayIp} Header`,
      offsetRange: `${String(cursor).padStart(2, '0')}–${String(cursor + ipLen - 1).padStart(2, '0')}`,
      bytesLabel: `${ipLen} B`,
      specRef: underlayIp === 'IPv4' ? 'RFC 791 (Proto=17)' : 'RFC 8200 (NextHdr=17)',
      wireHex:
        underlayIp === 'IPv4'
          ? '45 00 [Len] [ID] 40 00 40 11 [Csum] AC 10 01 0B → AC 10 01 0C'
          : '60 00 00 00 [Len] 11 40 [2001:db8:u::11 → 2001:db8:u::12]',
      detail:
        'Routes encapsulated packet between Ingress VTEP (172.16.1.11) and Egress VTEP (172.16.1.12). DF=1 (0x4000) prevents silent underlay fragmentation.',
      tone: 'slate',
    });
    cursor += ipLen;

    rows.push({
      id: 'outer-udp',
      layer: 'Outer UDP Header (VXLAN Port)',
      offsetRange: `${String(cursor).padStart(2, '0')}–${String(cursor + 7).padStart(2, '0')}`,
      bytesLabel: '8 B',
      specRef: 'RFC 768 · RFC 7348 §5',
      wireHex: `C4 A9 (Src Hash) · 12 B5 (Dst 4789) · [Len] · ${underlayIp === 'IPv4' ? '00 00' : 'RFC6935'}`,
      detail:
        'Ephemeral Src Port (49152–65535) hashed from inner 5-tuple drives spine-leaf ECMP balancing. Dst Port MUST be IANA 4789 (0x12B5).',
      tone: 'cyan',
    });
    cursor += 8;

    rows.push({
      id: 'vxlan-hdr',
      layer: 'VXLAN Header (Fixed 64-Bit)',
      offsetRange: `${String(cursor).padStart(2, '0')}–${String(cursor + 7).padStart(2, '0')}`,
      bytesLabel: '8 B',
      specRef: 'IETF RFC 7348 §5',
      wireHex: `08 00 00 00  ${vniBytesSpaced} 00`,
      detail: `Flags=0x08 (I-bit=1 valid VNI; 7 R-bits=0), 24-bit Reserved=0x000000, 24-bit VNI=${sampleVni} (${vniHex}), trailing 8-bit Reserved=0x00.`,
      tone: 'cyan',
    });
    cursor += 8;

    rows.push({
      id: 'inner-eth',
      layer: 'Original Inner Tenant Ethernet Frame',
      offsetRange: `${String(cursor).padStart(2, '0')}–(N-5)`,
      bytesLabel: `14B + Payload (≤${overheadMath.vxlanMtu9000}B Jumbo)`,
      specRef: 'IEEE 802.3 · RFC 7348 §5',
      wireHex: 'Inner DstMAC(6B) · Inner SrcMAC(6B) · 08 00 · Tenant IP/TCP/App',
      detail:
        'Unmodified tenant L2 frame (inner 802.1Q VLAN stripped unless VNI-to-VLAN preservation is configured; original inner FCS MUST be stripped before encap).',
      tone: 'amber',
    });

    rows.push({
      id: 'outer-fcs',
      layer: 'Outer Ethernet FCS (CRC-32)',
      offsetRange: '(N-4)–(N-1)',
      bytesLabel: '4 B',
      specRef: 'IEEE 802.3 §3.2.9',
      wireHex: '[Computed Hardware NIC/Switch CRC-32 Trailer]',
      detail:
        'Fresh 32-bit cyclic redundancy check computed across the entire outer Ethernet frame on each physical link hop.',
      tone: 'slate',
    });

    return rows;
  }, [includePqcTunnel, includeOuterVlan, underlayIp, vniBytesSpaced, sampleVni, vniHex, overheadMath.vxlanMtu9000]);

  const RFC_FIELDS: Record<string, RfcFieldSpec> = useMemo(
    () => ({
      'vxlan-udp': {
        id: 'vxlan-udp',
        protocol: 'VXLAN',
        name: 'Outer UDP Header (Port 4789)',
        shortLabel: 'Outer UDP 4789',
        bits: '64 bits (8 Bytes)',
        offset: 'Outer L4 · Bytes 0–7',
        rfcRef: 'IETF RFC 7348 §5',
        wireValue: 'DstPort=4789 (0x12B5) · SrcPort=Hash(Inner 5-tuple) · Checksum=0x0000 (IPv4)',
        binaryValue: 'Dst: 00010010 10110101',
        normativeRule:
          'IANA assigned UDP destination port 4789. Source port SHOULD be a hash of inner L2/L3/L4 headers in the ephemeral range (49152–65535) to spread flows evenly across ECMP spine-leaf paths. UDP checksum SHOULD be 0x0000 for IPv4.',
        securityNote:
          'Block UDP/4789 on all tenant-facing switch ports and hypervisor interfaces to prevent unauthorized VXLAN encapsulation injection (VNI hopping).',
      },
      'vxlan-flags': {
        id: 'vxlan-flags',
        protocol: 'VXLAN',
        name: 'VXLAN Flags (R R R R I R R R)',
        shortLabel: 'Flags (I=1)',
        bits: '8 bits (Bits 0–7)',
        offset: 'VXLAN Word 0 · Bits 0–7',
        rfcRef: 'IETF RFC 7348 §5',
        wireValue: '0x08 (I-Flag = 1, all 7 R-bits = 0)',
        binaryValue: '0000 1000',
        normativeRule:
          'Bit 4 (I flag) MUST be set to 1 to indicate a valid 24-bit VNI is present. All remaining 7 reserved bits (R) MUST be set to 0 on transmission and ignored on receipt.',
        securityNote:
          'Strict VTEPs drop malformed VXLAN frames where I=0 to thwart protocol-confusion probing and legacy draft-00 spoofing.',
      },
      'vxlan-rsvd1': {
        id: 'vxlan-rsvd1',
        protocol: 'VXLAN',
        name: 'VXLAN Reserved (24-bit)',
        shortLabel: 'Reserved (24b)',
        bits: '24 bits (Bits 8–31)',
        offset: 'VXLAN Word 0 · Bits 8–31',
        rfcRef: 'IETF RFC 7348 §5',
        wireValue: '0x000000',
        binaryValue: '00000000 00000000 00000000',
        normativeRule:
          '24-bit reserved field MUST be set to zero on transmission and ignored on receipt. Fixed 8-byte VXLAN header cannot carry variable-length metadata (unlike GENEVE TLVs).',
        securityNote:
          'Monitor non-zero values in Reserved bits via DPI/eBPF: covert channels occasionally hide C2 signals inside VXLAN reserved octets.',
      },
      'vxlan-vni': {
        id: 'vxlan-vni',
        protocol: 'VXLAN',
        name: 'VXLAN Network Identifier (VNI)',
        shortLabel: `VNI ${sampleVni}`,
        bits: '24 bits (Bits 0–23)',
        offset: 'VXLAN Word 1 · Bits 0–23',
        rfcRef: 'IETF RFC 7348 §5',
        wireValue: `${sampleVni} (${vniHex})`,
        binaryValue: `${vniBin.slice(0, 8)} ${vniBin.slice(8, 16)} ${vniBin.slice(16)}`,
        normativeRule:
          'Uniquely identifies an isolated Layer-2 overlay segment (up to 16,777,216 VNIs vs. 4,094 in IEEE 802.1Q). VTEPs only bridge or route frames matching locally provisioned VNI/VRF bindings.',
        securityNote:
          'VNI provides logical multi-tenant isolation only—never confidentiality. Wrap underlay traffic in IPsec / WireGuard + ML-KEM-1024 for regulated workloads.',
      },
      'vxlan-rsvd2': {
        id: 'vxlan-rsvd2',
        protocol: 'VXLAN',
        name: 'VXLAN Trailing Reserved (8-bit)',
        shortLabel: 'Reserved (8b)',
        bits: '8 bits (Bits 24–31)',
        offset: 'VXLAN Word 1 · Bits 24–31',
        rfcRef: 'IETF RFC 7348 §5',
        wireValue: '0x00',
        binaryValue: '0000 0000',
        normativeRule:
          '8-bit trailing reserved byte aligning the VXLAN header to a fixed 64-bit (8-byte) boundary before the Inner Ethernet Frame. MUST be zero on transmission.',
        securityNote:
          'Hardware ASICs validate exact 8-byte offset before passing inner L2 MACs into tenant bridge tables.',
      },
      'geneve-udp': {
        id: 'geneve-udp',
        protocol: 'GENEVE',
        name: 'Outer UDP Header (Port 6081)',
        shortLabel: 'Outer UDP 6081',
        bits: '64 bits (8 Bytes)',
        offset: 'Outer L4 · Bytes 0–7',
        rfcRef: 'IETF RFC 8926 §3.3',
        wireValue: 'DstPort=6081 (0x17C1) · SrcPort=Entropy Hash · Checksum=0x0000 (IPv4)',
        binaryValue: 'Dst: 00010111 11000001',
        normativeRule:
          'IANA assigned UDP destination port 6081. Source port carries a flow entropy hash for underlay ECMP/RSS distribution. IPv6 SHOULD use UDP checksum unless RFC 6935/6936 zero-checksum conditions hold.',
        securityNote:
          'Enforce eBPF/XDP and ToR ACLs blocking UDP/6081 from tenant VMs/pods so workloads cannot forge GENEVE TLV Security Group metadata.',
      },
      'geneve-ver': {
        id: 'geneve-ver',
        protocol: 'GENEVE',
        name: 'GENEVE Protocol Version (Ver)',
        shortLabel: 'Ver (2b)',
        bits: '2 bits (Bits 0–1)',
        offset: 'GENEVE Word 0 · Bits 0–1',
        rfcRef: 'IETF RFC 8926 §3.4',
        wireValue: '0 (0x0)',
        binaryValue: '00',
        normativeRule:
          'Current GENEVE version is 0. Packets received by a tunnel endpoint with an unknown version number MUST be silently dropped.',
        securityNote:
          'Provides deterministic forward compatibility without breaking transit underlay routers.',
      },
      'geneve-optlen': {
        id: 'geneve-optlen',
        protocol: 'GENEVE',
        name: 'Variable Options Length (Opt Len)',
        shortLabel: `Opt Len=${geneveOptLenWords}`,
        bits: '6 bits (Bits 2–7)',
        offset: 'GENEVE Word 0 · Bits 2–7',
        rfcRef: 'IETF RFC 8926 §3.4',
        wireValue: `${geneveOptLenWords} words = ${geneveOptionsBytes} Bytes (Max 63 words = 252 Bytes)`,
        binaryValue: optLenBin,
        normativeRule:
          'Specifies total length of all trailing TLV option fields expressed in 4-byte multiples (excluding the 8-byte fixed base header). Total GENEVE header size = 8 + (Opt Len × 4) bytes.',
        securityNote:
          'Hardware NICs and transit firewalls use Opt Len to jump directly to the inner payload at line rate even when custom security TLVs are present.',
      },
      'geneve-flags': {
        id: 'geneve-flags',
        protocol: 'GENEVE',
        name: 'Control Flags: O (OAM) & C (Critical) + Rsvd',
        shortLabel: `O=${geneveOamFlag ? 1 : 0} C=${geneveHasCritical ? 1 : 0}`,
        bits: '8 bits (O:1b · C:1b · Rsvd:6b)',
        offset: 'GENEVE Word 0 · Bits 8–15',
        rfcRef: 'IETF RFC 8926 §3.4',
        wireValue: `O=${geneveOamFlag ? '1 (OAM Control)' : '0 (Data)'} · C=${geneveHasCritical ? '1 (Critical TLV Present)' : '0 (No Critical TLV)'} · Rsvd=000000`,
        binaryValue: `${geneveOamFlag ? '1' : '0'}${geneveHasCritical ? '1' : '0'} 000000`,
        normativeRule:
          'O=1 marks an Operations, Administration, and Maintenance (OAM) control packet that MUST NOT be forwarded to tenant endpoints. C=1 signals that at least one TLV option has its Critical bit set; receivers that do not parse options MUST drop C=1 packets.',
        securityNote:
          'The C-bit guarantees fail-closed Zero Trust enforcement: if a downstream VTEP cannot validate a mandatory ZTNA Security Group TLV, it MUST drop the packet.',
      },
      'geneve-proto': {
        id: 'geneve-proto',
        protocol: 'GENEVE',
        name: 'Protocol Type (IEEE EtherType)',
        shortLabel: `Proto ${geneveProto}`,
        bits: '16 bits (Bits 16–31)',
        offset: 'GENEVE Word 0 · Bits 16–31',
        rfcRef: 'IETF RFC 8926 §3.4',
        wireValue: `${geneveProto} (${GENEVE_PROTOCOL_TYPES[geneveProto].name})`,
        binaryValue: parseInt(geneveProto, 16).toString(2).padStart(16, '0').replace(/(.{8})/, '$1 '),
        normativeRule:
          'Standard IEEE 802 EtherType identifying the encapsulated payload immediately following the TLV options. Unlike VXLAN (Ethernet-only), GENEVE natively carries L2 Ethernet (0x6558), IPv4 (0x0800), IPv6 (0x86DD), or MPLS (0x8847).',
        securityNote:
          'Direct L3 encapsulation (0x0800/0x86DD) eliminates inner ARP/MAC broadcast attack surfaces in cloud-native Kubernetes CNI fabrics.',
      },
      'geneve-vni': {
        id: 'geneve-vni',
        protocol: 'GENEVE',
        name: 'Virtual Network Identifier (VNI) + Reserved',
        shortLabel: `VNI ${sampleVni}`,
        bits: '24-bit VNI + 8-bit Reserved',
        offset: 'GENEVE Word 1 · Bits 0–31',
        rfcRef: 'IETF RFC 8926 §3.4',
        wireValue: `VNI=${sampleVni} (${vniHex}) · Reserved=0x00`,
        binaryValue: `${vniBin.slice(0, 8)} ${vniBin.slice(8, 16)} ${vniBin.slice(16)} 00000000`,
        normativeRule:
          '24-bit Virtual Network Identifier isolating up to 16.7 million tenant segments, followed by an 8-bit Reserved field (MUST be zero on transmit, ignored on receive).',
        securityNote:
          'Identical 24-bit VNI position to VXLAN Word 1 simplifies dual-stack ASIC parsing across VXLAN spine-leaf fabrics and GENEVE cloud nodes.',
      },
      'geneve-tlv': {
        id: 'geneve-tlv',
        protocol: 'GENEVE',
        name: 'Variable-Length TLV Option Format (RFC 8926 §3.5)',
        shortLabel: `TLVs (${geneveOptionsBytes} B)`,
        bits: `32-bit Header + 0–124B Data per Option (${activeTlvs.length} active)`,
        offset: 'GENEVE Words 2..N · 4-Byte Aligned',
        rfcRef: 'IETF RFC 8926 §3.5',
        wireValue:
          activeTlvs.length > 0
            ? activeTlvs
                .map((t) => `Class ${t.optionClass} Type ${t.typeHex} (C=${t.critical ? 1 : 0}, Len=${t.lengthWords})`)
                .join(' | ')
            : 'No options attached (Opt Len = 0)',
        binaryValue: 'Class(16b) | C(1b) Type(7b) | R(3b) Len(5b) | Data(Len×32b)',
        normativeRule:
          'Each option starts with Option Class (16b IANA namespace), Type (8b, MSB is Critical C-bit), R (3b reserved zeros), and Length (5b, data length in 4-byte multiples, 0..31 = 0..124 bytes). Total options capped at 252 bytes.',
        securityNote:
          'Enables transparent Zero-Trust micro-segmentation, inline NGFW/IDS service chaining without NAT, SPIFFE workload attestation, and forensic flow correlation.',
      },
    }),
    [
      sampleVni,
      vniHex,
      vniBin,
      geneveOptLenWords,
      geneveOptionsBytes,
      optLenBin,
      geneveOamFlag,
      geneveHasCritical,
      geneveProto,
      activeTlvs,
    ]
  );

  const selectedField = RFC_FIELDS[selectedFieldId] || RFC_FIELDS['geneve-optlen'];

  const toggleTlv = (id: string) => {
    setEnabledTlvIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleDownloadSvg = () => {
    const svgNode = svgExportRef.current;
    if (!svgNode) return;
    const serializer = new XMLSerializer();
    const raw = serializer.serializeToString(svgNode);
    const svgWithXmlns = raw.includes('xmlns=')
      ? raw
      : raw.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
    const blob = new Blob([svgWithXmlns], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_${protocolView.toLowerCase()}_${graphicTab.toLowerCase()}_rfc7348_rfc8926.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setExportFeedback(`Downloaded SVG (${a.download})`);
    setTimeout(() => setExportFeedback(null), 3200);
  };

  // Theme-aware SVG palette for crisp contrast in both Dark and SOC Light themes
  const pal = useMemo(() => {
    if (isSocLight) {
      return {
        bg: '#f8fafc',
        panelBg: '#ffffff',
        rulerBg: '#e2e8f0',
        border: '#cbd5e1',
        grid: '#e2e8f0',
        textPrimary: '#0f172a',
        textSecondary: '#475569',
        textMuted: '#64748b',
        vxlanFill: '#e0f2fe',
        vxlanStroke: '#0284c7',
        vxlanAccent: '#0369a1',
        geneveFill: '#f3e8ff',
        geneveStroke: '#7c3aed',
        geneveAccent: '#6d28d9',
        tlvFill: '#fef3c7',
        tlvStroke: '#d97706',
        tlvAccent: '#b45309',
        udpFill: '#f1f5f9',
        udpStroke: '#64748b',
        rsvdFill: '#f1f5f9',
        rsvdStroke: '#94a3b8',
        pqcFill: '#d1fae5',
        pqcStroke: '#059669',
        payloadFill: '#ecfdf5',
        payloadStroke: '#10b981',
        criticalFill: '#ffe4e6',
        criticalStroke: '#e11d48',
        selectedStroke: '#020617',
      };
    }
    return {
      bg: '#020617',
      panelBg: '#0b1224',
      rulerBg: '#0f172a',
      border: '#1e293b',
      grid: '#1e293b',
      textPrimary: '#f1f5f9',
      textSecondary: '#cbd5e1',
      textMuted: '#94a3b8',
      vxlanFill: '#082f49',
      vxlanStroke: '#38bdf8',
      vxlanAccent: '#7dd3fc',
      geneveFill: '#2e1065',
      geneveStroke: '#a855f7',
      geneveAccent: '#d8b4fe',
      tlvFill: '#451a03',
      tlvStroke: '#f59e0b',
      tlvAccent: '#fcd34d',
      udpFill: '#0f172a',
      udpStroke: '#475569',
      rsvdFill: '#0f172a',
      rsvdStroke: '#334155',
      pqcFill: '#064e3b',
      pqcStroke: '#10b981',
      payloadFill: '#052e2b',
      payloadStroke: '#34d399',
      criticalFill: '#4c0519',
      criticalStroke: '#fb7185',
      selectedStroke: '#ffffff',
    };
  }, [isSocLight]);

  // Helper to draw a 32-bit RFC bit ruler (0..31) inside any SVG coordinate origin
  const renderBitRuler = (x: number, y: number, width: number, keyPrefix: string) => {
    const bitW = width / 32;
    const majorMarks = [0, 8, 16, 24, 31];
    return (
      <g key={`${keyPrefix}-ruler`}>
        <rect
          x={x}
          y={y}
          width={width}
          height={22}
          rx={4}
          fill={pal.rulerBg}
          stroke={pal.border}
          strokeWidth={1}
        />
        {Array.from({ length: 32 }).map((_, bit) => {
          const bx = x + bit * bitW;
          const isOctet = bit % 8 === 0;
          return (
            <g key={`${keyPrefix}-b-${bit}`}>
              {bit > 0 && (
                <line
                  x1={bx}
                  y1={isOctet ? y : y + 13}
                  x2={bx}
                  y2={y + 22}
                  stroke={isOctet ? pal.textMuted : pal.border}
                  strokeWidth={isOctet ? 1 : 0.7}
                />
              )}
              {(majorMarks.includes(bit) || bit % 4 === 0) && (
                <text
                  x={bx + bitW / 2}
                  y={y + 11}
                  textAnchor="middle"
                  fontSize="8.5"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fontWeight={majorMarks.includes(bit) ? 700 : 500}
                  fill={majorMarks.includes(bit) ? pal.textPrimary : pal.textMuted}
                >
                  {bit}
                </text>
              )}
            </g>
          );
        })}
      </g>
    );
  };

  // Interactive clickable RFC bit-field box
  const renderFieldBox = (opts: {
    fieldId: string;
    x: number;
    y: number;
    w: number;
    h: number;
    title: string;
    subtitle?: string;
    fill: string;
    stroke: string;
    textFill?: string;
  }) => {
    const isSelected = selectedFieldId === opts.fieldId;
    return (
      <g
        key={`${opts.fieldId}-${opts.x}-${opts.y}`}
        onClick={() => setSelectedFieldId(opts.fieldId)}
        style={{ cursor: 'pointer' }}
        role="button"
        tabIndex={0}
        aria-label={`Inspect RFC field ${opts.title}`}
        onKeyDown={(e) => {
          if (e.key === 'Enter' || e.key === ' ') {
            e.preventDefault();
            setSelectedFieldId(opts.fieldId);
          }
        }}
      >
        <rect
          x={opts.x}
          y={opts.y}
          width={opts.w}
          height={opts.h}
          rx={4}
          fill={opts.fill}
          stroke={isSelected ? pal.selectedStroke : opts.stroke}
          strokeWidth={isSelected ? 2.2 : 1.25}
        />
        <text
          x={opts.x + opts.w / 2}
          y={opts.y + (opts.subtitle ? opts.h / 2 - 4 : opts.h / 2 + 4)}
          textAnchor="middle"
          fontSize={opts.w < 58 ? '9.5' : '11'}
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={opts.textFill || pal.textPrimary}
        >
          {opts.title}
        </text>
        {opts.subtitle && (
          <text
            x={opts.x + opts.w / 2}
            y={opts.y + opts.h / 2 + 11}
            textAnchor="middle"
            fontSize={opts.w < 75 ? '8' : '9'}
            fontFamily="JetBrains Mono, ui-monospace, monospace"
            fill={pal.textMuted}
          >
            {opts.subtitle}
          </text>
        )}
      </g>
    );
  };

  // Render full RFC 7348 VXLAN Bit-Level Diagram at origin (ox, oy, width)
  const renderVxlanRfcBlock = (ox: number, oy: number, width: number) => {
    const bitW = width / 32;
    const rowH = 44;
    const r0Y = oy + 58; // UDP Word 0
    const r1Y = r0Y + rowH + 6; // UDP Word 1
    const r2Y = r1Y + rowH + 16; // VXLAN Word 0
    const r3Y = r2Y + rowH + 6; // VXLAN Word 1
    const innerY = r3Y + rowH + 16;

    return (
      <g>
        {/* Header Caption */}
        <text
          x={ox}
          y={oy + 14}
          fontSize="12.5"
          fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
          fontWeight={700}
          fill={pal.vxlanAccent}
        >
          VXLAN — IETF RFC 7348 §5 (UDP Port 4789 · Fixed 8-Byte Header)
        </text>
        <text
          x={ox + width}
          y={oy + 14}
          textAnchor="end"
          fontSize="9.5"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fill={pal.textMuted}
        >
          32-Bit Word Alignment · 0..31 Bits
        </text>

        {renderBitRuler(ox, oy + 24, width, 'vxlan')}

        {/* Outer UDP Header Section Bracket */}
        <text
          x={ox}
          y={r0Y - 4}
          fontSize="9"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={600}
          fill={pal.textMuted}
        >
          OUTER UDP HEADER (8 BYTES)
        </text>
        {renderFieldBox({
          fieldId: 'vxlan-udp',
          x: ox,
          y: r0Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'Source Port (16b)',
          subtitle: 'ECMP Entropy Hash (49152–65535)',
          fill: pal.udpFill,
          stroke: pal.udpStroke,
        })}
        {renderFieldBox({
          fieldId: 'vxlan-udp',
          x: ox + bitW * 16 + 2,
          y: r0Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'VXLAN Port = 4789 (16b)',
          subtitle: 'IANA 0x12B5',
          fill: pal.vxlanFill,
          stroke: pal.vxlanStroke,
          textFill: pal.vxlanAccent,
        })}
        {renderFieldBox({
          fieldId: 'vxlan-udp',
          x: ox,
          y: r1Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'UDP Length (16b)',
          subtitle: 'UDP + VXLAN + Inner Frame',
          fill: pal.udpFill,
          stroke: pal.udpStroke,
        })}
        {renderFieldBox({
          fieldId: 'vxlan-udp',
          x: ox + bitW * 16 + 2,
          y: r1Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'UDP Checksum (16b)',
          subtitle: underlayIp === 'IPv4' ? '0x0000 (Recommended IPv4)' : 'IPv6 Checksum / RFC 6935',
          fill: pal.udpFill,
          stroke: pal.udpStroke,
        })}

        {/* VXLAN 8-Byte Header */}
        <text
          x={ox}
          y={r2Y - 4}
          fontSize="9"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={pal.vxlanAccent}
        >
          VXLAN HEADER (FIXED 8 BYTES · NO EXTENSIBLE OPTIONS)
        </text>

        {/* Flags 8 bits broken into individual R R R R I R R R visual cells */}
        <g
          onClick={() => setSelectedFieldId('vxlan-flags')}
          style={{ cursor: 'pointer' }}
        >
          <rect
            x={ox}
            y={r2Y}
            width={bitW * 8 - 2}
            height={rowH}
            rx={4}
            fill={pal.vxlanFill}
            stroke={selectedFieldId === 'vxlan-flags' ? pal.selectedStroke : pal.vxlanStroke}
            strokeWidth={selectedFieldId === 'vxlan-flags' ? 2.2 : 1.3}
          />
          {['R', 'R', 'R', 'R', 'I', 'R', 'R', 'R'].map((flagChar, idx) => {
            const fx = ox + idx * ((bitW * 8 - 2) / 8);
            const fw = (bitW * 8 - 2) / 8;
            const isIFlag = flagChar === 'I';
            return (
              <g key={`vxlan-flag-${idx}`}>
                {isIFlag && (
                  <rect
                    x={fx + 0.5}
                    y={r2Y + 1}
                    width={fw - 1}
                    height={rowH - 2}
                    rx={2}
                    fill={pal.pqcFill}
                  />
                )}
                {idx > 0 && (
                  <line
                    x1={fx}
                    y1={r2Y}
                    x2={fx}
                    y2={r2Y + rowH}
                    stroke={pal.vxlanStroke}
                    strokeOpacity={0.45}
                    strokeWidth={0.8}
                  />
                )}
                <text
                  x={fx + fw / 2}
                  y={r2Y + 18}
                  textAnchor="middle"
                  fontSize="9.5"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fontWeight={isIFlag ? 800 : 600}
                  fill={isIFlag ? pal.pqcStroke : pal.textSecondary}
                >
                  {flagChar}
                </text>
                <text
                  x={fx + fw / 2}
                  y={r2Y + 34}
                  textAnchor="middle"
                  fontSize="8.5"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fill={isIFlag ? pal.textPrimary : pal.textMuted}
                >
                  {isIFlag ? '1' : '0'}
                </text>
              </g>
            );
          })}
        </g>

        {renderFieldBox({
          fieldId: 'vxlan-rsvd1',
          x: ox + bitW * 8 + 2,
          y: r2Y,
          w: bitW * 24 - 2,
          h: rowH,
          title: 'Reserved (24 bits)',
          subtitle: '0x000000 (MUST be 0 on Tx · Ignored on Rx)',
          fill: pal.rsvdFill,
          stroke: pal.rsvdStroke,
        })}

        {renderFieldBox({
          fieldId: 'vxlan-vni',
          x: ox,
          y: r3Y,
          w: bitW * 24 - 2,
          h: rowH,
          title: `VXLAN Network Identifier — VNI (24 bits)`,
          subtitle: `VNI = ${sampleVni} (${vniHex}) · 16,777,216 Segments`,
          fill: pal.vxlanFill,
          stroke: pal.vxlanStroke,
          textFill: pal.vxlanAccent,
        })}

        {renderFieldBox({
          fieldId: 'vxlan-rsvd2',
          x: ox + bitW * 24 + 2,
          y: r3Y,
          w: bitW * 8 - 2,
          h: rowH,
          title: 'Reserved (8b)',
          subtitle: '0x00',
          fill: pal.rsvdFill,
          stroke: pal.rsvdStroke,
        })}

        {/* Inner Ethernet Payload Box */}
        <rect
          x={ox}
          y={innerY}
          width={width}
          height={42}
          rx={5}
          fill={pal.payloadFill}
          stroke={pal.payloadStroke}
          strokeWidth={1.3}
          strokeDasharray="5 3"
        />
        <text
          x={ox + width / 2}
          y={innerY + 17}
          textAnchor="middle"
          fontSize="10.5"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={pal.textPrimary}
        >
          Original Inner L2 Ethernet Frame (Always Ethernet · No Inner FCS)
        </text>
        <text
          x={ox + width / 2}
          y={innerY + 32}
          textAnchor="middle"
          fontSize="9"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fill={pal.textMuted}
        >
          Inner Dst/Src MAC (12B) + Inner EtherType (2B) + Tenant IP/TCP Payload + New Outer FCS (4B)
        </text>
      </g>
    );
  };

  // Render full RFC 8926 GENEVE Bit-Level Diagram + §3.5 TLV Option Format at origin (ox, oy, width)
  const renderGeneveRfcBlock = (ox: number, oy: number, width: number) => {
    const bitW = width / 32;
    const rowH = 44;
    const r0Y = oy + 58; // UDP Word 0
    const r1Y = r0Y + rowH + 6; // UDP Word 1
    const r2Y = r1Y + rowH + 16; // GENEVE Base Word 0
    const r3Y = r2Y + rowH + 6; // GENEVE Base Word 1
    const tlvHdrY = r3Y + rowH + 18; // GENEVE TLV Option Word 0
    const tlvDataY = tlvHdrY + rowH + 6; // GENEVE TLV Variable Data
    const innerY = tlvDataY + 42 + 14;

    return (
      <g>
        {/* Header Caption */}
        <text
          x={ox}
          y={oy + 14}
          fontSize="12.5"
          fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
          fontWeight={700}
          fill={pal.geneveAccent}
        >
          GENEVE — IETF RFC 8926 §3.4 &amp; §3.5 (UDP Port 6081 · Extensible TLVs)
        </text>
        <text
          x={ox + width}
          y={oy + 14}
          textAnchor="end"
          fontSize="9.5"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fill={pal.textMuted}
        >
          Base 8B + {geneveOptionsBytes}B TLVs ({geneveOptLenWords}×4B)
        </text>

        {renderBitRuler(ox, oy + 24, width, 'geneve')}

        {/* Outer UDP Header */}
        <text
          x={ox}
          y={r0Y - 4}
          fontSize="9"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={600}
          fill={pal.textMuted}
        >
          OUTER UDP HEADER (8 BYTES)
        </text>
        {renderFieldBox({
          fieldId: 'geneve-udp',
          x: ox,
          y: r0Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'Source Port (16b)',
          subtitle: 'Flow Entropy Hash (ECMP / RSS)',
          fill: pal.udpFill,
          stroke: pal.udpStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-udp',
          x: ox + bitW * 16 + 2,
          y: r0Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'GENEVE Port = 6081 (16b)',
          subtitle: 'IANA 0x17C1',
          fill: pal.geneveFill,
          stroke: pal.geneveStroke,
          textFill: pal.geneveAccent,
        })}
        {renderFieldBox({
          fieldId: 'geneve-udp',
          x: ox,
          y: r1Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'UDP Length (16b)',
          subtitle: 'UDP + Base + TLVs + Payload',
          fill: pal.udpFill,
          stroke: pal.udpStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-udp',
          x: ox + bitW * 16 + 2,
          y: r1Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'UDP Checksum (16b)',
          subtitle: underlayIp === 'IPv4' ? '0x0000 Allowed (IPv4)' : 'IPv6 Checksum / RFC 6935',
          fill: pal.udpFill,
          stroke: pal.udpStroke,
        })}

        {/* GENEVE Base Header (8 Bytes Fixed) */}
        <text
          x={ox}
          y={r2Y - 4}
          fontSize="9"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={pal.geneveAccent}
        >
          GENEVE BASE HEADER (8 BYTES FIXED · RFC 8926 §3.4)
        </text>
        {renderFieldBox({
          fieldId: 'geneve-ver',
          x: ox,
          y: r2Y,
          w: bitW * 2 - 1,
          h: rowH,
          title: 'Ver',
          subtitle: '0',
          fill: pal.geneveFill,
          stroke: pal.geneveStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-optlen',
          x: ox + bitW * 2 + 1,
          y: r2Y,
          w: bitW * 6 - 2,
          h: rowH,
          title: 'Opt Len',
          subtitle: `${geneveOptLenWords} (${geneveOptionsBytes}B)`,
          fill: pal.tlvFill,
          stroke: pal.tlvStroke,
          textFill: pal.tlvAccent,
        })}
        {renderFieldBox({
          fieldId: 'geneve-flags',
          x: ox + bitW * 8 + 1,
          y: r2Y,
          w: bitW * 2 - 1,
          h: rowH,
          title: 'O',
          subtitle: geneveOamFlag ? '1' : '0',
          fill: geneveOamFlag ? pal.criticalFill : pal.geneveFill,
          stroke: geneveOamFlag ? pal.criticalStroke : pal.geneveStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-flags',
          x: ox + bitW * 10 + 1,
          y: r2Y,
          w: bitW * 2 - 1,
          h: rowH,
          title: 'C',
          subtitle: geneveHasCritical ? '1' : '0',
          fill: geneveHasCritical ? pal.criticalFill : pal.geneveFill,
          stroke: geneveHasCritical ? pal.criticalStroke : pal.geneveStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-flags',
          x: ox + bitW * 12 + 1,
          y: r2Y,
          w: bitW * 4 - 2,
          h: rowH,
          title: 'Rsvd',
          subtitle: '6b=0',
          fill: pal.rsvdFill,
          stroke: pal.rsvdStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-proto',
          x: ox + bitW * 16 + 2,
          y: r2Y,
          w: bitW * 16 - 2,
          h: rowH,
          title: `Protocol Type = ${geneveProto} (16b)`,
          subtitle: GENEVE_PROTOCOL_TYPES[geneveProto].name.slice(0, 30),
          fill: pal.geneveFill,
          stroke: pal.geneveStroke,
          textFill: pal.geneveAccent,
        })}

        {renderFieldBox({
          fieldId: 'geneve-vni',
          x: ox,
          y: r3Y,
          w: bitW * 24 - 2,
          h: rowH,
          title: 'Virtual Network Identifier — VNI (24 bits)',
          subtitle: `VNI = ${sampleVni} (${vniHex}) · 16,777,216 Segments`,
          fill: pal.geneveFill,
          stroke: pal.geneveStroke,
          textFill: pal.geneveAccent,
        })}
        {renderFieldBox({
          fieldId: 'geneve-vni',
          x: ox + bitW * 24 + 2,
          y: r3Y,
          w: bitW * 8 - 2,
          h: rowH,
          title: 'Reserved (8b)',
          subtitle: '0x00',
          fill: pal.rsvdFill,
          stroke: pal.rsvdStroke,
        })}

        {/* Variable-Length TLV Option Format (RFC 8926 §3.5) */}
        <text
          x={ox}
          y={tlvHdrY - 5}
          fontSize="9"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={pal.tlvAccent}
        >
          VARIABLE-LENGTH TUNNEL OPTIONS — TLV FORMAT (RFC 8926 §3.5 · 0 TO 252 BYTES)
        </text>
        {renderFieldBox({
          fieldId: 'geneve-tlv',
          x: ox,
          y: tlvHdrY,
          w: bitW * 16 - 2,
          h: rowH,
          title: 'Option Class (16 bits)',
          subtitle:
            activeTlvs[0]
              ? `e.g. ${activeTlvs[0].optionClass} (IANA Namespace)`
              : 'IANA Vendor/Std Namespace',
          fill: pal.tlvFill,
          stroke: pal.tlvStroke,
          textFill: pal.tlvAccent,
        })}
        {renderFieldBox({
          fieldId: 'geneve-tlv',
          x: ox + bitW * 16 + 2,
          y: tlvHdrY,
          w: bitW * 2 - 1,
          h: rowH,
          title: 'C',
          subtitle: geneveHasCritical ? '1' : '0',
          fill: geneveHasCritical ? pal.criticalFill : pal.tlvFill,
          stroke: geneveHasCritical ? pal.criticalStroke : pal.tlvStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-tlv',
          x: ox + bitW * 18 + 2,
          y: tlvHdrY,
          w: bitW * 6 - 2,
          h: rowH,
          title: 'Type (7b)',
          subtitle: activeTlvs[0] ? activeTlvs[0].typeHex : '0x00',
          fill: pal.tlvFill,
          stroke: pal.tlvStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-tlv',
          x: ox + bitW * 24 + 2,
          y: tlvHdrY,
          w: bitW * 3 - 1,
          h: rowH,
          title: 'R',
          subtitle: '3b',
          fill: pal.rsvdFill,
          stroke: pal.rsvdStroke,
        })}
        {renderFieldBox({
          fieldId: 'geneve-tlv',
          x: ox + bitW * 27 + 2,
          y: tlvHdrY,
          w: bitW * 5 - 2,
          h: rowH,
          title: 'Len(5b)',
          subtitle: activeTlvs[0] ? `${activeTlvs[0].lengthWords}×4B` : '0',
          fill: pal.tlvFill,
          stroke: pal.tlvStroke,
        })}

        {/* Variable Option Data Row */}
        <g
          onClick={() => setSelectedFieldId('geneve-tlv')}
          style={{ cursor: 'pointer' }}
        >
          <rect
            x={ox}
            y={tlvDataY}
            width={width}
            height={42}
            rx={4}
            fill={activeTlvs.length > 0 ? pal.tlvFill : pal.rsvdFill}
            stroke={selectedFieldId === 'geneve-tlv' ? pal.selectedStroke : pal.tlvStroke}
            strokeWidth={selectedFieldId === 'geneve-tlv' ? 2 : 1.2}
            strokeDasharray="6 3"
          />
          <text
            x={ox + width / 2}
            y={tlvDataY + 17}
            textAnchor="middle"
            fontSize="10.5"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
            fontWeight={700}
            fill={activeTlvs.length > 0 ? pal.tlvAccent : pal.textMuted}
          >
            {activeTlvs.length > 0
              ? `Variable Option Data (${activeTlvs.length} Active TLV${activeTlvs.length > 1 ? 's' : ''} · ${geneveOptionsBytes} Bytes Total)`
              : 'Variable Option Data (0 Bytes — Toggle TLV Presets Below)'}
          </text>
          <text
            x={ox + width / 2}
            y={tlvDataY + 32}
            textAnchor="middle"
            fontSize="8.8"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
            fill={pal.textMuted}
          >
            {activeTlvs.length > 0
              ? activeTlvs.map((t) => `${t.optionClass}:${t.typeHex} (${(1 + t.lengthWords) * 4}B)`).join('  +  ')
              : '0 to 124 Bytes per Option · 4-Byte Aligned · Up to 252 Bytes Combined'}
          </text>
        </g>

        {/* Encapsulated Inner Payload */}
        <rect
          x={ox}
          y={innerY}
          width={width}
          height={42}
          rx={5}
          fill={pal.payloadFill}
          stroke={pal.payloadStroke}
          strokeWidth={1.3}
          strokeDasharray="5 3"
        />
        <text
          x={ox + width / 2}
          y={innerY + 17}
          textAnchor="middle"
          fontSize="10.5"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={pal.textPrimary}
        >
          Encapsulated Payload ({GENEVE_PROTOCOL_TYPES[geneveProto].name})
        </text>
        <text
          x={ox + width / 2}
          y={innerY + 32}
          textAnchor="middle"
          fontSize="9"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fill={pal.textMuted}
        >
          {geneveProto === '0x6558'
            ? 'Inner L2 Ethernet Frame + Tenant IP/L4 Payload + Outer FCS (4B)'
            : `Protocol-Agnostic L3/MPLS Payload (${geneveProto}) — Saves 14B Inner Ethernet Header`}
        </text>
      </g>
    );
  };

  // Render Wire-Frame Encapsulation Byte Stack Comparison Graphic
  const renderWireStackSvg = () => {
    const W = 1120;
    const H = 370;
    const startX = 28;
    const innerW = W - 56;

    const vxlanSegments = [
      ...(includePqcTunnel
        ? [{ label: 'PQC WireGuard', sub: 'ML-KEM-1024', bytes: 32, fill: pal.pqcFill, stroke: pal.pqcStroke }]
        : []),
      {
        label: includeOuterVlan ? 'Outer Eth + 802.1Q' : 'Outer Eth',
        sub: 'L2 Fabric MACs',
        bytes: overheadMath.outerEth,
        fill: pal.udpFill,
        stroke: pal.udpStroke,
      },
      {
        label: `Outer ${underlayIp}`,
        sub: 'Proto 17 (UDP)',
        bytes: overheadMath.outerIp,
        fill: pal.udpFill,
        stroke: pal.udpStroke,
      },
      {
        label: 'Outer UDP',
        sub: 'Dst 4789',
        bytes: 8,
        fill: pal.vxlanFill,
        stroke: pal.vxlanStroke,
      },
      {
        label: 'VXLAN Hdr',
        sub: `I=1 · VNI ${sampleVni}`,
        bytes: 8,
        fill: pal.vxlanFill,
        stroke: pal.vxlanStroke,
      },
      {
        label: 'Inner Tenant Ethernet Frame + IP/TCP Payload',
        sub: `Max Inner MTU: ${overheadMath.vxlanMtu1500}B (1500B) · ${overheadMath.vxlanMtu9000}B (Jumbo)`,
        bytes: 72, // visual weight for payload
        actualLabel: 'Payload',
        fill: pal.payloadFill,
        stroke: pal.payloadStroke,
      },
      { label: 'FCS', sub: 'CRC32', bytes: 4, fill: pal.rsvdFill, stroke: pal.rsvdStroke },
    ];

    const geneveSegments = [
      ...(includePqcTunnel
        ? [{ label: 'PQC WireGuard', sub: 'ML-KEM-1024', bytes: 32, fill: pal.pqcFill, stroke: pal.pqcStroke }]
        : []),
      {
        label: includeOuterVlan ? 'Outer Eth + 802.1Q' : 'Outer Eth',
        sub: 'L2 Fabric MACs',
        bytes: overheadMath.outerEth,
        fill: pal.udpFill,
        stroke: pal.udpStroke,
      },
      {
        label: `Outer ${underlayIp}`,
        sub: 'Proto 17 (UDP)',
        bytes: overheadMath.outerIp,
        fill: pal.udpFill,
        stroke: pal.udpStroke,
      },
      {
        label: 'Outer UDP',
        sub: 'Dst 6081',
        bytes: 8,
        fill: pal.geneveFill,
        stroke: pal.geneveStroke,
      },
      {
        label: 'GENEVE Base',
        sub: `OptLen=${geneveOptLenWords} · ${geneveProto}`,
        bytes: 8,
        fill: pal.geneveFill,
        stroke: pal.geneveStroke,
      },
      ...(geneveOptionsBytes > 0
        ? [
            {
              label: `TLVs (${activeTlvs.length})`,
              sub: `${geneveHasCritical ? 'C=1 ' : ''}${geneveOptionsBytes}B Opts`,
              bytes: Math.max(16, geneveOptionsBytes),
              actualLabel: `${geneveOptionsBytes} B`,
              fill: pal.tlvFill,
              stroke: pal.tlvStroke,
            },
          ]
        : []),
      {
        label:
          geneveProto === '0x6558'
            ? 'Inner Tenant Ethernet Frame + Payload'
            : `Inner ${GENEVE_PROTOCOL_TYPES[geneveProto].name} Payload`,
        sub: `Max Inner MTU: ${overheadMath.geneveMtu1500}B (1500B) · ${overheadMath.geneveMtu9000}B (Jumbo)`,
        bytes: 68,
        actualLabel: 'Payload',
        fill: pal.payloadFill,
        stroke: pal.payloadStroke,
      },
      { label: 'FCS', sub: 'CRC32', bytes: 4, fill: pal.rsvdFill, stroke: pal.rsvdStroke },
    ];

    const renderStrip = (
      title: string,
      overheadBytes: number,
      accent: string,
      segs: Array<{
        label: string;
        sub: string;
        bytes: number;
        actualLabel?: string;
        fill: string;
        stroke: string;
      }>,
      y: number
    ) => {
      const totalWeight = segs.reduce((s, seg) => s + Math.max(14, seg.bytes), 0);
      let cursorX = startX;
      return (
        <g>
          <text
            x={startX}
            y={y - 10}
            fontSize="12"
            fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
            fontWeight={700}
            fill={accent}
          >
            {title}
          </text>
          <text
            x={startX + innerW}
            y={y - 10}
            textAnchor="end"
            fontSize="10.5"
            fontFamily="JetBrains Mono, ui-monospace, monospace"
            fontWeight={700}
            fill={pal.textPrimary}
          >
            Encapsulation Overhead: {overheadBytes} Bytes (+4B Outer FCS)
          </text>

          {segs.map((seg, i) => {
            const w = (Math.max(14, seg.bytes) / totalWeight) * innerW - 4;
            const segX = cursorX;
            cursorX += w + 4;
            return (
              <g key={`${title}-${i}`}>
                <rect
                  x={segX}
                  y={y}
                  width={w}
                  height={72}
                  rx={6}
                  fill={seg.fill}
                  stroke={seg.stroke}
                  strokeWidth={1.4}
                />
                <text
                  x={segX + w / 2}
                  y={y + 22}
                  textAnchor="middle"
                  fontSize={w < 72 ? '9' : '10.5'}
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fontWeight={700}
                  fill={pal.textPrimary}
                >
                  {seg.label}
                </text>
                <text
                  x={segX + w / 2}
                  y={y + 40}
                  textAnchor="middle"
                  fontSize={w < 72 ? '8' : '9.5'}
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fontWeight={700}
                  fill={seg.stroke}
                >
                  {seg.actualLabel || `${seg.bytes} B`}
                </text>
                <text
                  x={segX + w / 2}
                  y={y + 57}
                  textAnchor="middle"
                  fontSize="8"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fill={pal.textMuted}
                >
                  {w < 82 ? seg.sub.slice(0, 12) : seg.sub}
                </text>
              </g>
            );
          })}
        </g>
      );
    };

    return (
      <svg
        ref={svgExportRef}
        data-theme-aware="true"
        viewBox={`0 0 ${W} ${H}`}
        className="w-full h-auto block select-none"
        role="img"
        aria-label="RFC 7348 VXLAN and RFC 8926 GENEVE wire encapsulation stack and byte overhead comparison"
      >
        <rect width={W} height={H} fill={pal.bg} />
        <text
          x={startX}
          y={28}
          fontSize="13"
          fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
          fontWeight={700}
          fill={pal.textPrimary}
        >
          On-the-Wire Encapsulation Stack &amp; MTU Budget ({underlayIp} Underlay
          {includeOuterVlan ? ' + 802.1Q' : ''}
          {includePqcTunnel ? ' + WireGuard ML-KEM-1024' : ''})
        </text>
        <text
          x={W - startX}
          y={28}
          textAnchor="end"
          fontSize="10"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fill={pal.textMuted}
        >
          Left = Outer Physical Wire → Right = Encapsulated Inner Tenant Frame
        </text>

        {renderStrip(
          '1. VXLAN Wire Frame — RFC 7348 (UDP 4789 · Fixed 8B Overlay Header)',
          overheadMath.vxlanTotal,
          pal.vxlanAccent,
          vxlanSegments,
          72
        )}

        {renderStrip(
          `2. GENEVE Wire Frame — RFC 8926 (UDP 6081 · 8B Base + ${geneveOptionsBytes}B TLV Options)`,
          overheadMath.geneveTotal,
          pal.geneveAccent,
          geneveSegments,
          202
        )}

        {/* Bottom MTU Engineering Callout Bar */}
        <rect
          x={startX}
          y={302}
          width={innerW}
          height={46}
          rx={8}
          fill={pal.panelBg}
          stroke={pal.border}
          strokeWidth={1.2}
        />
        <text
          x={startX + 16}
          y={322}
          fontSize="10.5"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={pal.vxlanAccent}
        >
          VXLAN Overhead: {overheadMath.vxlanTotal}B → Effective MTU: {overheadMath.vxlanMtu1500}B (1500B link) / {overheadMath.vxlanMtu9000}B (9000B Jumbo)
        </text>
        <text
          x={startX + 16}
          y={339}
          fontSize="10.5"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fontWeight={700}
          fill={pal.geneveAccent}
        >
          GENEVE Overhead: {overheadMath.geneveTotal}B ({geneveOptionsBytes}B TLVs) → Effective MTU: {overheadMath.geneveMtu1500}B (1500B link) / {overheadMath.geneveMtu9000}B (9000B Jumbo) · Delta vs VXLAN: {overheadMath.geneveTotal - overheadMath.vxlanTotal >= 0 ? '+' : ''}{overheadMath.geneveTotal - overheadMath.vxlanTotal}B
        </text>
      </svg>
    );
  };

  // Render Interactive VTEP / NVE Encapsulation & Decapsulation Data-Path Graphic (RFC 7348 §4 & RFC 8926 §4)
  const renderVtepDatapathSvg = () => {
    const W = 1120;
    const H = 370;
    const isGeneve = protocolView === 'GENEVE';
    const showBoth = protocolView === 'COMPARE';
    const accent = isGeneve ? pal.geneveStroke : pal.vxlanStroke;

    return (
      <svg
        ref={svgExportRef}
        data-theme-aware="true"
        viewBox={`0 0 ${W} ${H}`}
        className="w-full h-auto block select-none"
        role="img"
        aria-label="VXLAN RFC 7348 and GENEVE RFC 8926 VTEP NVE encapsulation, ECMP underlay transport, and decapsulation verification pipeline"
      >
        <defs>
          <marker
            id="rfcArrowCyan"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill={pal.vxlanStroke} />
          </marker>
          <marker
            id="rfcArrowPurple"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="6"
            markerHeight="6"
            orient="auto-start-reverse"
          >
            <path d="M 0 1 L 10 5 L 0 9 z" fill={pal.geneveStroke} />
          </marker>
        </defs>

        <rect width={W} height={H} fill={pal.bg} />

        <text
          x={28}
          y={28}
          fontSize="13"
          fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
          fontWeight={700}
          fill={pal.textPrimary}
        >
          RFC 7348 / RFC 8926 End-to-End VTEP (NVE) Encapsulation, ECMP Underlay &amp; Decapsulation Pipeline
        </text>
        <text
          x={W - 28}
          y={28}
          textAnchor="end"
          fontSize="10"
          fontFamily="JetBrains Mono, ui-monospace, monospace"
          fill={pal.textMuted}
        >
          VNI {sampleVni} ({vniHex}) · Underlay {underlayIp}
        </text>

        {/* Stage 1: Tenant Source VM / Pod */}
        <rect x={28} y={66} width={165} height={240} rx={10} fill={pal.payloadFill} stroke={pal.payloadStroke} strokeWidth={1.5} />
        <text x={110} y={92} textAnchor="middle" fontSize="11" fontFamily="Plus Jakarta Sans, sans-serif" fontWeight={700} fill={pal.textPrimary}>
          1. Tenant Endpoint A
        </text>
        <text x={110} y={110} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono, monospace" fill={pal.payloadStroke}>
          10.10.0.10 / VNI {sampleVni}
        </text>
        <rect x={42} y={132} width={137} height={74} rx={6} fill={pal.panelBg} stroke={pal.border} />
        <text x={110} y={152} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono, monospace" fontWeight={700} fill={pal.textPrimary}>
          Inner Tenant Frame
        </text>
        <text x={110} y={170} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          Dst MAC: aa:bb:cc:02
        </text>
        <text x={110} y={185} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          10.10.0.10 → 10.10.0.20
        </text>
        <text x={110} y={240} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          Unaware of Overlay
        </text>
        <text x={110} y={256} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          (Standard L2/L3 Stack)
        </text>

        {/* Arrow 1 -> 2 */}
        <line x1={193} y1={186} x2={228} y2={186} stroke={accent} strokeWidth={2} markerEnd={isGeneve ? 'url(#rfcArrowPurple)' : 'url(#rfcArrowCyan)'} />

        {/* Stage 2: Ingress VTEP / NVE */}
        <rect x={232} y={66} width={220} height={240} rx={10} fill={isGeneve ? pal.geneveFill : pal.vxlanFill} stroke={accent} strokeWidth={1.6} />
        <text x={342} y={92} textAnchor="middle" fontSize="11" fontFamily="Plus Jakarta Sans, sans-serif" fontWeight={700} fill={pal.textPrimary}>
          2. Ingress VTEP / NVE
        </text>
        <text x={342} y={110} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono, monospace" fill={isGeneve ? pal.geneveAccent : pal.vxlanAccent}>
          Underlay IP 172.16.1.11
        </text>

        {/* VXLAN Encap Box */}
        <rect x={246} y={126} width={192} height={74} rx={6} fill={pal.panelBg} stroke={pal.vxlanStroke} strokeWidth={showBoth || !isGeneve ? 1.4 : 0.7} opacity={isGeneve ? 0.45 : 1} />
        <text x={256} y={144} fontSize="9.5" fontFamily="JetBrains Mono, monospace" fontWeight={700} fill={pal.vxlanAccent}>
          RFC 7348 VXLAN Encap
        </text>
        <text x={256} y={160} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          • Set I-Flag = 1, R = 0
        </text>
        <text x={256} y={174} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          • Stamp 24b VNI = {sampleVni}
        </text>
        <text x={256} y={188} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          • UDP Dst 4789 · Src = Hash
        </text>

        {/* GENEVE Encap Box */}
        <rect x={246} y={212} width={192} height={82} rx={6} fill={pal.panelBg} stroke={pal.geneveStroke} strokeWidth={showBoth || isGeneve ? 1.4 : 0.7} opacity={!showBoth && !isGeneve ? 0.45 : 1} />
        <text x={256} y={230} fontSize="9.5" fontFamily="JetBrains Mono, monospace" fontWeight={700} fill={pal.geneveAccent}>
          RFC 8926 GENEVE Encap
        </text>
        <text x={256} y={246} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          • Ver=0 · OptLen={geneveOptLenWords} ({geneveOptionsBytes}B)
        </text>
        <text x={256} y={260} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          • Proto={geneveProto} · C={geneveHasCritical ? 1 : 0} O={geneveOamFlag ? 1 : 0}
        </text>
        <text x={256} y={274} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.tlvAccent}>
          • Append {activeTlvs.length} TLV Option(s) · UDP 6081
        </text>

        {/* Arrows 2 -> 3 (Dual ECMP Spine Paths) */}
        <line x1={452} y1={146} x2={494} y2={120} stroke={pal.vxlanStroke} strokeWidth={2} markerEnd="url(#rfcArrowCyan)" />
        <line x1={452} y1={230} x2={494} y2={252} stroke={pal.geneveStroke} strokeWidth={2} markerEnd="url(#rfcArrowPurple)" />

        {/* Stage 3: Routed L3 ECMP Underlay + Inline TLV Inspection */}
        <rect x={498} y={66} width={178} height={110} rx={10} fill={pal.udpFill} stroke={pal.vxlanStroke} strokeWidth={1.3} />
        <text x={587} y={90} textAnchor="middle" fontSize="10.5" fontFamily="Plus Jakarta Sans, sans-serif" fontWeight={700} fill={pal.textPrimary}>
          3A. L3 ECMP Spine Fabric
        </text>
        <text x={587} y={108} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.vxlanAccent}>
          UDP Src Port Hash Balancing
        </text>
        <text x={587} y={128} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          Routes Outer {underlayIp} Only
        </text>
        <text x={587} y={145} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          {includePqcTunnel ? 'Wrapped in ML-KEM-1024 PQC' : 'Zero Tenant MAC Learning'}
        </text>
        <text x={587} y={162} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.pqcStroke}>
          MTU 9000 Jumbo Recommended
        </text>

        <rect x={498} y={196} width={178} height={110} rx={10} fill={pal.tlvFill} stroke={pal.tlvStroke} strokeWidth={1.4} />
        <text x={587} y={220} textAnchor="middle" fontSize="10.5" fontFamily="Plus Jakarta Sans, sans-serif" fontWeight={700} fill={pal.textPrimary}>
          3B. GENEVE Inline NGFW
        </text>
        <text x={587} y={238} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.tlvAccent}>
          RFC 8926 Transit TLV Read
        </text>
        <text x={587} y={257} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          Inspects SG / SPIFFE TLVs
        </text>
        <text x={587} y={273} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          Zero-NAT Service Chaining
        </text>
        <text x={587} y={290} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.criticalStroke}>
          Drops Unrecognized C=1 TLVs
        </text>

        {/* Arrows 3 -> 4 */}
        <line x1={676} y1={120} x2={716} y2={150} stroke={pal.vxlanStroke} strokeWidth={2} markerEnd="url(#rfcArrowCyan)" />
        <line x1={676} y1={252} x2={716} y2={225} stroke={pal.geneveStroke} strokeWidth={2} markerEnd="url(#rfcArrowPurple)" />

        {/* Stage 4: Egress VTEP / NVE Validation & Decapsulation */}
        <rect x={720} y={66} width={210} height={240} rx={10} fill={pal.panelBg} stroke={pal.pqcStroke} strokeWidth={1.6} />
        <text x={825} y={92} textAnchor="middle" fontSize="11" fontFamily="Plus Jakarta Sans, sans-serif" fontWeight={700} fill={pal.textPrimary}>
          4. Egress VTEP / NVE
        </text>
        <text x={825} y={110} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono, monospace" fill={pal.pqcStroke}>
          Underlay IP 172.16.1.12
        </text>

        <rect x={734} y={126} width={182} height={168} rx={6} fill={pal.bg} stroke={pal.border} />
        <text x={744} y={145} fontSize="9.5" fontFamily="JetBrains Mono, monospace" fontWeight={700} fill={pal.pqcStroke}>
          RFC Verification Gates:
        </text>
        <text x={744} y={165} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          1. Verify Outer VTEP ACL
        </text>
        <text x={744} y={183} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.vxlanAccent}>
          2. VXLAN: Assert I-Flag == 1
        </text>
        <text x={744} y={201} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.geneveAccent}>
          3. GENEVE: Assert Ver == 0
        </text>
        <text x={744} y={219} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.criticalStroke}>
          4. Drop unknown C=1 TLVs
        </text>
        <text x={744} y={237} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.tlvAccent}>
          5. Trap O=1 OAM (No VM fwd)
        </text>
        <text x={744} y={255} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textSecondary}>
          6. Strip Outer Hdr &amp; Map VNI
        </text>
        <text x={744} y={275} fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.pqcStroke}>
          → Deliver to VNI {sampleVni}
        </text>

        {/* Arrow 4 -> 5 */}
        <line x1={930} y1={186} x2={956} y2={186} stroke={pal.pqcStroke} strokeWidth={2} markerEnd="url(#rfcArrowCyan)" />

        {/* Stage 5: Tenant Destination VM / Pod */}
        <rect x={960} y={66} width={132} height={240} rx={10} fill={pal.payloadFill} stroke={pal.payloadStroke} strokeWidth={1.5} />
        <text x={1026} y={92} textAnchor="middle" fontSize="11" fontFamily="Plus Jakarta Sans, sans-serif" fontWeight={700} fill={pal.textPrimary}>
          5. Endpoint B
        </text>
        <text x={1026} y={110} textAnchor="middle" fontSize="9.5" fontFamily="JetBrains Mono, monospace" fill={pal.payloadStroke}>
          10.10.0.20
        </text>
        <rect x={972} y={136} width={108} height={68} rx={6} fill={pal.panelBg} stroke={pal.border} />
        <text x={1026} y={158} textAnchor="middle" fontSize="9" fontFamily="JetBrains Mono, monospace" fontWeight={700} fill={pal.textPrimary}>
          Decapsulated
        </text>
        <text x={1026} y={175} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          Original Frame
        </text>
        <text x={1026} y={191} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.pqcStroke}>
          VNI {sampleVni} Only
        </text>
        <text x={1026} y={242} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          Zero Cross-Tenant
        </text>
        <text x={1026} y={258} textAnchor="middle" fontSize="8.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          Leakage Verified
        </text>

        {/* Footer legend */}
        <text x={28} y={344} fontSize="9.5" fontFamily="JetBrains Mono, monospace" fill={pal.textMuted}>
          Normative Sources: IETF RFC 7348 §4–§5 (VXLAN VTEP Bridging &amp; Header) · IETF RFC 8926 §3–§4 (GENEVE NVE Transit, OAM &amp; Critical TLV Handling)
        </text>
      </svg>
    );
  };

  return (
    <section
      aria-label="IETF RFC 7348 VXLAN and RFC 8926 GENEVE Interactive Protocol Graphics"
      className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5"
    >
      {/* Top Header & Graphic Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Binary className="w-4 h-4 shrink-0" />
            <span>IETF RFC-Compliant Protocol Graphics · RFC 7348 (VXLAN) &amp; RFC 8926 (GENEVE)</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100">
            Bit-Level RFC Header Schematics, Wire Encapsulation &amp; VTEP Data-Path
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Interactive 32-bit word diagrams adhering strictly to <strong className="text-cyan-300">RFC 7348 §5</strong> (VXLAN fixed 8-byte header, UDP 4789, I-flag &amp; 24-bit VNI) and <strong className="text-purple-300">RFC 8926 §3.4–§3.5</strong> (GENEVE base header, UDP 6081, Ver/Opt Len/O/C/Protocol Type &amp; variable-length TLV options). Click any header field to inspect exact bit offsets and security controls.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
          {/* Graphic Mode Tabs */}
          <div
            className="inline-flex p-0.5 rounded-lg bg-slate-950 border border-slate-800"
            role="tablist"
            aria-label="Select RFC graphic view"
          >
            {(
              [
                { id: 'BIT_HEADERS', label: '32-Bit RFC Headers' },
                { id: 'WIRE_STACK', label: 'Wire Stack & MTU' },
                { id: 'VTEP_DATAPATH', label: 'VTEP / NVE Flow' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={graphicTab === tab.id}
                onClick={() => setGraphicTab(tab.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  graphicTab === tab.id
                    ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-700/80'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={handleDownloadSvg}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950/60 hover:bg-emerald-900/70 border border-emerald-800 text-emerald-300 font-semibold whitespace-nowrap transition-colors cursor-pointer"
            title="Download the currently displayed RFC schematic as a scalable vector graphic (.svg)"
          >
            <Download className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>{exportFeedback ? 'SVG Saved' : 'Export SVG'}</span>
          </button>
        </div>
      </div>

      {/* Interactive RFC Parameter Controls Strip */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-3">
          {/* Protocol Focus Switcher */}
          {graphicTab !== 'WIRE_STACK' && (
            <div className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
              {(
                [
                  { id: 'COMPARE', label: 'Side-by-Side' },
                  { id: 'VXLAN', label: 'VXLAN (7348)' },
                  { id: 'GENEVE', label: 'GENEVE (8926)' },
                ] as const
              ).map((m) => (
                <button
                  key={m.id}
                  type="button"
                  onClick={() => setProtocolView(m.id)}
                  className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    protocolView === m.id
                      ? 'bg-slate-800 text-slate-100 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {m.label}
                </button>
              ))}
            </div>
          )}

          {/* Underlay IPv4 / IPv6 */}
          <div className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
            {(['IPv4', 'IPv6'] as const).map((ipVer) => (
              <button
                key={ipVer}
                type="button"
                onClick={() => setUnderlayIp(ipVer)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  underlayIp === ipVer
                    ? 'bg-cyan-950 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {ipVer} ({ipVer === 'IPv4' ? '20B' : '40B'})
              </button>
            ))}
          </div>

          {/* Outer 802.1Q + PQC Underlay toggles */}
          <button
            type="button"
            onClick={() => setIncludeOuterVlan((v) => !v)}
            className={`px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              includeOuterVlan
                ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            802.1Q Outer Tag: {includeOuterVlan ? 'ON (+4B)' : 'OFF'}
          </button>

          <button
            type="button"
            onClick={() => setIncludePqcTunnel((v) => !v)}
            className={`px-2.5 py-1.5 rounded-lg border inline-flex items-center gap-1.5 transition-colors whitespace-nowrap cursor-pointer ${
              includePqcTunnel
                ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300 font-semibold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3 h-3 shrink-0" />
            <span>PQC Underlay: {includePqcTunnel ? 'ML-KEM (+32B)' : 'OFF'}</span>
          </button>
        </div>

        {/* Live VNI & GENEVE Protocol Type Controls */}
        <div className="flex flex-wrap items-center gap-2.5 tabular-nums">
          <label className="inline-flex items-center gap-1.5 text-slate-400">
            <span>VNI:</span>
            <select
              aria-label="Sample 24-bit Virtual Network Identifier"
              value={sampleVni}
              onChange={(e) => setSampleVni(Number(e.target.value))}
              className="bg-slate-900 border border-slate-700 rounded-md px-2 py-1 text-cyan-300 font-semibold focus:outline-none focus:border-cyan-500 cursor-pointer"
            >
              <option value={10010}>10010 (Finance)</option>
              <option value={20040}>20040 (OT/ICS)</option>
              <option value={81001}>81001 (K8s Payment)</option>
              <option value={16777215}>16777215 (Max 24-bit)</option>
            </select>
          </label>

          <label className="inline-flex items-center gap-1.5 text-slate-400">
            <span>GENEVE Proto:</span>
            <select
              aria-label="GENEVE RFC 8926 Protocol Type EtherType"
              value={geneveProto}
              onChange={(e) => setGeneveProto(e.target.value as GenevePayloadProto)}
              className="bg-slate-900 border border-slate-700 rounded-md px-2 py-1 text-purple-300 font-semibold focus:outline-none focus:border-purple-500 cursor-pointer"
            >
              <option value="0x6558">0x6558 (Ethernet L2)</option>
              <option value="0x0800">0x0800 (IPv4 L3)</option>
              <option value="0x86DD">0x86DD (IPv6 L3)</option>
              <option value="0x8847">0x8847 (MPLS)</option>
            </select>
          </label>

          <button
            type="button"
            onClick={() => setGeneveOamFlag((v) => !v)}
            className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
              geneveOamFlag
                ? 'bg-rose-950/70 border-rose-700 text-rose-300 font-semibold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
            title="Toggle RFC 8926 O (OAM Control Packet) flag"
          >
            O-Flag: {geneveOamFlag ? '1 (OAM)' : '0'}
          </button>
        </div>
      </div>

      {/* Main RFC Graphic Canvas */}
      <div className="rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
        {graphicTab === 'BIT_HEADERS' && (
          <svg
            ref={svgExportRef}
            data-theme-aware="true"
            viewBox={
              protocolView === 'COMPARE'
                ? '0 0 1120 455'
                : protocolView === 'VXLAN'
                  ? '0 0 760 350'
                  : '0 0 760 455'
            }
            className="w-full h-auto block select-none"
            role="img"
            aria-label="IETF RFC 7348 VXLAN and RFC 8926 GENEVE 32-bit wire header diagrams"
          >
            <rect
              width={protocolView === 'COMPARE' ? 1120 : 760}
              height={protocolView === 'VXLAN' ? 350 : 455}
              fill={pal.bg}
            />

            {protocolView === 'COMPARE' && (
              <>
                {renderVxlanRfcBlock(22, 16, 520)}
                {/* Center Divider */}
                <line
                  x1={560}
                  y1={20}
                  x2={560}
                  y2={435}
                  stroke={pal.border}
                  strokeWidth={1.2}
                  strokeDasharray="4 4"
                />
                {renderGeneveRfcBlock(578, 16, 520)}

                {/* RFC 7348 Footer Comparison Callout under VXLAN (aligns height cleanly with GENEVE TLVs) */}
                <rect
                  x={22}
                  y={350}
                  width={520}
                  height={86}
                  rx={8}
                  fill={pal.panelBg}
                  stroke={pal.border}
                  strokeWidth={1.2}
                />
                <text
                  x={36}
                  y={372}
                  fontSize="10.5"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fontWeight={700}
                  fill={pal.vxlanAccent}
                >
                  RFC 7348 Wire Summary (Fixed 8-Byte Header · Zero Options)
                </text>
                <text
                  x={36}
                  y={391}
                  fontSize="9.2"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fill={pal.textSecondary}
                >
                  • Total Encapsulation Overhead: {overheadMath.vxlanTotal}B ({underlayIp}) · Inner MTU: {overheadMath.vxlanMtu1500}B / {overheadMath.vxlanMtu9000}B
                </text>
                <text
                  x={36}
                  y={407}
                  fontSize="9.2"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fill={pal.textSecondary}
                >
                  • Payload Type: Strictly Ethernet L2 Frames · Hardware Switch ASIC Line-Rate Offload
                </text>
                <text
                  x={36}
                  y={423}
                  fontSize="9.2"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fill={pal.tlvAccent}
                >
                  • Contrast vs GENEVE: No extensible TLV metadata → use GENEVE for inline ZTNA / INT
                </text>
              </>
            )}

            {protocolView === 'VXLAN' && renderVxlanRfcBlock(24, 16, 712)}
            {protocolView === 'GENEVE' && renderGeneveRfcBlock(24, 16, 712)}
          </svg>
        )}

        {graphicTab === 'WIRE_STACK' && renderWireStackSvg()}
        {graphicTab === 'VTEP_DATAPATH' && renderVtepDatapathSvg()}
      </div>

      {/* Bottom Interactive Split: Selected RFC Bit-Field Inspector + GENEVE RFC 8926 §3.5 TLV Builder */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Active RFC Field Inspector */}
        <div className="xl:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div className="flex items-center gap-2 text-xs font-mono">
              <Cpu className="w-4 h-4 text-cyan-400 shrink-0" />
              <span className="font-bold text-slate-100">{selectedField.name}</span>
            </div>
            <span
              className={`text-[11px] font-mono font-semibold ${
                selectedField.protocol === 'GENEVE' ? 'text-purple-400' : 'text-cyan-400'
              }`}
            >
              {selectedField.rfcRef}
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5 text-xs font-mono tabular-nums">
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] text-slate-500">Bit Width &amp; Offset</div>
              <div className="text-slate-100 font-semibold mt-0.5">{selectedField.bits}</div>
              <div className="text-[11px] text-slate-400">{selectedField.offset}</div>
            </div>
            <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
              <div className="text-[10px] text-slate-500">Live Wire Encoding (Hex / Bin)</div>
              <div className="text-cyan-300 font-semibold mt-0.5 truncate" title={selectedField.wireValue}>
                {selectedField.wireValue}
              </div>
              <div className="text-[11px] text-slate-400 truncate" title={selectedField.binaryValue}>
                {selectedField.binaryValue}
              </div>
            </div>
          </div>

          <div className="text-xs text-slate-300 leading-relaxed">
            <span className="font-mono text-[11px] text-slate-400 block mb-0.5">
              IETF Normative Requirement:
            </span>
            {selectedField.normativeRule}
          </div>

          <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 flex items-start gap-2 text-xs">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <div>
              <span className="font-mono text-[11px] text-emerald-400 font-semibold block">
                SOC / Firewall Enforcement Implication
              </span>
              <span className="text-slate-300 leading-relaxed">{selectedField.securityNote}</span>
            </div>
          </div>
        </div>

        {/* Right: Interactive GENEVE RFC 8926 §3.5 TLV Option Builder & Overhead Summary */}
        <div className="xl:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
            <div className="flex items-center gap-2 text-xs font-mono">
              <SlidersHorizontal className="w-4 h-4 text-purple-400 shrink-0" />
              <span className="font-bold text-slate-100">
                GENEVE TLV Options Builder (RFC 8926 §3.5)
              </span>
            </div>
            <span className="text-[11px] font-mono text-amber-300 tabular-nums">
              Opt Len = {geneveOptLenWords} / 63 ({geneveOptionsBytes}B of 252B max)
            </span>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
            {GENEVE_TLV_PRESETS.map((tlv) => {
              const isOn = enabledTlvIds.includes(tlv.id);
              const totalBytes = (1 + tlv.lengthWords) * 4;
              return (
                <button
                  key={tlv.id}
                  type="button"
                  onClick={() => {
                    toggleTlv(tlv.id);
                    setSelectedFieldId('geneve-tlv');
                  }}
                  className={`text-left p-2.5 rounded-lg border transition-colors cursor-pointer space-y-1 ${
                    isOn
                      ? 'bg-purple-950/40 border-purple-700/80 text-slate-100'
                      : 'bg-slate-900/70 border-slate-800 text-slate-400 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 text-[11px] font-mono tabular-nums">
                    <span className={isOn ? 'text-purple-300 font-semibold' : 'text-slate-400'}>
                      {tlv.optionClass}:{tlv.typeHex} · {totalBytes}B
                    </span>
                    <span
                      className={`text-[10px] font-bold ${
                        tlv.critical ? 'text-rose-400' : 'text-slate-400'
                      }`}
                    >
                      {tlv.critical ? 'C=1 Critical' : 'C=0 Optional'}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-100 leading-snug">
                    {tlv.label}
                  </div>
                  <div className="text-[11px] text-slate-400 leading-snug line-clamp-2">
                    {tlv.summary}
                  </div>
                </button>
              );
            })}
          </div>

          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-mono text-slate-400 tabular-nums">
            <span className="inline-flex items-center gap-1.5">
              <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>VXLAN Overhead: {overheadMath.vxlanTotal}B</span>
            </span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1.5">
              <Layers className="w-3.5 h-3.5 text-purple-400 shrink-0" />
              <span>GENEVE Overhead: {overheadMath.geneveTotal}B</span>
            </span>
            <span aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1.5">
              {geneveHasCritical ? (
                <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
              ) : (
                <Network className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              )}
              <span>
                GENEVE C-Flag: {geneveHasCritical ? '1 (Fail-Closed)' : '0 (Pass-Through)'}
              </span>
            </span>
          </div>
        </div>
      </div>

      {/* Detailed RFC 7348 VXLAN Full-Frame Packet Header Breakdown & BUM Replication Architecture */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
              <Layers className="w-4 h-4 shrink-0" />
              <span>RFC 7348 §5 Full-Frame VXLAN Packet Header Breakdown &amp; Encapsulation Table</span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Exact byte offsets and live wire hex encoding for a VXLAN-encapsulated multi-tenant frame ({underlayIp} underlay
              {includeOuterVlan ? ' + IEEE 802.1Q outer tag' : ''}
              {includePqcTunnel ? ' + ML-KEM-1024 PQC wrapper' : ''}, VNI {sampleVni}).
            </p>
          </div>
          <div className="bg-slate-900 border border-cyan-900/60 rounded-lg px-3 py-2 font-mono text-[11px] tabular-nums shrink-0">
            <div className="text-[10px] text-slate-400">Live 64-Bit VXLAN Header (RFC 7348 §5)</div>
            <div className="text-cyan-300 font-semibold mt-0.5">
              W0: <span className="text-emerald-300">08</span> 00 00 00 &nbsp;|&nbsp; W1:{' '}
              <span className="text-cyan-200">{vniBytesSpaced}</span> 00
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
                <th className="py-2 pr-3 whitespace-nowrap">Byte Offset</th>
                <th className="py-2 pr-3 whitespace-nowrap">Encapsulation Layer</th>
                <th className="py-2 pr-3 whitespace-nowrap">Size</th>
                <th className="py-2 pr-3 whitespace-nowrap">Normative Spec</th>
                <th className="py-2 pr-3 whitespace-nowrap">Live Wire Hex / Encoding</th>
                <th className="py-2">RFC Requirement &amp; Data-Plane Function</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {vxlanFullFrameRows.map((row) => (
                <tr key={row.id} className="hover:bg-slate-900/50 transition-colors">
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400 whitespace-nowrap tabular-nums">
                    {row.offsetRange}
                  </td>
                  <td className="py-2.5 pr-3 font-semibold whitespace-nowrap">
                    <span
                      className={
                        row.tone === 'cyan'
                          ? 'text-cyan-300'
                          : row.tone === 'emerald'
                            ? 'text-emerald-300'
                            : row.tone === 'amber'
                              ? 'text-amber-300'
                              : 'text-slate-200'
                      }
                    >
                      {row.layer}
                    </span>
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-200 whitespace-nowrap tabular-nums">
                    {row.bytesLabel}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-400 whitespace-nowrap">
                    {row.specRef}
                  </td>
                  <td className="py-2.5 pr-3 font-mono text-[11px] text-cyan-200/90 whitespace-nowrap">
                    {row.wireHex}
                  </td>
                  <td className="py-2.5 text-[11px] text-slate-400 leading-snug min-w-[260px]">
                    {row.detail}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        {/* VXLAN BUM Replication Architecture Comparison (RFC 7348 §4.2 vs HER vs RFC 8365 EVPN) */}
        <div className="pt-3 border-t border-slate-800 space-y-3">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2.5">
            <div className="text-xs font-mono font-semibold text-slate-200 flex items-center gap-2">
              <Network className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>VXLAN Multi-Tenant BUM (Broadcast / Unknown-Unicast / Multicast) Replication Modes</span>
            </div>
            <div
              className="inline-flex p-0.5 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono shrink-0"
              role="tablist"
              aria-label="Select VXLAN BUM replication mode"
            >
              {(Object.keys(VXLAN_BUM_MODES) as VxlanBumMode[]).map((modeKey) => {
                const mode = VXLAN_BUM_MODES[modeKey];
                const active = bumMode === modeKey;
                return (
                  <button
                    key={modeKey}
                    type="button"
                    role="tab"
                    aria-selected={active}
                    onClick={() => setBumMode(modeKey)}
                    className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                      active
                        ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-800/80'
                        : 'text-slate-400 hover:text-slate-200 border border-transparent'
                    }`}
                  >
                    {mode.shortLabel}
                  </button>
                );
              })}
            </div>
          </div>

          {(() => {
            const activeBum = VXLAN_BUM_MODES[bumMode];
            return (
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 bg-slate-900/70 border border-slate-800 rounded-lg p-3.5 text-xs">
                <div className="lg:col-span-5 space-y-1.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-100">{activeBum.title}</span>
                  </div>
                  <div className="text-[11px] font-mono text-cyan-400">{activeBum.spec}</div>
                  <p className="text-[11px] text-slate-300 leading-relaxed">{activeBum.mechanics}</p>
                </div>
                <div className="lg:col-span-7 grid grid-cols-1 sm:grid-cols-2 gap-2.5 font-mono text-[11px]">
                  <div className="bg-slate-950 border border-slate-800 rounded-md p-2.5">
                    <div className="text-[10px] text-slate-500">Underlay Requirement</div>
                    <div className="text-slate-200 mt-0.5 leading-snug">{activeBum.underlayReq}</div>
                  </div>
                  <div className="bg-slate-950 border border-slate-800 rounded-md p-2.5">
                    <div className="text-[10px] text-slate-500">Broadcast / ARP Storm Risk</div>
                    <div className="text-amber-300 mt-0.5 leading-snug">{activeBum.arpStormRisk}</div>
                  </div>
                  <div className="bg-slate-950 border border-slate-800 rounded-md p-2.5">
                    <div className="text-[10px] text-slate-500">Fabric Scaling Profile</div>
                    <div className="text-slate-200 mt-0.5 leading-snug">{activeBum.scaleProfile}</div>
                  </div>
                  <div className="bg-slate-950 border border-slate-800 rounded-md p-2.5">
                    <div className="text-[10px] text-slate-500">SOC Security Verdict</div>
                    <div
                      className={`mt-0.5 leading-snug font-semibold ${
                        bumMode === 'EVPN_RFC8365'
                          ? 'text-emerald-400'
                          : bumMode === 'HER_UNICAST'
                            ? 'text-cyan-300'
                            : 'text-rose-400'
                      }`}
                    >
                      {activeBum.socVerdict}
                    </div>
                  </div>
                </div>
              </div>
            );
          })()}
        </div>
      </div>
    </section>
  );
};
