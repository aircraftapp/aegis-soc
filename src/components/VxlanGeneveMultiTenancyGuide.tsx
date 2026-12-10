import React, { useMemo, useState } from 'react';
import {
  Network,
  Layers,
  ShieldCheck,
  Lock,
  BookOpen,
  Cpu,
  Server,
  ShieldAlert,
  ArrowRight,
  Info,
  CheckCircle2,
  Eye,
  Maximize2,
  X,
  Radio,
  GitBranch,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { VxlanGeneveRfcDiagrams } from './VxlanGeneveRfcDiagrams';
import { GeneveTlvNegotiationInspector } from './GeneveTlvNegotiationInspector';
import { OverlayRfcIeeeStandardsMatrix } from './OverlayRfcIeeeStandardsMatrix';
import vxlanGeneveDiagramImg from '../assets/images/vxlan_geneve_multitenancy_1796245803844.jpg';
import dwdmDarkFiberDiagramImg from '../assets/images/dwdm_dark_fiber_dci_1796245807104.jpg';
import evpnBgpDiagramImg from '../assets/images/evpn_bgp_dci_fabric_1796245805769.jpg';

interface ArchitectureVisualBlueprint {
  id: 'vxlan_geneve' | 'dwdm_dark_fiber' | 'evpn_bgp';
  code: string;
  title: string;
  subtitle: string;
  protocolTag: string;
  imageUrl: string;
  alt: string;
  summary: string;
  keyHighlights: string[];
}

const ARCHITECTURE_VISUAL_BLUEPRINTS: ArchitectureVisualBlueprint[] = [
  {
    id: 'vxlan_geneve',
    code: 'FIG 01 · OVERLAY DATA PLANE',
    title: 'VXLAN & GENEVE Multi-Tenancy Encapsulation',
    subtitle: 'RFC 7348 (UDP 4789) vs. RFC 8926 (UDP 6081) Virtual Segment Isolation',
    protocolTag: '24-Bit VNI · 16.7M Segments · Extensible TLVs',
    imageUrl: vxlanGeneveDiagramImg,
    alt: 'Technical architecture blueprint showing VXLAN UDP 4789 fixed 8-byte VNI encapsulation compared with GENEVE UDP 6081 extensible TLV security metadata headers isolating multi-tenant workloads across shared spine-leaf fabric',
    summary:
      'Encapsulates tenant Layer-2 Ethernet frames inside Layer-3 UDP/IP packets so overlapping customer subnets (e.g., 10.10.0.0/24) coexist on shared physical servers without collision. GENEVE extends VXLAN by embedding variable-length TLV security tags (SPIFFE identity, Zero Trust posture, service-chain telemetry) directly in the packet header.',
    keyHighlights: [
      '24-bit VNI scales from 4,094 VLANs to 16,777,216 isolated tenant segments',
      'VXLAN (UDP 4789) delivers fixed 8-byte wire-speed hardware ASIC offload',
      'GENEVE (UDP 6081) carries extensible TLV metadata for ZTNA & IDS/IPS service chaining',
    ],
  },
  {
    id: 'dwdm_dark_fiber',
    code: 'FIG 02 · OPTICAL LAYER-1 RESILIENCY',
    title: 'DWDM Traffic Separation Over Dual Dark Fiber',
    subtitle: 'Active-Active Sovereign DCI Between Paris PA4 & Frankfurt FR5',
    protocolTag: 'ITU-T C-Band λ1–λ4 · <50ms Optical Protection',
    imageUrl: dwdmDarkFiberDiagramImg,
    alt: 'Technical optical network blueprint showing DWDM wavelength multiplexing separating tenant traffic across lambdas 1 to 4 over physically diverse North and South Dark Fiber conduits between Paris PA4 and Frankfurt FR5 data centers with sub-50ms optical protection switching',
    summary:
      'Dense Wavelength Division Multiplexing (DWDM) isolates regulated tenant and control-plane traffic onto physically distinct optical wavelengths (λ1–λ4) inside private leased Dark Fiber. Dual geographically diverse conduits (North Primary & South Secondary) with Optical Protection Switching (OPS) guarantee deterministic sub-50ms failover on fiber cuts.',
    keyHighlights: [
      'λ1 (1550.12nm) Financial/Gov VXLAN · λ2 (1551.72nm) GENEVE ZTNA · λ3 (1553.33nm) Storage Replication · λ4 (1554.94nm) OOB Management',
      'Physical Layer-1 optical separation eliminates cross-tenant RF/packet contention',
      'Hardware L1 AES-256-GCM / MACsec + QKD encryption across dual diverse fiber paths (<50ms failover)',
    ],
  },
  {
    id: 'evpn_bgp',
    code: 'FIG 03 · CONTROL PLANE FABRIC',
    title: 'EVPN with MP-BGP Inter-DC Fabric Control Plane',
    subtitle: 'RFC 7432 / RFC 8365 Route Distribution Across Multi-Tenant VRFs',
    protocolTag: 'MP-BGP TCP 179 · Type-2 MAC/IP · Type-5 Prefix',
    imageUrl: evpnBgpDiagramImg,
    alt: 'Technical network blueprint showing MP-BGP EVPN Route Reflectors exchanging Type-2 MAC/IP and Type-5 IP Prefix routes over TCP 179 to orchestrate VTEP tunnels and per-tenant VRF isolation across Data Center 1 and Data Center 2',
    summary:
      'Replaces noisy flood-and-learn broadcast storms with a deterministic MP-BGP EVPN control plane. Border Leaf VTEPs advertise tenant MAC/IP bindings (Route Type-2) and inter-subnet prefixes (Route Type-5) tagged with per-tenant Route Targets (RT) and Route Distinguishers (RD), synchronizing multi-DC VXLAN/GENEVE forwarding tables seamlessly.',
    keyHighlights: [
      'EVPN Type-2 (MAC/IP) suppresses ARP flooding and enables live VM/pod vMotion across DCs',
      'EVPN Type-5 (IP Prefix) provides distributed Anycast Gateway Layer-3 routing per tenant VRF',
      'RPKI + BGPsec + GTSM (TTL=255) cryptographically protect DCI peering sessions over DWDM',
    ],
  },
];

type ComplexityTierId = 'tier1_simple' | 'tier2_moderate' | 'tier3_complex' | 'tier4_sovereign';

interface TopologyNodeSpec {
  id: string;
  label: string;
  sublabel: string;
  x: number;
  y: number;
  w: number;
  h: number;
  kind: 'spine' | 'leaf' | 'security' | 'tenant_a' | 'tenant_b' | 'tenant_c' | 'tunnel' | 'diode';
  encapsulationTag: string;
  roleSummary: string;
  securityRule: string;
  ipOrVni: string;
}

interface TopologyEdgeSpec {
  id: string;
  from: string;
  to: string;
  label: string;
  kind: 'underlay' | 'vxlan' | 'geneve' | 'pqc_encrypted' | 'service_chain' | 'diode';
  dashed?: boolean;
}

interface PacketHeaderField {
  label: string;
  bytes: string;
  detail: string;
  tone: 'slate' | 'cyan' | 'purple' | 'emerald' | 'amber';
}

interface ComplexityTierConfig {
  id: ComplexityTierId;
  levelLabel: string;
  title: string;
  scaleSummary: string;
  protocolChoice: string;
  udpPort: string;
  whyThisTier: string;
  strengths: string[];
  tradeoffs: string;
  nodes: TopologyNodeSpec[];
  edges: TopologyEdgeSpec[];
  packetHeader: PacketHeaderField[];
}

const COMPLEXITY_TIERS: ComplexityTierConfig[] = [
  {
    id: 'tier1_simple',
    levelLabel: 'Level 1 · Simple',
    title: 'Single-Site Overlapping-IP VXLAN Fabric',
    scaleSummary: '2 – 20 Tenants · Single Data Center',
    protocolChoice: 'VXLAN (RFC 7348)',
    udpPort: 'UDP 4789',
    whyThisTier:
      'Ideal when a growing organization or small colocation operator outgrows the 4,094 VLAN limit or needs two departments/customers to run identical private IP subnets (10.10.0.0/24) safely on shared servers.',
    strengths: [
      'Hardware ASIC line-rate offload on nearly all top-of-rack switches and NICs',
      'Simple 24-bit VNI mapping separates Tenant A (VNI 10010) and Tenant B (VNI 10020)',
      'Minimal control-plane overhead for small single-site clusters',
    ],
    tradeoffs:
      'Fixed 8-byte VXLAN header carries only the VNI—no built-in metadata for per-packet security tags or dynamic service chaining.',
    nodes: [
      {
        id: 't1-fw',
        label: 'Perimeter OpenBSD PF',
        sublabel: 'North-South NAT & ACLs',
        x: 375,
        y: 22,
        w: 190,
        h: 48,
        kind: 'security',
        encapsulationTag: 'Border Gateway',
        roleSummary: 'Enforces ingress/egress firewalling and isolates external WAN traffic from internal VTEP underlay IPs.',
        securityRule: 'block in quick on egress proto udp to port 4789 (Prevents external VXLAN spoofing)',
        ipOrVni: 'WAN Border · AS64512',
      },
      {
        id: 't1-sp1',
        label: 'Spine Switch 01',
        sublabel: 'L3 IP Underlay (ECMP)',
        x: 215,
        y: 112,
        w: 170,
        h: 48,
        kind: 'spine',
        encapsulationTag: 'IP Underlay',
        roleSummary: 'Pure Layer-3 routed fabric forwarding outer UDP 4789 packets between Leaf VTEPs with zero awareness of tenant MACs.',
        securityRule: 'MTU 9000 Jumbo Frames + Underlay-only VTEP routing table',
        ipOrVni: 'Underlay 172.16.0.1',
      },
      {
        id: 't1-sp2',
        label: 'Spine Switch 02',
        sublabel: 'L3 IP Underlay (ECMP)',
        x: 555,
        y: 112,
        w: 170,
        h: 48,
        kind: 'spine',
        encapsulationTag: 'IP Underlay',
        roleSummary: 'Active-active ECMP underlay redundancy ensuring sub-second failover if Spine-01 drops.',
        securityRule: 'uRPF Strict Mode on all underlay links',
        ipOrVni: 'Underlay 172.16.0.2',
      },
      {
        id: 't1-lf1',
        label: 'Leaf VTEP-A',
        sublabel: 'Encap / Decap UDP 4789',
        x: 115,
        y: 216,
        w: 185,
        h: 52,
        kind: 'leaf',
        encapsulationTag: 'VTEP 172.16.1.11',
        roleSummary: 'Wraps Tenant A/B Ethernet frames into VXLAN UDP packets tagged with each tenant’s 24-bit VNI.',
        securityRule: 'Drop UDP 4789 originating from tenant-facing access ports',
        ipOrVni: 'VNI 10010 · VNI 10020',
      },
      {
        id: 't1-lf2',
        label: 'Leaf VTEP-B',
        sublabel: 'Encap / Decap UDP 4789',
        x: 640,
        y: 216,
        w: 185,
        h: 52,
        kind: 'leaf',
        encapsulationTag: 'VTEP 172.16.1.12',
        roleSummary: 'Decapsulates matching VNI frames and delivers them strictly into the corresponding tenant bridge domain.',
        securityRule: 'MAC-learning cap + BPDU Guard on tenant ports',
        ipOrVni: 'VNI 10010 · VNI 10020',
      },
      {
        id: 't1-ta1',
        label: 'Tenant A · Web/App',
        sublabel: '10.10.0.10 (VNI 10010)',
        x: 40,
        y: 328,
        w: 165,
        h: 54,
        kind: 'tenant_a',
        encapsulationTag: 'VNI 10010',
        roleSummary: 'Isolated Tenant A workload communicating with Rack B over VXLAN VNI 10010.',
        securityRule: 'Zero visibility into VNI 10020 despite identical 10.10.0.0/24 subnet',
        ipOrVni: '10.10.0.10/24',
      },
      {
        id: 't1-tb1',
        label: 'Tenant B · ERP Host',
        sublabel: '10.10.0.10 (VNI 10020)',
        x: 230,
        y: 328,
        w: 165,
        h: 54,
        kind: 'tenant_b',
        encapsulationTag: 'VNI 10020',
        roleSummary: 'Uses the exact same IP (10.10.0.10) as Tenant A without any conflict thanks to VNI 10020 isolation.',
        securityRule: 'Strictly isolated broadcast domain & ARP table',
        ipOrVni: '10.10.0.10/24',
      },
      {
        id: 't1-ta2',
        label: 'Tenant A · Database',
        sublabel: '10.10.0.20 (VNI 10010)',
        x: 545,
        y: 328,
        w: 165,
        h: 54,
        kind: 'tenant_a',
        encapsulationTag: 'VNI 10010',
        roleSummary: 'Receives decapsulated VNI 10010 packets from Tenant A Web/App across the spine-leaf underlay.',
        securityRule: 'Ingress ACL allows only TCP/5432 from 10.10.0.10',
        ipOrVni: '10.10.0.20/24',
      },
      {
        id: 't1-tb2',
        label: 'Tenant B · Backup',
        sublabel: '10.10.0.20 (VNI 10020)',
        x: 735,
        y: 328,
        w: 165,
        h: 54,
        kind: 'tenant_b',
        encapsulationTag: 'VNI 10020',
        roleSummary: 'Isolated Tenant B backup target reachable only inside VNI 10020.',
        securityRule: 'Cannot reach Tenant A hosts even on the same physical Leaf switch',
        ipOrVni: '10.10.0.20/24',
      },
    ],
    edges: [
      { id: 'e1', from: 't1-fw', to: 't1-sp1', label: 'Routed Uplink', kind: 'underlay' },
      { id: 'e2', from: 't1-fw', to: 't1-sp2', label: 'Routed Uplink', kind: 'underlay' },
      { id: 'e3', from: 't1-sp1', to: 't1-lf1', label: 'Underlay IP', kind: 'underlay' },
      { id: 'e4', from: 't1-sp1', to: 't1-lf2', label: 'Underlay IP', kind: 'underlay' },
      { id: 'e5', from: 't1-sp2', to: 't1-lf1', label: 'Underlay IP', kind: 'underlay' },
      { id: 'e6', from: 't1-sp2', to: 't1-lf2', label: 'Underlay IP', kind: 'underlay' },
      { id: 'e7', from: 't1-lf1', to: 't1-lf2', label: 'VXLAN Tunnel (UDP 4789 · VNI 10010 / 10020)', kind: 'vxlan', dashed: true },
      { id: 'e8', from: 't1-lf1', to: 't1-ta1', label: 'VNI 10010', kind: 'vxlan' },
      { id: 'e9', from: 't1-lf1', to: 't1-tb1', label: 'VNI 10020', kind: 'vxlan' },
      { id: 'e10', from: 't1-lf2', to: 't1-ta2', label: 'VNI 10010', kind: 'vxlan' },
      { id: 'e11', from: 't1-lf2', to: 't1-tb2', label: 'VNI 10020', kind: 'vxlan' },
    ],
    packetHeader: [
      { label: 'Outer Eth', bytes: '14 B', detail: 'Physical Spine-Leaf MACs', tone: 'slate' },
      { label: 'Outer IPv4/v6', bytes: '20 B', detail: 'VTEP-A (172.16.1.11) → VTEP-B (172.16.1.12)', tone: 'slate' },
      { label: 'UDP 4789', bytes: '8 B', detail: 'Standard VXLAN Destination Port + ECMP hash src port', tone: 'cyan' },
      { label: 'VXLAN Header', bytes: '8 B', detail: 'Flags + 24-bit VNI = 10010 (Fixed length)', tone: 'cyan' },
      { label: 'Inner Tenant Frame', bytes: 'Payload', detail: 'Tenant A 10.10.0.10 → 10.10.0.20 (Unmodified)', tone: 'emerald' },
    ],
  },

  {
    id: 'tier2_moderate',
    levelLabel: 'Level 2 · Moderate',
    title: 'Multi-VRF BGP EVPN + VXLAN Enterprise / MSSP Fabric',
    scaleSummary: '20 – 500 Tenants · Multi-Rack Fabric',
    protocolChoice: 'VXLAN + BGP EVPN (RFC 7432 / 8365)',
    udpPort: 'UDP 4789 + BGP TCP 179',
    whyThisTier:
      'At dozens or hundreds of tenants, multicast flood-and-learn breaks down. Adding BGP EVPN turns VXLAN into a deterministic control plane with per-tenant VRFs (Virtual Routing & Forwarding), ARP suppression, and distributed Anycast gateways.',
    strengths: [
      'BGP EVPN Type-2 (MAC/IP) & Type-5 (IP Prefix) routes eliminate broadcast storms',
      'Separate Tenant VRFs with L3 VNIs keep Finance, Healthcare, and OT routing tables strictly isolated',
      'East-West inter-VRF traffic is forced through a central Border Firewall for deep inspection',
    ],
    tradeoffs:
      'Higher BGP control-plane complexity (Route Reflectors, Route Targets) and still relies on external firewall hairpinning for L7 micro-segmentation.',
    nodes: [
      {
        id: 't2-rr',
        label: 'BGP EVPN Route Reflector',
        sublabel: 'Spines 01–02 · Type-2 / Type-5',
        x: 165,
        y: 22,
        w: 220,
        h: 50,
        kind: 'spine',
        encapsulationTag: 'Control Plane',
        roleSummary: 'Distributes tenant MAC/IP bindings and L3 VNI prefixes via BGP EVPN without flooding ARP across racks.',
        securityRule: 'BGP MD5 / TCP-AO authentication + Route Target filtering per VRF',
        ipOrVni: 'AS 65000 · EVPN RR',
      },
      {
        id: 't2-fw',
        label: 'Multi-Context NGFW Cluster',
        sublabel: 'Inter-VRF Hairpin Inspection',
        x: 545,
        y: 22,
        w: 225,
        h: 50,
        kind: 'security',
        encapsulationTag: 'Border Leaf FW',
        roleSummary: 'Inspects all north-south internet traffic and any authorized inter-tenant communication between separate VRFs.',
        securityRule: 'Default-deny between VRF-FIN, VRF-HDS & VRF-OT unless explicit policy permits',
        ipOrVni: 'Border VTEP 172.16.1.254',
      },
      {
        id: 't2-lf1',
        label: 'Leaf VTEP-01 (Anycast GW)',
        sublabel: 'Symmetric IRB · VRF-FIN / HDS',
        x: 85,
        y: 165,
        w: 215,
        h: 54,
        kind: 'leaf',
        encapsulationTag: 'L3-VNI 50001 / 50002',
        roleSummary: 'Routes tenant subnets locally using Distributed Anycast Gateways while preserving strict VRF isolation.',
        securityRule: 'ARP Suppression + Rogue DHCP Snooping enabled per tenant VLAN',
        ipOrVni: 'VTEP 172.16.2.1',
      },
      {
        id: 't2-lf2',
        label: 'Leaf VTEP-02 (Anycast GW)',
        sublabel: 'Symmetric IRB · VRF-HDS / OT',
        x: 365,
        y: 165,
        w: 215,
        h: 54,
        kind: 'leaf',
        encapsulationTag: 'L3-VNI 50002 / 50003',
        roleSummary: 'Bridges Layer-2 VNIs and routes Layer-3 VNIs using Route Distinguisher (RD) and Route Target (RT) separation.',
        securityRule: 'Strict VTEP underlay ACL blocking UDP 4789 from host-facing ports',
        ipOrVni: 'VTEP 172.16.2.2',
      },
      {
        id: 't2-lf3',
        label: 'Border Leaf VTEP-03',
        sublabel: 'External Peering & VRF Leak Guard',
        x: 645,
        y: 165,
        w: 215,
        h: 54,
        kind: 'leaf',
        encapsulationTag: 'eBGP Border VTEP',
        roleSummary: 'Terminates tenant L3 VNIs into isolated firewall sub-interfaces for north-south egress and compliance logging.',
        securityRule: 'RPKI Route Origin Validation + NetFlow / IPFIX forensic export',
        ipOrVni: 'VTEP 172.16.2.3',
      },
      {
        id: 't2-fin',
        label: 'VRF-FIN (Banking)',
        sublabel: 'L3-VNI 50001 · PCI-DSS / DORA',
        x: 60,
        y: 315,
        w: 235,
        h: 62,
        kind: 'tenant_a',
        encapsulationTag: 'RT 65000:50001',
        roleSummary: 'Dedicated financial tenant VRF with isolated routing table and strict egress inspection.',
        securityRule: 'Zero route leaking to non-PCI VRFs; all egress inspected by NGFW',
        ipOrVni: '10.100.0.0/16 · L2-VNI 20101',
      },
      {
        id: 't2-hds',
        label: 'VRF-HDS (Healthcare)',
        sublabel: 'L3-VNI 50002 · HDS / ISO 27001',
        x: 350,
        y: 315,
        w: 235,
        h: 62,
        kind: 'tenant_b',
        encapsulationTag: 'RT 65000:50002',
        roleSummary: 'Isolated clinical data tenant spanning Leaf-01 and Leaf-02 with seamless VM live migration.',
        securityRule: 'Automated ARP/ND suppression prevents cross-rack reconnaissance',
        ipOrVni: '10.100.0.0/16 · L2-VNI 20201',
      },
      {
        id: 't2-ot',
        label: 'VRF-OT (Energy Telemetry)',
        sublabel: 'L3-VNI 50003 · NIS2 Essential',
        x: 640,
        y: 315,
        w: 235,
        h: 62,
        kind: 'tenant_c',
        encapsulationTag: 'RT 65000:50003',
        roleSummary: 'Dedicated industrial telemetry VRF isolated from corporate IT and internet-facing clusters.',
        securityRule: 'Mandatory stateful firewall check before reaching Border Leaf',
        ipOrVni: '10.200.0.0/16 · L2-VNI 20301',
      },
    ],
    edges: [
      { id: 'm1', from: 't2-rr', to: 't2-lf1', label: 'EVPN BGP', kind: 'underlay', dashed: true },
      { id: 'm2', from: 't2-rr', to: 't2-lf2', label: 'EVPN BGP', kind: 'underlay', dashed: true },
      { id: 'm3', from: 't2-rr', to: 't2-lf3', label: 'EVPN BGP', kind: 'underlay', dashed: true },
      { id: 'm4', from: 't2-fw', to: 't2-lf3', label: 'Per-VRF Inspection', kind: 'service_chain' },
      { id: 'm5', from: 't2-lf1', to: 't2-lf2', label: 'VXLAN Symmetric IRB (L3-VNI)', kind: 'vxlan' },
      { id: 'm6', from: 't2-lf2', to: 't2-lf3', label: 'VXLAN Border Trunk', kind: 'vxlan' },
      { id: 'm7', from: 't2-lf1', to: 't2-fin', label: 'VRF-FIN', kind: 'vxlan' },
      { id: 'm8', from: 't2-lf1', to: 't2-hds', label: 'VRF-HDS', kind: 'vxlan' },
      { id: 'm9', from: 't2-lf2', to: 't2-hds', label: 'VRF-HDS', kind: 'vxlan' },
      { id: 'm10', from: 't2-lf2', to: 't2-ot', label: 'VRF-OT', kind: 'vxlan' },
    ],
    packetHeader: [
      { label: 'Outer IP + UDP 4789', bytes: '28 B', detail: 'Leaf VTEP-01 → Leaf VTEP-02 (Underlay ECMP)', tone: 'slate' },
      { label: 'VXLAN L3-VNI', bytes: '8 B', detail: 'L3-VNI = 50002 (Maps directly into VRF-HDS routing table)', tone: 'cyan' },
      { label: 'Router MAC', bytes: '14 B', detail: 'Symmetric IRB Inner Dest MAC = VTEP-02 Router MAC', tone: 'amber' },
      { label: 'Inner Tenant IP', bytes: 'Payload', detail: 'VRF-HDS Subnet A → Subnet B (Zero VRF crossover)', tone: 'emerald' },
    ],
  },

  {
    id: 'tier3_complex',
    levelLabel: 'Level 3 · Complex',
    title: 'Cloud-Native GENEVE + TLV Micro-Segmentation & Service Chaining',
    scaleSummary: '500 – 5,000 Tenants · Kubernetes / Cloud SDN',
    protocolChoice: 'GENEVE (RFC 8926) + Cilium eBPF / OVN',
    udpPort: 'UDP 6081 (Variable TLV Options)',
    whyThisTier:
      'Modern public clouds and multi-tenant Kubernetes platforms need more than subnet isolation—they need Zero-Trust pod/VM identity enforcement and transparent inline firewall/IDS inspection. GENEVE carries Security Group IDs and forensic trace tags directly inside variable-length TLV header options.',
    strengths: [
      'Extensible TLV options carry Tenant ID, Zero-Trust Security Group, and Compliance Zone per packet',
      'Transparent inline service chaining (GWLB / NGFW / IDS) preserves original tenant IPs without NAT',
      'Ideal for OVN-Kubernetes, Cilium eBPF, VMware NSX-T, and AWS/EU Cloud Gateway Load Balancers',
    ],
    tradeoffs:
      'Variable-length headers require SmartNIC/DPU or modern eBPF kernel offload to match hardware VXLAN ASIC speeds at 100GbE+.',
    nodes: [
      {
        id: 't3-ctrl',
        label: 'AegisCore SDN & Identity Plane',
        sublabel: 'OVN / Cilium eBPF Policy Controller',
        x: 345,
        y: 18,
        w: 250,
        h: 48,
        kind: 'spine',
        encapsulationTag: 'TLV Policy Authority',
        roleSummary: 'Assigns cryptographic workload identities and programs GENEVE TLV Security Group tags across all hypervisors.',
        securityRule: 'Zero-Trust identity-based rules override IP-only ACLs',
        ipOrVni: 'Control Plane · mTLS',
      },
      {
        id: 't3-gwlb',
        label: 'GENEVE Inline Service Chain',
        sublabel: 'NGFW + Suricata IDS/IPS Pool (UDP 6081)',
        x: 340,
        y: 122,
        w: 260,
        h: 56,
        kind: 'security',
        encapsulationTag: 'TLV Reader · Zero NAT',
        roleSummary: 'Inspects tenant flows inline by reading GENEVE TLV Flow Cookies & Security Group tags—then returns packets seamlessly to the destination VTEP.',
        securityRule: 'Drops anomalous flows immediately & emits TLV Trace ID to SIEM',
        ipOrVni: 'UDP 6081 Service Pool',
      },
      {
        id: 't3-hv1',
        label: 'Compute Host / K8s Node A',
        sublabel: 'eBPF / OVS GENEVE VTEP (DPU Offload)',
        x: 65,
        y: 175,
        w: 215,
        h: 56,
        kind: 'leaf',
        encapsulationTag: 'GENEVE VTEP-A',
        roleSummary: 'Stamps outgoing packets with VNI + TLV Security Group + Compliance Zone metadata before sending to Service Chain.',
        securityRule: 'eBPF XDP strips any spoofed GENEVE headers from tenant pods',
        ipOrVni: 'Host 172.20.1.10',
      },
      {
        id: 't3-hv2',
        label: 'Compute Host / K8s Node B',
        sublabel: 'eBPF / OVS GENEVE VTEP (DPU Offload)',
        x: 660,
        y: 175,
        w: 215,
        h: 56,
        kind: 'leaf',
        encapsulationTag: 'GENEVE VTEP-B',
        roleSummary: 'Verifies incoming GENEVE TLV Security Group tag against local pod policy before decapsulating into tenant namespace.',
        securityRule: 'Rejects packets missing valid TLV Identity Signature',
        ipOrVni: 'Host 172.20.1.11',
      },
      {
        id: 't3-p1',
        label: 'Tenant Bank · Payment Pod',
        sublabel: 'VNI 81001 · TLV SG=PCI-CDE',
        x: 45,
        y: 312,
        w: 235,
        h: 62,
        kind: 'tenant_a',
        encapsulationTag: 'TLV: SG=0x401',
        roleSummary: 'Micro-segmented payment microservice tagged with PCI-CDE security group inside GENEVE options.',
        securityRule: 'May only call Ledger API via inline NGFW service chain',
        ipOrVni: '10.244.1.18 · VNI 81001',
      },
      {
        id: 't3-p2',
        label: 'Tenant Gov · SecNumCloud Pod',
        sublabel: 'VNI 81002 · TLV Zone=SNC-3.2',
        x: 352,
        y: 312,
        w: 235,
        h: 62,
        kind: 'tenant_b',
        encapsulationTag: 'TLV: Zone=SNC',
        roleSummary: 'Public-sector workload carrying sovereign residency metadata inside GENEVE TLVs for continuous audit enforcement.',
        securityRule: 'Hardware-enforced residency check prevents non-EU routing',
        ipOrVni: '10.244.2.44 · VNI 81002',
      },
      {
        id: 't3-p3',
        label: 'Tenant Bank · Ledger API',
        sublabel: 'VNI 81001 · TLV SG=LEDGER',
        x: 660,
        y: 312,
        w: 235,
        h: 62,
        kind: 'tenant_a',
        encapsulationTag: 'TLV: SG=0x402',
        roleSummary: 'Accepts traffic only when GENEVE TLV proves source identity SG=0x401 passed inline IDS/IPS inspection.',
        securityRule: 'Zero lateral movement even inside the same tenant VNI',
        ipOrVni: '10.244.9.12 · VNI 81001',
      },
    ],
    edges: [
      { id: 'c1', from: 't3-ctrl', to: 't3-hv1', label: 'eBPF Policy', kind: 'underlay', dashed: true },
      { id: 'c2', from: 't3-ctrl', to: 't3-hv2', label: 'eBPF Policy', kind: 'underlay', dashed: true },
      { id: 'c3', from: 't3-hv1', to: 't3-gwlb', label: 'GENEVE + TLV Inspect', kind: 'service_chain' },
      { id: 'c4', from: 't3-gwlb', to: 't3-hv2', label: 'Verified GENEVE Flow', kind: 'service_chain' },
      { id: 'c5', from: 't3-hv1', to: 't3-p1', label: 'VNI 81001', kind: 'geneve' },
      { id: 'c6', from: 't3-hv1', to: 't3-p2', label: 'VNI 81002', kind: 'geneve' },
      { id: 'c7', from: 't3-hv2', to: 't3-p3', label: 'VNI 81001', kind: 'geneve' },
      { id: 'c8', from: 't3-hv2', to: 't3-p2', label: 'VNI 81002', kind: 'geneve' },
    ],
    packetHeader: [
      { label: 'Outer IP + UDP 6081', bytes: '28 B', detail: 'VTEP-A → Inline Service Chain → VTEP-B', tone: 'slate' },
      { label: 'GENEVE Base', bytes: '8 B', detail: 'Opt Len + Protocol + 24-bit VNI = 81001', tone: 'purple' },
      { label: 'TLV #1: SecGroup', bytes: '8 B', detail: 'Class 0x0108 · Source Identity = PCI-CDE (0x401)', tone: 'amber' },
      { label: 'TLV #2: Trace/Zone', bytes: '8 B', detail: 'Class 0x0109 · SecNumCloud Residency + Forensic Flow ID', tone: 'cyan' },
      { label: 'Inner Pod Frame', bytes: 'Payload', detail: '10.244.1.18 → 10.244.9.12 (Zero NAT, full context)', tone: 'emerald' },
    ],
  },

  {
    id: 'tier4_sovereign',
    levelLabel: 'Level 4 · Sovereign Multi-Cloud',
    title: 'Dual-Stack VXLAN/GENEVE + ML-KEM PQC Underlay & Air-Gapped OT',
    scaleSummary: '5,000+ Tenants · Pan-EU Multi-Cloud & OT/ICS',
    protocolChoice: 'VXLAN (HW Fabric) + GENEVE (K8s) + ML-KEM-1024 Underlay',
    udpPort: 'UDP 4789 / 6081 inside PQC WireGuard (UDP 51820)',
    whyThisTier:
      'Neither VXLAN nor GENEVE encrypts data natively. For sovereign B2G, DORA-regulated banks, and energy utilities spanning multiple European clouds (3DS OUTSCALE, Scaleway, IONOS, S3NS) and industrial OT sites, overlays must be wrapped inside Post-Quantum encrypted tunnels with hardware optical diodes protecting critical OT.',
    strengths: [
      'Combines VXLAN hardware switch speed with GENEVE pod-level TLV micro-segmentation',
      'Outer WireGuard + ML-KEM-1024 / Kyber encryption prevents underlay sniffing and Harvest-Now-Decrypt-Later',
      'Zero single-cloud lock-in across Paris SecNumCloud and Frankfurt BSI C5 with air-gapped OT boundary',
    ],
    tradeoffs:
      'Requires strict MTU planning (jumbo frames / MSS clamping) to absorb stacked PQC + GENEVE + VXLAN headers across WAN/subsea links.',
    nodes: [
      {
        id: 't4-paris',
        label: 'Region A · Paris Sovereign Cloud',
        sublabel: 'OUTSCALE / Scaleway · VXLAN + GENEVE',
        x: 40,
        y: 35,
        w: 250,
        h: 64,
        kind: 'leaf',
        encapsulationTag: 'SecNumCloud 3.2',
        roleSummary: 'Runs BGP EVPN VXLAN on physical spine-leaf switches and GENEVE with TLV compliance tags inside Kubernetes clusters.',
        securityRule: 'Underlay ACL blocks UDP 4789/6081 on all tenant-facing interfaces',
        ipOrVni: 'cloudgouv-eu-west-1 · fr-par',
      },
      {
        id: 't4-pqc',
        label: 'QuantumGate PQC Underlay Mesh',
        sublabel: 'WireGuard + ML-KEM-1024 / IPsec',
        x: 350,
        y: 35,
        w: 240,
        h: 64,
        kind: 'tunnel',
        encapsulationTag: 'FIPS 203 Encrypted',
        roleSummary: 'Encrypts all inter-region VXLAN/GENEVE overlay frames so WAN/subsea carriers never see unencrypted tenant headers or payloads.',
        securityRule: 'Instant classical-downgrade kill-switch if ML-KEM handshake fails',
        ipOrVni: 'UDP 51820 · Kyber-1024',
      },
      {
        id: 't4-fra',
        label: 'Region B · Frankfurt BSI C5 DR',
        sublabel: 'IONOS Cloud · SECA Multi-Cloud Failover',
        x: 650,
        y: 35,
        w: 250,
        h: 64,
        kind: 'leaf',
        encapsulationTag: 'BSI C5 · DORA Exit',
        roleSummary: 'Active-standby sovereign failover fabric preserving tenant VNIs, VRFs, and GENEVE security policies across countries.',
        securityRule: 'Continuous cross-cloud policy drift audit via AegisCore SOC',
        ipOrVni: 'de/fra · L3-VNI Sync',
      },
      {
        id: 't4-soc',
        label: 'AegisCore Zero-Trust & Forensic Vault',
        sublabel: 'Anti-VNI-Hopping Guard · Signed SBOMs',
        x: 345,
        y: 178,
        w: 250,
        h: 58,
        kind: 'security',
        encapsulationTag: 'Global Policy & SIEM',
        roleSummary: 'Ingests GENEVE forensic trace IDs, OMS/Audit logs, and enforces automated OpenBSD PF / eBPF quarantine on anomalous tenants.',
        securityRule: 'Verifies zero cross-tenant VNI leaks & archives AES-256-GCM evidence',
        ipOrVni: 'Control & Compliance Plane',
      },
      {
        id: 't4-diode',
        label: 'Hardware Optical Data Diode',
        sublabel: 'Unidirectional OT/IT Isolation Boundary',
        x: 65,
        y: 295,
        w: 240,
        h: 62,
        kind: 'diode',
        encapsulationTag: 'Purdue L3.5 Air-Gap',
        roleSummary: 'Physically terminates all VXLAN/GENEVE overlays—no overlay packet can ever cross into the industrial substation.',
        securityRule: 'One-way fiber telemetry export only; zero inbound IP path',
        ipOrVni: 'Optical Fiber · Zero Return',
      },
      {
        id: 't4-ot',
        label: 'Air-Gapped OT / Energy Substation',
        sublabel: 'Purdue L0–L2 PLCs · Signed Firmware',
        x: 365,
        y: 295,
        w: 245,
        h: 62,
        kind: 'tenant_c',
        encapsulationTag: 'IEC 62443 · Zero Overlay',
        roleSummary: 'Industrial control assets strictly separated from multi-tenant cloud fabrics to protect physical grid/port uptime.',
        securityRule: 'Daily SHA-256 firmware verification + local hardware firewall',
        ipOrVni: 'Local OT VLAN · Air-Gapped',
      },
      {
        id: 't4-subsea',
        label: 'Caribbean / Americas PQC Relay',
        sublabel: 'GCF & ARCOS-1 Subsea Failover',
        x: 660,
        y: 295,
        w: 240,
        h: 62,
        kind: 'tenant_a',
        encapsulationTag: 'Subsea PQC Mesh',
        roleSummary: 'Extends encrypted GENEVE tenant enclaves over GCF and ARCOS-1 subsea routes with sub-millisecond failover monitoring.',
        securityRule: 'Geo-fence enforcement blocks non-sovereign transit jurisdictions',
        ipOrVni: 'Miami NAP ↔ Pointe-à-Pitre',
      },
    ],
    edges: [
      { id: 's1', from: 't4-paris', to: 't4-pqc', label: 'Encapsulated Overlay', kind: 'pqc_encrypted' },
      { id: 's2', from: 't4-pqc', to: 't4-fra', label: 'ML-KEM-1024 Tunnel', kind: 'pqc_encrypted' },
      { id: 's3', from: 't4-paris', to: 't4-soc', label: 'Audit + TLV Telemetry', kind: 'geneve', dashed: true },
      { id: 's4', from: 't4-fra', to: 't4-soc', label: 'BSI C5 Telemetry', kind: 'geneve', dashed: true },
      { id: 's5', from: 't4-paris', to: 't4-diode', label: 'Overlay Terminates Here', kind: 'diode', dashed: true },
      { id: 's6', from: 't4-diode', to: 't4-ot', label: 'One-Way Optical Fiber', kind: 'diode' },
      { id: 's7', from: 't4-fra', to: 't4-subsea', label: 'Encrypted Subsea PQC', kind: 'pqc_encrypted' },
      { id: 's8', from: 't4-soc', to: 't4-subsea', label: 'Geo-Fence Guard', kind: 'underlay', dashed: true },
    ],
    packetHeader: [
      { label: 'Outer PQC Tunnel', bytes: '32+ B', detail: 'WireGuard + ML-KEM-1024 AEAD Encryption (Confidentiality)', tone: 'emerald' },
      { label: 'Underlay IP + UDP', bytes: '28 B', detail: 'Sovereign Inter-Region VTEP Routing (Hidden inside PQC)', tone: 'slate' },
      { label: 'GENEVE + TLV', bytes: '24 B', detail: '24-bit VNI + Security Group + SecNumCloud Residency Tag', tone: 'purple' },
      { label: 'Inner Tenant Frame', bytes: 'Payload', detail: 'Tenant Workload Traffic (Zero underlay exposure)', tone: 'cyan' },
    ],
  },
];

export const VxlanGeneveMultiTenancyGuide: React.FC = () => {
  const { isSocLight } = useTheme();
  const [activeTierId, setActiveTierId] = useState<ComplexityTierId>('tier1_simple');
  const [selectedNodeId, setSelectedNodeId] = useState<string>(COMPLEXITY_TIERS[0].nodes[3].id);
  const [showSecurityOverlay, setShowSecurityOverlay] = useState<boolean>(true);
  const [activeLightboxId, setActiveLightboxId] = useState<ArchitectureVisualBlueprint['id'] | null>(
    null
  );

  const activeLightboxBlueprint = useMemo(
    () => ARCHITECTURE_VISUAL_BLUEPRINTS.find((b) => b.id === activeLightboxId) || null,
    [activeLightboxId]
  );

  const activeTier = useMemo(
    () => COMPLEXITY_TIERS.find((t) => t.id === activeTierId) || COMPLEXITY_TIERS[0],
    [activeTierId]
  );

  const selectedNode = useMemo(
    () => activeTier.nodes.find((n) => n.id === selectedNodeId) || activeTier.nodes[0],
    [activeTier, selectedNodeId]
  );

  const handleSelectTier = (tierId: ComplexityTierId) => {
    setActiveTierId(tierId);
    const nextTier = COMPLEXITY_TIERS.find((t) => t.id === tierId) || COMPLEXITY_TIERS[0];
    setSelectedNodeId(nextTier.nodes[0].id);
  };

  // Theme-aware SVG styling palette (crisp in both Default Dark & High-Contrast SOC Light)
  const svgPalette = useMemo(() => {
    if (isSocLight) {
      return {
        canvasBg: '#f8fafc',
        gridDot: '#cbd5e1',
        textPrimary: '#0f172a',
        textSecondary: '#334155',
        nodeFill: {
          spine: '#e0f2fe',
          leaf: '#f1f5f9',
          security: '#d1fae5',
          tenant_a: '#eff6ff',
          tenant_b: '#f3e8ff',
          tenant_c: '#fef3c7',
          tunnel: '#d1fae5',
          diode: '#ffe4e6',
        },
        nodeStroke: {
          spine: '#0284c7',
          leaf: '#475569',
          security: '#059669',
          tenant_a: '#2563eb',
          tenant_b: '#7c3aed',
          tenant_c: '#d97706',
          tunnel: '#047857',
          diode: '#e11d48',
        },
        edgeColor: {
          underlay: '#64748b',
          vxlan: '#0284c7',
          geneve: '#7c3aed',
          pqc_encrypted: '#047857',
          service_chain: '#d97706',
          diode: '#e11d48',
        },
        labelBg: '#ffffff',
        selectedStroke: '#020617',
      };
    }
    return {
      canvasBg: '#020617',
      gridDot: '#1e293b',
      textPrimary: '#f1f5f9',
      textSecondary: '#94a3b8',
      nodeFill: {
        spine: '#0c233c',
        leaf: '#0f172a',
        security: '#052e2b',
        tenant_a: '#0f2544',
        tenant_b: '#24143c',
        tenant_c: '#2e1f08',
        tunnel: '#063329',
        diode: '#350d1a',
      },
      nodeStroke: {
        spine: '#38bdf8',
        leaf: '#64748b',
        security: '#10b981',
        tenant_a: '#3b82f6',
        tenant_b: '#a855f7',
        tenant_c: '#f59e0b',
        tunnel: '#34d399',
        diode: '#f43f5e',
      },
      edgeColor: {
        underlay: '#475569',
        vxlan: '#38bdf8',
        geneve: '#c084fc',
        pqc_encrypted: '#34d399',
        service_chain: '#fbbf24',
        diode: '#fb7185',
      },
      labelBg: '#0f172a',
      selectedStroke: '#ffffff',
    };
  }, [isSocLight]);

  const getHeaderToneClass = (tone: PacketHeaderField['tone']) => {
    switch (tone) {
      case 'cyan':
        return 'bg-cyan-950/60 border-cyan-700 text-cyan-200';
      case 'purple':
        return 'bg-purple-950 border-purple-700 text-purple-200';
      case 'emerald':
        return 'bg-emerald-950/60 border-emerald-700 text-emerald-200';
      case 'amber':
        return 'bg-amber-950/60 border-amber-700 text-amber-200';
      default:
        return 'bg-slate-900 border-slate-700 text-slate-200';
    }
  };

  return (
    <div className="space-y-6">
      {/* SECTION 0A: INTERACTIVE IETF RFC 7348 (VXLAN) & RFC 8926 (GENEVE) BIT-LEVEL PROTOCOL GRAPHICS */}
      <VxlanGeneveRfcDiagrams />

      {/* SECTION 0B: INTERACTIVE GENEVE (RFC 8926 §3.5) OPTION-TLV NEGOTIATION INSPECTOR */}
      <GeneveTlvNegotiationInspector />

      {/* SECTION 0C: VISUAL ENGINEERING BLUEPRINTS — VXLAN/GENEVE, DWDM DARK FIBER & EVPN-BGP */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-3 border-b border-slate-800 pb-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
              <Layers className="w-4 h-4 shrink-0" />
              <span>Visual Architecture Blueprints · Multi-Tenant Overlay, Optical DCI &amp; Control Plane</span>
            </div>
            <h2 className="text-lg sm:text-xl font-bold text-slate-100">
              VXLAN / GENEVE Multi-Tenancy, DWDM Dark Fiber Separation &amp; BGP EVPN Fabric
            </h2>
            <p className="text-xs sm:text-sm text-slate-400 max-w-4xl leading-relaxed">
              End-to-end visual reference showing how <strong className="text-slate-200">VXLAN &amp; GENEVE</strong> isolate multi-tenant overlays, how <strong className="text-slate-200">DWDM optical wavelengths</strong> physically separate traffic across redundant <strong className="text-slate-200">Dark Fiber</strong> conduits between two data centers, and how <strong className="text-slate-200">MP-BGP EVPN</strong> synchronizes MAC/IP reachability without broadcast flooding.
            </p>
          </div>
          <div className="text-[11px] font-mono text-slate-400 shrink-0">
            Click any schematic to inspect full-resolution blueprint
          </div>
        </div>

        <div className="grid grid-cols-1 xl:grid-cols-3 gap-5">
          {ARCHITECTURE_VISUAL_BLUEPRINTS.map((bp) => {
            const Icon =
              bp.id === 'vxlan_geneve'
                ? Layers
                : bp.id === 'dwdm_dark_fiber'
                  ? Radio
                  : GitBranch;
            return (
              <article
                key={bp.id}
                className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden flex flex-col"
              >
                {/* Interactive Blueprint Image Preview */}
                <button
                  type="button"
                  onClick={() => setActiveLightboxId(bp.id)}
                  className="group relative block w-full aspect-video bg-slate-950 overflow-hidden border-b border-slate-800 text-left cursor-pointer focus:outline-none focus-visible:ring-2 focus-visible:ring-cyan-500"
                  aria-label={`Expand ${bp.title} blueprint`}
                >
                  <img
                    src={bp.imageUrl}
                    alt={bp.alt}
                    loading="lazy"
                    className="w-full h-full object-cover transition-transform duration-300 group-hover:scale-[1.03]"
                  />
                  <div className="absolute inset-x-0 bottom-0 bg-gradient-to-t from-slate-950/90 via-slate-950/40 to-transparent px-3 py-2 flex items-center justify-between gap-2">
                    <span className="text-[10px] font-mono font-semibold text-cyan-300 tracking-wide">
                      {bp.code}
                    </span>
                    <span className="inline-flex items-center gap-1 text-[10px] font-mono text-slate-200 bg-slate-900/90 border border-slate-700 px-2 py-0.5 rounded">
                      <Maximize2 className="w-3 h-3 text-cyan-400" />
                      Inspect
                    </span>
                  </div>
                </button>

                {/* Blueprint Technical Explanation */}
                <div className="p-4 flex-1 flex flex-col justify-between space-y-3">
                  <div className="space-y-2">
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-2">
                        <Icon className="w-4 h-4 text-cyan-400 shrink-0" />
                        <h3 className="text-sm font-bold text-slate-100 leading-snug">
                          {bp.title}
                        </h3>
                      </div>
                    </div>
                    <div className="text-[11px] font-mono text-emerald-400">
                      {bp.protocolTag}
                    </div>
                    <p className="text-xs text-slate-400 leading-relaxed">{bp.summary}</p>
                  </div>

                  <ul className="space-y-1.5 pt-2.5 border-t border-slate-800/80 text-[11px] text-slate-300">
                    {bp.keyHighlights.map((item) => (
                      <li key={item} className="flex items-start gap-2">
                        <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                        <span className="leading-snug">{item}</span>
                      </li>
                    ))}
                  </ul>
                </div>
              </article>
            );
          })}
        </div>

        {/* Full-Resolution Blueprint Lightbox Modal */}
        {activeLightboxBlueprint && (
          <div
            role="dialog"
            aria-modal="true"
            aria-label={activeLightboxBlueprint.title}
            className="fixed inset-0 z-50 bg-slate-950/90 backdrop-blur-sm flex items-center justify-center p-4 sm:p-6 overflow-y-auto"
            onClick={() => setActiveLightboxId(null)}
          >
            <div
              className="bg-slate-900 border border-slate-700 rounded-xl max-w-6xl w-full overflow-hidden shadow-2xl"
              onClick={(e) => e.stopPropagation()}
            >
              <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between gap-4">
                <div>
                  <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                    {activeLightboxBlueprint.code} · {activeLightboxBlueprint.protocolTag}
                  </div>
                  <h3 className="text-sm sm:text-base font-bold text-slate-100">
                    {activeLightboxBlueprint.title}
                  </h3>
                </div>
                <button
                  type="button"
                  onClick={() => setActiveLightboxId(null)}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-xs font-mono text-slate-200 cursor-pointer transition-colors"
                >
                  <X className="w-4 h-4" />
                  Close
                </button>
              </div>
              <div className="bg-slate-950 p-3 sm:p-4 flex items-center justify-center">
                <img
                  src={activeLightboxBlueprint.imageUrl}
                  alt={activeLightboxBlueprint.alt}
                  className="w-full max-h-[70vh] object-contain rounded-lg border border-slate-800"
                />
              </div>
              <div className="px-5 py-4 border-t border-slate-800 bg-slate-900 space-y-2">
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  {activeLightboxBlueprint.summary}
                </p>
                <div className="grid grid-cols-1 md:grid-cols-3 gap-2 pt-1">
                  {activeLightboxBlueprint.keyHighlights.map((point) => (
                    <div
                      key={point}
                      className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-[11px] text-slate-300 flex items-start gap-2"
                    >
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      <span>{point}</span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        )}
      </section>

      {/* SECTION 1: READER GUIDE — WHY VXLAN & GENEVE MATTER FOR MULTI-TENANCY */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
        <div className="space-y-2 border-b border-slate-800 pb-4">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <BookOpen className="w-4 h-4 shrink-0" />
            <span>Reader Architecture Primer · RFC 7348 (VXLAN) &amp; RFC 8926 (GENEVE)</span>
          </div>
          <h2 className="text-lg sm:text-xl font-bold text-slate-100">
            How VXLAN &amp; GENEVE Power Secure Multi-Tenancy
          </h2>
          <p className="text-sm text-slate-300 leading-relaxed max-w-4xl">
            Traditional VLANs (IEEE 802.1Q) use a 12-bit tag, capping a physical network at <strong className="text-slate-100">4,094 isolated segments</strong>—far too small for cloud providers, MSSPs, or large enterprises. Both <strong className="text-cyan-300">VXLAN</strong> and <strong className="text-purple-300">GENEVE</strong> solve this by wrapping tenant Ethernet frames inside standard UDP/IP packets with a <strong className="text-slate-100">24-bit Virtual Network Identifier (VNI)</strong>, unlocking up to <strong className="text-emerald-400">16.7 million isolated virtual networks</strong> over any routed Layer-3 spine-leaf fabric.
          </p>
        </div>

        {/* 3 Core Multi-Tenancy Capabilities */}
        <div className="grid grid-cols-1 md:grid-cols-3 gap-4">
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1.5">
            <div className="text-xs font-mono text-cyan-400 font-semibold">01 · Strict Logical Isolation</div>
            <h3 className="text-sm font-bold text-slate-100">16.7 Million Virtual Segments</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Each customer or compliance enclave receives dedicated 24-bit VNIs, keeping broadcast domains, MAC tables, and routing domains completely separate on shared hardware.
            </p>
          </div>
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1.5">
            <div className="text-xs font-mono text-purple-400 font-semibold">02 · Overlapping IP Freedom</div>
            <h3 className="text-sm font-bold text-slate-100">Identical Subnets Side-by-Side</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              Tenant A and Tenant B can both run <code className="text-slate-200 px-1 rounded">10.10.0.0/24</code> on the same physical servers with zero IP collisions because outer VTEP headers separate every flow.
            </p>
          </div>
          <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-1.5">
            <div className="text-xs font-mono text-emerald-400 font-semibold">03 · Workload Mobility</div>
            <h3 className="text-sm font-bold text-slate-100">Decoupled From Physical Racks</h3>
            <p className="text-xs text-slate-400 leading-relaxed">
              VMs and Kubernetes pods migrate across racks or availability zones without changing IP addresses or firewall policies—the physical underlay only routes outer VTEP packets.
            </p>
          </div>
        </div>

        {/* VXLAN vs. GENEVE Comparison Table */}
        <div className="overflow-x-auto border border-slate-800 rounded-lg bg-slate-950">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[11px] text-slate-400">
                <th className="py-2.5 px-3 font-semibold">Dimension</th>
                <th className="py-2.5 px-3 font-semibold text-cyan-400">VXLAN (RFC 7348)</th>
                <th className="py-2.5 px-3 font-semibold text-purple-400">GENEVE (RFC 8926)</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              <tr>
                <td className="py-2.5 px-3 font-semibold text-slate-200">Default UDP Port &amp; Scale</td>
                <td className="py-2.5 px-3 font-mono text-slate-300">UDP 4789 · 24-bit VNI (~16.7M)</td>
                <td className="py-2.5 px-3 font-mono text-slate-300">UDP 6081 · 24-bit VNI (~16.7M)</td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 font-semibold text-slate-200">Header Extensibility</td>
                <td className="py-2.5 px-3 text-slate-300">Fixed 8-byte header (carries VNI only)</td>
                <td className="py-2.5 px-3 text-slate-300">
                  Variable-length <strong className="text-slate-100">TLV Options</strong> (carries Security Groups, Compliance Zones &amp; Trace IDs)
                </td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 font-semibold text-slate-200">Best Multi-Tenant Role</td>
                <td className="py-2.5 px-3 text-slate-300">Physical spine-leaf switches (<strong className="text-slate-100">BGP EVPN + VXLAN</strong>) with universal hardware ASIC offload</td>
                <td className="py-2.5 px-3 text-slate-300">Cloud SDN, Kubernetes CNIs (OVN, Cilium), NSX-T &amp; inline Zero-Trust firewall service chaining</td>
              </tr>
              <tr>
                <td className="py-2.5 px-3 font-semibold text-slate-200">Native Encryption?</td>
                <td className="py-2.5 px-3 text-amber-400 font-medium" colSpan={2}>
                  Neither encrypts payloads natively—both provide logical isolation only. Regulated clouds (SecNumCloud, DORA, NIS2) must wrap overlays inside IPsec / WireGuard / Post-Quantum (ML-KEM) underlay tunnels and block UDP 4789/6081 on tenant ports to prevent VNI-hopping.
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </section>

      {/* SECTION 2: INTERACTIVE COMPLEXITY-SCALED MULTI-TENANCY TOPOLOGY MAPS */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
              <Network className="w-4 h-4 shrink-0" />
              <span>Interactive Sample Network Topology Maps by Multi-Tenancy Complexity</span>
            </div>
            <h2 className="text-base sm:text-lg font-bold text-slate-100">
              Scaling from Simple VXLAN Fabrics to Sovereign Multi-Cloud GENEVE + PQC
            </h2>
            <p className="text-xs text-slate-400 max-w-3xl">
              Select a multi-tenancy complexity tier below to inspect the reference network topology, live packet encapsulation structure, and click any switch, VTEP, firewall, or tenant node to review its isolation rules.
            </p>
          </div>

          <button
            type="button"
            onClick={() => setShowSecurityOverlay((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
              showSecurityOverlay
                ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3.5 h-3.5 shrink-0" />
            <span>
              {showSecurityOverlay
                ? 'Underlay Security Guard: VISIBLE'
                : 'Show Underlay Security Guard'}
            </span>
          </button>
        </div>

        {/* 4 Complexity Tier Selector Cards */}
        <div
          role="tablist"
          aria-label="Multi-tenancy complexity topology selector"
          className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3"
        >
          {COMPLEXITY_TIERS.map((tier) => {
            const isSelected = tier.id === activeTier.id;
            return (
              <button
                key={tier.id}
                type="button"
                role="tab"
                aria-selected={isSelected}
                onClick={() => handleSelectTier(tier.id)}
                className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer space-y-1.5 ${
                  isSelected
                    ? 'bg-cyan-950/50 border-cyan-500/80 ring-1 ring-cyan-500/20'
                    : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-cyan-400 font-semibold">{tier.levelLabel}</span>
                  <span className="text-slate-500">{tier.udpPort.split(' ')[0]} {tier.udpPort.split(' ')[1]}</span>
                </div>
                <div className="text-xs font-bold text-slate-100 leading-snug">{tier.title}</div>
                <div className="text-[11px] text-slate-400">{tier.scaleSummary}</div>
              </button>
            );
          })}
        </div>

        {/* Active Tier Architecture Context Banner */}
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1 max-w-4xl">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <span className="text-emerald-400 font-semibold">Recommended Stack: {activeTier.protocolChoice}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-slate-400">{activeTier.udpPort}</span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">{activeTier.whyThisTier}</p>
          </div>
          <div className="text-[11px] font-mono text-amber-400 shrink-0 lg:max-w-xs">
            Trade-off: <span className="text-slate-400 font-sans">{activeTier.tradeoffs}</span>
          </div>
        </div>

        {/* Main Split: Interactive SVG Network Topology Map + Node Inspector */}
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
          {/* Left: Interactive SVG Blueprint Map */}
          <div className="xl:col-span-8 rounded-xl border border-slate-800 overflow-hidden bg-slate-950 flex flex-col">
            <div className="px-4 py-2.5 border-b border-slate-800 bg-slate-900 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
              <span className="font-semibold text-slate-200">
                {activeTier.levelLabel}: {activeTier.title}
              </span>
              <span>Click any node to inspect encapsulation &amp; security policy</span>
            </div>

            <svg
              data-theme-aware="true"
              viewBox="0 0 940 410"
              className="w-full h-[340px] sm:h-[400px] block select-none"
              role="img"
              aria-label={`Sample multi-tenancy topology diagram for ${activeTier.title}`}
            >
              <defs>
                <pattern
                  id="vxlan-grid"
                  width="24"
                  height="24"
                  patternUnits="userSpaceOnUse"
                >
                  <circle cx="1" cy="1" r="0.8" fill={svgPalette.gridDot} />
                </pattern>
              </defs>

              {/* Canvas Background */}
              <rect width="940" height="410" fill={svgPalette.canvasBg} />
              <rect width="940" height="410" fill="url(#vxlan-grid)" opacity="0.65" />

              {/* Optional Security Hardening Boundary Overlay */}
              {showSecurityOverlay && (
                <g>
                  <rect
                    x="18"
                    y="12"
                    width="904"
                    height="270"
                    rx="12"
                    fill="none"
                    stroke={isSocLight ? '#059669' : '#10b981'}
                    strokeWidth="1.2"
                    strokeDasharray="6 4"
                    opacity="0.55"
                  />
                  <text
                    x="30"
                    y="28"
                    fontSize="9.5"
                    fontFamily="JetBrains Mono, monospace"
                    fontWeight="700"
                    fill={isSocLight ? '#047857' : '#34d399'}
                  >
                    UNDERLAY SECURITY BOUNDARY · VTEP PORT GUARD (BLOCK TENANT UDP 4789/6081) · ENCRYPTED INTER-SITE PQC/IPSEC
                  </text>
                </g>
              )}

              {/* Topology Edges */}
              {activeTier.edges.map((edge) => {
                const src = activeTier.nodes.find((n) => n.id === edge.from);
                const dst = activeTier.nodes.find((n) => n.id === edge.to);
                if (!src || !dst) return null;

                const x1 = src.x + src.w / 2;
                const y1 = src.y + src.h / 2;
                const x2 = dst.x + dst.w / 2;
                const y2 = dst.y + dst.h / 2;
                const mx = (x1 + x2) / 2;
                const my = (y1 + y2) / 2;
                const stroke = svgPalette.edgeColor[edge.kind];
                const isEmphasized =
                  selectedNode.id === edge.from || selectedNode.id === edge.to;

                return (
                  <g key={edge.id}>
                    <line
                      x1={x1}
                      y1={y1}
                      x2={x2}
                      y2={y2}
                      stroke={stroke}
                      strokeWidth={isEmphasized ? 2.6 : 1.6}
                      strokeDasharray={edge.dashed ? '6 4' : undefined}
                      opacity={isEmphasized ? 1 : 0.72}
                    />
                    {/* Compact Edge Label Pill */}
                    <rect
                      x={mx - Math.min(115, edge.label.length * 3.1 + 10)}
                      y={my - 9}
                      width={Math.min(230, edge.label.length * 6.2 + 20)}
                      height="16"
                      rx="4"
                      fill={svgPalette.labelBg}
                      stroke={stroke}
                      strokeWidth="0.7"
                      opacity="0.92"
                    />
                    <text
                      x={mx}
                      y={my + 2}
                      textAnchor="middle"
                      fontSize="8.5"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight="600"
                      fill={stroke}
                    >
                      {edge.label}
                    </text>
                  </g>
                );
              })}

              {/* Topology Nodes */}
              {activeTier.nodes.map((node) => {
                const isSelected = node.id === selectedNode.id;
                const fill = svgPalette.nodeFill[node.kind];
                const stroke = svgPalette.nodeStroke[node.kind];

                return (
                  <g
                    key={node.id}
                    transform={`translate(${node.x}, ${node.y})`}
                    onClick={() => setSelectedNodeId(node.id)}
                    style={{ cursor: 'pointer' }}
                  >
                    {isSelected && (
                      <rect
                        x="-4"
                        y="-4"
                        width={node.w + 8}
                        height={node.h + 8}
                        rx="12"
                        fill="none"
                        stroke={svgPalette.selectedStroke}
                        strokeWidth="1.6"
                        strokeDasharray="4 2"
                      />
                    )}
                    <rect
                      width={node.w}
                      height={node.h}
                      rx="8"
                      fill={fill}
                      stroke={stroke}
                      strokeWidth={isSelected ? 2.2 : 1.4}
                    />
                    <text
                      x="10"
                      y="19"
                      fontSize="11"
                      fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
                      fontWeight="700"
                      fill={svgPalette.textPrimary}
                    >
                      {node.label}
                    </text>
                    <text
                      x="10"
                      y="35"
                      fontSize="9"
                      fontFamily="JetBrains Mono, monospace"
                      fill={svgPalette.textSecondary}
                    >
                      {node.sublabel}
                    </text>
                    {node.h >= 58 && (
                      <text
                        x="10"
                        y="50"
                        fontSize="8.5"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight="700"
                        fill={stroke}
                      >
                        {node.encapsulationTag}
                      </text>
                    )}
                  </g>
                );
              })}
            </svg>

            {/* Map Legend Strip */}
            <div className="px-4 py-2 border-t border-slate-800 bg-slate-900 flex flex-wrap items-center gap-4 text-[11px] font-mono text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-sky-400 inline-block" />
                <span>VXLAN (UDP 4789)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-purple-400 inline-block" />
                <span>GENEVE + TLV (UDP 6081)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-amber-400 inline-block" />
                <span>Inline Service Chain</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-emerald-400 inline-block" />
                <span>PQC Encrypted Underlay</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-rose-400 inline-block" />
                <span>Optical Diode Air-Gap</span>
              </span>
            </div>
          </div>

          {/* Right: Node Inspector & Tier Engineering Strengths */}
          <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-5">
            <div className="space-y-4">
              <div className="border-b border-slate-800 pb-3 space-y-1">
                <div className="text-[11px] font-mono text-cyan-400 font-semibold flex items-center gap-1.5">
                  <Eye className="w-3.5 h-3.5 shrink-0" />
                  <span>Selected Node Inspector</span>
                </div>
                <h3 className="text-sm font-bold text-slate-100">{selectedNode.label}</h3>
                <div className="text-xs font-mono text-slate-400">
                  {selectedNode.ipOrVni} · {selectedNode.encapsulationTag}
                </div>
              </div>

              <div className="space-y-1.5">
                <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                  <Server className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span>Multi-Tenant Forwarding Role</span>
                </div>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {selectedNode.roleSummary}
                </p>
              </div>

              <div className="rounded-lg bg-slate-900 border border-slate-800 p-3 space-y-1.5">
                <div className="text-[11px] font-mono text-emerald-400 font-semibold flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  <span>Enforced Isolation &amp; Anti-Spoofing Control</span>
                </div>
                <p className="text-xs font-mono text-slate-200 leading-relaxed">
                  {selectedNode.securityRule}
                </p>
              </div>

              {/* Tier Key Engineering Strengths */}
              <div className="space-y-2 pt-1">
                <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-purple-400 shrink-0" />
                  <span>Why Architects Choose {activeTier.levelLabel}</span>
                </div>
                <ul className="space-y-1.5 text-xs text-slate-300">
                  {activeTier.strengths.map((item) => (
                    <li key={item} className="flex items-start gap-2">
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                      <span className="leading-snug">{item}</span>
                    </li>
                  ))}
                </ul>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-800 text-[11px] text-slate-400 flex items-start gap-2">
              <Info className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              <span>
                Tip: Switch between Level 1 → Level 4 above to see how packet headers evolve from simple VXLAN VNIs to GENEVE TLV security metadata and PQC-encrypted multi-cloud underlays.
              </span>
            </div>
          </div>
        </div>

        {/* SECTION 3: LIVE PACKET ENCAPSULATION DISSECTOR FOR SELECTED COMPLEXITY TIER */}
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="text-xs font-bold text-slate-100 flex items-center gap-2">
              <Cpu className="w-4 h-4 text-cyan-400 shrink-0" />
              <span>On-the-Wire Packet Encapsulation Structure ({activeTier.protocolChoice})</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              Left = Outer Network Wire → Right = Inner Tenant Frame
            </span>
          </div>

          <div className="flex flex-col lg:flex-row items-stretch gap-2">
            {activeTier.packetHeader.map((field, idx) => (
              <React.Fragment key={field.label}>
                <div
                  className={`flex-1 rounded-lg border p-3 space-y-1 ${getHeaderToneClass(field.tone)}`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-xs font-bold">
                    <span>{field.label}</span>
                    <span className="text-[10px] opacity-80">{field.bytes}</span>
                  </div>
                  <p className="text-[11px] opacity-90 leading-snug">{field.detail}</p>
                </div>
                {idx < activeTier.packetHeader.length - 1 && (
                  <div className="hidden lg:flex items-center justify-center text-slate-500">
                    <ArrowRight className="w-3.5 h-3.5" />
                  </div>
                )}
              </React.Fragment>
            ))}
          </div>
        </div>

        {/* SECTION 4: SECURITY CHECKLIST CALLOUT */}
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="flex items-start gap-2.5 text-xs">
            <ShieldAlert className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div>
              <div className="font-semibold text-slate-100">
                Critical Hardening Checklist for Regulated Multi-Tenant Overlays (SecNumCloud · DORA · NIS2)
              </div>
              <p className="text-slate-400 mt-0.5 leading-relaxed">
                1) Wrap VXLAN/GENEVE inside IPsec, WireGuard, or ML-KEM-768/1024 underlay encryption for confidentiality. 2) Block UDP 4789 &amp; 6081 on all tenant-facing switch/hypervisor ports to stop VNI-hopping spoofing. 3) Enforce jumbo-frame MTU (9000B) or TCP MSS clamping to avoid fragmentation drops.
              </p>
            </div>
          </div>
        </div>
      </section>

      {/* SECTION 5: NORMATIVE IETF RFC & IEEE 802 / 1588 OVERLAY STANDARDS MATRIX */}
      <OverlayRfcIeeeStandardsMatrix />
    </div>
  );
};
