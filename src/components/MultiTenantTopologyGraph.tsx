import React, { useState, useEffect, useMemo } from 'react';
import { 
  Network, 
  Building2, 
  Cpu, 
  ShieldCheck, 
  ShieldAlert, 
  Zap, 
  Lock, 
  Sliders, 
  Terminal, 
  HardDrive, 
  Layers, 
  Workflow, 
  CheckCircle2,
  AlertTriangle,
  Factory,
  Radio,
  Unplug,
  Flame,
  Activity,
  Server,
  Maximize2,
  Eye,
  Info,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Shield,
  ArrowRight,
  Filter,
  Users,
  ChevronDown,
  ChevronUp,
  BookOpen,
  HelpCircle,
  ExternalLink,
  Globe
} from 'lucide-react';
import { TelemetryEvent, IncidentAnalysisResult, EdrSensor } from '../types/security';
import { FOUR_DOMAIN_MICROSEGMENTATION, MicrosegmentationDomain } from '../data/complianceAndSustainabilityData';
import { SubseaFailoverMode } from '../data/pqcTunnelAndSubseaData';
import { GlobalConnectivitySubseaPanel } from './GlobalConnectivitySubseaPanel';

export interface DeviceAnomalyInfo {
  score: number;
  zScore: number;
  isHighAnomaly: boolean;
  severity: 'critical' | 'high' | 'medium' | 'nominal';
  indicator: string;
  baselineProfile?: string;
  observedDeviation?: string;
  killChainPhase?: string;
  projectedNextPhase?: string;
  likelihoodOfProgression?: number;
  timeWindow?: string;
}

export interface OtDeviceNode {
  id: string;
  name: string;
  role: string;
  purdueLevel: 'Level 4: Enterprise IT' | 'Level 3.5: Industrial DMZ' | 'Level 3: Plant SCADA' | 'Level 2: Supervisory HMI' | 'Level 1: Basic Control (PLC/RTU)' | 'Level 0: Physical Process';
  firewallTech: string;
  firewallType: 'openbsd_pf' | 'freebsd_ipfw' | 'linux_ebpf' | 'hirschmann_tofino' | 'fortigate_rugged' | 'siemens_scalance' | 'moxa_edr';
  deviceCategory: 'firewall' | 'router' | 'switch' | 'plc' | 'hmi' | 'cloud' | 'sensor';
  ip: string;
  protocols: string[];
  status: 'nominal' | 'warning' | 'quarantined' | 'enforcing';
  activeRules: string[];
  telemetryMetrics: {
    throughput: string;
    inspectedPackets: number;
    blockedOtViolations: number;
    latencyUs: number;
  };
  hardwareDesc: string;
  // SVG Canvas Coordinates
  x: number;
  y: number;
  iconType: 'firewall' | 'router' | 'switch' | 'plc' | 'hmi' | 'cloud' | 'sensor';
}

export interface TopologyLink {
  id: string;
  sourceId: string;
  targetId: string;
  protocol: string;
  throughput: string;
  isAirGapBoundary?: boolean;
}

export interface TenantContext {
  id: string;
  msspCodename: string; // e.g. 'MSSP-Alpha', 'MSSP-Beta'
  name: string;
  sector: string;
  description: string;
  tier: 'Tier 1 Critical Infrastructure' | 'Tier 1 Defense' | 'Tier 1 High-Frequency' | 'Tier 2 Healthcare' | 'Tier 2 Logistics';
  healthScore: number;
  slaUptime: string;
  activeIncidentsCount: number;
  airgapState: 'Connected' | 'Air-Gapped (Quarantined)';
  nodes: OtDeviceNode[];
  links: TopologyLink[];
}

const MSSP_TENANTS: TenantContext[] = [
  {
    id: 'tenant-it-datacenter',
    msspCodename: 'MSSP-Core',
    name: 'Enterprise IT Campus & Sovereign Datacenter Fabric',
    sector: 'Corporate IT, Spine-Leaf Datacenters & PCI-DSS CDE',
    description: 'Zero-trust East-West microsegmentation spanning Enterprise IT Identity/VDI, Spine-Leaf VXLAN/EVPN Datacenter compute, Cilium eBPF Kubernetes pods, and FIPS 140-3 HSM PCI-DSS Cardholder Data Environments.',
    tier: 'Tier 1 Critical Infrastructure',
    healthScore: 98,
    slaUptime: '99.999%',
    activeIncidentsCount: 0,
    airgapState: 'Connected',
    nodes: [
      {
        id: 'node-it-identity',
        name: 'it-campus-ztna-ad01',
        role: 'Enterprise IT Identity & 802.1X NAC Broker',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'WireGuard + ML-KEM-768 ZTNA + Windows/Linux EDR',
        firewallType: 'linux_ebpf',
        deviceCategory: 'router',
        ip: '10.10.0.10',
        protocols: ['LDAPS (636)', 'Kerberos', 'WireGuard ML-KEM-768'],
        status: 'enforcing',
        activeRules: [
          'Deny lateral SMB (445) & WinRM (5985) across corporate user VLANs',
          'Require TPM 2.0 attestation + EDR anomaly score < 40 for Datacenter jump access',
        ],
        telemetryMetrics: { throughput: '18.4 Gbps', inspectedPackets: 142091200, blockedOtViolations: 38, latencyUs: 42 },
        hardwareDesc: 'Active Directory / Entra ID hybrid identity fabric with continuous posture verification.',
        x: 310,
        y: 65,
        iconType: 'router',
      },
      {
        id: 'node-dc-spine',
        name: 'dc-spine-vxlan-evpn01',
        role: 'Datacenter Spine-Leaf VXLAN/EVPN Core',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: '400GbE Spine-Leaf Fabric + Linux eBPF XDP (0.31 W/Gbps)',
        firewallType: 'linux_ebpf',
        deviceCategory: 'switch',
        ip: '10.20.0.1',
        protocols: ['BGP EVPN', 'VXLAN L2/L3 VNI', 'MACsec 256-GCM'],
        status: 'enforcing',
        activeRules: [
          'Enforce tenant VRF isolation across Corporate IT, Prod Compute, and PCI-DSS CDE',
          'XDP kernel-bypass SYN flood drop at NIC driver ring prior to sk_buff allocation',
        ],
        telemetryMetrics: { throughput: '84.0 Gbps', inspectedPackets: 512049800, blockedOtViolations: 112, latencyUs: 14 },
        hardwareDesc: 'Liquid-cooled Tier-III+ sovereign datacenter spine fabric (PUE 1.14, ISO/IEC 30134 verified).',
        x: 700,
        y: 65,
        iconType: 'switch',
      },
      {
        id: 'node-dc-pqc-gw',
        name: 'obsd-pf-pqc-dc-edge',
        role: 'Sovereign Datacenter Hybrid PQC Demarcation',
        purdueLevel: 'Level 3.5: Industrial DMZ',
        firewallTech: 'OpenBSD 7.6 PF + Palo Alto PA-5450 (X25519MLKEM768)',
        firewallType: 'openbsd_pf',
        deviceCategory: 'firewall',
        ip: '10.20.1.1',
        protocols: ['TLS 1.3 X25519MLKEM768', 'mTLS Service Mesh', 'pfsync / CARP'],
        status: 'enforcing',
        activeRules: [
          'Enforce NIST FIPS 203 X25519MLKEM768 + ANSSI Phase 2 Hybrid KEX on all North-South ingress',
          'block in quick log from <bruteforce> to any; default-deny inter-zone routing',
        ],
        telemetryMetrics: { throughput: '32.6 Gbps', inspectedPackets: 294012000, blockedOtViolations: 214, latencyUs: 78 },
        hardwareDesc: 'Redundant CARP perimeter pair isolating Corporate IT Campus from Datacenter compute enclaves.',
        x: 510,
        y: 175,
        iconType: 'firewall',
      },
      {
        id: 'node-k8s-cilium',
        name: 'k8s-cilium-ebpf-mesh',
        role: 'Datacenter Kubernetes Cilium eBPF Micro-Segment',
        purdueLevel: 'Level 3: Plant SCADA',
        firewallTech: 'Linux Kernel 6.11 Cilium eBPF L7 Identity Enforcement',
        firewallType: 'linux_ebpf',
        deviceCategory: 'firewall',
        ip: '10.20.10.50',
        protocols: ['gRPC mTLS', 'HTTPS L7 API', 'eBPF Tetragon LSM'],
        status: 'enforcing',
        activeRules: [
          'Default-deny East-West pod traffic; identity-signed L7 HTTP/gRPC allowlist only',
          'Block memfd_create and container escape syscalls via eBPF LSM hook',
        ],
        telemetryMetrics: { throughput: '24.2 Gbps', inspectedPackets: 198420100, blockedOtViolations: 46, latencyUs: 19 },
        hardwareDesc: 'Multi-zone sovereign Kubernetes compute cluster running carbon-aware workload scheduling.',
        x: 330,
        y: 335,
        iconType: 'firewall',
      },
      {
        id: 'node-dc-pci-cde',
        name: 'pci-cde-hsm-vault01',
        role: 'PCI-DSS v4.0.1 CDE Core DB & PQC HSM Vault',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'FreeBSD 14.1 IPFW + FIPS 140-3 L3 HSM (ML-KEM-1024)',
        firewallType: 'freebsd_ipfw',
        deviceCategory: 'plc',
        ip: '10.20.99.10',
        protocols: ['PostgreSQL mTLS (5432)', 'PKCS#11 HSM', 'AES-256-GCM + ML-KEM-1024'],
        status: 'enforcing',
        activeRules: [
          'PCI-DSS Req 1.3: Deny all ingress except attested payment API pods via mutual TLS',
          '90-day automated ML-KEM-1024 KEK rotation with SLH-DSA-256f immutable audit logs',
        ],
        telemetryMetrics: { throughput: '4.1 Gbps', inspectedPackets: 42018900, blockedOtViolations: 17, latencyUs: 38 },
        hardwareDesc: 'Isolated Cardholder Data Environment & Sovereign Key Management Vault (ANSSI SecNumCloud aligned).',
        x: 690,
        y: 335,
        iconType: 'plc',
      },
    ],
    links: [
      { id: 'lit1', sourceId: 'node-it-identity', targetId: 'node-dc-pqc-gw', protocol: 'WireGuard ML-KEM-768', throughput: '18.4 Gbps', isAirGapBoundary: true },
      { id: 'lit2', sourceId: 'node-dc-spine', targetId: 'node-dc-pqc-gw', protocol: 'VXLAN EVPN MACsec', throughput: '32.6 Gbps', isAirGapBoundary: true },
      { id: 'lit3', sourceId: 'node-dc-pqc-gw', targetId: 'node-k8s-cilium', protocol: 'X25519MLKEM768 mTLS', throughput: '24.2 Gbps' },
      { id: 'lit4', sourceId: 'node-k8s-cilium', targetId: 'node-dc-pci-cde', protocol: 'L7 Signed CDE API', throughput: '4.1 Gbps' },
    ],
  },
  {
    id: 'tenant-energy-scada',
    msspCodename: 'MSSP-Alpha',
    name: 'Apex Petrochemical & SCADA Energy Grid',
    sector: 'Critical Infrastructure & Refining',
    description: 'Crude distillation unit, boiler turbine controls, and IEC 61850 substation automation with Purdue Model levels 0 to 4.',
    tier: 'Tier 1 Critical Infrastructure',
    healthScore: 96,
    slaUptime: '99.999%',
    activeIncidentsCount: 0,
    airgapState: 'Connected',
    nodes: [
      {
        id: 'node-corp-router',
        name: 'cisco-asr1001-wan',
        role: 'Enterprise BGP Border Router',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Cisco ASR 1001-X Router (IOS-XE 17.9)',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'router',
        ip: '198.51.100.1',
        protocols: ['BGP (Port 179)', 'IPsec IKEv2', 'OSPF'],
        status: 'enforcing',
        activeRules: ['uRPF strict routing check enabled on border GigabitEthernet 0/0/0'],
        telemetryMetrics: { throughput: '10 Gbps', inspectedPackets: 89402910, blockedOtViolations: 14, latencyUs: 120 },
        hardwareDesc: '1U enterprise edge aggregation router with hardware crypto accelerator.',
        x: 320,
        y: 65,
        iconType: 'router',
      },
      {
        id: 'node-corp-switch',
        name: 'cisco-cat9300-core',
        role: 'Enterprise Distribution Switch',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Cisco Catalyst 9300 48-Port 10G',
        firewallType: 'linux_ebpf',
        deviceCategory: 'switch',
        ip: '198.51.100.2',
        protocols: ['802.1Q VLANs', 'LACP EtherChannel', 'SNMPv3'],
        status: 'nominal',
        activeRules: ['Dynamic ARP Inspection (DAI) and IP Source Guard on access ports'],
        telemetryMetrics: { throughput: '8.4 Gbps', inspectedPackets: 68402900, blockedOtViolations: 4, latencyUs: 85 },
        hardwareDesc: 'Modular StackWise-480 enterprise core switch with redundant power.',
        x: 700,
        y: 65,
        iconType: 'switch',
      },
      {
        id: 'node-obsd-dmz',
        name: 'obsd-pf-idmz-bastion',
        role: 'Industrial DMZ Perimeter Gatekeeper',
        purdueLevel: 'Level 3.5: Industrial DMZ',
        firewallTech: 'OpenBSD 7.6 Packet Filter (pf.conf)',
        firewallType: 'openbsd_pf',
        deviceCategory: 'firewall',
        ip: '198.51.100.10',
        protocols: ['HTTPS (Port 443)', 'Historian Data Mirror', 'pfsync / CARP'],
        status: 'enforcing',
        activeRules: [
          'table <bruteforce> persist counters',
          'block in quick log (all) from <bruteforce> to any',
          'pass in on egress proto tcp to 10.100.3.50 port 443 keep state (max-src-conn 50)',
        ],
        telemetryMetrics: { throughput: '2.4 Gbps', inspectedPackets: 28410290, blockedOtViolations: 310, latencyUs: 180 },
        hardwareDesc: '1U server appliance running OpenBSD with CARP state sync and hardware crypto offload.',
        x: 510,
        y: 160,
        iconType: 'firewall',
      },
      {
        id: 'node-fgt-rugged',
        name: 'fgt-rugged-70f-scada',
        role: 'Plant Operations & Substation Boundary',
        purdueLevel: 'Level 3: Plant SCADA',
        firewallTech: 'Fortinet FortiGate Rugged 70F (Fanless IP40)',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'firewall',
        ip: '10.100.3.1',
        protocols: ['OPC UA (Port 4840)', 'Modbus TCP', 'IEC 61850 GOOSE/SV', 'CIP'],
        status: 'enforcing',
        activeRules: [
          'IPS profile: "Industrial.OT.Strict" with S7comm & Modbus anomaly filtering',
          'Virtual Wire Pair: isolate Engineering Station from Field Bus',
          'Enforce TLS 1.3 encryption on all OPC UA data historian syncs',
        ],
        telemetryMetrics: { throughput: '890 Mbps', inspectedPackets: 8940120, blockedOtViolations: 89, latencyUs: 110 },
        hardwareDesc: 'Substation-certified (IEC 61850-3 / IEEE 1613) ruggedized NGFW operating at -40°C to +75°C.',
        x: 510,
        y: 250,
        iconType: 'firewall',
      },
      {
        id: 'node-substation-sw',
        name: 'cisco-ie3300-substation',
        role: 'Substation Industrial Managed Switch',
        purdueLevel: 'Level 2: Supervisory HMI',
        firewallTech: 'Cisco IE-3300-8T2S-E Rugged Switch',
        firewallType: 'siemens_scalance',
        deviceCategory: 'switch',
        ip: '10.100.2.15',
        protocols: ['PROFINET MRP Ring', 'PTP IEEE 1588v2', 'VLAN 100 SCADA'],
        status: 'enforcing',
        activeRules: ['Port-security mac-address limit 2 with shutdown penalty'],
        telemetryMetrics: { throughput: '320 Mbps', inspectedPackets: 4910200, blockedOtViolations: 8, latencyUs: 35 },
        hardwareDesc: 'DIN rail IP30 ruggedized managed Ethernet switch with dual 24V DC.',
        x: 280,
        y: 340,
        iconType: 'switch',
      },
      {
        id: 'node-scalance-01',
        name: 'scalance-s615-profinet',
        role: 'Siemens S7 PLC Cell Protection',
        purdueLevel: 'Level 2: Supervisory HMI',
        firewallTech: 'Siemens SCALANCE S615 Industrial Router',
        firewallType: 'siemens_scalance',
        deviceCategory: 'firewall',
        ip: '10.100.2.1',
        protocols: ['PROFINET IO', 'Siemens S7comm (Port 102)', 'HTTP/S HMI'],
        status: 'enforcing',
        activeRules: [
          'Block S7comm CPU STOP / Diagnostic Buffer clear commands from non-master IP',
          'Stateful packet inspection on PROFINET RT cyclic exchanges',
        ],
        telemetryMetrics: { throughput: '120 Mbps', inspectedPackets: 3410920, blockedOtViolations: 24, latencyUs: 68 },
        hardwareDesc: 'Compact industrial Ethernet security router with 5-port managed switch and hardware crypto.',
        x: 510,
        y: 340,
        iconType: 'firewall',
      },
      {
        id: 'node-moxa-01',
        name: 'moxa-edr-g903-pumps',
        role: 'Pump Station Industrial Secure Router',
        purdueLevel: 'Level 2: Supervisory HMI',
        firewallTech: 'Moxa EDR-G903 Series Industrial Secure Router',
        firewallType: 'moxa_edr',
        deviceCategory: 'router',
        ip: '10.100.2.50',
        protocols: ['EtherNet/IP (Port 44818)', 'Modbus TCP', 'SNMPv3'],
        status: 'enforcing',
        activeRules: [
          'Modbus Packet Inspection: drop payloads with register offsets > 4096',
          '1:1 NAT microsegmentation between HMI VLAN and Turbine controllers',
        ],
        telemetryMetrics: { throughput: '64 Mbps', inspectedPackets: 1120400, blockedOtViolations: 12, latencyUs: 85 },
        hardwareDesc: 'Industrial multiport secure router with dual WAN fiber ports and Turbo Ring redundancy.',
        x: 740,
        y: 340,
        iconType: 'router',
      },
      {
        id: 'node-tofino-01',
        name: 'tofino-xenon-plc-fw01',
        role: 'Field PLC Deep Packet Inspection (DPI)',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Hirschmann / Belden Tofino Xenon (DIN Rail)',
        firewallType: 'hirschmann_tofino',
        deviceCategory: 'firewall',
        ip: '10.100.1.10',
        protocols: ['Modbus TCP (Port 502)', 'DNP3 (Port 20000)', 'IEC 60870-5-104'],
        status: 'enforcing',
        activeRules: [
          'DPI rule: allow Modbus FC 01, 02, 03, 04 (Read Coils & Registers)',
          'DPI rule: block Modbus FC 05, 06, 15, 16 (Write Operations) from unauthorized HMI',
        ],
        telemetryMetrics: { throughput: '42.8 Mbps', inspectedPackets: 1840290, blockedOtViolations: 142, latencyUs: 42 },
        hardwareDesc: 'Ruggedized DIN-rail industrial security appliance with redundant 24V DC power and conformal coating.',
        x: 280,
        y: 440,
        iconType: 'firewall',
      },
      {
        id: 'node-field-sw',
        name: 'hirschmann-rs20-din',
        role: 'Field Industrial DIN Switch',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Hirschmann RS20 Managed Rail Switch',
        firewallType: 'hirschmann_tofino',
        deviceCategory: 'switch',
        ip: '10.100.1.20',
        protocols: ['HIPER-Ring Fast Recovery', 'Modbus RTU/TCP'],
        status: 'nominal',
        activeRules: ['Fast ring recovery under 20ms and broadcast storm filtering'],
        telemetryMetrics: { throughput: '24 Mbps', inspectedPackets: 1420800, blockedOtViolations: 0, latencyUs: 22 },
        hardwareDesc: 'Conformal-coated DIN-rail Ethernet switch with optical fiber uplink.',
        x: 510,
        y: 440,
        iconType: 'switch',
      },
      {
        id: 'node-field-io',
        name: 'field-turbines-valves',
        role: 'Physical Distillation & Pumps',
        purdueLevel: 'Level 0: Physical Process',
        firewallTech: 'Hardwire Interlock Isolation',
        firewallType: 'hirschmann_tofino',
        deviceCategory: 'sensor',
        ip: '10.100.1.99',
        protocols: ['4-20mA Current Loops', 'HART Field Comm', 'Modbus RTU'],
        status: 'nominal',
        activeRules: ['Emergency trip valve pneumatic hardwire failsafe active'],
        telemetryMetrics: { throughput: '4.2 Mbps', inspectedPackets: 981200, blockedOtViolations: 0, latencyUs: 12 },
        hardwareDesc: 'ATEX Zone 1 field instrumentation, turbine governors, and centrifugal pump actuators.',
        x: 740,
        y: 440,
        iconType: 'sensor',
      },
    ],
    links: [
      { id: 'l1', sourceId: 'node-corp-router', targetId: 'node-obsd-dmz', protocol: 'BGP / IPsec', throughput: '2.4 Gbps', isAirGapBoundary: true },
      { id: 'l2', sourceId: 'node-corp-switch', targetId: 'node-obsd-dmz', protocol: '10GbE Mirror Trunk', throughput: '4.8 Gbps', isAirGapBoundary: true },
      { id: 'l3', sourceId: 'node-obsd-dmz', targetId: 'node-fgt-rugged', protocol: 'Historian Encrypted Sync', throughput: '890 Mbps' },
      { id: 'l4', sourceId: 'node-fgt-rugged', targetId: 'node-substation-sw', protocol: 'PROFINET RT / GOOSE', throughput: '320 Mbps' },
      { id: 'l5', sourceId: 'node-fgt-rugged', targetId: 'node-scalance-01', protocol: 'S7comm TCP 102', throughput: '120 Mbps' },
      { id: 'l6', sourceId: 'node-fgt-rugged', targetId: 'node-moxa-01', protocol: 'EtherNet/IP CIP', throughput: '64 Mbps' },
      { id: 'l7', sourceId: 'node-substation-sw', targetId: 'node-tofino-01', protocol: 'Modbus TCP (Port 502)', throughput: '42.8 Mbps' },
      { id: 'l8', sourceId: 'node-scalance-01', targetId: 'node-field-sw', protocol: 'PROFINET IO Cell', throughput: '24 Mbps' },
      { id: 'l9', sourceId: 'node-tofino-01', targetId: 'node-field-io', protocol: 'Filtered Modbus FC01-04', throughput: '18 Mbps' },
      { id: 'l10', sourceId: 'node-moxa-01', targetId: 'node-field-io', protocol: 'HART / 4-20mA Interlock', throughput: '4.2 Mbps' },
    ],
  },
  {
    id: 'tenant-avionics-scada',
    msspCodename: 'MSSP-Beta',
    name: 'AeroSpace Avionics & Telemetry Enclave',
    sector: 'Defense & Satellite Ground Link',
    description: 'Ground telemetry, ARINC 429/MIL-STD-1553 IP bridges, and flight simulator hardware-in-the-loop cells.',
    tier: 'Tier 1 Defense',
    healthScore: 92,
    slaUptime: '99.995%',
    activeIncidentsCount: 1,
    airgapState: 'Connected',
    nodes: [
      {
        id: 'node-av-router',
        name: 'juniper-mx204-uplink',
        role: 'Deep Space Ground Router',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Juniper MX204 400G Edge Router',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'router',
        ip: '198.51.100.40',
        protocols: ['CCSDS Over IP', 'BGP EVPN', 'MPLS'],
        status: 'enforcing',
        activeRules: ['Validate cryptographic HMAC satellite telemetry packets'],
        telemetryMetrics: { throughput: '12 Gbps', inspectedPackets: 78401200, blockedOtViolations: 19, latencyUs: 140 },
        hardwareDesc: '1U redundant DC powered deep space network carrier router.',
        x: 340,
        y: 65,
        iconType: 'router',
      },
      {
        id: 'node-av-spine',
        name: 'arista-7050sx-spine',
        role: 'Aerospace Spine Switch',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Arista 7050SX 100GbE Spine Switch',
        firewallType: 'linux_ebpf',
        deviceCategory: 'switch',
        ip: '198.51.100.41',
        protocols: ['VXLAN EVPN', 'RoCE v2 RDMA'],
        status: 'nominal',
        activeRules: ['Priority Flow Control (PFC) lossless queueing on telemetry channels'],
        telemetryMetrics: { throughput: '24 Gbps', inspectedPackets: 124010200, blockedOtViolations: 2, latencyUs: 45 },
        hardwareDesc: 'Fixed configuration 100G wire-speed spine switch.',
        x: 680,
        y: 65,
        iconType: 'switch',
      },
      {
        id: 'node-fbsd-avionics',
        name: 'fbsd-dummynet-telemetry',
        role: 'Simulated Satellite Link Shaper',
        purdueLevel: 'Level 3.5: Industrial DMZ',
        firewallTech: 'FreeBSD 14.1 IPFW / Dummynet',
        firewallType: 'freebsd_ipfw',
        deviceCategory: 'firewall',
        ip: '10.200.10.2',
        protocols: ['TCP/IP', 'BGP', 'Encrypted TLS'],
        status: 'enforcing',
        activeRules: ['ipfw pipe 1 config bw 50Mbit/s delay 240ms plr 0.001 (Orbit link)'],
        telemetryMetrics: { throughput: '1.2 Gbps', inspectedPackets: 18901200, blockedOtViolations: 19, latencyUs: 240 },
        hardwareDesc: 'High-availability FreeBSD cluster simulating Deep Space Network orbital link latency.',
        x: 510,
        y: 175,
        iconType: 'firewall',
      },
      {
        id: 'node-lin-ebpf-flight',
        name: 'lin-ebpf-arinc-gateway',
        role: 'Deterministic Flight Bridge',
        purdueLevel: 'Level 3: Plant SCADA',
        firewallTech: 'Linux RT Kernel 6.11 with eBPF XDP Fast Dropper',
        firewallType: 'linux_ebpf',
        deviceCategory: 'firewall',
        ip: '10.200.10.1',
        protocols: ['UDP Telemetry (Port 5150)', 'ARINC-over-IP', 'CCSDS Space Packets'],
        status: 'enforcing',
        activeRules: ['eBPF XDP map drop: filter packets with anomalous frame sync words'],
        telemetryMetrics: { throughput: '3.8 Gbps', inspectedPackets: 41209100, blockedOtViolations: 8, latencyUs: 15 },
        hardwareDesc: 'Dual Xeon Gold server with 25GbE Solarflare Onload low-latency network cards.',
        x: 510,
        y: 310,
        iconType: 'firewall',
      },
      {
        id: 'node-flight-sim-bus',
        name: 'avionics-hil-mil1553-cell',
        role: 'MIL-STD-1553 Hardware-in-the-Loop',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Deterministic RTOS Optical Transceiver',
        firewallType: 'hirschmann_tofino',
        deviceCategory: 'plc',
        ip: '10.200.10.99',
        protocols: ['MIL-STD-1553B Dual Redundant Bus', 'ARINC 429'],
        status: 'enforcing',
        activeRules: ['Zero unauthorized Remote Terminal (RT) writes allowed on bus controller'],
        telemetryMetrics: { throughput: '1.0 Mbps', inspectedPackets: 5120400, blockedOtViolations: 2, latencyUs: 8 },
        hardwareDesc: 'VME / VPX rugged avionics chassis with fiber-optic deterministic bus controller.',
        x: 510,
        y: 435,
        iconType: 'plc',
      },
    ],
    links: [
      { id: 'l-av1', sourceId: 'node-av-router', targetId: 'node-fbsd-avionics', protocol: 'Satellite Transit', throughput: '1.2 Gbps', isAirGapBoundary: true },
      { id: 'l-av2', sourceId: 'node-av-spine', targetId: 'node-fbsd-avionics', protocol: 'Flight Data Feed', throughput: '2.4 Gbps', isAirGapBoundary: true },
      { id: 'l-av3', sourceId: 'node-fbsd-avionics', targetId: 'node-lin-ebpf-flight', protocol: 'ARINC over IP', throughput: '850 Mbps' },
      { id: 'l-av4', sourceId: 'node-lin-ebpf-flight', targetId: 'node-flight-sim-bus', protocol: 'MIL-STD-1553B Bus', throughput: '1 Mbps' },
    ],
  },
  {
    id: 'tenant-fintech-core',
    msspCodename: 'MSSP-Gamma',
    name: 'Global FinTech Cloud & Trading Enclave',
    sector: 'High-Frequency Trading & Banking',
    description: 'Sub-microsecond order execution fabric, FPGA packet filters, and strict PCI-DSS isolated micro-segments.',
    tier: 'Tier 1 High-Frequency',
    healthScore: 89,
    slaUptime: '99.999%',
    activeIncidentsCount: 2,
    airgapState: 'Connected',
    nodes: [
      {
        id: 'node-fin-l1-switch',
        name: 'arista-7130-fpga-switch',
        role: 'Sub-Nanosecond FPGA Matrix Switch',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Arista 7130 FPGA Sub-Nanosecond Switch',
        firewallType: 'linux_ebpf',
        deviceCategory: 'switch',
        ip: '198.51.100.200',
        protocols: ['FIX 4.4 / 5.0 (Port 9800)', 'ITCH / OUCH 5.0', 'PTP IEEE 1588v2'],
        status: 'enforcing',
        activeRules: ['FPGA Layer 1/2 rule: drop malformed FIX tags under 15 nanoseconds'],
        telemetryMetrics: { throughput: '40 Gbps', inspectedPackets: 184029100, blockedOtViolations: 820, latencyUs: 0.15 },
        hardwareDesc: 'FPGA Metamako hardware packet filter.',
        x: 340,
        y: 65,
        iconType: 'switch',
      },
      {
        id: 'node-fin-wan-router',
        name: 'cisco-asr9000-edge',
        role: 'Carrier Trading Edge Router',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Cisco ASR 9001 Carrier Router (IOS-XR)',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'router',
        ip: '198.51.100.201',
        protocols: ['BGP EVPN', 'MPLS TE', 'IPsec High-Throughput'],
        status: 'enforcing',
        activeRules: ['Hardware ACL line-rate rate limiting on market data multicast feeds'],
        telemetryMetrics: { throughput: '28 Gbps', inspectedPackets: 112040900, blockedOtViolations: 120, latencyUs: 80 },
        hardwareDesc: 'Chassis carrier router with dedicated line cards and redundant route processors.',
        x: 680,
        y: 65,
        iconType: 'router',
      },
      {
        id: 'node-pan-fintech',
        name: 'pa-5450-fintech-perimeter',
        role: 'Global Financial Perimeter Demarcation',
        purdueLevel: 'Level 3.5: Industrial DMZ',
        firewallTech: 'Palo Alto Networks PA-5450 (PAN-OS 11.2)',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'firewall',
        ip: '198.51.100.254',
        protocols: ['FIX 4.4 / 5.0 (Port 9800)', 'SWIFT ISO 20022', 'TLS 1.3'],
        status: 'enforcing',
        activeRules: [
          'App-ID policy: strict FIX protocol tag validation (Drop anomalous tag 35 orders)',
          'Threat Prevention: block Cobalt Strike & Metasploit C2 signatures in real time',
        ],
        telemetryMetrics: { throughput: '14.2 Gbps', inspectedPackets: 98402910, blockedOtViolations: 512, latencyUs: 80 },
        hardwareDesc: 'Chassis-based modular firewall with dedicated network processing cards (NPC).',
        x: 510,
        y: 185,
        iconType: 'firewall',
      },
      {
        id: 'node-fin-exec',
        name: 'order-matching-engine-01',
        role: 'Sub-Microsecond Matching Engine',
        purdueLevel: 'Level 2: Supervisory HMI',
        firewallTech: 'Linux Kernel Bypass Solarflare EF_VI',
        firewallType: 'linux_ebpf',
        deviceCategory: 'firewall',
        ip: '10.200.20.10',
        protocols: ['TCP Direct', 'Kernel Bypass UDP Multicast'],
        status: 'enforcing',
        activeRules: ['Zero-copy buffer DMA whitelist: reject untrusted socket requests'],
        telemetryMetrics: { throughput: '22 Gbps', inspectedPackets: 140291000, blockedOtViolations: 4, latencyUs: 1.2 },
        hardwareDesc: 'Dual EPYC 9654 server with liquid cooling.',
        x: 340,
        y: 350,
        iconType: 'firewall',
      },
      {
        id: 'node-fin-pci',
        name: 'pci-dss-cardholder-datastore',
        role: 'Isolated Vault & Key HSM',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) PCIe HSM + FreeBSD IPFW Encrypted Jail',
        firewallType: 'freebsd_ipfw',
        deviceCategory: 'firewall',
        ip: '10.200.20.99',
        protocols: ['PKCS#11', 'Mutual TLS 1.3 (Port 8443)'],
        status: 'enforcing',
        activeRules: ['ipfw rule 10 deny all from any to me not mTLS-authenticated'],
        telemetryMetrics: { throughput: '480 Mbps', inspectedPackets: 4910200, blockedOtViolations: 92, latencyUs: 45 },
        hardwareDesc: 'FIPS 140-3 Level 4 certified Hardware Security Module in tamper-resistant chassis.',
        x: 680,
        y: 350,
        iconType: 'plc',
      },
    ],
    links: [
      { id: 'lf1', sourceId: 'node-fin-l1-switch', targetId: 'node-pan-fintech', protocol: 'FIX 5.0 Feed', throughput: '14.2 Gbps', isAirGapBoundary: true },
      { id: 'lf2', sourceId: 'node-fin-wan-router', targetId: 'node-pan-fintech', protocol: 'SWIFT ISO20022', throughput: '6.8 Gbps', isAirGapBoundary: true },
      { id: 'lf3', sourceId: 'node-pan-fintech', targetId: 'node-fin-exec', protocol: 'Raw Order UDP', throughput: '22 Gbps' },
      { id: 'lf4', sourceId: 'node-pan-fintech', targetId: 'node-fin-pci', protocol: 'mTLS Key Vault', throughput: '480 Mbps' },
    ],
  },
  {
    id: 'tenant-biopharma-hospital',
    msspCodename: 'MSSP-Delta',
    name: 'NovaHealth BioPharma & Smart Hospital',
    sector: 'Healthcare IoT & Medical Enclave',
    description: 'Smart infusion pumps, MRI PACS DICOM image servers, genomic sequencing vaults, and HIPAA-isolated surgical suites.',
    tier: 'Tier 2 Healthcare',
    healthScore: 98,
    slaUptime: '99.99%',
    activeIncidentsCount: 0,
    airgapState: 'Connected',
    nodes: [
      {
        id: 'node-med-router',
        name: 'cisco-cat8300-hospital',
        role: 'Clinical Campus Edge Router',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Cisco Catalyst 8300 Edge WAN',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'router',
        ip: '198.51.100.60',
        protocols: ['BGP', 'IPsec VPN', 'SD-WAN'],
        status: 'enforcing',
        activeRules: ['Strict IPsec mesh encryption between regional surgical centers'],
        telemetryMetrics: { throughput: '4.8 Gbps', inspectedPackets: 32091000, blockedOtViolations: 6, latencyUs: 150 },
        hardwareDesc: '1U enterprise SD-WAN edge router.',
        x: 340,
        y: 65,
        iconType: 'router',
      },
      {
        id: 'node-med-core-sw',
        name: 'aruba-cx6400-core',
        role: 'Hospital Core Backbone Switch',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Aruba CX 6400 Modular Switch',
        firewallType: 'linux_ebpf',
        deviceCategory: 'switch',
        ip: '198.51.100.61',
        protocols: ['802.1X NAC', 'Medical Device Profiling'],
        status: 'nominal',
        activeRules: ['Zero-trust network access segmentation for non-certified clinical Wi-Fi'],
        telemetryMetrics: { throughput: '12 Gbps', inspectedPackets: 84091200, blockedOtViolations: 12, latencyUs: 65 },
        hardwareDesc: 'Chassis core switch with high-availability dual management modules.',
        x: 680,
        y: 65,
        iconType: 'switch',
      },
      {
        id: 'node-med-dmz-fw',
        name: 'palo-alto-pa3410-hipaa',
        role: 'HIPAA Medical DMZ Firewall',
        purdueLevel: 'Level 3.5: Industrial DMZ',
        firewallTech: 'Palo Alto PA-3410 (PAN-OS 11.2)',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'firewall',
        ip: '10.200.30.1',
        protocols: ['DICOM PACS (Port 104)', 'HL7 FHIR v4', 'TLS 1.3'],
        status: 'enforcing',
        activeRules: ['App-ID: inspect DICOM medical images for embedded steganographic payloads'],
        telemetryMetrics: { throughput: '3.2 Gbps', inspectedPackets: 19402910, blockedOtViolations: 42, latencyUs: 95 },
        hardwareDesc: '1U enterprise medical security appliance with Deep Learning Threat Prevention.',
        x: 510,
        y: 185,
        iconType: 'firewall',
      },
      {
        id: 'node-med-surgical-sw',
        name: 'moxa-eds-510e-medical',
        role: 'Surgical Ward Industrial Switch',
        purdueLevel: 'Level 2: Supervisory HMI',
        firewallTech: 'Moxa EDS-510E Gigabit Managed Switch',
        firewallType: 'siemens_scalance',
        deviceCategory: 'switch',
        ip: '10.200.30.50',
        protocols: ['VLAN 400 ICU', 'IGMP Snooping v3', 'Turbo Ring'],
        status: 'nominal',
        activeRules: ['Broadcast storm limit to 5% on telemetry patient monitor ports'],
        telemetryMetrics: { throughput: '420 Mbps', inspectedPackets: 6410290, blockedOtViolations: 0, latencyUs: 25 },
        hardwareDesc: 'Rugged DIN-rail industrial switch deployed in operating theater telemetry cabinet.',
        x: 340,
        y: 350,
        iconType: 'switch',
      },
      {
        id: 'node-med-iot-gw',
        name: 'medical-iot-guard-gw01',
        role: 'Smart Infusion Pump DPI Firewall',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Fortinet FortiGate Rugged 60F',
        firewallType: 'fortigate_rugged',
        deviceCategory: 'firewall',
        ip: '10.200.30.99',
        protocols: ['Proprietary Infusion Pump API', 'TLS 1.2'],
        status: 'enforcing',
        activeRules: ['Enforce digital dosage limit parameters and block unauthenticated firmware reflash'],
        telemetryMetrics: { throughput: '18 Mbps', inspectedPackets: 1840200, blockedOtViolations: 18, latencyUs: 45 },
        hardwareDesc: 'Compact fanless DIN-rail firewall securing bedside infusion pumps.',
        x: 680,
        y: 350,
        iconType: 'firewall',
      },
    ],
    links: [
      { id: 'lm1', sourceId: 'node-med-router', targetId: 'node-med-dmz-fw', protocol: 'Encrypted DICOM Ingress', throughput: '3.2 Gbps', isAirGapBoundary: true },
      { id: 'lm2', sourceId: 'node-med-core-sw', targetId: 'node-med-dmz-fw', protocol: 'HL7 Medical Trunk', throughput: '4.8 Gbps', isAirGapBoundary: true },
      { id: 'lm3', sourceId: 'node-med-dmz-fw', targetId: 'node-med-surgical-sw', protocol: 'ICU Telemetry Bus', throughput: '420 Mbps' },
      { id: 'lm4', sourceId: 'node-med-surgical-sw', targetId: 'node-med-iot-gw', protocol: 'Medical IoT Microsegment', throughput: '18 Mbps' },
    ],
  },
  {
    id: 'tenant-maritime-port',
    msspCodename: 'MSSP-Epsilon',
    name: 'Nordic Maritime Fleet & Autonomous Port',
    sector: 'Vessel Traffic & ICS Container Cranes',
    description: 'Automated ship-to-shore gantry cranes, autonomous tugboat navigation, and maritime AIS radar security.',
    tier: 'Tier 2 Logistics',
    healthScore: 94,
    slaUptime: '99.98%',
    activeIncidentsCount: 0,
    airgapState: 'Connected',
    nodes: [
      {
        id: 'node-port-router',
        name: 'mikrotik-ccr2216-harbor',
        role: 'Port Harbor Edge Router',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'MikroTik CCR2216-1G-12XS-2XQ 100G',
        firewallType: 'linux_ebpf',
        deviceCategory: 'router',
        ip: '198.51.100.80',
        protocols: ['BGP', 'OSPF', 'Vessel Wi-Fi Mesh'],
        status: 'enforcing',
        activeRules: ['Drop rogue AIS transponder spoofing packets via BPF filter'],
        telemetryMetrics: { throughput: '18 Gbps', inspectedPackets: 64019200, blockedOtViolations: 28, latencyUs: 110 },
        hardwareDesc: '16-core 2GHz 100G Marvell carrier router.',
        x: 340,
        y: 65,
        iconType: 'router',
      },
      {
        id: 'node-port-demarc-fw',
        name: 'obsd-pf-port-demarc',
        role: 'Maritime Gate Perimeter Firewall',
        purdueLevel: 'Level 3.5: Industrial DMZ',
        firewallTech: 'OpenBSD 7.6 Packet Filter',
        firewallType: 'openbsd_pf',
        deviceCategory: 'firewall',
        ip: '198.51.100.85',
        protocols: ['NMEA 0183 Over IP', 'IEC 61162-450', 'TLS 1.3'],
        status: 'enforcing',
        activeRules: ['block in quick log from <bruteforce> to any'],
        telemetryMetrics: { throughput: '4.2 Gbps', inspectedPackets: 32049100, blockedOtViolations: 140, latencyUs: 145 },
        hardwareDesc: 'Rugged server running OpenBSD with marine conformal coating.',
        x: 680,
        y: 65,
        iconType: 'firewall',
      },
      {
        id: 'node-crane-sw',
        name: 'hirschmann-octopus-ip67',
        role: 'Gantry Crane Waterproof Switch',
        purdueLevel: 'Level 2: Supervisory HMI',
        firewallTech: 'Hirschmann OCTOPUS IP67 Switch',
        firewallType: 'hirschmann_tofino',
        deviceCategory: 'switch',
        ip: '10.100.40.1',
        protocols: ['PROFINET RT', 'M12 Industrial Ethernet'],
        status: 'nominal',
        activeRules: ['IP67 saltwater sealed switch with PROFINET CRC verification'],
        telemetryMetrics: { throughput: '680 Mbps', inspectedPackets: 9401200, blockedOtViolations: 0, latencyUs: 45 },
        hardwareDesc: 'IP67 waterproof die-cast aluminum switch for ship-to-shore gantry cranes.',
        x: 340,
        y: 260,
        iconType: 'switch',
      },
      {
        id: 'node-crane-plc',
        name: 'siemens-scalance-cranes',
        role: 'Crane Hoist Cell Controller',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Siemens SCALANCE S615 PROFINET Router',
        firewallType: 'siemens_scalance',
        deviceCategory: 'firewall',
        ip: '10.100.40.10',
        protocols: ['PROFINET IO', 'Siemens S7comm'],
        status: 'enforcing',
        activeRules: ['Block unauthorized hoist drive velocity override commands'],
        telemetryMetrics: { throughput: '84 Mbps', inspectedPackets: 2109200, blockedOtViolations: 14, latencyUs: 60 },
        hardwareDesc: 'Marine certified DIN-rail industrial security router.',
        x: 680,
        y: 260,
        iconType: 'firewall',
      },
      {
        id: 'node-tugboat-gw',
        name: 'moxa-v2406c-marine',
        role: 'Autonomous Tugboat Bridge Gateway',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Moxa V2406C Marine Certified Computer',
        firewallType: 'moxa_edr',
        deviceCategory: 'router',
        ip: '10.100.40.50',
        protocols: ['CAN bus / J1939', 'NMEA 2000 Over IP'],
        status: 'enforcing',
        activeRules: ['DNV-GL certified isolated CAN bus bridge firewall'],
        telemetryMetrics: { throughput: '32 Mbps', inspectedPackets: 890400, blockedOtViolations: 2, latencyUs: 35 },
        hardwareDesc: 'IEC 60945 maritime computer with isolated serial and dual Gigabit LAN.',
        x: 510,
        y: 430,
        iconType: 'router',
      },
    ],
    links: [
      { id: 'lp1', sourceId: 'node-port-router', targetId: 'node-port-demarc-fw', protocol: 'Harbor Transit', throughput: '4.2 Gbps', isAirGapBoundary: true },
      { id: 'lp2', sourceId: 'node-port-demarc-fw', targetId: 'node-crane-sw', protocol: 'Crane Gantry Bus', throughput: '680 Mbps' },
      { id: 'lp3', sourceId: 'node-crane-sw', targetId: 'node-crane-plc', protocol: 'S7comm Hoist Control', throughput: '84 Mbps' },
      { id: 'lp4', sourceId: 'node-port-demarc-fw', targetId: 'node-tugboat-gw', protocol: 'Autonomous Vessel Link', throughput: '32 Mbps' },
    ],
  },
  {
    id: 'tenant-openstack-telco-ceph',
    msspCodename: 'MSSP-TelcoNFV',
    name: 'Sovereign OpenStack NFV, 5G Telecom Core & Ceph Storage Fabric',
    sector: 'Carrier Telecom 5G SA, Sovereign OpenStack & Ceph All-NVMe',
    description:
      'Proposed multi-tenant sovereign cloud topology uniting 3-node OpenStack HA controllers (MariaDB Galera, RabbitMQ Quorum, Nova/Neutron/Cinder), carrier SIP/Diameter/GTP pre-DPI signaling gateways, OpenBSD PF + OVN Geneve demarcation, SR-IOV/OVS-DPDK compute, and Ceph 19.2 All-NVMe OSD/MDS storage.',
    tier: 'Tier 1 Critical Infrastructure',
    healthScore: 99,
    slaUptime: '99.999%',
    activeIncidentsCount: 0,
    airgapState: 'Connected',
    nodes: [
      {
        id: 'node-os-ha-ctrl',
        name: 'os-ha-ctrl-galera-rmq',
        role: 'OpenStack HA Control Plane (Galera 3/3 · RabbitMQ · Keystone)',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'Pacemaker VIP + MariaDB Galera Quorum + RabbitMQ AMQP + OVN Raft',
        firewallType: 'linux_ebpf',
        deviceCategory: 'router',
        ip: '10.240.0.10',
        protocols: ['MariaDB Galera (4567)', 'AMQP Quorum (5671)', 'Keystone mTLS (5000)'],
        status: 'enforcing',
        activeRules: [
          'Trigger immediate HA quorum alert if Galera cluster size < 2/3 or RabbitMQ partitions',
          'Enforce OVN Northbound ↔ Southbound revision parity across multi-tenant VNIs',
        ],
        telemetryMetrics: { throughput: '14.8 Gbps', inspectedPackets: 184220900, blockedOtViolations: 19, latencyUs: 28 },
        hardwareDesc: '3-node sovereign OpenStack Caracal/Dalmatian controller triad with Zulu NTPsec baseline.',
        x: 300,
        y: 65,
        iconType: 'router',
      },
      {
        id: 'node-telco-signaling',
        name: 'telco-5g-sip-diam-gtp',
        role: 'Carrier 5G SA UPF / IMS Signaling & Pre-DPI Gateway',
        purdueLevel: 'Level 4: Enterprise IT',
        firewallTech: 'BSD DPDK + Zeek NSM + Pre-DPI Congestion Pacing (SIP/Diameter/GTP)',
        firewallType: 'freebsd_ipfw',
        deviceCategory: 'switch',
        ip: '10.240.8.1',
        protocols: ['SIP TLS (5061)', 'Diameter (3868)', 'GTP-C/U (2123/2152)'],
        status: 'enforcing',
        activeRules: [
          'Activate pre-emptive SIP/Diameter signaling pacing at >=76k msg/s before 90% DPI alert',
          'Drop spoofed GTP-U TEID tunnels and unauthenticated Roaming IPX signaling bursts',
        ],
        telemetryMetrics: { throughput: '124.6 Gbps', inspectedPackets: 942110400, blockedOtViolations: 164, latencyUs: 16 },
        hardwareDesc: 'Carrier-grade 5G SA UPF / VoNR signaling edge running SR-IOV 100GbE Mellanox ConnectX-6.',
        x: 710,
        y: 65,
        iconType: 'switch',
      },
      {
        id: 'node-obsd-ovn-demarc',
        name: 'obsd-pf-ovn-evpn-gw01',
        role: 'OpenBSD PF + OVN Geneve / BGP-EVPN Demarcation Firewall',
        purdueLevel: 'Level 3.5: Industrial DMZ',
        firewallTech: 'OpenBSD 7.6 PF + CARP/pfsync + OpenBGPD RPKI + ML-KEM-768',
        firewallType: 'openbsd_pf',
        deviceCategory: 'firewall',
        ip: '10.240.10.1',
        protocols: ['OVN Geneve (6081)', 'BGP-EVPN RPKI', 'WireGuard ML-KEM-768'],
        status: 'enforcing',
        activeRules: [
          'Enforce permissive BSD/MIT/Apache-2.0 zero-copyleft boundary inspection on North-South flows',
          'Strict tenant VNI isolation between 5G Core, Banking SWIFT, and Classified OIV slices',
        ],
        telemetryMetrics: { throughput: '64.2 Gbps', inspectedPackets: 618440200, blockedOtViolations: 312, latencyUs: 44 },
        hardwareDesc: 'Active/standby OpenBSD CARP firewall cluster isolating Telecom NFV and OpenStack tenant overlays.',
        x: 505,
        y: 185,
        iconType: 'firewall',
      },
      {
        id: 'node-os-compute-nfv',
        name: 'os-nova-sriov-dpdk-01',
        role: 'OpenStack Nova Compute & SR-IOV / OVS-DPDK Tenant Plane',
        purdueLevel: 'Level 3: Plant SCADA',
        firewallTech: 'Nova NUMA-Pinned 1G HugePages + OVS-DPDK + Tenant Quota Guard',
        firewallType: 'linux_ebpf',
        deviceCategory: 'firewall',
        ip: '10.240.20.40',
        protocols: ['SR-IOV VF', 'OVS-DPDK Geneve', 'libvirt mTLS'],
        status: 'enforcing',
        activeRules: [
          'Track per-tenant RAM, vCPU, and Ephemeral Disk exhaustion trends (<85% warning threshold)',
          'Pin 5G UPF VNFs to isolated NUMA cores with zero hypervisor noisy-neighbor contention',
        ],
        telemetryMetrics: { throughput: '88.5 Gbps', inspectedPackets: 482010300, blockedOtViolations: 42, latencyUs: 18 },
        hardwareDesc: 'Multi-tenant OpenStack compute hosts serving Telecom 5G NFV and sovereign enterprise workloads.',
        x: 325,
        y: 345,
        iconType: 'firewall',
      },
      {
        id: 'node-ceph-nvme-cluster',
        name: 'ceph-19-squid-nvme-osd',
        role: 'Ceph 19.2 All-NVMe Storage Cluster (OSD · CRUSH · MDS · LUKS2)',
        purdueLevel: 'Level 1: Basic Control (PLC/RTU)',
        firewallTech: 'Ceph BlueStore + CRUSH straw2 + Barbican HSM KMIP + mClock QoS',
        firewallType: 'freebsd_ipfw',
        deviceCategory: 'plc',
        ip: '10.240.99.20',
        protocols: ['Ceph msgr2 v2 (3300)', 'Cinder RBD LUKS2', 'Manila CephFS MDS'],
        status: 'enforcing',
        activeRules: [
          'Continuous OSD I/O wait latency heatmap (<2.5ms SLA) and live PG peering/backfilling throttle',
          'All Cinder RBD volumes encrypted via Barbican FIPS 140-3 HSM custody across 3 rack failure domains',
        ],
        telemetryMetrics: { throughput: '42.4 Gbps', inspectedPackets: 319804100, blockedOtViolations: 9, latencyUs: 31 },
        hardwareDesc: '3-rack All-NVMe Ceph cluster backing OpenStack Cinder, Glance, Manila CephFS, and Telecom CDR RGW.',
        x: 690,
        y: 345,
        iconType: 'plc',
      },
    ],
    links: [
      { id: 'los1', sourceId: 'node-os-ha-ctrl', targetId: 'node-obsd-ovn-demarc', protocol: 'OVN Raft / Keystone mTLS', throughput: '14.8 Gbps', isAirGapBoundary: true },
      { id: 'los2', sourceId: 'node-telco-signaling', targetId: 'node-obsd-ovn-demarc', protocol: 'SIP / Diameter / GTP-U', throughput: '124.6 Gbps', isAirGapBoundary: true },
      { id: 'los3', sourceId: 'node-obsd-ovn-demarc', targetId: 'node-os-compute-nfv', protocol: 'OVN Geneve / SR-IOV EVPN', throughput: '88.5 Gbps' },
      { id: 'los4', sourceId: 'node-os-compute-nfv', targetId: 'node-ceph-nvme-cluster', protocol: 'Ceph msgr2 / RBD LUKS2', throughput: '42.4 Gbps' },
    ],
  },
];

export const computeNodeAnomaly = (
  node: OtDeviceNode,
  tenantId: string,
  latestAnalysis?: IncidentAnalysisResult | null,
  edrSensors: EdrSensor[] = [],
  telemetryEvents: TelemetryEvent[] = [],
  simulatedSurgeNodes: Set<string> = new Set()
): DeviceAnomalyInfo => {
  // 1. Manually triggered surge on this specific node
  if (simulatedSurgeNodes.has(node.id)) {
    return {
      score: 96,
      zScore: 5.12,
      isHighAnomaly: true,
      severity: 'critical',
      indicator: 'Simulated High Anomaly Surge: Aperiodic Modbus Function Code 0x05 / S7comm Memory Tampering',
      baselineProfile: 'Deterministic 500ms cyclic polling (Historical: 0 rogue writes)',
      observedDeviation: 'Burst of 240 forced coil writes in 1.2 seconds targeting safety interlocks',
      killChainPhase: 'Phase 5: Execution & Impair Process Control',
      projectedNextPhase: 'Phase 6: Catastrophic Overpressure Trigger',
      likelihoodOfProgression: 94.2,
      timeWindow: '< 1 min 30 sec',
    };
  }

  // 2. Correlate with latestAnalysis predictiveBehaviorModel
  const model = latestAnalysis?.predictiveBehaviorModel;
  if (model) {
    const anomalyMatch = model.behavioralAnomalies.find(
      a => a.entity === node.ip || a.entity.includes(node.name) || 
           (node.deviceCategory === 'firewall' && a.entity === '198.51.100.187' && node.ip === '198.51.100.1')
    );

    const isPredictedTarget = model.predictedTargetAssets.some(
      asset => asset.toLowerCase().includes(node.name.toLowerCase()) || 
               asset.toLowerCase().includes(node.ip.toLowerCase()) ||
               (node.name.includes('obsd') && asset.includes('gateway-edge-pf01')) ||
               (node.name.includes('fbsd') && asset.includes('db-core-cluster-01')) ||
               (node.name.includes('crude') && asset.includes('crude'))
    );

    if (anomalyMatch) {
      const z = anomalyMatch.zScore;
      const score = Math.min(98, Math.max(72, Math.round(z * 18 + 10)));
      return {
        score,
        zScore: z,
        isHighAnomaly: score >= 65,
        severity: score >= 80 ? 'critical' : 'high',
        indicator: anomalyMatch.indicator,
        baselineProfile: anomalyMatch.baselineProfile,
        observedDeviation: anomalyMatch.observedDeviation,
        killChainPhase: model.currentKillChainPhase,
        projectedNextPhase: model.projectedNextPhase,
        likelihoodOfProgression: model.likelihoodOfProgression,
        timeWindow: model.timeToProgressionWindow,
      };
    }

    if (isPredictedTarget) {
      return {
        score: 78,
        zScore: 3.65,
        isHighAnomaly: true,
        severity: 'high',
        indicator: `Projected Next Target Asset in AI Kill-Chain (${model.projectedNextPhase})`,
        baselineProfile: 'Normal supervisory traffic; zero lateral SMB/RPC traversal',
        observedDeviation: 'Probabilistic trajectory marks asset as primary exfiltration staging point',
        killChainPhase: model.currentKillChainPhase,
        projectedNextPhase: model.projectedNextPhase,
        likelihoodOfProgression: model.likelihoodOfProgression,
        timeWindow: model.timeToProgressionWindow,
      };
    }
  }

  // 3. Correlate with EDR sensors
  if (edrSensors.length > 0) {
    const sensorMatch = edrSensors.find(
      s => s.ip === node.ip || s.hostname.toLowerCase().includes(node.name.toLowerCase())
    );
    if (sensorMatch && sensorMatch.anomalyScore >= 65) {
      return {
        score: sensorMatch.anomalyScore,
        zScore: parseFloat(((sensorMatch.anomalyScore / 20) + 0.3).toFixed(2)),
        isHighAnomaly: true,
        severity: sensorMatch.anomalyScore >= 80 ? 'critical' : 'high',
        indicator: sensorMatch.suspiciousEvents[0]?.details || 'EDR eBPF anomaly threshold exceeded',
        baselineProfile: 'Zero spawned anonymous memory executions',
        observedDeviation: sensorMatch.suspiciousEvents[0]?.process ? `Rogue binary execution: ${sensorMatch.suspiciousEvents[0].process}` : 'High syscall entropy',
        killChainPhase: 'Phase 4: Privilege Escalation & Persistence',
        projectedNextPhase: 'Phase 5: Lateral Movement',
        likelihoodOfProgression: 84.0,
        timeWindow: '< 5 min',
      };
    }
  }

  // 4. Correlate with real-time telemetry events
  if (telemetryEvents.length > 0) {
    const matchedEvt = telemetryEvents.find(
      e => (e.srcIp === node.ip || e.dstIp === node.ip || e.device.toLowerCase().includes(node.name.toLowerCase())) &&
           (e.anomalyDelta && e.anomalyDelta >= 3.0)
    );
    if (matchedEvt) {
      const z = matchedEvt.anomalyDelta || 3.8;
      const score = Math.min(96, Math.round(z * 17 + 15));
      return {
        score,
        zScore: z,
        isHighAnomaly: score >= 65,
        severity: score >= 80 ? 'critical' : 'high',
        indicator: `${matchedEvt.mitreTechnique || matchedEvt.message}`,
        baselineProfile: 'Gaussian cluster centroid variance < 1.0σ',
        observedDeviation: matchedEvt.message,
        killChainPhase: matchedEvt.mitreTactic || 'Initial Access',
        projectedNextPhase: 'Command and Control Beaconing',
        likelihoodOfProgression: 81.5,
        timeWindow: '< 8 min',
      };
    }
  }

  // 5. Default domain-calibrated baselines across all 5 MSSP client tenants
  if (tenantId === 'tenant-energy-scada') {
    if (node.id === 'node-obsd-dmz') {
      return {
        score: 92,
        zScore: 4.82,
        isHighAnomaly: true,
        severity: 'critical',
        indicator: 'TCP SYN Flood & Ephemeral Port Sweep Cascade',
        baselineProfile: '0.2 conn/min (Historical: Never accessed DMZ)',
        observedDeviation: '142 syn/sec with TCP window size spoofing matched in table <bruteforce>',
        killChainPhase: 'Phase 1: Perimeter Recon & Weaponization',
        projectedNextPhase: 'Phase 2: Industrial DMZ Ingress',
        likelihoodOfProgression: 88.4,
        timeWindow: '< 3 minutes 45 seconds',
      };
    }
    if (node.id === 'node-crude-plc') {
      return {
        score: 78,
        zScore: 3.65,
        isHighAnomaly: true,
        severity: 'high',
        indicator: 'S7comm Function Code Deviation (Unauthorized Memory Write)',
        baselineProfile: 'Read-only cyclic polling from SCADA Historian at 10.100.3.50',
        observedDeviation: 'Write request for DB100.DBW4 from unauthorized jump host interface',
        killChainPhase: 'Phase 5: Execution & Impair Process Control',
        projectedNextPhase: 'Phase 6: Safety Instrumented Trip Override',
        likelihoodOfProgression: 82.0,
        timeWindow: '< 7 min',
      };
    }
  } else if (tenantId === 'tenant-aerospace') {
    if (node.id === 'node-avionics-rtos' || node.id === 'node-flight-actuator') {
      return {
        score: 86,
        zScore: 4.10,
        isHighAnomaly: true,
        severity: 'critical',
        indicator: 'ARINC 429 / CAN Bus Identifier Injection Anomaly',
        baselineProfile: 'Strict 10ms frame interval on Flight Guidance Bus 0x140',
        observedDeviation: 'Aperiodic frame flood with forged checksum on Rudder Trim PID',
        killChainPhase: 'Phase 5: Lateral Avionic Bus Manipulation',
        projectedNextPhase: 'Phase 6: Flight Surface Telemetry Desynchronization',
        likelihoodOfProgression: 89.1,
        timeWindow: '< 2 minutes',
      };
    }
  } else if (tenantId === 'tenant-fintech') {
    if (node.id === 'node-swift-engine') {
      return {
        score: 88,
        zScore: 4.25,
        isHighAnomaly: true,
        severity: 'critical',
        indicator: 'SWIFT MT103 Settlement Sequencing Anomaly',
        baselineProfile: 'Batch processing window 02:00-05:00 UTC with dual-operator approval',
        observedDeviation: 'Unscheduled outlier transaction of $14.2M bypassing secondary HSM token',
        killChainPhase: 'Phase 4: Credential Theft & Ledger Injection',
        projectedNextPhase: 'Phase 5: Cross-Border Liquidity Drain',
        likelihoodOfProgression: 91.0,
        timeWindow: '< 4 min',
      };
    }
  } else if (tenantId === 'tenant-biopharma') {
    if (node.id === 'node-bioreactor-plc') {
      return {
        score: 84,
        zScore: 3.92,
        isHighAnomaly: true,
        severity: 'critical',
        indicator: 'OPC UA Critical Temperature Setpoint Tampering',
        baselineProfile: 'Fermentation temperature maintained at 37.0°C ± 0.2°C',
        observedDeviation: 'Rogue setpoint change to 46.5°C sent via unauthorized debug port 4840',
        killChainPhase: 'Phase 5: Batch Contamination & Formula Sabotage',
        projectedNextPhase: 'Phase 6: Sterilization Chamber Purge',
        likelihoodOfProgression: 85.7,
        timeWindow: '< 6 min',
      };
    }
  } else if (tenantId === 'tenant-maritime') {
    if (node.id === 'node-tugboat-gw') {
      return {
        score: 81,
        zScore: 3.75,
        isHighAnomaly: true,
        severity: 'high',
        indicator: 'NMEA 2000 GPS Coordinated Spoofing & Heading Drift',
        baselineProfile: 'Satellite differential lock with HDOP < 1.2',
        observedDeviation: 'Calculated vessel trajectory 14 knots orthogonal to harbor navigational fairway',
        killChainPhase: 'Phase 3: Navigational Sensor Desynchronization',
        projectedNextPhase: 'Phase 4: Remote Propulsion Override',
        likelihoodOfProgression: 79.5,
        timeWindow: '< 5 min',
      };
    }
  }

  // Base nominal return
  const isWarning = node.status === 'warning' || node.telemetryMetrics.blockedOtViolations > 50;
  return {
    score: isWarning ? 54 : 12,
    zScore: isWarning ? 2.1 : 0.4,
    isHighAnomaly: false,
    severity: isWarning ? 'medium' : 'nominal',
    indicator: isWarning ? 'Mild jitter anomaly' : 'Nominal behavioral baseline',
    baselineProfile: 'Standard Gaussian distribution',
    observedDeviation: 'Within ±1.5σ tolerance threshold',
  };
};

interface MultiTenantTopologyGraphProps {
  telemetryEvents?: TelemetryEvent[];
  latestAnalysis?: IncidentAnalysisResult | null;
  edrSensors?: EdrSensor[];
}

export const MultiTenantTopologyGraph: React.FC<MultiTenantTopologyGraphProps> = ({
  telemetryEvents = [],
  latestAnalysis = null,
  edrSensors = [],
}) => {
  // Tenant Selection filter state: specific tenant id or 'all'
  const [selectedTenantFilter, setSelectedTenantFilter] = useState<string>('tenant-it-datacenter');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('node-dc-pqc-gw');
  const [activeMicrosegDomain, setActiveMicrosegDomain] = useState<MicrosegmentationDomain['id']>('DATACENTER');
  const [tenants, setTenants] = useState<TenantContext[]>(MSSP_TENANTS);
  const [actionNotice, setActionNotice] = useState<string | null>(null);
  const [simulatedAttackNodeId, setSimulatedAttackNodeId] = useState<string | null>(null);
  const [simulatedSurgeNodes, setSimulatedSurgeNodes] = useState<Set<string>>(new Set());
  const [viewFilter, setViewFilter] = useState<'all' | 'firewalls' | 'routers_switches' | 'anomalous_only'>('all');
  const [pulseCounter, setPulseCounter] = useState<number>(0);
  
  // Persistent Collapsible Legend Panel State (Defaults to open for instant clarity)
  const [isLegendOpen, setIsLegendOpen] = useState<boolean>(true);

  // Interactive Zoom & Pan State
  const [zoomLevel, setZoomLevel] = useState<number>(1.0);
  const [panOffset, setPanOffset] = useState<{ x: number; y: number }>({ x: 0, y: 0 });

  // Global Connectivity (GCF & ARCOS-1 subsea failover telemetry) toggle
  const [showGlobalConnectivity, setShowGlobalConnectivity] = useState<boolean>(true);
  const [subseaFailoverMode, setSubseaFailoverMode] = useState<SubseaFailoverMode>('DUAL_ACTIVE_NOMINAL');

  // High-FPS Multi-Gigabit Encrypted Tunnel SVG Particle Engine state
  const [tunnelBandwidthProfile, setTunnelBandwidthProfile] = useState<'10g' | '40g' | '100g'>('40g');
  const [isTunnelParticlesRunning, setIsTunnelParticlesRunning] = useState<boolean>(true);
  const [prefersReducedMotion, setPrefersReducedMotion] = useState<boolean>(false);

  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    const mq = window.matchMedia('(prefers-reduced-motion: reduce)');
    const sync = () => setPrefersReducedMotion(mq.matches);
    sync();
    mq.addEventListener?.('change', sync);
    return () => mq.removeEventListener?.('change', sync);
  }, []);

  // Periodic anomaly halo pulse (packet streams run natively at 60-120fps via SVG animateMotion)
  useEffect(() => {
    const timer = setInterval(() => {
      setPulseCounter(p => (p + 1) % 100);
    }, 280);
    return () => clearInterval(timer);
  }, []);

  const tunnelProfileMultiplier =
    tunnelBandwidthProfile === '100g' ? 2.5 : tunnelBandwidthProfile === '40g' ? 1.5 : 1.0;

  const parseThroughputGbps = (label: string): number => {
    const gbpsMatch = label.match(/([\d.]+)\s*gbps/i);
    if (gbpsMatch) return parseFloat(gbpsMatch[1]) || 10;
    const mbpsMatch = label.match(/([\d.]+)\s*mbps/i);
    if (mbpsMatch) return Math.max(0.5, (parseFloat(mbpsMatch[1]) || 500) / 1000);
    return 10;
  };

  const isViewAllTenants = selectedTenantFilter === 'all';
  const currentTenant = tenants.find(t => t.id === selectedTenantFilter) || tenants[0];
  const selectedNode = currentTenant.nodes.find(n => n.id === selectedNodeId) || currentTenant.nodes[0];

  // Correlate live telemetry events with active topology links and directional traffic paths
  const activeTelemetryFlows = useMemo(() => {
    if (!telemetryEvents || telemetryEvents.length === 0) return [];

    const recent = telemetryEvents.slice(0, 8);
    return recent.map((evt, idx) => {
      // Find matching source and destination nodes in the current tenant topology
      let sourceNode = currentTenant.nodes.find(n => n.ip === evt.srcIp || evt.device.toLowerCase().includes(n.name.split('-')[0].toLowerCase()));
      let targetNode = currentTenant.nodes.find(n => n.ip === evt.dstIp);

      if (!sourceNode) {
        sourceNode = currentTenant.nodes[idx % currentTenant.nodes.length];
      }
      if (!targetNode || targetNode.id === sourceNode.id) {
        targetNode = currentTenant.nodes[(idx + 1) % currentTenant.nodes.length];
      }

      return {
        id: `flow-${evt.id}-${idx}`,
        source: sourceNode,
        target: targetNode,
        action: evt.action,
        severity: evt.severity,
        protocol: evt.proto,
        srcIp: evt.srcIp,
        dstIp: evt.dstIp,
        message: evt.message,
      };
    });
  }, [telemetryEvents, currentTenant]);

  // Real-time anomaly computation per node from Predictive Behavioral Model + EDR + Telemetry
  const nodeAnomalyMap = useMemo(() => {
    const map: Record<string, DeviceAnomalyInfo> = {};
    for (const t of tenants) {
      for (const n of t.nodes) {
        map[n.id] = computeNodeAnomaly(
          n,
          t.id,
          latestAnalysis,
          edrSensors,
          telemetryEvents,
          simulatedSurgeNodes
        );
      }
    }
    return map;
  }, [tenants, latestAnalysis, edrSensors, telemetryEvents, simulatedSurgeNodes]);

  // Anomalous devices in currently active tenant
  const currentTenantAnomalies = useMemo(() => {
    return currentTenant.nodes.filter(n => nodeAnomalyMap[n.id]?.isHighAnomaly);
  }, [currentTenant, nodeAnomalyMap]);

  // Total high-anomaly devices across all MSSP tenants
  const totalMsspAnomalies = useMemo(() => {
    let count = 0;
    for (const t of tenants) {
      for (const n of t.nodes) {
        if (nodeAnomalyMap[n.id]?.isHighAnomaly) count++;
      }
    }
    return count;
  }, [tenants, nodeAnomalyMap]);

  const handleToggleAnomalySurge = (nodeId?: string) => {
    const targetId = nodeId || selectedNode.id;
    setSimulatedSurgeNodes(prev => {
      const next = new Set(prev);
      if (next.has(targetId)) {
        next.delete(targetId);
        setActionNotice(`De-escalated predictive anomaly alert on ${selectedNode.name}. Device restored to nominal baseline.`);
      } else {
        next.add(targetId);
        setActionNotice(`HIGH ANOMALY SURGE INJECTED: Pulsing red halo and warning badge active on ${selectedNode.name} (Z-Score: +5.12σ).`);
      }
      setTimeout(() => setActionNotice(null), 4000);
      return next;
    });
  };

  const handleFocusAnomalousNode = () => {
    const target = currentTenant.nodes.find(n => nodeAnomalyMap[n.id]?.isHighAnomaly);
    if (target) {
      setSelectedNodeId(target.id);
      setActionNotice(`Focused on anomalous device: ${target.name} (Anomaly Score: ${nodeAnomalyMap[target.id]?.score}/100 · +${nodeAnomalyMap[target.id]?.zScore}σ).`);
      setTimeout(() => setActionNotice(null), 4000);
    } else {
      const otherTenant = tenants.find(t => t.nodes.some(n => nodeAnomalyMap[n.id]?.isHighAnomaly));
      if (otherTenant) {
        setSelectedTenantFilter(otherTenant.id);
        const otherNode = otherTenant.nodes.find(n => nodeAnomalyMap[n.id]?.isHighAnomaly);
        if (otherNode) {
          setSelectedNodeId(otherNode.id);
          setActionNotice(`Switched to ${otherTenant.name}: Focused on anomalous node ${otherNode.name}.`);
          setTimeout(() => setActionNotice(null), 4000);
        }
      }
    }
  };

  const handleToggleAirgap = (tenantId: string) => {
    setTenants(prev => prev.map(t => {
      if (t.id === tenantId) {
        const nextState = t.airgapState === 'Connected' ? 'Air-Gapped (Quarantined)' : 'Connected';
        setActionNotice(`MSSP Tenant "${t.name}" status changed to ${nextState}. Industrial DMZ boundaries strictly isolated.`);
        setTimeout(() => setActionNotice(null), 4000);
        return { ...t, airgapState: nextState };
      }
      return t;
    }));
  };

  const handleSimulateOtBlock = (nodeId: string) => {
    setSimulatedAttackNodeId(nodeId);
    setTenants(prev => prev.map(t => {
      if (t.id === (isViewAllTenants ? currentTenant.id : selectedTenantFilter)) {
        return {
          ...t,
          nodes: t.nodes.map(n => {
            if (n.id === nodeId) {
              return {
                ...n,
                telemetryMetrics: {
                  ...n.telemetryMetrics,
                  blockedOtViolations: n.telemetryMetrics.blockedOtViolations + 1,
                },
              };
            }
            return n;
          }),
        };
      }
      return t;
    }));
    setActionNotice(`Unauthorized Modbus/DNP3 write dropped by ${selectedNode.name}. Policy enforced.`);
    setTimeout(() => {
      setSimulatedAttackNodeId(null);
      setActionNotice(null);
    }, 3500);
  };

  // Helper: Find coordinates for link source & target
  const getNode = (nodeId: string) => currentTenant.nodes.find(n => n.id === nodeId);

  // Zoom Helpers
  const handleZoomIn = () => setZoomLevel(z => Math.min(1.8, parseFloat((z + 0.15).toFixed(2))));
  const handleZoomOut = () => setZoomLevel(z => Math.max(0.65, parseFloat((z - 0.15).toFixed(2))));
  const handleResetZoom = () => {
    setZoomLevel(1.0);
    setPanOffset({ x: 0, y: 0 });
  };

  // Calculate Global MSSP Summary
  const totalMsspNodes = tenants.reduce((acc, t) => acc + t.nodes.length, 0);
  const totalMsspFirewalls = tenants.reduce((acc, t) => acc + t.nodes.filter(n => n.deviceCategory === 'firewall').length, 0);
  const totalMsspSwitches = tenants.reduce((acc, t) => acc + t.nodes.filter(n => n.deviceCategory === 'switch').length, 0);
  const totalMsspRouters = tenants.reduce((acc, t) => acc + t.nodes.filter(n => n.deviceCategory === 'router').length, 0);

  const selectedDomainSpec = FOUR_DOMAIN_MICROSEGMENTATION.find(d => d.id === activeMicrosegDomain) || FOUR_DOMAIN_MICROSEGMENTATION[1];

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* 4-DOMAIN ZERO-TRUST MICROSEGMENTATION MATRIX (IT, DATACENTERS, INDUSTRIAL DMZ, OT/ICS) */}
      <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 space-y-3.5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div>
            <div className="flex items-center gap-2">
              <Layers className="w-4 h-4 text-cyan-400" />
              <h3 className="text-xs font-bold uppercase tracking-wider text-slate-100">
                Unified 4-Domain Zero-Trust Microsegmentation Architecture
              </h3>
            </div>
            <p className="text-[11px] text-slate-400 mt-0.5">
              End-to-end East-West isolation covering Enterprise IT, Sovereign Datacenters (Spine-Leaf / Kubernetes / PCI-DSS CDE), Industrial DMZ, and OT/ICS Control Cells.
            </p>
          </div>
          <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
            {FOUR_DOMAIN_MICROSEGMENTATION.map(domain => {
              const isSelected = activeMicrosegDomain === domain.id;
              return (
                <button
                  key={domain.id}
                  type="button"
                  onClick={() => {
                    setActiveMicrosegDomain(domain.id);
                    if (domain.id === 'IT' || domain.id === 'DATACENTER') {
                      setSelectedTenantFilter('tenant-it-datacenter');
                      setSelectedNodeId(domain.id === 'IT' ? 'node-it-identity' : 'node-k8s-cilium');
                    } else if (domain.id === 'IDMZ') {
                      setSelectedTenantFilter('tenant-energy-scada');
                      setSelectedNodeId('node-obsd-dmz');
                    } else {
                      setSelectedTenantFilter('tenant-energy-scada');
                      setSelectedNodeId('node-tofino-01');
                    }
                  }}
                  className={`px-2.5 py-1 rounded border transition-colors ${
                    isSelected
                      ? 'bg-cyan-950/80 border-cyan-700 text-cyan-200 font-bold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {domain.id === 'IT'
                    ? '1. Enterprise IT'
                    : domain.id === 'DATACENTER'
                    ? '2. Datacenters'
                    : domain.id === 'IDMZ'
                    ? '3. IT/OT DMZ'
                    : '4. OT & ICS'}
                </button>
              );
            })}
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 text-xs">
          <div className="lg:col-span-5 space-y-2">
            <div className="text-sm font-bold text-slate-100">{selectedDomainSpec.label}</div>
            <p className="text-[11px] text-slate-300 leading-relaxed">{selectedDomainSpec.scope}</p>
            <div className="pt-1 space-y-1 text-[11px] font-mono">
              <div>
                <span className="text-slate-500">Enforcement Plane: </span>
                <span className="text-cyan-300">{selectedDomainSpec.enforcementPlane}</span>
              </div>
              <div>
                <span className="text-slate-500">PQC Tunneling: </span>
                <span className="text-emerald-400">{selectedDomainSpec.pqcTunneling}</span>
              </div>
            </div>
          </div>

          <div className="lg:col-span-4 space-y-2 border-t lg:border-t-0 lg:border-l border-slate-800 pt-3 lg:pt-0 lg:pl-4">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
              East-West Isolation & Default Policy
            </div>
            <p className="text-[11px] text-slate-200 leading-relaxed">{selectedDomainSpec.eastWestControl}</p>
            <div className="text-[11px] font-mono text-amber-300 bg-slate-900 border border-slate-800 rounded px-2.5 py-1.5">
              Policy: {selectedDomainSpec.defaultPolicy}
            </div>
          </div>

          <div className="lg:col-span-3 space-y-2 border-t lg:border-t-0 lg:border-l border-slate-800 pt-3 lg:pt-0 lg:pl-4">
            <div className="text-[10px] font-mono uppercase tracking-wider text-slate-500">
              Protected Assets & Mandates
            </div>
            <ul className="space-y-1 text-[11px] text-slate-300">
              {selectedDomainSpec.criticalAssets.map(asset => (
                <li key={asset} className="flex items-center gap-1.5">
                  <ShieldCheck className="w-3 h-3 text-emerald-400 shrink-0" />
                  <span>{asset}</span>
                </li>
              ))}
            </ul>
            <div className="pt-1 text-[10px] font-mono text-slate-400">
              {selectedDomainSpec.complianceTags.join(' · ')}
            </div>
          </div>
        </div>
      </div>

      {/* MSSP COMMAND CONSOLE HEADER WITH TENANT FILTER DROPDOWN */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <div className="w-8 h-8 rounded-lg bg-cyan-950 border border-cyan-800/80 flex items-center justify-center text-cyan-400">
              <Building2 className="w-4 h-4" />
            </div>
            <div>
              <div className="flex items-center gap-2">
                <h2 className="text-base font-bold text-slate-100">
                  4-DOMAIN MICROSEGMENTATION & MULTI-TENANT TOPOLOGY GRAPH
                </h2>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                  IT · DATACENTERS · DMZ · OT/ICS
                </span>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Zero-trust East-West microsegmentation across Enterprise IT Campus, Sovereign Datacenters, Industrial DMZ (L3.5), and OT/ICS Field Operations
              </p>
            </div>
          </div>
        </div>

        {/* TOP TENANT FILTER DROPDOWN (Specific Tenant Name vs View All Simultaneously) */}
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 shadow-sm">
            <label htmlFor="tenant-filter-select" className="text-xs font-mono text-slate-400 whitespace-nowrap flex items-center gap-1.5">
              <Filter className="w-3.5 h-3.5 text-cyan-400" />
              <span>Tenant View:</span>
            </label>
            <select
              id="tenant-filter-select"
              value={selectedTenantFilter}
              onChange={(e) => {
                const val = e.target.value;
                setSelectedTenantFilter(val);
                if (val !== 'all') {
                  const t = tenants.find(item => item.id === val);
                  if (t && t.nodes[0]) {
                    setSelectedNodeId(t.nodes[0].id);
                  }
                }
              }}
              className="bg-slate-900 border border-slate-700 hover:border-cyan-500 rounded-md px-2.5 py-1 text-xs font-mono text-cyan-300 font-bold focus:outline-none focus:ring-1 focus:ring-cyan-500 cursor-pointer"
            >
              <option value="all">🌐 View All Tenants Simultaneously (Global MSSP Aggregate)</option>
              {tenants.map(t => (
                <option key={t.id} value={t.id}>
                  {t.msspCodename}: {t.name}
                </option>
              ))}
            </select>
          </div>

          {/* Global Connectivity Toggle (GCF & ARCOS-1 Subsea Routes) */}
          <button
            type="button"
            onClick={() => setShowGlobalConnectivity((prev) => !prev)}
            aria-pressed={showGlobalConnectivity}
            className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors whitespace-nowrap ${
              showGlobalConnectivity
                ? 'bg-cyan-950/80 border-cyan-500 text-cyan-200'
                : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-cyan-700 hover:text-cyan-300'
            }`}
          >
            <Globe className={`w-3.5 h-3.5 shrink-0 ${showGlobalConnectivity ? 'text-cyan-400' : 'text-slate-400'}`} />
            <span>Global Connectivity (GCF / ARCOS-1)</span>
            <span
              className={`px-1.5 py-0.5 rounded text-[10px] font-bold ${
                showGlobalConnectivity
                  ? 'bg-cyan-400 text-slate-950'
                  : 'bg-slate-800 text-slate-400'
              }`}
            >
              {showGlobalConnectivity ? 'ON' : 'OFF'}
            </span>
          </button>

          {/* Real-Time Predictive Anomaly Alert Status Pill */}
          {totalMsspAnomalies > 0 && (
            <div className="flex items-center gap-2 px-3 py-1 bg-red-950/70 border border-red-700/80 rounded-lg text-xs font-mono text-red-200 shadow-sm animate-pulse">
              <span className="w-2 h-2 rounded-full bg-red-500" />
              <span className="font-semibold">{totalMsspAnomalies} High Anomaly Devices Detected</span>
              <button
                type="button"
                onClick={handleFocusAnomalousNode}
                className="ml-1 px-2 py-0.5 bg-red-900/90 hover:bg-red-800 text-red-100 rounded text-[10px] font-bold transition-colors uppercase tracking-wider"
              >
                Focus Node
              </button>
            </div>
          )}

          {/* Quick Tenant Switcher Pills */}
          <div className="hidden xl:flex items-center gap-1">
            <button
              type="button"
              onClick={() => setSelectedTenantFilter('all')}
              className={`px-2.5 py-1 text-xs font-mono rounded-lg transition-colors flex items-center gap-1 ${
                isViewAllTenants
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-800 font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200 bg-slate-950 border border-slate-850'
              }`}
            >
              <Globe className="w-3 h-3 text-cyan-400" />
              <span>All Fabric</span>
            </button>
            {tenants.map(t => {
              const isSelected = selectedTenantFilter === t.id;
              return (
                <button
                  key={t.id}
                  type="button"
                  onClick={() => {
                    setSelectedTenantFilter(t.id);
                    setSelectedNodeId(t.nodes[0]?.id || '');
                  }}
                  className={`px-2 py-1 text-xs font-mono rounded-lg transition-colors whitespace-nowrap ${
                    isSelected
                      ? 'bg-slate-800 text-cyan-300 border border-cyan-500/60 font-bold'
                      : 'text-slate-400 hover:text-slate-200 bg-slate-950 border border-slate-850'
                  }`}
                >
                  {t.msspCodename}
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {actionNotice && (
        <div className="p-2.5 bg-cyan-950/80 border border-cyan-800 rounded-lg text-xs font-mono text-cyan-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {showGlobalConnectivity && (
        <GlobalConnectivitySubseaPanel
          failoverMode={subseaFailoverMode}
          onChangeFailoverMode={setSubseaFailoverMode}
        />
      )}

      {/* MSSP AGGREGATE FLEET STRIP */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs font-mono">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
          <span className="text-[10px] text-slate-500 block">Current MSSP Scope</span>
          <span className="text-cyan-400 font-bold text-xs truncate block mt-0.5">
            {isViewAllTenants ? '🌐 All 5 Managed Enclaves' : `${currentTenant.msspCodename} · ${currentTenant.name.split(' ')[0]}`}
          </span>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
          <span className="text-[10px] text-slate-500 block">Global SLA Commitment</span>
          <span className="text-emerald-400 font-bold text-xs block mt-0.5">99.998% Uptime</span>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
          <span className="text-[10px] text-slate-500 block">Fleet Health Index</span>
          <span className="text-slate-200 font-bold text-xs block mt-0.5 tabular-nums">
            {isViewAllTenants 
              ? `${Math.round(tenants.reduce((a, t) => a + t.healthScore, 0) / tenants.length)} / 100 Avg` 
              : `${currentTenant.healthScore} / 100`}
          </span>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
          <span className="text-[10px] text-slate-500 block">Total Managed Firewalls</span>
          <span className="text-cyan-300 font-bold text-xs block mt-0.5 tabular-nums">
            {totalMsspFirewalls} Appliances Online
          </span>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
          <span className="text-[10px] text-slate-500 block">Core Switches & Routers</span>
          <span className="text-purple-300 font-bold text-xs block mt-0.5 tabular-nums">
            {totalMsspSwitches + totalMsspRouters} Managed Routing Elements
          </span>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
          <span className="text-[10px] text-slate-500 block">Air-Gap Quarantine State</span>
          <span className={`font-bold text-xs block mt-0.5 ${
            tenants.some(t => t.airgapState !== 'Connected') ? 'text-amber-400' : 'text-emerald-400'
          }`}>
            {tenants.filter(t => t.airgapState !== 'Connected').length > 0 
              ? `${tenants.filter(t => t.airgapState !== 'Connected').length} Enclave Isolated` 
              : 'All Enclaves Transit'}
          </span>
        </div>
      </div>

      {/* PERSISTENT, COLLAPSIBLE LEGEND PANEL */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden shadow-sm transition-all font-mono">
        {/* Legend Header & Collapse Toggle */}
        <div 
          onClick={() => setIsLegendOpen(!isLegendOpen)}
          className="flex items-center justify-between p-3.5 bg-slate-950 hover:bg-slate-900/60 cursor-pointer select-none transition-colors border-b border-slate-850"
        >
          <div className="flex items-center gap-2">
            <BookOpen className="w-4 h-4 text-cyan-400" />
            <span className="text-xs font-bold text-slate-200">
              TOPOLOGY VISUALIZATION LEGEND & THREAT / TRAFFIC KEY
            </span>
            <span className="text-[10px] text-slate-400 font-normal">
              (Node Icons, Directional Line Colors & Alert Levels)
            </span>
          </div>

          <button
            type="button"
            className="flex items-center gap-1 text-[11px] text-cyan-400 hover:text-cyan-300 font-medium"
            title="Toggle persistent legend display"
          >
            <span>{isLegendOpen ? 'Collapse Legend' : 'Expand Legend'}</span>
            {isLegendOpen ? (
              <ChevronUp className="w-4 h-4" />
            ) : (
              <ChevronDown className="w-4 h-4" />
            )}
          </button>
        </div>

        {/* Collapsible Content Area */}
        {isLegendOpen && (
          <div className="p-4 grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 gap-5 text-xs border-t border-slate-900 bg-slate-950/70">
            {/* Section 1: Node Icons & Category Shapes */}
            <div className="space-y-2.5">
              <span className="text-[11px] font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-1 flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5" />
                <span>Node Icons & Network Roles</span>
              </span>
              <div className="space-y-2 text-[11px]">
                <div className="flex items-start gap-2.5">
                  <div className="w-6 h-6 rounded bg-slate-900 border border-sky-500 flex items-center justify-center text-sky-400 shrink-0">
                    <Shield className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <span className="font-bold text-slate-200 block">Firewall</span>
                    <span className="text-slate-400 text-[10px]">Kernel packet filters, DPI & border DMZ (OpenBSD PF, FortiGate, Tofino, SCALANCE)</span>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <div className="w-6 h-6 rounded bg-slate-900 border border-teal-500 flex items-center justify-center text-teal-400 shrink-0">
                    <Workflow className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <span className="font-bold text-slate-200 block">Router</span>
                    <span className="text-slate-400 text-[10px]">BGP edge carrier routing, MPLS transit & IPsec crypto offload (Cisco ASR, Juniper MX)</span>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <div className="w-6 h-6 rounded bg-slate-900 border border-purple-500 flex items-center justify-center text-purple-400 shrink-0">
                    <Layers className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <span className="font-bold text-slate-200 block">Switch</span>
                    <span className="text-slate-400 text-[10px]">Distribution 10G/100G & rugged DIN rail Ethernet switches (Cisco IE-3300, Arista 7130)</span>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <div className="w-6 h-6 rounded bg-slate-900 border border-amber-500 flex items-center justify-center text-amber-400 shrink-0">
                    <Cpu className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <span className="font-bold text-slate-200 block">Endpoint / PLC / Actuator</span>
                    <span className="text-slate-400 text-[10px]">Field PLCs, RTUs, HMI consoles, and Level 0 physical distillation/pump actuators</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Section 2: Line Colors & Directional Telemetry Flows */}
            <div className="space-y-2.5">
              <span className="text-[11px] font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-1 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5" />
                <span>Line Colors & Traffic Intensity</span>
              </span>
              <div className="space-y-2 text-[11px]">
                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-1 bg-cyan-400 rounded shrink-0 shadow-[0_0_8px_rgba(6,182,212,0.8)]" />
                  <div>
                    <span className="font-bold text-cyan-300">Cyan Stream: </span>
                    <span className="text-slate-400 text-[10px]">Nominal Data Flow · Modbus read (FC01-04), OPC UA, HTTP/S</span>
                  </div>
                </div>

                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-1 bg-emerald-400 rounded shrink-0 shadow-[0_0_8px_rgba(16,185,129,0.8)]" />
                  <div>
                    <span className="font-bold text-emerald-300">Emerald Stream: </span>
                    <span className="text-slate-400 text-[10px]">Verified High-Integrity · Encrypted mTLS, PROFINET IO cyclic data</span>
                  </div>
                </div>

                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-1 bg-red-500 rounded shrink-0 shadow-[0_0_8px_rgba(239,68,68,0.8)]" />
                  <div>
                    <span className="font-bold text-red-400">Red Pulsing: </span>
                    <span className="text-slate-400 text-[10px]">Malicious Intrusion / Blocked Drop · Rogue Modbus write, SYN flood</span>
                  </div>
                </div>

                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-1 bg-amber-400 rounded shrink-0 shadow-[0_0_8px_rgba(245,158,11,0.8)]" />
                  <div>
                    <span className="font-bold text-amber-300">Amber Stream: </span>
                    <span className="text-slate-400 text-[10px]">Elevated Anomaly · High jitter, threshold deviation, rate warning</span>
                  </div>
                </div>

                <div className="flex items-center gap-2.5">
                  <div className="w-8 h-1 border-t-2 border-dashed border-red-500 shrink-0" />
                  <div>
                    <span className="font-bold text-red-400">Dashed Red Line: </span>
                    <span className="text-slate-400 text-[10px]">Air-Gap Isolation Enforced · Physical and logical circuit disconnected</span>
                  </div>
                </div>
              </div>
            </div>

            {/* Section 3: Alert Status Badges & Threat Indicators */}
            <div className="space-y-2.5">
              <span className="text-[11px] font-bold text-cyan-400 uppercase tracking-wider block border-b border-slate-800 pb-1 flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Threat Levels & Node Status</span>
              </span>
              <div className="space-y-1.5 text-[11px]">
                <div className="flex items-center justify-between p-1.5 bg-slate-900 border border-slate-800 rounded">
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-emerald-950 text-emerald-300 border border-emerald-800">
                    NOMINAL
                  </span>
                  <span className="text-slate-400 text-[10px]">Baseline metrics, zero active anomalies</span>
                </div>

                <div className="flex items-center justify-between p-1.5 bg-slate-900 border border-slate-800 rounded">
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                    ENFORCING
                  </span>
                  <span className="text-slate-400 text-[10px]">Active DPI rule filtering & state table tracking</span>
                </div>

                <div className="flex items-center justify-between p-1.5 bg-slate-900 border border-slate-800 rounded">
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-amber-950 text-amber-300 border border-amber-800">
                    ELEVATED ALERT
                  </span>
                  <span className="text-slate-400 text-[10px]">Behavioral deviation score &gt; 3.0σ</span>
                </div>

                <div className="flex items-center justify-between p-1.5 bg-slate-900 border border-slate-800 rounded">
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-red-950 text-red-300 border border-red-800">
                    CRITICAL BLOCK
                  </span>
                  <span className="text-slate-400 text-[10px]">Active attack neutralized / IP quarantined</span>
                </div>

                <div className="flex items-center justify-between p-1.5 bg-slate-900 border border-slate-800 rounded">
                  <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-purple-950 text-purple-300 border border-purple-800">
                    AIR-GAPPED
                  </span>
                  <span className="text-slate-400 text-[10px]">Enclave physically disconnected from WAN</span>
                </div>
              </div>
            </div>

            {/* Section 4: Real-Time Predictive Anomaly Indicators */}
            <div className="space-y-2.5">
              <span className="text-[11px] font-bold text-red-400 uppercase tracking-wider block border-b border-slate-800 pb-1 flex items-center gap-1.5">
                <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
                <span>Predictive Anomaly Visuals</span>
              </span>
              <div className="space-y-2 text-[11px]">
                <div className="flex items-start gap-2.5">
                  <div className="w-6 h-6 rounded bg-red-950/80 border border-red-500 flex items-center justify-center shrink-0 animate-pulse shadow-[0_0_10px_rgba(239,68,68,0.6)]">
                    <span className="w-2.5 h-2.5 rounded-full bg-red-500" />
                  </div>
                  <div>
                    <span className="font-bold text-red-400 block">Pulsing Red Halo</span>
                    <span className="text-slate-400 text-[10px]">High Anomaly Score (≥65) / Z-Score ≥ 3.0σ deviation calculated by Gaussian behavioral model</span>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <div className="px-1.5 py-0.5 rounded-full bg-red-950 border border-red-500 text-[9px] font-bold text-red-200 shrink-0 mt-0.5 flex items-center gap-1">
                    <span className="w-1.5 h-1.5 rounded-full bg-red-400 animate-ping" />
                    <span>⚠️ +4.8σ</span>
                  </div>
                  <div>
                    <span className="font-bold text-slate-200 block">Anomaly Warning Badge</span>
                    <span className="text-slate-400 text-[10px]">Real-time deviation badge pinned near node with composite threat score & sigma offset</span>
                  </div>
                </div>

                <div className="flex items-start gap-2.5">
                  <div className="w-6 h-6 rounded bg-slate-900 border border-amber-500/80 flex items-center justify-center text-amber-400 shrink-0">
                    <Zap className="w-3.5 h-3.5" />
                  </div>
                  <div>
                    <span className="font-bold text-amber-300 block">Predictive Kill-Chain Target</span>
                    <span className="text-slate-400 text-[10px]">Forward asset flagged by AI agent as next exfiltration/lateral traversal hop in progression window</span>
                  </div>
                </div>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* VIEW MODE 1: ALL TENANTS SIMULTANEOUSLY (GLOBAL MSSP FABRIC) */}
      {isViewAllTenants ? (
        <div className="space-y-5">
          {/* Global MSSP Interconnect SVG Matrix */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex items-center justify-between pb-3 border-b border-slate-800 font-mono text-xs">
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-cyan-400" />
                <span className="font-bold text-slate-100 uppercase">
                  SIMULTANEOUS MULTI-TENANT MSSP GLOBAL FABRIC TOPOLOGY
                </span>
              </div>
              <span className="text-slate-400">
                5 Client Enclaves Active · {totalMsspNodes} Managed Nodes · {totalMsspFirewalls} Firewalls
              </span>
            </div>

            {/* High-Level Multi-Tenant Interconnect Canvas */}
            <div className="w-full overflow-x-auto">
              <svg
                width={1000}
                height={240}
                viewBox="0 0 1000 240"
                preserveAspectRatio="xMidYMid meet"
                className="block w-full min-w-[780px] h-auto aspect-[1000/240] select-none font-mono"
              >
                <defs>
                  <filter id="hubGlow" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="3" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>
                  <filter id="msspParticleGlow" x="-60%" y="-60%" width="220%" height="220%">
                    <feGaussianBlur stdDeviation="2.2" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>
                  <linearGradient id="msspPacketCyan" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#06b6d4" stopOpacity="0.1" />
                    <stop offset="65%" stopColor="#22d3ee" stopOpacity="0.95" />
                    <stop offset="100%" stopColor="#ecfeff" stopOpacity="1" />
                  </linearGradient>
                  <linearGradient id="msspPacketRed" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#dc2626" stopOpacity="0.15" />
                    <stop offset="65%" stopColor="#f87171" stopOpacity="0.95" />
                    <stop offset="100%" stopColor="#fef2f2" stopOpacity="1" />
                  </linearGradient>
                </defs>

                {/* Central MSSP Security Operations Core */}
                <circle cx="500" cy="120" r="42" fill="#020617" stroke="#06b6d4" strokeWidth="2.5" filter="url(#hubGlow)" />
                <circle cx="500" cy="120" r="34" fill="#082f49" fillOpacity="0.4" />
                <text x="500" y="117" textAnchor="middle" fill="#38bdf8" fontSize="10" fontWeight="bold">MSSP SOC</text>
                <text x="500" y="130" textAnchor="middle" fill="#94a3b8" fontSize="7.5">CENTRAL HUB</text>

                {/* 5 Tenant Spokes with High-FPS Multi-Gigabit Encrypted Tunnel Particles */}
                {tenants.map((t, i) => {
                  const angle = (i * 2 * Math.PI) / tenants.length - Math.PI / 2;
                  const spokeRadius = 180;
                  const x = 500 + spokeRadius * Math.cos(angle);
                  const y = 120 + spokeRadius * 0.5 * Math.sin(angle);
                  const isAirGapped = t.airgapState !== 'Connected';
                  const tenantAnomalies = t.nodes.filter(n => nodeAnomalyMap[n.id]?.isHighAnomaly);
                  const hasTenantAnomalies = tenantAnomalies.length > 0;
                  const spokePathId = `mssp-spoke-tunnel-${t.id}`;
                  const spokeD = `M 500 120 L ${x.toFixed(1)} ${y.toFixed(1)}`;
                  const baseDur = (hasTenantAnomalies ? 1.15 : 1.75) / tunnelProfileMultiplier;
                  const forwardParticles = tunnelBandwidthProfile === '100g' ? 5 : tunnelBandwidthProfile === '40g' ? 4 : 3;

                  return (
                    <g 
                      key={t.id} 
                      onClick={() => {
                        setSelectedTenantFilter(t.id);
                        if (t.nodes[0]) setSelectedNodeId(t.nodes[0].id);
                      }}
                      className="cursor-pointer"
                    >
                      {/* Encrypted Tunnel Outer Sheath */}
                      {!isAirGapped && (
                        <path
                          d={spokeD}
                          fill="none"
                          stroke={hasTenantAnomalies ? '#ef4444' : '#06b6d4'}
                          strokeWidth="6"
                          strokeOpacity="0.16"
                        />
                      )}

                      {/* Spoke Tunnel Conduit Path */}
                      <path
                        id={spokePathId}
                        d={spokeD}
                        fill="none"
                        stroke={hasTenantAnomalies ? '#ef4444' : isAirGapped ? '#f97316' : '#0e7490'}
                        strokeWidth="2"
                        strokeDasharray={isAirGapped ? '4 4' : undefined}
                        className={
                          isAirGapped
                            ? ''
                            : hasTenantAnomalies
                              ? 'packet-flow-stream-fast'
                              : 'packet-flow-stream'
                        }
                      />

                      {/* High-FPS Native SVG Multi-Gigabit Encrypted Tunnel Particles */}
                      {!isAirGapped && isTunnelParticlesRunning && !prefersReducedMotion && (
                        <g filter="url(#msspParticleGlow)" pointerEvents="none">
                          {Array.from({ length: forwardParticles }).map((_, pIdx) => {
                            const phaseDelay = -((baseDur / forwardParticles) * pIdx);
                            return (
                              <g key={`fwd-${pIdx}`}>
                                <ellipse
                                  rx="7"
                                  ry="2.1"
                                  fill={hasTenantAnomalies ? 'url(#msspPacketRed)' : 'url(#msspPacketCyan)'}
                                />
                                <circle
                                  cx="4.5"
                                  cy="0"
                                  r="1.4"
                                  fill={hasTenantAnomalies ? '#fecaca' : '#ecfeff'}
                                />
                                <animateMotion
                                  dur={`${baseDur.toFixed(2)}s`}
                                  begin={`${phaseDelay.toFixed(2)}s`}
                                  repeatCount="indefinite"
                                  rotate="auto"
                                >
                                  <mpath href={`#${spokePathId}`} />
                                </animateMotion>
                              </g>
                            );
                          })}
                          {/* Full-Duplex Reverse Telemetry / Rekey ACK Micro-Pulses */}
                          {[0, 1].map((ackIdx) => {
                            const revDur = baseDur * 1.25;
                            const revDelay = -((revDur / 2) * ackIdx);
                            return (
                              <circle
                                key={`rev-${ackIdx}`}
                                r="1.9"
                                fill={hasTenantAnomalies ? '#fca5a5' : '#34d399'}
                                opacity="0.85"
                              >
                                <animateMotion
                                  dur={`${revDur.toFixed(2)}s`}
                                  begin={`${revDelay.toFixed(2)}s`}
                                  repeatCount="indefinite"
                                  keyPoints="1;0"
                                  keyTimes="0;1"
                                  calcMode="linear"
                                >
                                  <mpath href={`#${spokePathId}`} />
                                </animateMotion>
                              </circle>
                            );
                          })}
                        </g>
                      )}

                      {/* Pulsing Red Halo for Tenant Enclave with High Anomaly */}
                      {hasTenantAnomalies && (
                        <rect
                          x={x - 72}
                          y={y - 28}
                          width="144"
                          height="56"
                          rx="10"
                          fill="none"
                          stroke="#ef4444"
                          strokeWidth={2 + 0.8 * Math.sin(pulseCounter * 0.35)}
                          strokeDasharray="4 2"
                          filter="url(#glowRed)"
                        />
                      )}

                      {/* Warning Badge above Tenant Spoke Card */}
                      {hasTenantAnomalies && (
                        <g transform={`translate(${x - 55}, ${y - 42})`}>
                          <rect x="0" y="0" width="110" height="18" rx="9" fill="#450a0a" stroke="#ef4444" strokeWidth="1" />
                          <circle cx="9" cy="9" r="3" fill="#ef4444" />
                          <text x="59" y="12" textAnchor="middle" fill="#fee2e2" fontSize="7" fontWeight="bold">
                            ⚠️ {tenantAnomalies.length} HIGH {tenantAnomalies.length > 1 ? 'ANOMALIES' : 'ANOMALY'}
                          </text>
                        </g>
                      )}

                      {/* Tenant Node Card */}
                      <rect
                        x={x - 68}
                        y={y - 24}
                        width="136"
                        height="48"
                        rx="8"
                        fill="#030712"
                        stroke={hasTenantAnomalies ? '#ef4444' : isAirGapped ? '#f97316' : '#1e293b'}
                        strokeWidth={hasTenantAnomalies ? '2' : '1.5'}
                      />
                      <rect
                        x={x - 68}
                        y={y - 24}
                        width="4"
                        height="48"
                        rx="2"
                        fill={hasTenantAnomalies ? '#ef4444' : isAirGapped ? '#f97316' : '#10b981'}
                      />
                      <text x={x - 56} y={y - 8} fill="#f8fafc" fontSize="9" fontWeight="bold">
                        {t.msspCodename}
                      </text>
                      <text x={x - 56} y={y + 6} fill={hasTenantAnomalies ? '#fca5a5' : '#38bdf8'} fontSize="7.5" fontWeight="600">
                        {t.name.split(' ')[0]} {t.name.split(' ')[1]}
                      </text>
                      <text x={x - 56} y={y + 18} fill="#94a3b8" fontSize="7">
                        {t.nodes.length} Devices · {t.slaUptime}
                      </text>
                    </g>
                  );
                })}
              </svg>
            </div>
          </div>

          {/* 5 Tenant Enclave Cards Grid */}
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {tenants.map(t => {
              const fwCount = t.nodes.filter(n => n.deviceCategory === 'firewall').length;
              const swCount = t.nodes.filter(n => n.deviceCategory === 'switch').length;
              const routerCount = t.nodes.filter(n => n.deviceCategory === 'router').length;

              return (
                <div
                  key={t.id}
                  className="bg-slate-950 border border-slate-800 hover:border-slate-700 rounded-xl p-4 flex flex-col justify-between space-y-3 transition-all"
                >
                  <div className="space-y-1.5">
                    <div className="flex items-center justify-between text-xs font-mono">
                      <span className="px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-300 font-bold">
                        {t.msspCodename}
                      </span>
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold ${
                        t.airgapState === 'Connected' ? 'bg-emerald-950 text-emerald-300 border border-emerald-800' : 'bg-red-950 text-red-300 border border-red-800'
                      }`}>
                        {t.airgapState}
                      </span>
                    </div>

                    <h3 className="text-sm font-bold text-slate-100">{t.name}</h3>
                    <p className="text-[11px] text-slate-400 line-clamp-2 leading-relaxed">
                      {t.description}
                    </p>
                  </div>

                  {/* Device Count Strip */}
                  <div className="grid grid-cols-3 gap-2 py-2 border-y border-slate-800/80 text-xs font-mono">
                    <div>
                      <span className="text-[10px] text-slate-500 block">Firewalls</span>
                      <span className="text-cyan-300 font-bold">{fwCount}</span>
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 block">Switches</span>
                      <span className="text-purple-300 font-bold">{swCount}</span>
                    </div>
                    <div>
                      <span className="text-[10px] text-slate-500 block">Routers</span>
                      <span className="text-teal-300 font-bold">{routerCount}</span>
                    </div>
                  </div>

                  {/* Actions */}
                  <div className="flex items-center justify-between pt-1">
                    <span className="text-[11px] font-mono text-slate-400">
                      Health: <strong className="text-emerald-400">{t.healthScore}/100</strong>
                    </span>

                    <button
                      type="button"
                      onClick={() => {
                        setSelectedTenantFilter(t.id);
                        if (t.nodes[0]) setSelectedNodeId(t.nodes[0].id);
                      }}
                      className="px-3 py-1.5 text-xs font-semibold bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 rounded-lg transition-colors flex items-center gap-1"
                    >
                      <span>Drill Down Enclave</span>
                      <ArrowRight className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      ) : (
        /* VIEW MODE 2: SINGLE SPECIFIC TENANT PURDUE MODEL INTERACTIVE TOPOLOGY GRAPH */
        <div className="space-y-5">
          {/* GRAPH CANVAS TOOLBAR: ZOOM, FILTER, SIMULATION & AIRGAP CONTROLS */}
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 bg-slate-950 border border-slate-800 rounded-xl px-4 py-2.5 text-xs font-mono">
            <div className="flex flex-wrap items-center gap-3">
              {/* Zoom and Pan Controls */}
              <div className="flex items-center bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-slate-300">
                <button
                  type="button"
                  onClick={handleZoomOut}
                  className="p-1.5 hover:text-cyan-400 hover:bg-slate-800 rounded transition-colors"
                  title="Zoom Out"
                >
                  <ZoomOut className="w-3.5 h-3.5" />
                </button>
                <span className="px-2 text-[11px] tabular-nums font-bold text-slate-200">
                  {Math.round(zoomLevel * 100)}%
                </span>
                <button
                  type="button"
                  onClick={handleZoomIn}
                  className="p-1.5 hover:text-cyan-400 hover:bg-slate-800 rounded transition-colors"
                  title="Zoom In"
                >
                  <ZoomIn className="w-3.5 h-3.5" />
                </button>
                <button
                  type="button"
                  onClick={handleResetZoom}
                  className="p-1.5 hover:text-cyan-400 hover:bg-slate-800 rounded transition-colors border-l border-slate-800"
                  title="Reset View"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                </button>
              </div>

              {/* Topology Category Filter */}
              <div className="flex items-center bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setViewFilter('all')}
                  className={`px-2.5 py-1 rounded transition-colors ${
                    viewFilter === 'all' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400'
                  }`}
                >
                  All Assets ({currentTenant.nodes.length})
                </button>
                <button
                  type="button"
                  onClick={() => setViewFilter('firewalls')}
                  className={`px-2.5 py-1 rounded transition-colors ${
                    viewFilter === 'firewalls' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400'
                  }`}
                >
                  Firewalls Only
                </button>
                <button
                  type="button"
                  onClick={() => setViewFilter('routers_switches')}
                  className={`px-2.5 py-1 rounded transition-colors ${
                    viewFilter === 'routers_switches' ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800' : 'text-slate-400'
                  }`}
                >
                  Routers & Switches
                </button>
                <button
                  type="button"
                  onClick={() => setViewFilter('anomalous_only')}
                  className={`px-2.5 py-1 rounded transition-colors flex items-center gap-1 ${
                    viewFilter === 'anomalous_only' ? 'bg-red-950 text-red-300 font-bold border border-red-700' : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <AlertTriangle className="w-3 h-3 text-red-400" />
                  <span>Anomalous ({currentTenantAnomalies.length})</span>
                </button>
              </div>
            </div>

            {/* Action Controls */}
            <div className="flex flex-wrap items-center gap-2">
              {/* Multi-Gigabit Encrypted Tunnel SVG Particle Engine Controls */}
              <div className="flex items-center gap-1 p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-[11px] font-mono">
                <span className="px-2 text-slate-400 whitespace-nowrap">Tunnel Flow</span>
                {(['10g', '40g', '100g'] as const).map((tier) => (
                  <button
                    key={tier}
                    type="button"
                    onClick={() => setTunnelBandwidthProfile(tier)}
                    className={`px-2 py-0.5 rounded transition-colors whitespace-nowrap cursor-pointer ${
                      tunnelBandwidthProfile === tier
                        ? 'bg-cyan-500/20 text-cyan-200 font-semibold border border-cyan-500/40'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {tier.toUpperCase()}
                  </button>
                ))}
                <button
                  type="button"
                  onClick={() => setIsTunnelParticlesRunning((v) => !v)}
                  className="px-2 py-0.5 rounded text-slate-300 hover:text-white hover:bg-slate-800 transition-colors whitespace-nowrap cursor-pointer"
                  title="Pause or resume high-FPS SVG tunnel particle streams"
                >
                  {isTunnelParticlesRunning ? 'Pause' : 'Resume'}
                </button>
              </div>

              {currentTenantAnomalies.length > 0 && (
                <button
                  type="button"
                  onClick={handleFocusAnomalousNode}
                  className="px-2.5 py-1 text-[11px] font-semibold bg-red-950/80 hover:bg-red-900 text-red-200 border border-red-700 rounded-lg transition-colors flex items-center gap-1 shadow-sm"
                  title="Focus on the most anomalous node"
                >
                  <AlertTriangle className="w-3.5 h-3.5 text-red-400" />
                  <span>Focus Anomaly</span>
                </button>
              )}

              <button
                type="button"
                onClick={() => handleToggleAnomalySurge(selectedNode.id)}
                className={`px-2.5 py-1 text-[11px] font-semibold rounded-lg transition-colors flex items-center gap-1 border ${
                  simulatedSurgeNodes.has(selectedNode.id)
                    ? 'bg-red-900 text-red-100 border-red-500 shadow-[0_0_10px_rgba(239,68,68,0.5)]'
                    : 'bg-slate-900 hover:bg-slate-800 text-slate-200 border-slate-700'
                }`}
                title="Inject or clear predictive behavioral anomaly surge on selected node"
              >
                <Zap className="w-3.5 h-3.5 text-amber-400" />
                <span>{simulatedSurgeNodes.has(selectedNode.id) ? 'Clear Anomaly Alert' : 'Inject Anomaly Alert'}</span>
              </button>

              <button
                type="button"
                onClick={() => handleSimulateOtBlock(selectedNode.id)}
                className="px-2.5 py-1 text-[11px] font-semibold bg-red-950 hover:bg-red-900 text-red-300 border border-red-800 rounded-lg transition-colors flex items-center gap-1"
              >
                <Flame className="w-3.5 h-3.5 text-red-400" />
                <span>Simulate Rogue Write</span>
              </button>

              <button
                type="button"
                onClick={() => handleToggleAirgap(currentTenant.id)}
                className={`px-3 py-1 text-[11px] font-bold rounded-lg transition-colors flex items-center gap-1.5 whitespace-nowrap ${
                  currentTenant.airgapState === 'Connected'
                    ? 'bg-amber-600 hover:bg-amber-500 text-slate-950'
                    : 'bg-emerald-600 hover:bg-emerald-500 text-slate-950'
                }`}
              >
                <Unplug className="w-3.5 h-3.5" />
                <span>{currentTenant.airgapState === 'Connected' ? 'Engage Air-Gap' : 'Restore Transit'}</span>
              </button>
            </div>
          </div>

          {/* ACTUAL INTERACTIVE SVG TOPOLOGY GRAPH CANVAS WITH HIGH-FPS MULTI-GIGABIT ENCRYPTED TUNNEL PARTICLES */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 overflow-hidden relative shadow-inner">
            {/* Compact Multi-Gigabit Encrypted Tunnel Telemetry Strip */}
            <div className="flex flex-wrap items-center justify-between gap-3 pb-3 mb-3 border-b border-slate-800/80 text-xs font-mono text-slate-400">
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-slate-200 font-semibold">Encrypted Tunnel Mesh</span>
                <span aria-hidden="true">·</span>
                <span className="text-cyan-300 tabular-nums">
                  {(
                    currentTenant.links.reduce((acc, l) => acc + parseThroughputGbps(l.throughput), 0) *
                    tunnelProfileMultiplier
                  ).toFixed(1)}{' '}
                  Gbps Aggregate
                </span>
                <span aria-hidden="true">·</span>
                <span>ML-KEM-1024 + ChaCha20-Poly1305 / IPsec IKEv2</span>
              </div>
              <div className="flex items-center gap-3 text-[11px]">
                <span className="text-cyan-300">Forward Payload Stream</span>
                <span aria-hidden="true">·</span>
                <span className="text-emerald-300">Reverse Rekey / ACK</span>
                <span aria-hidden="true">·</span>
                <span className="text-violet-300">PQC Tunnel Encap</span>
              </div>
            </div>

            {/* Air Gap Demarcation Banner */}
            {currentTenant.airgapState === 'Air-Gapped (Quarantined)' && (
              <div className="absolute top-28 left-1/2 -translate-x-1/2 z-20 px-3 py-1 bg-red-950/90 border border-red-700 text-red-300 text-xs font-mono rounded-full shadow-lg flex items-center gap-2">
                <Lock className="w-3.5 h-3.5 text-red-400" />
                <span>PHYSICAL AIR-GAP ENFORCED: ALL TRANSIT CIRCUITS ISOLATED</span>
              </div>
            )}

            <div className="w-full overflow-x-auto">
              <svg
                width={1020}
                height={520}
                viewBox="0 0 1020 520"
                preserveAspectRatio="xMidYMid meet"
                className="block w-full min-w-[820px] h-auto aspect-[1020/520] select-none font-mono"
                style={{
                  transform: `scale(${zoomLevel}) translate(${panOffset.x}px, ${panOffset.y}px)`,
                  transformOrigin: '50% 50%',
                  transition: 'transform 0.25s ease-out',
                }}
              >
                <defs>
                  {/* Grid background pattern */}
                  <pattern id="msspGrid" width="30" height="30" patternUnits="userSpaceOnUse">
                    <path d="M 30 0 L 0 0 0 30" fill="none" stroke="#1e293b" strokeWidth="0.4" strokeOpacity="0.6" />
                  </pattern>

                  {/* Glowing filters */}
                  <filter id="glowCyan" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="3" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>

                  <filter id="glowRed" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="4" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>

                  <filter id="glowEmerald" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="3" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>

                  <filter id="tunnelParticleGlow" x="-80%" y="-80%" width="260%" height="260%">
                    <feGaussianBlur stdDeviation="2.4" result="blur" />
                    <feMerge>
                      <feMergeNode in="blur" />
                      <feMergeNode in="SourceGraphic" />
                    </feMerge>
                  </filter>

                  {/* Directional Multi-Gigabit Encrypted Tunnel Capsule Gradients */}
                  <linearGradient id="tunnelCometCyan" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#0891b2" stopOpacity="0.08" />
                    <stop offset="55%" stopColor="#22d3ee" stopOpacity="0.92" />
                    <stop offset="100%" stopColor="#f0fdfa" stopOpacity="1" />
                  </linearGradient>
                  <linearGradient id="tunnelCometViolet" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#7c3aed" stopOpacity="0.1" />
                    <stop offset="55%" stopColor="#a78bfa" stopOpacity="0.94" />
                    <stop offset="100%" stopColor="#f5f3ff" stopOpacity="1" />
                  </linearGradient>
                  <linearGradient id="tunnelCometEmerald" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#059669" stopOpacity="0.1" />
                    <stop offset="55%" stopColor="#34d399" stopOpacity="0.94" />
                    <stop offset="100%" stopColor="#ecfdf5" stopOpacity="1" />
                  </linearGradient>
                  <linearGradient id="tunnelCometRed" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stopColor="#b91c1c" stopOpacity="0.15" />
                    <stop offset="55%" stopColor="#f87171" stopOpacity="0.95" />
                    <stop offset="100%" stopColor="#fef2f2" stopOpacity="1" />
                  </linearGradient>

                  {/* Directional Arrowheads for Directional Telemetry Flows */}
                  <marker id="arrowCyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#06b6d4" />
                  </marker>
                  <marker id="arrowRed" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#ef4444" />
                  </marker>
                  <marker id="arrowEmerald" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto">
                    <path d="M 0 1 L 10 5 L 0 9 z" fill="#10b981" />
                  </marker>
                </defs>

                {/* Background Grid */}
                <rect width="1020" height="520" fill="url(#msspGrid)" />

                {/* PURDUE HIERARCHICAL LEVEL BANDS (ZONES) */}
                {/* Level 4: Enterprise WAN */}
                <rect x="15" y="15" width="990" height="85" rx="8" fill="#0f172a" fillOpacity="0.5" stroke="#334155" strokeWidth="0.8" strokeDasharray="4 4" />
                <text x="28" y="35" fill="#64748b" fontSize="11" fontWeight="bold">LEVEL 4: ENTERPRISE IT & CLOUD WAN</text>
                <text x="28" y="50" fill="#475569" fontSize="9">Edge BGP Routers · Enterprise Core Switches · WAN Gateway</text>

                {/* Air-Gap Demarcation Line */}
                <line x1="15" y1="110" x2="1005" y2="110" stroke={currentTenant.airgapState === 'Connected' ? '#f59e0b' : '#ef4444'} strokeWidth={currentTenant.airgapState === 'Connected' ? '1.5' : '3'} strokeDasharray={currentTenant.airgapState === 'Connected' ? '6 4' : 'none'} />
                <text x="800" y="106" fill={currentTenant.airgapState === 'Connected' ? '#f59e0b' : '#ef4444'} fontSize="9" fontWeight="bold">
                  {currentTenant.airgapState === 'Connected' ? 'AIR-GAP DEMARCATION BOUNDARY' : 'AIR-GAP ISOLATED (CIRCUIT OPEN)'}
                </text>

                {/* Level 3.5: Industrial DMZ */}
                <rect x="15" y="120" width="990" height="80" rx="8" fill="#1e1b4b" fillOpacity="0.25" stroke="#4338ca" strokeWidth="0.8" strokeDasharray="4 4" />
                <text x="28" y="140" fill="#818cf8" fontSize="11" fontWeight="bold">LEVEL 3.5: INDUSTRIAL DMZ (IDMZ)</text>
                <text x="28" y="155" fill="#6366f1" fontSize="9">Zero-Trust Jump Hosts · OpenBSD PF Bastion · State Sync</text>

                {/* Level 3: Plant SCADA Control */}
                <rect x="15" y="210" width="990" height="80" rx="8" fill="#064e3b" fillOpacity="0.2" stroke="#047857" strokeWidth="0.8" strokeDasharray="4 4" />
                <text x="28" y="230" fill="#34d399" fontSize="11" fontWeight="bold">LEVEL 3: PLANT OPERATIONS & SCADA HISTORIAN</text>
                <text x="28" y="245" fill="#10b981" fontSize="9">Substation Boundary · FortiGate Rugged NGFW · OPC UA Server</text>

                {/* Level 2: Supervisory HMI */}
                <rect x="15" y="300" width="990" height="85" rx="8" fill="#164e63" fillOpacity="0.2" stroke="#0e7490" strokeWidth="0.8" strokeDasharray="4 4" />
                <text x="28" y="320" fill="#22d3ee" fontSize="11" fontWeight="bold">LEVEL 2: SUPERVISORY CONTROL & HMI CELL</text>
                <text x="28" y="335" fill="#0891b2" fontSize="9">Siemens SCALANCE Cell Router · Moxa EDR Microsegmentation</text>

                {/* Level 1 & 0: Field Control PLC & Physical Process */}
                <rect x="15" y="395" width="990" height="110" rx="8" fill="#451a03" fillOpacity="0.2" stroke="#b45309" strokeWidth="0.8" strokeDasharray="4 4" />
                <text x="28" y="415" fill="#fbbf24" fontSize="11" fontWeight="bold">LEVEL 1 & 0: FIELD PLC, RTU & PHYSICAL ACTUATORS</text>
                <text x="28" y="430" fill="#f59e0b" fontSize="9">Hirschmann Tofino Xenon DPI · Modbus FC 01-04 · Distillation & Turbines</text>

                {/* INTERCONNECTING TOPOLOGY LINKS & HIGH-FPS MULTI-GIGABIT ENCRYPTED TUNNEL STREAMS */}
                {currentTenant.links.map((link, linkIdx) => {
                  const src = getNode(link.sourceId);
                  const dst = getNode(link.targetId);
                  if (!src || !dst) return null;

                  const isAirGapCut = link.isAirGapBoundary && currentTenant.airgapState === 'Air-Gapped (Quarantined)';
                  const isAttackPath = simulatedAttackNodeId && (link.targetId === simulatedAttackNodeId || link.sourceId === simulatedAttackNodeId);

                  // Correlate if there is an active telemetry flow on this link
                  const activeFlow = activeTelemetryFlows.find(f => 
                    (f.source.id === src.id && f.target.id === dst.id) ||
                    (f.source.id === dst.id && f.target.id === src.id)
                  );

                  // Compute curved SVG path
                  const midY = (src.y + dst.y) / 2;
                  const pathD = `M ${src.x} ${src.y} C ${src.x} ${midY}, ${dst.x} ${midY}, ${dst.x} ${dst.y}`;

                  const isBlocked = activeFlow?.action === 'BLOCK' || isAttackPath;
                  const baseGbps = parseThroughputGbps(link.throughput);
                  const scaledGbps = baseGbps * tunnelProfileMultiplier;
                  const isPqcTunnel = link.protocol.toLowerCase().includes('ipsec') || link.protocol.toLowerCase().includes('wg') || link.protocol.toLowerCase().includes('pqc') || linkIdx % 3 === 0;
                  const isMtlsTunnel = link.protocol.toLowerCase().includes('tls') || link.protocol.toLowerCase().includes('opc') || linkIdx % 3 === 2;

                  const linkStrokeColor = isAirGapCut
                    ? '#ef4444'
                    : isBlocked
                      ? '#f87171'
                      : isPqcTunnel
                        ? '#818cf8'
                        : isMtlsTunnel
                          ? '#10b981'
                          : activeFlow
                            ? '#06b6d4'
                            : '#0e7490';

                  const cometFill = isBlocked
                    ? 'url(#tunnelCometRed)'
                    : isPqcTunnel
                      ? 'url(#tunnelCometViolet)'
                      : isMtlsTunnel
                        ? 'url(#tunnelCometEmerald)'
                        : 'url(#tunnelCometCyan)';

                  const tipFill = isBlocked ? '#fecaca' : isPqcTunnel ? '#ede9fe' : isMtlsTunnel ? '#d1fae5' : '#ecfeff';
                  const ackFill = isBlocked ? '#f87171' : isPqcTunnel ? '#38bdf8' : '#34d399';

                  const particleCount = Math.min(
                    6,
                    Math.max(
                      3,
                      Math.round(2 + Math.log2(Math.max(1, scaledGbps)) * 0.65)
                    )
                  );
                  const forwardDur = Math.max(
                    0.78,
                    Math.min(2.35, (2.15 - Math.min(1.1, Math.log10(Math.max(1, scaledGbps)) * 0.52)) / (activeFlow ? 1.2 : 1))
                  );
                  const reverseDur = forwardDur * 1.32;
                  const formattedThroughput =
                    scaledGbps >= 1
                      ? `${scaledGbps >= 100 ? scaledGbps.toFixed(0) : scaledGbps.toFixed(1)} Gbps`
                      : `${Math.round(scaledGbps * 1000)} Mbps`;

                  return (
                    <g key={link.id}>
                      {/* Multi-Gigabit Encrypted Tunnel Outer Fiber Sheath */}
                      {!isAirGapCut && (
                        <path
                          d={pathD}
                          fill="none"
                          stroke={linkStrokeColor}
                          strokeWidth={activeFlow ? '8' : '6'}
                          strokeOpacity="0.16"
                          strokeLinecap="round"
                        />
                      )}

                      {/* Base Encrypted Conduit Path (Reference Geometry for Native SMIL mpath) */}
                      <path
                        id={`path-${link.id}`}
                        d={pathD}
                        fill="none"
                        stroke={linkStrokeColor}
                        strokeWidth={isAirGapCut ? '2' : activeFlow ? '2.6' : '2'}
                        strokeDasharray={isAirGapCut ? '4 6' : 'none'}
                        strokeOpacity={isAirGapCut ? '0.45' : '0.78'}
                        markerEnd={!isAirGapCut ? (isBlocked ? 'url(#arrowRed)' : isMtlsTunnel ? 'url(#arrowEmerald)' : 'url(#arrowCyan)') : undefined}
                      />

                      {/* Subtle Compositor Carrier Wave */}
                      {!isAirGapCut && isTunnelParticlesRunning && !prefersReducedMotion && (
                        <path
                          d={pathD}
                          fill="none"
                          stroke={isBlocked ? '#ef4444' : isPqcTunnel ? '#a78bfa' : '#22d3ee'}
                          strokeWidth="1.4"
                          strokeOpacity="0.45"
                          className={scaledGbps >= 25 || activeFlow ? 'packet-flow-stream-fast' : 'packet-flow-stream'}
                        />
                      )}

                      {/* HIGH-FPS NATIVE SVG PARTICLE ANIMATIONS (60-120 FPS COMPOSITOR MULTI-GIGABIT TUNNEL TRAFFIC) */}
                      {!isAirGapCut && isTunnelParticlesRunning && !prefersReducedMotion && (
                        <g filter="url(#tunnelParticleGlow)" pointerEvents="none">
                          {/* Forward Multi-Gigabit Encrypted Payload Capsules */}
                          {Array.from({ length: particleCount }).map((_, pIdx) => {
                            const beginOffset = -((forwardDur / particleCount) * pIdx);
                            const rx = scaledGbps >= 40 ? 8.5 : scaledGbps >= 10 ? 7 : 5.5;
                            const ry = scaledGbps >= 40 ? 2.4 : 2.0;
                            return (
                              <g key={`pkt-fwd-${pIdx}`}>
                                <ellipse rx={rx} ry={ry} fill={cometFill} />
                                <circle cx={rx * 0.62} cy="0" r={ry * 0.72} fill={tipFill} />
                                <animateMotion
                                  dur={`${forwardDur.toFixed(2)}s`}
                                  begin={`${beginOffset.toFixed(2)}s`}
                                  repeatCount="indefinite"
                                  rotate="auto"
                                >
                                  <mpath href={`#path-${link.id}`} />
                                </animateMotion>
                              </g>
                            );
                          })}

                          {/* Reverse Full-Duplex Encrypted ACK & Session Rekey Micro-Particles */}
                          {[0, 1].map((ackIdx) => {
                            const revBegin = -((reverseDur / 2) * ackIdx + 0.2);
                            return (
                              <g key={`pkt-rev-${ackIdx}`}>
                                <ellipse rx="4.2" ry="1.5" fill={ackFill} opacity="0.88" />
                                <animateMotion
                                  dur={`${reverseDur.toFixed(2)}s`}
                                  begin={`${revBegin.toFixed(2)}s`}
                                  repeatCount="indefinite"
                                  rotate="auto"
                                  keyPoints="1;0"
                                  keyTimes="0;1"
                                  calcMode="linear"
                                >
                                  <mpath href={`#path-${link.id}`} />
                                </animateMotion>
                              </g>
                            );
                          })}
                        </g>
                      )}

                      {/* Directional Flow Tag & Encrypted Throughput Readout */}
                      <g transform={`translate(${(src.x + dst.x) / 2}, ${(src.y + dst.y) / 2})`}>
                        <rect
                          x="-54"
                          y="-9.5"
                          width="108"
                          height="19"
                          rx="4"
                          fill="#020617"
                          fillOpacity="0.92"
                          stroke={isAirGapCut ? '#ef4444' : isBlocked ? '#ef4444' : isPqcTunnel ? '#4f46e5' : '#1e293b'}
                          strokeWidth="0.9"
                        />
                        <text
                          x="0"
                          y="3.5"
                          textAnchor="middle"
                          fill={isAirGapCut ? '#ef4444' : isBlocked ? '#f87171' : isPqcTunnel ? '#c4b5fd' : '#38bdf8'}
                          fontSize="8"
                          fontWeight="bold"
                        >
                          {isAirGapCut ? 'AIR-GAP CUT' : isBlocked ? 'DROPPED ✕' : `${formattedThroughput} · ENC`}
                        </text>
                      </g>
                    </g>
                  );
                })}

                {/* INTERACTIVE TOPOLOGY NODES WITH PROGRAMMATICALLY RENDERED SCALABLE LABELS */}
                {currentTenant.nodes.map((node) => {
                  const isSelected = node.id === selectedNode.id;
                  const isUnderAttack = simulatedAttackNodeId === node.id;
                  const anomalyInfo = nodeAnomalyMap[node.id] || {
                    score: 12,
                    zScore: 0.4,
                    isHighAnomaly: false,
                    severity: 'nominal',
                    indicator: 'Nominal baseline',
                  };
                  const isHighAnomaly = anomalyInfo.isHighAnomaly || isUnderAttack;

                  // Filter check
                  if (viewFilter === 'firewalls' && node.deviceCategory !== 'firewall') return null;
                  if (viewFilter === 'routers_switches' && node.deviceCategory !== 'router' && node.deviceCategory !== 'switch') return null;
                  if (viewFilter === 'anomalous_only' && !isHighAnomaly) return null;

                  const boxWidth = 205;
                  const boxHeight = 64;
                  const x = node.x - boxWidth / 2;
                  const y = node.y - boxHeight / 2;

                  // Alert status computation
                  const alertStatus = isUnderAttack 
                    ? 'CRITICAL BLOCK'
                    : isHighAnomaly
                      ? `ANOMALY ${anomalyInfo.score}`
                      : node.telemetryMetrics.blockedOtViolations > 50
                        ? 'ELEVATED ALERT'
                        : node.status === 'enforcing'
                          ? 'ENFORCING'
                          : 'NOMINAL';

                  const statusBadgeColor = isHighAnomaly
                    ? '#ef4444' 
                    : alertStatus === 'ELEVATED ALERT'
                      ? '#f59e0b'
                      : alertStatus === 'ENFORCING'
                        ? '#06b6d4'
                        : '#10b981';

                  return (
                    <g
                      key={node.id}
                      onClick={() => setSelectedNodeId(node.id)}
                      className="cursor-pointer transition-transform duration-200"
                    >
                      {/* PULSING RED HALO FOR HIGH ANOMALY NODES (From Predictive Behavioral Model) */}
                      {isHighAnomaly && (
                        <g className="pointer-events-none select-none">
                          {/* Outer expanding halo aura */}
                          <rect
                            x={x - 10}
                            y={y - 10}
                            width={boxWidth + 20}
                            height={boxHeight + 20}
                            rx="18"
                            fill="#ef4444"
                            fillOpacity={0.09 + 0.07 * Math.sin(pulseCounter * 0.35)}
                            stroke="#ef4444"
                            strokeWidth={2.2 + 1.2 * Math.sin(pulseCounter * 0.3)}
                            strokeDasharray="6 4"
                            filter="url(#glowRed)"
                          />
                          {/* Inner intense glowing red halo boundary */}
                          <rect
                            x={x - 5}
                            y={y - 5}
                            width={boxWidth + 10}
                            height={boxHeight + 10}
                            rx="14"
                            fill="none"
                            stroke="#f87171"
                            strokeWidth={2.4 + 0.8 * Math.cos(pulseCounter * 0.35)}
                            filter="url(#glowRed)"
                          />
                        </g>
                      )}

                      {/* Halo if selected */}
                      {isSelected && !isHighAnomaly && (
                        <rect
                          x={x - 4}
                          y={y - 4}
                          width={boxWidth + 8}
                          height={boxHeight + 8}
                          rx="14"
                          fill="none"
                          stroke="#22d3ee"
                          strokeWidth="2.5"
                          filter="url(#glowCyan)"
                        />
                      )}

                      {/* Main Node Background Card (High-Contrast Backdrop for Maximum Legibility) */}
                      <rect
                        x={x}
                        y={y}
                        width={boxWidth}
                        height={boxHeight}
                        rx="10"
                        fill={isSelected ? '#090d16' : '#030712'}
                        stroke={
                          isHighAnomaly
                            ? '#ef4444'
                            : isSelected
                              ? '#06b6d4'
                              : node.deviceCategory === 'firewall'
                                ? '#0284c7'
                                : node.deviceCategory === 'router'
                                  ? '#0891b2'
                                  : node.deviceCategory === 'switch'
                                    ? '#8b5cf6'
                                    : '#334155'
                        }
                        strokeWidth={isHighAnomaly || isSelected ? '2' : '1.2'}
                      />

                      {/* Left Device Category Indicator Strip */}
                      <rect
                        x={x}
                        y={y}
                        width="5"
                        height={boxHeight}
                        rx="2"
                        fill={
                          isHighAnomaly
                            ? '#ef4444'
                            : node.deviceCategory === 'firewall'
                              ? '#0284c7'
                              : node.deviceCategory === 'switch'
                                ? '#8b5cf6'
                                : node.deviceCategory === 'router'
                                  ? '#0891b2'
                                  : '#10b981'
                        }
                      />

                      {/* REAL-TIME PREDICTIVE ANOMALY WARNING BADGE PINNED NEAR NODE */}
                      {isHighAnomaly && (
                        <g
                          transform={`translate(${x + boxWidth - 118}, ${y - 12})`}
                          className="filter drop-shadow-md select-none pointer-events-none"
                        >
                          {/* Warning Badge Container Pill */}
                          <rect
                            x="0"
                            y="0"
                            width="120"
                            height="22"
                            rx="11"
                            fill="#450a0a"
                            stroke="#ef4444"
                            strokeWidth="1.4"
                          />
                          {/* Animated Pulsing Beacon Light */}
                          <circle
                            cx="11"
                            cy="11"
                            r={3.8 + 1.2 * Math.sin(pulseCounter * 0.4)}
                            fill="#ef4444"
                          />
                          <circle
                            cx="11"
                            cy="11"
                            r="1.8"
                            fill="#ffffff"
                          />
                          {/* Warning Triangle Icon */}
                          <path
                            d="M 23 15 L 28 6 L 33 15 Z"
                            fill="#f59e0b"
                            stroke="#78350f"
                            strokeWidth="0.6"
                          />
                          <circle cx="28" cy="13" r="0.6" fill="#000" />
                          {/* Anomaly Score and Z-Score text */}
                          <text
                            x="37"
                            y="14"
                            fill="#fee2e2"
                            fontSize="8"
                            fontWeight="bold"
                            letterSpacing="0.2px"
                          >
                            ANOMALY {anomalyInfo.score} <tspan fill="#fca5a5" fontSize="7">+{anomalyInfo.zScore}σ</tspan>
                          </text>
                        </g>
                      )}

                      {/* PROGRAMMATICALLY RENDERED NODE LABELS (Legible at all zoom levels) */}
                      {/* 1. Hostname Label with Pill Background */}
                      <text
                        x={x + 14}
                        y={y + 19}
                        fill="#f8fafc"
                        fontSize="11"
                        fontWeight="bold"
                        letterSpacing="0.2px"
                      >
                        {node.name.length > 20 ? node.name.slice(0, 19) + '..' : node.name}
                      </text>

                      {/* 2. Device Role Label */}
                      <text
                        x={x + 14}
                        y={y + 34}
                        fill={isHighAnomaly ? '#fca5a5' : '#38bdf8'}
                        fontSize="8.5"
                        fontWeight="600"
                      >
                        {node.role.length > 25 ? node.role.slice(0, 24) + '..' : node.role}
                      </text>

                      {/* 3. IP & Hardware Technology */}
                      <text
                        x={x + 14}
                        y={y + 49}
                        fill="#94a3b8"
                        fontSize="8"
                      >
                        {node.ip} · {node.deviceCategory.toUpperCase()}
                      </text>

                      {/* 4. Current Alert Status Badge Pill (High-Contrast) */}
                      <g transform={`translate(${x + boxWidth - 78}, ${y + 8})`}>
                        <rect
                          x="0"
                          y="0"
                          width="70"
                          height="16"
                          rx="3"
                          fill="#020617"
                          stroke={statusBadgeColor}
                          strokeWidth="0.8"
                        />
                        <circle cx="8" cy="8" r="2.5" fill={statusBadgeColor} />
                        <text
                          x="39"
                          y="11"
                          textAnchor="middle"
                          fill={statusBadgeColor}
                          fontSize="7"
                          fontWeight="bold"
                        >
                          {alertStatus}
                        </text>
                      </g>

                      {/* 5. Blocked / Throughput Metric Pill */}
                      <g transform={`translate(${x + boxWidth - 78}, ${y + 36})`}>
                        <rect
                          x="0"
                          y="0"
                          width="70"
                          height="16"
                          rx="3"
                          fill="#0b0f19"
                          stroke="#1e293b"
                          strokeWidth="0.6"
                        />
                        <text
                          x="35"
                          y="11"
                          textAnchor="middle"
                          fill={node.telemetryMetrics.blockedOtViolations > 0 ? '#f87171' : '#34d399'}
                          fontSize="7"
                          fontWeight="bold"
                        >
                          {node.telemetryMetrics.blockedOtViolations > 0 
                            ? `${node.telemetryMetrics.blockedOtViolations} blocked`
                            : node.telemetryMetrics.throughput}
                        </text>
                      </g>
                    </g>
                  );
                })}
              </svg>
            </div>

            {/* Docked Telemetry Correlator Status Bar (Never Overlaps Bottom PLC Nodes) */}
            <div className="mt-3 pt-3 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
              <div className="flex items-center gap-2 text-cyan-400 font-semibold">
                <Activity className="w-3.5 h-3.5" />
                <span>Real-Time Telemetry Stream Correlator</span>
              </div>
              <div className="text-slate-400 tabular-nums">
                {activeTelemetryFlows.length} directional flows active across Purdue L0–L4 fabric
              </div>
            </div>
          </div>

          {/* SELECTED INDUSTRIAL / OT DEVICE DEEP-DIVE INSPECTOR */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-5 space-y-4">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
              <div>
                <div className="flex items-center gap-2">
                  <h3 className="text-sm font-bold text-slate-100">{selectedNode.name}</h3>
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-cyan-950 border border-cyan-800 text-cyan-300">
                    {selectedNode.purdueLevel}
                  </span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-purple-950 border border-purple-800 text-purple-300 uppercase">
                    {selectedNode.deviceCategory}
                  </span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-emerald-950 border border-emerald-800 text-emerald-300">
                    {selectedNode.status.toUpperCase()}
                  </span>
                  {nodeAnomalyMap[selectedNode.id]?.isHighAnomaly && (
                    <span className="text-xs font-mono px-2 py-0.5 rounded bg-red-950 border border-red-700 text-red-300 flex items-center gap-1 font-bold animate-pulse">
                      <span className="w-1.5 h-1.5 rounded-full bg-red-500" />
                      HIGH ANOMALY ({nodeAnomalyMap[selectedNode.id]?.score}/100)
                    </span>
                  )}
                </div>
                <div className="text-xs text-slate-400 font-mono mt-0.5">
                  Role: {selectedNode.role} · Appliance: {selectedNode.firewallTech} · IP: {selectedNode.ip}
                </div>
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => handleToggleAnomalySurge(selectedNode.id)}
                  className={`px-3 py-1.5 text-xs font-semibold rounded-lg transition-colors whitespace-nowrap flex items-center gap-1.5 border ${
                    simulatedSurgeNodes.has(selectedNode.id)
                      ? 'bg-red-900 text-red-100 border-red-500 shadow-[0_0_10px_rgba(239,68,68,0.5)]'
                      : 'bg-slate-900 hover:bg-slate-800 text-slate-200 border-slate-700'
                  }`}
                >
                  <Zap className="w-3.5 h-3.5 text-amber-400" />
                  <span>{simulatedSurgeNodes.has(selectedNode.id) ? 'Clear Anomaly Alert' : 'Trigger Anomaly Alert'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => handleSimulateOtBlock(selectedNode.id)}
                  className="px-3 py-1.5 text-xs font-semibold bg-red-950 hover:bg-red-900 text-red-300 border border-red-800 rounded-lg transition-colors whitespace-nowrap flex items-center gap-1.5"
                >
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>Simulate Blocked OT Write</span>
                </button>
              </div>
            </div>

            {/* PREDICTIVE BEHAVIORAL MODEL ANOMALY DEEP-DIVE BANNER */}
            {nodeAnomalyMap[selectedNode.id]?.isHighAnomaly && (
              <div className="p-4 bg-red-950/70 border border-red-700/80 rounded-xl space-y-3 font-mono text-xs shadow-md">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-2 border-b border-red-800/60">
                  <div className="flex items-center gap-2 text-red-200 font-bold text-sm">
                    <span className="w-2.5 h-2.5 rounded-full bg-red-500 animate-ping" />
                    <AlertTriangle className="w-4 h-4 text-red-400" />
                    <span>PREDICTIVE BEHAVIORAL MODEL ANOMALY DETECTED</span>
                    <span className="px-2 py-0.5 rounded-full bg-red-900 border border-red-600 text-red-100 text-xs font-bold">
                      Score: {nodeAnomalyMap[selectedNode.id]?.score}/100 · +{nodeAnomalyMap[selectedNode.id]?.zScore}σ Deviation
                    </span>
                  </div>
                  <div className="text-[11px] text-amber-300 font-semibold flex items-center gap-1.5">
                    <Activity className="w-3.5 h-3.5" />
                    <span>Progression Probability: <strong>{nodeAnomalyMap[selectedNode.id]?.likelihoodOfProgression}%</strong></span>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
                  <div className="p-2.5 bg-slate-950/80 border border-red-900/50 rounded-lg">
                    <span className="text-slate-500 text-[10px] block uppercase font-bold">Anomaly Indicator</span>
                    <span className="text-red-300 font-semibold text-xs mt-1 block leading-snug">
                      {nodeAnomalyMap[selectedNode.id]?.indicator}
                    </span>
                  </div>
                  <div className="p-2.5 bg-slate-950/80 border border-red-900/50 rounded-lg">
                    <span className="text-slate-500 text-[10px] block uppercase font-bold">Observed Deviation</span>
                    <span className="text-slate-300 text-[11px] mt-1 block leading-snug">
                      {nodeAnomalyMap[selectedNode.id]?.observedDeviation || 'Statistically anomalous drift relative to learned Gaussian clusters.'}
                    </span>
                  </div>
                  <div className="p-2.5 bg-slate-950/80 border border-red-900/50 rounded-lg">
                    <span className="text-slate-500 text-[10px] block uppercase font-bold">Forward Kill-Chain Projection</span>
                    <span className="text-amber-400 font-bold text-xs mt-1 block">
                      {nodeAnomalyMap[selectedNode.id]?.projectedNextPhase} ({nodeAnomalyMap[selectedNode.id]?.timeWindow || '< 3 min window'})
                    </span>
                  </div>
                </div>

                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 border-t border-red-900/40 text-[11px]">
                  <span className="text-slate-400">
                    Pulsing red halo and warning badge active on topology canvas above.
                  </span>
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => handleToggleAnomalySurge(selectedNode.id)}
                      className="px-2.5 py-1 bg-slate-900 hover:bg-slate-800 border border-red-800 text-red-200 rounded font-semibold transition-colors"
                    >
                      {simulatedSurgeNodes.has(selectedNode.id) ? 'Clear Injected Surge' : 'Retrigger Surge'}
                    </button>
                  </div>
                </div>
              </div>
            )}

            {/* Device Metrics & Hardware Spec */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-500 text-[10px] block">Live Throughput</span>
                <span className="text-slate-200 font-bold text-sm mt-0.5 block">{selectedNode.telemetryMetrics.throughput}</span>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-500 text-[10px] block">Inspected Frames</span>
                <span className="text-slate-200 font-bold text-sm mt-0.5 block tabular-nums">
                  {selectedNode.telemetryMetrics.inspectedPackets.toLocaleString()}
                </span>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-500 text-[10px] block">Ingress Latency</span>
                <span className="text-cyan-400 font-bold text-sm mt-0.5 block tabular-nums">
                  {selectedNode.telemetryMetrics.latencyUs} μs
                </span>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded-lg p-3">
                <span className="text-slate-500 text-[10px] block">Blocked Protocol Violations</span>
                <span className="text-red-400 font-bold text-sm mt-0.5 block tabular-nums">
                  {selectedNode.telemetryMetrics.blockedOtViolations} drops
                </span>
              </div>
            </div>

            {/* Industrial Protocols & Active Rules */}
            <div className="grid grid-cols-1 md:grid-cols-12 gap-4 text-xs font-mono pt-1">
              <div className="md:col-span-4 bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-2">
                <span className="text-slate-400 font-bold block text-[11px]">Enforced Protocols:</span>
                <div className="space-y-1">
                  {selectedNode.protocols.map((proto, idx) => (
                    <div key={idx} className="flex items-center gap-1.5 text-slate-300">
                      <span className="w-1.5 h-1.5 rounded-full bg-cyan-400" />
                      <span>{proto}</span>
                    </div>
                  ))}
                </div>
                <div className="pt-2 border-t border-slate-800 text-[10px] text-slate-500">
                  Hardware: {selectedNode.hardwareDesc}
                </div>
              </div>

              <div className="md:col-span-8 bg-slate-900 border border-slate-800 rounded-lg p-3 space-y-2">
                <span className="text-slate-400 font-bold block text-[11px]">Active Access & Firewall Rules:</span>
                <div className="space-y-1.5">
                  {selectedNode.activeRules.map((rule, idx) => (
                    <div key={idx} className="p-2 bg-slate-950 border border-slate-800/80 rounded text-cyan-300/90 text-[11px]">
                      <code>{rule}</code>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
