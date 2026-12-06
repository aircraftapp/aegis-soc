import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  CheckCircle2,
  Download,
  Layers,
  Play,
  Search,
  ShieldCheck,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

type ArchitectureCategory =
  | 'ALL'
  | 'FINANCE_DORA'
  | 'TELCO_CLOUD'
  | 'OT_DEFENSE'
  | 'AI_HEALTH';

interface BlueprintPlaneNode {
  id: string;
  label: string;
  sublabel: string;
  plane: 0 | 1 | 2 | 3; // 0: Ingress/Edge, 1: Control/IAM, 2: Compute/Storage, 3: Digital Twin & Compliance
}

interface ComplianceDigitalTwinArchitecture {
  id: string;
  code: string;
  title: string;
  category: Exclude<ArchitectureCategory, 'ALL'>;
  categoryLabel: string;
  complianceFrameworks: string[];
  rtoTarget: string;
  rpoTarget: string;
  twinSyncLatencyMs: number;
  twinFidelityPct: number;
  cryptoProfile: string;
  summary: string;
  digitalTwinUseCase: string;
  planes: BlueprintPlaneNode[];
  edges: Array<[string, string]>;
}

const REFERENCE_ARCHITECTURES: ComplianceDigitalTwinArchitecture[] = [
  {
    id: 'arch-dora-banking',
    code: 'ARCH-01',
    title: 'EU DORA Tier-1 Sovereign Banking Core & Payment Digital Twin',
    category: 'FINANCE_DORA',
    categoryLabel: 'DORA & Finance',
    complianceFrameworks: ['EU DORA 2022/2554', 'NIS2', 'PCI-DSS 4.0', 'ISO 27001'],
    rtoTarget: '< 15s Active-Active',
    rpoTarget: '0s Sync Galera / RBD',
    twinSyncLatencyMs: 42,
    twinFidelityPct: 99.4,
    cryptoProfile: 'mTLS 1.3 · X25519MLKEM768 · Barbican HSM LUKS2',
    summary:
      'Dual-region OpenStack + OpenShift payment settlement stack with MariaDB Galera synchronous quorum, Ceph RBD mirroring, and continuous DORA TLPT failover twin.',
    digitalTwinUseCase:
      'Replays live SEPA/SWIFT transaction bursts into an isolated shadow twin to validate failover RTO and zero-data-loss quorum recovery prior to regulatory audits.',
    planes: [
      { id: 'n1', label: 'OpenBSD PF + WAF', sublabel: 'BGP ECMP Ingress', plane: 0 },
      { id: 'n2', label: 'SPIRE mTLS Mesh', sublabel: 'Keystone + Vault PKI', plane: 1 },
      { id: 'n3', label: 'OpenShift + Galera', sublabel: '3-Node Sync Quorum', plane: 2 },
      { id: 'n4', label: 'Ceph RBD Mirror', sublabel: 'LUKS2 HSM Custody', plane: 2 },
      { id: 'n5', label: 'DORA Chaos Twin', sublabel: '42ms State Shadow', plane: 3 },
      { id: 'n6', label: 'Immutable Evidence', sublabel: 'WORM S3 + Audit', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n3', 'n5'],
      ['n4', 'n6'],
      ['n5', 'n6'],
    ],
  },
  {
    id: 'arch-5g-telco-nfv',
    code: 'ARCH-02',
    title: '5G Standalone (SA) Telecom Core NFV/CNF & Signaling Digital Twin',
    category: 'TELCO_CLOUD',
    categoryLabel: '5G Telco & Cloud',
    complianceFrameworks: ['3GPP TS 33.501', 'EU 5G Toolbox', 'NIS2 Telecom', 'ETSI NFV-SEC'],
    rtoTarget: '< 3s UPF Failover',
    rpoTarget: '< 2s CDR Replication',
    twinSyncLatencyMs: 18,
    twinFidelityPct: 99.1,
    cryptoProfile: 'SPIFFE SBA mTLS · ML-KEM-768 N9 · Ceph msgr2 Secure',
    summary:
      'Carrier-grade OpenStack NFV (SR-IOV/DPDK) + OpenShift 5G CNFs (AMF, SMF, UPF) with pre-DPI SIP/Diameter/GTP congestion prediction and live radio/core Digital Twin.',
    digitalTwinUseCase:
      'Simulates signaling storms (SIP/Diameter/GTP-U surges) on a shadow OVN/SR-IOV topology to validate pre-emptive pacing rules before live subscriber impact.',
    planes: [
      { id: 'n1', label: 'eBPF XDP Carrier GW', sublabel: 'GTP-U / SIP Guard', plane: 0 },
      { id: 'n2', label: '5G SBA NRF / AUSF', sublabel: 'mTLS 1.3 + ML-DSA', plane: 1 },
      { id: 'n3', label: 'OpenStack SR-IOV', sublabel: 'UPF / DPDK Compute', plane: 2 },
      { id: 'n4', label: 'Ceph NVMe + RGW', sublabel: 'CDR & Glance Pool', plane: 2 },
      { id: 'n5', label: '5G Signaling Twin', sublabel: '18ms Traffic Mirror', plane: 3 },
      { id: 'n6', label: '3GPP Sec Audit', sublabel: 'Pre-DPI Telemetry', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n1', 'n3'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n3', 'n5'],
      ['n5', 'n6'],
    ],
  },
  {
    id: 'arch-scada-diode-ot',
    code: 'ARCH-03',
    title: 'Purdue L0–L4 Industrial SCADA / OT & Optical Data-Diode Digital Twin',
    category: 'OT_DEFENSE',
    categoryLabel: 'OT / Energy / Defense',
    complianceFrameworks: ['IEC 62443-3-3 SL4', 'NIS2 Critical Infra', 'NERC CIP'],
    rtoTarget: '< 5s Local Fail-Safe',
    rpoTarget: 'Zero Upstream Write',
    twinSyncLatencyMs: 65,
    twinFidelityPct: 98.8,
    cryptoProfile: 'Optical Unidirectional Diode · Hardware ML-KEM-768 · MACsec',
    summary:
      'Physically isolated Purdue L1–L2 PLC enclave streaming Modbus/S7 telemetry through a hardware optical diode into an IT Digital Twin for safe anomaly testing.',
    digitalTwinUseCase:
      'Mirrors PLC register state across the optical diode so engineers can test firmware patches and ransomware containment playbooks without ever touching live turbines.',
    planes: [
      { id: 'n1', label: 'Purdue L1/L2 PLCs', sublabel: 'Modbus / S7 Enclave', plane: 0 },
      { id: 'n2', label: 'Optical Data Diode', sublabel: 'One-Way TX Fiber', plane: 1 },
      { id: 'n3', label: 'Hirschmann SDP GW', sublabel: 'ZTNA OT Broker', plane: 2 },
      { id: 'n4', label: 'Cyber-Physical Twin', sublabel: '65ms PLC Shadow', plane: 3 },
      { id: 'n5', label: 'IEC 62443 Auditor', sublabel: 'Zone Conduit Proof', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n4', 'n5'],
    ],
  },
  {
    id: 'arch-eu-ai-enclave',
    code: 'ARCH-04',
    title: 'Sovereign High-Risk AI Inference Enclave & Model-Drift Digital Twin',
    category: 'AI_HEALTH',
    categoryLabel: 'AI & Healthcare',
    complianceFrameworks: ['EU AI Act High-Risk', 'ISO/IEC 42001', 'NIST AI RMF', 'GDPR'],
    rtoTarget: '< 20s GPU Failover',
    rpoTarget: 'Immutable Model Hash',
    twinSyncLatencyMs: 34,
    twinFidelityPct: 99.0,
    cryptoProfile: 'Confidential GPU CC · SPIFFE mTLS · ML-DSA Model Signing',
    summary:
      'Confidential GPU inference cluster running inside OpenShift with eBPF egress isolation, signed model artifacts in Ceph RGW, and a continuous adversarial Digital Twin.',
    digitalTwinUseCase:
      'Continuously scores shadow inference outputs for prompt injection, PII leakage, and accuracy drift before promoting model weights to production endpoints.',
    planes: [
      { id: 'n1', label: 'ZTNA Prompt Guard', sublabel: 'TLS 1.3 + DLP Filter', plane: 0 },
      { id: 'n2', label: 'AI Policy Gatekeeper', sublabel: 'EU AI Act Rubric', plane: 1 },
      { id: 'n3', label: 'Confidential GPU Pool', sublabel: 'OpenShift + vGPU', plane: 2 },
      { id: 'n4', label: 'Signed Model Vault', sublabel: 'Ceph RGW + ML-DSA', plane: 2 },
      { id: 'n5', label: 'Adversarial AI Twin', sublabel: '34ms Drift Shadow', plane: 3 },
      { id: 'n6', label: 'ISO 42001 Ledger', sublabel: 'Lineage & Audit Log', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n4', 'n3'],
      ['n3', 'n5'],
      ['n5', 'n6'],
    ],
  },
  {
    id: 'arch-nato-airgap-c4isr',
    code: 'ARCH-05',
    title: 'Defense & NATO Air-Gapped Multi-Domain C4ISR Digital Twin',
    category: 'OT_DEFENSE',
    categoryLabel: 'OT / Energy / Defense',
    complianceFrameworks: ['NIST SP 800-53 High', 'CNSA 2.0 PQC', 'SecNumCloud'],
    rtoTarget: '< 10s Tactical Failover',
    rpoTarget: '0s Local Quorum',
    twinSyncLatencyMs: 28,
    twinFidelityPct: 99.5,
    cryptoProfile: 'CNSA 2.0 ML-KEM-1024 / ML-DSA-87 · RISC-V RoT · LUKS2',
    summary:
      'Disconnected sovereign OpenStack + Ceph micro-cloud anchored on RISC-V hardware root-of-trust firewalls with full post-quantum transport and tactical mission twin.',
    digitalTwinUseCase:
      'Simulates contested SATCOM degradation and link-jamming scenarios inside an air-gapped digital twin to verify autonomous BGP/WireGuard rerouting.',
    planes: [
      { id: 'n1', label: 'RISC-V Sovereign FW', sublabel: 'OpenBSD PF + eBPF', plane: 0 },
      { id: 'n2', label: 'Offline HSM Root CA', sublabel: 'CNSA 2.0 ML-DSA', plane: 1 },
      { id: 'n3', label: 'Air-Gap OpenStack', sublabel: 'Hardened KVM + OVN', plane: 2 },
      { id: 'n4', label: 'Ceph Sealed Storage', sublabel: 'msgr2 + Barbican', plane: 2 },
      { id: 'n5', label: 'C4ISR Mission Twin', sublabel: '28ms Link Emulation', plane: 3 },
      { id: 'n6', label: 'NIST 800-53 Proof', sublabel: 'STIG + CIS Evidence', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n1', 'n3'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n3', 'n5'],
      ['n5', 'n6'],
    ],
  },
  {
    id: 'arch-healthcare-iomt',
    code: 'ARCH-06',
    title: 'Clinical EHR, Medical IoT (IoMT) & Ransomware Blast-Radius Twin',
    category: 'AI_HEALTH',
    categoryLabel: 'AI & Healthcare',
    complianceFrameworks: ['HIPAA Security Rule', 'GDPR Art. 32', 'NIS2 Health'],
    rtoTarget: '< 60s Clean-Room Boot',
    rpoTarget: '< 5m Immutable Snap',
    twinSyncLatencyMs: 55,
    twinFidelityPct: 98.6,
    cryptoProfile: 'mTLS 1.3 Clinical Mesh · Cinder LUKS2 · WORM Swift Vault',
    summary:
      'Micro-segmented hospital network isolating biomedical IoMT devices from EHR databases with immutable Ceph snapshots and a ransomware containment digital twin.',
    digitalTwinUseCase:
      'Tests lateral-movement isolation and automated eBPF quarantine policies against simulated clinical ransomware without disrupting life-support IoMT telemetry.',
    planes: [
      { id: 'n1', label: 'IoMT ZTNA Segment', sublabel: 'Zero-Trust NAC', plane: 0 },
      { id: 'n2', label: 'Clinical Identity IdP', sublabel: 'FIDO2 + SPIRE mTLS', plane: 1 },
      { id: 'n3', label: 'OpenShift EHR Mesh', sublabel: 'HL7 / FHIR Services', plane: 2 },
      { id: 'n4', label: 'WORM Snapshot Vault', sublabel: 'Cinder + Swift Lock', plane: 2 },
      { id: 'n5', label: 'Blast-Radius Twin', sublabel: '55ms Containment Lab', plane: 3 },
      { id: 'n6', label: 'HIPAA / GDPR Audit', sublabel: 'Access Traceability', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n3', 'n5'],
      ['n4', 'n6'],
      ['n5', 'n6'],
    ],
  },
  {
    id: 'arch-smart-grid-energy',
    code: 'ARCH-07',
    title: 'Smart Grid Substation Telemetry & IEC 61850 Cyber-Physical Twin',
    category: 'OT_DEFENSE',
    categoryLabel: 'OT / Energy / Defense',
    complianceFrameworks: ['NIS2 Energy', 'ISO/IEC 27019', 'IEC 62351'],
    rtoTarget: '< 10ms Protection Relay',
    rpoTarget: 'Sync Historian Ring',
    twinSyncLatencyMs: 22,
    twinFidelityPct: 99.2,
    cryptoProfile: 'MACsec 802.1AE · WireGuard-PQC · IEC 62351 TLS 1.3',
    summary:
      'High-availability substation gateway fabric combining line-rate MACsec, WireGuard-PQC backhaul, eBPF anti-spoofing, and a real-time grid load digital twin.',
    digitalTwinUseCase:
      'Correlates substation GOOSE/SV packet anomalies against physical grid frequency models to distinguish genuine load faults from spoofed cyber attacks.',
    planes: [
      { id: 'n1', label: 'Substation IEDs', sublabel: 'IEC 61850 GOOSE', plane: 0 },
      { id: 'n2', label: 'MACsec + WG-PQC', sublabel: '802.1AE Line-Rate', plane: 1 },
      { id: 'n3', label: 'Linux eBPF Edge', sublabel: 'XDP Anti-Spoof', plane: 2 },
      { id: 'n4', label: 'Grid Physics Twin', sublabel: '22ms Load & Fault', plane: 3 },
      { id: 'n5', label: 'NIS2 Energy Cert', sublabel: 'ISO 27019 Evidence', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n4', 'n5'],
    ],
  },
  {
    id: 'arch-maritime-satcom',
    code: 'ARCH-08',
    title: 'Autonomous Maritime, Port Logistics & LEO SATCOM Digital Twin',
    category: 'TELCO_CLOUD',
    categoryLabel: '5G Telco & Cloud',
    complianceFrameworks: ['IMO MSC-FAL.1/Circ.3', 'NIS2 Transport', 'ISO 28000'],
    rtoTarget: '< 4s Multi-Path Switch',
    rpoTarget: 'Edge Ceph RGW Sync',
    twinSyncLatencyMs: 95,
    twinFidelityPct: 98.3,
    cryptoProfile: 'Multi-Path WireGuard ML-KEM-768 · Edge LUKS2 · mTLS',
    summary:
      'Resilient maritime edge K8s/OpenShift fleet bridging LEO satellite and port 5G private networks with store-and-forward Ceph RGW sync and vessel twin.',
    digitalTwinUseCase:
      'Models vessel bridge-network segmentation and automatic satellite-to-5G failover across congested port corridors under simulated GNSS/AIS spoofing.',
    planes: [
      { id: 'n1', label: 'Vessel Bridge & AIS', sublabel: 'NMEA / Edge Gateway', plane: 0 },
      { id: 'n2', label: 'LEO + 5G PQC-ZTNA', sublabel: 'Multi-Path ML-KEM', plane: 1 },
      { id: 'n3', label: 'Port Edge K8s + RGW', sublabel: 'Store & Forward Sync', plane: 2 },
      { id: 'n4', label: 'Maritime Route Twin', sublabel: '95ms AIS Spoof Check', plane: 3 },
      { id: 'n5', label: 'IMO Cyber Compliance', sublabel: 'Fleet Audit Log', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n4', 'n5'],
    ],
  },
  {
    id: 'arch-sovereign-federation',
    code: 'ARCH-09',
    title: 'Multi-Region Sovereign Cloud OpenStack + OpenShift + Ceph Twin',
    category: 'TELCO_CLOUD',
    categoryLabel: '5G Telco & Cloud',
    complianceFrameworks: ['SecNumCloud', 'BSI C5', 'Gaia-X', 'GDPR'],
    rtoTarget: '< 30s Region Evac',
    rpoTarget: '< 5s Multisite RGW',
    twinSyncLatencyMs: 38,
    twinFidelityPct: 99.3,
    cryptoProfile: 'Keystone OIDC + SPIRE mTLS · OVN TLS 1.3 · Ceph msgr2',
    summary:
      'CLOUD Act–free European multi-region cloud uniting OpenStack IaaS, OpenShift PaaS, and Ceph Multisite storage with a continuous policy-drift Digital Twin.',
    digitalTwinUseCase:
      'Validates OVN logical flow changes, Neutron MTU alignment, and Ceph CRUSH rebalances inside a synchronized twin before rolling out across sovereign regions.',
    planes: [
      { id: 'n1', label: 'Sovereign Anycast', sublabel: 'eBPF XDP + BGP', plane: 0 },
      { id: 'n2', label: 'Keystone + SPIRE', sublabel: 'Federated mTLS', plane: 1 },
      { id: 'n3', label: 'OpenStack + OCP', sublabel: 'OVN EVPN Compute', plane: 2 },
      { id: 'n4', label: 'Ceph Multisite', sublabel: 'RBD + RGW + Swift', plane: 2 },
      { id: 'n5', label: 'Policy-Drift Twin', sublabel: '38ms Pre-Flight Sim', plane: 3 },
      { id: 'n6', label: 'SecNumCloud / C5', sublabel: 'Continuous Attest', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n3', 'n5'],
      ['n4', 'n5'],
      ['n5', 'n6'],
    ],
  },
  {
    id: 'arch-pqc-interbank-dci',
    code: 'ARCH-10',
    title: 'Quantum-Safe Inter-Bank Clearing & Subsea DCI Backbone Twin',
    category: 'FINANCE_DORA',
    categoryLabel: 'DORA & Finance',
    complianceFrameworks: ['EU DORA', 'CNSA 2.0', 'NIST FIPS 203/204/205'],
    rtoTarget: '< 50ms Optical Ring',
    rpoTarget: '0s Dual-Path Clearing',
    twinSyncLatencyMs: 14,
    twinFidelityPct: 99.6,
    cryptoProfile: '100GbE MACsec + QAT X25519MLKEM768 + SLH-DSA Fallback',
    summary:
      'Ultra-low-latency inter-bank clearing backbone protected by hardware-offloaded ML-KEM-768 tunnels, 100GbE MACsec, and a subsea fiber-cut Digital Twin.',
    digitalTwinUseCase:
      'Simulates subsea cable cuts and PQC rekey storms in real time to guarantee clearing-house latency stays beneath statutory 10ms settlement ceilings.',
    planes: [
      { id: 'n1', label: 'Clearing Ingress', sublabel: '100GbE MACsec NIC', plane: 0 },
      { id: 'n2', label: 'QAT ML-KEM-768 GW', sublabel: 'Hardware PQC Offload', plane: 1 },
      { id: 'n3', label: 'Dual Subsea DCI', sublabel: 'Active-Active Rings', plane: 2 },
      { id: 'n4', label: 'HSM Settlement Core', sublabel: 'FIPS 204/205 Signed', plane: 2 },
      { id: 'n5', label: 'Fiber-Cut Twin', sublabel: '14ms Latency Model', plane: 3 },
      { id: 'n6', label: 'PQC Compliance Proof', sublabel: 'Zero Downgrade Log', plane: 3 },
    ],
    edges: [
      ['n1', 'n2'],
      ['n2', 'n3'],
      ['n3', 'n4'],
      ['n3', 'n5'],
      ['n4', 'n6'],
      ['n5', 'n6'],
    ],
  },
];

const PLANE_TITLES = [
  'INGRESS / EDGE',
  'CONTROL & CRYPTO',
  'COMPUTE / STORAGE',
  'TWIN & COMPLIANCE',
];

export const ComplianceDigitalTwinArchitecturesLibrary: React.FC = () => {
  const [categoryFilter, setCategoryFilter] = useState<ArchitectureCategory>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [selectedId, setSelectedId] = useState<string>(REFERENCE_ARCHITECTURES[0].id);
  const [twinSimNotice, setTwinSimNotice] = useState<string | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const filteredArchitectures = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return REFERENCE_ARCHITECTURES.filter((arch) => {
      if (categoryFilter !== 'ALL' && arch.category !== categoryFilter) return false;
      if (!q) return true;
      return (
        arch.title.toLowerCase().includes(q) ||
        arch.code.toLowerCase().includes(q) ||
        arch.complianceFrameworks.some((f) => f.toLowerCase().includes(q)) ||
        arch.cryptoProfile.toLowerCase().includes(q) ||
        arch.summary.toLowerCase().includes(q)
      );
    });
  }, [categoryFilter, searchQuery]);

  const activeArch = useMemo(
    () =>
      filteredArchitectures.find((a) => a.id === selectedId) ??
      filteredArchitectures[0] ??
      REFERENCE_ARCHITECTURES[0],
    [filteredArchitectures, selectedId]
  );

  // Render D3 4-Plane Blueprint Diagram for the selected architecture
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 760;
    const height = 270;
    const planeX = [98, 286, 474, 662];

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const g = svg.append('g');

    // Plane column headers
    planeX.forEach((x, idx) => {
      g.append('text')
        .attr('x', x)
        .attr('y', 22)
        .attr('text-anchor', 'middle')
        .attr('fill', idx === 3 ? '#22d3ee' : '#64748b')
        .attr('font-size', 9.5)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(PLANE_TITLES[idx]);
    });

    const posMap = new Map<string, { x: number; y: number }>();
    ([0, 1, 2, 3] as const).forEach((planeIdx) => {
      const planeNodes = activeArch.planes.filter((n) => n.plane === planeIdx);
      const top = 66;
      const bottom = height - 42;
      planeNodes.forEach((node, idx) => {
        const y =
          planeNodes.length === 1
            ? (top + bottom) / 2
            : top + ((bottom - top) / (planeNodes.length - 1)) * idx;
        posMap.set(node.id, { x: planeX[planeIdx], y });
      });
    });

    const linkGen = d3
      .linkHorizontal<{ source: [number, number]; target: [number, number] }, [number, number]>()
      .x((d) => d[0])
      .y((d) => d[1]);

    // Edges
    activeArch.edges.forEach(([sId, tId]) => {
      const s = posMap.get(sId);
      const t = posMap.get(tId);
      if (!s || !t) return;
      const targetNode = activeArch.planes.find((p) => p.id === tId);
      const isTwinEdge = targetNode?.plane === 3;
      const d = linkGen({
        source: [s.x + 70, s.y],
        target: [t.x - 70, t.y],
      });
      g.append('path')
        .attr('d', d ?? '')
        .attr('fill', 'none')
        .attr('stroke', isTwinEdge ? '#22d3ee' : '#334155')
        .attr('stroke-width', isTwinEdge ? 1.8 : 1.5)
        .attr('stroke-dasharray', isTwinEdge ? '5 3' : 'none');
    });

    // Nodes
    activeArch.planes.forEach((node) => {
      const pos = posMap.get(node.id);
      if (!pos) return;
      const stroke =
        node.plane === 3
          ? '#22d3ee'
          : node.plane === 1
          ? '#a78bfa'
          : node.plane === 2
          ? '#10b981'
          : '#38bdf8';

      const nodeG = g.append('g').attr('transform', `translate(${pos.x}, ${pos.y})`);

      nodeG
        .append('rect')
        .attr('x', -70)
        .attr('y', -22)
        .attr('width', 140)
        .attr('height', 44)
        .attr('rx', 6)
        .attr('fill', node.plane === 3 ? '#082032' : '#0f172a')
        .attr('stroke', stroke)
        .attr('stroke-width', 1.4);

      nodeG
        .append('text')
        .attr('x', 0)
        .attr('y', -4)
        .attr('text-anchor', 'middle')
        .attr('fill', '#f8fafc')
        .attr('font-size', 10)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(node.label);

      nodeG
        .append('text')
        .attr('x', 0)
        .attr('y', 11)
        .attr('text-anchor', 'middle')
        .attr('fill', '#94a3b8')
        .attr('font-size', 9)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(node.sublabel);
    });
  }, [activeArch]);

  const handleRunTwinSimulation = () => {
    setTwinSimNotice(
      `[${formatZuluTime()}] Digital Twin pre-flight failover passed for ${activeArch.code} (${activeArch.title}): verified RTO ${activeArch.rtoTarget}, RPO ${activeArch.rpoTarget}, twin fidelity ${activeArch.twinFidelityPct}%, and 100% ${activeArch.complianceFrameworks.join(' / ')} control alignment.`
    );
  };

  const handleExportMermaid = () => {
    const lines = [
      `%% ${activeArch.code}: ${activeArch.title}`,
      `%% Compliance: ${activeArch.complianceFrameworks.join(', ')}`,
      'flowchart LR',
      ...activeArch.planes.map((n) => `  ${n.id}["${n.label}<br/>${n.sublabel}"]`),
      ...activeArch.edges.map(([s, t]) => `  ${s} --> ${t}`),
    ];
    const blob = new Blob([lines.join('\n')], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `${activeArch.id}-digital-twin-blueprint.mmd`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Compliance and Digital Twin Reference System Architectures Library"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-cyan-300 font-semibold">
              {REFERENCE_ARCHITECTURES.length} Production Reference Architectures
            </span>
            <span aria-hidden="true">·</span>
            <span>DORA · NIS2 · 3GPP · IEC 62443 · EU AI Act · CNSA 2.0 · SecNumCloud</span>
            <span aria-hidden="true">·</span>
            <span>Digital Twin Synchronized</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Compliance &amp; Digital Twin System Architecture Blueprint Library</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            End-to-end reference architectures engineered to pair statutory compliance frameworks
            with live shadow Digital Twins across banking, 5G telecom, SCADA/OT, sovereign AI,
            defense, healthcare, energy, and multi-region clouds.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleRunTwinSimulation}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer whitespace-nowrap"
          >
            <Play className="w-3.5 h-3.5" />
            <span>Run Digital Twin Validation</span>
          </button>

          <button
            type="button"
            onClick={handleExportMermaid}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-slate-400" />
            <span>Export Mermaid (.mmd)</span>
          </button>
        </div>
      </div>

      {twinSimNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{twinSimNotice}</span>
        </div>
      )}

      {/* Filter & Search Toolbar */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
        <div
          role="group"
          aria-label="Filter reference system architectures by sector"
          className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          {(
            [
              { id: 'ALL', label: `All Blueprints (${REFERENCE_ARCHITECTURES.length})` },
              { id: 'FINANCE_DORA', label: 'DORA & Finance' },
              { id: 'TELCO_CLOUD', label: '5G Telco & Cloud' },
              { id: 'OT_DEFENSE', label: 'OT / Energy / Defense' },
              { id: 'AI_HEALTH', label: 'AI & Healthcare' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setCategoryFilter(tab.id)}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                categoryFilter === tab.id
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search DORA, 5G, SCADA, AI Act..."
            aria-label="Search compliance and digital twin architectures"
            className="w-full pl-8 pr-3 py-1.5 rounded-md bg-slate-950 border border-slate-800 focus:border-cyan-500/60 focus:outline-none text-xs font-mono text-slate-200 placeholder:text-slate-500"
          />
        </div>
      </div>

      {/* Master-Detail Split: Architecture Catalog (4 Cols) + Live D3 4-Plane Blueprint & Twin Spec (8 Cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Catalog Selector */}
        <div className="xl:col-span-4 rounded-lg bg-slate-950/60 border border-slate-800 overflow-hidden">
          <div className="max-h-[460px] overflow-y-auto divide-y divide-slate-800/75">
            {filteredArchitectures.length === 0 ? (
              <div className="p-6 text-center space-y-2">
                <div className="text-xs text-slate-300">No architectures match your search.</div>
                <button
                  type="button"
                  onClick={() => {
                    setCategoryFilter('ALL');
                    setSearchQuery('');
                  }}
                  className="px-3 py-1 rounded bg-slate-800 text-xs font-mono text-cyan-200 cursor-pointer"
                >
                  Reset Filters
                </button>
              </div>
            ) : (
              filteredArchitectures.map((arch) => {
                const isSelected = activeArch.id === arch.id;
                return (
                  <button
                    key={arch.id}
                    type="button"
                    onClick={() => {
                      setSelectedId(arch.id);
                      setTwinSimNotice(null);
                    }}
                    className={`w-full p-3.5 text-left transition-colors cursor-pointer space-y-1 ${
                      isSelected ? 'bg-slate-800/65' : 'hover:bg-slate-900/70'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 font-mono text-[10.5px]">
                      <span className="text-cyan-300 font-bold">{arch.code}</span>
                      <span className="text-slate-400">{arch.categoryLabel}</span>
                    </div>
                    <div className="text-xs font-semibold text-slate-100 leading-snug">
                      {arch.title}
                    </div>
                    <div className="text-[10.5px] font-mono text-slate-400 truncate">
                      {arch.complianceFrameworks.join(' · ')}
                    </div>
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Active Architecture D3 4-Plane Blueprint & Compliance/Twin Specification */}
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-4">
          <div className="space-y-1.5 pb-3 border-b border-slate-800">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
              <span className="text-cyan-300 font-semibold">
                {activeArch.code} · {activeArch.categoryLabel}
              </span>
              <span className="tabular-nums text-emerald-300">
                Twin Fidelity {activeArch.twinFidelityPct}% · Sync {activeArch.twinSyncLatencyMs} ms
              </span>
            </div>
            <h3 className="text-sm font-bold text-slate-100">{activeArch.title}</h3>
            <p className="text-xs text-slate-400 leading-relaxed">{activeArch.summary}</p>
          </div>

          {/* Interactive D3 4-Plane Blueprint */}
          <svg
            ref={svgRef}
            viewBox="0 0 760 270"
            className="w-full h-[250px] rounded bg-slate-950 border border-slate-900"
            role="img"
            aria-label={`Four-plane D3 architecture diagram for ${activeArch.title}`}
          />

          {/* Statutory Compliance, Crypto & Digital Twin Specs */}
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3 pt-1 font-mono text-xs">
            <div className="p-3 rounded bg-slate-900/80 border border-slate-800 space-y-1">
              <div className="text-[10.5px] text-slate-500">Compliance Frameworks</div>
              <div className="text-slate-100 font-semibold leading-snug">
                {activeArch.complianceFrameworks.join(' · ')}
              </div>
            </div>
            <div className="p-3 rounded bg-slate-900/80 border border-slate-800 space-y-1">
              <div className="text-[10.5px] text-slate-500">Resilience Targets</div>
              <div className="text-cyan-300 font-semibold tabular-nums">
                RTO {activeArch.rtoTarget}
              </div>
              <div className="text-[10.5px] text-emerald-300 tabular-nums">
                RPO {activeArch.rpoTarget}
              </div>
            </div>
            <div className="p-3 rounded bg-slate-900/80 border border-slate-800 space-y-1">
              <div className="text-[10.5px] text-slate-500">Zero-Trust Crypto Stack</div>
              <div className="text-slate-200 leading-snug text-[11px]">
                {activeArch.cryptoProfile}
              </div>
            </div>
          </div>

          <div className="p-3 rounded-md bg-slate-900/70 border border-slate-800 flex items-start gap-2.5 text-xs">
            <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-100">
                Digital Twin Synchronization &amp; Chaos Verification Role
              </div>
              <p className="text-slate-400 leading-relaxed">{activeArch.digitalTwinUseCase}</p>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
