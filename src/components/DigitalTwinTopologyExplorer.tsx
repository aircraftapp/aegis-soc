import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  Box,
  CheckCircle2,
  Cpu,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
  Thermometer,
  Wrench,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

type TwinLensMode = 'compliance' | 'ebpf' | 'thermal';
type PlaneFilter = 'ALL' | 'CONTROL' | 'COMPUTE' | 'STORAGE_EDGE';

interface TwinNode3D {
  id: string;
  label: string;
  plane: 'CONTROL' | 'COMPUTE' | 'STORAGE_EDGE';
  planeLabel: string;
  role: string;
  // 3D normalized coordinates (-1..1)
  x3d: number;
  y3d: number; // height plane (+0.85 Control, 0 Compute, -0.85 Storage/Edge)
  z3d: number;
  // Hardware status
  cpuPct: number;
  ramPct: number;
  tempC: number;
  powerWatts: number;
  nicGbps: number;
  hardwareState: 'NOMINAL' | 'WARM' | 'DEGRADED';
  // Compliance drift metrics
  cisDoraScorePct: number;
  driftCount: number;
  driftDetail: string | null;
  // Active eBPF program coverage
  ebpfCoveragePct: number;
  activeEbpfPrograms: string[];
  ebpfAvgNs: number;
}

interface TwinLink3D {
  source: string;
  target: string;
  kind: 'control' | 'overlay' | 'storage';
}

const INITIAL_TWIN_NODES: TwinNode3D[] = [
  // Plane +0.85: OpenStack Control & SDN Plane
  {
    id: 'os-keystone-01',
    label: 'keystone-ctrl-01',
    plane: 'CONTROL',
    planeLabel: 'Control Plane',
    role: 'Keystone Identity · SPIRE Root',
    x3d: -0.95,
    y3d: 0.85,
    z3d: -0.45,
    cpuPct: 38,
    ramPct: 54,
    tempC: 44,
    powerWatts: 185,
    nicGbps: 12.4,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 98,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 97,
    activeEbpfPrograms: ['xdp_syn_flood_guard', 'tc_egress_mtls_enforce'],
    ebpfAvgNs: 142,
  },
  {
    id: 'os-nova-01',
    label: 'nova-ctrl-01',
    plane: 'CONTROL',
    planeLabel: 'Control Plane',
    role: 'Nova API · Conductor · Scheduler',
    x3d: 0.0,
    y3d: 0.85,
    z3d: -0.7,
    cpuPct: 49,
    ramPct: 62,
    tempC: 48,
    powerWatts: 210,
    nicGbps: 18.2,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 96,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 95,
    activeEbpfPrograms: ['tc_ingress_ovn_acl', 'tc_egress_spiffe_policy'],
    ebpfAvgNs: 168,
  },
  {
    id: 'os-neutron-ovn',
    label: 'neutron-ovn-01',
    plane: 'CONTROL',
    planeLabel: 'Control Plane',
    role: 'Neutron Server · OVN NB/SB Raft',
    x3d: 0.95,
    y3d: 0.85,
    z3d: -0.35,
    cpuPct: 56,
    ramPct: 67,
    tempC: 51,
    powerWatts: 224,
    nicGbps: 34.8,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 84,
    driftCount: 1,
    driftDetail: 'GENEVE MTU mismatch (1500 vs 1442) on port-smf-sba-01',
    ebpfCoveragePct: 91,
    activeEbpfPrograms: ['xdp_bgp_gtsm_filter', 'tc_ingress_ovn_acl'],
    ebpfAvgNs: 189,
  },
  {
    id: 'os-galera-rmq',
    label: 'galera-rmq-01',
    plane: 'CONTROL',
    planeLabel: 'Control Plane',
    role: 'MariaDB Galera · RabbitMQ Quorum',
    x3d: 0.0,
    y3d: 0.85,
    z3d: 0.65,
    cpuPct: 52,
    ramPct: 71,
    tempC: 49,
    powerWatts: 235,
    nicGbps: 22.1,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 97,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 94,
    activeEbpfPrograms: ['tc_ingress_quorum_pin', 'tc_egress_mtls_enforce'],
    ebpfAvgNs: 155,
  },

  // Plane 0: Compute & NFV Hypervisor Plane
  {
    id: 'cmp-upf-01',
    label: 'cmp-01 (5G UPF)',
    plane: 'COMPUTE',
    planeLabel: 'Compute Hypervisor',
    role: 'KVM SR-IOV · DPDK 5G Data Plane',
    x3d: -1.1,
    y3d: 0.0,
    z3d: 0.25,
    cpuPct: 81,
    ramPct: 79,
    tempC: 68,
    powerWatts: 465,
    nicGbps: 78.4,
    hardwareState: 'WARM',
    cisDoraScorePct: 74,
    driftCount: 2,
    driftDetail: 'CIS 3.2.4 XDP_GENERIC fallback; ephemeral LUKS2 key age >90d',
    ebpfCoveragePct: 78,
    activeEbpfPrograms: ['xdp_gtpu_teid_validator', 'xdp_tenant_anti_spoof (GENERIC)'],
    ebpfAvgNs: 412,
  },
  {
    id: 'cmp-ims-02',
    label: 'cmp-02 (IMS VoNR)',
    plane: 'COMPUTE',
    planeLabel: 'Compute Hypervisor',
    role: 'KVM HugePages · SIP/Diameter NFV',
    x3d: -0.32,
    y3d: 0.0,
    z3d: -0.65,
    cpuPct: 64,
    ramPct: 68,
    tempC: 57,
    powerWatts: 380,
    nicGbps: 44.6,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 95,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 96,
    activeEbpfPrograms: ['xdp_sip_rate_guard', 'tc_ingress_ovn_acl'],
    ebpfAvgNs: 154,
  },
  {
    id: 'cmp-fin-03',
    label: 'cmp-03 (Banking)',
    plane: 'COMPUTE',
    planeLabel: 'Compute Hypervisor',
    role: 'DORA Tier-1 Isolated Compute',
    x3d: 0.42,
    y3d: 0.0,
    z3d: 0.65,
    cpuPct: 72,
    ramPct: 76,
    tempC: 61,
    powerWatts: 412,
    nicGbps: 39.2,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 97,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 98,
    activeEbpfPrograms: ['xdp_syn_flood_guard', 'tc_egress_mtls_enforce', 'lsm_bpf_exec_lock'],
    ebpfAvgNs: 138,
  },
  {
    id: 'cmp-gpu-04',
    label: 'cmp-04 (AI GPU)',
    plane: 'COMPUTE',
    planeLabel: 'Compute Hypervisor',
    role: 'Confidential H100 vGPU Inference',
    x3d: 1.12,
    y3d: 0.0,
    z3d: -0.25,
    cpuPct: 86,
    ramPct: 84,
    tempC: 73,
    powerWatts: 690,
    nicGbps: 62.0,
    hardwareState: 'WARM',
    cisDoraScorePct: 92,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 93,
    activeEbpfPrograms: ['tc_egress_dlp_guard', 'xdp_syn_flood_guard'],
    ebpfAvgNs: 174,
  },

  // Plane -0.85: Ceph Storage & Perimeter eBPF Plane
  {
    id: 'ceph-mon-01',
    label: 'ceph-mon-01',
    plane: 'STORAGE_EDGE',
    planeLabel: 'Ceph & Edge',
    role: 'Ceph MON · MGR · CRUSH Balancer',
    x3d: -0.92,
    y3d: -0.85,
    z3d: -0.4,
    cpuPct: 41,
    ramPct: 58,
    tempC: 46,
    powerWatts: 195,
    nicGbps: 26.5,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 79,
    driftCount: 1,
    driftDetail: 'CIS 3.5.2.1 legacy msgr1 TCP/6789 rule open alongside msgr2',
    ebpfCoveragePct: 84,
    activeEbpfPrograms: ['tc_ingress_msgr2_guard'],
    ebpfAvgNs: 184,
  },
  {
    id: 'ceph-osd-a',
    label: 'ceph-osd-rack-a',
    plane: 'STORAGE_EDGE',
    planeLabel: 'Ceph & Edge',
    role: 'NVMe BlueStore OSDs · LUKS2',
    x3d: 0.0,
    y3d: -0.85,
    z3d: -0.7,
    cpuPct: 62,
    ramPct: 73,
    tempC: 55,
    powerWatts: 340,
    nicGbps: 54.1,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 96,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 95,
    activeEbpfPrograms: ['tc_ingress_msgr2_guard', 'xdp_storage_vlan_pin'],
    ebpfAvgNs: 149,
  },
  {
    id: 'ceph-osd-b',
    label: 'ceph-osd-rack-b',
    plane: 'STORAGE_EDGE',
    planeLabel: 'Ceph & Edge',
    role: 'NVMe OSDs · RBD Mirror & RGW',
    x3d: 0.92,
    y3d: -0.85,
    z3d: 0.35,
    cpuPct: 74,
    ramPct: 77,
    tempC: 63,
    powerWatts: 372,
    nicGbps: 61.8,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 88,
    driftCount: 1,
    driftDetail: 'DORA Art.11 RGW multisite bucket index lag spike',
    ebpfCoveragePct: 92,
    activeEbpfPrograms: ['tc_ingress_msgr2_guard', 'tc_egress_mtls_enforce'],
    ebpfAvgNs: 162,
  },
  {
    id: 'edge-ebpf-fw',
    label: 'edge-ebpf-fw-01',
    plane: 'STORAGE_EDGE',
    planeLabel: 'Ceph & Edge',
    role: 'RISC-V / Linux eBPF XDP Perimeter',
    x3d: -0.25,
    y3d: -0.85,
    z3d: 0.72,
    cpuPct: 47,
    ramPct: 51,
    tempC: 45,
    powerWatts: 160,
    nicGbps: 88.2,
    hardwareState: 'NOMINAL',
    cisDoraScorePct: 99,
    driftCount: 0,
    driftDetail: null,
    ebpfCoveragePct: 100,
    activeEbpfPrograms: ['xdp_syn_flood_guard', 'xdp_mlkem_tunnel_verify', 'tc_egress_mtls_enforce'],
    ebpfAvgNs: 96,
  },
];

const TWIN_LINKS: TwinLink3D[] = [
  // Control plane mesh
  { source: 'os-keystone-01', target: 'os-nova-01', kind: 'control' },
  { source: 'os-nova-01', target: 'os-neutron-ovn', kind: 'control' },
  { source: 'os-nova-01', target: 'os-galera-rmq', kind: 'control' },
  { source: 'os-keystone-01', target: 'os-galera-rmq', kind: 'control' },
  // Control -> Compute
  { source: 'os-nova-01', target: 'cmp-upf-01', kind: 'overlay' },
  { source: 'os-nova-01', target: 'cmp-ims-02', kind: 'overlay' },
  { source: 'os-neutron-ovn', target: 'cmp-fin-03', kind: 'overlay' },
  { source: 'os-neutron-ovn', target: 'cmp-gpu-04', kind: 'overlay' },
  { source: 'os-galera-rmq', target: 'cmp-fin-03', kind: 'control' },
  // Compute -> Storage & Perimeter
  { source: 'cmp-upf-01', target: 'ceph-mon-01', kind: 'storage' },
  { source: 'cmp-ims-02', target: 'ceph-osd-a', kind: 'storage' },
  { source: 'cmp-fin-03', target: 'ceph-osd-b', kind: 'storage' },
  { source: 'cmp-gpu-04', target: 'ceph-osd-b', kind: 'storage' },
  { source: 'cmp-upf-01', target: 'edge-ebpf-fw', kind: 'overlay' },
  { source: 'cmp-fin-03', target: 'edge-ebpf-fw', kind: 'overlay' },
  { source: 'ceph-mon-01', target: 'ceph-osd-a', kind: 'storage' },
  { source: 'ceph-osd-a', target: 'ceph-osd-b', kind: 'storage' },
];

function getNodeLensColor(node: TwinNode3D, lens: TwinLensMode): { top: string; left: string; right: string; stroke: string } {
  if (lens === 'compliance') {
    if (node.driftCount >= 2 || node.cisDoraScorePct < 78) {
      return { top: '#e11d48', left: '#9f1239', right: '#be123c', stroke: '#fda4af' };
    }
    if (node.driftCount > 0 || node.cisDoraScorePct < 90) {
      return { top: '#d97706', left: '#92400e', right: '#b45309', stroke: '#fcd34d' };
    }
    return { top: '#059669', left: '#065f46', right: '#047857', stroke: '#6ee7b7' };
  }
  if (lens === 'ebpf') {
    if (node.ebpfCoveragePct >= 95) {
      return { top: '#0891b2', left: '#155e75', right: '#0e7490', stroke: '#67e8f9' };
    }
    if (node.ebpfCoveragePct >= 85) {
      return { top: '#6366f1', left: '#3730a3', right: '#4338ca', stroke: '#a5b4fc' };
    }
    return { top: '#d97706', left: '#92400e', right: '#b45309', stroke: '#fcd34d' };
  }
  // thermal lens
  if (node.tempC >= 70) {
    return { top: '#e11d48', left: '#9f1239', right: '#be123c', stroke: '#fda4af' };
  }
  if (node.tempC >= 60) {
    return { top: '#d97706', left: '#92400e', right: '#b45309', stroke: '#fcd34d' };
  }
  return { top: '#0284c7', left: '#075985', right: '#0369a1', stroke: '#7dd3fc' };
}

function project3D(
  x: number,
  y: number,
  z: number,
  yaw: number,
  pitch: number,
  width: number,
  height: number
) {
  const cosY = Math.cos(yaw);
  const sinY = Math.sin(yaw);
  const cosP = Math.cos(pitch);
  const sinP = Math.sin(pitch);

  // Rotate around Y (yaw)
  const x1 = x * cosY - z * sinY;
  const z1 = x * sinY + z * cosY;

  // Rotate around X (pitch)
  const y2 = y * cosP - z1 * sinP;
  const z2 = y * sinP + z1 * cosP;

  const cameraDist = 4.2;
  const scale = cameraDist / (cameraDist - z2);

  return {
    sx: width / 2 + x1 * 185 * scale,
    sy: height / 2 - y2 * 130 * scale,
    depth: z2,
    scale,
  };
}

export const DigitalTwinTopologyExplorer: React.FC = () => {
  const [nodes, setNodes] = useState<TwinNode3D[]>(INITIAL_TWIN_NODES);
  const [lens, setLens] = useState<TwinLensMode>('compliance');
  const [planeFilter, setPlaneFilter] = useState<PlaneFilter>('ALL');
  const [yaw, setYaw] = useState<number>(0.52);
  const [pitch, setPitch] = useState<number>(0.36);
  const [autoOrbit, setAutoOrbit] = useState<boolean>(false);
  const [hoveredNodeId, setHoveredNodeId] = useState<string | null>(null);
  const [pinnedNodeId, setPinnedNodeId] = useState<string>('cmp-upf-01');
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  const svgRef = useRef<SVGSVGElement | null>(null);
  const dragRef = useRef<{ active: boolean; lastX: number; lastY: number }>({
    active: false,
    lastX: 0,
    lastY: 0,
  });

  // Optional gentle 3D auto-orbit
  useEffect(() => {
    if (!autoOrbit) return;
    const timer = window.setInterval(() => {
      setYaw((prev) => prev + 0.025);
    }, 60);
    return () => window.clearInterval(timer);
  }, [autoOrbit]);

  // Subtle live hardware telemetry jitter so hovered node shows real-time hardware status
  useEffect(() => {
    const timer = window.setInterval(() => {
      setNodes((prev) =>
        prev.map((n) => {
          const nextCpu = Math.max(18, Math.min(96, Math.round(n.cpuPct + (Math.random() - 0.5) * 3)));
          const nextTemp = Math.max(38, Math.min(82, Math.round(n.tempC + (Math.random() - 0.5) * 2)));
          const nextNic = Number(Math.max(4, n.nicGbps + (Math.random() - 0.5) * 2.4).toFixed(1));
          return {
            ...n,
            cpuPct: nextCpu,
            tempC: nextTemp,
            nicGbps: nextNic,
            hardwareState: nextTemp >= 72 || nextCpu >= 90 ? 'DEGRADED' : nextTemp >= 64 ? 'WARM' : 'NOMINAL',
          };
        })
      );
    }, 3500);
    return () => window.clearInterval(timer);
  }, []);

  const visibleNodes = useMemo(() => {
    if (planeFilter === 'ALL') return nodes;
    return nodes.filter((n) => n.plane === planeFilter);
  }, [nodes, planeFilter]);

  const inspectedNode = useMemo(() => {
    const activeId = hoveredNodeId ?? pinnedNodeId;
    return nodes.find((n) => n.id === activeId) ?? nodes[0];
  }, [nodes, hoveredNodeId, pinnedNodeId]);

  const fleetStats = useMemo(() => {
    const drifted = nodes.filter((n) => n.driftCount > 0).length;
    const avgEbpf = Math.round(nodes.reduce((s, n) => s + n.ebpfCoveragePct, 0) / nodes.length);
    const totalPower = nodes.reduce((s, n) => s + n.powerWatts, 0);
    return { drifted, avgEbpf, totalPower };
  }, [nodes]);

  // Render 3D-projected isometric OpenStack Digital Twin graph with D3.js
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 760;
    const height = 400;
    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const g = svg.append('g');

    // Draw translucent 3D plane wireframes for Control (+0.85), Compute (0.0), and Storage/Edge (-0.85)
    const planeDefs: Array<{ key: TwinNode3D['plane']; y: number; label: string; color: string }> = [
      { key: 'STORAGE_EDGE', y: -0.85, label: 'CEPH STORAGE & eBPF EDGE', color: '#0e7490' },
      { key: 'COMPUTE', y: 0.0, label: 'OPENSTACK COMPUTE & NFV', color: '#4338ca' },
      { key: 'CONTROL', y: 0.85, label: 'OPENSTACK CONTROL PLANE', color: '#0284c7' },
    ];

    planeDefs.forEach((pl) => {
      if (planeFilter !== 'ALL' && planeFilter !== pl.key) return;
      const corners = [
        project3D(-1.35, pl.y, -0.95, yaw, pitch, width, height),
        project3D(1.35, pl.y, -0.95, yaw, pitch, width, height),
        project3D(1.35, pl.y, 0.95, yaw, pitch, width, height),
        project3D(-1.35, pl.y, 0.95, yaw, pitch, width, height),
      ];
      const polyPath = corners.map((c, i) => `${i === 0 ? 'M' : 'L'}${c.sx},${c.sy}`).join(' ') + ' Z';
      g.append('path')
        .attr('d', polyPath)
        .attr('fill', pl.color)
        .attr('fill-opacity', 0.06)
        .attr('stroke', pl.color)
        .attr('stroke-opacity', 0.28)
        .attr('stroke-width', 1);

      g.append('text')
        .attr('x', corners[0].sx + 6)
        .attr('y', corners[0].sy - 4)
        .attr('fill', '#64748b')
        .attr('font-size', 8.5)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', 700)
        .text(pl.label);
    });

    // Project all visible nodes
    const projectedMap = new Map<
      string,
      { node: TwinNode3D; sx: number; sy: number; depth: number; scale: number }
    >();
    visibleNodes.forEach((node) => {
      const p = project3D(node.x3d, node.y3d, node.z3d, yaw, pitch, width, height);
      projectedMap.set(node.id, { node, ...p });
    });

    // Draw 3D-projected links
    const linksG = g.append('g');
    TWIN_LINKS.forEach((link) => {
      const s = projectedMap.get(link.source);
      const t = projectedMap.get(link.target);
      if (!s || !t) return;
      const hasDrift = s.node.driftCount > 0 || t.node.driftCount > 0;
      const isHighlighted =
        inspectedNode.id === s.node.id || inspectedNode.id === t.node.id;

      linksG
        .append('line')
        .attr('x1', s.sx)
        .attr('y1', s.sy)
        .attr('x2', t.sx)
        .attr('y2', t.sy)
        .attr(
          'stroke',
          isHighlighted ? '#22d3ee' : hasDrift ? '#f59e0b' : link.kind === 'storage' ? '#10b981' : '#334155'
        )
        .attr('stroke-opacity', isHighlighted ? 0.92 : 0.5)
        .attr('stroke-width', isHighlighted ? 2.1 : 1.2)
        .attr('stroke-dasharray', link.kind === 'overlay' ? '4 3' : 'none');
    });

    // Depth-sort nodes (painter's algorithm: farthest first)
    const sortedProjected = Array.from(projectedMap.values()).sort((a, b) => a.depth - b.depth);

    const nodesG = g.append('g');
    sortedProjected.forEach(({ node, sx, sy, scale }) => {
      const colors = getNodeLensColor(node, lens);
      const isInspected = inspectedNode.id === node.id;
      const r = 16 * scale;
      const h = 11 * scale;

      const ng = nodesG
        .append('g')
        .attr('transform', `translate(${sx}, ${sy})`)
        .style('cursor', 'pointer')
        .on('mouseenter', () => setHoveredNodeId(node.id))
        .on('mouseleave', () => setHoveredNodeId(null))
        .on('click', () => {
          setPinnedNodeId(node.id);
          setActionNotice(null);
        });

      // Isometric 3D prism cube (top, left, right faces)
      const topPts = `0,${-h} ${r},${-h * 0.35} 0,${h * 0.3} ${-r},${-h * 0.35}`;
      const leftPts = `${-r},${-h * 0.35} 0,${h * 0.3} 0,${h * 1.45} ${-r},${h * 0.8}`;
      const rightPts = `${r},${-h * 0.35} 0,${h * 0.3} 0,${h * 1.45} ${r},${h * 0.8}`;

      if (isInspected) {
        ng.append('circle')
          .attr('r', r * 1.48)
          .attr('fill', 'none')
          .attr('stroke', '#38bdf8')
          .attr('stroke-width', 1.6)
          .attr('stroke-dasharray', '4 3');
      }

      ng.append('polygon')
        .attr('points', leftPts)
        .attr('fill', colors.left)
        .attr('stroke', '#020617')
        .attr('stroke-width', 0.8);

      ng.append('polygon')
        .attr('points', rightPts)
        .attr('fill', colors.right)
        .attr('stroke', '#020617')
        .attr('stroke-width', 0.8);

      ng.append('polygon')
        .attr('points', topPts)
        .attr('fill', colors.top)
        .attr('stroke', isInspected ? '#f8fafc' : colors.stroke)
        .attr('stroke-width', isInspected ? 1.5 : 0.9);

      // Drift alert badge marker on top face
      if (node.driftCount > 0) {
        ng.append('text')
          .attr('x', 0)
          .attr('y', -h * 0.2)
          .attr('text-anchor', 'middle')
          .attr('fill', '#ffffff')
          .attr('font-size', 10 * scale)
          .attr('font-family', 'ui-monospace, monospace')
          .attr('font-weight', 800)
          .text('!');
      }

      // Label below prism
      ng.append('text')
        .attr('x', 0)
        .attr('y', h * 2.35)
        .attr('text-anchor', 'middle')
        .attr('fill', isInspected ? '#f8fafc' : '#cbd5e1')
        .attr('font-size', 9.5 * Math.max(0.85, Math.min(1.1, scale)))
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('font-weight', isInspected ? 700 : 500)
        .text(node.label);
    });
  }, [visibleNodes, yaw, pitch, lens, planeFilter, inspectedNode.id]);

  const handlePointerDown = (e: React.PointerEvent<SVGSVGElement>) => {
    setAutoOrbit(false);
    dragRef.current = { active: true, lastX: e.clientX, lastY: e.clientY };
    e.currentTarget.setPointerCapture(e.pointerId);
  };

  const handlePointerMove = (e: React.PointerEvent<SVGSVGElement>) => {
    if (!dragRef.current.active) return;
    const dx = e.clientX - dragRef.current.lastX;
    const dy = e.clientY - dragRef.current.lastY;
    dragRef.current.lastX = e.clientX;
    dragRef.current.lastY = e.clientY;
    setYaw((prev) => prev + dx * 0.008);
    setPitch((prev) => Math.max(-0.25, Math.min(1.15, prev + dy * 0.007)));
  };

  const handlePointerUp = () => {
    dragRef.current.active = false;
  };

  const handleRemediateNodeDrift = (node: TwinNode3D) => {
    setNodes((prev) =>
      prev.map((n) =>
        n.id === node.id
          ? {
              ...n,
              cisDoraScorePct: 98,
              driftCount: 0,
              driftDetail: null,
              ebpfCoveragePct: Math.max(96, n.ebpfCoveragePct),
              activeEbpfPrograms: n.activeEbpfPrograms.map((p) =>
                p.replace(' (GENERIC)', ' (XDP_DRV)')
              ),
              ebpfAvgNs: Math.min(165, n.ebpfAvgNs),
            }
          : n
      )
    );
    setActionNotice(
      `[${formatZuluTime()}] Synced Digital Twin remediation to ${node.label}: CIS/DORA score restored to 98% and native eBPF XDP_DRV coverage enforced.`
    );
  };

  return (
    <section
      aria-label="Digital Twin Topology Explorer 3D D3 OpenStack Cluster Graph"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                fleetStats.drifted > 0
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {fleetStats.drifted > 0
                ? `${fleetStats.drifted} Nodes With Drift`
                : 'Zero Twin Drift'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              Mean eBPF Coverage {fleetStats.avgEbpf}%
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{nodes.length} Cluster Nodes</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{fleetStats.totalPower.toLocaleString()} W Total Draw</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Box className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Digital Twin Topology Explorer — Interactive 3D OpenStack Cluster Graph (D3.js)</span>
          </h2>
          <p className="text-xs text-slate-400">
            Drag to rotate the 3-tier isometric OpenStack Digital Twin in 3D space and hover over
            any node to inspect live hardware telemetry, CIS/DORA drift, and active eBPF XDP/TC
            coverage.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setAutoOrbit((o) => !o)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 cursor-pointer whitespace-nowrap"
          >
            {autoOrbit ? (
              <Pause className="w-3 h-3 text-amber-400" />
            ) : (
              <Play className="w-3 h-3 text-emerald-400" />
            )}
            <span>{autoOrbit ? 'Stop Orbit' : 'Auto-Orbit 3D'}</span>
          </button>

          <button
            type="button"
            onClick={() => {
              setAutoOrbit(false);
              setYaw(0.52);
              setPitch(0.36);
            }}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 cursor-pointer whitespace-nowrap"
          >
            <RotateCcw className="w-3 h-3" />
            <span>Reset 3D View</span>
          </button>
        </div>
      </div>

      {/* Lens & Plane Controls */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
        <div
          role="group"
          aria-label="Select 3D Digital Twin visualization lens"
          className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          {(
            [
              { id: 'compliance', label: 'Compliance Drift Lens' },
              { id: 'ebpf', label: 'eBPF Coverage Lens' },
              { id: 'thermal', label: 'Hardware Thermal Lens' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setLens(tab.id)}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                lens === tab.id
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div
          role="group"
          aria-label="Filter 3D Digital Twin planes"
          className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
        >
          {(
            [
              { id: 'ALL', label: 'All 3 Planes' },
              { id: 'CONTROL', label: 'Control' },
              { id: 'COMPUTE', label: 'Compute' },
              { id: 'STORAGE_EDGE', label: 'Ceph & Edge' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setPlaneFilter(tab.id)}
              className={`px-2 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                planeFilter === tab.id
                  ? 'bg-slate-800 text-cyan-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {actionNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {/* 3D D3 Interactive Canvas + Live Hover Node Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 p-3 rounded-lg bg-slate-950/75 border border-slate-800 space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2 px-1 text-[10.5px] font-mono text-slate-400">
            <span>Drag to orbit 3D cluster · Hover any cube to inspect · Click to pin</span>
            <span className="tabular-nums text-slate-500">
              Yaw {(yaw * 57.3).toFixed(0)}° · Pitch {(pitch * 57.3).toFixed(0)}°
            </span>
          </div>

          <svg
            ref={svgRef}
            viewBox="0 0 760 400"
            onPointerDown={handlePointerDown}
            onPointerMove={handlePointerMove}
            onPointerUp={handlePointerUp}
            onPointerCancel={handlePointerUp}
            className="w-full h-[360px] rounded bg-slate-950 border border-slate-900 select-none touch-none cursor-grab active:cursor-grabbing"
            role="img"
            aria-label="Interactive 3D D3.js OpenStack Digital Twin cluster topology"
          />
        </div>

        {/* Right 4 Cols: Live Hover / Pinned Node Telemetry Panel */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/65 border border-slate-800 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="pb-2.5 border-b border-slate-800">
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-bold font-mono text-slate-100">
                  {inspectedNode.label}
                </span>
                <span className="text-[10.5px] font-mono text-cyan-300">
                  {hoveredNodeId ? 'LIVE HOVER' : 'PINNED NODE'}
                </span>
              </div>
              <div className="text-[11px] text-slate-400 mt-0.5">
                {inspectedNode.planeLabel} · {inspectedNode.role}
              </div>
            </div>

            {/* 1. Real-Time Hardware Status */}
            <div className="space-y-1.5">
              <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                <Thermometer className="w-3.5 h-3.5 text-cyan-400" />
                <span>Real-Time Hardware Status</span>
              </div>
              <div className="grid grid-cols-2 gap-2 font-mono text-xs">
                <div className="p-2 rounded bg-slate-900/80 border border-slate-800">
                  <div className="text-[10px] text-slate-500">CPU / RAM</div>
                  <div className="font-bold text-slate-100 tabular-nums mt-0.5">
                    {inspectedNode.cpuPct}% · {inspectedNode.ramPct}%
                  </div>
                </div>
                <div className="p-2 rounded bg-slate-900/80 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Temp / Power</div>
                  <div
                    className={`font-bold tabular-nums mt-0.5 ${
                      inspectedNode.tempC >= 70
                        ? 'text-rose-300'
                        : inspectedNode.tempC >= 60
                        ? 'text-amber-300'
                        : 'text-emerald-300'
                    }`}
                  >
                    {inspectedNode.tempC}°C · {inspectedNode.powerWatts}W
                  </div>
                </div>
              </div>
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 px-0.5">
                <span>NIC Throughput</span>
                <span className="text-cyan-300 tabular-nums font-semibold">
                  {inspectedNode.nicGbps.toFixed(1)} Gbps ({inspectedNode.hardwareState})
                </span>
              </div>
            </div>

            {/* 2. Compliance Drift Metrics */}
            <div className="pt-2.5 border-t border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-400">Compliance Drift (CIS &amp; DORA)</span>
                <span
                  className={`font-bold tabular-nums ${
                    inspectedNode.driftCount > 0 ? 'text-amber-300' : 'text-emerald-300'
                  }`}
                >
                  {inspectedNode.cisDoraScorePct}% ·{' '}
                  {inspectedNode.driftCount > 0
                    ? `${inspectedNode.driftCount} Drift${inspectedNode.driftCount > 1 ? 's' : ''}`
                    : 'Aligned'}
                </span>
              </div>
              {inspectedNode.driftDetail ? (
                <div className="p-2 rounded bg-amber-950/25 border border-amber-700/60 text-[11px] text-amber-100 flex items-start gap-1.5">
                  <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0 mt-0.5" />
                  <span>{inspectedNode.driftDetail}</span>
                </div>
              ) : (
                <div className="text-[11px] font-mono text-emerald-300 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                  <span>Zero CIS/DORA configuration drift detected</span>
                </div>
              )}
            </div>

            {/* 3. Active eBPF Program Coverage */}
            <div className="pt-2.5 border-t border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono">
                <span className="text-slate-400 inline-flex items-center gap-1">
                  <Cpu className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Active eBPF Coverage</span>
                </span>
                <span className="text-cyan-300 font-bold tabular-nums">
                  {inspectedNode.ebpfCoveragePct}% · {inspectedNode.ebpfAvgNs} ns/pkt
                </span>
              </div>
              <div className="space-y-1 font-mono text-[10.5px] text-slate-300">
                {inspectedNode.activeEbpfPrograms.map((prog) => (
                  <div
                    key={prog}
                    className="px-2 py-1 rounded bg-slate-900 border border-slate-800 truncate"
                  >
                    {prog}
                  </div>
                ))}
              </div>
            </div>
          </div>

          {inspectedNode.driftCount > 0 && (
            <button
              type="button"
              onClick={() => handleRemediateNodeDrift(inspectedNode)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
            >
              <Wrench className="w-3.5 h-3.5" />
              <span>Push Twin Remediation ({inspectedNode.label})</span>
            </button>
          )}
        </div>
      </div>
    </section>
  );
};
