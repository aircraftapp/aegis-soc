import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Eye,
  Flame,
  GitBranch,
  Lock,
  Pause,
  Play,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
  Terminal,
  Zap,
} from 'lucide-react';
import { EdrSensor, IncidentAnalysisResult, TelemetryEvent } from '../types/security';

export type LateralHopStatus = 'ACTIVE_LATERAL' | 'SUSPICIOUS_PROBE' | 'CONTAINED';
export type ThreatPathCategory = 'CONFIRMED_EXFILTRATION' | 'INTERNAL_PROBING';

interface SegmentNode {
  id: string;
  col: number; // 0..4
  row: number; // 0..1
  segmentName: string;
  hostLabel: string;
  ip: string;
  edrId?: string;
  kernelEngine: string;
  anomalyScore: number;
  status: 'compromised' | 'warning' | 'protected';
}

interface LateralMovementHop {
  id: string;
  sourceId: string;
  targetId: string;
  mitreId: string;
  technique: string;
  protocolPort: string;
  syscallTrace: string;
  status: LateralHopStatus;
  threatCategory: ThreatPathCategory;
  confidencePct: number;
  detectedAgo: string;
}

interface SocLateralThreatPathFlowD3Props {
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  latestAnalysis: IncidentAnalysisResult | null;
  onViewEdr?: (edrId: string) => void;
  onNavigateTab?: (tab: string) => void;
}

const SEGMENTS = [
  { col: 0, title: 'DMZ / Edge Ingress', zone: 'VLAN 10' },
  { col: 1, title: 'Jump & Endpoint Tier', zone: 'VLAN 40' },
  { col: 2, title: 'App / K8s Workload', zone: 'VLAN 80' },
  { col: 3, title: 'Core DB & IAM Vault', zone: 'VLAN 120' },
  { col: 4, title: 'L3.5 Diode / OT SCADA', zone: 'PURDUE L2' },
];

export const SocLateralThreatPathFlowD3: React.FC<SocLateralThreatPathFlowD3Props> = ({
  edrSensors,
  telemetryEvents,
  latestAnalysis,
  onViewEdr,
  onNavigateTab,
}) => {
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | ThreatPathCategory>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | LateralHopStatus>('ALL');
  const [containedHopIds, setContainedHopIds] = useState<string[]>(['hop-db-ot']);
  const [selectedHopId, setSelectedHopId] = useState<string>('hop-jump-k8s');
  const [chainHighlightEnabled, setChainHighlightEnabled] = useState<boolean>(true);
  const [isFlowLive, setIsFlowLive] = useState<boolean>(true);
  const [highContrast, setHighContrast] = useState<boolean>(false);

  const wrapRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [svgWidth, setSvgWidth] = useState<number>(920);

  // Responsive ResizeObserver
  useEffect(() => {
    const el = wrapRef.current;
    if (!el) return;
    const obs = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 240) {
          setSvgWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    obs.observe(el);
    setSvgWidth(Math.max(360, Math.floor(el.getBoundingClientRect().width)));
    return () => obs.disconnect();
  }, []);

  // Map real EDR sensors onto internal network segments
  const segmentNodes = useMemo<SegmentNode[]>(() => {
    const s0 = edrSensors[0];
    const s1 = edrSensors[1];
    const s2 = edrSensors[2];
    const s3 = edrSensors[3];

    return [
      {
        id: 'node-dmz-gw',
        col: 0,
        row: 0,
        segmentName: 'DMZ / Edge Ingress',
        hostLabel: s0?.hostname ?? 'edge-bsd-bastion-01',
        ip: s0?.ip ?? '10.10.0.14',
        edrId: s0?.id,
        kernelEngine: s0?.kernelEngine ?? 'Capsicum & Audit(4)',
        anomalyScore: s0?.anomalyScore ?? 78,
        status: (s0?.anomalyScore ?? 78) >= 65 ? 'compromised' : 'warning',
      },
      {
        id: 'node-jump-win',
        col: 1,
        row: 0,
        segmentName: 'Jump & Endpoint Tier',
        hostLabel: s1?.hostname ?? 'jump-adm-win25-02',
        ip: s1?.ip ?? '10.40.2.19',
        edrId: s1?.id,
        kernelEngine: s1?.kernelEngine ?? 'Sysmon & EDR MiniFilter',
        anomalyScore: s1?.anomalyScore ?? 86,
        status: (s1?.anomalyScore ?? 86) >= 65 ? 'compromised' : 'warning',
      },
      {
        id: 'node-dev-lnx',
        col: 1,
        row: 1,
        segmentName: 'Jump & Endpoint Tier',
        hostLabel: 'ci-runner-ubuntu-05',
        ip: '10.40.8.44',
        edrId: s2?.id,
        kernelEngine: 'eBPF Tracepoints & LSM',
        anomalyScore: 54,
        status: 'warning',
      },
      {
        id: 'node-k8s-app',
        col: 2,
        row: 0,
        segmentName: 'App / K8s Workload',
        hostLabel: s2?.hostname ?? 'k8s-worker-node-09',
        ip: s2?.ip ?? '10.80.14.9',
        edrId: s2?.id,
        kernelEngine: s2?.kernelEngine ?? 'eBPF Tracepoints & LSM',
        anomalyScore: Math.max(82, s2?.anomalyScore ?? 88),
        status: 'compromised',
      },
      {
        id: 'node-api-gw',
        col: 2,
        row: 1,
        segmentName: 'App / K8s Workload',
        hostLabel: 'svc-mesh-envoy-03',
        ip: '10.80.14.21',
        edrId: s3?.id,
        kernelEngine: 'Linux Auditd & Landlock',
        anomalyScore: 48,
        status: 'warning',
      },
      {
        id: 'node-core-db',
        col: 3,
        row: 0,
        segmentName: 'Core DB & IAM Vault',
        hostLabel: s3?.hostname ?? 'pg-vault-primary-01',
        ip: s3?.ip ?? '10.120.4.10',
        edrId: s3?.id,
        kernelEngine: s3?.kernelEngine ?? 'Linux Auditd & Landlock',
        anomalyScore: s3?.anomalyScore ?? 41,
        status: 'warning',
      },
      {
        id: 'node-iam-hsm',
        col: 3,
        row: 1,
        segmentName: 'Core DB & IAM Vault',
        hostLabel: 'keycloak-hsm-idp-02',
        ip: '10.120.4.22',
        kernelEngine: 'TPM 2.0 + SELinux Enforcing',
        anomalyScore: 19,
        status: 'protected',
      },
      {
        id: 'node-ot-diode',
        col: 4,
        row: 0.5,
        segmentName: 'L3.5 Diode / OT SCADA',
        hostLabel: 'scada-diode-lyon-07',
        ip: '10.240.12.1',
        kernelEngine: 'Hardware 1-Way Optical Diode',
        anomalyScore: 4,
        status: 'protected',
      },
    ];
  }, [edrSensors]);

  // Build live lateral movement hops enriched by telemetryEvents & latestAnalysis
  const allHops = useMemo<LateralMovementHop[]>(() => {
    const critCount = telemetryEvents.filter((e) => e.severity === 'critical').length;
    const baseConfidence = Math.min(
      99,
      (latestAnalysis?.confidenceScore ?? 91) + Math.min(4, critCount)
    );

    const rawHops: Omit<LateralMovementHop, 'status'>[] = [
      {
        id: 'hop-dmz-jump',
        sourceId: 'node-dmz-gw',
        targetId: 'node-jump-win',
        mitreId: 'T1021.004',
        technique: 'SSH Agent Hijack & Lateral Pivot',
        protocolPort: 'TCP/2222 (SSH)',
        syscallTrace: 'execve("/usr/bin/ssh", ["-A", "10.40.2.19"]) -> key_spray_hits=19',
        threatCategory: 'CONFIRMED_EXFILTRATION',
        confidencePct: Math.min(99, baseConfidence),
        detectedAgo: '42s ago',
      },
      {
        id: 'hop-dmz-ci',
        sourceId: 'node-dmz-gw',
        targetId: 'node-dev-lnx',
        mitreId: 'T1046',
        technique: 'Internal Subnet & Container Enumeration',
        protocolPort: 'TCP/443 · 2375',
        syscallTrace: 'ebpf_sock_connect dst=10.40.8.44:2375 syn_sweep=38/s',
        threatCategory: 'INTERNAL_PROBING',
        confidencePct: 81,
        detectedAgo: '1m 15s ago',
      },
      {
        id: 'hop-jump-k8s',
        sourceId: 'node-jump-win',
        targetId: 'node-k8s-app',
        mitreId: 'T1620 / T1055',
        technique: 'Fileless memfd_create & Process Injection',
        protocolPort: 'TCP/6443 (K8s API)',
        syscallTrace: 'ebpf_lsm: pid=44812 memfd_create("/proc/self/fd/7") -> ptrace_attach',
        threatCategory: 'CONFIRMED_EXFILTRATION',
        confidencePct: Math.min(99, baseConfidence + 2),
        detectedAgo: '18s ago',
      },
      {
        id: 'hop-ci-envoy',
        sourceId: 'node-dev-lnx',
        targetId: 'node-api-gw',
        mitreId: 'T1550.001',
        technique: 'Stolen OIDC Service Token Replay',
        protocolPort: 'TCP/8443 (mTLS)',
        syscallTrace: 'auditd: jwt_replay_mismatch subject=ci-bot-05 anomaly=+3.4σ',
        threatCategory: 'INTERNAL_PROBING',
        confidencePct: 76,
        detectedAgo: '54s ago',
      },
      {
        id: 'hop-k8s-db',
        sourceId: 'node-k8s-app',
        targetId: 'node-core-db',
        mitreId: 'T1021 / T1005',
        technique: 'PostgreSQL Credential Relay & Exfil Staging',
        protocolPort: 'TCP/5432 (TLS)',
        syscallTrace: 'tetragon_enforce: pg_dump_stream src=10.80.14.9 dst=10.120.4.10:5432 bytes=48.2MB',
        threatCategory: 'CONFIRMED_EXFILTRATION',
        confidencePct: 94,
        detectedAgo: '9s ago',
      },
      {
        id: 'hop-envoy-iam',
        sourceId: 'node-api-gw',
        targetId: 'node-iam-hsm',
        mitreId: 'T1078',
        technique: 'Privileged Role Escalation Probe',
        protocolPort: 'TCP/8443 (OIDC)',
        syscallTrace: 'ztna_policy_check: fido2_attest_missing -> step_up_enforced',
        threatCategory: 'INTERNAL_PROBING',
        confidencePct: 72,
        detectedAgo: '2m 04s ago',
      },
      {
        id: 'hop-db-ot',
        sourceId: 'node-core-db',
        targetId: 'node-ot-diode',
        mitreId: 'T0855',
        technique: 'Unauthorized IT → OT Modbus Bridge Probe',
        protocolPort: 'TCP/502 (Modbus)',
        syscallTrace: 'hardware_diode_drop: direction=L4->L1 physically_severed=TRUE',
        threatCategory: 'INTERNAL_PROBING',
        confidencePct: 98,
        detectedAgo: '27s ago',
      },
    ];

    return rawHops.map((h) => {
      if (containedHopIds.includes(h.id)) {
        return { ...h, status: 'CONTAINED' };
      }
      const isActive = h.threatCategory === 'CONFIRMED_EXFILTRATION';
      return { ...h, status: isActive ? 'ACTIVE_LATERAL' : 'SUSPICIOUS_PROBE' };
    });
  }, [telemetryEvents, latestAnalysis, containedHopIds]);

  const filteredHops = useMemo(() => {
    return allHops.filter((h) => {
      const catMatch = categoryFilter === 'ALL' || h.threatCategory === categoryFilter;
      const statusMatch = statusFilter === 'ALL' || h.status === statusFilter;
      return catMatch && statusMatch;
    });
  }, [allHops, categoryFilter, statusFilter]);

  const selectedHop = useMemo(() => {
    const match = filteredHops.find((h) => h.id === selectedHopId);
    return match ?? filteredHops[0] ?? null;
  }, [filteredHops, selectedHopId]);

  // Compute the entire connected attack chain (upstream + downstream) for the selected threat path
  const activeAttackChain = useMemo(() => {
    const chainHopIds = new Set<string>();
    const chainNodeIds = new Set<string>();

    if (!selectedHop || !chainHighlightEnabled) {
      return {
        chainHopIds,
        chainNodeIds,
        orderedNodes: [] as SegmentNode[],
        hopCount: 0,
      };
    }

    // Restrict chain expansion to same threatCategory so Exfiltration and Probing chains stay distinct & crystal clear
    const candidateHops = filteredHops.filter(
      (h) => h.threatCategory === selectedHop.threatCategory
    );

    chainHopIds.add(selectedHop.id);
    chainNodeIds.add(selectedHop.sourceId);
    chainNodeIds.add(selectedHop.targetId);

    // Traverse upstream (backwards from selectedHop.sourceId)
    const upQueue = [selectedHop.sourceId];
    while (upQueue.length > 0) {
      const curr = upQueue.shift()!;
      candidateHops.forEach((h) => {
        if (h.targetId === curr && !chainHopIds.has(h.id)) {
          chainHopIds.add(h.id);
          chainNodeIds.add(h.sourceId);
          upQueue.push(h.sourceId);
        }
      });
    }

    // Traverse downstream (forwards from selectedHop.targetId)
    const downQueue = [selectedHop.targetId];
    while (downQueue.length > 0) {
      const curr = downQueue.shift()!;
      candidateHops.forEach((h) => {
        if (h.sourceId === curr && !chainHopIds.has(h.id)) {
          chainHopIds.add(h.id);
          chainNodeIds.add(h.targetId);
          downQueue.push(h.targetId);
        }
      });
    }

    const orderedNodes = segmentNodes
      .filter((n) => chainNodeIds.has(n.id))
      .sort((a, b) => a.col - b.col || a.row - b.row);

    return {
      chainHopIds,
      chainNodeIds,
      orderedNodes,
      hopCount: chainHopIds.size,
    };
  }, [selectedHop, filteredHops, segmentNodes, chainHighlightEnabled]);

  const counts = useMemo(() => {
    return {
      exfil: allHops.filter((h) => h.threatCategory === 'CONFIRMED_EXFILTRATION').length,
      probing: allHops.filter((h) => h.threatCategory === 'INTERNAL_PROBING').length,
      active: allHops.filter((h) => h.status === 'ACTIVE_LATERAL').length,
      probe: allHops.filter((h) => h.status === 'SUSPICIOUS_PROBE').length,
      contained: allHops.filter((h) => h.status === 'CONTAINED').length,
    };
  }, [allHops]);

  const toggleContainHop = (hopId: string) => {
    setContainedHopIds((prev) =>
      prev.includes(hopId) ? prev.filter((id) => id !== hopId) : [...prev, hopId]
    );
  };

  // D3.js Interactive Lateral Movement Threat Path Flow Canvas with Attack Chain Pulse & Node Dimming
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || svgWidth < 300) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const height = 290;
    const padX = 16;
    const laneCount = SEGMENTS.length;
    const laneGap = 12;
    const laneW = (svgWidth - padX * 2 - laneGap * (laneCount - 1)) / laneCount;
    const nodeW = Math.max(92, laneW - 14);
    const nodeH = 56;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${svgWidth} ${height}`);

    const colors: Record<LateralHopStatus, string> = highContrast
      ? {
          ACTIVE_LATERAL: '#ff3b5c',
          SUSPICIOUS_PROBE: '#facc15',
          CONTAINED: '#22c55e',
        }
      : {
          ACTIVE_LATERAL: '#ef4444',
          SUSPICIOUS_PROBE: '#f59e0b',
          CONTAINED: '#10b981',
        };

    const hasFocusedChain = chainHighlightEnabled && activeAttackChain.chainHopIds.size > 0;

    // SVG Glow Filter for Pulsing Attack Chain
    const defs = svg.append('defs');
    const glowFilter = defs
      .append('filter')
      .attr('id', 'aegis-chain-pulse-glow')
      .attr('x', '-30%')
      .attr('y', '-30%')
      .attr('width', '160%')
      .attr('height', '160%');
    glowFilter.append('feGaussianBlur').attr('stdDeviation', '3.2').attr('result', 'blur');
    const feMerge = glowFilter.append('feMerge');
    feMerge.append('feMergeNode').attr('in', 'blur');
    feMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    // 1. Network Segment Swimlanes
    const lanesGroup = svg.append('g').attr('class', 'segment-lanes');
    SEGMENTS.forEach((seg) => {
      const lx = padX + seg.col * (laneW + laneGap);
      const isOt = seg.col === 4;
      lanesGroup
        .append('rect')
        .attr('x', lx)
        .attr('y', 10)
        .attr('width', laneW)
        .attr('height', height - 20)
        .attr('rx', 10)
        .attr('fill', isOt ? '#121a16' : '#08101d')
        .attr('stroke', isOt ? '#10b981' : '#1e293b')
        .attr('stroke-opacity', isOt ? 0.45 : 0.9)
        .attr('stroke-dasharray', isOt ? '4,3' : 'none')
        .attr('stroke-width', 1);

      lanesGroup
        .append('text')
        .attr('x', lx + laneW / 2)
        .attr('y', 26)
        .attr('text-anchor', 'middle')
        .attr('font-size', 9.2)
        .attr('font-weight', 700)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', isOt ? '#34d399' : '#cbd5e1')
        .text(seg.title.length > 18 && laneW < 155 ? seg.title.slice(0, 17) + '…' : seg.title);

      lanesGroup
        .append('text')
        .attr('x', lx + laneW / 2)
        .attr('y', 38)
        .attr('text-anchor', 'middle')
        .attr('font-size', 8)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', '#64748b')
        .text(seg.zone);
    });

    // Compute exact node centers
    const nodePos = new Map<string, { x: number; y: number; left: number; right: number }>();
    segmentNodes.forEach((n) => {
      const lx = padX + n.col * (laneW + laneGap);
      const cx = lx + laneW / 2;
      const cy = n.row === 0 ? 110 : n.row === 1 ? 210 : 160;
      nodePos.set(n.id, {
        x: cx,
        y: cy,
        left: cx - nodeW / 2,
        right: cx + nodeW / 2,
      });
    });

    const pulseUnderlayLayer = svg.append('g').attr('class', 'chain-pulse-underlay');
    const linksLayer = svg.append('g').attr('class', 'lateral-links');
    const particlesLayer = svg.append('g').attr('class', 'lateral-particles');
    const nodesLayer = svg.append('g').attr('class', 'segment-nodes');

    const activeParticles: {
      pathNode: SVGPathElement;
      totalLen: number;
      speed: number;
      phase: number;
      contained: boolean;
      inChain: boolean;
      circle: d3.Selection<SVGCircleElement, unknown, null, undefined>;
    }[] = [];

    const pulsePathRefs: {
      el: d3.Selection<SVGPathElement, unknown, null, undefined>;
      phaseOffset: number;
    }[] = [];

    const pulseNodeRings: {
      el: d3.Selection<SVGRectElement, unknown, null, undefined>;
      phaseOffset: number;
    }[] = [];

    // 2. Curved Lateral Movement Flow Ribbons
    filteredHops.forEach((hop, idx) => {
      const src = nodePos.get(hop.sourceId);
      const dst = nodePos.get(hop.targetId);
      if (!src || !dst) return;

      const x1 = src.right;
      const y1 = src.y;
      const x2 = dst.left;
      const y2 = dst.y;
      const mx = (x1 + x2) / 2;
      const d = `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;

      const isSelected = selectedHop?.id === hop.id;
      const isInChain = activeAttackChain.chainHopIds.has(hop.id);
      const isDimmed = hasFocusedChain && !isInChain;
      const stroke = colors[hop.status];
      const isContained = hop.status === 'CONTAINED';

      // Pulsing outer glow underlay for every hop in the selected attack chain
      if (isInChain) {
        const pulseRibbon = pulseUnderlayLayer
          .append('path')
          .attr('d', d)
          .attr('fill', 'none')
          .attr('stroke', stroke)
          .attr('stroke-linecap', 'round')
          .attr('stroke-width', 7.5)
          .attr('stroke-opacity', 0.25)
          .attr('filter', 'url(#aegis-chain-pulse-glow)');

        pulsePathRefs.push({
          el: pulseRibbon,
          phaseOffset: idx * 0.45,
        });
      }

      const targetStrokeWidth = isSelected ? 3.8 : isInChain ? 3.1 : 1.7;
      const targetOpacity = isDimmed ? 0.14 : isContained ? 0.65 : isInChain ? 1 : 0.78;

      const path = linksLayer
        .append('path')
        .attr('d', d)
        .attr('fill', 'none')
        .attr('stroke', isDimmed ? '#475569' : stroke)
        .attr('stroke-width', prefersReducedMotion ? targetStrokeWidth : 1.5)
        .attr('stroke-opacity', prefersReducedMotion ? targetOpacity : 0.4)
        .attr(
          'stroke-dasharray',
          isContained ? '4,4' : hop.threatCategory === 'INTERNAL_PROBING' ? '6,3' : 'none'
        )
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedHopId(hop.id);
          setChainHighlightEnabled(true);
        });

      if (!prefersReducedMotion) {
        path
          .transition()
          .duration(420)
          .ease(d3.easeCubicOut)
          .attr('stroke-width', targetStrokeWidth)
          .attr('stroke-opacity', targetOpacity);
      }

      // Midpoint MITRE badge or Block Barrier
      const midY = (y1 + y2) / 2;
      const badgeG = linksLayer
        .append('g')
        .attr('opacity', prefersReducedMotion ? (isDimmed ? 0.16 : 1) : 0.4)
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedHopId(hop.id);
          setChainHighlightEnabled(true);
        });

      if (!prefersReducedMotion) {
        badgeG
          .transition()
          .duration(420)
          .ease(d3.easeCubicOut)
          .attr('opacity', isDimmed ? 0.16 : 1);
      }

      if (isContained) {
        badgeG
          .append('circle')
          .attr('cx', mx)
          .attr('cy', midY)
          .attr('r', 8)
          .attr('fill', '#052e16')
          .attr('stroke', stroke)
          .attr('stroke-width', 1.5);
        badgeG
          .append('text')
          .attr('x', mx)
          .attr('y', midY + 3)
          .attr('text-anchor', 'middle')
          .attr('font-size', 8.5)
          .attr('font-weight', 800)
          .attr('fill', stroke)
          .text('✓');
      } else {
        badgeG
          .append('text')
          .attr('x', mx)
          .attr('y', midY - 7)
          .attr('text-anchor', 'middle')
          .attr('font-size', isInChain ? 8.6 : 7.8)
          .attr('font-weight', 700)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .attr('fill', isInChain ? '#f8fafc' : stroke)
          .text(hop.mitreId.split('/')[0].trim());
      }

      const pathNode = path.node();
      if (pathNode && isFlowLive && !prefersReducedMotion && !isDimmed) {
        const dot = particlesLayer
          .append('circle')
          .attr('r', isInChain ? 4.2 : 3.0)
          .attr('fill', isInChain ? '#f8fafc' : stroke)
          .attr('stroke', stroke)
          .attr('stroke-width', isInChain ? 2 : 1);

        activeParticles.push({
          pathNode,
          totalLen: pathNode.getTotalLength(),
          speed: isInChain ? 0.00066 : 0.00038,
          phase: (idx * 0.21) % 1,
          contained: isContained,
          inChain: isInChain,
          circle: dot,
        });
      }
    });

    // 3. EDR Sensor Segment Host Nodes with D3 Dimming & Attack Chain Pulse Halo
    segmentNodes.forEach((n) => {
      const pos = nodePos.get(n.id);
      if (!pos) return;

      const isInChain = activeAttackChain.chainNodeIds.has(n.id);
      const isDimmed = hasFocusedChain && !isInChain;
      const isSelectedEndpoint =
        selectedHop && (selectedHop.sourceId === n.id || selectedHop.targetId === n.id);

      const borderColor =
        n.status === 'compromised'
          ? highContrast
            ? '#ff3b5c'
            : '#ef4444'
          : n.status === 'warning'
          ? highContrast
            ? '#facc15'
            : '#f59e0b'
          : highContrast
          ? '#22c55e'
          : '#10b981';

      const g = nodesLayer
        .append('g')
        .attr('transform', `translate(${pos.left},${pos.y - nodeH / 2})`)
        .attr('opacity', prefersReducedMotion ? (isDimmed ? 0.22 : 1) : 0.55)
        .style('cursor', 'pointer')
        .on('click', () => {
          const matchingHop = filteredHops.find(
            (h) => h.sourceId === n.id || h.targetId === n.id
          );
          if (matchingHop) {
            setSelectedHopId(matchingHop.id);
            setChainHighlightEnabled(true);
          }
        });

      if (!prefersReducedMotion) {
        g.transition()
          .duration(420)
          .ease(d3.easeCubicOut)
          .attr('opacity', isDimmed ? 0.22 : 1);
      }

      // Pulsing outer halo ring for every node involved in the selected attack chain
      if (isInChain) {
        const halo = g
          .append('rect')
          .attr('x', -4)
          .attr('y', -4)
          .attr('width', nodeW + 8)
          .attr('height', nodeH + 8)
          .attr('rx', 11)
          .attr('fill', 'none')
          .attr('stroke', borderColor)
          .attr('stroke-width', 2.2)
          .attr('stroke-opacity', 0.45)
          .attr('filter', 'url(#aegis-chain-pulse-glow)');

        pulseNodeRings.push({
          el: halo,
          phaseOffset: n.col * 0.6,
        });
      }

      g.append('rect')
        .attr('width', nodeW)
        .attr('height', nodeH)
        .attr('rx', 8)
        .attr('fill', isSelectedEndpoint ? '#111c33' : isInChain ? '#0f172a' : '#020617')
        .attr('stroke', isDimmed ? '#334155' : borderColor)
        .attr('stroke-width', isSelectedEndpoint ? 2.4 : isInChain ? 1.9 : 1.1);

      const maxChars = Math.max(12, Math.floor(nodeW / 7.2));
      const hostTxt =
        n.hostLabel.length > maxChars ? `${n.hostLabel.slice(0, maxChars - 1)}…` : n.hostLabel;

      g.append('text')
        .attr('x', 8)
        .attr('y', 18)
        .attr('font-size', 9.5)
        .attr('font-weight', 700)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', isDimmed ? '#64748b' : '#f1f5f9')
        .text(hostTxt);

      g.append('text')
        .attr('x', 8)
        .attr('y', 32)
        .attr('font-size', 8.2)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', isDimmed ? '#475569' : '#94a3b8')
        .text(n.ip);

      g.append('text')
        .attr('x', 8)
        .attr('y', 46)
        .attr('font-size', 8)
        .attr('font-weight', 700)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', isDimmed ? '#475569' : borderColor)
        .text(
          isInChain ? `CHAIN · Risk ${n.anomalyScore}/100` : `EDR Risk ${n.anomalyScore}/100`
        );
    });

    // Unified D3 Animation Timer: real-time packet flow + attack chain sinusoidal pulse wave
    if (
      !prefersReducedMotion &&
      (activeParticles.length > 0 || pulsePathRefs.length > 0 || pulseNodeRings.length > 0)
    ) {
      const timer = d3.timer((elapsed) => {
        if (isFlowLive) {
          activeParticles.forEach((p) => {
            const t = (p.phase + elapsed * p.speed) % 1;
            const clamped = p.contained ? Math.min(0.46, t) : t;
            const pt = p.pathNode.getPointAtLength(clamped * p.totalLen);
            p.circle
              .attr('cx', pt.x)
              .attr('cy', pt.y)
              .attr('opacity', p.contained && t > 0.46 ? 0 : 0.96);
          });
        }

        // Smooth chain-ordered pulse wave across highlighted paths & nodes
        pulsePathRefs.forEach((ref) => {
          const wave = (Math.sin(elapsed * 0.0042 - ref.phaseOffset) + 1) / 2; // 0..1
          ref.el
            .attr('stroke-width', 5.5 + wave * 4.5)
            .attr('stroke-opacity', 0.16 + wave * 0.44);
        });

        pulseNodeRings.forEach((ring) => {
          const wave = (Math.sin(elapsed * 0.0042 - ring.phaseOffset) + 1) / 2; // 0..1
          ring.el
            .attr('stroke-opacity', 0.18 + wave * 0.65)
            .attr('stroke-width', 1.4 + wave * 2.0);
        });
      });
      return () => timer.stop();
    }
  }, [
    segmentNodes,
    filteredHops,
    selectedHop,
    activeAttackChain,
    chainHighlightEnabled,
    svgWidth,
    isFlowLive,
    highContrast,
  ]);

  const sourceNode = segmentNodes.find((n) => n.id === selectedHop?.sourceId);
  const targetNode = segmentNodes.find((n) => n.id === selectedHop?.targetId);

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-5">
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-red-400 font-semibold">
            <GitBranch className="w-4 h-4 shrink-0" />
            <span>Interactive Threat Path Flow</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">
              D3.js EDR Lateral Movement &amp; Attack-Chain Pulse Isolator
            </span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Real-Time EDR Lateral Movement &amp; East-West Pivot Graph
          </h2>
          <p className="text-xs text-slate-400">
            Select any hop or node to pulse the complete upstream-to-downstream attack chain while dimming uninvolved segments. Toggle the legend below to isolate Confirmed Exfiltration vs. Internal Probing.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <button
            type="button"
            onClick={() => setChainHighlightEnabled((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg border transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
              chainHighlightEnabled
                ? 'bg-red-950/60 border-red-500/60 text-red-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>{chainHighlightEnabled ? 'Chain Pulse: ON' : 'Chain Pulse: OFF'}</span>
          </button>

          <button
            type="button"
            onClick={() => setIsFlowLive((prev) => !prev)}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-200 transition-colors inline-flex items-center gap-1.5 cursor-pointer"
          >
            {isFlowLive ? (
              <Pause className="w-3.5 h-3.5 text-cyan-400" />
            ) : (
              <Play className="w-3.5 h-3.5 text-emerald-400" />
            )}
            <span>{isFlowLive ? 'Pause Flow' : 'Resume Flow'}</span>
          </button>

          <button
            type="button"
            onClick={() => setHighContrast((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg border transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
              highContrast
                ? 'bg-amber-950/60 border-amber-500 text-amber-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
          >
            <Eye className="w-3.5 h-3.5" />
            <span>High-Contrast</span>
          </button>
        </div>
      </div>

      {/* Interactive Legend Toggle: Confirmed Exfiltration vs Internal Probing + Status Filter */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        {/* Primary Threat Classification Legend Toggle */}
        <div
          role="group"
          aria-label="Filter Threat Path Flow by Exfiltration or Probing"
          className="flex flex-wrap items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg text-xs font-mono"
        >
          <span className="px-2 text-[10px] uppercase tracking-wider text-slate-500 font-semibold">
            Legend Filter:
          </span>
          <button
            type="button"
            onClick={() => setCategoryFilter('ALL')}
            className={`px-2.5 py-1.5 rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
              categoryFilter === 'ALL'
                ? 'bg-slate-800 text-slate-100 font-semibold border border-slate-700'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            <span className="w-2 h-2 rounded-xs bg-cyan-400" />
            <span>All Paths ({allHops.length})</span>
          </button>

          <button
            type="button"
            onClick={() =>
              setCategoryFilter((prev) =>
                prev === 'CONFIRMED_EXFILTRATION' ? 'ALL' : 'CONFIRMED_EXFILTRATION'
              )
            }
            className={`px-2.5 py-1.5 rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
              categoryFilter === 'CONFIRMED_EXFILTRATION'
                ? 'bg-red-950/80 text-red-200 font-semibold border border-red-500/70'
                : 'text-slate-300 hover:text-red-300'
            }`}
          >
            <Flame className="w-3.5 h-3.5 text-red-500" />
            <span>Confirmed Exfiltration ({counts.exfil})</span>
          </button>

          <button
            type="button"
            onClick={() =>
              setCategoryFilter((prev) =>
                prev === 'INTERNAL_PROBING' ? 'ALL' : 'INTERNAL_PROBING'
              )
            }
            className={`px-2.5 py-1.5 rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
              categoryFilter === 'INTERNAL_PROBING'
                ? 'bg-amber-950/80 text-amber-200 font-semibold border border-amber-500/70'
                : 'text-slate-300 hover:text-amber-300'
            }`}
          >
            <Radar className="w-3.5 h-3.5 text-amber-400" />
            <span>Internal Probing ({counts.probing})</span>
          </button>
        </div>

        {/* Secondary Containment State Filter */}
        <div className="flex flex-wrap items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg text-[11px] font-mono">
          {(
            [
              { id: 'ALL', label: 'Any State', dot: 'bg-slate-400' },
              { id: 'ACTIVE_LATERAL', label: `Active (${counts.active})`, dot: 'bg-red-500' },
              { id: 'SUSPICIOUS_PROBE', label: `Probing (${counts.probe})`, dot: 'bg-amber-400' },
              { id: 'CONTAINED', label: `Contained (${counts.contained})`, dot: 'bg-emerald-400' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setStatusFilter(item.id)}
              className={`px-2 py-1 rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                statusFilter === item.id
                  ? 'bg-slate-800 text-slate-100 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span className={`w-2 h-2 rounded-xs ${item.dot}`} />
              <span>{item.label}</span>
            </button>
          ))}
        </div>
      </div>

      {/* Active Attack Chain Breadcrumb Strip */}
      {chainHighlightEnabled && activeAttackChain.orderedNodes.length > 0 && selectedHop && (
        <div className="bg-slate-950 border border-slate-800 rounded-lg px-3.5 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
          <div className="flex flex-wrap items-center gap-1.5">
            <span
              className={`font-bold uppercase ${
                selectedHop.threatCategory === 'CONFIRMED_EXFILTRATION'
                  ? 'text-red-400'
                  : 'text-amber-300'
              }`}
            >
              {selectedHop.threatCategory === 'CONFIRMED_EXFILTRATION'
                ? 'Pulsing Exfiltration Chain'
                : 'Pulsing Probing Chain'}
              :
            </span>
            {activeAttackChain.orderedNodes.map((node, idx) => (
              <React.Fragment key={node.id}>
                <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700 text-slate-100">
                  {node.hostLabel}
                </span>
                {idx < activeAttackChain.orderedNodes.length - 1 && (
                  <ArrowRight className="w-3 h-3 text-cyan-400 shrink-0" />
                )}
              </React.Fragment>
            ))}
          </div>
          <span className="text-slate-400 tabular-nums">
            {activeAttackChain.orderedNodes.length} involved nodes ·{' '}
            {segmentNodes.length - activeAttackChain.orderedNodes.length} dimmed
          </span>
        </div>
      )}

      {/* Responsive D3 SVG Lateral Threat Path Flow Canvas */}
      <div
        ref={wrapRef}
        className="bg-slate-950 border border-slate-800 rounded-xl p-2 overflow-hidden"
      >
        <svg
          ref={svgRef}
          className="w-full select-none overflow-visible"
          role="img"
          aria-label="Interactive D3 Threat Path Flow visualizing real-time EDR lateral movement with pulsing attack chain isolation"
        />
      </div>

      {/* Synchronized Lateral Movement Hop Forensics & Containment Bar */}
      {selectedHop ? (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-2 min-w-0 flex-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              {selectedHop.threatCategory === 'CONFIRMED_EXFILTRATION' ? (
                <span className="inline-flex items-center gap-1 text-red-400 font-bold">
                  <Flame className="w-3.5 h-3.5" />
                  <span>CONFIRMED EXFILTRATION</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-amber-300 font-bold">
                  <Radar className="w-3.5 h-3.5" />
                  <span>INTERNAL PROBING</span>
                </span>
              )}
              <span aria-hidden="true" className="text-slate-600">·</span>
              {selectedHop.status === 'CONTAINED' ? (
                <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>CONTAINED</span>
                </span>
              ) : selectedHop.status === 'ACTIVE_LATERAL' ? (
                <span className="inline-flex items-center gap-1 text-red-300 font-semibold">
                  <ShieldAlert className="w-3.5 h-3.5" />
                  <span>ACTIVE PIVOT</span>
                </span>
              ) : (
                <span className="inline-flex items-center gap-1 text-amber-200 font-semibold">
                  <AlertTriangle className="w-3.5 h-3.5" />
                  <span>MONITORING</span>
                </span>
              )}
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-slate-100 font-semibold">{selectedHop.technique}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-cyan-400">{selectedHop.mitreId}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-slate-400 tabular-nums">
                {selectedHop.confidencePct}% confidence · {selectedHop.detectedAgo}
              </span>
            </div>

            <div className="text-xs font-mono text-slate-300 flex flex-wrap items-center gap-2">
              <span className="text-slate-100 font-semibold">{sourceNode?.hostLabel}</span>
              <span className="text-slate-500">({sourceNode?.segmentName})</span>
              <ArrowRight className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span className="text-slate-100 font-semibold">{targetNode?.hostLabel}</span>
              <span className="text-slate-500">({targetNode?.segmentName})</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-purple-300">{selectedHop.protocolPort}</span>
            </div>

            <div className="font-mono text-[11px] bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-cyan-200 flex items-center gap-2 overflow-x-auto">
              <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span className="whitespace-nowrap">{selectedHop.syscallTrace}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
            <button
              type="button"
              onClick={() => toggleContainHop(selectedHop.id)}
              className={`px-3 py-1.5 rounded-lg font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                selectedHop.status === 'CONTAINED'
                  ? 'bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300'
                  : 'bg-emerald-400 hover:bg-emerald-300 text-slate-950'
              }`}
            >
              {selectedHop.status === 'CONTAINED' ? (
                <>
                  <Activity className="w-3.5 h-3.5" />
                  <span>Re-Open Test Hop</span>
                </>
              ) : (
                <>
                  <Lock className="w-3.5 h-3.5" />
                  <span>Isolate Segment Hop</span>
                </>
              )}
            </button>

            {targetNode?.edrId && onViewEdr && (
              <button
                type="button"
                onClick={() => onViewEdr(targetNode.edrId!)}
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-cyan-800 text-cyan-300 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>Inspect EDR</span>
              </button>
            )}

            {onNavigateTab && (
              <button
                type="button"
                onClick={() => onNavigateTab('soar')}
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-amber-800/80 text-amber-300 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>SOAR Forecast</span>
              </button>
            )}
          </div>
        </div>
      ) : (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 text-xs font-mono text-slate-400 flex items-center justify-between">
          <span>No lateral movement hops match the current Legend + State filter combination.</span>
          <button
            type="button"
            onClick={() => {
              setCategoryFilter('ALL');
              setStatusFilter('ALL');
            }}
            className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-cyan-300 font-semibold"
          >
            Reset Filters
          </button>
        </div>
      )}
    </section>
  );
};
