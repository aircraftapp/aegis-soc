import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Network,
  Shield,
  Server,
  Cpu,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Pause,
  Play,
  Activity,
  Unlink,
  Link2,
} from 'lucide-react';
import { FirewallNode, EdrSensor } from '../types/security';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

interface SystemArchitectureForceTopologyD3Props {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
}

type TopologyNodeTier = 'firewall' | 'dmz_gateway' | 'edr_node';
type LinkState = 'active' | 'degraded' | 'isolated';

interface TopologyGraphNode extends d3.SimulationNodeDatum {
  id: string;
  label: string;
  sublabel: string;
  tier: TopologyNodeTier;
  ip: string;
  status: 'nominal' | 'warning' | 'critical';
  metrics: {
    primaryLabel: string;
    primaryValue: string;
    secondaryLabel: string;
    secondaryValue: string;
    engine: string;
  };
}

interface TopologyGraphLink extends d3.SimulationLinkDatum<TopologyGraphNode> {
  id: string;
  source: string | TopologyGraphNode;
  target: string | TopologyGraphNode;
  state: LinkState;
  protocol: string;
  throughputMbps: number;
  latencyMs: number;
  packetLossPct: number;
}

const DMZ_GATEWAYS = [
  {
    id: 'dmz-gw-ztna-01',
    label: 'dmz-gw-ztna-01',
    sublabel: 'PQC-ZTNA Ingress Proxy',
    ip: '10.240.10.10',
    engine: 'OpenSSL 3.3 · X25519MLKEM768',
    throughputCapacity: '40 Gbps',
    activeSessions: '14,820 mTLS',
  },
  {
    id: 'dmz-gw-waf-02',
    label: 'dmz-gw-waf-02',
    sublabel: 'Internal API & WAF DMZ',
    ip: '10.240.10.20',
    engine: 'OWASP CRS 4.0 · Envoy eBPF',
    throughputCapacity: '60 Gbps',
    activeSessions: '28,410 req/s',
  },
  {
    id: 'dmz-gw-ot-03',
    label: 'dmz-gw-ot-03',
    sublabel: 'OT/ICS Purdue L3 Diode',
    ip: '10.240.20.30',
    engine: 'Modbus/IEC-104 Read-Only Proxy',
    throughputCapacity: '10 Gbps',
    activeSessions: '1,290 RTU flows',
  },
];

const TIER_COLORS: Record<TopologyNodeTier, { fill: string; stroke: string; badge: string; label: string }> = {
  firewall: {
    fill: '#083344',
    stroke: '#22d3ee',
    badge: 'text-cyan-300',
    label: 'Perimeter Firewall',
  },
  dmz_gateway: {
    fill: '#2e1065',
    stroke: '#a78bfa',
    badge: 'text-purple-300',
    label: 'Internal DMZ Gateway',
  },
  edr_node: {
    fill: '#064e3b',
    stroke: '#34d399',
    badge: 'text-emerald-300',
    label: 'EDR Sensor Node',
  },
};

const LINK_COLORS: Record<LinkState, string> = {
  active: '#22d3ee',
  degraded: '#f59e0b',
  isolated: '#ef4444',
};

export const SystemArchitectureForceTopologyD3: React.FC<
  SystemArchitectureForceTopologyD3Props
> = ({ firewalls, edrSensors }) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const simulationRef = useRef<d3.Simulation<TopologyGraphNode, TopologyGraphLink> | null>(null);

  const [tierFilter, setTierFilter] = useState<'all' | TopologyNodeTier>('all');
  const [linkStateFilter, setLinkStateFilter] = useState<'all' | LinkState>('all');
  const [isPhysicsPaused, setIsPhysicsPaused] = useState(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string | null>('dmz-gw-ztna-01');
  const [selectedLinkId, setSelectedLinkId] = useState<string | null>(null);
  const [isolatedLinkOverrides, setIsolatedLinkOverrides] = useState<Record<string, boolean>>({});
  const [layoutSeed, setLayoutSeed] = useState(0);

  // Build deterministic force-directed graph dataset from live Firewalls, DMZ Gateways, and EDR Sensors
  const { allNodes, allLinks } = useMemo(() => {
    const nodes: TopologyGraphNode[] = [];
    const links: TopologyGraphLink[] = [];

    const selectedFirewalls = firewalls.slice(0, 6);
    const selectedSensors = edrSensors.slice(0, 6);

    selectedFirewalls.forEach((fw) => {
      const status: TopologyGraphNode['status'] =
        fw.status === 'degraded'
          ? 'warning'
          : fw.status === 'monitoring'
            ? 'warning'
            : 'nominal';
      nodes.push({
        id: fw.id,
        label: fw.name,
        sublabel: fw.type.replace(/_/g, ' ').toUpperCase(),
        tier: 'firewall',
        ip: fw.ip,
        status,
        metrics: {
          primaryLabel: 'Blocked 24h',
          primaryValue: fw.blockedToday.toLocaleString(),
          secondaryLabel: 'Throughput / Rules',
          secondaryValue: `${(fw.throughputMbps / 1000).toFixed(1)} Gbps · ${fw.activeRulesCount} rules`,
          engine: `${fw.osVersion} (${fw.location})`,
        },
      });
    });

    DMZ_GATEWAYS.forEach((gw) => {
      nodes.push({
        id: gw.id,
        label: gw.label,
        sublabel: gw.sublabel,
        tier: 'dmz_gateway',
        ip: gw.ip,
        status: 'nominal',
        metrics: {
          primaryLabel: 'Active Sessions',
          primaryValue: gw.activeSessions,
          secondaryLabel: 'Link Capacity',
          secondaryValue: gw.throughputCapacity,
          engine: gw.engine,
        },
      });
    });

    selectedSensors.forEach((sensor) => {
      const status: TopologyGraphNode['status'] =
        sensor.status === 'quarantined'
          ? 'critical'
          : sensor.status === 'warning' || sensor.anomalyScore > 50
            ? 'warning'
            : 'nominal';
      nodes.push({
        id: sensor.id,
        label: sensor.hostname,
        sublabel: sensor.os,
        tier: 'edr_node',
        ip: sensor.ip,
        status,
        metrics: {
          primaryLabel: 'Anomaly Score',
          primaryValue: `${sensor.anomalyScore} / 100`,
          secondaryLabel: 'CPU / PIDs',
          secondaryValue: `${sensor.cpuUsage}% · ${sensor.activePidsCount} PIDs`,
          engine: sensor.kernelEngine,
        },
      });
    });

    // Connect Perimeter Firewalls -> Internal DMZ Gateways (dual-homed redundancy)
    selectedFirewalls.forEach((fw, idx) => {
      const primaryGw = DMZ_GATEWAYS[idx % DMZ_GATEWAYS.length];
      const secondaryGw = DMZ_GATEWAYS[(idx + 1) % DMZ_GATEWAYS.length];

      const baseState: LinkState =
        fw.status === 'degraded' ? 'degraded' : 'active';

      const primaryLinkId = `link-${fw.id}-${primaryGw.id}`;
      links.push({
        id: primaryLinkId,
        source: fw.id,
        target: primaryGw.id,
        state: isolatedLinkOverrides[primaryLinkId] ? 'isolated' : baseState,
        protocol: 'ML-KEM-768 mTLS / BGP ECMP',
        throughputMbps: Math.round(fw.throughputMbps * 0.68),
        latencyMs: Number(Math.max(0.4, fw.latencyMs * 0.85).toFixed(2)),
        packetLossPct: fw.packetLossPct,
      });

      if (idx % 2 === 0) {
        const backupLinkId = `link-${fw.id}-${secondaryGw.id}`;
        links.push({
          id: backupLinkId,
          source: fw.id,
          target: secondaryGw.id,
          state: isolatedLinkOverrides[backupLinkId]
            ? 'isolated'
            : fw.status === 'monitoring'
              ? 'degraded'
              : 'active',
          protocol: 'CARP / pfsync Failover',
          throughputMbps: Math.round(fw.throughputMbps * 0.32),
          latencyMs: Number(Math.max(0.6, fw.latencyMs * 1.15).toFixed(2)),
          packetLossPct: Number((fw.packetLossPct * 0.5).toFixed(3)),
        });
      }
    });

    // Connect Internal DMZ Gateways Mesh (HA State Sync)
    const dmzMeshPairs: [string, string, string][] = [
      ['dmz-gw-ztna-01', 'dmz-gw-waf-02', 'SPIFFE SVID East-West Sync'],
      ['dmz-gw-waf-02', 'dmz-gw-ot-03', 'Unidirectional OT Diode Mirror'],
    ];
    dmzMeshPairs.forEach(([src, tgt, proto]) => {
      const meshId = `link-${src}-${tgt}`;
      links.push({
        id: meshId,
        source: src,
        target: tgt,
        state: isolatedLinkOverrides[meshId] ? 'isolated' : 'active',
        protocol: proto,
        throughputMbps: 9400,
        latencyMs: 0.34,
        packetLossPct: 0,
      });
    });

    // Connect Internal DMZ Gateways -> EDR Sensor Nodes
    selectedSensors.forEach((sensor, idx) => {
      const targetGw = DMZ_GATEWAYS[idx % DMZ_GATEWAYS.length];
      const linkId = `link-${targetGw.id}-${sensor.id}`;
      const derivedState: LinkState =
        isolatedLinkOverrides[linkId] || sensor.status === 'quarantined'
          ? 'isolated'
          : sensor.status === 'warning' || sensor.anomalyScore > 50
            ? 'degraded'
            : 'active';

      links.push({
        id: linkId,
        source: targetGw.id,
        target: sensor.id,
        state: derivedState,
        protocol: 'eBPF Telemetry / NATS mTLS',
        throughputMbps: derivedState === 'isolated' ? 0 : 1240 + (idx * 210),
        latencyMs: Number(Math.max(0.5, sensor.latencyMs).toFixed(2)),
        packetLossPct: sensor.packetLossPct,
      });
    });

    return { allNodes: nodes, allLinks: links };
  }, [firewalls, edrSensors, isolatedLinkOverrides]);

  const linkStats = useMemo(() => {
    const active = allLinks.filter((l) => l.state === 'active').length;
    const degraded = allLinks.filter((l) => l.state === 'degraded').length;
    const isolated = allLinks.filter((l) => l.state === 'isolated').length;
    const totalThroughputGbps =
      allLinks.reduce((acc, l) => acc + (l.state === 'isolated' ? 0 : l.throughputMbps), 0) /
      1000;
    return {
      active,
      degraded,
      isolated,
      total: allLinks.length,
      totalThroughputGbps: Number(totalThroughputGbps.toFixed(1)),
    };
  }, [allLinks]);

  // Render D3 Force-Directed Graph
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 980;
    const height = 470;

    // Clone mutable simulation copies
    const simNodes: TopologyGraphNode[] = allNodes.map((n, idx) => {
      const targetX =
        n.tier === 'firewall'
          ? width * 0.17
          : n.tier === 'dmz_gateway'
            ? width * 0.5
            : width * 0.83;
      return {
        ...n,
        x: targetX + (((idx % 3) - 1) * 18),
        y: height * 0.2 + ((idx % 5) * (height * 0.15)),
      };
    });

    const nodeById = new Map(simNodes.map((n) => [n.id, n]));
    const simLinks: TopologyGraphLink[] = allLinks
      .filter((l) => {
        const srcId = typeof l.source === 'string' ? l.source : l.source.id;
        const tgtId = typeof l.target === 'string' ? l.target : l.target.id;
        return nodeById.has(srcId) && nodeById.has(tgtId);
      })
      .map((l) => ({ ...l }));

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    // Defs for directional arrow markers and subtle grid
    const defs = svg.append('defs');

    const gridPattern = defs
      .append('pattern')
      .attr('id', 'force-topo-grid')
      .attr('width', 36)
      .attr('height', 36)
      .attr('patternUnits', 'userSpaceOnUse');
    gridPattern
      .append('path')
      .attr('d', 'M 36 0 L 0 0 0 36')
      .attr('fill', 'none')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 0.6)
      .attr('stroke-opacity', 0.45);

    (Object.keys(LINK_COLORS) as LinkState[]).forEach((state) => {
      defs
        .append('marker')
        .attr('id', `force-arrow-${state}`)
        .attr('viewBox', '0 -4 8 8')
        .attr('refX', 26)
        .attr('refY', 0)
        .attr('markerWidth', 6)
        .attr('markerHeight', 6)
        .attr('orient', 'auto')
        .append('path')
        .attr('d', 'M0,-4L8,0L0,4')
        .attr('fill', LINK_COLORS[state]);
    });

    const particleGlow = defs
      .append('filter')
      .attr('id', 'force-tunnel-particle-glow')
      .attr('x', '-80%')
      .attr('y', '-80%')
      .attr('width', '260%')
      .attr('height', '260%');
    particleGlow
      .append('feGaussianBlur')
      .attr('stdDeviation', 2)
      .attr('result', 'blur');
    const glowMerge = particleGlow.append('feMerge');
    glowMerge.append('feMergeNode').attr('in', 'blur');
    glowMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    // Background grid
    svg
      .append('rect')
      .attr('width', width)
      .attr('height', height)
      .attr('fill', '#020617');
    svg
      .append('rect')
      .attr('width', width)
      .attr('height', height)
      .attr('fill', 'url(#force-topo-grid)');

    // Main zoomable container
    const rootG = svg.append('g').attr('class', 'force-topo-root');

    // Subtle zone backdrop guides inside the zoomable space
    const zoneSpecs = [
      { x: 24, w: 280, label: 'PERIMETER FIREWALLS', color: '#0891b2' },
      { x: 344, w: 292, label: 'INTERNAL DMZ GATEWAYS', color: '#7c3aed' },
      { x: 676, w: 280, label: 'EDR SENSOR NODES', color: '#059669' },
    ];

    const zoneGroup = rootG.append('g').attr('class', 'zone-guides');
    zoneSpecs.forEach((z) => {
      zoneGroup
        .append('rect')
        .attr('x', z.x)
        .attr('y', 18)
        .attr('width', z.w)
        .attr('height', height - 36)
        .attr('rx', 10)
        .attr('fill', z.color)
        .attr('fill-opacity', 0.05)
        .attr('stroke', z.color)
        .attr('stroke-opacity', 0.25)
        .attr('stroke-dasharray', '4 4');

      zoneGroup
        .append('text')
        .attr('x', z.x + z.w / 2)
        .attr('y', 36)
        .attr('text-anchor', 'middle')
        .attr('fill', z.color)
        .attr('font-size', 10)
        .attr('font-family', 'ui-monospace, monospace')
        .attr('font-weight', 700)
        .text(z.label);
    });

    // Links layer
    const linkGroup = rootG.append('g').attr('class', 'links-layer');
    const linkSelection = linkGroup
      .selectAll<SVGLineElement, TopologyGraphLink>('line')
      .data(simLinks, (d) => d.id)
      .join('line')
      .attr('stroke', (d) => LINK_COLORS[d.state])
      .attr('stroke-width', (d) =>
        d.id === selectedLinkId ? 3.5 : d.state === 'active' ? 2.1 : 2.3
      )
      .attr('stroke-opacity', (d) => {
        if (linkStateFilter !== 'all' && d.state !== linkStateFilter) return 0.14;
        return d.state === 'isolated' ? 0.65 : 0.92;
      })
      .attr('class', (d) => {
        if (linkStateFilter !== 'all' && d.state !== linkStateFilter) return '';
        if (d.state === 'active') return 'packet-flow-stream cursor-pointer';
        if (d.state === 'degraded') return 'packet-flow-stream-degraded cursor-pointer';
        return 'cursor-pointer';
      })
      .attr('stroke-dasharray', (d) => (d.state === 'isolated' ? '3 6' : null))
      .attr('marker-end', (d) => `url(#force-arrow-${d.state})`)
      .on('click', (event, d) => {
        event.stopPropagation();
        setSelectedLinkId(d.id);
        setSelectedNodeId(null);
      });

    // High-FPS Multi-Gigabit Encrypted Tunnel SVG Particles layer
    interface ForceTunnelParticle {
      link: TopologyGraphLink;
      phase: number;
      speed: number;
      direction: 1 | -1;
      isAck: boolean;
      color: string;
    }

    const activeParticles: ForceTunnelParticle[] = [];
    simLinks.forEach((lnk, idx) => {
      if (lnk.state === 'isolated') return;
      if (linkStateFilter !== 'all' && lnk.state !== linkStateFilter) return;
      const forwardCount = lnk.state === 'active' ? 3 : 2;
      const baseSpeed = lnk.state === 'active' ? 0.38 + (idx % 3) * 0.08 : 0.22;
      const fwdColor = lnk.state === 'active' ? (idx % 2 === 0 ? '#22d3ee' : '#a78bfa') : '#fbbf24';
      for (let p = 0; p < forwardCount; p++) {
        activeParticles.push({
          link: lnk,
          phase: p / forwardCount,
          speed: baseSpeed,
          direction: 1,
          isAck: false,
          color: fwdColor,
        });
      }
      activeParticles.push({
        link: lnk,
        phase: 0.5,
        speed: baseSpeed * 0.78,
        direction: -1,
        isAck: true,
        color: lnk.state === 'active' ? '#34d399' : '#f59e0b',
      });
    });

    const particleGroup = rootG
      .append('g')
      .attr('class', 'tunnel-particles-layer')
      .attr('filter', 'url(#force-tunnel-particle-glow)')
      .style('pointer-events', 'none');

    const particleSelection = particleGroup
      .selectAll<SVGEllipseElement, ForceTunnelParticle>('ellipse')
      .data(activeParticles)
      .join('ellipse')
      .attr('rx', (p) => (p.isAck ? 3.2 : 5.8))
      .attr('ry', (p) => (p.isAck ? 1.3 : 2.0))
      .attr('fill', (p) => p.color)
      .attr('fill-opacity', (p) => (p.isAck ? 0.8 : 0.94));

    // Link midpoint latency/state badges
    const linkLabelGroup = rootG.append('g').attr('class', 'link-labels-layer');
    const linkLabelSelection = linkLabelGroup
      .selectAll<SVGTextElement, TopologyGraphLink>('text')
      .data(simLinks, (d) => d.id)
      .join('text')
      .attr('font-size', 8.5)
      .attr('font-family', 'ui-monospace, monospace')
      .attr('text-anchor', 'middle')
      .attr('fill', (d) =>
        d.state === 'isolated'
          ? '#fca5a5'
          : d.state === 'degraded'
            ? '#fcd34d'
            : '#94a3b8'
      )
      .attr('opacity', (d) =>
        linkStateFilter !== 'all' && d.state !== linkStateFilter ? 0.15 : 0.85
      )
      .style('pointer-events', 'none')
      .text((d) =>
        d.state === 'isolated'
          ? 'ISOLATED'
          : `${d.latencyMs}ms`
      );

    // Nodes layer
    const nodeGroup = rootG.append('g').attr('class', 'nodes-layer');
    const nodeSelection = nodeGroup
      .selectAll<SVGGElement, TopologyGraphNode>('g')
      .data(simNodes, (d) => d.id)
      .join('g')
      .attr('class', 'cursor-grab active:cursor-grabbing')
      .attr('opacity', (d) =>
        tierFilter !== 'all' && d.tier !== tierFilter ? 0.25 : 1
      )
      .on('click', (event, d) => {
        event.stopPropagation();
        setSelectedNodeId(d.id);
        setSelectedLinkId(null);
      })
      .on('dblclick', (event, d) => {
        event.stopPropagation();
        d.fx = null;
        d.fy = null;
        simulationRef.current?.alphaTarget(0.15).restart();
        window.setTimeout(() => {
          simulationRef.current?.alphaTarget(0);
        }, 250);
      });

    // Pulsing halo ring for live status feedback
    nodeSelection
      .append('circle')
      .attr('r', (d) => (d.tier === 'dmz_gateway' ? 23 : 19))
      .attr('fill', 'none')
      .attr('stroke', (d) =>
        d.status === 'critical'
          ? '#ef4444'
          : d.status === 'warning'
            ? '#f59e0b'
            : TIER_COLORS[d.tier].stroke
      )
      .attr('stroke-width', 1.4)
      .attr('class', 'svg-node-pulse-ring');

    // Main node circle
    nodeSelection
      .append('circle')
      .attr('r', (d) => (d.tier === 'dmz_gateway' ? 22 : 18))
      .attr('fill', (d) => TIER_COLORS[d.tier].fill)
      .attr('stroke', (d) =>
        d.id === selectedNodeId
          ? '#f8fafc'
          : d.status === 'critical'
            ? '#ef4444'
            : d.status === 'warning'
              ? '#f59e0b'
              : TIER_COLORS[d.tier].stroke
      )
      .attr('stroke-width', (d) => (d.id === selectedNodeId ? 3 : 2));

    // Inner tier monogram
    nodeSelection
      .append('text')
      .attr('text-anchor', 'middle')
      .attr('dy', '0.35em')
      .attr('fill', '#f8fafc')
      .attr('font-size', (d) => (d.tier === 'dmz_gateway' ? 10 : 9))
      .attr('font-family', 'ui-monospace, monospace')
      .attr('font-weight', 700)
      .style('pointer-events', 'none')
      .text((d) =>
        d.tier === 'firewall' ? 'FW' : d.tier === 'dmz_gateway' ? 'DMZ' : 'EDR'
      );

    // Node hostname label
    nodeSelection
      .append('text')
      .attr('y', (d) => (d.tier === 'dmz_gateway' ? 35 : 31))
      .attr('text-anchor', 'middle')
      .attr('fill', '#e2e8f0')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, monospace')
      .attr('font-weight', 600)
      .style('pointer-events', 'none')
      .text((d) => d.label);

    // Node IP sublabel
    nodeSelection
      .append('text')
      .attr('y', (d) => (d.tier === 'dmz_gateway' ? 46 : 42))
      .attr('text-anchor', 'middle')
      .attr('fill', '#94a3b8')
      .attr('font-size', 8.5)
      .attr('font-family', 'ui-monospace, monospace')
      .style('pointer-events', 'none')
      .text((d) => d.ip);

    // Force-directed physics simulation anchored loosely by architectural tier columns
    const simulation = d3
      .forceSimulation<TopologyGraphNode>(simNodes)
      .force(
        'link',
        d3
          .forceLink<TopologyGraphNode, TopologyGraphLink>(simLinks)
          .id((d) => d.id)
          .distance(170)
          .strength(0.35)
      )
      .force('charge', d3.forceManyBody().strength(-340))
      .force(
        'x',
        d3
          .forceX<TopologyGraphNode>((d) =>
            d.tier === 'firewall'
              ? width * 0.17
              : d.tier === 'dmz_gateway'
                ? width * 0.5
                : width * 0.83
          )
          .strength(0.55)
      )
      .force('y', d3.forceY<TopologyGraphNode>(height / 2 + 6).strength(0.14))
      .force(
        'collide',
        d3.forceCollide<TopologyGraphNode>((d) => (d.tier === 'dmz_gateway' ? 50 : 44))
      );

    simulationRef.current = simulation;

    simulation.on('tick', () => {
      // Keep nodes softly bounded inside canvas viewport
      simNodes.forEach((d) => {
        d.x = Math.max(58, Math.min(width - 58, d.x ?? width / 2));
        d.y = Math.max(66, Math.min(height - 54, d.y ?? height / 2));
      });

      linkSelection
        .attr('x1', (d) => (d.source as TopologyGraphNode).x ?? 0)
        .attr('y1', (d) => (d.source as TopologyGraphNode).y ?? 0)
        .attr('x2', (d) => (d.target as TopologyGraphNode).x ?? 0)
        .attr('y2', (d) => (d.target as TopologyGraphNode).y ?? 0);

      linkLabelSelection
        .attr(
          'x',
          (d) =>
            (((d.source as TopologyGraphNode).x ?? 0) +
              ((d.target as TopologyGraphNode).x ?? 0)) /
            2
        )
        .attr(
          'y',
          (d) =>
            (((d.source as TopologyGraphNode).y ?? 0) +
              ((d.target as TopologyGraphNode).y ?? 0)) /
              2 -
            5
        );

      nodeSelection.attr('transform', (d) => `translate(${d.x ?? 0},${d.y ?? 0})`);
    });

    // Drag interactions
    const dragBehavior = d3
      .drag<SVGGElement, TopologyGraphNode>()
      .on('start', (event, d) => {
        if (!event.active) simulation.alphaTarget(0.25).restart();
        d.fx = d.x;
        d.fy = d.y;
      })
      .on('drag', (event, d) => {
        d.fx = event.x;
        d.fy = event.y;
      })
      .on('end', (event, d) => {
        if (!event.active) simulation.alphaTarget(0);
        // Pin node where analyst placed it (double-click to unpin)
        d.fx = d.x;
        d.fy = d.y;
      });

    nodeSelection.call(dragBehavior);

    // Zoom & pan
    const zoomBehavior = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([0.65, 2.2])
      .on('zoom', (event) => {
        rootG.attr('transform', event.transform);
      });

    zoomBehaviorRef.current = zoomBehavior;
    svg.call(zoomBehavior);

    if (isPhysicsPaused) {
      simulation.stop();
    }

    // 60fps requestAnimationFrame SVG encrypted tunnel particle animator
    let particleRafId = 0;
    let lastTs = performance.now();
    const reduceMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    const animateTunnelParticles = (now: number) => {
      const dtSec = Math.min(0.05, Math.max(0.001, (now - lastTs) / 1000));
      lastTs = now;

      particleSelection.attr('transform', (p) => {
        p.phase = (p.phase + dtSec * p.speed) % 1;
        const t = p.direction === 1 ? p.phase : 1 - p.phase;
        const src = p.link.source as TopologyGraphNode;
        const dst = p.link.target as TopologyGraphNode;
        const x1 = src.x ?? 0;
        const y1 = src.y ?? 0;
        const x2 = dst.x ?? 0;
        const y2 = dst.y ?? 0;
        const px = x1 + (x2 - x1) * t;
        const py = y1 + (y2 - y1) * t;
        const angleDeg =
          (Math.atan2((y2 - y1) * p.direction, (x2 - x1) * p.direction) * 180) / Math.PI;
        return `translate(${px.toFixed(2)},${py.toFixed(2)}) rotate(${angleDeg.toFixed(1)})`;
      });

      particleRafId = requestAnimationFrame(animateTunnelParticles);
    };

    if (!reduceMotion && activeParticles.length > 0) {
      particleRafId = requestAnimationFrame(animateTunnelParticles);
    } else {
      particleGroup.attr('display', 'none');
    }

    return () => {
      simulation.stop();
      if (particleRafId) cancelAnimationFrame(particleRafId);
    };
  }, [allNodes, allLinks, tierFilter, linkStateFilter, selectedNodeId, selectedLinkId, layoutSeed, isPhysicsPaused]);

  const handleZoom = (factor: number) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(220)
      .call(zoomBehaviorRef.current.scaleBy, factor);
  };

  const handleResetView = () => {
    if (svgRef.current && zoomBehaviorRef.current) {
      d3.select(svgRef.current)
        .transition()
        .duration(250)
        .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
    }
    setIsPhysicsPaused(false);
    setLayoutSeed((s) => s + 1);
  };

  const togglePausePhysics = () => {
    setIsPhysicsPaused((prev) => {
      const next = !prev;
      if (next) {
        simulationRef.current?.stop();
      } else {
        simulationRef.current?.alpha(0.3).restart();
      }
      return next;
    });
  };

  const toggleLinkIsolation = (linkId: string) => {
    setIsolatedLinkOverrides((prev) => ({
      ...prev,
      [linkId]: !prev[linkId],
    }));
  };

  const selectedNode = useMemo(
    () => allNodes.find((n) => n.id === selectedNodeId) || null,
    [allNodes, selectedNodeId]
  );

  const selectedLink = useMemo(
    () => allLinks.find((l) => l.id === selectedLinkId) || null,
    [allLinks, selectedLinkId]
  );

  const connectedLinksForSelectedNode = useMemo(() => {
    if (!selectedNode) return [];
    return allLinks.filter((l) => {
      const src = typeof l.source === 'string' ? l.source : l.source.id;
      const tgt = typeof l.target === 'string' ? l.target : l.target.id;
      return src === selectedNode.id || tgt === selectedNode.id;
    });
  }, [allLinks, selectedNode]);

  return (
    <section
      aria-label="Interactive Force-Directed Network Topology Graph"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400 shrink-0" />
            <h2 className="text-base font-semibold text-slate-100">
              Live Force-Directed Network Topology — Perimeter Firewalls, DMZ Gateways &amp; EDR Nodes
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Interactive D3.js physics graph streaming real-time link states across ingress firewalls, internal DMZ gateways, and kernel EDR endpoints. Drag nodes to rearrange, double-click to release, or click any link to inspect or isolate.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          {/* Tier Filter */}
          <div className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800">
            {(
              [
                { id: 'all', label: 'All Tiers' },
                { id: 'firewall', label: 'Firewalls' },
                { id: 'dmz_gateway', label: 'DMZ' },
                { id: 'edr_node', label: 'EDR' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setTierFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  tierFilter === opt.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Link State Filter */}
          <select
            aria-label="Filter topology links by state"
            value={linkStateFilter}
            onChange={(e) => setLinkStateFilter(e.target.value as 'all' | LinkState)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            <option value="all">All Link States ({linkStats.total})</option>
            <option value="active">Active / Streaming ({linkStats.active})</option>
            <option value="degraded">Degraded / Warning ({linkStats.degraded})</option>
            <option value="isolated">Isolated / Quarantined ({linkStats.isolated})</option>
          </select>

          {/* Zoom & Physics Controls */}
          <div className="inline-flex items-center gap-1">
            <button
              type="button"
              onClick={() => handleZoom(1.2)}
              className="p-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
              title="Zoom in"
              aria-label="Zoom in topology graph"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => handleZoom(0.84)}
              className="p-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
              title="Zoom out"
              aria-label="Zoom out topology graph"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={togglePausePhysics}
              className="p-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
              title={isPhysicsPaused ? 'Resume force simulation' : 'Pause force simulation'}
              aria-label={isPhysicsPaused ? 'Resume force simulation' : 'Pause force simulation'}
            >
              {isPhysicsPaused ? <Play className="w-3.5 h-3.5 text-emerald-400" /> : <Pause className="w-3.5 h-3.5 text-cyan-400" />}
            </button>
            <button
              type="button"
              onClick={handleResetView}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
              title="Reset layout and zoom"
            >
              <RotateCcw className="w-3.5 h-3.5" />
              <span>Reset</span>
            </button>
          </div>

          {/* Export Live Force Topology as SVG or ArchiMate 3.1 Open Exchange XML */}
          <DiagramExportButtons
            svgRef={svgRef}
            filenameBase="aegiscore_system_architecture_force_topology"
            svgBackground="#020617"
            svgTitle="AegisCore System Architecture Force-Directed Topology"
            testIdPrefix="force-topology-export"
            getArchimateModel={(): ArchimateModelSpec => {
              const tierCounters = { firewall: 0, dmz_gateway: 0, edr_node: 0 };
              return {
                modelId: 'aegiscore-system-architecture-topology',
                modelName: 'AegisCore System Architecture Network & EDR Topology',
                documentation: `Live 3-tier security topology spanning ${allNodes.length} nodes (Perimeter Firewalls, Internal DMZ Gateways, EDR Sensors) and ${allLinks.length} mTLS/BGP/eBPF telemetry links (${linkStats.totalThroughputGbps} Gbps).`,
                viewName: 'Perimeter Firewalls -> DMZ Gateways -> EDR Sensors',
                nodes: allNodes.map((n) => {
                  const rowIdx = tierCounters[n.tier]++;
                  const x = n.tier === 'firewall' ? 40 : n.tier === 'dmz_gateway' ? 370 : 700;
                  const y = 40 + rowIdx * 98;
                  const archType =
                    n.tier === 'firewall'
                      ? ('Device' as const)
                      : n.tier === 'dmz_gateway'
                        ? ('SystemSoftware' as const)
                        : ('Node' as const);
                  const fillRgb: [number, number, number] =
                    n.status === 'critical'
                      ? [255, 228, 230]
                      : n.status === 'warning'
                        ? [254, 243, 199]
                        : n.tier === 'firewall'
                          ? [207, 250, 254]
                          : n.tier === 'dmz_gateway'
                            ? [237, 233, 254]
                            : [209, 250, 229];
                  const lineRgb: [number, number, number] =
                    n.status === 'critical'
                      ? [225, 29, 72]
                      : n.status === 'warning'
                        ? [217, 119, 6]
                        : n.tier === 'firewall'
                          ? [8, 145, 178]
                          : n.tier === 'dmz_gateway'
                            ? [124, 58, 237]
                            : [16, 185, 129];
                  return {
                    id: n.id,
                    name: `${n.label} (${n.ip})`,
                    type: archType,
                    documentation: `${n.sublabel} — Engine: ${n.metrics.engine}. ${n.metrics.primaryLabel}: ${n.metrics.primaryValue}, ${n.metrics.secondaryLabel}: ${n.metrics.secondaryValue}.`,
                    x,
                    y,
                    w: 240,
                    h: 76,
                    fillRgb,
                    lineRgb,
                    properties: {
                      Tier: n.tier,
                      IP: n.ip,
                      Status: n.status,
                      Engine: n.metrics.engine,
                    },
                  };
                }),
                relationships: allLinks.map((l) => {
                  const srcId = typeof l.source === 'string' ? l.source : l.source.id;
                  const tgtId = typeof l.target === 'string' ? l.target : l.target.id;
                  return {
                    id: l.id,
                    type: l.state === 'isolated' ? ('Association' as const) : ('Flow' as const),
                    sourceId: srcId,
                    targetId: tgtId,
                    name: `${l.protocol} (${l.state.toUpperCase()} · ${l.throughputMbps} Mbps)`,
                    documentation: `Latency ${l.latencyMs}ms, Loss ${l.packetLossPct}%`,
                  };
                }),
              };
            }}
          />
        </div>
      </div>

      {/* Live Link State Telemetry Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-[10px] text-slate-500">Active Encrypted Links</div>
            <div className="text-lg font-bold text-cyan-300 tabular-nums mt-0.5">
              {linkStats.active} / {linkStats.total}
            </div>
          </div>
          <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 conn-indicator-cyan shrink-0" />
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-[10px] text-slate-500">Degraded / Elevated</div>
            <div className="text-lg font-bold text-amber-400 tabular-nums mt-0.5">
              {linkStats.degraded}
            </div>
          </div>
          <span
            className={`w-2.5 h-2.5 rounded-full shrink-0 ${
              linkStats.degraded > 0
                ? 'bg-amber-400 conn-indicator-warning'
                : 'bg-emerald-400 conn-indicator-nominal'
            }`}
          />
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-[10px] text-slate-500">Isolated / Quarantined</div>
            <div className="text-lg font-bold text-rose-400 tabular-nums mt-0.5">
              {linkStats.isolated}
            </div>
          </div>
          <span
            className={`w-2.5 h-2.5 rounded-full shrink-0 ${
              linkStats.isolated > 0
                ? 'bg-red-500 conn-indicator-critical'
                : 'bg-emerald-400 conn-indicator-nominal'
            }`}
          />
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex items-center justify-between">
          <div>
            <div className="text-[10px] text-slate-500">Live Mesh Throughput</div>
            <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
              {linkStats.totalThroughputGbps} Gbps
            </div>
          </div>
          <Activity className="w-4 h-4 text-emerald-400 shrink-0" />
        </div>
      </div>

      {/* Main Force-Directed Canvas + Inspector Split */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-8 rounded-xl bg-slate-950 border border-slate-800 overflow-hidden relative">
          <svg
            ref={svgRef}
            data-theme-aware="true"
            viewBox="0 0 980 470"
            className="w-full h-[430px] block select-none"
          />

          {/* Compact Legend Bar */}
          <div className="px-4 py-2.5 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <div className="flex flex-wrap items-center gap-4">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 conn-indicator-cyan" />
                Active Flow
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-400 conn-indicator-warning" />
                Degraded Link
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-red-500 conn-indicator-critical" />
                Isolated / Quarantined
              </span>
            </div>
            <span className="text-slate-500">
              Drag to pin · Double-click node to release · Scroll to zoom
            </span>
          </div>
        </div>

        {/* Right 4 cols: Real-Time Node & Link State Inspector */}
        <div className="xl:col-span-4 rounded-xl bg-slate-950 border border-slate-800 p-4 flex flex-col justify-between gap-4">
          {selectedLink ? (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-800">
                <div>
                  <div className="text-[11px] font-mono text-cyan-400">
                    Link Telemetry Inspector
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-0.5 font-mono">
                    {typeof selectedLink.source === 'string'
                      ? selectedLink.source
                      : selectedLink.source.id}{' '}
                    →{' '}
                    {typeof selectedLink.target === 'string'
                      ? selectedLink.target
                      : selectedLink.target.id}
                  </h3>
                </div>
                <span
                  className={`text-[11px] font-mono font-semibold uppercase ${
                    selectedLink.state === 'active'
                      ? 'text-emerald-400'
                      : selectedLink.state === 'degraded'
                        ? 'text-amber-400'
                        : 'text-rose-400'
                  }`}
                >
                  {selectedLink.state}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2.5 font-mono text-xs">
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Protocol / Auth</div>
                  <div className="text-slate-200 font-semibold mt-0.5 text-[11px]">
                    {selectedLink.protocol}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Throughput</div>
                  <div className="text-cyan-300 font-bold tabular-nums mt-0.5">
                    {selectedLink.throughputMbps.toLocaleString()} Mbps
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-500">RTT Latency</div>
                  <div className="text-slate-100 font-bold tabular-nums mt-0.5">
                    {selectedLink.latencyMs} ms
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Packet Loss</div>
                  <div className="text-slate-100 font-bold tabular-nums mt-0.5">
                    {selectedLink.packetLossPct}%
                  </div>
                </div>
              </div>

              <button
                type="button"
                onClick={() => toggleLinkIsolation(selectedLink.id)}
                className={`w-full py-2 px-3 rounded-lg text-xs font-mono font-semibold inline-flex items-center justify-center gap-2 transition-colors cursor-pointer ${
                  selectedLink.state === 'isolated'
                    ? 'bg-emerald-600 hover:bg-emerald-500 text-white'
                    : 'bg-rose-950/70 hover:bg-rose-900 text-rose-200 border border-rose-700'
                }`}
              >
                {selectedLink.state === 'isolated' ? (
                  <>
                    <Link2 className="w-3.5 h-3.5" />
                    <span>Re-establish Encrypted Link</span>
                  </>
                ) : (
                  <>
                    <Unlink className="w-3.5 h-3.5" />
                    <span>Simulate Emergency Link Isolation</span>
                  </>
                )}
              </button>
            </div>
          ) : selectedNode ? (
            <div className="space-y-4">
              <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-800">
                <div className="min-w-0">
                  <div className={`text-[11px] font-mono ${TIER_COLORS[selectedNode.tier].badge}`}>
                    {TIER_COLORS[selectedNode.tier].label}
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 truncate mt-0.5">
                    {selectedNode.label}
                  </h3>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                    {selectedNode.ip} · {selectedNode.sublabel}
                  </div>
                </div>
                <span
                  className={`w-2.5 h-2.5 rounded-full shrink-0 mt-1 ${
                    selectedNode.status === 'critical'
                      ? 'bg-red-500 conn-indicator-critical'
                      : selectedNode.status === 'warning'
                        ? 'bg-amber-400 conn-indicator-warning'
                        : 'bg-emerald-400 conn-indicator-nominal'
                  }`}
                  title={`Status: ${selectedNode.status}`}
                />
              </div>

              <div className="grid grid-cols-2 gap-2.5 font-mono text-xs">
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-500">{selectedNode.metrics.primaryLabel}</div>
                  <div className="text-cyan-300 font-bold tabular-nums mt-0.5">
                    {selectedNode.metrics.primaryValue}
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-500">{selectedNode.metrics.secondaryLabel}</div>
                  <div className="text-slate-100 font-semibold tabular-nums mt-0.5 text-[11px]">
                    {selectedNode.metrics.secondaryValue}
                  </div>
                </div>
              </div>

              <div className="text-[11px] font-mono text-slate-400 bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                <span className="text-slate-500 block text-[10px]">Runtime / Cryptographic Engine</span>
                <span className="text-slate-200">{selectedNode.metrics.engine}</span>
              </div>

              <div className="space-y-2">
                <div className="text-[11px] font-mono text-slate-400 flex items-center justify-between">
                  <span>Connected Links ({connectedLinksForSelectedNode.length})</span>
                  <span className="text-slate-500">Click to toggle isolation</span>
                </div>
                <div className="space-y-1.5 max-h-44 overflow-y-auto pr-1">
                  {connectedLinksForSelectedNode.map((link) => {
                    const src = typeof link.source === 'string' ? link.source : link.source.id;
                    const tgt = typeof link.target === 'string' ? link.target : link.target.id;
                    const peerId = src === selectedNode.id ? tgt : src;
                    const peerNode = allNodes.find((n) => n.id === peerId);
                    return (
                      <div
                        key={link.id}
                        className="p-2 rounded-lg bg-slate-900 border border-slate-800 flex items-center justify-between gap-2 text-[11px] font-mono"
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span
                              className={`w-2 h-2 rounded-full shrink-0 ${
                                link.state === 'isolated'
                                  ? 'bg-red-500 conn-indicator-critical'
                                  : link.state === 'degraded'
                                    ? 'bg-amber-400 conn-indicator-warning'
                                    : 'bg-cyan-400 conn-indicator-cyan'
                              }`}
                            />
                            <span className="text-slate-200 font-semibold truncate">
                              {peerNode?.label || peerId}
                            </span>
                          </div>
                          <div className="text-[10px] text-slate-500 tabular-nums pl-3.5">
                            {link.state === 'isolated'
                              ? 'Traffic Dropped (Isolated)'
                              : `${link.latencyMs}ms · ${link.throughputMbps.toLocaleString()} Mbps`}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() => toggleLinkIsolation(link.id)}
                          className={`px-2 py-1 rounded text-[10px] font-semibold border transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                            link.state === 'isolated'
                              ? 'bg-emerald-950/70 text-emerald-300 border-emerald-800 hover:bg-emerald-900'
                              : 'bg-slate-950 text-slate-300 border-slate-700 hover:border-rose-700 hover:text-rose-300'
                          }`}
                        >
                          {link.state === 'isolated' ? 'Restore' : 'Isolate'}
                        </button>
                      </div>
                    );
                  })}
                </div>
              </div>
            </div>
          ) : (
            <div className="h-full flex flex-col items-center justify-center text-center text-xs text-slate-400 space-y-2 py-8">
              <Shield className="w-6 h-6 text-cyan-400" />
              <div className="font-semibold text-slate-200">Select a Node or Link</div>
              <p className="text-[11px] max-w-xs">
                Click any perimeter firewall, DMZ gateway, EDR sensor, or packet flow link to inspect live metrics and toggle link isolation.
              </p>
            </div>
          )}

          {/* Tier Summary Footer */}
          <div className="pt-3 border-t border-slate-800 grid grid-cols-3 gap-2 text-[11px] font-mono text-center">
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <Shield className="w-3.5 h-3.5 text-cyan-400 mx-auto mb-1" />
              <div className="font-bold text-slate-100 tabular-nums">
                {allNodes.filter((n) => n.tier === 'firewall').length}
              </div>
              <div className="text-[10px] text-slate-500">Firewalls</div>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <Server className="w-3.5 h-3.5 text-purple-400 mx-auto mb-1" />
              <div className="font-bold text-slate-100 tabular-nums">
                {allNodes.filter((n) => n.tier === 'dmz_gateway').length}
              </div>
              <div className="text-[10px] text-slate-500">DMZ GWs</div>
            </div>
            <div className="p-2 rounded bg-slate-900 border border-slate-800">
              <Cpu className="w-3.5 h-3.5 text-emerald-400 mx-auto mb-1" />
              <div className="font-bold text-slate-100 tabular-nums">
                {allNodes.filter((n) => n.tier === 'edr_node').length}
              </div>
              <div className="text-[10px] text-slate-500">EDR Nodes</div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
