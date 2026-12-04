import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Radio,
  AlertTriangle,
  RefreshCw,
  ShieldCheck,
  Layers,
  Activity,
  CheckCircle2,
  GitBranch,
  Zap,
} from 'lucide-react';

interface FiberDcNode {
  id: string;
  label: string;
  facility: string;
  city: string;
  role: 'DC_PRIMARY' | 'DC_SECONDARY' | 'EVPN_RR' | 'SUBSEA_CLS';
  x: number;
  y: number;
  asn: string;
  vtepLoopback: string;
  vnisHosted: string[];
  qkdEnabled: boolean;
}

interface DarkFiberSpan {
  id: string;
  name: string;
  from: string;
  to: string;
  corridor: 'PRIMARY_NORTH' | 'SECONDARY_SOUTH' | 'EVPN_CONTROL' | 'SUBSEA_RING';
  carrier: string;
  distanceKm: number;
  baseLatencyMs: number;
  wavelengths: string;
  vxlanEvpnPayload: string;
  protectionMs: number;
  controlPointOffset: { dx: number; dy: number };
}

type FailureScenarioId = 'NOMINAL' | 'CUT_NORTH_FIBER' | 'CUT_SOUTH_FIBER' | 'RR1_OUTAGE';

const FIBER_DC_NODES: FiberDcNode[] = [
  {
    id: 'dc-par-pa4',
    label: 'Paris PA4 (DC-1)',
    facility: 'Equinix PA4 · SecNumCloud',
    city: 'Paris, FR',
    role: 'DC_PRIMARY',
    x: 155,
    y: 225,
    asn: 'AS 65101',
    vtepLoopback: '198.18.1.1/32',
    vnisHosted: ['VNI 10010 (Finance)', 'VNI 20040 (OT/ICS)', 'VNI 30099 (ZTNA)'],
    qkdEnabled: true,
  },
  {
    id: 'dc-ams-am5',
    label: 'Amsterdam AM5',
    facility: 'Equinix AM5 · North Ring',
    city: 'Amsterdam, NL',
    role: 'DC_SECONDARY',
    x: 470,
    y: 90,
    asn: 'AS 65102',
    vtepLoopback: '198.18.2.1/32',
    vnisHosted: ['VNI 10010 (Finance)', 'VNI 30099 (ZTNA)'],
    qkdEnabled: true,
  },
  {
    id: 'evpn-rr-01',
    label: 'EVPN BGP RR-1',
    facility: 'Frankfurt Interxion FRA14',
    city: 'Frankfurt, DE',
    role: 'EVPN_RR',
    x: 470,
    y: 225,
    asn: 'AS 65000 (RR)',
    vtepLoopback: '198.18.0.11/32',
    vnisHosted: ['Type-2 MAC/IP', 'Type-5 Prefix', 'RPKI/BGPsec'],
    qkdEnabled: true,
  },
  {
    id: 'dc-zrh-zh4',
    label: 'Zurich ZH4',
    facility: 'Equinix ZH4 · South Vault',
    city: 'Zurich, CH',
    role: 'DC_SECONDARY',
    x: 470,
    y: 360,
    asn: 'AS 65103',
    vtepLoopback: '198.18.3.1/32',
    vnisHosted: ['VNI 10010 (Finance)', 'VNI 20040 (OT/ICS)'],
    qkdEnabled: true,
  },
  {
    id: 'dc-fra-fr5',
    label: 'Frankfurt FR5 (DC-2)',
    facility: 'Equinix FR5 · Active-Active',
    city: 'Frankfurt, DE',
    role: 'DC_PRIMARY',
    x: 785,
    y: 225,
    asn: 'AS 65104',
    vtepLoopback: '198.18.4.1/32',
    vnisHosted: ['VNI 10010 (Finance)', 'VNI 20040 (OT/ICS)', 'VNI 30099 (ZTNA)'],
    qkdEnabled: true,
  },
  {
    id: 'cls-mrs2',
    label: 'Marseille MRS2 CLS',
    facility: 'Digital Realty MRS2 · Subsea',
    city: 'Marseille, FR',
    role: 'SUBSEA_CLS',
    x: 155,
    y: 375,
    asn: 'AS 65109',
    vtepLoopback: '198.18.9.1/32',
    vnisHosted: ['VNI 40000 (2Africa/BlueMed)', 'VNI 30099 (ZTNA)'],
    qkdEnabled: false,
  },
];

const DARK_FIBER_SPANS: DarkFiberSpan[] = [
  {
    id: 'span-north-1',
    name: 'North Corridor Seg-A (Paris → Amsterdam)',
    from: 'dc-par-pa4',
    to: 'dc-ams-am5',
    corridor: 'PRIMARY_NORTH',
    carrier: 'Eurofiber / Colt Dark Fiber',
    distanceKm: 515,
    baseLatencyMs: 6.2,
    wavelengths: 'DWDM λ1 (1550.12nm) + λ2 (1551.72nm)',
    vxlanEvpnPayload: 'VXLAN VNI 10010 (Finance) + GENEVE ZTNA TLV · MACsec AES-256',
    protectionMs: 28,
    controlPointOffset: { dx: -30, dy: -45 },
  },
  {
    id: 'span-north-2',
    name: 'North Corridor Seg-B (Amsterdam → Frankfurt)',
    from: 'dc-ams-am5',
    to: 'dc-fra-fr5',
    corridor: 'PRIMARY_NORTH',
    carrier: 'euNetworks / GasLINE Dark Fiber',
    distanceKm: 440,
    baseLatencyMs: 5.4,
    wavelengths: 'DWDM λ1 (1550.12nm) + λ2 (1551.72nm)',
    vxlanEvpnPayload: 'VXLAN VNI 10010 (Finance) + GENEVE ZTNA TLV · MACsec AES-256',
    protectionMs: 26,
    controlPointOffset: { dx: 30, dy: -45 },
  },
  {
    id: 'span-south-1',
    name: 'South Diverse Conduit Seg-A (Paris → Zurich)',
    from: 'dc-par-pa4',
    to: 'dc-zrh-zh4',
    corridor: 'SECONDARY_SOUTH',
    carrier: 'Zayo / EXA Infrastructure Dark Fiber',
    distanceKm: 590,
    baseLatencyMs: 7.1,
    wavelengths: 'DWDM λ3 (1553.33nm) + λ4 (1554.94nm) + QKD 1310nm',
    vxlanEvpnPayload: 'VXLAN VNI 20040 (OT/ICS SCADA) + Synchronous Storage Replication',
    protectionMs: 34,
    controlPointOffset: { dx: -25, dy: 45 },
  },
  {
    id: 'span-south-2',
    name: 'South Diverse Conduit Seg-B (Zurich → Frankfurt)',
    from: 'dc-zrh-zh4',
    to: 'dc-fra-fr5',
    corridor: 'SECONDARY_SOUTH',
    carrier: 'Swisscom / GasLINE Diverse Duct',
    distanceKm: 410,
    baseLatencyMs: 4.9,
    wavelengths: 'DWDM λ3 (1553.33nm) + λ4 (1554.94nm) + QKD 1310nm',
    vxlanEvpnPayload: 'VXLAN VNI 20040 (OT/ICS SCADA) + Active Failover Carry Pool',
    protectionMs: 31,
    controlPointOffset: { dx: 25, dy: 45 },
  },
  {
    id: 'span-evpn-west',
    name: 'MP-BGP EVPN Control Link West (PA4 ↔ RR-1)',
    from: 'dc-par-pa4',
    to: 'evpn-rr-01',
    corridor: 'EVPN_CONTROL',
    carrier: 'Dedicated λ4 OOB Control Lambda',
    distanceKm: 560,
    baseLatencyMs: 6.8,
    wavelengths: 'DWDM λ4 (1554.94nm) Dedicated Control',
    vxlanEvpnPayload: 'MP-BGP EVPN TCP/179 · Route Type-2 (MAC/IP) & Type-5 (IP Prefix)',
    protectionMs: 18,
    controlPointOffset: { dx: 0, dy: 0 },
  },
  {
    id: 'span-evpn-east',
    name: 'MP-BGP EVPN Control Link East (RR-1 ↔ FR5)',
    from: 'evpn-rr-01',
    to: 'dc-fra-fr5',
    corridor: 'EVPN_CONTROL',
    carrier: 'Metro Dark Fiber Ring Frankfurt',
    distanceKm: 18,
    baseLatencyMs: 0.4,
    wavelengths: 'DWDM λ4 (1554.94nm) Metro Ring',
    vxlanEvpnPayload: 'MP-BGP EVPN TCP/179 · Anycast Gateway Synchronization',
    protectionMs: 12,
    controlPointOffset: { dx: 0, dy: 0 },
  },
  {
    id: 'span-subsea-backhaul',
    name: 'Subsea Backhaul (Marseille MRS2 ↔ Paris PA4 / Zurich)',
    from: 'cls-mrs2',
    to: 'dc-par-pa4',
    corridor: 'SUBSEA_RING',
    carrier: 'Orange Wholesale / Sparkle Terrestrial Backhaul',
    distanceKm: 775,
    baseLatencyMs: 8.9,
    wavelengths: 'DWDM λ5 (1556.55nm) International Gateway',
    vxlanEvpnPayload: '2Africa / BlueMed / PEACE Ingress → VNI 40000 Border Leaf',
    protectionMs: 42,
    controlPointOffset: { dx: -50, dy: 0 },
  },
  {
    id: 'span-subsea-east',
    name: 'Alpine Diverse Backhaul (Marseille MRS2 ↔ Zurich ZH4)',
    from: 'cls-mrs2',
    to: 'dc-zrh-zh4',
    corridor: 'SUBSEA_RING',
    carrier: 'EXA Infrastructure / Colt Alpine Route',
    distanceKm: 640,
    baseLatencyMs: 7.6,
    wavelengths: 'DWDM λ5 (1556.55nm) Diverse Subsea Exit',
    vxlanEvpnPayload: 'Diverse Subsea Egress Protection (Avoids Paris Chokepoint)',
    protectionMs: 44,
    controlPointOffset: { dx: 0, dy: 30 },
  },
];

export const DarkFiberResiliencyTopology: React.FC = () => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [scenario, setScenario] = useState<FailureScenarioId>('NOMINAL');
  const [selectedSpanId, setSelectedSpanId] = useState<string>('span-north-1');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('dc-par-pa4');
  const [vniFilter, setVniFilter] = useState<'ALL' | 'VNI_10010' | 'VNI_20040' | 'EVPN_CTRL'>('ALL');

  const faultedSpanIds = useMemo<Set<string>>(() => {
    if (scenario === 'CUT_NORTH_FIBER') return new Set(['span-north-1', 'span-north-2']);
    if (scenario === 'CUT_SOUTH_FIBER') return new Set(['span-south-1', 'span-south-2']);
    if (scenario === 'RR1_OUTAGE') return new Set(['span-evpn-west', 'span-evpn-east']);
    return new Set();
  }, [scenario]);

  const failoverCarrySpanIds = useMemo<Set<string>>(() => {
    if (scenario === 'CUT_NORTH_FIBER') return new Set(['span-south-1', 'span-south-2']);
    if (scenario === 'CUT_SOUTH_FIBER') return new Set(['span-north-1', 'span-north-2']);
    if (scenario === 'RR1_OUTAGE') return new Set(['span-north-1', 'span-north-2', 'span-south-1', 'span-south-2']);
    return new Set();
  }, [scenario]);

  const summaryTelemetry = useMemo(() => {
    if (scenario === 'CUT_NORTH_FIBER') {
      return {
        statusLabel: 'NORTH CORRIDOR CUT — OPS FAILOVER ACTIVE',
        tone: 'amber' as const,
        activeRttMs: 12.0,
        switchoverMs: 34,
        evpnEvent:
          'BGP EVPN withdrew VTEP next-hops via AM5; Type-2/Type-5 VNI 10010 routes reconverged onto South Zurich Diverse Conduit in 34 ms with 0% packet loss.',
      };
    }
    if (scenario === 'CUT_SOUTH_FIBER') {
      return {
        statusLabel: 'SOUTH CONDUIT CUT — NORTH CORRIDOR CARRY',
        tone: 'amber' as const,
        activeRttMs: 11.6,
        switchoverMs: 28,
        evpnEvent:
          'OT/ICS VNI 20040 shifted onto λ2 protection wavelength on North Corridor (PA4 → AM5 → FR5) in 28 ms while preserving VRF isolation.',
      };
    }
    if (scenario === 'RR1_OUTAGE') {
      return {
        statusLabel: 'EVPN RR-1 ISOLATED — GRACEFUL RESTART & SECONDARY RR',
        tone: 'amber' as const,
        activeRttMs: 11.9,
        switchoverMs: 19,
        evpnEvent:
          'BGP Graceful Restart held data-plane VXLAN forwarding active; secondary Route Reflector in Zurich ZH4 assumed Type-2/Type-5 synchronization.',
      };
    }
    return {
      statusLabel: 'DUAL-PATH ACTIVE-ACTIVE NOMINAL',
      tone: 'emerald' as const,
      activeRttMs: 11.6,
      switchoverMs: 0,
      evpnEvent:
        'North (λ1/λ2) and South (λ3/λ4 + QKD) diverse Dark Fiber conduits active-active with ECMP VXLAN/GENEVE forwarding and MP-BGP EVPN synchronization.',
    };
  }, [scenario]);

  // Render D3.js Interactive Redundant Fiber Topology
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const width = 940;
    const height = 450;

    // Subtle background dot pattern
    const defs = svg.append('defs');
    const pattern = defs
      .append('pattern')
      .attr('id', 'dark-fiber-d3-grid')
      .attr('width', 28)
      .attr('height', 28)
      .attr('patternUnits', 'userSpaceOnUse');
    pattern.append('circle').attr('cx', 1).attr('cy', 1).attr('r', 0.9).attr('fill', '#1e293b');

    svg.append('rect').attr('width', width).attr('height', height).attr('fill', '#020617');
    svg
      .append('rect')
      .attr('width', width)
      .attr('height', height)
      .attr('fill', 'url(#dark-fiber-d3-grid)')
      .attr('opacity', 0.8);

    // Geographic / Logical Corridor Labels
    svg
      .append('text')
      .attr('x', 470)
      .attr('y', 26)
      .attr('text-anchor', 'middle')
      .attr('fill', '#38bdf8')
      .attr('font-size', 11)
      .attr('font-family', 'monospace')
      .attr('font-weight', 700)
      .text('PRIMARY NORTH DARK FIBER CORRIDOR · DWDM λ1/λ2 · VXLAN VNI 10010 + GENEVE ZTNA');

    svg
      .append('text')
      .attr('x', 470)
      .attr('y', 432)
      .attr('text-anchor', 'middle')
      .attr('fill', '#a78bfa')
      .attr('font-size', 11)
      .attr('font-family', 'monospace')
      .attr('font-weight', 700)
      .text('SECONDARY SOUTH DIVERSE CONDUIT · DWDM λ3/λ4 + QKD · VXLAN VNI 20040 (OT/ICS)');

    const nodeById = new Map(FIBER_DC_NODES.map((n) => [n.id, n]));
    const curveGen = d3
      .line<[number, number]>()
      .x((d) => d[0])
      .y((d) => d[1])
      .curve(d3.curveCatmullRom.alpha(0.5));

    const linksLayer = svg.append('g').attr('class', 'fiber-links');

    DARK_FIBER_SPANS.forEach((span) => {
      const src = nodeById.get(span.from);
      const dst = nodeById.get(span.to);
      if (!src || !dst) return;

      const isFaulted = faultedSpanIds.has(span.id);
      const isFailoverCarry = failoverCarrySpanIds.has(span.id);
      const isSelected = selectedSpanId === span.id;

      const matchesFilter =
        vniFilter === 'ALL' ||
        (vniFilter === 'VNI_10010' && span.corridor === 'PRIMARY_NORTH') ||
        (vniFilter === 'VNI_20040' && span.corridor === 'SECONDARY_SOUTH') ||
        (vniFilter === 'EVPN_CTRL' && span.corridor === 'EVPN_CONTROL');

      const midX = (src.x + dst.x) / 2 + span.controlPointOffset.dx;
      const midY = (src.y + dst.y) / 2 + span.controlPointOffset.dy;
      const pathData = curveGen([
        [src.x, src.y],
        [midX, midY],
        [dst.x, dst.y],
      ]);

      const baseColor =
        span.corridor === 'PRIMARY_NORTH'
          ? '#22d3ee'
          : span.corridor === 'SECONDARY_SOUTH'
            ? '#a855f7'
            : span.corridor === 'EVPN_CONTROL'
              ? '#10b981'
              : '#f59e0b';

      const strokeColor = isFaulted ? '#f43f5e' : isFailoverCarry ? '#34d399' : baseColor;

      // Wide clickable hit target
      linksLayer
        .append('path')
        .attr('d', pathData || '')
        .attr('fill', 'none')
        .attr('stroke', 'transparent')
        .attr('stroke-width', 18)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedSpanId(span.id));

      // Main fiber path
      linksLayer
        .append('path')
        .attr('d', pathData || '')
        .attr('fill', 'none')
        .attr('stroke', strokeColor)
        .attr('stroke-width', isSelected ? 4.5 : isFailoverCarry ? 4 : 2.6)
        .attr('stroke-dasharray', isFaulted ? '6,6' : span.corridor === 'EVPN_CONTROL' ? '4,3' : '')
        .attr('opacity', matchesFilter ? (isFaulted ? 0.55 : 0.95) : 0.22)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedSpanId(span.id));

      // Midpoint metric label pill (clean bordered SVG box for legibility over paths)
      const labelGroup = linksLayer
        .append('g')
        .attr('transform', `translate(${midX}, ${midY})`)
        .style('cursor', 'pointer')
        .attr('opacity', matchesFilter ? 1 : 0.28)
        .on('click', () => setSelectedSpanId(span.id));

      const pillText = isFaulted
        ? 'FIBER CUT'
        : isFailoverCarry
          ? `FAILOVER · ${span.baseLatencyMs}ms`
          : `${span.baseLatencyMs}ms · ${span.distanceKm}km`;

      labelGroup
        .append('rect')
        .attr('x', -62)
        .attr('y', -11)
        .attr('width', 124)
        .attr('height', 21)
        .attr('rx', 5)
        .attr('fill', '#0f172a')
        .attr('stroke', isSelected ? '#f8fafc' : strokeColor)
        .attr('stroke-width', isSelected ? 1.5 : 1);

      labelGroup
        .append('text')
        .attr('text-anchor', 'middle')
        .attr('y', 3)
        .attr('fill', isFaulted ? '#fda4af' : '#e2e8f0')
        .attr('font-size', 9.5)
        .attr('font-family', 'monospace')
        .attr('font-weight', 700)
        .text(pillText);
    });

    // Render DC & EVPN RR Nodes
    const nodesLayer = svg.append('g').attr('class', 'fiber-nodes');

    FIBER_DC_NODES.forEach((node) => {
      const isNodeSelected = selectedNodeId === node.id;
      const isRrFaulted = scenario === 'RR1_OUTAGE' && node.id === 'evpn-rr-01';

      const nodeColor = isRrFaulted
        ? '#f43f5e'
        : node.role === 'DC_PRIMARY'
          ? '#06b6d4'
          : node.role === 'EVPN_RR'
            ? '#10b981'
            : node.role === 'SUBSEA_CLS'
              ? '#f59e0b'
              : '#8b5cf6';

      const g = nodesLayer
        .append('g')
        .attr('transform', `translate(${node.x}, ${node.y})`)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedNodeId(node.id));

      g.append('rect')
        .attr('x', -84)
        .attr('y', -30)
        .attr('width', 168)
        .attr('height', 60)
        .attr('rx', 10)
        .attr('fill', '#0f172a')
        .attr('stroke', isNodeSelected ? '#f8fafc' : nodeColor)
        .attr('stroke-width', isNodeSelected ? 2.4 : 1.5);

      g.append('text')
        .attr('text-anchor', 'middle')
        .attr('y', -10)
        .attr('fill', '#f8fafc')
        .attr('font-size', 11.5)
        .attr('font-weight', 700)
        .text(node.label);

      g.append('text')
        .attr('text-anchor', 'middle')
        .attr('y', 6)
        .attr('fill', '#94a3b8')
        .attr('font-size', 9.5)
        .attr('font-family', 'monospace')
        .text(`${node.asn} · ${node.city}`);

      g.append('text')
        .attr('text-anchor', 'middle')
        .attr('y', 21)
        .attr('fill', isRrFaulted ? '#fda4af' : nodeColor)
        .attr('font-size', 9)
        .attr('font-family', 'monospace')
        .attr('font-weight', 700)
        .text(
          isRrFaulted
            ? 'RR-1 ISOLATED'
            : node.qkdEnabled
              ? `VTEP ${node.vtepLoopback} · QKD`
              : `VTEP ${node.vtepLoopback}`
        );
    });
  }, [scenario, selectedSpanId, selectedNodeId, vniFilter, faultedSpanIds, failoverCarrySpanIds]);

  const selectedSpan = useMemo(
    () => DARK_FIBER_SPANS.find((s) => s.id === selectedSpanId) || DARK_FIBER_SPANS[0],
    [selectedSpanId]
  );

  const selectedNode = useMemo(
    () => FIBER_DC_NODES.find((n) => n.id === selectedNodeId) || FIBER_DC_NODES[0],
    [selectedNodeId]
  );

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header & Fault Simulation Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Radio className="w-4 h-4 shrink-0" />
            <span>D3.js Physical &amp; Overlay DCI Graph · DWDM Dark Fiber · VXLAN / EVPN-BGP</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Dark Fiber Resiliency Topology &amp; EVPN-BGP Failover
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Interactive D3.js topology illustrating physically diverse Dark Fiber corridors between European sovereign data centers, DWDM optical wavelength separation, and sub-50ms VXLAN/EVPN-BGP route reconvergence.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg font-mono text-[11px] shrink-0">
          {(
            [
              { id: 'NOMINAL', label: 'Dual-Path Nominal' },
              { id: 'CUT_NORTH_FIBER', label: 'Cut North Fiber' },
              { id: 'CUT_SOUTH_FIBER', label: 'Cut South Fiber' },
              { id: 'RR1_OUTAGE', label: 'Isolate EVPN RR-1' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setScenario(item.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                scenario === item.id
                  ? item.id === 'NOMINAL'
                    ? 'bg-emerald-950 text-emerald-300 border border-emerald-700 font-semibold'
                    : 'bg-amber-950 text-amber-300 border border-amber-700 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {/* Resiliency Status Strip */}
      <div className="bg-slate-950 border border-slate-800 rounded-lg px-4 py-3 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="flex items-start gap-2.5 text-xs">
          {summaryTelemetry.tone === 'emerald' ? (
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
          ) : (
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
          )}
          <div>
            <div
              className={`font-mono text-[11px] font-bold ${
                summaryTelemetry.tone === 'emerald' ? 'text-emerald-400' : 'text-amber-300'
              }`}
            >
              {summaryTelemetry.statusLabel}
            </div>
            <p className="text-slate-300 mt-0.5">{summaryTelemetry.evpnEvent}</p>
          </div>
        </div>

        <div className="flex items-center gap-4 font-mono text-xs tabular-nums shrink-0">
          <div>
            <span className="text-slate-500 block text-[10px]">Active PA4↔FR5 RTT</span>
            <span className="text-slate-100 font-bold">{summaryTelemetry.activeRttMs.toFixed(1)} ms</span>
          </div>
          <div>
            <span className="text-slate-500 block text-[10px]">OPS Switchover</span>
            <span className="text-emerald-400 font-bold">
              {summaryTelemetry.switchoverMs > 0 ? `${summaryTelemetry.switchoverMs} ms (<50ms)` : 'Standby Ready'}
            </span>
          </div>
          {scenario !== 'NOMINAL' && (
            <button
              type="button"
              onClick={() => setScenario('NOMINAL')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-[11px] cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5" />
              <span>Restore</span>
            </button>
          )}
        </div>
      </div>

      {/* VNI / Control Plane Highlight Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
          {(
            [
              { id: 'ALL', label: 'All Wavelengths & Overlays' },
              { id: 'VNI_10010', label: 'VXLAN VNI 10010 (Finance · λ1/λ2)' },
              { id: 'VNI_20040', label: 'VXLAN VNI 20040 (OT/ICS · λ3/λ4)' },
              { id: 'EVPN_CTRL', label: 'MP-BGP EVPN Control (TCP 179)' },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setVniFilter(f.id)}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                vniFilter === f.id
                  ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>
        <span className="text-[11px] font-mono text-slate-400">
          Click any Dark Fiber span or Data Center node to inspect DWDM &amp; EVPN-BGP telemetry
        </span>
      </div>

      {/* D3.js SVG Graph + Live Telemetry Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
          <svg
            ref={svgRef}
            viewBox="0 0 940 450"
            className="w-full h-[360px] sm:h-[430px] block select-none"
            role="img"
            aria-label="D3.js Dark Fiber Resiliency Topology showing redundant physical conduits and VXLAN EVPN-BGP traffic separation between data centers"
          />
        </div>

        {/* Right Telemetry Inspector */}
        <div className="xl:col-span-4 space-y-4">
          {/* Selected Dark Fiber Span Details */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
                <Activity className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>Selected Fiber Span</span>
              </div>
              <span
                className={`text-[10px] font-mono font-semibold ${
                  faultedSpanIds.has(selectedSpan.id)
                    ? 'text-rose-400'
                    : failoverCarrySpanIds.has(selectedSpan.id)
                      ? 'text-emerald-400'
                      : 'text-cyan-400'
                }`}
              >
                {faultedSpanIds.has(selectedSpan.id)
                  ? 'FIBER CUT'
                  : failoverCarrySpanIds.has(selectedSpan.id)
                    ? 'FAILOVER CARRY'
                    : 'LIT / NOMINAL'}
              </span>
            </div>

            <div className="space-y-2 text-xs">
              <div className="font-semibold text-slate-100">{selectedSpan.name}</div>
              <div className="text-[11px] font-mono text-slate-400">
                Carrier: <span className="text-slate-200">{selectedSpan.carrier}</span>
              </div>
              <div className="grid grid-cols-3 gap-2 pt-1 font-mono text-[11px] tabular-nums">
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-[10px] text-slate-500">Distance</div>
                  <div className="text-slate-100 font-semibold">{selectedSpan.distanceKm} km</div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-[10px] text-slate-500">One-Way</div>
                  <div className="text-cyan-300 font-semibold">{selectedSpan.baseLatencyMs} ms</div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded p-2">
                  <div className="text-[10px] text-slate-500">OPS Time</div>
                  <div className="text-emerald-400 font-semibold">{selectedSpan.protectionMs} ms</div>
                </div>
              </div>
              <div className="pt-1 space-y-1 text-[11px]">
                <div className="text-slate-400 font-mono">Optical Allocation</div>
                <div className="text-purple-300 font-mono">{selectedSpan.wavelengths}</div>
              </div>
              <div className="pt-1 space-y-1 text-[11px]">
                <div className="text-slate-400 font-mono">VXLAN / EVPN-BGP Traffic</div>
                <div className="text-slate-200 leading-relaxed">{selectedSpan.vxlanEvpnPayload}</div>
              </div>
            </div>
          </div>

          {/* Selected Data Center / VTEP Details */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
                <GitBranch className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>{selectedNode.label}</span>
              </div>
              <span className="text-[10px] font-mono text-slate-400">{selectedNode.asn}</span>
            </div>
            <div className="text-[11px] text-slate-400">{selectedNode.facility}</div>
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">VTEP Loopback</span>
              <span className="text-cyan-300 tabular-nums">{selectedNode.vtepLoopback}</span>
            </div>
            <div className="flex items-center justify-between text-[11px] font-mono">
              <span className="text-slate-400">Quantum Optical Channel</span>
              <span className={selectedNode.qkdEnabled ? 'text-emerald-400' : 'text-slate-500'}>
                {selectedNode.qkdEnabled ? 'QKD ETSI-014 Active' : 'PQC ML-KEM-1024 Only'}
              </span>
            </div>
            <div className="pt-1.5 border-t border-slate-800 space-y-1">
              <div className="text-[10px] font-mono text-slate-500">Advertised EVPN VRFs / VNIs</div>
              <div className="flex flex-wrap gap-x-2 gap-y-1 text-[11px] font-mono text-slate-300">
                {selectedNode.vnisHosted.map((vni, idx) => (
                  <React.Fragment key={vni}>
                    <span>{vni}</span>
                    {idx < selectedNode.vnisHosted.length - 1 && (
                      <span aria-hidden="true" className="text-slate-600">·</span>
                    )}
                  </React.Fragment>
                ))}
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* EVPN-BGP + DWDM Best Practice Summary Bar */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="flex items-center gap-2 font-semibold text-slate-100">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            <span>Overlay Isolation (VXLAN/GENEVE)</span>
          </div>
          <p className="text-slate-400 leading-relaxed">
            Strict per-tenant 24-bit VNIs and L3 VRFs prevent lateral traversal even when failover collapses North and South traffic onto one physical conduit.
          </p>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="flex items-center gap-2 font-semibold text-slate-100">
            <Zap className="w-3.5 h-3.5 text-purple-400" />
            <span>Optical Protection (&lt;50ms OPS)</span>
          </div>
          <p className="text-slate-400 leading-relaxed">
            DWDM transponders detect Loss of Signal (LOS) at Layer-1 and switch active wavelengths across diverse dark fiber ducts before TCP sessions time out.
          </p>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5 space-y-1">
          <div className="flex items-center gap-2 font-semibold text-slate-100">
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span>RPKI-Signed BGP EVPN</span>
          </div>
          <p className="text-slate-400 leading-relaxed">
            Type-2 MAC/IP and Type-5 prefix updates run over dedicated λ4 control channels with TCP-AO authentication, GTSM (TTL=255), and RPKI origin validation.
          </p>
        </div>
      </div>
    </section>
  );
};
