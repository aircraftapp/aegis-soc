import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  ArrowRight,
  Eye,
  Lock,
  Maximize2,
  Pause,
  Play,
  ShieldCheck,
} from 'lucide-react';
import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';

export type RadarDomainMode = 'SPLIT' | 'IT_ONLY' | 'OT_ONLY';

interface RadarNodeSpec {
  id: string;
  domain: 'IT' | 'DIODE' | 'OT';
  x: number;
  y: number;
  r: number;
  label: string;
  sublabel: string;
  metric: string;
  targetTab: string;
  actionLabel: string;
  color: string;
  hcColor: string;
  detail: string;
}

interface RadarLinkSpec {
  from: string;
  to: string;
  domain: 'IT' | 'DIODE' | 'OT';
  color: string;
  hcColor: string;
  dashed?: boolean;
  packetSpeed: number;
  isBlockedIngress?: boolean;
}

interface LivePerimeterOtRadarD3Props {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  radarDomainMode: RadarDomainMode;
  onChangeDomainMode: (mode: RadarDomainMode) => void;
  onNavigateTab: (tab: string) => void;
}

export const LivePerimeterOtRadarD3: React.FC<LivePerimeterOtRadarD3Props> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  radarDomainMode,
  onChangeDomainMode,
  onNavigateTab,
}) => {
  const [selectedNodeId, setSelectedNodeId] = useState<string>('ngfw');
  const [isSweepLive, setIsSweepLive] = useState<boolean>(true);
  const [highContrast, setHighContrast] = useState<boolean>(false);

  const svgRef = useRef<SVGSVGElement>(null);

  const liveStats = useMemo(() => {
    const totalBlocked = firewalls.reduce((acc, f) => acc + f.blockedToday, 0);
    const degradedFw = firewalls.filter((f) => f.status === 'degraded').length;
    const onlineEdr = edrSensors.filter((e) => e.status === 'online').length;
    const criticalAlerts = telemetryEvents.filter((e) => e.severity === 'critical').length;
    return {
      fwCount: firewalls.length,
      totalBlocked,
      degradedFw,
      edrCount: edrSensors.length,
      onlineEdr,
      criticalAlerts,
    };
  }, [firewalls, edrSensors, telemetryEvents]);

  const nodes = useMemo<RadarNodeSpec[]>(() => {
    const blockedCompact =
      liveStats.totalBlocked >= 1000
        ? `${(liveStats.totalBlocked / 1000).toFixed(1)}k drops`
        : `${liveStats.totalBlocked} drops`;

    return [
      {
        id: 'wan',
        domain: 'IT',
        x: 54,
        y: 122,
        r: 20,
        label: 'WAN',
        sublabel: 'ML-KEM-768',
        metric: `${liveStats.criticalAlerts} crit ingress`,
        targetTab: 'ztna',
        actionLabel: 'Inspect ZTNA Trust Paths',
        color: '#38bdf8',
        hcColor: '#38bdf8',
        detail: 'External carrier & subsea ingress terminated into FIPS 203 ML-KEM-768 hybrid tunnels with RPKI ROA guard.',
      },
      {
        id: 'ngfw',
        domain: 'IT',
        x: 132,
        y: 122,
        r: 24,
        label: 'NGFW/PF',
        sublabel: `${liveStats.fwCount} Active`,
        metric: blockedCompact,
        targetTab: 'firewalls',
        actionLabel: 'Open Firewall Fleet',
        color: liveStats.degradedFw > 0 ? '#f59e0b' : '#22d3ee',
        hcColor: liveStats.degradedFw > 0 ? '#facc15' : '#38bdf8',
        detail: `Multi-OS stateful cluster (${liveStats.fwCount} nodes) enforcing NIST SP 800-207 default-deny policies with ${liveStats.totalBlocked.toLocaleString()} blocks today.`,
      },
      {
        id: 'edr',
        domain: 'IT',
        x: 202,
        y: 74,
        r: 19,
        label: 'EDR/XDR',
        sublabel: `${liveStats.onlineEdr}/${liveStats.edrCount} Online`,
        metric: 'TPM 2.0 Root',
        targetTab: 'edr',
        actionLabel: 'Inspect EDR Fleet',
        color: '#34d399',
        hcColor: '#22c55e',
        detail: `Kernel telemetry sensors verifying process lineage, memfd anti-injection, and continuous endpoint trust attestation.`,
      },
      {
        id: 'ebpf',
        domain: 'IT',
        x: 202,
        y: 170,
        r: 19,
        label: 'eBPF XDP',
        sublabel: '84 ns Drop',
        metric: 'Zero Shadow',
        targetTab: 'health',
        actionLabel: 'Open System Health',
        color: '#818cf8',
        hcColor: '#a78bfa',
        detail: 'NIC-ring XDP packet filter enforcing sub-microsecond SYN flood and C2 beacon mitigation before kernel socket allocation.',
      },
      {
        id: 'diode',
        domain: 'DIODE',
        x: 270,
        y: 122,
        r: 22,
        label: 'L3.5 DIODE',
        sublabel: '1-WAY TX',
        metric: 'NO L4→L1',
        targetTab: 'file_gateway',
        actionLabel: 'Open OT/IT PQC Gateway',
        color: '#10b981',
        hcColor: '#22c55e',
        detail: 'Hardware unidirectional optical diode permitting signed OT→IT telemetry replication while physically severing IT→OT control vectors.',
      },
      {
        id: 'scada',
        domain: 'OT',
        x: 342,
        y: 122,
        r: 21,
        label: 'SCADA',
        sublabel: 'L2-L3 HMI',
        metric: 'IEC 62443',
        targetTab: 'architecture',
        actionLabel: 'Inspect OT Architecture',
        color: '#f59e0b',
        hcColor: '#facc15',
        detail: 'Purdue Level 2–3 industrial historian and HMI segment isolated behind hardware-attested engineering jump hosts.',
      },
      {
        id: 'tofino',
        domain: 'OT',
        x: 414,
        y: 74,
        r: 19,
        label: 'TOFINO',
        sublabel: 'Modbus DPI',
        metric: 'FC03 Only',
        targetTab: 'ztna',
        actionLabel: 'Inspect OT ZTNA Rules',
        color: '#fb923c',
        hcColor: '#fb923c',
        detail: 'Industrial protocol firewall enforcing strict Modbus/DNP3/S7comm function-code allowlists and blocking unauthorized coil writes.',
      },
      {
        id: 'span',
        domain: 'OT',
        x: 414,
        y: 170,
        r: 19,
        label: 'SPAN DPI',
        sublabel: 'Passive Tap',
        metric: '0 Active Scans',
        targetTab: 'predictive',
        actionLabel: 'Open Behavioral View',
        color: '#2dd4bf',
        hcColor: '#2dd4bf',
        detail: 'Zero-impact passive optical mirror feeding deterministic PLC timing telemetry into the behavioral divergence model.',
      },
      {
        id: 'plc',
        domain: 'OT',
        x: 486,
        y: 122,
        r: 21,
        label: 'PLC/SIS',
        sublabel: 'L0-L1 Safe',
        metric: 'Interlock OK',
        targetTab: 'topology',
        actionLabel: 'Open Global Topology',
        color: '#fbbf24',
        hcColor: '#facc15',
        detail: 'Purdue Level 0–1 safety instrumented systems and field actuators operating with deterministic cycle jitter < 0.5 ms.',
      },
    ];
  }, [liveStats]);

  const links = useMemo<RadarLinkSpec[]>(
    () => [
      { from: 'wan', to: 'ngfw', domain: 'IT', color: '#38bdf8', hcColor: '#38bdf8', dashed: true, packetSpeed: 0.00055 },
      { from: 'wan', to: 'ngfw', domain: 'IT', color: '#ef4444', hcColor: '#ff3b5c', dashed: true, packetSpeed: 0.00072, isBlockedIngress: true },
      { from: 'ngfw', to: 'edr', domain: 'IT', color: '#34d399', hcColor: '#22c55e', packetSpeed: 0.00048 },
      { from: 'ngfw', to: 'ebpf', domain: 'IT', color: '#818cf8', hcColor: '#a78bfa', packetSpeed: 0.00052 },
      { from: 'edr', to: 'diode', domain: 'DIODE', color: '#10b981', hcColor: '#22c55e', dashed: true, packetSpeed: 0.00038 },
      { from: 'scada', to: 'diode', domain: 'DIODE', color: '#10b981', hcColor: '#22c55e', packetSpeed: 0.00044 },
      { from: 'scada', to: 'tofino', domain: 'OT', color: '#f59e0b', hcColor: '#facc15', packetSpeed: 0.00046 },
      { from: 'scada', to: 'span', domain: 'OT', color: '#2dd4bf', hcColor: '#2dd4bf', dashed: true, packetSpeed: 0.00042 },
      { from: 'tofino', to: 'plc', domain: 'OT', color: '#fb923c', hcColor: '#fb923c', packetSpeed: 0.00048 },
      { from: 'plc', to: 'span', domain: 'OT', color: '#2dd4bf', hcColor: '#2dd4bf', dashed: true, packetSpeed: 0.0004 },
    ],
    []
  );

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) ?? nodes[1],
    [nodes, selectedNodeId]
  );

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const width = 540;
    const height = 236;
    const nodeById = new Map(nodes.map((n) => [n.id, n]));

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const defs = svg.append('defs');

    // Subtle radar sweep cone gradient
    const sweepGrad = defs
      .append('linearGradient')
      .attr('id', 'it-radar-sweep-grad')
      .attr('x1', '0%')
      .attr('y1', '0%')
      .attr('x2', '100%')
      .attr('y2', '0%');
    sweepGrad.append('stop').attr('offset', '0%').attr('stop-color', highContrast ? '#38bdf8' : '#06b6d4').attr('stop-opacity', 0.24);
    sweepGrad.append('stop').attr('offset', '100%').attr('stop-color', highContrast ? '#38bdf8' : '#06b6d4').attr('stop-opacity', 0.01);

    // Domain zone containers
    const itOpacity = radarDomainMode === 'OT_ONLY' ? 0.22 : 1;
    const otOpacity = radarDomainMode === 'IT_ONLY' ? 0.22 : 1;

    // IT Enterprise Backdrop
    const itBg = svg.append('g').attr('opacity', itOpacity);
    itBg
      .append('rect')
      .attr('x', 8)
      .attr('y', 10)
      .attr('width', 224)
      .attr('height', 216)
      .attr('rx', 10)
      .attr('fill', '#081526')
      .attr('stroke', highContrast ? '#38bdf8' : '#0284c7')
      .attr('stroke-opacity', 0.45)
      .attr('stroke-width', 1.1);

    // Polar Radar Concentric Rings centered on NGFW/PF
    const ngfw = nodeById.get('ngfw')!;
    [36, 62, 88].forEach((radius) => {
      itBg
        .append('circle')
        .attr('cx', ngfw.x)
        .attr('cy', ngfw.y)
        .attr('r', radius)
        .attr('fill', 'none')
        .attr('stroke', highContrast ? '#38bdf8' : '#0ea5e9')
        .attr('stroke-opacity', 0.14)
        .attr('stroke-dasharray', '3,3');
    });

    // Animated Radar Sweep Wedge inside IT domain
    const sweepArcGen = d3
      .arc<unknown>()
      .innerRadius(0)
      .outerRadius(86)
      .startAngle(0)
      .endAngle(Math.PI / 5);

    const sweepGroup = itBg
      .append('g')
      .attr('transform', `translate(${ngfw.x},${ngfw.y})`);
    const sweepWedge = sweepGroup
      .append('path')
      .attr('d', sweepArcGen({}) ?? '')
      .attr('fill', 'url(#it-radar-sweep-grad)');

    itBg
      .append('text')
      .attr('x', 20)
      .attr('y', 28)
      .attr('font-size', 9.5)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', highContrast ? '#7dd3fc' : '#38bdf8')
      .text('IT ZERO-TRUST (L4–L5 · C-I-A)');

    // Center Level 3.5 Optical Diode Chamber
    const diodeBg = svg.append('g');
    diodeBg
      .append('rect')
      .attr('x', 240)
      .attr('y', 10)
      .attr('width', 60)
      .attr('height', 216)
      .attr('rx', 8)
      .attr('fill', '#042622')
      .attr('stroke', highContrast ? '#22c55e' : '#10b981')
      .attr('stroke-dasharray', '4,3')
      .attr('stroke-width', 1.3);

    diodeBg
      .append('text')
      .attr('x', 270)
      .attr('y', 27)
      .attr('text-anchor', 'middle')
      .attr('font-size', 8.5)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#34d399')
      .text('L3.5 IDMZ');

    diodeBg
      .append('line')
      .attr('x1', 270)
      .attr('y1', 36)
      .attr('x2', 270)
      .attr('y2', 194)
      .attr('stroke', '#10b981')
      .attr('stroke-opacity', 0.45)
      .attr('stroke-dasharray', '2,3');

    diodeBg
      .append('text')
      .attr('x', 270)
      .attr('y', 206)
      .attr('text-anchor', 'middle')
      .attr('font-size', 8)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#6ee7b7')
      .text('← OT TX');

    diodeBg
      .append('text')
      .attr('x', 270)
      .attr('y', 218)
      .attr('text-anchor', 'middle')
      .attr('font-size', 7.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#f87171')
      .text('✕ NO L4→L1');

    // OT / ICS Purdue Domain Backdrop
    const otBg = svg.append('g').attr('opacity', otOpacity);
    otBg
      .append('rect')
      .attr('x', 308)
      .attr('y', 10)
      .attr('width', 224)
      .attr('height', 216)
      .attr('rx', 10)
      .attr('fill', '#1c1409')
      .attr('stroke', highContrast ? '#facc15' : '#d97706')
      .attr('stroke-opacity', 0.5)
      .attr('stroke-width', 1.1);

    // Deterministic industrial bus grid lines inside OT domain
    [74, 122, 170].forEach((gy) => {
      otBg
        .append('line')
        .attr('x1', 320)
        .attr('x2', 520)
        .attr('y1', gy)
        .attr('y2', gy)
        .attr('stroke', '#d97706')
        .attr('stroke-opacity', 0.12)
        .attr('stroke-dasharray', '2,4');
    });

    otBg
      .append('text')
      .attr('x', 320)
      .attr('y', 28)
      .attr('font-size', 9.5)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', highContrast ? '#fde047' : '#fbbf24')
      .text('OT/ICS PURDUE (L0–L3 · S-A-I-C)');

    // Links Layer
    const linksLayer = svg.append('g').attr('class', 'radar-links');
    const particlesLayer = svg.append('g').attr('class', 'radar-particles');
    const nodesLayer = svg.append('g').attr('class', 'radar-nodes');

    const animatedPackets: {
      pathNode: SVGPathElement;
      totalLen: number;
      color: string;
      speed: number;
      phase: number;
      isBlocked: boolean;
      circle: d3.Selection<SVGCircleElement, unknown, null, undefined>;
    }[] = [];

    links.forEach((lk, idx) => {
      const a = nodeById.get(lk.from);
      const b = nodeById.get(lk.to);
      if (!a || !b) return;

      const linkOpacity =
        lk.domain === 'IT' ? itOpacity : lk.domain === 'OT' ? otOpacity : 0.9;
      const strokeColor = highContrast ? lk.hcColor : lk.color;

      // Slight vertical offset for blocked ingress line so it doesn't overlap clean WAN flow
      const offsetY = lk.isBlockedIngress ? -12 : 0;
      const midX = (a.x + b.x) / 2;
      const midY = (a.y + b.y) / 2 + offsetY;
      const pathD = `M ${a.x} ${a.y + (lk.isBlockedIngress ? -5 : 0)} Q ${midX} ${midY}, ${b.x} ${b.y + (lk.isBlockedIngress ? -5 : 0)}`;

      const p = linksLayer
        .append('path')
        .attr('d', pathD)
        .attr('fill', 'none')
        .attr('stroke', strokeColor)
        .attr('stroke-width', lk.isBlockedIngress ? 1.4 : 1.8)
        .attr('stroke-opacity', linkOpacity * (lk.isBlockedIngress ? 0.65 : 0.78))
        .attr('stroke-dasharray', lk.dashed ? '4,3' : 'none');

      const node = p.node();
      if (node && isSweepLive && !prefersReducedMotion && linkOpacity > 0.4) {
        const dot = particlesLayer
          .append('circle')
          .attr('r', lk.isBlockedIngress ? 3 : 2.8)
          .attr('fill', strokeColor)
          .attr('stroke', '#020617')
          .attr('stroke-width', 0.9);
        animatedPackets.push({
          pathNode: node,
          totalLen: node.getTotalLength(),
          color: strokeColor,
          speed: lk.packetSpeed,
          phase: (idx * 0.19) % 1,
          isBlocked: Boolean(lk.isBlockedIngress),
          circle: dot,
        });
      }
    });

    // Interactive Nodes Layer
    nodes.forEach((n) => {
      const domainOpacity =
        n.domain === 'IT' ? itOpacity : n.domain === 'OT' ? otOpacity : 1;
      const isSelected = n.id === selectedNode.id;
      const color = highContrast ? n.hcColor : n.color;

      const g = nodesLayer
        .append('g')
        .attr('transform', `translate(${n.x},${n.y})`)
        .attr('opacity', domainOpacity)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedNodeId(n.id));

      if (isSelected) {
        g.append('circle')
          .attr('r', n.r + 5.5)
          .attr('fill', 'none')
          .attr('stroke', color)
          .attr('stroke-width', 1.4)
          .attr('stroke-dasharray', '4,2')
          .attr('opacity', 0.9);
      }

      if (n.domain === 'DIODE') {
        g.append('rect')
          .attr('x', -24)
          .attr('y', -22)
          .attr('width', 48)
          .attr('height', 44)
          .attr('rx', 7)
          .attr('fill', '#020617')
          .attr('stroke', color)
          .attr('stroke-width', isSelected ? 2.2 : 1.6);
      } else {
        g.append('circle')
          .attr('r', n.r)
          .attr('fill', '#020617')
          .attr('stroke', color)
          .attr('stroke-width', isSelected ? 2.4 : 1.6);
      }

      g.append('text')
        .attr('y', -1)
        .attr('text-anchor', 'middle')
        .attr('font-size', n.domain === 'DIODE' ? 7.5 : 8.5)
        .attr('font-weight', 700)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', color)
        .text(n.label);

      g.append('text')
        .attr('y', 10)
        .attr('text-anchor', 'middle')
        .attr('font-size', 6.8)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', '#cbd5e1')
        .text(n.sublabel);

      g.append('text')
        .attr('y', n.r + 12)
        .attr('text-anchor', 'middle')
        .attr('font-size', 7.2)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', '#94a3b8')
        .text(n.metric);
    });

    // Smooth D3 Animation Timer for Radar Sweep & Telemetry Packets
    if (isSweepLive && !prefersReducedMotion) {
      const timer = d3.timer((elapsed) => {
        const deg = (elapsed * 0.045) % 360;
        sweepWedge.attr('transform', `rotate(${deg})`);

        animatedPackets.forEach((pkt) => {
          const t = (pkt.phase + elapsed * pkt.speed) % 1;
          const clamped = pkt.isBlocked ? Math.min(0.76, t) : t;
          const pt = pkt.pathNode.getPointAtLength(clamped * pkt.totalLen);
          pkt.circle
            .attr('cx', pt.x)
            .attr('cy', pt.y)
            .attr('opacity', pkt.isBlocked && t > 0.76 ? 0 : 0.95);
        });
      });
      return () => timer.stop();
    }
  }, [nodes, links, radarDomainMode, selectedNode, isSweepLive, highContrast]);

  return (
    <div className="relative p-4 bg-slate-950 border-b border-slate-800 flex flex-col justify-between space-y-3">
      {/* Top Bar with Controls & Full Graph CTA */}
      <div className="flex flex-wrap items-center justify-between gap-2 z-10">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0" />
          <span className="text-xs font-bold text-slate-100 font-mono">
            LIVE PERIMETER &amp; OT/ICS TOPOLOGY RADAR
          </span>
        </div>

        <div className="flex items-center gap-1.5">
          <button
            type="button"
            onClick={() => setIsSweepLive((prev) => !prev)}
            className="p-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700/70 text-slate-300 cursor-pointer"
            title={isSweepLive ? 'Pause live radar telemetry sweep' : 'Resume live radar telemetry sweep'}
          >
            {isSweepLive ? <Pause className="w-3 h-3 text-cyan-400" /> : <Play className="w-3 h-3 text-emerald-400" />}
          </button>

          <button
            type="button"
            onClick={() => setHighContrast((prev) => !prev)}
            className={`p-1 rounded border cursor-pointer ${
              highContrast
                ? 'bg-amber-950/70 border-amber-500 text-amber-200'
                : 'bg-slate-900 hover:bg-slate-800 border-slate-700/70 text-slate-300'
            }`}
            title="Toggle High-Contrast NOC palette"
          >
            <Eye className="w-3 h-3" />
          </button>

          <button
            type="button"
            onClick={() => onNavigateTab('topology')}
            className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1 bg-slate-900 hover:bg-slate-800 px-2 py-0.5 rounded border border-slate-700/60 transition-colors cursor-pointer"
            title="Expand to Full Global Multi-Tenant Topology Graph"
          >
            <span>Full Graph</span>
            <Maximize2 className="w-3 h-3" />
          </button>
        </div>
      </div>

      {/* Segmented Mode Switcher: Split IT / OT vs Dedicated Best-Practice Focus */}
      <div
        role="group"
        aria-label="Topology radar domain architecture mode"
        className="grid grid-cols-3 gap-1 bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-[10.5px] font-mono"
      >
        {(
          [
            { id: 'SPLIT', label: 'Split IT / OT' },
            { id: 'IT_ONLY', label: 'IT Zero-Trust' },
            { id: 'OT_ONLY', label: 'OT/ICS Purdue' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => onChangeDomainMode(tab.id)}
            className={`py-1 px-2 rounded-md font-semibold transition-colors cursor-pointer ${
              radarDomainMode === tab.id
                ? tab.id === 'OT_ONLY'
                  ? 'bg-amber-500/20 text-amber-300 border border-amber-500/40'
                  : 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Interactive D3 Dual-Domain Radar Canvas */}
      <div className="relative rounded-lg bg-slate-950 border border-slate-800/80 p-1">
        <svg
          ref={svgRef}
          className="w-full h-56 select-none overflow-visible"
          role="img"
          aria-label="Interactive D3 Live Perimeter and OT/ICS Topology Radar separating IT Zero-Trust and Purdue L0-L3 networks across a Level 3.5 Hardware Data Diode"
        />
      </div>

      {/* Selected Radar Node Telemetry Strip */}
      <div className="rounded-lg bg-slate-900 border border-slate-800 p-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px]">
        <div className="space-y-0.5 min-w-0">
          <div className="flex flex-wrap items-center gap-1.5 font-mono">
            <span className="font-bold text-slate-100">{selectedNode.label}</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-cyan-300">{selectedNode.sublabel}</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-emerald-400 tabular-nums">{selectedNode.metric}</span>
          </div>
          <p className="text-slate-400 text-[10.5px] leading-snug">{selectedNode.detail}</p>
        </div>

        <button
          type="button"
          onClick={() => onNavigateTab(selectedNode.targetTab)}
          className="px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-cyan-800/70 text-cyan-300 font-mono text-[10.5px] font-semibold inline-flex items-center gap-1 shrink-0 cursor-pointer whitespace-nowrap"
        >
          <span>{selectedNode.actionLabel}</span>
          <ArrowRight className="w-3 h-3" />
        </button>
      </div>

      {/* Separate IT vs OT/ICS Best-Practice Enforcement Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 gap-2 text-[11px]">
        {(radarDomainMode === 'SPLIT' || radarDomainMode === 'IT_ONLY') && (
          <div
            className={`rounded-lg bg-slate-900/90 border border-cyan-500/30 p-2.5 space-y-1 ${
              radarDomainMode === 'IT_ONLY' ? 'sm:col-span-2' : ''
            }`}
          >
            <div className="flex items-center justify-between font-mono text-[10px] text-cyan-300 font-bold">
              <span>IT BEST PRACTICES (NIST ZTA)</span>
              <span className="text-slate-400">C-I-A</span>
            </div>
            <ul className="space-y-0.5 text-slate-300 text-[10.5px] leading-snug">
              <li>• Active EDR/eBPF blocking &amp; continuous TLS 1.3 + ML-KEM-768 PQC</li>
              <li>• Identity-driven micro-segmentation &amp; automated NIST 800-207 drift checks</li>
            </ul>
          </div>
        )}

        {(radarDomainMode === 'SPLIT' || radarDomainMode === 'OT_ONLY') && (
          <div
            className={`rounded-lg bg-slate-900/90 border border-amber-500/35 p-2.5 space-y-1 ${
              radarDomainMode === 'OT_ONLY' ? 'sm:col-span-2' : ''
            }`}
          >
            <div className="flex items-center justify-between font-mono text-[10px] text-amber-300 font-bold">
              <span>OT/ICS BEST PRACTICES (IEC 62443)</span>
              <span className="text-slate-400">S-A-I-C</span>
            </div>
            <ul className="space-y-0.5 text-slate-300 text-[10.5px] leading-snug">
              <li>• Passive SPAN DPI only — zero active vulnerability scans on L0–L1 PLCs</li>
              <li>• Modbus/DNP3 allowlisting, hardware data diode &amp; maintenance-window patching</li>
            </ul>
          </div>
        )}
      </div>

      {/* Bottom Stream Bar */}
      <div className="flex items-center justify-between text-[11px] text-slate-300 pt-2 border-t border-slate-900 font-mono">
        <span className="flex items-center gap-1.5 text-emerald-400">
          <Lock className="w-3.5 h-3.5" />
          <span>L3.5 Optical Diode Enforced</span>
        </span>
        <span className="text-cyan-300 tabular-nums">IT 0.02ms · OT 0 active probes</span>
      </div>
    </div>
  );
};
