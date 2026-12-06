import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  Cpu,
  Eye,
  Gauge,
  Lock,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  Zap,
} from 'lucide-react';

interface CorridorProfile {
  id: string;
  label: string;
  cipherSuite: string;
  aesBaselineMs: number;
  mlKemEncapHwMs: number;
  mlKemDecapHwMs: number;
  framingHwMs: number;
  throughputGbps: number;
  activePeers: number;
  rekeyIntervalMin: number;
}

const CORRIDOR_PROFILES: CorridorProfile[] = [
  {
    id: 'fleet_avg',
    label: 'Fleet Aggregate (All ZTNA Tunnels)',
    cipherSuite: 'ML-KEM-768 + X25519 + AES-256-GCM',
    aesBaselineMs: 0.42,
    mlKemEncapHwMs: 0.17,
    mlKemDecapHwMs: 0.14,
    framingHwMs: 0.07,
    throughputGbps: 84.6,
    activePeers: 148,
    rekeyIntervalMin: 15,
  },
  {
    id: 'paris_ashburn',
    label: 'Paris PA4 ↔ Ashburn (GCF Primary)',
    cipherSuite: 'ML-KEM-768 + AES-256-GCM (WireGuard PQC)',
    aesBaselineMs: 0.48,
    mlKemEncapHwMs: 0.19,
    mlKemDecapHwMs: 0.15,
    framingHwMs: 0.09,
    throughputGbps: 38.4,
    activePeers: 54,
    rekeyIntervalMin: 10,
  },
  {
    id: 'fra_fujairah',
    label: 'Frankfurt FR5 ↔ Fujairah (Subsea)',
    cipherSuite: 'ML-KEM-768 + AES-256-GCM (IPsec IKEv2)',
    aesBaselineMs: 0.56,
    mlKemEncapHwMs: 0.22,
    mlKemDecapHwMs: 0.18,
    framingHwMs: 0.11,
    throughputGbps: 26.2,
    activePeers: 41,
    rekeyIntervalMin: 15,
  },
  {
    id: 'scada_ot_diode',
    label: 'SCADA OT Level-2 PQC Diode',
    cipherSuite: 'ML-KEM-768 + AES-256-GCM (Deterministic)',
    aesBaselineMs: 0.29,
    mlKemEncapHwMs: 0.14,
    mlKemDecapHwMs: 0.11,
    framingHwMs: 0.05,
    throughputGbps: 4.8,
    activePeers: 19,
    rekeyIntervalMin: 5,
  },
  {
    id: 'k8s_mtls_mesh',
    label: 'K8s Control-Plane mTLS Mesh',
    cipherSuite: 'TLS 1.3 X25519MLKEM768 + AES-256-GCM',
    aesBaselineMs: 0.34,
    mlKemEncapHwMs: 0.15,
    mlKemDecapHwMs: 0.13,
    framingHwMs: 0.06,
    throughputGbps: 15.2,
    activePeers: 34,
    rekeyIntervalMin: 20,
  },
];

interface LatencySnapshot {
  aesMs: number;
  encapMs: number;
  decapMs: number;
  framingMs: number;
  pqcOverheadMs: number;
  mlKemTotalMs: number;
  performanceImpactScore: number; // 0 - 100 (100 = zero overhead)
  throughputDeltaPct: number;
  cpuUtilPct: number;
}

export const PqcTunnelLatencyGaugeD3: React.FC = () => {
  const [selectedCorridorId, setSelectedCorridorId] = useState<string>('fleet_avg');
  const [offloadMode, setOffloadMode] = useState<'hw_avx512' | 'sw_cpu'>('hw_avx512');
  const [isLive, setIsLive] = useState<boolean>(true);
  const [highContrast, setHighContrast] = useState<boolean>(false);
  const [rekeyBurstTicks, setRekeyBurstTicks] = useState<number>(0);
  const [tick, setTick] = useState<number>(0);

  const gaugeSvgRef = useRef<SVGSVGElement>(null);
  const breakdownWrapRef = useRef<HTMLDivElement>(null);
  const breakdownSvgRef = useRef<SVGSVGElement>(null);
  const [breakdownWidth, setBreakdownWidth] = useState<number>(460);

  const corridor = useMemo(
    () => CORRIDOR_PROFILES.find((c) => c.id === selectedCorridorId) ?? CORRIDOR_PROFILES[0],
    [selectedCorridorId]
  );

  // Live telemetry ticker
  useEffect(() => {
    if (!isLive) return;
    const timer = window.setInterval(() => {
      setTick((t) => t + 1);
      setRekeyBurstTicks((b) => (b > 0 ? b - 1 : 0));
    }, 1600);
    return () => window.clearInterval(timer);
  }, [isLive]);

  // ResizeObserver for the horizontal D3 comparison bar
  useEffect(() => {
    const el = breakdownWrapRef.current;
    if (!el) return;
    const obs = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 120) {
          setBreakdownWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    obs.observe(el);
    setBreakdownWidth(Math.max(240, Math.floor(el.getBoundingClientRect().width)));
    return () => obs.disconnect();
  }, []);

  // Deterministic live telemetry computation
  const snapshot = useMemo<LatencySnapshot>(() => {
    const jitterA = Math.sin(tick * 0.9) * 0.025 + Math.cos(tick * 0.4) * 0.015;
    const jitterB = Math.cos(tick * 1.1) * 0.02;
    const swMultiplier = offloadMode === 'sw_cpu' ? 3.45 : 1.0;
    const burstAddon = rekeyBurstTicks > 0 ? 0.34 * (rekeyBurstTicks / 4) : 0;

    const aesMs = Math.max(0.18, Number((corridor.aesBaselineMs + jitterA * 0.6).toFixed(2)));
    const encapMs = Math.max(
      0.08,
      Number((corridor.mlKemEncapHwMs * swMultiplier + Math.abs(jitterB) + burstAddon * 0.55).toFixed(2))
    );
    const decapMs = Math.max(
      0.06,
      Number((corridor.mlKemDecapHwMs * swMultiplier + Math.abs(jitterA * 0.7) + burstAddon * 0.35).toFixed(2))
    );
    const framingMs = Math.max(
      0.03,
      Number((corridor.framingHwMs * (offloadMode === 'sw_cpu' ? 1.8 : 1.0) + burstAddon * 0.1).toFixed(2))
    );

    const pqcOverheadMs = Number((encapMs + decapMs + framingMs).toFixed(2));
    const mlKemTotalMs = Number((aesMs + pqcOverheadMs).toFixed(2));

    // Performance Impact Score (0-100): 100 = ideal zero penalty, drops linearly with added ms overhead
    const rawScore = 100 - pqcOverheadMs * 17.5;
    const performanceImpactScore = Math.max(18, Math.min(99, Math.round(rawScore)));
    const throughputDeltaPct = Number((pqcOverheadMs * (offloadMode === 'sw_cpu' ? 4.4 : 4.1)).toFixed(1));
    const cpuUtilPct = Math.min(
      94,
      Math.round((offloadMode === 'sw_cpu' ? 54 : 18) + pqcOverheadMs * 11 + (rekeyBurstTicks > 0 ? 9 : 0))
    );

    return {
      aesMs,
      encapMs,
      decapMs,
      framingMs,
      pqcOverheadMs,
      mlKemTotalMs,
      performanceImpactScore,
      throughputDeltaPct,
      cpuUtilPct,
    };
  }, [corridor, offloadMode, tick, rekeyBurstTicks]);

  const statusMeta = useMemo(() => {
    if (snapshot.performanceImpactScore >= 85) {
      return {
        label: 'PRODUCTION OPTIMAL',
        detail: 'Negligible ML-KEM-768 overhead',
        color: highContrast ? '#22c55e' : '#34d399',
        textClass: 'text-emerald-400',
        borderClass: 'border-emerald-800/80',
        bgClass: 'bg-emerald-950/40',
      };
    }
    if (snapshot.performanceImpactScore >= 70) {
      return {
        label: 'LOW OVERHEAD',
        detail: 'Within SLA latency envelope',
        color: highContrast ? '#38bdf8' : '#22d3ee',
        textClass: 'text-cyan-300',
        borderClass: 'border-cyan-800/80',
        bgClass: 'bg-cyan-950/40',
      };
    }
    if (snapshot.performanceImpactScore >= 50) {
      return {
        label: 'MODERATE IMPACT',
        detail: 'Recommend AVX-512 / QAT offload',
        color: highContrast ? '#facc15' : '#f59e0b',
        textClass: 'text-amber-300',
        borderClass: 'border-amber-800/80',
        bgClass: 'bg-amber-950/40',
      };
    }
    return {
      label: 'HIGH LATENCY IMPACT',
      detail: 'CPU crypto saturation risk',
      color: highContrast ? '#ff3b5c' : '#f87171',
      textClass: 'text-red-400',
      borderClass: 'border-red-800/80',
      bgClass: 'bg-red-950/40',
    };
  }, [snapshot.performanceImpactScore, highContrast]);

  // 1. D3.js Radial Precision Gauge (Performance Impact Score + Inner AES-GCM vs ML-KEM-768 Arcs)
  useEffect(() => {
    const svgEl = gaugeSvgRef.current;
    if (!svgEl) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const duration = prefersReducedMotion ? 0 : 480;

    const width = 320;
    const height = 224;
    const cx = width / 2;
    const cy = 166;
    const outerR = 118;
    const innerR = 96;
    const compareOuterR = 84;
    const compareInnerR = 72;

    const startAngle = -Math.PI * 0.72;
    const endAngle = Math.PI * 0.72;
    const scoreScale = d3.scaleLinear().domain([0, 100]).range([startAngle, endAngle]).clamp(true);
    const latencyScale = d3.scaleLinear().domain([0, 3.0]).range([startAngle, endAngle]).clamp(true);

    const svg = d3.select(svgEl);
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    let root = svg.select<SVGGElement>('g.pqc-gauge-root');
    if (root.empty()) {
      root = svg.append('g').attr('class', 'pqc-gauge-root').attr('transform', `translate(${cx},${cy})`);
      root.append('g').attr('class', 'zones-group');
      root.append('path').attr('class', 'compare-track');
      root.append('path').attr('class', 'compare-mlkem-arc');
      root.append('path').attr('class', 'compare-aes-arc');
      root.append('g').attr('class', 'ticks-group');
      root.append('g').attr('class', 'needle-group');
      root.append('circle').attr('class', 'needle-hub-outer');
      root.append('circle').attr('class', 'needle-hub-inner');
      root.append('text').attr('class', 'score-value');
      root.append('text').attr('class', 'score-caption');
      root.append('text').attr('class', 'score-sub');
    }

    // Outer zone segments
    const zones = [
      { from: 0, to: 50, color: highContrast ? '#ff3b5c' : '#dc2626', opacity: 0.28 },
      { from: 50, to: 70, color: highContrast ? '#facc15' : '#d97706', opacity: 0.3 },
      { from: 70, to: 85, color: highContrast ? '#38bdf8' : '#0891b2', opacity: 0.34 },
      { from: 85, to: 100, color: highContrast ? '#22c55e' : '#059669', opacity: 0.38 },
    ];

    const zoneArc = d3
      .arc<typeof zones[0]>()
      .innerRadius(innerR)
      .outerRadius(outerR)
      .startAngle((d) => scoreScale(d.from))
      .endAngle((d) => scoreScale(d.to))
      .padAngle(0.015)
      .cornerRadius(4);

    const zoneSel = root.select<SVGGElement>('g.zones-group').selectAll<SVGPathElement, typeof zones[0]>('path').data(zones);
    zoneSel
      .enter()
      .append('path')
      .merge(zoneSel)
      .attr('d', (d) => zoneArc(d) ?? '')
      .attr('fill', (d) => d.color)
      .attr('opacity', (d) => d.opacity);
    zoneSel.exit().remove();

    // Active highlight arc on outer ring up to current Performance Impact Score
    const activeOuterArc = d3
      .arc<number>()
      .innerRadius(innerR)
      .outerRadius(outerR)
      .startAngle(startAngle)
      .endAngle((d) => scoreScale(d))
      .cornerRadius(4);

    let activeBand = root.select<SVGPathElement>('path.active-score-band');
    if (activeBand.empty()) {
      activeBand = root.insert('path', 'path.compare-track').attr('class', 'active-score-band');
    }
    activeBand
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('fill', statusMeta.color)
      .attr('opacity', 0.9)
      .attr('d', activeOuterArc(snapshot.performanceImpactScore) ?? '');

    // Inner Comparative Ring: Track + ML-KEM-768 Total + AES-GCM Baseline
    const trackArc = d3
      .arc<unknown>()
      .innerRadius(compareInnerR)
      .outerRadius(compareOuterR)
      .startAngle(startAngle)
      .endAngle(endAngle)
      .cornerRadius(3);

    root.select<SVGPathElement>('path.compare-track').attr('d', trackArc({}) ?? '').attr('fill', '#1e293b');

    const mlKemArc = d3
      .arc<number>()
      .innerRadius(compareInnerR)
      .outerRadius(compareOuterR)
      .startAngle(startAngle)
      .endAngle((d) => latencyScale(d))
      .cornerRadius(3);

    root
      .select<SVGPathElement>('path.compare-mlkem-arc')
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('fill', highContrast ? '#c084fc' : '#a855f7')
      .attr('opacity', 0.85)
      .attr('d', mlKemArc(snapshot.mlKemTotalMs) ?? '');

    root
      .select<SVGPathElement>('path.compare-aes-arc')
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('fill', highContrast ? '#38bdf8' : '#22d3ee')
      .attr('d', mlKemArc(snapshot.aesMs) ?? '');

    // Tick labels around outer arc
    const tickVals = [0, 25, 50, 70, 85, 100];
    const ticksSel = root.select<SVGGElement>('g.ticks-group').selectAll<SVGTextElement, number>('text').data(tickVals);
    ticksSel
      .enter()
      .append('text')
      .merge(ticksSel)
      .attr('x', (d) => Math.sin(scoreScale(d)) * (outerR + 14))
      .attr('y', (d) => -Math.cos(scoreScale(d)) * (outerR + 14) + 3)
      .attr('text-anchor', 'middle')
      .attr('font-size', 9.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#94a3b8')
      .text((d) => `${d}`);
    ticksSel.exit().remove();

    // Precision needle pointing to Performance Impact Score
    const needleDeg = (scoreScale(snapshot.performanceImpactScore) * 180) / Math.PI;
    const needleG = root.select<SVGGElement>('g.needle-group');
    let needlePath = needleG.select<SVGPathElement>('path.needle-shape');
    if (needlePath.empty()) {
      needlePath = needleG.append('path').attr('class', 'needle-shape');
    }
    needlePath
      .attr('d', `M -3.2 8 L 0 ${-(innerR - 4)} L 3.2 8 Z`)
      .attr('fill', '#f8fafc');

    needleG
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('transform', `rotate(${needleDeg})`);

    root
      .select<SVGCircleElement>('circle.needle-hub-outer')
      .attr('r', 8)
      .attr('fill', '#0f172a')
      .attr('stroke', statusMeta.color)
      .attr('stroke-width', 2.5);

    root
      .select<SVGCircleElement>('circle.needle-hub-inner')
      .attr('r', 3)
      .attr('fill', '#f8fafc');

    // Center Score Readout
    root
      .select<SVGTextElement>('text.score-value')
      .attr('y', 34)
      .attr('text-anchor', 'middle')
      .attr('font-size', 28)
      .attr('font-weight', 800)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', statusMeta.color)
      .text(`${snapshot.performanceImpactScore}`);

    root
      .select<SVGTextElement>('text.score-caption')
      .attr('y', 49)
      .attr('text-anchor', 'middle')
      .attr('font-size', 9.5)
      .attr('font-weight', 600)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#cbd5e1')
      .text('PERFORMANCE IMPACT SCORE / 100');

    root
      .select<SVGTextElement>('text.score-sub')
      .attr('y', -22)
      .attr('text-anchor', 'middle')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#a855f7')
      .text(`+${snapshot.pqcOverheadMs.toFixed(2)} ms PQC Δ`);
  }, [snapshot, statusMeta, highContrast]);

  // 2. D3.js Stacked Encryption Latency Comparison Chart (AES-GCM vs ML-KEM-768 Hybrid)
  useEffect(() => {
    const svgEl = breakdownSvgRef.current;
    if (!svgEl || breakdownWidth < 180) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const duration = prefersReducedMotion ? 0 : 420;

    const height = 112;
    const margin = { top: 8, right: 56, bottom: 24, left: 102 };
    const innerW = Math.max(90, breakdownWidth - margin.left - margin.right);
    const innerH = height - margin.top - margin.bottom;

    const maxDomainMs = Math.max(2.6, Math.ceil((snapshot.mlKemTotalMs + 0.4) * 2) / 2);
    const xScale = d3.scaleLinear().domain([0, maxDomainMs]).range([0, innerW]);

    const rows = [
      {
        label: 'AES-256-GCM',
        total: snapshot.aesMs,
        segments: [
          { key: 'aes', x0: 0, x1: snapshot.aesMs, color: highContrast ? '#38bdf8' : '#22d3ee' },
        ],
      },
      {
        label: 'ML-KEM-768 Hybrid',
        total: snapshot.mlKemTotalMs,
        segments: [
          { key: 'aes', x0: 0, x1: snapshot.aesMs, color: highContrast ? '#38bdf8' : '#22d3ee' },
          { key: 'encap', x0: snapshot.aesMs, x1: snapshot.aesMs + snapshot.encapMs, color: highContrast ? '#c084fc' : '#a855f7' },
          {
            key: 'decap',
            x0: snapshot.aesMs + snapshot.encapMs,
            x1: snapshot.aesMs + snapshot.encapMs + snapshot.decapMs,
            color: highContrast ? '#facc15' : '#f59e0b',
          },
          {
            key: 'frame',
            x0: snapshot.aesMs + snapshot.encapMs + snapshot.decapMs,
            x1: snapshot.mlKemTotalMs,
            color: highContrast ? '#fb7185' : '#f43f5e',
          },
        ],
      },
    ];

    const yScale = d3
      .scaleBand()
      .domain(rows.map((r) => r.label))
      .range([0, innerH])
      .padding(0.32);

    const svg = d3.select(svgEl);
    svg.attr('viewBox', `0 0 ${breakdownWidth} ${height}`);

    let root = svg.select<SVGGElement>('g.breakdown-root');
    if (root.empty()) {
      root = svg.append('g').attr('class', 'breakdown-root');
      root.append('g').attr('class', 'x-axis');
      root.append('g').attr('class', 'rows-group');
    }
    root.attr('transform', `translate(${margin.left},${margin.top})`);

    const xAxis = d3
      .axisBottom(xScale)
      .ticks(5)
      .tickFormat((d) => `${Number(d).toFixed(1)}ms`);

    root
      .select<SVGGElement>('g.x-axis')
      .attr('transform', `translate(0,${innerH})`)
      .call(xAxis)
      .call((g) => {
        g.select('.domain').attr('stroke', '#334155');
        g.selectAll('.tick line').attr('stroke', '#334155');
        g.selectAll('.tick text')
          .attr('fill', '#94a3b8')
          .attr('font-size', 9.5)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');
      });

    const rowSel = root
      .select<SVGGElement>('g.rows-group')
      .selectAll<SVGGElement, typeof rows[0]>('g.bar-row')
      .data(rows, (d) => d.label);

    const rowEnter = rowSel.enter().append('g').attr('class', 'bar-row');
    rowEnter.append('text').attr('class', 'row-label');
    rowEnter.append('rect').attr('class', 'row-track');
    rowEnter.append('g').attr('class', 'row-segments');
    rowEnter.append('text').attr('class', 'row-total');

    const rowMerge = rowEnter.merge(rowSel);
    rowMerge.attr('transform', (d) => `translate(0,${yScale(d.label) ?? 0})`);

    rowMerge
      .select('text.row-label')
      .attr('x', -10)
      .attr('y', yScale.bandwidth() / 2 + 3.5)
      .attr('text-anchor', 'end')
      .attr('font-size', 10)
      .attr('font-weight', 600)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#cbd5e1')
      .text((d) => d.label);

    rowMerge
      .select('rect.row-track')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', innerW)
      .attr('height', yScale.bandwidth())
      .attr('rx', 4)
      .attr('fill', '#0f172a');

    rowMerge.each(function (row) {
      const segSel = d3
        .select(this)
        .select<SVGGElement>('g.row-segments')
        .selectAll<SVGRectElement, typeof row.segments[0]>('rect')
        .data(row.segments, (s) => s.key);

      segSel
        .enter()
        .append('rect')
        .attr('y', 0)
        .attr('height', yScale.bandwidth())
        .attr('rx', 2)
        .merge(segSel)
        .transition()
        .duration(duration)
        .ease(d3.easeCubicOut)
        .attr('x', (s) => xScale(s.x0))
        .attr('width', (s) => Math.max(2, xScale(s.x1) - xScale(s.x0)))
        .attr('height', yScale.bandwidth())
        .attr('fill', (s) => s.color);

      segSel.exit().remove();
    });

    rowMerge
      .select('text.row-total')
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('x', (d) => xScale(d.total) + 8)
      .attr('y', yScale.bandwidth() / 2 + 3.5)
      .attr('font-size', 10.5)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#f1f5f9')
      .text((d) => `${d.total.toFixed(2)} ms`);

    rowSel.exit().remove();
  }, [snapshot, breakdownWidth, highContrast]);

  const handleTriggerRekeyBurst = () => {
    setRekeyBurstTicks(4);
    setTick((t) => t + 1);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-5">
      {/* Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-purple-400 font-semibold">
            <Gauge className="w-4 h-4 shrink-0" />
            <span>PQC TUNNELLING LATENCY GAUGE · ML-KEM-768 vs STANDARD AES-GCM</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Real-Time ML-KEM-768 Encryption Overhead &amp; Performance Impact Score
          </h2>
          <p className="text-xs text-slate-400">
            Benchmarks live post-quantum lattice key-encapsulation overhead against classical AES-256-GCM ZTNA tunnels across hardware-accelerated and software-only dataplanes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <select
            value={selectedCorridorId}
            onChange={(e) => setSelectedCorridorId(e.target.value)}
            aria-label="Select ZTNA tunnel corridor"
            className="bg-slate-950 border border-slate-800 text-slate-200 rounded-lg px-2.5 py-1.5 focus:outline-none focus:border-cyan-500 text-xs"
          >
            {CORRIDOR_PROFILES.map((c) => (
              <option key={c.id} value={c.id}>
                {c.label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setOffloadMode((m) => (m === 'hw_avx512' ? 'sw_cpu' : 'hw_avx512'))}
            className={`px-3 py-1.5 rounded-lg border transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
              offloadMode === 'hw_avx512'
                ? 'bg-emerald-950/50 border-emerald-700 text-emerald-300 font-semibold'
                : 'bg-amber-950/50 border-amber-700 text-amber-300 font-semibold'
            }`}
          >
            <Cpu className="w-3.5 h-3.5" />
            <span>{offloadMode === 'hw_avx512' ? 'AVX-512 / QAT Offload' : 'Software CPU Only'}</span>
          </button>

          <button
            type="button"
            onClick={handleTriggerRekeyBurst}
            className="px-3 py-1.5 rounded-lg bg-purple-950/60 hover:bg-purple-900/60 border border-purple-700/80 text-purple-200 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${rekeyBurstTicks > 0 ? 'animate-spin' : ''}`} />
            <span>{rekeyBurstTicks > 0 ? 'Re-Keying Fleet...' : 'ML-KEM-768 Re-Key Burst'}</span>
          </button>

          <button
            type="button"
            onClick={() => setIsLive((prev) => !prev)}
            className="p-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 hover:border-slate-700 cursor-pointer"
            title={isLive ? 'Pause live telemetry' : 'Resume live telemetry'}
          >
            {isLive ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
          </button>

          <button
            type="button"
            onClick={() => setHighContrast((prev) => !prev)}
            className={`p-1.5 rounded-lg border transition-colors cursor-pointer ${
              highContrast
                ? 'bg-amber-950/60 border-amber-500 text-amber-200'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
            title="Toggle High-Contrast NOC palette"
          >
            <Eye className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      {/* Main 12-Col Layout: D3 Precision Gauge (Left 5) + Overhead Telemetry & D3 Breakdown (Right 7) */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-stretch">
        {/* Left: D3 Dual-Arc Precision Gauge */}
        <div className="lg:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col items-center justify-between gap-3">
          <div className="w-full flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-400 flex items-center gap-1.5">
              <Lock className="w-3.5 h-3.5 text-purple-400" />
              <span>FIPS 203 ML-KEM-768</span>
            </span>
            <span className={`px-2 py-0.5 rounded border font-semibold ${statusMeta.bgClass} ${statusMeta.borderClass} ${statusMeta.textClass}`}>
              {statusMeta.label}
            </span>
          </div>

          <svg
            ref={gaugeSvgRef}
            className="w-full max-w-[320px] h-[224px] select-none overflow-visible"
            role="img"
            aria-label={`PQC Tunnelling Latency Gauge showing Performance Impact Score ${snapshot.performanceImpactScore} out of 100 with ${snapshot.pqcOverheadMs}ms ML-KEM-768 overhead`}
          />

          <div className="w-full pt-2.5 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-cyan-400 inline-block" />
              <span>Inner: AES-GCM ({snapshot.aesMs.toFixed(2)} ms)</span>
            </span>
            <span className="flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-purple-500 inline-block" />
              <span>ML-KEM-768 ({snapshot.mlKemTotalMs.toFixed(2)} ms)</span>
            </span>
          </div>
        </div>

        {/* Right: Metric Comparison Cards + D3 Stage-by-Stage Overhead Breakdown */}
        <div className="lg:col-span-7 flex flex-col justify-between gap-4">
          {/* 4-Card Live Latency & Throughput Comparison */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono">
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[10px] uppercase text-slate-400">AES-256-GCM Base</div>
              <div className="text-lg font-bold text-cyan-300 tabular-nums">
                {snapshot.aesMs.toFixed(2)} ms
              </div>
              <div className="text-[10px] text-slate-500">Classical tunnel</div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[10px] uppercase text-slate-400">ML-KEM-768 Hybrid</div>
              <div className="text-lg font-bold text-purple-300 tabular-nums">
                {snapshot.mlKemTotalMs.toFixed(2)} ms
              </div>
              <div className="text-[10px] text-slate-500">Post-quantum tunnel</div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[10px] uppercase text-slate-400">Added PQC Delta</div>
              <div className={`text-lg font-bold tabular-nums ${statusMeta.textClass}`}>
                +{snapshot.pqcOverheadMs.toFixed(2)} ms
              </div>
              <div className="text-[10px] text-slate-500">-{snapshot.throughputDeltaPct}% throughput</div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
              <div className="text-[10px] uppercase text-slate-400">Crypto CPU Load</div>
              <div className="text-lg font-bold text-slate-100 tabular-nums">
                {snapshot.cpuUtilPct}%
              </div>
              <div className="text-[10px] text-slate-500">{corridor.activePeers} ZTNA peers</div>
            </div>
          </div>

          {/* D3.js Stacked Micro-Latency Stage Breakdown */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
              <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-cyan-400" />
                <span>D3 Cryptographic Pipeline Breakdown (Per Handshake / Re-Key Cycle)</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400">
                {corridor.cipherSuite}
              </span>
            </div>

            <div ref={breakdownWrapRef} className="w-full min-h-[112px]">
              <svg
                ref={breakdownSvgRef}
                className="w-full h-[112px] select-none overflow-visible"
                role="img"
                aria-label="Stacked horizontal bar comparing AES-256-GCM baseline latency with ML-KEM-768 encapsulation, decapsulation, and framing overhead"
              />
            </div>

            {/* Stage Legend */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono">
              <div className="flex items-center justify-between bg-slate-900/70 px-2.5 py-1.5 rounded border border-slate-800">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2 h-2 rounded-xs bg-cyan-400" />
                  <span>AES-GCM</span>
                </span>
                <span className="tabular-nums text-slate-100 font-semibold">{snapshot.aesMs.toFixed(2)}ms</span>
              </div>
              <div className="flex items-center justify-between bg-slate-900/70 px-2.5 py-1.5 rounded border border-slate-800">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2 h-2 rounded-xs bg-purple-500" />
                  <span>KEM Encap</span>
                </span>
                <span className="tabular-nums text-slate-100 font-semibold">+{snapshot.encapMs.toFixed(2)}ms</span>
              </div>
              <div className="flex items-center justify-between bg-slate-900/70 px-2.5 py-1.5 rounded border border-slate-800">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2 h-2 rounded-xs bg-amber-500" />
                  <span>KEM Decap</span>
                </span>
                <span className="tabular-nums text-slate-100 font-semibold">+{snapshot.decapMs.toFixed(2)}ms</span>
              </div>
              <div className="flex items-center justify-between bg-slate-900/70 px-2.5 py-1.5 rounded border border-slate-800">
                <span className="flex items-center gap-1.5 text-slate-300">
                  <span className="w-2 h-2 rounded-xs bg-rose-500" />
                  <span>Framing</span>
                </span>
                <span className="tabular-nums text-slate-100 font-semibold">+{snapshot.framingMs.toFixed(2)}ms</span>
              </div>
            </div>
          </div>

          {/* Engineering Verdict Strip */}
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 text-slate-300">
              {snapshot.performanceImpactScore >= 70 ? (
                <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
              ) : (
                <Zap className="w-4 h-4 text-amber-400 shrink-0" />
              )}
              <span>
                <strong className="text-slate-100">{statusMeta.detail}:</strong>{' '}
                {corridor.throughputGbps.toFixed(1)} Gbps encrypted aggregate · Re-key cycle every {corridor.rekeyIntervalMin}m
                {rekeyBurstTicks > 0 ? ' (Live fleet re-key burst active)' : ''}.
              </span>
            </div>
            <span className="font-mono text-[11px] text-cyan-400">
              1,184 B pk / 1,088 B ct · Zero MTU Frag
            </span>
          </div>
        </div>
      </div>
    </section>
  );
};
