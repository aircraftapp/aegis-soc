import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Activity, Gauge } from 'lucide-react';

interface DoraComplianceDriftVelocityD3Props {
  liveHardeningPct: number;
}

type DriftDomainFilter = 'ALL' | 'OPENSTACK' | 'KUBERNETES' | 'CEPH';

interface DriftVelocityPoint {
  dayIndex: number;
  dayLabel: string;
  driftRatePer24h: number;
  reconciledPer24h: number;
  netDelta: number;
  driverNote: string;
}

const DOMAIN_CONFIG: Record<
  DriftDomainFilter,
  { label: string; scaleFactor: number; ceiling: number; peakNote: string; calmNote: string }
> = {
  ALL: {
    label: 'All Infrastructure',
    scaleFactor: 1.0,
    ceiling: 4.0,
    peakNote: 'Multi-cluster maintenance window induced temporary CIS drift spike',
    calmNote: 'Continuous CIS Ansible & eBPF drift reconciliation holding below SLA ceiling',
  },
  OPENSTACK: {
    label: 'OpenStack',
    scaleFactor: 0.42,
    ceiling: 1.8,
    peakNote: 'Neutron OVN security-group & Keystone token policy change wave',
    calmNote: 'Keystone FIDO2 & Neutron hardened baseline steady',
  },
  KUBERNETES: {
    label: 'Kubernetes',
    scaleFactor: 0.36,
    ceiling: 1.5,
    peakNote: 'Payments namespace workload rollout introduced sidecar privilege drift',
    calmNote: 'OPA Gatekeeper & CIS K8s admission policies blocking config drift',
  },
  CEPH: {
    label: 'Ceph Storage',
    scaleFactor: 0.22,
    ceiling: 1.0,
    peakNote: 'RGW WORM bucket retention & OSD rebalance parameter delta',
    calmNote: 'Ceph RGW S3 Object Lock COMPLIANCE baseline verified',
  },
};

function buildDriftVelocitySeries(
  domain: DriftDomainFilter,
  liveHardeningPct: number
): DriftVelocityPoint[] {
  const cfg = DOMAIN_CONFIG[domain];
  const points: DriftVelocityPoint[] = [];

  for (let i = 0; i < 30; i++) {
    const progress = i / 29;
    // Overall downward trend as hardening matures, with 2 realistic operational drift bursts
    const baselineDecay = 5.4 - progress * 3.8;
    const burst1 = i >= 7 && i <= 10 ? Math.sin(((i - 6) / 5) * Math.PI) * 2.4 : 0;
    const burst2 = i >= 18 && i <= 20 ? Math.sin(((i - 17) / 4) * Math.PI) * 1.7 : 0;
    const microNoise = Math.cos(i * 1.15) * 0.28;

    let rawDrift = Math.max(0.2, (baselineDecay + burst1 + burst2 + microNoise) * cfg.scaleFactor);
    if (i === 29) {
      // Tie live Today drift velocity inversely to live hardening posture
      const gapPenalty = Math.max(0, 100 - liveHardeningPct) * 0.24;
      rawDrift = Math.max(0.15, (0.55 + gapPenalty) * cfg.scaleFactor);
    }

    const driftRate = Number(rawDrift.toFixed(2));
    const reconciled = Number(
      Math.max(0.2, driftRate * (0.82 + progress * 0.34) + 0.12 * cfg.scaleFactor).toFixed(2)
    );
    const netDelta = Number((driftRate - reconciled).toFixed(2));
    const daysAgo = 29 - i;

    const isPeak = burst1 > 0.8 || burst2 > 0.8;
    points.push({
      dayIndex: i,
      dayLabel: daysAgo === 0 ? 'Today' : `D-${String(daysAgo).padStart(2, '0')}`,
      driftRatePer24h: driftRate,
      reconciledPer24h: reconciled,
      netDelta,
      driverNote:
        daysAgo === 0
          ? liveHardeningPct >= 98
            ? 'Zero-drift CIS hardened steady state verified'
            : `Live ${liveHardeningPct.toFixed(1)}% hardening posture generating residual config delta`
          : isPeak
          ? cfg.peakNote
          : cfg.calmNote,
    });
  }

  return points;
}

export const DoraComplianceDriftVelocityD3: React.FC<DoraComplianceDriftVelocityD3Props> = ({
  liveHardeningPct,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(860);
  const [domainFilter, setDomainFilter] = useState<DriftDomainFilter>('ALL');
  const [hoveredIdx, setHoveredIdx] = useState<number>(29);

  useEffect(() => {
    if (!containerRef.current) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0) {
          setContainerWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    ro.observe(containerRef.current);
    return () => ro.disconnect();
  }, []);

  const series = useMemo(
    () => buildDriftVelocitySeries(domainFilter, liveHardeningPct),
    [domainFilter, liveHardeningPct]
  );

  const ceiling = DOMAIN_CONFIG[domainFilter].ceiling;

  const stats = useMemo(() => {
    const first = series[0];
    const last = series[series.length - 1];
    const peak = series.reduce((m, p) => (p.driftRatePer24h > m.driftRatePer24h ? p : m));
    const velocityReductionPct =
      first.driftRatePer24h > 0
        ? Number(
            (
              ((first.driftRatePer24h - last.driftRatePer24h) / first.driftRatePer24h) *
              100
            ).toFixed(1)
          )
        : 0;
    const breachDays = series.filter((p) => p.driftRatePer24h > ceiling).length;
    return { current: last, peak, velocityReductionPct, breachDays };
  }, [series, ceiling]);

  const activePoint = series[Math.min(series.length - 1, Math.max(0, hoveredIdx))] ?? series[29];

  // D3.js historical Compliance Drift Velocity area chart with smooth transitions
  useEffect(() => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const transMs = prefersReducedMotion ? 0 : 500;

    const width = Math.max(560, containerWidth);
    const height = 240;
    const margin = { top: 24, right: 24, bottom: 30, left: 46 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', width).attr('height', height);

    const defs = svg
      .selectAll<SVGDefsElement, null>('defs.cdv-defs')
      .data([null])
      .join('defs')
      .attr('class', 'cdv-defs');

    if (defs.select('#cdvDriftAreaGrad').empty()) {
      const grad = defs
        .append('linearGradient')
        .attr('id', 'cdvDriftAreaGrad')
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '0%')
        .attr('y2', '100%');
      grad.append('stop').attr('offset', '0%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.45);
      grad.append('stop').attr('offset', '55%').attr('stop-color', '#f59e0b').attr('stop-opacity', 0.22);
      grad.append('stop').attr('offset', '100%').attr('stop-color', '#f59e0b').attr('stop-opacity', 0.02);
    }

    const g = svg
      .selectAll<SVGGElement, null>('g.cdv-plot')
      .data([null])
      .join('g')
      .attr('class', 'cdv-plot')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const maxVal = Math.max(
      ceiling * 1.25,
      d3.max(series, (d) => Math.max(d.driftRatePer24h, d.reconciledPer24h)) ?? 6
    );
    const yMax = Math.ceil(maxVal * 1.1 * 2) / 2;

    const xScale = d3.scaleLinear().domain([0, 29]).range([0, innerWidth]);
    const yScale = d3.scaleLinear().domain([0, yMax]).range([innerHeight, 0]);

    const yTicks = yScale.ticks(5);
    g.selectAll<SVGLineElement, number>('line.cdv-y-grid')
      .data(yTicks)
      .join('line')
      .attr('class', 'cdv-y-grid')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .transition()
      .duration(transMs)
      .attr('y1', (d) => yScale(d))
      .attr('y2', (d) => yScale(d))
      .attr('stroke', '#1e293b')
      .attr('stroke-dasharray', '2 3');

    g.selectAll<SVGTextElement, number>('text.cdv-y-label')
      .data(yTicks)
      .join('text')
      .attr('class', 'cdv-y-label')
      .attr('x', -8)
      .attr('text-anchor', 'end')
      .attr('fill', '#94a3b8')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .transition()
      .duration(transMs)
      .attr('y', (d) => yScale(d) + 3.5)
      .text((d) => d.toFixed(1));

    // DORA Art. 9 Drift Velocity Ceiling Reference Line
    g.selectAll<SVGLineElement, null>('line.cdv-ceiling')
      .data([null])
      .join('line')
      .attr('class', 'cdv-ceiling')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('stroke', '#f59e0b')
      .attr('stroke-width', 1.2)
      .attr('stroke-dasharray', '4 4')
      .transition()
      .duration(transMs)
      .attr('y1', yScale(ceiling))
      .attr('y2', yScale(ceiling));

    g.selectAll<SVGTextElement, null>('text.cdv-ceiling-label')
      .data([null])
      .join('text')
      .attr('class', 'cdv-ceiling-label')
      .attr('x', innerWidth - 4)
      .attr('text-anchor', 'end')
      .attr('fill', '#fcd34d')
      .attr('font-size', 9.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .transition()
      .duration(transMs)
      .attr('y', yScale(ceiling) - 5)
      .text(`CIS Drift Ceiling (${ceiling.toFixed(1)}/24h)`);

    // X-axis tick labels
    const xTickIndices = [0, 5, 10, 15, 20, 25, 29];
    g.selectAll<SVGTextElement, number>('text.cdv-x-label')
      .data(xTickIndices)
      .join('text')
      .attr('class', 'cdv-x-label')
      .attr('x', (idx) => xScale(idx))
      .attr('y', innerHeight + 18)
      .attr('text-anchor', (idx) => (idx === 0 ? 'start' : idx === 29 ? 'end' : 'middle'))
      .attr('fill', '#94a3b8')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((idx) => series[idx]?.dayLabel ?? '');

    const areaGen = d3
      .area<DriftVelocityPoint>()
      .x((d) => xScale(d.dayIndex))
      .y0(innerHeight)
      .y1((d) => yScale(d.driftRatePer24h))
      .curve(d3.curveMonotoneX);

    const driftLineGen = d3
      .line<DriftVelocityPoint>()
      .x((d) => xScale(d.dayIndex))
      .y((d) => yScale(d.driftRatePer24h))
      .curve(d3.curveMonotoneX);

    const reconciledLineGen = d3
      .line<DriftVelocityPoint>()
      .x((d) => xScale(d.dayIndex))
      .y((d) => yScale(d.reconciledPer24h))
      .curve(d3.curveMonotoneX);

    g.selectAll<SVGPathElement, DriftVelocityPoint[]>('path.cdv-area')
      .data([series])
      .join('path')
      .attr('class', 'cdv-area')
      .attr('fill', 'url(#cdvDriftAreaGrad)')
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('d', areaGen);

    g.selectAll<SVGPathElement, DriftVelocityPoint[]>('path.cdv-drift-line')
      .data([series])
      .join('path')
      .attr('class', 'cdv-drift-line')
      .attr('fill', 'none')
      .attr('stroke', '#f59e0b')
      .attr('stroke-width', 2.4)
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('d', driftLineGen);

    g.selectAll<SVGPathElement, DriftVelocityPoint[]>('path.cdv-reconcile-line')
      .data([series])
      .join('path')
      .attr('class', 'cdv-reconcile-line')
      .attr('fill', 'none')
      .attr('stroke', '#10b981')
      .attr('stroke-width', 1.8)
      .attr('stroke-dasharray', '5 3')
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('d', reconciledLineGen);

    // Interactive scrubber crosshair
    const cx = xScale(activePoint.dayIndex);
    g.selectAll<SVGLineElement, null>('line.cdv-scrubber')
      .data([null])
      .join('line')
      .attr('class', 'cdv-scrubber')
      .attr('y1', 0)
      .attr('y2', innerHeight)
      .attr('stroke', '#64748b')
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '3 3')
      .attr('x1', cx)
      .attr('x2', cx);

    g.selectAll<SVGCircleElement, null>('circle.cdv-dot-reconcile')
      .data([null])
      .join('circle')
      .attr('class', 'cdv-dot-reconcile')
      .attr('r', 4)
      .attr('fill', '#10b981')
      .attr('stroke', '#020617')
      .attr('stroke-width', 1.4)
      .attr('cx', cx)
      .attr('cy', yScale(activePoint.reconciledPer24h));

    g.selectAll<SVGCircleElement, null>('circle.cdv-dot-drift')
      .data([null])
      .join('circle')
      .attr('class', 'cdv-dot-drift')
      .attr('r', 5)
      .attr('fill', activePoint.driftRatePer24h > ceiling ? '#f43f5e' : '#f59e0b')
      .attr('stroke', '#fef3c7')
      .attr('stroke-width', 1.5)
      .attr('cx', cx)
      .attr('cy', yScale(activePoint.driftRatePer24h));

    g.selectAll<SVGRectElement, null>('rect.cdv-overlay')
      .data([null])
      .join('rect')
      .attr('class', 'cdv-overlay')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', innerWidth)
      .attr('height', innerHeight)
      .attr('fill', 'transparent')
      .style('cursor', 'crosshair')
      .on('mousemove', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        setHoveredIdx(Math.max(0, Math.min(29, Math.round(xScale.invert(mx)))));
      })
      .on('click', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        setHoveredIdx(Math.max(0, Math.min(29, Math.round(xScale.invert(mx)))));
      });
  }, [series, containerWidth, ceiling, activePoint]);

  return (
    <section
      aria-label="Compliance Drift Velocity Historical Chart"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3.5 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
            <span
              className={
                stats.current.driftRatePer24h <= ceiling
                  ? 'text-emerald-300 font-semibold'
                  : 'text-rose-300 font-semibold'
              }
            >
              Current {stats.current.driftRatePer24h.toFixed(2)} drifts / 24h
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300 font-semibold">
              30d Velocity Change {stats.velocityReductionPct >= 0 ? `-${stats.velocityReductionPct}%` : `+${Math.abs(stats.velocityReductionPct)}%`}
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-amber-300">
              Peak {stats.peak.driftRatePer24h.toFixed(2)}/24h ({stats.peak.dayLabel})
            </span>
            <span aria-hidden="true">·</span>
            <span>{stats.breachDays} Ceiling Breach Days</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Gauge className="w-4 h-4 text-amber-400 shrink-0" />
            <span>
              Compliance Drift Velocity (30-Day D3.js Area Chart) — CIS Baseline Deviation Rate
            </span>
          </h2>
        </div>

        {/* Domain Filter */}
        <div
          role="group"
          aria-label="Filter compliance drift velocity by infrastructure domain"
          className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px] shrink-0"
        >
          {(['ALL', 'OPENSTACK', 'KUBERNETES', 'CEPH'] as const).map((dom) => (
            <button
              key={dom}
              type="button"
              onClick={() => setDomainFilter(dom)}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                domainFilter === dom
                  ? 'bg-slate-800 text-amber-200 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {DOMAIN_CONFIG[dom].label}
            </button>
          ))}
        </div>
      </div>

      {/* Scrubbed Day Inspector Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs tabular-nums">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400">Inspected Day</div>
          <div className="text-base font-bold text-slate-100 mt-0.5">
            {activePoint.dayLabel}
          </div>
        </div>
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400">Drift Velocity</div>
          <div
            className={`text-base font-bold mt-0.5 ${
              activePoint.driftRatePer24h > ceiling ? 'text-rose-400' : 'text-amber-300'
            }`}
          >
            {activePoint.driftRatePer24h.toFixed(2)} / 24h
          </div>
        </div>
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400">Auto-Reconciled vs. Net Delta</div>
          <div className="text-base font-bold text-emerald-400 mt-0.5">
            {activePoint.reconciledPer24h.toFixed(2)}
            <span
              className={`text-xs ml-1.5 ${
                activePoint.netDelta <= 0 ? 'text-emerald-300' : 'text-rose-300'
              }`}
            >
              ({activePoint.netDelta > 0 ? `+${activePoint.netDelta}` : activePoint.netDelta})
            </span>
          </div>
        </div>
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400 flex items-center gap-1">
            <Activity className="w-3 h-3 text-cyan-400" />
            <span>Primary Drift Driver</span>
          </div>
          <div className="text-[11px] text-slate-200 mt-1 truncate" title={activePoint.driverNote}>
            {activePoint.driverNote}
          </div>
        </div>
      </div>

      {/* D3 Area Chart Container */}
      <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-slate-400">
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5 text-amber-300">
              <span className="w-3.5 h-0.5 bg-amber-400 inline-block" />
              Configuration Drift Velocity (drifts/24h)
            </span>
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <span className="w-3.5 h-0.5 border-t-2 border-dashed border-emerald-400 inline-block" />
              Automated Reconciliation Velocity
            </span>
          </div>
          <span>Hover or click across the 30-day timeline to inspect CIS deviation velocity</span>
        </div>

        <div ref={containerRef} className="w-full overflow-x-auto">
          <svg
            ref={svgRef}
            className="block w-full"
            role="img"
            aria-label="D3 30-day Compliance Drift Velocity historical area chart"
          />
        </div>
      </div>
    </section>
  );
};
