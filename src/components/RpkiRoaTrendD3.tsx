import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Activity, AlertTriangle, TrendingUp } from 'lucide-react';

export interface RoaHourlyTrendPoint {
  hourLabel: string;
  successRatePct: number;
  invalidatedPrefixes: number;
  recurringDip: boolean;
  patternNote: string;
  correlatedIxp?: string;
  correlatedAsn?: number;
}

interface RpkiRoaTrendD3Props {
  series: RoaHourlyTrendPoint[];
  mean24h: number;
  lowestPt: RoaHourlyTrendPoint;
  recurringCount: number;
  highContrast: boolean;
  showInvalidBars: boolean;
  onToggleInvalidBars: () => void;
  onSelectRecurringDip?: (point: RoaHourlyTrendPoint) => void;
}

export const RpkiRoaTrendD3: React.FC<RpkiRoaTrendD3Props> = ({
  series,
  mean24h,
  lowestPt,
  recurringCount,
  highContrast,
  showInvalidBars,
  onToggleInvalidBars,
  onSelectRecurringDip,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [width, setWidth] = useState<number>(860);
  const [showMovingAvg, setShowMovingAvg] = useState<boolean>(true);
  const [showCadenceBands, setShowCadenceBands] = useState<boolean>(true);
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);
  const [selectedDipHour, setSelectedDipHour] = useState<string | null>(null);

  // Compute 4-hour rolling simple moving average to reveal baseline drift beneath hourly spikes
  const enrichedSeries = useMemo(() => {
    return series.map((pt, idx) => {
      const start = Math.max(0, idx - 3);
      const slice = series.slice(start, idx + 1);
      const sma4h = Number(
        (slice.reduce((acc, item) => acc + item.successRatePct, 0) / slice.length).toFixed(2)
      );
      return { ...pt, index: idx, sma4h };
    });
  }, [series]);

  // Responsive container observer
  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const nextW = Math.max(320, Math.floor(entry.contentRect.width));
        setWidth(nextW);
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // D3 rendering & smooth transitions
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || enrichedSeries.length === 0) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const transitionMs = prefersReducedMotion ? 0 : 480;

    const height = 248;
    const margin = {
      top: 22,
      right: showInvalidBars ? 46 : 20,
      bottom: 30,
      left: 44,
    };
    const innerW = Math.max(180, width - margin.left - margin.right);
    const innerH = height - margin.top - margin.bottom;

    const palette = highContrast
      ? {
          bg: '#000000',
          grid: '#334155',
          axisText: '#f8fafc',
          lineStroke: '#00f5d4',
          areaTop: '#00f5d4',
          smaStroke: '#38bdf8',
          slaStroke: '#facc15',
          slaText: '#fef08a',
          barFill: '#ff4d6d',
          dipFill: '#ff2a55',
          dipStroke: '#ffffff',
          bandFill: 'rgba(255, 42, 85, 0.22)',
          breachFill: 'rgba(255, 42, 85, 0.14)',
        }
      : {
          bg: '#020617',
          grid: '#1e293b',
          axisText: '#94a3b8',
          lineStroke: '#34d399',
          areaTop: '#10b981',
          smaStroke: '#38bdf8',
          slaStroke: '#f59e0b',
          slaText: '#fcd34d',
          barFill: '#f43f5e',
          dipFill: '#f43f5e',
          dipStroke: '#fecdd3',
          bandFill: 'rgba(244, 63, 94, 0.12)',
          breachFill: 'rgba(244, 63, 94, 0.08)',
        };

    const svg = d3.select(svgEl);
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    // Defs for gradient and clipPath
    let defs = svg.select<SVGDefsElement>('defs');
    if (defs.empty()) {
      defs = svg.append('defs');
    }
    defs.selectAll('*').remove();

    const grad = defs
      .append('linearGradient')
      .attr('id', 'd3RpkiSuccessGrad')
      .attr('x1', '0%')
      .attr('y1', '0%')
      .attr('x2', '0%')
      .attr('y2', '100%');
    grad
      .append('stop')
      .attr('offset', '0%')
      .attr('stop-color', palette.areaTop)
      .attr('stop-opacity', highContrast ? 0.38 : 0.28);
    grad
      .append('stop')
      .attr('offset', '100%')
      .attr('stop-color', palette.areaTop)
      .attr('stop-opacity', 0.01);

    // Root container group
    let root = svg.select<SVGGElement>('g.d3-rpki-root');
    if (root.empty()) {
      root = svg.append('g').attr('class', 'd3-rpki-root');
      root.append('rect').attr('class', 'plot-bg');
      root.append('rect').attr('class', 'sla-breach-zone');
      root.append('g').attr('class', 'cadence-bands');
      root.append('g').attr('class', 'grid-lines');
      root.append('g').attr('class', 'invalid-bars');
      root.append('path').attr('class', 'rate-area');
      root.append('g').attr('class', 'sla-line-group');
      root.append('path').attr('class', 'sma-line');
      root.append('path').attr('class', 'rate-line');
      root.append('g').attr('class', 'rate-points');
      root.append('g').attr('class', 'dip-markers');
      root.append('g').attr('class', 'x-axis');
      root.append('g').attr('class', 'y-axis-left');
      root.append('g').attr('class', 'y-axis-right');
      root.append('g').attr('class', 'hover-layer');
      root.append('rect').attr('class', 'interaction-overlay');
    }

    root.attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3
      .scalePoint<string>()
      .domain(enrichedSeries.map((d) => d.hourLabel))
      .range([0, innerW])
      .padding(0.35);

    const yRate = d3.scaleLinear().domain([86, 100]).range([innerH, 0]);
    const yInvalid = d3.scaleLinear().domain([0, 28]).range([innerH, 0]);

    const stepPx =
      enrichedSeries.length > 1
        ? (xScale(enrichedSeries[1].hourLabel) ?? 0) - (xScale(enrichedSeries[0].hourLabel) ?? 0)
        : 24;

    // Background & SLA Breach Zone (< 95%)
    root
      .select<SVGRectElement>('rect.plot-bg')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', innerW)
      .attr('height', innerH)
      .attr('rx', 4)
      .attr('fill', palette.bg);

    const slaY = yRate(95);
    root
      .select<SVGRectElement>('rect.sla-breach-zone')
      .attr('x', 0)
      .attr('y', slaY)
      .attr('width', innerW)
      .attr('height', Math.max(0, innerH - slaY))
      .attr('fill', palette.breachFill);

    // Recurring 8h Invalidation Cadence Bands
    const recurringPoints = showCadenceBands
      ? enrichedSeries.filter((d) => d.recurringDip)
      : [];
    const bandWidth = Math.max(18, Math.min(34, stepPx * 0.92));

    const bandGroups = root
      .select<SVGGElement>('g.cadence-bands')
      .selectAll<SVGGElement, (typeof enrichedSeries)[number]>('g.cadence-band')
      .data(recurringPoints, (d) => d.hourLabel);

    const bandEnter = bandGroups.enter().append('g').attr('class', 'cadence-band');
    bandEnter.append('rect');
    bandEnter.append('text');

    const bandMerged = bandEnter.merge(bandGroups);
    bandMerged
      .select('rect')
      .transition()
      .duration(transitionMs)
      .attr('x', (d) => (xScale(d.hourLabel) ?? 0) - bandWidth / 2)
      .attr('y', 0)
      .attr('width', bandWidth)
      .attr('height', innerH)
      .attr('fill', palette.bandFill);

    bandMerged
      .select('text')
      .attr('x', (d) => xScale(d.hourLabel) ?? 0)
      .attr('y', -6)
      .attr('text-anchor', 'middle')
      .attr('fill', palette.dipStroke)
      .attr('font-size', '9px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', '700')
      .text((d) => `8h Dip (${d.hourLabel})`);

    bandGroups.exit().remove();

    // Horizontal Grid Lines
    const yTicks = [86, 88, 90, 92, 95, 98, 100];
    const gridLines = root
      .select<SVGGElement>('g.grid-lines')
      .selectAll<SVGLineElement, number>('line')
      .data(yTicks);

    gridLines
      .enter()
      .append('line')
      .merge(gridLines)
      .attr('x1', 0)
      .attr('x2', innerW)
      .attr('y1', (d) => yRate(d))
      .attr('y2', (d) => yRate(d))
      .attr('stroke', palette.grid)
      .attr('stroke-dasharray', '3 3')
      .attr('stroke-width', 1);
    gridLines.exit().remove();

    // Optional Invalidated Prefix Volume Bars
    const barW = Math.max(5, Math.min(12, stepPx * 0.42));
    const barsData = showInvalidBars ? enrichedSeries : [];
    const bars = root
      .select<SVGGElement>('g.invalid-bars')
      .selectAll<SVGRectElement, (typeof enrichedSeries)[number]>('rect')
      .data(barsData, (d) => d.hourLabel);

    bars
      .enter()
      .append('rect')
      .attr('x', (d) => (xScale(d.hourLabel) ?? 0) - barW / 2)
      .attr('y', innerH)
      .attr('width', barW)
      .attr('height', 0)
      .attr('rx', 1.5)
      .merge(bars)
      .transition()
      .duration(transitionMs)
      .ease(d3.easeCubicOut)
      .attr('x', (d) => (xScale(d.hourLabel) ?? 0) - barW / 2)
      .attr('y', (d) => yInvalid(d.invalidatedPrefixes))
      .attr('width', barW)
      .attr('height', (d) => Math.max(0, innerH - yInvalid(d.invalidatedPrefixes)))
      .attr('fill', palette.barFill)
      .attr('fill-opacity', (d) =>
        d.recurringDip ? (highContrast ? 0.85 : 0.62) : highContrast ? 0.5 : 0.3
      );

    bars.exit().transition().duration(transitionMs).attr('y', innerH).attr('height', 0).remove();

    // Area + Line Generators
    const areaGen = d3
      .area<(typeof enrichedSeries)[number]>()
      .x((d) => xScale(d.hourLabel) ?? 0)
      .y0(innerH)
      .y1((d) => yRate(d.successRatePct))
      .curve(d3.curveMonotoneX);

    const lineGen = d3
      .line<(typeof enrichedSeries)[number]>()
      .x((d) => xScale(d.hourLabel) ?? 0)
      .y((d) => yRate(d.successRatePct))
      .curve(d3.curveMonotoneX);

    const smaGen = d3
      .line<(typeof enrichedSeries)[number]>()
      .x((d) => xScale(d.hourLabel) ?? 0)
      .y((d) => yRate(d.sma4h))
      .curve(d3.curveMonotoneX);

    root
      .select<SVGPathElement>('path.rate-area')
      .datum(enrichedSeries)
      .transition()
      .duration(transitionMs)
      .ease(d3.easeCubicOut)
      .attr('fill', 'url(#d3RpkiSuccessGrad)')
      .attr('d', areaGen);

    // 95% SLA Reference Line
    const slaGroup = root.select<SVGGElement>('g.sla-line-group');
    slaGroup.selectAll('*').remove();
    slaGroup
      .append('line')
      .attr('x1', 0)
      .attr('x2', innerW)
      .attr('y1', slaY)
      .attr('y2', slaY)
      .attr('stroke', palette.slaStroke)
      .attr('stroke-width', highContrast ? 2 : 1.4)
      .attr('stroke-dasharray', '5 4');

    slaGroup
      .append('text')
      .attr('x', innerW - 4)
      .attr('y', slaY - 5)
      .attr('text-anchor', 'end')
      .attr('fill', palette.slaText)
      .attr('font-size', '9.5px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', '700')
      .text('95.0% SLA Floor');

    // 4h Rolling Moving Average Line
    root
      .select<SVGPathElement>('path.sma-line')
      .datum(showMovingAvg ? enrichedSeries : [])
      .transition()
      .duration(transitionMs)
      .ease(d3.easeCubicOut)
      .attr('fill', 'none')
      .attr('stroke', palette.smaStroke)
      .attr('stroke-width', highContrast ? 2 : 1.5)
      .attr('stroke-dasharray', '4 3')
      .attr('opacity', showMovingAvg ? 0.9 : 0)
      .attr('d', (d) => (showMovingAvg ? smaGen(d) ?? '' : ''));

    // Primary ROA Validation Success Rate Line
    root
      .select<SVGPathElement>('path.rate-line')
      .datum(enrichedSeries)
      .transition()
      .duration(transitionMs)
      .ease(d3.easeCubicOut)
      .attr('fill', 'none')
      .attr('stroke', palette.lineStroke)
      .attr('stroke-width', highContrast ? 3 : 2.4)
      .attr('d', lineGen);

    // Standard Hourly Dots
    const normalDots = root
      .select<SVGGElement>('g.rate-points')
      .selectAll<SVGCircleElement, (typeof enrichedSeries)[number]>('circle')
      .data(
        enrichedSeries.filter((d) => !d.recurringDip),
        (d) => d.hourLabel
      );

    normalDots
      .enter()
      .append('circle')
      .attr('r', highContrast ? 3.2 : 2.6)
      .merge(normalDots)
      .transition()
      .duration(transitionMs)
      .ease(d3.easeCubicOut)
      .attr('cx', (d) => xScale(d.hourLabel) ?? 0)
      .attr('cy', (d) => yRate(d.successRatePct))
      .attr('fill', palette.lineStroke)
      .attr('stroke', palette.bg)
      .attr('stroke-width', 1.2);
    normalDots.exit().remove();

    // Recurring Invalidation Dip Markers (Clickable)
    const dipMarkers = root
      .select<SVGGElement>('g.dip-markers')
      .selectAll<SVGGElement, (typeof enrichedSeries)[number]>('g.dip-node')
      .data(
        enrichedSeries.filter((d) => d.recurringDip),
        (d) => d.hourLabel
      );

    const dipEnter = dipMarkers
      .enter()
      .append('g')
      .attr('class', 'dip-node')
      .style('cursor', 'pointer');
    dipEnter.append('circle').attr('class', 'dip-halo');
    dipEnter.append('circle').attr('class', 'dip-core');

    const dipMerged = dipEnter.merge(dipMarkers);
    dipMerged.on('click', (_event, d) => {
      setSelectedDipHour(d.hourLabel);
      onSelectRecurringDip?.(d);
    });

    dipMerged
      .select('circle.dip-halo')
      .transition()
      .duration(transitionMs)
      .attr('cx', (d) => xScale(d.hourLabel) ?? 0)
      .attr('cy', (d) => yRate(d.successRatePct))
      .attr('r', (d) => (selectedDipHour === d.hourLabel ? 11 : 8.5))
      .attr('fill', palette.dipFill)
      .attr('fill-opacity', 0.25)
      .attr('stroke', palette.dipStroke)
      .attr('stroke-width', (d) => (selectedDipHour === d.hourLabel ? 1.6 : 0.9));

    dipMerged
      .select('circle.dip-core')
      .transition()
      .duration(transitionMs)
      .attr('cx', (d) => xScale(d.hourLabel) ?? 0)
      .attr('cy', (d) => yRate(d.successRatePct))
      .attr('r', 4.4)
      .attr('fill', palette.dipFill)
      .attr('stroke', palette.dipStroke)
      .attr('stroke-width', 1.5);

    dipMarkers.exit().remove();

    // Axes
    const tickLabels = enrichedSeries
      .filter((_, idx) => idx % 2 === 0 || idx === enrichedSeries.length - 1)
      .map((d) => d.hourLabel);

    const xAxis = d3.axisBottom(xScale).tickValues(tickLabels).tickSize(0).tickPadding(10);
    root
      .select<SVGGElement>('g.x-axis')
      .attr('transform', `translate(0,${innerH})`)
      .call(xAxis)
      .call((g) => g.select('.domain').attr('stroke', palette.grid))
      .selectAll('text')
      .attr('fill', palette.axisText)
      .attr('font-size', '10px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');

    const yAxisLeft = d3
      .axisLeft(yRate)
      .tickValues([86, 90, 95, 100])
      .tickSize(0)
      .tickPadding(8)
      .tickFormat((d) => `${d}%`);

    root
      .select<SVGGElement>('g.y-axis-left')
      .call(yAxisLeft)
      .call((g) => g.select('.domain').remove())
      .selectAll('text')
      .attr('fill', palette.axisText)
      .attr('font-size', '10px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');

    const yAxisRightG = root
      .select<SVGGElement>('g.y-axis-right')
      .attr('transform', `translate(${innerW},0)`);

    if (showInvalidBars) {
      const yAxisRight = d3
        .axisRight(yInvalid)
        .ticks(4)
        .tickSize(0)
        .tickPadding(8)
        .tickFormat((d) => `${d}`);
      yAxisRightG
        .style('display', null)
        .call(yAxisRight)
        .call((g) => g.select('.domain').remove())
        .selectAll('text')
        .attr('fill', palette.barFill)
        .attr('font-size', '9.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');
    } else {
      yAxisRightG.style('display', 'none');
    }

    // Hover crosshair layer
    const hoverLayer = root.select<SVGGElement>('g.hover-layer');
    hoverLayer.selectAll('*').remove();

    if (hoveredIdx !== null && enrichedSeries[hoveredIdx]) {
      const pt = enrichedSeries[hoveredIdx];
      const cx = xScale(pt.hourLabel) ?? 0;
      const cy = yRate(pt.successRatePct);

      hoverLayer
        .append('line')
        .attr('x1', cx)
        .attr('x2', cx)
        .attr('y1', 0)
        .attr('y2', innerH)
        .attr('stroke', '#38bdf8')
        .attr('stroke-width', 1.2)
        .attr('stroke-dasharray', '3 3');

      hoverLayer
        .append('circle')
        .attr('cx', cx)
        .attr('cy', cy)
        .attr('r', 6)
        .attr('fill', pt.recurringDip ? palette.dipFill : '#38bdf8')
        .attr('stroke', '#ffffff')
        .attr('stroke-width', 2);
    }

    // Transparent pointer capture overlay
    root
      .select<SVGRectElement>('rect.interaction-overlay')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', innerW)
      .attr('height', innerH)
      .attr('fill', 'transparent')
      .style('cursor', 'crosshair')
      .on('mousemove', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        let nearest = 0;
        let minDist = Infinity;
        enrichedSeries.forEach((d, idx) => {
          const dist = Math.abs((xScale(d.hourLabel) ?? 0) - mx);
          if (dist < minDist) {
            minDist = dist;
            nearest = idx;
          }
        });
        setHoveredIdx(nearest);
      })
      .on('mouseleave', () => {
        setHoveredIdx(null);
      })
      .on('click', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        let nearest = 0;
        let minDist = Infinity;
        enrichedSeries.forEach((d, idx) => {
          const dist = Math.abs((xScale(d.hourLabel) ?? 0) - mx);
          if (dist < minDist) {
            minDist = dist;
            nearest = idx;
          }
        });
        const clicked = enrichedSeries[nearest];
        if (clicked?.recurringDip) {
          setSelectedDipHour(clicked.hourLabel);
          onSelectRecurringDip?.(clicked);
        }
      });
  }, [
    enrichedSeries,
    width,
    highContrast,
    showInvalidBars,
    showMovingAvg,
    showCadenceBands,
    hoveredIdx,
    selectedDipHour,
    onSelectRecurringDip,
  ]);

  const activeInspectPt =
    hoveredIdx !== null
      ? enrichedSeries[hoveredIdx]
      : enrichedSeries.find((p) => p.hourLabel === selectedDipHour) ??
        enrichedSeries[enrichedSeries.length - 1];

  return (
    <div
      className={`p-4 rounded-lg border space-y-3 ${
        highContrast
          ? 'bg-black border-slate-600'
          : 'bg-slate-950/70 border-slate-800'
      }`}
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-2.5">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
            <span className={highContrast ? 'text-teal-300 font-bold' : 'text-emerald-300 font-semibold'}>
              24h Mean {mean24h}%
            </span>
            <span aria-hidden="true">·</span>
            <span className={highContrast ? 'text-rose-300 font-bold' : 'text-rose-300 font-semibold'}>
              Trough {lowestPt.successRatePct}% ({lowestPt.hourLabel})
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-amber-300">
              {recurringCount} Recurring Invalidation Windows (8h Cadence)
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300">D3.js Engine</span>
          </div>
          <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
            <TrendingUp className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>
              24-Hour ROA Validation Success Rate Trend — Recurring Prefix Invalidation Pattern Analysis
            </span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={() => setShowMovingAvg((prev) => !prev)}
            className={`px-2.5 py-1 rounded border transition-colors cursor-pointer whitespace-nowrap ${
              showMovingAvg
                ? 'bg-slate-800 border-sky-700/70 text-sky-200'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {showMovingAvg ? '4h Moving Avg: On' : '4h Moving Avg: Off'}
          </button>

          <button
            type="button"
            onClick={() => setShowCadenceBands((prev) => !prev)}
            className={`px-2.5 py-1 rounded border transition-colors cursor-pointer whitespace-nowrap ${
              showCadenceBands
                ? 'bg-slate-800 border-rose-700/70 text-rose-200'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {showCadenceBands ? '8h Pattern Bands: On' : '8h Pattern Bands: Off'}
          </button>

          <button
            type="button"
            onClick={onToggleInvalidBars}
            className={`px-2.5 py-1 rounded border transition-colors cursor-pointer whitespace-nowrap ${
              showInvalidBars
                ? 'bg-slate-800 border-rose-700/70 text-rose-200'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            {showInvalidBars ? 'Invalid Volume: On' : 'Invalid Volume: Off'}
          </button>
        </div>
      </div>

      {/* D3 Chart Viewport */}
      <div ref={containerRef} className="w-full relative">
        <svg
          ref={svgRef}
          className="w-full h-[248px] block select-none"
          role="img"
          aria-label="D3.js 24-hour historical line chart displaying RPKI ROA validation success rates, 95% SLA threshold, 4-hour rolling average, and recurring 8-hour prefix invalidation windows"
        />
      </div>

      {/* Live Crosshair Telemetry Readout Bar (Zero-Occlusion Inspection) */}
      {activeInspectPt && (
        <div
          className={`rounded-md border px-3 py-2 flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-[11px] font-mono ${
            activeInspectPt.recurringDip
              ? 'bg-rose-950/30 border-rose-700/70'
              : 'bg-slate-900/80 border-slate-800'
          }`}
        >
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
            <span className="text-cyan-300 font-bold flex items-center gap-1">
              {activeInspectPt.recurringDip ? (
                <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
              ) : (
                <Activity className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              )}
              <span>Window {activeInspectPt.hourLabel} UTC</span>
            </span>
            <span className="text-slate-300">
              ROA Valid:{' '}
              <strong
                className={
                  activeInspectPt.successRatePct < 95 ? 'text-rose-300' : 'text-emerald-300'
                }
              >
                {activeInspectPt.successRatePct.toFixed(1)}%
              </strong>
            </span>
            <span className="text-slate-400">
              4h SMA: <strong className="text-sky-300">{activeInspectPt.sma4h.toFixed(1)}%</strong>
            </span>
            <span className="text-slate-400">
              Invalidated:{' '}
              <strong className="text-rose-300">{activeInspectPt.invalidatedPrefixes}</strong>
            </span>
            <span
              className={
                activeInspectPt.recurringDip
                  ? 'text-rose-300 font-bold'
                  : 'text-emerald-400 font-semibold'
              }
            >
              {activeInspectPt.recurringDip ? 'RECURRING 8H INVALIDATION DIP' : 'NOMINAL'}
            </span>
          </div>
          <span className="text-slate-300 font-sans text-[11px] lg:text-right">
            {activeInspectPt.patternNote}
          </span>
        </div>
      )}

      {/* Legend & Pattern Diagnostic Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400">
        <div className="flex flex-wrap items-center gap-x-4 gap-y-1">
          <span className="inline-flex items-center gap-1.5">
            <span
              className="inline-block w-3 h-0.5"
              style={{ backgroundColor: highContrast ? '#00f5d4' : '#34d399' }}
            />
            <span>ROA Valid %</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block w-3 h-0.5 border-t border-dashed border-sky-400" />
            <span>4h Moving Avg</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block w-3 h-0.5 border-t border-dashed border-amber-400" />
            <span>95% SLA Floor</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="inline-block w-2.5 h-2.5 rounded-full bg-rose-500 border border-rose-200" />
            <span>Recurring 8h Dip (Click to Focus)</span>
          </span>
        </div>
        <span className="text-slate-300 tabular-nums">
          Pattern: 04Z / 12Z / 20Z Sub-Prefix Leaks @ UAE-IX &amp; DE-CIX
        </span>
      </div>
    </div>
  );
};
