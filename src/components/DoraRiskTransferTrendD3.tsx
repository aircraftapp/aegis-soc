import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { CalendarClock, TrendingUp } from 'lucide-react';

interface DoraRiskTransferTrendD3Props {
  liveRiskTransferScore: number;
  liveHardeningPct: number;
  activeStandardLabel: string;
}

interface DailyMaturityPoint {
  dayIndex: number;
  dayLabel: string;
  dateLabel: string;
  hardeningPct: number;
  riskTransferScore: number;
  milestone?: string;
}

const MILESTONES_BY_DAY: Record<number, string> = {
  6: 'FIDO2 Hardware MFA Cutover',
  14: 'ML-KEM-768 PQC Backbone Cutover',
  21: 'Ceph RGW COMPLIANCE WORM Lock',
  26: 'RPKI-ROV Strict Reject Policy',
};

function build30DaySeries(liveScore: number, liveHardening: number): DailyMaturityPoint[] {
  const points: DailyMaturityPoint[] = [];
  const startHardening = 74.2;
  const startScore = 67.8;

  for (let i = 0; i < 30; i++) {
    const progress = i / 29;
    // S-curve + milestone step lifts demonstrating realistic 30-day security maturity evolution
    const eased = 1 - Math.pow(1 - progress, 1.75);
    const milestoneBoost =
      (i >= 6 ? 1.8 : 0) + (i >= 14 ? 2.1 : 0) + (i >= 21 ? 1.9 : 0) + (i >= 26 ? 1.1 : 0);
    const smallWave = Math.sin(i * 0.85) * 0.7;

    let hardening = startHardening + (liveHardening - startHardening) * eased + smallWave * 0.5;
    let score =
      startScore + (liveScore - startScore) * eased + milestoneBoost * 0.18 + smallWave * 0.65;

    if (i === 29) {
      hardening = liveHardening;
      score = liveScore;
    }

    const daysAgo = 29 - i;
    points.push({
      dayIndex: i,
      dayLabel: daysAgo === 0 ? 'Today' : `D-${String(daysAgo).padStart(2, '0')}`,
      dateLabel: daysAgo === 0 ? 'Live Posture' : `${daysAgo}d ago`,
      hardeningPct: Number(Math.max(60, Math.min(100, hardening)).toFixed(1)),
      riskTransferScore: Number(Math.max(55, Math.min(100, score)).toFixed(1)),
      milestone: MILESTONES_BY_DAY[i],
    });
  }
  return points;
}

function computePearsonCorrelation(xs: number[], ys: number[]): number {
  const n = xs.length;
  if (n === 0) return 0;
  const meanX = xs.reduce((a, b) => a + b, 0) / n;
  const meanY = ys.reduce((a, b) => a + b, 0) / n;
  let num = 0;
  let denX = 0;
  let denY = 0;
  for (let i = 0; i < n; i++) {
    const dx = xs[i] - meanX;
    const dy = ys[i] - meanY;
    num += dx * dy;
    denX += dx * dx;
    denY += dy * dy;
  }
  const denom = Math.sqrt(denX * denY);
  return denom > 0 ? Number((num / denom).toFixed(2)) : 0;
}

export const DoraRiskTransferTrendD3: React.FC<DoraRiskTransferTrendD3Props> = ({
  liveRiskTransferScore,
  liveHardeningPct,
  activeStandardLabel,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(860);
  const [seriesFocus, setSeriesFocus] = useState<'BOTH' | 'SCORE' | 'HARDENING'>('BOTH');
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
    () => build30DaySeries(liveRiskTransferScore, liveHardeningPct),
    [liveRiskTransferScore, liveHardeningPct]
  );

  const summary = useMemo(() => {
    const first = series[0];
    const last = series[series.length - 1];
    const scoreGain = Number((last.riskTransferScore - first.riskTransferScore).toFixed(1));
    const hardeningGain = Number((last.hardeningPct - first.hardeningPct).toFixed(1));
    const correlation = computePearsonCorrelation(
      series.map((p) => p.hardeningPct),
      series.map((p) => p.riskTransferScore)
    );
    return { scoreGain, hardeningGain, correlation };
  }, [series]);

  const activePoint = series[Math.min(series.length - 1, Math.max(0, hoveredIdx))] ?? series[29];

  // Render D3.js 30-day dual-series trend chart with smooth transitions and interactive scrubber
  useEffect(() => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const transMs = prefersReducedMotion ? 0 : 520;

    const width = Math.max(560, containerWidth);
    const height = 250;
    const margin = { top: 28, right: 24, bottom: 30, left: 46 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', width).attr('height', height);

    const defs = svg
      .selectAll<SVGDefsElement, null>('defs.rt-defs')
      .data([null])
      .join('defs')
      .attr('class', 'rt-defs');

    if (defs.select('#rtScoreGrad').empty()) {
      const scoreGrad = defs
        .append('linearGradient')
        .attr('id', 'rtScoreGrad')
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '0%')
        .attr('y2', '100%');
      scoreGrad.append('stop').attr('offset', '0%').attr('stop-color', '#10b981').attr('stop-opacity', 0.34);
      scoreGrad.append('stop').attr('offset', '100%').attr('stop-color', '#10b981').attr('stop-opacity', 0.01);

      const hardGrad = defs
        .append('linearGradient')
        .attr('id', 'rtHardGrad')
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '0%')
        .attr('y2', '100%');
      hardGrad.append('stop').attr('offset', '0%').attr('stop-color', '#22d3ee').attr('stop-opacity', 0.24);
      hardGrad.append('stop').attr('offset', '100%').attr('stop-color', '#22d3ee').attr('stop-opacity', 0.01);
    }

    const g = svg
      .selectAll<SVGGElement, null>('g.rt-plot')
      .data([null])
      .join('g')
      .attr('class', 'rt-plot')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3.scaleLinear().domain([0, 29]).range([0, innerWidth]);
    const yScale = d3.scaleLinear().domain([60, 102]).range([innerHeight, 0]);

    // Horizontal Y gridlines
    const yTicks = [65, 75, 85, 94, 100];
    g.selectAll<SVGLineElement, number>('line.rt-y-grid')
      .data(yTicks)
      .join('line')
      .attr('class', 'rt-y-grid')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('y1', (d) => yScale(d))
      .attr('y2', (d) => yScale(d))
      .attr('stroke', (d) => (d === 94 ? '#f59e0b' : '#1e293b'))
      .attr('stroke-opacity', (d) => (d === 94 ? 0.65 : 1))
      .attr('stroke-dasharray', (d) => (d === 94 ? '4 4' : '2 3'));

    // Y-axis tick labels
    g.selectAll<SVGTextElement, number>('text.rt-y-label')
      .data(yTicks)
      .join('text')
      .attr('class', 'rt-y-label')
      .attr('x', -8)
      .attr('y', (d) => yScale(d) + 3.5)
      .attr('text-anchor', 'end')
      .attr('fill', (d) => (d === 94 ? '#fcd34d' : '#94a3b8'))
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => `${d}`);

    // Tier-1 Underwriting Binding Floor label
    g.selectAll<SVGTextElement, null>('text.rt-tier1-label')
      .data([null])
      .join('text')
      .attr('class', 'rt-tier1-label')
      .attr('x', innerWidth - 4)
      .attr('y', yScale(94) - 5)
      .attr('text-anchor', 'end')
      .attr('fill', '#fcd34d')
      .attr('font-size', 9.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text('Tier-1 Underwriting Floor (94.0)');

    // X-axis tick labels every 5 days + Today
    const xTickIndices = [0, 5, 10, 15, 20, 25, 29];
    g.selectAll<SVGTextElement, number>('text.rt-x-label')
      .data(xTickIndices)
      .join('text')
      .attr('class', 'rt-x-label')
      .attr('x', (idx) => xScale(idx))
      .attr('y', innerHeight + 18)
      .attr('text-anchor', (idx) => (idx === 0 ? 'start' : idx === 29 ? 'end' : 'middle'))
      .attr('fill', '#94a3b8')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((idx) => series[idx]?.dayLabel ?? '');

    // Milestone vertical markers
    const milestones = series.filter((p) => Boolean(p.milestone));
    const milestoneGroup = g
      .selectAll<SVGGElement, DailyMaturityPoint>('g.rt-milestone')
      .data(milestones, (d) => d.dayIndex)
      .join((enter) => {
        const mg = enter.append('g').attr('class', 'rt-milestone');
        mg.append('line').attr('class', 'rt-ms-line');
        mg.append('circle').attr('class', 'rt-ms-dot');
        mg.append('text').attr('class', 'rt-ms-label');
        return mg;
      });

    milestoneGroup
      .select<SVGLineElement>('line.rt-ms-line')
      .attr('x1', (d) => xScale(d.dayIndex))
      .attr('x2', (d) => xScale(d.dayIndex))
      .attr('y1', 4)
      .attr('y2', innerHeight)
      .attr('stroke', '#334155')
      .attr('stroke-dasharray', '2 3');

    milestoneGroup
      .select<SVGCircleElement>('circle.rt-ms-dot')
      .attr('cx', (d) => xScale(d.dayIndex))
      .attr('cy', (d) => yScale(d.riskTransferScore))
      .attr('r', 3.5)
      .attr('fill', '#f59e0b')
      .attr('stroke', '#020617')
      .attr('stroke-width', 1.2);

    milestoneGroup
      .select<SVGTextElement>('text.rt-ms-label')
      .attr('x', (d) => xScale(d.dayIndex))
      .attr('y', -8)
      .attr('text-anchor', 'middle')
      .attr('fill', '#94a3b8')
      .attr('font-size', 8.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => d.dayLabel);

    // Generators
    const hardAreaGen = d3
      .area<DailyMaturityPoint>()
      .x((d) => xScale(d.dayIndex))
      .y0(innerHeight)
      .y1((d) => yScale(d.hardeningPct))
      .curve(d3.curveMonotoneX);

    const hardLineGen = d3
      .line<DailyMaturityPoint>()
      .x((d) => xScale(d.dayIndex))
      .y((d) => yScale(d.hardeningPct))
      .curve(d3.curveMonotoneX);

    const scoreAreaGen = d3
      .area<DailyMaturityPoint>()
      .x((d) => xScale(d.dayIndex))
      .y0(innerHeight)
      .y1((d) => yScale(d.riskTransferScore))
      .curve(d3.curveMonotoneX);

    const scoreLineGen = d3
      .line<DailyMaturityPoint>()
      .x((d) => xScale(d.dayIndex))
      .y((d) => yScale(d.riskTransferScore))
      .curve(d3.curveMonotoneX);

    const hardOpacity = seriesFocus === 'SCORE' ? 0.14 : 1;
    const scoreOpacity = seriesFocus === 'HARDENING' ? 0.14 : 1;

    // Hardening Area + Line
    g.selectAll<SVGPathElement, DailyMaturityPoint[]>('path.rt-hard-area')
      .data([series])
      .join('path')
      .attr('class', 'rt-hard-area')
      .attr('fill', 'url(#rtHardGrad)')
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('opacity', hardOpacity)
      .attr('d', hardAreaGen);

    g.selectAll<SVGPathElement, DailyMaturityPoint[]>('path.rt-hard-line')
      .data([series])
      .join('path')
      .attr('class', 'rt-hard-line')
      .attr('fill', 'none')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 2)
      .attr('stroke-dasharray', '5 3')
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('opacity', hardOpacity)
      .attr('d', hardLineGen);

    // Risk Transfer Score Area + Line
    g.selectAll<SVGPathElement, DailyMaturityPoint[]>('path.rt-score-area')
      .data([series])
      .join('path')
      .attr('class', 'rt-score-area')
      .attr('fill', 'url(#rtScoreGrad)')
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('opacity', scoreOpacity)
      .attr('d', scoreAreaGen);

    g.selectAll<SVGPathElement, DailyMaturityPoint[]>('path.rt-score-line')
      .data([series])
      .join('path')
      .attr('class', 'rt-score-line')
      .attr('fill', 'none')
      .attr('stroke', '#10b981')
      .attr('stroke-width', 2.5)
      .transition()
      .duration(transMs)
      .ease(d3.easeCubicOut)
      .attr('opacity', scoreOpacity)
      .attr('d', scoreLineGen);

    // Active crosshair scrubber indicator
    const cx = xScale(activePoint.dayIndex);
    g.selectAll<SVGLineElement, null>('line.rt-scrubber-line')
      .data([null])
      .join('line')
      .attr('class', 'rt-scrubber-line')
      .attr('y1', 0)
      .attr('y2', innerHeight)
      .attr('stroke', '#64748b')
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '3 3')
      .attr('x1', cx)
      .attr('x2', cx);

    g.selectAll<SVGCircleElement, null>('circle.rt-scrubber-hard')
      .data([null])
      .join('circle')
      .attr('class', 'rt-scrubber-hard')
      .attr('r', 4.5)
      .attr('fill', '#22d3ee')
      .attr('stroke', '#020617')
      .attr('stroke-width', 1.5)
      .attr('opacity', hardOpacity)
      .attr('cx', cx)
      .attr('cy', yScale(activePoint.hardeningPct));

    g.selectAll<SVGCircleElement, null>('circle.rt-scrubber-score')
      .data([null])
      .join('circle')
      .attr('class', 'rt-scrubber-score')
      .attr('r', 5)
      .attr('fill', '#10b981')
      .attr('stroke', '#ecfdf5')
      .attr('stroke-width', 1.6)
      .attr('opacity', scoreOpacity)
      .attr('cx', cx)
      .attr('cy', yScale(activePoint.riskTransferScore));

    // Invisible interactive overlay for smooth 30-day scrubbing
    g.selectAll<SVGRectElement, null>('rect.rt-hover-overlay')
      .data([null])
      .join('rect')
      .attr('class', 'rt-hover-overlay')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', innerWidth)
      .attr('height', innerHeight)
      .attr('fill', 'transparent')
      .style('cursor', 'crosshair')
      .on('mousemove', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        const rawIdx = Math.round(xScale.invert(mx));
        const clamped = Math.max(0, Math.min(29, rawIdx));
        setHoveredIdx(clamped);
      })
      .on('click', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        const rawIdx = Math.round(xScale.invert(mx));
        const clamped = Math.max(0, Math.min(29, rawIdx));
        setHoveredIdx(clamped);
      });
  }, [series, containerWidth, seriesFocus, activePoint]);

  return (
    <section
      aria-label="30-Day Risk Transfer Historical Trend"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3.5 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
            <span className="text-emerald-300 font-semibold">
              30d Score Gain +{summary.scoreGain} pts
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-cyan-300 font-semibold">
              Hardening Lift +{summary.hardeningGain}%
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-slate-200">Correlation r = {summary.correlation}</span>
            <span aria-hidden="true">·</span>
            <span>Standard: {activeStandardLabel}</span>
          </div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              30-Day Risk Transfer &amp; Infrastructure Hardening Maturity Trend (D3.js)
            </span>
          </h2>
        </div>

        <div
          role="group"
          aria-label="Select series focus on Risk Transfer trend chart"
          className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px] shrink-0"
        >
          {(
            [
              { id: 'BOTH', label: 'Both Correlated' },
              { id: 'SCORE', label: 'Risk Transfer' },
              { id: 'HARDENING', label: 'Hardening %' },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setSeriesFocus(tab.id)}
              className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                seriesFocus === tab.id
                  ? 'bg-slate-800 text-emerald-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>
      </div>

      {/* Interactive Scrubber Auditor Telemetry Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono text-xs tabular-nums">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400 flex items-center gap-1">
            <CalendarClock className="w-3 h-3 text-slate-400" />
            <span>Inspected Window</span>
          </div>
          <div className="text-base font-bold text-slate-100 mt-0.5">
            {activePoint.dayLabel} <span className="text-xs font-normal text-slate-400">({activePoint.dateLabel})</span>
          </div>
        </div>
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400">Risk Transfer Score</div>
          <div className="text-base font-bold text-emerald-400 mt-0.5">
            {activePoint.riskTransferScore.toFixed(1)} / 100
          </div>
        </div>
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400">CIS / DORA Hardening</div>
          <div className="text-base font-bold text-cyan-300 mt-0.5">
            {activePoint.hardeningPct.toFixed(1)}% Hardened
          </div>
        </div>
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400">Auditor Milestone Event</div>
          <div className="text-xs font-semibold text-amber-300 mt-1 truncate">
            {activePoint.milestone ?? 'Continuous CIS drift enforcement'}
          </div>
        </div>
      </div>

      {/* D3 Chart Canvas */}
      <div className="p-4 rounded-lg bg-slate-950/75 border border-slate-800 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-slate-400">
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <span className="w-3.5 h-0.5 bg-emerald-400 inline-block" />
              Risk Transfer Score (0–100)
            </span>
            <span className="inline-flex items-center gap-1.5 text-cyan-300">
              <span className="w-3.5 h-0.5 border-t-2 border-dashed border-cyan-400 inline-block" />
              Hardening Status (%)
            </span>
            <span className="inline-flex items-center gap-1.5 text-amber-300">
              <span className="w-2 h-2 rounded-full bg-amber-400 inline-block" />
              Security Maturity Milestones
            </span>
          </div>
          <span>Hover or click across the 30-day axis to scrub daily auditor evidence</span>
        </div>

        <div ref={containerRef} className="w-full overflow-x-auto">
          <svg
            ref={svgRef}
            className="block w-full"
            role="img"
            aria-label="D3 30-day Risk Transfer Score and Hardening Status historical trend chart"
          />
        </div>
      </div>
    </section>
  );
};
