import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  TrendingUp,
  Landmark,
  ShieldCheck,
  SlidersHorizontal,
  Calendar,
  FileDown,
} from 'lucide-react';

interface ForecastMonthPoint {
  month: number;
  label: string;
  totalArrEurK: number;
  b2gArrEurK: number;
  enterpriseArrEurK: number;
  lowBandEurK: number;
  highBandEurK: number;
  governmentAccounts: number;
  certificationStage: string;
  milestoneLabel?: string;
}

interface RevenueForecastD3TabProps {
  onDownloadPitchDeck?: () => void;
}

type HorizonMonths = 12 | 24;
type CertificationPace = 'standard' | 'accelerated';

export const RevenueForecastD3Tab: React.FC<RevenueForecastD3TabProps> = ({
  onDownloadPitchDeck,
}) => {
  const [horizon, setHorizon] = useState<HorizonMonths>(24);
  const [certificationPace, setCertificationPace] = useState<CertificationPace>('standard');
  const [b2gAdoptionPct, setB2gAdoptionPct] = useState<number>(100);
  const [hoveredPoint, setHoveredPoint] = useState<ForecastMonthPoint | null>(null);
  const [tooltipPos, setTooltipPos] = useState<{ x: number; y: number }>({ x: 0, y: 0 });
  const [containerWidth, setContainerWidth] = useState<number>(860);

  const wrapperRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  // Track responsive container width cleanly
  useEffect(() => {
    const el = wrapperRef.current;
    if (!el) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 280) {
          setContainerWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Build mathematical 12- or 24-month ARR forecast tied to SecNumCloud milestones & government adoption
  const forecastData = useMemo<ForecastMonthPoint[]>(() => {
    const adoptionMult = b2gAdoptionPct / 100;
    const stage1Month = certificationPace === 'accelerated' ? 6 : 8;
    const stage2Month = certificationPace === 'accelerated' ? 12 : 15;
    const euScaleMonth = certificationPace === 'accelerated' ? 18 : 21;

    const points: ForecastMonthPoint[] = [];
    let b2gArr = 45; // Initial pilot run-rate (€K)
    let enterpriseArr = 75; // Regulated commercial pilot run-rate (€K)

    for (let m = 1; m <= horizon; m++) {
      let certStage = 'Pre-Audit Preparation & Design Pilots';
      let b2gGrowthRate = 0.085;
      let milestoneLabel: string | undefined;

      if (m === 3) {
        milestoneLabel = 'SecNumCloud Filing';
      }

      if (m >= stage1Month && m < stage2Month) {
        certStage = 'Stage 1 Approval (Regional Public-Sector Pilots Open)';
        b2gGrowthRate = 0.145;
        if (m === stage1Month) {
          milestoneLabel = 'Stage 1 Approval';
          b2gArr += 110 * adoptionMult;
        }
      } else if (m >= stage2Month && m < euScaleMonth) {
        certStage = 'Full SecNumCloud Qualification (National Ministry Contracts)';
        b2gGrowthRate = 0.175;
        if (m === stage2Month) {
          milestoneLabel = 'Full Certification';
          b2gArr += 260 * adoptionMult;
        }
      } else if (m >= euScaleMonth) {
        certStage = 'Pan-European Sovereign Cloud Expansion';
        b2gGrowthRate = 0.125;
        if (m === euScaleMonth) {
          milestoneLabel = 'EU Sovereign Scale';
          b2gArr += 210 * adoptionMult;
        }
      }

      if (m > 1) {
        b2gArr = b2gArr * (1 + b2gGrowthRate * adoptionMult) + 18 * adoptionMult;
        enterpriseArr = enterpriseArr * 1.095 + 14;
      }

      const roundedB2g = Math.round(b2gArr);
      const roundedEnt = Math.round(enterpriseArr);
      const total = roundedB2g + roundedEnt;
      const uncertaintySpread = 0.11 + (m / 24) * 0.13;

      points.push({
        month: m,
        label: `M${m}`,
        totalArrEurK: total,
        b2gArrEurK: roundedB2g,
        enterpriseArrEurK: roundedEnt,
        lowBandEurK: Math.round(total * (1 - uncertaintySpread)),
        highBandEurK: Math.round(total * (1 + uncertaintySpread * 1.15)),
        governmentAccounts: Math.max(1, Math.round(roundedB2g / 145)),
        certificationStage: certStage,
        milestoneLabel,
      });
    }

    return points;
  }, [horizon, certificationPace, b2gAdoptionPct]);

  const summary = useMemo(() => {
    const first = forecastData[0];
    const last = forecastData[forecastData.length - 1];
    const govSharePct =
      last.totalArrEurK > 0 ? Math.round((last.b2gArrEurK / last.totalArrEurK) * 100) : 0;
    const monthsSpan = Math.max(1, forecastData.length - 1);
    const cmgr =
      first.totalArrEurK > 0
        ? (Math.pow(last.totalArrEurK / first.totalArrEurK, 1 / monthsSpan) - 1) * 100
        : 0;
    const certUpliftEurK = Math.max(0, last.b2gArrEurK - Math.round(last.b2gArrEurK * 0.42));

    return {
      endArrEurM: (last.totalArrEurK / 1000).toFixed(2),
      endLowEurM: (last.lowBandEurK / 1000).toFixed(2),
      endHighEurM: (last.highBandEurK / 1000).toFixed(2),
      govSharePct,
      govAccounts: last.governmentAccounts,
      cmgrPct: cmgr.toFixed(1),
      certUpliftEurM: (certUpliftEurK / 1000).toFixed(2),
    };
  }, [forecastData]);

  // Render D3.js Interactive Revenue Forecast Chart
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || forecastData.length === 0) return;

    const width = Math.max(320, containerWidth);
    const height = 360;
    const margin = { top: 34, right: 28, bottom: 42, left: 68 };
    const innerW = width - margin.left - margin.right;
    const innerH = height - margin.top - margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', width).attr('height', height);

    const defs = svg.append('defs');

    // Gradient for Total ARR Area
    const arrGrad = defs
      .append('linearGradient')
      .attr('id', 'd3-arr-area-gradient')
      .attr('x1', '0%')
      .attr('y1', '0%')
      .attr('x2', '0%')
      .attr('y2', '100%');
    arrGrad.append('stop').attr('offset', '0%').attr('stop-color', '#22d3ee').attr('stop-opacity', 0.28);
    arrGrad.append('stop').attr('offset', '100%').attr('stop-color', '#22d3ee').attr('stop-opacity', 0.02);

    // Gradient for Risk Confidence Band
    const bandGrad = defs
      .append('linearGradient')
      .attr('id', 'd3-confidence-band-gradient')
      .attr('x1', '0%')
      .attr('y1', '0%')
      .attr('x2', '0%')
      .attr('y2', '100%');
    bandGrad.append('stop').attr('offset', '0%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.14);
    bandGrad.append('stop').attr('offset', '100%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.04);

    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3
      .scaleLinear()
      .domain([1, horizon])
      .range([0, innerW]);

    const maxY = d3.max(forecastData, (d) => d.highBandEurK) ?? 2000;
    const yScale = d3
      .scaleLinear()
      .domain([0, maxY * 1.1])
      .nice()
      .range([innerH, 0]);

    // Horizontal gridlines
    const yGrid = d3
      .axisLeft(yScale)
      .ticks(5)
      .tickSize(-innerW)
      .tickFormat(() => '');

    g.append('g')
      .attr('class', 'grid-lines')
      .call(yGrid)
      .call((sel) => sel.select('.domain').remove())
      .call((sel) =>
        sel
          .selectAll('line')
          .attr('stroke', '#1e293b')
          .attr('stroke-dasharray', '3,3')
      );

    // Risk Confidence Interval Band (Downside to Upside)
    const confidenceArea = d3
      .area<ForecastMonthPoint>()
      .x((d) => xScale(d.month))
      .y0((d) => yScale(d.lowBandEurK))
      .y1((d) => yScale(d.highBandEurK))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(forecastData)
      .attr('fill', 'url(#d3-confidence-band-gradient)')
      .attr('d', confidenceArea);

    // Total ARR Area Fill
    const totalArea = d3
      .area<ForecastMonthPoint>()
      .x((d) => xScale(d.month))
      .y0(innerH)
      .y1((d) => yScale(d.totalArrEurK))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(forecastData)
      .attr('fill', 'url(#d3-arr-area-gradient)')
      .attr('d', totalArea);

    // SecNumCloud Certification Milestone Vertical Markers
    const milestones = forecastData.filter((d) => Boolean(d.milestoneLabel));
    milestones.forEach((ms) => {
      const mx = xScale(ms.month);
      g.append('line')
        .attr('x1', mx)
        .attr('x2', mx)
        .attr('y1', 0)
        .attr('y2', innerH)
        .attr('stroke', '#f59e0b')
        .attr('stroke-width', 1.2)
        .attr('stroke-dasharray', '4,4')
        .attr('opacity', 0.8);

      g.append('text')
        .attr('x', mx)
        .attr('y', -10)
        .attr('text-anchor', ms.month >= horizon - 2 ? 'end' : 'middle')
        .attr('fill', '#fbbf24')
        .attr('font-size', '10px')
        .attr('font-family', 'monospace')
        .attr('font-weight', '600')
        .text(ms.milestoneLabel || '');
    });

    // Government (Public-Sector) ARR Line
    const b2gLine = d3
      .line<ForecastMonthPoint>()
      .x((d) => xScale(d.month))
      .y((d) => yScale(d.b2gArrEurK))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(forecastData)
      .attr('fill', 'none')
      .attr('stroke', '#10b981')
      .attr('stroke-width', 2.2)
      .attr('stroke-dasharray', '6,3')
      .attr('d', b2gLine);

    // Total Projected ARR Line
    const totalLine = d3
      .line<ForecastMonthPoint>()
      .x((d) => xScale(d.month))
      .y((d) => yScale(d.totalArrEurK))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(forecastData)
      .attr('fill', 'none')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 2.8)
      .attr('d', totalLine);

    // Data point dots on milestone months and end month
    g.selectAll('.milestone-dot')
      .data(forecastData.filter((d) => d.milestoneLabel || d.month === horizon))
      .enter()
      .append('circle')
      .attr('cx', (d) => xScale(d.month))
      .attr('cy', (d) => yScale(d.totalArrEurK))
      .attr('r', 4.2)
      .attr('fill', '#0f172a')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 2);

    // X Axis
    const xTicks = horizon === 12 ? d3.range(1, 13, 1) : [1, 3, 6, 9, 12, 15, 18, 21, 24];
    const xAxis = d3
      .axisBottom(xScale)
      .tickValues(xTicks)
      .tickFormat((d) => `Month ${d}`);

    g.append('g')
      .attr('transform', `translate(0,${innerH})`)
      .call(xAxis)
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) => sel.selectAll('line').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#94a3b8')
          .attr('font-size', '10.5px')
          .attr('font-family', 'monospace')
      );

    // Y Axis
    const yAxis = d3
      .axisLeft(yScale)
      .ticks(5)
      .tickFormat((d) => {
        const val = Number(d);
        return val >= 1000 ? `€${(val / 1000).toFixed(1)}M` : `€${val}K`;
      });

    g.append('g')
      .call(yAxis)
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) => sel.selectAll('line').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#94a3b8')
          .attr('font-size', '10.5px')
          .attr('font-family', 'monospace')
      );

    // Interactive Hover Crosshair & Overlay
    const focusLine = g
      .append('line')
      .attr('y1', 0)
      .attr('y2', innerH)
      .attr('stroke', '#94a3b8')
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '2,2')
      .style('opacity', 0);

    const focusDotTotal = g
      .append('circle')
      .attr('r', 5)
      .attr('fill', '#22d3ee')
      .attr('stroke', '#0f172a')
      .attr('stroke-width', 2)
      .style('opacity', 0);

    const focusDotGov = g
      .append('circle')
      .attr('r', 4.5)
      .attr('fill', '#10b981')
      .attr('stroke', '#0f172a')
      .attr('stroke-width', 2)
      .style('opacity', 0);

    g.append('rect')
      .attr('width', innerW)
      .attr('height', innerH)
      .attr('fill', 'transparent')
      .style('cursor', 'crosshair')
      .on('mousemove', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        const rawMonth = Math.round(xScale.invert(mx));
        const clampedMonth = Math.max(1, Math.min(horizon, rawMonth));
        const pt = forecastData[clampedMonth - 1];
        if (!pt) return;

        const px = xScale(pt.month);
        focusLine.attr('x1', px).attr('x2', px).style('opacity', 1);
        focusDotTotal.attr('cx', px).attr('cy', yScale(pt.totalArrEurK)).style('opacity', 1);
        focusDotGov.attr('cx', px).attr('cy', yScale(pt.b2gArrEurK)).style('opacity', 1);

        setHoveredPoint(pt);
        setTooltipPos({ x: margin.left + px, y: margin.top + yScale(pt.totalArrEurK) });
      })
      .on('mouseleave', () => {
        focusLine.style('opacity', 0);
        focusDotTotal.style('opacity', 0);
        focusDotGov.style('opacity', 0);
        setHoveredPoint(null);
      });
  }, [forecastData, horizon, containerWidth]);

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6">
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <TrendingUp className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>12–24 Month Annual Recurring Revenue Forecast (D3.js Model)</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Projects recurring software revenue as French national sovereign cloud certification (SecNumCloud) unlocks multi-year government (public-sector) and regulated enterprise contracts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          {/* Horizon Toggle */}
          <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
            <button
              type="button"
              onClick={() => setHorizon(12)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                horizon === 12
                  ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              12 Months
            </button>
            <button
              type="button"
              onClick={() => setHorizon(24)}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                horizon === 24
                  ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              24 Months
            </button>
          </div>

          {onDownloadPitchDeck && (
            <button
              type="button"
              onClick={onDownloadPitchDeck}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
            >
              <FileDown className="w-3.5 h-3.5 shrink-0" />
              <span>Export Pitch Deck PDF</span>
            </button>
          )}
        </div>
      </div>

      {/* Interactive Risk & Adoption Assumptions */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 p-4 rounded-xl bg-slate-950 border border-slate-800 items-center">
        <div className="lg:col-span-6 space-y-2">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-slate-200 flex items-center gap-1.5">
              <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>Government Sector Adoption Rate</span>
            </span>
            <span className="font-mono font-bold text-cyan-300 tabular-nums">
              {b2gAdoptionPct}% of Base Case
            </span>
          </div>
          <input
            type="range"
            min={60}
            max={150}
            step={5}
            value={b2gAdoptionPct}
            onChange={(e) => setB2gAdoptionPct(Number(e.target.value))}
            aria-label="Government sector adoption rate percentage"
            className="w-full accent-cyan-400 cursor-pointer"
          />
          <div className="flex justify-between text-[10px] font-mono text-slate-500">
            <span>60% (Conservative)</span>
            <span>100% (Base Case)</span>
            <span>150% (Strong Demand)</span>
          </div>
        </div>

        <div className="lg:col-span-6 flex flex-col sm:flex-row sm:items-center justify-between gap-3 lg:pl-4 lg:border-l border-slate-800">
          <div className="space-y-0.5">
            <div className="text-xs font-medium text-slate-200 flex items-center gap-1.5">
              <Calendar className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span>SecNumCloud Certification Timeline</span>
            </div>
            <p className="text-[11px] text-slate-400">
              Adjust timing of French national sovereign cloud approval milestones.
            </p>
          </div>
          <div className="inline-flex p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-xs shrink-0">
            <button
              type="button"
              onClick={() => setCertificationPace('standard')}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                certificationPace === 'standard'
                  ? 'bg-amber-950/60 text-amber-300 font-bold border border-amber-700/70'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Standard (M15)
            </button>
            <button
              type="button"
              onClick={() => setCertificationPace('accelerated')}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                certificationPace === 'accelerated'
                  ? 'bg-amber-950/60 text-amber-300 font-bold border border-amber-700/70'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Fast-Track (M12)
            </button>
          </div>
        </div>
      </div>

      {/* 4 Quantitative Investor KPI Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400">
            Month-{horizon} Projected ARR
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-cyan-400">
            €{summary.endArrEurM}M
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            Range: €{summary.endLowEurM}M – €{summary.endHighEurM}M
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400 flex items-center gap-1">
            <Landmark className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>Government Revenue Share</span>
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-emerald-400">
            {summary.govSharePct}%
          </div>
          <div className="text-[11px] font-mono text-slate-500 tabular-nums">
            ~{summary.govAccounts} public-sector agencies modeled
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400">
            Monthly Compound Growth
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-slate-100">
            {summary.cmgrPct}% / mo
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            Implied run-rate growth velocity
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-1">
          <div className="text-[11px] font-mono uppercase text-slate-400 flex items-center gap-1">
            <ShieldCheck className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            <span>Certification Revenue Uplift</span>
          </div>
          <div className="text-xl font-bold font-mono tabular-nums text-amber-400">
            +€{summary.certUpliftEurM}M
          </div>
          <div className="text-[11px] font-mono text-slate-500">
            Incremental ARR unlocked post-approval
          </div>
        </div>
      </div>

      {/* D3.js Interactive Chart Canvas */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono">
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5 text-cyan-300">
              <span className="w-3 h-0.5 bg-cyan-400 inline-block" />
              <span>Total Annual Recurring Revenue</span>
            </span>
            <span className="inline-flex items-center gap-1.5 text-emerald-300">
              <span className="w-3 h-0.5 bg-emerald-400 inline-block border-t border-dashed" />
              <span>Government (Public-Sector) ARR</span>
            </span>
            <span className="inline-flex items-center gap-1.5 text-amber-300">
              <span className="w-2.5 h-2.5 border border-amber-400 border-dashed inline-block" />
              <span>SecNumCloud Milestones</span>
            </span>
            <span className="inline-flex items-center gap-1.5 text-slate-400">
              <span className="w-3 h-2 bg-sky-400/20 border border-sky-400/40 inline-block" />
              <span>Risk-Adjusted Range (Downside / Upside)</span>
            </span>
          </div>
          <span className="text-slate-500">Hover chart to inspect monthly figures</span>
        </div>

        <div ref={wrapperRef} className="relative w-full overflow-hidden">
          <svg ref={svgRef} className="w-full block select-none" />

          {hoveredPoint && (
            <div
              className="pointer-events-none absolute z-20 bg-slate-900 border border-slate-700 rounded-lg p-3 shadow-xl text-xs font-mono space-y-1.5 w-64"
              style={{
                left: Math.min(Math.max(12, tooltipPos.x + 14), Math.max(12, containerWidth - 270)),
                top: Math.max(10, Math.min(tooltipPos.y - 30, 180)),
              }}
            >
              <div className="flex items-center justify-between border-b border-slate-800 pb-1">
                <span className="font-bold text-slate-100">Month {hoveredPoint.month}</span>
                <span className="text-[10px] text-amber-400">
                  {hoveredPoint.governmentAccounts} Gov. Accounts
                </span>
              </div>
              <div className="space-y-1 tabular-nums">
                <div className="flex justify-between">
                  <span className="text-cyan-400">Total Projected ARR</span>
                  <span className="font-bold text-slate-100">
                    €{hoveredPoint.totalArrEurK.toLocaleString()}K
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-emerald-400">Government (B2G) ARR</span>
                  <span className="text-emerald-300">
                    €{hoveredPoint.b2gArrEurK.toLocaleString()}K
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-slate-400">Commercial Enterprise</span>
                  <span className="text-slate-200">
                    €{hoveredPoint.enterpriseArrEurK.toLocaleString()}K
                  </span>
                </div>
                <div className="flex justify-between pt-1 border-t border-slate-800 text-[10px]">
                  <span className="text-slate-500">Downside / Upside Band</span>
                  <span className="text-slate-300">
                    €{hoveredPoint.lowBandEurK.toLocaleString()}K – €
                    {hoveredPoint.highBandEurK.toLocaleString()}K
                  </span>
                </div>
              </div>
              <div className="text-[10px] font-sans text-slate-400 pt-1 border-t border-slate-800">
                {hoveredPoint.certificationStage}
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Plain-Language Milestone Breakdown Table */}
      <div className="grid grid-cols-1 md:grid-cols-4 gap-3 text-xs">
        {[
          {
            timing: 'Month 3',
            title: 'SecNumCloud Filing',
            detail: 'Formal security dossier submitted to the French national cybersecurity authority.',
          },
          {
            timing: certificationPace === 'accelerated' ? 'Month 6' : 'Month 8',
            title: 'Stage 1 Sovereign Approval',
            detail: 'Enables paid regional government and municipal pilot contracts via Chorus Pro.',
          },
          {
            timing: certificationPace === 'accelerated' ? 'Month 12' : 'Month 15',
            title: 'Full Certification Achieved',
            detail: 'Unlocks multi-year national ministry, defense, and critical-utility tenders.',
          },
          {
            timing: certificationPace === 'accelerated' ? 'Month 18' : 'Month 21',
            title: 'Pan-European Scale',
            detail: 'Replicates sovereign cloud deployments across neighboring European Union states.',
          },
        ].map((step) => (
          <div
            key={step.title}
            className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 space-y-1"
          >
            <div className="text-[11px] font-mono text-amber-400 font-semibold">{step.timing}</div>
            <div className="font-bold text-slate-100">{step.title}</div>
            <p className="text-[11px] text-slate-400 leading-relaxed">{step.detail}</p>
          </div>
        ))}
      </div>

      {/* Footer Note */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-[11px] font-mono text-slate-500 border-t border-slate-800 pt-3">
        <span>
          SecNumCloud = French national sovereign cloud security certification · B2G = Business-to-Government contracts.
        </span>
        <span>Illustrative pre-seed revenue forecast model; not audited historical results.</span>
      </div>
    </section>
  );
};
