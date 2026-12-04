import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { Globe, TrendingUp, Landmark, ShieldCheck, Info } from 'lucide-react';

type TamScenarioId = 'conservative' | 'base_secnumcloud' | 'mandate_acceleration';

interface TamYearPoint {
  year: number;
  globalSecNumCloudSpendEurB: number;
  aegisB2gArrEurM: number;
  penetrationPct: number;
  activePublicSectorContracts: number;
}

interface TamScenarioConfig {
  id: TamScenarioId;
  label: string;
  plainSummary: string;
  globalSovereignTamEurB: number;
  secNumCloudSam2030EurB: number;
  targetSom2030EurM: number;
  series: TamYearPoint[];
}

const TAM_SCENARIOS: Record<TamScenarioId, TamScenarioConfig> = {
  conservative: {
    id: 'conservative',
    label: 'Conservative B2G Ramp',
    plainSummary:
      'Steady adoption across European municipal, hospital, and regional government tenders following SecNumCloud qualification.',
    globalSovereignTamEurB: 42.0,
    secNumCloudSam2030EurB: 11.8,
    targetSom2030EurM: 145,
    series: [
      { year: 2026, globalSecNumCloudSpendEurB: 4.8, aegisB2gArrEurM: 1.8, penetrationPct: 0.04, activePublicSectorContracts: 9 },
      { year: 2027, globalSecNumCloudSpendEurB: 6.1, aegisB2gArrEurM: 7.4, penetrationPct: 0.12, activePublicSectorContracts: 28 },
      { year: 2028, globalSecNumCloudSpendEurB: 7.7, aegisB2gArrEurM: 24.5, penetrationPct: 0.32, activePublicSectorContracts: 74 },
      { year: 2029, globalSecNumCloudSpendEurB: 9.6, aegisB2gArrEurM: 68.0, penetrationPct: 0.71, activePublicSectorContracts: 162 },
      { year: 2030, globalSecNumCloudSpendEurB: 11.8, aegisB2gArrEurM: 145.0, penetrationPct: 1.23, activePublicSectorContracts: 295 },
    ],
  },
  base_secnumcloud: {
    id: 'base_secnumcloud',
    label: 'Base SecNumCloud Mandate',
    plainSummary:
      'Aligned with EU NIS2, DORA financial resilience rules, and national sovereign cloud procurement across ministries and energy grids.',
    globalSovereignTamEurB: 42.0,
    secNumCloudSam2030EurB: 11.8,
    targetSom2030EurM: 340,
    series: [
      { year: 2026, globalSecNumCloudSpendEurB: 4.8, aegisB2gArrEurM: 2.6, penetrationPct: 0.05, activePublicSectorContracts: 14 },
      { year: 2027, globalSecNumCloudSpendEurB: 6.1, aegisB2gArrEurM: 14.2, penetrationPct: 0.23, activePublicSectorContracts: 49 },
      { year: 2028, globalSecNumCloudSpendEurB: 7.7, aegisB2gArrEurM: 58.0, penetrationPct: 0.75, activePublicSectorContracts: 148 },
      { year: 2029, globalSecNumCloudSpendEurB: 9.6, aegisB2gArrEurM: 164.0, penetrationPct: 1.71, activePublicSectorContracts: 340 },
      { year: 2030, globalSecNumCloudSpendEurB: 11.8, aegisB2gArrEurM: 340.0, penetrationPct: 2.88, activePublicSectorContracts: 610 },
    ],
  },
  mandate_acceleration: {
    id: 'mandate_acceleration',
    label: 'Sovereign Mandate Acceleration',
    plainSummary:
      'Accelerated public-sector replacement of foreign firewalls and mandatory post-quantum encryption across allied defense and clearing networks.',
    globalSovereignTamEurB: 42.0,
    secNumCloudSam2030EurB: 11.8,
    targetSom2030EurM: 590,
    series: [
      { year: 2026, globalSecNumCloudSpendEurB: 4.8, aegisB2gArrEurM: 3.9, penetrationPct: 0.08, activePublicSectorContracts: 19 },
      { year: 2027, globalSecNumCloudSpendEurB: 6.1, aegisB2gArrEurM: 26.5, penetrationPct: 0.43, activePublicSectorContracts: 82 },
      { year: 2028, globalSecNumCloudSpendEurB: 7.7, aegisB2gArrEurM: 112.0, penetrationPct: 1.45, activePublicSectorContracts: 260 },
      { year: 2029, globalSecNumCloudSpendEurB: 9.6, aegisB2gArrEurM: 295.0, penetrationPct: 3.07, activePublicSectorContracts: 540 },
      { year: 2030, globalSecNumCloudSpendEurB: 11.8, aegisB2gArrEurM: 590.0, penetrationPct: 5.0, activePublicSectorContracts: 940 },
    ],
  },
};

export const TamPenetrationD3Widget: React.FC = () => {
  const [scenarioId, setScenarioId] = useState<TamScenarioId>('base_secnumcloud');
  const [hoveredYear, setHoveredYear] = useState<TamYearPoint | null>(null);

  const ringsContainerRef = useRef<HTMLDivElement>(null);
  const ringsSvgRef = useRef<SVGSVGElement>(null);
  const [ringsWidth, setRingsWidth] = useState<number>(380);

  const trendContainerRef = useRef<HTMLDivElement>(null);
  const trendSvgRef = useRef<SVGSVGElement>(null);
  const [trendWidth, setTrendWidth] = useState<number>(560);

  const scenario = TAM_SCENARIOS[scenarioId];
  const latestPoint = scenario.series[scenario.series.length - 1];
  const firstPoint = scenario.series[0];

  const cagrPct = useMemo(() => {
    const years = latestPoint.year - firstPoint.year;
    if (years <= 0 || firstPoint.aegisB2gArrEurM <= 0) return 0;
    return (Math.pow(latestPoint.aegisB2gArrEurM / firstPoint.aegisB2gArrEurM, 1 / years) - 1) * 100;
  }, [firstPoint, latestPoint]);

  // Responsive observers for both D3 charts
  useEffect(() => {
    const el = ringsContainerRef.current;
    if (!el) return;
    const update = () => setRingsWidth(Math.max(280, Math.floor(el.getBoundingClientRect().width)));
    update();
    const obs = new ResizeObserver(update);
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  useEffect(() => {
    const el = trendContainerRef.current;
    if (!el) return;
    const update = () => setTrendWidth(Math.max(300, Math.floor(el.getBoundingClientRect().width)));
    update();
    const obs = new ResizeObserver(update);
    obs.observe(el);
    return () => obs.disconnect();
  }, []);

  // Left D3 Chart: Proportional Nested Market Sizing (TAM -> SAM -> SOM)
  useEffect(() => {
    const svgEl = ringsSvgRef.current;
    if (!svgEl) return;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const height = 268;
    svg.attr('viewBox', `0 0 ${ringsWidth} ${height}`);

    const cx = Math.min(ringsWidth * 0.37, 138);
    const maxR = Math.min(108, cx - 16);
    const bottomY = height - 22;

    // Area-guided visual scaling (kept legible for SOM while clearly nested)
    const rTam = maxR;
    const rSam = maxR * Math.sqrt(scenario.secNumCloudSam2030EurB / scenario.globalSovereignTamEurB) * 1.15;
    const somRatio = Math.max(0.14, (scenario.targetSom2030EurM / 1000) / scenario.secNumCloudSam2030EurB);
    const rSom = Math.max(24, rSam * Math.sqrt(somRatio) * 1.25);

    const layers = [
      {
        id: 'tam',
        r: rTam,
        cy: bottomY - rTam,
        fill: '#1e293b',
        stroke: '#475569',
        title: 'Total Addressable Market',
        value: `€${scenario.globalSovereignTamEurB.toFixed(1)}B`,
        sub: 'Global sovereign cloud & infra security',
        calloutY: 42,
        textColor: '#e2e8f0',
      },
      {
        id: 'sam',
        r: rSam,
        cy: bottomY - rSam,
        fill: '#1e1b4b',
        stroke: '#6366f1',
        title: 'SecNumCloud Infrastructure Spend',
        value: `€${scenario.secNumCloudSam2030EurB.toFixed(1)}B`,
        sub: 'Certified European & allied public cloud',
        calloutY: 132,
        textColor: '#a5b4fc',
      },
      {
        id: 'som',
        r: rSom,
        cy: bottomY - rSom,
        fill: '#083344',
        stroke: '#22d3ee',
        title: 'AegisCore Target B2G Share (2030)',
        value: `€${scenario.targetSom2030EurM}M ARR`,
        sub: `${latestPoint.penetrationPct.toFixed(2)}% of SecNumCloud spend`,
        calloutY: 214,
        textColor: '#22d3ee',
      },
    ];

    const g = svg.append('g');

    // Nested circles anchored at bottom tangent for crisp comparison
    layers.forEach((layer) => {
      g.append('circle')
        .attr('cx', cx)
        .attr('cy', layer.cy)
        .attr('r', layer.r)
        .attr('fill', layer.fill)
        .attr('fill-opacity', 0.85)
        .attr('stroke', layer.stroke)
        .attr('stroke-width', 1.8);
    });

    // Clean leader lines + plain-language investor labels on right
    const labelX = cx + rTam + 18;
    const canShowRightCallouts = ringsWidth - labelX >= 120;

    layers.forEach((layer) => {
      const anchorX = cx + layer.r * 0.72;
      const anchorY = layer.cy - layer.r * 0.55;

      if (canShowRightCallouts) {
        g.append('path')
          .attr('d', `M ${anchorX} ${anchorY} L ${labelX - 8} ${layer.calloutY}`)
          .attr('fill', 'none')
          .attr('stroke', layer.stroke)
          .attr('stroke-width', 1.1)
          .attr('stroke-dasharray', '2,2');

        g.append('circle')
          .attr('cx', anchorX)
          .attr('cy', anchorY)
          .attr('r', 3)
          .attr('fill', layer.stroke);

        g.append('text')
          .attr('x', labelX)
          .attr('y', layer.calloutY - 4)
          .attr('fill', '#94a3b8')
          .attr('font-size', '10px')
          .attr('font-weight', '600')
          .text(layer.title);

        g.append('text')
          .attr('x', labelX)
          .attr('y', layer.calloutY + 13)
          .attr('fill', layer.textColor)
          .attr('font-size', '14px')
          .attr('font-weight', '700')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text(layer.value);

        g.append('text')
          .attr('x', labelX)
          .attr('y', layer.calloutY + 27)
          .attr('fill', '#64748b')
          .attr('font-size', '9.5px')
          .text(layer.sub);
      } else {
        g.append('text')
          .attr('x', cx)
          .attr('y', layer.cy - layer.r + 16)
          .attr('text-anchor', 'middle')
          .attr('fill', layer.textColor)
          .attr('font-size', '11px')
          .attr('font-weight', '700')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text(layer.value);
      }
    });
  }, [ringsWidth, scenario, latestPoint]);

  // Right D3 Chart: Multi-Year SecNumCloud Spending (€B) vs AegisCore B2G Penetration (%)
  useEffect(() => {
    const svgEl = trendSvgRef.current;
    if (!svgEl) return;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const height = 268;
    const margin = { top: 20, right: 54, bottom: 38, left: 50 };
    const innerWidth = Math.max(180, trendWidth - margin.left - margin.right);
    const innerHeight = height - margin.top - margin.bottom;

    const g = svg
      .attr('viewBox', `0 0 ${trendWidth} ${height}`)
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const x = d3
      .scaleBand<string>()
      .domain(scenario.series.map((d) => String(d.year)))
      .range([0, innerWidth])
      .padding(0.32);

    const ySpend = d3
      .scaleLinear()
      .domain([0, 14])
      .range([innerHeight, 0]);

    const maxPenetration = Math.max(2.0, d3.max(scenario.series, (d) => d.penetrationPct) || 3.5);
    const yPen = d3
      .scaleLinear()
      .domain([0, Math.ceil(maxPenetration * 1.2)])
      .range([innerHeight, 0]);

    // Horizontal gridlines
    g.append('g')
      .call(
        d3
          .axisLeft(ySpend)
          .ticks(5)
          .tickSize(-innerWidth)
          .tickFormat(() => '')
      )
      .call((sel) => sel.select('.domain').remove())
      .call((sel) =>
        sel
          .selectAll('line')
          .attr('stroke', '#1e293b')
          .attr('stroke-dasharray', '3,3')
      );

    // Left Y Axis: Global SecNumCloud Spend (€B)
    g.append('g')
      .call(
        d3
          .axisLeft(ySpend)
          .ticks(5)
          .tickFormat((v) => `€${v}B`)
      )
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) => sel.selectAll('line').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#94a3b8')
          .attr('font-size', '10px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      );

    // Right Y Axis: AegisCore Penetration (%)
    g.append('g')
      .attr('transform', `translate(${innerWidth},0)`)
      .call(
        d3
          .axisRight(yPen)
          .ticks(5)
          .tickFormat((v) => `${Number(v).toFixed(1)}%`)
      )
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) => sel.selectAll('line').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#22d3ee')
          .attr('font-size', '10px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      );

    // X Axis
    g.append('g')
      .attr('transform', `translate(0,${innerHeight})`)
      .call(d3.axisBottom(x))
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) => sel.selectAll('line').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#cbd5e1')
          .attr('font-size', '11px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      );

    // Bars: Global SecNumCloud-Compliant Infrastructure Spending
    g.selectAll('rect.spend-bar')
      .data(scenario.series)
      .join('rect')
      .attr('class', 'spend-bar')
      .attr('x', (d) => x(String(d.year)) ?? 0)
      .attr('y', (d) => ySpend(d.globalSecNumCloudSpendEurB))
      .attr('width', x.bandwidth())
      .attr('height', (d) => Math.max(0, innerHeight - ySpend(d.globalSecNumCloudSpendEurB)))
      .attr('rx', 4)
      .attr('fill', '#4f46e5')
      .attr('fill-opacity', 0.42)
      .attr('stroke', '#6366f1')
      .attr('stroke-width', 1)
      .style('cursor', 'pointer')
      .on('mouseenter', (_, d) => setHoveredYear(d))
      .on('mouseleave', () => setHoveredYear(null));

    // Line: AegisCore B2G Market Penetration (%)
    const lineGen = d3
      .line<TamYearPoint>()
      .x((d) => (x(String(d.year)) ?? 0) + x.bandwidth() / 2)
      .y((d) => yPen(d.penetrationPct))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(scenario.series)
      .attr('fill', 'none')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 2.5)
      .attr('d', lineGen);

    // Data points on penetration curve
    g.selectAll('circle.pen-dot')
      .data(scenario.series)
      .join('circle')
      .attr('class', 'pen-dot')
      .attr('cx', (d) => (x(String(d.year)) ?? 0) + x.bandwidth() / 2)
      .attr('cy', (d) => yPen(d.penetrationPct))
      .attr('r', 4.5)
      .attr('fill', '#0f172a')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 2.2)
      .style('cursor', 'pointer')
      .on('mouseenter', (_, d) => setHoveredYear(d))
      .on('mouseleave', () => setHoveredYear(null));

    // Direct ARR labels above each penetration dot
    g.selectAll('text.arr-label')
      .data(scenario.series)
      .join('text')
      .attr('class', 'arr-label')
      .attr('x', (d) => (x(String(d.year)) ?? 0) + x.bandwidth() / 2)
      .attr('y', (d) => yPen(d.penetrationPct) - 10)
      .attr('text-anchor', 'middle')
      .attr('fill', '#67e8f9')
      .attr('font-size', '9.5px')
      .attr('font-weight', '600')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => `€${d.aegisB2gArrEurM}M`);
  }, [trendWidth, scenario]);

  const activeInspect = hoveredYear || latestPoint;

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
      {/* Header + Scenario Selector */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div>
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Total Addressable Market (TAM) Penetration — Government &amp; Sovereign Cloud (D3.js)</span>
          </h2>
          <p className="text-xs text-slate-400 mt-1 max-w-3xl">
            How AegisCore&apos;s public-sector (Business-to-Government) software adoption scales against global SecNumCloud-compliant infrastructure spending from 2026 to 2030.
          </p>
        </div>

        <div className="inline-flex flex-wrap p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs shrink-0">
          {(Object.values(TAM_SCENARIOS) as TamScenarioConfig[]).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setScenarioId(item.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap ${
                scenarioId === item.id
                  ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {item.label}
            </button>
          ))}
        </div>
      </div>

      {/* Executive Summary KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10px] uppercase text-slate-500">Global Sovereign Security TAM</div>
          <div className="text-xl font-bold text-slate-100 mt-1 tabular-nums">
            €{scenario.globalSovereignTamEurB.toFixed(1)}B
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            Total regulated cloud &amp; defense spend
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10px] uppercase text-indigo-300 flex items-center gap-1">
            <ShieldCheck className="w-3 h-3 shrink-0" />
            <span>SecNumCloud Spend (2030)</span>
          </div>
          <div className="text-xl font-bold text-indigo-300 mt-1 tabular-nums">
            €{scenario.secNumCloudSam2030EurB.toFixed(1)}B
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5">
            Certified European sovereign infrastructure
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10px] uppercase text-cyan-400 flex items-center gap-1">
            <TrendingUp className="w-3 h-3 shrink-0" />
            <span>2030 B2G Penetration</span>
          </div>
          <div className="text-xl font-bold text-cyan-300 mt-1 tabular-nums">
            {latestPoint.penetrationPct.toFixed(2)}%
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5 tabular-nums">
            €{latestPoint.aegisB2gArrEurM}M annual recurring revenue
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10px] uppercase text-emerald-400 flex items-center gap-1">
            <Landmark className="w-3 h-3 shrink-0" />
            <span>Public-Sector Contracts</span>
          </div>
          <div className="text-xl font-bold text-emerald-300 mt-1 tabular-nums">
            {latestPoint.activePublicSectorContracts}
          </div>
          <div className="text-[11px] text-slate-400 font-sans mt-0.5 tabular-nums">
            {cagrPct.toFixed(0)}% projected 4-yr ARR CAGR
          </div>
        </div>
      </div>

      {/* Dual D3.js Charts */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Proportional Nested TAM / SAM / SOM */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
          <div>
            <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
              Market Sizing Hierarchy (2030 Target)
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              {scenario.plainSummary}
            </p>
          </div>
          <div ref={ringsContainerRef} className="w-full min-h-[268px]">
            <svg ref={ringsSvgRef} className="w-full h-[268px] block" />
          </div>
        </div>

        {/* Right: Multi-Year SecNumCloud Spending vs Penetration Curve */}
        <div className="xl:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-xs font-bold text-slate-200 uppercase tracking-wider font-mono">
                SecNumCloud Spending (€B) vs. AegisCore Market Capture (%)
              </h3>
              <p className="text-[11px] text-slate-400 mt-0.5">
                Hover any year bar or milestone point to inspect public-sector contract growth and revenue capture.
              </p>
            </div>
            <div className="flex items-center gap-3 text-[10px] font-mono text-slate-300">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-indigo-500/60 border border-indigo-400 inline-block" />
                <span>SecNumCloud Spend (€B)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-0.5 bg-cyan-400 inline-block" />
                <span>B2G Penetration (%)</span>
              </span>
            </div>
          </div>

          <div ref={trendContainerRef} className="w-full min-h-[268px]">
            <svg ref={trendSvgRef} className="w-full h-[268px] block" />
          </div>

          {/* Interactive Year Inspector Strip */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 pt-2.5 border-t border-slate-800 text-[11px] font-mono tabular-nums">
            <div>
              <span className="text-[10px] text-slate-500 block">Selected Year</span>
              <span className="text-slate-100 font-bold">{activeInspect.year}</span>
            </div>
            <div>
              <span className="text-[10px] text-slate-500 block">SecNumCloud Market</span>
              <span className="text-indigo-300 font-bold">
                €{activeInspect.globalSecNumCloudSpendEurB.toFixed(1)}B
              </span>
            </div>
            <div>
              <span className="text-[10px] text-slate-500 block">AegisCore B2G ARR</span>
              <span className="text-cyan-300 font-bold">
                €{activeInspect.aegisB2gArrEurM.toFixed(1)}M ({activeInspect.penetrationPct.toFixed(2)}%)
              </span>
            </div>
            <div>
              <span className="text-[10px] text-slate-500 block">Government Contracts</span>
              <span className="text-emerald-400 font-bold">
                {activeInspect.activePublicSectorContracts} Institutions
              </span>
            </div>
          </div>
        </div>
      </div>

      {/* Plain-English Investor Disclosure */}
      <div className="flex items-start gap-2 text-[11px] text-slate-400 pt-1">
        <Info className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
        <span>
          Illustrative market sizing model for investor diligence. &ldquo;SecNumCloud&rdquo; refers to the French ANSSI sovereign cloud security standard increasingly adopted as the European benchmark for government and regulated financial workloads.
        </span>
      </div>
    </section>
  );
};
