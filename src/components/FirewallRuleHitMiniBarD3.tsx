import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import { BarChart3 } from 'lucide-react';

export interface MiniRuleHitDatum {
  id: string;
  ruleCode: string;
  label: string;
  action: 'BLOCK' | 'ALLOW' | 'RATE_LIMIT' | 'PQC_ENCLAVE';
  hitCount24h: number;
  hitsPerMin: number;
  zone?: string;
}

interface FirewallRuleHitMiniBarD3Props {
  title?: string;
  subtitle?: string;
  rules: MiniRuleHitDatum[];
  selectedRuleId?: string | null;
  onSelectRule?: (ruleId: string) => void;
  defaultMetric?: 'hitCount24h' | 'hitsPerMin';
}

const ACTION_COLORS: Record<MiniRuleHitDatum['action'], { fill: string; hover: string; label: string }> = {
  BLOCK: { fill: '#fb7185', hover: '#fda4af', label: 'Block / Drop' },
  ALLOW: { fill: '#34d399', hover: '#6ee7b7', label: 'Allow / Pass' },
  RATE_LIMIT: { fill: '#fbbf24', hover: '#fde68a', label: 'Rate-Limit' },
  PQC_ENCLAVE: { fill: '#38bdf8', hover: '#7ceeff', label: 'PQC Enclave' },
};

function formatCompact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString();
}

export const FirewallRuleHitMiniBarD3: React.FC<FirewallRuleHitMiniBarD3Props> = ({
  title = 'Top Active Rules — Hit Count Distribution (D3.js)',
  subtitle,
  rules,
  selectedRuleId = null,
  onSelectRule,
  defaultMetric = 'hitCount24h',
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const [metric, setMetric] = useState<'hitCount24h' | 'hitsPerMin'>(defaultMetric);
  const [hoveredRule, setHoveredRule] = useState<MiniRuleHitDatum | null>(null);
  const [chartWidth, setChartWidth] = useState<number>(560);

  const topRules = useMemo(() => {
    return [...rules]
      .sort((a, b) => b[metric] - a[metric])
      .slice(0, 8);
  }, [rules, metric]);

  const totalMetricSum = useMemo(
    () => topRules.reduce((acc, r) => acc + r[metric], 0) || 1,
    [topRules, metric]
  );

  useEffect(() => {
    const el = containerRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.max(320, Math.floor(entry.contentRect.width));
        setChartWidth(w);
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || topRules.length === 0) return;

    const width = chartWidth;
    const height = 148;
    const margin = { top: 18, right: 14, bottom: 28, left: 46 };
    const innerWidth = Math.max(120, width - margin.left - margin.right);
    const innerHeight = height - margin.top - margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const g = svg
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const x = d3
      .scaleBand<string>()
      .domain(topRules.map((d) => d.ruleCode))
      .range([0, innerWidth])
      .padding(0.28);

    const maxVal = d3.max(topRules, (d) => d[metric]) ?? 1;
    const y = d3
      .scaleLinear()
      .domain([0, maxVal * 1.15])
      .nice(3)
      .range([innerHeight, 0]);

    // Subtle WCAG-compliant horizontal gridlines
    const yTicks = y.ticks(3);
    g.selectAll('.d3-grid-line')
      .data(yTicks)
      .enter()
      .append('line')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('y1', (d) => y(d))
      .attr('y2', (d) => y(d))
      .attr('stroke', 'rgba(148, 163, 184, 0.18)')
      .attr('stroke-dasharray', '3 3');

    // Y-axis labels
    g.selectAll('.d3-y-label')
      .data(yTicks)
      .enter()
      .append('text')
      .attr('x', -8)
      .attr('y', (d) => y(d) + 3)
      .attr('text-anchor', 'end')
      .attr('fill', '#cbd5e1')
      .attr('font-size', '10px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => (metric === 'hitsPerMin' ? `${d.toFixed(0)}/m` : formatCompact(d)));

    // Bars with smooth D3 transition
    const bars = g
      .selectAll<SVGRectElement, MiniRuleHitDatum>('.d3-mini-bar')
      .data(topRules, (d) => d.id)
      .enter()
      .append('rect')
      .attr('class', 'd3-mini-bar')
      .attr('x', (d) => x(d.ruleCode) ?? 0)
      .attr('width', x.bandwidth())
      .attr('y', innerHeight)
      .attr('height', 0)
      .attr('rx', 4)
      .attr('fill', (d) => ACTION_COLORS[d.action].fill)
      .attr('stroke', (d) =>
        selectedRuleId && d.id === selectedRuleId ? '#f8fafc' : 'transparent'
      )
      .attr('stroke-width', (d) => (selectedRuleId && d.id === selectedRuleId ? 2 : 0))
      .style('cursor', 'pointer')
      .on('mouseenter', function (_event, d) {
        d3.select(this)
          .transition()
          .duration(140)
          .attr('fill', ACTION_COLORS[d.action].hover);
        setHoveredRule(d);
      })
      .on('mouseleave', function (_event, d) {
        d3.select(this)
          .transition()
          .duration(140)
          .attr('fill', ACTION_COLORS[d.action].fill);
        setHoveredRule(null);
      })
      .on('click', (_event, d) => {
        onSelectRule?.(d.id);
      });

    bars
      .transition()
      .duration(340)
      .ease(d3.easeCubicOut)
      .attr('y', (d) => y(d[metric]))
      .attr('height', (d) => Math.max(3, innerHeight - y(d[metric])));

    // Value labels directly above bars
    g.selectAll('.d3-bar-val')
      .data(topRules)
      .enter()
      .append('text')
      .attr('x', (d) => (x(d.ruleCode) ?? 0) + x.bandwidth() / 2)
      .attr('y', (d) => Math.max(10, y(d[metric]) - 5))
      .attr('text-anchor', 'middle')
      .attr('fill', '#f8fafc')
      .attr('font-size', '9.5px')
      .attr('font-weight', '600')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) =>
        metric === 'hitsPerMin' ? `${d.hitsPerMin.toFixed(0)}/m` : formatCompact(d.hitCount24h)
      );

    // X-axis rule codes
    g.selectAll('.d3-x-label')
      .data(topRules)
      .enter()
      .append('text')
      .attr('x', (d) => (x(d.ruleCode) ?? 0) + x.bandwidth() / 2)
      .attr('y', innerHeight + 17)
      .attr('text-anchor', 'middle')
      .attr('fill', (d) =>
        selectedRuleId && d.id === selectedRuleId ? '#7ceeff' : '#d5dfec'
      )
      .attr('font-size', '10px')
      .attr('font-weight', (d) => (selectedRuleId && d.id === selectedRuleId ? '700' : '500'))
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => d.ruleCode);
  }, [topRules, metric, chartWidth, selectedRuleId, onSelectRule]);

  const activeInspect = hoveredRule ?? topRules.find((r) => r.id === selectedRuleId) ?? topRules[0];

  if (topRules.length === 0) return null;

  return (
    <div
      ref={containerRef}
      className="rounded-xl border border-slate-700/80 bg-[#080d18] p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="space-y-0.5">
          <div className="flex items-center gap-1.5 text-xs font-bold text-slate-100">
            <BarChart3 className="w-3.5 h-3.5 text-cyan-300 shrink-0" />
            <span>{title}</span>
          </div>
          {subtitle && <div className="text-[11px] font-mono text-slate-400">{subtitle}</div>}
        </div>

        <div className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-700/80 font-mono text-[11px]">
          <button
            type="button"
            onClick={() => setMetric('hitCount24h')}
            className={`px-2 py-1 rounded-md transition-colors cursor-pointer ${
              metric === 'hitCount24h'
                ? 'bg-cyan-400 text-slate-950 font-bold'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            24h Hits
          </button>
          <button
            type="button"
            onClick={() => setMetric('hitsPerMin')}
            className={`px-2 py-1 rounded-md transition-colors cursor-pointer ${
              metric === 'hitsPerMin'
                ? 'bg-cyan-400 text-slate-950 font-bold'
                : 'text-slate-300 hover:text-white'
            }`}
          >
            Hits/Min
          </button>
        </div>
      </div>

      <svg
        ref={svgRef}
        className="w-full h-[148px] block overflow-visible"
        role="img"
        aria-label="Interactive D3 mini bar chart of hit count distribution across top active firewall rules"
      />

      {/* Interactive AAA-Contrast Readout Bar & Legend */}
      <div className="pt-2 border-t border-slate-800/90 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
        {activeInspect ? (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-100">
            <span className="font-bold text-cyan-300">{activeInspect.ruleCode}</span>
            <span className="text-slate-200 truncate max-w-[240px]">{activeInspect.label}</span>
            <span className="text-emerald-300 tabular-nums">
              {activeInspect.hitCount24h.toLocaleString()} hits (
              {((activeInspect[metric] / totalMetricSum) * 100).toFixed(1)}%)
            </span>
            <span className="text-amber-300 tabular-nums">
              {activeInspect.hitsPerMin.toFixed(1)}/min
            </span>
          </div>
        ) : null}

        <div className="flex flex-wrap items-center gap-3 text-[10.5px] text-slate-300">
          {(['BLOCK', 'ALLOW', 'RATE_LIMIT', 'PQC_ENCLAVE'] as const).map((act) => (
            <span key={act} className="inline-flex items-center gap-1.5">
              <span
                className="w-2 h-2 rounded-xs inline-block"
                style={{ backgroundColor: ACTION_COLORS[act].fill }}
              />
              <span>{ACTION_COLORS[act].label}</span>
            </span>
          ))}
        </div>
      </div>
    </div>
  );
};
