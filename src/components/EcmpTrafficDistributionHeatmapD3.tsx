import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Contrast,
  Flame,
  RefreshCw,
  Wrench,
  Zap,
} from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';
import ecmpBackboneGraphic from '../assets/images/ecmp_backbone_fabric_1796561449878.jpg';

interface EcmpTrafficDistributionHeatmapD3Props {
  isStreaming: boolean;
  flapSimulated: boolean;
}

interface EcmpHeatmapCell {
  linkId: string;
  linkLabel: string;
  pathIndex: number;
  pathLabel: string;
  utilizationPct: number;
  loadGbps: number;
  capacityGbps: number;
  activeFlows: number;
  status: 'BALANCED' | 'SKEWED' | 'POLARIZED' | 'DRAINED';
}

const BACKBONE_LINKS = [
  { id: 'pa4-fr5', label: 'PA4 ↔ FR5 North DCI', capacityGbps: 400 },
  { id: 'pa4-zh4', label: 'PA4 ↔ ZH4 South DCI', capacityGbps: 400 },
  { id: 'fr5-am5', label: 'FR5 ↔ AM5 Core Ring', capacityGbps: 400 },
  { id: 'uae-in', label: 'Fujairah ↔ Mumbai Subsea', capacityGbps: 200 },
  { id: 'k8s-spn', label: 'K8s CNF Spine-Leaf', capacityGbps: 100 },
  { id: 'os-ovn', label: 'OpenStack OVN Fabric', capacityGbps: 100 },
];

const ECMP_PATHS = ['NH-1', 'NH-2', 'NH-3', 'NH-4', 'NH-5', 'NH-6', 'NH-7', 'NH-8'];

function classifyCell(pct: number, drained: boolean): EcmpHeatmapCell['status'] {
  if (drained) return 'DRAINED';
  if (pct >= 78) return 'POLARIZED';
  if (pct >= 62 || pct <= 22) return 'SKEWED';
  return 'BALANCED';
}

interface CellPalette {
  fill: string;
  text: string;
  stroke: string;
}

const HIGH_CONTRAST_DISCRETE_BANDS = [
  { label: '<34%', fill: '#005288', text: '#ffffff' },
  { label: '34–53', fill: '#00c896', text: '#020617' },
  { label: '54–71', fill: '#56b4e9', text: '#020617' },
  { label: '72–81', fill: '#facc15', text: '#020617' },
  { label: '82%+', fill: '#c8102e', text: '#ffffff' },
] as const;

function getCellAppearance(
  pct: number,
  drained: boolean,
  highContrast: boolean
): CellPalette {
  if (highContrast) {
    if (drained) {
      return { fill: '#000000', text: '#ffffff', stroke: '#ff4d6d' };
    }
    if (pct >= 82) {
      return { fill: '#c8102e', text: '#ffffff', stroke: '#fde047' };
    }
    if (pct >= 72) {
      return { fill: '#facc15', text: '#020617', stroke: '#ffffff' };
    }
    if (pct >= 54) {
      return { fill: '#56b4e9', text: '#020617', stroke: '#020617' };
    }
    if (pct >= 34) {
      return { fill: '#00c896', text: '#020617', stroke: '#020617' };
    }
    return { fill: '#005288', text: '#ffffff', stroke: '#93c5fd' };
  }

  if (drained) return { fill: '#1e293b', text: '#fda4af', stroke: '#f43f5e' };
  if (pct >= 82) return { fill: '#e11d48', text: '#f8fafc', stroke: '#fda4af' };
  if (pct >= 72) return { fill: '#f59e0b', text: '#f8fafc', stroke: '#0f172a' };
  if (pct >= 54) return { fill: '#0891b2', text: '#f8fafc', stroke: '#0f172a' };
  if (pct >= 34) return { fill: '#059669', text: '#f8fafc', stroke: '#0f172a' };
  return { fill: '#1d4ed8', text: '#f8fafc', stroke: '#0f172a' };
}

export const EcmpTrafficDistributionHeatmapD3: React.FC<
  EcmpTrafficDistributionHeatmapD3Props
> = ({ isStreaming, flapSimulated }) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [containerWidth, setContainerWidth] = useState<number>(780);
  const [tick, setTick] = useState<number>(0);
  const [polarizedLinkId, setPolarizedLinkId] = useState<string | null>('uae-in');
  const [rehashedLinks, setRehashedLinks] = useState<string[]>([]);
  const [selectedCell, setSelectedCell] = useState<EcmpHeatmapCell | null>(null);
  const [highContrast, setHighContrast] = useState<boolean>(false);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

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

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      setTick((t) => t + 1);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const cells = useMemo<EcmpHeatmapCell[]>(() => {
    const data: EcmpHeatmapCell[] = [];
    BACKBONE_LINKS.forEach((link, rowIdx) => {
      const isPolarized = polarizedLinkId === link.id && !rehashedLinks.includes(link.id);
      ECMP_PATHS.forEach((pathLabel, colIdx) => {
        const isDrained = flapSimulated && rowIdx === 0 && colIdx === 0;
        const deterministicWave = Math.sin((tick + rowIdx * 2 + colIdx * 3) * 0.7) * 3.8;

        let pct = 46 + ((rowIdx + colIdx) % 3) * 3.2 + deterministicWave;
        if (isDrained) {
          pct = 0;
        } else if (flapSimulated && rowIdx === 0) {
          pct += 8.5;
        }

        if (isPolarized && !isDrained) {
          if (colIdx === 2 || colIdx === 5) {
            pct = 85.5 + (colIdx === 2 ? 4.2 : 0) + deterministicWave * 0.6;
          } else if (colIdx === 1 || colIdx === 6) {
            pct = 18.2 + deterministicWave * 0.4;
          }
        }

        const clampedPct = Number(Math.max(0, Math.min(98, pct)).toFixed(1));
        const loadGbps = Number(((clampedPct / 100) * link.capacityGbps).toFixed(1));
        const activeFlows = isDrained
          ? 0
          : Math.round(1400 + clampedPct * 68 + ((rowIdx * 7 + colIdx * 11) % 240));

        data.push({
          linkId: link.id,
          linkLabel: link.label,
          pathIndex: colIdx,
          pathLabel,
          utilizationPct: clampedPct,
          loadGbps,
          capacityGbps: link.capacityGbps,
          activeFlows,
          status: classifyCell(clampedPct, isDrained),
        });
      });
    });
    return data;
  }, [tick, flapSimulated, polarizedLinkId, rehashedLinks]);

  const perLinkSkew = useMemo(() => {
    const map: Record<string, { skewPct: number; meanPct: number; polarized: boolean }> = {};
    BACKBONE_LINKS.forEach((link) => {
      const rowCells = cells.filter((c) => c.linkId === link.id && c.status !== 'DRAINED');
      if (rowCells.length === 0) {
        map[link.id] = { skewPct: 0, meanPct: 0, polarized: false };
        return;
      }
      const maxVal = Math.max(...rowCells.map((c) => c.utilizationPct));
      const minVal = Math.min(...rowCells.map((c) => c.utilizationPct));
      const meanVal = rowCells.reduce((s, c) => s + c.utilizationPct, 0) / rowCells.length;
      map[link.id] = {
        skewPct: Number((maxVal - minVal).toFixed(1)),
        meanPct: Number(meanVal.toFixed(1)),
        polarized: rowCells.some((c) => c.status === 'POLARIZED'),
      };
    });
    return map;
  }, [cells]);

  const linkSkewSummary = useMemo(() => {
    let maxSkew = 0;
    let worstLink = BACKBONE_LINKS[0].label;
    let polarizedCount = 0;

    BACKBONE_LINKS.forEach((link) => {
      const entry = perLinkSkew[link.id];
      if (!entry) return;
      if (entry.skewPct > maxSkew) {
        maxSkew = entry.skewPct;
        worstLink = link.label;
      }
      if (entry.polarized) {
        polarizedCount += 1;
      }
    });

    return { maxSkew, worstLink, polarizedCount };
  }, [perLinkSkew]);

  const activeCell = useMemo(() => {
    if (selectedCell) {
      const refreshed = cells.find(
        (c) => c.linkId === selectedCell.linkId && c.pathLabel === selectedCell.pathLabel
      );
      if (refreshed) return refreshed;
    }
    return (
      cells.find((c) => c.status === 'POLARIZED') ??
      cells.find((c) => c.status === 'DRAINED') ??
      cells[0]
    );
  }, [cells, selectedCell]);

  const selectedLinkRowCells = useMemo(() => {
    if (!activeCell) return [];
    return cells.filter((c) => c.linkId === activeCell.linkId);
  }, [cells, activeCell]);

  const prevCellPctRef = useRef<Record<string, number>>({});
  const prevRowSkewRef = useRef<Record<string, number>>({});

  // Render D3.js ECMP Traffic Distribution Heatmap Matrix with smooth D3 transitions on updates
  useEffect(() => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const dataTransitionMs = prefersReducedMotion ? 0 : 650;
    const highlightTransitionMs = prefersReducedMotion ? 0 : 180;

    const width = Math.max(600, containerWidth);
    const margin = { top: 48, right: 92, bottom: 18, left: 174 };
    const rowHeight = 42;
    const height = margin.top + margin.bottom + BACKBONE_LINKS.length * rowHeight;
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', width).attr('height', height);

    // Ensure persistent <defs> with continuous color ramp gradient
    const defs = svg.selectAll<SVGDefsElement, null>('defs.ecmp-defs').data([null]).join('defs').attr('class', 'ecmp-defs');
    if (defs.select('#ecmpD3ColorRamp').empty()) {
      const rampGrad = defs
        .append('linearGradient')
        .attr('id', 'ecmpD3ColorRamp')
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '100%')
        .attr('y2', '0%');
      rampGrad.append('stop').attr('offset', '0%').attr('stop-color', '#1d4ed8');
      rampGrad.append('stop').attr('offset', '35%').attr('stop-color', '#059669');
      rampGrad.append('stop').attr('offset', '62%').attr('stop-color', '#0891b2');
      rampGrad.append('stop').attr('offset', '80%').attr('stop-color', '#f59e0b');
      rampGrad.append('stop').attr('offset', '100%').attr('stop-color', '#e11d48');
    }

    // Top-right legend: continuous gradient ramp (standard) vs. 5 discrete WCAG AAA swatches (high-contrast)
    const legendGroup = svg
      .selectAll<SVGGElement, null>('g.ecmp-legend')
      .data([null])
      .join('g')
      .attr('class', 'ecmp-legend');

    const gradLegend = legendGroup
      .selectAll<SVGGElement, null>('g.ecmp-legend-gradient')
      .data(highContrast ? [] : [null])
      .join((enter) => {
        const lg = enter.append('g').attr('class', 'ecmp-legend-gradient');
        lg.append('text')
          .attr('x', -8)
          .attr('y', 9)
          .attr('text-anchor', 'end')
          .attr('fill', '#94a3b8')
          .attr('font-size', 9.5)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text('0% Cold');
        lg.append('rect')
          .attr('x', 0)
          .attr('y', 1)
          .attr('width', 142)
          .attr('height', 9)
          .attr('rx', 3)
          .attr('fill', 'url(#ecmpD3ColorRamp)')
          .attr('stroke', '#1e293b');
        lg.append('text')
          .attr('x', 150)
          .attr('y', 9)
          .attr('text-anchor', 'start')
          .attr('fill', '#fda4af')
          .attr('font-size', 9.5)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text('95%+ Hot');
        return lg;
      })
      .attr('transform', `translate(${width - 235}, 8)`);
    void gradLegend;

    const discreteLegend = legendGroup
      .selectAll<SVGGElement, null>('g.ecmp-legend-discrete')
      .data(highContrast ? [null] : [])
      .join((enter) => {
        const dg = enter.append('g').attr('class', 'ecmp-legend-discrete');
        const swatchW = 46;
        const swatchGap = 4;
        HIGH_CONTRAST_DISCRETE_BANDS.forEach((band, idx) => {
          const sx = idx * (swatchW + swatchGap);
          dg.append('rect')
            .attr('x', sx)
            .attr('y', 0)
            .attr('width', swatchW)
            .attr('height', 15)
            .attr('rx', 2)
            .attr('fill', band.fill)
            .attr('stroke', '#ffffff')
            .attr('stroke-width', 0.8);
          dg.append('text')
            .attr('x', sx + swatchW / 2)
            .attr('y', 10.5)
            .attr('text-anchor', 'middle')
            .attr('fill', band.text)
            .attr('font-size', 8.5)
            .attr('font-weight', 800)
            .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
            .text(band.label);
        });
        return dg;
      })
      .attr('transform', `translate(${Math.max(12, width - 258)}, 5)`);
    void discreteLegend;

    // Persistent main plot group
    const g = svg
      .selectAll<SVGGElement, null>('g.ecmp-plot')
      .data([null])
      .join('g')
      .attr('class', 'ecmp-plot')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3.scaleBand<string>().domain(ECMP_PATHS).range([0, innerWidth]).padding(0.08);
    const yScale = d3
      .scaleBand<string>()
      .domain(BACKBONE_LINKS.map((l) => l.label))
      .range([0, innerHeight])
      .padding(0.14);

    // Top X-axis path headers
    g.selectAll<SVGTextElement, string>('text.ecmp-col-label')
      .data(ECMP_PATHS, (d) => d)
      .join('text')
      .attr('class', 'ecmp-col-label')
      .attr('y', -10)
      .attr('text-anchor', 'middle')
      .attr('font-size', 10.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', highContrast ? 700 : 600)
      .text((d) => d)
      .attr('x', (d) => (xScale(d) ?? 0) + xScale.bandwidth() / 2)
      .transition()
      .duration(highlightTransitionMs)
      .attr('fill', (d) => {
        if (activeCell?.pathLabel === d) return highContrast ? '#fde047' : '#38bdf8';
        return highContrast ? '#ffffff' : '#94a3b8';
      });

    // Right column header: Row Skew Delta
    g.selectAll<SVGTextElement, null>('text.ecmp-skew-header')
      .data([null])
      .join('text')
      .attr('class', 'ecmp-skew-header')
      .attr('y', -10)
      .attr('fill', highContrast ? '#ffffff' : '#94a3b8')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', highContrast ? 700 : 600)
      .text('SKEW Δ')
      .attr('x', innerWidth + 12);

    // Left Y-axis backbone link labels
    g.selectAll<SVGTextElement, (typeof BACKBONE_LINKS)[number]>('text.ecmp-row-label')
      .data(BACKBONE_LINKS, (d) => d.id)
      .join('text')
      .attr('class', 'ecmp-row-label')
      .attr('x', -10)
      .attr('y', (d) => (yScale(d.label) ?? 0) + yScale.bandwidth() / 2 + 4)
      .attr('text-anchor', 'end')
      .attr('font-size', 11)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => d.label)
      .attr('font-weight', (d) => (activeCell?.linkId === d.id || highContrast ? 700 : 400))
      .transition()
      .duration(highlightTransitionMs)
      .attr('fill', (d) => {
        if (activeCell?.linkId === d.id) return highContrast ? '#fde047' : '#f8fafc';
        return highContrast ? '#ffffff' : '#cbd5e1';
      });

    // Right-side per-row skew micro-bars + numeric delta with smooth D3 transitions
    const skewRows = g
      .selectAll<SVGGElement, (typeof BACKBONE_LINKS)[number]>('g.ecmp-skew-row')
      .data(BACKBONE_LINKS, (d) => d.id)
      .join((enter) => {
        const row = enter.append('g').attr('class', 'ecmp-skew-row');
        row
          .append('rect')
          .attr('class', 'ecmp-skew-track')
          .attr('x', 0)
          .attr('width', 68)
          .attr('height', 5)
          .attr('rx', 2.5)
          .attr('fill', '#0f172a')
          .attr('stroke', '#1e293b');
        row
          .append('rect')
          .attr('class', 'ecmp-skew-bar')
          .attr('x', 0)
          .attr('width', 4)
          .attr('height', 5)
          .attr('rx', 2.5)
          .attr('fill', '#10b981');
        row
          .append('text')
          .attr('class', 'ecmp-skew-text')
          .attr('x', 0)
          .attr('font-size', 10)
          .attr('font-weight', 700)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .attr('fill', '#6ee7b7')
          .text('Δ0.0%');
        return row;
      });

    skewRows.attr('transform', (d) => `translate(${innerWidth + 12}, ${yScale(d.label) ?? 0})`);

    skewRows
      .select<SVGRectElement>('rect.ecmp-skew-track')
      .attr('y', yScale.bandwidth() / 2 + 3)
      .attr('fill', highContrast ? '#000000' : '#0f172a')
      .attr('stroke', highContrast ? '#94a3b8' : '#1e293b');

    skewRows
      .select<SVGRectElement>('rect.ecmp-skew-bar')
      .attr('y', yScale.bandwidth() / 2 + 3)
      .transition()
      .duration(dataTransitionMs)
      .ease(d3.easeCubicOut)
      .attr('width', (d) => {
        const sk = perLinkSkew[d.id]?.skewPct ?? 0;
        return Math.min(68, Math.max(4, (sk / 80) * 68));
      })
      .attr('fill', (d) => {
        const entry = perLinkSkew[d.id];
        if (highContrast) {
          if (entry?.polarized) return '#ff2e5b';
          if ((entry?.skewPct ?? 0) > 20) return '#facc15';
          return '#00e676';
        }
        if (entry?.polarized) return '#f43f5e';
        if ((entry?.skewPct ?? 0) > 20) return '#f59e0b';
        return '#10b981';
      });

    skewRows
      .select<SVGTextElement>('text.ecmp-skew-text')
      .attr('y', yScale.bandwidth() / 2 - 2)
      .transition()
      .duration(dataTransitionMs)
      .ease(d3.easeCubicOut)
      .attr('fill', (d) => {
        const entry = perLinkSkew[d.id];
        if (highContrast) {
          if (entry?.polarized) return '#ff6b8b';
          if ((entry?.skewPct ?? 0) > 20) return '#fde047';
          return '#4ade80';
        }
        if (entry?.polarized) return '#fda4af';
        if ((entry?.skewPct ?? 0) > 20) return '#fcd34d';
        return '#6ee7b7';
      })
      .tween('text', function (d) {
        const nextSkew = perLinkSkew[d.id]?.skewPct ?? 0;
        const prevSkew = prevRowSkewRef.current[d.id] ?? nextSkew;
        prevRowSkewRef.current[d.id] = nextSkew;
        const interp = d3.interpolateNumber(prevSkew, nextSkew);
        const node = this;
        return (t) => {
          node.textContent = `Δ${interp(t).toFixed(1)}%`;
        };
      });

    // Heatmap cells with persistent key join & smooth D3 transitions
    const cellGroups = g
      .selectAll<SVGGElement, EcmpHeatmapCell>('g.ecmp-cell')
      .data(cells, (d) => `${d.linkId}::${d.pathLabel}`)
      .join((enter) => {
        const cg = enter
          .append('g')
          .attr('class', 'ecmp-cell')
          .attr(
            'transform',
            (d) => `translate(${xScale(d.pathLabel) ?? 0},${yScale(d.linkLabel) ?? 0})`
          )
          .style('cursor', 'pointer');

        cg.append('rect')
          .attr('class', 'ecmp-cell-rect')
          .attr('width', xScale.bandwidth())
          .attr('height', yScale.bandwidth())
          .attr('rx', 5)
          .attr('ry', 5)
          .attr('fill', (d) =>
            getCellAppearance(d.utilizationPct, d.status === 'DRAINED', highContrast).fill
          )
          .attr('fill-opacity', 0.25)
          .attr('stroke', '#0f172a')
          .attr('stroke-width', 1);

        cg.append('text')
          .attr('class', 'ecmp-cell-label')
          .attr('x', xScale.bandwidth() / 2)
          .attr('y', yScale.bandwidth() / 2 + 4)
          .attr('text-anchor', 'middle')
          .attr('fill', (d) =>
            getCellAppearance(d.utilizationPct, d.status === 'DRAINED', highContrast).text
          )
          .attr('font-size', 10.5)
          .attr('font-weight', 700)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .text((d) => (d.status === 'DRAINED' ? 'DOWN' : `${d.utilizationPct.toFixed(0)}%`));

        return cg;
      });

    cellGroups
      .on('mouseenter', (_event, d) => setSelectedCell(d))
      .on('click', (_event, d) => setSelectedCell(d))
      .attr(
        'transform',
        (d) => `translate(${xScale(d.pathLabel) ?? 0},${yScale(d.linkLabel) ?? 0})`
      );

    // Smoothly transition cell color fill, opacity, and geometry when traffic or contrast mode shifts
    cellGroups
      .select<SVGRectElement>('rect.ecmp-cell-rect')
      .attr('width', xScale.bandwidth())
      .attr('height', yScale.bandwidth())
      .attr('rx', highContrast ? 3 : 5)
      .attr('ry', highContrast ? 3 : 5)
      .attr('stroke-dasharray', (d) => (highContrast && d.status === 'DRAINED' ? '4 2' : null))
      .transition('flow-shift')
      .duration(dataTransitionMs)
      .ease(d3.easeCubicOut)
      .attr('fill', (d) =>
        getCellAppearance(d.utilizationPct, d.status === 'DRAINED', highContrast).fill
      )
      .attr('fill-opacity', (d) => {
        if (highContrast) return 1;
        return d.status === 'DRAINED' ? 0.55 : 0.84;
      });

    // Snappy highlight transition for selection/status border
    cellGroups
      .select<SVGRectElement>('rect.ecmp-cell-rect')
      .transition('selection-stroke')
      .duration(highlightTransitionMs)
      .ease(d3.easeCubicOut)
      .attr('stroke', (d) => {
        const isSel =
          activeCell?.linkId === d.linkId && activeCell?.pathLabel === d.pathLabel;
        if (isSel) return highContrast ? '#ffffff' : '#38bdf8';
        return getCellAppearance(d.utilizationPct, d.status === 'DRAINED', highContrast).stroke;
      })
      .attr('stroke-width', (d) => {
        const isSel =
          activeCell?.linkId === d.linkId && activeCell?.pathLabel === d.pathLabel;
        if (isSel) return highContrast ? 2.8 : 2.2;
        return highContrast ? 1.5 : 1;
      });

    // Smoothly interpolate cell percentage numbers and high-contrast label fills
    cellGroups
      .select<SVGTextElement>('text.ecmp-cell-label')
      .attr('x', xScale.bandwidth() / 2)
      .attr('y', yScale.bandwidth() / 2 + 4)
      .attr('font-weight', highContrast ? 800 : 700)
      .transition('label-tween')
      .duration(dataTransitionMs)
      .ease(d3.easeCubicOut)
      .attr('fill', (d) =>
        getCellAppearance(d.utilizationPct, d.status === 'DRAINED', highContrast).text
      )
      .tween('text', function (d) {
        const key = `${d.linkId}::${d.pathLabel}`;
        const prevPct = prevCellPctRef.current[key] ?? d.utilizationPct;
        prevCellPctRef.current[key] = d.utilizationPct;
        const node = this;
        if (d.status === 'DRAINED') {
          return () => {
            node.textContent = 'DOWN';
          };
        }
        const interp = d3.interpolateNumber(prevPct, d.utilizationPct);
        return (t) => {
          node.textContent = `${Math.round(interp(t))}%`;
        };
      });
  }, [cells, containerWidth, activeCell, perLinkSkew, highContrast]);

  const handleSimulatePolarization = () => {
    const linkIds = BACKBONE_LINKS.map((l) => l.id);
    const nextIdx = (linkIds.indexOf(polarizedLinkId ?? '') + 1) % linkIds.length;
    const nextId = linkIds[nextIdx];
    const target = BACKBONE_LINKS[nextIdx];
    setRehashedLinks((prev) => prev.filter((id) => id !== nextId));
    setPolarizedLinkId(nextId);
    setActionNotice(
      `[${formatZuluTime()}] Injected elephant-flow ECMP hash polarization on ${target.label} (NH-3 & NH-6 hot) — click Re-Hash ECMP Seed to restore balanced distribution.`
    );
  };

  const handleRehashSeed = (linkId: string) => {
    const target = BACKBONE_LINKS.find((l) => l.id === linkId);
    setRehashedLinks((prev) => (prev.includes(linkId) ? prev : [...prev, linkId]));
    if (polarizedLinkId === linkId) {
      setPolarizedLinkId(null);
    }
    setActionNotice(
      `[${formatZuluTime()}] Applied BGP/IS-IS resilient ECMP hash seed rotation (L4+Entropy Label) on ${
        target?.label ?? linkId
      } — path skew reduced below 6%.`
    );
  };

  return (
    <div className="pt-5 border-t border-slate-800 space-y-4">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                linkSkewSummary.polarizedCount > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {linkSkewSummary.polarizedCount > 0
                ? `${linkSkewSummary.polarizedCount} Backbone Link Polarized`
                : 'All 6 Backbone Links Hash-Balanced'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-slate-200">
              Max Path Skew Δ{linkSkewSummary.maxSkew}% ({linkSkewSummary.worstLink})
            </span>
            <span aria-hidden="true">·</span>
            <span>D3.js 6×8 Active Next-Hop Matrix</span>
          </div>

          <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
            <Flame className="w-4 h-4 text-amber-400 shrink-0" />
            <span>ECMP Traffic Distribution Heat Map (D3.js) — Multi-Path Backbone Load Balance</span>
          </h3>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            aria-pressed={highContrast}
            onClick={() => setHighContrast((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md border transition-colors cursor-pointer whitespace-nowrap shrink-0 focus-visible:outline-2 focus-visible:outline-amber-300 ${
              highContrast
                ? 'bg-amber-300 hover:bg-amber-200 border-amber-200 text-slate-950 font-bold'
                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
          >
            <Contrast className="w-3.5 h-3.5 shrink-0" />
            <span>{highContrast ? 'High Contrast: On' : 'High Contrast'}</span>
          </button>

          <button
            type="button"
            onClick={handleSimulatePolarization}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-amber-200 transition-colors cursor-pointer whitespace-nowrap shrink-0"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Simulate Hash Polarization</span>
          </button>

          {polarizedLinkId && (
            <button
              type="button"
              onClick={() => handleRehashSeed(polarizedLinkId)}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <RefreshCw className="w-3 h-3" />
              <span>Re-Hash ECMP Seed</span>
            </button>
          )}
        </div>
      </div>

      {/* Optical Spine-Leaf ECMP Visual Graphic Banner */}
      <div className="relative rounded-xl overflow-hidden border border-slate-800 bg-slate-950 h-32 sm:h-36">
        <img
          src={ecmpBackboneGraphic}
          alt="Multi-path spine-leaf photonic switch blades showing eight parallel cyan and emerald ECMP fiber lanes with one amber-crimson imbalanced elephant-flow lane"
          referrerPolicy="no-referrer"
          className="w-full h-full object-cover object-center opacity-85"
        />
        <div className="absolute inset-0 bg-gradient-to-r from-slate-950/92 via-slate-950/55 to-slate-950/85 pointer-events-none" />
        <div className="absolute inset-0 p-4 flex flex-col sm:flex-row sm:items-end justify-between gap-2">
          <div className="space-y-0.5 max-w-xl">
            <div className="text-[11px] font-mono text-cyan-300 font-semibold">
              Photonic Spine-Leaf ECMP Plane · L4 5-Tuple &amp; IPv6 Flow-Label Hashing
            </div>
            <div className="text-sm font-bold text-slate-100">
              Real-Time Elephant-Flow Polarization &amp; Next-Hop Symmetry Diagnostics
            </div>
          </div>
          <div className="text-right font-mono text-[11px] tabular-nums">
            <div
              className={`font-bold ${
                linkSkewSummary.polarizedCount > 0 ? 'text-rose-300' : 'text-emerald-300'
              }`}
            >
              {linkSkewSummary.polarizedCount > 0 ? 'IMBALANCE DETECTED' : 'SYMMETRIC LOAD'}
            </div>
            <div className="text-slate-300">48 Active ECMP Next-Hop Lanes</div>
          </div>
        </div>
      </div>

      {actionNotice && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2 text-xs font-mono text-cyan-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{actionNotice}</span>
          </span>
          <button
            type="button"
            onClick={() => setActionNotice(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Heatmap Matrix (8 cols) + Live Path Inspector (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div
          className={`xl:col-span-8 p-4 rounded-lg border space-y-2.5 transition-colors ${
            highContrast
              ? 'bg-black border-slate-500'
              : 'bg-slate-950/70 border-slate-800'
          }`}
        >
          <div
            className={`flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono ${
              highContrast ? 'text-white font-semibold' : 'text-slate-400'
            }`}
          >
            <span>
              {highContrast
                ? 'High-Contrast NOC Mode · Discrete WCAG AAA bands for bright overhead displays'
                : 'Hover or click any ECMP next-hop cell to inspect flow hash utilization & row skew Δ'}
            </span>
          </div>

          <div ref={containerRef} className="w-full overflow-x-auto">
            <svg
              ref={svgRef}
              className="block w-full"
              role="img"
              aria-label="D3 ECMP Traffic Distribution Heat Map"
            />
          </div>
        </div>

        {/* Selected ECMP Cell Inspector + 8-Lane Mini Profile Graphic */}
        {activeCell && (
          <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3.5">
            <div className="flex items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
              <div>
                <div className="text-xs font-mono font-bold text-slate-100">
                  {activeCell.linkLabel}
                </div>
                <div className="text-[11px] font-mono text-slate-400">
                  Next-Hop {activeCell.pathLabel} · {activeCell.capacityGbps}G Optic
                </div>
              </div>
              <span
                className={`text-[11px] font-mono font-bold ${
                  activeCell.status === 'POLARIZED' || activeCell.status === 'DRAINED'
                    ? 'text-rose-300'
                    : activeCell.status === 'SKEWED'
                    ? 'text-amber-300'
                    : 'text-emerald-300'
                }`}
              >
                {activeCell.status}
              </span>
            </div>

            {/* Inline SVG 8-Lane Link Distribution Profile Graphic */}
            <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
                <span>Selected Link 8-Lane Load Profile</span>
                <span className="tabular-nums text-slate-300">
                  Mean {(perLinkSkew[activeCell.linkId]?.meanPct ?? 0).toFixed(1)}%
                </span>
              </div>
              <svg viewBox="0 0 240 58" className="w-full h-14 block" aria-hidden="true">
                {/* Mean reference dashed line */}
                <line
                  x1="0"
                  x2="240"
                  y1={52 - ((perLinkSkew[activeCell.linkId]?.meanPct ?? 50) / 100) * 46}
                  y2={52 - ((perLinkSkew[activeCell.linkId]?.meanPct ?? 50) / 100) * 46}
                  stroke="#38bdf8"
                  strokeDasharray="3 3"
                  strokeWidth="1"
                  opacity="0.7"
                  className="transition-all duration-500 ease-out"
                />
                {selectedLinkRowCells.map((lane, idx) => {
                  const barH = Math.max(2, (lane.utilizationPct / 100) * 46);
                  const x = idx * 30 + 5;
                  const isCurrent = lane.pathLabel === activeCell.pathLabel;
                  const lanePalette = getCellAppearance(
                    lane.utilizationPct,
                    lane.status === 'DRAINED',
                    highContrast
                  );
                  return (
                    <g key={lane.pathLabel}>
                      <rect
                        x={x}
                        y={52 - barH}
                        width={20}
                        height={barH}
                        rx={highContrast ? 1.5 : 2.5}
                        fill={lanePalette.fill}
                        opacity={highContrast ? 1 : isCurrent ? 1 : 0.72}
                        stroke={isCurrent ? '#ffffff' : highContrast ? lanePalette.stroke : 'none'}
                        strokeWidth={isCurrent ? 1.6 : highContrast ? 0.9 : 0}
                        className="transition-all duration-500 ease-out"
                      />
                    </g>
                  );
                })}
              </svg>
            </div>

            <div className="grid grid-cols-2 gap-2.5 font-mono text-xs tabular-nums">
              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400">Path Utilization</div>
                <div className="text-base font-bold text-slate-100 mt-0.5">
                  {activeCell.utilizationPct.toFixed(1)}%
                </div>
              </div>
              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400">Active Throughput</div>
                <div className="text-base font-bold text-cyan-300 mt-0.5">
                  {activeCell.loadGbps} Gbps
                </div>
              </div>
              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400">Active L4 Flows</div>
                <div className="text-sm font-bold text-slate-200 mt-0.5">
                  {activeCell.activeFlows.toLocaleString()}
                </div>
              </div>
              <div className="p-2.5 rounded bg-slate-900/80 border border-slate-800">
                <div className="text-[10px] text-slate-400">Hash Policy</div>
                <div className="text-sm font-bold text-emerald-300 mt-0.5">L4 + FlowLabel</div>
              </div>
            </div>

            {activeCell.status === 'POLARIZED' ? (
              <div className="p-2.5 rounded bg-rose-950/30 border border-rose-700/60 text-xs text-rose-100 space-y-1.5">
                <div className="font-semibold flex items-center gap-1.5 text-rose-200">
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                  <span>Uneven Elephant-Flow Polarization Detected</span>
                </div>
                <p className="text-[11px] text-rose-200/85 leading-relaxed">
                  {activeCell.pathLabel} is carrying {activeCell.utilizationPct}% load while sibling
                  paths sit under 25%. Rotate the ECMP hash seed or enable IPv6 Flow-Label entropy.
                </p>
                <button
                  type="button"
                  onClick={() => handleRehashSeed(activeCell.linkId)}
                  className="mt-1 w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors cursor-pointer"
                >
                  <Wrench className="w-3.5 h-3.5" />
                  <span>Re-Hash ECMP Seed ({activeCell.linkId})</span>
                </button>
              </div>
            ) : (
              <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5 pt-1">
                <Activity className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>5-tuple ECMP load distribution operating within skew bounds.</span>
              </div>
            )}
          </div>
        )}
      </div>
    </div>
  );
};
