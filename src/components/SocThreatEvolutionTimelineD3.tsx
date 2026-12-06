import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  Clock,
  Contrast,
  Eye,
  Flame,
  Layers,
  LineChart as LineChartIcon,
  ShieldAlert,
  TrendingUp,
  ArrowRight,
} from 'lucide-react';
import { IncidentAnalysisResult, TelemetryEvent } from '../types/security';

interface SocThreatEvolutionTimelineD3Props {
  telemetryEvents: TelemetryEvent[];
  latestAnalysis: IncidentAnalysisResult | null;
  onNavigateTab: (tab: any) => void;
}

type AttackVectorKey =
  | 'c2_beaconing'
  | 'syn_flood'
  | 'dns_tunnel'
  | 'ssh_spray'
  | 'lateral_pivot';

interface VectorMeta {
  key: AttackVectorKey;
  label: string;
  shortLabel: string;
  mitre: string;
  color: string;
  highContrastColor: string;
}

const ATTACK_VECTORS: VectorMeta[] = [
  {
    key: 'c2_beaconing',
    label: 'C2 Beaconing / memfd',
    shortLabel: 'C2 Beaconing',
    mitre: 'T1071.001',
    color: '#ef4444',
    highContrastColor: '#ff3b30',
  },
  {
    key: 'syn_flood',
    label: 'SYN Flood / State Exhaustion',
    shortLabel: 'SYN Flood',
    mitre: 'T1498.001',
    color: '#f97316',
    highContrastColor: '#ff9500',
  },
  {
    key: 'dns_tunnel',
    label: 'DNS Tunnel Exfiltration',
    shortLabel: 'DNS Tunnel',
    mitre: 'T1048.003',
    color: '#06b6d4',
    highContrastColor: '#00f0ff',
  },
  {
    key: 'ssh_spray',
    label: 'Multi-OS SSH Key Spray',
    shortLabel: 'SSH Spray',
    mitre: 'T1110.003',
    color: '#a855f7',
    highContrastColor: '#d946ef',
  },
  {
    key: 'lateral_pivot',
    label: 'Lateral Pivot / Credential Relay',
    shortLabel: 'Lateral Pivot',
    mitre: 'T1021.002',
    color: '#eab308',
    highContrastColor: '#ffe600',
  },
];

interface HourlyThreatBucket {
  index: number;
  hoursAgo: number;
  hourLabel: string;
  isoHour: string;
  c2_beaconing: number;
  syn_flood: number;
  dns_tunnel: number;
  ssh_spray: number;
  lateral_pivot: number;
  total: number;
  dominantVector: AttackVectorKey;
  containmentPct: number;
}

function classifyEventToVector(ev: TelemetryEvent): AttackVectorKey {
  const hay = `${ev.message} ${ev.proto} ${ev.mitreTactic || ''} ${ev.mitreTechnique || ''} ${ev.process || ''} ${ev.device}`.toLowerCase();
  if (hay.includes('dns') || hay.includes('tunnel') || hay.includes('exfil')) return 'dns_tunnel';
  if (hay.includes('syn') || hay.includes('flood') || hay.includes('state table') || hay.includes('ddos'))
    return 'syn_flood';
  if (hay.includes('ssh') || hay.includes('brute') || hay.includes('spray') || hay.includes('auth'))
    return 'ssh_spray';
  if (hay.includes('lateral') || hay.includes('smb') || hay.includes('spool') || hay.includes('pivot') || hay.includes('kerberos'))
    return 'lateral_pivot';
  return 'c2_beaconing';
}

function detectIncidentPrimaryVector(analysis: IncidentAnalysisResult | null): AttackVectorKey {
  if (!analysis) return 'c2_beaconing';
  const mitreText = analysis.mitreAttacks
    .map((m) => `${m.tactic} ${m.techniqueId} ${m.techniqueName}`)
    .join(' ');
  const text = `${analysis.threatClassification} ${analysis.executiveSummary} ${mitreText} ${analysis.predictiveBehaviorModel?.currentKillChainPhase || ''}`.toLowerCase();
  if (text.includes('syn') || text.includes('flood') || text.includes('state')) return 'syn_flood';
  if (text.includes('dns') || text.includes('tunnel') || text.includes('exfil')) return 'dns_tunnel';
  if (text.includes('ssh') || text.includes('spray') || text.includes('key')) return 'ssh_spray';
  if (text.includes('lateral') || text.includes('pivot') || text.includes('spool'))
    return 'lateral_pivot';
  return 'c2_beaconing';
}

export const SocThreatEvolutionTimelineD3: React.FC<SocThreatEvolutionTimelineD3Props> = ({
  telemetryEvents,
  latestAnalysis,
  onNavigateTab,
}) => {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const [chartWidth, setChartWidth] = useState<number>(860);
  const [viewMode, setViewMode] = useState<'STACKED_AREA' | 'MULTI_LINE'>('STACKED_AREA');
  const [windowHours, setWindowHours] = useState<12 | 6 | 3>(12);
  const [highContrast, setHighContrast] = useState<boolean>(false);
  const [activeVectors, setActiveVectors] = useState<Record<AttackVectorKey, boolean>>({
    c2_beaconing: true,
    syn_flood: true,
    dns_tunnel: true,
    ssh_spray: true,
    lateral_pivot: true,
  });
  const [hoveredHourIdx, setHoveredHourIdx] = useState<number | null>(null);

  const primaryIncidentVector = useMemo(
    () => detectIncidentPrimaryVector(latestAnalysis),
    [latestAnalysis]
  );

  // Measure responsive container width
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.floor(entry.contentRect.width);
        if (w > 240) setChartWidth(w);
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  // Synthesize 12-hour historical vector evolution anchored by live telemetryEvents + latestAnalysis
  const allHourlyBuckets: HourlyThreatBucket[] = useMemo(() => {
    const liveWeights: Record<AttackVectorKey, number> = {
      c2_beaconing: 0,
      syn_flood: 0,
      dns_tunnel: 0,
      ssh_spray: 0,
      lateral_pivot: 0,
    };

    telemetryEvents.forEach((ev) => {
      const key = classifyEventToVector(ev);
      const sevMultiplier =
        ev.severity === 'critical' ? 6 : ev.severity === 'high' ? 4 : ev.severity === 'medium' ? 2 : 1;
      liveWeights[key] += sevMultiplier;
    });

    const now = new Date();
    const baseShapes: Record<AttackVectorKey, number[]> = {
      c2_beaconing: [12, 14, 13, 18, 22, 19, 25, 31, 29, 36, 44, 52, 58],
      syn_flood: [18, 21, 16, 14, 19, 28, 34, 24, 20, 26, 31, 38, 42],
      dns_tunnel: [8, 9, 11, 13, 12, 15, 18, 22, 26, 29, 27, 33, 35],
      ssh_spray: [24, 22, 26, 29, 24, 20, 17, 19, 23, 21, 19, 22, 24],
      lateral_pivot: [5, 6, 7, 8, 10, 11, 14, 18, 22, 27, 34, 41, 47],
    };

    const buckets: HourlyThreatBucket[] = [];
    for (let i = 0; i <= 12; i += 1) {
      const hoursAgo = 12 - i;
      const dt = new Date(now.getTime() - hoursAgo * 3600 * 1000);
      const hh = String(dt.getUTCHours()).padStart(2, '0');
      const hourLabel = hoursAgo === 0 ? 'Now' : `-${hoursAgo}h (${hh}:00)`;

      // Recent hours amplify live telemetry & latest incident vector surge
      const recencyFactor = Math.pow(i / 12, 1.8);

      const vals: Record<AttackVectorKey, number> = {
        c2_beaconing: 0,
        syn_flood: 0,
        dns_tunnel: 0,
        ssh_spray: 0,
        lateral_pivot: 0,
      };

      (Object.keys(baseShapes) as AttackVectorKey[]).forEach((k) => {
        const incidentSurge =
          latestAnalysis && k === primaryIncidentVector
            ? Math.round(recencyFactor * 34)
            : latestAnalysis && k === 'lateral_pivot' && primaryIncidentVector === 'c2_beaconing'
            ? Math.round(recencyFactor * 22)
            : 0;
        const liveDelta = Math.round(liveWeights[k] * (0.25 + recencyFactor * 0.95));
        vals[k] = Math.max(2, baseShapes[k][i] + liveDelta + incidentSurge);
      });

      const total =
        vals.c2_beaconing +
        vals.syn_flood +
        vals.dns_tunnel +
        vals.ssh_spray +
        vals.lateral_pivot;

      let dominantVector: AttackVectorKey = 'c2_beaconing';
      let maxVal = -1;
      (Object.keys(vals) as AttackVectorKey[]).forEach((k) => {
        if (vals[k] > maxVal) {
          maxVal = vals[k];
          dominantVector = k;
        }
      });

      const containmentPct = Math.max(
        68,
        Math.min(99, Math.round(97 - (total / 340) * 18 + (i >= 11 ? 3 : 0)))
      );

      buckets.push({
        index: i,
        hoursAgo,
        hourLabel,
        isoHour: `${hh}:00 UTC`,
        ...vals,
        total,
        dominantVector,
        containmentPct,
      });
    }
    return buckets;
  }, [telemetryEvents, latestAnalysis, primaryIncidentVector]);

  const visibleBuckets = useMemo(() => {
    const startIdx = Math.max(0, 12 - windowHours);
    return allHourlyBuckets.slice(startIdx);
  }, [allHourlyBuckets, windowHours]);

  const enabledVectorList = useMemo(
    () => ATTACK_VECTORS.filter((v) => activeVectors[v.key]),
    [activeVectors]
  );

  // Selected/hovered hour bucket for synced readout
  const inspectedBucket = useMemo(() => {
    if (hoveredHourIdx !== null && visibleBuckets[hoveredHourIdx]) {
      return visibleBuckets[hoveredHourIdx];
    }
    return visibleBuckets[visibleBuckets.length - 1];
  }, [hoveredHourIdx, visibleBuckets]);

  // 12-hour shift calculation for dominant & incident vectors
  const shiftSummary = useMemo(() => {
    const first = visibleBuckets[0];
    const last = visibleBuckets[visibleBuckets.length - 1];
    const primaryStart = first ? first[primaryIncidentVector] : 1;
    const primaryEnd = last ? last[primaryIncidentVector] : 1;
    const primaryDeltaPct = Math.round(((primaryEnd - primaryStart) / Math.max(1, primaryStart)) * 100);
    const totalStart = first ? first.total : 1;
    const totalEnd = last ? last.total : 1;
    const totalDeltaPct = Math.round(((totalEnd - totalStart) / Math.max(1, totalStart)) * 100);
    return { primaryDeltaPct, totalDeltaPct, primaryEnd, totalEnd };
  }, [visibleBuckets, primaryIncidentVector]);

  // Render D3 interactive timeline
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || visibleBuckets.length === 0) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const margin = { top: 22, right: 20, bottom: 34, left: 46 };
    const height = 276;
    const innerWidth = Math.max(240, chartWidth - margin.left - margin.right);
    const innerHeight = height - margin.top - margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${chartWidth} ${height}`);

    const root = svg
      .append('g')
      .attr('transform', `translate(${margin.left}, ${margin.top})`);

    const xScale = d3
      .scaleLinear()
      .domain([0, Math.max(1, visibleBuckets.length - 1)])
      .range([0, innerWidth]);

    const activeKeys = enabledVectorList.map((v) => v.key);

    let yMax = 10;
    if (viewMode === 'STACKED_AREA') {
      yMax =
        d3.max(visibleBuckets, (d) =>
          activeKeys.reduce((sum, key) => sum + d[key], 0)
        ) || 100;
    } else {
      yMax =
        d3.max(visibleBuckets, (d) =>
          d3.max(activeKeys, (key) => d[key]) || 0
        ) || 60;
    }

    const yScale = d3
      .scaleLinear()
      .domain([0, Math.ceil(yMax * 1.15)])
      .nice()
      .range([innerHeight, 0]);

    // Horizontal grid lines
    const yTicks = yScale.ticks(5);
    root
      .append('g')
      .selectAll('line')
      .data(yTicks)
      .join('line')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('y1', (d) => yScale(d))
      .attr('y2', (d) => yScale(d))
      .attr('stroke', highContrast ? '#334155' : '#1e293b')
      .attr('stroke-dasharray', '3,3');

    // Y Axis
    const yAxis = d3.axisLeft(yScale).ticks(5).tickSize(0).tickPadding(10);
    root
      .append('g')
      .call(yAxis)
      .call((g) => g.select('.domain').remove())
      .selectAll('text')
      .attr('fill', highContrast ? '#e2e8f0' : '#94a3b8')
      .attr('font-size', '10px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');

    // X Axis
    const xTickIndices = visibleBuckets
      .map((_, i) => i)
      .filter((i) =>
        visibleBuckets.length <= 7 ? true : i % 2 === 0 || i === visibleBuckets.length - 1
      );

    const xAxis = d3
      .axisBottom(xScale)
      .tickValues(xTickIndices)
      .tickSize(0)
      .tickPadding(12)
      .tickFormat((d) => {
        const idx = Math.round(Number(d));
        const b = visibleBuckets[idx];
        return b ? (b.hoursAgo === 0 ? 'Now' : b.isoHour.slice(0, 5)) : '';
      });

    root
      .append('g')
      .attr('transform', `translate(0, ${innerHeight})`)
      .call(xAxis)
      .call((g) => g.select('.domain').attr('stroke', '#334155'))
      .selectAll('text')
      .attr('fill', highContrast ? '#f8fafc' : '#94a3b8')
      .attr('font-size', '10px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');

    const defs = svg.append('defs');
    enabledVectorList.forEach((vec) => {
      const strokeColor = highContrast ? vec.highContrastColor : vec.color;
      const grad = defs
        .append('linearGradient')
        .attr('id', `threat-evol-grad-${vec.key}`)
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '0%')
        .attr('y2', '100%');
      grad
        .append('stop')
        .attr('offset', '0%')
        .attr('stop-color', strokeColor)
        .attr('stop-opacity', highContrast ? 0.65 : 0.45);
      grad
        .append('stop')
        .attr('offset', '100%')
        .attr('stop-color', strokeColor)
        .attr('stop-opacity', 0.08);
    });

    if (viewMode === 'STACKED_AREA' && activeKeys.length > 0) {
      const stackGen = d3
        .stack<HourlyThreatBucket, AttackVectorKey>()
        .keys(activeKeys);

      const stackedSeries = stackGen(visibleBuckets);

      const areaGen = d3
        .area<d3.SeriesPoint<HourlyThreatBucket>>()
        .x((_, i) => xScale(i))
        .y0((d) => yScale(d[0]))
        .y1((d) => yScale(d[1]))
        .curve(d3.curveMonotoneX);

      const topLineGen = d3
        .line<d3.SeriesPoint<HourlyThreatBucket>>()
        .x((_, i) => xScale(i))
        .y((d) => yScale(d[1]))
        .curve(d3.curveMonotoneX);

      const layerG = root.append('g');

      stackedSeries.forEach((series) => {
        const meta = ATTACK_VECTORS.find((v) => v.key === series.key)!;
        const strokeColor = highContrast ? meta.highContrastColor : meta.color;
        const isPrimary = series.key === primaryIncidentVector;

        const areaPath = layerG
          .append('path')
          .datum(series)
          .attr('fill', `url(#threat-evol-grad-${series.key})`)
          .attr('d', areaGen)
          .attr('opacity', prefersReducedMotion ? 1 : 0);

        if (!prefersReducedMotion) {
          areaPath.transition().duration(500).ease(d3.easeCubicOut).attr('opacity', 1);
        }

        layerG
          .append('path')
          .datum(series)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isPrimary ? 2.25 : 1.35)
          .attr('d', topLineGen);
      });
    } else if (activeKeys.length > 0) {
      const lineG = root.append('g');

      enabledVectorList.forEach((meta) => {
        const strokeColor = highContrast ? meta.highContrastColor : meta.color;
        const isPrimary = meta.key === primaryIncidentVector;
        const lineGen = d3
          .line<HourlyThreatBucket>()
          .x((_, i) => xScale(i))
          .y((d) => yScale(d[meta.key]))
          .curve(d3.curveMonotoneX);

        const path = lineG
          .append('path')
          .datum(visibleBuckets)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isPrimary ? 2.75 : 1.75)
          .attr('d', lineGen);

        if (!prefersReducedMotion) {
          const totalLen = path.node()?.getTotalLength() || 0;
          path
            .attr('stroke-dasharray', `${totalLen} ${totalLen}`)
            .attr('stroke-dashoffset', totalLen)
            .transition()
            .duration(650)
            .ease(d3.easeCubicOut)
            .attr('stroke-dashoffset', 0)
            .on('end', () => {
              path.attr('stroke-dasharray', null);
            });
        }

        // Latest point marker
        const lastIdx = visibleBuckets.length - 1;
        lineG
          .append('circle')
          .attr('cx', xScale(lastIdx))
          .attr('cy', yScale(visibleBuckets[lastIdx][meta.key]))
          .attr('r', isPrimary ? 4.5 : 3)
          .attr('fill', strokeColor)
          .attr('stroke', '#0f172a')
          .attr('stroke-width', 1.5);
      });
    }

    // Highlight latest incident vector callout on right edge
    if (latestAnalysis && activeVectors[primaryIncidentVector]) {
      const primaryMeta = ATTACK_VECTORS.find((v) => v.key === primaryIncidentVector)!;
      const lastIdx = visibleBuckets.length - 1;
      let markerY = yScale(visibleBuckets[lastIdx][primaryIncidentVector]);

      if (viewMode === 'STACKED_AREA') {
        let cumulative = 0;
        for (const key of activeKeys) {
          cumulative += visibleBuckets[lastIdx][key];
          if (key === primaryIncidentVector) break;
        }
        markerY = yScale(cumulative);
      }

      root
        .append('circle')
        .attr('cx', xScale(lastIdx))
        .attr('cy', markerY)
        .attr('r', 5)
        .attr('fill', highContrast ? primaryMeta.highContrastColor : primaryMeta.color)
        .attr('stroke', '#f8fafc')
        .attr('stroke-width', 1.5);
    }

    // Hover crosshair & active dots
    const activeIdx =
      hoveredHourIdx !== null && hoveredHourIdx < visibleBuckets.length
        ? hoveredHourIdx
        : visibleBuckets.length - 1;

    const crosshairX = xScale(activeIdx);
    root
      .append('line')
      .attr('x1', crosshairX)
      .attr('x2', crosshairX)
      .attr('y1', 0)
      .attr('y2', innerHeight)
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '4,3')
      .attr('opacity', hoveredHourIdx !== null ? 0.9 : 0.35);

    if (hoveredHourIdx !== null && activeKeys.length > 0) {
      let runningSum = 0;
      enabledVectorList.forEach((meta) => {
        const val = visibleBuckets[activeIdx][meta.key];
        runningSum += val;
        const cy = viewMode === 'STACKED_AREA' ? yScale(runningSum) : yScale(val);
        root
          .append('circle')
          .attr('cx', crosshairX)
          .attr('cy', cy)
          .attr('r', 4)
          .attr('fill', highContrast ? meta.highContrastColor : meta.color)
          .attr('stroke', '#020617')
          .attr('stroke-width', 1.5);
      });
    }

    // Invisible pointer overlay for smooth hour bisection
    root
      .append('rect')
      .attr('width', innerWidth)
      .attr('height', innerHeight)
      .attr('fill', 'transparent')
      .style('cursor', 'crosshair')
      .on('mousemove', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        const rawIdx = Math.round(xScale.invert(mx));
        const clamped = Math.max(0, Math.min(visibleBuckets.length - 1, rawIdx));
        setHoveredHourIdx(clamped);
      })
      .on('mouseleave', () => {
        setHoveredHourIdx(null);
      });
  }, [
    chartWidth,
    visibleBuckets,
    enabledVectorList,
    viewMode,
    highContrast,
    hoveredHourIdx,
    primaryIncidentVector,
    latestAnalysis,
    activeVectors,
  ]);

  const toggleVector = (key: AttackVectorKey) => {
    setActiveVectors((prev) => {
      const enabledCount = Object.values(prev).filter(Boolean).length;
      if (prev[key] && enabledCount === 1) return prev; // Keep at least 1 series visible
      return { ...prev, [key]: !prev[key] };
    });
  };

  const isolateIncidentVector = () => {
    setActiveVectors({
      c2_beaconing: primaryIncidentVector === 'c2_beaconing',
      syn_flood: primaryIncidentVector === 'syn_flood',
      dns_tunnel: primaryIncidentVector === 'dns_tunnel',
      ssh_spray: primaryIncidentVector === 'ssh_spray',
      lateral_pivot: primaryIncidentVector === 'lateral_pivot',
    });
  };

  const enableAllVectors = () => {
    setActiveVectors({
      c2_beaconing: true,
      syn_flood: true,
      dns_tunnel: true,
      ssh_spray: true,
      lateral_pivot: true,
    });
  };

  const primaryVectorMeta = ATTACK_VECTORS.find((v) => v.key === primaryIncidentVector)!;

  return (
    <section
      aria-label="12-Hour Threat Evolution Timeline"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Top Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="font-mono font-semibold text-cyan-400 uppercase tracking-wider">
              Historical Telemetry Shift · D3.js
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              {telemetryEvents.length} Live Telemetry Events Correlated
            </span>
            {latestAnalysis && (
              <>
                <span aria-hidden="true">·</span>
                <span className="font-mono text-amber-300">
                  Active Vector: {primaryVectorMeta.shortLabel} ({primaryVectorMeta.mitre})
                </span>
              </>
            )}
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Clock className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Threat Evolution Timeline (Last {windowHours} Hours)</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Tracks hourly velocity shifts across active intrusion vectors—correlating historical kernel flow telemetry against the latest incident kill-chain so SOC analysts spot escalation inflection points early.
          </p>
        </div>

        {/* Interactive Toolbar */}
        <div className="flex flex-wrap items-center gap-2">
          {/* Time Window */}
          <div className="inline-flex rounded-lg bg-slate-950 border border-slate-800 p-0.5 text-xs font-mono">
            {([12, 6, 3] as const).map((hrs) => (
              <button
                key={hrs}
                type="button"
                onClick={() => {
                  setWindowHours(hrs);
                  setHoveredHourIdx(null);
                }}
                className={`px-2.5 py-1 rounded-md transition-colors ${
                  windowHours === hrs
                    ? 'bg-cyan-500 text-slate-950 font-bold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {hrs}h
              </button>
            ))}
          </div>

          {/* Chart Geometry Mode */}
          <div className="inline-flex rounded-lg bg-slate-950 border border-slate-800 p-0.5 text-xs">
            <button
              type="button"
              onClick={() => setViewMode('STACKED_AREA')}
              className={`px-2.5 py-1 rounded-md flex items-center gap-1 transition-colors ${
                viewMode === 'STACKED_AREA'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Stacked</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('MULTI_LINE')}
              className={`px-2.5 py-1 rounded-md flex items-center gap-1 transition-colors ${
                viewMode === 'MULTI_LINE'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <LineChartIcon className="w-3.5 h-3.5" />
              <span>Lines</span>
            </button>
          </div>

          {/* Focus Latest Incident Vector */}
          <button
            type="button"
            onClick={
              enabledVectorList.length === 1 && enabledVectorList[0].key === primaryIncidentVector
                ? enableAllVectors
                : isolateIncidentVector
            }
            className="px-2.5 py-1.5 rounded-lg bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 text-xs font-semibold flex items-center gap-1.5 transition-colors"
          >
            <Flame className="w-3.5 h-3.5" />
            <span>
              {enabledVectorList.length === 1 && enabledVectorList[0].key === primaryIncidentVector
                ? 'Show All Vectors'
                : 'Focus Latest Vector'}
            </span>
          </button>

          {/* High Contrast NOC Toggle */}
          <button
            type="button"
            onClick={() => setHighContrast((prev) => !prev)}
            className={`px-2.5 py-1.5 rounded-lg border text-xs font-semibold flex items-center gap-1.5 transition-colors ${
              highContrast
                ? 'bg-slate-100 text-slate-950 border-slate-100'
                : 'bg-slate-950 text-slate-300 border-slate-700 hover:border-slate-500'
            }`}
          >
            <Contrast className="w-3.5 h-3.5" />
            <span>NOC Contrast</span>
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
            <span>Primary Incident Vector</span>
          </div>
          <div className="text-sm font-bold text-slate-100 truncate">
            {primaryVectorMeta.shortLabel}
          </div>
          <div className="text-[11px] font-mono text-amber-300 tabular-nums">
            {shiftSummary.primaryDeltaPct >= 0 ? '+' : ''}
            {shiftSummary.primaryDeltaPct}% over {windowHours}h ({shiftSummary.primaryEnd} ev/h)
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <TrendingUp className="w-3.5 h-3.5 text-cyan-400" />
            <span>Aggregate Velocity Shift</span>
          </div>
          <div className="text-sm font-bold text-slate-100 font-mono tabular-nums">
            {shiftSummary.totalEnd} ev/hr
          </div>
          <div className="text-[11px] font-mono text-cyan-300 tabular-nums">
            {shiftSummary.totalDeltaPct >= 0 ? '+' : ''}
            {shiftSummary.totalDeltaPct}% vs -{windowHours}h baseline
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Eye className="w-3.5 h-3.5 text-purple-400" />
            <span>Inspected Window</span>
          </div>
          <div className="text-sm font-bold text-slate-100 font-mono tabular-nums">
            {inspectedBucket?.hourLabel ?? 'Now'}
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            Dominant:{' '}
            {ATTACK_VECTORS.find((v) => v.key === inspectedBucket?.dominantVector)?.shortLabel}
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3 space-y-1">
          <div className="text-[11px] text-slate-400 flex items-center gap-1.5">
            <Activity className="w-3.5 h-3.5 text-emerald-400" />
            <span>Autonomous Containment</span>
          </div>
          <div className="text-sm font-bold text-emerald-300 font-mono tabular-nums">
            {inspectedBucket?.containmentPct ?? 94}% Mitigated
          </div>
          <div className="text-[11px] font-mono text-slate-400 tabular-nums">
            {inspectedBucket?.total ?? 0} total correlated signals
          </div>
        </div>
      </div>

      {/* Main Chart + Docked Hourly Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* Left: D3 SVG Canvas */}
        <div className="xl:col-span-9 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
          {/* Interactive Vector Legend Filter */}
          <div className="flex flex-wrap items-center gap-2">
            {ATTACK_VECTORS.map((vec) => {
              const isOn = activeVectors[vec.key];
              const isPrimary = vec.key === primaryIncidentVector;
              const color = highContrast ? vec.highContrastColor : vec.color;
              return (
                <button
                  key={vec.key}
                  type="button"
                  onClick={() => toggleVector(vec.key)}
                  className={`px-2.5 py-1 rounded-md border text-xs flex items-center gap-2 transition-colors ${
                    isOn
                      ? 'bg-slate-900 border-slate-700 text-slate-100'
                      : 'bg-slate-950 border-slate-800/80 text-slate-500 line-through'
                  }`}
                >
                  <span
                    className="w-2.5 h-2.5 rounded-sm shrink-0"
                    style={{ backgroundColor: isOn ? color : '#334155' }}
                  />
                  <span className="font-medium">{vec.shortLabel}</span>
                  <span className="font-mono text-[10px] text-slate-400">{vec.mitre}</span>
                  {isPrimary && (
                    <span className="text-[10px] font-mono font-bold text-amber-300 uppercase">
                      [Incident]
                    </span>
                  )}
                </button>
              );
            })}
          </div>

          <div ref={containerRef} className="w-full overflow-hidden">
            <svg
              ref={svgRef}
              className="w-full h-[276px] block"
              role="img"
              aria-label={`Interactive D3 Threat Evolution Timeline covering the last ${windowHours} hours`}
            />
          </div>
        </div>

        {/* Right: Synchronized Hourly Vector Breakdown */}
        <div className="xl:col-span-3 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-xs font-semibold text-slate-200">Hourly Vector Breakdown</span>
              <span className="text-[11px] font-mono text-cyan-400 tabular-nums">
                {inspectedBucket?.isoHour}
              </span>
            </div>

            <div className="space-y-2.5">
              {ATTACK_VECTORS.map((vec) => {
                const count = inspectedBucket ? inspectedBucket[vec.key] : 0;
                const total = inspectedBucket ? Math.max(1, inspectedBucket.total) : 1;
                const sharePct = Math.round((count / total) * 100);
                const color = highContrast ? vec.highContrastColor : vec.color;
                const isOn = activeVectors[vec.key];
                return (
                  <div key={vec.key} className={`space-y-1 ${isOn ? '' : 'opacity-40'}`}>
                    <div className="flex items-center justify-between text-xs">
                      <span className="text-slate-300 truncate pr-2">{vec.shortLabel}</span>
                      <span className="font-mono font-semibold text-slate-100 tabular-nums shrink-0">
                        {count} <span className="text-slate-500">({sharePct}%)</span>
                      </span>
                    </div>
                    <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden">
                      <div
                        className="h-full rounded-full transition-all duration-300"
                        style={{ width: `${sharePct}%`, backgroundColor: color }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          <div className="pt-3 border-t border-slate-800 space-y-2">
            <button
              type="button"
              onClick={() => onNavigateTab('predictive')}
              className="w-full py-2 px-3 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-cyan-300 flex items-center justify-between transition-colors"
            >
              <span>Replay Vector Trajectory</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => onNavigateTab('soar')}
              className="w-full py-2 px-3 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-semibold text-amber-300 flex items-center justify-between transition-colors"
            >
              <span>Inspect SOAR Countermeasures</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};
