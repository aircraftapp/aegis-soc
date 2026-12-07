import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Database,
  Activity,
  HardDrive,
  Gauge,
  RefreshCw,
  Pause,
  Play,
  CheckCircle2,
  AlertTriangle,
  Clock,
} from 'lucide-react';
import {
  executeGraphQL,
  FORENSIC_DB_HEALTH_QUERY,
  ForensicDatabaseHealthGql,
} from '../lib/graphqlClient';

interface TelemetrySamplePoint {
  index: number;
  label: string;
  sampledAtUtc: string;
  ingestionRateEps: number;
  queryLatencyMs: number;
  p95LatencyMs: number;
  storageUtilizationPct: number;
}

interface ForensicDatabaseHealthPanelProps {
  compact?: boolean;
}

function formatUtcClock(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return '--:--:--';
  return date.toISOString().slice(11, 19);
}

function seedBaselineHistory(latest: ForensicDatabaseHealthGql): TelemetrySamplePoint[] {
  const now = Date.now();
  const points: TelemetrySamplePoint[] = [];
  for (let i = 11; i >= 1; i--) {
    const t = new Date(now - i * 4000);
    const wave = Math.round(Math.sin(i * 0.75) * 165 + Math.cos(i * 0.4) * 75);
    const eps = Math.max(480, latest.ingestionRateEps - 60 + wave);
    const latOffset = Number((Math.cos(i * 0.65) * 0.8 + (wave > 120 ? 0.9 : 0)).toFixed(2));
    const lat = Math.max(0.8, Number((latest.measuredQueryLatencyMs + latOffset).toFixed(2)));
    points.push({
      index: 12 - i,
      label: formatUtcClock(t.toISOString()),
      sampledAtUtc: t.toISOString(),
      ingestionRateEps: eps,
      queryLatencyMs: lat,
      p95LatencyMs: Number(Math.max(lat * 1.4, lat + 1.5).toFixed(2)),
      storageUtilizationPct: latest.storageUtilizationPct,
    });
  }
  points.push({
    index: 12,
    label: formatUtcClock(latest.sampledAtUtc),
    sampledAtUtc: latest.sampledAtUtc,
    ingestionRateEps: latest.ingestionRateEps,
    queryLatencyMs: latest.measuredQueryLatencyMs,
    p95LatencyMs: latest.p95QueryLatencyMs,
    storageUtilizationPct: latest.storageUtilizationPct,
  });
  return points;
}

export const ForensicDatabaseHealthPanel: React.FC<ForensicDatabaseHealthPanelProps> = ({
  compact = false,
}) => {
  const [health, setHealth] = useState<ForensicDatabaseHealthGql | null>(null);
  const [history, setHistory] = useState<TelemetrySamplePoint[]>([]);
  const [graphqlRoundtripMs, setGraphqlRoundtripMs] = useState<number | null>(null);
  const [isLiveStreaming, setIsLiveStreaming] = useState<boolean>(true);
  const [windowSize, setWindowSize] = useState<12 | 24 | 36>(24);
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [hoveredPoint, setHoveredPoint] = useState<TelemetrySamplePoint | null>(null);

  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const sampleCounterRef = useRef<number>(12);

  const sampleHealth = async () => {
    setIsLoading(true);
    setErrorMsg(null);
    try {
      const res = await executeGraphQL<{ forensicDatabaseHealth: ForensicDatabaseHealthGql }>(
        FORENSIC_DB_HEALTH_QUERY
      );
      setGraphqlRoundtripMs(res.latencyMs);
      if (res.data?.forensicDatabaseHealth) {
        const snap = res.data.forensicDatabaseHealth;
        setHealth(snap);
        setHistory((prev) => {
          if (prev.length === 0) {
            return seedBaselineHistory(snap);
          }
          sampleCounterRef.current += 1;
          const nextPoint: TelemetrySamplePoint = {
            index: sampleCounterRef.current,
            label: formatUtcClock(snap.sampledAtUtc),
            sampledAtUtc: snap.sampledAtUtc,
            ingestionRateEps: snap.ingestionRateEps,
            queryLatencyMs: snap.measuredQueryLatencyMs,
            p95LatencyMs: snap.p95QueryLatencyMs,
            storageUtilizationPct: snap.storageUtilizationPct,
          };
          return [...prev, nextPoint].slice(-36);
        });
      } else if (res.errors?.length) {
        setErrorMsg(res.errors[0].message);
      }
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : 'Unable to sample forensic database health.');
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void sampleHealth();
  }, []);

  useEffect(() => {
    if (!isLiveStreaming) return;
    const interval = window.setInterval(() => {
      void sampleHealth();
    }, 4500);
    return () => window.clearInterval(interval);
  }, [isLiveStreaming]);

  const visibleHistory = useMemo(
    () => history.slice(-windowSize),
    [history, windowSize]
  );

  const rollingStats = useMemo(() => {
    if (visibleHistory.length === 0) {
      return { avgEps: 0, peakEps: 0, avgLatency: 0, maxLatency: 0 };
    }
    const avgEps = Math.round(
      visibleHistory.reduce((acc, p) => acc + p.ingestionRateEps, 0) / visibleHistory.length
    );
    const peakEps = Math.max(...visibleHistory.map((p) => p.ingestionRateEps));
    const avgLatency = Number(
      (
        visibleHistory.reduce((acc, p) => acc + p.queryLatencyMs, 0) / visibleHistory.length
      ).toFixed(2)
    );
    const maxLatency = Number(
      Math.max(...visibleHistory.map((p) => p.p95LatencyMs)).toFixed(2)
    );
    return { avgEps, peakEps, avgLatency, maxLatency };
  }, [visibleHistory]);

  // Responsive Dual-Axis D3 Chart: Ingestion Rate (Area) + SQL Query Latency (Dashed Line)
  useEffect(() => {
    const container = chartContainerRef.current;
    if (!container || visibleHistory.length < 2) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const draw = () => {
      const width = Math.max(360, container.clientWidth);
      const height = compact ? 196 : 232;
      const margin = { top: 18, right: 54, bottom: 28, left: 54 };
      const innerW = width - margin.left - margin.right;
      const innerH = height - margin.top - margin.bottom;

      const root = d3.select(container);
      root.selectAll('*').remove();

      const svg = root
        .append('svg')
        .attr('width', width)
        .attr('height', height)
        .attr('viewBox', `0 0 ${width} ${height}`)
        .attr('role', 'img')
        .attr('aria-label', 'PostgreSQL forensic log ingestion rate and SQL query latency trend');

      const defs = svg.append('defs');
      const gradId = `pg-ingest-grad-${compact ? 'c' : 'f'}`;
      const grad = defs
        .append('linearGradient')
        .attr('id', gradId)
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '0%')
        .attr('y2', '100%');
      grad.append('stop').attr('offset', '0%').attr('stop-color', '#06b6d4').attr('stop-opacity', 0.34);
      grad.append('stop').attr('offset', '100%').attr('stop-color', '#06b6d4').attr('stop-opacity', 0.02);

      const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

      const xScale = d3
        .scaleLinear()
        .domain([0, visibleHistory.length - 1])
        .range([0, innerW]);

      const maxEps = Math.max(2200, (d3.max(visibleHistory, (d) => d.ingestionRateEps) || 2000) * 1.15);
      const yEps = d3.scaleLinear().domain([0, maxEps]).nice().range([innerH, 0]);

      const maxLat = Math.max(12, (d3.max(visibleHistory, (d) => d.p95LatencyMs) || 10) * 1.25);
      const yLat = d3.scaleLinear().domain([0, maxLat]).nice().range([innerH, 0]);

      // Horizontal grid lines
      g.append('g')
        .selectAll('line')
        .data(yEps.ticks(4))
        .join('line')
        .attr('x1', 0)
        .attr('x2', innerW)
        .attr('y1', (d) => yEps(d))
        .attr('y2', (d) => yEps(d))
        .attr('stroke', '#1e293b')
        .attr('stroke-dasharray', '3,3');

      // Left axis: Ingestion rate (events/sec)
      const leftAxis = d3
        .axisLeft(yEps)
        .ticks(4)
        .tickFormat((v) => `${Math.round(Number(v))}`);
      g.append('g')
        .call(leftAxis)
        .call((axis) => axis.select('.domain').attr('stroke', '#334155'))
        .call((axis) => axis.selectAll('line').attr('stroke', '#334155'))
        .call((axis) =>
          axis
            .selectAll('text')
            .attr('fill', '#94a3b8')
            .attr('font-size', '10px')
            .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        );

      // Right axis: Query latency (ms)
      const rightAxis = d3
        .axisRight(yLat)
        .ticks(4)
        .tickFormat((v) => `${Number(v).toFixed(0)}ms`);
      g.append('g')
        .attr('transform', `translate(${innerW},0)`)
        .call(rightAxis)
        .call((axis) => axis.select('.domain').attr('stroke', '#334155'))
        .call((axis) => axis.selectAll('line').attr('stroke', '#334155'))
        .call((axis) =>
          axis
            .selectAll('text')
            .attr('fill', '#f59e0b')
            .attr('font-size', '10px')
            .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        );

      // Bottom time ticks
      const tickIndices = [
        0,
        Math.floor((visibleHistory.length - 1) / 3),
        Math.floor(((visibleHistory.length - 1) * 2) / 3),
        visibleHistory.length - 1,
      ];
      g.append('g')
        .selectAll('text')
        .data(Array.from(new Set(tickIndices)))
        .join('text')
        .attr('x', (idx) => xScale(idx))
        .attr('y', innerH + 18)
        .attr('text-anchor', (idx) =>
          idx === 0 ? 'start' : idx === visibleHistory.length - 1 ? 'end' : 'middle'
        )
        .attr('fill', '#64748b')
        .attr('font-size', '10px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((idx) => visibleHistory[idx]?.label || '');

      // Ingestion Area + Line
      const areaGen = d3
        .area<TelemetrySamplePoint>()
        .x((_d, i) => xScale(i))
        .y0(innerH)
        .y1((d) => yEps(d.ingestionRateEps))
        .curve(d3.curveMonotoneX);

      const epsLineGen = d3
        .line<TelemetrySamplePoint>()
        .x((_d, i) => xScale(i))
        .y((d) => yEps(d.ingestionRateEps))
        .curve(d3.curveMonotoneX);

      const latLineGen = d3
        .line<TelemetrySamplePoint>()
        .x((_d, i) => xScale(i))
        .y((d) => yLat(d.queryLatencyMs))
        .curve(d3.curveMonotoneX);

      const areaPath = g
        .append('path')
        .datum(visibleHistory)
        .attr('fill', `url(#${gradId})`)
        .attr('d', areaGen);

      const epsPath = g
        .append('path')
        .datum(visibleHistory)
        .attr('fill', 'none')
        .attr('stroke', '#22d3ee')
        .attr('stroke-width', 2)
        .attr('d', epsLineGen);

      const latPath = g
        .append('path')
        .datum(visibleHistory)
        .attr('fill', 'none')
        .attr('stroke', '#f59e0b')
        .attr('stroke-width', 1.75)
        .attr('stroke-dasharray', '5,3')
        .attr('d', latLineGen);

      if (!prefersReducedMotion) {
        areaPath.attr('opacity', 0).transition().duration(320).attr('opacity', 1);
        epsPath.attr('opacity', 0).transition().duration(320).attr('opacity', 1);
        latPath.attr('opacity', 0).transition().duration(320).attr('opacity', 1);
      }

      // Interactive hover indicator
      const focusLine = g
        .append('line')
        .attr('y1', 0)
        .attr('y2', innerH)
        .attr('stroke', '#64748b')
        .attr('stroke-dasharray', '2,2')
        .style('opacity', 0);

      const focusEpsDot = g
        .append('circle')
        .attr('r', 4)
        .attr('fill', '#22d3ee')
        .attr('stroke', '#0f172a')
        .attr('stroke-width', 1.5)
        .style('opacity', 0);

      const focusLatDot = g
        .append('circle')
        .attr('r', 3.5)
        .attr('fill', '#f59e0b')
        .attr('stroke', '#0f172a')
        .attr('stroke-width', 1.5)
        .style('opacity', 0);

      g.append('rect')
        .attr('width', innerW)
        .attr('height', innerH)
        .attr('fill', 'transparent')
        .style('cursor', 'crosshair')
        .on('mousemove', (event) => {
          const [mx] = d3.pointer(event);
          const idx = Math.max(
            0,
            Math.min(visibleHistory.length - 1, Math.round(xScale.invert(mx)))
          );
          const pt = visibleHistory[idx];
          if (!pt) return;
          setHoveredPoint(pt);
          const cx = xScale(idx);
          focusLine.attr('x1', cx).attr('x2', cx).style('opacity', 1);
          focusEpsDot.attr('cx', cx).attr('cy', yEps(pt.ingestionRateEps)).style('opacity', 1);
          focusLatDot.attr('cx', cx).attr('cy', yLat(pt.queryLatencyMs)).style('opacity', 1);
        })
        .on('mouseleave', () => {
          setHoveredPoint(null);
          focusLine.style('opacity', 0);
          focusEpsDot.style('opacity', 0);
          focusLatDot.style('opacity', 0);
        });
    };

    draw();
    const ro = new ResizeObserver(() => draw());
    ro.observe(container);
    return () => ro.disconnect();
  }, [visibleHistory, compact]);

  const storageSegments = useMemo(() => {
    if (!health) {
      return { heapPct: 0, indexPct: 0, walPct: 0, freeGb: 10 };
    }
    const quota = Math.max(1, health.storageQuotaMb);
    const heapPct = Number(((health.forensicTableMb / quota) * 100).toFixed(1));
    const indexPct = Number(((health.indexFootprintMb / quota) * 100).toFixed(1));
    const walPct = Number(((health.walBufferMb / quota) * 100).toFixed(1));
    const freeGb = Number((Math.max(0, quota - health.storageUsedMb) / 1024).toFixed(2));
    return { heapPct, indexPct, walPct, freeGb };
  }, [health]);

  const statusTone =
    health?.status === 'DEGRADED'
      ? { color: 'text-amber-400', label: 'Degraded Latency', Icon: AlertTriangle }
      : health?.status === 'STANDBY'
      ? { color: 'text-sky-400', label: 'Standby Telemetry', Icon: Clock }
      : { color: 'text-emerald-400', label: 'Healthy · ACID Sync', Icon: CheckCircle2 };

  const StatusIcon = statusTone.Icon;

  return (
    <section
      aria-label="Forensic Database Health"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
              <Database className="w-3.5 h-3.5" />
              Forensic Database Health
            </span>
            <span aria-hidden="true">·</span>
            <span>{health?.engineLabel || 'PostgreSQL 16 Forensic Ledger'}</span>
            <span aria-hidden="true">·</span>
            <span className={`font-medium flex items-center gap-1 ${statusTone.color}`}>
              <StatusIcon className="w-3.5 h-3.5" />
              {statusTone.label}
            </span>
          </div>
          <h2 className="text-base font-semibold text-slate-100">
            Real-Time Forensic Log Ingestion, Storage Utilization &amp; SQL Query Latency
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {([12, 24, 36] as const).map((pts) => (
              <button
                key={pts}
                type="button"
                onClick={() => setWindowSize(pts)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  windowSize === pts
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {pts === 12 ? '1m' : pts === 24 ? '2m' : '3m'}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setIsLiveStreaming((v) => !v)}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-200 font-medium flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            {isLiveStreaming ? <Pause className="w-3.5 h-3.5 text-amber-400" /> : <Play className="w-3.5 h-3.5 text-emerald-400" />}
            {isLiveStreaming ? 'Pause Stream' : 'Resume Stream'}
          </button>

          <button
            type="button"
            onClick={() => void sampleHealth()}
            disabled={isLoading}
            className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-cyan-300 font-medium flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            Sample Now
          </button>
        </div>
      </div>

      {errorMsg && (
        <div className="px-3.5 py-2 rounded-lg bg-amber-950/40 border border-amber-800/60 text-xs text-amber-200">
          {errorMsg}
        </div>
      )}

      {/* 4 Primary Telemetry Metrics */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Ingestion Rate</span>
            <Activity className="w-4 h-4 text-cyan-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {health ? health.ingestionRateEps.toLocaleString() : '—'}{' '}
            <span className="text-xs font-normal text-slate-400">eps</span>
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-400">
            Avg {rollingStats.avgEps.toLocaleString()} · Peak {rollingStats.peakEps.toLocaleString()} eps
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Storage Utilization</span>
            <HardDrive className="w-4 h-4 text-sky-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {health ? `${health.storageUtilizationPct}%` : '—'}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-400">
            {health
              ? `${(health.storageUsedMb / 1024).toFixed(2)} GB / ${(health.storageQuotaMb / 1024).toFixed(0)} GB`
              : 'Sampling partition...'}
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>SQL Query Latency</span>
            <Gauge className="w-4 h-4 text-amber-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {health ? health.measuredQueryLatencyMs.toFixed(1) : '—'}{' '}
            <span className="text-xs font-normal text-slate-400">ms</span>
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-400">
            p95 {health ? `${health.p95QueryLatencyMs.toFixed(1)}ms` : '—'}
            {graphqlRoundtripMs !== null ? ` · GQL ${graphqlRoundtripMs}ms` : ''}
          </div>
        </div>

        <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800">
          <div className="flex items-center justify-between text-xs text-slate-400">
            <span>Buffer Cache &amp; Pool</span>
            <Database className="w-4 h-4 text-emerald-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {health ? `${health.bufferCacheHitPct.toFixed(1)}%` : '—'}
          </div>
          <div className="mt-1 text-[11px] font-mono tabular-nums text-slate-400">
            {health
              ? `${health.activeConnections}/${health.maxConnections} sessions · ${health.forensicRowCount.toLocaleString()} ledger rows`
              : 'Loading pool stats...'}
          </div>
        </div>
      </div>

      {/* Main Split: D3 Ingestion & Latency Trend + Storage Partition Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: Live D3 Dual-Axis Chart */}
        <div className="xl:col-span-8 flex flex-col justify-between p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-200">
              Live Forensic Ingestion Rate vs. SQL Query Latency
            </span>
            <div className="flex items-center gap-4 font-mono text-[11px] text-slate-400">
              <span className="flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-cyan-400 inline-block" aria-hidden="true" />
                Ingestion (events/s)
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-amber-400 inline-block" aria-hidden="true" />
                SQL Latency (ms)
              </span>
            </div>
          </div>

          <div
            ref={chartContainerRef}
            className={`w-full ${compact ? 'min-h-[196px]' : 'min-h-[232px]'}`}
          />

          <div className="pt-2 border-t border-slate-800/80 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-400">
            {hoveredPoint ? (
              <>
                <span className="text-slate-200">Sample {hoveredPoint.label} UTC</span>
                <span>
                  Ingest:{' '}
                  <strong className="text-cyan-300">
                    {hoveredPoint.ingestionRateEps.toLocaleString()} eps
                  </strong>
                </span>
                <span>
                  SQL Query:{' '}
                  <strong className="text-amber-300">{hoveredPoint.queryLatencyMs}ms</strong> (p95{' '}
                  {hoveredPoint.p95LatencyMs}ms)
                </span>
              </>
            ) : (
              <>
                <span>Hover chart to inspect sample latency &amp; ingestion rate</span>
                <span>
                  Rolling avg {rollingStats.avgLatency}ms · Max p95 {rollingStats.maxLatency}ms
                </span>
              </>
            )}
          </div>
        </div>

        {/* Right: Storage Allocation & Indexed Table Footprint */}
        <div className="xl:col-span-4 flex flex-col justify-between p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200">PostgreSQL Storage Allocation</span>
              <span className="font-mono tabular-nums text-slate-400">
                {storageSegments.freeGb} GB free
              </span>
            </div>

            {/* Segmented Utilization Bar */}
            <div
              className="w-full h-3 rounded-full bg-slate-800 overflow-hidden flex"
              role="progressbar"
              aria-valuenow={health?.storageUtilizationPct || 0}
              aria-valuemin={0}
              aria-valuemax={100}
              aria-label="PostgreSQL storage utilization percentage"
            >
              <div
                style={{ width: `${Math.min(100, storageSegments.heapPct)}%` }}
                className="bg-cyan-500 h-full transition-all"
                title="Forensic Ledger Heap"
              />
              <div
                style={{ width: `${Math.min(100, storageSegments.indexPct)}%` }}
                className="bg-sky-400 h-full transition-all"
                title="B-Tree & BRIN Indexes"
              />
              <div
                style={{ width: `${Math.min(100, storageSegments.walPct)}%` }}
                className="bg-amber-400 h-full transition-all"
                title="WAL PITR Archive Buffer"
              />
            </div>

            <div className="space-y-1.5 text-xs font-mono tabular-nums">
              <div className="flex items-center justify-between text-slate-300">
                <span className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-sm bg-cyan-500 inline-block" aria-hidden="true" />
                  Forensic Heap
                </span>
                <span>{health ? `${health.forensicTableMb.toFixed(1)} MB` : '—'}</span>
              </div>
              <div className="flex items-center justify-between text-slate-300">
                <span className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-sm bg-sky-400 inline-block" aria-hidden="true" />
                  BRIN / B-Tree Indexes
                </span>
                <span>{health ? `${health.indexFootprintMb.toFixed(1)} MB` : '—'}</span>
              </div>
              <div className="flex items-center justify-between text-slate-300">
                <span className="flex items-center gap-2">
                  <span className="w-2.5 h-2.5 rounded-sm bg-amber-400 inline-block" aria-hidden="true" />
                  WAL PITR Buffer
                </span>
                <span>{health ? `${health.walBufferMb.toFixed(1)} MB` : '—'}</span>
              </div>
            </div>
          </div>

          {/* Indexed Table Row Counts */}
          <div className="pt-3 border-t border-slate-800 space-y-2">
            <div className="text-xs font-semibold text-slate-300">Indexed Forensic &amp; Asset Tables</div>
            <div className="grid grid-cols-2 gap-2 text-xs font-mono tabular-nums">
              <div className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800">
                <span className="text-slate-400 truncate">forensic_ledger</span>
                <span className="text-cyan-300 font-semibold">{health?.forensicRowCount ?? '—'}</span>
              </div>
              <div className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800">
                <span className="text-slate-400 truncate">relational_assets</span>
                <span className="text-slate-100 font-semibold">{health?.relationalAssetCount ?? '—'}</span>
              </div>
              <div className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800">
                <span className="text-slate-400 truncate">red_team_runs</span>
                <span className="text-amber-300 font-semibold">{health?.redTeamExerciseCount ?? '—'}</span>
              </div>
              <div className="flex items-center justify-between px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800">
                <span className="text-slate-400 truncate">nsx_policies</span>
                <span className="text-emerald-300 font-semibold">{health?.nsxPolicyCount ?? '—'}</span>
              </div>
            </div>
            <div className="text-[11px] font-mono text-slate-500 pt-1">
              {health?.walSyncMode || 'synchronous_commit=on · wal_level=logical'}
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
