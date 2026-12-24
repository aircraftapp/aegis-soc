import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  CheckCircle2,
  Layers,
  RotateCcw,
  Shield,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { EdrSensor, FirewallNode, TelemetryEvent } from '../types/security';
import {
  ArtexControlId,
  ArtexFrameworkPrimitive,
  computeArtexFrameworkPrimitives,
} from '../utils/artexDefenseFramework';

interface ArtexSecurityFrameworkPanelD3Props {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents?: TelemetryEvent[];
  activeRpkiRejectionsCount?: number;
  unmitigatedRpkiCount?: number;
  onOpenGapAnalysisOverlay?: () => void;
  onSelectRadarPrimitive?: (primitiveId: ArtexControlId) => void;
}

type BaselineProfile = 'sovereign' | 'standard';

export const ArtexSecurityFrameworkPanelD3: React.FC<ArtexSecurityFrameworkPanelD3Props> = ({
  firewalls,
  edrSensors,
  telemetryEvents = [],
  activeRpkiRejectionsCount = 0,
  unmitigatedRpkiCount = 2,
  onOpenGapAnalysisOverlay,
  onSelectRadarPrimitive,
}) => {
  const [baselineProfile, setBaselineProfile] = useState<BaselineProfile>('sovereign');
  const [remediatedLayerIds, setRemediatedLayerIds] = useState<ArtexControlId[]>([]);
  const [selectedId, setSelectedId] = useState<ArtexControlId>('ARTEX-DC-04');
  const [hoveredId, setHoveredId] = useState<ArtexControlId | null>(null);

  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [containerWidth, setContainerWidth] = useState<number>(480);

  const primitives = useMemo<ArtexFrameworkPrimitive[]>(() => {
    return computeArtexFrameworkPrimitives({
      firewalls,
      edrSensors,
      telemetryEvents,
      activeRpkiRejectionsCount,
      unmitigatedRpkiCount,
      remediatedLayerIds,
    });
  }, [
    firewalls,
    edrSensors,
    telemetryEvents,
    activeRpkiRejectionsCount,
    unmitigatedRpkiCount,
    remediatedLayerIds,
  ]);

  const enrichedPrimitives = useMemo(() => {
    return primitives.map((p) => {
      const targetPct =
        baselineProfile === 'sovereign' ? p.sovereignTargetPct : p.standardTargetPct;
      const gapPct = Math.max(0, targetPct - p.liveAlignmentPct);
      const status: 'aligned' | 'minor_gap' | 'critical_gap' =
        gapPct === 0 ? 'aligned' : gapPct >= 10 ? 'critical_gap' : 'minor_gap';
      return {
        ...p,
        targetPct,
        gapPct,
        status,
      };
    });
  }, [primitives, baselineProfile]);

  const summary = useMemo(() => {
    const total = enrichedPrimitives.length;
    const avgAlignment = Math.round(
      enrichedPrimitives.reduce((acc, p) => acc + p.liveAlignmentPct, 0) / Math.max(1, total)
    );
    const avgTarget = Math.round(
      enrichedPrimitives.reduce((acc, p) => acc + p.targetPct, 0) / Math.max(1, total)
    );
    const gapLayers = enrichedPrimitives.filter((p) => p.gapPct > 0);
    const criticalGapLayers = enrichedPrimitives.filter((p) => p.status === 'critical_gap');
    const maxGapLayer = [...enrichedPrimitives].sort((a, b) => b.gapPct - a.gapPct)[0];

    return {
      avgAlignment,
      avgTarget,
      gapCount: gapLayers.length,
      criticalGapCount: criticalGapLayers.length,
      alignedCount: total - gapLayers.length,
      maxGapLayer,
    };
  }, [enrichedPrimitives]);

  const selectedPrimitive = useMemo(() => {
    const activeKey = hoveredId || selectedId;
    return enrichedPrimitives.find((p) => p.id === activeKey) || enrichedPrimitives[0];
  }, [enrichedPrimitives, hoveredId, selectedId]);

  useEffect(() => {
    const el = chartContainerRef.current;
    if (!el) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        const w = Math.floor(entry.contentRect.width);
        if (w > 220) {
          setContainerWidth(w);
        }
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Render D3.js Radar Chart highlighting ARTEX target vs live AegisCore fleet alignment & coverage gaps
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || enrichedPrimitives.length === 0) return;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const width = Math.max(320, containerWidth);
    const height = Math.min(410, Math.max(340, Math.round(width * 0.78)));
    const cx = width / 2;
    const cy = height / 2 + 4;
    const radius = Math.min(width / 2 - 78, height / 2 - 48);

    svg.attr('viewBox', `0 0 ${width} ${height}`).attr('width', '100%').attr('height', height);

    const defs = svg.append('defs');

    // Subtle radial gradient for live fleet polygon fill
    const fleetGrad = defs
      .append('radialGradient')
      .attr('id', 'artexFleetRadarFill')
      .attr('cx', '50%')
      .attr('cy', '50%')
      .attr('r', '55%');
    fleetGrad.append('stop').attr('offset', '0%').attr('stop-color', '#22d3ee').attr('stop-opacity', 0.12);
    fleetGrad.append('stop').attr('offset', '100%').attr('stop-color', '#10b981').attr('stop-opacity', 0.34);

    // Subtle diagonal hatch pattern for coverage gap highlight polygon
    const gapGrad = defs
      .append('radialGradient')
      .attr('id', 'artexGapRadarFill')
      .attr('cx', '50%')
      .attr('cy', '50%')
      .attr('r', '60%');
    gapGrad.append('stop').attr('offset', '0%').attr('stop-color', '#ef4444').attr('stop-opacity', 0.08);
    gapGrad.append('stop').attr('offset', '100%').attr('stop-color', '#ef4444').attr('stop-opacity', 0.24);

    const root = svg.append('g').attr('transform', `translate(${cx}, ${cy})`);

    const axisCount = enrichedPrimitives.length;
    const angleSlice = (Math.PI * 2) / axisCount;
    const rScale = d3.scaleLinear().domain([0, 100]).range([0, radius]);

    const pointFor = (idx: number, pct: number): [number, number] => {
      const angle = idx * angleSlice - Math.PI / 2;
      const r = rScale(pct);
      return [Math.cos(angle) * r, Math.sin(angle) * r];
    };

    // 1. Concentric hexagonal grid rings (20, 40, 60, 80, 100%)
    const levels = [20, 40, 60, 80, 100];
    levels.forEach((lvl) => {
      const ringPts = enrichedPrimitives.map((_, i) => pointFor(i, lvl));
      const dPath =
        ringPts.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt[0].toFixed(2)} ${pt[1].toFixed(2)}`).join(' ') +
        ' Z';

      root
        .append('path')
        .attr('d', dPath)
        .attr('fill', lvl === 100 ? 'rgba(15, 23, 42, 0.45)' : 'none')
        .attr('stroke', lvl === 100 ? '#334155' : '#1e293b')
        .attr('stroke-width', lvl === 100 ? 1.25 : 1);

      root
        .append('text')
        .attr('x', 5)
        .attr('y', -rScale(lvl) + 3)
        .attr('fill', '#64748b')
        .attr('font-size', '9.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(`${lvl}%`);
    });

    // 2. Radial axis spokes + axis labels
    enrichedPrimitives.forEach((item, i) => {
      const [xEnd, yEnd] = pointFor(i, 100);
      const isFocused = (hoveredId || selectedId) === item.id;

      root
        .append('line')
        .attr('x1', 0)
        .attr('y1', 0)
        .attr('x2', xEnd)
        .attr('y2', yEnd)
        .attr('stroke', isFocused ? '#38bdf8' : '#334155')
        .attr('stroke-width', isFocused ? 1.5 : 1)
        .attr('stroke-dasharray', isFocused ? 'none' : '2,3');

      const [lx, ly] = pointFor(i, 118);
      const textAnchor =
        Math.abs(lx) < 12 ? 'middle' : lx > 0 ? 'start' : 'end';

      const labelGroup = root
        .append('g')
        .attr('transform', `translate(${lx.toFixed(1)}, ${ly.toFixed(1)})`)
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedId(item.id);
          onSelectRadarPrimitive?.(item.id);
        })
        .on('mouseenter', () => setHoveredId(item.id))
        .on('mouseleave', () => setHoveredId(null));

      labelGroup
        .append('text')
        .attr('text-anchor', textAnchor)
        .attr('dy', '-0.25em')
        .attr('fill', isFocused ? '#f8fafc' : '#cbd5e1')
        .attr('font-size', '11px')
        .attr('font-weight', isFocused ? '700' : '600')
        .text(item.shortAxisLabel);

      labelGroup
        .append('text')
        .attr('text-anchor', textAnchor)
        .attr('dy', '1.05em')
        .attr(
          'fill',
          item.status === 'critical_gap'
            ? '#f87171'
            : item.status === 'minor_gap'
            ? '#fbbf24'
            : '#34d399'
        )
        .attr('font-size', '10px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(
          item.gapPct > 0
            ? `${item.liveAlignmentPct}% (-${item.gapPct}%)`
            : `${item.liveAlignmentPct}% (OK)`
        );
    });

    // 3. Target Baseline Polygon (Dashed Amber/Gold) + Coverage Gap Area Fill
    const targetPts = enrichedPrimitives.map((p, i) => pointFor(i, p.targetPct));
    const livePts = enrichedPrimitives.map((p, i) => pointFor(i, p.liveAlignmentPct));

    const toClosedPath = (pts: [number, number][]) =>
      pts.map((pt, i) => `${i === 0 ? 'M' : 'L'} ${pt[0].toFixed(2)} ${pt[1].toFixed(2)}`).join(' ') +
      ' Z';

    // Highlight gap wedges between target baseline and live fleet alignment per sector
    enrichedPrimitives.forEach((p, i) => {
      const nextIdx = (i + 1) % axisCount;
      const nextP = enrichedPrimitives[nextIdx];
      if (p.gapPct > 0 || nextP.gapPct > 0) {
        const t1 = targetPts[i];
        const t2 = targetPts[nextIdx];
        const l2 = livePts[nextIdx];
        const l1 = livePts[i];

        const wedgePath = `M ${t1[0].toFixed(2)} ${t1[1].toFixed(2)} L ${t2[0].toFixed(2)} ${t2[1].toFixed(
          2
        )} L ${l2[0].toFixed(2)} ${l2[1].toFixed(2)} L ${l1[0].toFixed(2)} ${l1[1].toFixed(2)} Z`;

        root
          .append('path')
          .attr('d', wedgePath)
          .attr('fill', 'url(#artexGapRadarFill)')
          .attr('stroke', 'none');
      }
    });

    // Target Baseline outline
    root
      .append('path')
      .attr('d', toClosedPath(targetPts))
      .attr('fill', 'none')
      .attr('stroke', '#f59e0b')
      .attr('stroke-width', 1.75)
      .attr('stroke-dasharray', '5,4');

    // 4. Live AegisCore Fleet Alignment Polygon
    root
      .append('path')
      .attr('d', toClosedPath(livePts))
      .attr('fill', 'url(#artexFleetRadarFill)')
      .attr('stroke', '#22d3ee')
      .attr('stroke-width', 2);

    // 5. Explicit Coverage Gap Bridges & Interactive Vertices
    enrichedPrimitives.forEach((item, i) => {
      const [tx, ty] = targetPts[i];
      const [lx, ly] = livePts[i];
      const isFocused = (hoveredId || selectedId) === item.id;

      // Red/Amber gap bridge line along axis spoke where live < target
      if (item.gapPct > 0) {
        root
          .append('line')
          .attr('x1', lx)
          .attr('y1', ly)
          .attr('x2', tx)
          .attr('y2', ty)
          .attr('stroke', item.status === 'critical_gap' ? '#ef4444' : '#f59e0b')
          .attr('stroke-width', isFocused ? 4 : 2.75)
          .attr('stroke-linecap', 'round');
      }

      // Target anchor dot
      root
        .append('circle')
        .attr('cx', tx)
        .attr('cy', ty)
        .attr('r', 3)
        .attr('fill', '#0f172a')
        .attr('stroke', '#f59e0b')
        .attr('stroke-width', 1.5);

      // Interactive Live Alignment Vertex
      root
        .append('circle')
        .attr('cx', lx)
        .attr('cy', ly)
        .attr('r', isFocused ? 6.5 : 4.75)
        .attr(
          'fill',
          item.status === 'critical_gap'
            ? '#ef4444'
            : item.status === 'minor_gap'
            ? '#f59e0b'
            : '#10b981'
        )
        .attr('stroke', '#0f172a')
        .attr('stroke-width', 2)
        .style('cursor', 'pointer')
        .on('click', () => {
          setSelectedId(item.id);
          onSelectRadarPrimitive?.(item.id);
        })
        .on('mouseenter', () => setHoveredId(item.id))
        .on('mouseleave', () => setHoveredId(null));
    });
  }, [enrichedPrimitives, containerWidth, selectedId, hoveredId, onSelectRadarPrimitive]);

  const handleToggleLayerRemediation = (id: ArtexControlId) => {
    setRemediatedLayerIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleAutoRemediateAll = () => {
    setRemediatedLayerIds(enrichedPrimitives.map((p) => p.id));
  };

  const handleResetPosture = () => {
    setRemediatedLayerIds([]);
  };

  return (
    <section
      aria-label="ARTEX Security Framework Integration"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-emerald-400 font-semibold">ARTEX Defensive Alignment</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">
              Fleet Alignment {summary.avgAlignment}% / Target {summary.avgTarget}%
            </span>
            <span aria-hidden="true">·</span>
            <span
              className={`font-mono tabular-nums font-semibold ${
                summary.gapCount === 0
                  ? 'text-emerald-400'
                  : summary.criticalGapCount > 0
                  ? 'text-red-400'
                  : 'text-amber-300'
              }`}
            >
              {summary.gapCount === 0
                ? 'Zero Coverage Gaps'
                : `${summary.gapCount} Coverage ${summary.gapCount === 1 ? 'Gap' : 'Gaps'} Highlighted`}
            </span>
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Shield className="w-5 h-5 text-emerald-400 shrink-0" />
            <span>ARTEX Security Framework Integration</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Real-time alignment between ARTEX defensive security primitives and live AegisCore
            fleet enforcement across perimeter firewalls, eBPF LSM sensors, Open-Source HSM (Nitrokey NetHSM / CrypTech),
            ML-KEM-768 ZTNA tunnels, and regional RPKI routing guards.
          </p>
        </div>

        {/* Interactive Profile & Remediation Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <div className="inline-flex items-center p-0.5 bg-slate-950 border border-slate-800 rounded-lg text-xs">
            <button
              type="button"
              onClick={() => setBaselineProfile('sovereign')}
              className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                baselineProfile === 'sovereign'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Sovereign Strict
            </button>
            <button
              type="button"
              onClick={() => setBaselineProfile('standard')}
              className={`px-3 py-1.5 rounded-md font-medium transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                baselineProfile === 'standard'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Enterprise Baseline
            </button>
          </div>

          {onOpenGapAnalysisOverlay && (
            <button
              type="button"
              onClick={onOpenGapAnalysisOverlay}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-cyan-500/50 text-cyan-300 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <Layers className="w-3.5 h-3.5 shrink-0" />
              <span>Node Gap-Analysis Overlay</span>
            </button>
          )}

          {summary.gapCount > 0 ? (
            <button
              type="button"
              onClick={handleAutoRemediateAll}
              className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-white text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>Remediate Gaps</span>
            </button>
          ) : (
            <button
              type="button"
              onClick={handleResetPosture}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer whitespace-nowrap shrink-0"
            >
              <RotateCcw className="w-3.5 h-3.5 shrink-0" />
              <span>Reset Live Posture</span>
            </button>
          )}
        </div>
      </div>

      {/* Main 2-Column Split: D3 Radar Chart (Left) + Defense Layer Alignment & Gap Inspector (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: D3.js Radar Chart */}
        <div className="xl:col-span-6 bg-slate-950/60 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-200">
              D3.js Defense Primitive Coverage Radar
            </span>
            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-slate-400">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 bg-cyan-400 inline-block" />
                <span>AegisCore Live</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-0.5 border-t-2 border-dashed border-amber-400 inline-block" />
                <span>ARTEX Target</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-3 h-1.5 bg-red-500/60 rounded-sm inline-block" />
                <span>Coverage Gap</span>
              </span>
            </div>
          </div>

          <div ref={chartContainerRef} className="w-full flex items-center justify-center">
            <svg
              ref={svgRef}
              role="img"
              aria-label="D3 radar chart comparing ARTEX security primitive baselines against live AegisCore fleet alignment and highlighting coverage gaps"
              className="w-full overflow-visible"
            />
          </div>

          <div className="pt-3 border-t border-slate-800/80 grid grid-cols-3 gap-3 text-center font-mono">
            <div>
              <div className="text-[11px] font-sans text-slate-400">Aligned Layers</div>
              <div className="text-base font-bold text-emerald-400 tabular-nums mt-0.5">
                {summary.alignedCount}/{enrichedPrimitives.length}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-sans text-slate-400">Critical Gaps (&ge;10%)</div>
              <div
                className={`text-base font-bold tabular-nums mt-0.5 ${
                  summary.criticalGapCount > 0 ? 'text-red-400' : 'text-emerald-400'
                }`}
              >
                {summary.criticalGapCount}
              </div>
            </div>
            <div>
              <div className="text-[11px] font-sans text-slate-400">Largest Deficit</div>
              <div
                className={`text-base font-bold tabular-nums mt-0.5 ${
                  summary.maxGapLayer && summary.maxGapLayer.gapPct > 0
                    ? 'text-amber-300'
                    : 'text-emerald-400'
                }`}
              >
                {summary.maxGapLayer && summary.maxGapLayer.gapPct > 0
                  ? `-${summary.maxGapLayer.gapPct}%`
                  : '0%'}
              </div>
            </div>
          </div>
        </div>

        {/* Right: Defense Layers Alignment List + Selected Gap Inspector */}
        <div className="xl:col-span-6 flex flex-col justify-between gap-4">
          {/* Interactive 6-Primitive Alignment Table */}
          <div className="bg-slate-950/60 border border-slate-800 rounded-xl overflow-hidden">
            <div className="px-4 py-2.5 border-b border-slate-800 flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200 flex items-center gap-1.5">
                <Layers className="w-3.5 h-3.5 text-cyan-400" />
                <span>Automated Defense Layers vs. ARTEX Primitives</span>
              </span>
              <span className="text-[11px] font-mono text-slate-400">
                Click row to inspect gap
              </span>
            </div>

            <div className="divide-y divide-slate-800/70">
              {enrichedPrimitives.map((item) => {
                const isSelected = selectedPrimitive.id === item.id;
                return (
                  <button
                    key={item.id}
                    type="button"
                    onClick={() => setSelectedId(item.id)}
                    onMouseEnter={() => setHoveredId(item.id)}
                    onMouseLeave={() => setHoveredId(null)}
                    className={`w-full text-left px-4 py-2.5 flex items-center justify-between gap-3 transition-colors cursor-pointer ${
                      isSelected ? 'bg-slate-800/70' : 'hover:bg-slate-900/70'
                    }`}
                  >
                    <div className="min-w-0 flex-1">
                      <div className="flex items-center gap-2 text-xs">
                        <span className="font-mono font-semibold text-cyan-300 shrink-0">
                          {item.id}
                        </span>
                        <span className="font-semibold text-slate-100 truncate">{item.name}</span>
                      </div>
                      <div className="text-[11px] text-slate-400 truncate mt-0.5">
                        {item.defenseLayer}
                      </div>
                    </div>

                    <div className="text-right font-mono shrink-0">
                      <div className="text-xs font-bold text-slate-100 tabular-nums">
                        {item.liveAlignmentPct}%
                        <span className="text-slate-500 font-normal"> / {item.targetPct}%</span>
                      </div>
                      <div
                        className={`text-[11px] inline-flex items-center justify-end gap-1 ${
                          item.status === 'critical_gap'
                            ? 'text-red-400'
                            : item.status === 'minor_gap'
                            ? 'text-amber-300'
                            : 'text-emerald-400'
                        }`}
                      >
                        {item.gapPct === 0 ? (
                          <>
                            <CheckCircle2 className="w-3 h-3 shrink-0" />
                            <span>Aligned</span>
                          </>
                        ) : (
                          <>
                            <AlertTriangle className="w-3 h-3 shrink-0" />
                            <span className="tabular-nums">Gap -{item.gapPct}%</span>
                          </>
                        )}
                      </div>
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Selected Primitive Coverage Gap Inspector */}
          {selectedPrimitive && (
            <div className="bg-slate-950/60 border border-slate-800 rounded-xl p-4 space-y-3">
              <div className="flex flex-wrap items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-2 text-xs font-mono">
                    <span className="text-emerald-300 font-semibold">{selectedPrimitive.id}</span>
                    <span className="text-slate-500" aria-hidden="true">·</span>
                    <span className="text-slate-400">
                      {selectedPrimitive.activeTelemetryAlerts} Correlated Telemetry Events
                    </span>
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                    {selectedPrimitive.name}
                  </h3>
                </div>

                <button
                  type="button"
                  onClick={() => handleToggleLayerRemediation(selectedPrimitive.id)}
                  className={`px-3 py-1.5 rounded-md text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap border ${
                    remediatedLayerIds.includes(selectedPrimitive.id)
                      ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300 hover:bg-emerald-950'
                      : 'bg-slate-800 border-slate-700 text-cyan-300 hover:bg-slate-700'
                  }`}
                >
                  {remediatedLayerIds.includes(selectedPrimitive.id)
                    ? 'Gap Closed (Revert)'
                    : selectedPrimitive.remediationActionLabel}
                </button>
              </div>

              <div className="text-xs text-slate-300 leading-relaxed space-y-1">
                <div>
                  <span className="text-slate-400">Fleet Configuration: </span>
                  <span>{selectedPrimitive.fleetMappedSummary}</span>
                </div>
                <div>
                  <span className="text-slate-400">Coverage Analysis: </span>
                  <span
                    className={
                      selectedPrimitive.gapPct > 0 ? 'text-amber-200' : 'text-emerald-300'
                    }
                  >
                    {selectedPrimitive.gapSummary}
                  </span>
                </div>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] text-cyan-300 flex items-start gap-2">
                <Terminal className="w-3.5 h-3.5 text-slate-500 shrink-0 mt-0.5" />
                <span className="break-all">{selectedPrimitive.remediationPolicySnippet}</span>
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
