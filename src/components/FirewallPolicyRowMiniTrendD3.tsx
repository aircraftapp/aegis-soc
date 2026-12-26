import React, { useMemo, useState } from 'react';
import * as d3 from 'd3';
import type { TrendWindow } from './FirewallRuleHitTrendD3';

export interface FirewallPolicyRowMiniTrendD3Props {
  seedKey: string;
  totalHits24h: number;
  ruleId: string;
  windowMode?: TrendWindow;
  showThresholdLine?: boolean;
  syncedSlotIndex?: number | null;
  onSyncSlotChange?: (slotIndex: number | null) => void;
  isSelected?: boolean;
  onFocusTrend?: () => void;
}

interface SparkPoint {
  index: number;
  label: string;
  exactTimestampUtc: string;
  hits: number;
  threshold: number;
  zScore: number;
  isAnomaly: boolean;
}

function hashStr(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

function build24hMiniSeries(seedKey: string, totalHits24h: number): SparkPoint[] {
  const seed = hashStr(seedKey || 'fw-rule');
  const basePerHour = Math.max(40, Math.round(totalHits24h / 24));
  const spikeHourA = 6 + (seed % 6);
  const spikeHourB = 18 + ((seed >> 3) % 5);
  const now = new Date();

  const raw: { hour: number; hits: number; baseline: number }[] = [];
  for (let h = 0; h < 24; h += 1) {
    const wave = 0.72 + 0.34 * Math.sin(((h - 5) / 24) * Math.PI * 2);
    const jitter = 0.88 + (((seed + h * 97) % 25) / 100);
    const baseline = Math.max(15, Math.round(basePerHour * wave));
    let hits = Math.round(baseline * jitter);

    if (h === spikeHourA) {
      hits = Math.round(baseline * (2.55 + (seed % 6) * 0.14));
    } else if (h === spikeHourB) {
      hits = Math.round(baseline * (2.2 + ((seed >> 2) % 4) * 0.14));
    } else if (h === spikeHourA - 1 || h === spikeHourA + 1) {
      hits = Math.round(hits * 1.24);
    }

    raw.push({ hour: h, hits, baseline });
  }

  const mean = raw.reduce((s, p) => s + p.hits, 0) / 24;
  const variance = raw.reduce((s, p) => s + (p.hits - mean) ** 2, 0) / 24;
  const stdDev = Math.max(10, Math.sqrt(variance));

  return raw.map((p, idx) => {
    const dt = new Date(now.getTime() - (23 - p.hour) * 3600 * 1000);
    const mm = String(dt.getUTCMonth() + 1).padStart(2, '0');
    const dd = String(dt.getUTCDate()).padStart(2, '0');
    const hh = String(dt.getUTCHours()).padStart(2, '0');
    const min = p.hour === 23 ? String(dt.getUTCMinutes()).padStart(2, '0') : '00';
    const label = p.hour === 23 ? 'Now' : `${hh}:00`;
    const exactTimestampUtc = `${mm}/${dd} ${hh}:${min} UTC`;
    const threshold = Math.round(p.baseline + stdDev * 1.35);
    const zScore = Number(((p.hits - mean) / stdDev).toFixed(1));
    const isAnomaly = p.hits > threshold && zScore >= 1.4;
    return {
      index: idx,
      label,
      exactTimestampUtc,
      hits: p.hits,
      threshold,
      zScore,
      isAnomaly,
    };
  });
}

function build1hMiniSeries(seedKey: string, totalHits24h: number): SparkPoint[] {
  const seed = hashStr(`${seedKey || 'fw-rule'}:1h`);
  const basePer5Min = Math.max(12, Math.round(totalHits24h / (24 * 12)));
  const spikeBucketA = 3 + (seed % 3);
  const spikeBucketB = 8 + ((seed >> 2) % 3);
  const now = new Date();

  const raw: { slot: number; hits: number; baseline: number }[] = [];
  for (let i = 0; i < 12; i += 1) {
    const wave = 0.8 + 0.24 * Math.sin(((i - 2) / 12) * Math.PI * 2);
    const jitter = 0.9 + (((seed + i * 73) % 21) / 100);
    const baseline = Math.max(8, Math.round(basePer5Min * wave));
    let hits = Math.round(baseline * jitter);

    if (i === spikeBucketA) {
      hits = Math.round(baseline * (2.35 + (seed % 4) * 0.15));
    } else if (i === spikeBucketB) {
      hits = Math.round(baseline * (2.65 + ((seed >> 2) % 4) * 0.14));
    }

    raw.push({ slot: i, hits, baseline });
  }

  const mean = raw.reduce((s, p) => s + p.hits, 0) / 12;
  const variance = raw.reduce((s, p) => s + (p.hits - mean) ** 2, 0) / 12;
  const stdDev = Math.max(4, Math.sqrt(variance));

  return raw.map((p, idx) => {
    const dt = new Date(now.getTime() - (11 - p.slot) * 5 * 60 * 1000);
    const mm = String(dt.getUTCMonth() + 1).padStart(2, '0');
    const dd = String(dt.getUTCDate()).padStart(2, '0');
    const hh = String(dt.getUTCHours()).padStart(2, '0');
    const min = String(dt.getUTCMinutes()).padStart(2, '0');
    const label = p.slot === 11 ? 'Now' : `${hh}:${min}`;
    const exactTimestampUtc = `${mm}/${dd} ${hh}:${min} UTC`;
    const threshold = Math.round(p.baseline + stdDev * 1.3);
    const zScore = Number(((p.hits - mean) / stdDev).toFixed(1));
    const isAnomaly = p.hits > threshold && zScore >= 1.3;
    return {
      index: idx,
      label,
      exactTimestampUtc,
      hits: p.hits,
      threshold,
      zScore,
      isAnomaly,
    };
  });
}

function formatShortHits(val: number): string {
  if (val >= 1_000_000) return `${(val / 1_000_000).toFixed(1)}M`;
  if (val >= 1_000) return `${(val / 1_000).toFixed(1)}k`;
  return val.toLocaleString();
}

const WIDTH = 140;
const HEIGHT = 34;
const PAD_X = 4;
const PAD_Y = 4;

export const FirewallPolicyRowMiniTrendD3: React.FC<FirewallPolicyRowMiniTrendD3Props> = ({
  seedKey,
  totalHits24h,
  ruleId,
  windowMode = '24h',
  showThresholdLine = true,
  syncedSlotIndex = null,
  onSyncSlotChange,
  isSelected = false,
  onFocusTrend,
}) => {
  const [localHoveredIdx, setLocalHoveredIdx] = useState<number | null>(null);

  const series = useMemo(() => {
    if (windowMode === '1h') {
      return build1hMiniSeries(seedKey, totalHits24h);
    }
    const full24h = build24hMiniSeries(seedKey, totalHits24h);
    const sliced =
      windowMode === '6h'
        ? full24h.slice(-6)
        : windowMode === '12h'
          ? full24h.slice(-12)
          : full24h;
    return sliced.map((pt, idx) => ({ ...pt, index: idx }));
  }, [seedKey, totalHits24h, windowMode]);

  const anomalyPoints = useMemo(() => series.filter((p) => p.isAnomaly), [series]);
  const peakPoint = useMemo(
    () => series.reduce((best, cur) => (cur.hits > best.hits ? cur : best), series[0]),
    [series]
  );

  const maxIdx = Math.max(1, series.length - 1);
  const unitSuffix = windowMode === '1h' ? '/5m' : '/h';
  const rateUnit = windowMode === '1h' ? 'hits/5m' : 'hits/h';

  const { linePath, areaPath, thresholdPath, xScale, yScale } = useMemo(() => {
    const x = d3
      .scaleLinear()
      .domain([0, maxIdx])
      .range([PAD_X, WIDTH - PAD_X]);

    const maxVal = Math.max(
      windowMode === '1h' ? 20 : 100,
      d3.max(series, (d) => Math.max(d.hits, showThresholdLine ? d.threshold : 0)) ?? 100
    );
    const y = d3
      .scaleLinear()
      .domain([0, maxVal * 1.12])
      .range([HEIGHT - PAD_Y, PAD_Y]);

    const lineGen = d3
      .line<SparkPoint>()
      .x((d) => x(d.index))
      .y((d) => y(d.hits))
      .curve(d3.curveMonotoneX);

    const areaGen = d3
      .area<SparkPoint>()
      .x((d) => x(d.index))
      .y0(HEIGHT - PAD_Y)
      .y1((d) => y(d.hits))
      .curve(d3.curveMonotoneX);

    const thresholdGen = d3
      .line<SparkPoint>()
      .x((d) => x(d.index))
      .y((d) => y(d.threshold))
      .curve(d3.curveMonotoneX);

    return {
      linePath: lineGen(series) ?? '',
      areaPath: areaGen(series) ?? '',
      thresholdPath: thresholdGen(series) ?? '',
      xScale: x,
      yScale: y,
    };
  }, [series, maxIdx, showThresholdLine, windowMode]);

  const gradId = useMemo(
    () => `fw-mini-spark-${hashStr(`${seedKey}:${ruleId}:${windowMode}`)}`,
    [seedKey, ruleId, windowMode]
  );

  const effectiveActiveIdx = useMemo(() => {
    const candidate = localHoveredIdx !== null ? localHoveredIdx : syncedSlotIndex;
    if (candidate === null || candidate === undefined) return null;
    if (candidate < 0 || candidate >= series.length) return null;
    return candidate;
  }, [localHoveredIdx, syncedSlotIndex, series.length]);

  const isCrosshairActive = effectiveActiveIdx !== null;
  const isDirectHover = localHoveredIdx !== null && effectiveActiveIdx !== null;
  const isExternalSync = localHoveredIdx === null && effectiveActiveIdx !== null;
  const activePoint = isCrosshairActive ? series[effectiveActiveIdx] : peakPoint;
  const deltaFromThreshold = activePoint.hits - activePoint.threshold;

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = e.clientX - rect.left;
    const rawIdx = Math.round(((relX - PAD_X) / Math.max(1, WIDTH - PAD_X * 2)) * maxIdx);
    const clamped = Math.max(0, Math.min(maxIdx, rawIdx));
    setLocalHoveredIdx(clamped);
    onSyncSlotChange?.(clamped);
  };

  const handleMouseLeave = () => {
    setLocalHoveredIdx(null);
    onSyncSlotChange?.(null);
  };

  const crosshairColor =
    showThresholdLine && activePoint.isAnomaly ? '#fb7185' : '#67e8f9';

  return (
    <div
      data-testid={`fw-policy-row-mini-trend-${ruleId}`}
      data-window={windowMode}
      data-threshold-visible={String(showThresholdLine)}
      data-crosshair-synced={String(isCrosshairActive)}
      onClick={(e) => {
        if (onFocusTrend) {
          e.stopPropagation();
          onFocusTrend();
        }
      }}
      title={
        onFocusTrend
          ? `${windowMode} D3.js mini-trend for ${ruleId} · ${activePoint.exactTimestampUtc}: ${activePoint.hits.toLocaleString()} ${rateUnit} · Click to inspect in full chart`
          : `${windowMode} D3.js mini-trend for ${ruleId}`
      }
      className={`relative inline-flex flex-col items-end rounded-md px-2 py-1 border transition-colors ${
        onFocusTrend ? 'cursor-pointer' : ''
      } ${
        isCrosshairActive
          ? showThresholdLine && activePoint.isAnomaly
            ? 'bg-rose-950/45 border-rose-400/80 shadow-[0_0_10px_rgba(244,63,94,0.22)]'
            : 'bg-cyan-950/55 border-cyan-400/80 shadow-[0_0_10px_rgba(34,211,238,0.2)]'
          : isSelected
            ? 'bg-cyan-950/60 border-cyan-400/75'
            : 'bg-slate-950/85 border-slate-800/90 hover:border-cyan-500/60'
      }`}
    >
      {/* Floating Exact Coordinate Readout Popover on Direct Hover */}
      {isDirectHover && activePoint && (
        <div
          data-testid={`fw-policy-row-hover-tooltip-${ruleId}`}
          className={`pointer-events-none absolute bottom-full right-0 mb-1.5 z-30 min-w-[186px] rounded-lg border px-2.5 py-1.5 font-mono text-[10px] shadow-xl backdrop-blur-md ${
            showThresholdLine && activePoint.isAnomaly
              ? 'bg-[#1b050d]/95 border-rose-400 text-rose-100 shadow-[0_8px_22px_rgba(244,63,94,0.38)]'
              : 'bg-[#060f1f]/95 border-cyan-400/85 text-cyan-100 shadow-[0_8px_22px_rgba(6,182,212,0.28)]'
          }`}
        >
          <div className="flex items-center justify-between gap-2 pb-1 mb-1 border-b border-slate-700/80">
            <span className="font-extrabold uppercase tracking-wide text-[9px] text-cyan-300">
              XY · {ruleId}
            </span>
            <span className="font-bold text-white tabular-nums">
              {activePoint.exactTimestampUtc}
            </span>
          </div>
          <div className="flex items-center justify-between gap-2 tabular-nums">
            <span className="text-slate-400">Exact Hits</span>
            <span
              className={`font-extrabold ${
                showThresholdLine && activePoint.isAnomaly ? 'text-rose-200' : 'text-cyan-200'
              }`}
            >
              {activePoint.hits.toLocaleString()} {rateUnit}
            </span>
          </div>
          {showThresholdLine && (
            <div className="flex items-center justify-between gap-2 tabular-nums mt-0.5 text-[9.5px]">
              <span className="text-slate-400">Δ Limit ({activePoint.threshold.toLocaleString()})</span>
              <span
                className={`font-bold ${
                  deltaFromThreshold > 0 ? 'text-rose-300' : 'text-emerald-300'
                }`}
              >
                {deltaFromThreshold > 0 ? '+' : ''}
                {deltaFromThreshold.toLocaleString()} ({activePoint.zScore >= 0 ? '+' : ''}
                {activePoint.zScore}σ)
              </span>
            </div>
          )}
        </div>
      )}

      <svg
        width={WIDTH}
        height={HEIGHT}
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        onMouseMove={handleMouseMove}
        onMouseLeave={handleMouseLeave}
        className="overflow-visible select-none cursor-crosshair"
        role="img"
        aria-label={`${windowMode} D3 hit count mini-trend chart for ${ruleId} with interactive crosshairs and exact hit count coordinate readout`}
      >
        <defs>
          <linearGradient id={gradId} x1="0%" y1="0%" x2="0%" y2="100%">
            <stop
              offset="0%"
              stopColor={showThresholdLine && anomalyPoints.length > 0 ? '#fb7185' : '#38bdf8'}
              stopOpacity="0.38"
            />
            <stop offset="100%" stopColor="#0f172a" stopOpacity="0.02" />
          </linearGradient>
        </defs>

        <path d={areaPath} fill={`url(#${gradId})`} />
        {showThresholdLine && (
          <path
            data-testid={`fw-policy-row-threshold-line-${ruleId}`}
            d={thresholdPath}
            fill="none"
            stroke="rgba(251, 113, 133, 0.65)"
            strokeWidth={0.95}
            strokeDasharray="2 2"
          />
        )}
        <path
          d={linePath}
          fill="none"
          stroke="#67e8f9"
          strokeWidth={1.45}
          strokeLinecap="round"
        />

        {showThresholdLine &&
          anomalyPoints.map((pt) => (
            <g key={pt.index}>
              <circle
                cx={xScale(pt.index)}
                cy={yScale(pt.hits)}
                r={4.2}
                fill="rgba(244, 63, 94, 0.25)"
              />
              <circle
                cx={xScale(pt.index)}
                cy={yScale(pt.hits)}
                r={2.1}
                fill="#fb7185"
                stroke="#fff1f2"
                strokeWidth={0.6}
              />
            </g>
          ))}

        {/* Interactive Synchronized Dual-Axis D3 Crosshair (X-timestamp + Y-hits hairlines + axis ticks + reticle) */}
        {isCrosshairActive && activePoint && (
          <g
            data-testid={`fw-policy-row-crosshair-${ruleId}`}
            pointerEvents="none"
          >
            <line
              x1={xScale(activePoint.index)}
              x2={xScale(activePoint.index)}
              y1={PAD_Y - 1}
              y2={HEIGHT - PAD_Y + 1}
              stroke={crosshairColor}
              strokeWidth={1}
              strokeDasharray="2 1.5"
              opacity={0.92}
            />
            <line
              x1={PAD_X}
              x2={WIDTH - PAD_X}
              y1={yScale(activePoint.hits)}
              y2={yScale(activePoint.hits)}
              stroke={crosshairColor}
              strokeWidth={0.85}
              strokeDasharray="2 1.5"
              opacity={0.72}
            />
            {/* Axis intercept ticks */}
            <circle
              cx={xScale(activePoint.index)}
              cy={HEIGHT - PAD_Y + 1}
              r={1.5}
              fill={crosshairColor}
            />
            <circle
              cx={PAD_X}
              cy={yScale(activePoint.hits)}
              r={1.5}
              fill={crosshairColor}
            />
            <circle
              cx={xScale(activePoint.index)}
              cy={yScale(activePoint.hits)}
              r={5.2}
              fill={
                showThresholdLine && activePoint.isAnomaly
                  ? 'rgba(244,63,94,0.28)'
                  : 'rgba(34,211,238,0.24)'
              }
            />
            <circle
              cx={xScale(activePoint.index)}
              cy={yScale(activePoint.hits)}
              r={2.8}
              fill={showThresholdLine && activePoint.isAnomaly ? '#f43f5e' : '#22d3ee'}
              stroke="#ffffff"
              strokeWidth={0.95}
            />
          </g>
        )}
      </svg>

      {/* Interactive Exact Hit Count Coordinate Readout Strip */}
      <div
        data-testid={`fw-policy-row-coord-readout-${ruleId}`}
        className="flex items-center justify-between gap-1.5 w-full mt-0.5 text-[9.5px] font-mono tabular-nums"
      >
        <span className="inline-flex items-center gap-1 text-slate-300 truncate">
          {isCrosshairActive ? (
            <>
              <span
                className={`px-1 rounded text-[8px] font-extrabold uppercase ${
                  isExternalSync
                    ? 'bg-cyan-500/25 text-cyan-200 border border-cyan-400/60'
                    : 'bg-cyan-500 text-slate-950'
                }`}
              >
                {isExternalSync ? 'SYNC' : 'XY'}
              </span>
              <span className="text-white font-semibold">{activePoint.label}</span>
            </>
          ) : (
            <span className="text-slate-400">
              {showThresholdLine
                ? `${windowMode} · ${anomalyPoints.length} spike${anomalyPoints.length === 1 ? '' : 's'}`
                : `${windowMode} · ref off`}
            </span>
          )}
        </span>
        <span
          className={
            showThresholdLine && activePoint.isAnomaly
              ? 'text-rose-300 font-bold'
              : 'text-cyan-300 font-semibold'
          }
        >
          {isCrosshairActive ? activePoint.hits.toLocaleString() : formatShortHits(activePoint.hits)}
          {unitSuffix}
          {showThresholdLine && activePoint.isAnomaly ? ` +${activePoint.zScore}σ` : ''}
        </span>
      </div>
    </div>
  );
};
