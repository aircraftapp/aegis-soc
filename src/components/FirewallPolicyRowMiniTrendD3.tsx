import React, { useMemo, useState } from 'react';
import * as d3 from 'd3';
import type { TrendWindow } from './FirewallRuleHitTrendD3';

export interface FirewallPolicyRowMiniTrendD3Props {
  seedKey: string;
  totalHits24h: number;
  ruleId: string;
  windowMode?: TrendWindow;
  showThresholdLine?: boolean;
  isSelected?: boolean;
  onFocusTrend?: () => void;
}

interface SparkPoint {
  index: number;
  label: string;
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
  const hasSecondarySpike = true;

  const raw: { hour: number; hits: number; baseline: number }[] = [];
  for (let h = 0; h < 24; h += 1) {
    const wave = 0.72 + 0.34 * Math.sin(((h - 5) / 24) * Math.PI * 2);
    const jitter = 0.88 + (((seed + h * 97) % 25) / 100);
    const baseline = Math.max(15, Math.round(basePerHour * wave));
    let hits = Math.round(baseline * jitter);

    if (h === spikeHourA) {
      hits = Math.round(baseline * (2.55 + (seed % 6) * 0.14));
    } else if (hasSecondarySpike && h === spikeHourB) {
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
    const threshold = Math.round(p.baseline + stdDev * 1.35);
    const zScore = Number(((p.hits - mean) / stdDev).toFixed(1));
    const isAnomaly = p.hits > threshold && zScore >= 1.4;
    return {
      index: idx,
      label: `${String(p.hour).padStart(2, '0')}:00`,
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
    const minsAgo = (11 - p.slot) * 5;
    const threshold = Math.round(p.baseline + stdDev * 1.3);
    const zScore = Number(((p.hits - mean) / stdDev).toFixed(1));
    const isAnomaly = p.hits > threshold && zScore >= 1.3;
    return {
      index: idx,
      label: minsAgo === 0 ? 'Now' : `-${minsAgo}m`,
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
  return String(val);
}

const WIDTH = 116;
const HEIGHT = 30;
const PAD_X = 3;
const PAD_Y = 4;

export const FirewallPolicyRowMiniTrendD3: React.FC<FirewallPolicyRowMiniTrendD3Props> = ({
  seedKey,
  totalHits24h,
  ruleId,
  windowMode = '24h',
  showThresholdLine = true,
  isSelected = false,
  onFocusTrend,
}) => {
  const [hoveredIdx, setHoveredIdx] = useState<number | null>(null);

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

  const safeHoveredIdx =
    hoveredIdx !== null && hoveredIdx >= 0 && hoveredIdx < series.length ? hoveredIdx : null;
  const activePoint = safeHoveredIdx !== null ? series[safeHoveredIdx] : peakPoint;

  const handleMouseMove = (e: React.MouseEvent<SVGSVGElement>) => {
    const rect = e.currentTarget.getBoundingClientRect();
    const relX = e.clientX - rect.left;
    const rawIdx = Math.round(((relX - PAD_X) / Math.max(1, WIDTH - PAD_X * 2)) * maxIdx);
    const clamped = Math.max(0, Math.min(maxIdx, rawIdx));
    setHoveredIdx(clamped);
  };

  return (
    <div
      data-testid={`fw-policy-row-mini-trend-${ruleId}`}
      data-window={windowMode}
      data-threshold-visible={String(showThresholdLine)}
      onClick={(e) => {
        if (onFocusTrend) {
          e.stopPropagation();
          onFocusTrend();
        }
      }}
      title={
        onFocusTrend
          ? `${windowMode} D3.js hit trend for ${ruleId} · Peak ${formatShortHits(peakPoint.hits)}${unitSuffix} at ${peakPoint.label} · Click to inspect in full chart`
          : `${windowMode} D3.js hit trend for ${ruleId}`
      }
      className={`inline-flex flex-col items-end rounded-md px-2 py-1 border transition-colors ${
        onFocusTrend ? 'cursor-pointer' : ''
      } ${
        isSelected
          ? 'bg-cyan-950/60 border-cyan-400/75'
          : 'bg-slate-950/85 border-slate-800/90 hover:border-cyan-500/60'
      }`}
    >
      <svg
        width={WIDTH}
        height={HEIGHT}
        viewBox={`0 0 ${WIDTH} ${HEIGHT}`}
        onMouseMove={handleMouseMove}
        onMouseLeave={() => setHoveredIdx(null)}
        className="overflow-visible select-none"
        role="img"
        aria-label={`${windowMode} D3 hit count mini-trend chart for ${ruleId} with ${anomalyPoints.length} volumetric anomalies`}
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

        {safeHoveredIdx !== null && activePoint && (
          <g pointerEvents="none">
            <line
              x1={xScale(activePoint.index)}
              x2={xScale(activePoint.index)}
              y1={PAD_Y}
              y2={HEIGHT - PAD_Y}
              stroke="rgba(103, 232, 249, 0.75)"
              strokeWidth={1}
              strokeDasharray="2 1.5"
            />
            <circle
              cx={xScale(activePoint.index)}
              cy={yScale(activePoint.hits)}
              r={2.8}
              fill={showThresholdLine && activePoint.isAnomaly ? '#f43f5e' : '#22d3ee'}
              stroke="#ffffff"
              strokeWidth={0.9}
            />
          </g>
        )}
      </svg>

      <div className="flex items-center justify-between gap-2 w-full mt-0.5 text-[9.5px] font-mono tabular-nums">
        <span className="text-slate-400">
          {safeHoveredIdx !== null
            ? activePoint.label
            : showThresholdLine
              ? `${windowMode} · ${anomalyPoints.length} spike${anomalyPoints.length === 1 ? '' : 's'}`
              : `${windowMode} · ref off`}
        </span>
        <span
          className={
            showThresholdLine && activePoint.isAnomaly
              ? 'text-rose-300 font-bold'
              : 'text-cyan-300 font-semibold'
          }
        >
          {formatShortHits(activePoint.hits)}
          {unitSuffix}
          {showThresholdLine && activePoint.isAnomaly ? ` +${activePoint.zScore}σ` : ''}
        </span>
      </div>
    </div>
  );
};
