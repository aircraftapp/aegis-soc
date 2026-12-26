import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  AlertTriangle,
  BellOff,
  BellRing,
  BrainCircuit,
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronLeft,
  ChevronRight,
  ChevronUp,
  Clock,
  Copy,
  Crosshair,
  Eye,
  EyeOff,
  Flame,
  Pin,
  PinOff,
  Radio,
  Search,
  ShieldBan,
  ShieldCheck,
  SlidersHorizontal,
  X,
} from 'lucide-react';

export type ThreatSeverityCategory = 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'NOMINAL';

export interface HourlyHitTrendPoint {
  hourIndex: number; // 0 = -23h, 23 = Now
  hourLabel: string;
  exactTimestampUtc: string;
  hits: number;
  baseline: number;
  stdDev: number;
  threshold: number;
  zScore: number;
  isAnomaly: boolean;
  excessHits: number;
  severity: ThreatSeverityCategory;
  threatCategoryLabel: string;
  mlConfidencePct: number;
  mlEnsembleBreakdown: {
    isolationForest: number;
    volumetricZModel: number;
    originEntropy: number;
    falsePositiveRatePct: number;
    verdict: string;
  };
  dominantRule: string;
  topSourceIp: string;
}

interface SeverityTintTheme {
  label: string;
  svgBandFill: string;
  svgBandStroke: string;
  svgPulseFill: string;
  svgStroke: string;
  svgDotStroke: string;
  crosshairStroke: string;
  pillBg: string;
  pillStroke: string;
  pillText: string;
  tooltipSurface: string;
  badgeClass: string;
  surgeBannerClass: string;
  hitsTextClass: string;
  zScoreTextClass: string;
  jumpActiveClass: string;
  jumpIdleClass: string;
  iconTextClass: string;
}

const SEVERITY_TINT_MAP: Record<ThreatSeverityCategory, SeverityTintTheme> = {
  CRITICAL: {
    label: 'CRITICAL SPIKE',
    svgBandFill: 'rgba(244, 63, 94, 0.17)',
    svgBandStroke: 'rgba(255, 77, 109, 0.44)',
    svgPulseFill: 'rgba(255, 46, 99, 0.34)',
    svgStroke: '#ff4d6d',
    svgDotStroke: '#ff2e63',
    crosshairStroke: 'rgba(255, 77, 109, 0.94)',
    pillBg: '#3b0918',
    pillStroke: '#ff4d6d',
    pillText: '#ffe4e6',
    tooltipSurface:
      'fw-trend-tooltip-spike bg-[#1b050d]/95 border border-rose-400 shadow-[0_12px_30px_rgba(244,63,94,0.48)]',
    badgeClass:
      'bg-rose-600 text-white shadow-[0_0_10px_rgba(244,63,94,0.6)]',
    surgeBannerClass: 'bg-rose-950/95 border-rose-500/75 text-rose-100',
    hitsTextClass: 'text-rose-200',
    zScoreTextClass: 'text-rose-200',
    jumpActiveClass:
      'bg-rose-600 border-rose-300 text-white font-bold shadow-[0_0_10px_rgba(244,63,94,0.5)]',
    jumpIdleClass:
      'bg-rose-950/75 border-rose-500/75 text-rose-100 hover:border-rose-300',
    iconTextClass: 'text-rose-300',
  },
  HIGH: {
    label: 'HIGH SEVERITY',
    svgBandFill: 'rgba(249, 115, 22, 0.16)',
    svgBandStroke: 'rgba(251, 146, 60, 0.42)',
    svgPulseFill: 'rgba(249, 115, 22, 0.32)',
    svgStroke: '#fb923c',
    svgDotStroke: '#f97316',
    crosshairStroke: 'rgba(251, 146, 60, 0.92)',
    pillBg: '#381506',
    pillStroke: '#fb923c',
    pillText: '#ffedd5',
    tooltipSurface:
      'fw-trend-tooltip-spike bg-[#1c0c04]/95 border border-orange-400 shadow-[0_12px_30px_rgba(249,115,22,0.44)]',
    badgeClass:
      'bg-orange-500 text-slate-950 shadow-[0_0_10px_rgba(249,115,22,0.55)]',
    surgeBannerClass: 'bg-orange-950/90 border-orange-400/75 text-orange-100',
    hitsTextClass: 'text-orange-200',
    zScoreTextClass: 'text-orange-200',
    jumpActiveClass:
      'bg-orange-500 border-orange-200 text-slate-950 font-bold shadow-[0_0_10px_rgba(249,115,22,0.48)]',
    jumpIdleClass:
      'bg-orange-950/75 border-orange-500/75 text-orange-100 hover:border-orange-300',
    iconTextClass: 'text-orange-300',
  },
  ELEVATED: {
    label: 'ELEVATED BURST',
    svgBandFill: 'rgba(245, 158, 11, 0.15)',
    svgBandStroke: 'rgba(251, 191, 36, 0.4)',
    svgPulseFill: 'rgba(245, 158, 11, 0.3)',
    svgStroke: '#fbbf24',
    svgDotStroke: '#f59e0b',
    crosshairStroke: 'rgba(251, 191, 36, 0.9)',
    pillBg: '#332005',
    pillStroke: '#fbbf24',
    pillText: '#fef3c7',
    tooltipSurface:
      'fw-trend-tooltip-spike bg-[#1a1204]/95 border border-amber-400 shadow-[0_12px_28px_rgba(245,158,11,0.4)]',
    badgeClass:
      'bg-amber-400 text-slate-950 shadow-[0_0_10px_rgba(245,158,11,0.5)]',
    surgeBannerClass: 'bg-amber-950/90 border-amber-400/75 text-amber-100',
    hitsTextClass: 'text-amber-200',
    zScoreTextClass: 'text-amber-200',
    jumpActiveClass:
      'bg-amber-400 border-amber-200 text-slate-950 font-bold shadow-[0_0_10px_rgba(245,158,11,0.45)]',
    jumpIdleClass:
      'bg-amber-950/75 border-amber-500/75 text-amber-100 hover:border-amber-300',
    iconTextClass: 'text-amber-300',
  },
  NOMINAL: {
    label: 'WITHIN TOLERANCE',
    svgBandFill: 'rgba(56, 189, 248, 0.1)',
    svgBandStroke: 'rgba(56, 189, 248, 0.3)',
    svgPulseFill: 'rgba(56, 189, 248, 0.24)',
    svgStroke: '#38bdf8',
    svgDotStroke: '#070d19',
    crosshairStroke: 'rgba(124, 238, 255, 0.84)',
    pillBg: '#082036',
    pillStroke: '#38bdf8',
    pillText: '#e0f2fe',
    tooltipSurface:
      'fw-trend-tooltip-nominal bg-[#060f1f]/95 border border-cyan-400/80 shadow-[0_12px_28px_rgba(8,145,178,0.32)]',
    badgeClass:
      'bg-cyan-950 border border-cyan-500/70 text-cyan-200',
    surgeBannerClass: 'bg-cyan-950/80 border-cyan-500/60 text-cyan-100',
    hitsTextClass: 'text-white',
    zScoreTextClass: 'text-cyan-200',
    jumpActiveClass:
      'bg-cyan-500 border-cyan-200 text-slate-950 font-bold',
    jumpIdleClass:
      'bg-cyan-950/70 border-cyan-600/75 text-cyan-100 hover:border-cyan-400',
    iconTextClass: 'text-cyan-300',
  },
};

function classifySpikeSeverity(
  isAnomaly: boolean,
  zScore: number
): { severity: ThreatSeverityCategory; threatCategoryLabel: string } {
  if (!isAnomaly) {
    return { severity: 'NOMINAL', threatCategoryLabel: 'Baseline Diurnal Traffic' };
  }
  if (zScore >= 3.0) {
    return { severity: 'CRITICAL', threatCategoryLabel: 'DDoS / Volumetric Flood' };
  }
  if (zScore >= 2.2) {
    return { severity: 'HIGH', threatCategoryLabel: 'Brute-Force / C2 Surge' };
  }
  return { severity: 'ELEVATED', threatCategoryLabel: 'Anomalous Rate Burst' };
}

function computeMlThreatConfidence(
  isAnomaly: boolean,
  zScore: number,
  severity: ThreatSeverityCategory,
  varianceSeed: number
): {
  mlConfidencePct: number;
  mlEnsembleBreakdown: HourlyHitTrendPoint['mlEnsembleBreakdown'];
} {
  const jitter = ((varianceSeed % 17) - 8) * 0.14;
  if (!isAnomaly) {
    const baseConf = Math.min(99.1, Math.max(91.4, Number((95.8 + jitter).toFixed(1))));
    return {
      mlConfidencePct: baseConf,
      mlEnsembleBreakdown: {
        isolationForest: Number(Math.min(99.4, baseConf + 0.6).toFixed(1)),
        volumetricZModel: Number(Math.max(89.5, baseConf - 0.8).toFixed(1)),
        originEntropy: Number(Math.min(99.2, baseConf + 0.3).toFixed(1)),
        falsePositiveRatePct: Number((100 - baseConf) * 0.12 < 0.2 ? 0.2 : Number(((100 - baseConf) * 0.12).toFixed(1))),
        verdict: 'Baseline Verified · Benign',
      },
    };
  }

  const tierBase =
    severity === 'CRITICAL' ? 97.4 : severity === 'HIGH' ? 93.8 : 87.9;
  const zBoost = Math.min(2.1, Math.max(0, (zScore - 1.5) * 0.75));
  const mlConfidencePct = Number(Math.min(99.6, Math.max(84.2, tierBase + zBoost + jitter)).toFixed(1));
  const isolationForest = Number(Math.min(99.8, mlConfidencePct + 0.5).toFixed(1));
  const volumetricZModel = Number(Math.min(99.7, mlConfidencePct - 0.4).toFixed(1));
  const originEntropy = Number(Math.min(99.5, mlConfidencePct + 0.2).toFixed(1));
  const falsePositiveRatePct = Number(
    Math.max(0.2, Math.min(3.8, (100 - mlConfidencePct) * 0.24)).toFixed(1)
  );
  const verdict =
    severity === 'CRITICAL'
      ? 'ML-Confirmed Critical Surge'
      : severity === 'HIGH'
        ? 'High-Confidence Threat Burst'
        : 'Elevated Anomaly Validated';

  return {
    mlConfidencePct,
    mlEnsembleBreakdown: {
      isolationForest,
      volumetricZModel,
      originEntropy,
      falsePositiveRatePct,
      verdict,
    },
  };
}

export type TrendWindow = '1h' | '6h' | '12h' | '24h';
export type ToleranceSigma = 1.5 | 2.0 | 2.5;

export interface SocVolumetricAlertPayload {
  alertId: string;
  nodeName: string;
  ruleCode: string;
  sigmaTolerance: number;
  observedHitsPerHour: number;
  thresholdHitsPerHour: number;
  excessHitsPerHour: number;
  zScore: number;
  spikeTimestampUtc: string;
  sourceIp: string;
  channel: string;
  mode: 'AUTO_ARMED' | 'MANUAL_TRIGGER';
  dispatchedAtUtc: string;
}

interface FirewallRuleHitTrendD3Props {
  title?: string;
  subtitle?: string;
  nodeName?: string;
  seedKey: string;
  totalHits24h: number;
  dominantRuleCode?: string;
  onQuickQuarantineSpikeIp?: (ip: string, reason: string) => void;
  quarantinedIps?: Set<string>;
  externalWindowMode?: TrendWindow;
  onExternalWindowModeChange?: (win: TrendWindow) => void;
  externalShowThresholdLine?: boolean;
  onExternalShowThresholdLineChange?: (show: boolean) => void;
  externalSyncedSlotIndex?: number | null;
  onExternalSyncedSlotChange?: (slotIndex: number | null) => void;
  externalSocAutoAlertArmed?: boolean;
  onExternalSocAutoAlertArmedChange?: (armed: boolean) => void;
  onTriggerSocVolumetricAlert?: (payload: SocVolumetricAlertPayload) => void;
}

const CHART_HEIGHT = 192;
const CHART_MARGIN = { top: 28, right: 20, bottom: 30, left: 62 };

function hashSeed(input: string): number {
  let h = 2166136261;
  for (let i = 0; i < input.length; i += 1) {
    h ^= input.charCodeAt(i);
    h = Math.imul(h, 16777619);
  }
  return Math.abs(h);
}

export function generate24hTrendSeries(
  seedKey: string,
  totalHits24h: number,
  dominantRuleCode: string,
  sigmaMultiplier: ToleranceSigma = 2.0
): HourlyHitTrendPoint[] {
  const seed = hashSeed(seedKey);
  const avgHourly = Math.max(220, Math.round(totalHits24h / 24));
  const spikeHourA = 6 + (seed % 5); // -17h to -13h
  const spikeHourB = 18 + ((seed >> 3) % 4); // -5h to -2h (visible across 6h/12h/24h windows)
  const secondaryBurstHour = 12 + ((seed >> 5) % 4); // Moderate burst (~1.82σ)
  const spikeIpA = `185.220.${100 + (seed % 40)}.${14 + (seed % 180)}`;
  const spikeIpB = `91.240.${110 + ((seed >> 2) % 35)}.${21 + ((seed >> 4) % 190)}`;
  const burstIpC = `198.51.${100 + ((seed >> 6) % 24)}.${40 + ((seed >> 1) % 160)}`;

  const now = new Date();
  const points: HourlyHitTrendPoint[] = [];

  for (let i = 0; i < 24; i += 1) {
    const dt = new Date(now.getTime() - (23 - i) * 3600 * 1000);
    const mm = String(dt.getUTCMonth() + 1).padStart(2, '0');
    const dd = String(dt.getUTCDate()).padStart(2, '0');
    const hh = String(dt.getUTCHours()).padStart(2, '0');
    const min = i === 23 ? String(dt.getUTCMinutes()).padStart(2, '0') : '00';
    const hourLabel = i === 23 ? 'Now' : `${hh}:00`;
    const exactTimestampUtc = `${mm}/${dd} ${hh}:${min} UTC`;

    // Smooth diurnal wave + deterministic noise
    const wave = 1 + 0.24 * Math.sin(((i + (seed % 6)) / 24) * Math.PI * 2);
    const jitter = (((seed + i * 2654435761) >>> 0) % 100) / 100 - 0.5;
    const baseline = Math.max(95, Math.round(avgHourly * wave));
    const stdDev = Math.max(
      28,
      Math.round(baseline * (0.28 + 0.05 * Math.abs(Math.cos(((i + 3) / 24) * Math.PI * 2))))
    );
    const threshold = Math.round(baseline + sigmaMultiplier * stdDev);

    let hits = Math.max(70, Math.round(baseline * (1 + jitter * 0.28)));
    let topSourceIp = `10.42.${10 + (i % 12)}.${30 + ((seed + i * 7) % 180)}`;

    if (i === spikeHourA) {
      hits = Math.round(baseline + stdDev * (2.65 + (seed % 5) * 0.14));
      topSourceIp = spikeIpA;
    } else if (i === spikeHourB) {
      hits = Math.round(baseline + stdDev * (3.25 + (seed % 6) * 0.15));
      topSourceIp = spikeIpB;
    } else if (i === secondaryBurstHour && i !== spikeHourA && i !== spikeHourB) {
      hits = Math.round(baseline + stdDev * 1.82);
      topSourceIp = burstIpC;
    } else if (i === spikeHourB - 1 || i === spikeHourB + 1) {
      hits = Math.round(baseline + stdDev * 1.22);
    }

    const zScore = Number(((hits - baseline) / Math.max(1, stdDev)).toFixed(2));
    const isAnomaly = hits > threshold;
    const excessHits = Math.max(0, hits - threshold);
    const { severity, threatCategoryLabel } = classifySpikeSeverity(isAnomaly, zScore);
    const { mlConfidencePct, mlEnsembleBreakdown } = computeMlThreatConfidence(
      isAnomaly,
      zScore,
      severity,
      seed + i * 31
    );

    points.push({
      hourIndex: i,
      hourLabel,
      exactTimestampUtc,
      hits,
      baseline,
      stdDev,
      threshold,
      zScore,
      isAnomaly,
      excessHits,
      severity,
      threatCategoryLabel,
      mlConfidencePct,
      mlEnsembleBreakdown,
      dominantRule: dominantRuleCode,
      topSourceIp,
    });
  }

  return points;
}

function generate1hTrendSeries(
  seedKey: string,
  totalHits24h: number,
  dominantRuleCode: string,
  sigmaMultiplier: ToleranceSigma
): HourlyHitTrendPoint[] {
  const seed = hashSeed(`${seedKey}:1h-micro`);
  const avgPer5Min = Math.max(28, Math.round(totalHits24h / (24 * 12)));
  const spikeBucketA = 3 + (seed % 3); // -40m to -30m
  const spikeBucketB = 8 + ((seed >> 2) % 3); // -15m to -5m
  const moderateBucket = 6;
  const spikeIpA = `185.220.${104 + (seed % 36)}.${22 + (seed % 170)}`;
  const spikeIpB = `91.240.${114 + ((seed >> 2) % 32)}.${31 + ((seed >> 4) % 180)}`;
  const burstIpC = `198.51.${102 + ((seed >> 5) % 22)}.${45 + ((seed >> 1) % 150)}`;

  const now = new Date();
  const points: HourlyHitTrendPoint[] = [];

  for (let i = 0; i < 12; i += 1) {
    const dt = new Date(now.getTime() - (11 - i) * 5 * 60 * 1000);
    const mm = String(dt.getUTCMonth() + 1).padStart(2, '0');
    const dd = String(dt.getUTCDate()).padStart(2, '0');
    const hh = String(dt.getUTCHours()).padStart(2, '0');
    const min = String(dt.getUTCMinutes()).padStart(2, '0');
    const hourLabel = i === 11 ? 'Now' : `${hh}:${min}`;
    const exactTimestampUtc = `${mm}/${dd} ${hh}:${min} UTC`;

    const microWave = 1 + 0.16 * Math.sin(((i + (seed % 5)) / 12) * Math.PI * 2);
    const jitter = (((seed + i * 2654435761) >>> 0) % 100) / 100 - 0.5;
    const baseline = Math.max(18, Math.round(avgPer5Min * microWave));
    const stdDev = Math.max(
      6,
      Math.round(baseline * (0.24 + 0.05 * Math.abs(Math.cos(((i + 2) / 12) * Math.PI * 2))))
    );
    const threshold = Math.round(baseline + sigmaMultiplier * stdDev);

    let hits = Math.max(12, Math.round(baseline * (1 + jitter * 0.26)));
    let topSourceIp = `10.42.${12 + (i % 10)}.${38 + ((seed + i * 11) % 175)}`;

    if (i === spikeBucketA) {
      hits = Math.round(baseline + stdDev * (2.55 + (seed % 4) * 0.16));
      topSourceIp = spikeIpA;
    } else if (i === spikeBucketB) {
      hits = Math.round(baseline + stdDev * (3.15 + (seed % 5) * 0.16));
      topSourceIp = spikeIpB;
    } else if (i === moderateBucket && i !== spikeBucketA && i !== spikeBucketB) {
      hits = Math.round(baseline + stdDev * 1.78);
      topSourceIp = burstIpC;
    } else if (i === spikeBucketB - 1 || i === spikeBucketB + 1) {
      hits = Math.round(baseline + stdDev * 1.18);
    }

    const zScore = Number(((hits - baseline) / Math.max(1, stdDev)).toFixed(2));
    const isAnomaly = hits > threshold;
    const excessHits = Math.max(0, hits - threshold);
    const { severity, threatCategoryLabel } = classifySpikeSeverity(isAnomaly, zScore);
    const { mlConfidencePct, mlEnsembleBreakdown } = computeMlThreatConfidence(
      isAnomaly,
      zScore,
      severity,
      seed + i * 47
    );

    points.push({
      hourIndex: i,
      hourLabel,
      exactTimestampUtc,
      hits,
      baseline,
      stdDev,
      threshold,
      zScore,
      isAnomaly,
      excessHits,
      severity,
      threatCategoryLabel,
      mlConfidencePct,
      mlEnsembleBreakdown,
      dominantRule: dominantRuleCode,
      topSourceIp,
    });
  }

  return points;
}

function formatCompact(n: number): string {
  if (n >= 1_000_000) return `${(n / 1_000_000).toFixed(1)}M`;
  if (n >= 1_000) return `${(n / 1_000).toFixed(1)}k`;
  return n.toLocaleString();
}

export const FirewallRuleHitTrendD3: React.FC<FirewallRuleHitTrendD3Props> = ({
  title = '24h Hit-Count Spikes & Volumetric Anomalies (D3.js)',
  subtitle,
  nodeName = 'Firewall Perimeter Node',
  seedKey,
  totalHits24h,
  dominantRuleCode = 'R-101',
  onQuickQuarantineSpikeIp,
  quarantinedIps,
  externalWindowMode,
  onExternalWindowModeChange,
  externalShowThresholdLine,
  onExternalShowThresholdLineChange,
  externalSyncedSlotIndex = null,
  onExternalSyncedSlotChange,
  externalSocAutoAlertArmed,
  onExternalSocAutoAlertArmedChange,
  onTriggerSocVolumetricAlert,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const lastAutoDispatchedKeyRef = useRef<string | null>(null);
  const scalesRef = useRef<{
    x: d3.ScaleLinear<number, number>;
    y: d3.ScaleLinear<number, number>;
    innerWidth: number;
    innerHeight: number;
  } | null>(null);

  const [chartWidth, setChartWidth] = useState<number>(640);
  const [localWindowMode, setLocalWindowMode] = useState<TrendWindow>('24h');
  const [sigmaTolerance, setSigmaTolerance] = useState<ToleranceSigma>(2.0);
  const [localShowThresholdLine, setLocalShowThresholdLine] = useState<boolean>(true);
  const [localSocAutoArmed, setLocalSocAutoArmed] = useState<boolean>(false);
  const [lastSocAlert, setLastSocAlert] = useState<SocVolumetricAlertPayload | null>(null);
  const [socAlertDispatchCount, setSocAlertDispatchCount] = useState<number>(0);
  const [hoveredHourIndex, setHoveredHourIndex] = useState<number | null>(null);
  const [pinnedHourIndex, setPinnedHourIndex] = useState<number | null>(null);
  const [hoverCursorY, setHoverCursorY] = useState<number | null>(null);
  const [copiedCoords, setCopiedCoords] = useState<boolean>(false);
  const [spikeSearchQuery, setSpikeSearchQuery] = useState<string>('');
  const [filteredSpikeCursor, setFilteredSpikeCursor] = useState<number>(0);
  const [showMlConfidenceBreakdown, setShowMlConfidenceBreakdown] = useState<boolean>(false);
  const tooltipHoverRef = useRef<boolean>(false);
  const leaveTimerRef = useRef<number | null>(null);
  const cursorHudRafRef = useRef<number | null>(null);
  const pendingCursorYRef = useRef<number | null>(null);
  const crosshairPosRef = useRef<{ x: number; y: number; initialized: boolean }>({
    x: 0,
    y: 0,
    initialized: false,
  });
  const crosshairRafRef = useRef<number | null>(null);

  const windowMode = externalWindowMode ?? localWindowMode;
  const setWindowMode = (next: TrendWindow) => {
    setLocalWindowMode(next);
    onExternalWindowModeChange?.(next);
  };

  const showThresholdLine = externalShowThresholdLine ?? localShowThresholdLine;
  const showThresholdLineRef = useRef<boolean>(showThresholdLine);
  showThresholdLineRef.current = showThresholdLine;
  const setShowThresholdLine = (next: boolean | ((prev: boolean) => boolean)) => {
    const resolved = typeof next === 'function' ? next(showThresholdLine) : next;
    setLocalShowThresholdLine(resolved);
    onExternalShowThresholdLineChange?.(resolved);
  };

  const syncSlotCallbackRef = useRef(onExternalSyncedSlotChange);
  syncSlotCallbackRef.current = onExternalSyncedSlotChange;

  const isSocAutoArmed = externalSocAutoAlertArmed ?? localSocAutoArmed;
  const setSocAutoArmed = (next: boolean) => {
    setLocalSocAutoArmed(next);
    onExternalSocAutoAlertArmedChange?.(next);
  };

  const fullSeries = useMemo(
    () => generate24hTrendSeries(seedKey, totalHits24h, dominantRuleCode, sigmaTolerance),
    [seedKey, totalHits24h, dominantRuleCode, sigmaTolerance]
  );

  const series1h = useMemo(
    () => generate1hTrendSeries(seedKey, totalHits24h, dominantRuleCode, sigmaTolerance),
    [seedKey, totalHits24h, dominantRuleCode, sigmaTolerance]
  );

  const visibleSeries = useMemo(() => {
    if (windowMode === '1h') return series1h;
    if (windowMode === '6h') return fullSeries.slice(-6);
    if (windowMode === '12h') return fullSeries.slice(-12);
    return fullSeries;
  }, [fullSeries, series1h, windowMode]);

  const rateUnit = windowMode === '1h' ? 'hits/5m' : 'hits/h';
  const shortUnit = windowMode === '1h' ? '/5m' : '/h';
  const bucketGranularityLabel = windowMode === '1h' ? '5m intervals' : '1h intervals';

  const anomalies = useMemo(
    () => visibleSeries.filter((pt) => pt.isAnomaly),
    [visibleSeries]
  );

  const normalizedSpikeQuery = spikeSearchQuery.trim().toLowerCase();

  const filteredAnomalies = useMemo(() => {
    if (!normalizedSpikeQuery) return anomalies;
    return anomalies.filter((pt) => {
      const searchable = [
        pt.exactTimestampUtc,
        pt.hourLabel,
        pt.topSourceIp,
        pt.severity,
        pt.threatCategoryLabel,
        pt.dominantRule,
        `${pt.hits}`,
        `${pt.zScore}`,
        `+${pt.zScore}σ`,
      ]
        .join(' ')
        .toLowerCase();
      return searchable.includes(normalizedSpikeQuery);
    });
  }, [anomalies, normalizedSpikeQuery]);

  const filteredAnomalyIndexSet = useMemo(
    () => new Set(filteredAnomalies.map((pt) => pt.hourIndex)),
    [filteredAnomalies]
  );

  const avgDynamicThreshold = useMemo(() => {
    const sum = visibleSeries.reduce((acc, p) => acc + p.threshold, 0);
    return Math.round(sum / Math.max(1, visibleSeries.length));
  }, [visibleSeries]);

  const peakPoint = useMemo(
    () =>
      visibleSeries.reduce(
        (best, cur) => (cur.hits > best.hits ? cur : best),
        visibleSeries[0]
      ),
    [visibleSeries]
  );

  useEffect(() => {
    setPinnedHourIndex(null);
    setHoveredHourIndex(null);
  }, [seedKey, windowMode]);

  // Auto-snap crosshair & tooltip to filtered anomaly spike coordinates when searching
  useEffect(() => {
    if (!normalizedSpikeQuery) {
      setFilteredSpikeCursor(0);
      return;
    }
    if (filteredAnomalies.length > 0) {
      const safeIdx = Math.min(filteredSpikeCursor, filteredAnomalies.length - 1);
      if (safeIdx !== filteredSpikeCursor) setFilteredSpikeCursor(safeIdx);
      setPinnedHourIndex(filteredAnomalies[safeIdx].hourIndex);
      if (!showThresholdLine) setShowThresholdLine(true);
    } else {
      setPinnedHourIndex(null);
    }
  }, [normalizedSpikeQuery, filteredAnomalies, filteredSpikeCursor]);

  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const initialW = Math.floor(el.getBoundingClientRect().width);
    if (initialW > 0) {
      setChartWidth(Math.max(320, initialW - 32));
    }
    if (typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setChartWidth(Math.max(320, Math.floor(entry.contentRect.width)));
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const externallySyncedPoint = useMemo(() => {
    if (externalSyncedSlotIndex === null || externalSyncedSlotIndex === undefined) return null;
    if (externalSyncedSlotIndex < 0 || externalSyncedSlotIndex >= visibleSeries.length) return null;
    return visibleSeries[externalSyncedSlotIndex] ?? null;
  }, [externalSyncedSlotIndex, visibleSeries]);

  const activeTooltipPoint = useMemo(() => {
    if (hoveredHourIndex !== null) {
      return visibleSeries.find((p) => p.hourIndex === hoveredHourIndex) ?? null;
    }
    if (pinnedHourIndex !== null) {
      return visibleSeries.find((p) => p.hourIndex === pinnedHourIndex) ?? null;
    }
    return null;
  }, [hoveredHourIndex, pinnedHourIndex, visibleSeries]);

  const inspectedPoint = activeTooltipPoint ?? externallySyncedPoint ?? peakPoint;

  // Broadcast active crosshair slot index to synchronized sibling mini-trend charts
  useEffect(() => {
    if (!syncSlotCallbackRef.current) return;
    if (hoveredHourIndex !== null) {
      const idx = visibleSeries.findIndex((p) => p.hourIndex === hoveredHourIndex);
      syncSlotCallbackRef.current(idx >= 0 ? idx : null);
      return;
    }
    if (pinnedHourIndex !== null) {
      const idx = visibleSeries.findIndex((p) => p.hourIndex === pinnedHourIndex);
      syncSlotCallbackRef.current(idx >= 0 ? idx : null);
      return;
    }
    // Only clear if we previously drove a local hover/pin; external hover owns its own lifecycle
  }, [hoveredHourIndex, pinnedHourIndex, visibleSeries]);

  const peakBreachPoint = useMemo(() => {
    if (anomalies.length === 0) return null;
    return anomalies.reduce((best, cur) => (cur.excessHits > best.excessHits ? cur : best), anomalies[0]);
  }, [anomalies]);

  const dispatchSocAlertForPoint = (
    targetPt: HourlyHitTrendPoint,
    mode: 'AUTO_ARMED' | 'MANUAL_TRIGGER'
  ) => {
    const now = new Date();
    const hh = String(now.getUTCHours()).padStart(2, '0');
    const mm = String(now.getUTCMinutes()).padStart(2, '0');
    const ss = String(now.getUTCSeconds()).padStart(2, '0');
    const payload: SocVolumetricAlertPayload = {
      alertId: `SOC-VOL-${String(Math.floor(1000 + Math.random() * 9000))}`,
      nodeName,
      ruleCode: targetPt.dominantRule,
      sigmaTolerance,
      observedHitsPerHour: targetPt.hits,
      thresholdHitsPerHour: targetPt.threshold,
      excessHitsPerHour: Math.max(0, targetPt.hits - targetPt.threshold),
      zScore: targetPt.zScore,
      spikeTimestampUtc: targetPt.exactTimestampUtc,
      sourceIp: targetPt.topSourceIp,
      channel: 'PagerDuty Tier-3 · SIEM · #soc-war-room',
      mode,
      dispatchedAtUtc: `${hh}:${mm}:${ss} UTC`,
    };
    setLastSocAlert(payload);
    setSocAlertDispatchCount((c) => c + 1);
    onTriggerSocVolumetricAlert?.(payload);
  };

  // Automatically notify SOC whenever Auto-Alert is armed and a volumetric breach exceeds the 24h reference threshold
  useEffect(() => {
    if (!isSocAutoArmed) {
      lastAutoDispatchedKeyRef.current = null;
      return;
    }
    if (!peakBreachPoint) return;
    const breachKey = `${seedKey}:${windowMode}:${sigmaTolerance}:${peakBreachPoint.hourIndex}:${peakBreachPoint.hits}`;
    if (lastAutoDispatchedKeyRef.current === breachKey) return;
    lastAutoDispatchedKeyRef.current = breachKey;
    dispatchSocAlertForPoint(peakBreachPoint, 'AUTO_ARMED');
  }, [isSocAutoArmed, peakBreachPoint, seedKey, windowMode, sigmaTolerance]);

  const handleToggleSocAutoAlert = () => {
    if (!isSocAutoArmed) {
      if (!showThresholdLine) setShowThresholdLine(true);
      setSocAutoArmed(true);
      if (peakBreachPoint) {
        const breachKey = `${seedKey}:${windowMode}:${sigmaTolerance}:${peakBreachPoint.hourIndex}:${peakBreachPoint.hits}`;
        lastAutoDispatchedKeyRef.current = breachKey;
        dispatchSocAlertForPoint(peakBreachPoint, 'AUTO_ARMED');
      } else if (inspectedPoint) {
        dispatchSocAlertForPoint(inspectedPoint, 'MANUAL_TRIGGER');
      }
    } else {
      setSocAutoArmed(false);
    }
  };

  // Effect 1: Render base D3 layers, threshold layer group (dynamically toggled), and dual-axis crosshair layer
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || visibleSeries.length === 0) return;

    const width = chartWidth;
    const height = CHART_HEIGHT;
    const innerWidth = Math.max(160, width - CHART_MARGIN.left - CHART_MARGIN.right);
    const innerHeight = height - CHART_MARGIN.top - CHART_MARGIN.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const defs = svg.append('defs');
    const hashId = hashSeed(`${seedKey}:${windowMode}:${sigmaTolerance}`) % 100000;
    const areaGradId = `fw-trend-area-${hashId}`;
    const surgeGradId = `fw-trend-surge-${hashId}`;
    const glowFilterId = `fw-trend-glow-${hashId}`;
    const peakGlowFilterId = `fw-trend-peak-glow-${hashId}`;
    const peakRadialGradId = `fw-trend-peak-radial-${hashId}`;

    const areaGrad = defs
      .append('linearGradient')
      .attr('id', areaGradId)
      .attr('x1', '0%')
      .attr('y1', '0%')
      .attr('x2', '0%')
      .attr('y2', '100%');
    areaGrad.append('stop').attr('offset', '0%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.34);
    areaGrad.append('stop').attr('offset', '100%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.02);

    const surgeGrad = defs
      .append('linearGradient')
      .attr('id', surgeGradId)
      .attr('x1', '0%')
      .attr('y1', '0%')
      .attr('x2', '0%')
      .attr('y2', '100%');
    surgeGrad.append('stop').attr('offset', '0%').attr('stop-color', '#ff2e63').attr('stop-opacity', 0.72);
    surgeGrad.append('stop').attr('offset', '100%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.18);

    const glow = defs.append('filter').attr('id', glowFilterId);
    glow.append('feGaussianBlur').attr('stdDeviation', '2.2').attr('result', 'coloredBlur');
    const feMerge = glow.append('feMerge');
    feMerge.append('feMergeNode').attr('in', 'coloredBlur');
    feMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    const peakColor = peakBreachPoint
      ? SEVERITY_TINT_MAP[peakBreachPoint.severity].svgStroke
      : '#ff4d6d';
    const peakGlow = defs
      .append('filter')
      .attr('id', peakGlowFilterId)
      .attr('x', '-90%')
      .attr('y', '-90%')
      .attr('width', '280%')
      .attr('height', '280%');
    peakGlow.append('feGaussianBlur').attr('stdDeviation', '3.6').attr('result', 'peakBlur');
    const peakMerge = peakGlow.append('feMerge');
    peakMerge.append('feMergeNode').attr('in', 'peakBlur');
    peakMerge.append('feMergeNode').attr('in', 'SourceGraphic');

    const peakRadial = defs.append('radialGradient').attr('id', peakRadialGradId);
    peakRadial.append('stop').attr('offset', '0%').attr('stop-color', peakColor).attr('stop-opacity', 0.72);
    peakRadial.append('stop').attr('offset', '55%').attr('stop-color', peakColor).attr('stop-opacity', 0.24);
    peakRadial.append('stop').attr('offset', '100%').attr('stop-color', peakColor).attr('stop-opacity', 0);

    const g = svg
      .append('g')
      .attr('class', 'fw-trend-root')
      .attr('transform', `translate(${CHART_MARGIN.left},${CHART_MARGIN.top})`);

    const minIdx = visibleSeries[0].hourIndex;
    const maxIdx = visibleSeries[visibleSeries.length - 1].hourIndex;
    const x = d3.scaleLinear().domain([minIdx, maxIdx]).range([0, innerWidth]);
    const maxY = Math.max(
      (d3.max(visibleSeries, (d) => Math.max(d.hits, d.threshold)) ?? 100) * 1.18,
      windowMode === '1h' ? 40 : 200
    );
    const y = d3.scaleLinear().domain([0, maxY]).nice(3).range([innerHeight, 0]);

    scalesRef.current = { x, y, innerWidth, innerHeight };

    const colW = innerWidth / Math.max(1, visibleSeries.length - 1);

    // Severity-Tinted Volumetric Anomaly Bands behind intervals exceeding dynamic threshold
    const initialThresholdOpacity = showThresholdLineRef.current ? 1 : 0;
    const anomalyBandsGroup = g
      .append('g')
      .attr('class', 'fw-trend-threshold-layer')
      .attr('opacity', initialThresholdOpacity);

    const anomalyCorridors = anomalyBandsGroup
      .selectAll('.trend-anomaly-corridor')
      .data(anomalies)
      .enter()
      .append('g')
      .attr('class', 'trend-anomaly-corridor')
      .attr('data-anomaly-idx', (d) => d.hourIndex)
      .attr('opacity', (d) =>
        normalizedSpikeQuery && !filteredAnomalyIndexSet.has(d.hourIndex) ? 0.16 : 1
      );

    anomalyCorridors
      .append('rect')
      .attr('class', 'trend-anomaly-band')
      .attr('x', (d) => Math.max(0, x(d.hourIndex) - Math.max(10, colW * 0.44)))
      .attr('y', 0)
      .attr('width', Math.max(20, colW * 0.88))
      .attr('height', innerHeight)
      .attr('rx', 4)
      .attr('fill', (d) => SEVERITY_TINT_MAP[d.severity].svgBandFill)
      .attr('stroke', (d) => SEVERITY_TINT_MAP[d.severity].svgBandStroke)
      .attr('stroke-width', (d) =>
        normalizedSpikeQuery && filteredAnomalyIndexSet.has(d.hourIndex) ? 1.5 : 0.9
      );

    // Top-cap severity highlight strip on each volumetric anomaly corridor
    anomalyCorridors
      .append('rect')
      .attr('class', 'trend-anomaly-cap')
      .attr('x', (d) => Math.max(0, x(d.hourIndex) - Math.max(10, colW * 0.44)))
      .attr('y', 0)
      .attr('width', Math.max(20, colW * 0.88))
      .attr('height', 3)
      .attr('rx', 1.5)
      .attr('fill', (d) => SEVERITY_TINT_MAP[d.severity].svgStroke)
      .attr('opacity', 0.92);

    // Excess-surge vertical coordinate elevation stem (threshold intercept -> anomaly coordinate)
    anomalyCorridors
      .append('line')
      .attr('class', 'trend-anomaly-stem')
      .attr('x1', (d) => x(d.hourIndex))
      .attr('x2', (d) => x(d.hourIndex))
      .attr('y1', (d) => y(d.threshold))
      .attr('y2', (d) => y(d.hits))
      .attr('stroke', (d) => SEVERITY_TINT_MAP[d.severity].svgStroke)
      .attr('stroke-width', 1.65)
      .attr('stroke-dasharray', '2.5 2')
      .attr('opacity', 0.86);

    // Threshold intercept anchor tick on each anomaly stem
    anomalyCorridors
      .append('circle')
      .attr('cx', (d) => x(d.hourIndex))
      .attr('cy', (d) => y(d.threshold))
      .attr('r', 2.4)
      .attr('fill', '#070d19')
      .attr('stroke', (d) => SEVERITY_TINT_MAP[d.severity].svgStroke)
      .attr('stroke-width', 1.25);

    // Horizontal Gridlines & Y-Axis Labels
    const yTicks = y.ticks(3);
    g.selectAll('.trend-grid')
      .data(yTicks)
      .enter()
      .append('line')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('y1', (d) => y(d))
      .attr('y2', (d) => y(d))
      .attr('stroke', 'rgba(148, 163, 184, 0.17)')
      .attr('stroke-dasharray', '3 3');

    g.selectAll('.trend-y-label')
      .data(yTicks)
      .enter()
      .append('text')
      .attr('x', -8)
      .attr('y', (d) => y(d) + 3)
      .attr('text-anchor', 'end')
      .attr('fill', '#cbd5e1')
      .attr('font-size', '9.5px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => formatCompact(d));

    // D3 Hourly Hit-Count Histogram & Volumetric Spike Bars Underlay (visualizes 24h spikes immediately)
    const barW = Math.max(4, Math.min(18, colW * 0.52));
    g.selectAll('.fw-trend-hit-bar')
      .data(visibleSeries)
      .enter()
      .append('rect')
      .attr('class', 'fw-trend-hit-bar')
      .attr('x', (d) => Math.max(0, Math.min(innerWidth - barW, x(d.hourIndex) - barW / 2)))
      .attr('y', (d) => y(d.hits))
      .attr('width', barW)
      .attr('height', (d) => Math.max(2, innerHeight - y(d.hits)))
      .attr('rx', 2)
      .attr('fill', (d) =>
        d.isAnomaly ? SEVERITY_TINT_MAP[d.severity].svgPulseFill : 'rgba(56, 189, 248, 0.14)'
      )
      .attr('stroke', (d) =>
        d.isAnomaly ? SEVERITY_TINT_MAP[d.severity].svgBandStroke : 'rgba(56, 189, 248, 0.22)'
      )
      .attr('stroke-width', (d) => (d.isAnomaly ? 1 : 0.6))
      .attr('opacity', (d) =>
        d.isAnomaly && normalizedSpikeQuery && !filteredAnomalyIndexSet.has(d.hourIndex)
          ? 0.2
          : d.isAnomaly
            ? 0.88
            : 0.62
      );

    // Rolling Diurnal Baseline Reference Line
    const baselineLine = d3
      .line<HourlyHitTrendPoint>()
      .x((d) => x(d.hourIndex))
      .y((d) => y(d.baseline))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(visibleSeries)
      .attr('fill', 'none')
      .attr('stroke', '#94a3b8')
      .attr('stroke-width', 1.1)
      .attr('stroke-dasharray', '2 3')
      .attr('d', baselineLine);

    // Area under actual hit counts
    const areaGen = d3
      .area<HourlyHitTrendPoint>()
      .x((d) => x(d.hourIndex))
      .y0(innerHeight)
      .y1((d) => y(d.hits))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(visibleSeries)
      .attr('fill', `url(#${areaGradId})`)
      .attr('d', areaGen);

    // Toggleable Dynamic 24-Hour Volumetric Anomaly Threshold Overlay Layer
    const thresholdOverlayGroup = g
      .append('g')
      .attr('class', 'fw-trend-threshold-layer')
      .attr('opacity', initialThresholdOpacity);

    const toleranceBand = d3
      .area<HourlyHitTrendPoint>()
      .x((d) => x(d.hourIndex))
      .y0((d) => y(d.baseline))
      .y1((d) => y(d.threshold))
      .curve(d3.curveMonotoneX);

    thresholdOverlayGroup
      .append('path')
      .datum(visibleSeries)
      .attr('fill', 'rgba(251, 113, 133, 0.065)')
      .attr('d', toleranceBand);

    const surgeAreaGen = d3
      .area<HourlyHitTrendPoint>()
      .x((d) => x(d.hourIndex))
      .y0((d) => y(d.threshold))
      .y1((d) => y(Math.max(d.hits, d.threshold)))
      .curve(d3.curveMonotoneX);

    thresholdOverlayGroup
      .append('path')
      .datum(visibleSeries)
      .attr('fill', `url(#${surgeGradId})`)
      .attr('d', surgeAreaGen);

    const thresholdLine = d3
      .line<HourlyHitTrendPoint>()
      .x((d) => x(d.hourIndex))
      .y((d) => y(d.threshold))
      .curve(d3.curveMonotoneX);

    thresholdOverlayGroup
      .append('path')
      .datum(visibleSeries)
      .attr('class', 'fw-trend-threshold-line')
      .attr('fill', 'none')
      .attr('stroke', '#ff4d6d')
      .attr('stroke-width', 1.85)
      .attr('stroke-dasharray', '6 3.5')
      .attr('filter', `url(#${glowFilterId})`)
      .attr('d', thresholdLine);

    // Inline High-Contrast Dynamic Threshold Pill Callout anchored at right edge
    const lastPt = visibleSeries[visibleSeries.length - 1];
    const thresholdY = Math.max(10, Math.min(innerHeight - 10, y(lastPt.threshold)));
    const limitLabel = `${sigmaTolerance.toFixed(1)}σ LIMIT · ${formatCompact(avgDynamicThreshold)}${shortUnit}`;
    const badgeW = limitLabel.length * 5.8 + 14;
    const badgeX = Math.max(4, innerWidth - badgeW);
    const badgeY = Math.max(-18, thresholdY - 21);

    const limitBadgeG = thresholdOverlayGroup.append('g').attr('pointer-events', 'none');
    limitBadgeG
      .append('rect')
      .attr('x', badgeX)
      .attr('y', badgeY)
      .attr('width', badgeW)
      .attr('height', 16)
      .attr('rx', 4)
      .attr('fill', 'rgba(67, 12, 26, 0.94)')
      .attr('stroke', '#ff4d6d')
      .attr('stroke-width', 1);

    limitBadgeG
      .append('text')
      .attr('x', badgeX + badgeW / 2)
      .attr('y', badgeY + 11)
      .attr('text-anchor', 'middle')
      .attr('fill', '#ffe4e6')
      .attr('font-size', '8.8px')
      .attr('font-weight', '700')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text(limitLabel);

    // Actual Hit Count Curve
    const lineGen = d3
      .line<HourlyHitTrendPoint>()
      .x((d) => x(d.hourIndex))
      .y((d) => y(d.hits))
      .curve(d3.curveMonotoneX);

    g.append('path')
      .datum(visibleSeries)
      .attr('fill', 'none')
      .attr('stroke', '#7ceeff')
      .attr('stroke-width', 2.2)
      .attr('d', lineGen);

    // Severity-Tinted Volumetric Anomaly Spike Pulse Rings & Core Dots (filtered by spikeSearchQuery)
    const spikeMarkersGroup = g
      .append('g')
      .attr('class', 'fw-trend-threshold-layer')
      .attr('opacity', initialThresholdOpacity);

    spikeMarkersGroup
      .selectAll('.trend-anomaly-pulse')
      .data(anomalies)
      .enter()
      .append('circle')
      .attr('class', 'fw-trend-spike-pulse')
      .attr('cx', (d) => x(d.hourIndex))
      .attr('cy', (d) => y(d.hits))
      .attr('r', (d) =>
        normalizedSpikeQuery && filteredAnomalyIndexSet.has(d.hourIndex) ? 11 : 8.5
      )
      .attr('fill', (d) => SEVERITY_TINT_MAP[d.severity].svgPulseFill)
      .attr('stroke', (d) => SEVERITY_TINT_MAP[d.severity].svgStroke)
      .attr('stroke-width', (d) =>
        normalizedSpikeQuery && filteredAnomalyIndexSet.has(d.hourIndex) ? 2 : 1.4
      )
      .attr('opacity', (d) =>
        normalizedSpikeQuery && !filteredAnomalyIndexSet.has(d.hourIndex) ? 0.18 : 1
      );

    spikeMarkersGroup
      .selectAll('.trend-anomaly-dot')
      .data(anomalies)
      .enter()
      .append('circle')
      .attr('cx', (d) => x(d.hourIndex))
      .attr('cy', (d) => y(d.hits))
      .attr('r', (d) =>
        normalizedSpikeQuery && filteredAnomalyIndexSet.has(d.hourIndex) ? 5 : 4
      )
      .attr('fill', '#ffffff')
      .attr('stroke', (d) => SEVERITY_TINT_MAP[d.severity].svgDotStroke)
      .attr('stroke-width', 2)
      .attr('opacity', (d) =>
        normalizedSpikeQuery && !filteredAnomalyIndexSet.has(d.hourIndex) ? 0.22 : 1
      );

    // Inline Volumetric Anomaly Coordinate Highlight Tags (+σ · hits) on non-peak anomaly coordinates
    const nonPeakAnomalies = anomalies.filter(
      (pt) => !peakBreachPoint || pt.hourIndex !== peakBreachPoint.hourIndex
    );
    nonPeakAnomalies.forEach((pt) => {
      const ax = x(pt.hourIndex);
      const ay = y(pt.hits);
      const theme = SEVERITY_TINT_MAP[pt.severity];
      const isDimmed = normalizedSpikeQuery && !filteredAnomalyIndexSet.has(pt.hourIndex);
      const tagLabel = `+${pt.zScore.toFixed(1)}σ · ${formatCompact(pt.hits)}`;
      const tagW = Math.max(54, tagLabel.length * 4.7 + 10);
      const clampedTagX = Math.max(2, Math.min(innerWidth - tagW - 2, ax - tagW / 2));
      const tagY = ay < 24 ? ay + 12 : ay - 22;

      const tagG = spikeMarkersGroup
        .append('g')
        .attr('class', 'fw-trend-anomaly-coord-tag')
        .attr('pointer-events', 'none')
        .attr('opacity', isDimmed ? 0.2 : 0.94);

      tagG
        .append('rect')
        .attr('x', clampedTagX)
        .attr('y', tagY)
        .attr('width', tagW)
        .attr('height', 12.5)
        .attr('rx', 3)
        .attr('fill', theme.pillBg)
        .attr('stroke', theme.pillStroke)
        .attr('stroke-width', 0.85);

      tagG
        .append('text')
        .attr('x', clampedTagX + tagW / 2)
        .attr('y', tagY + 9)
        .attr('text-anchor', 'middle')
        .attr('fill', theme.pillText)
        .attr('font-size', '7.6px')
        .attr('font-weight', '700')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text(tagLabel);
    });

    // Subtle Pulsing Concentric Beacon on Peak Anomaly Coordinate Marker (cross-browser SVG animate + CSS)
    if (peakBreachPoint) {
      const peakTheme = SEVERITY_TINT_MAP[peakBreachPoint.severity];
      const peakX = x(peakBreachPoint.hourIndex);
      const peakY = y(peakBreachPoint.hits);
      const isPeakDimmed =
        normalizedSpikeQuery && !filteredAnomalyIndexSet.has(peakBreachPoint.hourIndex);

      const peakBeaconG = spikeMarkersGroup
        .append('g')
        .attr('class', 'fw-trend-peak-beacon')
        .attr('transform', `translate(${peakX}, ${peakY})`)
        .attr('pointer-events', 'none')
        .attr('opacity', isPeakDimmed ? 0.22 : 1);

      // Soft luminous breathing radial aura halo highlighting the critical volumetric surge
      const glowHalo = peakBeaconG
        .append('circle')
        .attr('class', 'fw-trend-peak-beacon-halo')
        .attr('cx', 0)
        .attr('cy', 0)
        .attr('r', 14)
        .attr('fill', `url(#${peakRadialGradId})`);
      glowHalo
        .append('animate')
        .attr('attributeName', 'r')
        .attr('values', '11;23;11')
        .attr('dur', '2.4s')
        .attr('repeatCount', 'indefinite');
      glowHalo
        .append('animate')
        .attr('attributeName', 'opacity')
        .attr('values', '0.78;0.24;0.78')
        .attr('dur', '2.4s')
        .attr('repeatCount', 'indefinite');

      // Primary expanding luminous sonar pulse ring
      const ripple1 = peakBeaconG
        .append('circle')
        .attr('class', 'fw-trend-peak-beacon-ripple')
        .attr('cx', 0)
        .attr('cy', 0)
        .attr('r', 7)
        .attr('fill', 'none')
        .attr('stroke', peakTheme.svgStroke)
        .attr('stroke-width', 1.9)
        .attr('filter', `url(#${peakGlowFilterId})`);
      ripple1
        .append('animate')
        .attr('attributeName', 'r')
        .attr('values', '7;22')
        .attr('dur', '2.2s')
        .attr('repeatCount', 'indefinite');
      ripple1
        .append('animate')
        .attr('attributeName', 'opacity')
        .attr('values', '0.88;0')
        .attr('dur', '2.2s')
        .attr('repeatCount', 'indefinite');

      // Staggered secondary sonar pulse ring
      const ripple2 = peakBeaconG
        .append('circle')
        .attr('class', 'fw-trend-peak-beacon-ripple-delayed')
        .attr('cx', 0)
        .attr('cy', 0)
        .attr('r', 7)
        .attr('fill', 'none')
        .attr('stroke', peakTheme.svgDotStroke)
        .attr('stroke-width', 1.45)
        .attr('filter', `url(#${peakGlowFilterId})`);
      ripple2
        .append('animate')
        .attr('attributeName', 'r')
        .attr('values', '7;22')
        .attr('begin', '1.1s')
        .attr('dur', '2.2s')
        .attr('repeatCount', 'indefinite');
      ripple2
        .append('animate')
        .attr('attributeName', 'opacity')
        .attr('values', '0.74;0')
        .attr('begin', '1.1s')
        .attr('dur', '2.2s')
        .attr('repeatCount', 'indefinite');

      // Subtle glowing breathing core aura around peak marker
      const coreGlow = peakBeaconG
        .append('circle')
        .attr('class', 'fw-trend-peak-beacon-core')
        .attr('cx', 0)
        .attr('cy', 0)
        .attr('r', 7)
        .attr('fill', peakTheme.svgPulseFill)
        .attr('stroke', '#ffffff')
        .attr('stroke-width', 1.4)
        .attr('filter', `url(#${peakGlowFilterId})`);
      coreGlow
        .append('animate')
        .attr('attributeName', 'r')
        .attr('values', '6;9;6')
        .attr('dur', '1.85s')
        .attr('repeatCount', 'indefinite');

      peakBeaconG
        .append('circle')
        .attr('cx', 0)
        .attr('cy', 0)
        .attr('r', 3.7)
        .attr('fill', '#ffffff')
        .attr('stroke', peakTheme.svgDotStroke)
        .attr('stroke-width', 2)
        .attr('filter', `url(#${peakGlowFilterId})`);

      // Compact PEAK callout micro-pill anchored safely inside chart bounds
      const labelYOffset = peakY < 26 ? 19 : -15;
      peakBeaconG
        .append('rect')
        .attr('x', -18)
        .attr('y', labelYOffset - 8)
        .attr('width', 36)
        .attr('height', 12)
        .attr('rx', 3)
        .attr('fill', peakTheme.pillBg)
        .attr('stroke', peakTheme.pillStroke)
        .attr('stroke-width', 0.9);
      peakBeaconG
        .append('text')
        .attr('x', 0)
        .attr('y', labelYOffset + 1)
        .attr('text-anchor', 'middle')
        .attr('fill', peakTheme.pillText)
        .attr('font-size', '7.6px')
        .attr('font-weight', '800')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text('PEAK');
    }

    // X-Axis Hourly Ticks
    const step = Math.max(1, Math.floor((visibleSeries.length - 1) / 4));
    const tickPositions: number[] = [];
    for (let i = 0; i < visibleSeries.length; i += step) {
      tickPositions.push(i);
    }
    if (tickPositions[tickPositions.length - 1] !== visibleSeries.length - 1) {
      tickPositions.push(visibleSeries.length - 1);
    }

    tickPositions.forEach((pos, idx) => {
      const pt = visibleSeries[pos];
      if (!pt) return;
      g.append('text')
        .attr('x', x(pt.hourIndex))
        .attr('y', innerHeight + 17)
        .attr(
          'text-anchor',
          idx === 0 ? 'start' : idx === tickPositions.length - 1 ? 'end' : 'middle'
        )
        .attr('fill', '#cbd5e1')
        .attr('font-size', '9.5px')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text(pt.hourLabel);
    });

    // Dedicated Dual-Axis Interactive Crosshair Layer (Smooth Gliding Guides + Surge Delta + Axis Pills)
    const focusLayer = g
      .append('g')
      .attr('class', 'fw-trend-focus-layer')
      .attr('pointer-events', 'none');

    // Continuous 1:1 raw-pointer dual-axis hairlines (instant zero-latency cursor tracking)
    const pointerHairline = focusLayer
      .append('line')
      .attr('class', 'fw-trend-pointer-hairline')
      .attr('y1', 0)
      .attr('y2', innerHeight)
      .attr('stroke', 'rgba(125, 211, 252, 0.36)')
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '2 2')
      .attr('opacity', 0);

    const pointerHairlineY = focusLayer
      .append('line')
      .attr('class', 'fw-trend-pointer-hairline-y')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('stroke', 'rgba(125, 211, 252, 0.28)')
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '2 2')
      .attr('opacity', 0);

    const pointerCursorDot = focusLayer
      .append('circle')
      .attr('class', 'fw-trend-pointer-cursor-dot')
      .attr('r', 2.4)
      .attr('fill', '#7ceeff')
      .attr('stroke', '#070d19')
      .attr('stroke-width', 1)
      .attr('opacity', 0);

    // Vertical Crosshair Line (smoothly glides to snapped timestamp coordinate on X-axis)
    focusLayer
      .append('line')
      .attr('class', 'fw-trend-crosshair-x')
      .attr('y1', 0)
      .attr('y2', innerHeight)
      .attr('stroke-width', 1.3)
      .attr('stroke-dasharray', '3 2.5')
      .attr('opacity', 0);

    // Horizontal Crosshair Line (smoothly glides to exact hit count coordinate on Y-axis)
    focusLayer
      .append('line')
      .attr('class', 'fw-trend-crosshair-y')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('stroke-width', 1.15)
      .attr('stroke-dasharray', '3 2.5')
      .attr('opacity', 0);

    // Volumetric Anomaly Surge Delta Connector (highlights exact excess delta above threshold on hover)
    focusLayer
      .append('line')
      .attr('class', 'fw-trend-delta-stem')
      .attr('stroke-width', 2.4)
      .attr('stroke-linecap', 'round')
      .attr('opacity', 0);

    const deltaPill = focusLayer
      .append('g')
      .attr('class', 'fw-trend-delta-pill')
      .attr('opacity', 0);
    deltaPill
      .append('rect')
      .attr('class', 'fw-trend-delta-pill-bg')
      .attr('height', 15)
      .attr('rx', 3.5)
      .attr('stroke-width', 0.95);
    deltaPill
      .append('text')
      .attr('class', 'fw-trend-delta-pill-text')
      .attr('text-anchor', 'middle')
      .attr('font-size', '8px')
      .attr('font-weight', '800')
      .attr('font-family', 'JetBrains Mono, monospace');

    // Focus Point Halo + Dot
    focusLayer
      .append('circle')
      .attr('class', 'fw-trend-focus-halo')
      .attr('r', 10)
      .attr('opacity', 0);

    focusLayer
      .append('circle')
      .attr('class', 'fw-trend-focus-dot')
      .attr('r', 4.6)
      .attr('stroke', '#070d19')
      .attr('stroke-width', 1.6)
      .attr('opacity', 0);

    // Y-Axis Exact Hit Count Pill Badge (left axis readout on hover/scrub)
    const yAxisPill = focusLayer
      .append('g')
      .attr('class', 'fw-trend-yaxis-pill')
      .attr('opacity', 0);
    yAxisPill
      .append('rect')
      .attr('class', 'fw-trend-yaxis-pill-bg')
      .attr('x', -CHART_MARGIN.left + 2)
      .attr('y', -9)
      .attr('width', CHART_MARGIN.left - 7)
      .attr('height', 18)
      .attr('rx', 4)
      .attr('stroke-width', 1);
    yAxisPill
      .append('text')
      .attr('class', 'fw-trend-yaxis-pill-text')
      .attr('x', -CHART_MARGIN.left + 2 + (CHART_MARGIN.left - 7) / 2)
      .attr('y', 3.5)
      .attr('text-anchor', 'middle')
      .attr('font-size', '9px')
      .attr('font-weight', '700')
      .attr('font-family', 'JetBrains Mono, monospace');

    // X-Axis Exact Timestamp Pill Badge (bottom axis readout on hover/scrub)
    const xAxisPill = focusLayer
      .append('g')
      .attr('class', 'fw-trend-xaxis-pill')
      .attr('opacity', 0);
    xAxisPill
      .append('rect')
      .attr('class', 'fw-trend-xaxis-pill-bg')
      .attr('y', innerHeight + 5)
      .attr('height', 19)
      .attr('rx', 4)
      .attr('stroke-width', 1);
    xAxisPill
      .append('text')
      .attr('class', 'fw-trend-xaxis-pill-text')
      .attr('y', innerHeight + 17.5)
      .attr('text-anchor', 'middle')
      .attr('font-size', '9px')
      .attr('font-weight', '700')
      .attr('font-family', 'JetBrains Mono, monospace');

    // Precision 4-Spoke Crosshair Target Reticle around Snapped Coordinate
    const reticleGroup = focusLayer
      .append('g')
      .attr('class', 'fw-trend-reticle')
      .attr('opacity', 0);
    reticleGroup.append('line').attr('x1', -14).attr('x2', -7).attr('y1', 0).attr('y2', 0).attr('stroke-width', 1.4);
    reticleGroup.append('line').attr('x1', 7).attr('x2', 14).attr('y1', 0).attr('y2', 0).attr('stroke-width', 1.4);
    reticleGroup.append('line').attr('x1', 0).attr('x2', 0).attr('y1', -14).attr('y2', -7).attr('stroke-width', 1.4);
    reticleGroup.append('line').attr('x1', 0).attr('x2', 0).attr('y1', 7).attr('y2', 14).attr('stroke-width', 1.4);

    // Live SVG Top-Left Crosshair Coordinate HUD Badge (exact X timestamp + Y hit count)
    const coordHud = focusLayer
      .append('g')
      .attr('class', 'fw-trend-coord-hud')
      .attr('transform', 'translate(0, -23)')
      .attr('opacity', 0);
    coordHud
      .append('rect')
      .attr('class', 'fw-trend-coord-hud-bg')
      .attr('x', 0)
      .attr('y', 0)
      .attr('height', 16)
      .attr('rx', 4)
      .attr('stroke-width', 1);
    coordHud
      .append('text')
      .attr('class', 'fw-trend-coord-hud-text')
      .attr('x', 6)
      .attr('y', 11)
      .attr('font-size', '8.8px')
      .attr('font-weight', '700')
      .attr('font-family', 'JetBrains Mono, monospace');

    // Continuous Pointer-Tracking Overlay Rect for Zero-Gap Interactive Crosshair Scrubbing
    const bisectHour = d3.bisector<HourlyHitTrendPoint, number>((d) => d.hourIndex).center;
    const resolveNearestPoint = (event: MouseEvent | PointerEvent): HourlyHitTrendPoint | null => {
      const [mx] = d3.pointer(event);
      const rawHour = x.invert(Math.max(0, Math.min(innerWidth, mx)));
      const idx = bisectHour(visibleSeries, rawHour);
      return visibleSeries[Math.max(0, Math.min(visibleSeries.length - 1, idx))] ?? null;
    };

    const handlePointerTrack = (event: MouseEvent | PointerEvent) => {
      if (leaveTimerRef.current !== null) {
        window.clearTimeout(leaveTimerRef.current);
        leaveTimerRef.current = null;
      }
      const [rawMx, rawMy] = d3.pointer(event);
      const clampedMx = Math.max(0, Math.min(innerWidth, rawMx));
      const clampedMy = Math.max(0, Math.min(innerHeight, rawMy));
      pointerHairline.attr('x1', clampedMx).attr('x2', clampedMx).attr('opacity', 0.92);
      pointerHairlineY.attr('y1', clampedMy).attr('y2', clampedMy).attr('opacity', 0.85);
      pointerCursorDot.attr('cx', clampedMx).attr('cy', clampedMy).attr('opacity', 0.9);

      const liveYVal = Math.max(0, Math.round(y.invert(clampedMy)));
      pendingCursorYRef.current = liveYVal;
      if (cursorHudRafRef.current === null) {
        cursorHudRafRef.current = window.requestAnimationFrame(() => {
          cursorHudRafRef.current = null;
          setHoverCursorY(pendingCursorYRef.current);
        });
      }

      const pt = resolveNearestPoint(event);
      if (pt) setHoveredHourIndex(pt.hourIndex);
    };

    const handlePointerExit = () => {
      pointerHairline.attr('opacity', 0);
      pointerHairlineY.attr('opacity', 0);
      pointerCursorDot.attr('opacity', 0);
      pendingCursorYRef.current = null;
      if (cursorHudRafRef.current !== null) {
        window.cancelAnimationFrame(cursorHudRafRef.current);
        cursorHudRafRef.current = null;
      }
      setHoverCursorY(null);
      if (leaveTimerRef.current !== null) window.clearTimeout(leaveTimerRef.current);
      leaveTimerRef.current = window.setTimeout(() => {
        if (!tooltipHoverRef.current) {
          setHoveredHourIndex(null);
          if (pinnedHourIndex === null) {
            syncSlotCallbackRef.current?.(null);
          }
        }
      }, 120);
    };

    g.append('rect')
      .attr('class', 'fw-trend-scrub-surface')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', innerWidth)
      .attr('height', innerHeight)
      .attr('fill', 'transparent')
      .style('cursor', 'crosshair')
      .on('pointermove', (event: PointerEvent) => handlePointerTrack(event))
      .on('mousemove', (event: MouseEvent) => handlePointerTrack(event))
      .on('mouseleave', handlePointerExit)
      .on('pointerleave', handlePointerExit)
      .on('click', (event: MouseEvent) => {
        const pt = resolveNearestPoint(event);
        if (pt) {
          setPinnedHourIndex((prev) => (prev === pt.hourIndex ? null : pt.hourIndex));
        }
      });

    return () => {
      if (cursorHudRafRef.current !== null) {
        window.cancelAnimationFrame(cursorHudRafRef.current);
        cursorHudRafRef.current = null;
      }
    };
  }, [
    visibleSeries,
    anomalies,
    peakBreachPoint,
    avgDynamicThreshold,
    chartWidth,
    seedKey,
    windowMode,
    sigmaTolerance,
    shortUnit,
    normalizedSpikeQuery,
    filteredAnomalyIndexSet,
  ]);

  // Effect 2: Dynamically fade/show the 24-hour volumetric anomaly reference threshold layer smoothly
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    d3.select(svgEl)
      .selectAll<SVGGElement, unknown>('.fw-trend-threshold-layer')
      .transition()
      .duration(200)
      .ease(d3.easeCubicOut)
      .attr('opacity', showThresholdLine ? 1 : 0);
  }, [showThresholdLine, chartWidth, seedKey, windowMode, sigmaTolerance]);

  // Effect 3: Buttery-Smooth 60fps RAF-Interpolated Dual-Axis Crosshair + Volumetric Anomaly Coordinate Highlight
  useEffect(() => {
    const svgEl = svgRef.current;
    const scales = scalesRef.current;
    if (!svgEl || !scales) return;

    if (crosshairRafRef.current !== null) {
      window.cancelAnimationFrame(crosshairRafRef.current);
      crosshairRafRef.current = null;
    }

    const svg = d3.select(svgEl);
    const crosshairX = svg.select<SVGLineElement>('.fw-trend-crosshair-x');
    const crosshairY = svg.select<SVGLineElement>('.fw-trend-crosshair-y');
    const deltaStem = svg.select<SVGLineElement>('.fw-trend-delta-stem');
    const deltaPill = svg.select<SVGGElement>('.fw-trend-delta-pill');
    const halo = svg.select<SVGCircleElement>('.fw-trend-focus-halo');
    const dot = svg.select<SVGCircleElement>('.fw-trend-focus-dot');
    const yPill = svg.select<SVGGElement>('.fw-trend-yaxis-pill');
    const xPill = svg.select<SVGGElement>('.fw-trend-xaxis-pill');
    const reticle = svg.select<SVGGElement>('.fw-trend-reticle');
    const coordHud = svg.select<SVGGElement>('.fw-trend-coord-hud');

    // Highlight active volumetric anomaly corridor in SVG
    svg.selectAll<SVGGElement, HourlyHitTrendPoint>('.trend-anomaly-corridor').each(function (d) {
      if (!d) return;
      const corridor = d3.select(this);
      const isActiveCorridor = inspectedPoint !== null && d.hourIndex === inspectedPoint.hourIndex;
      const isDimmed = normalizedSpikeQuery && !filteredAnomalyIndexSet.has(d.hourIndex);
      corridor
        .select('.trend-anomaly-band')
        .attr('stroke-width', isActiveCorridor ? 2 : normalizedSpikeQuery && !isDimmed ? 1.5 : 0.9)
        .attr('opacity', isActiveCorridor ? 1 : isDimmed ? 0.16 : 0.82);
      corridor
        .select('.trend-anomaly-stem')
        .attr('stroke-width', isActiveCorridor ? 2.4 : 1.65)
        .attr('opacity', isActiveCorridor ? 1 : 0.78);
    });

    if (!inspectedPoint) {
      crosshairX.attr('opacity', 0);
      crosshairY.attr('opacity', 0);
      deltaStem.attr('opacity', 0);
      deltaPill.attr('opacity', 0);
      halo.attr('opacity', 0);
      dot.attr('opacity', 0);
      yPill.attr('opacity', 0);
      xPill.attr('opacity', 0);
      reticle.attr('opacity', 0);
      coordHud.attr('opacity', 0);
      crosshairPosRef.current.initialized = false;
      return;
    }

    const targetX = scales.x(inspectedPoint.hourIndex);
    const targetY = scales.y(inspectedPoint.hits);
    const thresholdY = scales.y(inspectedPoint.threshold);
    const isSpike = showThresholdLine && inspectedPoint.isAnomaly;
    const severityTheme = SEVERITY_TINT_MAP[isSpike ? inspectedPoint.severity : 'NOMINAL'];
    const isActivelyHovering = activeTooltipPoint !== null;
    const isPinned = pinnedHourIndex === inspectedPoint.hourIndex;
    const lineStroke = severityTheme.crosshairStroke;
    const pillBg = severityTheme.pillBg;
    const pillStroke = severityTheme.pillStroke;
    const pillText = severityTheme.pillText;

    // Static per-target styling & text updates
    crosshairX.attr('stroke', lineStroke).attr('opacity', isActivelyHovering ? 1 : 0.74);
    crosshairY.attr('stroke', lineStroke).attr('opacity', isActivelyHovering ? 0.94 : 0.54);
    halo
      .attr('r', isSpike ? 12 : 8.5)
      .attr('fill', severityTheme.svgPulseFill)
      .attr('stroke', severityTheme.svgStroke)
      .attr('stroke-width', 1.45)
      .attr('opacity', 1);
    reticle.attr('opacity', isActivelyHovering ? 1 : 0.68);
    reticle.selectAll('line').attr('stroke', pillStroke);
    dot
      .attr('fill', isSpike ? '#ffffff' : '#7ceeff')
      .attr('stroke', severityTheme.svgDotStroke)
      .attr('opacity', 1);

    // Update Top-Left Live Coordinate HUD Badge
    const hudMode = isPinned ? 'PIN' : isActivelyHovering ? 'XY' : 'PEAK';
    const compactHud = scales.innerWidth < 360;
    const hudLabel = compactHud
      ? `${hudMode} · ${inspectedPoint.hourLabel} · ${inspectedPoint.hits.toLocaleString()}${shortUnit}`
      : `${hudMode} · X: ${inspectedPoint.exactTimestampUtc} · Y: ${inspectedPoint.hits.toLocaleString()} ${rateUnit}`;
    const maxAllowedHudW = Math.max(120, scales.innerWidth - 142);
    const hudWidth = Math.min(maxAllowedHudW, Math.max(116, hudLabel.length * 5.35 + 12));
    coordHud.attr('opacity', 1);
    coordHud
      .select('.fw-trend-coord-hud-bg')
      .attr('width', hudWidth)
      .attr('fill', pillBg)
      .attr('stroke', pillStroke);
    coordHud.select('.fw-trend-coord-hud-text').attr('fill', pillText).text(hudLabel);

    yPill.attr('opacity', 1);
    yPill.select('.fw-trend-yaxis-pill-bg').attr('fill', pillBg).attr('stroke', pillStroke);
    yPill
      .select('.fw-trend-yaxis-pill-text')
      .attr('fill', pillText)
      .text(inspectedPoint.hits.toLocaleString());

    const tsLabel = inspectedPoint.exactTimestampUtc;
    const xPillW = Math.max(92, tsLabel.length * 5.8 + 12);
    xPill.attr('opacity', 1);
    xPill
      .select('.fw-trend-xaxis-pill-bg')
      .attr('width', xPillW)
      .attr('fill', pillBg)
      .attr('stroke', pillStroke);
    xPill.select('.fw-trend-xaxis-pill-text').attr('fill', pillText).text(tsLabel);

    const deltaLabel = `Δ +${formatCompact(inspectedPoint.excessHits)}${shortUnit} (+${inspectedPoint.zScore.toFixed(1)}σ)`;
    const deltaW = Math.max(82, deltaLabel.length * 4.9 + 10);

    const applyCrosshairCoords = (curX: number, curY: number) => {
      crosshairX.attr('x1', curX).attr('x2', curX);
      crosshairY.attr('y1', curY).attr('y2', curY);
      halo.attr('cx', curX).attr('cy', curY);
      dot.attr('cx', curX).attr('cy', curY);
      reticle.attr('transform', `translate(${curX}, ${curY})`);

      const clampedPillY = Math.max(9, Math.min(scales.innerHeight - 9, curY));
      yPill.attr('transform', `translate(0, ${clampedPillY})`);

      const xPillLeft = Math.max(0, Math.min(scales.innerWidth - xPillW, curX - xPillW / 2));
      xPill.select('.fw-trend-xaxis-pill-bg').attr('x', xPillLeft);
      xPill.select('.fw-trend-xaxis-pill-text').attr('x', xPillLeft + xPillW / 2);

      if (isSpike && thresholdY > curY + 6) {
        const midY = (curY + thresholdY) / 2;
        const deltaX =
          curX + 12 + deltaW < scales.innerWidth
            ? curX + 10
            : Math.max(4, curX - deltaW - 10);
        deltaStem
          .attr('x1', curX)
          .attr('x2', curX)
          .attr('y1', curY + 5)
          .attr('y2', thresholdY)
          .attr('stroke', severityTheme.svgStroke)
          .attr('opacity', 0.95);
        deltaPill.attr('opacity', 0.96);
        deltaPill
          .select('.fw-trend-delta-pill-bg')
          .attr('x', deltaX)
          .attr('y', midY - 7.5)
          .attr('width', deltaW)
          .attr('fill', pillBg)
          .attr('stroke', pillStroke);
        deltaPill
          .select('.fw-trend-delta-pill-text')
          .attr('x', deltaX + deltaW / 2)
          .attr('y', midY + 3)
          .attr('fill', pillText)
          .text(deltaLabel);
      } else {
        deltaStem.attr('opacity', 0);
        deltaPill.attr('opacity', 0);
      }
    };

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    if (!crosshairPosRef.current.initialized || prefersReducedMotion) {
      crosshairPosRef.current = { x: targetX, y: targetY, initialized: true };
      applyCrosshairCoords(targetX, targetY);
      return;
    }

    const animateGlide = () => {
      const pos = crosshairPosRef.current;
      const dx = targetX - pos.x;
      const dy = targetY - pos.y;
      if (Math.abs(dx) < 0.45 && Math.abs(dy) < 0.45) {
        pos.x = targetX;
        pos.y = targetY;
        applyCrosshairCoords(targetX, targetY);
        crosshairRafRef.current = null;
        return;
      }
      // Crisp exponential smoothing factor for buttery 60fps crosshair glide
      pos.x += dx * 0.34;
      pos.y += dy * 0.34;
      applyCrosshairCoords(pos.x, pos.y);
      crosshairRafRef.current = window.requestAnimationFrame(animateGlide);
    };

    crosshairRafRef.current = window.requestAnimationFrame(animateGlide);

    return () => {
      if (crosshairRafRef.current !== null) {
        window.cancelAnimationFrame(crosshairRafRef.current);
        crosshairRafRef.current = null;
      }
    };
  }, [
    inspectedPoint,
    activeTooltipPoint,
    pinnedHourIndex,
    showThresholdLine,
    chartWidth,
    windowMode,
    sigmaTolerance,
    rateUnit,
    shortUnit,
    normalizedSpikeQuery,
    filteredAnomalyIndexSet,
  ]);

  // Compute smooth floating tooltip placement inside the chart viewport
  const tooltipCoords = useMemo(() => {
    if (!activeTooltipPoint || visibleSeries.length === 0) return null;
    const minIdx = visibleSeries[0].hourIndex;
    const maxIdx = visibleSeries[visibleSeries.length - 1].hourIndex;
    const innerWidth = Math.max(160, chartWidth - CHART_MARGIN.left - CHART_MARGIN.right);
    const innerHeight = CHART_HEIGHT - CHART_MARGIN.top - CHART_MARGIN.bottom;
    const maxY = Math.max(
      (d3.max(visibleSeries, (d) => Math.max(d.hits, d.threshold)) ?? 100) * 1.18,
      windowMode === '1h' ? 40 : 200
    );

    const ratioX =
      maxIdx === minIdx ? 0.5 : (activeTooltipPoint.hourIndex - minIdx) / (maxIdx - minIdx);
    const px = CHART_MARGIN.left + ratioX * innerWidth;
    const py = CHART_MARGIN.top + innerHeight * (1 - activeTooltipPoint.hits / maxY);

    const tooltipW = 252;
    const preferLeft = px > chartWidth * 0.56;
    const clampedX = preferLeft
      ? Math.max(8, px - tooltipW - 14)
      : Math.min(Math.max(8, chartWidth - tooltipW - 8), px + 14);
    const clampedY = Math.max(4, Math.min(CHART_HEIGHT - 126, py - 56));

    return { x: clampedX, y: clampedY, point: activeTooltipPoint };
  }, [activeTooltipPoint, visibleSeries, chartWidth, windowMode]);

  const isInspectedIpQuarantined =
    inspectedPoint && quarantinedIps ? quarantinedIps.has(inspectedPoint.topSourceIp) : false;

  return (
    <div
      ref={containerRef}
      className="rounded-xl border border-slate-700/85 bg-[#070d19] p-4 space-y-3 shadow-inner"
    >
      <div
        data-testid="fw-trend-chart-header"
        className="flex flex-wrap items-start justify-between gap-2.5"
      >
        <div className="space-y-0.5 min-w-0">
          <div className="flex items-center gap-2 text-xs font-bold text-slate-50 flex-wrap">
            <Activity className="w-3.5 h-3.5 text-cyan-300 shrink-0" />
            <span>{title}</span>
            <span className="px-1.5 py-0.5 rounded border border-cyan-500/50 bg-cyan-950/75 text-cyan-200 text-[10px] font-mono font-bold tabular-nums">
              {windowMode} · {visibleSeries.length} pts
            </span>
            {showThresholdLine ? (
              <span
                className={`px-1.5 py-0.5 rounded border text-[10px] font-mono font-bold tabular-nums inline-flex items-center gap-1 ${
                  anomalies.length > 0
                    ? 'bg-rose-950/90 border-rose-500/80 text-rose-100'
                    : 'bg-emerald-950/80 border-emerald-600/70 text-emerald-200'
                }`}
              >
                {anomalies.length > 0 && (
                  <span className="w-1.5 h-1.5 rounded-full bg-rose-400 fw-surge-dot-pulse" />
                )}
                <span>
                  {anomalies.length} {anomalies.length === 1 ? 'Spike' : 'Spikes'} &gt;{' '}
                  {sigmaTolerance.toFixed(1)}σ
                </span>
              </span>
            ) : (
              <span className="px-1.5 py-0.5 rounded border border-slate-700 bg-slate-900/90 text-slate-400 text-[10px] font-mono font-semibold">
                24h Threshold Hidden
              </span>
            )}
          </div>
          {subtitle && <div className="text-[11px] font-mono text-slate-300">{subtitle}</div>}
        </div>

        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[10.5px]">
          {/* Time-Window Toggle Control (1h, 6h, 12h, 24h) */}
          <div
            role="group"
            data-testid="fw-trend-window-toggle"
            aria-label="Trend chart time window"
            title={`Dynamically filter D3.js mini-trend dataset by time window (active: ${windowMode} · ${bucketGranularityLabel})`}
            className="inline-flex items-center rounded-lg border border-cyan-500/55 bg-slate-950/95 p-0.5 shadow-[0_0_12px_rgba(6,182,212,0.18)]"
          >
            <span className="px-1.5 text-[9.5px] font-bold text-cyan-200 inline-flex items-center gap-1">
              <Clock className="w-3 h-3 text-cyan-400" />
              <span className="hidden sm:inline">Window</span>
            </span>
            {(['1h', '6h', '12h', '24h'] as TrendWindow[]).map((win) => (
              <button
                key={win}
                type="button"
                data-testid={`fw-trend-window-${win}`}
                aria-pressed={windowMode === win}
                onClick={() => setWindowMode(win)}
                className={`px-2 py-0.5 rounded-md text-[10px] font-bold transition-all tabular-nums cursor-pointer ${
                  windowMode === win
                    ? 'bg-cyan-500/35 text-cyan-50 border border-cyan-400/90 shadow-[0_0_10px_rgba(34,211,238,0.35)]'
                    : 'text-slate-300 hover:text-white hover:bg-slate-800/80 border border-transparent'
                }`}
              >
                {win}
              </button>
            ))}
          </div>

          {/* Interactive Show/Hide 24-Hour Volumetric Anomaly Threshold Reference Line Toggle */}
          <button
            type="button"
            data-testid="fw-trend-threshold-toggle"
            aria-pressed={showThresholdLine}
            onClick={() => setShowThresholdLine((prev) => !prev)}
            title={
              showThresholdLine
                ? 'Hide the 24-hour volumetric anomaly threshold reference line'
                : 'Show the 24-hour volumetric anomaly threshold reference line'
            }
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[10.5px] font-bold transition-all cursor-pointer ${
              showThresholdLine
                ? 'bg-rose-600/25 hover:bg-rose-600/35 border-rose-400/90 text-rose-100 shadow-[0_0_10px_rgba(244,63,94,0.3)]'
                : 'bg-slate-900 hover:bg-slate-800 border-slate-600 text-slate-300 hover:text-white'
            }`}
          >
            {showThresholdLine ? (
              <Eye className="w-3.5 h-3.5 text-rose-300" />
            ) : (
              <EyeOff className="w-3.5 h-3.5 text-slate-400" />
            )}
            <span
              className={`w-3 border-t-2 border-dashed inline-block ${
                showThresholdLine ? 'border-rose-400' : 'border-slate-500'
              }`}
              aria-hidden="true"
            />
            <span>{showThresholdLine ? '24h Threshold: On' : '24h Threshold: Off'}</span>
          </button>

          {/* Dynamic Volumetric Tolerance Sensitivity Selector */}
          <div
            className={`inline-flex items-center rounded-lg border p-0.5 transition-opacity ${
              showThresholdLine
                ? 'border-rose-500/45 bg-rose-950/35 opacity-100'
                : 'border-slate-800 bg-slate-950/60 opacity-45'
            }`}
            title="Adjust dynamic 24-hour volumetric anomaly tolerance threshold"
          >
            <span className="px-1.5 text-[9.5px] font-bold text-rose-200 inline-flex items-center gap-1">
              <SlidersHorizontal className="w-2.5 h-2.5 text-rose-400" />
              <span>Limit</span>
            </span>
            {([1.5, 2.0, 2.5] as ToleranceSigma[]).map((sig) => (
              <button
                key={sig}
                type="button"
                disabled={!showThresholdLine}
                onClick={() => setSigmaTolerance(sig)}
                className={`px-1.5 py-0.5 rounded text-[10px] font-bold transition-colors tabular-nums ${
                  !showThresholdLine
                    ? 'text-slate-500 cursor-not-allowed'
                    : sigmaTolerance === sig
                      ? 'bg-rose-600 text-white shadow-[0_0_8px_rgba(244,63,94,0.45)] cursor-pointer'
                      : 'text-rose-200/80 hover:text-white cursor-pointer'
                }`}
              >
                {sig.toFixed(1)}σ
              </button>
            ))}
          </div>

          {/* Automated SOC Volumetric Alerting Trigger Button */}
          <button
            type="button"
            aria-pressed={isSocAutoArmed}
            onClick={handleToggleSocAutoAlert}
            title={
              isSocAutoArmed
                ? `Automated SOC alerting armed (${sigmaTolerance.toFixed(1)}σ threshold) — click to disarm`
                : `Arm automated alerting trigger & immediately notify SOC team when volumetric traffic exceeds the 24h ${sigmaTolerance.toFixed(1)}σ threshold`
            }
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[10.5px] font-bold transition-all cursor-pointer ${
              isSocAutoArmed
                ? 'bg-amber-500/25 hover:bg-amber-500/35 border-amber-400 text-amber-100 shadow-[0_0_12px_rgba(245,158,11,0.38)]'
                : 'bg-rose-600 hover:bg-rose-500 border-rose-400 text-white shadow-[0_0_12px_rgba(244,63,94,0.38)]'
            }`}
          >
            {isSocAutoArmed ? (
              <Radio className="w-3.5 h-3.5 text-amber-300 animate-pulse" />
            ) : (
              <BellRing className="w-3.5 h-3.5" />
            )}
            <span>
              {isSocAutoArmed
                ? `SOC Auto-Alert Armed${socAlertDispatchCount > 0 ? ` (${socAlertDispatchCount})` : ''}`
                : anomalies.length > 0
                  ? `Alert SOC · ${anomalies.length} ${anomalies.length === 1 ? 'Breach' : 'Breaches'}`
                  : 'Arm SOC Auto-Alert'}
            </span>
          </button>
        </div>
      </div>

      {/* Interactive Spike Quick-Jump Pills + Dynamic Threshold Legend */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
        <div className="flex flex-wrap items-center gap-3 text-slate-300">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-3 h-0.5 bg-cyan-300 inline-block" />
            Observed {rateUnit} ({windowMode} · {bucketGranularityLabel})
          </span>
          <span
            className={`inline-flex items-center gap-1.5 transition-opacity ${
              showThresholdLine ? 'text-rose-200 font-semibold opacity-100' : 'text-slate-500 line-through opacity-60'
            }`}
          >
            <span className="w-3.5 border-t-2 border-dashed border-rose-500 inline-block" />
            Dynamic {sigmaTolerance.toFixed(1)}σ Threshold ({formatCompact(avgDynamicThreshold)}
            {shortUnit} avg)
          </span>
          <span className="inline-flex items-center gap-1.5 text-slate-400">
            <span className="w-3 border-t border-dotted border-slate-400 inline-block" />
            Rolling Baseline
          </span>
          <span
            className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-cyan-950/60 border border-cyan-500/45 text-cyan-200"
            title="Hover across the timeline for exact (X, Y) hit count coordinates; click to pin or release"
          >
            <Crosshair className="w-3 h-3 text-cyan-300" />
            <span>
              {pinnedHourIndex !== null
                ? 'Crosshair Pinned · Click to release'
                : 'Interactive D3 Crosshairs'}
            </span>
          </span>
        </div>

        {showThresholdLine && (
          <div className="flex flex-wrap items-center gap-1.5">
            {filteredAnomalies.map((spike, idx) => {
              const st = SEVERITY_TINT_MAP[spike.severity];
              const isSelectedSpike = inspectedPoint?.hourIndex === spike.hourIndex;
              return (
                <button
                  key={spike.hourIndex}
                  type="button"
                  onClick={() =>
                    setPinnedHourIndex((prev) =>
                      prev === spike.hourIndex ? null : spike.hourIndex
                    )
                  }
                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border transition-colors cursor-pointer ${
                    isSelectedSpike ? st.jumpActiveClass : st.jumpIdleClass
                  }`}
                  title={`Pin ${spike.severity} volumetric spike (${spike.threatCategoryLabel}) at ${spike.exactTimestampUtc} · IP ${spike.topSourceIp} (+${spike.zScore}σ)`}
                >
                  <AlertTriangle
                    className={`w-3 h-3 ${isSelectedSpike ? 'text-current' : st.iconTextClass}`}
                  />
                  <span>
                    {spike.severity} · {spike.hourLabel} (+{spike.zScore}σ)
                  </span>
                </button>
              );
            })}
            {normalizedSpikeQuery && filteredAnomalies.length === 0 && (
              <span className="text-[10px] font-mono text-amber-300">
                No anomaly spike coordinates match &ldquo;{spikeSearchQuery}&rdquo;
              </span>
            )}
          </div>
        )}
      </div>

      {/* Interactive Volumetric Anomaly Spike Coordinate Search & Severity Quick-Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-slate-800/95 bg-slate-950/90 px-2.5 py-1.5 font-mono text-[10.5px]">
        <div className="flex items-center gap-2 flex-1 min-w-[210px]">
          <Search className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <input
            type="text"
            value={spikeSearchQuery}
            onChange={(e) => {
              setSpikeSearchQuery(e.target.value);
              setFilteredSpikeCursor(0);
            }}
            aria-label="Filter highlighted volumetric anomaly spike coordinates"
            placeholder="Filter spike coordinates (IP, UTC time, critical / high / elevated, Z-score)..."
            className="w-full bg-transparent text-[11px] text-slate-100 placeholder:text-slate-500 focus:outline-none"
          />
          {spikeSearchQuery && (
            <button
              type="button"
              onClick={() => {
                setSpikeSearchQuery('');
                setFilteredSpikeCursor(0);
                setPinnedHourIndex(null);
              }}
              aria-label="Clear spike coordinate filter"
              className="p-0.5 rounded text-slate-400 hover:text-white cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          )}
        </div>

        <div className="flex flex-wrap items-center gap-1.5 shrink-0">
          {(['CRITICAL', 'HIGH', 'ELEVATED'] as ThreatSeverityCategory[]).map((sev) => {
            const isChipActive = normalizedSpikeQuery === sev.toLowerCase();
            const chipClasses =
              sev === 'CRITICAL'
                ? isChipActive
                  ? 'bg-rose-600 border-rose-300 text-white'
                  : 'bg-rose-950/60 border-rose-500/50 text-rose-200 hover:border-rose-400'
                : sev === 'HIGH'
                  ? isChipActive
                    ? 'bg-orange-500 border-orange-200 text-slate-950'
                    : 'bg-orange-950/60 border-orange-500/50 text-orange-200 hover:border-orange-400'
                  : isChipActive
                    ? 'bg-amber-400 border-amber-200 text-slate-950'
                    : 'bg-amber-950/60 border-amber-500/50 text-amber-200 hover:border-amber-400';
            return (
              <button
                key={sev}
                type="button"
                onClick={() => {
                  setSpikeSearchQuery((prev) =>
                    prev.trim().toLowerCase() === sev.toLowerCase() ? '' : sev.toLowerCase()
                  );
                  setFilteredSpikeCursor(0);
                }}
                className={`px-1.5 py-0.5 rounded border text-[9.5px] font-bold uppercase transition-colors cursor-pointer ${chipClasses}`}
                title={`Quick-filter ${sev.toLowerCase()} severity volumetric spike coordinates`}
              >
                {sev}
              </button>
            );
          })}

          <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-700/80 text-[10px] text-cyan-200 tabular-nums">
            {filteredAnomalies.length}/{anomalies.length} spikes
          </span>

          {normalizedSpikeQuery && filteredAnomalies.length > 1 && (
            <div className="inline-flex items-center gap-0.5">
              <button
                type="button"
                onClick={() =>
                  setFilteredSpikeCursor(
                    (c) => (c - 1 + filteredAnomalies.length) % filteredAnomalies.length
                  )
                }
                aria-label="Previous matching spike coordinate"
                className="p-0.5 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 cursor-pointer"
              >
                <ChevronLeft className="w-3 h-3" />
              </button>
              <button
                type="button"
                onClick={() =>
                  setFilteredSpikeCursor((c) => (c + 1) % filteredAnomalies.length)
                }
                aria-label="Next matching spike coordinate"
                className="p-0.5 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 cursor-pointer"
              >
                <ChevronRight className="w-3 h-3" />
              </button>
            </div>
          )}
        </div>
      </div>

      {/* Automated SOC Escalation Confirmation Banner */}
      {lastSocAlert && (
        <div
          role="alert"
          className="rounded-lg border border-amber-400/75 bg-amber-950/50 px-3 py-2 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-amber-100"
        >
          <div className="flex items-start gap-2 min-w-0">
            <BellRing className="w-4 h-4 text-amber-300 shrink-0 mt-0.5" />
            <div className="space-y-0.5 min-w-0">
              <div className="flex flex-wrap items-center gap-2">
                <span className="px-1.5 py-0.5 rounded bg-amber-500 text-slate-950 text-[9.5px] font-extrabold uppercase">
                  SOC NOTIFIED · {lastSocAlert.alertId}
                </span>
                <span className="font-bold text-white">
                  {lastSocAlert.observedHitsPerHour.toLocaleString()} {rateUnit} exceeded{' '}
                  {lastSocAlert.sigmaTolerance.toFixed(1)}σ limit (
                  {lastSocAlert.thresholdHitsPerHour.toLocaleString()}
                  {shortUnit})
                </span>
                <span className="text-rose-200 font-bold tabular-nums">
                  +{lastSocAlert.zScore}σ
                </span>
              </div>
              <div className="text-[10px] text-amber-200/90">
                Dispatched at {lastSocAlert.dispatchedAtUtc} to{' '}
                <strong className="text-amber-100">{lastSocAlert.channel}</strong> · Spike Window:{' '}
                {lastSocAlert.spikeTimestampUtc} · Origin IP:{' '}
                <strong className="text-white">{lastSocAlert.sourceIp}</strong>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-1.5 shrink-0">
            <button
              type="button"
              onClick={() => {
                const target =
                  (inspectedPoint && inspectedPoint.isAnomaly ? inspectedPoint : peakBreachPoint) ??
                  inspectedPoint;
                if (target) dispatchSocAlertForPoint(target, 'MANUAL_TRIGGER');
              }}
              className="px-2 py-1 rounded bg-rose-600 hover:bg-rose-500 border border-rose-400 text-[10px] font-bold text-white cursor-pointer transition-colors"
            >
              Escalate Again
            </button>
            {isSocAutoArmed && (
              <button
                type="button"
                onClick={() => setSocAutoArmed(false)}
                className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-600 text-[10px] font-semibold text-slate-200 cursor-pointer transition-colors"
              >
                <BellOff className="w-3 h-3 text-slate-400" />
                <span>Disarm</span>
              </button>
            )}
            <button
              type="button"
              onClick={() => setLastSocAlert(null)}
              aria-label="Dismiss SOC escalation banner"
              className="p-0.5 text-amber-200 hover:text-white cursor-pointer"
            >
              <X className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      )}

      {/* Compact Volumetric Anomaly Telemetry Summary Strip */}
      {peakPoint && (
        <div className="grid grid-cols-3 gap-2 font-mono text-[10.5px]">
          <div className="px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-800/90">
            <div className="text-[9.5px] uppercase tracking-wider text-slate-400">
              Peak Spike ({windowMode})
            </div>
            <div className="font-bold text-rose-200 tabular-nums mt-0.5">
              {peakPoint.hits.toLocaleString()} {rateUnit}{' '}
              <span className="text-amber-300">(+{peakPoint.zScore}σ)</span>
            </div>
          </div>
          <div className="px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-800/90">
            <div className="text-[9.5px] uppercase tracking-wider text-slate-400">
              Volumetric Breaches
            </div>
            <div className="font-bold text-white tabular-nums mt-0.5">
              {anomalies.length} {anomalies.length === 1 ? 'interval' : 'intervals'}{' '}
              <span className="text-rose-300">&gt; {sigmaTolerance.toFixed(1)}σ</span>
            </div>
          </div>
          <div className="px-2.5 py-1.5 rounded-lg bg-slate-950/90 border border-slate-800/90">
            <div className="text-[9.5px] uppercase tracking-wider text-slate-400">
              Avg Baseline Limit
            </div>
            <div className="font-bold text-cyan-200 tabular-nums mt-0.5">
              {avgDynamicThreshold.toLocaleString()} {rateUnit}
            </div>
          </div>
        </div>
      )}

      {/* Live Hover Crosshair Coordinate Readout Strip (X Timestamp · Y Hit Count · Cursor Y · Δ Threshold) */}
      {inspectedPoint && (() => {
        const isLiveHover = hoveredHourIndex !== null;
        const isExternalSync = !isLiveHover && externallySyncedPoint !== null;
        const isPinnedCoord = pinnedHourIndex === inspectedPoint.hourIndex;
        const isAnomalyCoord = showThresholdLine && inspectedPoint.isAnomaly;
        const deltaFromThreshold = inspectedPoint.hits - inspectedPoint.threshold;
        const coordString = `X=${inspectedPoint.exactTimestampUtc} | Y=${inspectedPoint.hits.toLocaleString()} ${rateUnit} | Baseline=${inspectedPoint.baseline.toLocaleString()} | Limit=${inspectedPoint.threshold.toLocaleString()} | Z=+${inspectedPoint.zScore}σ | Src=${inspectedPoint.topSourceIp}`;

        return (
          <div
            data-testid="fw-trend-coordinate-readout"
            data-crosshair-mode={isLiveHover ? 'hover' : isExternalSync ? 'synced' : isPinnedCoord ? 'pinned' : 'peak'}
            className={`rounded-lg border px-3 py-2 font-mono text-[10.5px] flex flex-wrap items-center justify-between gap-2 transition-colors ${
              isLiveHover || isExternalSync
                ? isAnomalyCoord
                  ? 'bg-rose-950/55 border-rose-400/80 shadow-[0_0_16px_rgba(244,63,94,0.22)]'
                  : 'bg-cyan-950/45 border-cyan-400/75 shadow-[0_0_14px_rgba(34,211,238,0.18)]'
                : isPinnedCoord
                  ? 'bg-amber-950/35 border-amber-400/65'
                  : 'bg-slate-950/90 border-slate-800/95'
            }`}
          >
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1.5 min-w-0">
              <span
                className={`inline-flex items-center gap-1.5 px-1.5 py-0.5 rounded text-[9.5px] font-extrabold uppercase tracking-wide ${
                  isLiveHover || isExternalSync
                    ? isAnomalyCoord
                      ? 'bg-rose-600 text-white'
                      : 'bg-cyan-500 text-slate-950'
                    : isPinnedCoord
                      ? 'bg-amber-400 text-slate-950'
                      : 'bg-slate-800 text-cyan-200 border border-slate-700'
                }`}
              >
                <Crosshair className={`w-3 h-3 ${isLiveHover || isExternalSync ? 'animate-pulse' : ''}`} />
                <span>
                  {isLiveHover
                    ? 'LIVE HOVER'
                    : isExternalSync
                      ? 'SYNCED XY'
                      : isPinnedCoord
                        ? 'PINNED XY'
                        : 'PEAK XY'}
                </span>
              </span>

              <span className="inline-flex items-center gap-1 text-slate-300 tabular-nums">
                <span className="text-[9.5px] font-bold uppercase text-cyan-400">X</span>
                <strong className="text-white">{inspectedPoint.exactTimestampUtc}</strong>
              </span>

              <span className="inline-flex items-center gap-1 text-slate-300 tabular-nums">
                <span className="text-[9.5px] font-bold uppercase text-cyan-400">Y</span>
                <strong className={isAnomalyCoord ? 'text-rose-200' : 'text-cyan-200'}>
                  {inspectedPoint.hits.toLocaleString()} {rateUnit}
                </strong>
              </span>

              {hoverCursorY !== null && (
                <span
                  className="inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-900/95 border border-cyan-700/60 text-cyan-200 tabular-nums text-[10px]"
                  title="Live Y-axis level directly under your mouse cursor"
                >
                  <span className="text-slate-400">Cursor Y:</span>
                  <strong>
                    {hoverCursorY.toLocaleString()}
                    {shortUnit}
                  </strong>
                </span>
              )}

              {showThresholdLine && (
                <span
                  className={`inline-flex items-center gap-1 tabular-nums font-bold ${
                    deltaFromThreshold > 0 ? 'text-rose-300' : 'text-emerald-300'
                  }`}
                >
                  <span>Δ Limit:</span>
                  <span>
                    {deltaFromThreshold > 0 ? '+' : ''}
                    {deltaFromThreshold.toLocaleString()}
                    {shortUnit} ({inspectedPoint.zScore >= 0 ? '+' : ''}
                    {inspectedPoint.zScore}σ)
                  </span>
                </span>
              )}
            </div>

            <div className="flex items-center gap-1.5 shrink-0">
              <button
                type="button"
                onClick={() =>
                  setPinnedHourIndex((prev) =>
                    prev === inspectedPoint.hourIndex ? null : inspectedPoint.hourIndex
                  )
                }
                className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-bold transition-colors cursor-pointer ${
                  isPinnedCoord
                    ? 'bg-amber-500/20 border-amber-400/80 text-amber-200 hover:bg-amber-500/30'
                    : 'bg-slate-900 border-slate-700 text-slate-300 hover:text-cyan-200 hover:border-cyan-500/60'
                }`}
                title={
                  isPinnedCoord
                    ? 'Release pinned crosshair coordinate'
                    : 'Pin current crosshair coordinate for inspection'
                }
              >
                {isPinnedCoord ? (
                  <>
                    <PinOff className="w-3 h-3 text-amber-300" />
                    <span>Unpin</span>
                  </>
                ) : (
                  <>
                    <Pin className="w-3 h-3 text-cyan-400" />
                    <span>Pin XY</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard?.writeText(coordString).catch(() => {});
                  setCopiedCoords(true);
                  window.setTimeout(() => setCopiedCoords(false), 1600);
                }}
                className="inline-flex items-center gap-1 px-2 py-0.5 rounded border border-slate-700 bg-slate-900 hover:bg-slate-800 hover:border-cyan-500/60 text-[10px] font-bold text-slate-200 transition-colors cursor-pointer"
                title="Copy exact (X, Y) crosshair coordinates to clipboard"
              >
                {copiedCoords ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3 text-cyan-400" />
                )}
                <span>{copiedCoords ? 'Copied' : 'Copy XY'}</span>
              </button>
            </div>
          </div>
        );
      })()}

      {/* Chart Canvas + Smoothly Animated High-Contrast Floating Tooltip Overlay */}
      <div className="relative">
        <svg
          ref={svgRef}
          tabIndex={0}
          onKeyDown={(e) => {
            if (visibleSeries.length === 0) return;
            const currentIdx = Math.max(
              0,
              visibleSeries.findIndex(
                (p) => p.hourIndex === (inspectedPoint?.hourIndex ?? visibleSeries[0].hourIndex)
              )
            );
            if (e.key === 'ArrowRight') {
              e.preventDefault();
              const nextPt = visibleSeries[Math.min(visibleSeries.length - 1, currentIdx + 1)];
              if (nextPt) setPinnedHourIndex(nextPt.hourIndex);
            } else if (e.key === 'ArrowLeft') {
              e.preventDefault();
              const prevPt = visibleSeries[Math.max(0, currentIdx - 1)];
              if (prevPt) setPinnedHourIndex(prevPt.hourIndex);
            } else if (e.key === 'Escape') {
              setPinnedHourIndex(null);
              setHoveredHourIndex(null);
            }
          }}
          className="w-full h-[192px] block overflow-visible focus:outline-none focus-visible:ring-1 focus-visible:ring-cyan-400/70 rounded"
          role="img"
          aria-label="Interactive D3 mini trend chart with dual-axis hover crosshairs, live coordinate readout, and 24-hour volumetric anomaly threshold line. Use Left and Right arrow keys to inspect coordinates."
        />

        {tooltipCoords && (() => {
          const isTooltipAnomaly = showThresholdLine && tooltipCoords.point.isAnomaly;
          const tooltipSeverity: ThreatSeverityCategory = isTooltipAnomaly
            ? tooltipCoords.point.severity
            : 'NOMINAL';
          const tint = SEVERITY_TINT_MAP[tooltipSeverity];
          const matchPosition = normalizedSpikeQuery
            ? filteredAnomalies.findIndex((p) => p.hourIndex === tooltipCoords.point.hourIndex)
            : -1;

          const mlBreakdown = tooltipCoords.point.mlEnsembleBreakdown;
          const mlPct = tooltipCoords.point.mlConfidencePct;
          const mlBadgeTone =
            mlPct >= 95
              ? 'bg-emerald-950/90 border-emerald-400/75 text-emerald-100 hover:border-emerald-300'
              : mlPct >= 90
                ? 'bg-cyan-950/90 border-cyan-400/75 text-cyan-100 hover:border-cyan-300'
                : 'bg-amber-950/90 border-amber-400/75 text-amber-100 hover:border-amber-300';
          const mlBarColor =
            mlPct >= 95
              ? 'bg-emerald-400'
              : mlPct >= 90
                ? 'bg-cyan-400'
                : 'bg-amber-400';

          return (
            <div
              role="status"
              aria-live="polite"
              onMouseEnter={() => {
                tooltipHoverRef.current = true;
                if (leaveTimerRef.current !== null) {
                  window.clearTimeout(leaveTimerRef.current);
                  leaveTimerRef.current = null;
                }
              }}
              onMouseLeave={() => {
                tooltipHoverRef.current = false;
                setHoveredHourIndex(null);
              }}
              style={{
                transform: `translate3d(${tooltipCoords.x}px, ${tooltipCoords.y}px, 0)`,
              }}
              className={`fw-trend-floating-tooltip pointer-events-auto absolute top-0 left-0 z-20 w-[274px] rounded-xl p-2.5 text-[11px] font-mono backdrop-blur-md ${tint.tooltipSurface}`}
            >
              {/* Severity-Tinted Status Header */}
              <div className="flex items-center justify-between gap-2 pb-1.5 mb-1.5 border-b border-slate-700/80">
                {isTooltipAnomaly ? (
                  <span
                    className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded text-[9.5px] font-extrabold uppercase tracking-wide ${tint.badgeClass}`}
                  >
                    <Flame className="w-3 h-3 shrink-0" />
                    <span>{tint.label}</span>
                  </span>
                ) : (
                  <span
                    className={`inline-flex items-center gap-1.5 px-1.5 py-0.5 rounded text-[9.5px] font-bold uppercase tracking-wide ${tint.badgeClass}`}
                  >
                    <span className="w-1.5 h-1.5 rounded-full bg-cyan-300" />
                    <span>{showThresholdLine ? 'WITHIN TOLERANCE' : 'TIMELINE SAMPLE'}</span>
                  </span>
                )}
                <span className="text-[10px] font-bold text-slate-100 tabular-nums whitespace-nowrap">
                  {tooltipCoords.point.exactTimestampUtc}
                </span>
              </div>

              {/* Active Search Filter Coordinate Match Chip */}
              {matchPosition >= 0 && (
                <div className="mb-1.5 px-2 py-0.5 rounded bg-cyan-950/90 border border-cyan-400/70 flex items-center justify-between text-[9.5px] text-cyan-100">
                  <span className="font-bold uppercase">Filtered Coordinate</span>
                  <span className="tabular-nums font-extrabold">
                    Match {matchPosition + 1} of {filteredAnomalies.length}
                  </span>
                </div>
              )}

              {/* Severity-Tinted Volumetric Surge Excess Banner */}
              {isTooltipAnomaly && (
                <div
                  className={`mb-1.5 px-2 py-1 rounded-md border flex items-center justify-between gap-2 text-[10px] ${tint.surgeBannerClass}`}
                >
                  <span className="font-extrabold tabular-nums">
                    +{tooltipCoords.point.excessHits.toLocaleString()} {rateUnit}
                  </span>
                  <span className={`font-extrabold tabular-nums ${tint.zScoreTextClass}`}>
                    +{tooltipCoords.point.zScore}σ · {tooltipCoords.point.severity}
                  </span>
                </div>
              )}

              {/* Interactive ML Threat Confidence Score Badge */}
              <div className="mb-1.5">
                <button
                  type="button"
                  aria-expanded={showMlConfidenceBreakdown}
                  onClick={(e) => {
                    e.stopPropagation();
                    setPinnedHourIndex(tooltipCoords.point.hourIndex);
                    setShowMlConfidenceBreakdown((prev) => !prev);
                  }}
                  title="Click to inspect ML ensemble threat validation accuracy breakdown"
                  className={`w-full px-2 py-1 rounded-md border transition-all cursor-pointer text-left ${mlBadgeTone}`}
                >
                  <div className="flex items-center justify-between gap-1.5 text-[10px]">
                    <span className="inline-flex items-center gap-1 font-bold uppercase tracking-tight">
                      <BrainCircuit className="w-3 h-3 shrink-0" />
                      <span>ML Confidence</span>
                    </span>
                    <span className="inline-flex items-center gap-1 font-extrabold tabular-nums">
                      <span>{mlPct.toFixed(1)}%</span>
                      {showMlConfidenceBreakdown ? (
                        <ChevronUp className="w-3 h-3" />
                      ) : (
                        <ChevronDown className="w-3 h-3" />
                      )}
                    </span>
                  </div>
                  <div className="mt-1 h-1 w-full rounded-full bg-slate-900/90 overflow-hidden">
                    <div
                      className={`h-full rounded-full transition-all duration-300 ${mlBarColor}`}
                      style={{ width: `${Math.min(100, Math.max(10, mlPct))}%` }}
                    />
                  </div>
                </button>

                {showMlConfidenceBreakdown && (
                  <div className="mt-1 px-2 py-1.5 rounded-md bg-slate-950/95 border border-slate-700/90 space-y-1 text-[9.5px] tabular-nums">
                    <div className="flex items-center justify-between gap-1.5 text-emerald-300 font-bold pb-0.5 border-b border-slate-800">
                      <span className="inline-flex items-center gap-1">
                        <ShieldCheck className="w-3 h-3" />
                        <span>{mlBreakdown.verdict}</span>
                      </span>
                      <span className="text-slate-400">FPR {mlBreakdown.falsePositiveRatePct}%</span>
                    </div>
                    <div className="flex items-center justify-between text-slate-300">
                      <span>IsolationForest Model</span>
                      <span className="font-bold text-white">{mlBreakdown.isolationForest}%</span>
                    </div>
                    <div className="flex items-center justify-between text-slate-300">
                      <span>Volumetric Z-Ensemble</span>
                      <span className="font-bold text-white">{mlBreakdown.volumetricZModel}%</span>
                    </div>
                    <div className="flex items-center justify-between text-slate-300">
                      <span>Origin Entropy Score</span>
                      <span className="font-bold text-white">{mlBreakdown.originEntropy}%</span>
                    </div>
                  </div>
                )}
              </div>

              {/* Threat Severity Classification Subtitle */}
              {isTooltipAnomaly && (
                <div className="mb-1.5 text-[10px] text-slate-200 flex items-center justify-between gap-2">
                  <span className="text-slate-400">Category</span>
                  <span className={`font-bold text-right ${tint.hitsTextClass}`}>
                    {tooltipCoords.point.threatCategoryLabel}
                  </span>
                </div>
              )}

              {/* High-Contrast Tabular Metrics Grid */}
              <div className="grid grid-cols-2 gap-x-2 gap-y-1 text-[10.5px] tabular-nums">
                <span className="text-slate-300">Exact Hits</span>
                <span className={`text-right font-extrabold ${tint.hitsTextClass}`}>
                  {tooltipCoords.point.hits.toLocaleString()} {rateUnit}
                </span>

                {showThresholdLine && (
                  <>
                    <span className="text-slate-300">Dynamic {sigmaTolerance.toFixed(1)}σ Limit</span>
                    <span className="text-right font-bold text-rose-300">
                      {tooltipCoords.point.threshold.toLocaleString()}
                      {shortUnit}
                    </span>
                  </>
                )}

                <span className="text-slate-300">Diurnal Baseline</span>
                <span className="text-right text-slate-200">
                  {tooltipCoords.point.baseline.toLocaleString()}
                  {shortUnit}
                </span>

                <span className="text-slate-300">Top Source IP</span>
                <span className="text-right font-bold text-amber-300 truncate">
                  {tooltipCoords.point.topSourceIp}
                </span>
              </div>

              {/* Exact Crosshair Coordinate Pair + Instant Tooltip Source IP Quarantine */}
              <div className="mt-2 pt-1.5 border-t border-slate-700/80 space-y-1.5">
                <div className="flex items-center justify-between gap-2 text-[9.5px] text-cyan-200 tabular-nums">
                  <span className="inline-flex items-center gap-1 uppercase text-slate-400 font-bold">
                    <Crosshair className="w-2.5 h-2.5 text-cyan-400" />
                    <span>Coord (X, Y)</span>
                  </span>
                  <span className="font-bold text-white truncate">
                    ({tooltipCoords.point.hourLabel}, {tooltipCoords.point.hits.toLocaleString()})
                  </span>
                </div>
                {onQuickQuarantineSpikeIp && (() => {
                  const isTipIpQuarantined = quarantinedIps
                    ? quarantinedIps.has(tooltipCoords.point.topSourceIp)
                    : false;
                  return (
                    <button
                      type="button"
                      disabled={isTipIpQuarantined}
                      onClick={(e) => {
                        e.stopPropagation();
                        onQuickQuarantineSpikeIp(
                          tooltipCoords.point.topSourceIp,
                          `${windowMode} Hover Crosshair Quarantine (${tooltipCoords.point.hits.toLocaleString()} ${rateUnit} at ${tooltipCoords.point.exactTimestampUtc})`
                        );
                      }}
                      className={`w-full inline-flex items-center justify-center gap-1.5 px-2 py-1 rounded-md border text-[10px] font-bold transition-all ${
                        isTipIpQuarantined
                          ? 'bg-emerald-950/90 border-emerald-500/75 text-emerald-200 cursor-default'
                          : 'bg-rose-600 hover:bg-rose-500 border-rose-400 text-white shadow-[0_0_10px_rgba(244,63,94,0.42)] cursor-pointer'
                      }`}
                    >
                      {isTipIpQuarantined ? (
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <ShieldBan className="w-3 h-3" />
                      )}
                      <span>
                        {isTipIpQuarantined
                          ? `Quarantined · ${tooltipCoords.point.topSourceIp}`
                          : `Quarantine ${tooltipCoords.point.topSourceIp}`}
                      </span>
                    </button>
                  );
                })()}
              </div>
            </div>
          );
        })()}
      </div>

      {/* Interactive Scrubbing Readout + Direct Spike IP Quarantine */}
      <div className="pt-2.5 border-t border-slate-800/90 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
        {inspectedPoint && (
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-100">
            <span className="font-bold text-cyan-300 tabular-nums">
              {inspectedPoint.exactTimestampUtc}
            </span>
            <span className="tabular-nums font-bold text-white">
              {inspectedPoint.hits.toLocaleString()} {rateUnit}
            </span>
            {showThresholdLine && (
              <span className="tabular-nums text-rose-300">
                Limit: {inspectedPoint.threshold.toLocaleString()}
                {shortUnit}
              </span>
            )}
            <span
              className={`tabular-nums font-semibold ${
                showThresholdLine && inspectedPoint.isAnomaly ? 'text-rose-200' : 'text-emerald-300'
              }`}
            >
              {showThresholdLine && inspectedPoint.isAnomaly
                ? `Spike +${inspectedPoint.excessHits.toLocaleString()}${shortUnit} (+${inspectedPoint.zScore}σ)`
                : `Baseline ${inspectedPoint.baseline.toLocaleString()}${shortUnit}`}
            </span>
            <span className="text-slate-300">
              Src: <strong className="text-amber-300">{inspectedPoint.topSourceIp}</strong>
            </span>
          </div>
        )}

        {inspectedPoint && onQuickQuarantineSpikeIp && (
          <button
            type="button"
            disabled={isInspectedIpQuarantined}
            onClick={() =>
              onQuickQuarantineSpikeIp(
                inspectedPoint.topSourceIp,
                inspectedPoint.isAnomaly
                  ? `${windowMode} Volumetric Anomaly Spike (+${inspectedPoint.zScore}σ · +${inspectedPoint.excessHits.toLocaleString()} ${rateUnit} above ${sigmaTolerance.toFixed(1)}σ limit on ${inspectedPoint.dominantRule})`
                  : `${windowMode} Trend Inspection Quarantine (${inspectedPoint.hits.toLocaleString()} ${rateUnit} on ${inspectedPoint.dominantRule})`
              )
            }
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded border text-[10.5px] font-bold transition-all ${
              isInspectedIpQuarantined
                ? 'bg-emerald-950/85 border-emerald-500/75 text-emerald-200 cursor-default'
                : 'bg-rose-600 hover:bg-rose-500 border-rose-400 text-white shadow-[0_0_12px_rgba(244,63,94,0.35)] cursor-pointer'
            }`}
          >
            {isInspectedIpQuarantined ? (
              <CheckCircle2 className="w-3 h-3 text-emerald-400" />
            ) : (
              <ShieldBan className="w-3 h-3" />
            )}
            <span>
              {isInspectedIpQuarantined
                ? 'Quarantined · Global Deny List'
                : `Quarantine ${inspectedPoint.topSourceIp} → Deny List`}
            </span>
          </button>
        )}
      </div>

      {/* Detected 24h Volumetric Anomaly Spikes Quick-Inspect & Direct Quarantine Strip */}
      {showThresholdLine && filteredAnomalies.length > 0 && (
        <div
          data-testid="fw-trend-anomaly-strip"
          className="pt-2 border-t border-slate-800/80 space-y-1.5"
        >
          <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
            <span className="inline-flex items-center gap-1.5 uppercase tracking-wider font-bold text-rose-200">
              <Flame className="w-3 h-3 text-rose-400" />
              <span>
                Detected {windowMode} Volumetric Anomalies ({filteredAnomalies.length})
              </span>
            </span>
            <span>Click any spike to lock crosshair or quarantine source IP</span>
          </div>
          <div className="grid grid-cols-1 md:grid-cols-2 gap-1.5 font-mono text-[10px]">
            {filteredAnomalies.map((spike) => {
              const st = SEVERITY_TINT_MAP[spike.severity];
              const isFocused = inspectedPoint?.hourIndex === spike.hourIndex;
              const isSpikeQuarantined = quarantinedIps
                ? quarantinedIps.has(spike.topSourceIp)
                : false;
              return (
                <div
                  key={`anomaly-card-${spike.hourIndex}`}
                  onClick={() => setPinnedHourIndex(spike.hourIndex)}
                  role="button"
                  tabIndex={0}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setPinnedHourIndex(spike.hourIndex);
                    }
                  }}
                  className={`flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-lg border transition-all cursor-pointer ${
                    isFocused
                      ? 'bg-rose-950/60 border-rose-400/85 shadow-[0_0_12px_rgba(244,63,94,0.22)]'
                      : 'bg-slate-950/85 border-slate-800/90 hover:border-rose-500/60'
                  }`}
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-1.5 flex-wrap">
                      <span
                        className={`px-1 py-0.5 rounded text-[8.5px] font-extrabold uppercase ${st.badgeClass}`}
                      >
                        {spike.severity}
                      </span>
                      <span className="font-bold text-white tabular-nums">
                        {spike.exactTimestampUtc}
                      </span>
                      <span className="text-rose-200 font-bold tabular-nums">
                        {spike.hits.toLocaleString()}
                        {shortUnit} (+{spike.zScore}σ)
                      </span>
                    </div>
                    <div className="text-[9.5px] text-slate-300 truncate">
                      {spike.threatCategoryLabel} · Src:{' '}
                      <strong className="text-amber-300">{spike.topSourceIp}</strong>
                    </div>
                  </div>
                  {onQuickQuarantineSpikeIp && (
                    <button
                      type="button"
                      disabled={isSpikeQuarantined}
                      onClick={(e) => {
                        e.stopPropagation();
                        onQuickQuarantineSpikeIp(
                          spike.topSourceIp,
                          `${windowMode} ${spike.severity} Volumetric Anomaly (+${spike.zScore}σ · ${spike.hits.toLocaleString()} ${rateUnit})`
                        );
                      }}
                      className={`shrink-0 inline-flex items-center gap-1 px-2 py-1 rounded border text-[9.5px] font-bold transition-all ${
                        isSpikeQuarantined
                          ? 'bg-emerald-950/90 border-emerald-500/75 text-emerald-200 cursor-default'
                          : 'bg-rose-600 hover:bg-rose-500 border-rose-400 text-white cursor-pointer'
                      }`}
                    >
                      {isSpikeQuarantined ? (
                        <CheckCircle2 className="w-3 h-3 text-emerald-400" />
                      ) : (
                        <ShieldBan className="w-3 h-3" />
                      )}
                      <span>{isSpikeQuarantined ? 'Denied' : 'Deny IP'}</span>
                    </button>
                  )}
                </div>
              );
            })}
          </div>
        </div>
      )}
    </div>
  );
};
