import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Cpu,
  Download,
  Film,
  Pause,
  Play,
  RotateCcw,
  Thermometer,
  Zap,
} from 'lucide-react';
import { HsmClusterPartitionNode, MECHANISM_LABELS } from '../utils/hsmClusterCrypto';
import { encodeAnimatedGif } from '../lib/gifEncoder';

interface LunaPartitionMeta {
  nodeId: string;
  partitionLabel: string;
  site: string;
  slotId: string;
  color: string;
  baseLatencyMs: number;
  baseOpsPerSec: number;
  baseTempC: number;
  baseBatteryV: number;
}

interface LatencySample {
  tick: number;
  timestampUtc: string;
  latencies: Record<string, number>;
  ops: Record<string, number>;
  temps: Record<string, number>;
  queueDepth: number;
  activeNtlsSessions: number;
  asicUtilPct: number;
}

interface LunaHsmHardwarePerfMonitorProps {
  nodes?: HsmClusterPartitionNode[];
  compact?: boolean;
}

const LUNA_PARTITIONS: LunaPartitionMeta[] = [
  {
    nodeId: 'LUNA7-PAR-01',
    partitionLabel: 'LUNA_PQC_ROOT_PAR01',
    site: 'Paris PA4',
    slotId: '0x0001',
    color: '#22d3ee',
    baseLatencyMs: 0.54,
    baseOpsPerSec: 18400,
    baseTempC: 41.2,
    baseBatteryV: 3.31,
  },
  {
    nodeId: 'LUNA7-FRA-02',
    partitionLabel: 'LUNA_TLS_EDGE_FRA02',
    site: 'Frankfurt FRA14',
    slotId: '0x0002',
    color: '#34d399',
    baseLatencyMs: 0.72,
    baseOpsPerSec: 15900,
    baseTempC: 42.6,
    baseBatteryV: 3.29,
  },
  {
    nodeId: 'LUNA7-NYC-03',
    partitionLabel: 'LUNA_DNSSEC_NYC03',
    site: 'New York NY5',
    slotId: '0x0003',
    color: '#fbbf24',
    baseLatencyMs: 0.96,
    baseOpsPerSec: 12850,
    baseTempC: 40.4,
    baseBatteryV: 3.30,
  },
];

const SLA_CEILING_MS = 2.5;
const HISTORY_LEN = 36;

function percentile(values: number[], pct: number): number {
  if (values.length === 0) return 0;
  const sorted = [...values].sort((a, b) => a - b);
  const idx = Math.min(sorted.length - 1, Math.max(0, Math.floor((pct / 100) * sorted.length)));
  return sorted[idx];
}

function easeOutCubic(t: number): number {
  const clamped = Math.max(0, Math.min(1, t));
  return 1 - Math.pow(1 - clamped, 3);
}

function buildSmoothSplinePath(pts: Array<{ x: number; y: number }>): string {
  if (pts.length === 0) return '';
  if (pts.length === 1) return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  if (pts.length === 2) {
    return `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)} L ${pts[1].x.toFixed(1)} ${pts[1].y.toFixed(1)}`;
  }

  let d = `M ${pts[0].x.toFixed(1)} ${pts[0].y.toFixed(1)}`;
  const tension = 0.22;
  for (let i = 0; i < pts.length - 1; i++) {
    const p0 = pts[Math.max(0, i - 1)];
    const p1 = pts[i];
    const p2 = pts[i + 1];
    const p3 = pts[Math.min(pts.length - 1, i + 2)];

    const cp1x = p1.x + (p2.x - p0.x) * tension;
    const cp1y = p1.y + (p2.y - p0.y) * tension;
    const cp2x = p2.x - (p3.x - p1.x) * tension;
    const cp2y = p2.y - (p3.y - p1.y) * tension;

    d += ` C ${cp1x.toFixed(1)} ${cp1y.toFixed(1)}, ${cp2x.toFixed(1)} ${cp2y.toFixed(1)}, ${p2.x.toFixed(1)} ${p2.y.toFixed(1)}`;
  }
  return d;
}

function buildLinearPath(pts: Array<{ x: number; y: number }>): string {
  if (pts.length === 0) return '';
  return `M ${pts.map((pt) => `${pt.x.toFixed(1)} ${pt.y.toFixed(1)}`).join(' L ')}`;
}

function generateSample(
  tick: number,
  spikeTicksRemaining: number,
  rotatingNodeIds: Set<string>,
  timestampMs: number
): LatencySample {
  const latencies: Record<string, number> = {};
  const ops: Record<string, number> = {};
  const temps: Record<string, number> = {};
  const spikeFactor = spikeTicksRemaining > 0 ? 1.85 : 1.0;

  let totalOps = 0;
  LUNA_PARTITIONS.forEach((part, idx) => {
    const wave = Math.sin((tick + idx * 5) * 0.42) * 0.14 + Math.cos((tick + idx * 3) * 0.21) * 0.08;
    const jitter = (Math.random() - 0.45) * 0.16;
    const rotatingBump = rotatingNodeIds.has(part.nodeId) ? 0.62 : 0;
    const lat = Math.max(
      0.18,
      Math.min(3.15, (part.baseLatencyMs + wave + jitter) * spikeFactor + rotatingBump)
    );
    latencies[part.nodeId] = Number(lat.toFixed(2));

    const partOps = Math.round(
      part.baseOpsPerSec * (spikeTicksRemaining > 0 ? 1.32 : 1.0) +
        Math.sin((tick + idx * 2) * 0.35) * 950 +
        (Math.random() - 0.5) * 650
    );
    ops[part.nodeId] = Math.max(2400, partOps);
    totalOps += ops[part.nodeId];

    const temp =
      part.baseTempC +
      (spikeTicksRemaining > 0 ? 3.4 : 0) +
      Math.sin((tick + idx) * 0.18) * 0.9 +
      (rotatingNodeIds.has(part.nodeId) ? 1.5 : 0);
    temps[part.nodeId] = Number(temp.toFixed(1));
  });

  const asicUtilPct = Math.min(97, Math.max(24, Math.round((totalOps / 72000) * 100)));
  const queueDepth = Math.max(
    1,
    Math.round((spikeTicksRemaining > 0 ? 22 : 4) + Math.random() * 5 + rotatingNodeIds.size * 6)
  );
  const activeNtlsSessions = Math.round(
    148 + Math.sin(tick * 0.25) * 14 + (spikeTicksRemaining > 0 ? 48 : 0)
  );

  return {
    tick,
    timestampUtc: new Date(timestampMs).toISOString(),
    latencies,
    ops,
    temps,
    queueDepth,
    activeNtlsSessions,
    asicUtilPct,
  };
}

function buildInitialHistory(): LatencySample[] {
  const now = Date.now();
  const emptySet = new Set<string>();
  const list: LatencySample[] = [];
  for (let i = HISTORY_LEN - 1; i >= 0; i--) {
    list.push(generateSample(HISTORY_LEN - i, 0, emptySet, now - i * 1500));
  }
  return list;
}

export const LunaHsmHardwarePerfMonitor: React.FC<LunaHsmHardwarePerfMonitorProps> = ({
  nodes = [],
  compact = false,
}) => {
  const [samples, setSamples] = useState<LatencySample[]>(() => buildInitialHistory());
  const [renderedSamples, setRenderedSamples] = useState<LatencySample[]>(() => samples);
  const [isRunning, setIsRunning] = useState<boolean>(true);
  const [intervalMs, setIntervalMs] = useState<number>(1500);
  const [focusedPartition, setFocusedPartition] = useState<string>('ALL');
  const [curveMode, setCurveMode] = useState<'smooth' | 'linear'>('smooth');
  const [hoverIdx, setHoverIdx] = useState<number | null>(null);
  const [spikeTicks, setSpikeTicks] = useState<number>(0);
  const [isExportingGif, setIsExportingGif] = useState<boolean>(false);
  const [exportNotice, setExportNotice] = useState<string | null>(null);
  const [smoothMetrics, setSmoothMetrics] = useState<{
    asicUtilPct: number;
    aggregateOps: number;
    peakTempC: number;
    activeNtlsSessions: number;
    queueDepth: number;
  }>({
    asicUtilPct: 62,
    aggregateOps: 47150,
    peakTempC: 42.6,
    activeNtlsSessions: 148,
    queueDepth: 5,
  });

  const svgRef = useRef<SVGSVGElement | null>(null);
  const tickCounterRef = useRef<number>(HISTORY_LEN + 1);
  const spikeRef = useRef<number>(spikeTicks);
  spikeRef.current = spikeTicks;
  const prevRenderedSamplesRef = useRef<LatencySample[]>(samples);
  const prevMetricsRef = useRef(smoothMetrics);

  const rotatingNodeIds = useMemo(
    () => new Set(nodes.filter((n) => n.haState === 'ROTATING').map((n) => n.id)),
    [nodes]
  );
  const rotatingRef = useRef<Set<string>>(rotatingNodeIds);
  rotatingRef.current = rotatingNodeIds;

  useEffect(() => {
    if (!isRunning) return;
    const timer = window.setInterval(() => {
      const nextTick = tickCounterRef.current++;
      const currentSpike = spikeRef.current;
      const sample = generateSample(nextTick, currentSpike, rotatingRef.current, Date.now());
      setSamples((prev) => [...prev.slice(-(HISTORY_LEN - 1)), sample]);
      if (currentSpike > 0) {
        setSpikeTicks((s) => Math.max(0, s - 1));
      }
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [isRunning, intervalMs]);

  const latest = samples[samples.length - 1];

  const visiblePartitions = useMemo(
    () =>
      focusedPartition === 'ALL'
        ? LUNA_PARTITIONS
        : LUNA_PARTITIONS.filter((p) => p.nodeId === focusedPartition),
    [focusedPartition]
  );

  const aggregateOps = useMemo(() => {
    if (!latest) return 0;
    return visiblePartitions.reduce((acc, p) => acc + (latest.ops[p.nodeId] || 0), 0);
  }, [latest, visiblePartitions]);

  const peakTempC = useMemo(() => {
    if (!latest) return 41.0;
    return Math.max(...visiblePartitions.map((p) => latest.temps[p.nodeId] || p.baseTempC));
  }, [latest, visiblePartitions]);

  // Smooth 60fps requestAnimationFrame interpolation for time-series paths & hardware KPIs
  useEffect(() => {
    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    const targetMetrics = {
      asicUtilPct: latest?.asicUtilPct ?? 62,
      aggregateOps,
      peakTempC,
      activeNtlsSessions: latest?.activeNtlsSessions ?? 148,
      queueDepth: latest?.queueDepth ?? 4,
    };

    if (reducedMotion || prevRenderedSamplesRef.current.length !== samples.length) {
      prevRenderedSamplesRef.current = samples;
      prevMetricsRef.current = targetMetrics;
      setRenderedSamples(samples);
      setSmoothMetrics(targetMetrics);
      return;
    }

    const fromSamples = prevRenderedSamplesRef.current;
    const fromMetrics = prevMetricsRef.current;
    const durationMs = Math.min(540, Math.max(280, Math.round(intervalMs * 0.42)));
    const startTime = performance.now();
    let rafId = 0;

    const animateFrame = (now: number) => {
      const progress = Math.min(1, (now - startTime) / durationMs);
      const eased = easeOutCubic(progress);

      const interpolatedSamples: LatencySample[] = samples.map((targetS, idx) => {
        const prevS = fromSamples[idx] ?? targetS;
        const lat: Record<string, number> = {};
        LUNA_PARTITIONS.forEach((p) => {
          const v0 = prevS.latencies[p.nodeId] ?? p.baseLatencyMs;
          const v1 = targetS.latencies[p.nodeId] ?? p.baseLatencyMs;
          lat[p.nodeId] = v0 + (v1 - v0) * eased;
        });
        return {
          ...targetS,
          latencies: lat,
        };
      });

      const interpolatedMetrics = {
        asicUtilPct: fromMetrics.asicUtilPct + (targetMetrics.asicUtilPct - fromMetrics.asicUtilPct) * eased,
        aggregateOps: fromMetrics.aggregateOps + (targetMetrics.aggregateOps - fromMetrics.aggregateOps) * eased,
        peakTempC: fromMetrics.peakTempC + (targetMetrics.peakTempC - fromMetrics.peakTempC) * eased,
        activeNtlsSessions:
          fromMetrics.activeNtlsSessions +
          (targetMetrics.activeNtlsSessions - fromMetrics.activeNtlsSessions) * eased,
        queueDepth: fromMetrics.queueDepth + (targetMetrics.queueDepth - fromMetrics.queueDepth) * eased,
      };

      prevRenderedSamplesRef.current = interpolatedSamples;
      prevMetricsRef.current = interpolatedMetrics;
      setRenderedSamples(interpolatedSamples);
      setSmoothMetrics(interpolatedMetrics);

      if (progress < 1) {
        rafId = window.requestAnimationFrame(animateFrame);
      }
    };

    rafId = window.requestAnimationFrame(animateFrame);
    return () => window.cancelAnimationFrame(rafId);
  }, [samples, latest, aggregateOps, peakTempC, intervalMs]);

  const inspected = hoverIdx !== null && samples[hoverIdx] ? samples[hoverIdx] : latest;

  const maxChartLatency = useMemo(() => {
    let maxVal = SLA_CEILING_MS + 0.35;
    for (const s of samples) {
      for (const p of visiblePartitions) {
        const v = s.latencies[p.nodeId] || 0;
        if (v > maxVal) maxVal = v;
      }
    }
    return Number((Math.ceil(maxVal * 2) / 2).toFixed(1));
  }, [samples, visiblePartitions]);

  const partitionStats = useMemo(() => {
    return LUNA_PARTITIONS.map((part) => {
      const vals = samples.map((s) => s.latencies[part.nodeId] || part.baseLatencyMs);
      const liveNode = nodes.find((n) => n.id === part.nodeId);
      return {
        ...part,
        currentMs: latest?.latencies[part.nodeId] ?? part.baseLatencyMs,
        p50Ms: percentile(vals, 50),
        p95Ms: percentile(vals, 95),
        p99Ms: percentile(vals, 99),
        maxMs: Math.max(...vals),
        opsPerSec: latest?.ops[part.nodeId] ?? part.baseOpsPerSec,
        tempC: latest?.temps[part.nodeId] ?? part.baseTempC,
        batteryV: liveNode?.batteryVolts ?? part.baseBatteryV,
        epoch: liveNode?.keyEpoch ?? 42,
        mechanism: liveNode ? MECHANISM_LABELS[liveNode.mechanism] : 'ML-KEM-1024 / PKCS#11',
      };
    });
  }, [latest, nodes, samples]);

  const handleExportSvg = useCallback(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;
    const cloned = svgEl.cloneNode(true) as SVGSVGElement;
    cloned.setAttribute('xmlns', 'http://www.w3.org/2000/svg');
    const bg = document.createElementNS('http://www.w3.org/2000/svg', 'rect');
    bg.setAttribute('width', '100%');
    bg.setAttribute('height', '100%');
    bg.setAttribute('fill', '#020617');
    cloned.insertBefore(bg, cloned.firstChild);
    const serialized = new XMLSerializer().serializeToString(cloned);
    const blob = new Blob([serialized], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `thales-luna-hsm7-latency-${new Date().toISOString().slice(0, 10)}.svg`;
    a.click();
    URL.revokeObjectURL(url);
    setExportNotice('Exported Thales Luna HSM-7 transaction latency chart as standalone vector SVG.');
    setTimeout(() => setExportNotice(null), 3500);
  }, []);

  const handleExportAnimatedGif = useCallback(() => {
    setIsExportingGif(true);
    try {
      const width = 640;
      const height = 280;
      const canvas = document.createElement('canvas');
      canvas.width = width;
      canvas.height = height;
      const ctx = canvas.getContext('2d');
      if (!ctx) return;

      const frames: ImageData[] = [];
      const totalFrames = 14;
      const padL = 52;
      const padR = 24;
      const padT = 46;
      const padB = 34;
      const plotW = width - padL - padR;
      const plotH = height - padT - padB;

      for (let f = 0; f < totalFrames; f++) {
        ctx.fillStyle = '#020617';
        ctx.fillRect(0, 0, width, height);

        // Header bar
        ctx.fillStyle = '#0f172a';
        ctx.fillRect(0, 0, width, 34);
        ctx.fillStyle = '#22d3ee';
        ctx.font = 'bold 12px monospace';
        ctx.fillText('THALES LUNA HSM-7 · KEY-PARTITION TRANSACTION LATENCY (ms)', 14, 21);
        ctx.fillStyle = '#94a3b8';
        ctx.font = '11px monospace';
        ctx.fillText(`FRAME ${String(f + 1).padStart(2, '0')}/${totalFrames}`, width - 92, 21);

        // Gridlines & SLA ceiling
        ctx.strokeStyle = '#1e293b';
        ctx.lineWidth = 1;
        for (let g = 0; g <= 4; g++) {
          const gy = padT + (plotH * g) / 4;
          ctx.beginPath();
          ctx.moveTo(padL, gy);
          ctx.lineTo(width - padR, gy);
          ctx.stroke();
          const val = (maxChartLatency * (1 - g / 4)).toFixed(1);
          ctx.fillStyle = '#64748b';
          ctx.font = '10px monospace';
          ctx.fillText(`${val}ms`, 8, gy + 3);
        }

        const slaY = padT + plotH * (1 - SLA_CEILING_MS / maxChartLatency);
        ctx.strokeStyle = '#f43f5e';
        ctx.setLineDash([5, 4]);
        ctx.beginPath();
        ctx.moveTo(padL, slaY);
        ctx.lineTo(width - padR, slaY);
        ctx.stroke();
        ctx.setLineDash([]);
        ctx.fillStyle = '#fb7185';
        ctx.fillText('2.5ms SLA', width - 84, slaY - 4);

        // Animated scrolling window across current samples
        visiblePartitions.forEach((part, pIdx) => {
          ctx.strokeStyle = part.color;
          ctx.lineWidth = 2;
          ctx.beginPath();
          samples.forEach((s, idx) => {
            const shiftedIdx = (idx + f) % samples.length;
            const val = samples[shiftedIdx].latencies[part.nodeId] || part.baseLatencyMs;
            const x = padL + (idx / Math.max(1, samples.length - 1)) * plotW;
            const y = padT + plotH * (1 - Math.min(maxChartLatency, val) / maxChartLatency);
            if (idx === 0) ctx.moveTo(x, y);
            else ctx.lineTo(x, y);
          });
          ctx.stroke();

          // Legend
          const lx = padL + pIdx * 185;
          ctx.fillStyle = part.color;
          ctx.fillRect(lx, height - 18, 10, 6);
          ctx.fillStyle = '#cbd5e1';
          ctx.font = '10px monospace';
          ctx.fillText(part.partitionLabel, lx + 14, height - 12);
        });

        frames.push(ctx.getImageData(0, 0, width, height));
      }

      const blob = encodeAnimatedGif(frames, 12);
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `thales-luna-hsm7-latency-animated-${new Date().toISOString().slice(0, 10)}.gif`;
      a.click();
      URL.revokeObjectURL(url);
      setExportNotice(`Rendered & exported ${totalFrames}-frame animated GIF89a (${Math.round(blob.size / 1024)} KB).`);
      setTimeout(() => setExportNotice(null), 4000);
    } finally {
      setIsExportingGif(false);
    }
  }, [maxChartLatency, samples, visiblePartitions]);

  // Chart coordinate math
  const chartW = 760;
  const chartH = 220;
  const padL = 46;
  const padR = 16;
  const padT = 16;
  const padB = 26;
  const plotW = chartW - padL - padR;
  const plotH = chartH - padT - padB;

  const xForIdx = (idx: number) =>
    padL + (idx / Math.max(1, renderedSamples.length - 1)) * plotW;
  const yForMs = (ms: number) =>
    padT + plotH * (1 - Math.min(maxChartLatency, Math.max(0, ms)) / maxChartLatency);

  const dialCircumference = 2 * Math.PI * 18; // ~113.1
  const asicStrokeOffset =
    dialCircumference * (1 - Math.min(100, Math.max(0, smoothMetrics.asicUtilPct)) / 100);
  const tempPct = Math.min(100, Math.max(15, ((smoothMetrics.peakTempC - 20) / 50) * 100));
  const tempStrokeOffset = dialCircumference * (1 - tempPct / 100);

  return (
    <section
      data-testid="luna-hsm-hardware-perf-monitor"
      className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="min-w-0">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="inline-flex items-center gap-1.5 text-cyan-400">
              <Cpu className="w-3.5 h-3.5 shrink-0" />
              <span>Thales Luna HSM-7 Hardware Telemetry</span>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span className="inline-flex items-center gap-1.5">
              {isRunning && (
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" aria-hidden="true" />
              )}
              <span className={isRunning ? 'text-emerald-400' : 'text-amber-300'}>
                {isRunning ? `Live Sampling (${intervalMs / 1000}s)` : 'Sampling Paused'}
              </span>
            </span>
            {spikeTicks > 0 && (
              <>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className="text-amber-300 font-semibold tabular-nums">
                  Burst Load Active ({spikeTicks} ticks left)
                </span>
              </>
            )}
          </div>
          <h3 className="text-sm font-semibold text-slate-100 mt-1">
            Real-Time Hardware Performance Monitor &amp; Key-Partition Transaction Latency
          </h3>
          <p className="text-xs text-slate-400 mt-0.5">
            Tracks FIPS 140-3 Level 3 cryptographic ASIC throughput, die thermals, tamper-mesh voltage rails, NTLS/mTLS session concurrency, and per-partition PKCS#11 transaction latency against the 2.50 ms SLA envelope.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            value={focusedPartition}
            onChange={(e) => setFocusedPartition(e.target.value)}
            aria-label="Filter Luna HSM-7 hardware monitor by partition"
            className="rounded-lg border border-slate-800 bg-slate-900 px-2.5 py-1.5 text-xs font-mono text-slate-200 focus:border-cyan-500 focus:outline-none"
          >
            <option value="ALL">All Luna HSM-7 Partitions (3)</option>
            {LUNA_PARTITIONS.map((p) => (
              <option key={p.nodeId} value={p.nodeId}>
                {p.nodeId} · {p.partitionLabel}
              </option>
            ))}
          </select>

          <select
            value={intervalMs}
            onChange={(e) => setIntervalMs(Number(e.target.value))}
            aria-label="Hardware telemetry sampling cadence"
            className="rounded-lg border border-slate-800 bg-slate-900 px-2 py-1.5 text-xs font-mono text-slate-300 focus:border-cyan-500 focus:outline-none"
          >
            <option value={1000}>1s</option>
            <option value={1500}>1.5s</option>
            <option value={3000}>3s</option>
          </select>

          <button
            type="button"
            onClick={() => setIsRunning((r) => !r)}
            className="px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {isRunning ? <Pause className="w-3.5 h-3.5 text-amber-300" /> : <Play className="w-3.5 h-3.5 text-emerald-400" />}
            <span>{isRunning ? 'Pause' : 'Resume'}</span>
          </button>

          <button
            type="button"
            data-testid="luna-hsm-curve-mode-btn"
            onClick={() => setCurveMode((m) => (m === 'smooth' ? 'linear' : 'smooth'))}
            className="px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-mono whitespace-nowrap shrink-0 cursor-pointer transition-colors"
            title="Switch between smooth spline and linear latency rendering"
          >
            {curveMode === 'smooth' ? 'Spline: Smooth' : 'Spline: Linear'}
          </button>

          <button
            type="button"
            data-testid="luna-hsm-burst-load-btn"
            onClick={() => setSpikeTicks(8)}
            className="px-2.5 py-1.5 rounded-lg border border-amber-700/80 bg-amber-950/50 hover:bg-amber-900/60 text-amber-200 text-xs font-medium inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" />
            <span>Burst Load</span>
          </button>

          <button
            type="button"
            onClick={() => setSamples(buildInitialHistory())}
            className="p-1.5 rounded-lg border border-slate-800 bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 cursor-pointer"
            title="Reset rolling latency history"
            aria-label="Reset rolling latency history"
          >
            <RotateCcw className="w-3.5 h-3.5" />
          </button>

          <button
            type="button"
            onClick={handleExportSvg}
            className="px-2.5 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-slate-200 text-xs font-mono inline-flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>SVG</span>
          </button>

          <button
            type="button"
            disabled={isExportingGif}
            onClick={handleExportAnimatedGif}
            className="px-2.5 py-1.5 rounded-lg border border-indigo-700/80 bg-indigo-950/60 hover:bg-indigo-900/70 text-indigo-200 text-xs font-mono inline-flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer disabled:opacity-50"
          >
            <Film className="w-3.5 h-3.5 text-indigo-300" />
            <span>{isExportingGif ? 'Encoding…' : 'GIF89a'}</span>
          </button>
        </div>
      </div>

      {exportNotice && (
        <div className="mx-5 mt-3 rounded-lg border border-emerald-800/80 bg-emerald-950/40 px-3 py-2 text-xs font-mono text-emerald-300">
          {exportNotice}
        </div>
      )}

      {/* Hardware Gauges Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border-b border-slate-800 bg-slate-900/35 divide-y lg:divide-y-0 lg:divide-x divide-slate-800">
        {/* ASIC Throughput & Utilization Dial */}
        <div className="px-4 py-3.5 flex items-center gap-3">
          <svg viewBox="0 0 48 48" className="w-12 h-12 shrink-0" aria-hidden="true">
            <circle cx="24" cy="24" r="18" fill="none" stroke="#1e293b" strokeWidth="4.5" />
            <circle
              cx="24"
              cy="24"
              r="18"
              fill="none"
              stroke="#22d3ee"
              strokeWidth="4.5"
              strokeDasharray={dialCircumference}
              strokeDashoffset={asicStrokeOffset}
              strokeLinecap="round"
              transform="rotate(-90 24 24)"
              style={{ transition: 'stroke-dashoffset 240ms cubic-bezier(0.16, 1, 0.3, 1)' }}
            />
            <text x="24" y="27" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontFamily="monospace" fontWeight="700">
              {Math.round(smoothMetrics.asicUtilPct)}%
            </text>
          </svg>
          <div className="min-w-0">
            <div className="text-xs text-slate-400">Crypto ASIC Throughput</div>
            <div className="text-base font-bold font-mono tabular-nums text-cyan-300">
              {Math.round(smoothMetrics.aggregateOps).toLocaleString()} ops/s
            </div>
            <div className="text-[11px] font-mono text-slate-500">
              ML-KEM · ML-DSA · AES-KWP
            </div>
          </div>
        </div>

        {/* Thermal & Cooling Dial */}
        <div className="px-4 py-3.5 flex items-center gap-3">
          <svg viewBox="0 0 48 48" className="w-12 h-12 shrink-0" aria-hidden="true">
            <circle cx="24" cy="24" r="18" fill="none" stroke="#1e293b" strokeWidth="4.5" />
            <circle
              cx="24"
              cy="24"
              r="18"
              fill="none"
              stroke={smoothMetrics.peakTempC > 52 ? '#f59e0b' : '#34d399'}
              strokeWidth="4.5"
              strokeDasharray={dialCircumference}
              strokeDashoffset={tempStrokeOffset}
              strokeLinecap="round"
              transform="rotate(-90 24 24)"
              style={{ transition: 'stroke-dashoffset 240ms cubic-bezier(0.16, 1, 0.3, 1), stroke 300ms ease' }}
            />
            <text x="24" y="27" textAnchor="middle" fill="#e2e8f0" fontSize="10.5" fontFamily="monospace" fontWeight="700">
              {smoothMetrics.peakTempC.toFixed(0)}°C
            </text>
          </svg>
          <div className="min-w-0">
            <div className="text-xs text-slate-400">HSM Die Thermal &amp; Fans</div>
            <div className="text-base font-bold font-mono tabular-nums text-slate-100 flex items-center gap-1">
              <Thermometer className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>{smoothMetrics.peakTempC.toFixed(1)} °C</span>
            </div>
            <div className="text-[11px] font-mono text-slate-500 tabular-nums">
              Envelope 65°C · Dual Fan 4,280 RPM
            </div>
          </div>
        </div>

        {/* NTLS / mTLS Sessions & Queue Depth */}
        <div className="px-4 py-3.5">
          <div className="text-xs text-slate-400">NTLS / mTLS Concurrency</div>
          <div className="text-base font-bold font-mono tabular-nums text-slate-100 mt-0.5">
            {Math.round(smoothMetrics.activeNtlsSessions)} active sessions
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1 tabular-nums">
            PKCS#11 Queue Depth:{' '}
            <span className={smoothMetrics.queueDepth > 16 ? 'text-amber-300 font-semibold' : 'text-emerald-400'}>
              {Math.round(smoothMetrics.queueDepth)} ops
            </span>
          </div>
        </div>

        {/* Tamper Mesh & Battery Rail */}
        <div className="px-4 py-3.5">
          <div className="text-xs text-slate-400">Tamper Mesh &amp; Zeroize Rail</div>
          <div className="text-base font-bold font-mono text-emerald-400 mt-0.5">
            SEALED · 0 Faults
          </div>
          <div className="text-[11px] font-mono text-slate-400 mt-1 tabular-nums">
            Battery Rail 3.30V · FIPS 140-3 L3
          </div>
        </div>
      </div>

      {/* Real-Time Multi-Partition Transaction Latency Chart */}
      <div className="px-5 py-4 border-b border-slate-800 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <div className="flex items-center gap-2 text-slate-200 font-semibold">
            <Activity className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span>Key-Partition Transaction Latency Time-Series (Rolling {samples.length} Ticks)</span>
          </div>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[11px] tabular-nums">
            {visiblePartitions.map((p) => (
              <span key={p.nodeId} className="inline-flex items-center gap-1.5 text-slate-300">
                <span
                  className="w-2.5 h-0.5 inline-block rounded-full"
                  style={{ backgroundColor: p.color }}
                  aria-hidden="true"
                />
                <span>{p.partitionLabel}:</span>
                <strong style={{ color: p.color }}>
                  {(inspected?.latencies[p.nodeId] ?? p.baseLatencyMs).toFixed(2)} ms
                </strong>
              </span>
            ))}
            <span className="text-rose-400">
              SLA Ceiling: {SLA_CEILING_MS.toFixed(2)} ms
            </span>
          </div>
        </div>

        <div className="w-full overflow-x-auto">
          <svg
            ref={svgRef}
            viewBox={`0 0 ${chartW} ${chartH}`}
            className="w-full h-56 select-none"
            role="img"
            aria-label="Real-time Thales Luna HSM-7 key-partition transaction latency line chart"
            onMouseLeave={() => setHoverIdx(null)}
          >
            <defs>
              {LUNA_PARTITIONS.map((p) => (
                <linearGradient key={p.nodeId} id={`luna-area-${p.nodeId}`} x1="0" y1="0" x2="0" y2="1">
                  <stop offset="0%" stopColor={p.color} stopOpacity="0.18" />
                  <stop offset="100%" stopColor={p.color} stopOpacity="0.0" />
                </linearGradient>
              ))}
            </defs>

            {/* Horizontal Y-Axis Gridlines */}
            {[0, 0.25, 0.5, 0.75, 1].map((ratio) => {
              const msVal = maxChartLatency * (1 - ratio);
              const y = padT + plotH * ratio;
              return (
                <g key={ratio}>
                  <line
                    x1={padL}
                    y1={y}
                    x2={chartW - padR}
                    y2={y}
                    stroke="rgba(148,163,184,0.14)"
                    strokeWidth="1"
                  />
                  <text
                    x={padL - 8}
                    y={y + 3.5}
                    textAnchor="end"
                    fill="#64748b"
                    fontSize="10"
                    fontFamily="monospace"
                  >
                    {msVal.toFixed(1)}ms
                  </text>
                </g>
              );
            })}

            {/* SLA Ceiling Reference Line */}
            <line
              x1={padL}
              y1={yForMs(SLA_CEILING_MS)}
              x2={chartW - padR}
              y2={yForMs(SLA_CEILING_MS)}
              stroke="#f43f5e"
              strokeWidth="1.2"
              strokeDasharray="5 4"
              opacity="0.85"
            />
            <text
              x={chartW - padR - 4}
              y={yForMs(SLA_CEILING_MS) - 5}
              textAnchor="end"
              fill="#fb7185"
              fontSize="9.5"
              fontFamily="monospace"
            >
              FIPS 140-3 SLA 2.50 ms
            </text>

            {/* Smooth Cubic-Spline Multi-Partition Latency Curves + Live Leading-Edge Pulse */}
            {visiblePartitions.map((part, pIdx) => {
              const pts = renderedSamples.map((s, idx) => ({
                x: xForIdx(idx),
                y: yForMs(s.latencies[part.nodeId] ?? part.baseLatencyMs),
              }));
              const linePath =
                curveMode === 'smooth' ? buildSmoothSplinePath(pts) : buildLinearPath(pts);
              const areaPath =
                pts.length > 1
                  ? `${linePath} L ${pts[pts.length - 1].x.toFixed(1)} ${(padT + plotH).toFixed(1)} L ${pts[0].x.toFixed(1)} ${(padT + plotH).toFixed(1)} Z`
                  : '';
              const tip = pts[pts.length - 1];

              return (
                <g key={part.nodeId}>
                  {(visiblePartitions.length === 1 || pIdx === 0) && areaPath && (
                    <path d={areaPath} fill={`url(#luna-area-${part.nodeId})`} />
                  )}
                  <path
                    d={linePath}
                    fill="none"
                    stroke={part.color}
                    strokeWidth="2.1"
                    strokeLinejoin="round"
                    strokeLinecap="round"
                  />
                  {tip && (
                    <g>
                      {isRunning && (
                        <circle
                          cx={tip.x}
                          cy={tip.y}
                          r="6.5"
                          fill={part.color}
                          opacity="0.24"
                        >
                          <animate
                            attributeName="r"
                            values="3.5;8.5;3.5"
                            dur="1.8s"
                            repeatCount="indefinite"
                          />
                          <animate
                            attributeName="opacity"
                            values="0.35;0.06;0.35"
                            dur="1.8s"
                            repeatCount="indefinite"
                          />
                        </circle>
                      )}
                      <circle
                        cx={tip.x}
                        cy={tip.y}
                        r="3.4"
                        fill="#f8fafc"
                        stroke={part.color}
                        strokeWidth="2"
                      />
                    </g>
                  )}
                </g>
              );
            })}

            {/* Hover Crosshair & Active Sample Dots */}
            {hoverIdx !== null && samples[hoverIdx] && (
              <g>
                <line
                  x1={xForIdx(hoverIdx)}
                  y1={padT}
                  x2={xForIdx(hoverIdx)}
                  y2={padT + plotH}
                  stroke="rgba(148,163,184,0.45)"
                  strokeDasharray="3 3"
                  strokeWidth="1"
                />
                {visiblePartitions.map((part) => (
                  <circle
                    key={`hover-${part.nodeId}`}
                    cx={xForIdx(hoverIdx)}
                    cy={yForMs(samples[hoverIdx].latencies[part.nodeId] ?? part.baseLatencyMs)}
                    r="4"
                    fill="#020617"
                    stroke={part.color}
                    strokeWidth="2"
                  />
                ))}
              </g>
            )}

            {/* X-Axis Timestamps */}
            {[0, Math.floor(samples.length / 2), samples.length - 1].map((idx) => {
              const s = samples[idx];
              if (!s) return null;
              return (
                <text
                  key={`x-${idx}`}
                  x={xForIdx(idx)}
                  y={chartH - 6}
                  textAnchor={idx === 0 ? 'start' : idx === samples.length - 1 ? 'end' : 'middle'}
                  fill="#64748b"
                  fontSize="9.5"
                  fontFamily="monospace"
                >
                  {s.timestampUtc.slice(11, 19)} UTC
                </text>
              );
            })}

            {/* Invisible Hover Hit Bands */}
            {samples.map((s, idx) => {
              const bandW = plotW / Math.max(1, samples.length - 1);
              return (
                <rect
                  key={`hit-${s.tick}`}
                  x={Math.max(padL, xForIdx(idx) - bandW / 2)}
                  y={padT}
                  width={bandW}
                  height={plotH}
                  fill="transparent"
                  className="cursor-crosshair"
                  onMouseEnter={() => setHoverIdx(idx)}
                />
              );
            })}
          </svg>
        </div>
      </div>

      {/* Per-Partition Latency Percentiles & Hardware Matrix */}
      {!compact && (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs font-mono">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/60 text-[11px] text-slate-400">
                <th className="py-2.5 px-4">Luna HSM-7 Partition</th>
                <th className="py-2.5 px-3">Cipher / Epoch</th>
                <th className="py-2.5 px-3 text-right">Live Latency</th>
                <th className="py-2.5 px-3 text-right">p50</th>
                <th className="py-2.5 px-3 text-right">p95</th>
                <th className="py-2.5 px-3 text-right">p99 / Max</th>
                <th className="py-2.5 px-3 text-right">Throughput</th>
                <th className="py-2.5 px-4 text-right">Die Temp / Rail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/75 tabular-nums">
              {partitionStats.map((row) => (
                <tr key={row.nodeId} className="hover:bg-slate-900/50 transition-colors">
                  <td className="py-2.5 px-4">
                    <div className="flex items-center gap-2">
                      <span
                        className="w-2.5 h-2.5 rounded-sm shrink-0"
                        style={{ backgroundColor: row.color }}
                        aria-hidden="true"
                      />
                      <span className="font-semibold text-slate-100">{row.partitionLabel}</span>
                    </div>
                    <div className="text-[10px] text-slate-500 pl-4.5">
                      {row.nodeId} · Slot {row.slotId} · {row.site}
                    </div>
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">
                    <div>{row.mechanism}</div>
                    <div className="text-[10px] text-cyan-300">Epoch v{row.epoch}</div>
                  </td>
                  <td
                    className={`py-2.5 px-3 text-right font-semibold ${
                      row.currentMs > SLA_CEILING_MS ? 'text-rose-400' : 'text-emerald-400'
                    }`}
                  >
                    <div>{row.currentMs.toFixed(2)} ms</div>
                    <div className="mt-1 h-1 w-20 ml-auto rounded-full bg-slate-800 overflow-hidden">
                      <div
                        className="h-full rounded-full"
                        style={{
                          width: `${Math.min(100, Math.round((row.currentMs / SLA_CEILING_MS) * 100))}%`,
                          backgroundColor: row.currentMs > SLA_CEILING_MS ? '#f43f5e' : row.color,
                          transition: 'width 420ms cubic-bezier(0.16, 1, 0.3, 1), background-color 240ms ease',
                        }}
                      />
                    </div>
                  </td>
                  <td className="py-2.5 px-3 text-right text-slate-300">{row.p50Ms.toFixed(2)} ms</td>
                  <td className="py-2.5 px-3 text-right text-cyan-300">{row.p95Ms.toFixed(2)} ms</td>
                  <td className="py-2.5 px-3 text-right text-amber-300">
                    {row.p99Ms.toFixed(2)} / {row.maxMs.toFixed(2)} ms
                  </td>
                  <td className="py-2.5 px-3 text-right text-slate-200">
                    {row.opsPerSec.toLocaleString()} ops/s
                  </td>
                  <td className="py-2.5 px-4 text-right text-slate-300">
                    {row.tempC.toFixed(1)}°C · {row.batteryV.toFixed(2)}V
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </section>
  );
};

export default LunaHsmHardwarePerfMonitor;
