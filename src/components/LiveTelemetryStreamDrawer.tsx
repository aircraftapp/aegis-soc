import React, { useState, useEffect, useRef, useMemo } from 'react';
import {
  Radio,
  Pause,
  Play,
  Trash2,
  ChevronUp,
  ChevronDown,
  Activity,
  Cpu,
  Zap,
  AlertTriangle,
  Clock,
  EyeOff,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  ComposedChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ReferenceLine,
  CartesianGrid,
} from 'recharts';
import { TelemetryEvent } from '../types/security';
import { useI18n } from '../i18n/translations';
import { normalizeToZuluStamp, useZuluClock } from '../utils/zuluTime';
import {
  BlackOpsDropRecord,
  BlackOpsSecureDropPanel,
} from './BlackOpsSecureDropPanel';

interface LiveTelemetryStreamDrawerProps {
  events: TelemetryEvent[];
  isStreaming: boolean;
  onToggleStreaming: () => void;
  onClearEvents: () => void;
  speed: number;
  onChangeSpeed: (speed: number) => void;
  onCreateHuntRuleFromEvent?: (event: TelemetryEvent) => void;
}

const TelemetryStreamNodeIcon: React.FC<{
  platform: TelemetryEvent['platform'];
  severity: TelemetryEvent['severity'];
  isActiveSignal: boolean;
}> = ({ platform, severity, isActiveSignal }) => {
  const isCritical = severity === 'critical';
  const isHigh = severity === 'high';
  const isHsm = platform === 'ThalesHSM';

  const glowClass = isCritical
    ? 'telemetry-node-svg-critical text-rose-400'
    : isHigh
    ? 'telemetry-node-svg-high text-amber-300'
    : isHsm
    ? 'telemetry-node-svg-purple text-purple-300'
    : severity === 'medium'
    ? 'telemetry-node-svg-cyan text-cyan-400'
    : 'telemetry-node-svg-nominal text-emerald-400';

  return (
    <svg
      viewBox="0 0 20 20"
      width="18"
      height="18"
      fill="none"
      aria-hidden="true"
      className={`shrink-0 ${glowClass}`}
    >
      {isActiveSignal && (
        <circle
          cx="10"
          cy="10"
          r="7.2"
          stroke="currentColor"
          strokeWidth="1.15"
          strokeOpacity="0.65"
          className="telemetry-node-svg-ring"
        />
      )}
      {isHsm ? (
        <>
          <path
            d="M10 2.5L16.2 5.4V10.1C16.2 13.7 13.5 16.4 10 17.6C6.5 16.4 3.8 13.7 3.8 10.1V5.4L10 2.5Z"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <circle cx="10" cy="9.2" r="1.8" fill="currentColor" />
          <path d="M10 11V13.4" stroke="currentColor" strokeWidth="1.4" strokeLinecap="round" />
        </>
      ) : platform === 'EDR' ? (
        <>
          <polygon
            points="10,2.6 16.4,6.3 16.4,13.7 10,17.4 3.6,13.7 3.6,6.3"
            stroke="currentColor"
            strokeWidth="1.4"
            strokeLinejoin="round"
          />
          <circle cx="10" cy="10" r="2.2" fill="currentColor" />
        </>
      ) : platform === 'PaloAlto' || platform === 'Fortinet' || platform === 'Cisco' ? (
        <>
          <rect
            x="3.2"
            y="3.8"
            width="13.6"
            height="12.4"
            rx="2.6"
            stroke="currentColor"
            strokeWidth="1.4"
          />
          <path
            d="M6.4 10H13.6M10 6.8V13.2"
            stroke="currentColor"
            strokeWidth="1.35"
            strokeLinecap="round"
          />
        </>
      ) : (
        <>
          <circle cx="10" cy="10" r="6.2" stroke="currentColor" strokeWidth="1.35" strokeOpacity="0.82" />
          <circle cx="10" cy="10" r="2.4" fill="currentColor" />
          <path
            d="M10 2.2V4.2M10 15.8V17.8M2.2 10H4.2M15.8 10H17.8"
            stroke="currentColor"
            strokeWidth="1.3"
            strokeLinecap="round"
          />
        </>
      )}
    </svg>
  );
};

interface DensityBucket {
  id: number;
  epochSec: number;
  label: string;
  total: number;
  criticalHigh: number;
  blocked: number;
}

const WINDOW_SECONDS = 60;
const BURST_THRESHOLD = 6;

function buildInitialDensityBuckets(initialEvents: TelemetryEvent[]): DensityBucket[] {
  const nowSec = Math.floor(Date.now() / 1000);
  const buckets: DensityBucket[] = [];
  const totalSeedEvents = initialEvents.length;

  for (let i = WINDOW_SECONDS - 1; i >= 0; i--) {
    const sec = nowSec - i;
    // Distribute realistic baseline + historical micro-bursts across the 60-second lookback
    const wave = Math.round(1.6 + Math.sin(i * 0.42) * 1.1 + Math.cos(i * 0.19) * 0.8);
    const spike =
      i === 44 || i === 23 || i === 9
        ? Math.min(8, 4 + (totalSeedEvents % 4))
        : i === 43 || i === 22 || i === 8
        ? 3
        : 0;
    const total = Math.max(0, wave + spike);
    const criticalHigh = spike > 0 ? Math.max(1, Math.round(spike * 0.45)) : i % 13 === 0 ? 1 : 0;
    const blocked = Math.min(total, criticalHigh + (total > 2 ? 1 : 0));

    buckets.push({
      id: sec,
      epochSec: sec,
      label: i === 0 ? 'Now' : `-${i}s`,
      total,
      criticalHigh,
      blocked,
    });
  }

  return buckets;
}

export const LiveTelemetryStreamDrawer: React.FC<LiveTelemetryStreamDrawerProps> = ({
  events,
  isStreaming,
  onToggleStreaming,
  onClearEvents,
  speed,
  onChangeSpeed,
  onCreateHuntRuleFromEvent,
}) => {
  const { t } = useI18n();
  const zuluClock = useZuluClock();
  const [isExpanded, setIsExpanded] = useState(false);
  const [drawerChannel, setDrawerChannel] = useState<'soc_telemetry' | 'blackops_drop'>('soc_telemetry');
  const [blackOpsDropCount, setBlackOpsDropCount] = useState<number>(6);
  const [blackOpsClearTrigger, setBlackOpsClearTrigger] = useState<number>(0);
  const [selectedPlatform, setSelectedPlatform] = useState<string>('all');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedEvent, setSelectedEvent] = useState<TelemetryEvent | null>(null);
  const [gpuOffloadEnabled, setGpuOffloadEnabled] = useState<boolean>(true);
  const [freshAlertIds, setFreshAlertIds] = useState<Set<string>>(() => new Set());
  const [incomingEventIds, setIncomingEventIds] = useState<Set<string>>(() => new Set());
  const pulseTimersRef = useRef<number[]>([]);

  const [densityBuckets, setDensityBuckets] = useState<DensityBucket[]>(() =>
    buildInitialDensityBuckets(events)
  );

  // Track seen event IDs so newly streamed or scenario-injected events increment the live 60s bucket immediately
  const seenIdsRef = useRef<Set<string>>(new Set(events.map((e) => e.id)));
  const pendingCountsRef = useRef<{ total: number; criticalHigh: number; blocked: number }>({
    total: 0,
    criticalHigh: 0,
    blocked: 0,
  });

  useEffect(() => {
    if (events.length === 0) {
      seenIdsRef.current.clear();
      pendingCountsRef.current = { total: 0, criticalHigh: 0, blocked: 0 };
      return;
    }

    let addedTotal = 0;
    let addedCritHigh = 0;
    let addedBlocked = 0;
    const newlyPushedIds: string[] = [];
    const newlyPushedHighCrit: string[] = [];

    for (const evt of events) {
      if (!seenIdsRef.current.has(evt.id)) {
        seenIdsRef.current.add(evt.id);
        addedTotal += 1;
        newlyPushedIds.push(evt.id);
        if (evt.severity === 'critical' || evt.severity === 'high') {
          addedCritHigh += 1;
          newlyPushedHighCrit.push(evt.id);
        }
        if (evt.action === 'BLOCK' || evt.action === 'QUARANTINE') {
          addedBlocked += 1;
        }
      }
    }

    if (newlyPushedIds.length > 0) {
      setIncomingEventIds((prev) => {
        const next = new Set(prev);
        newlyPushedIds.forEach((id) => next.add(id));
        return next;
      });
      const slideCleanupTimer = window.setTimeout(() => {
        setIncomingEventIds((prev) => {
          const next = new Set(prev);
          newlyPushedIds.forEach((id) => next.delete(id));
          return next;
        });
      }, 1800);
      pulseTimersRef.current.push(slideCleanupTimer);
    }

    if (newlyPushedHighCrit.length > 0) {
      setFreshAlertIds((prev) => {
        const next = new Set(prev);
        newlyPushedHighCrit.forEach((id) => next.add(id));
        return next;
      });
      const decayTimer = window.setTimeout(() => {
        setFreshAlertIds((prev) => {
          const next = new Set(prev);
          newlyPushedHighCrit.forEach((id) => next.delete(id));
          return next;
        });
      }, 6500);
      pulseTimersRef.current.push(decayTimer);
    }

    if (addedTotal > 0) {
      pendingCountsRef.current.total += addedTotal;
      pendingCountsRef.current.criticalHigh += addedCritHigh;
      pendingCountsRef.current.blocked += addedBlocked;

      // Reflect burst immediately on the latest ("Now") bucket for responsive feedback
      setDensityBuckets((prev) => {
        if (prev.length === 0) return prev;
        const next = [...prev];
        const last = next[next.length - 1];
        next[next.length - 1] = {
          ...last,
          total: last.total + addedTotal,
          criticalHigh: last.criticalHigh + addedCritHigh,
          blocked: last.blocked + addedBlocked,
        };
        return next;
      });
    }
  }, [events]);

  useEffect(() => {
    return () => {
      pulseTimersRef.current.forEach((tId) => window.clearTimeout(tId));
      pulseTimersRef.current = [];
    };
  }, []);

  // Roll the 60-second Telemetry Density ring buffer once per second while streaming
  useEffect(() => {
    if (!isStreaming) return;

    const timer = window.setInterval(() => {
      const nowSec = Math.floor(Date.now() / 1000);
      const pending = pendingCountsRef.current;
      pendingCountsRef.current = { total: 0, criticalHigh: 0, blocked: 0 };

      setDensityBuckets((prev) => {
        const sliced = prev.slice(1);
        // Relabel remaining buckets -59s .. -1s
        const relabeled = sliced.map((b, idx) => ({
          ...b,
          label: `-${WINDOW_SECONDS - 1 - idx}s`,
        }));
        const nextBucket: DensityBucket = {
          id: nowSec,
          epochSec: nowSec,
          label: 'Now',
          total: pending.total,
          criticalHigh: pending.criticalHigh,
          blocked: pending.blocked,
        };
        return [...relabeled, nextBucket];
      });
    }, 1000);

    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const handleClearWithDensity = () => {
    onClearEvents();
    setBlackOpsClearTrigger((c) => c + 1);
    const nowSec = Math.floor(Date.now() / 1000);
    setDensityBuckets(
      Array.from({ length: WINDOW_SECONDS }, (_, idx) => {
        const offset = WINDOW_SECONDS - 1 - idx;
        return {
          id: nowSec - offset,
          epochSec: nowSec - offset,
          label: offset === 0 ? 'Now' : `-${offset}s`,
          total: 0,
          criticalHigh: 0,
          blocked: 0,
        };
      })
    );
  };

  const handleEscalateBlackOpsDrop = (rec: BlackOpsDropRecord) => {
    if (!onCreateHuntRuleFromEvent) return;
    const ipMatch = rec.originVector.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
    const syntheticEvent: TelemetryEvent = {
      id: rec.id,
      timestamp: rec.timestampZ,
      platform: 'OpenBSD',
      device: rec.assetCodename,
      severity: rec.severity,
      action: 'BLOCK',
      srcIp: ipMatch ? ipMatch[0] : '198.51.100.66',
      srcPort: 443,
      dstIp: '198.18.0.66',
      dstPort: 2222,
      proto: 'TLS',
      message: `[BLACK OPS ${rec.channel} · ${rec.securityClassification.toUpperCase()}] ${rec.decryptedPayload} (${rec.cipherSuite} · SHA-256 ${rec.sha256Digest.slice(0, 12)})`,
      mitreTechnique: rec.mitreRef,
      mitreTactic: rec.emconTag,
      anomalyDelta: 4.8,
    };
    onCreateHuntRuleFromEvent(syntheticEvent);
    setIsExpanded(false);
  };

  const filteredEvents = useMemo(
    () =>
      events.filter((e) => {
        const matchesPlatform = selectedPlatform === 'all' || e.platform === selectedPlatform;
        const matchesSeverity = selectedSeverity === 'all' || e.severity === selectedSeverity;
        return matchesPlatform && matchesSeverity;
      }),
    [events, selectedPlatform, selectedSeverity]
  );

  // Aggregate 60-second density statistics
  const densityStats = useMemo(() => {
    const total60s = densityBuckets.reduce((sum, b) => sum + b.total, 0);
    const critHigh60s = densityBuckets.reduce((sum, b) => sum + b.criticalHigh, 0);
    const peakEps = densityBuckets.reduce((max, b) => Math.max(max, b.total), 0);
    const avgEps = total60s / WINDOW_SECONDS;
    const spikeBuckets = densityBuckets.filter((b) => b.total >= BURST_THRESHOLD).length;
    const recentPeak = densityBuckets.slice(-10).reduce((max, b) => Math.max(max, b.total), 0);
    const isBurstActive = recentPeak >= BURST_THRESHOLD;

    // GPU vs CPU telemetry stream inference characteristics (BlueField-3 DPU + NVIDIA TensorRT / RAPIDS cuDF)
    const scoringLatencyMs = gpuOffloadEnabled
      ? (0.14 + Math.min(0.18, peakEps * 0.012)).toFixed(2)
      : (1.85 + Math.min(6.4, peakEps * 0.42)).toFixed(2);
    const headroomFlowsPerSec = gpuOffloadEnabled ? '1.42M flows/s' : '185k flows/s';
    const dropRiskPct = gpuOffloadEnabled
      ? '0.00%'
      : isBurstActive
      ? `${Math.min(4.8, (recentPeak - BURST_THRESHOLD + 1) * 0.65).toFixed(2)}%`
      : '0.04%';

    return {
      total60s,
      critHigh60s,
      peakEps,
      avgEps,
      spikeBuckets,
      isBurstActive,
      scoringLatencyMs,
      headroomFlowsPerSec,
      dropRiskPct,
    };
  }, [densityBuckets, gpuOffloadEnabled]);

  return (
    <div className="bg-slate-900 border-t border-slate-800 text-slate-100 select-none">
      {/* Drawer Control Bar */}
      <div className="px-4 sm:px-6 py-2 flex items-center justify-between gap-3 bg-slate-950/95 border-b border-slate-800/80">
        <div className="flex items-center gap-3 min-w-0">
          <button
            type="button"
            onClick={() => setIsExpanded(!isExpanded)}
            className="flex items-center gap-2 text-xs font-semibold text-slate-200 hover:text-cyan-400 transition-colors whitespace-nowrap"
          >
            <Radio
              className={`w-3.5 h-3.5 shrink-0 ${
                isStreaming ? 'text-cyan-400 telemetry-node-svg-cyan' : 'text-slate-500'
              }`}
            />
            <span>{t.telemetryDrawer.streamTitle}</span>
            <span className="font-mono text-[11px] text-slate-400 tabular-nums">
              ({filteredEvents.length})
            </span>
            {isExpanded ? (
              <ChevronDown className="w-3.5 h-3.5 shrink-0" />
            ) : (
              <ChevronUp className="w-3.5 h-3.5 shrink-0" />
            )}
          </button>

          <span
            className="hidden md:inline-flex items-center gap-1 font-mono text-[11px] text-cyan-300 tabular-nums whitespace-nowrap shrink-0"
            title={`NATO DTG: ${zuluClock.natoDtg}`}
          >
            <Clock className="w-3 h-3 text-cyan-400 shrink-0" />
            <span>{zuluClock.zuluTime}</span>
          </span>

          <div className="hidden sm:flex items-center gap-1.5 pl-3 border-l border-slate-800 text-xs shrink-0">
            <button
              type="button"
              onClick={onToggleStreaming}
              className={`px-2 py-0.5 rounded text-[11px] font-medium flex items-center gap-1 whitespace-nowrap ${
                isStreaming
                  ? 'bg-amber-950 text-amber-300 border border-amber-800'
                  : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
              }`}
            >
              {isStreaming ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
              {isStreaming ? t.telemetryDrawer.pause : t.telemetryDrawer.resume}
            </button>

            <button
              type="button"
              onClick={handleClearWithDensity}
              className="px-2 py-0.5 rounded text-[11px] font-medium text-slate-400 hover:text-slate-200 bg-slate-800 border border-slate-700"
              title="Clear event buffer and 60s density window"
            >
              <Trash2 className="w-3 h-3" />
            </button>
          </div>

          {/* Direct Toggle to Specialized Black Ops Secure Drop Panel */}
          <button
            type="button"
            data-testid="drawer-blackops-drop-toggle"
            onClick={() => {
              if (isExpanded && drawerChannel === 'blackops_drop') {
                setDrawerChannel('soc_telemetry');
              } else {
                setDrawerChannel('blackops_drop');
                setIsExpanded(true);
              }
            }}
            className={`inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded border text-[11px] font-mono transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
              isExpanded && drawerChannel === 'blackops_drop'
                ? 'bg-emerald-950 border-emerald-500/80 text-emerald-200 font-bold'
                : 'bg-slate-900 hover:bg-emerald-950/60 border-emerald-800/70 text-emerald-300'
            }`}
            title="Open encrypted Black Ops Secure Drop panel (covert asset logs & silent recon feeds)"
          >
            <EyeOff className="w-3 h-3 shrink-0" />
            <span>Black Ops Drop</span>
            <span className="tabular-nums text-emerald-400">({blackOpsDropCount})</span>
          </button>
        </div>

        {/* Inline 60-Second Telemetry Density Mini-Chart (Visible at a Glance) */}
        <button
          type="button"
          onClick={() => setIsExpanded(true)}
          title="Click to inspect 60-second Telemetry Density burst breakdown"
          className="hidden md:flex items-center gap-3 px-3 py-1 rounded-lg bg-slate-900/90 hover:bg-slate-800/90 border border-slate-800 transition-colors min-w-0"
        >
          <div className="flex flex-col text-left shrink-0">
            <div className="flex items-center gap-1.5 text-[10px] font-semibold tracking-wider uppercase text-slate-400 whitespace-nowrap">
              <Activity className="w-3 h-3 text-cyan-400" />
              <span>{t.telemetryDrawer.densityLabel}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono text-slate-300 tabular-nums">60s</span>
            </div>
            <div className="flex items-center gap-1.5 text-[10.5px] font-mono tabular-nums whitespace-nowrap">
              <span className={densityStats.isBurstActive ? 'text-red-400 font-semibold' : 'text-cyan-300'}>
                Peak {densityStats.peakEps}/s
              </span>
              <span className="text-slate-600">·</span>
              <span className="text-slate-400">Avg {densityStats.avgEps.toFixed(1)}/s</span>
            </div>
          </div>

          <div className="w-32 lg:w-44 h-7 shrink-0">
            <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={28} initialDimension={{ width: 160, height: 28 }}>
              <AreaChart data={densityBuckets} margin={{ top: 2, right: 2, left: 2, bottom: 0 }}>
                <defs>
                  <linearGradient id="miniDensityFill" x1="0" y1="0" x2="0" y2="1">
                    <stop
                      offset="5%"
                      stopColor={densityStats.isBurstActive ? '#f59e0b' : '#22d3ee'}
                      stopOpacity={0.55}
                    />
                    <stop
                      offset="95%"
                      stopColor={densityStats.isBurstActive ? '#f59e0b' : '#22d3ee'}
                      stopOpacity={0.04}
                    />
                  </linearGradient>
                </defs>
                <ReferenceLine
                  y={BURST_THRESHOLD}
                  stroke="#f59e0b"
                  strokeOpacity={0.35}
                  strokeDasharray="2 2"
                />
                <Area
                  type="monotone"
                  dataKey="total"
                  stroke={densityStats.isBurstActive ? '#fbbf24' : '#22d3ee'}
                  strokeWidth={1.5}
                  fill="url(#miniDensityFill)"
                  isAnimationActive={false}
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </button>

        {/* Speed, GPU Offload indicator & Expand toggle */}
        <div className="flex items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setGpuOffloadEnabled((v) => !v)}
            title="Toggle NVIDIA BlueField-3 / TensorRT GPU stream scoring offload"
            className={`hidden xl:flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-[11px] font-mono tabular-nums transition-colors whitespace-nowrap ${
              gpuOffloadEnabled
                ? 'bg-emerald-950/50 border-emerald-800/70 text-emerald-300 hover:bg-emerald-950/80'
                : 'bg-slate-900 border-slate-700 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Cpu className="w-3 h-3" />
            <span>
              {gpuOffloadEnabled ? t.telemetryDrawer.gpuOffloadActive : t.telemetryDrawer.cpuFallback}
            </span>
            <span className="text-slate-500">·</span>
            <span>{densityStats.scoringLatencyMs}ms</span>
          </button>

          <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-[11px] font-mono">
            {[1, 2, 5].map((s) => (
              <button
                key={s}
                type="button"
                onClick={() => onChangeSpeed(s)}
                className={`px-2 py-0.5 rounded ${
                  speed === s
                    ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {s}x
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setIsExpanded(!isExpanded)}
            className="text-xs text-cyan-400 hover:text-cyan-300 font-mono whitespace-nowrap"
          >
            {isExpanded ? t.telemetryDrawer.collapse : t.telemetryDrawer.expand}
          </button>
        </div>
      </div>

      {/* Expanded Telemetry Density Mini-Chart, GPU Offload Strip & Events / Black Ops Secure Drop */}
      {isExpanded && (
        <div className="p-4 space-y-3 bg-slate-950 max-h-[32rem] flex flex-col">
          {/* Dual Channel Switcher Strip inside Expanded Drawer */}
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/90 shrink-0 font-mono text-[11px]">
            <div className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800">
              <button
                type="button"
                onClick={() => setDrawerChannel('soc_telemetry')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                  drawerChannel === 'soc_telemetry'
                    ? 'bg-cyan-950 text-cyan-200 border border-cyan-700/70 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Radio className="w-3 h-3 shrink-0" />
                <span>Live SOC Telemetry ({filteredEvents.length})</span>
              </button>
              <button
                type="button"
                onClick={() => setDrawerChannel('blackops_drop')}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md cursor-pointer transition-colors whitespace-nowrap ${
                  drawerChannel === 'blackops_drop'
                    ? 'bg-emerald-950 text-emerald-200 border border-emerald-600/70 font-semibold'
                    : 'text-slate-400 hover:text-emerald-200'
                }`}
              >
                <EyeOff className="w-3 h-3 shrink-0" />
                <span>Black Ops Secure Drop ({blackOpsDropCount})</span>
              </button>
            </div>

            <span className="text-[10.5px] text-slate-500">
              {drawerChannel === 'blackops_drop'
                ? 'PQC Encrypted Covert Asset Logs · Zero-Emission Silent Reconnaissance'
                : 'Multi-OS Firewall, EDR & Thales HSM Real-Time Telemetry Stream'}
            </span>
          </div>

          {drawerChannel === 'blackops_drop' ? (
            <BlackOpsSecureDropPanel
              isStreaming={isStreaming}
              speed={speed}
              clearTrigger={blackOpsClearTrigger}
              onDropCountChange={setBlackOpsDropCount}
              onEscalateToHunt={onCreateHuntRuleFromEvent ? handleEscalateBlackOpsDrop : undefined}
            />
          ) : (
            <>
              {/* 60-Second Telemetry Density & GPU Stream Offload Panel */}
              <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 pb-3 border-b border-slate-800/90 shrink-0">
            {/* Recharts 60-Second Event Volume & Burst Spike Chart */}
            <div className="lg:col-span-8 bg-slate-900/80 border border-slate-800 rounded-lg p-3">
              <div className="flex flex-wrap items-center justify-between gap-2 mb-2">
                <div className="flex items-center gap-2 text-xs">
                  <Activity className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="font-semibold text-slate-100">
                    {t.telemetryDrawer.densityChartTitle}
                  </span>
                  <span className="text-slate-600" aria-hidden="true">
                    ·
                  </span>
                  <span
                    className={`font-mono text-[11px] tabular-nums ${
                      densityStats.isBurstActive ? 'text-amber-300 font-semibold' : 'text-slate-400'
                    }`}
                  >
                    {densityStats.isBurstActive
                      ? `Traffic Burst (${densityStats.spikeBuckets} spike windows)`
                      : `Nominal (${densityStats.total60s} events / 60s)`}
                  </span>
                </div>

                <div className="flex items-center gap-3 text-[11px] font-mono tabular-nums text-slate-400">
                  <span className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-cyan-400" />
                    All Flows ({densityStats.total60s})
                  </span>
                  <span className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-sm bg-red-500" />
                    Crit/High ({densityStats.critHigh60s})
                  </span>
                  <span className="text-amber-400">Threshold {BURST_THRESHOLD}/s</span>
                </div>
              </div>

              <div className="h-24 w-full">
                <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={96} initialDimension={{ width: 520, height: 96 }}>
                  <ComposedChart
                    data={densityBuckets}
                    margin={{ top: 4, right: 6, left: -24, bottom: 0 }}
                  >
                    <defs>
                      <linearGradient id="expandedDensityArea" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.4} />
                        <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                      </linearGradient>
                    </defs>
                    <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
                    <XAxis
                      dataKey="label"
                      tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                      axisLine={{ stroke: '#1e293b' }}
                      tickLine={false}
                      interval={14}
                    />
                    <YAxis
                      allowDecimals={false}
                      tick={{ fill: '#64748b', fontSize: 10, fontFamily: 'monospace' }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#0f172a',
                        borderColor: '#334155',
                        borderRadius: '0.5rem',
                        fontSize: '11px',
                        fontFamily: 'monospace',
                      }}
                      labelStyle={{ color: '#e2e8f0', fontWeight: 700 }}
                      formatter={(value: unknown, name?: string | number) => {
                        const label =
                          name === 'total'
                            ? 'Total Events/s'
                            : name === 'criticalHigh'
                            ? 'Critical/High Spikes'
                            : String(name ?? '');
                        return [String(value ?? 0), label];
                      }}
                    />
                    <ReferenceLine
                      y={BURST_THRESHOLD}
                      stroke="#f59e0b"
                      strokeDasharray="3 3"
                      strokeOpacity={0.7}
                    />
                    <Area
                      type="monotone"
                      dataKey="total"
                      stroke="#22d3ee"
                      strokeWidth={1.75}
                      fill="url(#expandedDensityArea)"
                      isAnimationActive={false}
                    />
                    <Bar
                      dataKey="criticalHigh"
                      fill="#ef4444"
                      barSize={4}
                      radius={[2, 2, 0, 0]}
                      isAnimationActive={false}
                    />
                  </ComposedChart>
                </ResponsiveContainer>
              </div>
            </div>

            {/* GPU Stream Acceleration Use Case Card */}
            <div className="lg:col-span-4 bg-slate-900/80 border border-slate-800 rounded-lg p-3 flex flex-col justify-between gap-2">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="flex items-center gap-1.5 text-[11px] font-semibold text-slate-200">
                    <Zap className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    <span>{t.telemetryDrawer.gpuCardTitle}</span>
                  </div>
                  <div className="text-[10.5px] text-slate-400 mt-0.5 leading-snug">
                    NVIDIA BlueField-3 DPU + TensorRT / RAPIDS cuDF real-time burst DPI &amp; Z-score classification.
                  </div>
                </div>
                <button
                  type="button"
                  onClick={() => setGpuOffloadEnabled((v) => !v)}
                  className={`px-2 py-1 rounded text-[10.5px] font-mono font-semibold border transition-colors whitespace-nowrap shrink-0 ${
                    gpuOffloadEnabled
                      ? 'bg-emerald-950/70 border-emerald-700/80 text-emerald-300'
                      : 'bg-slate-800 border-slate-700 text-slate-300 hover:bg-slate-700'
                  }`}
                >
                  {gpuOffloadEnabled ? t.telemetryDrawer.gpuActive : t.telemetryDrawer.switchToGpu}
                </button>
              </div>

              <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800/80 font-mono text-[11px] tabular-nums">
                <div>
                  <div className="text-[10px] text-slate-500 font-sans">Scoring Latency</div>
                  <div className={gpuOffloadEnabled ? 'text-emerald-400 font-bold' : 'text-amber-400 font-bold'}>
                    {densityStats.scoringLatencyMs} ms
                  </div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500 font-sans">Ingest Ceiling</div>
                  <div className="text-cyan-300 font-bold">{densityStats.headroomFlowsPerSec}</div>
                </div>
                <div>
                  <div className="text-[10px] text-slate-500 font-sans">Burst Drop</div>
                  <div
                    className={
                      densityStats.dropRiskPct === '0.00%'
                        ? 'text-emerald-400 font-bold'
                        : 'text-red-400 font-bold flex items-center gap-1'
                    }
                  >
                    {densityStats.dropRiskPct !== '0.00%' && <AlertTriangle className="w-3 h-3" />}
                    {densityStats.dropRiskPct}
                  </div>
                </div>
              </div>
            </div>
          </div>

          {/* Filter Bar */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs pb-2 border-b border-slate-800 shrink-0">
            <div className="flex flex-wrap items-center gap-2">
              <span className="text-slate-400 font-medium">Platform:</span>
              {['all', 'OpenBSD', 'FreeBSD', 'Linux', 'PaloAlto', 'Fortinet', 'EDR', 'ThalesHSM'].map((plat) => (
                <button
                  key={plat}
                  type="button"
                  onClick={() => setSelectedPlatform(plat)}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono ${
                    selectedPlatform === plat
                      ? 'bg-slate-800 text-cyan-400 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {plat}
                </button>
              ))}
            </div>

            <div className="flex items-center gap-2">
              <span className="text-slate-400 font-medium">Severity:</span>
              {['all', 'critical', 'high', 'medium', 'info'].map((sev) => (
                <button
                  key={sev}
                  type="button"
                  onClick={() => setSelectedSeverity(sev)}
                  className={`px-2 py-0.5 rounded text-[11px] font-mono uppercase ${
                    selectedSeverity === sev
                      ? 'bg-slate-800 text-cyan-400 font-bold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {sev}
                </button>
              ))}
            </div>
          </div>

          {/* Events Stream Cards (Pulsing emphasis for freshly pushed & active Critical/High alerts) */}
          <div className="overflow-y-auto flex-1 font-mono text-xs min-h-[140px] space-y-1.5 pr-1">
            {filteredEvents.slice(0, 30).map((evt, idx) => {
              const isCritical = evt.severity === 'critical';
              const isHigh = evt.severity === 'high';
              const isIncoming = incomingEventIds.has(evt.id);
              const isFreshPulse = freshAlertIds.has(evt.id);
              const shouldPulse =
                (isCritical || isHigh) && (isFreshPulse || idx < 6);
              const entranceClass = isIncoming
                ? 'telemetry-stream-node-fresh'
                : 'telemetry-stream-node-enter';
              const cardClasses = isCritical
                ? `bg-red-950/30 border-red-800/75 hover:bg-red-950/45 ${
                    shouldPulse ? 'telemetry-card-pulse-critical' : ''
                  }`
                : isHigh
                ? `bg-amber-950/25 border-amber-800/65 hover:bg-amber-950/40 ${
                    shouldPulse ? 'telemetry-card-pulse-high' : ''
                  }`
                : isIncoming
                ? 'bg-cyan-950/20 border-cyan-700/70 hover:bg-slate-900'
                : 'bg-slate-900/70 border-slate-800/80 hover:bg-slate-900';

              return (
                <div
                  key={evt.id}
                  role="button"
                  tabIndex={0}
                  onClick={() => setSelectedEvent(evt)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter' || e.key === ' ') {
                      e.preventDefault();
                      setSelectedEvent(evt);
                    }
                  }}
                  style={
                    !isIncoming
                      ? ({ '--node-enter-delay': `${Math.min(idx * 24, 210)}ms` } as React.CSSProperties)
                      : undefined
                  }
                  className={`rounded-lg border px-3 py-2 cursor-pointer transition-colors grid grid-cols-1 lg:grid-cols-12 items-center gap-1.5 lg:gap-2 ${entranceClass} ${cardClasses}`}
                >
                  <div className="lg:col-span-3 flex items-center gap-2 min-w-0">
                    <TelemetryStreamNodeIcon
                      platform={evt.platform}
                      severity={evt.severity}
                      isActiveSignal={isIncoming || isFreshPulse || isCritical}
                    />
                    <span className="text-slate-400 whitespace-nowrap tabular-nums text-[11px]">
                      {normalizeToZuluStamp(evt.timestamp)}
                    </span>
                    <span
                      className={`font-semibold whitespace-nowrap ${
                        evt.platform === 'ThalesHSM' ? 'text-purple-300' : 'text-cyan-400'
                      }`}
                    >
                      {evt.platform}
                    </span>
                    <span className="text-slate-300 truncate">{evt.device}</span>
                  </div>

                  <div className="lg:col-span-2 flex items-center gap-2 whitespace-nowrap">
                    <span
                      className={`inline-flex items-center gap-1 text-[10px] uppercase font-bold ${
                        isCritical
                          ? 'text-red-400'
                          : isHigh
                          ? 'text-amber-300'
                          : evt.severity === 'medium'
                          ? 'text-slate-300'
                          : 'text-slate-500'
                      }`}
                    >
                      {(isCritical || isHigh) && <AlertTriangle className="w-3 h-3 shrink-0" />}
                      <span>{evt.severity}</span>
                    </span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span
                      className={`font-bold text-[11px] ${
                        evt.action === 'BLOCK' || evt.action === 'QUARANTINE'
                          ? 'text-red-400'
                          : evt.action === 'ALERT'
                          ? 'text-amber-400'
                          : 'text-emerald-400'
                      }`}
                    >
                      {evt.action}
                    </span>
                    {isFreshPulse && (isCritical || isHigh) && (
                      <span className="text-[10px] font-bold text-rose-300 uppercase">NEW</span>
                    )}
                  </div>

                  <div className="lg:col-span-3 text-slate-300 whitespace-nowrap tabular-nums text-[11px] truncate">
                    {evt.srcIp}:{evt.srcPort} ➔ {evt.dstIp}:{evt.dstPort} ({evt.proto})
                  </div>

                  <div className="lg:col-span-4 text-slate-200 truncate text-[11px]" title={evt.message}>
                    {evt.message}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Event Inspector Modal if clicked */}
          {selectedEvent && (
            <div className="p-3 bg-slate-900 border border-slate-800 rounded-lg space-y-2 text-xs font-mono shrink-0">
              <div className="flex items-center justify-between gap-2 pb-1 border-b border-slate-800">
                <span className="font-bold text-slate-100 flex items-center gap-2">
                  <TelemetryStreamNodeIcon
                    platform={selectedEvent.platform}
                    severity={selectedEvent.severity}
                    isActiveSignal={true}
                  />
                  <span>Packet &amp; Event Detail: {selectedEvent.id}</span>
                </span>
                <div className="flex items-center gap-3">
                  {onCreateHuntRuleFromEvent && (
                    <button
                      type="button"
                      onClick={() => {
                        onCreateHuntRuleFromEvent(selectedEvent);
                        setIsExpanded(false);
                      }}
                      className="px-2.5 py-1 rounded bg-cyan-950 hover:bg-cyan-900 border border-cyan-700 text-cyan-300 font-semibold text-[11px] transition-colors cursor-pointer whitespace-nowrap"
                    >
                      Build AI Hunt Rule
                    </button>
                  )}
                  <button
                    type="button"
                    onClick={() => setSelectedEvent(null)}
                    className="text-slate-400 hover:text-slate-200 cursor-pointer"
                  >
                    Close
                  </button>
                </div>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-[11px] text-slate-300">
                <div>
                  Device: <span className="text-cyan-400">{selectedEvent.device}</span>
                </div>
                <div>
                  Protocol: <span className="text-cyan-400">{selectedEvent.proto}</span>
                </div>
                <div>
                  Action: <span className="text-red-400 font-bold">{selectedEvent.action}</span>
                </div>
                <div>
                  Delta Anomaly:{' '}
                  <span className="text-amber-400">
                    {selectedEvent.anomalyDelta ? `+${selectedEvent.anomalyDelta}σ` : 'Nominal'}
                  </span>
                </div>
              </div>
              <div className="p-2 bg-slate-950 rounded text-slate-300 leading-relaxed text-[11px]">
                {selectedEvent.message}
              </div>
              {selectedEvent.mitreTechnique && (
                <div className="text-[11px] text-amber-300">
                  MITRE ATT&amp;CK: {selectedEvent.mitreTechnique} ({selectedEvent.mitreTactic})
                </div>
              )}
            </div>
          )}
            </>
          )}
        </div>
      )}
    </div>
  );
};
