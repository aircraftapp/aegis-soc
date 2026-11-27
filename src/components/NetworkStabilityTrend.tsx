import React, { useState, useMemo } from 'react';
import { 
  Activity, 
  TrendingUp, 
  AlertTriangle, 
  Zap, 
  Flame, 
  ShieldAlert, 
  CheckCircle2, 
  Filter, 
  RefreshCw, 
  ArrowUpDown,
  Layers,
  Clock,
  Radio,
  SlidersHorizontal,
  Info,
  Globe,
  Sliders,
  Eye,
  EyeOff,
  Cpu,
  Server,
  Shield,
  Download
} from 'lucide-react';
import {
  ResponsiveContainer,
  ComposedChart,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ReferenceLine,
  Area,
} from 'recharts';
import { TelemetryEvent } from '../types/security';

export interface NetworkStabilityTrendProps {
  telemetryEvents: TelemetryEvent[];
  title?: string;
  description?: string;
  defaultWindowSize?: number;
  className?: string;
}

export type ViewMode = 'global' | 'individual';

export type PlatformKey = 
  | 'OpenBSD' 
  | 'FreeBSD' 
  | 'Linux' 
  | 'PaloAlto' 
  | 'Fortinet' 
  | 'Cisco' 
  | 'OT_ICS' 
  | 'EDR';

interface PlatformConfig {
  key: PlatformKey;
  label: string;
  color: string;
  dataKey: string;
  engine: string;
}

const PLATFORM_CONFIGS: PlatformConfig[] = [
  { key: 'OpenBSD', label: 'OpenBSD (PF)', color: '#06b6d4', dataKey: 'openbsdSMA', engine: 'PF Packet Filter' },
  { key: 'FreeBSD', label: 'FreeBSD (IPFW)', color: '#38bdf8', dataKey: 'freebsdSMA', engine: 'IPFW & Dummynet' },
  { key: 'Linux', label: 'Linux (eBPF)', color: '#10b981', dataKey: 'linuxSMA', engine: 'nftables & XDP' },
  { key: 'PaloAlto', label: 'Palo Alto', color: '#f59e0b', dataKey: 'paloAltoSMA', engine: 'PAN-OS App-ID' },
  { key: 'Fortinet', label: 'Fortinet', color: '#f97316', dataKey: 'fortinetSMA', engine: 'FortiOS ASIC IPS' },
  { key: 'Cisco', label: 'Cisco Firepower', color: '#818cf8', dataKey: 'ciscoSMA', engine: 'Snort 3 Industrial' },
  { key: 'OT_ICS', label: 'Industrial OT/ICS', color: '#c084fc', dataKey: 'otIcsSMA', engine: 'Tofino & SCALANCE' },
  { key: 'EDR', label: 'EDR Fleet', color: '#f43f5e', dataKey: 'edrSMA', engine: 'Capsicum & LSM' },
];

export const NetworkStabilityTrend: React.FC<NetworkStabilityTrendProps> = ({
  telemetryEvents,
  title = 'Network Stability Trend & Anomaly Delta Trajectory',
  description = 'Real-time statistical anomalyDelta moving average tracking network volatility, kernel jitter, and cross-platform drift.',
  defaultWindowSize = 5,
  className = '',
}) => {
  const [viewMode, setViewMode] = useState<ViewMode>('global');
  const [windowSize, setWindowSize] = useState<number>(defaultWindowSize);
  const [sampleLimit, setSampleLimit] = useState<number>(50);
  const [visiblePlatforms, setVisiblePlatforms] = useState<Record<PlatformKey, boolean>>({
    OpenBSD: true,
    FreeBSD: true,
    Linux: true,
    PaloAlto: true,
    Fortinet: true,
    Cisco: true,
    OT_ICS: true,
    EDR: true,
  });

  // Toggle single platform visibility in individual mode
  const togglePlatform = (key: PlatformKey) => {
    setVisiblePlatforms(prev => ({
      ...prev,
      [key]: !prev[key],
    }));
  };

  // Helper to map an event to a normalized platform key
  const getEventPlatformKey = (evt: TelemetryEvent): PlatformKey => {
    const p = evt.platform;
    const dev = (evt.device || '').toLowerCase();
    const msg = (evt.message || '').toLowerCase();

    if (p === 'OpenBSD' || dev.includes('obsd') || dev.includes('pf')) return 'OpenBSD';
    if (p === 'FreeBSD' || dev.includes('fbsd') || dev.includes('ipfw')) return 'FreeBSD';
    if (dev.includes('tofino') || dev.includes('scalance') || dev.includes('scada') || dev.includes('plc') || msg.includes('modbus') || msg.includes('dnp3')) return 'OT_ICS';
    if (p === 'PaloAlto' || dev.includes('pa-') || dev.includes('pan')) return 'PaloAlto';
    if (p === 'Fortinet' || dev.includes('forti')) return 'Fortinet';
    if (p === 'Cisco' || dev.includes('cisco')) return 'Cisco';
    if (p === 'EDR' || dev.includes('edr') || dev.includes('worker') || dev.includes('sensor')) return 'EDR';
    return 'Linux';
  };

  // Build Chronological Timeseries Data with Rolling SMAs (Global + Per-Platform)
  const chartData = useMemo(() => {
    if (telemetryEvents.length === 0) return [];

    // Chronological order (oldest to newest)
    const recent = telemetryEvents.slice(0, sampleLimit).reverse();

    // Running window buffers for individual platforms
    const platformWindows: Record<PlatformKey, number[]> = {
      OpenBSD: [0.4],
      FreeBSD: [0.3],
      Linux: [0.5],
      PaloAlto: [0.6],
      Fortinet: [0.4],
      Cisco: [0.5],
      OT_ICS: [0.2],
      EDR: [0.5],
    };

    // Calculate moving averages at each step
    return recent.map((evt, idx, arr) => {
      const rawDelta = typeof evt.anomalyDelta === 'number'
        ? evt.anomalyDelta
        : evt.severity === 'critical' ? 4.2 : evt.severity === 'high' ? 3.1 : evt.severity === 'medium' ? 1.8 : 0.4;

      const pKey = getEventPlatformKey(evt);

      // 1. Compute Global Rolling SMA over preceding windowSize items
      const startIdx = Math.max(0, idx - windowSize + 1);
      const globalWindow = arr.slice(startIdx, idx + 1);
      const globalSum = globalWindow.reduce((acc, curr) => {
        const val = typeof curr.anomalyDelta === 'number'
          ? curr.anomalyDelta
          : curr.severity === 'critical' ? 4.2 : curr.severity === 'high' ? 3.1 : curr.severity === 'medium' ? 1.8 : 0.4;
        return acc + val;
      }, 0);
      const globalSMA = parseFloat((globalSum / globalWindow.length).toFixed(2));

      // 2. Update platform-specific rolling window
      platformWindows[pKey].push(rawDelta);
      if (platformWindows[pKey].length > windowSize) {
        platformWindows[pKey].shift();
      }

      // Compute current SMA for each platform
      const smas: Record<string, number> = {};
      PLATFORM_CONFIGS.forEach(plat => {
        const win = platformWindows[plat.key];
        const sum = win.reduce((a, b) => a + b, 0);
        smas[plat.dataKey] = parseFloat((sum / win.length).toFixed(2));
      });

      // Format short timestamp
      const shortTime = evt.timestamp.includes(':')
        ? evt.timestamp.split(':').slice(1).join(':')
        : evt.timestamp;

      const isSpike = rawDelta >= 3.0;

      return {
        id: evt.id,
        index: idx + 1,
        time: shortTime,
        rawTimestamp: evt.timestamp,
        anomalyDelta: parseFloat(rawDelta.toFixed(2)),
        globalSMA,
        ...smas,
        isSpike,
        platformKey: pKey,
        device: evt.device,
        severity: evt.severity,
        action: evt.action,
        proto: evt.proto,
        srcIp: evt.srcIp,
        message: evt.message,
      };
    });
  }, [telemetryEvents, sampleLimit, windowSize]);

  // Summary Metrics
  const metrics = useMemo(() => {
    if (chartData.length === 0) {
      return {
        currentGlobalSMA: 0,
        peakDelta: 0,
        spikeCount: 0,
        networkStabilityStatus: 'STABLE' as const,
        activePlatformsCount: 8,
      };
    }

    const lastPoint = chartData[chartData.length - 1];
    const currentGlobalSMA = lastPoint.globalSMA;
    const peakDelta = Math.max(...chartData.map(d => d.anomalyDelta));
    const spikeCount = chartData.filter(d => d.isSpike).length;

    let networkStabilityStatus: 'STABLE' | 'MODERATE JITTER' | 'HIGH INSTABILITY' = 'STABLE';
    if (spikeCount >= 3 || currentGlobalSMA >= 2.5) {
      networkStabilityStatus = 'HIGH INSTABILITY';
    } else if (spikeCount >= 1 || currentGlobalSMA >= 1.4) {
      networkStabilityStatus = 'MODERATE JITTER';
    }

    // Active platform stats
    const platformAverages = PLATFORM_CONFIGS.map(plat => {
      const val = (lastPoint as any)[plat.dataKey] || 0;
      return {
        ...plat,
        currentSMA: val,
      };
    });

    return {
      currentGlobalSMA,
      peakDelta,
      spikeCount,
      networkStabilityStatus,
      platformAverages,
      activePlatformsCount: platformAverages.filter(p => p.currentSMA > 0).length,
    };
  }, [chartData]);

  // Custom Tooltip for Recharts
  const CustomTooltip = ({ active, payload }: any) => {
    if (!active || !payload || !payload.length) return null;
    const data = payload[0].payload;

    return (
      <div className="bg-slate-950/95 border border-slate-700 rounded-xl p-3.5 shadow-2xl font-mono text-xs max-w-sm space-y-2 z-50 backdrop-blur-md">
        <div className="flex items-center justify-between border-b border-slate-800 pb-1.5">
          <div className="flex items-center gap-1.5">
            <span className="font-bold text-cyan-400">{data.device}</span>
            <span className="text-[10px] text-slate-500 font-normal">({data.platformKey})</span>
          </div>
          <span className="text-slate-400 text-[10px]">{data.rawTimestamp}</span>
        </div>

        {viewMode === 'global' ? (
          <div className="space-y-1">
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Raw Anomaly &Delta;:</span>
              <span className={`font-bold tabular-nums ${data.anomalyDelta >= 3.0 ? 'text-red-400' : 'text-slate-200'}`}>
                {data.anomalyDelta}&sigma;
              </span>
            </div>
            <div className="flex items-center justify-between">
              <span className="text-slate-400">Global SMA-{windowSize}:</span>
              <span className="text-cyan-300 font-bold tabular-nums">
                {data.globalSMA}&sigma;
              </span>
            </div>
          </div>
        ) : (
          <div className="space-y-1">
            <div className="flex items-center justify-between pb-1 border-b border-slate-900">
              <span className="text-slate-400">Event &Delta;&sigma;:</span>
              <span className="font-bold text-slate-200">{data.anomalyDelta}&sigma; ({data.platformKey})</span>
            </div>
            <div className="grid grid-cols-2 gap-x-2 gap-y-0.5 text-[10px]">
              {PLATFORM_CONFIGS.filter(p => visiblePlatforms[p.key]).map(plat => (
                <div key={plat.key} className="flex items-center justify-between">
                  <span style={{ color: plat.color }}>{plat.label.split(' ')[0]}:</span>
                  <span className="text-slate-200 tabular-nums font-semibold">
                    {data[plat.dataKey]}&sigma;
                  </span>
                </div>
              ))}
            </div>
          </div>
        )}

        <div className="flex items-center justify-between text-[11px] pt-1 border-t border-slate-850">
          <span className="text-slate-400">Severity / Action:</span>
          <span className={`px-1.5 py-0.2 rounded font-bold uppercase ${
            data.action === 'BLOCK' ? 'bg-red-950 text-red-300 border border-red-800' : 'bg-slate-900 text-amber-300'
          }`}>
            {data.severity} · {data.action}
          </span>
        </div>

        {data.isSpike && (
          <div className="p-1.5 rounded bg-red-950/80 border border-red-800 text-red-300 text-[10px] flex items-center gap-1.5 font-semibold">
            <AlertTriangle className="w-3.5 h-3.5 text-red-400 shrink-0" />
            <span>Statistical Instability Anomaly (&ge;3.0&sigma;)</span>
          </div>
        )}

        <div className="text-[10px] text-slate-300 font-sans truncate border-t border-slate-850 pt-1">
          {data.message}
        </div>
      </div>
    );
  };

  return (
    <div className={`bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 font-sans ${className}`}>
      {/* Top Header Bar & Dual View Toggle */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-3 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded-lg bg-cyan-950/80 border border-cyan-800 text-cyan-400">
              <TrendingUp className="w-4 h-4 animate-pulse" />
            </div>
            <div>
              <h2 className="text-sm sm:text-base font-bold text-slate-100 flex items-center gap-2 flex-wrap">
                <span>{title}</span>
                <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border uppercase ${
                  metrics.networkStabilityStatus === 'STABLE'
                    ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                    : metrics.networkStabilityStatus === 'MODERATE JITTER'
                    ? 'bg-amber-950 text-amber-300 border-amber-800'
                    : 'bg-red-950 text-red-300 border-red-800'
                }`}>
                  {metrics.networkStabilityStatus}
                </span>
                <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-cyan-400 font-semibold">
                  Mode: {viewMode === 'global' ? 'Global Aggregate' : 'Individual Platforms'}
                </span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                {description}
              </p>
            </div>
          </div>
        </div>

        {/* View Toggle & Moving Average Controls */}
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          {/* View Mode Toggle: Global Aggregate vs Individual Platforms */}
          <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800">
            <button
              type="button"
              onClick={() => setViewMode('global')}
              className={`px-3 py-1.5 rounded-md font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
                viewMode === 'global'
                  ? 'bg-cyan-500 text-slate-950 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Globe className="w-3.5 h-3.5" />
              <span>Global Aggregate</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('individual')}
              className={`px-3 py-1.5 rounded-md font-bold transition-all flex items-center gap-1.5 cursor-pointer ${
                viewMode === 'individual'
                  ? 'bg-cyan-500 text-slate-950 shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Individual Platforms</span>
            </button>
          </div>

          {/* Rolling Window Size Selector */}
          <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[11px]">
            <span className="text-slate-400 px-1.5 text-[10px]">Window:</span>
            {[3, 5, 10, 20].map(sz => (
              <button
                key={sz}
                type="button"
                onClick={() => setWindowSize(sz)}
                className={`px-2 py-1 rounded transition-colors ${
                  windowSize === sz 
                    ? 'bg-slate-800 text-cyan-300 font-bold border border-cyan-500/40' 
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                SMA-{sz}
              </button>
            ))}
          </div>

          {/* Sample Limit */}
          <select
            value={sampleLimit}
            onChange={(e) => setSampleLimit(Number(e.target.value))}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
          >
            <option value={30}>30 Events</option>
            <option value={50}>50 Events</option>
            <option value={80}>80 Events</option>
          </select>
        </div>
      </div>

      {/* KPI Ribbon */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Rolling Network SMA</span>
          <div className="text-lg font-bold text-cyan-300 tabular-nums">
            {metrics.currentGlobalSMA}&sigma;
          </div>
          <span className="text-[10px] text-slate-500">{windowSize}-point moving window</span>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Peak Instability Spike</span>
          <div className="text-lg font-bold text-red-400 tabular-nums">
            {metrics.peakDelta}&sigma;
          </div>
          <span className="text-[10px] text-red-400/70">Gaussian delta ceiling</span>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Threshold Breaches</span>
          <div className="text-lg font-bold text-amber-300 tabular-nums">
            {metrics.spikeCount} Spikes
          </div>
          <span className="text-[10px] text-slate-500">&ge; 3.0&sigma; volatility alerts</span>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Active Monitored Tiers</span>
          <div className="text-lg font-bold text-emerald-400 tabular-nums">
            8 Enclave Platforms
          </div>
          <span className="text-[10px] text-slate-500">Purdue Levels 0–4</span>
        </div>
      </div>

      {/* In Individual View Mode: Platform Toggle Switches */}
      {viewMode === 'individual' && (
        <div className="p-3 rounded-xl bg-slate-950 border border-slate-800/80 space-y-2">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="text-slate-400 flex items-center gap-1.5">
              <Sliders className="w-3.5 h-3.5 text-cyan-400" />
              <span>Toggle Individual Platform Trendlines:</span>
            </span>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  const allOn: any = {};
                  PLATFORM_CONFIGS.forEach(p => { allOn[p.key] = true; });
                  setVisiblePlatforms(allOn);
                }}
                className="text-[10px] text-cyan-400 hover:text-cyan-300 font-semibold"
              >
                Select All
              </button>
              <span className="text-slate-700">·</span>
              <button
                type="button"
                onClick={() => {
                  const allOff: any = {};
                  PLATFORM_CONFIGS.forEach(p => { allOff[p.key] = false; });
                  allOff['OpenBSD'] = true;
                  allOff['Linux'] = true;
                  setVisiblePlatforms(allOff);
                }}
                className="text-[10px] text-slate-400 hover:text-slate-200"
              >
                Reset Core
              </button>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            {PLATFORM_CONFIGS.map(plat => {
              const isVisible = visiblePlatforms[plat.key];
              return (
                <button
                  key={plat.key}
                  type="button"
                  onClick={() => togglePlatform(plat.key)}
                  className={`px-2.5 py-1 rounded-lg text-xs font-mono flex items-center gap-2 transition-all border cursor-pointer ${
                    isVisible
                      ? 'bg-slate-900 border-slate-700 text-slate-100 shadow-sm'
                      : 'bg-slate-950 border-slate-850 text-slate-500 opacity-60'
                  }`}
                >
                  <span 
                    className="w-2.5 h-2.5 rounded-full" 
                    style={{ backgroundColor: isVisible ? plat.color : '#475569' }} 
                  />
                  <span>{plat.label}</span>
                  {isVisible ? (
                    <Eye className="w-3 h-3 text-cyan-400" />
                  ) : (
                    <EyeOff className="w-3 h-3 text-slate-600" />
                  )}
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* Main Recharts Viewport */}
      <div className="w-full h-80 pt-1">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart
            data={chartData}
            margin={{ top: 12, right: 20, left: -10, bottom: 0 }}
          >
            <defs>
              <linearGradient id="globalAreaGrad" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#06b6d4" stopOpacity={0.25} />
                <stop offset="95%" stopColor="#06b6d4" stopOpacity={0.0} />
              </linearGradient>
            </defs>

            <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
            
            <XAxis 
              dataKey="time" 
              stroke="#64748b" 
              tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'ui-monospace, monospace' }} 
              interval="preserveStartEnd"
            />
            
            <YAxis 
              stroke="#64748b" 
              domain={[0, 6]} 
              tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'ui-monospace, monospace' }} 
              unit="σ"
            />

            <Tooltip content={<CustomTooltip />} />

            <Legend 
              wrapperStyle={{ 
                paddingTop: '8px', 
                fontSize: '11px', 
                fontFamily: 'ui-monospace, monospace' 
              }} 
            />

            {/* Threshold Reference Lines */}
            <ReferenceLine 
              y={3.0} 
              stroke="#ef4444" 
              strokeDasharray="4 4" 
              strokeWidth={1.5}
              label={{ 
                value: 'Instability Threshold (3.0σ)', 
                fill: '#ef4444', 
                fontSize: 10, 
                position: 'top',
                fontFamily: 'ui-monospace, monospace'
              }} 
            />

            <ReferenceLine 
              y={0.5} 
              stroke="#10b981" 
              strokeDasharray="3 3" 
              strokeWidth={1}
              label={{ 
                value: 'Nominal Baseline Jitter (0.5σ)', 
                fill: '#10b981', 
                fontSize: 9, 
                position: 'insideBottomRight',
                fontFamily: 'ui-monospace, monospace'
              }} 
            />

            {/* VIEW MODE 1: GLOBAL AGGREGATE */}
            {viewMode === 'global' && (
              <>
                {/* Shaded Area for Aggregate Anomaly Intensity */}
                <Area 
                  type="monotone" 
                  dataKey="globalSMA" 
                  fill="url(#globalAreaGrad)" 
                  stroke="none" 
                />

                {/* Raw Event Anomaly Scatter Points */}
                <Line 
                  type="monotone" 
                  dataKey="anomalyDelta" 
                  name="Raw Event Anomaly (anomalyDelta)" 
                  stroke="#ef4444" 
                  strokeWidth={1.5} 
                  strokeOpacity={0.6}
                  dot={(props: any) => {
                    const { cx, cy, payload } = props;
                    if (payload.isSpike) {
                      return (
                        <circle 
                          key={`spike-${payload.id}`}
                          cx={cx} 
                          cy={cy} 
                          r={5} 
                          fill="#ef4444" 
                          stroke="#ffffff" 
                          strokeWidth={1.5}
                          className="animate-pulse"
                        />
                      );
                    }
                    return (
                      <circle 
                        key={`dot-${payload.id}`}
                        cx={cx} 
                        cy={cy} 
                        r={2.5} 
                        fill="#ef4444" 
                        fillOpacity={0.7}
                      />
                    );
                  }}
                  activeDot={{ r: 6, fill: '#ff6b6b' }} 
                />

                {/* Primary Global Moving Average Trendline */}
                <Line 
                  type="monotone" 
                  dataKey="globalSMA" 
                  name={`Global Network Moving Avg (SMA-${windowSize})`} 
                  stroke="#06b6d4" 
                  strokeWidth={3} 
                  dot={false}
                  activeDot={{ r: 6, fill: '#38bdf8' }}
                />
              </>
            )}

            {/* VIEW MODE 2: INDIVIDUAL PLATFORM TRENDS */}
            {viewMode === 'individual' && (
              <>
                {PLATFORM_CONFIGS.map(plat => {
                  if (!visiblePlatforms[plat.key]) return null;
                  return (
                    <Line
                      key={plat.key}
                      type="monotone"
                      dataKey={plat.dataKey}
                      name={`${plat.label} (SMA-${windowSize})`}
                      stroke={plat.color}
                      strokeWidth={2.5}
                      dot={false}
                      activeDot={{ r: 5, fill: plat.color }}
                    />
                  );
                })}
              </>
            )}
          </ComposedChart>
        </ResponsiveContainer>
      </div>

      {/* Bottom Summary Bar */}
      <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono text-slate-400">
        <div className="flex items-center gap-2">
          <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>
            {viewMode === 'global'
              ? `Global aggregate plots rolling SMA across all incoming events. Red dots mark individual raw anomaly spikes.`
              : `Multi-line view correlates distinct kernel drivers (eBPF, PF, IPFW, PAN-OS, FortiOS, Tofino) simultaneously.`}
          </span>
        </div>
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-red-400">
            <span className="w-2 h-2 rounded-full bg-red-500" />
            <span>Spike &ge; 3.0&sigma;</span>
          </span>
          <span className="flex items-center gap-1.5 text-cyan-400">
            <span className="w-2 h-2 rounded-full bg-cyan-400" />
            <span>SMA-{windowSize} Trendline</span>
          </span>
        </div>
      </div>
    </div>
  );
};
