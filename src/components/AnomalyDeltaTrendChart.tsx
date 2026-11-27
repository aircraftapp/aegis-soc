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
  Info
} from 'lucide-react';
import {
  ResponsiveContainer,
  LineChart,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
  ReferenceLine,
  Area,
  ComposedChart
} from 'recharts';
import { TelemetryEvent } from '../types/security';

interface AnomalyDeltaTrendChartProps {
  telemetryEvents: TelemetryEvent[];
  title?: string;
  description?: string;
  defaultWindowSize?: number;
}

export const AnomalyDeltaTrendChart: React.FC<AnomalyDeltaTrendChartProps> = ({
  telemetryEvents,
  title = 'Network Instability & Anomaly Delta Trend',
  description = 'Real-time telemetry event anomalyDelta trajectory with rolling moving average to identify sudden spikes and kernel-level flow instability.',
  defaultWindowSize = 5,
}) => {
  const [windowSize, setWindowSize] = useState<number>(defaultWindowSize);
  const [platformFilter, setPlatformFilter] = useState<string>('all');
  const [sampleLimit, setSampleLimit] = useState<number>(40);

  // Filter and prepare chronological dataset
  const processedData = useMemo(() => {
    // Filter events by platform if needed
    let filtered = telemetryEvents;
    if (platformFilter !== 'all') {
      filtered = filtered.filter(e => e.platform.toLowerCase() === platformFilter.toLowerCase());
    }

    // Take the most recent events and reverse them to display chronological order (oldest -> newest)
    const recent = filtered.slice(0, sampleLimit).reverse();

    if (recent.length === 0) return [];

    // Calculate rolling moving average
    const dataPoints = recent.map((evt, idx, arr) => {
      const rawDelta = typeof evt.anomalyDelta === 'number' 
        ? evt.anomalyDelta 
        : evt.severity === 'critical' ? 4.2 : evt.severity === 'high' ? 3.1 : evt.severity === 'medium' ? 1.8 : 0.2;

      // Calculate Simple Moving Average (SMA) over preceding windowSize items
      const startIdx = Math.max(0, idx - windowSize + 1);
      const windowItems = arr.slice(startIdx, idx + 1);
      const sum = windowItems.reduce((acc, curr) => {
        const val = typeof curr.anomalyDelta === 'number' 
          ? curr.anomalyDelta 
          : curr.severity === 'critical' ? 4.2 : curr.severity === 'high' ? 3.1 : curr.severity === 'medium' ? 1.8 : 0.2;
        return acc + val;
      }, 0);
      const movingAvg = parseFloat((sum / windowItems.length).toFixed(2));

      // Flag if raw delta spikes significantly above threshold or moving average
      const isSpike = rawDelta >= 3.0 || (rawDelta > movingAvg * 1.8 && rawDelta > 2.0);

      // Short timestamp or index
      const shortTime = evt.timestamp.includes(':') 
        ? evt.timestamp.split(':').slice(1).join(':')
        : evt.timestamp;

      return {
        id: evt.id,
        rawTimestamp: evt.timestamp,
        time: shortTime,
        index: idx + 1,
        anomalyDelta: parseFloat(rawDelta.toFixed(2)),
        movingAverage: movingAvg,
        isSpike,
        severity: evt.severity,
        platform: evt.platform,
        device: evt.device,
        action: evt.action,
        proto: evt.proto,
        srcIp: evt.srcIp,
        message: evt.message,
      };
    });

    return dataPoints;
  }, [telemetryEvents, platformFilter, sampleLimit, windowSize]);

  // Summary Metrics
  const metrics = useMemo(() => {
    if (processedData.length === 0) {
      return { currentSMA: 0, peakDelta: 0, spikeCount: 0, status: 'STABLE' };
    }

    const currentSMA = processedData[processedData.length - 1].movingAverage;
    const peakDelta = Math.max(...processedData.map(d => d.anomalyDelta));
    const spikeCount = processedData.filter(d => d.isSpike).length;

    let status: 'STABLE' | 'ELEVATED JITTER' | 'CRITICAL VOLATILITY' = 'STABLE';
    if (spikeCount >= 3 || currentSMA >= 2.5) {
      status = 'CRITICAL VOLATILITY';
    } else if (spikeCount >= 1 || currentSMA >= 1.5) {
      status = 'ELEVATED JITTER';
    }

    return {
      currentSMA,
      peakDelta,
      spikeCount,
      status,
    };
  }, [processedData]);

  // Custom Recharts Tooltip
  const CustomTooltip = ({ active, payload }: any) => {
    if (active && payload && payload.length) {
      const data = payload[0].payload;
      return (
        <div className="bg-slate-950 border border-slate-700 rounded-lg p-3 shadow-xl font-mono text-xs max-w-xs space-y-1.5 z-50">
          <div className="flex items-center justify-between border-b border-slate-800 pb-1">
            <span className="text-cyan-400 font-bold">{data.device}</span>
            <span className="text-slate-400 text-[10px]">{data.rawTimestamp}</span>
          </div>

          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400">Raw Anomaly Delta:</span>
            <span className={`font-bold tabular-nums ${data.anomalyDelta >= 3.0 ? 'text-red-400' : 'text-slate-200'}`}>
              {data.anomalyDelta}σ
            </span>
          </div>

          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400">Moving Avg (SMA-{windowSize}):</span>
            <span className="text-cyan-300 font-bold tabular-nums">
              {data.movingAverage}σ
            </span>
          </div>

          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400">Severity / Action:</span>
            <span className="uppercase text-amber-300">
              {data.severity} ({data.action})
            </span>
          </div>

          {data.isSpike && (
            <div className="p-1 rounded bg-red-950/80 border border-red-800 text-red-300 text-[10px] flex items-center gap-1 font-semibold">
              <AlertTriangle className="w-3 h-3 text-red-400" />
              <span>Instability Spike Detected (&gt; 3.0σ)</span>
            </div>
          )}

          <div className="text-[10px] text-slate-300 font-sans truncate border-t border-slate-800/80 pt-1">
            {data.message}
          </div>
        </div>
      );
    }
    return null;
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4 font-sans">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-3 border-b border-slate-800">
        <div>
          <div className="flex items-center gap-2">
            <div className="p-1.5 rounded-lg bg-cyan-950/80 border border-cyan-800 text-cyan-400">
              <TrendingUp className="w-4 h-4 animate-pulse" />
            </div>
            <div>
              <h2 className="text-sm sm:text-base font-bold text-slate-100 flex items-center gap-2">
                <span>{title}</span>
                <span className={`text-[10px] font-mono font-bold px-2 py-0.5 rounded border uppercase ${
                  metrics.status === 'STABLE'
                    ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                    : metrics.status === 'ELEVATED JITTER'
                    ? 'bg-amber-950 text-amber-300 border-amber-800'
                    : 'bg-red-950 text-red-300 border-red-800'
                }`}>
                  {metrics.status}
                </span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                {description}
              </p>
            </div>
          </div>
        </div>

        {/* Filter Controls */}
        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          {/* Moving Average Window Selector */}
          <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[11px]">
            <span className="text-slate-400 px-1.5 text-[10px]">SMA:</span>
            {[3, 5, 10].map(sz => (
              <button
                key={sz}
                type="button"
                onClick={() => setWindowSize(sz)}
                className={`px-2 py-0.5 rounded transition-colors ${
                  windowSize === sz 
                    ? 'bg-cyan-500 text-slate-950 font-bold' 
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {sz}
              </button>
            ))}
          </div>

          {/* Platform Filter */}
          <select
            value={platformFilter}
            onChange={(e) => setPlatformFilter(e.target.value)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
          >
            <option value="all">All Platforms</option>
            <option value="openbsd">OpenBSD</option>
            <option value="freebsd">FreeBSD</option>
            <option value="linux">Linux</option>
            <option value="paloalto">Palo Alto</option>
            <option value="edr">EDR</option>
          </select>

          {/* Sample Limit */}
          <select
            value={sampleLimit}
            onChange={(e) => setSampleLimit(Number(e.target.value))}
            className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-slate-200 focus:outline-none focus:border-cyan-500 text-xs"
          >
            <option value={25}>25 Events</option>
            <option value={40}>40 Events</option>
            <option value={60}>60 Events</option>
          </select>
        </div>
      </div>

      {/* KPI Numerical Ribbon */}
      <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-xs font-mono">
        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Current Rolling SMA</span>
          <div className="text-lg font-bold text-cyan-300 tabular-nums">
            {metrics.currentSMA}σ
          </div>
          <span className="text-[10px] text-slate-500">{windowSize}-point moving window</span>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Peak Instability Spike</span>
          <div className="text-lg font-bold text-red-400 tabular-nums">
            {metrics.peakDelta}σ
          </div>
          <span className="text-[10px] text-red-400/70">Gaussian delta ceiling</span>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Spikes Detected</span>
          <div className="text-lg font-bold text-amber-300 tabular-nums">
            {metrics.spikeCount} Spikes
          </div>
          <span className="text-[10px] text-slate-500">Breached &gt; 3.0σ limit</span>
        </div>

        <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-0.5">
          <span className="text-slate-400 text-[11px]">Telemetry Buffer</span>
          <div className="text-lg font-bold text-emerald-400 tabular-nums">
            {processedData.length} Events
          </div>
          <span className="text-[10px] text-slate-500">Chronological time series</span>
        </div>
      </div>

      {/* Recharts Chart Viewport */}
      <div className="w-full h-72 pt-1">
        <ResponsiveContainer width="100%" height="100%">
          <ComposedChart
            data={processedData}
            margin={{ top: 10, right: 20, left: -10, bottom: 0 }}
          >
            <defs>
              <linearGradient id="areaGradient" x1="0" y1="0" x2="0" y2="1">
                <stop offset="5%" stopColor="#ef4444" stopOpacity={0.25} />
                <stop offset="95%" stopColor="#ef4444" stopOpacity={0.0} />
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

            {/* Threshold References */}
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

            {/* Shaded Area for Anomaly Intensity */}
            <Area 
              type="monotone" 
              dataKey="anomalyDelta" 
              fill="url(#areaGradient)" 
              stroke="none" 
            />

            {/* Raw Anomaly Delta Line */}
            <Line 
              type="monotone" 
              dataKey="anomalyDelta" 
              name="Raw Event Anomaly (anomalyDelta)" 
              stroke="#ef4444" 
              strokeWidth={2} 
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
                  />
                );
              }}
              activeDot={{ r: 6, fill: '#ff6b6b' }} 
            />

            {/* Moving Average Line */}
            <Line 
              type="monotone" 
              dataKey="movingAverage" 
              name={`Rolling Moving Average (SMA-${windowSize})`} 
              stroke="#06b6d4" 
              strokeWidth={2.5} 
              dot={false}
              activeDot={{ r: 5, fill: '#38bdf8' }}
            />
          </ComposedChart>
        </ResponsiveContainer>
      </div>

      {/* Footer Info / Spike Breakdown */}
      <div className="pt-2 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono text-slate-400">
        <div className="flex items-center gap-2">
          <Info className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>
            Spikes occur when flow deviations breach 3.0σ standard deviations from the calibrated baseline.
          </span>
        </div>
        <div className="flex items-center gap-3">
          <span className="flex items-center gap-1.5 text-red-400">
            <span className="w-2 h-2 rounded-full bg-red-500" />
            <span>Spike Alert Flagged</span>
          </span>
          <span className="flex items-center gap-1.5 text-cyan-400">
            <span className="w-2 h-2 rounded-full bg-cyan-400" />
            <span>Moving Trendline</span>
          </span>
        </div>
      </div>
    </div>
  );
};
