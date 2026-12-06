import React, { useEffect, useMemo, useState } from 'react';
import {
  Radio,
  Activity,
  AlertTriangle,
  CheckCircle2,
  Pause,
  Play,
  ShieldCheck,
  Zap,
  Sliders,
  ArrowRight,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

interface TelecomTrafficAnalyticsWidgetProps {
  onNavigateTab?: (tab: string) => void;
}

type NfvSliceId = 'all' | '5g_sa_core' | 'ims_volte' | 'roaming_ipx';
type AnalyticsChartView = 'signaling' | 'throughput';

interface TrafficSample {
  timeZ: string;
  sipKps: number; // thousand SIP msg/s
  diameterKps: number; // thousand Diameter msg/s
  gtpcKps: number; // thousand GTP-C signaling msg/s
  gtpuGbps: number; // GTP-U user-plane throughput Gbps
  dpiQueuePct: number; // % toward DPI saturation trigger (90% = DPI alert)
}

const SLICE_PROFILES: Record<
  NfvSliceId,
  {
    label: string;
    openstackZone: string;
    sipBase: number;
    diamBase: number;
    gtpcBase: number;
    gtpuBase: number;
    dpiQueueBase: number;
    preCongestionThresholdKps: number;
    dpiTriggerKps: number;
  }
> = {
  all: {
    label: 'All Carrier NFV Slices',
    openstackZone: 'fr-par-telco1 · OpenStack Caracal (SR-IOV + OVS-DPDK)',
    sipBase: 42.6,
    diamBase: 58.4,
    gtpcBase: 64.2,
    gtpuBase: 148.5,
    dpiQueueBase: 61,
    preCongestionThresholdKps: 76,
    dpiTriggerKps: 90,
  },
  '5g_sa_core': {
    label: '5G SA Core (UPF / SMF)',
    openstackZone: 'az-telco-upf-01 · 100GbE SR-IOV VF Pool',
    sipBase: 14.2,
    diamBase: 26.8,
    gtpcBase: 71.5,
    gtpuBase: 112.4,
    dpiQueueBase: 68,
    preCongestionThresholdKps: 76,
    dpiTriggerKps: 90,
  },
  ims_volte: {
    label: 'IMS VoLTE / VoNR Plane',
    openstackZone: 'az-telco-ims-02 · OVS-DPDK PMD Pinned',
    sipBase: 66.8,
    diamBase: 44.1,
    gtpcBase: 19.4,
    gtpuBase: 36.2,
    dpiQueueBase: 58,
    preCongestionThresholdKps: 76,
    dpiTriggerKps: 90,
  },
  roaming_ipx: {
    label: 'Wholesale IPX / Roaming',
    openstackZone: 'gra11-snc-ipx · BGP-EVPN Multi-Tenant',
    sipBase: 24.5,
    diamBase: 68.2,
    gtpcBase: 41.0,
    gtpuBase: 54.8,
    dpiQueueBase: 64,
    preCongestionThresholdKps: 76,
    dpiTriggerKps: 90,
  },
};

function generateSeedHistory(sliceId: NfvSliceId, stormActive: boolean): TrafficSample[] {
  const p = SLICE_PROFILES[sliceId];
  const now = Date.now();
  const points: TrafficSample[] = [];
  for (let i = 11; i >= 0; i--) {
    const d = new Date(now - i * 3000);
    const timeZ = formatZuluTime(d);
    const wave = Math.sin((12 - i) * 0.65);
    const boost = stormActive && i < 4 ? 1.32 : 1.0;
    const sipKps = Number(Math.max(4, (p.sipBase + wave * 3.8 + (Math.random() - 0.5) * 2.5) * boost).toFixed(1));
    const diameterKps = Number(
      Math.max(6, (p.diamBase + Math.cos((12 - i) * 0.5) * 4.2 + (Math.random() - 0.5) * 2.6) * boost).toFixed(1)
    );
    const gtpcKps = Number(
      Math.max(5, (p.gtpcBase + wave * 4.5 + (Math.random() - 0.5) * 3.0) * boost).toFixed(1)
    );
    const gtpuGbps = Number(
      Math.max(12, (p.gtpuBase + wave * 7.4 + (Math.random() - 0.5) * 4.8) * (stormActive && i < 4 ? 1.18 : 1)).toFixed(1)
    );
    const dpiQueuePct = Math.min(
      89,
      Math.max(
        22,
        Math.round(p.dpiQueueBase + wave * 4 + (stormActive && i < 4 ? 21 : 0) + (Math.random() - 0.5) * 3)
      )
    );
    points.push({ timeZ, sipKps, diameterKps, gtpcKps, gtpuGbps, dpiQueuePct });
  }
  return points;
}

export const TelecomTrafficAnalyticsWidget: React.FC<TelecomTrafficAnalyticsWidgetProps> = ({
  onNavigateTab,
}) => {
  const [sliceId, setSliceId] = useState<NfvSliceId>('all');
  const [chartView, setChartView] = useState<AnalyticsChartView>('signaling');
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [stormSimulated, setStormSimulated] = useState<boolean>(false);
  const [mitigationAppliedAtZ, setMitigationAppliedAtZ] = useState<string | null>(null);
  const [history, setHistory] = useState<TrafficSample[]>(() => generateSeedHistory('all', false));

  const profile = SLICE_PROFILES[sliceId];

  useEffect(() => {
    setHistory(generateSeedHistory(sliceId, stormSimulated));
  }, [sliceId, stormSimulated]);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      const p = SLICE_PROFILES[sliceId];
      const boost = stormSimulated ? 1.34 : 1.0;
      const sample: TrafficSample = {
        timeZ: formatZuluTime(),
        sipKps: Number(Math.max(4, (p.sipBase + (Math.random() - 0.45) * 6.5) * boost).toFixed(1)),
        diameterKps: Number(
          Math.max(6, (p.diamBase + (Math.random() - 0.45) * 7.2) * boost).toFixed(1)
        ),
        gtpcKps: Number(Math.max(5, (p.gtpcBase + (Math.random() - 0.45) * 7.8) * boost).toFixed(1)),
        gtpuGbps: Number(
          Math.max(12, (p.gtpuBase + (Math.random() - 0.45) * 11.5) * (stormSimulated ? 1.2 : 1)).toFixed(1)
        ),
        dpiQueuePct: Math.min(
          89,
          Math.max(24, Math.round(p.dpiQueueBase + (stormSimulated ? 22 : 0) + (Math.random() - 0.5) * 6))
        ),
      };
      setHistory((prev) => [...prev.slice(-15), sample]);
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isStreaming, sliceId, stormSimulated]);

  const latest = history[history.length - 1] ?? {
    timeZ: formatZuluTime(),
    sipKps: profile.sipBase,
    diameterKps: profile.diamBase,
    gtpcKps: profile.gtpcBase,
    gtpuGbps: profile.gtpuBase,
    dpiQueuePct: profile.dpiQueueBase,
  };

  const peakSignalingKps = Math.max(latest.sipKps, latest.diameterKps, latest.gtpcKps);
  const preCongestionActive =
    peakSignalingKps >= profile.preCongestionThresholdKps || latest.dpiQueuePct >= 78;
  const dpiHeadroomPct = Math.max(1, 90 - latest.dpiQueuePct);

  const protocolRows = useMemo(() => {
    const classify = (val: number, warnAt: number) =>
      val >= warnAt ? 'PRE-CONGESTION' : 'NOMINAL';
    return [
      {
        protocol: 'SIP (RFC 3261)',
        plane: 'IMS VoLTE / VoNR Call Control (P-CSCF / S-CSCF)',
        rateDisplay: `${latest.sipKps.toFixed(1)} k msg/s`,
        latencyMs: (stormSimulated ? 18.4 : 6.2).toFixed(1),
        dpiHeadroom: `${Math.max(2, Math.round(((90 - latest.sipKps) / 90) * 100))}%`,
        status: classify(latest.sipKps, profile.preCongestionThresholdKps),
      },
      {
        protocol: 'Diameter (RFC 6733)',
        plane: 'S6a / Gx / Rx Policy & Subscriber Auth (DRA / HSS)',
        rateDisplay: `${latest.diameterKps.toFixed(1)} k msg/s`,
        latencyMs: (stormSimulated ? 24.1 : 8.4).toFixed(1),
        dpiHeadroom: `${Math.max(2, Math.round(((90 - latest.diameterKps) / 90) * 100))}%`,
        status: classify(latest.diameterKps, profile.preCongestionThresholdKps),
      },
      {
        protocol: 'GTP-C v2 (3GPP 29.274)',
        plane: '5G/EPC Session & Tunnel Signaling (SMF / SGW-C)',
        rateDisplay: `${latest.gtpcKps.toFixed(1)} k msg/s`,
        latencyMs: (stormSimulated ? 21.7 : 7.1).toFixed(1),
        dpiHeadroom: `${Math.max(2, Math.round(((90 - latest.gtpcKps) / 90) * 100))}%`,
        status: classify(latest.gtpcKps, profile.preCongestionThresholdKps),
      },
      {
        protocol: 'GTP-U (User Plane)',
        plane: 'OpenStack SR-IOV / OVS-DPDK Carrier UPF Backhaul',
        rateDisplay: `${latest.gtpuGbps.toFixed(1)} Gbps`,
        latencyMs: (stormSimulated ? 3.8 : 1.1).toFixed(1),
        dpiHeadroom: `${dpiHeadroomPct}% queue`,
        status: latest.dpiQueuePct >= 78 ? 'PRE-CONGESTION' : 'NOMINAL',
      },
    ];
  }, [latest, stormSimulated, profile.preCongestionThresholdKps, dpiHeadroomPct]);

  const handleApplyPreemptiveMitigation = () => {
    setStormSimulated(false);
    setMitigationAppliedAtZ(formatZuluTime());
  };

  return (
    <section
      aria-label="Telecom Traffic Analytics"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-cyan-300 font-semibold">Carrier NFV Signaling &amp; User Plane</span>
            <span aria-hidden="true">·</span>
            <span>{profile.openstackZone}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">UTC {latest.timeZ}</span>
            <span aria-hidden="true">·</span>
            <span
              className={
                preCongestionActive
                  ? 'text-amber-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {preCongestionActive
                ? `Pre-DPI Congestion Warning (${dpiHeadroomPct}% Headroom)`
                : `DPI Headroom ${dpiHeadroomPct}% Clear`}
            </span>
          </div>

          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <Radio className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Telecom Traffic Analytics</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Monitors real-time SIP, Diameter, and GTP-C/GTP-U carrier signaling load and OpenStack
            NFV throughput, detecting ring-buffer congestion before it trips inline DPI alert
            thresholds.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            aria-label="Select Telecom NFV Slice"
            value={sliceId}
            onChange={(e) => {
              setSliceId(e.target.value as NfvSliceId);
              setMitigationAppliedAtZ(null);
            }}
            className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-700 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500 cursor-pointer"
          >
            {(Object.keys(SLICE_PROFILES) as NfvSliceId[]).map((id) => (
              <option key={id} value={id}>
                {SLICE_PROFILES[id].label}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3.5 h-3.5 text-amber-400" />
                <span>Pause</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 text-emerald-400" />
                <span>Resume</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => {
              setStormSimulated((prev) => !prev);
              setMitigationAppliedAtZ(null);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono font-semibold border transition-colors cursor-pointer whitespace-nowrap ${
              stormSimulated
                ? 'bg-amber-500/20 border-amber-500/60 text-amber-200'
                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-200'
            }`}
          >
            <Zap className="w-3.5 h-3.5 text-amber-400" />
            <span>{stormSimulated ? 'Stop Storm Test' : 'Simulate Signaling Burst'}</span>
          </button>
        </div>
      </div>

      {/* Pre-DPI Congestion Early-Warning Banner */}
      {preCongestionActive ? (
        <div
          role="alert"
          className="rounded-lg bg-amber-950/30 border border-amber-700/70 px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3 text-xs"
        >
          <div className="flex items-start gap-2.5 text-amber-100">
            <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
            <div className="space-y-0.5">
              <div className="font-semibold">
                Pre-DPI Congestion Detected — Signaling Queue at {latest.dpiQueuePct}% (DPI Alert
                Triggers at 90%)
              </div>
              <p className="text-amber-200/80 leading-relaxed">
                Peak carrier signaling reached{' '}
                <span className="font-mono tabular-nums font-semibold">
                  {peakSignalingKps.toFixed(1)} k msg/s
                </span>{' '}
                with only <span className="font-mono tabular-nums">{dpiHeadroomPct}%</span> OVS-DPDK
                ring headroom remaining. Trigger pre-emptive VNF scale-out and SIP/Diameter
                token-bucket pacing to avoid DPI drops.
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={handleApplyPreemptiveMitigation}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-xs transition-colors shrink-0 cursor-pointer whitespace-nowrap"
          >
            <Sliders className="w-3.5 h-3.5" />
            <span>Apply Pre-Emptive Pacing</span>
          </button>
        </div>
      ) : (
        <div className="rounded-lg bg-emerald-950/20 border border-emerald-800/60 px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-xs">
          <div className="flex items-center gap-2 text-emerald-200">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              {mitigationAppliedAtZ
                ? `[${mitigationAppliedAtZ}] Pre-emptive NFV rate-limiting and SR-IOV queue pacing engaged — signaling stabilized below DPI trigger.`
                : `All carrier signaling planes (SIP, Diameter, GTP-C/U) operating within nominal OpenStack NFV envelope with ${dpiHeadroomPct}% headroom before DPI alert threshold.`}
            </span>
          </div>
          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab('health')}
              className="inline-flex items-center gap-1 font-mono text-[11px] text-cyan-300 hover:text-cyan-200 cursor-pointer whitespace-nowrap"
            >
              <span>Inspect OpenStack &amp; Ceph Health</span>
              <ArrowRight className="w-3 h-3" />
            </button>
          )}
        </div>
      )}

      {/* 4-Column KPI Strip (Hairline Divided) */}
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-800 rounded-lg bg-slate-950/50 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 font-mono">
        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">SIP Signaling Load</div>
          <div className="text-lg font-bold text-cyan-300 tabular-nums">
            {latest.sipKps.toFixed(1)}{' '}
            <span className="text-xs font-normal text-slate-400">k req/s</span>
          </div>
          <div className="text-[11px] text-slate-500">IMS INVITE · REGISTER · VoLTE</div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Diameter Control Plane</div>
          <div className="text-lg font-bold text-amber-300 tabular-nums">
            {latest.diameterKps.toFixed(1)}{' '}
            <span className="text-xs font-normal text-slate-400">k msg/s</span>
          </div>
          <div className="text-[11px] text-slate-500">S6a · Gx · Rx DRA Auth</div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">GTP-C / GTP-U Throughput</div>
          <div className="text-lg font-bold text-emerald-300 tabular-nums">
            {latest.gtpuGbps.toFixed(1)}{' '}
            <span className="text-xs font-normal text-slate-400">Gbps</span>
          </div>
          <div className="text-[11px] text-slate-500 tabular-nums">
            GTP-C {latest.gtpcKps.toFixed(1)}k tunnels/s · SR-IOV
          </div>
        </div>

        <div className="p-3.5 space-y-1">
          <div className="text-[11px] text-slate-400">Pre-DPI Queue Pressure</div>
          <div
            className={`text-lg font-bold tabular-nums ${
              latest.dpiQueuePct >= 78 ? 'text-amber-300' : 'text-slate-100'
            }`}
          >
            {latest.dpiQueuePct}%{' '}
            <span className="text-xs font-normal text-slate-400">/ 90% DPI</span>
          </div>
          <div className="h-1.5 w-full bg-slate-800 rounded-full overflow-hidden mt-1">
            <div
              className={`h-full rounded-full ${
                latest.dpiQueuePct >= 78 ? 'bg-amber-400' : 'bg-cyan-400'
              }`}
              style={{ width: `${Math.min(100, latest.dpiQueuePct)}%` }}
            />
          </div>
        </div>
      </div>

      {/* Main Chart + Protocol Breakdown */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>
                {chartView === 'signaling'
                  ? 'Signaling Load Trend — SIP · Diameter · GTP-C (k msg/s)'
                  : 'NFV User-Plane Throughput (Gbps) vs DPI Queue Load (%)'}
              </span>
            </div>

            <div className="inline-flex p-0.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px]">
              <button
                type="button"
                onClick={() => setChartView('signaling')}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  chartView === 'signaling'
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                Signaling (SIP/Diam/GTP)
              </button>
              <button
                type="button"
                onClick={() => setChartView('throughput')}
                className={`px-2.5 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                  chartView === 'throughput'
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                Throughput &amp; DPI Queue
              </button>
            </div>
          </div>

          <div className="h-[230px] w-full">
            {chartView === 'signaling' ? (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={history} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 10 }} domain={[0, 105]} unit="k" />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: '11px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <ReferenceLine
                    y={profile.preCongestionThresholdKps}
                    stroke="#f59e0b"
                    strokeDasharray="4 4"
                    label={{
                      value: 'Pre-Congestion 76k',
                      position: 'insideTopRight',
                      fill: '#fbbf24',
                      fontSize: 10,
                    }}
                  />
                  <ReferenceLine
                    y={profile.dpiTriggerKps}
                    stroke="#f43f5e"
                    strokeDasharray="3 3"
                    label={{
                      value: 'DPI Alert 90k',
                      position: 'insideTopLeft',
                      fill: '#fb7185',
                      fontSize: 10,
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="sipKps"
                    name="SIP (k req/s)"
                    stroke="#22d3ee"
                    fill="#22d3ee"
                    fillOpacity={0.12}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="diameterKps"
                    name="Diameter (k msg/s)"
                    stroke="#f59e0b"
                    fill="#f59e0b"
                    fillOpacity={0.1}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="gtpcKps"
                    name="GTP-C (k msg/s)"
                    stroke="#10b981"
                    fill="#10b981"
                    fillOpacity={0.1}
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            ) : (
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart data={history} margin={{ top: 8, right: 12, left: -12, bottom: 0 }}>
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                  <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                  <YAxis stroke="#64748b" tick={{ fontSize: 10 }} />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#0f172a',
                      borderColor: '#334155',
                      fontSize: '11px',
                    }}
                  />
                  <Legend wrapperStyle={{ fontSize: '11px' }} />
                  <ReferenceLine
                    y={90}
                    stroke="#f43f5e"
                    strokeDasharray="3 3"
                    label={{
                      value: '90% DPI Trigger',
                      position: 'insideTopRight',
                      fill: '#fb7185',
                      fontSize: 10,
                    }}
                  />
                  <Area
                    type="monotone"
                    dataKey="gtpuGbps"
                    name="GTP-U Throughput (Gbps)"
                    stroke="#22d3ee"
                    fill="#22d3ee"
                    fillOpacity={0.15}
                    strokeWidth={2}
                  />
                  <Area
                    type="monotone"
                    dataKey="dpiQueuePct"
                    name="DPI Queue Pressure (%)"
                    stroke="#f59e0b"
                    fill="#f59e0b"
                    fillOpacity={0.12}
                    strokeWidth={2}
                  />
                </AreaChart>
              </ResponsiveContainer>
            )}
          </div>
        </div>

        {/* Right 5 Columns: Carrier Protocol Telemetry Breakdown */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between space-y-3">
          <div className="flex items-center justify-between">
            <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
              <span>Carrier Signaling &amp; DPI Headroom Matrix</span>
            </div>
            <span className="text-[11px] font-mono text-slate-500">3GPP · ETSI NFV</span>
          </div>

          <div className="divide-y divide-slate-800/80 text-xs">
            {protocolRows.map((row) => {
              const isWarn = row.status === 'PRE-CONGESTION';
              return (
                <div key={row.protocol} className="py-2.5 first:pt-0 last:pb-0 space-y-1">
                  <div className="flex items-center justify-between gap-2 font-mono">
                    <span className="font-semibold text-slate-100">{row.protocol}</span>
                    <span
                      className={`text-[11px] font-semibold ${
                        isWarn ? 'text-amber-300' : 'text-emerald-300'
                      }`}
                    >
                      {row.status}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400">{row.plane}</div>
                  <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono tabular-nums text-slate-300 pt-0.5">
                    <span>Load {row.rateDisplay}</span>
                    <span>p99 {row.latencyMs} ms</span>
                    <span className={isWarn ? 'text-amber-300' : 'text-cyan-300'}>
                      Headroom {row.dpiHeadroom}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
};
