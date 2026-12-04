import React from 'react';
import {
  Globe,
  Activity,
  AlertTriangle,
  CheckCircle2,
  ArrowRightLeft,
  Radio,
} from 'lucide-react';
import {
  SubseaFailoverMode,
  getSubseaTelemetryForMode,
} from '../data/pqcTunnelAndSubseaData';

interface GlobalConnectivitySubseaPanelProps {
  failoverMode: SubseaFailoverMode;
  onChangeFailoverMode: (mode: SubseaFailoverMode) => void;
}

export const GlobalConnectivitySubseaPanel: React.FC<GlobalConnectivitySubseaPanelProps> = ({
  failoverMode,
  onChangeFailoverMode,
}) => {
  const telemetry = getSubseaTelemetryForMode(failoverMode);

  const getStatusMeta = (
    status: 'ACTIVE_PRIMARY' | 'ACTIVE_FAILOVER_CARRY' | 'DEGRADED_REROUTED' | 'FAULT_ISOLATED'
  ) => {
    switch (status) {
      case 'ACTIVE_PRIMARY':
        return {
          label: 'Active Primary',
          textClass: 'text-emerald-400',
          borderClass: 'border-emerald-800/80',
          strokeColor: '#10b981',
        };
      case 'ACTIVE_FAILOVER_CARRY':
        return {
          label: 'Active Failover Carry',
          textClass: 'text-cyan-300',
          borderClass: 'border-cyan-600/80',
          strokeColor: '#22d3ee',
        };
      case 'DEGRADED_REROUTED':
        return {
          label: 'Degraded — Traffic Rerouted',
          textClass: 'text-amber-400',
          borderClass: 'border-amber-700/80',
          strokeColor: '#f59e0b',
        };
      case 'FAULT_ISOLATED':
        return {
          label: 'Cable Fault — Isolated',
          textClass: 'text-rose-400',
          borderClass: 'border-rose-800/80',
          strokeColor: '#f43f5e',
        };
    }
  };

  const gcfRoute = telemetry.routes[0];
  const arcosRoute = telemetry.routes[1];
  const gcfStyle = getStatusMeta(gcfRoute.status);
  const arcosStyle = getStatusMeta(arcosRoute.status);

  return (
    <div className="bg-slate-950 border border-cyan-800/70 rounded-xl p-5 space-y-5">
      {/* Header & Failover Mode Switcher */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-sm font-bold text-slate-100">
            <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Global Subsea Connectivity Overlay — GCF &amp; ARCOS-1 Live Failover</span>
          </div>
          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            {telemetry.summary}
          </p>
        </div>

        <div className="inline-flex flex-wrap p-1 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[11px] shrink-0">
          {(
            [
              { id: 'DUAL_ACTIVE_NOMINAL', label: 'Dual-Active Nominal' },
              { id: 'GCF_DEGRADED_ARCOS_FAILOVER', label: 'GCF Degraded -> ARCOS-1' },
              { id: 'ARCOS_FAULT_GCF_FAILOVER', label: 'ARCOS-1 Cut -> GCF' },
            ] as const
          ).map((opt) => (
            <button
              key={opt.id}
              type="button"
              onClick={() => onChangeFailoverMode(opt.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                failoverMode === opt.id
                  ? 'bg-cyan-950 text-cyan-300 font-bold border border-cyan-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>
      </div>

      {/* Interactive Subsea Route Path Visualizer */}
      <div className="rounded-xl bg-slate-900/70 border border-slate-800 p-4">
        <svg viewBox="0 0 880 150" className="w-full h-36 select-none" role="img" aria-label="GCF and ARCOS-1 subsea cable route latency and failover diagram">
          {/* Background subtle grid */}
          <line x1="80" y1="75" x2="800" y2="75" stroke="#1e293b" strokeDasharray="3,4" />

          {/* GCF Upper Arc */}
          <path
            d="M 110 75 Q 440 8 770 75"
            fill="none"
            stroke={gcfStyle.strokeColor}
            strokeWidth={gcfRoute.status === 'ACTIVE_FAILOVER_CARRY' ? 4 : 2.8}
            strokeDasharray={gcfRoute.status === 'DEGRADED_REROUTED' ? '6,5' : undefined}
          />
          <rect x="330" y="12" width="220" height="24" rx="6" fill="#020617" stroke={gcfStyle.strokeColor} strokeWidth="1" />
          <text x="440" y="28" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontFamily="monospace" fontWeight="700">
            GCF: {gcfRoute.latencyMs > 0 ? `${gcfRoute.latencyMs}ms` : 'DOWN'} · {gcfRoute.throughputGbps} Gbps
          </text>

          {/* ARCOS-1 Lower Arc */}
          <path
            d="M 110 75 Q 440 142 770 75"
            fill="none"
            stroke={arcosStyle.strokeColor}
            strokeWidth={arcosRoute.status === 'ACTIVE_FAILOVER_CARRY' ? 4 : 2.8}
            strokeDasharray={arcosRoute.status === 'FAULT_ISOLATED' ? '4,6' : undefined}
          />
          <rect x="315" y="114" width="250" height="24" rx="6" fill="#020617" stroke={arcosStyle.strokeColor} strokeWidth="1" />
          <text x="440" y="130" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontFamily="monospace" fontWeight="700">
            ARCOS-1: {arcosRoute.latencyMs > 0 ? `${arcosRoute.latencyMs}ms` : 'ISOLATED'} · {arcosRoute.throughputGbps} Gbps
          </text>

          {/* Left Hub: EU / Guadeloupe Sovereign CLS */}
          <circle cx="110" cy="75" r="22" fill="#0f172a" stroke="#22d3ee" strokeWidth="2" />
          <text x="110" y="73" textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="700">
            EU / GPE
          </text>
          <text x="110" y="84" textAnchor="middle" fill="#94a3b8" fontSize="8" fontFamily="monospace">
            CLS Hub
          </text>

          {/* Right Hub: NAP of the Americas Miami MI1 */}
          <circle cx="770" cy="75" r="22" fill="#0f172a" stroke="#22d3ee" strokeWidth="2" />
          <text x="770" y="73" textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace" fontWeight="700">
            MIA MI1
          </text>
          <text x="770" y="84" textAnchor="middle" fill="#94a3b8" fontSize="8" fontFamily="monospace">
            NAP Core
          </text>

          {/* Center Failover State Badge */}
          <text x="440" y="79" textAnchor="middle" fill="#94a3b8" fontSize="10" fontFamily="monospace">
            {telemetry.modeLabel}
          </text>
        </svg>
      </div>

      {/* Detailed Route Telemetry Cards */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {telemetry.routes.map((route) => {
          const meta = getStatusMeta(route.status);
          return (
            <div
              key={route.id}
              className={`p-4 rounded-xl bg-slate-900 border ${meta.borderClass} space-y-3`}
            >
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
                <div>
                  <div className="text-sm font-bold text-slate-100 flex items-center gap-2">
                    <Radio className={`w-4 h-4 shrink-0 ${meta.textClass}`} />
                    <span>{route.fullName}</span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                    {route.landingStations}
                  </div>
                </div>
                <span className={`text-xs font-mono font-bold flex items-center gap-1 ${meta.textClass}`}>
                  {route.status === 'ACTIVE_PRIMARY' || route.status === 'ACTIVE_FAILOVER_CARRY' ? (
                    <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                  )}
                  <span>{meta.label}</span>
                </span>
              </div>

              <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs tabular-nums">
                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Latency (RTT)</div>
                  <div className="text-sm font-bold text-slate-100 mt-0.5">
                    {route.latencyMs > 0 ? `${route.latencyMs} ms` : 'OFFLINE'}
                  </div>
                  <div className="text-[10px] text-slate-500">Base: {route.baselineLatencyMs}ms</div>
                </div>

                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Throughput</div>
                  <div className="text-sm font-bold text-cyan-300 mt-0.5">
                    {route.throughputGbps.toFixed(1)} Gbps
                  </div>
                  <div className="text-[10px] text-slate-500">
                    {route.utilizationPct}% of {route.capacityGbps}G
                  </div>
                </div>

                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">Optical SNR</div>
                  <div className="text-sm font-bold text-emerald-400 mt-0.5">
                    {route.opticalSnrDb.toFixed(1)} dB
                  </div>
                  <div className="text-[10px] text-slate-500">Loss: {route.packetLossPct}%</div>
                </div>

                <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                  <div className="text-[10px] text-slate-500">PQC Tunnels</div>
                  <div className="text-sm font-bold text-slate-100 mt-0.5">
                    {route.activePqcTunnels} active
                  </div>
                  <div className="text-[10px] text-slate-500">
                    {route.bgpConvergenceMs > 0 ? `Failover: ${route.bgpConvergenceMs}ms` : 'Stable'}
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400 pt-1">
                <span className="flex items-center gap-1.5">
                  <ArrowRightLeft className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                  <span>{route.corridor}</span>
                </span>
                <span className="flex items-center gap-1 text-slate-500 shrink-0">
                  <Activity className="w-3 h-3" />
                  <span>ML-KEM-768 Protected</span>
                </span>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
