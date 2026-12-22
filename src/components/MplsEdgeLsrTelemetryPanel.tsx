import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  Check,
  CheckCircle2,
  Copy,
  Pause,
  Play,
  Radio,
  Router,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import {
  Area,
  CartesianGrid,
  ComposedChart,
  Line,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { useI18n } from '../i18n/translations';

interface EdgeLsrLspSpec {
  id: string;
  lspName: string;
  vrf: string;
  ingressPe: string;
  egressPe: string;
  outerLabel: string;
  vpnLabel: string;
  rdRt: string;
  encapStack: string;
  baseLossPct: number;
  baseJitterMs: number;
  baseDelayMs: number;
  frrBackupLsp: string;
}

interface TelemetrySample {
  tick: string;
  lossPct: number;
  jitterMs: number;
  delayMs: number;
}

const EDGE_LSR_LSPS: EdgeLsrLspSpec[] = [
  {
    id: 'lsp-eu-par-fra',
    lspName: 'LSP-EU-PAR-FRA-01',
    vrf: 'VRF-BANKING-EU',
    ingressPe: 'pe-lsr-par-edge01',
    egressPe: 'pe-lsr-fra-edge02',
    outerLabel: '16041 -> 16088 (PHP)',
    vpnLabel: '24010 (S=1)',
    rdRt: '65100:1010',
    encapStack: 'MPLS / SR-MPLS · EXP 5 (EF)',
    baseLossPct: 0.012,
    baseJitterMs: 0.48,
    baseDelayMs: 9.8,
    frrBackupLsp: 'TI-LFA-BRU-BYPASS-16901',
  },
  {
    id: 'lsp-eu-par-ams',
    lspName: 'LSP-EU-PAR-AMS-02',
    vrf: 'VRF-HEALTHCARE-HDS',
    ingressPe: 'pe-lsr-par-edge01',
    egressPe: 'pe-lsr-ams-edge03',
    outerLabel: '16102 -> Imp-Null',
    vpnLabel: '24020 (S=1)',
    rdRt: '65100:2020',
    encapStack: 'MPLS over WireGuard/VXLAN · EXP 4',
    baseLossPct: 0.018,
    baseJitterMs: 0.62,
    baseDelayMs: 11.4,
    frrBackupLsp: 'TI-LFA-LUX-BYPASS-16912',
  },
  {
    id: 'lsp-carib-mia',
    lspName: 'LSP-CARIB-GCF-MIA-03',
    vrf: 'VRF-SOVEREIGN-OT',
    ingressPe: 'pe-lsr-ptp-edge01',
    egressPe: 'pe-lsr-mia-nap01',
    outerLabel: '16244 -> 16309 (PHP)',
    vpnLabel: '24099 (S=1)',
    rdRt: '65100:4099',
    encapStack: 'MPLS L3VPN + IPsec IKEv2 · EXP 5',
    baseLossPct: 0.031,
    baseJitterMs: 1.12,
    baseDelayMs: 31.2,
    frrBackupLsp: 'TI-LFA-SCF-BYPASS-16955',
  },
];

function buildInitialSamples(lsp: EdgeLsrLspSpec): TelemetrySample[] {
  const now = Date.now();
  return Array.from({ length: 16 }, (_, idx) => {
    const t = new Date(now - (15 - idx) * 2000);
    const wave = Math.sin(idx * 0.7) * 0.14;
    return {
      tick: t.toISOString().slice(11, 19),
      lossPct: Number(Math.max(0, lsp.baseLossPct + wave * 0.012).toFixed(3)),
      jitterMs: Number(Math.max(0.15, lsp.baseJitterMs + wave * 0.45).toFixed(2)),
      delayMs: Number((lsp.baseDelayMs + wave * 0.8).toFixed(2)),
    };
  });
}

export const MplsEdgeLsrTelemetryPanel: React.FC = () => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [selectedLspId, setSelectedLspId] = useState<string>(EDGE_LSR_LSPS[0].id);
  const [liveStreaming, setLiveStreaming] = useState<boolean>(true);
  const [congestionInjected, setCongestionInjected] = useState<boolean>(false);
  const [frrBypassActive, setFrrBypassActive] = useState<boolean>(false);
  const [copiedCli, setCopiedCli] = useState<boolean>(false);

  const selectedLsp = useMemo(
    () => EDGE_LSR_LSPS.find((item) => item.id === selectedLspId) || EDGE_LSR_LSPS[0],
    [selectedLspId]
  );

  const [samples, setSamples] = useState<TelemetrySample[]>(() =>
    buildInitialSamples(EDGE_LSR_LSPS[0])
  );

  // Reset series cleanly when switching LSP
  useEffect(() => {
    setSamples(buildInitialSamples(selectedLsp));
    setCongestionInjected(false);
    setFrrBypassActive(false);
  }, [selectedLsp]);

  // Real-time LSP Path Loss & Jitter telemetry ticker
  useEffect(() => {
    if (!liveStreaming) return;
    const timer = window.setInterval(() => {
      const ts = new Date().toISOString().slice(11, 19);
      setSamples((prev) => {
        const randA = (Math.random() - 0.5) * 2;
        const randB = (Math.random() - 0.5) * 2;
        let nextLoss = selectedLsp.baseLossPct + randA * 0.008;
        let nextJitter = selectedLsp.baseJitterMs + randB * 0.18;
        let nextDelay = selectedLsp.baseDelayMs + randB * 0.35;

        if (congestionInjected && !frrBypassActive) {
          nextLoss = 0.24 + Math.random() * 0.28;
          nextJitter = 4.6 + Math.random() * 2.9;
          nextDelay = selectedLsp.baseDelayMs + 14.5 + Math.random() * 4.2;
        } else if (frrBypassActive) {
          nextLoss = 0.009 + Math.random() * 0.008;
          nextJitter = 0.54 + Math.random() * 0.22;
          nextDelay = selectedLsp.baseDelayMs + 1.8 + Math.random() * 0.3;
        }

        const point: TelemetrySample = {
          tick: ts,
          lossPct: Number(Math.max(0, nextLoss).toFixed(3)),
          jitterMs: Number(Math.max(0.1, nextJitter).toFixed(2)),
          delayMs: Number(Math.max(1, nextDelay).toFixed(2)),
        };
        return [...prev.slice(-17), point];
      });
    }, 1800);

    return () => window.clearInterval(timer);
  }, [congestionInjected, frrBypassActive, liveStreaming, selectedLsp]);

  const latest = samples[samples.length - 1] || {
    tick: '--:--:--',
    lossPct: selectedLsp.baseLossPct,
    jitterMs: selectedLsp.baseJitterMs,
    delayMs: selectedLsp.baseDelayMs,
  };

  const isSlaBreach = latest.lossPct > 0.15 || latest.jitterMs > 3.5;

  const lsrCliSnippet = useMemo(
    () =>
      [
        `# Dedicated Edge LSR (${selectedLsp.ingressPe}) — LFIB & Real-Time LSP Telemetry`,
        `# OpenBSD ldpd / mpe0 + FRRouting MPLS L3VPN (${selectedLsp.vrf} · RD ${selectedLsp.rdRt})`,
        `doas ldpctl show fib | grep -E "16041|16102|24010"`,
        `doas route -T 10 show -mpls`,
        `vtysh -c "show mpls table" -c "show bgp vpnv4 unicast rd ${selectedLsp.rdRt}"`,
        `# TWAMP / BFD-for-LSP Loss & Jitter Probe (RFC 5357 / RFC 5884)`,
        `mpls-oam-probe --lsp ${selectedLsp.lspName} --bfd 50msx3 --sla-jitter-max 3.5ms --sla-loss-max 0.15%`,
      ].join('\n'),
    [selectedLsp]
  );

  const handleCopyCli = () => {
    navigator.clipboard?.writeText(lsrCliSnippet).catch(() => {});
    setCopiedCli(true);
    window.setTimeout(() => setCopiedCli(false), 1800);
  };

  return (
    <div
      data-testid="mpls-edge-lsr-telemetry-panel"
      className="bg-slate-900/90 border border-cyan-900/60 rounded-xl p-5 space-y-5"
    >
      {/* Header Row: Dedicated Edge LSR Node Identity + Live Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1.5">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="inline-flex items-center gap-1.5 text-cyan-300 font-bold">
              <Router className="w-4 h-4 shrink-0" />
              <span>EDGE LSR NODE · {selectedLsp.ingressPe}</span>
            </span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-300">MP-BGP VPNv4 · RD/RT {selectedLsp.rdRt}</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span
              className={`font-bold ${
                isSlaBreach
                  ? 'text-rose-400'
                  : frrBypassActive
                    ? 'text-amber-300'
                    : 'text-emerald-400'
              }`}
            >
              {isSlaBreach
                ? 'LSP SLA BREACH'
                : frrBypassActive
                  ? 'TI-LFA / FRR BYPASS ACTIVE'
                  : 'LSP TELEMETRY NOMINAL'}
            </span>
          </div>
          <h3 className="text-base font-semibold text-slate-100">
            {isFr
              ? 'Routeur de Commutation de Labels (Edge LSR) MPLS L3VPN — Télémétrie Temps Réel Perte & Gigue LSP'
              : 'Dedicated MPLS L3VPN Edge Label Switching Router (LSR) — Real-Time LSP Path Loss & Jitter Telemetry'}
          </h3>
          <p className="text-xs text-slate-400">
            {isFr
              ? 'Supervision temps réel LFIB (Push/Swap/Pop), sondage RFC 5884 BFD-for-LSP / TWAMP et bascule TI-LFA Fast Reroute (< 50 ms) sur dérive de gigue ou perte de paquets.'
              : 'Live LFIB (Push/Swap/Pop) telemetry, RFC 5884 BFD-for-LSP & TWAMP active probing, and sub-50ms TI-LFA Fast Reroute protection on path loss or jitter threshold breach.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setLiveStreaming((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 cursor-pointer transition-colors"
          >
            {liveStreaming ? (
              <>
                <Pause className="w-3.5 h-3.5 text-cyan-400" />
                <span>{isFr ? 'Pause Flux' : 'Pause Stream'}</span>
              </>
            ) : (
              <>
                <Play className="w-3.5 h-3.5 text-emerald-400" />
                <span>{isFr ? 'Reprendre' : 'Resume'}</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={() => {
              setCongestionInjected((v) => !v);
              if (congestionInjected) setFrrBypassActive(false);
            }}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold cursor-pointer transition-colors ${
              congestionInjected && !frrBypassActive
                ? 'bg-rose-950/80 border-rose-600/80 text-rose-200'
                : 'bg-slate-950 hover:bg-slate-800 border-rose-800/70 text-rose-300'
            }`}
          >
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>
              {congestionInjected
                ? isFr
                  ? 'Effacer Congestion'
                  : 'Clear Congestion'
                : isFr
                  ? 'Injecter Perte/Gigue'
                  : 'Inject LSP Congestion'}
            </span>
          </button>

          <button
            type="button"
            onClick={() => setFrrBypassActive((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold cursor-pointer transition-colors ${
              frrBypassActive
                ? 'bg-emerald-950/80 border-emerald-600/80 text-emerald-200'
                : 'bg-cyan-950/80 hover:bg-cyan-900/80 border-cyan-600/70 text-cyan-200'
            }`}
          >
            <Zap className="w-3.5 h-3.5" />
            <span>
              {frrBypassActive
                ? isFr
                  ? 'FRR Actif (<50ms)'
                  : 'FRR Active (<50ms)'
                : isFr
                  ? 'Basculer TI-LFA FRR'
                  : 'Trigger TI-LFA FRR'}
            </span>
          </button>
        </div>
      </div>

      {/* Edge LSR Selector Strip (3 Live LSP Tunnels) */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        {EDGE_LSR_LSPS.map((lsp) => {
          const active = lsp.id === selectedLsp.id;
          return (
            <button
              key={lsp.id}
              type="button"
              onClick={() => setSelectedLspId(lsp.id)}
              className={`text-left p-3.5 rounded-xl border transition-colors cursor-pointer ${
                active
                  ? 'bg-slate-950 border-cyan-500/70 ring-1 ring-cyan-500/20'
                  : 'bg-slate-950/50 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2 font-mono text-xs">
                <span className="font-bold text-slate-100">{lsp.lspName}</span>
                <span className="text-[10px] text-cyan-300">{lsp.vrf}</span>
              </div>
              <div className="text-[11px] font-mono text-slate-400 mt-1">
                {lsp.ingressPe} → {lsp.egressPe}
              </div>
              <div className="text-[10px] font-mono text-slate-500 mt-1 flex items-center justify-between">
                <span>LFIB: {lsp.outerLabel}</span>
                <span className="text-purple-300">VPN {lsp.vpnLabel}</span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Live Telemetry KPI Row */}
      <div className="grid grid-cols-2 lg:grid-cols-5 gap-3 font-mono">
        <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400 uppercase">
            {isFr ? 'Perte Chemin LSP' : 'LSP Path Loss'}
          </div>
          <div
            className={`text-lg font-bold tabular-nums mt-0.5 ${
              latest.lossPct > 0.15 ? 'text-rose-400' : 'text-emerald-300'
            }`}
          >
            {latest.lossPct.toFixed(3)}%
          </div>
          <div className="text-[10px] text-slate-500">SLA Max: 0.150%</div>
        </div>

        <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400 uppercase">
            {isFr ? 'Gigue LSP (Jitter)' : 'LSP Jitter (RFC 3393)'}
          </div>
          <div
            className={`text-lg font-bold tabular-nums mt-0.5 ${
              latest.jitterMs > 3.5 ? 'text-rose-400' : 'text-cyan-300'
            }`}
          >
            {latest.jitterMs.toFixed(2)} ms
          </div>
          <div className="text-[10px] text-slate-500">SLA Max: 3.50 ms</div>
        </div>

        <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400 uppercase">
            {isFr ? 'Délai Unidirectionnel' : 'One-Way Delay'}
          </div>
          <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
            {latest.delayMs.toFixed(2)} ms
          </div>
          <div className="text-[10px] text-slate-500">TWAMP · {latest.tick}Z</div>
        </div>

        <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400 uppercase">LFIB Label Stack</div>
          <div className="text-xs font-bold text-purple-300 mt-1.5 truncate">
            {selectedLsp.outerLabel}
          </div>
          <div className="text-[10px] text-slate-400 mt-1 truncate">
            Inner VPN: {selectedLsp.vpnLabel}
          </div>
        </div>

        <div className="p-3 rounded-xl bg-slate-950 border border-slate-800">
          <div className="text-[10px] text-slate-400 uppercase">FRR / Protection</div>
          <div className="text-xs font-bold text-emerald-300 mt-1.5 truncate">
            {frrBypassActive ? selectedLsp.frrBackupLsp : 'Standby Ready'}
          </div>
          <div className="text-[10px] text-slate-400 mt-1 truncate">
            {selectedLsp.encapStack}
          </div>
        </div>
      </div>

      {/* Real-Time Dual-Axis Chart + Edge LSR CLI */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
            <div className="flex items-center gap-2 text-slate-100 font-semibold">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>
                {isFr
                  ? `Télémétrie Temps Réel LSP (${selectedLsp.lspName}) — Gigue (ms) & Perte (%)`
                  : `Real-Time LSP Telemetry (${selectedLsp.lspName}) — Jitter (ms) & Path Loss (%)`}
              </span>
            </div>
            <div className="flex items-center gap-3 text-[11px]">
              <span className="text-cyan-300">■ Jitter (ms)</span>
              <span className="text-rose-400">■ Path Loss (%)</span>
            </div>
          </div>

          <div className="h-[225px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={samples} margin={{ top: 8, right: 12, left: 0, bottom: 2 }}>
                <defs>
                  <linearGradient id="lsrJitterGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.35} />
                    <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.02} />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="tick"
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={{ stroke: '#334155' }}
                  tickLine={false}
                />
                <YAxis
                  yAxisId="jitter"
                  orientation="left"
                  domain={[0, 8]}
                  tick={{ fill: '#67e8f9', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={false}
                  tickLine={false}
                  unit="ms"
                />
                <YAxis
                  yAxisId="loss"
                  orientation="right"
                  domain={[0, 0.6]}
                  tick={{ fill: '#fda4af', fontSize: 10, fontFamily: 'monospace' }}
                  axisLine={false}
                  tickLine={false}
                  unit="%"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    border: '1px solid #334155',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#f1f5f9',
                  }}
                />
                <ReferenceLine
                  yAxisId="jitter"
                  y={3.5}
                  stroke="#f59e0b"
                  strokeDasharray="4 4"
                  label={{
                    value: 'SLA Jitter 3.5ms',
                    fill: '#f59e0b',
                    fontSize: 9,
                    position: 'insideTopLeft',
                  }}
                />
                <Area
                  yAxisId="jitter"
                  type="monotone"
                  dataKey="jitterMs"
                  name="Jitter (ms)"
                  stroke="#22d3ee"
                  strokeWidth={2}
                  fill="url(#lsrJitterGrad)"
                  isAnimationActive={false}
                />
                <Line
                  yAxisId="loss"
                  type="monotone"
                  dataKey="lossPct"
                  name="Path Loss (%)"
                  stroke="#fb7185"
                  strokeWidth={2}
                  dot={{ r: 2.5, fill: '#fb7185' }}
                  isAnimationActive={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2">
              <span className="text-xs font-mono font-bold text-slate-100 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>Edge LSR LFIB &amp; OAM CLI</span>
              </span>
              <button
                type="button"
                onClick={handleCopyCli}
                className="inline-flex items-center gap-1 text-[11px] font-mono text-cyan-300 hover:text-cyan-200 cursor-pointer"
              >
                {copiedCli ? (
                  <>
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-300">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>Copy</span>
                  </>
                )}
              </button>
            </div>
            <pre className="p-3 rounded-lg bg-slate-900/90 border border-slate-800 text-[10.5px] font-mono text-emerald-300/95 overflow-x-auto leading-relaxed">
              {lsrCliSnippet}
            </pre>
          </div>

          <div className="p-2.5 rounded-lg bg-slate-900/70 border border-slate-800 text-[11px] font-mono flex items-center justify-between">
            <span className="text-slate-400 inline-flex items-center gap-1.5">
              <Radio className="w-3.5 h-3.5 text-emerald-400" />
              <span>BFD-for-LSP · RFC 5884</span>
            </span>
            <span className="inline-flex items-center gap-1 text-emerald-300 font-semibold">
              {isSlaBreach ? (
                <>
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
                  <span className="text-rose-400">BREACH</span>
                </>
              ) : (
                <>
                  <CheckCircle2 className="w-3.5 h-3.5" />
                  <span>LOCKED</span>
                </>
              )}
            </span>
          </div>
        </div>
      </div>
    </div>
  );
};
