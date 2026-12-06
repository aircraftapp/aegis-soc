import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Cpu,
  Download,
  Lock,
  Pause,
  Play,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  ResponsiveContainer,
  ComposedChart,
  Area,
  Line,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Legend,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

interface MlKemBackboneLink {
  id: string;
  name: string;
  corridor: string;
  cipherProfile: string;
  encapEngine: string;
  latencyMs: number;
  handshakeMs: number;
  throughputGbps: number;
  capacityGbps: number;
  rekeyRatePerMin: number;
  offloadEnabled: boolean;
  bottleneck: 'OPTIMAL' | 'ELEVATED' | 'BOTTLENECK';
}

interface TelemetryPoint {
  timeZ: string;
  latencyMs: number;
  handshakeMs: number;
  throughputGbps: number;
}

const INITIAL_BACKBONE_LINKS: MlKemBackboneLink[] = [
  {
    id: 'pqc-bb-eu-core',
    name: 'EU-Sovereign-Core-01',
    corridor: 'Frankfurt ↔ Paris (100GbE DCI)',
    cipherProfile: 'X25519MLKEM768 + AES-256-GCM',
    encapEngine: 'WireGuard-PQC + Intel QAT',
    latencyMs: 8.4,
    handshakeMs: 1.9,
    throughputGbps: 64.2,
    capacityGbps: 100,
    rekeyRatePerMin: 24,
    offloadEnabled: true,
    bottleneck: 'OPTIMAL',
  },
  {
    id: 'pqc-bb-telco-5g',
    name: 'Telco-5G-N9-Backbone',
    corridor: 'London ↔ Amsterdam (5G Roaming)',
    cipherProfile: 'ML-KEM-768 + ChaCha20-Poly1305',
    encapEngine: 'Linux Kernel IPsec IKEv2 (CPU-only)',
    latencyMs: 19.6,
    handshakeMs: 11.4,
    throughputGbps: 38.5,
    capacityGbps: 80,
    rekeyRatePerMin: 142,
    offloadEnabled: false,
    bottleneck: 'BOTTLENECK',
  },
  {
    id: 'pqc-bb-ceph-dr',
    name: 'Ceph-RBD-Mirror-Spine',
    corridor: 'Gravelines ↔ Strasbourg (Storage DR)',
    cipherProfile: 'X25519MLKEM768 + msgr2 AES-GCM',
    encapEngine: 'WireGuard-PQC + AES-NI',
    latencyMs: 11.2,
    handshakeMs: 3.1,
    throughputGbps: 52.8,
    capacityGbps: 100,
    rekeyRatePerMin: 38,
    offloadEnabled: true,
    bottleneck: 'OPTIMAL',
  },
  {
    id: 'pqc-bb-scada-diode',
    name: 'Industrial-OT-Hybrid-Diode',
    corridor: 'Munich Plant ↔ Sovereign SOC',
    cipherProfile: 'ML-KEM-768 + ML-DSA-65 Auth',
    encapEngine: 'OpenBSD PF + SDP Proxy (Software)',
    latencyMs: 15.8,
    handshakeMs: 7.2,
    throughputGbps: 14.6,
    capacityGbps: 25,
    rekeyRatePerMin: 86,
    offloadEnabled: false,
    bottleneck: 'ELEVATED',
  },
];

function classifyLink(handshakeMs: number, latencyMs: number): MlKemBackboneLink['bottleneck'] {
  if (handshakeMs >= 8.5 || latencyMs >= 18) return 'BOTTLENECK';
  if (handshakeMs >= 5.0 || latencyMs >= 14) return 'ELEVATED';
  return 'OPTIMAL';
}

function buildInitialHistory(link: MlKemBackboneLink): TelemetryPoint[] {
  const now = Date.now();
  return Array.from({ length: 12 }, (_, idx) => {
    const wave = Math.sin(idx * 0.75);
    const spike = !link.offloadEnabled && idx >= 8 ? 2.4 : 0;
    const handshakeMs = Number(
      Math.max(0.8, link.handshakeMs - 1.2 + wave * 0.9 + spike).toFixed(2)
    );
    const latencyMs = Number(
      Math.max(4.0, link.latencyMs - 0.8 + wave * 1.1 + spike * 0.9).toFixed(2)
    );
    const throughputGbps = Number(
      Math.max(
        4.0,
        Math.min(link.capacityGbps, link.throughputGbps + Math.cos(idx * 0.6) * 3.4 - spike * 1.8)
      ).toFixed(1)
    );
    return {
      timeZ: formatZuluTime(new Date(now - (11 - idx) * 4000)),
      latencyMs,
      handshakeMs,
      throughputGbps,
    };
  });
}

export const QuantumResistantTunnelMonitor: React.FC = () => {
  const [links, setLinks] = useState<MlKemBackboneLink[]>(INITIAL_BACKBONE_LINKS);
  const [selectedLinkId, setSelectedLinkId] = useState<string>(INITIAL_BACKBONE_LINKS[1].id);
  const [historyByLink, setHistoryByLink] = useState<Record<string, TelemetryPoint[]>>(() => {
    const map: Record<string, TelemetryPoint[]> = {};
    INITIAL_BACKBONE_LINKS.forEach((l) => {
      map[l.id] = buildInitialHistory(l);
    });
    return map;
  });
  const [isStreaming, setIsStreaming] = useState(true);
  const [actionNotice, setActionNotice] = useState<string | null>(null);

  // Live streaming latency & throughput tick for ML-KEM-768 backbone links
  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      const nowZ = formatZuluTime();
      setLinks((prevLinks) => {
        const updated = prevLinks.map((link) => {
          const jitter = (Math.random() - 0.48) * (link.offloadEnabled ? 0.5 : 1.4);
          const nextHandshake = Number(
            Math.max(0.9, Math.min(22, link.handshakeMs + jitter * 0.7)).toFixed(2)
          );
          const nextLatency = Number(
            Math.max(4.5, Math.min(35, link.latencyMs + jitter)).toFixed(2)
          );
          const nextThroughput = Number(
            Math.max(
              5,
              Math.min(
                link.capacityGbps * 0.96,
                link.throughputGbps + (Math.random() - 0.5) * 2.8
              )
            ).toFixed(1)
          );
          return {
            ...link,
            latencyMs: nextLatency,
            handshakeMs: nextHandshake,
            throughputGbps: nextThroughput,
            bottleneck: classifyLink(nextHandshake, nextLatency),
          };
        });

        setHistoryByLink((prevHist) => {
          const nextHist: Record<string, TelemetryPoint[]> = { ...prevHist };
          updated.forEach((l) => {
            const series = prevHist[l.id] ?? buildInitialHistory(l);
            nextHist[l.id] = [
              ...series.slice(-14),
              {
                timeZ: nowZ,
                latencyMs: l.latencyMs,
                handshakeMs: l.handshakeMs,
                throughputGbps: l.throughputGbps,
              },
            ];
          });
          return nextHist;
        });

        return updated;
      });
    }, 3500);
    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const activeLink = useMemo(
    () => links.find((l) => l.id === selectedLinkId) ?? links[0],
    [links, selectedLinkId]
  );

  const activeSeries = useMemo(
    () => historyByLink[activeLink.id] ?? [],
    [historyByLink, activeLink.id]
  );

  const bottleneckCount = useMemo(
    () => links.filter((l) => l.bottleneck === 'BOTTLENECK').length,
    [links]
  );

  const aggregateGbps = useMemo(
    () => links.reduce((sum, l) => sum + l.throughputGbps, 0).toFixed(1),
    [links]
  );

  const handleInjectHandshakeSpike = () => {
    const nowZ = formatZuluTime();
    setLinks((prev) =>
      prev.map((l) =>
        l.id === activeLink.id
          ? {
              ...l,
              offloadEnabled: false,
              handshakeMs: 13.8,
              latencyMs: 22.4,
              throughputGbps: Number(Math.max(8, l.throughputGbps * 0.72).toFixed(1)),
              rekeyRatePerMin: l.rekeyRatePerMin + 110,
              bottleneck: 'BOTTLENECK',
            }
          : l
      )
    );
    setHistoryByLink((prev) => ({
      ...prev,
      [activeLink.id]: [
        ...(prev[activeLink.id] ?? []).slice(-14),
        {
          timeZ: nowZ,
          latencyMs: 22.4,
          handshakeMs: 13.8,
          throughputGbps: Number(Math.max(8, activeLink.throughputGbps * 0.72).toFixed(1)),
        },
      ],
    }));
    setActionNotice(null);
  };

  const handleEnableCryptoOffload = (link: MlKemBackboneLink) => {
    const nowZ = formatZuluTime();
    const optimizedHandshake = 2.1;
    const optimizedLatency = Number(Math.max(6.8, link.latencyMs - 8.5).toFixed(2));
    const optimizedThroughput = Number(
      Math.min(link.capacityGbps * 0.85, link.throughputGbps * 1.28).toFixed(1)
    );

    setLinks((prev) =>
      prev.map((l) =>
        l.id === link.id
          ? {
              ...l,
              offloadEnabled: true,
              encapEngine: 'WireGuard-PQC + Intel QAT / AES-NI Offload',
              handshakeMs: optimizedHandshake,
              latencyMs: optimizedLatency,
              throughputGbps: optimizedThroughput,
              rekeyRatePerMin: Math.max(24, Math.round(l.rekeyRatePerMin * 0.45)),
              bottleneck: 'OPTIMAL',
            }
          : l
      )
    );
    setHistoryByLink((prev) => ({
      ...prev,
      [link.id]: [
        ...(prev[link.id] ?? []).slice(-14),
        {
          timeZ: nowZ,
          latencyMs: optimizedLatency,
          handshakeMs: optimizedHandshake,
          throughputGbps: optimizedThroughput,
        },
      ],
    }));
    setActionNotice(
      `[${nowZ}] Enabled hardware QAT/AES-NI ML-KEM-768 offload & session ticket caching on ${link.name} — handshake latency dropped to ${optimizedHandshake} ms.`
    );
  };

  const handleExportTelemetry = () => {
    const payload = {
      schema: 'AegisCore-MLKEM768-Backbone-Telemetry-v1',
      exportedAt: new Date().toISOString(),
      aggregateThroughputGbps: Number(aggregateGbps),
      links,
      selectedLinkSeries: activeSeries,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `ml-kem-768-tunnel-telemetry-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
  };

  return (
    <section
      aria-label="Quantum-Resistant Tunnel Monitor for ML-KEM-768 Backbone Links"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                bottleneckCount > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {bottleneckCount > 0
                ? `${bottleneckCount} PQC Handshake Bottleneck${bottleneckCount > 1 ? 's' : ''} Active`
                : 'All 4 ML-KEM-768 Backbones Nominal'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">Aggregate {aggregateGbps} Gbps</span>
            <span aria-hidden="true">·</span>
            <span>NIST FIPS 203 (ML-KEM-768)</span>
            <span aria-hidden="true">·</span>
            <span>Handshake SLA &le; 8.5 ms</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Quantum-Resistant Tunnel Monitor — ML-KEM-768 Backbone Latency &amp; Throughput</span>
          </h2>
          <p className="text-xs text-slate-400">
            Real-time dual-axis telemetry across ML-KEM-768 encrypted backbone links to pinpoint
            post-quantum key encapsulation overhead and trigger hardware crypto offload.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setIsStreaming((s) => !s)}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {isStreaming ? (
              <Pause className="w-3 h-3 text-amber-400" />
            ) : (
              <Play className="w-3 h-3 text-emerald-400" />
            )}
            <span>{isStreaming ? 'Pause Stream' : 'Resume Stream'}</span>
          </button>

          <button
            type="button"
            onClick={handleInjectHandshakeSpike}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-[11px] font-mono text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Inject Rekey Spike</span>
          </button>

          <button
            type="button"
            onClick={handleExportTelemetry}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[11px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3 h-3 text-slate-400" />
            <span>Export JSON</span>
          </button>
        </div>
      </div>

      {actionNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{actionNotice}</span>
        </div>
      )}

      {/* Backbone Link Selector Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3">
        {links.map((link) => {
          const isSelected = link.id === activeLink.id;
          return (
            <button
              key={link.id}
              type="button"
              onClick={() => {
                setSelectedLinkId(link.id);
                setActionNotice(null);
              }}
              className={`p-3 rounded-lg border text-left transition-colors cursor-pointer space-y-1.5 ${
                isSelected
                  ? 'bg-slate-950 border-cyan-500/70'
                  : 'bg-slate-950/50 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-mono font-bold text-slate-100 truncate">
                  {link.name}
                </span>
                <span
                  className={`text-[10.5px] font-mono font-bold shrink-0 ${
                    link.bottleneck === 'BOTTLENECK'
                      ? 'text-rose-300'
                      : link.bottleneck === 'ELEVATED'
                      ? 'text-amber-300'
                      : 'text-emerald-300'
                  }`}
                >
                  {link.bottleneck}
                </span>
              </div>
              <div className="text-[11px] text-slate-400 truncate">{link.corridor}</div>
              <div className="flex items-center justify-between pt-1 border-t border-slate-800/80 font-mono text-[11px] tabular-nums">
                <span className="text-cyan-300">{link.throughputGbps.toFixed(1)} Gbps</span>
                <span
                  className={
                    link.handshakeMs >= 8.5 ? 'text-rose-300 font-semibold' : 'text-slate-300'
                  }
                >
                  KEX {link.handshakeMs.toFixed(1)} ms · RTT {link.latencyMs.toFixed(1)} ms
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Dual-Axis Recharts Chart + Selected Link PQC Bottleneck Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950/60 border border-slate-800 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <span className="font-semibold text-slate-100">
              {activeLink.name} — Real-Time ML-KEM-768 Latency (ms) &amp; Throughput (Gbps)
            </span>
            <span className="text-[11px] font-mono text-slate-400">
              {activeLink.cipherProfile}
            </span>
          </div>

          <div className="h-[245px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <ComposedChart data={activeSeries} margin={{ top: 10, right: 12, left: -10, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis dataKey="timeZ" stroke="#64748b" tick={{ fontSize: 10 }} />
                <YAxis
                  yAxisId="left"
                  stroke="#94a3b8"
                  tick={{ fontSize: 10 }}
                  unit="ms"
                  domain={[0, 'auto']}
                />
                <YAxis
                  yAxisId="right"
                  orientation="right"
                  stroke="#22d3ee"
                  tick={{ fontSize: 10 }}
                  unit="G"
                  domain={[0, activeLink.capacityGbps]}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    fontSize: '11px',
                  }}
                />
                <Legend wrapperStyle={{ fontSize: '11px' }} />
                <ReferenceLine
                  yAxisId="left"
                  y={8.5}
                  stroke="#f43f5e"
                  strokeDasharray="4 4"
                  label={{
                    value: 'PQC Handshake SLA 8.5ms',
                    position: 'insideTopRight',
                    fill: '#fda4af',
                    fontSize: 10,
                  }}
                />
                <Area
                  yAxisId="right"
                  type="monotone"
                  dataKey="throughputGbps"
                  name="Throughput (Gbps)"
                  stroke="#22d3ee"
                  fill="#22d3ee"
                  fillOpacity={0.16}
                  strokeWidth={2}
                />
                <Line
                  yAxisId="left"
                  type="monotone"
                  dataKey="latencyMs"
                  name="Backbone RTT (ms)"
                  stroke="#a78bfa"
                  strokeWidth={2}
                  dot={false}
                />
                <Line
                  yAxisId="left"
                  type="monotone"
                  dataKey="handshakeMs"
                  name="ML-KEM-768 KEX Overhead (ms)"
                  stroke="#f59e0b"
                  strokeWidth={2.2}
                  dot={false}
                />
              </ComposedChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right 4 Cols: Selected ML-KEM-768 Link Inspector */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="pb-2.5 border-b border-slate-800">
              <div className="text-xs font-bold font-mono text-slate-100">{activeLink.name}</div>
              <div className="text-[11px] text-slate-400 mt-0.5">{activeLink.corridor}</div>
            </div>

            <div className="space-y-2 font-mono text-xs">
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-400">Crypto Engine</span>
                <span className="text-slate-200 text-right">{activeLink.encapEngine}</span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-400">ML-KEM-768 KEX Time</span>
                <span
                  className={`font-bold tabular-nums ${
                    activeLink.handshakeMs >= 8.5 ? 'text-rose-300' : 'text-emerald-300'
                  }`}
                >
                  {activeLink.handshakeMs.toFixed(2)} ms
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-400">Throughput / Cap</span>
                <span className="text-cyan-300 font-bold tabular-nums">
                  {activeLink.throughputGbps.toFixed(1)} / {activeLink.capacityGbps} Gbps
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-400">Rekey Rate</span>
                <span className="text-slate-200 tabular-nums">
                  {activeLink.rekeyRatePerMin} handshakes/min
                </span>
              </div>
              <div className="flex items-center justify-between gap-2">
                <span className="text-slate-400">Hardware Offload</span>
                <span
                  className={`inline-flex items-center gap-1 font-semibold ${
                    activeLink.offloadEnabled ? 'text-emerald-300' : 'text-amber-300'
                  }`}
                >
                  <Cpu className="w-3 h-3" />
                  <span>{activeLink.offloadEnabled ? 'QAT / AES-NI Active' : 'Software CPU'}</span>
                </span>
              </div>
            </div>

            {activeLink.bottleneck !== 'OPTIMAL' ? (
              <div className="p-2.5 rounded-md bg-rose-950/30 border border-rose-700/60 text-xs text-rose-100 space-y-1">
                <div className="font-semibold flex items-center gap-1.5 text-rose-200">
                  <AlertTriangle className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                  <span>PQC Handshake Bottleneck Identified</span>
                </div>
                <p className="text-[11px] text-rose-100/85 leading-relaxed">
                  High software ML-KEM-768 decapsulation load ({activeLink.rekeyRatePerMin}
                  /min) is inflating KEX latency above SLA and throttling backbone throughput.
                </p>
              </div>
            ) : (
              <div className="p-2.5 rounded-md bg-emerald-950/25 border border-emerald-800/60 text-xs text-emerald-200 flex items-center gap-2">
                <Activity className="w-4 h-4 text-emerald-400 shrink-0" />
                <span>ML-KEM-768 handshake latency well within carrier SLA bounds.</span>
              </div>
            )}
          </div>

          <button
            type="button"
            onClick={() => handleEnableCryptoOffload(activeLink)}
            disabled={activeLink.offloadEnabled && activeLink.bottleneck === 'OPTIMAL'}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-lg bg-amber-400 hover:bg-amber-300 disabled:bg-slate-800 disabled:text-slate-500 text-slate-950 font-semibold text-xs transition-colors cursor-pointer disabled:cursor-not-allowed"
          >
            <Wrench className="w-3.5 h-3.5" />
            <span>
              {activeLink.offloadEnabled && activeLink.bottleneck === 'OPTIMAL'
                ? 'QAT Offload Optimal'
                : `Enable QAT Offload (${activeLink.name})`}
            </span>
          </button>
        </div>
      </div>
    </section>
  );
};
