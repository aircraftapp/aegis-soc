import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  GitBranch,
  Network,
  Pause,
  Play,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ReferenceLine,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';

interface BackboneBgpAdjacency {
  id: string;
  peerName: string;
  peerIp: string;
  asn: number;
  role: 'Spine eBGP' | 'EVPN RR' | 'DCI Gateway';
  state: 'ESTABLISHED' | 'BFD_HOLD' | 'ACTIVE';
  prefixesRx: number;
  holdTimerSec: number;
  bfdRttMs: number;
  flapCount24h: number;
}

interface EcmpSpinePath {
  path: string;
  spine: string;
  sharePct: number;
  loadGbps: number;
  status: 'BALANCED' | 'REBALANCING' | 'DRAINED';
}

interface IsisFloodingSample {
  timeZ: string;
  lspPerSec: number;
  spfMs: number;
}

const BASE_BGP_ADJACENCIES: BackboneBgpAdjacency[] = [
  {
    id: 'bb-sp1',
    peerName: 'spine-pa4-01.core',
    peerIp: '10.254.0.1',
    asn: 65101,
    role: 'Spine eBGP',
    state: 'ESTABLISHED',
    prefixesRx: 14280,
    holdTimerSec: 9,
    bfdRttMs: 0.42,
    flapCount24h: 0,
  },
  {
    id: 'bb-sp2',
    peerName: 'spine-pa4-02.core',
    peerIp: '10.254.0.2',
    asn: 65102,
    role: 'Spine eBGP',
    state: 'ESTABLISHED',
    prefixesRx: 14280,
    holdTimerSec: 9,
    bfdRttMs: 0.45,
    flapCount24h: 0,
  },
  {
    id: 'bb-rr1',
    peerName: 'evpn-rr-fr5-01',
    peerIp: '10.255.0.11',
    asn: 65100,
    role: 'EVPN RR',
    state: 'ESTABLISHED',
    prefixesRx: 18940,
    holdTimerSec: 15,
    bfdRttMs: 1.18,
    flapCount24h: 0,
  },
  {
    id: 'bb-rr2',
    peerName: 'evpn-rr-zh4-02',
    peerIp: '10.255.0.12',
    asn: 65100,
    role: 'EVPN RR',
    state: 'ESTABLISHED',
    prefixesRx: 18940,
    holdTimerSec: 15,
    bfdRttMs: 1.24,
    flapCount24h: 0,
  },
  {
    id: 'bb-dci1',
    peerName: 'dci-gw-eu-north',
    peerIp: '172.24.10.1',
    asn: 65210,
    role: 'DCI Gateway',
    state: 'ESTABLISHED',
    prefixesRx: 94210,
    holdTimerSec: 12,
    bfdRttMs: 5.8,
    flapCount24h: 0,
  },
  {
    id: 'bb-dci2',
    peerName: 'dci-gw-uae-fujairah',
    peerIp: '172.24.20.1',
    asn: 65220,
    role: 'DCI Gateway',
    state: 'ESTABLISHED',
    prefixesRx: 68150,
    holdTimerSec: 12,
    bfdRttMs: 27.9,
    flapCount24h: 0,
  },
];

function buildInitialFloodingSeries(): IsisFloodingSample[] {
  const now = Date.now();
  return Array.from({ length: 14 }, (_, idx) => {
    const ts = new Date(now - (13 - idx) * 3000);
    return {
      timeZ: formatZuluTime(ts).slice(0, 8),
      lspPerSec: Number((4.2 + (idx % 4) * 1.1 + Math.random() * 1.4).toFixed(1)),
      spfMs: Number((8.5 + (idx % 3) * 1.3 + Math.random() * 0.9).toFixed(1)),
    };
  });
}

export const RoutingProtocolHealthPanel: React.FC = () => {
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [stormSimulated, setStormSimulated] = useState<boolean>(false);
  const [dampened, setDampened] = useState<boolean>(false);
  const [tick, setTick] = useState<number>(0);
  const [floodingSeries, setFloodingSeries] = useState<IsisFloodingSample[]>(() =>
    buildInitialFloodingSeries()
  );
  const [notice, setNotice] = useState<string | null>(null);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      setTick((t) => t + 1);
      setFloodingSeries((prev) => {
        const isSpiking = stormSimulated && !dampened;
        const nextLsp = isSpiking
          ? Number((42 + Math.random() * 18).toFixed(1))
          : dampened
          ? Number((6.4 + Math.random() * 2.1).toFixed(1))
          : Number((4.4 + Math.random() * 3.2).toFixed(1));
        const nextSpf = isSpiking
          ? Number((31 + Math.random() * 14).toFixed(1))
          : Number((9.2 + Math.random() * 2.4).toFixed(1));

        return [
          ...prev.slice(-13),
          {
            timeZ: formatZuluTime().slice(0, 8),
            lspPerSec: nextLsp,
            spfMs: nextSpf,
          },
        ];
      });
    }, 3000);
    return () => window.clearInterval(timer);
  }, [isStreaming, stormSimulated, dampened]);

  const bgpAdjacencies = useMemo(() => {
    return BASE_BGP_ADJACENCIES.map((peer) => {
      if (stormSimulated && !dampened && peer.id === 'bb-sp2') {
        return {
          ...peer,
          state: 'BFD_HOLD' as const,
          prefixesRx: 0,
          bfdRttMs: 0,
          flapCount24h: 4,
        };
      }
      if (stormSimulated && dampened && peer.id === 'bb-sp2') {
        return {
          ...peer,
          state: 'ESTABLISHED' as const,
          flapCount24h: 4,
        };
      }
      return peer;
    });
  }, [stormSimulated, dampened]);

  const ecmpPaths = useMemo<EcmpSpinePath[]>(() => {
    const spines = [
      'spine-01a',
      'spine-01b',
      'spine-02a',
      'spine-02b',
      'spine-03a',
      'spine-03b',
      'spine-04a',
      'spine-04b',
    ];
    const isFault = stormSimulated && !dampened;

    return spines.map((spine, idx) => {
      const wave = ((tick + idx * 3) % 5) - 2;
      if (isFault && idx === 2) {
        return {
          path: `P${idx + 1}`,
          spine,
          sharePct: 0,
          loadGbps: 0,
          status: 'DRAINED',
        };
      }
      const baseShare = isFault ? 14.3 + (idx === 3 ? 4.2 : 0) : 12.5;
      const sharePct = Number(Math.max(0, baseShare + wave * 0.25).toFixed(1));
      const loadGbps = Math.round((sharePct / 100) * 640);
      return {
        path: `P${idx + 1}`,
        spine,
        sharePct,
        loadGbps,
        status: isFault && sharePct > 16 ? 'REBALANCING' : 'BALANCED',
      };
    });
  }, [stormSimulated, dampened, tick]);

  const stats = useMemo(() => {
    const upBgp = bgpAdjacencies.filter((b) => b.state === 'ESTABLISHED').length;
    const activePaths = ecmpPaths.filter((p) => p.status !== 'DRAINED');
    const maxShare = Math.max(...activePaths.map((p) => p.sharePct), 1);
    const minShare = Math.min(...activePaths.map((p) => p.sharePct), maxShare);
    const ecmpSkewPct = Number((maxShare - minShare).toFixed(1));
    const latestFlood = floodingSeries[floodingSeries.length - 1] ?? {
      timeZ: formatZuluTime().slice(0, 8),
      lspPerSec: 5.2,
      spfMs: 9.8,
    };
    const isFloodElevated = latestFlood.lspPerSec >= 25;

    return {
      upBgp,
      totalBgp: bgpAdjacencies.length,
      activeEcmp: activePaths.length,
      totalEcmp: ecmpPaths.length,
      ecmpSkewPct,
      latestFlood,
      isFloodElevated,
    };
  }, [bgpAdjacencies, ecmpPaths, floodingSeries]);

  const handleToggleStorm = () => {
    if (!stormSimulated || dampened) {
      setStormSimulated(true);
      setDampened(false);
      setFloodingSeries((prev) => [
        ...prev.slice(-13),
        { timeZ: formatZuluTime().slice(0, 8), lspPerSec: 49.6, spfMs: 36.4 },
      ]);
      setNotice(
        `[${formatZuluTime()}] Simulated flapping optic on spine-pa4-02: BGP BFD hold triggered, ECMP path P3 drained, and IS-IS LSP flooding surged to 49.6 LSP/s.`
      );
    } else {
      setStormSimulated(false);
      setDampened(false);
      setNotice(null);
    }
  };

  const handleMitigateStorm = () => {
    setDampened(true);
    setFloodingSeries((prev) => [
      ...prev.slice(-13),
      { timeZ: formatZuluTime().slice(0, 8), lspPerSec: 6.8, spfMs: 10.4 },
    ]);
    setNotice(
      `[${formatZuluTime()}] Applied IS-IS exponential LSP backoff dampening & BGP BFD hold-down on spine-pa4-02 — ECMP 8-way hash symmetry and LSP flooding restored.`
    );
  };

  return (
    <section
      aria-label="Routing Protocol Health Panel"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                stats.isFloodElevated || stats.upBgp < stats.totalBgp
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {stats.isFloodElevated || stats.upBgp < stats.totalBgp
                ? 'Backbone Routing Anomaly Active'
                : 'Datacenter Backbone Converged'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              BGP {stats.upBgp}/{stats.totalBgp} Established
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              ECMP {stats.activeEcmp}/{stats.totalEcmp} Paths (Skew {stats.ecmpSkewPct}%)
            </span>
            <span aria-hidden="true">·</span>
            <span
              className={`tabular-nums ${
                stats.isFloodElevated ? 'text-rose-300 font-bold' : 'text-slate-200'
              }`}
            >
              IS-IS {stats.latestFlood.lspPerSec} LSP/s (SPF {stats.latestFlood.spfMs} ms)
            </span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <GitBranch className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              Routing Protocol Health — Datacenter Backbone BGP Adjacencies, ECMP Distribution &amp; IS-IS Flooding
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 transition-colors cursor-pointer"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3 h-3 text-cyan-400" />
                <span>Live</span>
              </>
            ) : (
              <>
                <Play className="w-3 h-3 text-emerald-400" />
                <span>Paused</span>
              </>
            )}
          </button>

          <button
            type="button"
            onClick={handleToggleStorm}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-amber-200 transition-colors cursor-pointer"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>
              {stormSimulated && !dampened ? 'Clear Flap Simulation' : 'Simulate BGP Flap & LSP Storm'}
            </span>
          </button>

          {stormSimulated && !dampened && (
            <button
              type="button"
              onClick={handleMitigateStorm}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-semibold transition-colors cursor-pointer"
            >
              <Wrench className="w-3 h-3" />
              <span>Dampen LSP &amp; Rebalance</span>
            </button>
          )}
        </div>
      </div>

      {notice && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2 text-xs font-mono text-cyan-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            {stormSimulated && !dampened ? (
              <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            )}
            <span>{notice}</span>
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Top Charts Row: ECMP Distribution (6 cols) + IS-IS Flooding Frequency (6 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-2 gap-5">
        {/* ECMP Path Distribution Metrics */}
        <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="font-semibold text-slate-100 flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              <span>8-Way ECMP Spine-Leaf Path Distribution (%)</span>
            </span>
            <span
              className={`tabular-nums font-semibold ${
                stats.ecmpSkewPct > 3.5 ? 'text-amber-300' : 'text-emerald-400'
              }`}
            >
              Skew {stats.ecmpSkewPct}% · Ideal 12.5%
            </span>
          </div>

          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={ecmpPaths} margin={{ top: 8, right: 14, left: -12, bottom: 2 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="path"
                  tick={{ fill: '#94a3b8', fontSize: 10.5, fontFamily: 'monospace' }}
                />
                <YAxis
                  domain={[0, 22]}
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                  unit="%"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#e2e8f0',
                  }}
                  formatter={(value, _name, props) => {
                    const load = (props?.payload as EcmpSpinePath | undefined)?.loadGbps ?? 0;
                    return [`${Number(value ?? 0).toFixed(1)}% (${load} Gbps)`, 'ECMP Hash Share'];
                  }}
                />
                <ReferenceLine y={12.5} stroke="#10b981" strokeDasharray="4 4" />
                <Bar dataKey="sharePct" radius={[4, 4, 0, 0]} barSize={26}>
                  {ecmpPaths.map((entry) => (
                    <Cell
                      key={entry.path}
                      fill={
                        entry.status === 'DRAINED'
                          ? '#f43f5e'
                          : entry.status === 'REBALANCING'
                          ? '#f59e0b'
                          : '#22d3ee'
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* IS-IS LSP Flooding Frequency */}
        <div className="p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="font-semibold text-slate-100 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-emerald-400" />
              <span>IS-IS Level-2 LSP Flooding Frequency (LSPs/sec)</span>
            </span>
            <span
              className={`tabular-nums font-semibold ${
                stats.isFloodElevated ? 'text-rose-300' : 'text-emerald-400'
              }`}
            >
              {stats.latestFlood.lspPerSec} LSP/s · Limit 25/s
            </span>
          </div>

          <div className="h-48 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <AreaChart data={floodingSeries} margin={{ top: 8, right: 14, left: -12, bottom: 2 }}>
                <defs>
                  <linearGradient id="isisFloodGrad" x1="0" y1="0" x2="0" y2="1">
                    <stop
                      offset="5%"
                      stopColor={stats.isFloodElevated ? '#f43f5e' : '#10b981'}
                      stopOpacity={0.35}
                    />
                    <stop
                      offset="95%"
                      stopColor={stats.isFloodElevated ? '#f43f5e' : '#10b981'}
                      stopOpacity={0.02}
                    />
                  </linearGradient>
                </defs>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="timeZ"
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                />
                <YAxis
                  domain={[0, 65]}
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#e2e8f0',
                  }}
                  formatter={(value, name) => [
                    name === 'lspPerSec'
                      ? `${Number(value ?? 0).toFixed(1)} LSP/s`
                      : `${Number(value ?? 0).toFixed(1)} ms`,
                    name === 'lspPerSec' ? 'IS-IS Flooding Rate' : 'SPF Convergence',
                  ]}
                />
                <ReferenceLine y={25} stroke="#f59e0b" strokeDasharray="4 4" />
                <Area
                  type="monotone"
                  dataKey="lspPerSec"
                  stroke={stats.isFloodElevated ? '#f43f5e' : '#10b981'}
                  strokeWidth={2}
                  fill="url(#isisFloodGrad)"
                />
              </AreaChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {/* Bottom Table: Datacenter Backbone BGP Peer Adjacency States */}
      <div className="space-y-2.5">
        <div className="flex items-center justify-between text-xs font-mono">
          <span className="font-semibold text-slate-200 flex items-center gap-1.5">
            <ShieldCheck className="w-3.5 h-3.5 text-cyan-400" />
            <span>Backbone BGP Peer Adjacency States &amp; BFD Timers</span>
          </span>
          <span className="text-slate-400">Graceful Restart · RPKI Strict · TI-LFA Ready</span>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                <th className="py-2.5 px-3 font-semibold">BGP Peer / IP</th>
                <th className="py-2.5 px-3 font-semibold">Role · ASN</th>
                <th className="py-2.5 px-3 font-semibold text-right">Prefixes Rx</th>
                <th className="py-2.5 px-3 font-semibold text-right">BFD RTT / Hold</th>
                <th className="py-2.5 px-3 font-semibold text-right">24h Flaps</th>
                <th className="py-2.5 px-3 font-semibold text-right">Adjacency State</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {bgpAdjacencies.map((peer) => {
                const isEst = peer.state === 'ESTABLISHED';
                return (
                  <tr
                    key={peer.id}
                    className={
                      isEst
                        ? 'hover:bg-slate-900/60 transition-colors'
                        : 'bg-rose-950/20 hover:bg-rose-950/30 transition-colors'
                    }
                  >
                    <td className="py-2.5 px-3 font-mono">
                      <div className="font-semibold text-slate-100">{peer.peerName}</div>
                      <div className="text-[10.5px] text-slate-400">{peer.peerIp}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                      <span className="text-slate-200">{peer.role}</span>
                      <span className="text-cyan-300"> · AS{peer.asn}</span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-100 font-semibold">
                      {peer.prefixesRx.toLocaleString()}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-300 whitespace-nowrap">
                      {isEst ? `${peer.bfdRttMs.toFixed(2)} ms` : 'TIMEOUT'} / {peer.holdTimerSec}s
                    </td>
                    <td
                      className={`py-2.5 px-3 font-mono text-right tabular-nums ${
                        peer.flapCount24h > 0 ? 'text-amber-300 font-bold' : 'text-slate-400'
                      }`}
                    >
                      {peer.flapCount24h}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-right whitespace-nowrap">
                      {isEst ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>ESTABLISHED</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>BFD HOLD</span>
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
