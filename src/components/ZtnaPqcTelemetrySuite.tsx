import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  RefreshCw,
  Ban,
  Activity,
  Lock,
  Archive,
  Gauge,
  CheckCircle2,
  FlaskConical,
} from 'lucide-react';
import {
  ActivePqcTunnel,
  INITIAL_PQC_TUNNELS,
  PQC_HANDSHAKE_ROUTE_BENCHMARKS,
  RouteHandshakeBenchmark,
} from '../data/pqcTunnelAndSubseaData';

interface ZtnaPqcTelemetrySuiteProps {
  onOpenComplianceArtifacts?: () => void;
}

type LatencyChartMode = 'total_ms' | 'crypto_overhead_ms';

interface HoveredBarTooltip {
  routeLabel: string;
  protocol: string;
  valueMs: number;
  deltaVsTlsMs: number;
  fiberRttMs: number;
  fragmentationRisk: RouteHandshakeBenchmark['packetFragmentationRisk'];
  x: number;
  y: number;
}

export const ZtnaPqcTelemetrySuite: React.FC<ZtnaPqcTelemetrySuiteProps> = ({
  onOpenComplianceArtifacts,
}) => {
  const [tunnels, setTunnels] = useState<ActivePqcTunnel[]>(INITIAL_PQC_TUNNELS);
  const [chartMode, setChartMode] = useState<LatencyChartMode>('total_ms');
  const [routeFilter, setRouteFilter] = useState<'ALL' | 'GCF_PRIMARY' | 'ARCOS1_RING' | 'EU_SOVEREIGN_BACKBONE'>('ALL');
  const [statusNotice, setStatusNotice] = useState<string | null>(null);
  const [hoveredTooltip, setHoveredTooltip] = useState<HoveredBarTooltip | null>(null);

  const chartContainerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [chartWidth, setChartWidth] = useState<number>(680);

  // Observe chart container width for responsive D3 rendering
  useEffect(() => {
    const el = chartContainerRef.current;
    if (!el) return;
    const updateWidth = () => {
      const next = Math.max(320, Math.floor(el.getBoundingClientRect().width));
      setChartWidth(next);
    };
    updateWidth();
    const observer = new ResizeObserver(updateWidth);
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Derive Quantum-Safe downgrade state and Post-Quantum Cryptography Health Score
  const pqcMetrics = useMemo(() => {
    const downgraded = tunnels.filter((t) => t.status === 'DOWNGRADED_CLASSICAL');
    const quarantined = tunnels.filter((t) => t.status === 'QUARANTINED');
    const verified = tunnels.filter((t) => t.status === 'VERIFIED_PQC');
    const rekeying = tunnels.filter((t) => t.status === 'REKEYING');
    const totalThroughputGbps = tunnels
      .filter((t) => t.status !== 'QUARANTINED')
      .reduce((acc, t) => acc + t.throughputGbps, 0);

    const rawScore =
      100 - downgraded.length * 28 - quarantined.length * 8 - rekeying.length * 1;
    const healthScore = Math.max(0, Math.min(100, Math.round(rawScore)));

    return {
      downgraded,
      quarantined,
      verified,
      rekeying,
      totalThroughputGbps,
      healthScore,
    };
  }, [tunnels]);

  const filteredTunnels = useMemo(() => {
    if (routeFilter === 'ALL') return tunnels;
    return tunnels.filter((t) => t.route === routeFilter);
  }, [tunnels, routeFilter]);

  const flashNotice = (msg: string) => {
    setStatusNotice(msg);
    setTimeout(() => {
      setStatusNotice((prev) => (prev === msg ? null : prev));
    }, 5500);
  };

  const handleSimulateDowngrade = (targetId?: string) => {
    const candidate =
      (targetId ? tunnels.find((t) => t.id === targetId) : undefined) ||
      tunnels.find((t) => t.status === 'VERIFIED_PQC') ||
      tunnels[0];

    if (!candidate) return;

    setTunnels((prev) =>
      prev.map((t) =>
        t.id === candidate.id
          ? {
              ...t,
              status: 'DOWNGRADED_CLASSICAL',
              activeCipher: 'TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 (CLASSICAL FALLBACK)',
              classicalFallbackCipher: 'RSA-2048 / ECDHE-P256',
              lastRekeySecondsAgo: 0,
            }
          : t
      )
    );
    flashNotice(
      `Quantum-Safe Alert: ${candidate.id} (${candidate.name}) fell back to classical RSA-2048 / ECDHE-P256.`
    );
  };

  const handleForcePqcRekey = (tunnelId: string) => {
    const target = tunnels.find((t) => t.id === tunnelId);
    if (!target) return;

    setTunnels((prev) =>
      prev.map((t) =>
        t.id === tunnelId
          ? {
              ...t,
              status: 'REKEYING',
              lastRekeySecondsAgo: 0,
            }
          : t
      )
    );

    setTimeout(() => {
      setTunnels((prev) =>
        prev.map((t) =>
          t.id === tunnelId
            ? {
                ...t,
                status: 'VERIFIED_PQC',
                activeCipher:
                  t.pqcSuite === 'Kyber-1024 + AES-256-GCM'
                    ? 'TLS_AES_256_GCM_SHA384 / Kyber-1024-Hybrid'
                    : 'X25519MLKEM768 / ChaCha20-Poly1305',
                classicalFallbackCipher: undefined,
                lastRekeySecondsAgo: 1,
              }
            : t
        )
      );
      flashNotice(`Enforced ${target.pqcSuite} handshake on ${target.id}. Quantum-safe posture restored.`);
    }, 650);
  };

  const handleForceRekeyAllDowngraded = () => {
    const ids = pqcMetrics.downgraded.map((t) => t.id);
    if (ids.length === 0) return;

    setTunnels((prev) =>
      prev.map((t) =>
        ids.includes(t.id)
          ? {
              ...t,
              status: 'VERIFIED_PQC',
              activeCipher:
                t.pqcSuite === 'Kyber-1024 + AES-256-GCM'
                  ? 'TLS_AES_256_GCM_SHA384 / Kyber-1024-Hybrid'
                  : 'X25519MLKEM768 / ChaCha20-Poly1305',
              classicalFallbackCipher: undefined,
              lastRekeySecondsAgo: 1,
            }
          : t
      )
    );
    flashNotice(`Forced PQC ML-KEM-768 / Kyber-1024 re-key across ${ids.length} downgraded tunnel(s).`);
  };

  const handleQuarantineTunnel = (tunnelId: string) => {
    setTunnels((prev) =>
      prev.map((t) =>
        t.id === tunnelId
          ? {
              ...t,
              status: 'QUARANTINED',
              lastRekeySecondsAgo: 0,
            }
          : t
      )
    );
    flashNotice(`Tunnel ${tunnelId} quarantined by Quantum-Safe Guard to prevent harvest-now-decrypt-later exposure.`);
  };

  // D3.js grouped bar visualization comparing TLS 1.3 vs ML-KEM-768 vs Kyber-1024 across GCF & ARCOS-1
  useEffect(() => {
    const svgNode = svgRef.current;
    if (!svgNode) return;

    const svg = d3.select(svgNode);
    svg.selectAll('*').remove();

    const height = 285;
    const margin = { top: 20, right: 20, bottom: 52, left: 54 };
    const innerWidth = Math.max(200, chartWidth - margin.left - margin.right);
    const innerHeight = height - margin.top - margin.bottom;

    const seriesMeta = [
      {
        key: 'tls13' as const,
        label: 'Traditional TLS 1.3',
        color: '#94a3b8',
        getValue: (d: RouteHandshakeBenchmark) =>
          chartMode === 'total_ms' ? d.tls13TotalMs : d.tls13CryptoMs,
      },
      {
        key: 'mlkem768' as const,
        label: 'ML-KEM-768 Hybrid',
        color: '#22d3ee',
        getValue: (d: RouteHandshakeBenchmark) =>
          chartMode === 'total_ms' ? d.mlKem768TotalMs : d.mlKem768CryptoMs,
      },
      {
        key: 'kyber1024' as const,
        label: 'Kyber-1024',
        color: '#a78bfa',
        getValue: (d: RouteHandshakeBenchmark) =>
          chartMode === 'total_ms' ? d.kyber1024TotalMs : d.kyber1024CryptoMs,
      },
    ];

    const g = svg
      .attr('viewBox', `0 0 ${chartWidth} ${height}`)
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const x0 = d3
      .scaleBand<string>()
      .domain(PQC_HANDSHAKE_ROUTE_BENCHMARKS.map((d) => d.shortLabel))
      .range([0, innerWidth])
      .paddingInner(0.24)
      .paddingOuter(0.1);

    const x1 = d3
      .scaleBand<string>()
      .domain(seriesMeta.map((s) => s.key))
      .range([0, x0.bandwidth()])
      .padding(0.12);

    const maxVal =
      d3.max(PQC_HANDSHAKE_ROUTE_BENCHMARKS, (d) =>
        Math.max(
          seriesMeta[0].getValue(d),
          seriesMeta[1].getValue(d),
          seriesMeta[2].getValue(d)
        )
      ) || 55;

    const y = d3
      .scaleLinear()
      .domain([0, Math.ceil(maxVal * 1.18)])
      .nice()
      .range([innerHeight, 0]);

    // Subtle horizontal gridlines
    g.append('g')
      .attr('class', 'grid-lines')
      .call(
        d3
          .axisLeft(y)
          .ticks(5)
          .tickSize(-innerWidth)
          .tickFormat(() => '')
      )
      .call((sel) => sel.select('.domain').remove())
      .call((sel) =>
        sel
          .selectAll('line')
          .attr('stroke', '#1e293b')
          .attr('stroke-dasharray', '3,3')
      );

    // Y axis
    g.append('g')
      .call(
        d3
          .axisLeft(y)
          .ticks(5)
          .tickFormat((v) => `${v} ms`)
      )
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) => sel.selectAll('line').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#94a3b8')
          .attr('font-size', '10px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      );

    // X axis
    g.append('g')
      .attr('transform', `translate(0,${innerHeight})`)
      .call(d3.axisBottom(x0))
      .call((sel) => sel.select('.domain').attr('stroke', '#334155'))
      .call((sel) => sel.selectAll('line').attr('stroke', '#334155'))
      .call((sel) =>
        sel
          .selectAll('text')
          .attr('fill', '#cbd5e1')
          .attr('font-size', '10.5px')
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
          .attr('dy', '1.1em')
      );

    // Grouped bars
    const routeGroups = g
      .selectAll('g.route-group')
      .data(PQC_HANDSHAKE_ROUTE_BENCHMARKS)
      .join('g')
      .attr('class', 'route-group')
      .attr('transform', (d) => `translate(${x0(d.shortLabel) ?? 0},0)`);

    routeGroups
      .selectAll('rect')
      .data((d) =>
        seriesMeta.map((s) => {
          const val = s.getValue(d);
          const tlsVal = seriesMeta[0].getValue(d);
          return {
            route: d,
            series: s,
            value: val,
            deltaVsTlsMs: Number((val - tlsVal).toFixed(1)),
          };
        })
      )
      .join('rect')
      .attr('x', (d) => x1(d.series.key) ?? 0)
      .attr('y', (d) => y(d.value))
      .attr('width', x1.bandwidth())
      .attr('height', (d) => Math.max(0, innerHeight - y(d.value)))
      .attr('rx', 3)
      .attr('fill', (d) => d.series.color)
      .attr('fill-opacity', 0.9)
      .style('cursor', 'pointer')
      .on('mouseenter', function (event, d) {
        d3.select(this).attr('fill-opacity', 1).attr('stroke', '#f8fafc').attr('stroke-width', 1.2);
        const containerRect = chartContainerRef.current?.getBoundingClientRect();
        const xPos = containerRect ? event.clientX - containerRect.left : 180;
        const yPos = containerRect ? event.clientY - containerRect.top : 60;
        setHoveredTooltip({
          routeLabel: d.route.routeLabel,
          protocol: d.series.label,
          valueMs: d.value,
          deltaVsTlsMs: d.deltaVsTlsMs,
          fiberRttMs: d.route.fiberRttMs,
          fragmentationRisk: d.route.packetFragmentationRisk,
          x: xPos,
          y: yPos,
        });
      })
      .on('mousemove', function (event) {
        const containerRect = chartContainerRef.current?.getBoundingClientRect();
        if (!containerRect) return;
        setHoveredTooltip((prev) =>
          prev
            ? {
                ...prev,
                x: event.clientX - containerRect.left,
                y: event.clientY - containerRect.top,
              }
            : null
        );
      })
      .on('mouseleave', function () {
        d3.select(this).attr('fill-opacity', 0.9).attr('stroke', 'none');
        setHoveredTooltip(null);
      });

    // Bar value labels on top of each bar
    routeGroups
      .selectAll('text.bar-val')
      .data((d) =>
        seriesMeta.map((s) => ({
          series: s,
          value: s.getValue(d),
        }))
      )
      .join('text')
      .attr('class', 'bar-val')
      .attr('x', (d) => (x1(d.series.key) ?? 0) + x1.bandwidth() / 2)
      .attr('y', (d) => y(d.value) - 5)
      .attr('text-anchor', 'middle')
      .attr('fill', '#cbd5e1')
      .attr('font-size', '9px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => `${d.value.toFixed(1)}`);

    // Axis title
    g.append('text')
      .attr('x', innerWidth / 2)
      .attr('y', innerHeight + 42)
      .attr('text-anchor', 'middle')
      .attr('fill', '#64748b')
      .attr('font-size', '10px')
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text(
        chartMode === 'total_ms'
          ? 'Subsea Corridor · Total Handshake Latency (Fiber RTT + Key Exchange, ms)'
          : 'Subsea Corridor · Pure Cryptographic Handshake Compute & Flight Overhead (ms)'
      );
  }, [chartWidth, chartMode]);

  const healthColorClass =
    pqcMetrics.healthScore >= 90
      ? 'text-emerald-400'
      : pqcMetrics.healthScore >= 65
      ? 'text-amber-400'
      : 'text-rose-400';

  const healthStrokeColor =
    pqcMetrics.healthScore >= 90
      ? '#10b981'
      : pqcMetrics.healthScore >= 65
      ? '#f59e0b'
      : '#f43f5e';

  const gaugeRadius = 34;
  const gaugeCircumference = 2 * Math.PI * gaugeRadius;
  const gaugeDashOffset =
    gaugeCircumference - (pqcMetrics.healthScore / 100) * gaugeCircumference;

  return (
    <section className="space-y-4">
      {/* 1. VISUAL 'QUANTUM-SAFE' DOWNGRADE ALERT COMPONENT */}
      {pqcMetrics.downgraded.length > 0 ? (
        <div
          role="alert"
          className="bg-rose-950/50 border border-rose-700/80 rounded-xl p-4 space-y-3"
        >
          <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <div className="w-9 h-9 rounded-lg bg-rose-900/70 border border-rose-700 flex items-center justify-center shrink-0">
                <ShieldAlert className="w-5 h-5 text-rose-300" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="text-sm font-bold text-rose-100">
                    Quantum-Safe Guard Alert: Classical RSA/ECC Downgrade Detected
                  </h2>
                  <span className="text-[11px] font-mono font-semibold text-rose-200 bg-rose-900/80 border border-rose-700 rounded px-2 py-0.5 tabular-nums">
                    {pqcMetrics.downgraded.length} Tunnel{pqcMetrics.downgraded.length > 1 ? 's' : ''} Vulnerable
                  </span>
                </div>
                <p className="text-xs text-rose-200/90 mt-1">
                  Handshake negotiation fell back from NIST FIPS 203 ML-KEM-768 / Kyber-1024 to classical cryptography, exposing traffic to Harvest-Now-Decrypt-Later interception.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={handleForceRekeyAllDowngraded}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors whitespace-nowrap"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Force PQC Re-Key All</span>
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
            {pqcMetrics.downgraded.map((tunnel) => (
              <div
                key={tunnel.id}
                className="bg-slate-950/90 border border-rose-800/80 rounded-lg p-3 flex flex-col sm:flex-row sm:items-center justify-between gap-2.5"
              >
                <div className="min-w-0">
                  <div className="text-xs font-mono font-bold text-rose-200 truncate">
                    {tunnel.id} · {tunnel.name}
                  </div>
                  <div className="text-[11px] font-mono text-amber-300 mt-0.5 truncate">
                    Fallback: {tunnel.classicalFallbackCipher || tunnel.activeCipher}
                  </div>
                  <div className="text-[11px] text-slate-400 truncate">
                    Route: {tunnel.routeLabel} · Peer {tunnel.peerEndpoint}
                  </div>
                </div>
                <div className="flex items-center gap-2 shrink-0">
                  <button
                    type="button"
                    onClick={() => handleForcePqcRekey(tunnel.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-300 text-[11px] font-mono font-semibold transition-colors whitespace-nowrap"
                  >
                    <RefreshCw className="w-3 h-3" />
                    <span>Force PQC Re-Key</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleQuarantineTunnel(tunnel.id)}
                    className="inline-flex items-center gap-1 px-2.5 py-1 rounded-md bg-rose-950 hover:bg-rose-900 border border-rose-700 text-rose-200 text-[11px] font-mono font-semibold transition-colors whitespace-nowrap"
                  >
                    <Ban className="w-3 h-3" />
                    <span>Quarantine</span>
                  </button>
                </div>
              </div>
            ))}
          </div>
        </div>
      ) : (
        <div className="bg-slate-900 border border-emerald-800/70 rounded-xl px-4 py-3 flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div className="flex items-center gap-3">
            <div className="w-8 h-8 rounded-lg bg-emerald-950 border border-emerald-800 flex items-center justify-center shrink-0">
              <ShieldCheck className="w-4 h-4 text-emerald-400" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <span className="text-xs font-bold text-emerald-300 uppercase tracking-wider font-mono">
                  Quantum-Safe Guard Active
                </span>
                <span className="text-xs text-slate-300">
                  0 classical RSA/ECC downgrade events detected across all active ML-KEM-768 &amp; Kyber-1024 tunnels.
                </span>
              </div>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => handleSimulateDowngrade('PQC-TUN-03')}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-amber-700/70 text-amber-300 text-xs font-mono transition-colors whitespace-nowrap"
            >
              <FlaskConical className="w-3.5 h-3.5" />
              <span>Simulate Classical Downgrade</span>
            </button>
            {onOpenComplianceArtifacts && (
              <button
                type="button"
                onClick={onOpenComplianceArtifacts}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-800 text-cyan-300 text-xs font-mono transition-colors whitespace-nowrap"
              >
                <Archive className="w-3.5 h-3.5" />
                <span>Compliance Artifacts</span>
              </button>
            )}
          </div>
        </div>
      )}

      {statusNotice && (
        <div className="bg-slate-900 border border-cyan-800/80 rounded-lg px-3.5 py-2 text-xs font-mono text-cyan-300 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{statusNotice}</span>
        </div>
      )}

      {/* 2. ACTIVE PQC TUNNELS WIDGET + D3.JS HANDSHAKE LATENCY OVERHEAD CHART */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        {/* Left: Active PQC Tunnels Status Widget & Post-Quantum Health Score */}
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between gap-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 border-b border-slate-800 pb-4">
            <div className="flex items-center gap-4">
              {/* Post-Quantum Cryptography Health Score Gauge */}
              <div className="relative w-20 h-20 shrink-0 flex items-center justify-center">
                <svg className="w-20 h-20 -rotate-90" viewBox="0 0 84 84">
                  <circle
                    cx="42"
                    cy="42"
                    r={gaugeRadius}
                    fill="none"
                    stroke="#1e293b"
                    strokeWidth="7"
                  />
                  <circle
                    cx="42"
                    cy="42"
                    r={gaugeRadius}
                    fill="none"
                    stroke={healthStrokeColor}
                    strokeWidth="7"
                    strokeLinecap="round"
                    strokeDasharray={gaugeCircumference}
                    strokeDashoffset={gaugeDashOffset}
                  />
                </svg>
                <div className="absolute inset-0 flex flex-col items-center justify-center">
                  <span className={`text-lg font-bold font-mono tabular-nums ${healthColorClass}`}>
                    {pqcMetrics.healthScore}
                  </span>
                  <span className="text-[9px] font-mono uppercase text-slate-500">
                    PQC Score
                  </span>
                </div>
              </div>

              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Lock className="w-4 h-4 text-cyan-400 shrink-0" />
                  <span>Active PQC Tunnels (ML-KEM-768 / Kyber-1024)</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Real-time handshake integrity and Post-Quantum Cryptography health across sovereign fiber and backbone links.
                </p>
                <div className="flex flex-wrap items-center gap-x-4 gap-y-1 mt-2 text-[11px] font-mono tabular-nums">
                  <span className="text-emerald-400">
                    {pqcMetrics.verified.length} Verified PQC
                  </span>
                  <span className="text-cyan-300">
                    {pqcMetrics.rekeying.length} Re-Keying
                  </span>
                  <span
                    className={
                      pqcMetrics.downgraded.length > 0 ? 'text-rose-400 font-bold' : 'text-slate-400'
                    }
                  >
                    {pqcMetrics.downgraded.length} Classical Fallback
                  </span>
                  <span className="text-slate-300">
                    {pqcMetrics.totalThroughputGbps.toFixed(1)} Gbps Active
                  </span>
                </div>
              </div>
            </div>

            <div className="flex items-center gap-1.5 self-start sm:self-center">
              {(
                [
                  { id: 'ALL', label: 'All Routes' },
                  { id: 'GCF_PRIMARY', label: 'GCF' },
                  { id: 'ARCOS1_RING', label: 'ARCOS-1' },
                  { id: 'EU_SOVEREIGN_BACKBONE', label: 'EU Core' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setRouteFilter(tab.id)}
                  className={`px-2 py-1 rounded-md text-[11px] font-mono transition-colors whitespace-nowrap ${
                    routeFilter === tab.id
                      ? 'bg-cyan-950 text-cyan-300 border border-cyan-800 font-semibold'
                      : 'bg-slate-950 text-slate-400 border border-slate-800 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {/* Tunnels Table */}
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-800 text-[10px] font-mono uppercase text-slate-500">
                  <th className="py-2 pr-3 font-semibold">Tunnel &amp; Route</th>
                  <th className="py-2 px-2 font-semibold">PQC Suite</th>
                  <th className="py-2 px-2 font-semibold">Handshake Status</th>
                  <th className="py-2 px-2 font-semibold text-right">RTT / Flow</th>
                  <th className="py-2 pl-2 font-semibold text-right">Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70 text-xs">
                {filteredTunnels.map((tunnel) => (
                  <tr
                    key={tunnel.id}
                    className={
                      tunnel.status === 'DOWNGRADED_CLASSICAL'
                        ? 'bg-rose-950/25'
                        : 'hover:bg-slate-950/60'
                    }
                  >
                    <td className="py-2.5 pr-3">
                      <div className="font-mono font-semibold text-slate-200 flex items-center gap-1.5">
                        <span className="text-cyan-400">{tunnel.id}</span>
                        <span className="truncate max-w-[210px]" title={tunnel.name}>
                          {tunnel.name}
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5 truncate max-w-[280px]">
                        {tunnel.routeLabel}
                      </div>
                    </td>
                    <td className="py-2.5 px-2 font-mono text-[11px]">
                      <div
                        className={
                          tunnel.status === 'DOWNGRADED_CLASSICAL'
                            ? 'text-rose-300 font-semibold'
                            : 'text-slate-200'
                        }
                      >
                        {tunnel.status === 'DOWNGRADED_CLASSICAL'
                          ? tunnel.classicalFallbackCipher || 'RSA-2048 Fallback'
                          : tunnel.pqcSuite}
                      </div>
                      <div className="text-[10px] text-slate-500">
                        Cert {tunnel.certSerial.slice(0, 11)}…
                      </div>
                    </td>
                    <td className="py-2.5 px-2 font-mono text-[11px] whitespace-nowrap">
                      {tunnel.status === 'VERIFIED_PQC' && (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                          <span>Verified PQC</span>
                        </span>
                      )}
                      {tunnel.status === 'REKEYING' && (
                        <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold">
                          <RefreshCw className="w-3.5 h-3.5 shrink-0" />
                          <span>Re-Keying</span>
                        </span>
                      )}
                      {tunnel.status === 'DOWNGRADED_CLASSICAL' && (
                        <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                          <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                          <span>Classical Downgrade</span>
                        </span>
                      )}
                      {tunnel.status === 'QUARANTINED' && (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-semibold">
                          <Ban className="w-3.5 h-3.5 shrink-0" />
                          <span>Quarantined</span>
                        </span>
                      )}
                    </td>
                    <td className="py-2.5 px-2 font-mono text-[11px] text-right tabular-nums whitespace-nowrap">
                      <div className="text-slate-200">{tunnel.handshakeMs.toFixed(1)} ms</div>
                      <div className="text-[10px] text-slate-400">
                        {tunnel.status === 'QUARANTINED' ? '0.0' : tunnel.throughputGbps.toFixed(1)} Gbps
                      </div>
                    </td>
                    <td className="py-2.5 pl-2 text-right whitespace-nowrap">
                      <div className="inline-flex items-center gap-1.5">
                        {tunnel.status === 'DOWNGRADED_CLASSICAL' ||
                        tunnel.status === 'QUARANTINED' ? (
                          <button
                            type="button"
                            onClick={() => handleForcePqcRekey(tunnel.id)}
                            className="px-2 py-1 rounded bg-emerald-950 hover:bg-emerald-900 border border-emerald-700 text-emerald-300 text-[10px] font-mono font-semibold transition-colors"
                          >
                            Restore PQC
                          </button>
                        ) : (
                          <>
                            <button
                              type="button"
                              onClick={() => handleForcePqcRekey(tunnel.id)}
                              title="Trigger ephemeral ML-KEM / Kyber key rotation"
                              className="px-2 py-1 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-[10px] font-mono transition-colors"
                            >
                              Re-Key
                            </button>
                            <button
                              type="button"
                              onClick={() => handleSimulateDowngrade(tunnel.id)}
                              title="Test Quantum-Safe downgrade alert on this tunnel"
                              className="px-2 py-1 rounded bg-slate-950 hover:bg-rose-950 border border-slate-800 hover:border-rose-700 text-slate-400 hover:text-rose-300 text-[10px] font-mono transition-colors"
                            >
                              Test Fallback
                            </button>
                          </>
                        )}
                      </div>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>

        {/* Right: D3.js PQC Handshake Latency Overhead Chart (GCF & ARCOS-1) */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 flex flex-col justify-between gap-3">
          <div className="flex flex-col gap-3 border-b border-slate-800 pb-3.5">
            <div className="flex items-start justify-between gap-2">
              <div>
                <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                  <Gauge className="w-4 h-4 text-purple-400 shrink-0" />
                  <span>PQC Handshake Latency vs. TLS 1.3 (D3.js)</span>
                </h3>
                <p className="text-xs text-slate-400 mt-0.5">
                  Comparing ML-KEM-768 and Kyber-1024 against classical TLS 1.3 across GCF &amp; ARCOS-1 subsea routes.
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="inline-flex rounded-lg p-0.5 bg-slate-950 border border-slate-800 font-mono text-[11px]">
                <button
                  type="button"
                  onClick={() => setChartMode('total_ms')}
                  className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap ${
                    chartMode === 'total_ms'
                      ? 'bg-cyan-950 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Total Handshake (ms)
                </button>
                <button
                  type="button"
                  onClick={() => setChartMode('crypto_overhead_ms')}
                  className={`px-2.5 py-1 rounded transition-colors whitespace-nowrap ${
                    chartMode === 'crypto_overhead_ms'
                      ? 'bg-cyan-950 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  Crypto Overhead (+ms)
                </button>
              </div>

              <div className="flex items-center gap-3 text-[10px] font-mono text-slate-300">
                <span className="inline-flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-slate-400 inline-block" />
                  <span>TLS 1.3</span>
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-cyan-400 inline-block" />
                  <span>ML-KEM-768</span>
                </span>
                <span className="inline-flex items-center gap-1">
                  <span className="w-2.5 h-2.5 rounded-sm bg-purple-400 inline-block" />
                  <span>Kyber-1024</span>
                </span>
              </div>
            </div>
          </div>

          <div ref={chartContainerRef} className="relative w-full min-h-[285px]">
            <svg ref={svgRef} className="w-full h-[285px] block" />

            {hoveredTooltip && (
              <div
                className="pointer-events-none absolute z-20 w-60 bg-slate-950 border border-slate-700 rounded-lg p-2.5 shadow-xl text-[11px] font-mono"
                style={{
                  left: Math.min(Math.max(8, hoveredTooltip.x - 110), Math.max(8, chartWidth - 248)),
                  top: Math.max(8, hoveredTooltip.y - 108),
                }}
              >
                <div className="text-slate-100 font-bold truncate">{hoveredTooltip.protocol}</div>
                <div className="text-[10px] text-slate-400 truncate mt-0.5">
                  {hoveredTooltip.routeLabel}
                </div>
                <div className="mt-2 pt-1.5 border-t border-slate-800 space-y-1 tabular-nums">
                  <div className="flex justify-between">
                    <span className="text-slate-400">Measured Latency:</span>
                    <span className="text-cyan-300 font-bold">
                      {hoveredTooltip.valueMs.toFixed(1)} ms
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Delta vs. TLS 1.3:</span>
                    <span className="text-purple-300 font-semibold">
                      +{hoveredTooltip.deltaVsTlsMs.toFixed(1)} ms
                    </span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">Base Subsea RTT:</span>
                    <span className="text-slate-300">{hoveredTooltip.fiberRttMs.toFixed(1)} ms</span>
                  </div>
                  <div className="flex justify-between">
                    <span className="text-slate-400">MTU Fragmentation:</span>
                    <span className="text-emerald-400">{hoveredTooltip.fragmentationRisk}</span>
                  </div>
                </div>
              </div>
            )}
          </div>

          <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800 text-[11px] font-mono tabular-nums">
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2">
              <div className="text-[10px] text-slate-500">Avg ML-KEM Delta</div>
              <div className="text-cyan-300 font-bold mt-0.5">+1.7 ms</div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2">
              <div className="text-[10px] text-slate-500">Avg Kyber-1024 Delta</div>
              <div className="text-purple-300 font-bold mt-0.5">+3.3 ms</div>
            </div>
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-2">
              <div className="text-[10px] text-slate-500">Subsea Impact</div>
              <div className="text-emerald-400 font-bold mt-0.5 flex items-center gap-1">
                <Activity className="w-3 h-3 shrink-0" />
                <span>&lt; 8.5%</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
