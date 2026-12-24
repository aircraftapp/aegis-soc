import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  Pause,
  Play,
  RefreshCw,
  ShieldCheck,
  Timer,
} from 'lucide-react';

type PeerProtocolType = 'WireGuard' | 'OpenVPN';
type HybridKemAlgorithm = 'ML-KEM-1024' | 'ML-KEM-768';

interface PqcPeerTelemetry {
  id: string;
  peerName: string;
  siteRegion: string;
  protocol: PeerProtocolType;
  transportEngine: string;
  endpointIp: string;
  kemAlgorithm: HybridKemAlgorithm;
  classicalCurve: 'X25519' | 'P-384';
  publicKeyBytes: number;
  ciphertextBytes: number;
  sharedSecretBits: number;
  encapsulationKeyFp: string;
  pskSlotOrTlsGroup: string;
  handshakeLatencyMs: number;
  p95LatencyMs: number;
  kemEncapUs: number;
  kemDecapUs: number;
  rekeyTtlSec: number;
  rekeyIntervalSec: number;
  rotationsToday: number;
  latencyHistory: number[];
  lastRotatedUtc: string;
  status: 'QUANTUM_SAFE' | 'ROTATING';
}

function randomHex(len: number): string {
  const chars = '0123456789abcdef';
  let out = '';
  for (let i = 0; i < len; i += 1) {
    out += chars[Math.floor(Math.random() * chars.length)];
  }
  return out;
}

function makeFingerprint(prefix: string): string {
  return `${prefix}:${randomHex(8)}:${randomHex(8)}:${randomHex(8)}:${randomHex(8)}`;
}

const INITIAL_PQC_PEERS: PqcPeerTelemetry[] = [
  {
    id: 'wg-par-zrh',
    peerName: 'wg-sovereign-par01 ↔ zrh-hsm7',
    siteRegion: 'Paris 3DS OUTSCALE ↔ Zurich',
    protocol: 'WireGuard',
    transportEngine: 'wireguard.ko + Rosenpass 0.2.2',
    endpointIp: '195.154.22.10:51820',
    kemAlgorithm: 'ML-KEM-1024',
    classicalCurve: 'X25519',
    publicKeyBytes: 1568,
    ciphertextBytes: 1568,
    sharedSecretBits: 256,
    encapsulationKeyFp: 'MLK1024:9a4f2c18:e7b310d4:4c8291fa:0d6e55b2',
    pskSlotOrTlsGroup: 'Rosenpass PQ PSK Slot #318 (120s)',
    handshakeLatencyMs: 2.84,
    p95LatencyMs: 3.42,
    kemEncapUs: 194,
    kemDecapUs: 212,
    rekeyTtlSec: 64,
    rekeyIntervalSec: 120,
    rotationsToday: 318,
    latencyHistory: [2.72, 2.89, 2.78, 2.95, 2.81, 2.76, 2.88, 2.91, 2.8, 2.85, 2.79, 2.84],
    lastRotatedUtc: '18:54:12 UTC',
    status: 'QUANTUM_SAFE',
  },
  {
    id: 'wg-fra-muc',
    peerName: 'wg-purdue-ot-fra02 ↔ muc-scada',
    siteRegion: 'Frankfurt FR5 ↔ Munich OT L3.5',
    protocol: 'WireGuard',
    transportEngine: 'wireguard.ko + Rosenpass 0.2.2',
    endpointIp: '51.89.144.20:51820',
    kemAlgorithm: 'ML-KEM-1024',
    classicalCurve: 'X25519',
    publicKeyBytes: 1568,
    ciphertextBytes: 1568,
    sharedSecretBits: 256,
    encapsulationKeyFp: 'MLK1024:3f71d0a5:882e6b19:c4017fa3:91be220c',
    pskSlotOrTlsGroup: 'Rosenpass PQ PSK Slot #284 (120s)',
    handshakeLatencyMs: 2.58,
    p95LatencyMs: 3.15,
    kemEncapUs: 186,
    kemDecapUs: 205,
    rekeyTtlSec: 92,
    rekeyIntervalSec: 120,
    rotationsToday: 284,
    latencyHistory: [2.51, 2.62, 2.55, 2.67, 2.59, 2.54, 2.63, 2.58, 2.52, 2.61, 2.56, 2.58],
    lastRotatedUtc: '18:54:40 UTC',
    status: 'QUANTUM_SAFE',
  },
  {
    id: 'wg-ciso-mob',
    peerName: 'wg-ciso-ios-01 (Mobile Endpoint)',
    siteRegion: 'EU Roaming ↔ Paris Ingress',
    protocol: 'WireGuard',
    transportEngine: 'WireGuard iOS + Rosenpass Relay',
    endpointIp: '10.88.42.11:51820',
    kemAlgorithm: 'ML-KEM-768',
    classicalCurve: 'X25519',
    publicKeyBytes: 1184,
    ciphertextBytes: 1088,
    sharedSecretBits: 256,
    encapsulationKeyFp: 'MLK768:7d20b8e1:54c9a302:19f844de:6a03cb77',
    pskSlotOrTlsGroup: 'Rosenpass PQ PSK Slot #094 (180s)',
    handshakeLatencyMs: 1.92,
    p95LatencyMs: 2.48,
    kemEncapUs: 138,
    kemDecapUs: 149,
    rekeyTtlSec: 118,
    rekeyIntervalSec: 180,
    rotationsToday: 94,
    latencyHistory: [1.85, 1.98, 1.91, 2.04, 1.89, 1.93, 1.97, 1.88, 1.95, 1.9, 1.94, 1.92],
    lastRotatedUtc: '18:53:10 UTC',
    status: 'QUANTUM_SAFE',
  },
  {
    id: 'ovpn-lyn-tls',
    peerName: 'ovpn-dco-hds-lyon ↔ toulouse-worm',
    siteRegion: 'Lyon HDS ↔ Toulouse Atempo Vault',
    protocol: 'OpenVPN',
    transportEngine: 'OpenVPN 2.6 DCO + OpenSSL 3.5',
    endpointIp: '194.199.18.5:1194',
    kemAlgorithm: 'ML-KEM-768',
    classicalCurve: 'X25519',
    publicKeyBytes: 1184,
    ciphertextBytes: 1088,
    sharedSecretBits: 256,
    encapsulationKeyFp: 'MLK768:c10e94b6:a2773d58:0f81e4ca:55b9021d',
    pskSlotOrTlsGroup: 'TLS 1.3 X25519MLKEM768 + tls-crypt-v2',
    handshakeLatencyMs: 3.64,
    p95LatencyMs: 4.35,
    kemEncapUs: 144,
    kemDecapUs: 158,
    rekeyTtlSec: 710,
    rekeyIntervalSec: 1800,
    rotationsToday: 26,
    latencyHistory: [3.52, 3.71, 3.6, 3.82, 3.59, 3.68, 3.63, 3.74, 3.55, 3.69, 3.61, 3.64],
    lastRotatedUtc: '18:41:20 UTC',
    status: 'QUANTUM_SAFE',
  },
  {
    id: 'ovpn-bru-lux',
    peerName: 'ovpn-dco-soc-bru01 ↔ lux-dr04',
    siteRegion: 'Brussels SOC ↔ Luxembourg DR Vault',
    protocol: 'OpenVPN',
    transportEngine: 'OpenVPN 2.6 DCO + OpenSSL 3.5',
    endpointIp: '193.190.12.77:1194',
    kemAlgorithm: 'ML-KEM-1024',
    classicalCurve: 'P-384',
    publicKeyBytes: 1568,
    ciphertextBytes: 1568,
    sharedSecretBits: 256,
    encapsulationKeyFp: 'MLK1024:e5b249f0:11c87a3e:94d055b2:7c18a6ef',
    pskSlotOrTlsGroup: 'TLS 1.3 SecP384r1MLKEM1024 + ML-DSA-65',
    handshakeLatencyMs: 4.18,
    p95LatencyMs: 4.92,
    kemEncapUs: 208,
    kemDecapUs: 229,
    rekeyTtlSec: 445,
    rekeyIntervalSec: 900,
    rotationsToday: 42,
    latencyHistory: [4.05, 4.24, 4.12, 4.36, 4.19, 4.11, 4.28, 4.15, 4.22, 4.16, 4.21, 4.18],
    lastRotatedUtc: '18:47:05 UTC',
    status: 'QUANTUM_SAFE',
  },
  {
    id: 'ovpn-soc-mac',
    peerName: 'ovpn-soc-macbook-03 (Desktop Peer)',
    siteRegion: 'Brussels HQ ↔ SecNumCloud Gateway',
    protocol: 'OpenVPN',
    transportEngine: 'OpenVPN Connect + OpenSSL 3.5',
    endpointIp: '10.88.42.12:1194',
    kemAlgorithm: 'ML-KEM-768',
    classicalCurve: 'X25519',
    publicKeyBytes: 1184,
    ciphertextBytes: 1088,
    sharedSecretBits: 256,
    encapsulationKeyFp: 'MLK768:4a92e1c7:b03d8841:6e2f90a5:33c174d9',
    pskSlotOrTlsGroup: 'TLS 1.3 X25519MLKEM768 + tls-crypt-v2',
    handshakeLatencyMs: 3.21,
    p95LatencyMs: 3.88,
    kemEncapUs: 141,
    kemDecapUs: 153,
    rekeyTtlSec: 1290,
    rekeyIntervalSec: 3600,
    rotationsToday: 14,
    latencyHistory: [3.14, 3.28, 3.19, 3.34, 3.22, 3.16, 3.29, 3.2, 3.25, 3.18, 3.24, 3.21],
    lastRotatedUtc: '18:33:45 UTC',
    status: 'QUANTUM_SAFE',
  },
];

export const PqcTunnelMonitorTab: React.FC = () => {
  const [peers, setPeers] = useState<PqcPeerTelemetry[]>(INITIAL_PQC_PEERS);
  const [selectedPeerId, setSelectedPeerId] = useState<string>(INITIAL_PQC_PEERS[0].id);
  const [protocolFilter, setProtocolFilter] = useState<'ALL' | PeerProtocolType>('ALL');
  const [kemFilter, setKemFilter] = useState<'ALL' | HybridKemAlgorithm>('ALL');
  const [isLiveStreaming, setIsLiveStreaming] = useState<boolean>(true);
  const [copiedFp, setCopiedFp] = useState<boolean>(false);

  const latencySvgRef = useRef<SVGSVGElement | null>(null);
  const chartBoxRef = useRef<HTMLDivElement | null>(null);
  const [chartWidth, setChartWidth] = useState<number>(640);

  // Live 2-second quantum-safe handshake latency & rekey TTL ticker
  useEffect(() => {
    if (!isLiveStreaming) return;
    const timer = window.setInterval(() => {
      setPeers((prev) =>
        prev.map((peer) => {
          if (peer.status === 'ROTATING') return peer;
          const base = peer.protocol === 'WireGuard' ? (peer.kemAlgorithm === 'ML-KEM-1024' ? 2.7 : 1.92) : (peer.kemAlgorithm === 'ML-KEM-1024' ? 4.15 : 3.4);
          const nextLatency = Number(
            Math.max(1.2, base + (Math.random() - 0.48) * 0.42).toFixed(2)
          );
          const nextHistory = [...peer.latencyHistory.slice(1), nextLatency];
          const nextTtl = peer.rekeyTtlSec <= 2 ? peer.rekeyIntervalSec : peer.rekeyTtlSec - 2;
          const autoRotated = peer.rekeyTtlSec <= 2;

          return {
            ...peer,
            handshakeLatencyMs: nextLatency,
            p95LatencyMs: Number((Math.max(...nextHistory) * 1.08).toFixed(2)),
            kemEncapUs: Math.max(115, peer.kemEncapUs + Math.round((Math.random() - 0.5) * 8)),
            kemDecapUs: Math.max(125, peer.kemDecapUs + Math.round((Math.random() - 0.5) * 8)),
            rekeyTtlSec: nextTtl,
            rotationsToday: autoRotated ? peer.rotationsToday + 1 : peer.rotationsToday,
            encapsulationKeyFp: autoRotated
              ? makeFingerprint(peer.kemAlgorithm === 'ML-KEM-1024' ? 'MLK1024' : 'MLK768')
              : peer.encapsulationKeyFp,
            lastRotatedUtc: autoRotated ? `${new Date().toISOString().slice(11, 19)} UTC` : peer.lastRotatedUtc,
            latencyHistory: nextHistory,
          };
        })
      );
    }, 2000);
    return () => window.clearInterval(timer);
  }, [isLiveStreaming]);

  useEffect(() => {
    const el = chartBoxRef.current;
    if (!el || typeof ResizeObserver === 'undefined') return;
    const ro = new ResizeObserver((entries) => {
      for (const entry of entries) {
        setChartWidth(Math.max(360, Math.floor(entry.contentRect.width)));
      }
    });
    ro.observe(el);
    return () => ro.disconnect();
  }, []);

  const filteredPeers = useMemo(
    () =>
      peers.filter((p) => {
        if (protocolFilter !== 'ALL' && p.protocol !== protocolFilter) return false;
        if (kemFilter !== 'ALL' && p.kemAlgorithm !== kemFilter) return false;
        return true;
      }),
    [peers, protocolFilter, kemFilter]
  );

  const selectedPeer = useMemo(
    () => peers.find((p) => p.id === selectedPeerId) ?? filteredPeers[0] ?? peers[0],
    [peers, selectedPeerId, filteredPeers]
  );

  const metrics = useMemo(() => {
    const wgPeers = peers.filter((p) => p.protocol === 'WireGuard');
    const ovpnPeers = peers.filter((p) => p.protocol === 'OpenVPN');
    const wgAvg =
      wgPeers.reduce((sum, p) => sum + p.handshakeLatencyMs, 0) / Math.max(1, wgPeers.length);
    const ovpnAvg =
      ovpnPeers.reduce((sum, p) => sum + p.handshakeLatencyMs, 0) / Math.max(1, ovpnPeers.length);
    const mlKem1024 = peers.filter((p) => p.kemAlgorithm === 'ML-KEM-1024').length;
    const mlKem768 = peers.filter((p) => p.kemAlgorithm === 'ML-KEM-768').length;
    return {
      wgAvg: wgAvg.toFixed(2),
      ovpnAvg: ovpnAvg.toFixed(2),
      mlKem1024,
      mlKem768,
      totalRotations: peers.reduce((sum, p) => sum + p.rotationsToday, 0),
    };
  }, [peers]);

  // Render Real-Time D3.js Quantum-Safe Handshake Latency Chart
  useEffect(() => {
    const svgEl = latencySvgRef.current;
    if (!svgEl || filteredPeers.length === 0) return;

    const width = chartWidth;
    const height = 210;
    const margin = { top: 18, right: 20, bottom: 28, left: 48 };
    const innerWidth = Math.max(160, width - margin.left - margin.right);
    const innerHeight = height - margin.top - margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

    const sampleCount = filteredPeers[0].latencyHistory.length;
    const x = d3.scaleLinear().domain([0, sampleCount - 1]).range([0, innerWidth]);
    const maxLat = d3.max(filteredPeers, (p) => d3.max(p.latencyHistory) ?? 5) ?? 5;
    const y = d3.scaleLinear().domain([0, Math.ceil(maxLat * 1.15)]).range([innerHeight, 0]);

    // Horizontal gridlines
    const yTicks = y.ticks(4);
    g.selectAll('.lat-grid')
      .data(yTicks)
      .enter()
      .append('line')
      .attr('x1', 0)
      .attr('x2', innerWidth)
      .attr('y1', (d) => y(d))
      .attr('y2', (d) => y(d))
      .attr('stroke', 'rgba(148, 163, 184, 0.2)')
      .attr('stroke-dasharray', '3 3');

    g.selectAll('.lat-y-label')
      .data(yTicks)
      .enter()
      .append('text')
      .attr('x', -8)
      .attr('y', (d) => y(d) + 3)
      .attr('text-anchor', 'end')
      .attr('fill', '#d5dfec')
      .attr('font-size', '10px')
      .attr('font-family', 'JetBrains Mono, monospace')
      .text((d) => `${d.toFixed(1)}ms`);

    // SLA ceiling line (5.0ms target)
    if (y.domain()[1] >= 5) {
      g.append('line')
        .attr('x1', 0)
        .attr('x2', innerWidth)
        .attr('y1', y(5))
        .attr('y2', y(5))
        .attr('stroke', '#fde68a')
        .attr('stroke-width', 1)
        .attr('stroke-dasharray', '5 4');

      g.append('text')
        .attr('x', innerWidth - 4)
        .attr('y', y(5) - 5)
        .attr('text-anchor', 'end')
        .attr('fill', '#fde68a')
        .attr('font-size', '9.5px')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text('5.0ms PQC Handshake SLA');
    }

    const lineGen = d3
      .line<number>()
      .x((_d, i) => x(i))
      .y((d) => y(d))
      .curve(d3.curveMonotoneX);

    filteredPeers.forEach((peer) => {
      const isFocused = peer.id === selectedPeer.id;
      const strokeColor =
        peer.protocol === 'WireGuard'
          ? peer.kemAlgorithm === 'ML-KEM-1024'
            ? '#7ceeff'
            : '#6ee7b7'
          : peer.kemAlgorithm === 'ML-KEM-1024'
            ? '#e2c6ff'
            : '#fde68a';

      g.append('path')
        .datum(peer.latencyHistory)
        .attr('fill', 'none')
        .attr('stroke', strokeColor)
        .attr('stroke-width', isFocused ? 2.8 : 1.5)
        .attr('stroke-opacity', isFocused ? 1 : 0.45)
        .attr('d', lineGen);

      const lastVal = peer.latencyHistory[peer.latencyHistory.length - 1];
      g.append('circle')
        .attr('cx', x(peer.latencyHistory.length - 1))
        .attr('cy', y(lastVal))
        .attr('r', isFocused ? 4.5 : 3)
        .attr('fill', strokeColor)
        .attr('stroke', '#060a14')
        .attr('stroke-width', 1.5);
    });

    // X-axis sample labels
    [0, 3, 6, 9, sampleCount - 1].forEach((idx) => {
      g.append('text')
        .attr('x', x(idx))
        .attr('y', innerHeight + 18)
        .attr('text-anchor', 'middle')
        .attr('fill', '#b0c0d4')
        .attr('font-size', '9.5px')
        .attr('font-family', 'JetBrains Mono, monospace')
        .text(idx === sampleCount - 1 ? 'LIVE' : `-${(sampleCount - 1 - idx) * 2}s`);
    });
  }, [filteredPeers, selectedPeer, chartWidth]);

  const handleRotateEncapKey = (peerId: string, overrideKem?: HybridKemAlgorithm) => {
    setPeers((prev) =>
      prev.map((p) => (p.id === peerId ? { ...p, status: 'ROTATING' } : p))
    );

    window.setTimeout(() => {
      const nowUtc = `${new Date().toISOString().slice(11, 19)} UTC`;
      setPeers((prev) =>
        prev.map((p) => {
          if (p.id !== peerId) return p;
          const nextKem = overrideKem ?? p.kemAlgorithm;
          const is1024 = nextKem === 'ML-KEM-1024';
          const newLat = Number(
            (p.protocol === 'WireGuard' ? (is1024 ? 2.75 : 1.94) : is1024 ? 4.12 : 3.38).toFixed(2)
          );
          return {
            ...p,
            kemAlgorithm: nextKem,
            publicKeyBytes: is1024 ? 1568 : 1184,
            ciphertextBytes: is1024 ? 1568 : 1088,
            encapsulationKeyFp: makeFingerprint(is1024 ? 'MLK1024' : 'MLK768'),
            pskSlotOrTlsGroup:
              p.protocol === 'WireGuard'
                ? `Rosenpass PQ PSK Slot #${p.rotationsToday + 1} (${p.rekeyIntervalSec}s)`
                : is1024
                  ? 'TLS 1.3 SecP384r1MLKEM1024 + ML-DSA-65'
                  : 'TLS 1.3 X25519MLKEM768 + tls-crypt-v2',
            handshakeLatencyMs: newLat,
            kemEncapUs: is1024 ? 196 : 140,
            kemDecapUs: is1024 ? 215 : 152,
            rekeyTtlSec: p.rekeyIntervalSec,
            rotationsToday: p.rotationsToday + 1,
            latencyHistory: [...p.latencyHistory.slice(1), newLat],
            lastRotatedUtc: nowUtc,
            status: 'QUANTUM_SAFE',
          };
        })
      );
    }, 520);
  };

  const handleExportTelemetryJson = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      standard: 'NIST FIPS 203 (ML-KEM-768 / ML-KEM-1024) Hybrid Tunnel Telemetry',
      summary: metrics,
      peers,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-pqc-tunnel-monitor-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  return (
    <div className="space-y-6">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-800 pb-5">
        <div className="space-y-1.5">
          <p className="text-xs font-mono text-cyan-300">
            Real-Time Quantum-Safe Telemetry · NIST FIPS 203 ML-KEM-768 / ML-KEM-1024 · WireGuard &amp; OpenVPN Peers
          </p>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
            PQC Tunnel Monitor — Hybrid Encapsulation Keys &amp; Handshake Latencies
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl">
            Inspect active ML-KEM-768 and ML-KEM-1024 hybrid encapsulation key fingerprints, microsecond KeyGen/Encap/Decap timings, and real-time handshake latency distributions across WireGuard + Rosenpass and OpenVPN DCO peers.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5 shrink-0">
          <button
            type="button"
            onClick={() => setIsLiveStreaming((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg border transition-colors cursor-pointer ${
              isLiveStreaming
                ? 'bg-emerald-950/70 border-emerald-500/60 text-emerald-300'
                : 'bg-slate-900 border-slate-700 text-slate-200'
            }`}
          >
            {isLiveStreaming ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
            <span>{isLiveStreaming ? 'Live Stream Active' : 'Stream Paused'}</span>
          </button>

          <button
            type="button"
            onClick={handleExportTelemetryJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Telemetry JSON</span>
          </button>
        </div>
      </div>

      {/* WCAG AAA High-Contrast KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="scc-kpi-card rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-1">
          <div className="text-xs font-semibold text-slate-300">WireGuard Avg PQC Handshake</div>
          <div className="text-2xl font-extrabold font-mono text-cyan-300 tabular-nums">
            {metrics.wgAvg} ms
          </div>
          <div className="text-[11px] font-mono text-slate-400">Rosenpass Hybrid PQ PSK</div>
        </div>

        <div className="scc-kpi-card rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-1">
          <div className="text-xs font-semibold text-slate-300">OpenVPN Avg PQC Handshake</div>
          <div className="text-2xl font-extrabold font-mono text-purple-300 tabular-nums">
            {metrics.ovpnAvg} ms
          </div>
          <div className="text-[11px] font-mono text-slate-400">TLS 1.3 OpenSSL 3.5 DCO</div>
        </div>

        <div className="scc-kpi-card rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-1">
          <div className="text-xs font-semibold text-slate-300">Active Hybrid KEM Split</div>
          <div className="text-2xl font-extrabold font-mono text-emerald-300 tabular-nums">
            {metrics.mlKem1024} / {metrics.mlKem768}
          </div>
          <div className="text-[11px] font-mono text-slate-400">ML-KEM-1024 · ML-KEM-768</div>
        </div>

        <div className="scc-kpi-card rounded-xl border border-slate-800 bg-slate-900 p-4 space-y-1">
          <div className="text-xs font-semibold text-slate-300">Ephemeral KEM Rotations (24h)</div>
          <div className="text-2xl font-extrabold font-mono text-amber-300 tabular-nums">
            {metrics.totalRotations.toLocaleString()}
          </div>
          <div className="text-[11px] font-mono text-slate-400">Zero Classical Downgrades</div>
        </div>
      </div>

      {/* Real-Time D3 Latency Chart + Focused Hybrid Key Encapsulation Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Left 7 Cols: D3 Multi-Peer Handshake Latency Timeline */}
        <div
          ref={chartBoxRef}
          className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900 p-5 space-y-4"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Activity className="w-4 h-4 text-cyan-300" />
                <span>Real-Time Quantum-Safe Handshake Latency (WireGuard vs. OpenVPN)</span>
              </h2>
              <p className="text-xs text-slate-400 mt-0.5">
                Focused line highlighted: <span className="font-mono text-cyan-300">{selectedPeer.peerName}</span>
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-300">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-1 rounded bg-[#7ceeff]" />
                WG ML-KEM-1024
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-1 rounded bg-[#6ee7b7]" />
                WG ML-KEM-768
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-1 rounded bg-[#e2c6ff]" />
                OVPN ML-KEM-1024
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-1 rounded bg-[#fde68a]" />
                OVPN ML-KEM-768
              </span>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#080d18] p-3">
            <svg
              ref={latencySvgRef}
              className="w-full h-[210px] block"
              role="img"
              aria-label="Real-time D3 chart of ML-KEM-768 and ML-KEM-1024 handshake latencies across WireGuard and OpenVPN peers"
            />
          </div>
        </div>

        {/* Right 5 Cols: Active Hybrid Encapsulation Key Inspector */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900 p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-mono text-purple-300 font-semibold">
                <KeyRound className="w-4 h-4 text-cyan-300" />
                <span>Live Encapsulation Key Inspector</span>
              </div>
              <span className="text-xs font-mono text-emerald-300 font-bold">
                {selectedPeer.protocol} · {selectedPeer.kemAlgorithm}
              </span>
            </div>

            <div>
              <h3 className="text-base font-bold text-slate-100">{selectedPeer.peerName}</h3>
              <div className="text-xs font-mono text-slate-400">
                {selectedPeer.siteRegion} · {selectedPeer.endpointIp}
              </div>
            </div>

            {/* Fingerprint Readout */}
            <div className="rounded-lg border border-slate-700/80 bg-[#080d18] p-3 space-y-1.5">
              <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                <span>ACTIVE HYBRID KEM KEY FINGERPRINT</span>
                <button
                  type="button"
                  onClick={() => {
                    void navigator.clipboard.writeText(selectedPeer.encapsulationKeyFp);
                    setCopiedFp(true);
                    window.setTimeout(() => setCopiedFp(false), 1800);
                  }}
                  className="inline-flex items-center gap-1 text-cyan-300 hover:text-white cursor-pointer"
                >
                  {copiedFp ? <Check className="w-3 h-3 text-emerald-300" /> : <Copy className="w-3 h-3" />}
                  <span>{copiedFp ? 'Copied' : 'Copy'}</span>
                </button>
              </div>
              <div className="text-xs font-mono font-bold text-cyan-300 break-all">
                {selectedPeer.encapsulationKeyFp}
              </div>
              <div className="text-[11px] font-mono text-purple-300">
                {selectedPeer.pskSlotOrTlsGroup}
              </div>
            </div>

            {/* Encap / Decap Microsecond & Byte Breakdown */}
            <div className="grid grid-cols-2 gap-2.5 text-xs font-mono">
              <div className="p-2.5 rounded-lg bg-[#080d18] border border-slate-800">
                <div className="text-[10px] text-slate-400">HYBRID PAIRING</div>
                <div className="text-slate-100 font-bold mt-0.5">
                  {selectedPeer.classicalCurve} + {selectedPeer.kemAlgorithm}
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-[#080d18] border border-slate-800">
                <div className="text-[10px] text-slate-400">PK / CIPHERTEXT</div>
                <div className="text-emerald-300 font-bold tabular-nums mt-0.5">
                  {selectedPeer.publicKeyBytes} B / {selectedPeer.ciphertextBytes} B
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-[#080d18] border border-slate-800">
                <div className="text-[10px] text-slate-400">ML-KEM ENCAP / DECAP</div>
                <div className="text-cyan-300 font-bold tabular-nums mt-0.5">
                  {selectedPeer.kemEncapUs} µs / {selectedPeer.kemDecapUs} µs
                </div>
              </div>
              <div className="p-2.5 rounded-lg bg-[#080d18] border border-slate-800">
                <div className="text-[10px] text-slate-400">NEXT REKEY TTL</div>
                <div className="text-amber-300 font-bold tabular-nums mt-0.5">
                  {selectedPeer.rekeyTtlSec}s (#{selectedPeer.rotationsToday})
                </div>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 pt-2 border-t border-slate-800">
            <button
              type="button"
              disabled={selectedPeer.status === 'ROTATING'}
              onClick={() => handleRotateEncapKey(selectedPeer.id)}
              className="flex-1 inline-flex items-center justify-center gap-1.5 px-3 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 ${selectedPeer.status === 'ROTATING' ? 'animate-spin' : ''}`}
              />
              <span>Rotate Hybrid Key Now</span>
            </button>

            <button
              type="button"
              disabled={selectedPeer.status === 'ROTATING'}
              onClick={() =>
                handleRotateEncapKey(
                  selectedPeer.id,
                  selectedPeer.kemAlgorithm === 'ML-KEM-1024' ? 'ML-KEM-768' : 'ML-KEM-1024'
                )
              }
              className="px-3 py-2 text-xs font-semibold text-slate-100 border border-slate-700 hover:border-cyan-400 rounded-lg disabled:opacity-50 cursor-pointer"
            >
              Switch to {selectedPeer.kemAlgorithm === 'ML-KEM-1024' ? 'ML-KEM-768' : 'ML-KEM-1024'}
            </button>
          </div>
        </div>
      </div>

      {/* Filterable Peer Encapsulation Matrix Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Timer className="w-4 h-4 text-cyan-300" />
            <h2 className="text-sm font-bold text-slate-100">
              Active WireGuard &amp; OpenVPN PQC Peer Telemetry ({filteredPeers.length})
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <div className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-[#080d18] border border-slate-800">
              {(['ALL', 'WireGuard', 'OpenVPN'] as const).map((proto) => (
                <button
                  key={proto}
                  type="button"
                  onClick={() => setProtocolFilter(proto)}
                  className={`px-2.5 py-1 rounded-md cursor-pointer ${
                    protocolFilter === proto
                      ? 'bg-cyan-400 text-slate-950 font-bold'
                      : 'text-slate-300 hover:text-white'
                  }`}
                >
                  {proto}
                </button>
              ))}
            </div>

            <div className="inline-flex items-center gap-1 p-0.5 rounded-lg bg-[#080d18] border border-slate-800">
              {(['ALL', 'ML-KEM-1024', 'ML-KEM-768'] as const).map((kem) => (
                <button
                  key={kem}
                  type="button"
                  onClick={() => setKemFilter(kem)}
                  className={`px-2.5 py-1 rounded-md cursor-pointer ${
                    kemFilter === kem
                      ? 'bg-purple-400 text-slate-950 font-bold'
                      : 'text-slate-300 hover:text-white'
                  }`}
                >
                  {kem}
                </button>
              ))}
            </div>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-[#080d18] text-slate-300">
                <th className="py-3 px-4 font-semibold">Peer &amp; Region</th>
                <th className="py-3 px-4 font-semibold">Protocol</th>
                <th className="py-3 px-4 font-semibold">Hybrid KEM Key</th>
                <th className="py-3 px-4 font-semibold">Live Latency / p95</th>
                <th className="py-3 px-4 font-semibold">Encap / Decap</th>
                <th className="py-3 px-4 font-semibold">Rekey TTL</th>
                <th className="py-3 px-4 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredPeers.map((peer) => {
                const isSelected = peer.id === selectedPeer.id;
                return (
                  <tr
                    key={peer.id}
                    onClick={() => setSelectedPeerId(peer.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/40' : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-3.5 px-4">
                      <div className="font-bold text-slate-100">{peer.peerName}</div>
                      <div className="text-[11px] font-mono text-slate-400">{peer.siteRegion}</div>
                    </td>
                    <td className="py-3.5 px-4 font-mono">
                      <div
                        className={`font-bold ${
                          peer.protocol === 'WireGuard' ? 'text-cyan-300' : 'text-purple-300'
                        }`}
                      >
                        {peer.protocol}
                      </div>
                      <div className="text-[11px] text-slate-400">{peer.transportEngine}</div>
                    </td>
                    <td className="py-3.5 px-4 font-mono">
                      <div className="font-semibold text-emerald-300">
                        {peer.classicalCurve} + {peer.kemAlgorithm}
                      </div>
                      <div className="text-[11px] text-slate-400 truncate max-w-[230px]">
                        {peer.encapsulationKeyFp}
                      </div>
                    </td>
                    <td className="py-3.5 px-4 font-mono tabular-nums">
                      <div className="text-slate-100 font-bold">{peer.handshakeLatencyMs} ms</div>
                      <div className="text-[11px] text-slate-400">p95: {peer.p95LatencyMs} ms</div>
                    </td>
                    <td className="py-3.5 px-4 font-mono tabular-nums">
                      <div className="text-cyan-300">{peer.kemEncapUs} µs</div>
                      <div className="text-[11px] text-slate-400">Decap {peer.kemDecapUs} µs</div>
                    </td>
                    <td className="py-3.5 px-4 font-mono tabular-nums">
                      {peer.status === 'ROTATING' ? (
                        <span className="text-amber-300 font-bold">ROTATING...</span>
                      ) : (
                        <div>
                          <div className="text-emerald-300 inline-flex items-center gap-1">
                            <CheckCircle2 className="w-3 h-3" />
                            <span>{peer.rekeyTtlSec}s</span>
                          </div>
                          <div className="text-[11px] text-slate-400">{peer.lastRotatedUtc}</div>
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <button
                        type="button"
                        disabled={peer.status === 'ROTATING'}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleRotateEncapKey(peer.id);
                        }}
                        className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-slate-800 hover:bg-cyan-400 hover:text-slate-950 text-cyan-300 font-semibold text-[11px] transition-colors disabled:opacity-50 cursor-pointer"
                      >
                        <ShieldCheck className="w-3 h-3" />
                        <span>Rekey KEM</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
