import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  KeyRound,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';
import { Pkcs11ThalesHsmConsole } from './Pkcs11ThalesHsmConsole';

export interface LunaHsmClusterNode {
  id: string;
  hostname: string;
  site: string;
  countryCode: string;
  role: 'Primary Vault' | 'HA Standby' | 'Regional Signing' | 'DR Quorum';
  firmware: string;
  haSyncState: 'SYNCED' | 'NTLS_DRIFT' | 'DEGRADED';
  haReplicationLagMs: number;
  mlKem1024WrapMs: number;
  mlKemOpsPerSec: number;
  pedQuorum: string;
  thermalC: number;
  batteryState: 'NOMINAL' | 'REPLACE_SOON';
  tamperTimeline: {
    slot: string;
    severity: 0 | 1 | 2 | 3; // 0=Nominal, 1=Auth Retry, 2=PED Pre-Trip, 3=Critical Lockout Risk
    eventSummary: string;
  }[];
}

const INITIAL_EU_LUNA_CLUSTER: LunaHsmClusterNode[] = [
  {
    id: 'luna-par-01',
    hostname: 'oss-hsm-eu-vault01',
    site: 'Paris La Défense',
    countryCode: 'FR',
    role: 'Primary Vault',
    firmware: 'FW 7.8.4 · SDK 10.7.1',
    haSyncState: 'NTLS_DRIFT',
    haReplicationLagMs: 418,
    mlKem1024WrapMs: 3.42,
    mlKemOpsPerSec: 1840,
    pedQuorum: 'M-of-N (3 of 5 Shamir M-of-N Quorum Keys)',
    thermalC: 44,
    batteryState: 'NOMINAL',
    tamperTimeline: [
      { slot: '-21h', severity: 0, eventSummary: 'All tamper switches closed · FIPS 140-3 L3 nominal' },
      { slot: '-18h', severity: 0, eventSummary: 'Routine ML-KEM-1024 KEK rotation attested' },
      { slot: '-15h', severity: 1, eventSummary: '1x invalid PKCS#11 C_Login from staging client' },
      { slot: '-12h', severity: 0, eventSummary: 'HA group EU-PQC-HA01 sync verified (1.4ms lag)' },
      { slot: '-9h', severity: 1, eventSummary: 'NTLS client certificate pinning warning logged' },
      { slot: '-6h', severity: 2, eventSummary: 'Chassis lid micro-switch vibration pre-trip cleared' },
      { slot: '-3h', severity: 2, eventSummary: 'HSM clock drift 418ms slowing ML-KEM wrap ops' },
      { slot: 'Now', severity: 3, eventSummary: 'PED pre-trip & 7/10 Crypto Officer auth lockout alert' },
    ],
  },
  {
    id: 'luna-fra-02',
    hostname: 'oss-hsm-ha-standby02',
    site: 'Frankfurt DE-CIX',
    countryCode: 'DE',
    role: 'HA Standby',
    firmware: 'FW 7.8.5 · PQC 10.7.2',
    haSyncState: 'SYNCED',
    haReplicationLagMs: 6.4,
    mlKem1024WrapMs: 1.18,
    mlKemOpsPerSec: 4620,
    pedQuorum: 'M-of-N (3 of 5 Synced)',
    thermalC: 39,
    batteryState: 'NOMINAL',
    tamperTimeline: [
      { slot: '-21h', severity: 0, eventSummary: 'Nominal HA standby heartbeat' },
      { slot: '-18h', severity: 0, eventSummary: 'ML-KEM-1024 key wrap benchmark 1.14ms' },
      { slot: '-15h', severity: 0, eventSummary: 'NTLS mutual TLS session renewed cleanly' },
      { slot: '-12h', severity: 0, eventSummary: 'Partition replication checkpoint verified' },
      { slot: '-9h', severity: 0, eventSummary: 'Firmware 7.8.5 PQC pack active & verified' },
      { slot: '-6h', severity: 0, eventSummary: 'All physical tamper loops nominal' },
      { slot: '-3h', severity: 1, eventSummary: 'HA failover readiness probe triggered by Paris drift' },
      { slot: 'Now', severity: 0, eventSummary: 'Healthy HA standby ready for instant promotion' },
    ],
  },
  {
    id: 'luna-ams-03',
    hostname: 'oss-hsm-ams-edge03',
    site: 'Amsterdam Equinix AM5',
    countryCode: 'NL',
    role: 'Regional Signing',
    firmware: 'FW 7.8.5 · PQC 10.7.2',
    haSyncState: 'SYNCED',
    haReplicationLagMs: 9.2,
    mlKem1024WrapMs: 1.29,
    mlKemOpsPerSec: 4280,
    pedQuorum: 'M-of-N (3 of 5 Synced)',
    thermalC: 40,
    batteryState: 'NOMINAL',
    tamperTimeline: [
      { slot: '-21h', severity: 0, eventSummary: 'Nominal signing throughput' },
      { slot: '-18h', severity: 0, eventSummary: 'Zero PED alerts · Dual PSU balanced' },
      { slot: '-15h', severity: 0, eventSummary: 'RPKI & ZTNA root key signing verified' },
      { slot: '-12h', severity: 1, eventSummary: 'Transient NTLS reconnect from edge proxy' },
      { slot: '-9h', severity: 0, eventSummary: 'HA replication caught up in 8ms' },
      { slot: '-6h', severity: 0, eventSummary: 'Thermal sensor 40°C nominal' },
      { slot: '-3h', severity: 0, eventSummary: 'ML-KEM-1024 wrapping SLA green (1.29ms)' },
      { slot: 'Now', severity: 0, eventSummary: 'Synced in EU-PQC-HA01 cluster' },
    ],
  },
  {
    id: 'luna-lux-04',
    hostname: 'oss-hsm-lux-dr04',
    site: 'Luxembourg Betzdorf',
    countryCode: 'LU',
    role: 'DR Quorum',
    firmware: 'FW 7.8.5 · PQC 10.7.2',
    haSyncState: 'SYNCED',
    haReplicationLagMs: 14.8,
    mlKem1024WrapMs: 1.44,
    mlKemOpsPerSec: 3910,
    pedQuorum: 'M-of-N (3 of 5 Air-Gapped Backup)',
    thermalC: 37,
    batteryState: 'NOMINAL',
    tamperTimeline: [
      { slot: '-21h', severity: 0, eventSummary: 'DR quorum partition sealed' },
      { slot: '-18h', severity: 0, eventSummary: 'Offsite key backup verified via PED' },
      { slot: '-15h', severity: 0, eventSummary: 'Nominal zero-tamper attestation' },
      { slot: '-12h', severity: 0, eventSummary: 'HA quorum sync verified' },
      { slot: '-9h', severity: 0, eventSummary: 'Battery voltage 3.04V nominal' },
      { slot: '-6h', severity: 0, eventSummary: 'ML-KEM-1024 wrap latency 1.41ms' },
      { slot: '-3h', severity: 0, eventSummary: 'Cross-border dark fiber link healthy' },
      { slot: 'Now', severity: 0, eventSummary: 'DR quorum synchronized (14.8ms RTT)' },
    ],
  },
];

const LATENCY_SLA_MS = 2.5;

interface ThalesLunaHsmMatrixD3Props {
  telemetryEvents?: TelemetryEvent[];
}

export const ThalesLunaHsmMatrixD3: React.FC<ThalesLunaHsmMatrixD3Props> = ({
  telemetryEvents = [],
}) => {
  const [nodes, setNodes] = useState<LunaHsmClusterNode[]>(INITIAL_EU_LUNA_CLUSTER);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('luna-par-01');
  const [selectedSlotIdx, setSelectedSlotIdx] = useState<number>(7);
  const [svgWidth, setSvgWidth] = useState<number>(780);
  const [statusNotice, setStatusNotice] = useState<string | null>(null);

  const containerRef = useRef<HTMLDivElement | null>(null);
  const svgRef = useRef<SVGSVGElement | null>(null);

  const liveHsmEventsCount = useMemo(
    () => telemetryEvents.filter((e) => e.platform === 'OpenHSM').length,
    [telemetryEvents]
  );

  const selectedNode = useMemo(
    () => nodes.find((n) => n.id === selectedNodeId) || nodes[0],
    [nodes, selectedNodeId]
  );

  const selectedCell = selectedNode.tamperTimeline[selectedSlotIdx] || selectedNode.tamperTimeline[7];

  const clusterMetrics = useMemo(() => {
    const syncedCount = nodes.filter((n) => n.haSyncState === 'SYNCED').length;
    const avgLatency =
      nodes.reduce((sum, n) => sum + n.mlKem1024WrapMs, 0) / Math.max(1, nodes.length);
    const activeTamperAlerts = nodes.reduce(
      (sum, n) => sum + n.tamperTimeline.filter((t) => t.severity >= 2).length,
      0
    );
    const slaBreaches = nodes.filter((n) => n.mlKem1024WrapMs > LATENCY_SLA_MS).length;
    return { syncedCount, avgLatency, activeTamperAlerts, slaBreaches };
  }, [nodes]);

  const handleResyncHaQuorum = () => {
    setNodes((prev) =>
      prev.map((n) => {
        if (n.haSyncState === 'SYNCED' && n.mlKem1024WrapMs <= LATENCY_SLA_MS) return n;
        const updatedTimeline = [...n.tamperTimeline];
        updatedTimeline[updatedTimeline.length - 1] = {
          slot: 'Now',
          severity: 0,
          eventSummary:
            'NTLS cert re-pinned, NTP stratum-1 clock synced, and HA quorum restored (0 tamper faults)',
        };
        return {
          ...n,
          haSyncState: 'SYNCED',
          haReplicationLagMs: 4.8,
          mlKem1024WrapMs: 1.22,
          mlKemOpsPerSec: 4480,
          tamperTimeline: updatedTimeline,
        };
      })
    );
    setSelectedSlotIdx(7);
    setStatusNotice(
      'European Open-Source HSM (Nitrokey NetHSM / CrypTech) HA Group [EU-PQC-HA01] re-synchronized. NTLS certs verified and ML-KEM-1024 latency restored below 2.50ms SLA.'
    );
    setTimeout(() => setStatusNotice(null), 5000);
  };

  const handleSimulatePedTamper = () => {
    setNodes((prev) =>
      prev.map((n) => {
        if (n.id !== 'luna-ams-03') return n;
        const updatedTimeline = [...n.tamperTimeline];
        updatedTimeline[updatedTimeline.length - 1] = {
          slot: 'Now',
          severity: 3,
          eventSummary:
            'Simulated PED tamper sensor trip & PKCS#11 Crypto Officer retry lockout (8/10) on Amsterdam AM5',
        };
        return {
          ...n,
          haSyncState: 'DEGRADED',
          haReplicationLagMs: 285,
          mlKem1024WrapMs: 3.15,
          mlKemOpsPerSec: 2040,
          tamperTimeline: updatedTimeline,
        };
      })
    );
    setSelectedNodeId('luna-ams-03');
    setSelectedSlotIdx(7);
    setStatusNotice(
      'PED tamper alert injected on oss-hsm-ams-edge03 (Amsterdam AM5). HA failover standby monitoring elevated.'
    );
    setTimeout(() => setStatusNotice(null), 5000);
  };

  useEffect(() => {
    if (!containerRef.current) return;
    const el = containerRef.current;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 0) {
          setSvgWidth(Math.max(660, Math.floor(entry.contentRect.width)));
        }
      }
    });
    observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // Render D3.js Combined Matrix: HA Sync State + PED Tamper History Heatmap + ML-KEM-1024 Latency Bars
  useEffect(() => {
    if (!svgRef.current) return;
    const svg = d3.select(svgRef.current);
    svg.selectAll('*').remove();

    const width = svgWidth;
    const rowH = 56;
    const padTop = 38;
    const height = padTop + nodes.length * rowH + 22;
    svg.attr('viewBox', `0 0 ${width} ${height}`);

    const colNodeW = Math.round(width * 0.24);
    const colHaW = Math.round(width * 0.16);
    const colTamperW = Math.round(width * 0.34);
    const colLatencyX = colNodeW + colHaW + colTamperW + 14;
    const colLatencyW = Math.max(120, width - colLatencyX - 16);

    // Column Headers
    const headers = [
      { x: 12, text: 'EU HSM NODE / SITE', anchor: 'start' },
      { x: colNodeW + 8, text: 'HA SYNC STATE', anchor: 'start' },
      { x: colNodeW + colHaW + 8, text: 'PED TAMPER ALARM HISTORY (24H)', anchor: 'start' },
      { x: colLatencyX, text: 'ML-KEM-1024 WRAP LATENCY (SLA 2.5ms)', anchor: 'start' },
    ];

    svg
      .append('g')
      .selectAll('text')
      .data(headers)
      .join('text')
      .attr('x', (d) => d.x)
      .attr('y', 18)
      .attr('text-anchor', (d) => d.anchor)
      .attr('fill', '#94a3b8')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text((d) => d.text);

    // Time slot labels under PED header
    const slots = nodes[0]?.tamperTimeline.map((t) => t.slot) || [];
    const cellGap = 4;
    const cellW = Math.max(18, Math.floor((colTamperW - 12 - cellGap * (slots.length - 1)) / slots.length));

    svg
      .append('g')
      .selectAll('text')
      .data(slots)
      .join('text')
      .attr('x', (_d, i) => colNodeW + colHaW + 8 + i * (cellW + cellGap) + cellW / 2)
      .attr('y', 32)
      .attr('text-anchor', 'middle')
      .attr('fill', '#64748b')
      .attr('font-size', 9)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => d);

    // Latency scale (0 to 4.0ms)
    const latencyScale = d3.scaleLinear().domain([0, 4.0]).range([0, colLatencyW - 44]);
    const slaX = colLatencyX + latencyScale(LATENCY_SLA_MS);

    // Vertical SLA threshold reference line across all rows
    svg
      .append('line')
      .attr('x1', slaX)
      .attr('x2', slaX)
      .attr('y1', padTop - 4)
      .attr('y2', height - 12)
      .attr('stroke', '#f59e0b')
      .attr('stroke-dasharray', '3 3')
      .attr('stroke-width', 1.2)
      .attr('stroke-opacity', 0.8);

    const sevFill = (sev: number) => {
      if (sev === 3) return '#e11d48';
      if (sev === 2) return '#f59e0b';
      if (sev === 1) return '#0284c7';
      return '#064e3b';
    };

    const sevStroke = (sev: number) => {
      if (sev === 3) return '#fb7185';
      if (sev === 2) return '#fcd34d';
      if (sev === 1) return '#38bdf8';
      return '#059669';
    };

    // Draw each European HSM row
    const rows = svg
      .append('g')
      .selectAll('g')
      .data(nodes)
      .join('g')
      .attr('transform', (_d, i) => `translate(0, ${padTop + i * rowH})`);

    // Row selection background
    rows
      .append('rect')
      .attr('x', 4)
      .attr('y', 2)
      .attr('width', width - 8)
      .attr('height', rowH - 6)
      .attr('rx', 8)
      .attr('fill', (d) => (d.id === selectedNode.id ? '#0f172a' : '#020617'))
      .attr('stroke', (d) => (d.id === selectedNode.id ? '#22d3ee' : '#1e293b'))
      .attr('stroke-width', (d) => (d.id === selectedNode.id ? 1.5 : 1))
      .style('cursor', 'pointer')
      .on('click', (_e, d) => setSelectedNodeId(d.id));

    // Col 1: Node hostname + Site
    rows
      .append('text')
      .attr('x', 14)
      .attr('y', 22)
      .attr('fill', '#f1f5f9')
      .attr('font-size', 11)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text((d) => d.hostname)
      .style('cursor', 'pointer')
      .on('click', (_e, d) => setSelectedNodeId(d.id));

    rows
      .append('text')
      .attr('x', 14)
      .attr('y', 38)
      .attr('fill', '#94a3b8')
      .attr('font-size', 10)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => `${d.countryCode} · ${d.site}`);

    // Col 2: HA Sync State + Replication Lag
    rows
      .append('text')
      .attr('x', colNodeW + 8)
      .attr('y', 22)
      .attr('fill', (d) =>
        d.haSyncState === 'SYNCED'
          ? '#34d399'
          : d.haSyncState === 'NTLS_DRIFT'
          ? '#fbbf24'
          : '#fb7185'
      )
      .attr('font-size', 10.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text((d) =>
        d.haSyncState === 'SYNCED'
          ? '● HA SYNCED'
          : d.haSyncState === 'NTLS_DRIFT'
          ? '▲ NTLS DRIFT'
          : '▲ DEGRADED'
      );

    rows
      .append('text')
      .attr('x', colNodeW + 8)
      .attr('y', 38)
      .attr('fill', '#94a3b8')
      .attr('font-size', 9.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) => `Lag: ${d.haReplicationLagMs}ms`);

    // Col 3: PED Tamper Alarm History Heatmap Cells
    rows.each(function (nodeData) {
      const rowSel = d3.select(this);
      rowSel
        .selectAll('rect.tamper-cell')
        .data(nodeData.tamperTimeline)
        .join('rect')
        .attr('class', 'tamper-cell')
        .attr('x', (_t, i) => colNodeW + colHaW + 8 + i * (cellW + cellGap))
        .attr('y', 11)
        .attr('width', cellW)
        .attr('height', 28)
        .attr('rx', 4)
        .attr('fill', (t) => sevFill(t.severity))
        .attr('stroke', (t, i) =>
          nodeData.id === selectedNode.id && i === selectedSlotIdx ? '#ffffff' : sevStroke(t.severity)
        )
        .attr('stroke-width', (_t, i) =>
          nodeData.id === selectedNode.id && i === selectedSlotIdx ? 2 : 1
        )
        .style('cursor', 'pointer')
        .on('click', (event, _t) => {
          event.stopPropagation();
          const idx = nodeData.tamperTimeline.indexOf(_t);
          setSelectedNodeId(nodeData.id);
          if (idx >= 0) setSelectedSlotIdx(idx);
        });
    });

    // Col 4: ML-KEM-1024 Wrapping Latency Bar + Readout
    rows
      .append('rect')
      .attr('x', colLatencyX)
      .attr('y', 16)
      .attr('width', colLatencyW - 44)
      .attr('height', 16)
      .attr('rx', 3)
      .attr('fill', '#0f172a')
      .attr('stroke', '#1e293b');

    rows
      .append('rect')
      .attr('x', colLatencyX)
      .attr('y', 16)
      .attr('width', (d) => Math.max(6, latencyScale(Math.min(4.0, d.mlKem1024WrapMs))))
      .attr('height', 16)
      .attr('rx', 3)
      .attr('fill', (d) =>
        d.mlKem1024WrapMs > LATENCY_SLA_MS ? '#f43f5e' : '#10b981'
      );

    rows
      .append('text')
      .attr('x', colLatencyX + colLatencyW - 38)
      .attr('y', 28)
      .attr('fill', (d) =>
        d.mlKem1024WrapMs > LATENCY_SLA_MS ? '#fda4af' : '#6ee7b7'
      )
      .attr('font-size', 10.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text((d) => `${d.mlKem1024WrapMs.toFixed(2)}ms`);
  }, [nodes, selectedNode.id, selectedSlotIdx, svgWidth]);

  return (
    <section
      aria-label="Open-Source HSM (Nitrokey NetHSM / CrypTech) Health and Integrity Matrix"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-purple-300 font-semibold">EU-PQC-HA01 Cluster</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              HA Synced {clusterMetrics.syncedCount}/{nodes.length}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">
              Avg ML-KEM-1024 Wrap {clusterMetrics.avgLatency.toFixed(2)}ms
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">
              {liveHsmEventsCount} Live HSM Stream Events
            </span>
          </div>
          <h2 className="text-lg font-bold text-slate-100 flex items-center gap-2">
            <KeyRound className="w-5 h-5 text-purple-400 shrink-0" />
            <span>Open-Source HSM (Nitrokey NetHSM / CrypTech) Health &amp; Integrity Matrix (D3.js)</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Real-time D3.js telemetry matrix across the European FIPS 140-3 Level 3 Open-Source HSM (Nitrokey NetHSM / CrypTech) cluster tracking HA synchronization state, 24-hour PED tamper alarm history, and ML-KEM-1024 envelope wrapping latency.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleSimulatePedTamper}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-rose-950/70 hover:bg-rose-900/70 border border-rose-800 text-rose-200 text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3.5 h-3.5" />
            <span>Simulate PED Tamper</span>
          </button>
          <button
            type="button"
            onClick={handleResyncHaQuorum}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-emerald-950/70 hover:bg-emerald-900/70 border border-emerald-700 text-emerald-200 text-xs font-mono font-semibold transition-colors cursor-pointer whitespace-nowrap"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            <span>Re-Sync HA Quorum &amp; NTLS</span>
          </button>
        </div>
      </div>

      {statusNotice && (
        <div className="rounded-lg bg-cyan-950/40 border border-cyan-800 px-4 py-2.5 text-xs font-mono text-cyan-200 flex items-center gap-2">
          <Activity className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{statusNotice}</span>
        </div>
      )}

      {/* Main Layout: D3 Matrix (8 cols) + Selected Node & PED Alarm Drill-Down (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        <div className="xl:col-span-8 bg-slate-950/70 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <div className="flex flex-wrap items-center gap-3">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-emerald-800 border border-emerald-500 inline-block" />
                <span>Nominal</span>
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-sky-700 border border-sky-400 inline-block" />
                <span>Auth / NTLS Warn</span>
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-amber-600 border border-amber-300 inline-block" />
                <span>PED Pre-Trip</span>
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-sm bg-rose-600 border border-rose-400 inline-block" />
                <span>Lockout / Critical</span>
              </span>
            </div>
            <span className="text-slate-500">Click any HSM node or 24h PED cell to inspect</span>
          </div>

          <div ref={containerRef} className="w-full overflow-x-auto">
            <svg
              ref={svgRef}
              className="w-full block min-w-[660px]"
              height={38 + nodes.length * 56 + 22}
              role="img"
              aria-label="D3 Open-Source HSM (Nitrokey NetHSM / CrypTech) European cluster health, PED tamper history, and ML-KEM-1024 latency matrix"
            />
          </div>
        </div>

        {/* Selected Node & PED Cell Drill-Down */}
        <div className="xl:col-span-4 bg-slate-950/70 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4 font-mono text-xs">
          <div className="space-y-3">
            <div className="flex items-start justify-between gap-2">
              <div>
                <span className="text-[10px] uppercase text-slate-500 block">
                  Selected European HSM Node
                </span>
                <div className="text-sm font-bold text-slate-100 mt-0.5">
                  {selectedNode.hostname}
                </div>
                <div className="text-[11px] text-slate-400">
                  {selectedNode.site} ({selectedNode.countryCode}) · {selectedNode.role}
                </div>
              </div>
              <span
                className={`inline-flex items-center gap-1 text-[10px] font-bold uppercase shrink-0 ${
                  selectedNode.haSyncState === 'SYNCED'
                    ? 'text-emerald-400'
                    : selectedNode.haSyncState === 'NTLS_DRIFT'
                    ? 'text-amber-300'
                    : 'text-rose-400'
                }`}
              >
                {selectedNode.haSyncState === 'SYNCED' ? (
                  <ShieldCheck className="w-3.5 h-3.5" />
                ) : (
                  <ShieldAlert className="w-3.5 h-3.5" />
                )}
                <span>{selectedNode.haSyncState}</span>
              </span>
            </div>

            {/* Key Telemetry Metrics */}
            <div className="grid grid-cols-2 gap-2">
              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">ML-KEM-1024 Wrap</span>
                <div
                  className={`text-sm font-bold tabular-nums mt-0.5 ${
                    selectedNode.mlKem1024WrapMs > LATENCY_SLA_MS
                      ? 'text-rose-400'
                      : 'text-emerald-400'
                  }`}
                >
                  {selectedNode.mlKem1024WrapMs.toFixed(2)} ms
                </div>
                <span className="text-[10px] text-slate-400 tabular-nums">
                  {selectedNode.mlKemOpsPerSec.toLocaleString()} ops/s
                </span>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">HA Sync Lag</span>
                <div
                  className={`text-sm font-bold tabular-nums mt-0.5 ${
                    selectedNode.haReplicationLagMs > 50 ? 'text-amber-300' : 'text-cyan-300'
                  }`}
                >
                  {selectedNode.haReplicationLagMs} ms
                </div>
                <span className="text-[10px] text-slate-400">
                  Thermal {selectedNode.thermalC}°C · {selectedNode.batteryState}
                </span>
              </div>
            </div>

            <div className="space-y-1 text-[11px] pt-2 border-t border-slate-800">
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">Firmware:</span>
                <span className="text-slate-200">{selectedNode.firmware}</span>
              </div>
              <div className="flex justify-between gap-2">
                <span className="text-slate-500">PED Auth Policy:</span>
                <span className="text-slate-200 text-right">{selectedNode.pedQuorum}</span>
              </div>
            </div>

            {/* Selected PED Tamper Cell Detail */}
            <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-semibold text-slate-200">
                  PED Tamper Window ({selectedCell.slot})
                </span>
                <span
                  className={`font-bold uppercase text-[10px] inline-flex items-center gap-1 ${
                    selectedCell.severity === 3
                      ? 'text-rose-400'
                      : selectedCell.severity === 2
                      ? 'text-amber-300'
                      : selectedCell.severity === 1
                      ? 'text-sky-300'
                      : 'text-emerald-400'
                  }`}
                >
                  {selectedCell.severity >= 2 ? (
                    <AlertTriangle className="w-3 h-3" />
                  ) : (
                    <CheckCircle2 className="w-3 h-3" />
                  )}
                  <span>
                    {selectedCell.severity === 3
                      ? 'Critical'
                      : selectedCell.severity === 2
                      ? 'Pre-Trip'
                      : selectedCell.severity === 1
                      ? 'Warning'
                      : 'Nominal'}
                  </span>
                </span>
              </div>
              <p className="text-[11px] font-sans text-slate-300 leading-relaxed">
                {selectedCell.eventSummary}
              </p>
            </div>
          </div>

          <div className="pt-2 border-t border-slate-800 text-[11px] text-slate-400 tabular-nums">
            Cluster SLA Threshold: <strong className="text-amber-300">{LATENCY_SLA_MS.toFixed(2)} ms</strong> · Active SLA Breaches:{' '}
            <strong className={clusterMetrics.slaBreaches > 0 ? 'text-rose-400' : 'text-emerald-400'}>
              {clusterMetrics.slaBreaches}
            </strong>
          </div>
        </div>
      </div>

      {/* Open-Source HSM (NetHSM / CrypTech) Status Cards & Cryptographic Key Rotation Audit Logs */}
      <div className="pt-4 border-t border-slate-800/80">
        <Pkcs11ThalesHsmConsole compact />
      </div>
    </section>
  );
};
