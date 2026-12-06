import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Eye,
  Fingerprint,
  Lock,
  Network,
  Pause,
  Play,
  ShieldAlert,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { ZtnaLiveSession } from './ZtnaManagementConsole';

export type TrustAuthTier = 'PQC_HARDENED' | 'MFA_CLASSICAL' | 'STEP_UP_RISK' | 'QUARANTINED';

interface TrustPathConnection {
  session: ZtnaLiveSession;
  tier: TrustAuthTier;
  authMethodLabel: string;
  gatewayLabel: string;
  assetLabel: string;
  latencyMs: number;
}

interface ZtnaTrustPathVisualizerD3Props {
  sessions: ZtnaLiveSession[];
  onChallengeMfa?: (sessionId: string, userEmail: string) => void;
  onQuarantineDevice?: (sessionId: string, clientIp: string, userEmail: string) => void;
  onUpgradeToPqc?: (sessionId: string, userEmail: string) => void;
}

function classifyAuthTier(session: ZtnaLiveSession): {
  tier: TrustAuthTier;
  authMethodLabel: string;
  gatewayLabel: string;
} {
  if (session.sessionStatus === 'QUARANTINED' || session.tunnelEncryption === 'BLOCKED_BY_POLICY') {
    return {
      tier: 'QUARANTINED',
      authMethodLabel: 'Blocked · Policy Deny',
      gatewayLabel: 'OpenBSD PF Quarantine Gate',
    };
  }
  if (session.sessionStatus === 'STEP_UP_REQUIRED' || session.sessionStatus === 'POSTURE_DRIFT' || session.trustScore < 75) {
    return {
      tier: 'STEP_UP_RISK',
      authMethodLabel: 'Step-Up MFA Required (TLS 1.3)',
      gatewayLabel: 'FortiGate ZTNA Proxy',
    };
  }
  const enc = session.tunnelEncryption.toLowerCase();
  if (enc.includes('ml-kem') || enc.includes('pqc') || enc.includes('kyber')) {
    return {
      tier: 'PQC_HARDENED',
      authMethodLabel: 'PQC-Hardened (ML-KEM-768 + TPM 2.0)',
      gatewayLabel: session.enclave.includes('SCADA') ? 'Hirschmann PQC Diode' : 'OpenBSD WireGuard PQC',
    };
  }
  return {
    tier: 'MFA_CLASSICAL',
    authMethodLabel: 'FIDO2 MFA + Classical Tunnel',
    gatewayLabel: 'Linux eBPF / XDP Gateway',
  };
}

export const ZtnaTrustPathVisualizerD3: React.FC<ZtnaTrustPathVisualizerD3Props> = ({
  sessions,
  onChallengeMfa,
  onQuarantineDevice,
  onUpgradeToPqc,
}) => {
  const [tierFilter, setTierFilter] = useState<'ALL' | TrustAuthTier>('ALL');
  const [selectedSessionId, setSelectedSessionId] = useState<string | null>(null);
  const [isAnimating, setIsAnimating] = useState<boolean>(true);
  const [highContrast, setHighContrast] = useState<boolean>(false);

  const containerRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [svgWidth, setSvgWidth] = useState<number>(880);

  const connections = useMemo<TrustPathConnection[]>(() => {
    return sessions.map((session, idx) => {
      const classified = classifyAuthTier(session);
      return {
        session,
        tier: classified.tier,
        authMethodLabel: classified.authMethodLabel,
        gatewayLabel: classified.gatewayLabel,
        assetLabel: session.targetApp,
        latencyMs: Number((0.8 + (idx % 4) * 0.45).toFixed(2)),
      };
    });
  }, [sessions]);

  const filteredConnections = useMemo(() => {
    if (tierFilter === 'ALL') return connections;
    return connections.filter((c) => c.tier === tierFilter);
  }, [connections, tierFilter]);

  const selectedConnection = useMemo(() => {
    if (selectedSessionId) {
      const found = connections.find((c) => c.session.sessionId === selectedSessionId);
      if (found) return found;
    }
    return filteredConnections[0] ?? connections[0] ?? null;
  }, [connections, filteredConnections, selectedSessionId]);

  const counts = useMemo(() => {
    return {
      pqc: connections.filter((c) => c.tier === 'PQC_HARDENED').length,
      mfa: connections.filter((c) => c.tier === 'MFA_CLASSICAL').length,
      stepUp: connections.filter((c) => c.tier === 'STEP_UP_RISK').length,
      quarantined: connections.filter((c) => c.tier === 'QUARANTINED').length,
    };
  }, [connections]);

  // Responsive container observer
  useEffect(() => {
    const el = containerRef.current;
    if (!el) return;
    const obs = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 240) {
          setSvgWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    obs.observe(el);
    setSvgWidth(Math.max(360, Math.floor(el.getBoundingClientRect().width)));
    return () => obs.disconnect();
  }, []);

  // D3.js Real-Time 3-Column Trust Path Graph (Remote Users -> Auth/SDP Gateways -> Internal Assets)
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || svgWidth < 260) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const rows = Math.max(3, filteredConnections.length);
    const height = Math.max(296, rows * 62 + 54);

    const palette: Record<TrustAuthTier, { stroke: string; fill: string; badge: string }> = highContrast
      ? {
          PQC_HARDENED: { stroke: '#22c55e', fill: '#052e16', badge: 'PQC' },
          MFA_CLASSICAL: { stroke: '#38bdf8', fill: '#082f49', badge: 'MFA' },
          STEP_UP_RISK: { stroke: '#facc15', fill: '#422006', badge: 'STEP-UP' },
          QUARANTINED: { stroke: '#ff3b5c', fill: '#450a0a', badge: 'DENY' },
        }
      : {
          PQC_HARDENED: { stroke: '#10b981', fill: '#064e3b', badge: 'PQC' },
          MFA_CLASSICAL: { stroke: '#06b6d4', fill: '#083344', badge: 'MFA' },
          STEP_UP_RISK: { stroke: '#f59e0b', fill: '#451a03', badge: 'STEP-UP' },
          QUARANTINED: { stroke: '#ef4444', fill: '#450a0a', badge: 'DENY' },
        };

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${svgWidth} ${height}`);

    const colPad = 18;
    const nodeW = Math.min(210, Math.max(118, Math.floor((svgWidth - colPad * 2) * 0.25)));
    const gwW = Math.min(182, Math.max(112, Math.floor((svgWidth - colPad * 2) * 0.22)));
    const xUser = colPad;
    const xGw = Math.floor(svgWidth / 2 - gwW / 2);
    const xAsset = svgWidth - colPad - nodeW;

    // Column Header Labels
    const headers = [
      { x: xUser + nodeW / 2, label: 'REMOTE USERS & ENDPOINTS' },
      { x: xGw + gwW / 2, label: 'AUTH & SDP POLICY ENGINE' },
      { x: xAsset + nodeW / 2, label: 'INTERNAL ENCLAVES & ASSETS' },
    ];

    svg
      .append('g')
      .selectAll('text')
      .data(headers)
      .enter()
      .append('text')
      .attr('x', (d) => d.x)
      .attr('y', 18)
      .attr('text-anchor', 'middle')
      .attr('font-size', 10)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', '#94a3b8')
      .text((d) => d.label);

    if (filteredConnections.length === 0) {
      svg
        .append('text')
        .attr('x', svgWidth / 2)
        .attr('y', height / 2)
        .attr('text-anchor', 'middle')
        .attr('font-size', 12)
        .attr('fill', '#94a3b8')
        .text('No active trust paths match this authentication tier filter.');
      return;
    }

    // Deduplicate gateways and assets for clean converging topology
    const uniqueGateways = Array.from(new Set(filteredConnections.map((c) => c.gatewayLabel)));
    const uniqueAssets = Array.from(new Set(filteredConnections.map((c) => c.assetLabel)));

    const topY = 44;
    const usableH = height - topY - 20;

    const userYMap = new Map<string, number>();
    filteredConnections.forEach((c, i) => {
      const step = usableH / Math.max(1, filteredConnections.length);
      userYMap.set(c.session.sessionId, topY + step * i + step / 2);
    });

    const gwYMap = new Map<string, number>();
    uniqueGateways.forEach((gw, i) => {
      const step = usableH / Math.max(1, uniqueGateways.length);
      gwYMap.set(gw, topY + step * i + step / 2);
    });

    const assetYMap = new Map<string, number>();
    uniqueAssets.forEach((asset, i) => {
      const step = usableH / Math.max(1, uniqueAssets.length);
      assetYMap.set(asset, topY + step * i + step / 2);
    });

    const linkGroup = svg.append('g').attr('class', 'trust-links');
    const particleGroup = svg.append('g').attr('class', 'trust-particles');
    const nodesGroup = svg.append('g').attr('class', 'trust-nodes');

    const curvePath = (x1: number, y1: number, x2: number, y2: number): string => {
      const mx = (x1 + x2) / 2;
      return `M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`;
    };

    const particlePaths: { pathNode: SVGPathElement; color: string; speed: number; blocked: boolean }[] = [];

    filteredConnections.forEach((conn) => {
      const y1 = userYMap.get(conn.session.sessionId) ?? topY + 24;
      const y2 = gwYMap.get(conn.gatewayLabel) ?? topY + 24;
      const y3 = assetYMap.get(conn.assetLabel) ?? topY + 24;
      const style = palette[conn.tier];
      const isSelected = selectedConnection?.session.sessionId === conn.session.sessionId;
      const isBlocked = conn.tier === 'QUARANTINED';

      // Segment 1: User -> Gateway
      const d1 = curvePath(xUser + nodeW, y1, xGw, y2);
      const p1 = linkGroup
        .append('path')
        .attr('d', d1)
        .attr('fill', 'none')
        .attr('stroke', style.stroke)
        .attr('stroke-width', isSelected ? 3.2 : 2)
        .attr('stroke-opacity', isSelected ? 0.95 : 0.6)
        .attr('stroke-dasharray', isBlocked || conn.tier === 'STEP_UP_RISK' ? '6,4' : 'none')
        .style('cursor', 'pointer')
        .on('click', () => setSelectedSessionId(conn.session.sessionId));

      const p1Node = p1.node();
      if (p1Node) {
        particlePaths.push({
          pathNode: p1Node,
          color: style.stroke,
          speed: conn.tier === 'PQC_HARDENED' ? 0.00052 : 0.00038,
          blocked: isBlocked,
        });
      }

      // Segment 2: Gateway -> Internal Asset (if quarantined, draw severed stop barrier)
      const d2 = curvePath(xGw + gwW, y2, xAsset, y3);
      const p2 = linkGroup
        .append('path')
        .attr('d', d2)
        .attr('fill', 'none')
        .attr('stroke', style.stroke)
        .attr('stroke-width', isSelected ? 3.2 : 2)
        .attr('stroke-opacity', isBlocked ? 0.25 : isSelected ? 0.95 : 0.6)
        .attr('stroke-dasharray', isBlocked ? '3,5' : conn.tier === 'STEP_UP_RISK' ? '6,4' : 'none')
        .style('cursor', 'pointer')
        .on('click', () => setSelectedSessionId(conn.session.sessionId));

      if (isBlocked) {
        // Explicit quarantine stop badge on severed leg
        const midX = (xGw + gwW + xAsset) / 2;
        const midY = (y2 + y3) / 2;
        linkGroup
          .append('circle')
          .attr('cx', midX)
          .attr('cy', midY)
          .attr('r', 9)
          .attr('fill', '#450a0a')
          .attr('stroke', style.stroke)
          .attr('stroke-width', 1.6);
        linkGroup
          .append('text')
          .attr('x', midX)
          .attr('y', midY + 3.5)
          .attr('text-anchor', 'middle')
          .attr('font-size', 10)
          .attr('font-weight', 800)
          .attr('fill', style.stroke)
          .text('×');
      } else {
        const p2Node = p2.node();
        if (p2Node) {
          particlePaths.push({
            pathNode: p2Node,
            color: style.stroke,
            speed: conn.tier === 'PQC_HARDENED' ? 0.00052 : 0.00038,
            blocked: false,
          });
        }
      }
    });

    // Render User Nodes (Left Column)
    filteredConnections.forEach((conn) => {
      const y = userYMap.get(conn.session.sessionId) ?? topY + 24;
      const style = palette[conn.tier];
      const isSelected = selectedConnection?.session.sessionId === conn.session.sessionId;
      const cardH = 44;

      const g = nodesGroup
        .append('g')
        .attr('transform', `translate(${xUser},${y - cardH / 2})`)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedSessionId(conn.session.sessionId));

      g.append('rect')
        .attr('width', nodeW)
        .attr('height', cardH)
        .attr('rx', 8)
        .attr('fill', isSelected ? '#0f172a' : '#020617')
        .attr('stroke', style.stroke)
        .attr('stroke-width', isSelected ? 2 : 1.1);

      const shortName = conn.session.displayName.length > 22
        ? `${conn.session.displayName.slice(0, 21)}…`
        : conn.session.displayName;

      g.append('text')
        .attr('x', 10)
        .attr('y', 17)
        .attr('font-size', 10.5)
        .attr('font-weight', 700)
        .attr('fill', '#f1f5f9')
        .text(shortName);

      g.append('text')
        .attr('x', 10)
        .attr('y', 33)
        .attr('font-size', 9)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', style.stroke)
        .text(`${style.badge} · ${conn.session.clientIp} · T:${conn.session.trustScore}`);
    });

    // Render SDP Gateway Nodes (Center Column)
    uniqueGateways.forEach((gw) => {
      const y = gwYMap.get(gw) ?? topY + 24;
      const cardH = 40;
      const gwConns = filteredConnections.filter((c) => c.gatewayLabel === gw);
      const dominantTier = gwConns.some((c) => c.tier === 'QUARANTINED')
        ? 'QUARANTINED'
        : gwConns.some((c) => c.tier === 'STEP_UP_RISK')
        ? 'STEP_UP_RISK'
        : gwConns.some((c) => c.tier === 'PQC_HARDENED')
        ? 'PQC_HARDENED'
        : 'MFA_CLASSICAL';
      const style = palette[dominantTier];

      const g = nodesGroup.append('g').attr('transform', `translate(${xGw},${y - cardH / 2})`);
      g.append('rect')
        .attr('width', gwW)
        .attr('height', cardH)
        .attr('rx', 8)
        .attr('fill', '#0f172a')
        .attr('stroke', style.stroke)
        .attr('stroke-width', 1.3);

      const shortGw = gw.length > 22 ? `${gw.slice(0, 21)}…` : gw;
      g.append('text')
        .attr('x', gwW / 2)
        .attr('y', 17)
        .attr('text-anchor', 'middle')
        .attr('font-size', 9.5)
        .attr('font-weight', 700)
        .attr('fill', '#e2e8f0')
        .text(shortGw);

      g.append('text')
        .attr('x', gwW / 2)
        .attr('y', 31)
        .attr('text-anchor', 'middle')
        .attr('font-size', 8.5)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', style.stroke)
        .text(`${gwConns.length} active path${gwConns.length === 1 ? '' : 's'}`);
    });

    // Render Internal Asset Nodes (Right Column)
    uniqueAssets.forEach((asset) => {
      const y = assetYMap.get(asset) ?? topY + 24;
      const cardH = 44;
      const assetConns = filteredConnections.filter((c) => c.assetLabel === asset);
      const isBlockedTarget = assetConns.every((c) => c.tier === 'QUARANTINED');
      const enclave = assetConns[0]?.session.enclave ?? 'Internal Enclave';

      const g = nodesGroup
        .append('g')
        .attr('transform', `translate(${xAsset},${y - cardH / 2})`)
        .style('cursor', 'pointer')
        .on('click', () => {
          if (assetConns[0]) setSelectedSessionId(assetConns[0].session.sessionId);
        });

      g.append('rect')
        .attr('width', nodeW)
        .attr('height', cardH)
        .attr('rx', 8)
        .attr('fill', '#020617')
        .attr('stroke', isBlockedTarget ? '#ef4444' : '#334155')
        .attr('stroke-width', 1.2);

      const shortAsset = asset.length > 24 ? `${asset.slice(0, 23)}…` : asset;
      g.append('text')
        .attr('x', 10)
        .attr('y', 17)
        .attr('font-size', 10)
        .attr('font-weight', 700)
        .attr('fill', '#f1f5f9')
        .text(shortAsset);

      g.append('text')
        .attr('x', 10)
        .attr('y', 33)
        .attr('font-size', 9)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', isBlockedTarget ? '#f87171' : '#38bdf8')
        .text(isBlockedTarget ? 'Protected · Ingress Denied' : enclave);
    });

    // Real-time animated telemetry packets flowing along trust paths
    if (isAnimating && !prefersReducedMotion && particlePaths.length > 0) {
      const dots = particlePaths.map((p, idx) => {
        const circle = particleGroup
          .append('circle')
          .attr('r', 3.4)
          .attr('fill', p.color)
          .attr('stroke', '#020617')
          .attr('stroke-width', 1);
        return {
          ...p,
          totalLen: p.pathNode.getTotalLength(),
          phase: (idx * 0.23) % 1,
          circle,
        };
      });

      const timer = d3.timer((elapsed) => {
        dots.forEach((d) => {
          const progress = (d.phase + elapsed * d.speed) % 1;
          const clampedProgress = d.blocked ? Math.min(0.82, progress) : progress;
          const pt = d.pathNode.getPointAtLength(clampedProgress * d.totalLen);
          d.circle.attr('cx', pt.x).attr('cy', pt.y).attr('opacity', d.blocked && progress > 0.82 ? 0 : 0.95);
        });
      });

      return () => timer.stop();
    }
  }, [filteredConnections, selectedConnection, svgWidth, isAnimating, highContrast]);

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-5">
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-emerald-400 font-semibold">
            <Network className="w-4 h-4 shrink-0" />
            <span>Real-Time ZTNA Trust Path Visualizer</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">D3.js Remote User → SDP Gateway → Internal Asset</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Active Zero-Trust Connections Color-Coded by Authentication &amp; PQC Strength
          </h2>
          <p className="text-xs text-slate-400">
            Click any active user or connection path to inspect real-time device posture, upgrade classical MFA sessions to ML-KEM-768 PQC, or enforce immediate quarantine.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          <button
            type="button"
            onClick={() => setIsAnimating((prev) => !prev)}
            className="px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-200 transition-colors inline-flex items-center gap-1.5 cursor-pointer"
          >
            {isAnimating ? <Pause className="w-3.5 h-3.5 text-cyan-400" /> : <Play className="w-3.5 h-3.5 text-emerald-400" />}
            <span>{isAnimating ? 'Pause Flow' : 'Resume Flow'}</span>
          </button>

          <button
            type="button"
            onClick={() => setHighContrast((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg border transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
              highContrast
                ? 'bg-amber-950/60 border-amber-500 text-amber-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
          >
            <Eye className="w-3.5 h-3.5" />
            <span>High-Contrast</span>
          </button>
        </div>
      </div>

      {/* Authentication Strength Segmented Filter & Explicit Legend */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg text-xs font-mono">
          {(
            [
              { id: 'ALL', label: `All Paths (${connections.length})`, dot: 'bg-slate-300' },
              { id: 'PQC_HARDENED', label: `PQC-Hardened (${counts.pqc})`, dot: 'bg-emerald-400' },
              { id: 'MFA_CLASSICAL', label: `MFA Classical (${counts.mfa})`, dot: 'bg-cyan-400' },
              { id: 'STEP_UP_RISK', label: `Step-Up MFA (${counts.stepUp})`, dot: 'bg-amber-400' },
              { id: 'QUARANTINED', label: `Quarantined (${counts.quarantined})`, dot: 'bg-red-400' },
            ] as const
          ).map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setTierFilter(item.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap ${
                tierFilter === item.id
                  ? 'bg-slate-800 text-slate-100 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <span className={`w-2 h-2 rounded-xs ${item.dot}`} />
              <span>{item.label}</span>
            </button>
          ))}
        </div>

        <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center gap-3">
          <span>Solid = Attested</span>
          <span aria-hidden="true">·</span>
          <span>Dashed = Step-Up / Denied</span>
        </div>
      </div>

      {/* Responsive D3 SVG Trust Path Canvas */}
      <div ref={containerRef} className="bg-slate-950 border border-slate-800 rounded-xl p-3 overflow-hidden">
        <svg
          ref={svgRef}
          className="w-full select-none overflow-visible"
          role="img"
          aria-label="Real-time D3 Zero Trust network path graph mapping remote users through SDP gateways to internal assets, color-coded by PQC-hardened vs MFA authentication strength"
        />
      </div>

      {/* Selected Trust Path Forensics & Instant Action Bar */}
      {selectedConnection && (
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="space-y-1.5">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
              <span className="font-bold text-slate-100">{selectedConnection.session.displayName}</span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span
                className={`font-semibold ${
                  selectedConnection.tier === 'PQC_HARDENED'
                    ? 'text-emerald-400'
                    : selectedConnection.tier === 'MFA_CLASSICAL'
                    ? 'text-cyan-300'
                    : selectedConnection.tier === 'STEP_UP_RISK'
                    ? 'text-amber-300'
                    : 'text-red-400'
                }`}
              >
                {selectedConnection.authMethodLabel}
              </span>
              <span aria-hidden="true" className="text-slate-600">·</span>
              <span className="text-slate-400 tabular-nums">
                Trust {selectedConnection.session.trustScore}/100 · {selectedConnection.latencyMs} ms
              </span>
            </div>

            <div className="text-xs text-slate-300 font-mono flex flex-wrap items-center gap-x-2 gap-y-1">
              <span className="text-slate-400">{selectedConnection.session.geoCountry}</span>
              <span aria-hidden="true" className="text-slate-600">→</span>
              <span className="text-purple-300">{selectedConnection.gatewayLabel}</span>
              <span aria-hidden="true" className="text-slate-600">→</span>
              <span className="text-cyan-300">{selectedConnection.assetLabel}</span>
            </div>

            <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center gap-3">
              <span>
                TPM 2.0:{' '}
                <strong className={selectedConnection.session.postureState.tpmVerified ? 'text-emerald-400' : 'text-red-400'}>
                  {selectedConnection.session.postureState.tpmVerified ? 'VERIFIED' : 'FAILED'}
                </strong>
              </span>
              <span>
                Disk Enc:{' '}
                <strong className={selectedConnection.session.postureState.diskEncrypted ? 'text-emerald-400' : 'text-red-400'}>
                  {selectedConnection.session.postureState.diskEncrypted ? 'ENCRYPTED' : 'UNENCRYPTED'}
                </strong>
              </span>
              <span>
                EDR:{' '}
                <strong className={selectedConnection.session.postureState.edrActive ? 'text-emerald-400' : 'text-amber-400'}>
                  {selectedConnection.session.postureState.edrActive ? 'ACTIVE' : 'MISSING'}
                </strong>
              </span>
              <span>Cipher: {selectedConnection.session.tunnelEncryption}</span>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
            {selectedConnection.tier !== 'PQC_HARDENED' && selectedConnection.tier !== 'QUARANTINED' && onUpgradeToPqc && (
              <button
                type="button"
                onClick={() =>
                  onUpgradeToPqc(selectedConnection.session.sessionId, selectedConnection.session.userEmail)
                }
                className="px-3 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Sparkles className="w-3.5 h-3.5" />
                <span>Upgrade to ML-KEM-768 PQC</span>
              </button>
            )}

            {selectedConnection.tier !== 'QUARANTINED' && onChallengeMfa && (
              <button
                type="button"
                onClick={() =>
                  onChallengeMfa(selectedConnection.session.sessionId, selectedConnection.session.userEmail)
                }
                className="px-3 py-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-amber-700/80 text-amber-300 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <Fingerprint className="w-3.5 h-3.5" />
                <span>Step-Up MFA</span>
              </button>
            )}

            {selectedConnection.tier !== 'QUARANTINED' && onQuarantineDevice && (
              <button
                type="button"
                onClick={() =>
                  onQuarantineDevice(
                    selectedConnection.session.sessionId,
                    selectedConnection.session.clientIp,
                    selectedConnection.session.userEmail
                  )
                }
                className="px-3 py-1.5 rounded-lg bg-red-950/70 hover:bg-red-900/70 border border-red-800 text-red-300 font-semibold transition-colors inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
              >
                <ShieldAlert className="w-3.5 h-3.5" />
                <span>Quarantine Path</span>
              </button>
            )}

            {selectedConnection.tier === 'QUARANTINED' && (
              <span className="inline-flex items-center gap-1.5 text-red-400 font-semibold px-2.5 py-1">
                <Lock className="w-3.5 h-3.5" />
                <span>Path Severed by Zero-Trust Policy</span>
              </span>
            )}
          </div>
        </div>
      )}
    </section>
  );
};
