import React, { useEffect, useRef, useState } from 'react';
import { Pause, Play, ShieldAlert, ShieldCheck, Radio } from 'lucide-react';

type TrafficScenario = 'nominal' | 'ddos_ebpf' | 'soar_contain';

interface TopologyNode {
  id: string;
  label: string;
  sublabel: string;
  role: 'core' | 'perimeter' | 'optical' | 'cloud' | 'ot';
  xRatio: number;
  yRatio: number;
  telemetry: string;
}

interface PacketPulse {
  fromIdx: number;
  toIdx: number;
  progress: number;
  speed: number;
  kind: 'pqc' | 'qkd' | 'threat' | 'soar';
  interceptAt?: number;
  intercepted?: boolean;
}

interface ShockwaveRing {
  x: number;
  y: number;
  radius: number;
  maxRadius: number;
  alpha: number;
  color: string;
}

const TOPOLOGY_NODES: TopologyNode[] = [
  {
    id: 'core',
    label: 'AegisCore SOAR',
    sublabel: 'PDP · Orchestrator',
    role: 'core',
    xRatio: 0.5,
    yRatio: 0.49,
    telemetry: 'Policy convergence 0.84s · 10+ Multi-OS engines synchronized',
  },
  {
    id: 'bsd_fw',
    label: 'OpenBSD PF',
    sublabel: 'Edge Perimeter',
    role: 'perimeter',
    xRatio: 0.21,
    yRatio: 0.24,
    telemetry: 'Stateful PF tables · CARP failover active · 0 dropped sessions',
  },
  {
    id: 'ebpf_fw',
    label: 'Linux eBPF/XDP',
    sublabel: '84 ns Drop Ring',
    role: 'perimeter',
    xRatio: 0.79,
    yRatio: 0.24,
    telemetry: 'SmartNIC XDP filter · 0.27 W/Gbps · 1M-LRU CISA KEV drop map',
  },
  {
    id: 'qkd_trunk',
    label: 'QKD Optical',
    sublabel: 'ETSI GS QKD 014',
    role: 'optical',
    xRatio: 0.16,
    yRatio: 0.62,
    telemetry: 'ID Quantique / Toshiba heartbeat 12ms · ML-KEM-768 hybrid active',
  },
  {
    id: 'subsea',
    label: 'Subsea & Dark Fiber',
    sublabel: 'EllaLink · EVPN',
    role: 'optical',
    xRatio: 0.84,
    yRatio: 0.62,
    telemetry: 'Equinix EU 11.4ms · VXLAN/GENEVE DWDM isolated · SecNumCloud 3.2',
  },
  {
    id: 'cloud',
    label: 'Sovereign Cloud',
    sublabel: 'Outscale · OpenStack',
    role: 'cloud',
    xRatio: 0.34,
    yRatio: 0.83,
    telemetry: '48h SLA forecast 99.98% · VMware VCF / NSX-T micro-segmented',
  },
  {
    id: 'ot_ics',
    label: 'OT/ICS Diode',
    sublabel: 'Purdue L0–L2',
    role: 'ot',
    xRatio: 0.66,
    yRatio: 0.83,
    telemetry: 'Unidirectional optical diode · 0 inbound control vectors',
  },
];

const TOPOLOGY_LINKS: [number, number, 'pqc' | 'qkd' | 'soar'][] = [
  [0, 1, 'soar'],
  [0, 2, 'soar'],
  [0, 3, 'qkd'],
  [0, 4, 'pqc'],
  [0, 5, 'pqc'],
  [0, 6, 'pqc'],
  [1, 3, 'qkd'],
  [2, 4, 'pqc'],
  [3, 5, 'qkd'],
  [4, 6, 'pqc'],
  [1, 2, 'soar'],
];

const SCENARIO_META: Record<
  TrafficScenario,
  { label: string; throughput: string; latency: string; containment: string }
> = {
  nominal: {
    label: 'PQC + QKD Mesh',
    throughput: '42.8 Gbps',
    latency: '11.4 ms EU',
    containment: '0.84 s SOAR',
  },
  ddos_ebpf: {
    label: 'eBPF XDP Flood Drop',
    throughput: '118.4 Gbps',
    latency: '84 ns Drop',
    containment: '99.97% Scrubbed',
  },
  soar_contain: {
    label: 'SOAR Auto-Isolate',
    throughput: '38.2 Gbps',
    latency: '0.62 s Push',
    containment: 'VLAN 999 Active',
  },
};

export const HeroNetworkTrafficCanvas: React.FC = () => {
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [scenario, setScenario] = useState<TrafficScenario>('soar_contain');
  const [isPaused, setIsPaused] = useState<boolean>(false);
  const [selectedNodeId, setSelectedNodeId] = useState<string>('core');
  const [interceptedCount, setInterceptedCount] = useState<number>(1428);

  const scenarioRef = useRef<TrafficScenario>(scenario);
  const pausedRef = useRef<boolean>(isPaused);
  const selectedNodeRef = useRef<string>(selectedNodeId);

  useEffect(() => {
    scenarioRef.current = scenario;
  }, [scenario]);

  useEffect(() => {
    pausedRef.current = isPaused;
  }, [isPaused]);

  useEffect(() => {
    selectedNodeRef.current = selectedNodeId;
  }, [selectedNodeId]);

  useEffect(() => {
    const mediaQuery = window.matchMedia('(prefers-reduced-motion: reduce)');
    if (mediaQuery.matches) {
      setIsPaused(true);
    }
  }, []);

  useEffect(() => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let animFrame = 0;
    let width = 600;
    let height = 400;

    const resize = () => {
      const rect = canvas.getBoundingClientRect();
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      width = Math.max(320, rect.width);
      height = Math.max(280, rect.height);
      canvas.width = Math.round(width * dpr);
      canvas.height = Math.round(height * dpr);
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
    };

    resize();
    window.addEventListener('resize', resize);

    const packets: PacketPulse[] = [];
    const shockwaves: ShockwaveRing[] = [];
    let tick = 0;

    // Seed initial packets so frame 0 is immediately alive
    for (let i = 0; i < 18; i++) {
      const link = TOPOLOGY_LINKS[i % TOPOLOGY_LINKS.length];
      const reverse = i % 2 === 1;
      packets.push({
        fromIdx: reverse ? link[1] : link[0],
        toIdx: reverse ? link[0] : link[1],
        progress: (i * 0.17) % 1,
        speed: 0.0045 + (i % 4) * 0.0014,
        kind: link[2],
      });
    }

    const spawnPacket = () => {
      const activeScenario = scenarioRef.current;
      const roll = Math.random();

      if (
        (activeScenario === 'ddos_ebpf' && roll < 0.42) ||
        (activeScenario === 'soar_contain' && roll < 0.3) ||
        (activeScenario === 'nominal' && roll < 0.12)
      ) {
        // Adversarial probe heading from edge perimeter toward core, intercepted by firewall/SOAR
        const fromIdx = Math.random() < 0.5 ? 1 : 2;
        packets.push({
          fromIdx,
          toIdx: 0,
          progress: 0,
          speed: activeScenario === 'ddos_ebpf' ? 0.011 : 0.0075,
          kind: 'threat',
          interceptAt: activeScenario === 'ddos_ebpf' ? 0.24 : 0.48,
        });
        return;
      }

      const link = TOPOLOGY_LINKS[Math.floor(Math.random() * TOPOLOGY_LINKS.length)];
      const reverse = Math.random() < 0.5;
      packets.push({
        fromIdx: reverse ? link[1] : link[0],
        toIdx: reverse ? link[0] : link[1],
        progress: 0,
        speed: 0.0045 + Math.random() * 0.0045,
        kind: activeScenario === 'soar_contain' && link[0] === 0 ? 'soar' : link[2],
      });
    };

    const draw = () => {
      tick += 1;
      ctx.clearRect(0, 0, width, height);

      // Subtle architectural blueprint grid
      ctx.strokeStyle = 'rgba(30, 41, 59, 0.55)';
      ctx.lineWidth = 1;
      const gridStep = 36;
      for (let gx = 0; gx < width; gx += gridStep) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
        ctx.stroke();
      }
      for (let gy = 0; gy < height; gy += gridStep) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
        ctx.stroke();
      }

      // Subtle radial depth focus around SOAR Core
      const coreX = TOPOLOGY_NODES[0].xRatio * width;
      const coreY = TOPOLOGY_NODES[0].yRatio * height;
      const bgGrad = ctx.createRadialGradient(coreX, coreY, 12, coreX, coreY, width * 0.46);
      bgGrad.addColorStop(0, 'rgba(34, 211, 238, 0.11)');
      bgGrad.addColorStop(0.55, 'rgba(15, 23, 42, 0.03)');
      bgGrad.addColorStop(1, 'rgba(2, 6, 23, 0)');
      ctx.fillStyle = bgGrad;
      ctx.fillRect(0, 0, width, height);

      // Concentric perimeter defense rings around core
      [62, 118].forEach((r, idx) => {
        ctx.beginPath();
        ctx.arc(coreX, coreY, r, 0, Math.PI * 2);
        ctx.strokeStyle = idx === 0 ? 'rgba(34, 211, 238, 0.18)' : 'rgba(51, 65, 85, 0.35)';
        ctx.setLineDash(idx === 0 ? [4, 5] : [2, 6]);
        ctx.lineWidth = 1;
        ctx.stroke();
        ctx.setLineDash([]);
      });

      const nodeCoords = TOPOLOGY_NODES.map((n) => ({
        ...n,
        x: n.xRatio * width,
        y: n.yRatio * height,
      }));

      // Draw mesh connections
      TOPOLOGY_LINKS.forEach(([aIdx, bIdx, linkKind]) => {
        const a = nodeCoords[aIdx];
        const b = nodeCoords[bIdx];
        ctx.beginPath();
        ctx.moveTo(a.x, a.y);
        ctx.lineTo(b.x, b.y);
        ctx.strokeStyle =
          linkKind === 'qkd'
            ? 'rgba(52, 211, 153, 0.28)'
            : linkKind === 'soar'
              ? 'rgba(34, 211, 238, 0.3)'
              : 'rgba(100, 116, 139, 0.32)';
        ctx.lineWidth = linkKind === 'soar' ? 1.4 : 1.1;
        ctx.stroke();
      });

      // Spawn & advance packets when running
      if (!pausedRef.current) {
        const spawnEvery = scenarioRef.current === 'ddos_ebpf' ? 7 : 12;
        if (tick % spawnEvery === 0 && packets.length < 36) {
          spawnPacket();
        }
      }

      for (let i = packets.length - 1; i >= 0; i--) {
        const p = packets[i];
        const a = nodeCoords[p.fromIdx];
        const b = nodeCoords[p.toIdx];

        if (!pausedRef.current) {
          p.progress += p.speed;
        }

        if (p.kind === 'threat' && p.interceptAt && p.progress >= p.interceptAt && !p.intercepted) {
          p.intercepted = true;
          const ix = a.x + (b.x - a.x) * p.interceptAt;
          const iy = a.y + (b.y - a.y) * p.interceptAt;
          shockwaves.push({
            x: ix,
            y: iy,
            radius: 4,
            maxRadius: 34,
            alpha: 0.9,
            color: scenarioRef.current === 'ddos_ebpf' ? '#f59e0b' : '#22d3ee',
          });
          // Send SOAR containment counter-pulse back from core to edge
          packets.push({
            fromIdx: 0,
            toIdx: p.fromIdx,
            progress: 0,
            speed: 0.014,
            kind: 'soar',
          });
          if (tick % 3 === 0) {
            setInterceptedCount((c) => c + 1);
          }
          packets.splice(i, 1);
          continue;
        }

        if (p.progress >= 1) {
          packets.splice(i, 1);
          continue;
        }

        const px = a.x + (b.x - a.x) * p.progress;
        const py = a.y + (b.y - a.y) * p.progress;
        const tailProgress = Math.max(0, p.progress - 0.08);
        const tx = a.x + (b.x - a.x) * tailProgress;
        const ty = a.y + (b.y - a.y) * tailProgress;

        const strokeColor =
          p.kind === 'threat'
            ? '#fb7185'
            : p.kind === 'qkd'
              ? '#34d399'
              : p.kind === 'soar'
                ? '#f59e0b'
                : '#22d3ee';

        ctx.beginPath();
        ctx.moveTo(tx, ty);
        ctx.lineTo(px, py);
        ctx.strokeStyle = strokeColor;
        ctx.lineWidth = p.kind === 'threat' ? 2.4 : 2;
        ctx.stroke();

        ctx.beginPath();
        ctx.arc(px, py, p.kind === 'threat' ? 3.5 : 2.8, 0, Math.PI * 2);
        ctx.fillStyle = strokeColor;
        ctx.fill();
      }

      // Draw SOAR interception shockwaves
      for (let i = shockwaves.length - 1; i >= 0; i--) {
        const s = shockwaves[i];
        if (!pausedRef.current) {
          s.radius += 1.25;
          s.alpha *= 0.92;
        }
        if (s.radius >= s.maxRadius || s.alpha < 0.04) {
          shockwaves.splice(i, 1);
          continue;
        }
        ctx.beginPath();
        ctx.arc(s.x, s.y, s.radius, 0, Math.PI * 2);
        ctx.strokeStyle = s.color;
        ctx.globalAlpha = s.alpha;
        ctx.lineWidth = 1.6;
        ctx.stroke();
        ctx.globalAlpha = 1;
      }

      // Draw topology nodes
      nodeCoords.forEach((node) => {
        const isCore = node.role === 'core';
        const isSelected = node.id === selectedNodeRef.current;
        const radius = isCore ? 21 : 13;

        const accentColor =
          node.role === 'core'
            ? '#22d3ee'
            : node.role === 'optical'
              ? '#34d399'
              : node.role === 'perimeter'
                ? '#f59e0b'
                : node.role === 'ot'
                  ? '#a78bfa'
                  : '#38bdf8';

        if (isSelected || isCore) {
          ctx.beginPath();
          ctx.arc(node.x, node.y, radius + 6, 0, Math.PI * 2);
          ctx.strokeStyle = accentColor;
          ctx.globalAlpha = isSelected ? 0.55 : 0.25;
          ctx.lineWidth = 1.5;
          ctx.stroke();
          ctx.globalAlpha = 1;
        }

        ctx.beginPath();
        ctx.arc(node.x, node.y, radius, 0, Math.PI * 2);
        ctx.fillStyle = '#020617';
        ctx.fill();
        ctx.strokeStyle = accentColor;
        ctx.lineWidth = isSelected ? 2.2 : 1.5;
        ctx.stroke();

        // Inner core glyph dot
        ctx.beginPath();
        ctx.arc(node.x, node.y, isCore ? 5.5 : 3.5, 0, Math.PI * 2);
        ctx.fillStyle = accentColor;
        ctx.fill();

        // Crisp node label
        ctx.font = isCore
          ? '700 11px ui-monospace, SFMono-Regular, Menlo, monospace'
          : '600 10px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.textAlign = 'center';
        ctx.fillStyle = '#f1f5f9';
        const labelOffsetY = node.yRatio > 0.72 ? radius + 14 : -radius - 13;
        ctx.fillText(node.label, node.x, node.y + labelOffsetY);

        ctx.font = '500 9px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.fillStyle = '#94a3b8';
        ctx.fillText(node.sublabel, node.x, node.y + labelOffsetY + 11);
      });

      animFrame = window.requestAnimationFrame(draw);
    };

    animFrame = window.requestAnimationFrame(draw);

    return () => {
      window.cancelAnimationFrame(animFrame);
      window.removeEventListener('resize', resize);
    };
  }, []);

  const handleCanvasClick = (e: React.MouseEvent<HTMLCanvasElement>) => {
    const canvas = canvasRef.current;
    if (!canvas) return;
    const rect = canvas.getBoundingClientRect();
    const clickX = e.clientX - rect.left;
    const clickY = e.clientY - rect.top;

    let closest: TopologyNode | null = null;
    let minDist = 34;
    TOPOLOGY_NODES.forEach((n) => {
      const nx = n.xRatio * rect.width;
      const ny = n.yRatio * rect.height;
      const dist = Math.hypot(clickX - nx, clickY - ny);
      if (dist < minDist) {
        minDist = dist;
        closest = n;
      }
    });
    if (closest) {
      setSelectedNodeId((closest as TopologyNode).id);
    }
  };

  const selectedNode =
    TOPOLOGY_NODES.find((n) => n.id === selectedNodeId) || TOPOLOGY_NODES[0];
  const activeMetrics = SCENARIO_META[scenario];

  return (
    <div className="relative w-full h-full min-h-[450px] rounded-xl overflow-hidden border border-slate-800 bg-slate-950 flex flex-col justify-between">
      {/* Top Compact Command Strip */}
      <div className="px-4 py-3 border-b border-slate-800/90 bg-slate-900/70 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
        <div className="flex items-center gap-2 text-slate-200 font-semibold">
          <Radio className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span>Live Sovereign Fabric &amp; SOAR Interception Mesh</span>
        </div>

        <div className="flex items-center gap-1">
          {(['soar_contain', 'ddos_ebpf', 'nominal'] as TrafficScenario[]).map((sc) => (
            <button
              key={sc}
              type="button"
              onClick={() => setScenario(sc)}
              className={`px-2 py-1 rounded text-[10px] transition-colors cursor-pointer whitespace-nowrap ${
                scenario === sc
                  ? 'bg-cyan-950 text-cyan-300 border border-cyan-700 font-bold'
                  : 'text-slate-400 hover:text-slate-200 border border-transparent'
              }`}
            >
              {SCENARIO_META[sc].label}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setIsPaused((p) => !p)}
            aria-label={isPaused ? 'Resume network traffic animation' : 'Pause network traffic animation'}
            className="ml-1 p-1 rounded border border-slate-800 bg-slate-950 text-slate-300 hover:text-cyan-300 cursor-pointer"
          >
            {isPaused ? <Play className="w-3 h-3" /> : <Pause className="w-3 h-3" />}
          </button>
        </div>
      </div>

      {/* Interactive HTML5 Animated Network Canvas */}
      <div className="relative flex-1 min-h-[290px]">
        <canvas
          ref={canvasRef}
          onClick={handleCanvasClick}
          className="w-full h-full block cursor-pointer"
          aria-label="Interactive animated network traffic visualization showing AegisCore SOAR interception across PQC, QKD, Multi-OS firewalls, subsea corridors, and OT/ICS diodes"
        />

        {/* Subtle Legend Overlay (Unboxed Typography) */}
        <div className="pointer-events-none absolute top-3 left-4 flex flex-wrap items-center gap-x-4 gap-y-1 text-[10px] font-mono text-slate-400">
          <span className="text-cyan-300">— PQC Tunnel</span>
          <span className="text-emerald-400">— QKD Optical</span>
          <span className="text-amber-400">— SOAR Rule Push</span>
          <span className="text-rose-400">— Intercepted Probe</span>
        </div>
      </div>

      {/* Bottom Telemetry Readout & Node Inspector */}
      <div className="px-4 py-3.5 border-t border-slate-800 bg-slate-900/80 space-y-2.5 text-xs font-mono">
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 pb-2.5 border-b border-slate-800/80">
          <div>
            <div className="text-[10px] text-slate-500">Inspected Flow</div>
            <div className="text-slate-100 font-bold tabular-nums">{activeMetrics.throughput}</div>
          </div>
          <div>
            <div className="text-[10px] text-slate-500">Response Latency</div>
            <div className="text-cyan-300 font-bold tabular-nums">{activeMetrics.latency}</div>
          </div>
          <div>
            <div className="text-[10px] text-slate-500">SOAR Posture</div>
            <div className="text-emerald-400 font-bold tabular-nums">{activeMetrics.containment}</div>
          </div>
          <div>
            <div className="text-[10px] text-slate-500">Probes Blocked</div>
            <div className="text-amber-400 font-bold tabular-nums">
              {interceptedCount.toLocaleString()}
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
          <div className="flex items-center gap-2 min-w-0">
            {scenario === 'ddos_ebpf' ? (
              <ShieldAlert className="w-3.5 h-3.5 text-amber-400 shrink-0" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            )}
            <span className="text-slate-100 font-semibold shrink-0">{selectedNode.label}:</span>
            <span className="text-slate-400 truncate">{selectedNode.telemetry}</span>
          </div>
          <span className="text-[10px] text-slate-500 shrink-0">Click any node to inspect</span>
        </div>
      </div>
    </div>
  );
};
