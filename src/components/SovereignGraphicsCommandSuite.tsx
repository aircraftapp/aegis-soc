import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  Box,
  Camera,
  Download,
  EyeOff,
  Flame,
  Layers,
  Pause,
  Play,
  Radio,
  ShieldAlert,
  Sparkles,
  Waves,
} from 'lucide-react';
import { useI18n } from '../i18n/translations';
import { FirewallNode, TelemetryEvent } from '../types/security';
import { SovereignWebGlCyberCore3D } from './SovereignWebGlCyberCore3D';
import { BlackOpsTacticalVisualEngine } from './BlackOpsTacticalVisualEngine';

type GraphicsMode =
  | 'webgl_3d'
  | 'packet_canvas'
  | 'chord_d3'
  | 'spectral_waterfall'
  | 'sunburst_svg'
  | 'blackops_radar';

type WaterfallPalette = 'cyan' | 'thermal' | 'emerald' | 'blackops';

interface SovereignGraphicsCommandSuiteProps {
  firewalls?: FirewallNode[];
  telemetryEvents?: TelemetryEvent[];
}

// ============================================================================
// Data for D3 Cross-Enclave Chord Diagram
// ============================================================================

interface EnclaveZoneMeta {
  name: string;
  short: string;
  color: string;
  cipher: string;
  blockedPerMin: number;
}

const CHORD_ZONES: EnclaveZoneMeta[] = [
  { name: 'EU-Paris-Edge', short: 'PAR-EDGE', color: '#22d3ee', cipher: 'WireGuard + ML-KEM-768', blockedPerMin: 1840 },
  { name: 'DE-Frankfurt-LSR', short: 'FRA-LSR', color: '#a78bfa', cipher: 'MPLS L3VPN · EXP 5', blockedPerMin: 920 },
  { name: 'OpenBSD-PF-Core', short: 'OBSD-PF', color: '#34d399', cipher: 'CARP/pfsync + IKEv2', blockedPerMin: 3410 },
  { name: 'FreeBSD-IPFW-DMZ', short: 'FBSD-DMZ', color: '#38bdf8', cipher: 'ng_mpls + L2TPv3', blockedPerMin: 1290 },
  { name: 'Linux-eBPF-K8s', short: 'EBPF-K8S', color: '#f59e0b', cipher: 'SRv6 + Cilium mTLS', blockedPerMin: 2670 },
  { name: 'Carib-Subsea-NAP', short: 'CARIB-NAP', color: '#fb7185', cipher: 'QKD ETSI 014 + IPsec', blockedPerMin: 1510 },
];

// Directional Gbps flow matrix (6x6)
const CHORD_MATRIX: number[][] = [
  [0, 42, 36, 18, 28, 22],
  [38, 0, 29, 24, 34, 15],
  [31, 27, 0, 22, 41, 14],
  [16, 21, 19, 0, 25, 11],
  [24, 33, 39, 26, 0, 17],
  [21, 14, 12, 10, 16, 0],
];

// ============================================================================
// Data for D3 Concentric Sunburst
// ============================================================================

interface SunburstSegment {
  id: string;
  ring: 0 | 1 | 2;
  startFrac: number;
  endFrac: number;
  label: string;
  score: number;
  color: string;
  detailEn: string;
  detailFr: string;
}

const SUNBURST_SEGMENTS: SunburstSegment[] = [
  // Ring 0 (Inner: Core Identity & Crypto)
  { id: 's-pam', ring: 0, startFrac: 0, endFrac: 0.34, label: 'IAM / PAM', score: 97, color: '#a78bfa', detailEn: '2-Person Break-Glass PAM, FIDO2 hardware MFA, BeyondTrust/Entra/Vault CVE guards.', detailFr: 'PAM d’urgence à 2 personnes, MFA FIDO2, protections CVE BeyondTrust/Entra/Vault.' },
  { id: 's-pqc', ring: 0, startFrac: 0.34, endFrac: 0.67, label: 'PQC + QKD', score: 95, color: '#c084fc', detailEn: 'NIST FIPS 203 ML-KEM-1024 + HQC-192 + ETSI GS QKD 014 optical key feed.', detailFr: 'NIST FIPS 203 ML-KEM-1024 + HQC-192 + flux optique ETSI GS QKD 014.' },
  { id: 's-cust', ring: 0, startFrac: 0.67, endFrac: 1, label: 'Custody', score: 99, color: '#34d399', detailEn: 'SHA-256 Merkle forensic log sealing & NIS2/DORA court-ready audit trail.', detailFr: 'Scellement Merkle SHA-256 des journaux forensiques et piste d’audit NIS2/DORA.' },
  // Ring 1 (Middle: Kernel & Routing Data Plane)
  { id: 's-pf', ring: 1, startFrac: 0, endFrac: 0.25, label: 'OpenBSD PF', score: 98, color: '#22d3ee', detailEn: 'ZeroTrustBSD anchored pf.conf, CARP/pfsync (<1.2s), pledge/unveil/W^X.', detailFr: 'Ancres pf.conf ZeroTrustBSD, CARP/pfsync (<1,2s), pledge/unveil/W^X.' },
  { id: 's-xdp', ring: 1, startFrac: 0.25, endFrac: 0.5, label: 'eBPF / XDP', score: 98, color: '#06b6d4', detailEn: '42.8 Mpps wire-speed packet drop + EtherType 0x8847 MPLS anti-spoofing.', detailFr: 'Blocage filaire 42,8 Mpps + anti-usurpation EtherType 0x8847 MPLS.' },
  { id: 's-lsr', ring: 1, startFrac: 0.5, endFrac: 0.75, label: 'Edge LSR', score: 96, color: '#38bdf8', detailEn: 'MPLS L3VPN Edge LSR + SRv6 SID stack + TI-LFA FRR (<50ms) + LSP jitter OAM.', detailFr: 'Edge LSR MPLS L3VPN + pile SID SRv6 + TI-LFA FRR (<50ms) + OAM gigue LSP.' },
  { id: 's-qos', ring: 1, startFrac: 0.75, endFrac: 1, label: 'QoS / BFD', score: 94, color: '#10b981', detailEn: 'DiffServ CS6/EF/AF41 ECN shaping + 50ms×3 BFD pre-loss convergence.', detailFr: 'Shaping DiffServ CS6/EF/AF41 ECN + convergence pré-perte BFD 50ms×3.' },
  // Ring 2 (Outer: Perimeter & Threat Intel)
  { id: 's-bgp', ring: 2, startFrac: 0, endFrac: 0.2, label: 'BGP RPKI', score: 96, color: '#f59e0b', detailEn: 'openbgpd strict ovs invalid drop + 65001:666 RTBH autonomous blackholing.', detailFr: 'Rejet strict openbgpd ovs invalid + trous noirs autonomes RTBH 65001:666.' },
  { id: 's-dns', ring: 2, startFrac: 0.2, endFrac: 0.4, label: 'DNSSEC', score: 97, color: '#0ea5e9', detailEn: 'Unbound DoT/DoH/DoQ + BGP Anycast /32 + RPZ real-time threat sinkhole.', detailFr: 'Unbound DoT/DoH/DoQ + BGP Anycast /32 + puits de menaces RPZ temps réel.' },
  { id: 's-ids', ring: 2, startFrac: 0.4, endFrac: 0.6, label: 'Suricata', score: 95, color: '#fb7185', detailEn: 'Inline Suricata IPS JA4 drop + passive Zeek & IPFIX gRPC/Protobuf stream.', detailFr: 'IPS en ligne Suricata JA4 + analyse passive Zeek et flux IPFIX gRPC/Protobuf.' },
  { id: 's-asn', ring: 2, startFrac: 0.6, endFrac: 0.8, label: 'ASN Fence', score: 97, color: '#f43f5e', detailEn: 'Live ASN geofencing, CISA KEV correlation & 1-click CSV/JSON SOC export.', detailFr: 'Géofencing ASN en direct, corrélation CISA KEV et export SOC CSV/JSON.' },
  { id: 's-soar', ring: 2, startFrac: 0.8, endFrac: 1, label: 'Auto SOAR', score: 96, color: '#818cf8', detailEn: 'Autonomous containment playbooks synced to Red/Purple/Blue Team consoles.', detailFr: 'Playbooks autonomes synchronisés avec les consoles Red/Purple/Blue Team.' },
];

function paletteColor(val: number, palette: WaterfallPalette): [number, number, number] {
  const v = Math.max(0, Math.min(1, val));
  if (palette === 'thermal') {
    if (v < 0.35) return [Math.round(v * 140), 12, Math.round(45 + v * 280)];
    if (v < 0.7) {
      const t = (v - 0.35) / 0.35;
      return [Math.round(50 + t * 195), Math.round(12 + t * 80), Math.round(143 - t * 110)];
    }
    const t = (v - 0.7) / 0.3;
    return [250, Math.round(92 + t * 160), Math.round(33 + t * 140)];
  }
  if (palette === 'emerald') {
    return [
      Math.round(6 + v * 65),
      Math.round(24 + v * 225),
      Math.round(30 + v * 135),
    ];
  }
  if (palette === 'blackops') {
    if (v < 0.6) {
      const t = v / 0.6;
      return [Math.round(4 + t * 18), Math.round(14 + t * 175), Math.round(16 + t * 105)];
    }
    const t = (v - 0.6) / 0.4;
    return [Math.round(22 + t * 225), Math.round(189 - t * 28), Math.round(121 - t * 108)];
  }
  // Cyber Cyan (default)
  if (v < 0.55) {
    const t = v / 0.55;
    return [Math.round(6 + t * 28), Math.round(18 + t * 160), Math.round(42 + t * 195)];
  }
  const t = (v - 0.55) / 0.45;
  return [Math.round(34 + t * 215), Math.round(178 - t * 90), Math.round(237 - t * 105)];
}

export const SovereignGraphicsCommandSuite: React.FC<
  SovereignGraphicsCommandSuiteProps
> = ({ firewalls = [], telemetryEvents = [] }) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [mode, setMode] = useState<GraphicsMode>('webgl_3d');
  const [isPlaying, setIsPlaying] = useState<boolean>(true);
  const [attackSurge, setAttackSurge] = useState<boolean>(false);
  const [flowSpeed, setFlowSpeed] = useState<number>(1.0);
  const [palette, setPalette] = useState<WaterfallPalette>('cyan');

  // Chord & Sunburst interactive state
  const [activeChordIdx, setActiveChordIdx] = useState<number | null>(null);
  const [selectedSunburstId, setSelectedSunburstId] = useState<string>('s-lsr');

  // Live Canvas Refs
  const packetCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const waterfallCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const chordSvgRef = useRef<SVGSVGElement | null>(null);
  const sunburstSvgRef = useRef<SVGSVGElement | null>(null);

  // Live packet counter HUD
  const [packetStats, setPacketStats] = useState({
    forwardedMpps: 24.6,
    droppedMpps: 1.84,
    pqcSharePct: 68,
  });

  // ==========================================================================
  // 1. 60fps Hardware-Accelerated Kernel Packet Flow & Drop Particle Canvas
  // ==========================================================================
  useEffect(() => {
    if (mode !== 'packet_canvas') return;
    const canvas = packetCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = 920;
    const height = 340;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    interface PacketParticle {
      t: number;
      speed: number;
      lane: number;
      kind: 'tls' | 'mpls' | 'pqc' | 'hostile';
      dropped: boolean;
      yOffset: number;
    }

    interface DropRipple {
      x: number;
      y: number;
      r: number;
      alpha: number;
    }

    const stagesX = [95, 345, 605, 825];
    const laneY = [84, 146, 208, 270];
    const particles: PacketParticle[] = [];
    const ripples: DropRipple[] = [];

    const spawnParticle = () => {
      const r = Math.random();
      const hostileThreshold = attackSurge ? 0.42 : 0.16;
      const kind: PacketParticle['kind'] =
        r < hostileThreshold
          ? 'hostile'
          : r < hostileThreshold + 0.34
            ? 'tls'
            : r < hostileThreshold + 0.62
              ? 'mpls'
              : 'pqc';
      particles.push({
        t: 0,
        speed: (0.0045 + Math.random() * 0.0045) * flowSpeed,
        lane: Math.floor(Math.random() * 4),
        kind,
        dropped: false,
        yOffset: (Math.random() - 0.5) * 14,
      });
    };

    for (let i = 0; i < 42; i++) {
      spawnParticle();
      particles[particles.length - 1].t = Math.random();
    }

    let rafId = 0;
    let frameCount = 0;

    const drawStageBox = (
      cx: number,
      title: string,
      sub: string,
      accent: string
    ) => {
      const boxW = 148;
      const boxH = 244;
      const x = cx - boxW / 2;
      const y = 52;
      ctx.fillStyle = 'rgba(2, 6, 23, 0.86)';
      ctx.strokeStyle = accent;
      ctx.lineWidth = 1.4;
      ctx.beginPath();
      ctx.roundRect(x, y, boxW, boxH, 10);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = accent;
      ctx.font = '700 10px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.textAlign = 'center';
      ctx.fillText(title, cx, y + 18);

      ctx.fillStyle = '#94a3b8';
      ctx.font = '500 9px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText(sub, cx, y + 32);
    };

    const renderFrame = () => {
      frameCount += 1;
      ctx.fillStyle = '#020617';
      ctx.fillRect(0, 0, width, height);

      // Subtle tactical grid
      ctx.strokeStyle = 'rgba(30, 41, 59, 0.45)';
      ctx.lineWidth = 1;
      for (let gx = 40; gx < width; gx += 40) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
        ctx.stroke();
      }
      for (let gy = 40; gy < height; gy += 40) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
        ctx.stroke();
      }

      // Draw smooth routing guide conduits between stages
      for (let l = 0; l < laneY.length; l++) {
        ctx.strokeStyle = 'rgba(51, 65, 85, 0.65)';
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        ctx.moveTo(stagesX[0], laneY[l]);
        ctx.bezierCurveTo(
          stagesX[1] - 60,
          laneY[l],
          stagesX[1] + 60,
          laneY[(l + 1) % 4],
          stagesX[2],
          laneY[(l + 1) % 4]
        );
        ctx.lineTo(stagesX[3], laneY[l]);
        ctx.stroke();
      }

      // Stage Boxes
      drawStageBox(stagesX[0], 'WAN · BGP RPKI', 'ASN Filter · Anycast', '#38bdf8');
      drawStageBox(
        stagesX[1],
        'PF · eBPF XDP',
        attackSurge ? 'SURGE MITIGATION' : '42.8 Mpps Gate',
        attackSurge ? '#fb7185' : '#22d3ee'
      );
      drawStageBox(stagesX[2], 'MPLS EDGE LSR', 'SRv6 · TI-LFA <50ms', '#a78bfa');
      drawStageBox(stagesX[3], 'ZTNA ENCLAVE', 'PQC + QKD Mesh', '#34d399');

      // Spawn & advance particles
      if (isPlaying) {
        const spawnRate = attackSurge ? 2 : 1;
        if (frameCount % 3 === 0) {
          for (let s = 0; s < spawnRate; s++) {
            if (particles.length < 160) spawnParticle();
          }
        }
      }

      for (let i = particles.length - 1; i >= 0; i--) {
        const p = particles[i];
        if (isPlaying) p.t += p.speed;

        // Hostile packets get intercepted at PF / eBPF XDP Gate (~t = 0.34)
        if (p.kind === 'hostile' && p.t >= 0.34 && !p.dropped) {
          p.dropped = true;
          ripples.push({
            x: stagesX[1] - 68,
            y: laneY[p.lane] + p.yOffset,
            r: 4,
            alpha: 0.95,
          });
          particles.splice(i, 1);
          continue;
        }

        if (p.t >= 1) {
          particles.splice(i, 1);
          continue;
        }

        const x = stagesX[0] + (stagesX[3] - stagesX[0]) * p.t;
        const wave = Math.sin(p.t * Math.PI * 2 + p.lane) * 14;
        const y = laneY[p.lane] + p.yOffset + wave * 0.45;

        const color =
          p.kind === 'hostile'
            ? '#fb7185'
            : p.kind === 'mpls'
              ? '#34d399'
              : p.kind === 'pqc'
                ? '#c084fc'
                : '#22d3ee';

        // Trailing comet tail
        ctx.strokeStyle = color;
        ctx.globalAlpha = 0.35;
        ctx.lineWidth = 2;
        ctx.beginPath();
        ctx.moveTo(x - 14, y);
        ctx.lineTo(x, y);
        ctx.stroke();

        // Core packet glyph
        ctx.globalAlpha = 1;
        ctx.fillStyle = color;
        ctx.beginPath();
        ctx.arc(x, y, p.kind === 'hostile' ? 3.8 : 3.1, 0, Math.PI * 2);
        ctx.fill();
      }

      // Render firewall drop burst ripples
      for (let i = ripples.length - 1; i >= 0; i--) {
        const rp = ripples[i];
        if (isPlaying) {
          rp.r += 1.35;
          rp.alpha -= 0.04;
        }
        if (rp.alpha <= 0) {
          ripples.splice(i, 1);
          continue;
        }
        ctx.strokeStyle = `rgba(251, 113, 133, ${rp.alpha.toFixed(2)})`;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.arc(rp.x, rp.y, rp.r, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Legend Footer inside Canvas
      ctx.globalAlpha = 1;
      ctx.font = '600 10px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.textAlign = 'left';
      const legends = [
        { label: 'TLS / WireGuard', color: '#22d3ee', x: 24 },
        { label: 'MPLS VPNv4', color: '#34d399', x: 160 },
        { label: 'PQC ML-KEM / QKD', color: '#c084fc', x: 278 },
        { label: 'Hostile ASN Drop (XDP/PF)', color: '#fb7185', x: 428 },
      ];
      legends.forEach((leg) => {
        ctx.fillStyle = leg.color;
        ctx.fillRect(leg.x, height - 22, 8, 8);
        ctx.fillStyle = '#cbd5e1';
        ctx.fillText(leg.label, leg.x + 13, height - 14);
      });

      if (frameCount % 45 === 0 && isPlaying) {
        setPacketStats({
          forwardedMpps: Number((24.2 + Math.random() * 2.4 + (attackSurge ? 8.1 : 0)).toFixed(2)),
          droppedMpps: Number((attackSurge ? 11.4 + Math.random() * 3.8 : 1.4 + Math.random() * 0.9).toFixed(2)),
          pqcSharePct: attackSurge ? 74 : 68,
        });
      }

      rafId = window.requestAnimationFrame(renderFrame);
    };

    rafId = window.requestAnimationFrame(renderFrame);
    return () => window.cancelAnimationFrame(rafId);
  }, [attackSurge, flowSpeed, isPlaying, mode]);

  // ==========================================================================
  // 2. Real-Time Spectral Waterfall & Anomaly Oscilloscope Canvas
  // ==========================================================================
  useEffect(() => {
    if (mode !== 'spectral_waterfall') return;
    const canvas = waterfallCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = 920;
    const height = 340;
    const wfTop = 104;
    const wfHeight = height - wfTop - 26;
    canvas.width = width;
    canvas.height = height;

    // Seed initial background
    ctx.fillStyle = '#020617';
    ctx.fillRect(0, 0, width, height);

    let phase = 0;
    let rafId = 0;
    const bands = [
      { label: 'TCP/443 TLS', center: 0.12 },
      { label: 'UDP/51820 WG', center: 0.28 },
      { label: 'TCP/179 BGP', center: 0.44 },
      { label: 'UDP/3784 BFD', center: 0.59 },
      { label: 'UDP/53 DNSSEC', center: 0.74 },
      { label: '0x8847 MPLS', center: 0.89 },
    ];

    const renderWaterfall = () => {
      if (isPlaying) {
        phase += 0.08 * flowSpeed;

        // Scroll waterfall image down by 2px
        const existing = ctx.getImageData(0, wfTop, width, wfHeight - 2);
        ctx.putImageData(existing, 0, wfTop + 2);

        // Compute new top spectrum scanline
        const rowImg = ctx.createImageData(width, 2);
        const waveValues: number[] = [];

        for (let x = 0; x < width; x++) {
          const normX = x / width;
          let energy = 0.08 + Math.random() * 0.07;

          for (let b = 0; b < bands.length; b++) {
            const dist = Math.abs(normX - bands[b].center);
            const sigma = b === 0 || b === 5 ? 0.042 : 0.026;
            const pulse =
              0.42 +
              0.3 * Math.sin(phase * (1.2 + b * 0.35) + b) +
              (attackSurge && (b === 0 || b === 4) ? 0.48 : 0);
            energy += Math.exp(-(dist * dist) / (2 * sigma * sigma)) * pulse;
          }

          const clamped = Math.min(1, energy);
          waveValues.push(clamped);
          const [r, g, bl] = paletteColor(clamped, palette);

          for (let row = 0; row < 2; row++) {
            const idx = (row * width + x) * 4;
            rowImg.data[idx] = r;
            rowImg.data[idx + 1] = g;
            rowImg.data[idx + 2] = bl;
            rowImg.data[idx + 3] = 255;
          }
        }
        ctx.putImageData(rowImg, 0, wfTop);

        // Redraw Top Oscilloscope Panel
        ctx.fillStyle = '#020617';
        ctx.fillRect(0, 0, width, wfTop);

        // Grid lines
        ctx.strokeStyle = 'rgba(30, 41, 59, 0.7)';
        ctx.lineWidth = 1;
        for (let gy = 20; gy < wfTop; gy += 22) {
          ctx.beginPath();
          ctx.moveTo(0, gy);
          ctx.lineTo(width, gy);
          ctx.stroke();
        }

        // Primary Spectrum Trace
        ctx.strokeStyle =
          palette === 'thermal'
            ? '#fb7185'
            : palette === 'emerald'
              ? '#34d399'
              : palette === 'blackops'
                ? '#10b981'
                : '#22d3ee';
        ctx.lineWidth = 1.8;
        ctx.beginPath();
        for (let x = 0; x < width; x += 2) {
          const y = wfTop - 10 - waveValues[x] * (wfTop - 24);
          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();

        // Secondary Anomaly Envelope Trace
        ctx.strokeStyle = 'rgba(167, 139, 250, 0.75)';
        ctx.lineWidth = 1.2;
        ctx.beginPath();
        for (let x = 0; x < width; x += 4) {
          const y =
            wfTop -
            14 -
            Math.min(1, waveValues[x] * 0.72 + 0.14 * Math.sin(phase + x * 0.03)) * (wfTop - 28);
          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.stroke();

        // Bottom Frequency / Protocol Axis Bar
        ctx.fillStyle = '#020617';
        ctx.fillRect(0, height - 26, width, 26);
        ctx.font = '600 10px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.fillStyle = '#cbd5e1';
        ctx.textAlign = 'center';
        bands.forEach((b) => {
          const bx = Math.round(b.center * width);
          ctx.fillText(b.label, bx, height - 9);
        });
      }

      rafId = window.requestAnimationFrame(renderWaterfall);
    };

    rafId = window.requestAnimationFrame(renderWaterfall);
    return () => window.cancelAnimationFrame(rafId);
  }, [attackSurge, flowSpeed, isPlaying, mode, palette]);

  // ==========================================================================
  // 3. D3 Chord Geometry Memo
  // ==========================================================================
  const chordLayout = useMemo(() => {
    const chordGen = d3.chord().padAngle(0.055).sortSubgroups(d3.descending);
    const chords = chordGen(CHORD_MATRIX);
    const outerRadius = 148;
    const innerRadius = 132;
    const arcGen = d3.arc<d3.ChordGroup>().innerRadius(innerRadius).outerRadius(outerRadius);
    const rawRibbonGen = d3.ribbon<d3.Chord, d3.ChordSubgroup>().radius(innerRadius - 3);
    const ribbonGen = rawRibbonGen as unknown as (d: d3.Chord) => string | null;
    return { chords, arcGen, ribbonGen };
  }, []);

  // ==========================================================================
  // 4. D3 Sunburst Geometry Memo
  // ==========================================================================
  const sunburstPaths = useMemo(() => {
    const ringRadii: Array<[number, number]> = [
      [42, 82],
      [86, 126],
      [130, 168],
    ];
    return SUNBURST_SEGMENTS.map((seg) => {
      const [ir, or] = ringRadii[seg.ring];
      const startAngle = seg.startFrac * Math.PI * 2 + 0.025;
      const endAngle = seg.endFrac * Math.PI * 2 - 0.025;
      const arc = d3
        .arc<unknown>()
        .innerRadius(ir)
        .outerRadius(or)
        .startAngle(startAngle)
        .endAngle(endAngle)
        .cornerRadius(4);
      const midAngle = (startAngle + endAngle) / 2 - Math.PI / 2;
      const labelR = (ir + or) / 2;
      return {
        seg,
        d: arc({}) || '',
        lx: Math.cos(midAngle) * labelR,
        ly: Math.sin(midAngle) * labelR,
      };
    });
  }, []);

  const selectedSunburst = useMemo(
    () => SUNBURST_SEGMENTS.find((s) => s.id === selectedSunburstId) || SUNBURST_SEGMENTS[0],
    [selectedSunburstId]
  );

  // ==========================================================================
  // Export Helpers (PNG for Canvas / SVG for Vector D3)
  // ==========================================================================
  const handleExportGraphic = () => {
    const stamp = new Date().toISOString().slice(0, 10);
    if (mode === 'packet_canvas' || mode === 'spectral_waterfall') {
      const canvas =
        mode === 'packet_canvas' ? packetCanvasRef.current : waterfallCanvasRef.current;
      if (!canvas) return;
      const url = canvas.toDataURL('image/png');
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-${mode}-${stamp}.png`;
      a.click();
      return;
    }

    const svgEl = mode === 'chord_d3' ? chordSvgRef.current : sunburstSvgRef.current;
    if (!svgEl) return;
    const serializer = new XMLSerializer();
    const raw = serializer.serializeToString(svgEl);
    const blob = new Blob([raw], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-${mode}-${stamp}.svg`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      data-testid="sovereign-graphics-command-suite"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5"
    >
      {/* Header + Mode Switcher */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-cyan-300">
            <Sparkles className="w-4 h-4 shrink-0" />
            <span>SOVEREIGN GRAPHICS &amp; VISUAL TELEMETRY ENGINE</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">
              Three.js WebGL 3D · 60fps Canvas · D3 Chord · Spectral Waterfall · Sunburst · Black Ops Radar
            </span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            {isFr
              ? 'Studio Graphique 6 Moteurs — 3D WebGL, Flux Noyau, Accords D3, Spectrogramme, Sunburst & Radar Black Ops'
              : '6-Engine Real-Time Visual Graphics Studio — 3D WebGL Core, Kernel Flow, D3 Chord, Waterfall, Sunburst & Black Ops Radar'}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs shrink-0">
          {(mode === 'packet_canvas' || mode === 'spectral_waterfall') && (
            <>
              <button
                type="button"
                onClick={() => setIsPlaying((v) => !v)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 cursor-pointer"
              >
                {isPlaying ? (
                  <>
                    <Pause className="w-3.5 h-3.5 text-cyan-400" />
                    <span>{isFr ? 'Pause' : 'Pause'}</span>
                  </>
                ) : (
                  <>
                    <Play className="w-3.5 h-3.5 text-emerald-400" />
                    <span>{isFr ? 'Lire' : 'Play'}</span>
                  </>
                )}
              </button>

              <button
                type="button"
                onClick={() => setAttackSurge((v) => !v)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border font-semibold cursor-pointer transition-colors ${
                  attackSurge
                    ? 'bg-rose-950/80 border-rose-600/80 text-rose-200'
                    : 'bg-slate-950 hover:bg-slate-800 border-rose-800/70 text-rose-300'
                }`}
              >
                <Flame className="w-3.5 h-3.5" />
                <span>
                  {attackSurge
                    ? isFr
                      ? 'Pic d’Attaque Actif'
                      : 'Attack Surge ON'
                    : isFr
                      ? 'Simuler Pic DDoS'
                      : 'Simulate Surge'}
                </span>
              </button>
            </>
          )}

          {mode !== 'webgl_3d' && mode !== 'blackops_radar' && (
            <button
              type="button"
              onClick={handleExportGraphic}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold cursor-pointer transition-colors"
            >
              {mode === 'packet_canvas' || mode === 'spectral_waterfall' ? (
                <>
                  <Camera className="w-3.5 h-3.5" />
                  <span>{isFr ? 'Capturer PNG' : 'Snapshot PNG'}</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5" />
                  <span>{isFr ? 'Exporter SVG' : 'Export SVG'}</span>
                </>
              )}
            </button>
          )}
        </div>
      </div>

      {/* 6 Graphics Mode Tabs */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-xl w-fit">
          {(
            [
              {
                id: 'webgl_3d',
                labelEn: '01. 3D WebGL Core',
                labelFr: '01. Cœur 3D WebGL',
                icon: Box,
              },
              {
                id: 'packet_canvas',
                labelEn: '02. Packet Flow (60fps)',
                labelFr: '02. Flux Paquets (60fps)',
                icon: Activity,
              },
              {
                id: 'chord_d3',
                labelEn: '03. Enclave Chord (D3)',
                labelFr: '03. Accords D3',
                icon: Radio,
              },
              {
                id: 'spectral_waterfall',
                labelEn: '04. Spectral Waterfall',
                labelFr: '04. Spectrogramme',
                icon: Waves,
              },
              {
                id: 'sunburst_svg',
                labelEn: '05. Defense Sunburst',
                labelFr: '05. Sunburst Défense',
                icon: Layers,
              },
              {
                id: 'blackops_radar',
                labelEn: '06. Black Ops Radar',
                labelFr: '06. Radar Black Ops',
                icon: EyeOff,
              },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = mode === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setMode(tab.id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-xs font-mono transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? tab.id === 'blackops_radar'
                      ? 'bg-emerald-950/90 text-emerald-200 border border-emerald-600/70 font-semibold'
                      : 'bg-cyan-950/90 text-cyan-200 border border-cyan-600/70 font-semibold'
                    : 'text-slate-400 hover:text-slate-200 border border-transparent'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{isFr ? tab.labelFr : tab.labelEn}</span>
              </button>
            );
          })}
        </div>

        {/* Dynamic Sub-Controls */}
        {mode === 'packet_canvas' && (
          <div className="flex items-center gap-3 text-xs font-mono text-slate-300">
            <label className="text-slate-400">{isFr ? 'Vitesse' : 'Speed'}</label>
            <input
              type="range"
              min={0.5}
              max={2.4}
              step={0.1}
              value={flowSpeed}
              onChange={(e) => setFlowSpeed(Number(e.target.value))}
              className="w-24 accent-cyan-400 cursor-pointer"
            />
            <span className="tabular-nums text-cyan-300">{flowSpeed.toFixed(1)}x</span>
          </div>
        )}

        {mode === 'spectral_waterfall' && (
          <div className="flex items-center gap-1 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'cyan', label: 'Cyber Cyan' },
                { id: 'blackops', label: 'BlackOps Stealth' },
                { id: 'thermal', label: 'Thermal Plasma' },
                { id: 'emerald', label: 'Phosphor Green' },
              ] as const
            ).map((p) => (
              <button
                key={p.id}
                type="button"
                onClick={() => setPalette(p.id)}
                className={`px-2 py-1 rounded cursor-pointer whitespace-nowrap ${
                  palette === p.id
                    ? p.id === 'blackops'
                      ? 'bg-emerald-950 text-emerald-200 font-semibold'
                      : 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {p.label}
              </button>
            ))}
          </div>
        )}
      </div>

      {/* =================================================================== */}
      {/* VIEW 0: 3D WEBGL SOVEREIGN CYBER-CORE (THREE.JS PBR + INSTANCED)    */}
      {/* =================================================================== */}
      {mode === 'webgl_3d' && <SovereignWebGlCyberCore3D />}

      {/* =================================================================== */}
      {/* VIEW 1: 60fps KERNEL PACKET FLOW CANVAS                             */}
      {/* =================================================================== */}
      {mode === 'packet_canvas' && (
        <div className="space-y-3">
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 font-mono text-xs tabular-nums">
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400 uppercase">Forwarded Wire-Rate</div>
              <div className="text-base font-bold text-cyan-300">{packetStats.forwardedMpps} Mpps</div>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400 uppercase">XDP / PF Dropped</div>
              <div className="text-base font-bold text-rose-400">{packetStats.droppedMpps} Mpps</div>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400 uppercase">PQC + QKD Share</div>
              <div className="text-base font-bold text-purple-300">{packetStats.pqcSharePct}%</div>
            </div>
            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
              <div className="text-[10px] text-slate-400 uppercase">Active Fleet Nodes</div>
              <div className="text-base font-bold text-emerald-300">
                {firewalls.length || 12} FW · {telemetryEvents.length || 48} Events
              </div>
            </div>
          </div>

          <div className="rounded-xl overflow-hidden border border-slate-800 bg-slate-950">
            <canvas
              ref={packetCanvasRef}
              className="w-full h-[300px] sm:h-[340px] block"
              aria-label="Real-time 60fps kernel packet flow and XDP/PF drop visualizer"
            />
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* VIEW 2: D3 CROSS-ENCLAVE CHORD DIAGRAM                              */}
      {/* =================================================================== */}
      {mode === 'chord_d3' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-center">
          <div className="xl:col-span-7 flex justify-center bg-slate-950 border border-slate-800 rounded-xl p-4">
            <svg
              ref={chordSvgRef}
              viewBox="-195 -195 390 390"
              className="w-full max-w-[390px] h-auto"
              role="img"
              aria-label="Interactive D3 cross-enclave traffic and threat chord diagram"
            >
              <rect x="-195" y="-195" width="390" height="390" fill="#020617" />
              {/* Ribbons */}
              <g>
                {chordLayout.chords.map((c, idx) => {
                  const isHighlighted =
                    activeChordIdx === null ||
                    c.source.index === activeChordIdx ||
                    c.target.index === activeChordIdx;
                  return (
                    <path
                      key={`rib-${idx}`}
                      d={chordLayout.ribbonGen(c) || ''}
                      fill={CHORD_ZONES[c.source.index].color}
                      fillOpacity={isHighlighted ? 0.52 : 0.08}
                      stroke={CHORD_ZONES[c.source.index].color}
                      strokeOpacity={isHighlighted ? 0.8 : 0.12}
                      strokeWidth={0.8}
                      className="transition-opacity duration-200"
                    />
                  );
                })}
              </g>

              {/* Outer Enclave Group Arcs */}
              <g>
                {chordLayout.chords.groups.map((grp) => {
                  const zone = CHORD_ZONES[grp.index];
                  const midAngle = (grp.startAngle + grp.endAngle) / 2 - Math.PI / 2;
                  const lx = Math.cos(midAngle) * 168;
                  const ly = Math.sin(midAngle) * 168;
                  const active = activeChordIdx === grp.index;
                  return (
                    <g
                      key={zone.name}
                      onMouseEnter={() => setActiveChordIdx(grp.index)}
                      onMouseLeave={() => setActiveChordIdx(null)}
                      onClick={() =>
                        setActiveChordIdx((curr) => (curr === grp.index ? null : grp.index))
                      }
                      className="cursor-pointer"
                    >
                      <path
                        d={chordLayout.arcGen(grp) || ''}
                        fill={zone.color}
                        fillOpacity={activeChordIdx === null || active ? 0.95 : 0.3}
                        stroke="#020617"
                        strokeWidth={1.5}
                      />
                      <text
                        x={lx}
                        y={ly}
                        textAnchor="middle"
                        dominantBaseline="middle"
                        fill={active ? '#f8fafc' : '#cbd5e1'}
                        fontSize="8.5"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {zone.short}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>

          <div className="xl:col-span-5 space-y-2.5">
            <div className="text-xs font-mono text-slate-400">
              {isFr
                ? 'Survolez ou cliquez sur une enclave pour isoler ses flux chiffrés (Gbps) :'
                : 'Hover or click any sovereign enclave to isolate directional Gbps tunnels:'}
            </div>
            {CHORD_ZONES.map((z, idx) => {
              const outboundGbps = CHORD_MATRIX[idx].reduce((a, b) => a + b, 0);
              const isSelected = activeChordIdx === idx;
              return (
                <button
                  key={z.name}
                  type="button"
                  onMouseEnter={() => setActiveChordIdx(idx)}
                  onMouseLeave={() => setActiveChordIdx(null)}
                  onClick={() => setActiveChordIdx((curr) => (curr === idx ? null : idx))}
                  className={`w-full text-left p-3 rounded-xl border font-mono text-xs transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-slate-800 border-cyan-500/70'
                      : 'bg-slate-950 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-bold text-slate-100 inline-flex items-center gap-2">
                      <span
                        className="w-2.5 h-2.5 rounded-sm shrink-0"
                        style={{ backgroundColor: z.color }}
                      />
                      <span>{z.name}</span>
                    </span>
                    <span className="text-cyan-300 font-bold tabular-nums">{outboundGbps} Gbps</span>
                  </div>
                  <div className="flex items-center justify-between gap-2 text-[10px] text-slate-400 mt-1">
                    <span>{z.cipher}</span>
                    <span className="text-rose-300 tabular-nums">
                      {z.blockedPerMin.toLocaleString()} drops/min
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* VIEW 3: REAL-TIME SPECTRAL WATERFALL & OSCILLOSCOPE                 */}
      {/* =================================================================== */}
      {mode === 'spectral_waterfall' && (
        <div className="space-y-3">
          <div className="rounded-xl overflow-hidden border border-slate-800 bg-slate-950">
            <canvas
              ref={waterfallCanvasRef}
              className="w-full h-[300px] sm:h-[340px] block"
              aria-label="Real-time protocol spectrum waterfall and oscilloscope anomaly visualizer"
            />
          </div>
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span>
              {isFr
                ? 'Spectrogramme 2D défilant en continu sur 6 bandes protocolaires (TLS, WireGuard, BGP, BFD, DNSSEC, MPLS 0x8847)'
                : 'Continuous scrolling 2D spectrogram across 6 sovereign protocol bands (TLS, WireGuard, BGP, BFD, DNSSEC, MPLS 0x8847)'}
            </span>
            <span className={attackSurge ? 'text-rose-400 font-bold' : 'text-emerald-400'}>
              {attackSurge ? 'SYN / DNS AMPLIFICATION SPIKE DETECTED' : 'BASELINE SPECTRUM NOMINAL'}
            </span>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* VIEW 4: D3 CONCENTRIC DEFENSE-IN-DEPTH SUNBURST                     */}
      {/* =================================================================== */}
      {mode === 'sunburst_svg' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-center">
          <div className="xl:col-span-6 flex justify-center bg-slate-950 border border-slate-800 rounded-xl p-4">
            <svg
              ref={sunburstSvgRef}
              viewBox="-185 -185 370 370"
              className="w-full max-w-[370px] h-auto"
              role="img"
              aria-label="Concentric Defense-in-Depth and Kill-Chain Sunburst Graphic"
            >
              <rect x="-185" y="-185" width="370" height="370" fill="#020617" />
              <circle cx="0" cy="0" r="36" fill="#0f172a" stroke="#334155" strokeWidth="1.2" />
              <text
                x="0"
                y="-4"
                textAnchor="middle"
                fill="#22d3ee"
                fontSize="11"
                fontFamily="monospace"
                fontWeight="bold"
              >
                96.4%
              </text>
              <text
                x="0"
                y="10"
                textAnchor="middle"
                fill="#94a3b8"
                fontSize="7.5"
                fontFamily="monospace"
              >
                POSTURE
              </text>

              {sunburstPaths.map(({ seg, d, lx, ly }) => {
                const active = seg.id === selectedSunburst.id;
                return (
                  <g
                    key={seg.id}
                    onMouseEnter={() => setSelectedSunburstId(seg.id)}
                    onClick={() => setSelectedSunburstId(seg.id)}
                    className="cursor-pointer"
                  >
                    <path
                      d={d}
                      fill={seg.color}
                      fillOpacity={active ? 0.92 : 0.48}
                      stroke={active ? '#f8fafc' : '#020617'}
                      strokeWidth={active ? 1.8 : 1.2}
                    />
                    <text
                      x={lx}
                      y={ly}
                      textAnchor="middle"
                      dominantBaseline="middle"
                      fill="#f8fafc"
                      fontSize="7.8"
                      fontFamily="monospace"
                      fontWeight="bold"
                      pointerEvents="none"
                    >
                      {seg.label}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div className="xl:col-span-6 space-y-4">
            <div className="p-4 rounded-xl bg-slate-950 border border-cyan-800/60 space-y-2">
              <div className="flex items-center justify-between gap-2 font-mono text-xs">
                <span className="text-cyan-300 font-bold flex items-center gap-1.5">
                  <ShieldAlert className="w-4 h-4" />
                  <span>{selectedSunburst.label}</span>
                </span>
                <span className="text-emerald-300 font-bold tabular-nums">
                  {selectedSunburst.score}% {isFr ? 'Confinement' : 'Containment'}
                </span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {isFr ? selectedSunburst.detailFr : selectedSunburst.detailEn}
              </p>
              <div className="text-[10px] font-mono text-slate-500">
                {selectedSunburst.ring === 0
                  ? isFr
                    ? 'Anneau Interne · Identité, PQC & Preuves'
                    : 'Inner Ring · Identity, PQC & Custody'
                  : selectedSunburst.ring === 1
                    ? isFr
                      ? 'Anneau Médian · Noyau PF/XDP, Edge LSR & QoS'
                      : 'Middle Ring · PF/XDP Kernel, Edge LSR & QoS'
                    : isFr
                      ? 'Anneau Externe · Périmètre BGP/RPKI, DNSSEC, IPS & SOAR'
                      : 'Outer Ring · BGP/RPKI Perimeter, DNSSEC, IPS & SOAR'}
              </div>
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 gap-2 font-mono text-[11px]">
              {SUNBURST_SEGMENTS.map((seg) => (
                <button
                  key={seg.id}
                  type="button"
                  onClick={() => setSelectedSunburstId(seg.id)}
                  className={`p-2 rounded-lg border text-left transition-colors cursor-pointer ${
                    seg.id === selectedSunburst.id
                      ? 'bg-slate-800 border-cyan-500/70 text-slate-100'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <div className="flex items-center justify-between gap-1">
                    <span className="truncate font-semibold">{seg.label}</span>
                    <span className="text-emerald-400 tabular-nums">{seg.score}%</span>
                  </div>
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* =================================================================== */}
      {/* VIEW 5: BLACK OPS TACTICAL RADAR, ENGAGE MESH & EMCON SCOPE        */}
      {/* =================================================================== */}
      {mode === 'blackops_radar' && (
        <BlackOpsTacticalVisualEngine
          emconPosture={attackSurge ? 'HONEY_SINKHOLE' : 'COVERT_SILENT_DROP'}
          wormCustodyEnabled
          infoconLevel={attackSurge ? 1 : 2}
        />
      )}
    </section>
  );
};
