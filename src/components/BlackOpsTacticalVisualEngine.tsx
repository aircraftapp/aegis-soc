import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Activity,
  Camera,
  Download,
  Flame,
  Network,
  Pause,
  Play,
  Radar,
  ShieldAlert,
  Sparkles,
  Waves,
} from 'lucide-react';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';

export type BlackOpsEmconPosture =
  | 'ACTIVE_REJECT'
  | 'COVERT_SILENT_DROP'
  | 'HONEY_SINKHOLE'
  | 'DECEPTIVE_TARPIT';

export interface BlackOpsVisualDecoy {
  id: string;
  codename: string;
  protocol: string;
  lureEndpoint: string;
  mitreEngage: string;
  status: 'ARMED' | 'TRIPPED';
  tripsCount: number;
}

export interface BlackOpsVisualSinkholeEntry {
  id: string;
  indicator: string;
  asn: string;
  severity: string;
  sinkholeIp: string;
  capturedAt: string;
}

type VisualLensId = 'radar_sinkhole' | 'deception_mesh' | 'emcon_spectrum';

interface BlackOpsTacticalVisualEngineProps {
  emconPosture?: BlackOpsEmconPosture;
  decoys?: BlackOpsVisualDecoy[];
  sinkholedEntries?: BlackOpsVisualSinkholeEntry[];
  wormCustodyEnabled?: boolean;
  infoconLevel?: 1 | 2 | 3 | 4 | 5;
  lastTripTick?: number;
  compact?: boolean;
  onTriggerPulse?: () => void;
}

const DEFAULT_DECOYS: BlackOpsVisualDecoy[] = [
  {
    id: 'dec-ssh-bastion',
    codename: 'MIRAGE-GATE',
    protocol: 'SSH-2.0 / OpenSSH Canary',
    lureEndpoint: '10.99.250.14:2222',
    mitreEngage: 'EAC0011 · Decoy System',
    status: 'ARMED',
    tripsCount: 2,
  },
  {
    id: 'dec-pam-token',
    codename: 'GHOST-KEY',
    protocol: 'PAM Break-Glass Honey Token',
    lureEndpoint: 'ldap://pam-canary.internal',
    mitreEngage: 'EAC0015 · Lure Credentials',
    status: 'TRIPPED',
    tripsCount: 4,
  },
  {
    id: 'dec-ot-plc',
    codename: 'PHANTOM-PLC',
    protocol: 'Modbus/TCP + S7comm Decoy',
    lureEndpoint: '172.18.240.102:502',
    mitreEngage: 'EAC0019 · Industrial Honey-PLC',
    status: 'ARMED',
    tripsCount: 1,
  },
  {
    id: 'dec-s3-vault',
    codename: 'BLACK-MIRROR',
    protocol: 'SMB3 / S3 M&A Honey-Share',
    lureEndpoint: 's3://vault-canary-eu-fr',
    mitreEngage: 'EAC0022 · Decoy Data Artifact',
    status: 'ARMED',
    tripsCount: 1,
  },
];

interface MeshNode {
  id: string;
  col: 0 | 1 | 2 | 3;
  row: number;
  label: string;
  sub: string;
  color: string;
  detail: string;
}

interface MeshEdge {
  from: string;
  to: string;
  label: string;
  color: string;
}

export const BlackOpsTacticalVisualEngine: React.FC<BlackOpsTacticalVisualEngineProps> = ({
  emconPosture = 'COVERT_SILENT_DROP',
  decoys = DEFAULT_DECOYS,
  sinkholedEntries = [],
  wormCustodyEnabled = true,
  infoconLevel = 2,
  lastTripTick = 0,
  compact = false,
  onTriggerPulse,
}) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [lens, setLens] = useState<VisualLensId>('radar_sinkhole');
  const [isPlaying, setIsPlaying] = useState<boolean>(true);
  const [surgeDrill, setSurgeDrill] = useState<boolean>(false);
  const [selectedMeshNodeId, setSelectedMeshNodeId] = useState<string>('gw-obsd');
  const [radarStats, setRadarStats] = useState({
    stealthDbm: -98.4,
    capturedBeacons: 14,
    tarpitHeld: 42,
    zeroLeakPct: 99.94,
  });

  const radarCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const spectrumCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const meshSvgRef = useRef<SVGSVGElement | null>(null);
  const shockwaveRef = useRef<number>(0);

  // Respect prefers-reduced-motion
  useEffect(() => {
    if (typeof window === 'undefined' || !window.matchMedia) return;
    if (window.matchMedia('(prefers-reduced-motion: reduce)').matches) {
      setIsPlaying(false);
    }
  }, []);

  useEffect(() => {
    if (lastTripTick > 0) {
      shockwaveRef.current = 1.0;
    }
  }, [lastTripTick]);

  // =========================================================================
  // LENS 1: 60fps Tactical Phosphor Radar & Kinetic Sinkhole Interception
  // =========================================================================
  useEffect(() => {
    if (lens !== 'radar_sinkhole') return;
    const canvas = radarCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = 920;
    const height = compact ? 310 : 360;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    const cx = width * 0.34;
    const cy = height * 0.52;
    const maxR = Math.min(height * 0.42, 146);

    interface RadarContact {
      angle: number;
      radiusFrac: number;
      speed: number;
      severity: 'critical' | 'high' | 'decoy';
      label: string;
      progress: number;
      divertPhase: number;
    }

    const baseLabels = [
      ...(sinkholedEntries.slice(0, 4).map((s) => s.asn || s.indicator)),
      'AS202425 · C2',
      'AS49505 · SCAN',
      'MIRAGE-GATE',
      'GHOST-KEY',
      'PHANTOM-PLC',
      'AS9009 · TOR',
    ];

    const contacts: RadarContact[] = Array.from({ length: 12 }, (_, idx) => ({
      angle: (idx / 12) * Math.PI * 2 + (idx % 3) * 0.19,
      radiusFrac: 0.45 + ((idx * 17) % 50) / 100,
      speed: 0.0022 + (idx % 4) * 0.0009,
      severity: idx % 4 === 0 ? 'critical' : idx % 3 === 0 ? 'decoy' : 'high',
      label: baseLabels[idx % baseLabels.length],
      progress: (idx * 0.13) % 1,
      divertPhase: (idx * 0.27) % 1,
    }));

    let sweepAngle = 0;
    let frame = 0;
    let rafId = 0;

    const sinkholeX = width * 0.81;
    const sinkholeY = height * 0.34;
    const wormX = width * 0.81;
    const wormY = height * 0.72;

    const bgHex = isSocLight ? '#f8fafc' : '#020612';
    const gridColor = isSocLight ? 'rgba(15, 23, 42, 0.08)' : 'rgba(16, 185, 129, 0.14)';
    const ringTextColor = isSocLight ? '#475569' : '#64748b';
    const primaryInk = isSocLight ? '#0f172a' : '#e2e8f0';
    const boxBg = isSocLight ? 'rgba(255, 255, 255, 0.94)' : 'rgba(6, 13, 27, 0.92)';

    const postureColor =
      emconPosture === 'COVERT_SILENT_DROP'
        ? '#10b981'
        : emconPosture === 'HONEY_SINKHOLE'
          ? '#a855f7'
          : emconPosture === 'DECEPTIVE_TARPIT'
            ? '#f59e0b'
            : '#f43f5e';

    const drawFrame = () => {
      frame += 1;
      if (isPlaying) {
        sweepAngle = (sweepAngle + (surgeDrill ? 0.044 : 0.024)) % (Math.PI * 2);
        if (shockwaveRef.current > 0) {
          shockwaveRef.current = Math.max(0, shockwaveRef.current - 0.015);
        }
      }

      ctx.fillStyle = bgHex;
      ctx.fillRect(0, 0, width, height);

      // Subtle tactical crosshair grid
      ctx.strokeStyle = gridColor;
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

      // Concentric radar range rings
      const rings = [
        { frac: 1.0, label: 'WAN EDGE' },
        { frac: 0.74, label: 'EMCON GATE' },
        { frac: 0.48, label: 'CANARY MESH' },
        { frac: 0.22, label: 'CORE' },
      ];
      rings.forEach((rg) => {
        ctx.strokeStyle =
          rg.frac === 0.74
            ? postureColor
            : isSocLight
              ? 'rgba(15, 23, 42, 0.16)'
              : 'rgba(16, 185, 129, 0.24)';
        ctx.lineWidth = rg.frac === 0.74 ? 1.8 : 1;
        ctx.setLineDash(rg.frac === 0.48 ? [4, 4] : []);
        ctx.beginPath();
        ctx.arc(cx, cy, maxR * rg.frac, 0, Math.PI * 2);
        ctx.stroke();
      });
      ctx.setLineDash([]);

      // Radar axis lines & azimuth degrees
      ctx.strokeStyle = isSocLight ? 'rgba(15, 23, 42, 0.12)' : 'rgba(16, 185, 129, 0.18)';
      ctx.lineWidth = 1;
      [0, Math.PI / 2, Math.PI, (3 * Math.PI) / 2].forEach((ang, idx) => {
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.lineTo(cx + Math.cos(ang) * (maxR + 10), cy + Math.sin(ang) * (maxR + 10));
        ctx.stroke();
        const degLabels = ['090°', '180°', '270°', '000°'];
        ctx.fillStyle = ringTextColor;
        ctx.font = '600 9px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.textAlign = 'center';
        ctx.fillText(
          degLabels[idx],
          cx + Math.cos(ang) * (maxR + 20),
          cy + Math.sin(ang) * (maxR + 20) + 3
        );
      });

      // Sweeping phosphor wedge cone
      const wedgeSteps = 16;
      const wedgeSpan = 0.72;
      for (let s = 0; s < wedgeSteps; s++) {
        const a0 = sweepAngle - ((s + 1) / wedgeSteps) * wedgeSpan;
        const a1 = sweepAngle - (s / wedgeSteps) * wedgeSpan;
        const alpha = (1 - s / wedgeSteps) * (isSocLight ? 0.16 : 0.24);
        ctx.fillStyle =
          emconPosture === 'HONEY_SINKHOLE'
            ? `rgba(168, 85, 247, ${alpha.toFixed(3)})`
            : emconPosture === 'DECEPTIVE_TARPIT'
              ? `rgba(245, 158, 11, ${alpha.toFixed(3)})`
              : emconPosture === 'ACTIVE_REJECT'
                ? `rgba(244, 63, 94, ${alpha.toFixed(3)})`
                : `rgba(16, 185, 129, ${alpha.toFixed(3)})`;
        ctx.beginPath();
        ctx.moveTo(cx, cy);
        ctx.arc(cx, cy, maxR, a0, a1);
        ctx.closePath();
        ctx.fill();
      }

      // Leading radar sweep beam
      ctx.strokeStyle = postureColor;
      ctx.lineWidth = 2;
      ctx.beginPath();
      ctx.moveTo(cx, cy);
      ctx.lineTo(cx + Math.cos(sweepAngle) * maxR, cy + Math.sin(sweepAngle) * maxR);
      ctx.stroke();

      // Canary Tripwire Detonation Shockwave
      if (shockwaveRef.current > 0) {
        const sr = (1 - shockwaveRef.current) * maxR * 1.15;
        ctx.strokeStyle = `rgba(244, 63, 94, ${shockwaveRef.current.toFixed(2)})`;
        ctx.lineWidth = 2.6;
        ctx.beginPath();
        ctx.arc(cx, cy, sr, 0, Math.PI * 2);
        ctx.stroke();
      }

      // Draw Shadow-Sinkhole & WORM PCAP Vault Nodes on Right Side
      const drawRightBox = (
        x: number,
        y: number,
        title: string,
        sub1: string,
        sub2: string,
        accent: string
      ) => {
        const bw = 248;
        const bh = 86;
        ctx.fillStyle = boxBg;
        ctx.strokeStyle = accent;
        ctx.lineWidth = 1.6;
        ctx.beginPath();
        ctx.roundRect(x - bw / 2, y - bh / 2, bw, bh, 10);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = accent;
        ctx.font = '700 11px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.textAlign = 'left';
        ctx.fillText(title, x - bw / 2 + 14, y - 16);

        ctx.fillStyle = primaryInk;
        ctx.font = '600 10px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.fillText(sub1, x - bw / 2 + 14, y + 4);

        ctx.fillStyle = ringTextColor;
        ctx.font = '500 9.5px ui-monospace, SFMono-Regular, Menlo, monospace';
        ctx.fillText(sub2, x - bw / 2 + 14, y + 22);
      };

      const trippedCount = decoys.filter((d) => d.status === 'TRIPPED').length;
      drawRightBox(
        sinkholeX,
        sinkholeY,
        emconPosture === 'HONEY_SINKHOLE'
          ? 'SHADOW-SINKHOLE · 198.18.0.66'
          : emconPosture === 'DECEPTIVE_TARPIT'
            ? 'DECEPTIVE TCP TARPIT · WIN=0'
            : emconPosture === 'COVERT_SILENT_DROP'
              ? 'EMCON BLACK-HOLE · ZERO ECHO'
              : 'ACTIVE REJECT · RST/ICMP',
        `${sinkholedEntries.length + 12} C2 Flows Diverted · ${trippedCount}/${decoys.length} Canaries Tripped`,
        `INFOCON ${infoconLevel} · MITRE Engage Deception Mesh`,
        postureColor
      );

      drawRightBox(
        wormX,
        wormY,
        wormCustodyEnabled ? 'WORM PCAP VAULT · SEALED' : 'WORM PCAP VAULT · STANDBY',
        'SHA-256 Chain-of-Custody · RFC 3161',
        'OpenBSD pflog0 · FreeBSD IPFW · Linux eBPF',
        wormCustodyEnabled ? '#10b981' : '#f59e0b'
      );

      // Conduit from Sinkhole -> WORM Vault
      ctx.strokeStyle = wormCustodyEnabled
        ? 'rgba(16, 185, 129, 0.55)'
        : 'rgba(245, 158, 11, 0.35)';
      ctx.lineWidth = 1.6;
      ctx.setLineDash([5, 4]);
      ctx.beginPath();
      ctx.moveTo(sinkholeX, sinkholeY + 43);
      ctx.lineTo(wormX, wormY - 43);
      ctx.stroke();
      ctx.setLineDash([]);

      // Moving custody packet along Sinkhole -> WORM conduit
      if (wormCustodyEnabled) {
        const ct = (frame * 0.015) % 1;
        const cyDot = sinkholeY + 43 + ct * (wormY - 43 - (sinkholeY + 43));
        ctx.fillStyle = '#10b981';
        ctx.beginPath();
        ctx.arc(sinkholeX, cyDot, 3.6, 0, Math.PI * 2);
        ctx.fill();
      }

      // Render Contacts + Kinetic Interception Arcs
      contacts.forEach((c, idx) => {
        if (isPlaying) {
          const speedMult =
            emconPosture === 'DECEPTIVE_TARPIT' ? 0.25 : surgeDrill ? 1.85 : 1.0;
          c.angle = (c.angle + c.speed * speedMult) % (Math.PI * 2);
          c.divertPhase = (c.divertPhase + 0.012 * speedMult) % 1;
        }

        const r = maxR * c.radiusFrac;
        const px = cx + Math.cos(c.angle) * r;
        const py = cy + Math.sin(c.angle) * r;

        // Compute angular proximity to sweep beam for phosphor persistence glow
        let deltaAng = (sweepAngle - c.angle + Math.PI * 2) % (Math.PI * 2);
        const pingIntensity = deltaAng < 0.9 ? 1 - deltaAng / 0.9 : 0.22;

        const dotColor =
          c.severity === 'critical'
            ? '#fb7185'
            : c.severity === 'decoy'
              ? '#a855f7'
              : '#f59e0b';

        // Kinetic interception arc from high/critical contacts into the right Sinkhole/EMCON box
        if (idx % 2 === 0) {
          const ctrlX = cx + maxR + 60;
          const ctrlY = (py + sinkholeY) * 0.5 - 24;
          ctx.strokeStyle =
            emconPosture === 'COVERT_SILENT_DROP'
              ? `rgba(16, 185, 129, ${(0.18 + pingIntensity * 0.28).toFixed(2)})`
              : emconPosture === 'HONEY_SINKHOLE'
                ? `rgba(168, 85, 247, ${(0.22 + pingIntensity * 0.36).toFixed(2)})`
                : emconPosture === 'DECEPTIVE_TARPIT'
                  ? `rgba(245, 158, 11, ${(0.22 + pingIntensity * 0.34).toFixed(2)})`
                  : `rgba(244, 63, 94, ${(0.2 + pingIntensity * 0.35).toFixed(2)})`;
          ctx.lineWidth = 1.25;
          ctx.beginPath();
          ctx.moveTo(px, py);
          ctx.quadraticCurveTo(ctrlX, ctrlY, sinkholeX - 124, sinkholeY);
          ctx.stroke();

          // Traveling intercepted packet photon on quadratic curve
          const t = c.divertPhase;
          const inv = 1 - t;
          const bx = inv * inv * px + 2 * inv * t * ctrlX + t * t * (sinkholeX - 124);
          const by = inv * inv * py + 2 * inv * t * ctrlY + t * t * sinkholeY;
          ctx.fillStyle = postureColor;
          ctx.beginPath();
          ctx.arc(bx, by, 2.8, 0, Math.PI * 2);
          ctx.fill();
        }

        // Contact glow halo
        ctx.fillStyle = dotColor;
        ctx.globalAlpha = pingIntensity * 0.35;
        ctx.beginPath();
        ctx.arc(px, py, 9 + pingIntensity * 4, 0, Math.PI * 2);
        ctx.fill();

        // Core blip
        ctx.globalAlpha = 0.45 + pingIntensity * 0.55;
        ctx.beginPath();
        ctx.arc(px, py, c.severity === 'critical' ? 4.2 : 3.4, 0, Math.PI * 2);
        ctx.fill();

        // Crisp tactical label for freshly swept targets
        if (pingIntensity > 0.55 || idx < 3) {
          ctx.globalAlpha = Math.min(1, pingIntensity + 0.3);
          ctx.fillStyle = primaryInk;
          ctx.font = '600 9px ui-monospace, SFMono-Regular, Menlo, monospace';
          ctx.textAlign = 'left';
          ctx.fillText(c.label, px + 8, py + 3);
        }
        ctx.globalAlpha = 1;
      });

      // Center core marker
      ctx.fillStyle = postureColor;
      ctx.beginPath();
      ctx.arc(cx, cy, 5, 0, Math.PI * 2);
      ctx.fill();

      // Top-left canvas tactical legend
      ctx.fillStyle = primaryInk;
      ctx.font = '700 10px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.textAlign = 'left';
      ctx.fillText(`BLACK OPS RADAR // ${emconPosture.replace(/_/g, ' ')}`, 16, 20);
      ctx.fillStyle = ringTextColor;
      ctx.font = '500 9.5px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText(
        `SWEEP ${(sweepAngle * (180 / Math.PI)).toFixed(0).padStart(3, '0')}° · ZERO-LEAKAGE EMCON`,
        16,
        34
      );

      if (frame % 48 === 0 && isPlaying) {
        setRadarStats({
          stealthDbm:
            emconPosture === 'ACTIVE_REJECT'
              ? Number((-42.5 + Math.random() * 6).toFixed(1))
              : Number((-98.8 + Math.random() * 1.4).toFixed(1)),
          capturedBeacons: 12 + sinkholedEntries.length + (surgeDrill ? 19 : 0),
          tarpitHeld:
            emconPosture === 'DECEPTIVE_TARPIT'
              ? 184 + Math.floor(Math.random() * 28)
              : 42 + Math.floor(Math.random() * 9),
          zeroLeakPct:
            emconPosture === 'ACTIVE_REJECT'
              ? 61.4
              : Number((99.91 + Math.random() * 0.08).toFixed(2)),
        });
      }

      rafId = window.requestAnimationFrame(drawFrame);
    };

    rafId = window.requestAnimationFrame(drawFrame);
    return () => window.cancelAnimationFrame(rafId);
  }, [compact, decoys, emconPosture, infoconLevel, isPlaying, isSocLight, lens, sinkholedEntries, surgeDrill, wormCustodyEnabled]);

  // =========================================================================
  // LENS 2: Interactive MITRE Engage Deception Mesh (Vector SVG)
  // =========================================================================
  const meshGraph = useMemo(() => {
    const colX = [110, 345, 580, 805];
    const rowY = [78, 152, 226, 300];
    const trippedSet = new Set(decoys.filter((d) => d.status === 'TRIPPED').map((d) => d.codename));

    const nodes: MeshNode[] = [
      // Col 0: Hostile Vectors
      { id: 'src-c2', col: 0, row: 0, label: 'AS202425 C2', sub: 'APT Beacon Vector', color: '#fb7185', detail: 'High-confidence state-nexus C2 infrastructure probing sovereign SSH/TLS gateways.' },
      { id: 'src-scan', col: 0, row: 1, label: 'AS49505 Recon', sub: 'Lateral PAM Spray', color: '#f59e0b', detail: 'Automated credential spray targeting break-glass LDAP/PAM directory tokens.' },
      { id: 'src-ot', col: 0, row: 2, label: 'OT/ICS Probe', sub: 'Modbus / S7 Sweep', color: '#f97316', detail: 'Industrial protocol reconnaissance attempting unauthorized PLC register reads.' },
      { id: 'src-exfil', col: 0, row: 3, label: 'Exfil Channel', sub: 'DNS/S3 Staging', color: '#ef4444', detail: 'Unauthorized staging attempt probing synthetic M&A honey-shares.' },

      // Col 1: MITRE Engage Canaries
      {
        id: 'dec-mirage',
        col: 1,
        row: 0,
        label: 'MIRAGE-GATE',
        sub: trippedSet.has('MIRAGE-GATE') ? 'TRIPPED · ALERT' : 'ARMED · SSH Canary',
        color: trippedSet.has('MIRAGE-GATE') ? '#fb7185' : '#a855f7',
        detail: 'MITRE Engage EAC0011 Decoy SSH Bastion (10.99.250.14:2222) recording attacker keystrokes.',
      },
      {
        id: 'dec-ghost',
        col: 1,
        row: 1,
        label: 'GHOST-KEY',
        sub: trippedSet.has('GHOST-KEY') ? 'TRIPPED · ALERT' : 'ARMED · PAM Lure',
        color: trippedSet.has('GHOST-KEY') ? '#fb7185' : '#a855f7',
        detail: 'MITRE Engage EAC0015 Break-Glass PAM Honey-Token triggering immediate silent quarantine.',
      },
      {
        id: 'dec-plc',
        col: 1,
        row: 2,
        label: 'PHANTOM-PLC',
        sub: trippedSet.has('PHANTOM-PLC') ? 'TRIPPED · ALERT' : 'ARMED · ICS Decoy',
        color: trippedSet.has('PHANTOM-PLC') ? '#fb7185' : '#a855f7',
        detail: 'MITRE Engage EAC0019 Industrial Modbus/S7comm Honey-PLC isolating OT adversaries.',
      },
      {
        id: 'dec-mirror',
        col: 1,
        row: 3,
        label: 'BLACK-MIRROR',
        sub: trippedSet.has('BLACK-MIRROR') ? 'TRIPPED · ALERT' : 'ARMED · Honey-S3',
        color: trippedSet.has('BLACK-MIRROR') ? '#fb7185' : '#a855f7',
        detail: 'MITRE Engage EAC0022 Synthetic M&A Honey-Share with embedded beacon watermarks.',
      },

      // Col 2: Multi-OS EMCON Gateways
      { id: 'gw-obsd', col: 2, row: 0, label: 'OpenBSD PF', sub: 'Silent Drop / rdr-to', color: '#10b981', detail: 'block drop in quick on egress from <blackops_emcon> with zero TCP-RST or ICMP reflection.' },
      { id: 'gw-fbsd', col: 2, row: 1, label: 'FreeBSD IPFW', sub: 'table(66) Stealth', color: '#22d3ee', detail: 'FreeBSD ipfw table(66) silent discard + dummynet tarpit pipe limiting attacker throughput.' },
      { id: 'gw-linux', col: 2, row: 2, label: 'Linux eBPF/nft', sub: 'XDP Wire-Speed', color: '#38bdf8', detail: 'Linux nftables inet blackops_emcon + XDP_DROP at 42.8 Mpps before sk_buff allocation.' },
      { id: 'gw-tarpit', col: 2, row: 3, label: '198.18.0.66', sub: 'Shadow-Sinkhole', color: '#f59e0b', detail: 'Dedicated RFC 2544 honey-sinkhole & TCP Window-Zero tarpit capturing live C2 payloads.' },

      // Col 3: Custody & Coalition Sync
      { id: 'out-worm', col: 3, row: 0, label: 'WORM PCAP', sub: 'SHA-256 Sealed', color: '#10b981', detail: 'Immutable pflog0 / tcpdump forensic evidence sealed with SHA-256 & RFC 3161 timestamps.' },
      { id: 'out-tri', col: 3, row: 1, label: 'Tri-Team Sync', sub: 'Red · Purple · Blue', color: '#c084fc', detail: 'Instant operational dispatch into Red, Purple, and Blue Team consoles for live verification.' },
      { id: 'out-stix', col: 3, row: 2, label: 'STIX / TAXII', sub: 'NATO / CERT-EU', color: '#22d3ee', detail: 'Schema-valid STIX 2.1 indicator bundle signed with ML-DSA-65 for coalition sharing.' },
      { id: 'out-soar', col: 3, row: 3, label: 'Auto SOAR', sub: 'BGP RTBH 65001:666', color: '#f43f5e', detail: 'Autonomous perimeter blocklist synchronization across multi-OS firewall enclaves.' },
    ];

    const edges: MeshEdge[] = [
      { from: 'src-c2', to: 'dec-mirage', label: 'SSH Probe', color: '#fb7185' },
      { from: 'src-scan', to: 'dec-ghost', label: 'LDAP Bind', color: '#f59e0b' },
      { from: 'src-ot', to: 'dec-plc', label: 'FC03/S7', color: '#f97316' },
      { from: 'src-exfil', to: 'dec-mirror', label: 'S3 Get', color: '#ef4444' },
      { from: 'dec-mirage', to: 'gw-obsd', label: 'EMCON', color: '#10b981' },
      { from: 'dec-mirage', to: 'gw-tarpit', label: 'rdr-to', color: '#a855f7' },
      { from: 'dec-ghost', to: 'gw-fbsd', label: 'table(66)', color: '#22d3ee' },
      { from: 'dec-ghost', to: 'gw-obsd', label: 'pfctl', color: '#10b981' },
      { from: 'dec-plc', to: 'gw-linux', label: 'XDP Drop', color: '#38bdf8' },
      { from: 'dec-mirror', to: 'gw-tarpit', label: 'Sinkhole', color: '#f59e0b' },
      { from: 'gw-obsd', to: 'out-worm', label: 'pflog0', color: '#10b981' },
      { from: 'gw-fbsd', to: 'out-tri', label: 'Sync', color: '#c084fc' },
      { from: 'gw-linux', to: 'out-stix', label: 'TAXII', color: '#22d3ee' },
      { from: 'gw-tarpit', to: 'out-worm', label: 'PCAP', color: '#10b981' },
      { from: 'gw-tarpit', to: 'out-soar', label: 'RTBH', color: '#f43f5e' },
    ];

    return { colX, rowY, nodes, edges };
  }, [decoys]);

  const selectedMeshNode = useMemo(
    () => meshGraph.nodes.find((n) => n.id === selectedMeshNodeId) || meshGraph.nodes[0],
    [meshGraph.nodes, selectedMeshNodeId]
  );

  // =========================================================================
  // LENS 3: 60fps EMCON Zero-Leakage Reflection & Tarpit Oscilloscope
  // =========================================================================
  useEffect(() => {
    if (lens !== 'emcon_spectrum') return;
    const canvas = spectrumCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const width = 920;
    const height = compact ? 310 : 350;
    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = width * dpr;
    canvas.height = height * dpr;
    ctx.setTransform(dpr, 0, 0, dpr, 0, 0);

    let phase = 0;
    let rafId = 0;

    const bgHex = isSocLight ? '#f8fafc' : '#020612';
    const gridHex = isSocLight ? 'rgba(15, 23, 42, 0.09)' : 'rgba(30, 41, 59, 0.65)';
    const inkHex = isSocLight ? '#0f172a' : '#e2e8f0';
    const mutedHex = isSocLight ? '#475569' : '#94a3b8';

    const drawScope = () => {
      if (isPlaying) phase += surgeDrill ? 0.12 : 0.065;

      ctx.fillStyle = bgHex;
      ctx.fillRect(0, 0, width, height);

      // Graticule lines
      ctx.strokeStyle = gridHex;
      ctx.lineWidth = 1;
      for (let gx = 46; gx < width; gx += 46) {
        ctx.beginPath();
        ctx.moveTo(gx, 34);
        ctx.lineTo(gx, height - 34);
        ctx.stroke();
      }
      for (let gy = 54; gy < height - 34; gy += 44) {
        ctx.beginPath();
        ctx.moveTo(16, gy);
        ctx.lineTo(width - 16, gy);
        ctx.stroke();
      }

      const midCh1 = height * 0.28;
      const midCh2 = height * 0.56;
      const midCh3 = height * 0.80;

      // CH1: Standard Active Reject (Visible TCP-RST / ICMP Reflection Spikes)
      ctx.strokeStyle = '#fb7185';
      ctx.lineWidth = 1.8;
      ctx.beginPath();
      for (let x = 16; x < width - 16; x += 3) {
        const nx = x * 0.032;
        const spike =
          Math.pow(Math.abs(Math.sin(nx * 1.4 + phase)), 6) * (surgeDrill ? 42 : 28) +
          Math.sin(nx * 4.2 - phase * 1.6) * 7;
        const y = midCh1 - spike + 12;
        if (x === 16) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      // CH2: Black Ops EMCON Zero-Leakage Envelope
      const isStealth = emconPosture !== 'ACTIVE_REJECT';
      ctx.strokeStyle = '#10b981';
      ctx.lineWidth = 2.2;
      ctx.beginPath();
      for (let x = 16; x < width - 16; x += 3) {
        const nx = x * 0.025;
        const amp = isStealth ? 2.2 : 24;
        const y = midCh2 + Math.sin(nx * 2 + phase) * amp + Math.cos(nx * 5 - phase) * (amp * 0.4);
        if (x === 16) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      // CH3: Canary Deception & Shadow-Sinkhole Capture Bursts
      ctx.strokeStyle = '#f59e0b';
      ctx.lineWidth = 1.9;
      ctx.beginPath();
      for (let x = 16; x < width - 16; x += 3) {
        const nx = x * 0.028;
        const burst =
          Math.sin(nx * 0.7 - phase * 0.9) > 0.45
            ? Math.sin(nx * 9 + phase * 2.4) * (surgeDrill ? 26 : 18)
            : Math.sin(nx * 3 + phase) * 3;
        const y = midCh3 + burst;
        if (x === 16) ctx.moveTo(x, y);
        else ctx.lineTo(x, y);
      }
      ctx.stroke();

      // Channel labels
      ctx.font = '700 10px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.textAlign = 'left';
      ctx.fillStyle = '#fb7185';
      ctx.fillText('CH1 · STANDARD REJECT (VISIBLE TCP-RST / ICMP SIGNATURE)', 22, midCh1 - 30);

      ctx.fillStyle = '#10b981';
      ctx.fillText(
        isStealth
          ? `CH2 · BLACK OPS ${emconPosture} (FLATLINE -98.4 dBm ZERO-LEAKAGE)`
          : 'CH2 · EMCON DISABLED (REFLECTION DETECTABLE)',
        22,
        midCh2 - 24
      );

      ctx.fillStyle = '#f59e0b';
      ctx.fillText('CH3 · MITRE ENGAGE CANARY & 198.18.0.66 SINKHOLE CAPTURE', 22, midCh3 - 24);

      // Footer
      ctx.fillStyle = inkHex;
      ctx.fillText('EMCON SPECTRUM ANALYZER · REAL-TIME PACKET REFLECTION TELEMETRY', 20, 22);
      ctx.fillStyle = mutedHex;
      ctx.font = '500 9.5px ui-monospace, SFMono-Regular, Menlo, monospace';
      ctx.fillText(
        'TIMEBASE 10 ms/div · WORM CUSTODY SHA-256 · ZERO-ECHO SILENT DROP VERIFIED',
        20,
        height - 12
      );

      rafId = window.requestAnimationFrame(drawScope);
    };

    rafId = window.requestAnimationFrame(drawScope);
    return () => window.cancelAnimationFrame(rafId);
  }, [compact, emconPosture, isPlaying, isSocLight, lens, surgeDrill]);

  // Export PNG / SVG
  const handleExport = () => {
    const stamp = new Date().toISOString().slice(0, 10);
    if (lens === 'deception_mesh') {
      const svg = meshSvgRef.current;
      if (!svg) return;
      const raw = new XMLSerializer().serializeToString(svg);
      const blob = new Blob([raw], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-blackops-deception-mesh-${stamp}.svg`;
      a.click();
      URL.revokeObjectURL(url);
      return;
    }
    const canvas = lens === 'radar_sinkhole' ? radarCanvasRef.current : spectrumCanvasRef.current;
    if (!canvas) return;
    const url = canvas.toDataURL('image/png');
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-blackops-${lens}-${stamp}.png`;
    a.click();
  };

  return (
    <div
      data-testid="blackops-tactical-visual-engine"
      className={`rounded-xl border p-4 space-y-4 ${
        isSocLight
          ? 'bg-white border-slate-200 text-slate-900'
          : 'bg-slate-950/90 border-emerald-900/50 text-slate-100'
      }`}
    >
      {/* Top Toolbar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800/70 pb-3">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <Sparkles className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span className="font-bold text-emerald-400">
              {isFr ? 'MOTEUR VISUEL TACTIQUE BLACK OPS' : 'BLACK OPS TACTICAL VISUAL ENGINE'}
            </span>
            <span aria-hidden="true" className="text-slate-500">·</span>
            <span className={isSocLight ? 'text-slate-600' : 'text-slate-400'}>
              {emconPosture.replace(/_/g, ' ')}
            </span>
          </div>
          <p className={`text-xs ${isSocLight ? 'text-slate-600' : 'text-slate-400'}`}>
            {isFr
              ? 'Radar phosphore 60fps, graphe vectoriel de déception MITRE Engage et oscilloscope EMCON zéro-fuite.'
              : '60fps phosphor tactical radar, vector MITRE Engage deception kill-chain mesh, and zero-leakage EMCON oscilloscope.'}
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
          {lens !== 'deception_mesh' && (
            <>
              <button
                type="button"
                onClick={() => setIsPlaying((v) => !v)}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border whitespace-nowrap cursor-pointer ${
                  isSocLight
                    ? 'bg-slate-100 border-slate-300 text-slate-800 hover:bg-slate-200'
                    : 'bg-slate-900 border-slate-700 text-slate-200 hover:bg-slate-800'
                }`}
              >
                {isPlaying ? <Pause className="w-3 h-3 text-emerald-400" /> : <Play className="w-3 h-3 text-emerald-400" />}
                <span>{isPlaying ? 'Pause' : isFr ? 'Lire' : 'Play'}</span>
              </button>

              <button
                type="button"
                onClick={() => {
                  setSurgeDrill((v) => !v);
                  shockwaveRef.current = 1.0;
                  onTriggerPulse?.();
                }}
                className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg border whitespace-nowrap cursor-pointer font-semibold ${
                  surgeDrill
                    ? 'bg-rose-950/80 border-rose-500/80 text-rose-200'
                    : isSocLight
                      ? 'bg-rose-50 border-rose-300 text-rose-700 hover:bg-rose-100'
                      : 'bg-slate-900 border-rose-800/70 text-rose-300 hover:bg-slate-800'
                }`}
              >
                <Flame className="w-3 h-3" />
                <span>{surgeDrill ? (isFr ? 'Intrusion Active' : 'Burst Active') : (isFr ? 'Onde Tripwire' : 'Tripwire Pulse')}</span>
              </button>
            </>
          )}

          <button
            type="button"
            onClick={handleExport}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-bold whitespace-nowrap cursor-pointer"
          >
            {lens === 'deception_mesh' ? <Download className="w-3 h-3" /> : <Camera className="w-3 h-3" />}
            <span>{lens === 'deception_mesh' ? 'SVG' : 'PNG'}</span>
          </button>
        </div>
      </div>

      {/* 3 Graphic Lens Tabs + Live Tabular Telemetry */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div
          className={`flex flex-wrap items-center gap-1 p-1 rounded-lg border w-fit font-mono text-[11px] ${
            isSocLight ? 'bg-slate-100 border-slate-200' : 'bg-slate-900 border-slate-800'
          }`}
        >
          {(
            [
              {
                id: 'radar_sinkhole' as VisualLensId,
                labelEn: '01. Covert Radar & Sinkhole',
                labelFr: '01. Radar Furtif & Sinkhole',
                icon: Radar,
              },
              {
                id: 'deception_mesh' as VisualLensId,
                labelEn: '02. MITRE Engage Mesh (SVG)',
                labelFr: '02. Maillage MITRE Engage (SVG)',
                icon: Network,
              },
              {
                id: 'emcon_spectrum' as VisualLensId,
                labelEn: '03. EMCON Zero-Leak Scope',
                labelFr: '03. Scope EMCON Zéro-Fuite',
                icon: Waves,
              },
            ] as const
          ).map((tab) => {
            const Icon = tab.icon;
            const active = lens === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                onClick={() => setLens(tab.id)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md whitespace-nowrap transition-colors cursor-pointer ${
                  active
                    ? isSocLight
                      ? 'bg-emerald-600 text-white font-semibold'
                      : 'bg-emerald-950 text-emerald-200 border border-emerald-600/70 font-semibold'
                    : isSocLight
                      ? 'text-slate-600 hover:text-slate-900'
                      : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{isFr ? tab.labelFr : tab.labelEn}</span>
              </button>
            );
          })}
        </div>

        {/* Crisp Tabular Readout Strip (Zero-Pill Clean Separators) */}
        <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] tabular-nums">
          <span>
            <span className="text-slate-500">RF ECHO: </span>
            <strong className={emconPosture === 'ACTIVE_REJECT' ? 'text-rose-400' : 'text-emerald-400'}>
              {radarStats.stealthDbm} dBm
            </strong>
          </span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span>
            <span className="text-slate-500">CAPTURED: </span>
            <strong className="text-purple-400">{radarStats.capturedBeacons} C2</strong>
          </span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span>
            <span className="text-slate-500">TARPIT: </span>
            <strong className="text-amber-400">{radarStats.tarpitHeld} TCP</strong>
          </span>
          <span aria-hidden="true" className="text-slate-600">·</span>
          <span>
            <span className="text-slate-500">STEALTH: </span>
            <strong className="text-emerald-400">{radarStats.zeroLeakPct}%</strong>
          </span>
        </div>
      </div>

      {/* LENS 1: 60fps Covert Radar Canvas */}
      {lens === 'radar_sinkhole' && (
        <div
          className={`rounded-xl overflow-hidden border ${
            isSocLight ? 'border-slate-200 bg-slate-50' : 'border-emerald-900/50 bg-[#020612]'
          }`}
        >
          <canvas
            ref={radarCanvasRef}
            className={`w-full block ${compact ? 'h-[280px] sm:h-[310px]' : 'h-[310px] sm:h-[360px]'}`}
            aria-label="Black Ops 60fps tactical phosphor radar and covert sinkhole interception visualizer"
          />
        </div>
      )}

      {/* LENS 2: Interactive Vector SVG MITRE Engage Deception Mesh */}
      {lens === 'deception_mesh' && (
        <div className="space-y-3">
          <div
            className={`rounded-xl overflow-hidden border p-2 ${
              isSocLight ? 'border-slate-200 bg-slate-50' : 'border-slate-800 bg-[#020612]'
            }`}
          >
            <svg
              ref={meshSvgRef}
              viewBox="0 0 920 350"
              className="w-full h-auto block"
              role="img"
              aria-label="Interactive MITRE Engage Deception Mesh and Multi-OS EMCON Containment Graph"
            >
              <rect
                x="0"
                y="0"
                width="920"
                height="350"
                fill={isSocLight ? '#f8fafc' : '#020612'}
              />
              {/* Column Headers */}
              {[
                { x: 110, text: '01. HOSTILE VECTORS' },
                { x: 345, text: '02. MITRE ENGAGE CANARIES' },
                { x: 580, text: '03. MULTI-OS EMCON GATES' },
                { x: 805, text: '04. CUSTODY & RESPONSE' },
              ].map((h) => (
                <text
                  key={h.text}
                  x={h.x}
                  y="24"
                  textAnchor="middle"
                  fill={isSocLight ? '#475569' : '#64748b'}
                  fontSize="9.5"
                  fontFamily="monospace"
                  fontWeight="bold"
                >
                  {h.text}
                </text>
              ))}

              {/* Curved Edges */}
              {meshGraph.edges.map((edge, idx) => {
                const src = meshGraph.nodes.find((n) => n.id === edge.from);
                const dst = meshGraph.nodes.find((n) => n.id === edge.to);
                if (!src || !dst) return null;
                const x1 = meshGraph.colX[src.col] + 74;
                const y1 = meshGraph.rowY[src.row];
                const x2 = meshGraph.colX[dst.col] - 74;
                const y2 = meshGraph.rowY[dst.row];
                const mx = (x1 + x2) / 2;
                const isRelated =
                  selectedMeshNodeId === src.id || selectedMeshNodeId === dst.id;
                return (
                  <g key={`${edge.from}-${edge.to}-${idx}`}>
                    <path
                      d={`M ${x1} ${y1} C ${mx} ${y1}, ${mx} ${y2}, ${x2} ${y2}`}
                      fill="none"
                      stroke={edge.color}
                      strokeWidth={isRelated ? 2.4 : 1.2}
                      strokeOpacity={isRelated ? 0.92 : 0.3}
                      strokeDasharray={isRelated ? undefined : '4 3'}
                    />
                  </g>
                );
              })}

              {/* Interactive Nodes */}
              {meshGraph.nodes.map((node) => {
                const x = meshGraph.colX[node.col];
                const y = meshGraph.rowY[node.row];
                const active = selectedMeshNodeId === node.id;
                return (
                  <g
                    key={node.id}
                    onClick={() => setSelectedMeshNodeId(node.id)}
                    onMouseEnter={() => setSelectedMeshNodeId(node.id)}
                    className="cursor-pointer"
                  >
                    <rect
                      x={x - 74}
                      y={y - 24}
                      width="148"
                      height="48"
                      rx="8"
                      fill={isSocLight ? '#ffffff' : active ? '#0f172a' : '#060c1a'}
                      stroke={node.color}
                      strokeWidth={active ? 2.2 : 1.1}
                    />
                    <text
                      x={x}
                      y={y - 4}
                      textAnchor="middle"
                      fill={isSocLight ? '#0f172a' : '#f1f5f9'}
                      fontSize="10.5"
                      fontFamily="monospace"
                      fontWeight="bold"
                    >
                      {node.label}
                    </text>
                    <text
                      x={x}
                      y={y + 12}
                      textAnchor="middle"
                      fill={node.color}
                      fontSize="8.5"
                      fontFamily="monospace"
                    >
                      {node.sub}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          <div
            className={`p-3 rounded-lg border flex flex-col sm:flex-row sm:items-center justify-between gap-2 font-mono text-xs ${
              isSocLight
                ? 'bg-slate-50 border-slate-200 text-slate-800'
                : 'bg-slate-900/80 border-slate-800 text-slate-200'
            }`}
          >
            <div className="flex items-center gap-2">
              <ShieldAlert className="w-4 h-4 shrink-0" style={{ color: selectedMeshNode.color }} />
              <span className="font-bold">{selectedMeshNode.label}</span>
              <span className="text-slate-500">·</span>
              <span className={isSocLight ? 'text-slate-600' : 'text-slate-300'}>
                {selectedMeshNode.detail}
              </span>
            </div>
            <span className="text-[10px] uppercase shrink-0" style={{ color: selectedMeshNode.color }}>
              {selectedMeshNode.sub}
            </span>
          </div>
        </div>
      )}

      {/* LENS 3: 60fps EMCON Zero-Leakage Reflection Oscilloscope */}
      {lens === 'emcon_spectrum' && (
        <div
          className={`rounded-xl overflow-hidden border ${
            isSocLight ? 'border-slate-200 bg-slate-50' : 'border-emerald-900/50 bg-[#020612]'
          }`}
        >
          <canvas
            ref={spectrumCanvasRef}
            className={`w-full block ${compact ? 'h-[280px] sm:h-[310px]' : 'h-[310px] sm:h-[350px]'}`}
            aria-label="Real-time EMCON zero-leakage reflection and deception capture oscilloscope"
          />
        </div>
      )}

      {/* Subtle Bottom Capability Attribution Line */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[10.5px] font-mono text-slate-500">
        <span className="inline-flex items-center gap-1.5">
          <Activity className="w-3 h-3 text-emerald-400" />
          <span>
            {isFr
              ? 'Défense active & déception souveraine (MITRE Engage · OpenBSD PF · FreeBSD IPFW · Linux eBPF)'
              : 'Sovereign Active Defense & Deception Telemetry (MITRE Engage · OpenBSD PF · FreeBSD IPFW · Linux eBPF)'}
          </span>
        </span>
        <span>INFOCON {infoconLevel} · WORM SHA-256</span>
      </div>
    </div>
  );
};
