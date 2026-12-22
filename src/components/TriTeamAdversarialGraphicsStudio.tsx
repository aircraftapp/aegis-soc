import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  Crosshair,
  Download,
  EyeOff,
  Flame,
  Layers,
  Pause,
  Play,
  Radar,
  Shield,
  ShieldCheck,
  Sparkles,
  Zap,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import { BlackOpsTacticalVisualEngine } from './BlackOpsTacticalVisualEngine';

type GraphicsMode = 'killchain_arena' | 'mitre_radar' | 'tri_oscilloscope' | 'blackops_deception';
type TeamFocus = 'ALL' | 'RED' | 'PURPLE' | 'BLUE';

interface TriTeamAdversarialGraphicsStudioProps {
  iocs?: ThreatIntelIoc[];
  syncedBriefCount?: number;
  activeAsnLabel?: string;
}

interface TacticRadarDatum {
  tactic: string;
  shortLabel: string;
  mitreId: string;
  redPressure: number;
  purpleValidated: number;
  blueBlocked: number;
  matchedIocs: number;
}

interface ArenaPacket {
  id: number;
  yLane: number;
  progress: number; // 0 -> 1
  speed: number;
  outcome: 'BLUE_BLOCKED' | 'PURPLE_DETECTED' | 'GAP_PROBE';
  label: string;
  burstRadius: number;
}

const TACTIC_BLUEPRINTS = [
  { tactic: 'Initial Access', shortLabel: 'Init Access', mitreId: 'TA0001', regex: /initial|t1190|exploit|recon/i, baseRed: 84, basePurple: 88, baseBlue: 91 },
  { tactic: 'Execution', shortLabel: 'Execution', mitreId: 'TA0002', regex: /execut|t1569|payload|beacon/i, baseRed: 78, basePurple: 84, baseBlue: 86 },
  { tactic: 'Persistence', shortLabel: 'Persistence', mitreId: 'TA0003', regex: /persist|t1547|plugx|rootkit/i, baseRed: 72, basePurple: 82, baseBlue: 85 },
  { tactic: 'Privilege Escalation', shortLabel: 'PrivEsc', mitreId: 'TA0004', regex: /priv|t1548|glibc|sudo/i, baseRed: 76, basePurple: 79, baseBlue: 82 },
  { tactic: 'Defense Evasion', shortLabel: 'Evasion', mitreId: 'TA0005', regex: /evasion|t1082|covert|pqc/i, baseRed: 81, basePurple: 86, baseBlue: 88 },
  { tactic: 'Credential Access', shortLabel: 'Cred Access', mitreId: 'TA0006', regex: /cred|cookie|token|stuffing/i, baseRed: 74, basePurple: 90, baseBlue: 93 },
  { tactic: 'Command & Control', shortLabel: 'C2 Channel', mitreId: 'TA0011', regex: /command|control|t1071|c2|dns/i, baseRed: 91, basePurple: 94, baseBlue: 95 },
  { tactic: 'Exfil & Impact', shortLabel: 'Exfil/Impact', mitreId: 'TA0040', regex: /exfil|impact|t1048|t1486|t0814/i, baseRed: 88, basePurple: 92, baseBlue: 94 },
];

export const TriTeamAdversarialGraphicsStudio: React.FC<TriTeamAdversarialGraphicsStudioProps> = ({
  iocs = [],
  syncedBriefCount = 0,
  activeAsnLabel,
}) => {
  const { isSocLight } = useTheme();
  const { lang } = useI18n();
  const isFr = lang === 'fr';

  const [mode, setMode] = useState<GraphicsMode>('killchain_arena');
  const [teamFocus, setTeamFocus] = useState<TeamFocus>('ALL');
  const [isPlaying, setIsPlaying] = useState<boolean>(true);
  const [blueHardeningBoost, setBlueHardeningBoost] = useState<boolean>(true);
  const [blackOpsDeceptionBoost, setBlackOpsDeceptionBoost] = useState<boolean>(true);
  const [burstCounter, setBurstCounter] = useState<number>(0);
  const [hoveredTacticIdx, setHoveredTacticIdx] = useState<number | null>(null);
  const [exportStatus, setExportStatus] = useState<string | null>(null);
  const [liveTallies, setLiveTallies] = useState({
    redLaunched: 142,
    purpleCorrelated: 138,
    blueBlocked: 131,
  });

  const arenaCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const oscCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const radarSvgRef = useRef<SVGSVGElement | null>(null);
  const packetsRef = useRef<ArenaPacket[]>([]);
  const nextPacketIdRef = useRef<number>(1);

  const tacticData: TacticRadarDatum[] = useMemo(() => {
    const critRatio = iocs.length > 0 ? iocs.filter((i) => i.severity === 'critical').length / iocs.length : 0.4;
    const boost = (blueHardeningBoost ? 5 : -4) + (blackOpsDeceptionBoost ? 3 : 0);
    return TACTIC_BLUEPRINTS.map((bp) => {
      const matched = iocs.filter((ioc) =>
        bp.regex.test(`${ioc.mitreTactic} ${ioc.description} ${ioc.threatActor}`)
      ).length;
      const redPressure = Math.min(99, Math.max(42, Math.round(bp.baseRed + matched * 4 + critRatio * 8)));
      const blueBlocked = Math.min(99, Math.max(55, Math.round(bp.baseBlue + boost - matched * 1.2)));
      const purpleValidated = Math.min(
        99,
        Math.max(58, Math.round((bp.basePurple + blueBlocked) / 2 + (syncedBriefCount > 0 ? 2 : 0)))
      );
      return {
        tactic: bp.tactic,
        shortLabel: bp.shortLabel,
        mitreId: bp.mitreId,
        redPressure,
        purpleValidated,
        blueBlocked,
        matchedIocs: matched,
      };
    });
  }, [iocs, blueHardeningBoost, blackOpsDeceptionBoost, syncedBriefCount]);

  const aggregateStats = useMemo(() => {
    const avgRed = Math.round(tacticData.reduce((s, d) => s + d.redPressure, 0) / tacticData.length);
    const avgPurple = Math.round(tacticData.reduce((s, d) => s + d.purpleValidated, 0) / tacticData.length);
    const avgBlue = Math.round(tacticData.reduce((s, d) => s + d.blueBlocked, 0) / tacticData.length);
    const gapPct = Math.max(1, 100 - Math.round((avgPurple + avgBlue) / 2));
    return { avgRed, avgPurple, avgBlue, gapPct };
  }, [tacticData]);

  // Seed initial arena packets & react to manual emulation burst
  useEffect(() => {
    const vectors = ['T1190 Exploit', 'T1071 C2 Beacon', 'T1548 PrivEsc', 'T1486 Ransom', 'T1048 Exfil'];
    const spawnBatch = (count: number) => {
      for (let i = 0; i < count; i += 1) {
        const roll = Math.random();
        const blockThreshold = blueHardeningBoost ? 0.78 : 0.56;
        const outcome: ArenaPacket['outcome'] =
          roll < blockThreshold
            ? 'BLUE_BLOCKED'
            : roll < blockThreshold + 0.16
              ? 'PURPLE_DETECTED'
              : 'GAP_PROBE';
        packetsRef.current.push({
          id: nextPacketIdRef.current++,
          yLane: Math.floor(Math.random() * 5),
          progress: Math.random() * 0.15,
          speed: 0.0048 + Math.random() * 0.0042,
          outcome,
          label: vectors[(nextPacketIdRef.current + i) % vectors.length],
          burstRadius: 0,
        });
      }
    };

    if (packetsRef.current.length === 0) {
      spawnBatch(14);
    } else if (burstCounter > 0) {
      spawnBatch(9);
      setLiveTallies((prev) => ({
        redLaunched: prev.redLaunched + 9,
        purpleCorrelated: prev.purpleCorrelated + 9,
        blueBlocked: prev.blueBlocked + (blueHardeningBoost ? 8 : 6),
      }));
    }
  }, [burstCounter, blueHardeningBoost]);

  // Mode 1: 60fps HTML5 Canvas Tri-Team Kill-Chain Arena
  useEffect(() => {
    if (mode !== 'killchain_arena') return;
    const canvas = arenaCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    let tick = 0;

    const laneLabels = [
      '01 · Initial Access (TA0001)',
      '02 · Execution & C2 (TA0011)',
      '03 · PrivEsc & IAM (TA0004)',
      '04 · Lateral / VXLAN (TA0008)',
      '05 · Exfil & OT Diode (TA0040)',
    ];

    const blueControls = [
      'OpenBSD PF <asn_drop>',
      'Linux eBPF/XDP 84ns',
      'PAM JIT FIDO2 Gate',
      'FreeBSD VNET / NSX-T',
      'OT/IT Quantum Diode',
    ];

    const renderFrame = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const width = canvas.clientWidth || 860;
      const height = 340;
      if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
        canvas.width = Math.round(width * dpr);
        canvas.height = Math.round(height * dpr);
      }
      ctx.save();
      ctx.scale(dpr, dpr);

      // Background & tactical grid
      ctx.fillStyle = isSocLight ? '#f8fafc' : '#020617';
      ctx.fillRect(0, 0, width, height);

      ctx.strokeStyle = isSocLight ? 'rgba(148,163,184,0.22)' : 'rgba(30,41,59,0.55)';
      ctx.lineWidth = 1;
      for (let gx = 0; gx < width; gx += 32) {
        ctx.beginPath();
        ctx.moveTo(gx, 0);
        ctx.lineTo(gx, height);
        ctx.stroke();
      }
      for (let gy = 0; gy < height; gy += 32) {
        ctx.beginPath();
        ctx.moveTo(0, gy);
        ctx.lineTo(width, gy);
        ctx.stroke();
      }

      const redX = Math.max(105, width * 0.14);
      const purpleX = width * 0.5;
      const blueX = Math.min(width - 115, width * 0.85);
      const topPad = 52;
      const laneGap = (height - topPad - 28) / 4;

      const redAlpha = teamFocus === 'ALL' || teamFocus === 'RED' ? 1 : 0.25;
      const purpleAlpha = teamFocus === 'ALL' || teamFocus === 'PURPLE' ? 1 : 0.25;
      const blueAlpha = teamFocus === 'ALL' || teamFocus === 'BLUE' ? 1 : 0.25;

      // Zone column glow bands
      const drawColumnBand = (cx: number, color: string, title: string, subtitle: string, alpha: number) => {
        ctx.save();
        ctx.globalAlpha = alpha;
        const grad = ctx.createLinearGradient(cx - 72, 0, cx + 72, 0);
        grad.addColorStop(0, 'rgba(0,0,0,0)');
        grad.addColorStop(0.5, color);
        grad.addColorStop(1, 'rgba(0,0,0,0)');
        ctx.fillStyle = grad;
        ctx.fillRect(cx - 72, 34, 144, height - 42);

        ctx.font = '700 11px "JetBrains Mono", monospace';
        ctx.textAlign = 'center';
        ctx.fillStyle = isSocLight ? '#0f172a' : '#f8fafc';
        ctx.fillText(title, cx, 18);
        ctx.font = '500 9.5px "JetBrains Mono", monospace';
        ctx.fillStyle = isSocLight ? '#475569' : '#94a3b8';
        ctx.fillText(subtitle, cx, 31);
        ctx.restore();
      };

      drawColumnBand(redX, 'rgba(244,63,94,0.12)', 'RED TEAM · OFFENSE', 'Adversary Emulation', redAlpha);
      drawColumnBand(purpleX, 'rgba(168,85,247,0.14)', 'PURPLE TEAM · FUSION', 'MITRE & Telemetry Validation', purpleAlpha);
      drawColumnBand(blueX, 'rgba(56,189,248,0.13)', 'BLUE TEAM · DEFENSE', 'PF / eBPF / SOAR Shield', blueAlpha);

      // 5 horizontal tactical conduits
      for (let lane = 0; lane < 5; lane += 1) {
        const y = topPad + lane * laneGap;
        ctx.beginPath();
        ctx.moveTo(redX, y);
        ctx.lineTo(blueX, y);
        ctx.strokeStyle = isSocLight ? 'rgba(100,116,139,0.28)' : 'rgba(51,65,85,0.75)';
        ctx.setLineDash([5, 5]);
        ctx.lineWidth = 1.2;
        ctx.stroke();
        ctx.setLineDash([]);

        // Red origin node
        ctx.save();
        ctx.globalAlpha = redAlpha;
        ctx.beginPath();
        ctx.arc(redX, y, 7.5 + Math.sin(tick * 0.06 + lane) * 1.4, 0, Math.PI * 2);
        ctx.fillStyle = 'rgba(244,63,94,0.22)';
        ctx.fill();
        ctx.beginPath();
        ctx.arc(redX, y, 4.5, 0, Math.PI * 2);
        ctx.fillStyle = '#f43f5e';
        ctx.fill();
        ctx.font = '600 9.5px "JetBrains Mono", monospace';
        ctx.textAlign = 'right';
        ctx.fillStyle = isSocLight ? '#9f1239' : '#fda4af';
        ctx.fillText(laneLabels[lane].slice(0, 17), redX - 13, y + 3.5);
        ctx.restore();

        // Purple validation prism diamond
        ctx.save();
        ctx.globalAlpha = purpleAlpha;
        const pPulse = 9.5 + Math.sin(tick * 0.05 + lane * 1.1) * 1.6;
        ctx.translate(purpleX, y);
        ctx.rotate(Math.PI / 4);
        ctx.fillStyle = isSocLight ? 'rgba(147,51,234,0.18)' : 'rgba(168,85,247,0.24)';
        ctx.strokeStyle = '#a855f7';
        ctx.lineWidth = 1.5;
        ctx.fillRect(-pPulse / 2, -pPulse / 2, pPulse, pPulse);
        ctx.strokeRect(-pPulse / 2, -pPulse / 2, pPulse, pPulse);
        ctx.restore();

        // Blue defense shield hexagon/circle
        ctx.save();
        ctx.globalAlpha = blueAlpha;
        ctx.beginPath();
        ctx.arc(blueX, y, 9, 0, Math.PI * 2);
        ctx.fillStyle = blueHardeningBoost ? 'rgba(56,189,248,0.22)' : 'rgba(245,158,11,0.18)';
        ctx.fill();
        ctx.strokeStyle = blueHardeningBoost ? '#38bdf8' : '#f59e0b';
        ctx.lineWidth = 1.8;
        ctx.stroke();

        ctx.font = '600 9.5px "JetBrains Mono", monospace';
        ctx.textAlign = 'left';
        ctx.fillStyle = isSocLight ? '#0369a1' : '#7dd3fc';
        ctx.fillText(blueControls[lane], blueX + 14, y + 3.5);
        ctx.restore();
      }

      // Purple vertical fusion spine
      ctx.save();
      ctx.globalAlpha = purpleAlpha * 0.7;
      ctx.beginPath();
      ctx.moveTo(purpleX, topPad - 12);
      ctx.lineTo(purpleX, topPad + 4 * laneGap + 12);
      ctx.strokeStyle = '#a855f7';
      ctx.lineWidth = 1.5;
      ctx.stroke();
      ctx.restore();

      // Update & draw kinetic packets
      if (isPlaying) {
        tick += 1;
        if (tick % 24 === 0 && packetsRef.current.length < 22) {
          const vectors = ['T1190 Exploit', 'T1071 C2', 'T1548 PrivEsc', 'T1486 Encrypt', 'T1048 Exfil'];
          const roll = Math.random();
          const blockThreshold = blueHardeningBoost ? 0.78 : 0.56;
          const outcome: ArenaPacket['outcome'] =
            roll < blockThreshold
              ? 'BLUE_BLOCKED'
              : roll < blockThreshold + 0.16
                ? 'PURPLE_DETECTED'
                : 'GAP_PROBE';
          packetsRef.current.push({
            id: nextPacketIdRef.current++,
            yLane: Math.floor(Math.random() * 5),
            progress: 0,
            speed: 0.0046 + Math.random() * 0.004,
            outcome,
            label: vectors[nextPacketIdRef.current % vectors.length],
            burstRadius: 0,
          });
        }
      }

      const nextPackets: ArenaPacket[] = [];
      for (const pkt of packetsRef.current) {
        const y = topPad + pkt.yLane * laneGap;
        const stopPoint = pkt.outcome === 'BLUE_BLOCKED' ? 0.96 : 1.02;

        if (isPlaying) {
          if (pkt.progress < stopPoint) {
            pkt.progress += pkt.speed;
          } else {
            pkt.burstRadius += 0.9;
          }
        }

        const clamped = Math.min(pkt.progress, 1);
        const px = redX + (blueX - redX) * clamped;

        // Color shifts smoothly from Crimson (Red) -> Violet (Purple fusion) -> Cyan (Blue containment)
        let color = '#f43f5e';
        if (clamped >= 0.48 && clamped < 0.86) {
          color = '#c084fc';
        } else if (clamped >= 0.86) {
          color = pkt.outcome === 'BLUE_BLOCKED' ? '#38bdf8' : pkt.outcome === 'PURPLE_DETECTED' ? '#a855f7' : '#f59e0b';
        }

        // Motion trail
        const trailStart = Math.max(redX, px - 42);
        const trailGrad = ctx.createLinearGradient(trailStart, y, px, y);
        trailGrad.addColorStop(0, 'rgba(0,0,0,0)');
        trailGrad.addColorStop(1, color);
        ctx.beginPath();
        ctx.moveTo(trailStart, y);
        ctx.lineTo(px, y);
        ctx.strokeStyle = trailGrad;
        ctx.lineWidth = 2.4;
        ctx.stroke();

        // Packet core
        ctx.beginPath();
        ctx.arc(px, y, 4, 0, Math.PI * 2);
        ctx.fillStyle = color;
        ctx.fill();

        // Kinetic interception shockwave at Blue Shield
        if (pkt.burstRadius > 0) {
          ctx.beginPath();
          ctx.arc(blueX, y, 8 + pkt.burstRadius, 0, Math.PI * 2);
          ctx.strokeStyle = pkt.outcome === 'BLUE_BLOCKED'
            ? `rgba(56,189,248,${Math.max(0, 1 - pkt.burstRadius / 22)})`
            : `rgba(245,158,11,${Math.max(0, 1 - pkt.burstRadius / 22)})`;
          ctx.lineWidth = 2;
          ctx.stroke();
        }

        if (pkt.burstRadius < 22) {
          nextPackets.push(pkt);
        }
      }
      packetsRef.current = nextPackets;

      ctx.restore();
      rafId = requestAnimationFrame(renderFrame);
    };

    rafId = requestAnimationFrame(renderFrame);
    return () => cancelAnimationFrame(rafId);
  }, [mode, isPlaying, isSocLight, teamFocus, blueHardeningBoost]);

  // Mode 3: 60fps Multi-Channel Tri-Team Oscilloscope Canvas
  useEffect(() => {
    if (mode !== 'tri_oscilloscope') return;
    const canvas = oscCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    let rafId = 0;
    let phase = 0;

    const drawOsc = () => {
      const dpr = Math.min(window.devicePixelRatio || 1, 2);
      const width = canvas.clientWidth || 860;
      const height = 290;
      if (canvas.width !== Math.round(width * dpr) || canvas.height !== Math.round(height * dpr)) {
        canvas.width = Math.round(width * dpr);
        canvas.height = Math.round(height * dpr);
      }
      ctx.save();
      ctx.scale(dpr, dpr);

      ctx.fillStyle = isSocLight ? '#f8fafc' : '#020617';
      ctx.fillRect(0, 0, width, height);

      // Graticule grid
      ctx.strokeStyle = isSocLight ? 'rgba(148,163,184,0.28)' : 'rgba(30,41,59,0.65)';
      ctx.lineWidth = 1;
      for (let x = 0; x <= width; x += 40) {
        ctx.beginPath();
        ctx.moveTo(x, 0);
        ctx.lineTo(x, height);
        ctx.stroke();
      }
      for (let y = 0; y <= height; y += 36) {
        ctx.beginPath();
        ctx.moveTo(0, y);
        ctx.lineTo(width, y);
        ctx.stroke();
      }

      const drawWave = (
        color: string,
        fillRgba: string,
        amp: number,
        freq: number,
        yBase: number,
        speedMult: number,
        visible: boolean
      ) => {
        if (!visible) return;
        ctx.beginPath();
        for (let x = 0; x <= width; x += 4) {
          const t = x * freq + phase * speedMult;
          const y =
            yBase +
            Math.sin(t) * amp +
            Math.cos(t * 2.1) * (amp * 0.34) +
            Math.sin(t * 0.45) * (amp * 0.28);
          if (x === 0) ctx.moveTo(x, y);
          else ctx.lineTo(x, y);
        }
        ctx.strokeStyle = color;
        ctx.lineWidth = 2.2;
        ctx.stroke();

        ctx.lineTo(width, height);
        ctx.lineTo(0, height);
        ctx.closePath();
        ctx.fillStyle = fillRgba;
        ctx.fill();
      };

      const redAmp = 24 + (aggregateStats.avgRed - 65) * 0.55;
      const purpleAmp = 22 + (aggregateStats.avgPurple - 65) * 0.45;
      const blueAmp = 26 + (aggregateStats.avgBlue - 65) * 0.5;

      drawWave(
        '#f43f5e',
        'rgba(244,63,94,0.10)',
        redAmp,
        0.024,
        height * 0.32,
        1.15,
        teamFocus === 'ALL' || teamFocus === 'RED'
      );
      drawWave(
        '#a855f7',
        'rgba(168,85,247,0.10)',
        purpleAmp,
        0.018,
        height * 0.54,
        0.92,
        teamFocus === 'ALL' || teamFocus === 'PURPLE'
      );
      drawWave(
        '#38bdf8',
        'rgba(56,189,248,0.12)',
        blueAmp,
        0.021,
        height * 0.72,
        1.05,
        teamFocus === 'ALL' || teamFocus === 'BLUE'
      );

      // Legend overlay
      ctx.font = '700 10.5px "JetBrains Mono", monospace';
      ctx.fillStyle = '#f43f5e';
      ctx.fillText(`CH1 RED EMULATION PRESSURE (${aggregateStats.avgRed}%)`, 14, 20);
      ctx.fillStyle = '#c084fc';
      ctx.fillText(`CH2 PURPLE CORRELATION FIDELITY (${aggregateStats.avgPurple}%)`, 14, 36);
      ctx.fillStyle = '#38bdf8';
      ctx.fillText(`CH3 BLUE CONTAINMENT VELOCITY (${aggregateStats.avgBlue}%)`, 14, 52);

      if (isPlaying) phase += 0.045;
      ctx.restore();
      rafId = requestAnimationFrame(drawOsc);
    };

    rafId = requestAnimationFrame(drawOsc);
    return () => cancelAnimationFrame(rafId);
  }, [mode, isPlaying, isSocLight, teamFocus, aggregateStats]);

  // D3 Polar Radar Geometry (Mode 2)
  const radarGeometry = useMemo(() => {
    const cx = 210;
    const cy = 185;
    const maxR = 130;
    const angleStep = (Math.PI * 2) / tacticData.length;
    const rScale = d3.scaleLinear().domain([0, 100]).range([0, maxR]);

    const pointAt = (idx: number, val: number) => {
      const a = idx * angleStep - Math.PI / 2;
      const r = rScale(val);
      return { x: cx + Math.cos(a) * r, y: cy + Math.sin(a) * r };
    };

    const buildPath = (accessor: (d: TacticRadarDatum) => number) =>
      tacticData
        .map((d, i) => {
          const p = pointAt(i, accessor(d));
          return `${i === 0 ? 'M' : 'L'} ${p.x.toFixed(1)} ${p.y.toFixed(1)}`;
        })
        .join(' ') + ' Z';

    return {
      cx,
      cy,
      maxR,
      rings: [25, 50, 75, 100].map((v) => ({ value: v, radius: rScale(v) })),
      axes: tacticData.map((d, i) => {
        const end = pointAt(i, 100);
        const label = pointAt(i, 118);
        return {
          ...d,
          index: i,
          end,
          label,
          redPt: pointAt(i, d.redPressure),
          purplePt: pointAt(i, d.purpleValidated),
          bluePt: pointAt(i, d.blueBlocked),
        };
      }),
      redPath: buildPath((d) => d.redPressure),
      purplePath: buildPath((d) => d.purpleValidated),
      bluePath: buildPath((d) => d.blueBlocked),
    };
  }, [tacticData]);

  const handleExportVisual = () => {
    const dateStamp = new Date().toISOString().slice(0, 10);
    if (mode === 'mitre_radar' && radarSvgRef.current) {
      const raw = new XMLSerializer().serializeToString(radarSvgRef.current);
      const withNs = raw.includes('xmlns=')
        ? raw
        : raw.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
      const blob = new Blob([withNs], { type: 'image/svg+xml;charset=utf-8' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-red-purple-blue-radar-${dateStamp}.svg`;
      a.click();
      URL.revokeObjectURL(url);
      setExportStatus('SVG exported');
      setTimeout(() => setExportStatus(null), 2200);
      return;
    }

    const activeCanvas = mode === 'killchain_arena' ? arenaCanvasRef.current : oscCanvasRef.current;
    if (activeCanvas) {
      const url = activeCanvas.toDataURL('image/png');
      const a = document.createElement('a');
      a.href = url;
      a.download = `aegiscore-red-purple-blue-${mode}-${dateStamp}.png`;
      a.click();
      setExportStatus('PNG exported');
      setTimeout(() => setExportStatus(null), 2200);
    }
  };

  const activeHoverDatum = hoveredTacticIdx !== null ? tacticData[hoveredTacticIdx] : tacticData[6];

  return (
    <section
      data-testid="tri-team-adversarial-graphics-studio"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4"
    >
      {/* Studio Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="inline-flex items-center gap-1.5 text-rose-400 font-bold">
              <Flame className="w-3.5 h-3.5" />
              <span>RED TEAM</span>
            </span>
            <span className="text-slate-600">×</span>
            <span className="inline-flex items-center gap-1.5 text-purple-400 font-bold">
              <Sparkles className="w-3.5 h-3.5" />
              <span>PURPLE TEAM</span>
            </span>
            <span className="text-slate-600">×</span>
            <span className="inline-flex items-center gap-1.5 text-sky-400 font-bold">
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>BLUE TEAM</span>
            </span>
            <span className="text-slate-600">×</span>
            <span className="inline-flex items-center gap-1.5 text-emerald-400 font-bold">
              <EyeOff className="w-3.5 h-3.5" />
              <span>BLACK OPS</span>
            </span>
            <span className="text-[10.5px] text-slate-400">
              · {isFr ? 'Studio Graphique Tactique Temps Réel' : 'Real-Time Tactical Graphics Engine'}
              {activeAsnLabel ? ` · ${activeAsnLabel}` : ''}
            </span>
          </div>
          <h2 className="text-sm font-bold text-slate-100">
            {isFr
              ? 'Visualiseur Graphique Quad-Équipe — Arène 60fps, Radar MITRE ATT&CK D3, Oscilloscope & Radar Black Ops'
              : 'Quad-Team Interactive Graphics — 60fps Kill-Chain Arena, D3 MITRE Radar, Oscilloscope & Black Ops Deception Radar'}
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
          {/* Mode Switcher */}
          <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-xl bg-slate-950 border border-slate-800">
            {(
              [
                { id: 'killchain_arena', label: isFr ? 'Arène 60fps' : 'Kill-Chain Arena', icon: Crosshair },
                { id: 'mitre_radar', label: isFr ? 'Radar D3 MITRE' : 'D3 MITRE Radar', icon: Radar },
                { id: 'tri_oscilloscope', label: isFr ? 'Oscilloscope R/P/B' : 'R/P/B Oscilloscope', icon: Activity },
                { id: 'blackops_deception', label: isFr ? 'Black Ops Radar' : 'Black Ops Radar', icon: EyeOff },
              ] as const
            ).map((tab) => {
              const Icon = tab.icon;
              return (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setMode(tab.id)}
                  className={`px-2.5 py-1 rounded-lg inline-flex items-center gap-1.5 cursor-pointer transition-colors whitespace-nowrap ${
                    mode === tab.id
                      ? tab.id === 'blackops_deception'
                        ? 'bg-emerald-500/20 text-emerald-200 border border-emerald-500/50 font-semibold'
                        : 'bg-purple-500/20 text-purple-200 border border-purple-500/50 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Icon className="w-3.5 h-3.5 shrink-0" />
                  <span>{tab.label}</span>
                </button>
              );
            })}
          </div>

          {mode !== 'blackops_deception' && (
            <button
              type="button"
              onClick={handleExportVisual}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 inline-flex items-center gap-1.5 cursor-pointer whitespace-nowrap"
            >
              <Download className="w-3.5 h-3.5" />
              <span>{exportStatus || (mode === 'mitre_radar' ? 'Export SVG' : 'Export PNG')}</span>
            </button>
          )}
        </div>
      </div>

      {/* Team Lens Selector + Live KPI Strip */}
      <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
        <button
          type="button"
          onClick={() => setTeamFocus((prev) => (prev === 'RED' ? 'ALL' : 'RED'))}
          className={`text-left p-3.5 rounded-xl border transition-all cursor-pointer ${
            teamFocus === 'RED'
              ? 'bg-rose-950/55 border-rose-500 ring-1 ring-rose-500/40'
              : 'bg-slate-950 border-rose-900/60 hover:border-rose-700/80'
          }`}
        >
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-rose-400 font-bold inline-flex items-center gap-1.5">
              <Flame className="w-3.5 h-3.5" />
              <span>RED TEAM · OFFENSE</span>
            </span>
            <span className="text-rose-200 font-bold tabular-nums">{aggregateStats.avgRed}% Pressure</span>
          </div>
          <div className="w-full h-1.5 rounded-full bg-slate-800 mt-2 overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-rose-600 to-rose-400 transition-all duration-500"
              style={{ width: `${aggregateStats.avgRed}%` }}
            />
          </div>
          <div className="text-[10.5px] font-mono text-slate-400 mt-1.5 flex items-center justify-between tabular-nums">
            <span>Emulated Vectors: {liveTallies.redLaunched}</span>
            <span className="text-rose-300">Active IOCs: {iocs.length}</span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setTeamFocus((prev) => (prev === 'PURPLE' ? 'ALL' : 'PURPLE'))}
          className={`text-left p-3.5 rounded-xl border transition-all cursor-pointer ${
            teamFocus === 'PURPLE'
              ? 'bg-purple-950/55 border-purple-500 ring-1 ring-purple-500/40'
              : 'bg-slate-950 border-purple-900/60 hover:border-purple-700/80'
          }`}
        >
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-purple-400 font-bold inline-flex items-center gap-1.5">
              <Sparkles className="w-3.5 h-3.5" />
              <span>PURPLE TEAM · VALIDATION</span>
            </span>
            <span className="text-purple-200 font-bold tabular-nums">{aggregateStats.avgPurple}% Fidelity</span>
          </div>
          <div className="w-full h-1.5 rounded-full bg-slate-800 mt-2 overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-purple-600 to-fuchsia-400 transition-all duration-500"
              style={{ width: `${aggregateStats.avgPurple}%` }}
            />
          </div>
          <div className="text-[10.5px] font-mono text-slate-400 mt-1.5 flex items-center justify-between tabular-nums">
            <span>Correlated: {liveTallies.purpleCorrelated}</span>
            <span className="text-purple-300">Residual Gap: {aggregateStats.gapPct}%</span>
          </div>
        </button>

        <button
          type="button"
          onClick={() => setTeamFocus((prev) => (prev === 'BLUE' ? 'ALL' : 'BLUE'))}
          className={`text-left p-3.5 rounded-xl border transition-all cursor-pointer ${
            teamFocus === 'BLUE'
              ? 'bg-sky-950/55 border-sky-500 ring-1 ring-sky-500/40'
              : 'bg-slate-950 border-sky-900/60 hover:border-sky-700/80'
          }`}
        >
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-sky-400 font-bold inline-flex items-center gap-1.5">
              <Shield className="w-3.5 h-3.5" />
              <span>BLUE TEAM · CONTAINMENT</span>
            </span>
            <span className="text-sky-200 font-bold tabular-nums">{aggregateStats.avgBlue}% Blocked</span>
          </div>
          <div className="w-full h-1.5 rounded-full bg-slate-800 mt-2 overflow-hidden">
            <div
              className="h-full rounded-full bg-gradient-to-r from-sky-600 to-cyan-400 transition-all duration-500"
              style={{ width: `${aggregateStats.avgBlue}%` }}
            />
          </div>
          <div className="text-[10.5px] font-mono text-slate-400 mt-1.5 flex items-center justify-between tabular-nums">
            <span>Intercepted: {liveTallies.blueBlocked}</span>
            <span className="text-emerald-300">
              {blueHardeningBoost ? 'PF + eBPF Hardened' : 'Baseline Shield'}
            </span>
          </div>
        </button>
      </div>

      {/* MODE 1: 60FPS KILL-CHAIN ARENA */}
      {mode === 'killchain_arena' && (
        <div className="space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => setIsPlaying((v) => !v)}
                className="px-2.5 py-1 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 cursor-pointer"
              >
                {isPlaying ? <Pause className="w-3.5 h-3.5 text-cyan-400" /> : <Play className="w-3.5 h-3.5 text-emerald-400" />}
                <span>{isPlaying ? 'Pause Stream' : 'Resume Stream'}</span>
              </button>

              <button
                type="button"
                onClick={() => setBurstCounter((c) => c + 1)}
                className="px-2.5 py-1 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/60 text-rose-200 font-semibold inline-flex items-center gap-1.5 cursor-pointer"
              >
                <Zap className="w-3.5 h-3.5 text-rose-400" />
                <span>{isFr ? 'Lancer Salve Red Team' : 'Launch Red Emulation Burst'}</span>
              </button>

              <button
                type="button"
                onClick={() => setBlueHardeningBoost((v) => !v)}
                className={`px-2.5 py-1 rounded-lg border font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
                  blueHardeningBoost
                    ? 'bg-sky-500/15 border-sky-500/60 text-sky-200'
                    : 'bg-amber-500/15 border-amber-500/60 text-amber-200'
                }`}
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>
                  {blueHardeningBoost
                    ? 'Blue Shield: Sovereign Max (PF + XDP)'
                    : 'Blue Shield: Standard Baseline'}
                </span>
              </button>

              <button
                type="button"
                onClick={() => setBlackOpsDeceptionBoost((v) => !v)}
                className={`px-2.5 py-1 rounded-lg border font-semibold inline-flex items-center gap-1.5 cursor-pointer ${
                  blackOpsDeceptionBoost
                    ? 'bg-emerald-500/15 border-emerald-500/60 text-emerald-200'
                    : 'bg-slate-950 border-slate-700 text-slate-400'
                }`}
              >
                <EyeOff className="w-3.5 h-3.5" />
                <span>
                  {blackOpsDeceptionBoost
                    ? 'Black Ops EMCON: Stealth Sinkhole ON'
                    : 'Black Ops EMCON: OFF'}
                </span>
              </button>
            </div>

            <span className="text-slate-400">
              {teamFocus === 'ALL'
                ? isFr
                  ? 'Cliquez une carte d’équipe ci-dessus pour isoler son plan graphique'
                  : 'Click any team KPI card above to isolate its graphics plane'
                : `Focused Plane: ${teamFocus} TEAM (click again to show all)`}
            </span>
          </div>

          <div className="rounded-xl border border-slate-800 overflow-hidden bg-slate-950">
            <canvas
              ref={arenaCanvasRef}
              className="w-full h-[340px] block"
              aria-label="Live Red Team, Purple Team, and Blue Team Kill-Chain Engagement Canvas"
            />
          </div>
        </div>
      )}

      {/* MODE 2: D3 MITRE ATT&CK POLAR RADAR + TRI-TEAM VECTOR COVERAGE */}
      {mode === 'mitre_radar' && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-center">
          <div className="lg:col-span-6 bg-slate-950 border border-slate-800 rounded-xl p-3 flex items-center justify-center">
            <svg
              ref={radarSvgRef}
              data-theme-aware="true"
              viewBox="0 0 420 370"
              className="w-full max-w-[420px] h-auto select-none"
              role="img"
              aria-label="D3 Red Team vs Purple Team vs Blue Team MITRE ATT&CK Coverage Polar Radar"
            >
              {/* Concentric rings */}
              {radarGeometry.rings.map((ring) => (
                <g key={ring.value}>
                  <circle
                    cx={radarGeometry.cx}
                    cy={radarGeometry.cy}
                    r={ring.radius}
                    fill="none"
                    stroke={isSocLight ? '#cbd5e1' : '#1e293b'}
                    strokeDasharray={ring.value === 100 ? undefined : '3 3'}
                  />
                  <text
                    x={radarGeometry.cx + 4}
                    y={radarGeometry.cy - ring.radius + 10}
                    fontSize="8.5"
                    fontFamily="JetBrains Mono, monospace"
                    fill={isSocLight ? '#64748b' : '#64748b'}
                  >
                    {ring.value}%
                  </text>
                </g>
              ))}

              {/* Radial tactic spokes */}
              {radarGeometry.axes.map((axis) => (
                <g key={axis.mitreId}>
                  <line
                    x1={radarGeometry.cx}
                    y1={radarGeometry.cy}
                    x2={axis.end.x}
                    y2={axis.end.y}
                    stroke={isSocLight ? '#cbd5e1' : '#1e293b'}
                    strokeWidth="1"
                  />
                  <text
                    x={axis.label.x}
                    y={axis.label.y}
                    textAnchor="middle"
                    dominantBaseline="middle"
                    fontSize="9.5"
                    fontWeight="700"
                    fontFamily="JetBrains Mono, monospace"
                    fill={
                      hoveredTacticIdx === axis.index
                        ? '#38bdf8'
                        : isSocLight
                          ? '#0f172a'
                          : '#cbd5e1'
                    }
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredTacticIdx(axis.index)}
                  >
                    {axis.shortLabel}
                  </text>
                </g>
              ))}

              {/* Red Team Polygon */}
              {(teamFocus === 'ALL' || teamFocus === 'RED') && (
                <path
                  d={radarGeometry.redPath}
                  fill="rgba(244, 63, 94, 0.18)"
                  stroke="#f43f5e"
                  strokeWidth="2"
                />
              )}

              {/* Purple Team Polygon */}
              {(teamFocus === 'ALL' || teamFocus === 'PURPLE') && (
                <path
                  d={radarGeometry.purplePath}
                  fill="rgba(168, 85, 247, 0.18)"
                  stroke="#a855f7"
                  strokeWidth="2"
                  strokeDasharray="4 2"
                />
              )}

              {/* Blue Team Polygon */}
              {(teamFocus === 'ALL' || teamFocus === 'BLUE') && (
                <path
                  d={radarGeometry.bluePath}
                  fill="rgba(56, 189, 248, 0.2)"
                  stroke="#38bdf8"
                  strokeWidth="2.2"
                />
              )}

              {/* Interactive vertices */}
              {radarGeometry.axes.map((axis) => (
                <g
                  key={`pts-${axis.mitreId}`}
                  onMouseEnter={() => setHoveredTacticIdx(axis.index)}
                  className="cursor-pointer"
                >
                  {(teamFocus === 'ALL' || teamFocus === 'RED') && (
                    <circle cx={axis.redPt.x} cy={axis.redPt.y} r="3.5" fill="#f43f5e" />
                  )}
                  {(teamFocus === 'ALL' || teamFocus === 'PURPLE') && (
                    <circle cx={axis.purplePt.x} cy={axis.purplePt.y} r="3.5" fill="#a855f7" />
                  )}
                  {(teamFocus === 'ALL' || teamFocus === 'BLUE') && (
                    <circle cx={axis.bluePt.x} cy={axis.bluePt.y} r="4" fill="#38bdf8" />
                  )}
                </g>
              ))}
            </svg>
          </div>

          {/* Right Side: Tactic Breakdown Bars & Focused Vertex Inspector */}
          <div className="lg:col-span-6 space-y-3">
            <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2 font-mono text-xs">
              <div className="flex items-center justify-between">
                <span className="text-cyan-300 font-bold">
                  {activeHoverDatum.mitreId} · {activeHoverDatum.tactic}
                </span>
                <span className="text-[10.5px] text-slate-400">
                  {activeHoverDatum.matchedIocs} feed IOCs mapped
                </span>
              </div>
              <div className="grid grid-cols-3 gap-2 text-[11px] tabular-nums">
                <div className="p-2 rounded-lg bg-rose-950/35 border border-rose-900/60">
                  <div className="text-[10px] text-rose-400">RED PRESSURE</div>
                  <div className="text-rose-200 font-bold text-sm">{activeHoverDatum.redPressure}%</div>
                </div>
                <div className="p-2 rounded-lg bg-purple-950/35 border border-purple-900/60">
                  <div className="text-[10px] text-purple-400">PURPLE FIDELITY</div>
                  <div className="text-purple-200 font-bold text-sm">{activeHoverDatum.purpleValidated}%</div>
                </div>
                <div className="p-2 rounded-lg bg-sky-950/35 border border-sky-900/60">
                  <div className="text-[10px] text-sky-400">BLUE BLOCKED</div>
                  <div className="text-sky-200 font-bold text-sm">{activeHoverDatum.blueBlocked}%</div>
                </div>
              </div>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2.5 max-h-[245px] overflow-y-auto">
              {tacticData.map((row, idx) => (
                <div
                  key={row.mitreId}
                  onMouseEnter={() => setHoveredTacticIdx(idx)}
                  className={`p-2 rounded-lg border transition-colors cursor-pointer font-mono text-[10.5px] space-y-1 ${
                    hoveredTacticIdx === idx
                      ? 'bg-slate-900 border-cyan-700/80'
                      : 'bg-slate-950 border-slate-800/80'
                  }`}
                >
                  <div className="flex items-center justify-between">
                    <span className="text-slate-200 font-semibold">
                      {row.mitreId} · {row.tactic}
                    </span>
                    <span className="tabular-nums text-slate-400">
                      R:{row.redPressure}% · P:{row.purpleValidated}% · B:{row.blueBlocked}%
                    </span>
                  </div>
                  <div className="grid grid-cols-3 gap-1.5">
                    <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
                      <div className="h-full bg-rose-500" style={{ width: `${row.redPressure}%` }} />
                    </div>
                    <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
                      <div className="h-full bg-purple-500" style={{ width: `${row.purpleValidated}%` }} />
                    </div>
                    <div className="h-1.5 rounded-full bg-slate-800 overflow-hidden">
                      <div className="h-full bg-sky-400" style={{ width: `${row.blueBlocked}%` }} />
                    </div>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* MODE 3: 60FPS MULTI-CHANNEL TRI-TEAM OSCILLOSCOPE */}
      {mode === 'tri_oscilloscope' && (
        <div className="space-y-3">
          <div className="rounded-xl border border-slate-800 overflow-hidden bg-slate-950">
            <canvas
              ref={oscCanvasRef}
              className="w-full h-[290px] block"
              aria-label="Live Red, Purple, and Blue Team Tactical Telemetry Oscilloscope"
            />
          </div>
          <div className="grid grid-cols-1 md:grid-cols-4 gap-2.5 text-[11px] font-mono">
            {[
              { layer: 'OpenBSD PF + CARP', red: 82, purple: 94, blue: 97 },
              { layer: 'Linux eBPF/XDP (84ns)', red: 89, purple: 91, blue: 96 },
              { layer: 'FreeBSD VNET / IPFW', red: 74, purple: 88, blue: 93 },
              { layer: 'OT & IT Quantum GW', red: 79, purple: 95, blue: 98 },
            ].map((item) => (
              <div key={item.layer} className="bg-slate-950 border border-slate-800 rounded-xl p-3 space-y-1.5">
                <div className="text-slate-200 font-bold flex items-center gap-1.5">
                  <Layers className="w-3.5 h-3.5 text-purple-400 shrink-0" />
                  <span className="truncate">{item.layer}</span>
                </div>
                <div className="flex items-center justify-between text-[10px] tabular-nums">
                  <span className="text-rose-400">Red {item.red}%</span>
                  <span className="text-purple-400">Purple {item.purple}%</span>
                  <span className="text-sky-400">Blue {item.blue}%</span>
                </div>
                <div className="flex gap-1 h-1.5">
                  <div className="bg-rose-500/80 rounded-full" style={{ width: `${item.red / 3}%` }} />
                  <div className="bg-purple-500/80 rounded-full" style={{ width: `${item.purple / 3}%` }} />
                  <div className="bg-sky-400/90 rounded-full" style={{ width: `${item.blue / 3}%` }} />
                </div>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* MODE 4: BLACK OPS COVERT DECEPTION RADAR, ENGAGE MESH & EMCON SCOPE */}
      {mode === 'blackops_deception' && (
        <BlackOpsTacticalVisualEngine
          emconPosture={blackOpsDeceptionBoost ? 'HONEY_SINKHOLE' : 'COVERT_SILENT_DROP'}
          sinkholedEntries={iocs.slice(0, 6).map((ioc) => ({
            id: ioc.id,
            indicator: ioc.indicatorValue,
            asn: ioc.geolocation?.asn?.split(' ')[0] || 'AS-EXT',
            severity: ioc.severity,
            sinkholeIp: '198.18.0.66',
            capturedAt: ioc.lastUpdated,
          }))}
          wormCustodyEnabled
          infoconLevel={blackOpsDeceptionBoost ? 2 : 3}
          lastTripTick={burstCounter}
        />
      )}
    </section>
  );
};
