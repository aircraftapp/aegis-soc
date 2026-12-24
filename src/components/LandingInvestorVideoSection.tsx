import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  Captions,
  Download,
  Film,
  Layers,
  Maximize2,
  Pause,
  Play,
  ShieldCheck,
  Sparkles,
  Volume2,
  VolumeX,
} from 'lucide-react';
import togafVideoPosterImg from '../assets/images/togaf_command_video_poster_1798040529012.jpg';
import { encodeAnimatedGif } from '../lib/gifEncoder';

interface LandingInvestorVideoSectionProps {
  onOpenInvestorRoom: () => void;
  onOpenRedTeam: () => void;
  onOpenMatrixOfFlows: () => void;
  onOpenHsmConsole?: () => void;
  onOpenArchitecture?: () => void;
}

type VideoTrackId = 'executive_mp4' | 'live_product_reel';

interface VideoChapter {
  id: string;
  index: string;
  startSec: number;
  endSec: number;
  title: string;
  captionHeadline: string;
  captionBody: string;
  metricLabel: string;
  metricValue: string;
}

const VIDEO_CHAPTERS: VideoChapter[] = [
  {
    id: 'geopolitics',
    index: '01',
    startSec: 0,
    endSec: 4,
    title: 'Geopolitical Threat Reality',
    captionHeadline: 'Sovereign Defense for Critical Infrastructure & Financial Corridors',
    captionBody:
      'Subsea cables, energy grids, and clearing houses face sustained nation-state operations. NIS2, DORA, and French LPM turn sovereign resilience into mandatory board expenditure.',
    metricLabel: 'EU / NATO Regulated Entities',
    metricValue: '160,000+ Mandated',
  },
  {
    id: 'command',
    index: '02',
    startSec: 4,
    endSec: 8,
    title: 'Firewall Dry-Run, RBAC/ABAC & PAM',
    captionHeadline: 'Pre-Flight Policy Simulation, Four-Eyes PAM & Escalation Isolation',
    captionBody:
      'One command plane unifies 15,000+ OpenBSD PF, Linux eBPF, and NSX-T firewalls with single-packet and 5-payload dry-run policy validation before commit, privilege-tier RBAC/ABAC switching, and WALLIX/CyberArk JIT bastions.',
    metricLabel: 'Median Containment SLA',
    metricValue: '< 1.2s Kernel Block',
  },
  {
    id: 'hsm7_mldsa',
    index: '03',
    startSec: 8,
    endSec: 12,
    title: 'Open-Source HSM (NetHSM / CrypTech), ML-DSA-65 & JSON Proof',
    captionHeadline: 'FIPS 140-3 Level 3 Live Telemetry & Verified JSON Provenance Export',
    captionBody:
      'Four-node EU sovereign Open-Source HSM (Nitrokey NetHSM / CrypTech) cluster with live health fluctuation tickers, 4-tier NIST FIPS 204 ML-DSA-65 cert chains, NIST SP 800-88 partition zeroization logs, and SHA-256 verified JSON artifact export.',
    metricLabel: 'Zeroization Residual Entropy',
    metricValue: '0.000 bits · 11.4ms',
  },
  {
    id: 'togaf_sovereign_dc',
    index: '04',
    startSec: 12,
    endSec: 16,
    title: 'TOGAF 10, ArchiMate 3.2 & EU DCs',
    captionHeadline: 'Dassault Systèmes OUTSCALE & SecNumCloud On-Premises Blueprints',
    captionBody:
      'Full TOGAF 10 ADM (Phases A–H), SABSA layers, and ArchiMate 3.2 / SVG / GIF89a diagrams engineered for OUTSCALE, OVHcloud SecNumCloud, Equinix, and air-gapped sovereign vaults.',
    metricLabel: 'Enterprise Blueprint Standards',
    metricValue: 'TOGAF 10 · ArchiMate 3.2',
  },
  {
    id: 'quantum',
    index: '05',
    startSec: 16,
    endSec: 20,
    title: 'Post-Quantum & 13-Flow Matrix',
    captionHeadline: 'ML-KEM-1024 PQC, ETSI QKD 014 & 13-Flow Verified Security Matrix',
    captionBody:
      'All 13 architectural flows—including HSM-7 PKCS#11 HA, Pre-Flight Dry-Run Sandbox, RBAC/ABAC/PAM PDP, and EU Sovereign DC interconnects—are audited continuously against 7 European and ISO frameworks.',
    metricLabel: 'Verified Architectural Flows',
    metricValue: '13 Flows · 7 Frameworks',
  },
  {
    id: 'investor',
    index: '06',
    startSec: 20,
    endSec: 24,
    title: 'Institutional Investor Thesis',
    captionHeadline: 'Category-Defining European Cyber Sovereignty with Enterprise Unit Economics',
    captionBody:
      'Consolidates five legacy security tools into one verifiable sovereign stack, targeting 82% software gross margin, 90-day paid pilots, and high net dollar retention across regulated sectors.',
    metricLabel: 'Legacy Stack Consolidation',
    metricValue: '5 Tools -> 1 Stack',
  },
];

const REEL_CHAPTERS = [
  {
    id: 'hsm_rings',
    index: '01',
    startSec: 0,
    endSec: 4,
    title: 'Open-Source HSM (NetHSM / CrypTech) Pulsing Health Rings',
    subtitle: '4-Node EU HA Cluster · NTLS mTLS Quorum · 1.4ms PKCS#11 v3.0 Wrap',
    accent: '#10b981',
  },
  {
    id: 'mldsa_chain',
    index: '02',
    startSec: 4,
    endSec: 8,
    title: 'NIST FIPS 204 ML-DSA-65 Cert Chain',
    subtitle: '4-Tier X.509 Verification · OID 2.16.840.1.101.3.4.3.18 · OCSP Stapled',
    accent: '#22d3ee',
  },
  {
    id: 'zeroization',
    index: '03',
    startSec: 8,
    endSec: 12,
    title: 'FIPS 140-3 Partition Zeroization Sweep',
    subtitle: 'NIST SP 800-88 Rev.1 Purge · 0.000 Residual Bits · SHA-256 WORM Proof',
    accent: '#f43f5e',
  },
  {
    id: 'togaf_adm',
    index: '04',
    startSec: 12,
    endSec: 16,
    title: 'TOGAF 10 ADM & EU Sovereign DCs',
    subtitle: 'Phases A–H · SABSA Matrix · Dassault OUTSCALE & SecNumCloud 3.2',
    accent: '#fbbf24',
  },
];

const INVESTOR_PILLARS = [
  {
    metric: '€48B+ TAM',
    label: 'Regulatory-Driven Sovereign Spend',
    detail:
      'EU NIS2, DORA Art. 26 TLPT, and French LPM OIV mandates create non-discretionary multi-year cybersecurity budgets across energy, finance, defense, and telecom.',
  },
  {
    metric: 'FIPS 140-3 L3',
    label: 'Open-Source HSM (NetHSM / CrypTech) & ML-DSA-65 Moat',
    detail:
      'Hardware root of trust with non-extractable PQC keys, verified ML-DSA-65 signing chains, and sub-15ms partition zeroization proofs built into the control plane.',
  },
  {
    metric: '5-to-1 Consolidation',
    label: 'Board-Approved CFO Payback',
    detail:
      'Replaces fragmented firewall managers, legacy SIEM ingestion, standalone PAM/RBAC tools, OT sensors, and manual TOGAF/compliance prep in under 6 months.',
  },
  {
    metric: '100% Credit Pilot',
    label: 'Zero-Friction Enterprise Land & Expand',
    detail:
      '90-day executive pilot deploys cleanly on Dassault OUTSCALE, OVH SecNumCloud, or bare-metal on-prem via Stripe, SEPA Instant, Chorus Pro B2G, or SWIFT PO.',
  },
];

function drawLiveProductReelFrame(
  ctx: CanvasRenderingContext2D,
  w: number,
  h: number,
  timeSec: number
) {
  const loopT = ((timeSec % 16) + 16) % 16;
  const phaseIdx = Math.min(3, Math.floor(loopT / 4));
  const localT = (loopT % 4) / 4; // 0..1 within chapter

  // Deep command backdrop
  const bg = ctx.createLinearGradient(0, 0, w, h);
  bg.addColorStop(0, '#020617');
  bg.addColorStop(0.55, '#071124');
  bg.addColorStop(1, '#030816');
  ctx.fillStyle = bg;
  ctx.fillRect(0, 0, w, h);

  // Subtle architectural grid
  ctx.strokeStyle = 'rgba(30, 41, 59, 0.45)';
  ctx.lineWidth = 1;
  for (let x = 0; x <= w; x += 48) {
    ctx.beginPath();
    ctx.moveTo(x, 0);
    ctx.lineTo(x, h);
    ctx.stroke();
  }
  for (let y = 0; y <= h; y += 48) {
    ctx.beginPath();
    ctx.moveTo(0, y);
    ctx.lineTo(w, y);
    ctx.stroke();
  }

  // Top telemetry bar
  ctx.fillStyle = 'rgba(15, 23, 42, 0.9)';
  ctx.fillRect(0, 0, w, 52);
  ctx.strokeStyle = 'rgba(34, 211, 238, 0.35)';
  ctx.beginPath();
  ctx.moveTo(0, 52);
  ctx.lineTo(w, 52);
  ctx.stroke();

  ctx.fillStyle = '#22d3ee';
  ctx.font = 'bold 14px monospace';
  ctx.fillText('AEGISCORE XDR · LIVE TECHNICAL PRODUCT REEL (60FPS)', 24, 31);

  const chapter = REEL_CHAPTERS[phaseIdx];
  ctx.fillStyle = chapter.accent;
  ctx.font = 'bold 13px monospace';
  ctx.textAlign = 'right';
  ctx.fillText(`SCENE ${chapter.index}/04 · ${chapter.title.toUpperCase()}`, w - 24, 31);
  ctx.textAlign = 'left';

  if (phaseIdx === 0) {
    // Scene 1: 4-Node Open-Source HSM (NetHSM / CrypTech) Cluster with Pulsing Health Rings & Orbital Sweeps
    const nodes = [
      { id: 'HSM7-PAR-01', dc: 'OUTSCALE Paris PAR-2', score: '99%', color: '#10b981', state: 'HA SYNCED' },
      { id: 'HSM7-FRA-02', dc: 'Equinix FR5 Frankfurt', score: '98%', color: '#10b981', state: 'HA SYNCED' },
      { id: 'HSM7-LUX-03', dc: 'LuxConnect Bettembourg', score: 'KEY', color: '#22d3ee', state: 'ROTATING' },
      { id: 'HSM7-MRS-04', dc: 'Interxion MRS2 Marseille', score: '97%', color: '#10b981', state: 'HA SYNCED' },
    ];
    nodes.forEach((n, i) => {
      const col = i % 2;
      const row = Math.floor(i / 2);
      const x = 44 + col * 448;
      const y = 84 + row * 188;
      const cw = 424;
      const ch = 166;

      ctx.fillStyle = 'rgba(15, 23, 42, 0.92)';
      ctx.strokeStyle = n.color;
      ctx.lineWidth = 1.6;
      ctx.beginPath();
      ctx.roundRect(x, y, cw, ch, 14);
      ctx.fill();
      ctx.stroke();

      // Pulsing Health Ring + Orbiting Arc
      const cx = x + 64;
      const cy = y + 82;
      const pulse = (loopT * 0.9 + i * 0.25) % 1;
      ctx.strokeStyle = n.color;
      ctx.globalAlpha = Math.max(0, 0.7 - pulse * 0.7);
      ctx.lineWidth = 2.5;
      ctx.beginPath();
      ctx.arc(cx, cy, 26 + pulse * 24, 0, Math.PI * 2);
      ctx.stroke();
      ctx.globalAlpha = 1;

      // Orbiting dashed ring
      ctx.save();
      ctx.translate(cx, cy);
      ctx.rotate(loopT * 2.2 + i);
      ctx.strokeStyle = n.color;
      ctx.lineWidth = 2;
      ctx.setLineDash([8, 6]);
      ctx.beginPath();
      ctx.arc(0, 0, 33, 0, Math.PI * 2);
      ctx.stroke();
      ctx.restore();

      // Core gauge ring
      ctx.strokeStyle = 'rgba(51, 65, 85, 0.8)';
      ctx.lineWidth = 4;
      ctx.beginPath();
      ctx.arc(cx, cy, 24, 0, Math.PI * 2);
      ctx.stroke();

      ctx.strokeStyle = n.color;
      ctx.lineWidth = 4;
      ctx.beginPath();
      ctx.arc(cx, cy, 24, -Math.PI / 2, -Math.PI / 2 + Math.PI * 1.9);
      ctx.stroke();

      ctx.fillStyle = n.color;
      ctx.font = 'bold 13px monospace';
      ctx.textAlign = 'center';
      ctx.fillText(n.score, cx, cy + 5);
      ctx.textAlign = 'left';

      ctx.fillStyle = '#f8fafc';
      ctx.font = 'bold 17px monospace';
      ctx.fillText(n.id, x + 116, y + 48);
      ctx.fillStyle = '#94a3b8';
      ctx.font = '13px monospace';
      ctx.fillText(n.dc, x + 116, y + 72);
      ctx.fillStyle = n.color;
      ctx.font = 'bold 12px monospace';
      ctx.fillText(`${n.state} · FIPS 140-3 L3 · 1.42ms`, x + 116, y + 100);
      ctx.fillStyle = '#cbd5e1';
      ctx.font = '12px monospace';
      ctx.fillText('ML-DSA-65 Verified · Zeroize Mesh Armed', x + 116, y + 128);
    });
  } else if (phaseIdx === 1) {
    // Scene 2: 4-Tier NIST FIPS 204 ML-DSA-65 Certificate Chain Verification
    const tiers = [
      { title: 'TIER 1 · OFFLINE SOVEREIGN ROOT CA', alg: 'ML-DSA-87 · OID 2.16.840.1.101.3.4.3.19', meta: 'Air-Gapped EU Vault · 20-Year Root' },
      { title: 'TIER 2 · SECNUMCLOUD ISSUING CA', alg: 'ML-DSA-65 · OID 2.16.840.1.101.3.4.3.18', meta: 'OCSP Stapled · ANSSI / BSI Cross-Signed' },
      { title: 'TIER 3 · OPEN-SOURCE HSM (NETHSM / CRYPTECH) PARTITION EK', alg: 'CKA_EXTRACTABLE = FALSE · FIPS 140-3 L3', meta: 'Hardware Endorsement Attestation Verified' },
      { title: 'TIER 4 · ACTIVE ML-DSA-65 LEAF SIGNER', alg: '3,309B Lattice Signature · SHA-256 Chain Digest', meta: 'Signs Firewall Bundles & WORM Audit Logs' },
    ];
    const verifiedSteps = Math.min(4, Math.floor(localT * 4.5) + 1);
    tiers.forEach((t, idx) => {
      const y = 78 + idx * 96;
      const done = idx < verifiedSteps;
      ctx.fillStyle = done ? 'rgba(6, 78, 59, 0.45)' : 'rgba(15, 23, 42, 0.85)';
      ctx.strokeStyle = done ? '#34d399' : '#334155';
      ctx.lineWidth = done ? 2 : 1.2;
      ctx.beginPath();
      ctx.roundRect(54, y, w - 108, 76, 12);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = done ? '#34d399' : '#64748b';
      ctx.font = 'bold 14px monospace';
      ctx.fillText(t.title, 78, y + 28);
      ctx.fillStyle = '#e2e8f0';
      ctx.font = '13px monospace';
      ctx.fillText(t.alg, 78, y + 52);
      ctx.textAlign = 'right';
      ctx.fillStyle = done ? '#6ee7b7' : '#94a3b8';
      ctx.font = 'bold 13px monospace';
      ctx.fillText(done ? 'CRYPTOGRAPHICALLY VERIFIED' : 'VERIFYING...', w - 78, y + 42);
      ctx.textAlign = 'left';

      if (idx < 3) {
        ctx.strokeStyle = done ? '#22d3ee' : '#334155';
        ctx.lineWidth = 2.5;
        ctx.beginPath();
        ctx.moveTo(w / 2, y + 76);
        ctx.lineTo(w / 2, y + 96);
        ctx.stroke();
      }
    });
  } else if (phaseIdx === 2) {
    // Scene 3: FIPS 140-3 L3 / NIST SP 800-88 Partition Zeroization Sweep
    const sweepPct = Math.min(1, localT * 1.25);
    ctx.fillStyle = 'rgba(30, 12, 22, 0.88)';
    ctx.strokeStyle = '#f43f5e';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.roundRect(48, 82, w - 96, 362, 16);
    ctx.fill();
    ctx.stroke();

    ctx.fillStyle = '#fda4af';
    ctx.font = 'bold 17px monospace';
    ctx.fillText('HSM PARTITION ZEROIZATION & TAMPER MESH PROOF ENGINE', 74, 122);
    ctx.fillStyle = '#e2e8f0';
    ctx.font = '13px monospace';
    ctx.fillText('Standard: FIPS 140-3 Level 3 · NIST SP 800-88 Rev.1 Purge · Target: Standby Shadow Slot 0x0004', 74, 148);

    // Memory cell matrix zeroization visual
    const cols = 16;
    const rows = 4;
    const totalCells = cols * rows;
    const wipedCells = Math.floor(sweepPct * totalCells);
    for (let r = 0; r < rows; r++) {
      for (let c = 0; c < cols; c++) {
        const idx = r * cols + c;
        const wiped = idx < wipedCells;
        const cx = 74 + c * 50;
        const cy = 176 + r * 38;
        ctx.fillStyle = wiped ? 'rgba(16, 185, 129, 0.2)' : 'rgba(244, 63, 94, 0.35)';
        ctx.strokeStyle = wiped ? '#10b981' : '#f43f5e';
        ctx.lineWidth = 1;
        ctx.beginPath();
        ctx.roundRect(cx, cy, 42, 28, 5);
        ctx.fill();
        ctx.stroke();

        ctx.fillStyle = wiped ? '#6ee7b7' : '#fecdd3';
        ctx.font = 'bold 11px monospace';
        ctx.textAlign = 'center';
        ctx.fillText(wiped ? '0x00' : 'KEY', cx + 21, cy + 18);
      }
    }
    ctx.textAlign = 'left';

    // Bottom metrics bar
    ctx.fillStyle = '#0f172a';
    ctx.strokeStyle = '#475569';
    ctx.beginPath();
    ctx.roundRect(74, 344, w - 148, 74, 10);
    ctx.fill();
    ctx.stroke();

    const residual = sweepPct >= 0.99 ? '0.000 bits' : `${((1 - sweepPct) * 256).toFixed(1)} bits`;
    ctx.fillStyle = '#34d399';
    ctx.font = 'bold 16px monospace';
    ctx.fillText(`RESIDUAL ENTROPY: ${residual}`, 96, 376);
    ctx.fillStyle = '#cbd5e1';
    ctx.font = '13px monospace';
    ctx.fillText('Purge Duration: 11.4ms  |  Witness: 3-of-5 Shamir M-of-N Quorum  |  SHA-256 WORM Proof Sealed', 96, 402);
  } else {
    // Scene 4: TOGAF 10 ADM Wheel + EU Sovereign Data Centers
    const cx = 230;
    const cy = 266;
    ctx.strokeStyle = 'rgba(34, 211, 238, 0.45)';
    ctx.lineWidth = 2;
    ctx.beginPath();
    ctx.arc(cx, cy, 130, 0, Math.PI * 2);
    ctx.stroke();

    const phases = ['A Vision', 'B Business', 'C Info/IAM', 'D Tech/HSM', 'E Opp/Sol', 'F Migrate', 'G Govern', 'H Change'];
    const activePhase = Math.floor(localT * 8) % 8;
    phases.forEach((label, i) => {
      const ang = (i / 8) * Math.PI * 2 - Math.PI / 2;
      const px = cx + Math.cos(ang) * 130;
      const py = cy + Math.sin(ang) * 130;
      const isAct = i === activePhase;
      ctx.fillStyle = isAct ? '#083344' : '#0f172a';
      ctx.strokeStyle = isAct ? '#22d3ee' : '#475569';
      ctx.lineWidth = isAct ? 2.6 : 1.4;
      ctx.beginPath();
      ctx.arc(px, py, isAct ? 30 : 25, 0, Math.PI * 2);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = isAct ? '#67e8f9' : '#cbd5e1';
      ctx.font = 'bold 11px monospace';
      ctx.textAlign = 'center';
      ctx.fillText(label.split(' ')[0], px, py - 2);
      ctx.font = '9px monospace';
      ctx.fillText(label.split(' ')[1], px, py + 11);
    });
    ctx.textAlign = 'center';
    ctx.fillStyle = '#f8fafc';
    ctx.font = 'bold 13px monospace';
    ctx.fillText('TOGAF 10', cx, cy - 4);
    ctx.fillStyle = '#fbbf24';
    ctx.font = 'bold 11px monospace';
    ctx.fillText('ADM + SABSA', cx, cy + 14);
    ctx.textAlign = 'left';

    const sovereignCards = [
      { title: 'Dassault Systèmes OUTSCALE', sub: 'SecNumCloud 3.2 · Paris PAR-2 · Air-Gapped HSM-7' },
      { title: 'OVHcloud / Equinix / Interxion', sub: 'EU Sovereign On-Premises & Tier-IV Colocation' },
      { title: 'ArchiMate 3.2 + SVG + GIF89a + Video', sub: 'Boardroom & EA Repository Native Exports' },
      { title: 'NIS2 · DORA · ANSSI RéCyF · LPM', sub: 'Continuous WORM Cryptographic Compliance' },
    ];
    sovereignCards.forEach((c, idx) => {
      const y = 92 + idx * 88;
      ctx.fillStyle = 'rgba(15, 23, 42, 0.92)';
      ctx.strokeStyle = idx === activePhase % 4 ? '#fbbf24' : '#334155';
      ctx.lineWidth = idx === activePhase % 4 ? 2 : 1.2;
      ctx.beginPath();
      ctx.roundRect(430, y, 486, 72, 10);
      ctx.fill();
      ctx.stroke();

      ctx.fillStyle = '#f8fafc';
      ctx.font = 'bold 15px monospace';
      ctx.fillText(c.title, 452, y + 30);
      ctx.fillStyle = '#94a3b8';
      ctx.font = '12.5px monospace';
      ctx.fillText(c.sub, 452, y + 53);
    });
  }

  // Bottom synchronized caption banner
  ctx.fillStyle = 'rgba(2, 6, 23, 0.92)';
  ctx.fillRect(0, h - 76, w, 76);
  ctx.strokeStyle = chapter.accent;
  ctx.lineWidth = 2;
  ctx.beginPath();
  ctx.moveTo(0, h - 76);
  ctx.lineTo((loopT / 16) * w, h - 76);
  ctx.stroke();

  ctx.fillStyle = chapter.accent;
  ctx.font = 'bold 13px monospace';
  ctx.fillText(`${chapter.index} · ${chapter.title.toUpperCase()}`, 24, h - 46);
  ctx.fillStyle = '#e2e8f0';
  ctx.font = '14px sans-serif';
  ctx.fillText(chapter.subtitle, 24, h - 22);
}

export const LandingInvestorVideoSection: React.FC<LandingInvestorVideoSectionProps> = ({
  onOpenInvestorRoom,
  onOpenRedTeam,
  onOpenMatrixOfFlows,
  onOpenHsmConsole,
  onOpenArchitecture,
}) => {
  const [activeTrack, setActiveTrack] = useState<VideoTrackId>('executive_mp4');

  // Track 1 (MP4) state
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const [isMuted, setIsMuted] = useState(true);
  const [showCaptions, setShowCaptions] = useState(true);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(24);
  const [videoLoadFailed, setVideoLoadFailed] = useState(false);

  // Track 2 (Interactive 60fps Live Technical Product Reel) state
  const canvasRef = useRef<HTMLCanvasElement | null>(null);
  const [reelPlaying, setReelPlaying] = useState(true);
  const [reelTime, setReelTime] = useState(0);
  const reelTimeRef = useRef(0);
  const [isRecordingReel, setIsRecordingReel] = useState(false);
  const [recordFeedback, setRecordFeedback] = useState<string | null>(null);

  const activeChapter =
    VIDEO_CHAPTERS.find(
      (ch) => currentTime >= ch.startSec && currentTime < ch.endSec
    ) || VIDEO_CHAPTERS[VIDEO_CHAPTERS.length - 1];

  const activeReelChapter =
    REEL_CHAPTERS.find((ch) => reelTime >= ch.startSec && reelTime < ch.endSec) ||
    REEL_CHAPTERS[0];

  useEffect(() => {
    const el = videoRef.current;
    if (!el || activeTrack !== 'executive_mp4') return;

    const handleTimeUpdate = () => setCurrentTime(el.currentTime);
    const handleLoadedMetadata = () => {
      if (Number.isFinite(el.duration) && el.duration > 0) {
        setDuration(el.duration);
      }
    };
    const handlePlay = () => setIsPlaying(true);
    const handlePause = () => setIsPlaying(false);

    el.addEventListener('timeupdate', handleTimeUpdate);
    el.addEventListener('loadedmetadata', handleLoadedMetadata);
    el.addEventListener('play', handlePlay);
    el.addEventListener('pause', handlePause);

    return () => {
      el.removeEventListener('timeupdate', handleTimeUpdate);
      el.removeEventListener('loadedmetadata', handleLoadedMetadata);
      el.removeEventListener('play', handlePlay);
      el.removeEventListener('pause', handlePause);
    };
  }, [activeTrack]);

  // Animate Track 2 interactive product video canvas at 60fps
  useEffect(() => {
    if (activeTrack !== 'live_product_reel') return;
    let rafId = 0;
    let lastTs = performance.now();

    const tick = (now: number) => {
      const dt = Math.min(0.05, (now - lastTs) / 1000);
      lastTs = now;
      if (reelPlaying) {
        reelTimeRef.current = (reelTimeRef.current + dt) % 16;
        setReelTime(reelTimeRef.current);
      }
      const canvas = canvasRef.current;
      if (canvas) {
        const ctx = canvas.getContext('2d');
        if (ctx) {
          drawLiveProductReelFrame(ctx, canvas.width, canvas.height, reelTimeRef.current);
        }
      }
      rafId = window.requestAnimationFrame(tick);
    };

    rafId = window.requestAnimationFrame(tick);
    return () => window.cancelAnimationFrame(rafId);
  }, [activeTrack, reelPlaying]);

  const togglePlayback = async () => {
    const el = videoRef.current;
    if (!el) return;
    if (el.paused) {
      try {
        await el.play();
      } catch {
        // Browser autoplay policy fallback
      }
    } else {
      el.pause();
    }
  };

  const toggleMute = () => {
    const el = videoRef.current;
    if (!el) return;
    el.muted = !el.muted;
    setIsMuted(el.muted);
  };

  const seekToTime = async (seconds: number, autoStart = false) => {
    const el = videoRef.current;
    if (!el) return;
    el.currentTime = Math.max(0, Math.min(duration, seconds));
    setCurrentTime(el.currentTime);
    if (autoStart && el.paused) {
      try {
        await el.play();
      } catch {
        // Ignore browser autoplay block
      }
    }
  };

  const handleFullscreen = () => {
    const el = activeTrack === 'executive_mp4' ? videoRef.current : canvasRef.current;
    if (!el) return;
    if (el.requestFullscreen) {
      void el.requestFullscreen();
    }
  };

  const handleExportReelVideo = async () => {
    const canvas = canvasRef.current;
    if (!canvas || isRecordingReel) return;

    setIsRecordingReel(true);
    setRecordFeedback('Rendering HD technical reel...');

    const supportsMediaRecorder =
      typeof window !== 'undefined' &&
      'MediaRecorder' in window &&
      typeof canvas.captureStream === 'function';

    if (supportsMediaRecorder) {
      try {
        const stream = canvas.captureStream(30);
        const mimeType = MediaRecorder.isTypeSupported('video/webm;codecs=vp9')
          ? 'video/webm;codecs=vp9'
          : 'video/webm';
        const recorder = new MediaRecorder(stream, { mimeType });
        const chunks: BlobPart[] = [];
        recorder.ondataavailable = (e) => {
          if (e.data.size > 0) chunks.push(e.data);
        };
        const finished = new Promise<Blob>((resolve) => {
          recorder.onstop = () => resolve(new Blob(chunks, { type: mimeType }));
        });
        reelTimeRef.current = 0;
        setReelPlaying(true);
        recorder.start();
        await new Promise<void>((resolve) => window.setTimeout(resolve, 4200));
        recorder.stop();
        const blob = await finished;
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'aegiscore-hsm7-togaf-product-reel.webm';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        setRecordFeedback('Exported HD WebM video (.webm)');
        setIsRecordingReel(false);
        return;
      } catch {
        // Graceful fallback to animated GIF89a export
      }
    }

    // Fallback: deterministic animated GIF89a capture
    try {
      const off = document.createElement('canvas');
      off.width = 480;
      off.height = 270;
      const octx = off.getContext('2d');
      if (octx) {
        const frames: ImageData[] = [];
        for (let i = 0; i < 16; i++) {
          octx.save();
          octx.scale(0.5, 0.5);
          drawLiveProductReelFrame(octx, 960, 540, i);
          octx.restore();
          frames.push(octx.getImageData(0, 0, 480, 270));
        }
        const blob = encodeAnimatedGif(frames, 25);
        const url = URL.createObjectURL(blob);
        const a = document.createElement('a');
        a.href = url;
        a.download = 'aegiscore-hsm7-togaf-product-reel.gif';
        document.body.appendChild(a);
        a.click();
        document.body.removeChild(a);
        URL.revokeObjectURL(url);
        setRecordFeedback('Exported animated product reel (.gif)');
      }
    } finally {
      setIsRecordingReel(false);
    }
  };

  const formatTimestamp = (sec: number) => {
    const whole = Math.floor(sec);
    const mins = Math.floor(whole / 60);
    const rem = whole % 60;
    return `${String(mins).padStart(2, '0')}:${String(rem).padStart(2, '0')}`;
  };

  const progressPct = duration > 0 ? Math.min(100, (currentTime / duration) * 100) : 0;

  return (
    <section
      id="executive-film"
      className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-10"
    >
      {/* Section Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
        <div className="max-w-2xl space-y-2.5">
          <div className="text-xs font-mono text-cyan-400 font-semibold">
            Executive Briefing Film &amp; Interactive Product Reel · Video Theater
          </div>
          <h2
            className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
            style={{ textWrap: 'balance' }}
          >
            Watch the Sovereign Defense Briefing &amp; Live HSM-7 / TOGAF 10 Product Video
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Switch between the 6-chapter executive briefing film and our real-time 60fps technical video reel demonstrating Open-Source HSM (NetHSM / CrypTech) pulsing health rings, ML-DSA-65 chain proofs, FIPS 140-3 partition zeroization, and TOGAF 10 EU Sovereign architecture.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={onOpenInvestorRoom}
            className="px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
          >
            <span>Open Investor Data Room</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
          <a
            href="/aegiscore-executive-briefing.mp4"
            download="aegiscore-executive-briefing.mp4"
            className="px-4 py-2.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono font-semibold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Download Film (.mp4)</span>
          </a>
        </div>
      </div>

      {/* Dual-Track Video Theater Switcher */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900/70 border border-slate-800 rounded-xl p-2">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setActiveTrack('executive_mp4')}
            className={`px-3.5 py-2 rounded-lg text-xs font-mono font-semibold inline-flex items-center gap-2 transition-colors cursor-pointer ${
              activeTrack === 'executive_mp4'
                ? 'bg-cyan-500/20 border border-cyan-500/60 text-cyan-200'
                : 'bg-slate-950 border border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Film className="w-3.5 h-3.5" />
            <span>Track 1: Executive Briefing Film (.mp4 · 6 Chapters)</span>
          </button>
          <button
            type="button"
            onClick={() => setActiveTrack('live_product_reel')}
            className={`px-3.5 py-2 rounded-lg text-xs font-mono font-semibold inline-flex items-center gap-2 transition-colors cursor-pointer ${
              activeTrack === 'live_product_reel'
                ? 'bg-emerald-500/20 border border-emerald-500/60 text-emerald-200'
                : 'bg-slate-950 border border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Sparkles className="w-3.5 h-3.5" />
            <span>Track 2: Live HSM-7, ML-DSA-65 &amp; TOGAF 10 Product Video (60fps)</span>
          </button>
        </div>
        {recordFeedback && (
          <span className="text-[11px] font-mono text-emerald-300 px-2">{recordFeedback}</span>
        )}
      </div>

      {/* Main Split: 16:9 Cinema Video Player + Chapter Navigator */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
        {/* Left: Video Stage */}
        <div className="lg:col-span-8 flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
          {activeTrack === 'executive_mp4' ? (
            <>
              <div className="relative aspect-video w-full bg-slate-950 overflow-hidden group">
                {!videoLoadFailed ? (
                  <video
                    ref={videoRef}
                    src="/aegiscore-executive-briefing.mp4"
                    poster={togafVideoPosterImg}
                    muted={isMuted}
                    loop
                    playsInline
                    preload="metadata"
                    onError={() => setVideoLoadFailed(true)}
                    onClick={() => void togglePlayback()}
                    className="w-full h-full object-cover cursor-pointer"
                  />
                ) : (
                  <img
                    src={togafVideoPosterImg}
                    alt="AegisCore Sovereign Defense & TOGAF 10 Executive Briefing Theater"
                    referrerPolicy="no-referrer"
                    className="w-full h-full object-cover"
                  />
                )}

                <div
                  className="pointer-events-none absolute inset-0 bg-gradient-to-t from-slate-950/92 via-slate-950/35 to-slate-950/25"
                  aria-hidden="true"
                />

                <div className="pointer-events-none absolute top-4 left-4 right-4 flex items-center justify-between text-xs font-mono text-slate-200">
                  <span>
                    Chapter {activeChapter.index} / 06 · {activeChapter.title}
                  </span>
                  <span className="tabular-nums text-cyan-300 font-semibold">
                    {activeChapter.metricValue}
                  </span>
                </div>

                {!isPlaying && !videoLoadFailed && (
                  <button
                    type="button"
                    onClick={() => void togglePlayback()}
                    aria-label="Play executive briefing video"
                    className="absolute inset-0 m-auto w-16 h-16 rounded-full bg-cyan-400/95 hover:bg-cyan-300 text-slate-950 flex items-center justify-center transition-transform hover:scale-105 cursor-pointer shadow-lg"
                  >
                    <Play className="w-7 h-7 fill-slate-950 ml-0.5" />
                  </button>
                )}

                {showCaptions && (
                  <div className="pointer-events-none absolute bottom-4 left-4 right-4 space-y-1.5">
                    <div className="text-xs font-mono text-cyan-300">
                      {activeChapter.metricLabel} · {activeChapter.metricValue}
                    </div>
                    <div className="text-base sm:text-lg font-bold text-slate-100 leading-snug max-w-2xl">
                      {activeChapter.captionHeadline}
                    </div>
                    <p className="text-xs sm:text-sm text-slate-200 leading-relaxed max-w-2xl">
                      {activeChapter.captionBody}
                    </p>
                  </div>
                )}
              </div>

              <div className="px-4 py-3 bg-slate-900/90 border-t border-slate-800 space-y-2.5">
                <div className="relative flex items-center gap-2">
                  <input
                    type="range"
                    aria-label="Video playback progress"
                    min={0}
                    max={duration}
                    step={0.1}
                    value={currentTime}
                    onChange={(e) => void seekToTime(Number(e.target.value), false)}
                    className="w-full accent-cyan-400 cursor-pointer h-1.5"
                  />
                </div>

                <div className="flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => void togglePlayback()}
                      disabled={videoLoadFailed}
                      className="px-3 py-1.5 rounded-md bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
                    >
                      {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                      <span>{isPlaying ? 'Pause' : 'Play Briefing'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={toggleMute}
                      disabled={videoLoadFailed}
                      aria-label={isMuted ? 'Unmute audio' : 'Mute audio'}
                      className="px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
                    >
                      {isMuted ? (
                        <VolumeX className="w-3.5 h-3.5 text-slate-400" />
                      ) : (
                        <Volume2 className="w-3.5 h-3.5 text-cyan-400" />
                      )}
                      <span>{isMuted ? 'Sound Off' : 'Sound On'}</span>
                    </button>
                    <span className="text-slate-400 tabular-nums pl-1">
                      {formatTimestamp(currentTime)} / {formatTimestamp(duration)} ({Math.round(progressPct)}%)
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setShowCaptions((prev) => !prev)}
                      className={`px-2.5 py-1.5 rounded-md border text-[11px] inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors ${
                        showCaptions
                          ? 'bg-slate-800 border-cyan-500/60 text-cyan-300'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      <Captions className="w-3.5 h-3.5" />
                      <span>Briefing Overlay</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleFullscreen}
                      disabled={videoLoadFailed}
                      aria-label="Fullscreen video"
                      className="px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer disabled:opacity-50"
                    >
                      <Maximize2 className="w-3.5 h-3.5" />
                      <span className="hidden sm:inline">Fullscreen</span>
                    </button>
                  </div>
                </div>
              </div>
            </>
          ) : (
            <>
              <div className="relative aspect-video w-full bg-slate-950 overflow-hidden">
                <canvas
                  ref={canvasRef}
                  width={960}
                  height={540}
                  onClick={() => setReelPlaying((p) => !p)}
                  className="w-full h-full object-contain cursor-pointer block"
                  aria-label="Live interactive technical product video reel of Open-Source HSM (NetHSM / CrypTech) pulsing health rings, ML-DSA-65 chain, zeroization sweep, and TOGAF 10 architecture"
                />
              </div>

              <div className="px-4 py-3 bg-slate-900/90 border-t border-slate-800 space-y-2.5">
                <input
                  type="range"
                  aria-label="Technical product reel timeline"
                  min={0}
                  max={15.95}
                  step={0.05}
                  value={reelTime}
                  onChange={(e) => {
                    const next = Number(e.target.value);
                    reelTimeRef.current = next;
                    setReelTime(next);
                  }}
                  className="w-full accent-emerald-400 cursor-pointer h-1.5"
                />
                <div className="flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setReelPlaying((p) => !p)}
                      className="px-3 py-1.5 rounded-md bg-emerald-400 hover:bg-emerald-300 text-slate-950 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
                    >
                      {reelPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                      <span>{reelPlaying ? 'Pause Reel' : 'Play 60fps Reel'}</span>
                    </button>
                    <span className="text-slate-400 tabular-nums">
                      {formatTimestamp(reelTime)} / 00:16 · Scene {activeReelChapter.index}/04
                    </span>
                  </div>

                  <div className="flex items-center gap-2">
                    <button
                      type="button"
                      disabled={isRecordingReel}
                      onClick={() => void handleExportReelVideo()}
                      className="px-3 py-1.5 rounded-md bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/50 text-cyan-200 font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer disabled:opacity-50"
                    >
                      <Download className="w-3.5 h-3.5" />
                      <span>{isRecordingReel ? 'Encoding HD...' : 'Export HD Video (.webm)'}</span>
                    </button>
                    <button
                      type="button"
                      onClick={handleFullscreen}
                      aria-label="Fullscreen product reel"
                      className="px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                    >
                      <Maximize2 className="w-3.5 h-3.5" />
                    </button>
                  </div>
                </div>
              </div>
            </>
          )}
        </div>

        {/* Right: Synchronized Chapter Selector & Live Proof Jumps */}
        <div className="lg:col-span-4 flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/50 p-5 space-y-5">
          <div className="space-y-3">
            <div className="text-xs font-mono text-slate-400">
              {activeTrack === 'executive_mp4'
                ? '6 Executive Film Chapters · Click to Jump'
                : '4 Technical Reel Scenes · Click to Inspect'}
            </div>
            <div className="space-y-2 max-h-[300px] overflow-y-auto pr-1">
              {activeTrack === 'executive_mp4'
                ? VIDEO_CHAPTERS.map((ch) => {
                    const active = ch.id === activeChapter.id;
                    return (
                      <button
                        key={ch.id}
                        type="button"
                        onClick={() => void seekToTime(ch.startSec + 0.05, true)}
                        className={`w-full text-left p-2.5 rounded-lg border transition-colors cursor-pointer ${
                          active
                            ? 'border-cyan-500 bg-slate-900 text-slate-100'
                            : 'border-slate-800/80 bg-slate-950/60 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className={active ? 'text-cyan-300 font-bold' : 'text-slate-400'}>
                            {ch.index}. {ch.title}
                          </span>
                          <span className="text-[11px] text-slate-500 tabular-nums">
                            {formatTimestamp(ch.startSec)}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5 leading-snug">
                          {ch.metricLabel}: <span className="text-slate-200 font-mono">{ch.metricValue}</span>
                        </div>
                      </button>
                    );
                  })
                : REEL_CHAPTERS.map((ch) => {
                    const active = ch.id === activeReelChapter.id;
                    return (
                      <button
                        key={ch.id}
                        type="button"
                        onClick={() => {
                          reelTimeRef.current = ch.startSec + 0.05;
                          setReelTime(ch.startSec + 0.05);
                        }}
                        className={`w-full text-left p-3 rounded-lg border transition-colors cursor-pointer ${
                          active
                            ? 'border-emerald-500 bg-slate-900 text-slate-100'
                            : 'border-slate-800/80 bg-slate-950/60 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between text-xs font-mono">
                          <span className={active ? 'text-emerald-300 font-bold' : 'text-slate-400'}>
                            {ch.index}. {ch.title}
                          </span>
                          <span className="text-[11px] text-slate-500 tabular-nums">
                            {formatTimestamp(ch.startSec)}
                          </span>
                        </div>
                        <div className="text-[11px] text-slate-400 mt-1 leading-snug">
                          {ch.subtitle}
                        </div>
                      </button>
                    );
                  })}
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800 space-y-2.5">
            <div className="text-xs font-mono text-emerald-400 flex items-center gap-1.5">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>Verify Live Engineering Claims</span>
            </div>
            <div className="flex flex-col gap-2 text-xs">
              {onOpenHsmConsole && (
                <button
                  type="button"
                  onClick={onOpenHsmConsole}
                  className="w-full px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-emerald-500/40 text-emerald-200 hover:text-emerald-100 flex items-center justify-between transition-colors cursor-pointer"
                >
                  <span>Inspect Open-Source HSM (NetHSM / CrypTech) &amp; ML-DSA-65 Proofs</span>
                  <ArrowRight className="w-3.5 h-3.5 shrink-0" />
                </button>
              )}
              {onOpenArchitecture && (
                <button
                  type="button"
                  onClick={onOpenArchitecture}
                  className="w-full px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-500/40 text-cyan-200 hover:text-cyan-100 flex items-center justify-between transition-colors cursor-pointer"
                >
                  <span className="inline-flex items-center gap-1.5">
                    <Layers className="w-3.5 h-3.5" />
                    Open TOGAF 10 &amp; ArchiMate 3.2 Lab
                  </span>
                  <ArrowRight className="w-3.5 h-3.5 shrink-0" />
                </button>
              )}
              <button
                type="button"
                onClick={onOpenRedTeam}
                className="w-full px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-200 hover:text-cyan-300 flex items-center justify-between transition-colors cursor-pointer"
              >
                <span>Inspect Geopolitical Red Team Center</span>
                <ArrowRight className="w-3.5 h-3.5 shrink-0" />
              </button>
              <button
                type="button"
                onClick={onOpenMatrixOfFlows}
                className="w-full px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-200 hover:text-cyan-300 flex items-center justify-between transition-colors cursor-pointer"
              >
                <span>Verify Matrix of Flows Compliance</span>
                <ArrowRight className="w-3.5 h-3.5 shrink-0" />
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Institutional Investor Conviction Strip */}
      <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-4 border-y border-slate-800 divide-y md:divide-y-0 md:divide-x divide-slate-800">
        {INVESTOR_PILLARS.map((pillar, idx) => (
          <div
            key={pillar.label}
            className={`py-6 ${
              idx === 0
                ? 'lg:pr-6'
                : idx === INVESTOR_PILLARS.length - 1
                  ? 'lg:pl-6'
                  : 'lg:px-6'
            }`}
          >
            <div className="text-xl sm:text-2xl font-bold font-mono tabular-nums text-cyan-300">
              {pillar.metric}
            </div>
            <div className="text-xs font-semibold text-slate-100 mt-1.5">
              {pillar.label}
            </div>
            <p className="text-xs text-slate-400 mt-1.5 leading-relaxed">
              {pillar.detail}
            </p>
          </div>
        ))}
      </div>
    </section>
  );
};
