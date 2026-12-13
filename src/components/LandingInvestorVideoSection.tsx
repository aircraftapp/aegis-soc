import React, { useEffect, useRef, useState } from 'react';
import {
  ArrowRight,
  Captions,
  Download,
  Maximize2,
  Pause,
  Play,
  ShieldCheck,
  Volume2,
  VolumeX,
} from 'lucide-react';
import posterSocImg from '../assets/images/video_frame_command_soc_1797155282918.jpg';

interface LandingInvestorVideoSectionProps {
  onOpenInvestorRoom: () => void;
  onOpenRedTeam: () => void;
  onOpenMatrixOfFlows: () => void;
}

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
    endSec: 6,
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
    startSec: 6,
    endSec: 12,
    title: 'Multi-OS SOC, IAM/PAM & Red Team',
    captionHeadline: 'Autonomous Containment, Zero-Standing PAM & Live Geopolitical TLPT',
    captionBody:
      'One command plane unifies OpenBSD PF, Linux eBPF, NSX-T, four-eyes JIT PAM bastions, and nation-state adversary emulation (APT44, Volt Typhoon, Lazarus, APT29).',
    metricLabel: 'Median Containment SLA',
    metricValue: '< 1.2s Kernel Block',
  },
  {
    id: 'quantum',
    index: '03',
    startSec: 12,
    endSec: 18,
    title: 'Post-Quantum & Verified Flows',
    captionHeadline: 'ML-KEM-768 PQC, ETSI QKD 014 & Verified Matrix of Flows',
    captionBody:
      'Every North-South, East-West, Control Plane, and Optical flow is continuously audited against NIS2, DORA, ANSSI RéCyF, LPM, ISO 27001, PCI-DSS v4.0.1, and IEC 62443.',
    metricLabel: 'PQC Handshake Overhead',
    metricValue: '< 0.4ms AVX-512',
  },
  {
    id: 'investor',
    index: '04',
    startSec: 18,
    endSec: 24,
    title: 'Institutional Investor Thesis',
    captionHeadline: 'Category-Defining European Cyber Sovereignty with Enterprise Unit Economics',
    captionBody:
      'Consolidates five legacy security tools into one verifiable sovereign stack, targeting 82% software gross margin, 90-day paid pilots, and high net dollar retention across regulated sectors.',
    metricLabel: 'Legacy Stack Consolidation',
    metricValue: '5 Tools -> 1 Stack',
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
    metric: '82% Target GM',
    label: 'Software-Defined Kernel Moat',
    detail:
      'Runs on sovereign cloud, bare-metal OpenBSD/Linux, and air-gapped enclaves without hyperscaler lock-in—preserving high recurring software margins.',
  },
  {
    metric: '5-to-1 Consolidation',
    label: 'Board-Approved CFO Payback',
    detail:
      'Replaces fragmented firewall managers, legacy SIEM ingestion, standalone PAM bastions, OT/NDR sensors, and manual compliance prep in under 6 months.',
  },
  {
    metric: '100% Credit Pilot',
    label: 'Zero-Friction Enterprise Land & Expand',
    detail:
      '90-day executive pilot deploys cleanly via Stripe, SEPA Instant, Chorus Pro B2G, or SWIFT PO with full credit into multi-year fleet expansion.',
  },
];

export const LandingInvestorVideoSection: React.FC<LandingInvestorVideoSectionProps> = ({
  onOpenInvestorRoom,
  onOpenRedTeam,
  onOpenMatrixOfFlows,
}) => {
  const videoRef = useRef<HTMLVideoElement | null>(null);
  const [isPlaying, setIsPlaying] = useState(false);
  const [isMuted, setIsMuted] = useState(true);
  const [showCaptions, setShowCaptions] = useState(true);
  const [currentTime, setCurrentTime] = useState(0);
  const [duration, setDuration] = useState(24);
  const [videoLoadFailed, setVideoLoadFailed] = useState(false);

  const activeChapter =
    VIDEO_CHAPTERS.find(
      (ch) => currentTime >= ch.startSec && currentTime < ch.endSec
    ) || VIDEO_CHAPTERS[VIDEO_CHAPTERS.length - 1];

  useEffect(() => {
    const el = videoRef.current;
    if (!el) return;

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
  }, []);

  const togglePlayback = async () => {
    const el = videoRef.current;
    if (!el) return;
    if (el.paused) {
      try {
        await el.play();
      } catch {
        // Autoplay/play policy fallback handled gracefully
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
    const el = videoRef.current;
    if (!el) return;
    if (el.requestFullscreen) {
      void el.requestFullscreen();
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
      className="scroll-mt-24 max-w-7xl mx-auto px-6 py-16 lg:py-20 border-t border-slate-800/80 space-y-12"
    >
      {/* Section Header */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-6">
        <div className="max-w-2xl space-y-2.5">
          <div className="text-xs font-mono text-cyan-400 font-semibold">
            Executive Briefing Film · Institutional Investor Thesis
          </div>
          <h2
            className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100"
            style={{ textWrap: 'balance' }}
          >
            Built for Sovereign Resilience and Institutional Conviction
          </h2>
          <p className="text-sm text-slate-400 leading-relaxed">
            Watch the 4-chapter architecture and market briefing, inspect our live verifiable product controls, and review why European and NATO-aligned critical infrastructure leaders consolidate on AegisCore.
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

      {/* Main Split: 16:9 Cinema Briefing Player + Chapter Navigator */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-8 items-stretch">
        {/* Left: HTML5 Video Player with Measured Contrast Scrim & Synchronized Captions */}
        <div className="lg:col-span-8 flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
          <div className="relative aspect-video w-full bg-slate-950 overflow-hidden group">
            {!videoLoadFailed ? (
              <video
                ref={videoRef}
                src="/aegiscore-executive-briefing.mp4"
                poster={posterSocImg}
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
                src={posterSocImg}
                alt="AegisCore Sovereign Cybersecurity Operations Center in Paris"
                referrerPolicy="no-referrer"
                className="w-full h-full object-cover"
              />
            )}

            {/* Measured contrast scrim for crisp WCAG AA typography over video frames */}
            <div
              className="pointer-events-none absolute inset-0 bg-gradient-to-t from-slate-950/90 via-slate-950/30 to-slate-950/20"
              aria-hidden="true"
            />

            {/* Top-left subtle chapter indicator */}
            <div className="pointer-events-none absolute top-4 left-4 right-4 flex items-center justify-between text-xs font-mono text-slate-200">
              <span>
                Chapter {activeChapter.index} / 04 · {activeChapter.title}
              </span>
              <span className="tabular-nums text-cyan-300 font-semibold">
                {activeChapter.metricValue}
              </span>
            </div>

            {/* Center Play trigger when paused */}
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

            {/* Synchronized Lower-Third Executive Captions */}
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

          {/* Player Transport & Timeline Scrubber Bar */}
          <div className="px-4 py-3 bg-slate-900/90 border-t border-slate-800 space-y-2.5">
            {/* Interactive Timeline Bar with 4 Chapter Segments */}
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
        </div>

        {/* Right: Synchronized 4-Chapter Selector & Direct Live Proof Jumps */}
        <div className="lg:col-span-4 flex flex-col justify-between rounded-xl border border-slate-800 bg-slate-900/50 p-5 space-y-5">
          <div className="space-y-3">
            <div className="text-xs font-mono text-slate-400">
              Interactive Chapters · Click to Jump
            </div>
            <div className="space-y-2">
              {VIDEO_CHAPTERS.map((ch) => {
                const active = ch.id === activeChapter.id;
                return (
                  <button
                    key={ch.id}
                    type="button"
                    onClick={() => void seekToTime(ch.startSec + 0.05, true)}
                    className={`w-full text-left p-3 rounded-lg border transition-colors cursor-pointer ${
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
                    <div className="text-[11px] text-slate-400 mt-1 leading-snug">
                      {ch.metricLabel}: <span className="text-slate-200 font-mono">{ch.metricValue}</span>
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

      {/* Institutional Investor Conviction Strip (4 Quantitative Moats) */}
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
