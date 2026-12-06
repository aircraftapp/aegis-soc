import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  AlertTriangle,
  CheckCircle2,
  Eye,
  FastForward,
  History,
  Pause,
  Play,
  RotateCcw,
  ShieldCheck,
  SkipBack,
  SkipForward,
  Terminal,
  Zap,
} from 'lucide-react';
import { IncidentAnalysisResult, TelemetryEvent } from '../types/security';

export interface AnomalyReplayFrame {
  step: number;
  timeOffsetSec: number;
  timeLabel: string;
  instabilityIndex: number; // 0 - 100
  sigmaDivergence: number; // standard deviations from baseline
  baselineIndex: number;
  dropRateZ: number;
  latencyJitterZ: number;
  edrEntropyZ: number;
  flowVelocityZ: number;
  killChainPhase: string;
  telemetrySample: string;
  sourceNode: string;
  verdict: 'NOMINAL' | 'EARLY_DRIFT_WATCH' | 'ELEVATED_DIVERGENCE' | 'CRITICAL_BREACH' | 'CONTAINED';
  milestone?: 'EARLY_WARNING' | 'CRITICAL_THRESHOLD' | 'PEAK' | 'SOAR_CONTAINMENT';
}

export interface HistoricalIncidentScenario {
  id: string;
  title: string;
  timestamp: string;
  targetAsset: string;
  mitreTactics: string;
  severity: 'CRITICAL' | 'HIGH';
  earlyWarningLeadTime: string;
  peakInstability: number;
  peakSigma: number;
  soarPlaybook: string;
  summary: string;
  frames: AnomalyReplayFrame[];
}

interface AutonomousAnomalyReplayPanelProps {
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  onNavigateTab?: (tab: string) => void;
}

function formatOffset(sec: number): string {
  const m = Math.floor(sec / 60);
  const s = sec % 60;
  return `+${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')}`;
}

function buildScenarioFrames(
  curve: number[],
  node: string,
  phases: string[],
  samples: string[],
  earlyWarningIdx: number,
  criticalIdx: number,
  peakIdx: number,
  containIdx: number
): AnomalyReplayFrame[] {
  return curve.map((idxVal, step) => {
    const timeOffsetSec = step * 20;
    const clampedIdx = Math.max(4, Math.min(99, Number(idxVal.toFixed(1))));
    const sigma = Number(((clampedIdx / 100) * 4.65).toFixed(2));
    const baselineIndex = Number((11 + Math.sin(step * 0.45) * 2.1).toFixed(1));
    const factor = Math.max(0.15, clampedIdx / 92);

    const dropRateZ = Number((factor * 4.1 + (step % 3 === 0 ? 0.25 : -0.1)).toFixed(2));
    const latencyJitterZ = Number((factor * 3.7 + (step % 2 === 0 ? 0.18 : -0.12)).toFixed(2));
    const edrEntropyZ = Number((factor * 4.4 + (step >= earlyWarningIdx && step <= containIdx ? 0.35 : -0.15)).toFixed(2));
    const flowVelocityZ = Number((factor * 3.9 + (step % 4 === 0 ? 0.22 : -0.08)).toFixed(2));

    let verdict: AnomalyReplayFrame['verdict'] = 'NOMINAL';
    if (step >= containIdx && clampedIdx < 50) {
      verdict = 'CONTAINED';
    } else if (clampedIdx >= 78) {
      verdict = 'CRITICAL_BREACH';
    } else if (clampedIdx >= 56) {
      verdict = 'ELEVATED_DIVERGENCE';
    } else if (clampedIdx >= 34) {
      verdict = 'EARLY_DRIFT_WATCH';
    }

    let milestone: AnomalyReplayFrame['milestone'];
    if (step === earlyWarningIdx) milestone = 'EARLY_WARNING';
    else if (step === criticalIdx) milestone = 'CRITICAL_THRESHOLD';
    else if (step === peakIdx) milestone = 'PEAK';
    else if (step === containIdx) milestone = 'SOAR_CONTAINMENT';

    const phaseIdx = Math.min(phases.length - 1, Math.floor((step / curve.length) * phases.length));
    const sampleIdx = Math.min(samples.length - 1, Math.floor((step / curve.length) * samples.length));

    return {
      step,
      timeOffsetSec,
      timeLabel: formatOffset(timeOffsetSec),
      instabilityIndex: clampedIdx,
      sigmaDivergence: sigma,
      baselineIndex,
      dropRateZ: Math.max(0.1, dropRateZ),
      latencyJitterZ: Math.max(0.1, latencyJitterZ),
      edrEntropyZ: Math.max(0.1, edrEntropyZ),
      flowVelocityZ: Math.max(0.1, flowVelocityZ),
      killChainPhase: phases[phaseIdx],
      telemetrySample: samples[sampleIdx],
      sourceNode: node,
      verdict,
      milestone,
    };
  });
}

const HISTORICAL_INCIDENTS: HistoricalIncidentScenario[] = [
  {
    id: 'INC-2026-8910',
    title: 'Multi-Vector C2 Beacon & Fileless memfd Injection',
    timestamp: '2026-11-28 03:14 UTC',
    targetAsset: 'fw-edge-fra-01 · k8s-ingress-04',
    mitreTactics: 'T1071.001 · T1620 · T1055',
    severity: 'CRITICAL',
    earlyWarningLeadTime: '3m 20s before breach',
    peakInstability: 92.4,
    peakSigma: 4.3,
    soarPlaybook: 'SOAR-PB-014 (eBPF XDP Drop + Pod Quarantine)',
    summary:
      'Periodic 30s encrypted HTTPS beacons masked inside normal CDN egress escalated into fileless ELF injection via memfd_create. Behavioral FFT flagged cadence drift at +01:40, 3m 20s before payload execution.',
    frames: buildScenarioFrames(
      [12, 14, 15, 19, 26, 36, 42, 49, 58, 66, 73, 79, 84, 89, 92.4, 90.1, 76, 58, 42, 31, 24, 19, 16, 14],
      'k8s-ingress-04',
      [
        'Baseline Nominal',
        'DNS/TLS Reconnaissance',
        'Early Drift (FFT Beacon)',
        'Fileless memfd_create',
        'Lateral Socket Pivot',
        'SOAR eBPF Containment',
        'Post-Isolation Recovery',
      ],
      [
        'flow=normal tls13_ja4=t13d1516h2 rtt=1.2ms drop_delta=0.1σ',
        'dns_query=cdn-telemetry-eu.net entropy=3.42 nxdomain_ratio=0.04',
        'fft_beacon_lock period=30.0s jitter=0.3% divergence=1.67σ [EARLY WARNING]',
        'ebpf_lsm: pid=44812 syscall=memfd_create("/proc/self/fd/7") entropy=7.84',
        'lateral_probe src=10.42.8.19 dst=10.42.0.10:6443 k8s_apiserver_auth_fail=14',
        'soar_exec playbook=SOAR-PB-014 xdp_drop_map=185.220.101.44 pod_isolated=true',
        'telemetry_stabilized residual_sigma=0.65σ baseline_restored=true',
      ],
      5,
      11,
      14,
      16
    ),
  },
  {
    id: 'INC-2026-8412',
    title: 'DE-CIX /24 RPKI BGP Sub-Prefix Hijack Attempt',
    timestamp: '2026-11-24 14:42 UTC',
    targetAsset: 'gw-core-de-cix-02 · AS64512',
    mitreTactics: 'T1584.008 · T1557',
    severity: 'CRITICAL',
    earlyWarningLeadTime: '4m 00s before convergence',
    peakInstability: 86.5,
    peakSigma: 4.02,
    soarPlaybook: 'SOAR-PB-022 (RPKI MaxLength Guard + Route Dampening)',
    summary:
      'Rogue ASN 199883 originated a more-specific /24 covering sovereign banking ingress space. ECMP imbalance and ROA invalidation velocity spiked Instability Index at +01:20 prior to upstream BGP convergence.',
    frames: buildScenarioFrames(
      [11, 13, 18, 25, 35, 44, 52, 61, 69, 75, 81, 86.5, 84, 72, 54, 38, 28, 21, 17, 15, 14, 13, 12, 12],
      'gw-core-de-cix-02',
      [
        'Baseline Nominal',
        'ECMP Hash Imbalance',
        'RPKI ROA Drift Watch',
        'Rogue /24 Propagation',
        'SOAR MaxLength Drop',
        'BGP RIB Re-Convergence',
      ],
      [
        'bgp_rib_valid=99.4% ecmp_variance=1.8% roa_invalid=0',
        'ecmp_path_skew link=FR5-DECIX-02 delta=+18.4% rtt_jitter=1.4σ',
        'rpki_roa_alert prefix=198.51.100.0/24 origin=AS199883 status=INVALID [EARLY WARNING]',
        'bgp_update_flood peers_affected=11/16 path_prepend_anomaly=true',
        'soar_exec playbook=SOAR-PB-022 bgp_filter=RPKI_STRICT_DROP prefix_dampened=true',
        'bgp_rib_restored roa_valid=99.6% ecmp_variance=2.1% sigma=0.56σ',
      ],
      4,
      10,
      11,
      13
    ),
  },
  {
    id: 'INC-2026-7904',
    title: 'SCADA Modbus FC05 Lateral Interlock Probe',
    timestamp: '2026-11-19 22:08 UTC',
    targetAsset: 'plc-substation-lyon-07 · Purdue L2',
    mitreTactics: 'T0855 · T0846 · T0831',
    severity: 'CRITICAL',
    earlyWarningLeadTime: '2m 40s before coil write',
    peakInstability: 95.2,
    peakSigma: 4.43,
    soarPlaybook: 'SOAR-PB-009 (OT Diode Seal + Zero-Trust Session Kill)',
    summary:
      'Compromised contractor jump host attempted unauthorized Modbus TCP Function Code 05 writes targeting circuit-breaker relays. Behavioral timing jitter caught anomalous PLC polling 2m 40s before write command execution.',
    frames: buildScenarioFrames(
      [10, 12, 16, 23, 37, 46, 57, 68, 76, 83, 90, 95.2, 91, 67, 44, 29, 21, 17, 14, 13, 12, 11, 11, 10],
      'plc-substation-lyon-07',
      [
        'Purdue L2 Nominal',
        'Anomalous OT Polling',
        'Jump-Host Posture Drift',
        'Modbus FC05 Write Attempt',
        'SOAR Diode Interlock',
        'Safe-State Verification',
      ],
      [
        'modbus_tcp poll_interval=500ms±2ms fc_allowlist=FC03_READ_ONLY',
        'ztna_posture_drift user=ext_contractor_04 tpm_attest=STALE sigma=1.72σ [EARLY WARNING]',
        'modbus_scan dst=10.200.4.15:502 register_enum=40001..40255 anomalous_cadence=true',
        'ot_ids_block fc=05_WRITE_SINGLE_COIL coil=0x0014 breaker_interlock=DENIED',
        'soar_exec playbook=SOAR-PB-009 wireguard_peer_revoked=true diode_mode=TX_ONLY',
        'scada_safe_state verified=true plc_cycle_jitter=0.4ms sigma=0.48σ',
      ],
      4,
      9,
      11,
      13
    ),
  },
  {
    id: 'INC-2026-7518',
    title: 'TLS 1.3 Credential Stuffing & Slow-Drip Exfiltration',
    timestamp: '2026-11-14 09:31 UTC',
    targetAsset: 'ztna-gw-par-01 · vault-api-eu',
    mitreTactics: 'T1110.004 · T1041',
    severity: 'HIGH',
    earlyWarningLeadTime: '5m 00s before exfil cap',
    peakInstability: 80.4,
    peakSigma: 3.74,
    soarPlaybook: 'SOAR-PB-019 (FIDO2 Step-Up Challenge + Egress Throttle)',
    summary:
      'Distributed residential proxies rotated OAuth tokens to initiate low-and-slow encrypted egress from the compliance vault. Behavioral flow entropy crossed Early Drift Watch 5m 00s before data threshold.',
    frames: buildScenarioFrames(
      [13, 15, 20, 28, 35, 41, 47, 54, 60, 65, 71, 76, 80.4, 78, 66, 51, 39, 30, 24, 20, 17, 15, 14, 13],
      'ztna-gw-par-01',
      [
        'Baseline Nominal',
        'Distributed Token Churn',
        'Early Drift (Egress Entropy)',
        'Slow-Drip Vault Exfil',
        'SOAR FIDO2 Step-Up',
        'Session Hygiene Restored',
      ],
      [
        'oidc_auth_ok=99.8% egress_rate=4.2MB/min baseline_sigma=0.60σ',
        'auth_asn_diversity_spike unique_asns=48/min failed_refresh=62',
        'egress_entropy_drift dst=object-mirror.cloud ratio=1.63σ [EARLY WARNING]',
        'dlp_inspect encrypted_chunk_cadence=1.8MB/20s vault_scope=DORA_LEDGER',
        'soar_exec playbook=SOAR-PB-019 fido2_challenge_enforced=true token_revoked=48',
        'vault_egress_nominal active_sessions_verified=100% sigma=0.61σ',
      ],
      4,
      12,
      12,
      14
    ),
  },
];

export const AutonomousAnomalyReplayPanel: React.FC<AutonomousAnomalyReplayPanelProps> = ({
  latestAnalysis,
  telemetryEvents,
  onNavigateTab,
}) => {
  // Build optional live session scenario from active telemetry/analysis
  const allScenarios = useMemo<HistoricalIncidentScenario[]>(() => {
    if (!latestAnalysis) return HISTORICAL_INCIDENTS;

    const peakScore = Math.max(
      58,
      Math.min(96, latestAnalysis.predictiveBehaviorModel?.likelihoodOfProgression ?? latestAnalysis.confidenceScore ?? 82)
    );
    const liveCurve = [
      14,
      16,
      20,
      27,
      36,
      44,
      53,
      62,
      Math.round(peakScore * 0.8),
      Math.round(peakScore * 0.9),
      peakScore,
      Math.round(peakScore * 0.96),
      Math.round(peakScore * 0.82),
      Math.round(peakScore * 0.64),
      Math.round(peakScore * 0.48),
      35,
      27,
      22,
      18,
      16,
    ];
    const target =
      latestAnalysis.predictiveBehaviorModel?.behavioralAnomalies?.[0]?.entity ?? 'fw-edge-live-01';
    const recentRaw = telemetryEvents.slice(0, 6).map(
      (ev) => `${ev.proto} ${ev.srcIp} -> ${ev.dstIp} [${ev.action}] ${ev.message.slice(0, 68)}`
    );
    const liveScenario: HistoricalIncidentScenario = {
      id: 'LIVE-TELEMETRY-TRACE',
      title: latestAnalysis.threatClassification || 'Active Live Behavioral Telemetry Capture',
      timestamp: 'Current Session Window',
      targetAsset: `${target} · Active Fleet`,
      mitreTactics: latestAnalysis.predictiveBehaviorModel?.currentKillChainPhase ?? 'Active Behavioral Trace',
      severity: latestAnalysis.severity === 'CRITICAL' || peakScore >= 78 ? 'CRITICAL' : 'HIGH',
      earlyWarningLeadTime: '2m 20s before peak divergence',
      peakInstability: Number(peakScore.toFixed(1)),
      peakSigma: Number(((peakScore / 100) * 4.65).toFixed(2)),
      soarPlaybook: 'SOAR Live Guardrail (Dry-Run Forecast Ready)',
      summary: latestAnalysis.executiveSummary,
      frames: buildScenarioFrames(
        liveCurve,
        target,
        [
          'Live Baseline Capture',
          'Early Telemetry Drift',
          'Behavioral Divergence',
          'Peak Instability Window',
          'Mitigation Settling',
        ],
        recentRaw.length >= 3
          ? recentRaw
          : [
              'live_telemetry_ingest baseline_stable=true sigma=0.65σ',
              'behavioral_model_drift variance_detected=true [EARLY WARNING]',
              'active_correlation entity_deviation_exceeded=true',
              'soar_guardrail_armed impact_forecast_ready=true',
              'post_check stability_converging=true',
            ],
        4,
        9,
        10,
        12
      ),
    };

    return [HISTORICAL_INCIDENTS[0], HISTORICAL_INCIDENTS[1], HISTORICAL_INCIDENTS[2], HISTORICAL_INCIDENTS[3], liveScenario];
  }, [latestAnalysis, telemetryEvents]);

  const [selectedIncidentId, setSelectedIncidentId] = useState<string>(HISTORICAL_INCIDENTS[0].id);
  const [currentStep, setCurrentStep] = useState<number>(14); // Start at peak so initial render tells the full story immediately
  const [isPlaying, setIsPlaying] = useState<boolean>(false);
  const [playbackSpeed, setPlaybackSpeed] = useState<1 | 2 | 4>(1);
  const [highContrast, setHighContrast] = useState<boolean>(false);

  const chartWrapperRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [chartWidth, setChartWidth] = useState<number>(680);

  const activeScenario = useMemo(
    () => allScenarios.find((s) => s.id === selectedIncidentId) ?? allScenarios[0],
    [allScenarios, selectedIncidentId]
  );

  const clampedStep = Math.min(currentStep, activeScenario.frames.length - 1);
  const activeFrame = activeScenario.frames[clampedStep];

  // ResizeObserver for crisp D3 responsiveness
  useEffect(() => {
    const el = chartWrapperRef.current;
    if (!el) return;
    const observer = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 120) {
          setChartWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    observer.observe(el);
    setChartWidth(Math.max(320, Math.floor(el.getBoundingClientRect().width)));
    return () => observer.disconnect();
  }, []);

  // Playback interval engine
  useEffect(() => {
    if (!isPlaying) return;
    const intervalMs = Math.round(750 / playbackSpeed);
    const timer = window.setInterval(() => {
      setCurrentStep((prev) => {
        if (prev >= activeScenario.frames.length - 1) {
          setIsPlaying(false);
          return prev;
        }
        return prev + 1;
      });
    }, intervalMs);
    return () => window.clearInterval(timer);
  }, [isPlaying, playbackSpeed, activeScenario.frames.length]);

  const handleSelectScenario = (id: string) => {
    setSelectedIncidentId(id);
    setIsPlaying(true);
    setCurrentStep(0);
  };

  const handlePlayToggle = () => {
    if (!isPlaying && clampedStep >= activeScenario.frames.length - 1) {
      setCurrentStep(0);
      setIsPlaying(true);
    } else {
      setIsPlaying((prev) => !prev);
    }
  };

  const handleReset = () => {
    setIsPlaying(false);
    setCurrentStep(0);
  };

  // D3.js Instability Index Evolution Chart
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || chartWidth < 200) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const duration = prefersReducedMotion ? 0 : 260;

    const height = 248;
    const margin = { top: 22, right: 20, bottom: 32, left: 42 };
    const innerW = Math.max(120, chartWidth - margin.left - margin.right);
    const innerH = height - margin.top - margin.bottom;

    const frames = activeScenario.frames;
    const replayedFrames = frames.slice(0, clampedStep + 1);

    const palette = highContrast
      ? {
          line: '#38bdf8',
          areaTop: 'rgba(56, 189, 248, 0.36)',
          areaBottom: 'rgba(56, 189, 248, 0.02)',
          criticalBand: 'rgba(255, 59, 92, 0.18)',
          elevatedBand: 'rgba(251, 146, 60, 0.14)',
          watchBand: 'rgba(250, 204, 21, 0.10)',
          earlyMarker: '#facc15',
          peakMarker: '#ff3b5c',
          soarMarker: '#22c55e',
          ghost: '#475569',
          baseline: '#94a3b8',
          axis: '#cbd5e1',
          grid: '#334155',
        }
      : {
          line: '#22d3ee',
          areaTop: 'rgba(34, 211, 238, 0.28)',
          areaBottom: 'rgba(34, 211, 238, 0.01)',
          criticalBand: 'rgba(239, 68, 68, 0.12)',
          elevatedBand: 'rgba(249, 115, 22, 0.08)',
          watchBand: 'rgba(245, 158, 11, 0.06)',
          earlyMarker: '#f59e0b',
          peakMarker: '#f87171',
          soarMarker: '#34d399',
          ghost: '#334155',
          baseline: '#64748b',
          axis: '#94a3b8',
          grid: '#1e293b',
        };

    const svg = d3.select(svgEl);
    svg.attr('viewBox', `0 0 ${chartWidth} ${height}`);

    // Initialize static groups once
    let defs = svg.select<SVGDefsElement>('defs');
    if (defs.empty()) {
      defs = svg.append('defs');
      const grad = defs
        .append('linearGradient')
        .attr('id', 'replay-instability-grad')
        .attr('x1', '0%')
        .attr('y1', '0%')
        .attr('x2', '0%')
        .attr('y2', '100%');
      grad.append('stop').attr('class', 'grad-top').attr('offset', '0%');
      grad.append('stop').attr('class', 'grad-bot').attr('offset', '100%');
    }
    defs.select('.grad-top').attr('stop-color', palette.areaTop);
    defs.select('.grad-bot').attr('stop-color', palette.areaBottom);

    let root = svg.select<SVGGElement>('g.replay-root');
    if (root.empty()) {
      root = svg.append('g').attr('class', 'replay-root');
      root.append('g').attr('class', 'risk-bands');
      root.append('g').attr('class', 'grid-lines');
      root.append('g').attr('class', 'x-axis');
      root.append('g').attr('class', 'y-axis');
      root.append('path').attr('class', 'baseline-path').attr('fill', 'none');
      root.append('path').attr('class', 'ghost-path').attr('fill', 'none');
      root.append('path').attr('class', 'replayed-area');
      root.append('path').attr('class', 'replayed-line').attr('fill', 'none');
      root.append('g').attr('class', 'milestone-markers');
      root.append('line').attr('class', 'playhead-line');
      root.append('circle').attr('class', 'playhead-halo');
      root.append('circle').attr('class', 'playhead-dot');
      root.append('rect').attr('class', 'scrub-overlay').attr('fill', 'transparent').style('cursor', 'pointer');
    }
    root.attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3
      .scaleLinear()
      .domain([0, Math.max(1, frames.length - 1)])
      .range([0, innerW]);

    const yScale = d3.scaleLinear().domain([0, 100]).range([innerH, 0]);

    // Risk threshold bands
    const bands = [
      { y1: 100, y2: 78, fill: palette.criticalBand, label: 'CRITICAL >=3.5σ' },
      { y1: 78, y2: 56, fill: palette.elevatedBand, label: 'ELEVATED 2.5-3.5σ' },
      { y1: 56, y2: 34, fill: palette.watchBand, label: 'EARLY DRIFT 1.5-2.5σ' },
    ];

    const bandSel = root.select<SVGGElement>('g.risk-bands').selectAll<SVGRectElement, typeof bands[0]>('rect').data(bands);
    bandSel
      .enter()
      .append('rect')
      .merge(bandSel)
      .attr('x', 0)
      .attr('width', innerW)
      .attr('y', (d) => yScale(d.y1))
      .attr('height', (d) => Math.max(0, yScale(d.y2) - yScale(d.y1)))
      .attr('fill', (d) => d.fill);
    bandSel.exit().remove();

    const bandLabels = root
      .select<SVGGElement>('g.risk-bands')
      .selectAll<SVGTextElement, typeof bands[0]>('text')
      .data(bands);
    bandLabels
      .enter()
      .append('text')
      .merge(bandLabels)
      .attr('x', innerW - 6)
      .attr('y', (d) => yScale(d.y1) + 11)
      .attr('text-anchor', 'end')
      .attr('font-size', 9)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', palette.axis)
      .attr('opacity', 0.72)
      .text((d) => d.label);
    bandLabels.exit().remove();

    // Horizontal grid lines
    const yTicks = [0, 34, 56, 78, 100];
    const gridSel = root.select<SVGGElement>('g.grid-lines').selectAll<SVGLineElement, number>('line').data(yTicks);
    gridSel
      .enter()
      .append('line')
      .merge(gridSel)
      .attr('x1', 0)
      .attr('x2', innerW)
      .attr('y1', (d) => yScale(d))
      .attr('y2', (d) => yScale(d))
      .attr('stroke', palette.grid)
      .attr('stroke-dasharray', (d) => (d === 78 || d === 34 ? '4,3' : '2,4'))
      .attr('stroke-width', 1);
    gridSel.exit().remove();

    // Axes
    const xAxis = d3
      .axisBottom(xScale)
      .ticks(Math.min(8, Math.floor(innerW / 75)))
      .tickFormat((d) => {
        const idx = Math.max(0, Math.min(frames.length - 1, Math.round(Number(d))));
        return frames[idx]?.timeLabel ?? '';
      });

    root
      .select<SVGGElement>('g.x-axis')
      .attr('transform', `translate(0,${innerH})`)
      .call(xAxis)
      .call((g) => {
        g.select('.domain').attr('stroke', palette.grid);
        g.selectAll('.tick line').attr('stroke', palette.grid);
        g.selectAll('.tick text')
          .attr('fill', palette.axis)
          .attr('font-size', 10)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');
      });

    const yAxis = d3.axisLeft(yScale).tickValues([0, 34, 56, 78, 100]).tickFormat((d) => `${d}`);
    root
      .select<SVGGElement>('g.y-axis')
      .call(yAxis)
      .call((g) => {
        g.select('.domain').attr('stroke', palette.grid);
        g.selectAll('.tick line').attr('stroke', palette.grid);
        g.selectAll('.tick text')
          .attr('fill', palette.axis)
          .attr('font-size', 10)
          .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace');
      });

    // Generators
    const baselineGen = d3
      .line<AnomalyReplayFrame>()
      .x((d) => xScale(d.step))
      .y((d) => yScale(d.baselineIndex))
      .curve(d3.curveMonotoneX);

    const lineGen = d3
      .line<AnomalyReplayFrame>()
      .x((d) => xScale(d.step))
      .y((d) => yScale(d.instabilityIndex))
      .curve(d3.curveMonotoneX);

    const areaGen = d3
      .area<AnomalyReplayFrame>()
      .x((d) => xScale(d.step))
      .y0(innerH)
      .y1((d) => yScale(d.instabilityIndex))
      .curve(d3.curveMonotoneX);

    // Baseline model reference
    root
      .select<SVGPathElement>('path.baseline-path')
      .attr('d', baselineGen(frames) ?? '')
      .attr('stroke', palette.baseline)
      .attr('stroke-width', 1.25)
      .attr('stroke-dasharray', '3,3')
      .attr('opacity', 0.65);

    // Full historical ghost curve
    root
      .select<SVGPathElement>('path.ghost-path')
      .attr('d', lineGen(frames) ?? '')
      .attr('stroke', palette.ghost)
      .attr('stroke-width', 1.5)
      .attr('stroke-dasharray', '4,4')
      .attr('opacity', 0.65);

    // Active replayed area + curve
    const activeColor =
      activeFrame.instabilityIndex >= 78
        ? palette.peakMarker
        : activeFrame.instabilityIndex >= 56
        ? '#fb923c'
        : activeFrame.instabilityIndex >= 34
        ? palette.earlyMarker
        : palette.line;

    root
      .select<SVGPathElement>('path.replayed-area')
      .attr('fill', 'url(#replay-instability-grad)')
      .attr('d', areaGen(replayedFrames) ?? '');

    root
      .select<SVGPathElement>('path.replayed-line')
      .attr('stroke', activeColor)
      .attr('stroke-width', 2.6)
      .attr('d', lineGen(replayedFrames) ?? '');

    // Milestone annotations (revealed once playhead reaches or passes them)
    const milestones = frames.filter(
      (f) => f.milestone === 'EARLY_WARNING' || f.milestone === 'PEAK' || f.milestone === 'SOAR_CONTAINMENT'
    );

    const markerGroup = root.select<SVGGElement>('g.milestone-markers');
    const markerSel = markerGroup.selectAll<SVGGElement, AnomalyReplayFrame>('g.milestone').data(milestones, (d) => d.step);

    const markerEnter = markerSel.enter().append('g').attr('class', 'milestone');
    markerEnter.append('line').attr('class', 'm-line');
    markerEnter.append('circle').attr('class', 'm-dot');
    markerEnter.append('text').attr('class', 'm-label');

    const markerMerge = markerEnter.merge(markerSel);
    markerMerge.attr('opacity', (d) => (d.step <= clampedStep ? 1 : 0.25));

    markerMerge
      .select('line.m-line')
      .attr('x1', (d) => xScale(d.step))
      .attr('x2', (d) => xScale(d.step))
      .attr('y1', 0)
      .attr('y2', innerH)
      .attr('stroke', (d) =>
        d.milestone === 'EARLY_WARNING'
          ? palette.earlyMarker
          : d.milestone === 'PEAK'
          ? palette.peakMarker
          : palette.soarMarker
      )
      .attr('stroke-width', 1)
      .attr('stroke-dasharray', '3,3');

    markerMerge
      .select('circle.m-dot')
      .attr('cx', (d) => xScale(d.step))
      .attr('cy', (d) => yScale(d.instabilityIndex))
      .attr('r', 4)
      .attr('fill', (d) =>
        d.milestone === 'EARLY_WARNING'
          ? palette.earlyMarker
          : d.milestone === 'PEAK'
          ? palette.peakMarker
          : palette.soarMarker
      )
      .attr('stroke', '#020617')
      .attr('stroke-width', 1.5);

    markerMerge
      .select('text.m-label')
      .attr('x', (d) => xScale(d.step))
      .attr('y', -7)
      .attr('text-anchor', 'middle')
      .attr('font-size', 9)
      .attr('font-weight', 700)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('fill', (d) =>
        d.milestone === 'EARLY_WARNING'
          ? palette.earlyMarker
          : d.milestone === 'PEAK'
          ? palette.peakMarker
          : palette.soarMarker
      )
      .text((d) =>
        d.milestone === 'EARLY_WARNING'
          ? 'EARLY WARN'
          : d.milestone === 'PEAK'
          ? 'PEAK σ'
          : 'SOAR CONTAIN'
      );

    markerSel.exit().remove();

    // Animated playhead indicator
    const px = xScale(activeFrame.step);
    const py = yScale(activeFrame.instabilityIndex);

    root
      .select<SVGLineElement>('line.playhead-line')
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('x1', px)
      .attr('x2', px)
      .attr('y1', 0)
      .attr('y2', innerH)
      .attr('stroke', activeColor)
      .attr('stroke-width', 1.5)
      .attr('opacity', 0.85);

    root
      .select<SVGCircleElement>('circle.playhead-halo')
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('cx', px)
      .attr('cy', py)
      .attr('r', 10)
      .attr('fill', activeColor)
      .attr('opacity', 0.22);

    root
      .select<SVGCircleElement>('circle.playhead-dot')
      .transition()
      .duration(duration)
      .ease(d3.easeCubicOut)
      .attr('cx', px)
      .attr('cy', py)
      .attr('r', 5)
      .attr('fill', activeColor)
      .attr('stroke', '#020617')
      .attr('stroke-width', 2);

    // Interactive click-to-scrub overlay
    root
      .select<SVGRectElement>('rect.scrub-overlay')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', innerW)
      .attr('height', innerH)
      .on('click', (event: MouseEvent) => {
        const [mx] = d3.pointer(event);
        const stepIdx = Math.max(0, Math.min(frames.length - 1, Math.round(xScale.invert(mx))));
        setIsPlaying(false);
        setCurrentStep(stepIdx);
      });
  }, [activeScenario, clampedStep, activeFrame, chartWidth, highContrast]);

  const verdictStyle = useMemo(() => {
    switch (activeFrame.verdict) {
      case 'CRITICAL_BREACH':
        return { text: 'text-red-400', border: 'border-red-800/80', bg: 'bg-red-950/50', label: 'CRITICAL BREACH >=3.5σ' };
      case 'ELEVATED_DIVERGENCE':
        return { text: 'text-orange-400', border: 'border-orange-800/80', bg: 'bg-orange-950/40', label: 'ELEVATED DIVERGENCE 2.5–3.5σ' };
      case 'EARLY_DRIFT_WATCH':
        return { text: 'text-amber-300', border: 'border-amber-800/80', bg: 'bg-amber-950/40', label: 'EARLY DRIFT WATCH 1.5–2.5σ' };
      case 'CONTAINED':
        return { text: 'text-emerald-400', border: 'border-emerald-800/80', bg: 'bg-emerald-950/40', label: 'SOAR CONTAINED · RECOVERING' };
      default:
        return { text: 'text-cyan-300', border: 'border-slate-700', bg: 'bg-slate-900', label: 'BASELINE NOMINAL <1.5σ' };
    }
  }, [activeFrame.verdict]);

  const zScoreVectors = [
    { label: 'Packet Drop Variance', z: activeFrame.dropRateZ, color: 'bg-cyan-400' },
    { label: 'Latency Jitter Drift', z: activeFrame.latencyJitterZ, color: 'bg-amber-400' },
    { label: 'EDR Syscall Entropy', z: activeFrame.edrEntropyZ, color: 'bg-purple-400' },
    { label: 'Flow Velocity Anomaly', z: activeFrame.flowVelocityZ, color: 'bg-red-400' },
  ];

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-5">
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <History className="w-4 h-4 shrink-0" />
            <span>AUTONOMOUS ANOMALY REPLAY · BEHAVIORAL MODEL RE-SIMULATION</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Historical Attack Telemetry Replay &amp; Instability Index Evolution
          </h2>
          <p className="text-xs text-slate-400">
            Select a past incident to re-run raw telemetry frames through the behavioral divergence model and inspect proactive early-warning lead time before threshold breach.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setHighContrast((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono border transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
              highContrast
                ? 'bg-amber-950/60 border-amber-500 text-amber-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
          >
            <Eye className="w-3.5 h-3.5" />
            <span>{highContrast ? 'High-Contrast NOC: ON' : 'High-Contrast NOC'}</span>
          </button>

          {onNavigateTab && (
            <button
              type="button"
              onClick={() => onNavigateTab('soar')}
              className="px-3 py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-950 hover:bg-slate-800 text-cyan-300 border border-cyan-800/80 transition-colors inline-flex items-center gap-1.5 cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>Test in AI SOAR</span>
            </button>
          )}
        </div>
      </div>

      {/* Incident Scenario Selector Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-5 gap-2.5">
        {allScenarios.map((scenario) => {
          const isSelected = scenario.id === activeScenario.id;
          return (
            <button
              key={scenario.id}
              type="button"
              onClick={() => handleSelectScenario(scenario.id)}
              className={`text-left p-3 rounded-lg border transition-colors cursor-pointer flex flex-col justify-between gap-2 ${
                isSelected
                  ? 'bg-cyan-950/40 border-cyan-500/80'
                  : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2 text-[10px] font-mono">
                <span className={isSelected ? 'text-cyan-300 font-bold' : 'text-slate-400 font-semibold'}>
                  {scenario.id}
                </span>
                <span
                  className={
                    scenario.severity === 'CRITICAL'
                      ? 'text-red-400 font-semibold'
                      : 'text-amber-400 font-semibold'
                  }
                >
                  {scenario.peakInstability.toFixed(0)}/100
                </span>
              </div>
              <div className="text-xs font-semibold text-slate-100 leading-snug line-clamp-2">
                {scenario.title}
              </div>
              <div className="text-[10px] font-mono text-emerald-400 truncate">
                {scenario.earlyWarningLeadTime}
              </div>
            </button>
          );
        })}
      </div>

      {/* Main Split: D3 Instability Index Evolution Chart (Left 8 cols) + Live Frame Telemetry Inspector (Right 4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        {/* Left: D3 Chart & Transport Controls */}
        <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
          {/* Selected Incident Metadata Row */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="space-y-0.5">
              <div className="font-semibold text-slate-100">{activeScenario.title}</div>
              <div className="text-[11px] font-mono text-slate-400">
                {activeScenario.timestamp} · Target: <span className="text-slate-200">{activeScenario.targetAsset}</span> · {activeScenario.mitreTactics}
              </div>
            </div>
            <div className={`px-2.5 py-1 rounded-md border text-[11px] font-mono font-semibold ${verdictStyle.bg} ${verdictStyle.border} ${verdictStyle.text}`}>
              {verdictStyle.label}
            </div>
          </div>

          {/* D3 Responsive SVG Canvas */}
          <div ref={chartWrapperRef} className="w-full min-h-[248px]">
            <svg
              ref={svgRef}
              className="w-full h-[248px] select-none overflow-visible"
              role="img"
              aria-label={`Autonomous anomaly replay chart showing Instability Index evolution for ${activeScenario.title}`}
            />
          </div>

          {/* Transport Bar & Scrubber */}
          <div className="space-y-2.5 pt-2 border-t border-slate-800/80">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={handlePlayToggle}
                  className="px-3.5 py-1.5 rounded-lg text-xs font-mono font-semibold bg-cyan-400 hover:bg-cyan-300 text-slate-950 transition-colors inline-flex items-center gap-1.5 cursor-pointer"
                >
                  {isPlaying ? <Pause className="w-3.5 h-3.5" /> : <Play className="w-3.5 h-3.5" />}
                  <span>{isPlaying ? 'Pause Replay' : clampedStep >= activeScenario.frames.length - 1 ? 'Replay Incident' : 'Run Re-Simulation'}</span>
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setIsPlaying(false);
                    setCurrentStep((prev) => Math.max(0, prev - 1));
                  }}
                  disabled={clampedStep <= 0}
                  title="Step Back 20s"
                  className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 disabled:opacity-40 cursor-pointer"
                >
                  <SkipBack className="w-3.5 h-3.5" />
                </button>

                <button
                  type="button"
                  onClick={() => {
                    setIsPlaying(false);
                    setCurrentStep((prev) => Math.min(activeScenario.frames.length - 1, prev + 1));
                  }}
                  disabled={clampedStep >= activeScenario.frames.length - 1}
                  title="Step Forward 20s"
                  className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 disabled:opacity-40 cursor-pointer"
                >
                  <SkipForward className="w-3.5 h-3.5" />
                </button>

                <button
                  type="button"
                  onClick={handleReset}
                  title="Reset to T+00:00"
                  className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5" />
                </button>
              </div>

              <div className="flex items-center gap-2 text-xs font-mono">
                <span className="text-slate-400 flex items-center gap-1">
                  <FastForward className="w-3.5 h-3.5" />
                  <span>Speed:</span>
                </span>
                {([1, 2, 4] as const).map((spd) => (
                  <button
                    key={spd}
                    type="button"
                    onClick={() => setPlaybackSpeed(spd)}
                    className={`px-2 py-1 rounded border transition-colors cursor-pointer ${
                      playbackSpeed === spd
                        ? 'bg-cyan-950 border-cyan-500 text-cyan-300 font-bold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {spd}x
                  </button>
                ))}
              </div>
            </div>

            {/* Interactive Timeline Scrubber */}
            <div className="flex items-center gap-3 text-[11px] font-mono text-slate-400">
              <span className="tabular-nums text-cyan-300 font-semibold w-12">{activeFrame.timeLabel}</span>
              <input
                type="range"
                min={0}
                max={activeScenario.frames.length - 1}
                value={clampedStep}
                onChange={(e) => {
                  setIsPlaying(false);
                  setCurrentStep(Number(e.target.value));
                }}
                aria-label="Replay timeline scrubber"
                className="flex-1 accent-cyan-400 cursor-pointer"
              />
              <span className="tabular-nums text-slate-500 w-12 text-right">
                {activeScenario.frames[activeScenario.frames.length - 1]?.timeLabel}
              </span>
            </div>
          </div>
        </div>

        {/* Right: Synchronized Live Behavioral Model Frame Inspector */}
        <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
          {/* Primary Readout */}
          <div className="space-y-3">
            <div className="flex items-center justify-between text-xs font-mono text-slate-400">
              <span className="flex items-center gap-1.5">
                <Activity className="w-3.5 h-3.5 text-cyan-400" />
                <span>FRAME {clampedStep + 1}/{activeScenario.frames.length}</span>
              </span>
              <span className="tabular-nums text-slate-300">{activeFrame.timeLabel}</span>
            </div>

            <div className="grid grid-cols-2 gap-2.5">
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-[10px] font-mono uppercase text-slate-400">Instability Index</div>
                <div className={`text-2xl font-bold font-mono tabular-nums mt-0.5 ${verdictStyle.text}`}>
                  {activeFrame.instabilityIndex.toFixed(1)}
                  <span className="text-xs text-slate-500 font-normal"> / 100</span>
                </div>
              </div>
              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800">
                <div className="text-[10px] font-mono uppercase text-slate-400">Model Divergence</div>
                <div className="text-2xl font-bold font-mono tabular-nums text-slate-100 mt-0.5">
                  {activeFrame.sigmaDivergence.toFixed(2)}σ
                </div>
              </div>
            </div>

            {/* Active Kill Chain Phase */}
            <div className="p-2.5 rounded-lg bg-slate-900/90 border border-slate-800 flex items-center justify-between text-xs">
              <span className="text-slate-400 font-mono text-[11px]">Kill-Chain Phase</span>
              <span className="font-semibold text-slate-100">{activeFrame.killChainPhase}</span>
            </div>

            {/* 4 Behavioral Sub-Vector Z-Scores */}
            <div className="space-y-2 pt-1">
              <div className="text-[10px] font-mono uppercase text-slate-400">
                Behavioral Feature Z-Score Breakdown
              </div>
              {zScoreVectors.map((vec) => {
                const pct = Math.min(100, (vec.z / 4.8) * 100);
                return (
                  <div key={vec.label} className="space-y-1">
                    <div className="flex items-center justify-between text-[11px] font-mono">
                      <span className="text-slate-300">{vec.label}</span>
                      <span className="tabular-nums text-slate-200 font-semibold">{vec.z.toFixed(2)}σ</span>
                    </div>
                    <div className="h-1.5 rounded-full bg-slate-900 overflow-hidden">
                      <div
                        className={`h-full rounded-full transition-all duration-200 ${vec.color}`}
                        style={{ width: `${pct}%` }}
                      />
                    </div>
                  </div>
                );
              })}
            </div>
          </div>

          {/* Replayed Raw Telemetry Packet + Proactive Lead-Time Verdict */}
          <div className="space-y-2.5 pt-2 border-t border-slate-800">
            <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800 font-mono text-[11px] space-y-1">
              <div className="flex items-center gap-1.5 text-slate-400 text-[10px] uppercase">
                <Terminal className="w-3 h-3 text-cyan-400" />
                <span>Replayed Telemetry Payload ({activeFrame.sourceNode})</span>
              </div>
              <div className="text-cyan-200 break-words leading-relaxed">
                {activeFrame.telemetrySample}
              </div>
            </div>

            <div className="flex items-start gap-2 text-[11px] text-slate-300">
              {activeFrame.verdict === 'CONTAINED' ? (
                <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
              ) : activeFrame.verdict === 'CRITICAL_BREACH' ? (
                <AlertTriangle className="w-4 h-4 text-red-400 shrink-0 mt-0.5" />
              ) : (
                <ShieldCheck className="w-4 h-4 text-cyan-400 shrink-0 mt-0.5" />
              )}
              <div className="leading-relaxed">
                <span className="font-semibold text-slate-100">Lead Time:</span> {activeScenario.earlyWarningLeadTime} ·{' '}
                <span className="text-slate-400">{activeScenario.soarPlaybook}</span>
              </div>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
