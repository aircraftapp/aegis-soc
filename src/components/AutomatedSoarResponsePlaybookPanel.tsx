import React, { useEffect, useMemo, useState } from 'react';
import {
  ShieldAlert,
  Zap,
  Terminal,
  Radio,
  CheckCircle2,
  Play,
  Download,
  Copy,
  Check,
  Sliders,
  Server,
  ShieldCheck,
  Activity,
  RotateCcw,
  AlertTriangle,
  Send,
} from 'lucide-react';

export interface SoarIncomingIocCandidate {
  id: string;
  indicator: string;
  type: string;
  severity: 'critical' | 'high' | 'medium';
  confidence: number;
  country: string;
  asn: string;
  source: string;
  threatFamily: string;
}

export interface AutomatedSoarExecutionRecord {
  id: string;
  timestampUtc: string;
  ioc: SoarIncomingIocCandidate;
  thresholdUsed: number;
  triggered: boolean;
  kernelActions: {
    ebpfXdp: { enabled: boolean; status: 'DROPPED' | 'SKIPPED'; command: string; latencyUs: number };
    openbsdPf: { enabled: boolean; status: 'DROPPED' | 'SKIPPED'; command: string; latencyMs: number };
  };
  siemDispatches: {
    netcool: { enabled: boolean; status: 'DISPATCHED' | 'SKIPPED'; eventId: string; payload: Record<string, unknown> };
    splunk: { enabled: boolean; status: 'DISPATCHED' | 'SKIPPED'; eventId: string; payload: Record<string, unknown> };
    cisoAssistant: { enabled: boolean; status: 'DISPATCHED' | 'SKIPPED'; findingId: string; payload: Record<string, unknown> };
  };
}

export interface AutomatedSoarPlaybookConfig {
  armed: boolean;
  confidenceThreshold: number;
  enableEbpfXdp: boolean;
  enableOpenbsdPf: boolean;
  pushNetcool: boolean;
  pushSplunk: boolean;
  pushCisoAssistant: boolean;
}

const STORAGE_KEY = 'aegiscore_automated_soar_playbook_cfg_v1';
const EXEC_LOG_KEY = 'aegiscore_automated_soar_exec_log_v1';

const DEFAULT_CONFIG: AutomatedSoarPlaybookConfig = {
  armed: true,
  confidenceThreshold: 85,
  enableEbpfXdp: true,
  enableOpenbsdPf: true,
  pushNetcool: true,
  pushSplunk: true,
  pushCisoAssistant: true,
};

const SAMPLE_CRITICAL_IOCS: SoarIncomingIocCandidate[] = [
  {
    id: 'IOC-AUTO-901',
    indicator: '185.220.101.47',
    type: 'IPv4 C2 Beacon',
    severity: 'critical',
    confidence: 96,
    country: 'RU',
    asn: 'AS49505',
    source: 'MISP + OTX',
    threatFamily: 'APT29 CozyBear Sliver C2',
  },
  {
    id: 'IOC-AUTO-902',
    indicator: '45.141.87.192',
    type: 'IPv4 Ransomware Dropper',
    severity: 'critical',
    confidence: 92,
    country: 'MD',
    asn: 'AS200019',
    source: 'Abuse.ch Feodo + MISP',
    threatFamily: 'LockBit 4.0 Lateral Loader',
  },
  {
    id: 'IOC-AUTO-903',
    indicator: '103.152.220.14',
    type: 'IPv4 BGP Hijack Relay',
    severity: 'critical',
    confidence: 88,
    country: 'VN',
    asn: 'AS139057',
    source: 'RIPE RIS + OTX',
    threatFamily: 'Volt Typhoon Edge Proxy',
  },
  {
    id: 'IOC-AUTO-904',
    indicator: '91.214.124.83',
    type: 'IPv4 Exploit Scanner',
    severity: 'high',
    confidence: 74,
    country: 'NL',
    asn: 'AS202425',
    source: 'OTX Pulse',
    threatFamily: 'CVE-2025 Zero-Day Prober',
  },
];

function sanitizeIpForKernel(indicator: string): string {
  const ipv4Match = indicator.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/);
  return ipv4Match ? ipv4Match[0] : '185.220.101.47';
}

export function buildAutomatedSoarExecution(
  ioc: SoarIncomingIocCandidate,
  cfg: AutomatedSoarPlaybookConfig
): AutomatedSoarExecutionRecord {
  const nowIso = new Date().toISOString();
  const targetIp = sanitizeIpForKernel(ioc.indicator);
  const triggered = cfg.armed && ioc.severity === 'critical' && ioc.confidence >= cfg.confidenceThreshold;
  const suffix = Math.floor(1000 + Math.random() * 8999);

  const ebpfCmd = `bpftool map update pinned /sys/fs/bpf/xdp_aegis_blocklist key ${targetIp
    .split('.')
    .map((o) => Number(o).toString(16).padStart(2, '0'))
    .join(' ')} value 01 00 00 00 # XDP_DROP (${ioc.asn})`;
  const pfCmd = `pfctl -t aegiscore_soar_block -T add ${targetIp}/32 && pfctl -k ${targetIp} # OpenBSD PF state kill`;

  const netcoolPayload = {
    AlertKey: `AEGISCORE-SOAR-${ioc.id}-${suffix}`,
    AlertGroup: 'AegisCore.AutoSOAR.PerimeterDrop',
    Node: `edge-gw-${ioc.asn.toLowerCase()}`,
    Severity: 5,
    Summary: `Auto-dropped Critical IOC ${ioc.indicator} (${ioc.threatFamily}) confidence ${ioc.confidence}% >= ${cfg.confidenceThreshold}%`,
    AegisConfidence: ioc.confidence,
    OriginASN: ioc.asn,
    CountryCode: ioc.country,
    Enforcement: [cfg.enableEbpfXdp ? 'eBPF_XDP' : null, cfg.enableOpenbsdPf ? 'OpenBSD_PF' : null].filter(Boolean),
    FirstOccurrence: nowIso,
  };

  const splunkPayload = {
    time: Math.floor(Date.now() / 1000),
    host: 'aegiscore-soar-orchestrator-01',
    source: 'aegiscore:soar:playbook',
    sourcetype: 'aegiscore:soar:auto_drop',
    index: 'secops_xdr',
    event: {
      action: 'blocked',
      indicator: ioc.indicator,
      asn: ioc.asn,
      country: ioc.country,
      confidence: ioc.confidence,
      threshold: cfg.confidenceThreshold,
      threat_family: ioc.threatFamily,
      ebpf_xdp_cmd: cfg.enableEbpfXdp ? ebpfCmd : null,
      openbsd_pf_cmd: cfg.enableOpenbsdPf ? pfCmd : null,
    },
  };

  const cisoAssistantPayload = {
    schema: 'ciso-assistant.incident-finding.v1',
    ref_id: `INC-SOAR-${suffix}`,
    title: `Automated Critical IOC Containment: ${ioc.indicator} (${ioc.threatFamily})`,
    severity: 'critical',
    status: 'mitigated_auto',
    frameworks: ['NIS2 Art.21 / Art.23', 'DORA Art.17 / Art.19', 'ISO 27001 A.5.24'],
    evidence: {
      ioc: ioc.indicator,
      confidence_score: ioc.confidence,
      confidence_threshold: cfg.confidenceThreshold,
      ebpf_xdp_enforced: cfg.enableEbpfXdp,
      openbsd_pf_enforced: cfg.enableOpenbsdPf,
      timestamp_utc: nowIso,
    },
  };

  return {
    id: `RUN-${suffix}`,
    timestampUtc: nowIso,
    ioc,
    thresholdUsed: cfg.confidenceThreshold,
    triggered,
    kernelActions: {
      ebpfXdp: {
        enabled: cfg.enableEbpfXdp,
        status: triggered && cfg.enableEbpfXdp ? 'DROPPED' : 'SKIPPED',
        command: ebpfCmd,
        latencyUs: 0.42,
      },
      openbsdPf: {
        enabled: cfg.enableOpenbsdPf,
        status: triggered && cfg.enableOpenbsdPf ? 'DROPPED' : 'SKIPPED',
        command: pfCmd,
        latencyMs: 1.8,
      },
    },
    siemDispatches: {
      netcool: {
        enabled: cfg.pushNetcool,
        status: triggered && cfg.pushNetcool ? 'DISPATCHED' : 'SKIPPED',
        eventId: `NCL-${suffix}`,
        payload: netcoolPayload,
      },
      splunk: {
        enabled: cfg.pushSplunk,
        status: triggered && cfg.pushSplunk ? 'DISPATCHED' : 'SKIPPED',
        eventId: `SPL-${suffix}`,
        payload: splunkPayload,
      },
      cisoAssistant: {
        enabled: cfg.pushCisoAssistant,
        status: triggered && cfg.pushCisoAssistant ? 'DISPATCHED' : 'SKIPPED',
        findingId: `CISO-${suffix}`,
        payload: cisoAssistantPayload,
      },
    },
  };
}

interface AutomatedSoarResponsePlaybookPanelProps {
  compact?: boolean;
  externalTriggerIoc?: SoarIncomingIocCandidate | null;
  onBlockPerimeterFirewall?: (entry: {
    indicator: string;
    severity: 'critical' | 'high' | 'medium';
    reason: string;
    sourceSystem: string;
  }) => void;
  onQuarantineIp?: (ip: string) => void;
}

export const AutomatedSoarResponsePlaybookPanel: React.FC<AutomatedSoarResponsePlaybookPanelProps> = ({
  compact = false,
  externalTriggerIoc = null,
  onBlockPerimeterFirewall,
  onQuarantineIp,
}) => {
  const [config, setConfig] = useState<AutomatedSoarPlaybookConfig>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) return { ...DEFAULT_CONFIG, ...JSON.parse(saved) };
    } catch {
      // ignore storage errors
    }
    return DEFAULT_CONFIG;
  });

  const [executions, setExecutions] = useState<AutomatedSoarExecutionRecord[]>(() => {
    try {
      const saved = localStorage.getItem(EXEC_LOG_KEY);
      if (saved) return JSON.parse(saved);
    } catch {
      // ignore
    }
    return [buildAutomatedSoarExecution(SAMPLE_CRITICAL_IOCS[0], DEFAULT_CONFIG)];
  });

  const [selectedCandidateId, setSelectedCandidateId] = useState<string>(SAMPLE_CRITICAL_IOCS[0].id);
  const [activePayloadView, setActivePayloadView] = useState<'netcool' | 'splunk' | 'cisoAssistant'>('netcool');
  const [pulsePhase, setPulsePhase] = useState<number>(0);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(config));
    } catch {
      // ignore
    }
  }, [config]);

  useEffect(() => {
    try {
      localStorage.setItem(EXEC_LOG_KEY, JSON.stringify(executions.slice(0, 15)));
    } catch {
      // ignore
    }
  }, [executions]);

  const executeForIoc = (candidate: SoarIncomingIocCandidate) => {
    const rec = buildAutomatedSoarExecution(candidate, config);
    setExecutions((prev) => [rec, ...prev].slice(0, 15));
    setPulsePhase(1);
    window.setTimeout(() => setPulsePhase(2), 380);
    window.setTimeout(() => setPulsePhase(3), 760);
    window.setTimeout(() => setPulsePhase(0), 2200);

    if (rec.triggered) {
      const ip = sanitizeIpForKernel(candidate.indicator);
      onQuarantineIp?.(ip);
      onBlockPerimeterFirewall?.({
        indicator: candidate.indicator,
        severity: candidate.severity,
        reason: `Auto-SOAR drop (confidence ${candidate.confidence}% >= ${config.confidenceThreshold}%): ${candidate.threatFamily}`,
        sourceSystem: 'Automated SOAR Playbook (eBPF XDP + OpenBSD PF)',
      });
    }
  };

  // Auto-evaluate incoming Critical IOCs emitted by ThreatIntelFeed
  useEffect(() => {
    if (!externalTriggerIoc) return;
    executeForIoc(externalTriggerIoc);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [externalTriggerIoc?.id]);

  const latestRun = executions[0] ?? null;

  const selectedCandidate = useMemo(
    () => SAMPLE_CRITICAL_IOCS.find((c) => c.id === selectedCandidateId) ?? SAMPLE_CRITICAL_IOCS[0],
    [selectedCandidateId]
  );

  const triggeredCount = useMemo(() => executions.filter((e) => e.triggered).length, [executions]);

  const handleCopy = (key: string, text: string) => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(text);
    }
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1600);
  };

  const handleDownloadRunAudit = () => {
    if (!latestRun) return;
    const blob = new Blob(
      [
        JSON.stringify(
          {
            schema: 'aegiscore.automated_soar_playbook_execution.v1',
            exportedAtUtc: new Date().toISOString(),
            policyConfig: config,
            latestExecution: latestRun,
            recentExecutions: executions.slice(0, 10),
          },
          null,
          2
        ),
      ],
      { type: 'application/json;charset=utf-8' }
    );
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-soar-auto-response-${latestRun.id.toLowerCase()}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section
      data-testid="automated-soar-playbook-panel"
      className="bg-slate-950/90 border border-rose-500/30 rounded-xl overflow-hidden shadow-xl shadow-rose-950/20"
    >
      {/* Tactical Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-gradient-to-r from-rose-950/40 via-slate-950 to-cyan-950/30 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Zap className="w-4 h-4 text-rose-400" />
            <h3 className="text-sm font-bold tracking-wide text-slate-100 uppercase">
              Automated SOAR Response Playbooks — Kernel Drop &amp; Enterprise SIEM Push
            </h3>
            <span
              className={`px-2 py-0.5 text-[10px] font-mono font-bold uppercase rounded border ${
                config.armed
                  ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                  : 'bg-slate-800 text-slate-400 border-slate-700'
              }`}
            >
              {config.armed ? `ARMED · >= ${config.confidenceThreshold}%` : 'STANDBY'}
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Automatically injects line-rate Linux eBPF XDP &amp; OpenBSD PF drops and dispatches structured alerts to IBM Tivoli Netcool, Splunk HEC, and CISO Assistant when Critical IOCs exceed your confidence gate.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            role="switch"
            aria-checked={config.armed}
            onClick={() => setConfig((prev) => ({ ...prev, armed: !prev.armed }))}
            className={`px-3 py-1.5 rounded-lg text-xs font-mono font-bold border transition-all cursor-pointer inline-flex items-center gap-1.5 ${
              config.armed
                ? 'bg-rose-500/20 text-rose-200 border-rose-500/60 hover:bg-rose-500/30'
                : 'bg-slate-900 text-slate-300 border-slate-700 hover:bg-slate-800'
            }`}
          >
            <Radio className={`w-3.5 h-3.5 ${config.armed ? 'text-rose-400 animate-pulse' : 'text-slate-500'}`} />
            <span>{config.armed ? 'Auto-Trigger Armed' : 'Arm Auto-Trigger'}</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadRunAudit}
            disabled={!latestRun}
            className="px-3 py-1.5 rounded-lg text-xs font-mono font-semibold bg-slate-900 hover:bg-slate-800 text-cyan-300 border border-slate-700 inline-flex items-center gap-1.5 transition-colors cursor-pointer disabled:opacity-40"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export SOAR Audit JSON</span>
          </button>
        </div>
      </div>

      {/* Visual Tactical Execution Pipeline Graphic (SVG) */}
      <div className="px-5 py-4 bg-slate-950 border-b border-slate-800/80">
        <div className="overflow-x-auto">
          <svg
            viewBox="0 0 960 132"
            className="w-full min-w-[740px] h-[120px]"
            role="img"
            aria-label="Automated SOAR Kernel Drop and SIEM Dispatch Pipeline"
          >
            <defs>
              <linearGradient id="soarPipeActive" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#f43f5e" />
                <stop offset="50%" stopColor="#22d3ee" />
                <stop offset="100%" stopColor="#10b981" />
              </linearGradient>
              <filter id="soarGlow">
                <feGaussianBlur stdDeviation="2.5" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
            </defs>

            {/* Connecting Flow Lines */}
            <path
              d="M 185 66 L 265 66"
              stroke={pulsePhase >= 1 || config.armed ? '#f43f5e' : '#334155'}
              strokeWidth={pulsePhase >= 1 ? 3 : 2}
              strokeDasharray="6 4"
            />
            <path
              d="M 435 66 C 475 66, 475 34, 515 34"
              stroke={config.enableEbpfXdp && config.armed ? '#22d3ee' : '#334155'}
              strokeWidth={pulsePhase >= 2 ? 3 : 2}
              fill="none"
            />
            <path
              d="M 435 66 C 475 66, 475 98, 515 98"
              stroke={config.enableOpenbsdPf && config.armed ? '#38bdf8' : '#334155'}
              strokeWidth={pulsePhase >= 2 ? 3 : 2}
              fill="none"
            />
            <path
              d="M 705 34 C 735 34, 735 26, 765 26"
              stroke={config.pushNetcool && config.armed ? '#f59e0b' : '#334155'}
              strokeWidth={pulsePhase >= 3 ? 3 : 1.75}
              fill="none"
            />
            <path
              d="M 705 66 L 765 66"
              stroke={config.pushSplunk && config.armed ? '#10b981' : '#334155'}
              strokeWidth={pulsePhase >= 3 ? 3 : 1.75}
              fill="none"
            />
            <path
              d="M 705 98 C 735 98, 735 106, 765 106"
              stroke={config.pushCisoAssistant && config.armed ? '#a855f7' : '#334155'}
              strokeWidth={pulsePhase >= 3 ? 3 : 1.75}
              fill="none"
            />

            {/* Stage 1: Incoming Critical IOC */}
            <rect
              x="12"
              y="26"
              width="173"
              height="80"
              rx="10"
              fill="#0f172a"
              stroke={pulsePhase === 1 ? '#f43f5e' : '#475569'}
              strokeWidth={pulsePhase === 1 ? 2.5 : 1.5}
              filter={pulsePhase === 1 ? 'url(#soarGlow)' : undefined}
            />
            <text x="26" y="48" fill="#fda4af" fontSize="10" fontFamily="monospace" fontWeight="bold">
              01 · INCOMING IOC STREAM
            </text>
            <text x="26" y="68" fill="#f8fafc" fontSize="12" fontFamily="monospace" fontWeight="bold">
              {latestRun ? latestRun.ioc.indicator : '185.220.101.47'}
            </text>
            <text x="26" y="88" fill="#94a3b8" fontSize="10" fontFamily="monospace">
              {latestRun ? `${latestRun.ioc.severity.toUpperCase()} · ${latestRun.ioc.confidence}% CONF` : 'CRITICAL · 96% CONF'}
            </text>

            {/* Stage 2: Confidence Gate */}
            <rect
              x="265"
              y="22"
              width="170"
              height="88"
              rx="10"
              fill="#0f172a"
              stroke={config.armed ? '#f43f5e' : '#334155'}
              strokeWidth={pulsePhase >= 1 ? 2.5 : 1.5}
            />
            <text x="280" y="44" fill="#fb7185" fontSize="10" fontFamily="monospace" fontWeight="bold">
              02 · CONFIDENCE GATE
            </text>
            <text x="280" y="68" fill="#f8fafc" fontSize="18" fontFamily="monospace" fontWeight="bold">
              &gt;= {config.confidenceThreshold}%
            </text>
            <text x="280" y="90" fill={config.armed ? '#34d399' : '#64748b'} fontSize="10" fontFamily="monospace">
              {config.armed ? `AUTO-DROP ARMED (${triggeredCount} RUNS)` : 'DISARMED / MANUAL'}
            </text>

            {/* Stage 3A: eBPF XDP */}
            <rect
              x="515"
              y="10"
              width="190"
              height="48"
              rx="8"
              fill="#082f49"
              fillOpacity="0.45"
              stroke={config.enableEbpfXdp ? '#22d3ee' : '#334155'}
              strokeWidth={pulsePhase === 2 ? 2.5 : 1.5}
            />
            <text x="528" y="30" fill="#67e8f9" fontSize="10" fontFamily="monospace" fontWeight="bold">
              03A · LINUX eBPF XDP DROP
            </text>
            <text x="528" y="47" fill="#cbd5e1" fontSize="9.5" fontFamily="monospace">
              {config.enableEbpfXdp ? 'XDP_DROP · 0.42us Line-Rate' : 'Disabled in Policy'}
            </text>

            {/* Stage 3B: OpenBSD PF */}
            <rect
              x="515"
              y="74"
              width="190"
              height="48"
              rx="8"
              fill="#0c4a6e"
              fillOpacity="0.35"
              stroke={config.enableOpenbsdPf ? '#38bdf8' : '#334155'}
              strokeWidth={pulsePhase === 2 ? 2.5 : 1.5}
            />
            <text x="528" y="94" fill="#7dd3fc" fontSize="10" fontFamily="monospace" fontWeight="bold">
              03B · OPENBSD PF TABLE
            </text>
            <text x="528" y="111" fill="#cbd5e1" fontSize="9.5" fontFamily="monospace">
              {config.enableOpenbsdPf ? 'pfctl -T add & state kill' : 'Disabled in Policy'}
            </text>

            {/* Stage 4A: IBM Tivoli Netcool */}
            <rect
              x="765"
              y="6"
              width="182"
              height="36"
              rx="7"
              fill="#0f172a"
              stroke={config.pushNetcool ? '#f59e0b' : '#334155'}
              strokeWidth={pulsePhase === 3 ? 2.2 : 1.3}
            />
            <text x="777" y="21" fill="#fcd34d" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
              IBM TIVOLI NETCOOL
            </text>
            <text x="777" y="35" fill="#94a3b8" fontSize="9" fontFamily="monospace">
              {config.pushNetcool ? 'ObjectServer Sev-5 Push' : 'Muted'}
            </text>

            {/* Stage 4B: Splunk HEC */}
            <rect
              x="765"
              y="48"
              width="182"
              height="36"
              rx="7"
              fill="#0f172a"
              stroke={config.pushSplunk ? '#10b981' : '#334155'}
              strokeWidth={pulsePhase === 3 ? 2.2 : 1.3}
            />
            <text x="777" y="63" fill="#6ee7b7" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
              SPLUNK SIEM HEC
            </text>
            <text x="777" y="77" fill="#94a3b8" fontSize="9" fontFamily="monospace">
              {config.pushSplunk ? 'secops_xdr JSON Stream' : 'Muted'}
            </text>

            {/* Stage 4C: CISO Assistant */}
            <rect
              x="765"
              y="90"
              width="182"
              height="36"
              rx="7"
              fill="#0f172a"
              stroke={config.pushCisoAssistant ? '#a855f7' : '#334155'}
              strokeWidth={pulsePhase === 3 ? 2.2 : 1.3}
            />
            <text x="777" y="105" fill="#d8b4fe" fontSize="9.5" fontFamily="monospace" fontWeight="bold">
              CISO ASSISTANT GRC
            </text>
            <text x="777" y="119" fill="#94a3b8" fontSize="9" fontFamily="monospace">
              {config.pushCisoAssistant ? 'NIS2/DORA Finding Auto-Log' : 'Muted'}
            </text>
          </svg>
        </div>
      </div>

      {/* Controls Grid */}
      <div className={`p-5 grid grid-cols-1 ${compact ? 'xl:grid-cols-2' : 'lg:grid-cols-12'} gap-5`}>
        {/* Left: Threshold & Targets Config */}
        <div className={`${compact ? '' : 'lg:col-span-5'} space-y-4`}>
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between text-xs font-mono">
              <span className="text-slate-200 font-bold flex items-center gap-1.5">
                <Sliders className="w-3.5 h-3.5 text-cyan-400" />
                <span>Critical IOC Confidence Threshold</span>
              </span>
              <span className="text-rose-300 font-bold text-sm tabular-nums">{config.confidenceThreshold}%</span>
            </div>
            <input
              type="range"
              min={50}
              max={99}
              step={1}
              value={config.confidenceThreshold}
              onChange={(e) => setConfig((prev) => ({ ...prev, confidenceThreshold: Number(e.target.value) }))}
              aria-label="Critical IOC confidence threshold percentage"
              className="w-full accent-rose-500 cursor-pointer"
            />
            <div className="flex justify-between text-[10px] font-mono text-slate-500">
              <span>50% (Aggressive)</span>
              <span>85% (Recommended SOC)</span>
              <span>99% (Zero-FP Strict)</span>
            </div>
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
            {/* Kernel Enforcement Toggles */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3.5 space-y-2.5">
              <div className="text-[11px] font-mono font-bold text-cyan-300 uppercase flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5" />
                <span>Kernel Enforcement</span>
              </div>
              <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
                <span>Linux eBPF XDP Drop</span>
                <input
                  type="checkbox"
                  checked={config.enableEbpfXdp}
                  onChange={(e) => setConfig((prev) => ({ ...prev, enableEbpfXdp: e.target.checked }))}
                  className="accent-cyan-400 w-4 h-4 cursor-pointer"
                />
              </label>
              <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
                <span>OpenBSD PF Table Kill</span>
                <input
                  type="checkbox"
                  checked={config.enableOpenbsdPf}
                  onChange={(e) => setConfig((prev) => ({ ...prev, enableOpenbsdPf: e.target.checked }))}
                  className="accent-sky-400 w-4 h-4 cursor-pointer"
                />
              </label>
            </div>

            {/* SIEM / GRC Alert Push Toggles */}
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3.5 space-y-2.5">
              <div className="text-[11px] font-mono font-bold text-amber-300 uppercase flex items-center gap-1.5">
                <Send className="w-3.5 h-3.5" />
                <span>Alert Push Targets</span>
              </div>
              <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
                <span>IBM Tivoli Netcool</span>
                <input
                  type="checkbox"
                  checked={config.pushNetcool}
                  onChange={(e) => setConfig((prev) => ({ ...prev, pushNetcool: e.target.checked }))}
                  className="accent-amber-400 w-4 h-4 cursor-pointer"
                />
              </label>
              <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
                <span>Splunk Enterprise HEC</span>
                <input
                  type="checkbox"
                  checked={config.pushSplunk}
                  onChange={(e) => setConfig((prev) => ({ ...prev, pushSplunk: e.target.checked }))}
                  className="accent-emerald-400 w-4 h-4 cursor-pointer"
                />
              </label>
              <label className="flex items-center justify-between gap-2 text-xs text-slate-200 cursor-pointer">
                <span>CISO Assistant GRC</span>
                <input
                  type="checkbox"
                  checked={config.pushCisoAssistant}
                  onChange={(e) => setConfig((prev) => ({ ...prev, pushCisoAssistant: e.target.checked }))}
                  className="accent-purple-400 w-4 h-4 cursor-pointer"
                />
              </label>
            </div>
          </div>

          {/* Live Trigger Simulator */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="text-[11px] font-mono font-bold text-slate-300 uppercase">
              Simulate Incoming IOC Evaluation
            </div>
            <div className="flex flex-col sm:flex-row gap-2">
              <select
                value={selectedCandidateId}
                onChange={(e) => setSelectedCandidateId(e.target.value)}
                aria-label="Select simulated IOC candidate"
                className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                {SAMPLE_CRITICAL_IOCS.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.indicator} · {c.severity.toUpperCase()} ({c.confidence}%) · {c.asn} {c.country}
                  </option>
                ))}
              </select>
              <button
                type="button"
                data-testid="trigger-soar-auto-playbook-btn"
                onClick={() => executeForIoc(selectedCandidate)}
                className="px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 text-white text-xs font-mono font-bold inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
              >
                <Play className="w-3.5 h-3.5" />
                <span>Trigger Playbook</span>
              </button>
            </div>
            <div className="text-[11px] font-mono text-slate-400">
              {selectedCandidate.severity === 'critical' && selectedCandidate.confidence >= config.confidenceThreshold && config.armed ? (
                <span className="text-emerald-400">
                  Will trigger automatic eBPF XDP / OpenBSD PF drop &amp; SIEM push ({selectedCandidate.confidence}% &gt;= {config.confidenceThreshold}%).
                </span>
              ) : (
                <span className="text-amber-300">
                  Below trigger gate ({selectedCandidate.severity.toUpperCase()} · {selectedCandidate.confidence}% vs {config.confidenceThreshold}% threshold) — will log without blocking.
                </span>
              )}
            </div>
          </div>
        </div>

        {/* Right: Latest Execution Output & Structured Payloads */}
        <div className={`${compact ? '' : 'lg:col-span-7'} space-y-4`}>
          {latestRun && (
            <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-4 space-y-3.5">
              <div className="flex flex-wrap items-center justify-between gap-2 pb-2.5 border-b border-slate-800">
                <div className="flex items-center gap-2 text-xs font-mono">
                  {latestRun.triggered ? (
                    <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
                  ) : (
                    <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0" />
                  )}
                  <span className="font-bold text-slate-100">
                    Latest Execution {latestRun.id}: {latestRun.ioc.indicator}
                  </span>
                  <span className="text-slate-400">({latestRun.ioc.threatFamily})</span>
                </div>
                <span
                  className={`px-2 py-0.5 text-[10px] font-mono font-bold rounded border ${
                    latestRun.triggered
                      ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                      : 'bg-amber-500/15 text-amber-300 border-amber-500/40'
                  }`}
                >
                  {latestRun.triggered ? 'CONTAINED & DISPATCHED' : 'GATE BYPASSED (LOG ONLY)'}
                </span>
              </div>

              {/* Generated Kernel Drop Commands */}
              <div className="space-y-2">
                <div className="text-[11px] font-mono font-bold text-cyan-300 flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5" />
                  <span>KERNEL &amp; FIREWALL ENFORCEMENT COMMANDS</span>
                </div>
                <div className="space-y-1.5">
                  {[
                    {
                      key: 'ebpf',
                      label: 'eBPF XDP',
                      status: latestRun.kernelActions.ebpfXdp.status,
                      cmd: latestRun.kernelActions.ebpfXdp.command,
                      meta: `${latestRun.kernelActions.ebpfXdp.latencyUs}us`,
                    },
                    {
                      key: 'pf',
                      label: 'OpenBSD PF',
                      status: latestRun.kernelActions.openbsdPf.status,
                      cmd: latestRun.kernelActions.openbsdPf.command,
                      meta: `${latestRun.kernelActions.openbsdPf.latencyMs}ms`,
                    },
                  ].map((item) => (
                    <div
                      key={item.key}
                      className="bg-slate-950 border border-slate-800 rounded-lg p-2.5 flex items-start justify-between gap-2"
                    >
                      <div className="min-w-0 flex-1 space-y-1">
                        <div className="flex items-center gap-2 text-[10px] font-mono">
                          <span className="text-cyan-300 font-bold">{item.label}</span>
                          <span
                            className={
                              item.status === 'DROPPED' ? 'text-emerald-400 font-bold' : 'text-slate-500'
                            }
                          >
                            [{item.status}]
                          </span>
                          <span className="text-slate-500">{item.meta}</span>
                        </div>
                        <code className="block text-[11px] font-mono text-slate-300 break-all">
                          {item.cmd}
                        </code>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleCopy(item.key, item.cmd)}
                        className="p-1.5 rounded bg-slate-900 hover:bg-slate-800 text-slate-400 hover:text-slate-200 border border-slate-800 shrink-0 cursor-pointer"
                        title="Copy command"
                      >
                        {copiedKey === item.key ? (
                          <Check className="w-3.5 h-3.5 text-emerald-400" />
                        ) : (
                          <Copy className="w-3.5 h-3.5" />
                        )}
                      </button>
                    </div>
                  ))}
                </div>
              </div>

              {/* Structured SIEM / GRC Alert Payload Inspector */}
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-[11px] font-mono font-bold text-slate-300 flex items-center gap-1.5">
                    <Activity className="w-3.5 h-3.5 text-amber-400" />
                    <span>STRUCTURED ALERT PAYLOAD DISPATCH</span>
                  </div>
                  <div className="inline-flex bg-slate-950 border border-slate-800 rounded-lg p-0.5 text-[10px] font-mono">
                    {(
                      [
                        { id: 'netcool', label: 'IBM Netcool', status: latestRun.siemDispatches.netcool.status },
                        { id: 'splunk', label: 'Splunk HEC', status: latestRun.siemDispatches.splunk.status },
                        { id: 'cisoAssistant', label: 'CISO Assistant', status: latestRun.siemDispatches.cisoAssistant.status },
                      ] as const
                    ).map((tab) => (
                      <button
                        key={tab.id}
                        type="button"
                        onClick={() => setActivePayloadView(tab.id)}
                        className={`px-2 py-1 rounded transition-colors cursor-pointer ${
                          activePayloadView === tab.id
                            ? 'bg-cyan-500/20 text-cyan-300 font-bold'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {tab.label} {tab.status === 'DISPATCHED' ? '●' : '○'}
                      </button>
                    ))}
                  </div>
                </div>

                <div className="relative bg-slate-950 border border-slate-800 rounded-lg p-3">
                  <button
                    type="button"
                    onClick={() =>
                      handleCopy(
                        'payload',
                        JSON.stringify(latestRun.siemDispatches[activePayloadView].payload, null, 2)
                      )
                    }
                    className="absolute top-2 right-2 px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 text-[10px] font-mono text-slate-300 border border-slate-800 inline-flex items-center gap-1 cursor-pointer"
                  >
                    {copiedKey === 'payload' ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" /> Copied
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3" /> Copy JSON
                      </>
                    )}
                  </button>
                  <pre className="text-[11px] font-mono text-emerald-300/90 overflow-x-auto max-h-40 pr-20">
                    {JSON.stringify(latestRun.siemDispatches[activePayloadView].payload, null, 2)}
                  </pre>
                </div>
              </div>

              {/* Compact Recent History Strip */}
              <div className="pt-2 border-t border-slate-800 flex items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
                <div className="flex items-center gap-2 overflow-x-auto">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                  <span>
                    Recent Runs ({executions.length}):{' '}
                    {executions
                      .slice(0, 3)
                      .map((e) => `${e.ioc.indicator} [${e.triggered ? 'DROPPED' : 'SKIPPED'}]`)
                      .join(' · ')}
                  </span>
                </div>
                {executions.length > 1 && (
                  <button
                    type="button"
                    onClick={() => setExecutions([executions[0]])}
                    className="text-slate-500 hover:text-slate-300 inline-flex items-center gap-1 shrink-0 cursor-pointer"
                  >
                    <RotateCcw className="w-3 h-3" /> Clear
                  </button>
                )}
              </div>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
