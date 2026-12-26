import React, { useState, useMemo, useEffect } from 'react';
import {
  ShieldAlert,
  Activity,
  AlertTriangle,
  Play,
  Pause,
  ArrowRight,
  Copy,
  Check,
  Search,
  X,
} from 'lucide-react';
import {
  ResponsiveContainer,
  AreaChart,
  Area,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
} from 'recharts';
import {
  FirewallNode,
  EdrSensor,
  TelemetryEvent,
  IncidentAnalysisResult,
  SoarPlaybook,
  AiAgentStatus,
} from '../types/security';
import { MultiTenantTopologyGraph } from './MultiTenantTopologyGraph';
import { HsmClusterCommandPanel } from './HsmClusterCommandPanel';
import { GlobalThreatGeoHeatmap } from './GlobalThreatGeoHeatmap';
import { TelemetrySurfaceMatrix } from './TelemetrySurfaceMatrix';
import { NetworkStabilityTrend } from './NetworkStabilityTrend';
import { LegalEvidenceExportButton } from './LegalEvidenceExportButton';
import { CloudSovereignPartnerModule } from './CloudSovereignPartnerModule';
import { CybersecurityMaturityScorecard } from './CybersecurityMaturityScorecard';
import { Nis2ComplianceAuditorPanel } from './Nis2ComplianceAuditorPanel';
import { GlobalThreatIntelSummaryWidget } from './GlobalThreatIntelSummaryWidget';
import { TelecomTrafficAnalyticsWidget } from './TelecomTrafficAnalyticsWidget';
import { LivePerimeterOtRadarD3 } from './LivePerimeterOtRadarD3';
import { SocLateralThreatPathFlowD3 } from './SocLateralThreatPathFlowD3';
import { SocThreatEvolutionTimelineD3 } from './SocThreatEvolutionTimelineD3';
import { SocGraphqlTelemetryBar } from './SocGraphqlTelemetryBar';
import { ForensicDatabaseHealthPanel } from './ForensicDatabaseHealthPanel';
import { SocThreatPath3D } from './SocThreatPath3D';
import { SocActiveThreatFeedPanel } from './SocActiveThreatFeedPanel';
import { DefenseInDepthQualitiesConsole } from './DefenseInDepthQualitiesConsole';
import { SocChronologicalThreatTimelineChart } from './SocChronologicalThreatTimelineChart';
import { SocMonthlyExecutiveSummaryPanel } from './SocMonthlyExecutiveSummaryPanel';
import { SovereignGraphicsCommandSuite } from './SovereignGraphicsCommandSuite';
import { VimanaSovereignSuitePanel } from './VimanaSovereignSuitePanel';
import { PqcHybridKemFleetCard } from './PqcHybridKemFleetCard';
import { VxlanGeneveArchitectureGraphicsCard } from './VxlanGeneveArchitectureGraphicsCard';
import { useI18n } from '../i18n/translations';

interface SocOverviewProps {
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  telemetryEvents: TelemetryEvent[];
  latestAnalysis: IncidentAnalysisResult | null;
  playbooks?: SoarPlaybook[];
  aiAgents?: AiAgentStatus[];
  isAutonomousMode?: boolean;
  onInjectScenario: (scenarioId: string) => void;
  onExecuteSoarRemediation: () => void;
  onViewFirewall: (fwId: string) => void;
  onViewEdr: (edrId: string) => void;
  onNavigateTab: (tab: any) => void;
  onOpenVxlanGeneveRfc?: () => void;
  onOpenComplianceArtifacts?: () => void;
  isSoarExecuting: boolean;
}

export const SocOverview: React.FC<SocOverviewProps> = ({
  firewalls,
  edrSensors,
  telemetryEvents,
  latestAnalysis,
  playbooks = [],
  aiAgents = [],
  isAutonomousMode = true,
  onInjectScenario,
  onExecuteSoarRemediation,
  onViewFirewall,
  onViewEdr,
  onNavigateTab,
  onOpenVxlanGeneveRfc,
  onOpenComplianceArtifacts,
  isSoarExecuting,
}) => {
  const { t } = useI18n();
  const [radarDomainMode, setRadarDomainMode] = useState<'SPLIT' | 'IT_ONLY' | 'OT_ONLY'>('SPLIT');
  const [copiedRemediationKey, setCopiedRemediationKey] = useState<string | null>(null);
  const [fleetSearchQuery, setFleetSearchQuery] = useState('');
  const [areaSeverityFilter, setAreaSeverityFilter] = useState<
    'all' | 'critical' | 'high' | 'medium' | 'info'
  >('all');
  const [areaStackedMode, setAreaStackedMode] = useState<boolean>(true);
  const [isTelemetryStreamLive, setIsTelemetryStreamLive] = useState<boolean>(true);
  const [liveTickDelta, setLiveTickDelta] = useState<{
    critical: number;
    high: number;
    medium: number;
    info: number;
    updatedUtc: string;
  }>(() => ({
    critical: 0,
    high: 0,
    medium: 0,
    info: 0,
    updatedUtc: new Date().toISOString().slice(11, 19),
  }));

  useEffect(() => {
    if (!isTelemetryStreamLive) return;
    const timer = window.setInterval(() => {
      setLiveTickDelta((prev) => ({
        critical: Math.max(0, Math.min(48, prev.critical + Math.round((Math.random() - 0.35) * 4))),
        high: Math.max(0, Math.min(95, prev.high + Math.round((Math.random() - 0.3) * 8))),
        medium: Math.max(0, Math.min(140, prev.medium + Math.round((Math.random() - 0.35) * 12))),
        info: Math.max(0, Math.min(180, prev.info + Math.round((Math.random() - 0.35) * 15))),
        updatedUtc: new Date().toISOString().slice(11, 19),
      }));
    }, 3500);
    return () => window.clearInterval(timer);
  }, [isTelemetryStreamLive]);

  const totalBlocked = firewalls.reduce((acc, f) => acc + f.blockedToday, 0);
  const totalThroughput = firewalls.reduce((acc, f) => acc + f.throughputMbps, 0);
  const criticalEventsCount = telemetryEvents.filter(e => e.severity === 'critical').length;

  // Live 24-hour Real-Time Threat Telemetry Volume & Severity Breakdown series for Recharts AreaChart
  const threatTelemetry24hSeries = useMemo(() => {
    const now = new Date();
    const currentHour = now.getUTCHours();
    const liveCritical = telemetryEvents.filter((e) => e.severity === 'critical').length;
    const liveHigh = telemetryEvents.filter((e) => e.severity === 'high').length;
    const liveMedium = telemetryEvents.filter((e) => e.severity === 'medium').length;
    const liveInfo = telemetryEvents.filter((e) => e.severity === 'info').length;
    const fleetScale = Math.max(1, Math.round(totalBlocked / 28000));

    return Array.from({ length: 24 }, (_, idx) => {
      const hourVal = (currentHour - (23 - idx) + 24) % 24;
      const hourLabel = idx === 23 ? `${String(hourVal).padStart(2, '0')}:00 (Now)` : `${String(hourVal).padStart(2, '0')}:00`;
      const waveA = Math.sin((idx / 23) * Math.PI * 2.4 + 0.6) * 0.5 + 0.5;
      const waveB = Math.cos((idx / 23) * Math.PI * 3.8) * 0.5 + 0.5;
      const spike = idx === 19 || idx === 22 ? 1.55 : idx === 11 ? 1.32 : 1;
      const isLiveTail = idx >= 21;
      const isCurrentBucket = idx === 23;

      const critical = Math.round(
        (8 + waveA * 22 * spike + (isLiveTail ? liveCritical * (isCurrentBucket ? 3 : 1.4) : 0)) *
          (0.75 + fleetScale * 0.08) +
          (isCurrentBucket ? liveTickDelta.critical : 0)
      );
      const high = Math.round(
        (26 + waveB * 48 * spike + (isLiveTail ? liveHigh * (isCurrentBucket ? 4 : 1.8) : 0)) *
          (0.8 + fleetScale * 0.1) +
          (isCurrentBucket ? liveTickDelta.high : 0)
      );
      const medium = Math.round(
        (58 + (waveA * 0.6 + waveB * 0.4) * 74 + (isLiveTail ? liveMedium * 3 : 0)) *
          (0.85 + fleetScale * 0.12) +
          (isCurrentBucket ? liveTickDelta.medium : 0)
      );
      const info = Math.round(
        (95 + waveB * 85 + (isLiveTail ? liveInfo * 4 : 0)) * (0.9 + fleetScale * 0.1) +
          (isCurrentBucket ? liveTickDelta.info : 0)
      );

      return {
        hour: hourLabel,
        critical,
        high,
        medium,
        info,
        total: critical + high + medium + info,
      };
    });
  }, [telemetryEvents, totalBlocked, liveTickDelta]);

  const telemetry24hSummary = useMemo(() => {
    const total24h = threatTelemetry24hSeries.reduce((s, p) => s + p.total, 0);
    const crit24h = threatTelemetry24hSeries.reduce((s, p) => s + p.critical, 0);
    const high24h = threatTelemetry24hSeries.reduce((s, p) => s + p.high, 0);
    const med24h = threatTelemetry24hSeries.reduce((s, p) => s + p.medium, 0);
    const info24h = threatTelemetry24hSeries.reduce((s, p) => s + p.info, 0);
    const peakPoint = threatTelemetry24hSeries.reduce(
      (best, cur) => (cur.total > best.total ? cur : best),
      threatTelemetry24hSeries[0]
    );
    const pct = (val: number) => (total24h > 0 ? ((val / total24h) * 100).toFixed(1) : '0.0');
    return {
      total24h,
      crit24h,
      high24h,
      med24h,
      info24h,
      peakHour: peakPoint?.hour || '23:00',
      peakVolume: peakPoint?.total || 0,
      critSharePct: pct(crit24h),
      highSharePct: pct(high24h),
      medSharePct: pct(med24h),
      infoSharePct: pct(info24h),
    };
  }, [threatTelemetry24hSeries]);

  const filteredOverviewFirewalls = useMemo(() => {
    const q = fleetSearchQuery.trim().toLowerCase();
    if (!q) return firewalls;
    return firewalls.filter((fw) => {
      const platformSpaced = fw.type.replace(/_/g, ' ').toLowerCase();
      return (
        fw.name.toLowerCase().includes(q) ||
        fw.type.toLowerCase().includes(q) ||
        platformSpaced.includes(q) ||
        fw.osVersion.toLowerCase().includes(q) ||
        fw.ip.toLowerCase().includes(q) ||
        fw.location.toLowerCase().includes(q)
      );
    });
  }, [firewalls, fleetSearchQuery]);

  const handleCopyRemediationSnippet = (key: string, commandText: string) => {
    if (!commandText) return;
    if (navigator.clipboard?.writeText) {
      navigator.clipboard.writeText(commandText).catch(() => {
        const ta = document.createElement('textarea');
        ta.value = commandText;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      });
    } else {
      const ta = document.createElement('textarea');
      ta.value = commandText;
      ta.style.position = 'fixed';
      ta.style.opacity = '0';
      document.body.appendChild(ta);
      ta.select();
      document.execCommand('copy');
      document.body.removeChild(ta);
    }
    setCopiedRemediationKey(key);
    setTimeout(() => {
      setCopiedRemediationKey((prev) => (prev === key ? null : prev));
    }, 2000);
  };

  return (
    <div className="space-y-6">
      {/* Hero Section & Enterprise Threat Briefing */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-stretch">
        {/* Left: Command Console Hero Card */}
        <div className="lg:col-span-7 flex flex-col justify-between bg-slate-900 border border-slate-800 rounded-xl p-6 relative overflow-hidden">
          <div className="relative z-10 space-y-4">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs text-slate-400">
                <span className="text-cyan-400 font-semibold uppercase tracking-wider">Operational Center</span>
                <span aria-hidden="true">·</span>
                <span>Autonomous SOC Telemetry</span>
                <span aria-hidden="true">·</span>
                <span className="font-mono tabular-nums">24/7 Enclave Protection</span>
              </div>
              <LegalEvidenceExportButton
                sourceModule="SOC Overview"
                latestAnalysis={latestAnalysis}
                telemetryEvents={telemetryEvents}
                playbooks={playbooks}
                agents={aiAgents}
                firewalls={firewalls}
                edrSensors={edrSensors}
                isAutonomousMode={isAutonomousMode}
                variant="primary"
              />
            </div>

            <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100 text-balance">
              Unified Multi-OS Firewall Orchestration & Autonomous EDR/XDR Defense
            </h1>

            <p className="text-sm text-slate-400 leading-relaxed max-w-2xl">
              Centralized stateful packet enforcement across OpenBSD PF, FreeBSD IPFW/dummynet, Linux eBPF/nftables, and commercial enterprise appliances (Palo Alto PAN-OS, Fortinet FortiGate, Cisco Firepower). Ingesting high-velocity kernel flow telemetry, computing behavioral predictive kill-chains, and orchestrating synchronized SOAR playbooks.
            </p>

            {/* Quick Scenario Injector */}
            <div className="pt-2 space-y-2">
              <div className="text-xs font-semibold text-slate-200 flex items-center gap-1.5">
                <Play className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                <span>Simulate Real-World Attack Ingress:</span>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-ransomware')}
                  className="px-3 py-1.5 text-xs font-semibold bg-rose-950/80 hover:bg-rose-900/80 text-rose-100 border border-rose-500/60 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  Ransomware Multi-OS Containment
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-c2-lateral')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-850 hover:bg-slate-800 text-amber-200 border border-amber-500/45 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  C2 Beaconing &amp; Lateral Spool
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-syn-flood')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-850 hover:bg-slate-800 text-red-200 border border-red-500/45 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  OpenBSD State Table Exhaustion
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-dns-tunnel')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-850 hover:bg-slate-800 text-cyan-200 border border-cyan-500/45 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  DNS Tunneling Exfiltration
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-luna-hsm-fault')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-850 hover:bg-slate-800 text-rose-200 border border-rose-500/45 rounded-lg transition-colors whitespace-nowrap cursor-pointer"
                >
                  Open-Source HSM (Nitrokey NetHSM / CrypTech) Tamper
                </button>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800 mt-4 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigateTab('soar')}
                className="text-slate-950 bg-cyan-400 hover:bg-cyan-300 px-3 py-1.5 rounded-lg text-xs transition-colors font-bold whitespace-nowrap cursor-pointer"
              >
                SOAR Playbooks &amp; Quarantine
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('zero_trust_agents')}
                className="text-emerald-200 hover:text-emerald-100 bg-emerald-950/70 hover:bg-emerald-900/70 px-2.5 py-1.5 rounded-lg border border-emerald-500/50 text-xs transition-colors font-semibold whitespace-nowrap cursor-pointer"
              >
                Zero Trust Agents
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('architecture')}
                className="text-slate-100 hover:text-cyan-200 bg-slate-850 hover:bg-slate-800 px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs transition-colors font-medium whitespace-nowrap cursor-pointer"
              >
                PQC &amp; QKD Architecture
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('pam_microseg_hub')}
                className="text-slate-100 hover:text-cyan-200 bg-slate-850 hover:bg-slate-800 px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs transition-colors font-medium whitespace-nowrap cursor-pointer"
              >
                PAM &amp; Agentic NHI
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('banking_ops')}
                className="text-cyan-100 hover:text-white bg-cyan-950/70 hover:bg-cyan-900/70 px-2.5 py-1.5 rounded-lg border border-cyan-500/60 text-xs transition-colors font-semibold whitespace-nowrap cursor-pointer"
              >
                Central Bank &amp; Banking SOC
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('grc_eu_nasscom')}
                className="text-emerald-100 hover:text-white bg-emerald-950/60 hover:bg-emerald-900/70 px-2.5 py-1.5 rounded-lg border border-emerald-500/60 text-xs transition-colors font-semibold whitespace-nowrap cursor-pointer"
              >
                GRC · EU &amp; NASSCOM
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('nis2_recyf')}
                className="text-slate-100 hover:text-emerald-200 bg-slate-850 hover:bg-slate-800 px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs transition-colors font-medium whitespace-nowrap cursor-pointer"
              >
                NIS2 &amp; EU CRA Art. 14
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('cti_maps')}
                className="text-slate-100 hover:text-cyan-200 bg-slate-850 hover:bg-slate-800 px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs transition-colors font-medium whitespace-nowrap cursor-pointer"
              >
                CTI Threat Maps
              </button>
              <button
                type="button"
                onClick={() =>
                  onOpenVxlanGeneveRfc
                    ? onOpenVxlanGeneveRfc()
                    : onNavigateTab('topology')
                }
                className="text-slate-100 hover:text-cyan-200 bg-slate-850 hover:bg-slate-800 px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs transition-colors font-medium whitespace-nowrap cursor-pointer"
              >
                Global Topology
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('siem_hub')}
                className="text-slate-100 hover:text-cyan-200 bg-slate-850 hover:bg-slate-800 px-2.5 py-1.5 rounded-lg border border-slate-700 text-xs transition-colors font-medium whitespace-nowrap cursor-pointer"
              >
                SIEM Hub
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('vpn_pqc')}
                className="text-cyan-200 hover:text-cyan-100 bg-cyan-950/60 hover:bg-cyan-900/60 px-2.5 py-1.5 rounded-lg border border-cyan-500/50 text-xs transition-colors font-semibold whitespace-nowrap cursor-pointer"
              >
                OSS VPN &amp; PQC Tunnels
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('pqc_tunnel_monitor')}
                className="text-emerald-200 hover:text-emerald-100 bg-emerald-950/60 hover:bg-emerald-900/60 px-2.5 py-1.5 rounded-lg border border-emerald-500/50 text-xs transition-colors font-semibold whitespace-nowrap cursor-pointer"
              >
                PQC Tunnel Monitor
              </button>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('predictive')}
              className="text-cyan-300 hover:text-cyan-200 flex items-center gap-1 font-semibold whitespace-nowrap cursor-pointer"
            >
              Predictive Model Graph <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Right: Live Dual-Domain IT Perimeter & OT/ICS Topology Radar (Upgraded Interactive D3) */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col justify-between">
          <LivePerimeterOtRadarD3
            firewalls={firewalls}
            edrSensors={edrSensors}
            telemetryEvents={telemetryEvents}
            radarDomainMode={radarDomainMode}
            onChangeDomainMode={setRadarDomainMode}
            onNavigateTab={onNavigateTab}
          />

          <div className="p-4 space-y-3 bg-slate-900 border-t border-slate-800">
            <div className="flex items-center justify-between gap-2">
              <span className="text-xs font-semibold text-slate-200">Active Anomaly Vector</span>
              <span className="text-xs font-mono font-bold tabular-nums text-rose-300">
                Z-Score: +4.82σ · Critical
              </span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">
              Automated behavioral agent detected synchronized beaconing originating from internal FreeBSD core router with memory-injection spikes on Linux worker-node-09.
            </p>
            <div className="flex items-center gap-2 pt-1">
              <button
                type="button"
                onClick={onExecuteSoarRemediation}
                disabled={isSoarExecuting}
                className="w-full py-2.5 px-3 text-xs font-bold text-white bg-red-600 hover:bg-red-500 active:bg-red-700 rounded-lg shadow-sm transition-colors flex items-center justify-center gap-2 disabled:opacity-50 cursor-pointer"
              >
                <ShieldAlert className="w-4 h-4 shrink-0" />
                <span>{isSoarExecuting ? 'Applying Synchronized Quarantine...' : 'Dispatch Multi-Firewall SOAR Quarantine'}</span>
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* GraphQL Batched SOC Telemetry & Relational Asset Federation */}
      <SocGraphqlTelemetryBar onNavigateTab={onNavigateTab} />

      {/* Real-Time PostgreSQL Forensic Database Health (Ingestion Rate · Storage · Query Latency) */}
      <ForensicDatabaseHealthPanel compact />

      {/* Dedicated PQC Hybrid KEM (ML-KEM-768 / ML-KEM-1024) VPN & Tunneling Fleet Card */}
      <PqcHybridKemFleetCard
        onOpenVpnPqcConsole={() => onNavigateTab('vpn_pqc')}
      />

      {/* VXLAN (RFC 7348) & GENEVE (RFC 8926) Overlay Architecture Graphics */}
      <VxlanGeneveArchitectureGraphicsCard
        onOpenDeepRfcView={onOpenVxlanGeneveRfc}
      />

      {/* KPI Numerical Strip (High-Contrast Tabular Figures & Clear Hierarchy) */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="scc-kpi-card bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-slate-300">Total Fleet Dropped</div>
          <div className="text-2xl font-extrabold font-mono tabular-nums text-white tracking-tight">
            {totalBlocked.toLocaleString()}
          </div>
          <div className="text-[11px] text-emerald-300 font-mono">Packets rejected today</div>
        </div>

        <div className="scc-kpi-card bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-slate-300">Enforcing Firewalls</div>
          <div className="text-2xl font-extrabold font-mono tabular-nums text-cyan-300 tracking-tight">
            {firewalls.filter(f => f.status === 'enforcing').length} / {firewalls.length}
          </div>
          <div className="text-[11px] text-slate-400">BSD · Linux · Commercial</div>
        </div>

        <div className="scc-kpi-card bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-slate-300">EDR / XDR Sensors</div>
          <div className="text-2xl font-extrabold font-mono tabular-nums text-indigo-300 tracking-tight">
            {edrSensors.length} Nodes
          </div>
          <div className="text-[11px] text-slate-400">eBPF · Capsicum · Audit</div>
        </div>

        <div className="scc-kpi-card bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-slate-300">Fleet Throughput</div>
          <div className="text-2xl font-extrabold font-mono tabular-nums text-white tracking-tight">
            {(totalThroughput / 1000).toFixed(1)} <span className="text-sm font-semibold text-slate-300">Gbps</span>
          </div>
          <div className="text-[11px] text-slate-400 font-mono">Aggregated bandwidth</div>
        </div>

        <div className="scc-kpi-card bg-slate-900 border border-rose-500/45 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-rose-200">Critical Threat Flags</div>
          <div className="text-2xl font-extrabold font-mono tabular-nums text-rose-300 tracking-tight">
            {criticalEventsCount}
          </div>
          <div className="text-[11px] text-rose-300 font-mono font-medium">Immediate containment</div>
        </div>

        <div className="scc-kpi-card bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-1.5">
          <div className="text-xs font-semibold text-slate-300">SOAR Playbooks Ready</div>
          <div className="text-2xl font-extrabold font-mono tabular-nums text-emerald-300 tracking-tight">
            {playbooks.length || 13} Active
          </div>
          <div className="text-[11px] text-slate-400">Multi-OS · PAM · ENISA</div>
        </div>
      </div>

      {/* 24-Hour Real-Time Threat Telemetry Volume & Severity Breakdown (Recharts AreaChart) */}
      <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-4">
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-cyan-400 font-semibold">Real-Time Threat Telemetry · Last 24 Hours</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">24h Volume: {telemetry24hSummary.total24h.toLocaleString()}</span>
              <span aria-hidden="true">·</span>
              <span className="tabular-nums">Peak {telemetry24hSummary.peakHour} UTC ({telemetry24hSummary.peakVolume.toLocaleString()})</span>
              <span aria-hidden="true">·</span>
              <span className="text-rose-400 font-semibold tabular-nums">{telemetry24hSummary.critSharePct}% Critical</span>
            </div>
            <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
              <Activity className="w-5 h-5 text-cyan-400 shrink-0" />
              <span>24-Hour Threat Telemetry Volume &amp; Severity Breakdown</span>
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
            <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800">
              {(
                [
                  { id: 'all', label: 'All Severities' },
                  { id: 'critical', label: 'Critical' },
                  { id: 'high', label: 'High' },
                  { id: 'medium', label: 'Medium' },
                  { id: 'info', label: 'Info' },
                ] as const
              ).map((opt) => (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setAreaSeverityFilter(opt.id)}
                  className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    areaSeverityFilter === opt.id
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {opt.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => setAreaStackedMode((v) => !v)}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 whitespace-nowrap transition-colors cursor-pointer"
            >
              {areaStackedMode ? 'Mode: Stacked Area' : 'Mode: Layered Area'}
            </button>

            <button
              type="button"
              onClick={() => setIsTelemetryStreamLive((v) => !v)}
              className={`px-2.5 py-1.5 rounded-lg border inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer ${
                isTelemetryStreamLive
                  ? 'bg-emerald-950/60 hover:bg-emerald-900/60 border-emerald-700/80 text-emerald-300'
                  : 'bg-slate-950 hover:bg-slate-800 border-slate-800 text-slate-400'
              }`}
            >
              {isTelemetryStreamLive ? <Pause className="w-3 h-3" /> : <Play className="w-3 h-3" />}
              <span>{isTelemetryStreamLive ? `Live (${liveTickDelta.updatedUtc} UTC)` : 'Paused'}</span>
            </button>
          </div>
        </div>

        {/* Clickable 24-Hour Severity Breakdown Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
          {(
            [
              {
                id: 'critical' as const,
                label: 'Critical (24h)',
                count: telemetry24hSummary.crit24h,
                share: telemetry24hSummary.critSharePct,
                textClass: 'text-rose-400',
                barClass: 'bg-rose-500',
                borderActive: 'border-rose-500/70 bg-rose-950/25',
              },
              {
                id: 'high' as const,
                label: 'High (24h)',
                count: telemetry24hSummary.high24h,
                share: telemetry24hSummary.highSharePct,
                textClass: 'text-amber-400',
                barClass: 'bg-amber-500',
                borderActive: 'border-amber-500/70 bg-amber-950/25',
              },
              {
                id: 'medium' as const,
                label: 'Medium (24h)',
                count: telemetry24hSummary.med24h,
                share: telemetry24hSummary.medSharePct,
                textClass: 'text-sky-400',
                barClass: 'bg-sky-400',
                borderActive: 'border-sky-500/70 bg-sky-950/25',
              },
              {
                id: 'info' as const,
                label: 'Info / Baseline (24h)',
                count: telemetry24hSummary.info24h,
                share: telemetry24hSummary.infoSharePct,
                textClass: 'text-emerald-400',
                barClass: 'bg-emerald-500',
                borderActive: 'border-emerald-500/70 bg-emerald-950/25',
              },
            ]
          ).map((card) => {
            const isSelected = areaSeverityFilter === card.id;
            return (
              <button
                key={card.id}
                type="button"
                onClick={() => setAreaSeverityFilter(isSelected ? 'all' : card.id)}
                className={`text-left p-3 rounded-lg border transition-colors cursor-pointer space-y-1.5 ${
                  isSelected
                    ? card.borderActive
                    : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between text-[11px]">
                  <span className="text-slate-400 font-sans">{card.label}</span>
                  <span className={`${card.textClass} font-semibold`}>{card.share}%</span>
                </div>
                <div className={`text-lg font-bold ${card.textClass} leading-none`}>
                  {card.count.toLocaleString()}
                </div>
                <div className="h-1.5 w-full rounded-full bg-slate-900 overflow-hidden">
                  <div
                    className={`h-full ${card.barClass}`}
                    style={{ width: `${Math.min(100, Number(card.share) * 1.4)}%` }}
                  />
                </div>
              </button>
            );
          })}
        </div>

        <div className="h-[300px] w-full">
          <ResponsiveContainer width="100%" height="100%" minWidth={0} minHeight={180} initialDimension={{ width: 640, height: 220 }}>
            <AreaChart
              data={threatTelemetry24hSeries}
              margin={{ top: 14, right: 16, left: 0, bottom: 4 }}
            >
              <defs>
                <linearGradient id="socAreaCrit" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.62} />
                  <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.04} />
                </linearGradient>
                <linearGradient id="socAreaHigh" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#f59e0b" stopOpacity={0.52} />
                  <stop offset="95%" stopColor="#f59e0b" stopOpacity={0.04} />
                </linearGradient>
                <linearGradient id="socAreaMed" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#38bdf8" stopOpacity={0.44} />
                  <stop offset="95%" stopColor="#38bdf8" stopOpacity={0.03} />
                </linearGradient>
                <linearGradient id="socAreaInfo" x1="0" y1="0" x2="0" y2="1">
                  <stop offset="5%" stopColor="#10b981" stopOpacity={0.34} />
                  <stop offset="95%" stopColor="#10b981" stopOpacity={0.02} />
                </linearGradient>
              </defs>
              <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" vertical={false} />
              <XAxis
                dataKey="hour"
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                tickLine={false}
                interval={2}
              />
              <YAxis
                stroke="#64748b"
                tick={{ fill: '#94a3b8', fontSize: 11, fontFamily: 'JetBrains Mono, monospace' }}
                tickLine={false}
                axisLine={false}
              />
              <ReferenceLine
                x={telemetry24hSummary.peakHour}
                stroke="#f43f5e"
                strokeDasharray="4 4"
                label={{
                  value: `Peak (${telemetry24hSummary.peakVolume.toLocaleString()})`,
                  fill: '#fda4af',
                  fontSize: 10,
                  position: 'insideTopRight',
                }}
              />
              <Tooltip
                content={({ active, payload, label }) => {
                  if (!active || !payload || payload.length === 0) return null;
                  const row = payload[0]?.payload as {
                    critical: number;
                    high: number;
                    medium: number;
                    info: number;
                    total: number;
                  };
                  return (
                    <div className="bg-slate-950/95 border border-slate-700 rounded-lg p-3 font-mono text-[11px] shadow-xl space-y-1.5 tabular-nums">
                      <div className="text-cyan-300 font-bold border-b border-slate-800 pb-1 flex items-center justify-between gap-4">
                        <span>{label} UTC</span>
                        <span className="text-slate-200">{row.total.toLocaleString()} events</span>
                      </div>
                      <div className="space-y-1">
                        <div className="flex justify-between gap-4 text-rose-400">
                          <span>Critical</span>
                          <span className="font-semibold">{row.critical.toLocaleString()}</span>
                        </div>
                        <div className="flex justify-between gap-4 text-amber-400">
                          <span>High</span>
                          <span className="font-semibold">{row.high.toLocaleString()}</span>
                        </div>
                        <div className="flex justify-between gap-4 text-sky-400">
                          <span>Medium</span>
                          <span className="font-semibold">{row.medium.toLocaleString()}</span>
                        </div>
                        <div className="flex justify-between gap-4 text-emerald-400">
                          <span>Info / Baseline</span>
                          <span className="font-semibold">{row.info.toLocaleString()}</span>
                        </div>
                      </div>
                    </div>
                  );
                }}
              />
              {(areaSeverityFilter === 'all' || areaSeverityFilter === 'info') && (
                <Area
                  type="monotone"
                  dataKey="info"
                  name="Info / Baseline"
                  stackId={areaStackedMode ? 'sev' : undefined}
                  stroke="#10b981"
                  strokeWidth={1.6}
                  fill="url(#socAreaInfo)"
                />
              )}
              {(areaSeverityFilter === 'all' || areaSeverityFilter === 'medium') && (
                <Area
                  type="monotone"
                  dataKey="medium"
                  name="Medium"
                  stackId={areaStackedMode ? 'sev' : undefined}
                  stroke="#38bdf8"
                  strokeWidth={1.8}
                  fill="url(#socAreaMed)"
                />
              )}
              {(areaSeverityFilter === 'all' || areaSeverityFilter === 'high') && (
                <Area
                  type="monotone"
                  dataKey="high"
                  name="High"
                  stackId={areaStackedMode ? 'sev' : undefined}
                  stroke="#f59e0b"
                  strokeWidth={2}
                  fill="url(#socAreaHigh)"
                />
              )}
              {(areaSeverityFilter === 'all' || areaSeverityFilter === 'critical') && (
                <Area
                  type="monotone"
                  dataKey="critical"
                  name="Critical"
                  stackId={areaStackedMode ? 'sev' : undefined}
                  stroke="#f43f5e"
                  strokeWidth={2.2}
                  fill="url(#socAreaCrit)"
                />
              )}
            </AreaChart>
          </ResponsiveContainer>
        </div>

        <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 tabular-nums">
          <div className="flex flex-wrap items-center gap-4">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-rose-500" />
              <span>Critical ({telemetry24hSummary.crit24h.toLocaleString()})</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-amber-500" />
              <span>High ({telemetry24hSummary.high24h.toLocaleString()})</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-sky-400" />
              <span>Medium ({telemetry24hSummary.med24h.toLocaleString()})</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-sm bg-emerald-500" />
              <span>Info / Baseline ({telemetry24hSummary.info24h.toLocaleString()})</span>
            </span>
          </div>
          <span>Click any severity card to isolate · Live stream ticks every 3.5s</span>
        </div>
      </section>

      {/* Real-Time Sovereign Graphics & Visual Telemetry Studio (3D WebGL · 60fps Canvas · D3 Chord · Spectral Waterfall · Sunburst) */}
      <SovereignGraphicsCommandSuite
        firewalls={firewalls}
        telemetryEvents={telemetryEvents}
      />

      {/* Vimana Sovereign Security Suite: Post-Quantum HSMaaS · Bidirectional OT↔IT Protocol Rupture · PQC Messenger & OS PAM */}
      <VimanaSovereignSuitePanel />

      {/* Chronological Threat Timeline — Hourly Telemetry Volume & Alert Spikes (Recharts) */}
      <SocChronologicalThreatTimelineChart
        telemetryEvents={telemetryEvents}
        firewalls={firewalls}
      />

      {/* Active Threat Feed: Real-Time IOCs (IPv4, Domains, SHA-256, Open-Source HSM (Nitrokey NetHSM / CrypTech)) + MITRE & SOAR Details Modal */}
      <SocActiveThreatFeedPanel
        telemetryEvents={telemetryEvents}
        playbooks={playbooks}
        onExecuteSoarRemediation={onExecuteSoarRemediation}
        onNavigateTab={onNavigateTab}
        isSoarExecuting={isSoarExecuting}
      />

      {/* Global Threat Intelligence Summary (Top 3 Emerging CVEs + Fleet Impact + GPU Security Use Cases) */}
      <GlobalThreatIntelSummaryWidget
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        onViewFirewall={onViewFirewall}
        onViewEdr={onViewEdr}
        onNavigateTab={onNavigateTab}
        onExecuteSoarRemediation={onExecuteSoarRemediation}
        isSoarExecuting={isSoarExecuting}
      />

      {/* Carrier-Grade OpenStack NFV Telecom Traffic Analytics (SIP / Diameter / GTP Pre-DPI Congestion Monitor) */}
      <TelecomTrafficAnalyticsWidget onNavigateTab={onNavigateTab} />

      {/* Synchronized Threat Prediction & Automated Playbook Summary */}
      {latestAnalysis && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2.5">
              <div className="w-8 h-8 rounded-lg bg-red-950/80 border border-red-800 text-red-400 flex items-center justify-center shrink-0">
                <AlertTriangle className="w-4 h-4" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="text-sm font-bold text-slate-100">
                    {latestAnalysis.threatClassification}
                  </span>
                  <span className="text-xs font-mono px-2 py-0.5 rounded bg-red-950 text-red-300 border border-red-800">
                    {latestAnalysis.severity}
                  </span>
                  <span className="text-xs font-mono text-slate-400">
                    ID: {latestAnalysis.incidentId}
                  </span>
                </div>
                <div className="text-xs text-slate-400 mt-0.5">
                  AI Confidence: <span className="font-mono text-cyan-400">{latestAnalysis.confidenceScore}%</span> · 
                  Progression Window: <span className="font-mono text-amber-400">{latestAnalysis.predictiveBehaviorModel.timeToProgressionWindow}</span>
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <LegalEvidenceExportButton
                sourceModule="SOC Overview"
                latestAnalysis={latestAnalysis}
                telemetryEvents={telemetryEvents}
                playbooks={playbooks}
                agents={aiAgents}
                firewalls={firewalls}
                edrSensors={edrSensors}
                isAutonomousMode={isAutonomousMode}
                variant="compact"
              />
              <button
                type="button"
                onClick={() => onNavigateTab('predictive')}
                className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700 text-slate-300 rounded-lg border border-slate-700 transition-colors whitespace-nowrap"
              >
                View Behavioral Model
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('soar')}
                className="px-3 py-1.5 text-xs font-medium bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 rounded-lg transition-colors whitespace-nowrap"
              >
                Open SOAR Playbook
              </button>
            </div>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs">
            <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
              <span className="text-slate-400 font-medium">Predictive Kill-Chain Forecast</span>
              <p className="text-slate-200">
                <span className="text-amber-400 font-semibold">{latestAnalysis.predictiveBehaviorModel.currentKillChainPhase}</span>
                {' ➔ '}
                <span className="text-red-400 font-semibold">{latestAnalysis.predictiveBehaviorModel.projectedNextPhase}</span>
              </p>
              <div className="text-[11px] text-slate-400">
                Progression likelihood: <span className="font-mono text-slate-200">{latestAnalysis.predictiveBehaviorModel.likelihoodOfProgression}%</span>
              </div>
            </div>

            <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
              <span className="text-slate-400 font-medium">Predicted At-Risk Enclaves</span>
              <div className="space-y-1 font-mono text-[11px] text-slate-300">
                {latestAnalysis.predictiveBehaviorModel.predictedTargetAssets.map((asset, i) => (
                  <div key={i} className="truncate">· {asset}</div>
                ))}
              </div>
            </div>

            <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3 space-y-2">
              <span className="text-slate-400 font-medium block">Multi-Firewall Synchronized Actions</span>
              <div className="space-y-2 font-mono text-[11px] text-slate-300">
                {(
                  [
                    {
                      id: 'obsd',
                      label: 'OpenBSD',
                      action: latestAnalysis.automatedRemediations.openbsdPf.action,
                      commands: latestAnalysis.automatedRemediations.openbsdPf.commands,
                    },
                    {
                      id: 'fbsd',
                      label: 'FreeBSD',
                      action: latestAnalysis.automatedRemediations.freebsdIpfw.action,
                      commands: latestAnalysis.automatedRemediations.freebsdIpfw.commands,
                    },
                    {
                      id: 'linux',
                      label: 'Linux eBPF',
                      action: latestAnalysis.automatedRemediations.linuxNftables.action,
                      commands: latestAnalysis.automatedRemediations.linuxNftables.commands,
                    },
                    {
                      id: 'panos',
                      label: 'Palo Alto',
                      action: latestAnalysis.automatedRemediations.commercialPanOs.action,
                      commands: (latestAnalysis.automatedRemediations.commercialPanOs.cliCommand || '')
                        .split('\n')
                        .map((l) => l.trim())
                        .filter(Boolean),
                    },
                  ] as const
                ).map((fw) => (
                  <div key={fw.id} className="space-y-1 border-t border-slate-800/70 pt-1.5 first:border-t-0 first:pt-0">
                    <div>
                      <span className="text-slate-400">{fw.label}:</span>{' '}
                      <span className="text-cyan-400">{fw.action}</span>
                    </div>
                    {fw.commands.map((cmd, idx) => {
                      const key = `soc-${fw.id}-${idx}`;
                      const isCopied = copiedRemediationKey === key;
                      return (
                        <div
                          key={key}
                          className="flex items-center justify-between gap-2 bg-slate-900/90 border border-slate-800 rounded px-2 py-1"
                        >
                          <code className="text-[10px] text-slate-200 truncate" title={cmd}>
                            $ {cmd}
                          </code>
                          <button
                            type="button"
                            onClick={() => handleCopyRemediationSnippet(key, cmd)}
                            title={t.incidentControls.copyToClipboard}
                            aria-label={`${t.incidentControls.copyToClipboard}: ${cmd}`}
                            className={`inline-flex items-center gap-1 px-1.5 py-0.5 rounded border text-[10px] transition-colors shrink-0 cursor-pointer whitespace-nowrap ${
                              isCopied
                                ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300'
                                : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-slate-300 hover:text-cyan-300'
                            }`}
                          >
                            {isCopied ? (
                              <Check className="w-2.5 h-2.5 text-emerald-400" />
                            ) : (
                              <Copy className="w-2.5 h-2.5 text-cyan-400" />
                            )}
                            <span>
                              {isCopied
                                ? t.incidentControls.copied
                                : t.incidentControls.copyToClipboard}
                            </span>
                          </button>
                        </div>
                      );
                    })}
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Automated SOC Monthly Executive Summary (Attack Frequency · Playbook Efficacy · Compliance Coverage Delta PDF) */}
      <SocMonthlyExecutiveSummaryPanel
        telemetryEvents={telemetryEvents}
        firewalls={firewalls}
        edrSensors={edrSensors}
        playbooks={playbooks}
        aiAgents={aiAgents}
      />

      {/* Cloud Sovereign Partner: 3DS OUTSCALE IaaS/PaaS SecNumCloud 3.2 Telemetry */}
      <CloudSovereignPartnerModule onOpenComplianceArtifacts={onOpenComplianceArtifacts} />

      {/* NIST CSF 2.0 Dynamic Cybersecurity Maturity Scorecard (Govern · Identify · Protect · Detect · Respond · Recover) */}
      <CybersecurityMaturityScorecard
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        playbooks={playbooks}
        aiAgents={aiAgents}
        latestAnalysis={latestAnalysis}
        isAutonomousMode={isAutonomousMode}
        onNavigateTab={onNavigateTab}
        onExecuteSoarRemediation={onExecuteSoarRemediation}
      />

      {/* EU NIS2 Fleet Compliance Auditor (Supply Chain · Incident Reporting · Network Management) */}
      <Nis2ComplianceAuditorPanel
        firewalls={firewalls}
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        playbooks={playbooks}
        aiAgents={aiAgents}
        latestAnalysis={latestAnalysis}
        isAutonomousMode={isAutonomousMode}
        onNavigateTab={onNavigateTab}
        onExecuteSoarRemediation={onExecuteSoarRemediation}
      />

      {/* Interactive 3D WebGL Sovereign Network Threat Path Visualizer */}
      <SocThreatPath3D
        onExecuteSoarRemediation={onExecuteSoarRemediation}
        onNavigateTab={onNavigateTab}
        isSoarExecuting={isSoarExecuting}
      />

      {/* Interactive D3.js Threat Evolution Timeline (Last 12 Hours Historical Shift) */}
      <SocThreatEvolutionTimelineD3
        telemetryEvents={telemetryEvents}
        latestAnalysis={latestAnalysis}
        onNavigateTab={onNavigateTab}
      />

      {/* Interactive D3.js Threat Path Flow: Real-Time EDR Lateral Movement Across Internal Segments */}
      <SocLateralThreatPathFlowD3
        edrSensors={edrSensors}
        telemetryEvents={telemetryEvents}
        latestAnalysis={latestAnalysis}
        onViewEdr={onViewEdr}
        onNavigateTab={onNavigateTab}
      />

      {/* Elaborated PANEL 01: Global Topology Graph on Multi-Tenant Basis with OT/ICS Industrial Firewalls */}
      <MultiTenantTopologyGraph
        telemetryEvents={telemetryEvents}
        latestAnalysis={latestAnalysis}
        edrSensors={edrSensors}
      />

      {/* Dedicated Thales Luna HSM-7 / Nitrokey NetHSM Cluster Status, Auto-Rotation & Encrypted Backup Panel */}
      <HsmClusterCommandPanel compact />

      {/* D3 Global Threat Geo-Heatmap */}
      <GlobalThreatGeoHeatmap telemetryEvents={telemetryEvents} />

      {/* Telemetry Surface Health Matrix Grid (Platform x Severity) */}
      <TelemetrySurfaceMatrix telemetryEvents={telemetryEvents} />

      {/* Recharts Network Stability Trend (Global Aggregate vs Individual Platforms) */}
      <NetworkStabilityTrend telemetryEvents={telemetryEvents} />

      {/* Multi-OS Firewall Fleet Overview Grid */}
      <div className="space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
          <div>
            <h2 className="text-base font-bold text-slate-100">Multi-OS &amp; Commercial Firewall Fleet</h2>
            <p className="text-xs text-slate-400">Stateful kernel packet engines, dynamic tables, and hardware appliances</p>
          </div>
          <div className="flex flex-wrap items-center gap-3">
            <div className="relative min-w-[260px] flex-1 sm:flex-initial">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                aria-label="Filter active firewall fleet nodes by name, platform, or IP address"
                placeholder="Search by name, platform, or IP..."
                value={fleetSearchQuery}
                onChange={(e) => setFleetSearchQuery(e.target.value)}
                className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-9 pr-8 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/70 transition-colors"
              />
              {fleetSearchQuery && (
                <button
                  type="button"
                  onClick={() => setFleetSearchQuery('')}
                  aria-label="Clear firewall fleet search"
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-200 transition-colors cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}
            </div>
            <span className="text-xs font-mono text-slate-400 tabular-nums whitespace-nowrap">
              {filteredOverviewFirewalls.length} / {firewalls.length} nodes
            </span>
            <button
              type="button"
              onClick={() => onNavigateTab('firewalls')}
              className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center gap-1 whitespace-nowrap shrink-0 cursor-pointer"
            >
              Manage Fleet Configuration <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {filteredOverviewFirewalls.length === 0 ? (
          <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 text-center space-y-2">
            <div className="text-sm font-semibold text-slate-200">
              No active firewall nodes match &ldquo;{fleetSearchQuery}&rdquo;
            </div>
            <p className="text-xs text-slate-400">
              Try searching by node name, platform (e.g. OpenBSD, FreeBSD, Linux, NSX, Palo Alto), or IP address.
            </p>
            <button
              type="button"
              onClick={() => setFleetSearchQuery('')}
              className="mt-1 px-3 py-1.5 text-xs font-medium text-cyan-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors cursor-pointer"
            >
              Reset Filter
            </button>
          </div>
        ) : (
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
            {filteredOverviewFirewalls.map((fw) => (
              <div
                key={fw.id}
                onClick={() => onViewFirewall(fw.id)}
                className="fw-fleet-card bg-slate-900 hover:bg-slate-900/95 border border-slate-800 rounded-xl p-4 cursor-pointer space-y-3"
              >
                <div className="flex items-start justify-between gap-2">
                  <div className="min-w-0">
                    <div className="flex items-center gap-2 flex-wrap">
                      <span className="text-sm font-bold text-slate-100 truncate">{fw.name}</span>
                      <span
                        key={`${fw.id}-overview-status-${fw.status}`}
                        className={`fw-policy-status-indicator inline-flex items-center gap-1.5 px-2 py-0.5 rounded border text-[10px] font-mono font-bold uppercase whitespace-nowrap shrink-0 ${
                          fw.status === 'enforcing'
                            ? 'fw-policy-status-enforcing bg-emerald-950/75 text-emerald-200 border-emerald-600/70'
                            : fw.status === 'monitoring'
                              ? 'fw-policy-status-monitoring bg-sky-950/75 text-sky-200 border-sky-600/70'
                              : 'fw-policy-status-drift bg-amber-950/75 text-amber-200 border-amber-600/70'
                        }`}
                        title={`Active policy state: ${fw.status}`}
                      >
                        <span
                          className={`w-1.5 h-1.5 rounded-full fw-policy-status-dot ${
                            fw.status === 'enforcing'
                              ? 'bg-emerald-400'
                              : fw.status === 'monitoring'
                                ? 'bg-sky-400'
                                : 'bg-amber-400'
                          }`}
                        />
                        <span>{fw.status}</span>
                      </span>
                    </div>
                    <div className="text-xs text-slate-400 font-mono mt-0.5 truncate">{fw.ip} · {fw.location}</div>
                  </div>
                  <div className="text-right shrink-0">
                    <span className="text-[11px] font-mono uppercase text-cyan-300 font-semibold">
                      {fw.type.replace(/_/g, ' ')}
                    </span>
                    <div className="text-[10px] font-mono text-slate-500 tabular-nums">
                      {fw.osVersion}
                    </div>
                  </div>
                </div>

                <div className="grid grid-cols-3 gap-2 text-xs py-2 border-y border-slate-800/80 font-mono">
                  <div>
                    <div className="text-[10px] text-slate-400">Rules</div>
                    <div className="text-slate-200 tabular-nums font-semibold">{fw.activeRulesCount}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400">Dropped</div>
                    <div className="text-red-400 tabular-nums font-semibold">{fw.blockedToday.toLocaleString()}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-400">Bandwidth</div>
                    <div className="text-slate-200 tabular-nums font-semibold">{(fw.throughputMbps / 1000).toFixed(1)}G</div>
                  </div>
                </div>

                <div className="text-xs space-y-1">
                  <div className="text-[11px] text-slate-400 font-medium">Dynamic Blacklist Tables:</div>
                  <div className="flex flex-wrap gap-1.5 font-mono text-[11px]">
                    {fw.activeDynamicTables.map((t, idx) => (
                      <span key={idx} className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-slate-300">
                        {t.tableName} ({t.entryCount})
                      </span>
                    ))}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      {/* EDR Sensor Nodes Preview */}
      <div className="space-y-3 pt-2">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-bold text-slate-100">EDR / XDR Sensor Fleets</h2>
            <p className="text-xs text-slate-400">OpenBSD Capsicum sandboxes, FreeBSD audit, Linux eBPF tracepoints, and Windows Sysmon</p>
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab('edr')}
            className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center gap-1"
          >
            Inspect Sensor Matrix <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
          {edrSensors.map((edr) => (
            <div
              key={edr.id}
              onClick={() => onViewEdr(edr.id)}
              className="bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-slate-700 rounded-xl p-3.5 cursor-pointer transition-all space-y-2.5"
            >
              <div className="flex items-center justify-between gap-2">
                <div className="flex items-center gap-2 min-w-0">
                  <span
                    className={`w-2 h-2 rounded-full shrink-0 ${
                      edr.status === 'quarantined'
                        ? 'bg-red-500 conn-indicator-critical'
                        : edr.status === 'warning'
                          ? 'bg-amber-400 conn-indicator-warning'
                          : 'bg-emerald-400 conn-indicator-nominal'
                    }`}
                    title={`Connection: ${edr.status}`}
                  />
                  <span className="text-xs font-bold text-slate-100 truncate">{edr.hostname}</span>
                </div>
                <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded shrink-0 ${
                  edr.status === 'quarantined'
                    ? 'bg-red-950 text-red-300 border border-red-800'
                    : edr.status === 'warning'
                      ? 'bg-amber-950 text-amber-300 border border-amber-800'
                      : 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                }`}>
                  {edr.status}
                </span>
              </div>
              <div className="text-[11px] text-slate-400 font-mono truncate">{edr.os}</div>
              <div className="text-[11px] text-slate-400 truncate">{edr.kernelEngine}</div>
              <div className="flex items-center justify-between pt-1 border-t border-slate-800 text-[11px] font-mono">
                <span className="text-slate-400">Threat Score:</span>
                <span className={`font-bold tabular-nums ${edr.anomalyScore > 50 ? 'text-red-400' : 'text-slate-200'}`}>
                  {edr.anomalyScore} / 100
                </span>
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* Enhanced 8-Layer Defense-in-Depth Architecture & 12 Resilience Qualities Console */}
      <DefenseInDepthQualitiesConsole />
    </div>
  );
};
