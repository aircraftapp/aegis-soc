import React, { useState, useMemo } from 'react';
import { 
  ShieldAlert, 
  Cpu, 
  Activity, 
  Zap, 
  Server, 
  CheckCircle2, 
  AlertTriangle,
  Play,
  ArrowRight,
  ExternalLink,
  Maximize2,
  ShieldCheck,
  Lock,
  Copy,
  Check,
  Search,
  X
} from 'lucide-react';
import {
  FirewallNode,
  EdrSensor,
  TelemetryEvent,
  IncidentAnalysisResult,
  SoarPlaybook,
  AiAgentStatus,
} from '../types/security';
import { MultiTenantTopologyGraph } from './MultiTenantTopologyGraph';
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
import { SocChronologicalThreatTimelineChart } from './SocChronologicalThreatTimelineChart';
import { SocMonthlyExecutiveSummaryPanel } from './SocMonthlyExecutiveSummaryPanel';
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
  const totalBlocked = firewalls.reduce((acc, f) => acc + f.blockedToday, 0);
  const totalThroughput = firewalls.reduce((acc, f) => acc + f.throughputMbps, 0);
  const criticalEventsCount = telemetryEvents.filter(e => e.severity === 'critical').length;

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
            <div className="pt-2">
              <div className="text-xs font-semibold text-slate-300 mb-2 flex items-center gap-1.5">
                <Play className="w-3.5 h-3.5 text-amber-400" />
                <span>Simulate Real-World Attack Ingress:</span>
              </div>
              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-c2-lateral')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700/80 text-amber-300 border border-amber-500/30 rounded-lg transition-colors whitespace-nowrap"
                >
                  C2 Beaconing & Lateral Spool
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-syn-flood')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700/80 text-red-300 border border-red-500/30 rounded-lg transition-colors whitespace-nowrap"
                >
                  OpenBSD State Table Exhaustion (SYN Flood)
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-dns-tunnel')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700/80 text-cyan-300 border border-cyan-500/30 rounded-lg transition-colors whitespace-nowrap"
                >
                  DNS Tunneling Exfiltration
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-ssh-spray')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700/80 text-purple-300 border border-purple-500/30 rounded-lg transition-colors whitespace-nowrap"
                >
                  Multi-OS SSH Key Spray
                </button>
                <button
                  type="button"
                  onClick={() => onInjectScenario('scenario-luna-hsm-fault')}
                  className="px-3 py-1.5 text-xs font-medium bg-slate-800 hover:bg-slate-700/80 text-rose-300 border border-rose-500/30 rounded-lg transition-colors whitespace-nowrap"
                >
                  Thales Luna HSM 7 Tamper &amp; PKCS#11 Fault
                </button>
              </div>
            </div>
          </div>

          <div className="pt-4 border-t border-slate-800/80 mt-4 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-400">
            <div className="flex flex-wrap items-center gap-2">
              <button
                type="button"
                onClick={() => onNavigateTab('architecture')}
                className="text-slate-950 bg-cyan-400 hover:bg-cyan-300 px-2.5 py-1 rounded-md font-mono text-[11px] transition-colors flex items-center gap-1 font-bold"
              >
                System Architecture [D3 HA &amp; eBPF]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('cti_maps')}
                className="text-cyan-300 hover:text-cyan-200 bg-cyan-950/70 hover:bg-cyan-900/80 px-2.5 py-1 rounded-md border border-cyan-800/80 font-mono text-[11px] transition-colors flex items-center gap-1 font-semibold"
              >
                CTI Threat Maps [2D/3D]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('telemetry_matrix')}
                className="text-cyan-300 hover:text-cyan-200 bg-cyan-950/70 hover:bg-cyan-900/80 px-2.5 py-1 rounded-md border border-cyan-800/80 font-mono text-[11px] transition-colors flex items-center gap-1 font-semibold"
              >
                Surface Health Matrix
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('file_gateway')}
                className="text-purple-300 hover:text-purple-200 bg-purple-950/70 hover:bg-purple-900/80 px-2.5 py-1 rounded-md border border-purple-800/80 font-mono text-[11px] transition-colors flex items-center gap-1 font-semibold"
              >
                OT/IT PQC Gateway
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('soar')}
                className="text-amber-300 hover:text-amber-200 bg-amber-950/70 hover:bg-amber-900/80 px-2.5 py-1 rounded-md border border-amber-800/80 font-mono text-[11px] transition-colors flex items-center gap-1 font-semibold"
              >
                SOAR & Forensic Dossier
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('topology')}
                className="text-slate-300 hover:text-cyan-300 bg-slate-800/80 hover:bg-slate-750 px-2.5 py-1 rounded-md border border-slate-700/60 font-mono text-[11px] transition-colors whitespace-nowrap"
              >
                Global Topology
              </button>
              <button
                type="button"
                onClick={() =>
                  onOpenVxlanGeneveRfc
                    ? onOpenVxlanGeneveRfc()
                    : onNavigateTab('topology')
                }
                className="text-purple-300 hover:text-purple-200 bg-purple-950/70 hover:bg-purple-900/80 px-2.5 py-1 rounded-md border border-purple-800/80 font-mono text-[11px] transition-colors font-semibold whitespace-nowrap"
              >
                VXLAN &amp; GENEVE [RFC 7348·8926]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('discovery')}
                className="text-slate-300 hover:text-cyan-300 bg-slate-800/80 hover:bg-slate-750 px-2.5 py-1 rounded-md border border-slate-700/60 font-mono text-[11px] transition-colors"
              >
                ARP/SNMP Discovery
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('sandbox')}
                className="text-slate-300 hover:text-cyan-300 bg-slate-800/80 hover:bg-slate-750 px-2.5 py-1 rounded-md border border-slate-700/60 font-mono text-[11px] transition-colors"
              >
                Virtual Sandbox
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('red_team')}
                className="text-red-300 hover:text-red-200 bg-red-950/70 hover:bg-red-900/80 px-2.5 py-1 rounded-md border border-red-800/80 font-mono text-[11px] transition-colors font-semibold"
              >
                Red Team Ops [ATT&amp;CK]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('lifecycle')}
                className="text-slate-300 hover:text-cyan-300 bg-slate-800/80 hover:bg-slate-750 px-2.5 py-1 rounded-md border border-slate-700/60 font-mono text-[11px] transition-colors"
              >
                Asset Lifecycle
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('hardware_audit')}
                className="text-emerald-300 hover:text-emerald-200 bg-emerald-950/70 hover:bg-emerald-900/80 px-2.5 py-1 rounded-md border border-emerald-800/80 font-mono text-[11px] transition-colors font-semibold"
              >
                Physical Hardware Audit [SBOM]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('oss_sbom')}
                className="text-cyan-300 hover:text-cyan-200 bg-cyan-950/70 hover:bg-cyan-900/80 px-2.5 py-1 rounded-md border border-cyan-800/80 font-mono text-[11px] transition-colors font-semibold"
              >
                OSS Stack [BSD·MIT·Apache]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('nis2_recyf')}
                className="text-emerald-300 hover:text-emerald-200 bg-emerald-950/70 hover:bg-emerald-900/80 px-2.5 py-1 rounded-md border border-emerald-800/80 font-mono text-[11px] transition-colors font-semibold whitespace-nowrap"
              >
                NIS2 &amp; RéCyF SI [Proxmox·Veeam·FortiGate]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('siem_hub')}
                className="text-cyan-300 hover:text-cyan-200 bg-cyan-950/70 hover:bg-cyan-900/80 px-2.5 py-1 rounded-md border border-cyan-800/80 font-mono text-[11px] transition-colors font-semibold whitespace-nowrap"
              >
                SIEM Hub [Splunk·QRadar·Wazuh·ELK]
              </button>
              <button
                type="button"
                onClick={() => onNavigateTab('telecom_carrier')}
                className="text-sky-300 hover:text-sky-200 bg-sky-950/70 hover:bg-sky-900/80 px-2.5 py-1 rounded-md border border-sky-800/80 font-mono text-[11px] transition-colors font-semibold whitespace-nowrap"
              >
                Telecom Carrier SOC [5G·SS7·LI·O-RAN]
              </button>
            </div>
            <button
              type="button"
              onClick={() => onNavigateTab('predictive')}
              className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1 font-medium whitespace-nowrap"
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

          <div className="p-4 space-y-3 bg-slate-900">
            <div className="flex items-center justify-between">
              <span className="text-xs font-semibold text-slate-300">Active Anomaly Vector</span>
              <span className="text-xs font-mono tabular-nums px-2 py-0.5 rounded bg-red-950/60 border border-red-800 text-red-300">
                Z-Score: +4.82σ (Critical)
              </span>
            </div>
            <p className="text-xs text-slate-400 leading-relaxed">
              Automated behavioral agent detected synchronized beaconing originating from internal FreeBSD core router with memory-injection spikes on Linux worker-node-09.
            </p>
            <div className="flex items-center gap-2 pt-1">
              <button
                type="button"
                onClick={onExecuteSoarRemediation}
                disabled={isSoarExecuting}
                className="w-full py-2 px-3 text-xs font-semibold text-white bg-red-600 hover:bg-red-500 active:bg-red-700 rounded-lg shadow-sm transition-colors flex items-center justify-center gap-2 disabled:opacity-50"
              >
                <ShieldAlert className="w-4 h-4" />
                {isSoarExecuting ? 'Applying Synchronized Quarantine...' : 'Dispatch Multi-Firewall SOAR Quarantine'}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* GraphQL Batched SOC Telemetry & Relational Asset Federation */}
      <SocGraphqlTelemetryBar onNavigateTab={onNavigateTab} />

      {/* Real-Time PostgreSQL Forensic Database Health (Ingestion Rate · Storage · Query Latency) */}
      <ForensicDatabaseHealthPanel compact />

      {/* KPI Numerical Strip (Tabular Figures) */}
      <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-4">
        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-medium text-slate-400 mb-1">Total Fleet Dropped</div>
          <div className="text-xl sm:text-2xl font-bold font-mono tabular-nums text-slate-100">
            {totalBlocked.toLocaleString()}
          </div>
          <div className="text-[11px] text-emerald-400 mt-1 font-mono">Packets rejected today</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-medium text-slate-400 mb-1">Enforcing Firewalls</div>
          <div className="text-xl sm:text-2xl font-bold font-mono tabular-nums text-cyan-400">
            {firewalls.filter(f => f.status === 'enforcing').length} / {firewalls.length}
          </div>
          <div className="text-[11px] text-slate-400 mt-1">BSD · Linux · Commercial</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-medium text-slate-400 mb-1">EDR / XDR Sensors</div>
          <div className="text-xl sm:text-2xl font-bold font-mono tabular-nums text-indigo-400">
            {edrSensors.length} Nodes
          </div>
          <div className="text-[11px] text-slate-400 mt-1">eBPF · Capsicum · Audit</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-medium text-slate-400 mb-1">Fleet Throughput</div>
          <div className="text-xl sm:text-2xl font-bold font-mono tabular-nums text-slate-100">
            {(totalThroughput / 1000).toFixed(1)} <span className="text-sm font-normal text-slate-400">Gbps</span>
          </div>
          <div className="text-[11px] text-slate-400 mt-1 font-mono">Aggregated bandwidth</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-medium text-slate-400 mb-1">Critical Threat Flags</div>
          <div className="text-xl sm:text-2xl font-bold font-mono tabular-nums text-red-400">
            {criticalEventsCount}
          </div>
          <div className="text-[11px] text-red-400/80 mt-1 font-mono">Immediate containment</div>
        </div>

        <div className="bg-slate-900 border border-slate-800 rounded-xl p-4">
          <div className="text-[11px] font-medium text-slate-400 mb-1">AI Autonomous Agents</div>
          <div className="text-xl sm:text-2xl font-bold font-mono tabular-nums text-cyan-300">
            4 / 4 Active
          </div>
          <div className="text-[11px] text-slate-400 mt-1">Ingest · Model · Hunt · SOAR</div>
        </div>
      </div>

      {/* Chronological Threat Timeline — Hourly Telemetry Volume & Alert Spikes (Recharts) */}
      <SocChronologicalThreatTimelineChart
        telemetryEvents={telemetryEvents}
        firewalls={firewalls}
      />

      {/* Active Threat Feed: Real-Time IOCs (IPv4, Domains, SHA-256, Thales Luna HSM) + MITRE & SOAR Details Modal */}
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
                    <div className="flex items-center gap-2">
                      <span className="text-sm font-bold text-slate-100 truncate">{fw.name}</span>
                      <span
                        className={`w-2 h-2 rounded-full shrink-0 ${
                          fw.status === 'enforcing'
                            ? 'bg-emerald-500 conn-indicator-nominal'
                            : fw.status === 'monitoring'
                              ? 'bg-cyan-400 conn-indicator-cyan'
                              : 'bg-amber-400 conn-indicator-warning'
                        }`}
                        title={fw.status}
                      />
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
    </div>
  );
};
