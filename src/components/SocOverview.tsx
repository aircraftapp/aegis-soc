import React from 'react';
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
  Maximize2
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
  isSoarExecuting,
}) => {
  const totalBlocked = firewalls.reduce((acc, f) => acc + f.blockedToday, 0);
  const totalThroughput = firewalls.reduce((acc, f) => acc + f.throughputMbps, 0);
  const criticalEventsCount = telemetryEvents.filter(e => e.severity === 'critical').length;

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
                className="text-slate-300 hover:text-cyan-300 bg-slate-800/80 hover:bg-slate-750 px-2.5 py-1 rounded-md border border-slate-700/60 font-mono text-[11px] transition-colors"
              >
                Global Topology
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
                onClick={() => onNavigateTab('lifecycle')}
                className="text-slate-300 hover:text-cyan-300 bg-slate-800/80 hover:bg-slate-750 px-2.5 py-1 rounded-md border border-slate-700/60 font-mono text-[11px] transition-colors"
              >
                Asset Lifecycle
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

        {/* Right: Live Interactive Global Topology Radar & Enclave Status */}
        <div className="lg:col-span-5 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col justify-between">
          <div className="relative p-4 bg-slate-950 border-b border-slate-800 flex flex-col justify-between min-h-[220px]">
            {/* Top Bar with live status & expand action */}
            <div className="flex items-center justify-between mb-2 z-10">
              <div className="flex items-center gap-2">
                <span className="w-2 h-2 rounded-full bg-emerald-400 animate-pulse" />
                <span className="text-xs font-bold text-slate-100 font-mono">
                  LIVE PERIMETER & OT/ICS TOPOLOGY RADAR
                </span>
              </div>
              <button
                type="button"
                onClick={() => onNavigateTab('topology')}
                className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 flex items-center gap-1 bg-slate-900 hover:bg-slate-850 px-2 py-0.5 rounded border border-slate-700/60 transition-colors"
                title="Expand to Full Global Multi-Tenant Topology Graph"
              >
                <span>Full Graph</span>
                <Maximize2 className="w-3 h-3" />
              </button>
            </div>

            {/* Interactive Vector Topology Mini-Radar */}
            <div className="relative my-auto flex items-center justify-center py-2">
              <svg viewBox="0 0 380 120" className="w-full h-28 select-none font-mono">
                <defs>
                  <filter id="miniGlow" x="-20%" y="-20%" width="140%" height="140%">
                    <feGaussianBlur stdDeviation="2" result="blur" />
                    <feComposite in="SourceGraphic" in2="blur" operator="over" />
                  </filter>
                </defs>

                {/* Radar Grid Circles */}
                <circle cx="190" cy="60" r="50" fill="none" stroke="#1e293b" strokeWidth="0.8" strokeDasharray="3 3" />
                <circle cx="190" cy="60" r="28" fill="none" stroke="#1e293b" strokeWidth="0.8" />

                {/* Sweeping Radar Line */}
                <line x1="190" y1="60" x2="238" y2="42" stroke="#22d3ee" strokeWidth="1.2" strokeOpacity="0.7" />

                {/* Connecting Links */}
                <line x1="60" y1="60" x2="130" y2="60" stroke="#0e7490" strokeWidth="1.5" strokeDasharray="4 2" />
                <line x1="130" y1="60" x2="190" y2="35" stroke="#0e7490" strokeWidth="1.5" />
                <line x1="130" y1="60" x2="190" y2="85" stroke="#0e7490" strokeWidth="1.5" />
                <line x1="190" y1="35" x2="260" y2="60" stroke="#0e7490" strokeWidth="1.5" />
                <line x1="190" y1="85" x2="260" y2="60" stroke="#0e7490" strokeWidth="1.5" />
                <line x1="260" y1="60" x2="330" y2="60" stroke="#0e7490" strokeWidth="1.5" strokeDasharray="4 2" />

                {/* Nodes with Badges */}
                {/* Node 1: Cloud WAN */}
                <circle cx="60" cy="60" r="14" fill="#0f172a" stroke="#38bdf8" strokeWidth="1.5" />
                <text x="60" y="63" textAnchor="middle" fill="#38bdf8" fontSize="7" fontWeight="bold">WAN</text>
                <text x="60" y="84" textAnchor="middle" fill="#64748b" fontSize="7">Level 4</text>

                {/* Node 2: OpenBSD IDMZ */}
                <circle cx="130" cy="60" r="16" fill="#0f172a" stroke="#06b6d4" strokeWidth="1.8" filter="url(#miniGlow)" />
                <text x="130" y="63" textAnchor="middle" fill="#22d3ee" fontSize="7.5" fontWeight="bold">OpenBSD</text>
                <text x="130" y="85" textAnchor="middle" fill="#0891b2" fontSize="7">IDMZ PF</text>

                {/* Node 3: FortiGate SCADA */}
                <circle cx="190" cy="35" r="14" fill="#0f172a" stroke="#10b981" strokeWidth="1.5" />
                <text x="190" y="38" textAnchor="middle" fill="#34d399" fontSize="6.5" fontWeight="bold">FortiGate</text>

                {/* Node 4: Linux eBPF */}
                <circle cx="190" cy="85" r="14" fill="#0f172a" stroke="#6366f1" strokeWidth="1.5" />
                <text x="190" y="88" textAnchor="middle" fill="#818cf8" fontSize="7" fontWeight="bold">eBPF</text>

                {/* Node 5: Siemens / Moxa */}
                <circle cx="260" cy="60" r="15" fill="#0f172a" stroke="#0891b2" strokeWidth="1.5" />
                <text x="260" y="63" textAnchor="middle" fill="#22d3ee" fontSize="7" fontWeight="bold">SCADA</text>
                <text x="260" y="85" textAnchor="middle" fill="#64748b" fontSize="7">Level 2</text>

                {/* Node 6: Tofino / PLC */}
                <circle cx="330" cy="60" r="14" fill="#0f172a" stroke="#f59e0b" strokeWidth="1.5" />
                <text x="330" y="63" textAnchor="middle" fill="#fbbf24" fontSize="6.5" fontWeight="bold">Tofino</text>
                <text x="330" y="84" textAnchor="middle" fill="#d97706" fontSize="7">OT PLC</text>
              </svg>
            </div>

            {/* Bottom Stream Bar */}
            <div className="flex items-center justify-between text-xs text-slate-300 pt-2 border-t border-slate-900 font-mono">
              <span className="flex items-center gap-1.5 text-cyan-400">
                <Activity className="w-3.5 h-3.5 animate-pulse" />
                <span>Purdue Segments Active</span>
              </span>
              <span className="text-emerald-400 tabular-nums">0.02ms latency · 0% loss</span>
            </div>
          </div>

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

            <div className="bg-slate-950/60 border border-slate-800/80 rounded-lg p-3 space-y-1.5">
              <span className="text-slate-400 font-medium">Multi-Firewall Synchronized Actions</span>
              <div className="space-y-1 font-mono text-[11px] text-slate-300">
                <div>OpenBSD: <span className="text-cyan-400">{latestAnalysis.automatedRemediations.openbsdPf.action}</span></div>
                <div>FreeBSD: <span className="text-cyan-400">{latestAnalysis.automatedRemediations.freebsdIpfw.action}</span></div>
                <div>Linux eBPF: <span className="text-cyan-400">{latestAnalysis.automatedRemediations.linuxNftables.action}</span></div>
                <div>Palo Alto: <span className="text-cyan-400">{latestAnalysis.automatedRemediations.commercialPanOs.action}</span></div>
              </div>
            </div>
          </div>
        </div>
      )}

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
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-base font-bold text-slate-100">Multi-OS & Commercial Firewall Fleet</h2>
            <p className="text-xs text-slate-400">Stateful kernel packet engines, dynamic tables, and hardware appliances</p>
          </div>
          <button
            type="button"
            onClick={() => onNavigateTab('firewalls')}
            className="text-xs text-cyan-400 hover:text-cyan-300 font-medium flex items-center gap-1"
          >
            Manage Fleet Configuration <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-4">
          {firewalls.map((fw) => (
            <div
              key={fw.id}
              onClick={() => onViewFirewall(fw.id)}
              className="bg-slate-900 hover:bg-slate-850 border border-slate-800 hover:border-slate-700 rounded-xl p-4 cursor-pointer transition-all space-y-3"
            >
              <div className="flex items-start justify-between">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="text-sm font-bold text-slate-100">{fw.name}</span>
                    <span className="w-2 h-2 rounded-full bg-emerald-500" title="Enforcing" />
                  </div>
                  <div className="text-xs text-slate-400 font-mono mt-0.5">{fw.ip} · {fw.location}</div>
                </div>
                <span className="text-[11px] font-mono uppercase px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                  {fw.type.replace('_', ' ')}
                </span>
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
              <div className="flex items-center justify-between">
                <span className="text-xs font-bold text-slate-100 truncate">{edr.hostname}</span>
                <span className={`text-[10px] font-mono px-1.5 py-0.5 rounded ${
                  edr.status === 'warning'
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
