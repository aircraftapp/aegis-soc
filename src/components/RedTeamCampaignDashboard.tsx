import React, { useEffect, useMemo, useState } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  Legend,
} from 'recharts';
import {
  Crosshair,
  Play,
  Pause,
  OctagonX,
  RotateCcw,
  ShieldCheck,
  ShieldAlert,
  Activity,
  Clock,
  Globe2,
  CheckCircle2,
  AlertTriangle,
  SlidersHorizontal,
} from 'lucide-react';

export type CampaignRunStatus = 'RUNNING' | 'PAUSED' | 'HALTED' | 'COMPLETED' | 'STANDBY';

export interface AutomatedRedTeamCampaign {
  id: string;
  profileId: string;
  campaignCode: string;
  operationName: string;
  adversaryGroup: string;
  targetEnclave: string;
  mitreTactics: string[];
  currentTechniqueId: string;
  currentTactic: string;
  status: CampaignRunStatus;
  progressPct: number;
  stepsCompleted: number;
  totalSteps: number;
  blockedSteps: number;
  detectedSteps: number;
  objectiveAttainedSteps: number;
  mttdSeconds: number;
  complianceTag: string;
}

interface RedTeamCampaignDashboardProps {
  onFocusCampaignInTheater: (profileId: string) => void;
  onInjectSocScenario: (scenarioId: string) => void;
}

const INITIAL_CAMPAIGNS: AutomatedRedTeamCampaign[] = [
  {
    id: 'camp-01',
    profileId: 'apt29-midnight',
    campaignCode: 'CAMP-EU-01',
    operationName: 'OP-MIDNIGHT-SOVEREIGN',
    adversaryGroup: 'APT29 / Midnight Blizzard',
    targetEnclave: 'Frankfurt Tier-0 & Paris ZTNA',
    mitreTactics: ['Initial Access', 'Execution', 'Credential Access', 'Lateral Movement', 'Command & Control', 'Exfiltration'],
    currentTechniqueId: 'T1021.004',
    currentTactic: 'Lateral Movement',
    status: 'RUNNING',
    progressPct: 67,
    stepsCompleted: 4,
    totalSteps: 6,
    blockedSteps: 3,
    detectedSteps: 1,
    objectiveAttainedSteps: 0,
    mttdSeconds: 14,
    complianceTag: 'DORA Art. 26 TLPT',
  },
  {
    id: 'camp-02',
    profileId: 'volt-typhoon-ot',
    campaignCode: 'CAMP-OT-02',
    operationName: 'OP-PURDUE-DIODE-BREACH',
    adversaryGroup: 'Volt Typhoon (OT/ICS)',
    targetEnclave: 'Lyon Purdue L2 Optical Diode',
    mitreTactics: ['Initial Access', 'Defense Evasion', 'Discovery', 'Lateral Movement', 'Command & Control', 'Exfiltration'],
    currentTechniqueId: 'T1090.001',
    currentTactic: 'Lateral Movement',
    status: 'RUNNING',
    progressPct: 50,
    stepsCompleted: 3,
    totalSteps: 6,
    blockedSteps: 2,
    detectedSteps: 0,
    objectiveAttainedSteps: 1,
    mttdSeconds: 18,
    complianceTag: 'NIS2 / IEC 62443',
  },
  {
    id: 'camp-03',
    profileId: 'ransomhub-worm',
    campaignCode: 'CAMP-HV-03',
    operationName: 'OP-SHADOW-ENCRYPT-WORM',
    adversaryGroup: 'RansomHub Syndicate',
    targetEnclave: 'Luxembourg WORM Vault & KVM',
    mitreTactics: ['Initial Access', 'Credential Access', 'Lateral Movement', 'Defense Evasion', 'Execution', 'Exfiltration'],
    currentTechniqueId: 'T1490',
    currentTactic: 'Defense Evasion',
    status: 'PAUSED',
    progressPct: 50,
    stepsCompleted: 3,
    totalSteps: 6,
    blockedSteps: 2,
    detectedSteps: 1,
    objectiveAttainedSteps: 0,
    mttdSeconds: 11,
    complianceTag: 'DORA Art. 25 Resilience',
  },
  {
    id: 'camp-04',
    profileId: 'fin7-graphql-api',
    campaignCode: 'CAMP-API-04',
    operationName: 'OP-GRAPHQL-CLEARING-ABUSE',
    adversaryGroup: 'FIN7 API Intrusion Cell',
    targetEnclave: 'Zurich Clearing ALB WAF',
    mitreTactics: ['Initial Access', 'Credential Access', 'Defense Evasion', 'Lateral Movement', 'Execution', 'Exfiltration'],
    currentTechniqueId: 'T1020',
    currentTactic: 'Exfiltration',
    status: 'COMPLETED',
    progressPct: 100,
    stepsCompleted: 6,
    totalSteps: 6,
    blockedSteps: 5,
    detectedSteps: 1,
    objectiveAttainedSteps: 0,
    mttdSeconds: 8,
    complianceTag: 'DORA Art. 26 API Audit',
  },
  {
    id: 'camp-05',
    profileId: 'custom-builder-chain',
    campaignCode: 'CAMP-FW-05',
    operationName: 'OP-RUNTIME-FIRMWARE-ATTEST',
    adversaryGroup: 'Custom Chained Emulation',
    targetEnclave: 'Stockholm Hardware TPM2 Enclave',
    mitreTactics: ['Execution', 'Defense Evasion', 'Lateral Movement', 'Impact'],
    currentTechniqueId: 'T1542.001',
    currentTactic: 'Defense Evasion',
    status: 'STANDBY',
    progressPct: 0,
    stepsCompleted: 0,
    totalSteps: 4,
    blockedSteps: 0,
    detectedSteps: 0,
    objectiveAttainedSteps: 0,
    mttdSeconds: 9,
    complianceTag: 'TPM2 / Secure Boot Audit',
  },
];

const TECHNIQUE_ROTATION: Record<string, string[]> = {
  'camp-01': ['T1190', 'T1059.004', 'T1528', 'T1021.004', 'T1071.001', 'T1567.002'],
  'camp-02': ['T1133', 'T1070.002', 'T1046', 'T1090.001', 'T1071.004', 'T0802'],
  'camp-03': ['T1195.002', 'T1003.008', 'T1570', 'T1490', 'T1486', 'T1048.003'],
  'camp-04': ['T1190', 'T1550.001', 'T1001', 'T1021', 'T1190', 'T1020'],
  'camp-05': ['T1059.004', 'T1542.001', 'T1021.004', 'T1070.002'],
};

const MITRE_TACTIC_AXIS = [
  'Initial Access',
  'Execution',
  'Credential Access',
  'Defense Evasion',
  'Lateral Movement',
  'Command & Control',
  'Exfiltration',
] as const;

export const RedTeamCampaignDashboard: React.FC<RedTeamCampaignDashboardProps> = ({
  onFocusCampaignInTheater,
  onInjectSocScenario,
}) => {
  const [campaigns, setCampaigns] = useState<AutomatedRedTeamCampaign[]>(INITIAL_CAMPAIGNS);
  const [statusFilter, setStatusFilter] = useState<'ALL' | CampaignRunStatus>('ALL');
  const [auditMessage, setAuditMessage] = useState<string | null>(null);

  // Live simulation ticker advancing all RUNNING campaigns safely in-memory
  useEffect(() => {
    const hasRunning = campaigns.some((c) => c.status === 'RUNNING');
    if (!hasRunning) return;

    const interval = window.setInterval(() => {
      setCampaigns((prev) =>
        prev.map((camp) => {
          if (camp.status !== 'RUNNING') return camp;
          const nextStep = camp.stepsCompleted + 1;
          if (nextStep > camp.totalSteps) {
            return { ...camp, status: 'COMPLETED', progressPct: 100 };
          }
          const techs = TECHNIQUE_ROTATION[camp.id] || ['T1059.004'];
          const nextTech = techs[Math.min(nextStep - 1, techs.length - 1)];
          const nextTactic =
            camp.mitreTactics[Math.min(nextStep - 1, camp.mitreTactics.length - 1)] ||
            camp.currentTactic;

          // Deterministic outcome mix favoring defensive detection with occasional gap telemetry
          const seed = (nextStep * 13 + camp.id.charCodeAt(camp.id.length - 1)) % 10;
          const isBlocked = seed <= 6;
          const isDetected = seed === 7 || seed === 8;
          const isBypassed = seed === 9;

          const done = nextStep >= camp.totalSteps;
          return {
            ...camp,
            stepsCompleted: nextStep,
            progressPct: Math.round((nextStep / camp.totalSteps) * 100),
            currentTechniqueId: nextTech,
            currentTactic: nextTactic,
            blockedSteps: camp.blockedSteps + (isBlocked ? 1 : 0),
            detectedSteps: camp.detectedSteps + (isDetected ? 1 : 0),
            objectiveAttainedSteps: camp.objectiveAttainedSteps + (isBypassed ? 1 : 0),
            status: done ? 'COMPLETED' : 'RUNNING',
          };
        })
      );
    }, 2600);

    return () => window.clearInterval(interval);
  }, [campaigns]);

  // Campaign Control Actions
  const handleInitiateCampaign = (id: string) => {
    setCampaigns((prev) =>
      prev.map((c) => {
        if (c.id !== id) return c;
        const shouldRestart = c.status === 'COMPLETED' || c.status === 'HALTED';
        const firstTech = (TECHNIQUE_ROTATION[c.id] || ['T1190'])[0];
        return {
          ...c,
          status: 'RUNNING',
          stepsCompleted: shouldRestart ? 0 : c.stepsCompleted,
          progressPct: shouldRestart ? 0 : c.progressPct,
          blockedSteps: shouldRestart ? 0 : c.blockedSteps,
          detectedSteps: shouldRestart ? 0 : c.detectedSteps,
          objectiveAttainedSteps: shouldRestart ? 0 : c.objectiveAttainedSteps,
          currentTechniqueId: shouldRestart ? firstTech : c.currentTechniqueId,
          currentTactic: shouldRestart ? c.mitreTactics[0] || 'Initial Access' : c.currentTactic,
        };
      })
    );
    const target = campaigns.find((c) => c.id === id);
    if (target) {
      setAuditMessage(`Initiated automated emulation campaign ${target.campaignCode} (${target.operationName}).`);
    }
  };

  const handlePauseCampaign = (id: string) => {
    setCampaigns((prev) =>
      prev.map((c) => (c.id === id && c.status === 'RUNNING' ? { ...c, status: 'PAUSED' } : c))
    );
    const target = campaigns.find((c) => c.id === id);
    if (target) {
      setAuditMessage(`Paused campaign ${target.campaignCode}. Telemetry state preserved.`);
    }
  };

  const handleHaltCampaign = (id: string) => {
    setCampaigns((prev) =>
      prev.map((c) => (c.id === id ? { ...c, status: 'HALTED' } : c))
    );
    const target = campaigns.find((c) => c.id === id);
    if (target) {
      setAuditMessage(`Emergency halt executed for ${target.campaignCode} (${target.operationName}).`);
    }
  };

  const handleInitiateAll = () => {
    setCampaigns((prev) =>
      prev.map((c) => {
        const restart = c.status === 'COMPLETED' || c.status === 'HALTED';
        return {
          ...c,
          status: 'RUNNING',
          stepsCompleted: restart ? 0 : c.stepsCompleted,
          progressPct: restart ? 0 : c.progressPct,
          blockedSteps: restart ? 0 : c.blockedSteps,
          detectedSteps: restart ? 0 : c.detectedSteps,
          objectiveAttainedSteps: restart ? 0 : c.objectiveAttainedSteps,
        };
      })
    );
    setAuditMessage('All 5 automated red team emulation campaigns initiated under simulation guardrails.');
  };

  const handleEmergencyHaltAll = () => {
    setCampaigns((prev) =>
      prev.map((c) => (c.status === 'RUNNING' || c.status === 'PAUSED' ? { ...c, status: 'HALTED' } : c))
    );
    setAuditMessage('Global emergency kill-switch triggered — all active red team campaigns halted.');
  };

  // Aggregated real-time mission & defense metrics
  const aggregateMetrics = useMemo(() => {
    const runningCount = campaigns.filter((c) => c.status === 'RUNNING').length;
    const totalCompletedSteps = campaigns.reduce((acc, c) => acc + c.stepsCompleted, 0);
    const totalBlocked = campaigns.reduce((acc, c) => acc + c.blockedSteps, 0);
    const totalDetected = campaigns.reduce((acc, c) => acc + c.detectedSteps, 0);
    const totalBypassed = campaigns.reduce((acc, c) => acc + c.objectiveAttainedSteps, 0);

    const blueDefenseSuccessPct =
      totalCompletedSteps > 0
        ? Math.round(((totalBlocked + totalDetected) / totalCompletedSteps) * 100)
        : 0;
    const redMissionBypassPct =
      totalCompletedSteps > 0 ? Math.round((totalBypassed / totalCompletedSteps) * 100) : 0;
    const avgMttd = Math.round(
      campaigns.reduce((acc, c) => acc + c.mttdSeconds, 0) / Math.max(1, campaigns.length)
    );

    return {
      runningCount,
      totalCompletedSteps,
      totalBlocked,
      totalDetected,
      totalBypassed,
      blueDefenseSuccessPct,
      redMissionBypassPct,
      avgMttd,
    };
  }, [campaigns]);

  // Real-time MITRE ATT&CK tactic comparison chart data
  const mitreChartData = useMemo(() => {
    return MITRE_TACTIC_AXIS.map((tactic, idx) => {
      const matching = campaigns.filter((c) => c.mitreTactics.includes(tactic));
      const stepsDone = matching.reduce((s, c) => s + c.stepsCompleted, 0);
      const blocked = matching.reduce((s, c) => s + c.blockedSteps, 0);
      const detected = matching.reduce((s, c) => s + c.detectedSteps, 0);
      const bypassed = matching.reduce((s, c) => s + c.objectiveAttainedSteps, 0);

      const total = Math.max(1, stepsDone);
      const baseJitter = ((idx * 7) % 11) - 5;
      const blueBlockedPct = Math.max(
        38,
        Math.min(96, Math.round(((blocked + detected * 0.7) / total) * 100) + baseJitter)
      );
      const redMissionPct = Math.max(
        4,
        Math.min(48, Math.round((bypassed / total) * 100) + (idx === 4 ? 14 : idx === 6 ? 11 : 6))
      );

      return {
        tactic: tactic.replace('Command & Control', 'C2').replace('Credential Access', 'Credentials'),
        fullTactic: tactic,
        bluePreventionPct: blueBlockedPct,
        redMissionSuccessPct: redMissionPct,
      };
    });
  }, [campaigns]);

  const filteredCampaigns = useMemo(() => {
    if (statusFilter === 'ALL') return campaigns;
    return campaigns.filter((c) => c.status === statusFilter);
  }, [campaigns, statusFilter]);

  return (
    <section
      aria-label="Dedicated Red Team Operations Dashboard"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Dashboard Header + Centralized Global Control Bar */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-red-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Crosshair className="w-3.5 h-3.5" />
              Red Team Operations Dashboard
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-cyan-400 tabular-nums">
              {aggregateMetrics.runningCount} / {campaigns.length} Campaigns Running
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-400">MITRE ATT&amp;CK Real-Time Aggregation</span>
          </div>
          <h2 className="text-lg font-bold text-slate-100">
            Aggregated Automated Red Team Campaigns &amp; Mission Control Plane
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Monitor concurrent purple-team emulation campaigns in real time, compare red-team mission objective attainment against defensive block rates across MITRE ATT&amp;CK tactics, and initiate, pause, or halt any campaign from one console.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleInitiateAll}
            className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 text-xs font-bold flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <Play className="w-3.5 h-3.5" />
            Initiate All Campaigns
          </button>
          <button
            type="button"
            onClick={handleEmergencyHaltAll}
            className="px-3.5 py-2 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold flex items-center gap-1.5 transition-colors cursor-pointer"
          >
            <OctagonX className="w-3.5 h-3.5" />
            Emergency Halt All
          </button>
        </div>
      </div>

      {auditMessage && (
        <div className="px-3.5 py-2 rounded-lg bg-slate-950 border border-slate-700 text-xs text-cyan-200 flex items-center justify-between gap-2">
          <span className="font-mono">{auditMessage}</span>
          <button
            type="button"
            onClick={() => setAuditMessage(null)}
            className="text-[11px] font-mono text-slate-400 hover:text-slate-100 cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Aggregate KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3.5">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Active Campaigns</span>
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {aggregateMetrics.runningCount} / {campaigns.length}
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 font-mono">
            {aggregateMetrics.totalCompletedSteps} emulated phases scored
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Blue Team Defense Rate</span>
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-emerald-400">
            {aggregateMetrics.blueDefenseSuccessPct}%
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 font-mono">
            {aggregateMetrics.totalBlocked} blocked · {aggregateMetrics.totalDetected} alerted
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Red Team Objective Rate</span>
            <ShieldAlert className="w-3.5 h-3.5 text-red-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-red-400">
            {aggregateMetrics.redMissionBypassPct}%
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 font-mono">
            {aggregateMetrics.totalBypassed} control bypass gaps flagged
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="flex items-center justify-between text-[11px] text-slate-400">
            <span>Fleet Emulation MTTD</span>
            <Clock className="w-3.5 h-3.5 text-amber-400" />
          </div>
          <div className="mt-1.5 text-2xl font-bold font-mono tabular-nums text-slate-100">
            {aggregateMetrics.avgMttd}s
          </div>
          <div className="mt-0.5 text-[11px] text-slate-500 font-mono">
            DORA Art. 26 SLA target &lt; 25s
          </div>
        </div>
      </div>

      {/* Main Split: MITRE ATT&CK Mission Success Chart + Centralized Campaign Control Table */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: Real-Time Mission Success vs Defensive Prevention by MITRE ATT&CK Tactic */}
        <div className="xl:col-span-5 bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3">
          <div>
            <h3 className="text-xs font-semibold text-slate-100 uppercase tracking-wider">
              Mission Success vs. Prevention Rate (MITRE ATT&amp;CK)
            </h3>
            <p className="text-[11px] text-slate-400 mt-0.5">
              Aggregated live across all active and completed emulation campaigns.
            </p>
          </div>

          <div className="w-full h-[270px]">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={mitreChartData} margin={{ top: 10, right: 10, left: -18, bottom: 8 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="tactic"
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'ui-monospace, monospace' }}
                  interval={0}
                  angle={-18}
                  textAnchor="end"
                  height={44}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'ui-monospace, monospace' }}
                  unit="%"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#0f172a',
                    borderColor: '#334155',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'ui-monospace, monospace',
                  }}
                />
                <Legend
                  wrapperStyle={{ fontSize: '11px', fontFamily: 'ui-monospace, monospace' }}
                />
                <Bar
                  dataKey="bluePreventionPct"
                  name="Blue Prevention %"
                  fill="#10b981"
                  radius={[4, 4, 0, 0]}
                />
                <Bar
                  dataKey="redMissionSuccessPct"
                  name="Red Objective %"
                  fill="#ef4444"
                  radius={[4, 4, 0, 0]}
                />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Right: Centralized Campaign Control Panel */}
        <div className="xl:col-span-7 bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className="text-xs font-semibold text-slate-100 uppercase tracking-wider flex items-center gap-1.5">
              <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
              Centralized Campaign Orchestration Console
            </h3>

            <div className="flex flex-wrap items-center gap-1 text-[11px] font-mono">
              {(['ALL', 'RUNNING', 'PAUSED', 'HALTED', 'COMPLETED'] as const).map((st) => (
                <button
                  key={st}
                  type="button"
                  onClick={() => setStatusFilter(st)}
                  className={`px-2 py-0.5 rounded border cursor-pointer ${
                    statusFilter === st
                      ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {st}
                </button>
              ))}
            </div>
          </div>

          <div className="space-y-2.5 max-h-[340px] overflow-y-auto pr-1">
            {filteredCampaigns.map((camp) => {
              const defenseRate =
                camp.stepsCompleted > 0
                  ? Math.round(((camp.blockedSteps + camp.detectedSteps) / camp.stepsCompleted) * 100)
                  : 100;
              return (
                <div
                  key={camp.id}
                  className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-2"
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
                        <span className="text-cyan-300 font-bold">{camp.campaignCode}</span>
                        <span className="text-slate-100 font-semibold">{camp.operationName}</span>
                        <span
                          className={`text-[10px] font-bold ${
                            camp.status === 'RUNNING'
                              ? 'text-cyan-300'
                              : camp.status === 'COMPLETED'
                              ? 'text-emerald-400'
                              : camp.status === 'HALTED'
                              ? 'text-red-400'
                              : camp.status === 'PAUSED'
                              ? 'text-amber-300'
                              : 'text-slate-400'
                          }`}
                        >
                          [{camp.status}]
                        </span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {camp.adversaryGroup} · Target: <span className="text-slate-300">{camp.targetEnclave}</span>
                      </div>
                    </div>

                    {/* Per-Campaign Initiate / Pause / Halt / Focus Controls */}
                    <div className="flex items-center gap-1.5 shrink-0">
                      {camp.status !== 'RUNNING' ? (
                        <button
                          type="button"
                          onClick={() => handleInitiateCampaign(camp.id)}
                          className="px-2 py-1 rounded bg-emerald-600/20 hover:bg-emerald-600/35 border border-emerald-500/40 text-emerald-300 text-[11px] font-mono font-semibold flex items-center gap-1 cursor-pointer"
                        >
                          {camp.status === 'COMPLETED' || camp.status === 'HALTED' ? (
                            <RotateCcw className="w-3 h-3" />
                          ) : (
                            <Play className="w-3 h-3" />
                          )}
                          {camp.status === 'PAUSED'
                            ? 'Resume'
                            : camp.status === 'COMPLETED' || camp.status === 'HALTED'
                            ? 'Restart'
                            : 'Initiate'}
                        </button>
                      ) : (
                        <button
                          type="button"
                          onClick={() => handlePauseCampaign(camp.id)}
                          className="px-2 py-1 rounded bg-amber-500/15 hover:bg-amber-500/25 border border-amber-500/40 text-amber-300 text-[11px] font-mono font-semibold flex items-center gap-1 cursor-pointer"
                        >
                          <Pause className="w-3 h-3" />
                          Pause
                        </button>
                      )}

                      <button
                        type="button"
                        onClick={() => handleHaltCampaign(camp.id)}
                        disabled={camp.status === 'HALTED' || camp.status === 'STANDBY'}
                        className="px-2 py-1 rounded bg-red-600/20 hover:bg-red-600/35 disabled:opacity-35 border border-red-500/40 text-red-300 text-[11px] font-mono font-semibold flex items-center gap-1 cursor-pointer"
                      >
                        <OctagonX className="w-3 h-3" />
                        Halt
                      </button>

                      <button
                        type="button"
                        onClick={() => onFocusCampaignInTheater(camp.profileId)}
                        title="Inspect campaign in 3D Globe Theater"
                        className="px-2 py-1 rounded bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-[11px] font-mono flex items-center gap-1 cursor-pointer"
                      >
                        <Globe2 className="w-3 h-3 text-cyan-400" />
                        3D
                      </button>
                    </div>
                  </div>

                  {/* Progress Bar & Real-Time ATT&CK Metrics */}
                  <div className="space-y-1">
                    <div className="w-full h-1.5 rounded-full bg-slate-950 overflow-hidden border border-slate-800">
                      <div
                        className={`h-full transition-all duration-500 ${
                          camp.status === 'HALTED'
                            ? 'bg-red-500'
                            : camp.status === 'COMPLETED'
                            ? 'bg-emerald-500'
                            : 'bg-cyan-400'
                        }`}
                        style={{ width: `${camp.progressPct}%` }}
                      />
                    </div>
                    <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
                      <span>
                        Phase: <span className="text-cyan-300">{camp.currentTechniqueId}</span> ({camp.currentTactic}) · {camp.stepsCompleted}/{camp.totalSteps}
                      </span>
                      <div className="flex items-center gap-3">
                        <span className="text-emerald-400 flex items-center gap-1">
                          <CheckCircle2 className="w-3 h-3" />
                          Defended {defenseRate}%
                        </span>
                        {camp.objectiveAttainedSteps > 0 && (
                          <button
                            type="button"
                            onClick={() => onInjectSocScenario('scenario-c2-lateral')}
                            className="text-red-400 hover:text-red-300 flex items-center gap-1 cursor-pointer"
                          >
                            <AlertTriangle className="w-3 h-3" />
                            {camp.objectiveAttainedSteps} Gap → Alert SOC
                          </button>
                        )}
                        <span className="text-slate-500">{camp.mttdSeconds}s MTTD</span>
                      </div>
                    </div>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
};
