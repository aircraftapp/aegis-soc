import React, { useMemo, useState } from 'react';
import {
  Check,
  CheckCircle2,
  ChevronDown,
  ChevronUp,
  Copy,
  Download,
  Radar,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { FirewallNode } from '../types/security';

export interface DarktraceThreatModelIncident {
  id: string;
  ingestedAtUtc: string;
  modelName: string;
  category: string;
  breachScore: number;
  severity: 'critical' | 'high' | 'medium';
  sourceHost: string;
  externalIndicator: string;
  indicatorType: 'IPv4';
  mitreTechnique: string;
  aiAnalystSummary: string;
  autonomousAction: 'AUTO_BLOCKED' | 'MANUALLY_BLOCKED' | 'MONITORING';
  enforcedFirewallsCount: number;
  generatedRules: {
    openbsdPf: string;
    linuxNft: string;
    freebsdIpfw: string;
    panOsCli: string;
  };
}

interface DarktraceBlockPayload {
  indicator: string;
  severity: 'critical' | 'high' | 'medium';
  modelId: string;
  modelName: string;
  breachScore: number;
  triggerMode: 'AUTO_RESPOND' | 'MANUAL_OPERATOR';
}

interface DarktraceAiAnalystCardProps {
  firewalls: FirewallNode[];
  isAutonomousMode: boolean;
  onTriggerPerimeterBlock: (payload: DarktraceBlockPayload) => void;
}

const buildMultiOsRules = (ip: string, modelId: string) => ({
  openbsdPf: `pfctl -t bruteforce -T add ${ip} && pfctl -k ${ip} # Darktrace ${modelId}`,
  linuxNft: `nft add element inet filter c2_blacklist { ${ip} } # Darktrace ${modelId}`,
  freebsdIpfw: `ipfw table 1 add ${ip} && ipfw add 50 deny all from table(1) to any`,
  panOsCli: `set address Darktrace-${modelId} ip-netmask ${ip}/32 && set tag "Darktrace-AutoBlock" && commit`,
});

const INITIAL_DARKTRACE_MODELS: DarktraceThreatModelIncident[] = [
  {
    id: 'DT-AIA-9412',
    ingestedAtUtc: '09:44:12 UTC',
    modelName: 'Compromise / Slow Beaconing Activity To External Rare',
    category: 'Command & Control',
    breachScore: 95,
    severity: 'critical',
    sourceHost: 'db-core-cluster-01.internal (10.200.1.10)',
    externalIndicator: '198.51.100.187',
    indicatorType: 'IPv4',
    mitreTechnique: 'T1071.001 · Encrypted Web Beaconing',
    aiAnalystSummary:
      'Self-Learning AI detected 100% rare external TLS endpoint contacted at 64s intervals with 14% jitter and mismatched JA4 client fingerprint.',
    autonomousAction: 'AUTO_BLOCKED',
    enforcedFirewallsCount: 6,
    generatedRules: buildMultiOsRules('198.51.100.187', 'DT-AIA-9412'),
  },
  {
    id: 'DT-AIA-9388',
    ingestedAtUtc: '09:36:29 UTC',
    modelName: 'Device / Anomalous Connection to Rare External IP & Data Staging',
    category: 'Exfiltration Staging',
    breachScore: 89,
    severity: 'high',
    sourceHost: 'lin-worker-node-09 (10.200.4.19)',
    externalIndicator: '185.220.101.44',
    indicatorType: 'IPv4',
    mitreTechnique: 'T1041 · Exfiltration Over C2 Channel',
    aiAnalystSummary:
      'Container worker initiated 412 MB encrypted egress transfer to previously unseen AS60729 host outside peer-group behavioral envelope.',
    autonomousAction: 'MONITORING',
    enforcedFirewallsCount: 0,
    generatedRules: buildMultiOsRules('185.220.101.44', 'DT-AIA-9388'),
  },
  {
    id: 'DT-AIA-9341',
    ingestedAtUtc: '09:19:50 UTC',
    modelName: 'Anomalous Server Activity / Suspicious SMB Admin Enumeration',
    category: 'Lateral Movement',
    breachScore: 78,
    severity: 'medium',
    sourceHost: 'jump-ops-eu02 (10.200.6.14)',
    externalIndicator: '91.240.118.172',
    indicatorType: 'IPv4',
    mitreTechnique: 'T1021.002 · SMB/Windows Admin Shares',
    aiAnalystSummary:
      'Relay session triggered unusual Kerberos TGS requests followed by outbound callback attempt toward external staging server.',
    autonomousAction: 'MONITORING',
    enforcedFirewallsCount: 0,
    generatedRules: buildMultiOsRules('91.240.118.172', 'DT-AIA-9341'),
  },
];

const INGEST_MODEL_QUEUE: Array<{
  modelName: string;
  category: string;
  breachScore: number;
  severity: 'critical' | 'high' | 'medium';
  sourceHost: string;
  externalIndicator: string;
  mitreTechnique: string;
  aiAnalystSummary: string;
}> = [
  {
    modelName: 'Compromise / High-Entropy DNS Tunneling to Newly Observed Domain',
    category: 'Command & Control',
    breachScore: 93,
    severity: 'critical',
    sourceHost: 'k8s-ingress-ebpf-02 (10.200.4.28)',
    externalIndicator: '194.26.135.88',
    mitreTechnique: 'T1071.004 · DNS Tunneling',
    aiAnalystSummary:
      'Darktrace AI Analyst correlated 1,420 high-entropy TXT lookups resolving to external resolver 194.26.135.88 with 4.9σ deviation from cluster norm.',
  },
  {
    modelName: 'Anomalous Connection / Unseen ASN TLS Egress & Credential Replay',
    category: 'Credential Access',
    breachScore: 91,
    severity: 'critical',
    sourceHost: 'swift-clearing-api-01 (10.200.8.40)',
    externalIndicator: '45.142.212.61',
    mitreTechnique: 'T1078 · Valid Accounts / Token Replay',
    aiAnalystSummary:
      'Financial clearing API service initiated first-ever TLS 1.3 outbound session to bulletproof hosting subnet 45.142.212.0/24.',
  },
  {
    modelName: 'Device / Automated Port Sweep & SSH Key Harvesting Beacon',
    category: 'Reconnaissance',
    breachScore: 86,
    severity: 'high',
    sourceHost: 'ci-runner-build-07 (10.200.11.31)',
    externalIndicator: '176.111.174.19',
    mitreTechnique: 'T1595.001 · Active Scanning',
    aiAnalystSummary:
      'Ephemeral CI runner executed internal RFC1918 sweep and attempted encrypted archive upload to 176.111.174.19:8443.',
  },
];

export const DarktraceAiAnalystCard: React.FC<DarktraceAiAnalystCardProps> = ({
  firewalls,
  isAutonomousMode,
  onTriggerPerimeterBlock,
}) => {
  const [incidents, setIncidents] = useState<DarktraceThreatModelIncident[]>(() =>
    INITIAL_DARKTRACE_MODELS.map((item) => ({
      ...item,
      enforcedFirewallsCount:
        item.autonomousAction !== 'MONITORING' ? Math.max(firewalls.length, 1) : 0,
    }))
  );
  const [autoBlockEnabled, setAutoBlockEnabled] = useState<boolean>(isAutonomousMode);
  const [scoreThreshold, setScoreThreshold] = useState<number>(85);
  const [queueIndex, setQueueIndex] = useState<number>(0);
  const [expandedId, setExpandedId] = useState<string | null>(INITIAL_DARKTRACE_MODELS[0].id);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [enforcementBanner, setEnforcementBanner] = useState<string | null>(null);
  const [enforcementLog, setEnforcementLog] = useState<
    Array<{ id: string; timestampUtc: string; modelId: string; ip: string; mode: string; count: number }>
  >([
    {
      id: 'DT-ENF-01',
      timestampUtc: '09:44:13 UTC',
      modelId: 'DT-AIA-9412',
      ip: '198.51.100.187',
      mode: 'Auto-Block (>=85%)',
      count: Math.max(firewalls.length, 6),
    },
  ]);

  const activeFwCount = firewalls.length;

  const stats = useMemo(() => {
    const blockedCount = incidents.filter((i) => i.autonomousAction !== 'MONITORING').length;
    const pendingCount = incidents.filter((i) => i.autonomousAction === 'MONITORING').length;
    const highestScore = incidents.reduce((max, i) => Math.max(max, i.breachScore), 0);
    return { blockedCount, pendingCount, highestScore };
  }, [incidents]);

  const dispatchBlock = (
    incident: DarktraceThreatModelIncident,
    triggerMode: 'AUTO_RESPOND' | 'MANUAL_OPERATOR'
  ) => {
    onTriggerPerimeterBlock({
      indicator: incident.externalIndicator,
      severity: incident.severity,
      modelId: incident.id,
      modelName: incident.modelName,
      breachScore: incident.breachScore,
      triggerMode,
    });

    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    setEnforcementLog((prev) =>
      [
        {
          id: `DT-ENF-${Date.now()}`,
          timestampUtc: nowUtc,
          modelId: incident.id,
          ip: incident.externalIndicator,
          mode:
            triggerMode === 'AUTO_RESPOND'
              ? `Auto-Block (>=${scoreThreshold}%)`
              : 'Manual Operator Block',
          count: activeFwCount,
        },
        ...prev,
      ].slice(0, 6)
    );

    setEnforcementBanner(
      `${triggerMode === 'AUTO_RESPOND' ? 'Darktrace RESPOND auto-triggered' : 'Enforced'} perimeter firewall block for ${incident.externalIndicator} across ${activeFwCount} firewall nodes (${incident.id}).`
    );
    setTimeout(() => setEnforcementBanner(null), 5000);
  };

  const handleIngestThreatModel = () => {
    const template = INGEST_MODEL_QUEUE[queueIndex % INGEST_MODEL_QUEUE.length];
    const nextModelId = `DT-AIA-${9415 + queueIndex}`;
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const shouldAutoBlock = autoBlockEnabled && template.breachScore >= scoreThreshold;

    const newIncident: DarktraceThreatModelIncident = {
      id: nextModelId,
      ingestedAtUtc: nowUtc,
      modelName: template.modelName,
      category: template.category,
      breachScore: template.breachScore,
      severity: template.severity,
      sourceHost: template.sourceHost,
      externalIndicator: template.externalIndicator,
      indicatorType: 'IPv4',
      mitreTechnique: template.mitreTechnique,
      aiAnalystSummary: template.aiAnalystSummary,
      autonomousAction: shouldAutoBlock ? 'AUTO_BLOCKED' : 'MONITORING',
      enforcedFirewallsCount: shouldAutoBlock ? activeFwCount : 0,
      generatedRules: buildMultiOsRules(template.externalIndicator, nextModelId),
    };

    setIncidents((prev) => [newIncident, ...prev].slice(0, 12));
    setQueueIndex((idx) => idx + 1);
    setExpandedId(nextModelId);

    if (shouldAutoBlock) {
      dispatchBlock(newIncident, 'AUTO_RESPOND');
    } else {
      setEnforcementBanner(
        `Ingested Darktrace AI Analyst threat model ${nextModelId} (Score ${template.breachScore}%). Ready for operator perimeter block.`
      );
      setTimeout(() => setEnforcementBanner(null), 4500);
    }
  };

  const handleManualBlock = (incident: DarktraceThreatModelIncident) => {
    if (incident.autonomousAction !== 'MONITORING') return;
    setIncidents((prev) =>
      prev.map((item) =>
        item.id === incident.id
          ? {
              ...item,
              autonomousAction: 'MANUALLY_BLOCKED',
              enforcedFirewallsCount: activeFwCount,
            }
          : item
      )
    );
    dispatchBlock(incident, 'MANUAL_OPERATOR');
  };

  const handleEnforceAllEligible = () => {
    const eligible = incidents.filter(
      (i) => i.autonomousAction === 'MONITORING' && i.breachScore >= scoreThreshold
    );
    if (eligible.length === 0) return;

    setIncidents((prev) =>
      prev.map((item) =>
        item.autonomousAction === 'MONITORING' && item.breachScore >= scoreThreshold
          ? {
              ...item,
              autonomousAction: 'AUTO_BLOCKED',
              enforcedFirewallsCount: activeFwCount,
            }
          : item
      )
    );

    eligible.forEach((inc) => dispatchBlock(inc, 'AUTO_RESPOND'));
  };

  const handleCopyRule = (key: string, text: string) => {
    navigator.clipboard?.writeText(text).catch(() => undefined);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey((prev) => (prev === key ? null : prev)), 2000);
  };

  const eligiblePendingCount = incidents.filter(
    (i) => i.autonomousAction === 'MONITORING' && i.breachScore >= scoreThreshold
  ).length;

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
      {/* Top Card Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">Darktrace AI Analyst</span>
            <span aria-hidden="true">·</span>
            <span>DETECT / RESPOND Enterprise Immune System</span>
            <span aria-hidden="true">·</span>
            <span>Connected to {activeFwCount} Perimeter Firewalls</span>
          </div>

          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Radar className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Darktrace AI Analyst — Threat Model Ingestion &amp; Auto-Firewall Blocking</span>
          </h2>

          <p className="text-xs text-slate-400 max-w-3xl leading-relaxed">
            Ingests autonomous Darktrace AI Analyst model breaches via webhook/CEF and translates high-confidence threat models into immediate perimeter firewall deny rules across OpenBSD PF, FreeBSD IPFW, Linux nftables/eBPF, and PAN-OS.
          </p>
        </div>

        {/* Interactive Controls */}
        <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
          {/* Auto-Block Switch */}
          <button
            type="button"
            role="switch"
            aria-checked={autoBlockEnabled}
            onClick={() => setAutoBlockEnabled((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg border inline-flex items-center gap-2 whitespace-nowrap transition-colors cursor-pointer ${
              autoBlockEnabled
                ? 'bg-emerald-950/60 border-emerald-700 text-emerald-200 font-semibold'
                : 'bg-slate-950 border-slate-700 text-slate-300 hover:text-slate-100'
            }`}
          >
            {autoBlockEnabled ? (
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            ) : (
              <ShieldAlert className="w-3.5 h-3.5 text-slate-400 shrink-0" />
            )}
            <span>Auto-Block Perimeter Rules: {autoBlockEnabled ? 'ON' : 'OFF'}</span>
          </button>

          {/* Threshold Selector */}
          <label className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-slate-300 whitespace-nowrap">
            <span className="text-slate-400">Threshold:</span>
            <select
              aria-label="Darktrace breach score auto-block threshold"
              value={scoreThreshold}
              onChange={(e) => setScoreThreshold(Number(e.target.value))}
              className="bg-transparent text-cyan-300 font-bold focus:outline-none cursor-pointer tabular-nums"
            >
              <option value={75} className="bg-slate-950">75%+</option>
              <option value={80} className="bg-slate-950">80%+</option>
              <option value={85} className="bg-slate-950">85%+</option>
              <option value={90} className="bg-slate-950">90%+</option>
              <option value={95} className="bg-slate-950">95%+</option>
            </select>
          </label>

          {/* Ingest New Model Button */}
          <button
            type="button"
            onClick={handleIngestThreatModel}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>Ingest Threat Model</span>
          </button>
        </div>
      </div>

      {/* Live Enforcement Notification */}
      {enforcementBanner && (
        <div className="px-3.5 py-2.5 rounded-lg bg-cyan-950/60 border border-cyan-800 text-xs font-mono text-cyan-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-cyan-400 shrink-0" />
          <span>{enforcementBanner}</span>
        </div>
      )}

      {/* Flat Summary Bar */}
      <div className="grid grid-cols-2 lg:grid-cols-4 divide-y lg:divide-y-0 lg:divide-x divide-slate-800 bg-slate-950 border border-slate-800 rounded-lg font-mono">
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Ingested Threat Models</div>
          <div className="text-lg font-bold text-slate-100 tabular-nums mt-0.5">
            {incidents.length}
          </div>
          <div className="text-[10px] text-slate-500">AI Analyst active queue</div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Perimeter Rules Enforced</div>
          <div className="text-lg font-bold text-emerald-400 tabular-nums mt-0.5">
            {stats.blockedCount}
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            Synced across {activeFwCount} perimeter firewalls
          </div>
        </div>
        <div className="px-4 py-3">
          <div className="text-[11px] text-slate-400">Peak Breach Score</div>
          <div className="text-lg font-bold text-rose-400 tabular-nums mt-0.5">
            {stats.highestScore}%
          </div>
          <div className="text-[10px] text-slate-500 tabular-nums">
            Auto-block gate at {scoreThreshold}%+
          </div>
        </div>
        <div className="px-4 py-3 flex items-center justify-between gap-2">
          <div>
            <div className="text-[11px] text-slate-400">Pending Review</div>
            <div className="text-lg font-bold text-amber-300 tabular-nums mt-0.5">
              {stats.pendingCount}
            </div>
            <div className="text-[10px] text-slate-500">
              {eligiblePendingCount} above threshold
            </div>
          </div>
          {eligiblePendingCount > 0 && (
            <button
              type="button"
              onClick={handleEnforceAllEligible}
              className="px-2.5 py-1.5 rounded-lg bg-rose-950/70 hover:bg-rose-900 border border-rose-800 text-[11px] font-semibold text-rose-200 inline-flex items-center gap-1 whitespace-nowrap transition-colors cursor-pointer"
            >
              <Zap className="w-3 h-3 text-rose-400" />
              <span>Block All ({eligiblePendingCount})</span>
            </button>
          )}
        </div>
      </div>

      {/* Ingested Darktrace Threat Models Table */}
      <div className="border border-slate-800 rounded-lg overflow-hidden bg-slate-950">
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-900/90 border-b border-slate-800 text-slate-400 font-mono">
              <tr>
                <th className="py-2.5 px-3.5">Model ID / Ingested</th>
                <th className="py-2.5 px-3.5">Darktrace Threat Model &amp; MITRE</th>
                <th className="py-2.5 px-3.5">Source Host -&gt; External Indicator</th>
                <th className="py-2.5 px-3.5 text-right">Breach Score</th>
                <th className="py-2.5 px-3.5">Firewall Enforcement</th>
                <th className="py-2.5 px-3.5 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 font-mono">
              {incidents.map((inc) => {
                const isBlocked = inc.autonomousAction !== 'MONITORING';
                const isExpanded = expandedId === inc.id;
                const scoreColor =
                  inc.breachScore >= 90
                    ? 'text-rose-400'
                    : inc.breachScore >= 85
                      ? 'text-amber-300'
                      : 'text-sky-300';

                return (
                  <React.Fragment key={inc.id}>
                    <tr className="hover:bg-slate-900/60 transition-colors">
                      <td className="py-3 px-3.5 align-top whitespace-nowrap">
                        <div className="text-cyan-300 font-bold">{inc.id}</div>
                        <div className="text-[11px] text-slate-400 tabular-nums mt-0.5">
                          {inc.ingestedAtUtc}
                        </div>
                      </td>

                      <td className="py-3 px-3.5 align-top">
                        <div className="font-sans font-semibold text-slate-100">
                          {inc.modelName}
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5">
                          {inc.category} · {inc.mitreTechnique}
                        </div>
                      </td>

                      <td className="py-3 px-3.5 align-top">
                        <div className="text-slate-300">{inc.sourceHost}</div>
                        <div className="text-[11px] text-amber-300 tabular-nums mt-0.5">
                          External IP: {inc.externalIndicator}
                        </div>
                      </td>

                      <td className="py-3 px-3.5 align-top text-right whitespace-nowrap">
                        <div className={`text-sm font-bold tabular-nums ${scoreColor}`}>
                          {inc.breachScore}%
                        </div>
                        <div className="text-[10px] text-slate-500 uppercase">
                          {inc.severity}
                        </div>
                      </td>

                      <td className="py-3 px-3.5 align-top whitespace-nowrap">
                        {isBlocked ? (
                          <div className="text-emerald-400 font-semibold flex items-center gap-1">
                            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                            <span>
                              {inc.autonomousAction === 'AUTO_BLOCKED'
                                ? 'Auto-Blocked'
                                : 'Blocked'}{' '}
                              ({inc.enforcedFirewallsCount} FW)
                            </span>
                          </div>
                        ) : (
                          <div className="text-amber-300">Awaiting Rule Push</div>
                        )}
                      </td>

                      <td className="py-3 px-3.5 align-top text-right whitespace-nowrap">
                        <div className="inline-flex items-center gap-1.5">
                          <button
                            type="button"
                            onClick={() =>
                              setExpandedId((prev) => (prev === inc.id ? null : inc.id))
                            }
                            className="px-2.5 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-[11px] text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                          >
                            <span>Rules</span>
                            {isExpanded ? (
                              <ChevronUp className="w-3 h-3" />
                            ) : (
                              <ChevronDown className="w-3 h-3" />
                            )}
                          </button>

                          {!isBlocked && (
                            <button
                              type="button"
                              onClick={() => handleManualBlock(inc)}
                              className="px-2.5 py-1 rounded bg-rose-950/70 hover:bg-rose-900 border border-rose-800 text-[11px] font-semibold text-rose-200 inline-flex items-center gap-1 transition-colors cursor-pointer"
                            >
                              <Zap className="w-3 h-3 text-rose-400" />
                              <span>Trigger FW Block</span>
                            </button>
                          )}
                        </div>
                      </td>
                    </tr>

                    {isExpanded && (
                      <tr className="bg-slate-900/50">
                        <td colSpan={6} className="px-4 py-3.5 space-y-3">
                          <div className="font-sans text-xs text-slate-200 leading-relaxed">
                            <span className="font-semibold text-cyan-300">AI Analyst Narrative: </span>
                            {inc.aiAnalystSummary}
                          </div>

                          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5">
                            {(
                              [
                                ['OpenBSD PF Perimeter', inc.generatedRules.openbsdPf, 'pf'],
                                ['Linux nftables / eBPF', inc.generatedRules.linuxNft, 'nft'],
                                ['FreeBSD IPFW', inc.generatedRules.freebsdIpfw, 'ipfw'],
                                ['Palo Alto PAN-OS DAG', inc.generatedRules.panOsCli, 'pan'],
                              ] as const
                            ).map(([label, cmd, suffix]) => {
                              const copyToken = `${inc.id}-${suffix}`;
                              return (
                                <div
                                  key={copyToken}
                                  className="p-2.5 rounded bg-slate-950 border border-slate-800 space-y-1"
                                >
                                  <div className="flex items-center justify-between text-[11px]">
                                    <span className="text-slate-400 inline-flex items-center gap-1">
                                      <Terminal className="w-3 h-3 text-cyan-400" />
                                      <span>{label}</span>
                                    </span>
                                    <button
                                      type="button"
                                      onClick={() => handleCopyRule(copyToken, cmd)}
                                      className="text-cyan-300 hover:text-cyan-200 inline-flex items-center gap-1 cursor-pointer"
                                    >
                                      {copiedKey === copyToken ? (
                                        <>
                                          <Check className="w-3 h-3 text-emerald-400" />
                                          <span className="text-emerald-400">Copied</span>
                                        </>
                                      ) : (
                                        <>
                                          <Copy className="w-3 h-3" />
                                          <span>Copy</span>
                                        </>
                                      )}
                                    </button>
                                  </div>
                                  <div className="text-[11px] text-emerald-300 break-all">
                                    $ {cmd}
                                  </div>
                                </div>
                              );
                            })}
                          </div>
                        </td>
                      </tr>
                    )}
                  </React.Fragment>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Recent Auto-Triggered Perimeter Enforcement Ledger */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-mono text-slate-400">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-300 font-semibold">Recent Auto-Blocks:</span>
          {enforcementLog.slice(0, 3).map((entry) => (
            <span key={entry.id} className="text-slate-400 tabular-nums">
              {entry.timestampUtc} · <strong className="text-emerald-400">{entry.ip}</strong> ({entry.modelId}, {entry.count} FW)
            </span>
          ))}
        </div>
        <span className="text-slate-500">
          Sync targets: OpenBSD PF · FreeBSD IPFW · Linux nftables · PAN-OS
        </span>
      </div>
    </section>
  );
};
