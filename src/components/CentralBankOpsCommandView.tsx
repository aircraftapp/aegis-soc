import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  BellRing,
  Building2,
  CalendarClock,
  GitCompare,
  Globe,
  Landmark,
  Layers,
  ShieldAlert,
  ShieldBan,
} from 'lucide-react';
import type { FirewallNode, TelemetryEvent } from '../types/security';
import type {
  ComplianceAuditActionType,
  ComplianceAuditActorType,
  GlobalDenyListEntry,
} from '../data/complianceAuditLogData';
import {
  buildInitialPolicySnapshots,
  createInitialComplianceSchedules,
  createInitialWarRoomCases,
  deterministicSha256Hex,
  INITIAL_ESCALATION_RULES,
  INITIAL_QUIET_HOURS,
  PAYMENT_RAIL_LABELS,
  type ComplianceScheduleItem,
  type DenyListMeta,
  type EscalationRule,
  type FinancialInstitutionScope,
  type PaymentRailId,
  type PolicySnapshot,
  type QuietHoursConfig,
  type WarRoomCase,
} from '../data/centralBankOpsData';
import {
  INITIAL_ICT_PROVIDERS,
  type IctThirdPartyProvider,
} from '../data/enterpriseFinancialResilienceData';
import { PolicyDiffRollbackPanel } from './banking/PolicyDiffRollbackPanel';
import { GlobalDenyListManagerPanel } from './banking/GlobalDenyListManagerPanel';
import { IncidentWarRoomPanel } from './banking/IncidentWarRoomPanel';
import { ComplianceEvidenceSchedulerPanel } from './banking/ComplianceEvidenceSchedulerPanel';
import { AlertRoutingEscalationPanel } from './banking/AlertRoutingEscalationPanel';
import { ThirdPartyIctConcentrationPanel } from './banking/ThirdPartyIctConcentrationPanel';
import { CrossBorderResidencySanctionsPanel } from './banking/CrossBorderResidencySanctionsPanel';
import { CrossSectorStressTestPanel } from './banking/CrossSectorStressTestPanel';

type BankingOpsSubTab =
  | 'policy_diff'
  | 'deny_list'
  | 'war_room'
  | 'evidence_scheduler'
  | 'alert_routing'
  | 'third_party_ict'
  | 'sovereign_data_residency'
  | 'sector_stress_testing';

interface CentralBankOpsCommandViewProps {
  firewalls: FirewallNode[];
  telemetryEvents: TelemetryEvent[];
  globalDenyList: GlobalDenyListEntry[];
  onAddToGlobalDenyList: (entry: {
    indicator: string;
    type: 'IPv4' | 'SHA256';
    severity: 'critical' | 'high' | 'medium';
    reason: string;
  }) => void;
  onRemoveFromGlobalDenyList: (indicator: string) => void;
  onSyncAllPerimeterFirewalls: () => void;
  onAppendAuditEntry: (entry: {
    actionType: ComplianceAuditActionType;
    actorType: ComplianceAuditActorType;
    actorId: string;
    actorName: string;
    targetAsset: string;
    summary: string;
    complianceRef: string;
    outcome?: 'ENFORCED' | 'REVERTED' | 'VERIFIED';
  }) => void;
  onDispatchTelemetryAlert?: (event: TelemetryEvent) => void;
}

const STORAGE_KEYS = {
  snapshots: 'aegiscore.banking_ops.v1.snapshots',
  denyMeta: 'aegiscore.banking_ops.v1.deny_meta',
  warRoom: 'aegiscore.banking_ops.v1.war_room',
  schedules: 'aegiscore.banking_ops.v1.schedules',
  escalationRules: 'aegiscore.banking_ops.v1.escalation_rules',
  quietHours: 'aegiscore.banking_ops.v1.quiet_hours',
  ictProviders: 'aegiscore.banking_ops.v2.ict_providers',
};

function readPersisted<T>(key: string, fallback: () => T): T {
  if (typeof window === 'undefined') return fallback();
  try {
    const raw = window.localStorage.getItem(key);
    if (!raw) return fallback();
    return JSON.parse(raw) as T;
  } catch {
    return fallback();
  }
}

export const CentralBankOpsCommandView: React.FC<CentralBankOpsCommandViewProps> = ({
  firewalls,
  telemetryEvents,
  globalDenyList,
  onAddToGlobalDenyList,
  onRemoveFromGlobalDenyList,
  onSyncAllPerimeterFirewalls,
  onAppendAuditEntry,
  onDispatchTelemetryAlert,
}) => {
  const [activeSubTab, setActiveSubTab] = useState<BankingOpsSubTab>('policy_diff');
  const [institutionScope, setInstitutionScope] = useState<FinancialInstitutionScope>('ALL');

  const firewallIds = useMemo(() => firewalls.map((f) => f.id), [firewalls]);

  const [snapshotsByFirewall, setSnapshotsByFirewall] = useState<Record<string, PolicySnapshot[]>>(
    () => readPersisted(STORAGE_KEYS.snapshots, () => buildInitialPolicySnapshots(firewallIds))
  );

  const [denyMetaByIndicator, setDenyMetaByIndicator] = useState<Record<string, DenyListMeta>>(
    () => readPersisted(STORAGE_KEYS.denyMeta, () => ({}))
  );

  const [warRoomCases, setWarRoomCases] = useState<WarRoomCase[]>(() =>
    readPersisted(STORAGE_KEYS.warRoom, createInitialWarRoomCases)
  );

  const [complianceSchedules, setComplianceSchedules] = useState<ComplianceScheduleItem[]>(() =>
    readPersisted(STORAGE_KEYS.schedules, createInitialComplianceSchedules)
  );

  const [ictProviders, setIctProviders] = useState<IctThirdPartyProvider[]>(() =>
    readPersisted(STORAGE_KEYS.ictProviders, () => INITIAL_ICT_PROVIDERS)
  );

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.ictProviders, JSON.stringify(ictProviders));
    } catch {
      // Ignore storage quota errors in sandboxed iframes
    }
  }, [ictProviders]);

  const [escalationRules, setEscalationRules] = useState<EscalationRule[]>(() =>
    readPersisted(STORAGE_KEYS.escalationRules, () => INITIAL_ESCALATION_RULES)
  );

  const [quietHours, setQuietHours] = useState<QuietHoursConfig>(() =>
    readPersisted(STORAGE_KEYS.quietHours, () => INITIAL_QUIET_HOURS)
  );

  // Sync localStorage lazily on state changes
  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.snapshots, JSON.stringify(snapshotsByFirewall));
    } catch {
      // Ignore storage quota errors
    }
  }, [snapshotsByFirewall]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.denyMeta, JSON.stringify(denyMetaByIndicator));
    } catch {
      // Ignore storage quota errors
    }
  }, [denyMetaByIndicator]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.warRoom, JSON.stringify(warRoomCases));
    } catch {
      // Ignore storage quota errors
    }
  }, [warRoomCases]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.schedules, JSON.stringify(complianceSchedules));
    } catch {
      // Ignore storage quota errors
    }
  }, [complianceSchedules]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.escalationRules, JSON.stringify(escalationRules));
    } catch {
      // Ignore storage quota errors
    }
  }, [escalationRules]);

  useEffect(() => {
    try {
      window.localStorage.setItem(STORAGE_KEYS.quietHours, JSON.stringify(quietHours));
    } catch {
      // Ignore storage quota errors
    }
  }, [quietHours]);

  // Handlers
  const handleCaptureSnapshot = (firewallId: string, snapshot: PolicySnapshot) => {
    setSnapshotsByFirewall((prev) => ({
      ...prev,
      [firewallId]: [snapshot, ...(prev[firewallId] || [])],
    }));
    onAppendAuditEntry({
      actionType: 'FIREWALL_RULE_CHANGE',
      actorType: 'SOC_ENGINEER',
      actorId: 'CB-NETOPS-LEAD',
      actorName: snapshot.author,
      targetAsset: firewallId,
      summary: `Captured signed firewall policy snapshot ${snapshot.version} (${snapshot.changeTicketId}, approver ${snapshot.approver}).`,
      complianceRef: 'DORA Art. 9 · SWIFT CSCF 1.1',
      outcome: 'VERIFIED',
    });
  };

  const handleRollbackSnapshot = (
    firewallId: string,
    targetSnapshot: PolicySnapshot,
    fourEyesApprover: string
  ) => {
    const existingList = snapshotsByFirewall[firewallId] || [];
    const currentLive = existingList[0];
    const rollbackSnap: PolicySnapshot = {
      ...targetSnapshot,
      id: `snap-${firewallId}-rb-${Date.now()}`,
      version: `${targetSnapshot.version}-rb`,
      timestampUtc: new Date().toISOString(),
      changeTicketId: `CHG-RB-${String(Date.now()).slice(-4)}`,
      author: 'Marcus Chen (Tier-3 SOC Lead)',
      approver: fourEyesApprover,
      summary: `Four-eyes rollback from ${currentLive?.version || 'live'} back to ${targetSnapshot.version} (${targetSnapshot.changeTicketId}).`,
      configSha256: deterministicSha256Hex(`${firewallId}:rb:${targetSnapshot.version}:${Date.now()}`),
      isRollback: true,
      rolledBackFromVersion: currentLive?.version,
      rules: targetSnapshot.rules.map((r) => ({ ...r })),
    };
    setSnapshotsByFirewall((prev) => ({
      ...prev,
      [firewallId]: [rollbackSnap, ...(prev[firewallId] || [])],
    }));
    onAppendAuditEntry({
      actionType: 'FIREWALL_RULE_CHANGE',
      actorType: 'SOC_ENGINEER',
      actorId: 'CB-FOUR-EYES',
      actorName: fourEyesApprover,
      targetAsset: firewallId,
      summary: `Executed four-eyes firewall policy rollback to ${targetSnapshot.version} on ${firewallId}.`,
      complianceRef: 'DORA Art. 9 · BIS CPMI-IOSCO §6.2',
      outcome: 'REVERTED',
    });
  };

  const handleAddDenyIndicator = (
    entry: {
      indicator: string;
      type: 'IPv4' | 'SHA256';
      severity: 'critical' | 'high' | 'medium';
      reason: string;
    },
    meta: DenyListMeta
  ) => {
    setDenyMetaByIndicator((prev) => ({ ...prev, [entry.indicator]: meta }));
    onAddToGlobalDenyList(entry);
  };

  const handleRunEvidenceSnapshot = (scheduleId: string) => {
    const now = Date.now();
    const cadenceDays: Record<ComplianceScheduleItem['cadence'], number> = {
      Daily: 1,
      Weekly: 7,
      Monthly: 30,
      Quarterly: 90,
    };
    setComplianceSchedules((prev) =>
      prev.map((item) => {
        if (item.id !== scheduleId) return item;
        const nextDue = new Date(now + cadenceDays[item.cadence] * 24 * 3600 * 1000).toISOString();
        onAppendAuditEntry({
          actionType: 'PLAYBOOK_EXECUTION',
          actorType: 'AI_AGENT',
          actorId: 'AEGIS-EVIDENCE-SCHEDULER',
          actorName: 'Automated Compliance Evidence Scheduler',
          targetAsset: `${item.controlRef} (${item.supervisor})`,
          summary: `Captured cryptographic evidence snapshot for ${item.title}.`,
          complianceRef: item.controlRef,
          outcome: 'VERIFIED',
        });
        return {
          ...item,
          lastRunUtc: new Date(now).toISOString(),
          nextDueUtc: nextDue,
          evidenceSealSha256: deterministicSha256Hex(`${item.id}:${now}`),
          status: 'ON_TRACK',
        };
      })
    );
  };

  const handleAttestSchedule = (scheduleId: string) => {
    const nowIso = new Date().toISOString();
    setComplianceSchedules((prev) =>
      prev.map((item) => {
        if (item.id !== scheduleId) return item;
        onAppendAuditEntry({
          actionType: 'PLAYBOOK_EXECUTION',
          actorType: 'SOC_ENGINEER',
          actorId: 'GRC-CONTROL-OWNER',
          actorName: item.owner,
          targetAsset: item.controlRef,
          summary: `Control owner ${item.owner} (${item.ownerRole}) attested supervisory evidence package ${item.id}.`,
          complianceRef: item.controlRef,
          outcome: 'VERIFIED',
        });
        return { ...item, attested: true, attestedAtUtc: nowIso };
      })
    );
  };

  const handleDispatchSimulatedAlert = (
    summary: string,
    rail: PaymentRailId,
    hitsPerHr: number,
    sigma: number
  ) => {
    const now = new Date();
    const ts = `${now.toTimeString().split(' ')[0]}.${String(now.getMilliseconds()).padStart(3, '0')}`;
    if (onDispatchTelemetryAlert) {
      onDispatchTelemetryAlert({
        id: `evt-cb-esc-${Date.now()}`,
        timestamp: ts,
        device: firewalls[0]?.name || 'fw-openbsd-01',
        platform: 'OpenBSD',
        severity: 'critical',
        srcIp: '185.220.101.44',
        srcPort: 443,
        dstIp: '10.42.0.1',
        dstPort: 443,
        proto: 'TCP',
        action: 'ALERT',
        message: summary,
        mitreTactic: 'Impact',
        mitreTechnique: 'T1498 - Network Denial of Service',
        anomalyDelta: sigma,
      });
    }
    onAppendAuditEntry({
      actionType: 'PLAYBOOK_EXECUTION',
      actorType: 'SOC_ENGINEER',
      actorId: 'CB-ESCALATION-ENGINE',
      actorName: 'Central Bank Escalation Matrix',
      targetAsset: PAYMENT_RAIL_LABELS[rail],
      summary: `${summary} (${hitsPerHr.toLocaleString()} hits/h).`,
      complianceRef: 'DORA Art. 19 · ECB Cyber Desk',
      outcome: 'ENFORCED',
    });
  };

  // Summary metrics
  const kpis = useMemo(() => {
    const activeCases = warRoomCases.filter((c) => c.status !== 'CLOSED').length;
    const overdueEvidence = complianceSchedules.filter((s) => s.status === 'OVERDUE').length;
    const totalSnapshots = Object.values(snapshotsByFirewall).reduce(
      (sum, list) => sum + list.length,
      0
    );
    const activeRules = escalationRules.filter((r) => r.enabled).length;
    return {
      activeCases,
      denyListCount: globalDenyList.length,
      totalSnapshots,
      overdueEvidence,
      activeRules,
    };
  }, [warRoomCases, complianceSchedules, snapshotsByFirewall, escalationRules, globalDenyList.length]);

  const subTabs: Array<{
    id: BankingOpsSubTab;
    label: string;
    metric: string;
    icon: React.ComponentType<{ className?: string }>;
  }> = [
    {
      id: 'policy_diff',
      label: 'Policy Diff & Rollback',
      metric: `${kpis.totalSnapshots} snaps`,
      icon: GitCompare,
    },
    {
      id: 'deny_list',
      label: 'Global Deny List',
      metric: `${kpis.denyListCount} IOCs`,
      icon: ShieldBan,
    },
    {
      id: 'war_room',
      label: 'War Room & Handoff',
      metric: `${kpis.activeCases} active`,
      icon: ShieldAlert,
    },
    {
      id: 'evidence_scheduler',
      label: 'Evidence Scheduler',
      metric: kpis.overdueEvidence > 0 ? `${kpis.overdueEvidence} overdue` : 'On track',
      icon: CalendarClock,
    },
    {
      id: 'alert_routing',
      label: 'Alert Escalation Matrix',
      metric: `${kpis.activeRules} rules`,
      icon: BellRing,
    },
    {
      id: 'third_party_ict',
      label: 'DORA RoI & ICT Risk',
      metric: `${ictProviders.length} CTPPs`,
      icon: Layers,
    },
    {
      id: 'sovereign_data_residency',
      label: 'Data Residency & Sanctions',
      metric: '6 corridors',
      icon: Globe,
    },
    {
      id: 'sector_stress_testing',
      label: 'Cross-Sector Stress Tests',
      metric: '5 drills',
      icon: Activity,
    },
  ];

  const handleRunIctExitDrill = (providerId: string) => {
    const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 16) + ' UTC';
    let targetName = providerId;
    setIctProviders((prev) =>
      prev.map((p) => {
        if (p.id !== providerId) return p;
        targetName = p.providerName;
        return {
          ...p,
          exitStrategyStatus: 'VERIFIED_72H',
          lastExitDrillUtc: nowUtc,
        };
      })
    );
    onAppendAuditEntry({
      actionType: 'PLAYBOOK_EXECUTION',
      actorType: 'SOC_ENGINEER',
      actorId: 'DORA-ROI-OPS',
      actorName: 'Resilience Engineering Lead',
      targetAsset: `${providerId} (${targetName})`,
      summary: `Executed 72-hour sovereign exit failover drill for ${targetName} (DORA Art. 28 RoI).`,
      complianceRef: 'EU DORA Art. 28–30 · Solvency II · PRA SS2/21',
      outcome: 'VERIFIED',
    });
  };

  const handleAddIctProvider = (provider: IctThirdPartyProvider) => {
    setIctProviders((prev) => [provider, ...prev]);
    onAppendAuditEntry({
      actionType: 'PLAYBOOK_EXECUTION',
      actorType: 'SOC_ENGINEER',
      actorId: 'DORA-ROI-OPS',
      actorName: 'Third-Party Risk Officer',
      targetAsset: `${provider.id} (${provider.providerName})`,
      summary: `Registered ICT provider ${provider.providerName} (${provider.dependentCriticalSharePct}% CIF share) into DORA Register of Information.`,
      complianceRef: 'EU DORA Art. 28(3) RoI',
      outcome: 'VERIFIED',
    });
  };

  const handleEnforceGeoEgressBlock = (payload: {
    cidr: string;
    jurisdictionLabel: string;
    reason: string;
  }) => {
    onAddToGlobalDenyList({
      indicator: payload.cidr,
      type: 'IPv4',
      severity: 'critical',
      reason: `Data Residency / Sanctions Guard (${payload.jurisdictionLabel}): ${payload.reason}`,
    });
    onAppendAuditEntry({
      actionType: 'QUARANTINE_ACTION',
      actorType: 'SOC_ENGINEER',
      actorId: 'GEO-RESIDENCY-GUARD',
      actorName: 'Sovereign Residency Controller',
      targetAsset: `${payload.cidr} (${payload.jurisdictionLabel})`,
      summary: `Enforced cross-border egress block for ${payload.cidr}: ${payload.reason}`,
      complianceRef: 'GDPR Ch. V · RBI Localization · OFAC/EU Sanctions',
      outcome: 'ENFORCED',
    });
  };

  const handleRecordStressDrillAudit = (payload: {
    scenarioId: string;
    title: string;
    achievedRtoHours: number;
    meetsStatutoryMtd: boolean;
    frameworkRef: string;
  }) => {
    onAppendAuditEntry({
      actionType: 'PLAYBOOK_EXECUTION',
      actorType: 'SOC_ENGINEER',
      actorId: 'STRESS-TEST-SIM',
      actorName: 'Operational Resilience Director',
      targetAsset: `${payload.scenarioId} (${payload.title})`,
      summary: `Completed cross-sector cyber resilience stress test (${payload.achievedRtoHours}h RTO · ${payload.meetsStatutoryMtd ? 'MTD PASS' : 'MTD BREACH'}).`,
      complianceRef: payload.frameworkRef,
      outcome: payload.meetsStatutoryMtd ? 'VERIFIED' : 'ENFORCED',
    });
  };

  return (
    <div className="space-y-6" data-testid="central-bank-ops-command-view">
      {/* Institutional Workspace Header */}
      <div className="rounded-xl bg-slate-900/80 border border-slate-800 p-6 space-y-5">
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
          <div className="space-y-1.5 max-w-3xl">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <Landmark className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>Central Banks, Banks, Insurance, Asset Mgrs &amp; Global MNCs</span>
              <span aria-hidden="true">·</span>
              <span>TARGET2 · SWIFT CSP · Solvency II · DORA RoI · RBI · SEC Reg SCI · GDPR/PIPL</span>
            </div>
            <h1 className="text-2xl font-bold tracking-tight text-slate-100">
              Central Bank, Banking, Insurance &amp; MNC Resilience Operations
            </h1>
            <p className="text-sm text-slate-400 leading-relaxed">
              Unified four-eyes firewall change control, global deny-list synchronization, statutory incident war room, DORA Art. 28 third-party ICT concentration register, cross-border data residency &amp; sanctions guard, and cross-sector resilience stress testing.
            </p>
          </div>

          {/* 6-Sector Institutional Scope Segmented Switcher */}
          <div
            role="group"
            aria-label="Filter by financial and enterprise institution tier"
            className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-950 border border-slate-800 self-start shrink-0"
          >
            {(
              [
                { id: 'ALL', label: 'All Entities', icon: Building2 },
                { id: 'CENTRAL_BANK', label: 'Central Banks & FMIs', icon: Landmark },
                { id: 'TIER1_BANK', label: 'Tier-1 Banks', icon: Building2 },
                { id: 'INSURANCE', label: 'Insurance & Reins.', icon: Building2 },
                { id: 'MNC_TREASURY', label: 'Global MNCs', icon: Globe },
                { id: 'NON_BANK_FI', label: 'Asset Mgrs / CCPs', icon: Activity },
              ] as const
            ).map((opt) => {
              const active = institutionScope === opt.id;
              return (
                <button
                  key={opt.id}
                  type="button"
                  onClick={() => setInstitutionScope(opt.id)}
                  className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                    active
                      ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                      : 'text-slate-400 hover:text-slate-200 border border-transparent'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>
        </div>

        {/* Clean Unboxed KPI Summary Strip */}
        <div className="grid grid-cols-2 sm:grid-cols-5 gap-4 pt-4 border-t border-slate-800/80">
          <div>
            <div className="text-xs text-slate-400">Policy Snapshots</div>
            <div className="text-xl font-bold font-mono tabular-nums text-slate-100 mt-0.5">
              {kpis.totalSnapshots}
            </div>
            <div className="text-[11px] text-slate-500">Four-eyes signed revisions</div>
          </div>
          <div>
            <div className="text-xs text-slate-400">Global Deny List</div>
            <div className="text-xl font-bold font-mono tabular-nums text-rose-400 mt-0.5">
              {kpis.denyListCount}
            </div>
            <div className="text-[11px] text-slate-500">Synced to {firewalls.length} nodes</div>
          </div>
          <div>
            <div className="text-xs text-slate-400">Active War Room Cases</div>
            <div className="text-xl font-bold font-mono tabular-nums text-amber-300 mt-0.5">
              {kpis.activeCases}
            </div>
            <div className="text-[11px] text-slate-500">ECB · DORA · RBI clocks live</div>
          </div>
          <div>
            <div className="text-xs text-slate-400">Overdue Evidence</div>
            <div
              className={`text-xl font-bold font-mono tabular-nums mt-0.5 ${
                kpis.overdueEvidence > 0 ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {kpis.overdueEvidence}
            </div>
            <div className="text-[11px] text-slate-500">
              {kpis.overdueEvidence > 0 ? 'Requires snapshot run' : 'All schedules current'}
            </div>
          </div>
          <div>
            <div className="text-xs text-slate-400">Escalation Rules</div>
            <div className="text-xl font-bold font-mono tabular-nums text-cyan-300 mt-0.5">
              {kpis.activeRules}/{escalationRules.length}
            </div>
            <div className="text-[11px] text-slate-500">
              Quiet hours {quietHours.enabled ? `${String(quietHours.startHourUtc).padStart(2, '0')}–${String(quietHours.endHourUtc).padStart(2, '0')} UTC` : 'off'}
            </div>
          </div>
        </div>

        {/* 5-Feature Segmented Navigation */}
        <div
          role="tablist"
          aria-label="Banking operations modules"
          className="flex flex-wrap items-center gap-1.5 pt-2"
        >
          {subTabs.map((tab) => {
            const Icon = tab.icon;
            const active = activeSubTab === tab.id;
            return (
              <button
                key={tab.id}
                type="button"
                role="tab"
                aria-selected={active}
                data-testid={`banking-ops-tab-${tab.id}`}
                onClick={() => setActiveSubTab(tab.id)}
                className={`inline-flex items-center gap-2 px-3.5 py-2 rounded-lg text-xs font-medium transition-colors whitespace-nowrap shrink-0 cursor-pointer ${
                  active
                    ? 'bg-cyan-500 text-slate-950 font-semibold'
                    : 'bg-slate-950/70 text-slate-300 border border-slate-800 hover:border-slate-700 hover:text-white'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" />
                <span>{tab.label}</span>
                <span
                  className={`font-mono text-[11px] tabular-nums ${
                    active ? 'text-slate-900/80' : 'text-slate-500'
                  }`}
                >
                  {tab.metric}
                </span>
              </button>
            );
          })}
        </div>
      </div>

      {/* Active Module Viewport */}
      <div className="rounded-xl bg-slate-900/50 border border-slate-800 p-6">
        {activeSubTab === 'policy_diff' && (
          <PolicyDiffRollbackPanel
            firewalls={firewalls}
            institutionScope={institutionScope}
            snapshotsByFirewall={snapshotsByFirewall}
            onCaptureSnapshot={handleCaptureSnapshot}
            onRollbackSnapshot={handleRollbackSnapshot}
          />
        )}

        {activeSubTab === 'deny_list' && (
          <GlobalDenyListManagerPanel
            globalDenyList={globalDenyList}
            metaByIndicator={denyMetaByIndicator}
            institutionScope={institutionScope}
            firewallCount={firewalls.length}
            onAddIndicator={handleAddDenyIndicator}
            onRemoveIndicator={onRemoveFromGlobalDenyList}
            onSyncAllFirewalls={onSyncAllPerimeterFirewalls}
            onUpdateIndicatorMeta={(indicator, meta) =>
              setDenyMetaByIndicator((prev) => ({ ...prev, [indicator]: meta }))
            }
          />
        )}

        {activeSubTab === 'war_room' && (
          <IncidentWarRoomPanel
            cases={warRoomCases}
            institutionScope={institutionScope}
            telemetryEvents={telemetryEvents}
            globalDenyList={globalDenyList}
            onCreateCase={(newCase) => {
              setWarRoomCases((prev) => [newCase, ...prev]);
              onAppendAuditEntry({
                actionType: 'QUARANTINE_ACTION',
                actorType: 'SOC_ENGINEER',
                actorId: 'CB-WAR-ROOM',
                actorName: newCase.leadAnalyst,
                targetAsset: `${newCase.id} (${PAYMENT_RAIL_LABELS[newCase.impactedRail]})`,
                summary: `Opened Financial War Room case: ${newCase.title}`,
                complianceRef: 'ECB 2h · DORA Art. 19 · RBI 6h',
                outcome: 'ENFORCED',
              });
            }}
            onUpdateCase={(updated) =>
              setWarRoomCases((prev) =>
                prev.map((c) => (c.id === updated.id ? updated : c))
              )
            }
            onQuarantineIp={(ip, reason) =>
              onAddToGlobalDenyList({
                indicator: ip,
                type: 'IPv4',
                severity: 'critical',
                reason,
              })
            }
            onRecordHandoffExport={(shiftLabel, activeCaseCount) =>
              onAppendAuditEntry({
                actionType: 'PLAYBOOK_EXECUTION',
                actorType: 'SOC_ENGINEER',
                actorId: 'CB-SHIFT-LEAD',
                actorName: 'SOC Shift Commander',
                targetAsset: shiftLabel,
                summary: `Exported signed Financial SOC Shift Handoff Brief covering ${activeCaseCount} active case(s).`,
                complianceRef: 'DORA Art. 17 · ISO 27001 A.16.1',
                outcome: 'VERIFIED',
              })
            }
          />
        )}

        {activeSubTab === 'evidence_scheduler' && (
          <ComplianceEvidenceSchedulerPanel
            schedules={complianceSchedules}
            institutionScope={institutionScope}
            onRunSnapshotNow={handleRunEvidenceSnapshot}
            onAttestSchedule={handleAttestSchedule}
            onAddSchedule={(item) => setComplianceSchedules((prev) => [item, ...prev])}
          />
        )}

        {activeSubTab === 'alert_routing' && (
          <AlertRoutingEscalationPanel
            rules={escalationRules}
            quietHours={quietHours}
            institutionScope={institutionScope}
            onUpdateRule={(updated) =>
              setEscalationRules((prev) =>
                prev.map((r) => (r.id === updated.id ? updated : r))
              )
            }
            onAddRule={(rule) => setEscalationRules((prev) => [rule, ...prev])}
            onDeleteRule={(ruleId) =>
              setEscalationRules((prev) => prev.filter((r) => r.id !== ruleId))
            }
            onUpdateQuietHours={setQuietHours}
            onDispatchSimulatedAlert={handleDispatchSimulatedAlert}
          />
        )}

        {activeSubTab === 'third_party_ict' && (
          <ThirdPartyIctConcentrationPanel
            providers={ictProviders}
            institutionScope={institutionScope}
            onRunExitDrill={handleRunIctExitDrill}
            onAddProvider={handleAddIctProvider}
          />
        )}

        {activeSubTab === 'sovereign_data_residency' && (
          <CrossBorderResidencySanctionsPanel
            institutionScope={institutionScope}
            onEnforceGeoEgressBlock={handleEnforceGeoEgressBlock}
          />
        )}

        {activeSubTab === 'sector_stress_testing' && (
          <CrossSectorStressTestPanel
            institutionScope={institutionScope}
            onRecordStressDrillAudit={handleRecordStressDrillAudit}
          />
        )}
      </div>
    </div>
  );
};
