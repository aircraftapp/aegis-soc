import React, { useState, useMemo, useEffect } from 'react';
import {
  Activity,
  AlertTriangle,
  ArrowRight,
  Check,
  Cloud,
  Download,
  FileJson,
  Filter,
  KeyRound,
  Pause,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  SlidersHorizontal,
  UserCheck,
  Users,
  Zap,
  Lock,
} from 'lucide-react';
import { useAccessControl } from '../context/AccessControlContext';
import {
  GovernanceAuditEventType,
  GovernanceAuditSeverity,
  RbacGovernanceAuditRecord,
} from '../lib/accessControl';

type AuditSubView = 'governance_trail' | 'pdp_decisions';
type CategoryFilter = 'ALL' | GovernanceAuditEventType;
type SeverityFilter = 'ALL' | GovernanceAuditSeverity;

function getEventTypeMeta(eventType: GovernanceAuditEventType): {
  label: string;
  shortLabel: string;
  badgeClass: string;
  pulseClass: string;
  icon: React.ComponentType<{ className?: string }>;
} {
  switch (eventType) {
    case 'PRIVILEGE_ESCALATION':
      return {
        label: 'Privilege Escalation',
        shortLabel: 'ESCALATION',
        badgeClass: 'bg-rose-500/15 border-rose-500/45 text-rose-200',
        pulseClass: 'rbac-status-pulse rbac-status-pulse-rose',
        icon: ShieldAlert,
      };
    case 'PERMISSION_OVERRIDE':
      return {
        label: 'Permission Override',
        shortLabel: 'OVERRIDE',
        badgeClass: 'bg-amber-500/15 border-amber-500/45 text-amber-200',
        pulseClass: 'rbac-status-pulse rbac-status-pulse-amber',
        icon: KeyRound,
      };
    case 'ROLE_ASSIGNMENT':
      return {
        label: 'Role Assignment',
        shortLabel: 'ROLE ASSIGN',
        badgeClass: 'bg-emerald-500/15 border-emerald-500/40 text-emerald-200',
        pulseClass: 'rbac-status-pulse rbac-status-pulse-emerald',
        icon: Users,
      };
    case 'ABAC_CONDITION_CHANGE':
      return {
        label: 'ABAC Condition Change',
        shortLabel: 'ABAC COND',
        badgeClass: 'bg-cyan-500/15 border-cyan-500/40 text-cyan-200',
        pulseClass: 'rbac-status-pulse rbac-status-pulse-cyan',
        icon: SlidersHorizontal,
      };
    case 'PERSONA_ASSUMED':
      return {
        label: 'Session Persona Assumed',
        shortLabel: 'PERSONA',
        badgeClass: 'bg-sky-500/15 border-sky-500/40 text-sky-200',
        pulseClass: 'rbac-status-pulse rbac-status-pulse-cyan',
        icon: UserCheck,
      };
  }
}

function getSeverityStyle(severity: GovernanceAuditSeverity): string {
  switch (severity) {
    case 'CRITICAL':
      return 'bg-rose-500/20 border-rose-500/50 text-rose-200';
    case 'ELEVATED':
      return 'bg-amber-500/15 border-amber-500/45 text-amber-200';
    default:
      return 'bg-slate-800/90 border-slate-700 text-slate-300';
  }
}

interface RbacAuditTrailViewerProps {
  initialCategoryFilter?: CategoryFilter;
  onCategoryFilterChange?: (next: CategoryFilter) => void;
}

export const RbacAuditTrailViewer: React.FC<RbacAuditTrailViewerProps> = ({
  initialCategoryFilter = 'ALL',
  onCategoryFilterChange,
}) => {
  const {
    governanceAuditEvents,
    decisionLogs,
    isFirestoreSynced,
    recordGovernanceEvent,
    clearUnreadGovernanceCount,
  } = useAccessControl();

  const [subView, setSubView] = useState<AuditSubView>('governance_trail');
  const [categoryFilter, setCategoryFilter] = useState<CategoryFilter>(initialCategoryFilter);
  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('ALL');
  const [searchQuery, setSearchQuery] = useState('');
  const [streamPaused, setStreamPaused] = useState(false);
  const [pausedSnapshot, setPausedSnapshot] = useState<RbacGovernanceAuditRecord[]>([]);
  const [selectedEventId, setSelectedEventId] = useState<string | null>(null);
  const [pdpDecisionFilter, setPdpDecisionFilter] = useState<'ALL' | 'ALLOW' | 'DENY'>('ALL');
  const [recentArrivalIds, setRecentArrivalIds] = useState<Set<string>>(new Set());
  const [csvExportedCount, setCsvExportedCount] = useState<number | null>(null);
  const [filterCycleTick, setFilterCycleTick] = useState(0);
  const [filterPulseActive, setFilterPulseActive] = useState(false);

  useEffect(() => {
    setCategoryFilter(initialCategoryFilter);
    if (initialCategoryFilter !== 'ALL') {
      setSubView('governance_trail');
    }
  }, [initialCategoryFilter]);

  // Trigger chronological state-transition highlights & pulsing filter indicator on filter change
  useEffect(() => {
    setFilterCycleTick((prev) => prev + 1);
    setFilterPulseActive(true);
    const timer = window.setTimeout(() => setFilterPulseActive(false), 1350);
    return () => window.clearTimeout(timer);
  }, [categoryFilter, severityFilter, searchQuery, subView, pdpDecisionFilter]);

  const escalationsOnly = categoryFilter === 'PRIVILEGE_ESCALATION';

  const activeFilterCount =
    (categoryFilter !== 'ALL' ? 1 : 0) +
    (severityFilter !== 'ALL' ? 1 : 0) +
    (searchQuery.trim().length > 0 ? 1 : 0) +
    (subView === 'pdp_decisions' && pdpDecisionFilter !== 'ALL' ? 1 : 0);

  const applyCategoryFilter = (next: CategoryFilter) => {
    setCategoryFilter(next);
    onCategoryFilterChange?.(next);
  };

  const handleToggleEscalationsOnly = () => {
    setSubView('governance_trail');
    const next: CategoryFilter =
      categoryFilter === 'PRIVILEGE_ESCALATION' ? 'ALL' : 'PRIVILEGE_ESCALATION';
    applyCategoryFilter(next);
  };

  const handleResetFilters = () => {
    applyCategoryFilter('ALL');
    setSeverityFilter('ALL');
    setSearchQuery('');
    setPdpDecisionFilter('ALL');
  };

  useEffect(() => {
    if (csvExportedCount === null) return;
    const timer = window.setTimeout(() => setCsvExportedCount(null), 2600);
    return () => window.clearTimeout(timer);
  }, [csvExportedCount]);

  // Clear unread indicator whenever user inspects the viewer
  useEffect(() => {
    clearUnreadGovernanceCount();
  }, [clearUnreadGovernanceCount, governanceAuditEvents.length]);

  // Track newly arrived events for subtle arrival animation
  useEffect(() => {
    const newest = governanceAuditEvents[0];
    if (!newest) return;
    const ageMs = Date.now() - new Date(newest.occurredAtUtc).getTime();
    if (ageMs < 6000) {
      setRecentArrivalIds((prev) => new Set(prev).add(newest.eventId));
      const timer = window.setTimeout(() => {
        setRecentArrivalIds((prev) => {
          const next = new Set(prev);
          next.delete(newest.eventId);
          return next;
        });
      }, 3200);
      return () => window.clearTimeout(timer);
    }
  }, [governanceAuditEvents]);

  const activeGovernanceStream = streamPaused ? pausedSnapshot : governanceAuditEvents;

  const bufferedCount = useMemo(() => {
    if (!streamPaused) return 0;
    const snapshotIds = new Set(pausedSnapshot.map((e) => e.eventId));
    return governanceAuditEvents.filter((e) => !snapshotIds.has(e.eventId)).length;
  }, [streamPaused, pausedSnapshot, governanceAuditEvents]);

  const handleToggleStream = () => {
    if (!streamPaused) {
      setPausedSnapshot(governanceAuditEvents);
      setStreamPaused(true);
    } else {
      setStreamPaused(false);
      setPausedSnapshot([]);
    }
  };

  // Summary KPIs
  const kpiCounts = useMemo(() => {
    const roleCount = activeGovernanceStream.filter(
      (e) => e.eventType === 'ROLE_ASSIGNMENT' || e.eventType === 'PERSONA_ASSUMED'
    ).length;
    const escalationEvents = activeGovernanceStream.filter(
      (e) => e.eventType === 'PRIVILEGE_ESCALATION'
    );
    const blockedEscalations = escalationEvents.filter((e) => e.escalationBlocked).length;
    const overrideCount = activeGovernanceStream.filter(
      (e) => e.eventType === 'PERMISSION_OVERRIDE' || e.overrideFlag
    ).length;
    const abacCondCount = activeGovernanceStream.filter(
      (e) => e.eventType === 'ABAC_CONDITION_CHANGE'
    ).length;
    return {
      total: activeGovernanceStream.length,
      roleCount,
      escalationCount: escalationEvents.length,
      blockedEscalations,
      overrideCount,
      abacCondCount,
    };
  }, [activeGovernanceStream]);

  // Filtered Governance Stream
  const filteredGovernanceEvents = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return activeGovernanceStream.filter((ev) => {
      if (categoryFilter !== 'ALL' && ev.eventType !== categoryFilter) return false;
      if (severityFilter !== 'ALL' && ev.severity !== severityFilter) return false;
      if (!q) return true;
      return (
        ev.eventId.toLowerCase().includes(q) ||
        ev.actorEmail.toLowerCase().includes(q) ||
        ev.actorRole.toLowerCase().includes(q) ||
        ev.targetPrincipal.toLowerCase().includes(q) ||
        ev.previousState.toLowerCase().includes(q) ||
        ev.newState.toLowerCase().includes(q) ||
        ev.summary.toLowerCase().includes(q) ||
        ev.policyRef.toLowerCase().includes(q)
      );
    });
  }, [activeGovernanceStream, categoryFilter, severityFilter, searchQuery]);

  // Ensure a valid selected event in inspector
  const selectedEvent = useMemo(() => {
    if (selectedEventId) {
      const found = filteredGovernanceEvents.find((e) => e.eventId === selectedEventId);
      if (found) return found;
    }
    return filteredGovernanceEvents[0] ?? null;
  }, [filteredGovernanceEvents, selectedEventId]);

  // Filtered PDP Decisions
  const filteredPdpDecisions = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return decisionLogs.filter((log) => {
      if (pdpDecisionFilter !== 'ALL' && log.decision !== pdpDecisionFilter) return false;
      if (!q) return true;
      return (
        log.decisionId.toLowerCase().includes(q) ||
        log.subjectEmail.toLowerCase().includes(q) ||
        log.subjectRole.toLowerCase().includes(q) ||
        log.action.toLowerCase().includes(q) ||
        log.matchedPolicyId.toLowerCase().includes(q) ||
        log.securityZone.toLowerCase().includes(q) ||
        log.reason.toLowerCase().includes(q)
      );
    });
  }, [decisionLogs, pdpDecisionFilter, searchQuery]);

  // Real-time interactive verification triggers
  const triggerTestRoleAssignment = () => {
    const ev = recordGovernanceEvent({
      eventType: 'ROLE_ASSIGNMENT',
      severity: 'INFO',
      targetPrincipal: 'elena.rostova@aegiscore.eu (ASG-SHIFT)',
      previousState: 'Unassigned · Standby Shift Pool',
      newState: 'ACTIVE · NETOPS_ENGINEER · CONFIDENTIAL · [IT_CAMPUS, DMZ] · TPM 95',
      summary:
        'Live shift role binding provisioned for Elena Rostova across IT Campus & DMZ perimeter firewalls with hardware TPM attestation.',
      policyRef: 'ISO/IEC 27001 A.5.15 · RBAC Provisioning',
    });
    if (!streamPaused) setSelectedEventId(ev.eventId);
  };

  const triggerTestPrivilegeEscalation = () => {
    const ev = recordGovernanceEvent({
      eventType: 'PRIVILEGE_ESCALATION',
      severity: 'CRITICAL',
      targetPrincipal: 't1.observer@aegiscore.eu (ASG-006)',
      previousState: 'READ_ONLY_ANALYST (Tier 6) · PUBLIC · [IT_CAMPUS]',
      newState: 'BLOCKED → Requested SUPER_ADMIN (Tier 1) · TOP_SECRET_NATO',
      summary:
        'Real-time anti-escalation engine intercepted unauthorized Tier-6 → Tier-1 privilege escalation request; identity locked to read-only baseline.',
      policyRef: 'Firestore Rule #17 · NIST SP 800-53 AC-6(5)',
      escalationBlocked: true,
    });
    if (!streamPaused) setSelectedEventId(ev.eventId);
  };

  const triggerTestPermissionOverride = () => {
    const ev = recordGovernanceEvent({
      eventType: 'PERMISSION_OVERRIDE',
      severity: 'CRITICAL',
      targetPrincipal: 'ABAC-007 · OT/ICS Maintenance Freeze Guardrail',
      previousState: 'DENY Guardrail ENABLED (OT_SUBNETS mutation blocked)',
      newState: 'BREAK-GLASS OVERRIDE · Temporary ALLOW exception (15m TTL · 4-Eyes)',
      summary:
        'Emergency break-glass permission override issued for Purdue L2 SCADA firewall isolation; flagged for mandatory DORA post-incident attestation.',
      policyRef: 'ABAC-007 · PAM Break-Glass · DORA Art. 11',
      overrideFlag: true,
    });
    if (!streamPaused) setSelectedEventId(ev.eventId);
  };

  const activeExportRowCount =
    subView === 'governance_trail' ? filteredGovernanceEvents.length : filteredPdpDecisions.length;

  // Export CSV / JSON
  const handleExportCsv = () => {
    if (activeExportRowCount === 0) return;

    // RFC-4180 quoting with spreadsheet formula-injection neutralization
    const escapeCell = (val: string) => {
      const str = String(val ?? '');
      const safe = /^[=+\-@\t\r]/.test(str) ? `'${str}` : str;
      return `"${safe.replace(/"/g, '""')}"`;
    };

    const stamp = new Date().toISOString().replace(/[:]/g, '').replace('T', '-').slice(0, 17);
    let csvBody = '';
    let filename = '';

    if (subView === 'governance_trail') {
      const header = [
        'EventID',
        'TimestampUTC',
        'EventType',
        'Severity',
        'ActorEmail',
        'ActorRole',
        'TargetPrincipal',
        'PreviousState',
        'NewState',
        'OverrideFlag',
        'EscalationBlocked',
        'PolicyRef',
        'Summary',
      ];
      const rows = filteredGovernanceEvents.map((e) =>
        [
          e.eventId,
          e.occurredAtUtc,
          e.eventType,
          e.severity,
          e.actorEmail,
          e.actorRole,
          e.targetPrincipal,
          e.previousState,
          e.newState,
          String(e.overrideFlag),
          String(e.escalationBlocked),
          e.policyRef,
          e.summary,
        ]
          .map(escapeCell)
          .join(',')
      );
      csvBody = [header.join(','), ...rows].join('\r\n');
      filename = `aegiscore-rbac-governance-audit-${stamp}Z.csv`;
    } else {
      const header = [
        'DecisionID',
        'TimestampUTC',
        'Decision',
        'SubjectEmail',
        'SubjectRole',
        'Action',
        'ResourceType',
        'SecurityZone',
        'TenantID',
        'MatchedPolicy',
        'Reason',
      ];
      const rows = filteredPdpDecisions.map((d) =>
        [
          d.decisionId,
          d.evaluatedAtUtc,
          d.decision,
          d.subjectEmail,
          d.subjectRole,
          d.action,
          d.resourceType,
          d.securityZone,
          d.tenantId,
          d.matchedPolicyId,
          d.reason,
        ]
          .map(escapeCell)
          .join(',')
      );
      csvBody = [header.join(','), ...rows].join('\r\n');
      filename = `aegiscore-pdp-decisions-${stamp}Z.csv`;
    }

    // Prepend UTF-8 BOM for clean spreadsheet encoding
    const blob = new Blob([`\uFEFF${csvBody}`], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = filename;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);
    setCsvExportedCount(activeExportRowCount);
  };

  const handleExportJson = () => {
    const payload =
      subView === 'governance_trail'
        ? {
            exportedAtUtc: new Date().toISOString(),
            stream: 'rbac_abac_governance_audit_trail',
            wormImmutable: true,
            count: filteredGovernanceEvents.length,
            events: filteredGovernanceEvents,
          }
        : {
            exportedAtUtc: new Date().toISOString(),
            stream: 'pdp_access_decision_logs',
            wormImmutable: true,
            count: filteredPdpDecisions.length,
            decisions: filteredPdpDecisions,
          };

    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-${subView}-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-4">
      {/* Top Stream Header & Controls */}
      <div className="bg-slate-900/85 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2.5">
              <span
                className={
                  streamPaused
                    ? 'rbac-status-pulse rbac-status-pulse-amber'
                    : 'rbac-status-pulse rbac-status-pulse-emerald'
                }
              />
              <span className="text-[11px] font-mono font-semibold uppercase tracking-wider text-cyan-300">
                {streamPaused ? 'Stream Paused · Snapshot Mode' : 'Real-Time WORM Audit Stream'}
              </span>
              {isFirestoreSynced && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/10 border border-emerald-500/30 text-[10px] font-mono text-emerald-300">
                  <Cloud className="w-3 h-3" />
                  Firestore Append-Only
                </span>
              )}
              {bufferedCount > 0 && (
                <span className="px-2 py-0.5 rounded bg-amber-500/15 border border-amber-500/40 text-[10px] font-mono font-bold text-amber-200 tabular-nums">
                  +{bufferedCount} buffered
                </span>
              )}
            </div>
            <h3 className="text-base font-bold text-slate-100">
              Interactive RBAC &amp; ABAC Governance Audit Trail Viewer
            </h3>
            <p className="text-xs text-slate-400">
              Tracks operator role assignments, privilege escalations, permission overrides, and
              live ABAC condition shifts with immutable state-transition diffs.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={handleToggleStream}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer ${
                streamPaused
                  ? 'bg-amber-500/15 border-amber-500/45 text-amber-200 hover:bg-amber-500/25'
                  : 'bg-emerald-500/10 border-emerald-500/35 text-emerald-300 hover:bg-emerald-500/20'
              }`}
            >
              {streamPaused ? (
                <>
                  <Play className="w-3.5 h-3.5" />
                  <span>Resume Live{bufferedCount > 0 ? ` (+${bufferedCount})` : ''}</span>
                </>
              ) : (
                <>
                  <Pause className="w-3.5 h-3.5" />
                  <span>Pause Stream</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleExportCsv}
              disabled={activeExportRowCount === 0}
              aria-label={`Export ${activeExportRowCount} audit trail rows to CSV`}
              title={
                activeExportRowCount === 0
                  ? 'No matching audit rows to export'
                  : `Download ${activeExportRowCount} filtered ${
                      subView === 'governance_trail' ? 'governance audit' : 'PDP decision'
                    } rows as CSV`
              }
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed ${
                csvExportedCount !== null
                  ? 'bg-emerald-500/15 border-emerald-500/45 text-emerald-200'
                  : 'bg-cyan-500/15 hover:bg-cyan-500/25 border-cyan-500/45 text-cyan-200'
              }`}
            >
              {csvExportedCount !== null ? (
                <>
                  <Check className="w-3.5 h-3.5 text-emerald-400" />
                  <span className="tabular-nums">Exported {csvExportedCount} CSV</span>
                </>
              ) : (
                <>
                  <Download className="w-3.5 h-3.5 text-cyan-300" />
                  <span className="tabular-nums">Export CSV ({activeExportRowCount})</span>
                </>
              )}
            </button>

            <button
              type="button"
              onClick={handleExportJson}
              disabled={activeExportRowCount === 0}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs font-mono text-slate-200 transition-colors cursor-pointer disabled:opacity-45 disabled:cursor-not-allowed"
            >
              <FileJson className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export JSON</span>
            </button>
          </div>
        </div>

        {/* Telemetry Metric Tiles */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3">
          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-slate-400">
              <span>Role Assignments</span>
              <span className="rbac-status-pulse rbac-status-pulse-emerald" />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-emerald-300 tabular-nums">
                {kpiCounts.roleCount}
              </span>
              <span className="text-[11px] font-mono text-slate-400">bindings &amp; shifts</span>
            </div>
          </div>

          <button
            type="button"
            onClick={handleToggleEscalationsOnly}
            className={`text-left rounded-xl p-3 border transition-all cursor-pointer ${
              escalationsOnly
                ? 'bg-rose-500/15 border-rose-500/60 escalation-toggle-active'
                : 'bg-slate-950/75 border-slate-800/90 hover:border-rose-500/45'
            }`}
            title="Click to isolate privilege escalation events"
          >
            <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-slate-400">
              <span className={escalationsOnly ? 'text-rose-200 font-bold' : ''}>
                Privilege Escalations
              </span>
              <span className="rbac-status-pulse rbac-status-pulse-rose" />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-rose-300 tabular-nums">
                {kpiCounts.escalationCount}
              </span>
              <span className="text-[11px] font-mono text-rose-300/80 tabular-nums">
                ({kpiCounts.blockedEscalations} blocked)
              </span>
            </div>
          </button>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-slate-400">
              <span>Permission Overrides</span>
              <span className="rbac-status-pulse rbac-status-pulse-amber" />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-amber-300 tabular-nums">
                {kpiCounts.overrideCount}
              </span>
              <span className="text-[11px] font-mono text-slate-400">break-glass / bypass</span>
            </div>
          </div>

          <div className="bg-slate-950/75 border border-slate-800/90 rounded-xl p-3">
            <div className="flex items-center justify-between text-[10px] font-mono uppercase tracking-wider text-slate-400">
              <span>ABAC Condition Shifts</span>
              <span className="rbac-status-pulse rbac-status-pulse-cyan" />
            </div>
            <div className="mt-1.5 flex items-baseline gap-2">
              <span className="text-xl font-bold font-mono text-cyan-300 tabular-nums">
                {kpiCounts.abacCondCount}
              </span>
              <span className="text-[11px] font-mono text-slate-400">live context updates</span>
            </div>
          </div>
        </div>

        {/* Sub-view Switcher & Live Verification Triggers */}
        <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pt-2 border-t border-slate-800/80">
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={() => setSubView('governance_trail')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors cursor-pointer ${
                subView === 'governance_trail'
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <Activity className="w-3.5 h-3.5" />
              <span>Governance Events</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-900 text-[10px] font-mono tabular-nums">
                {activeGovernanceStream.length}
              </span>
            </button>
            <button
              type="button"
              onClick={() => setSubView('pdp_decisions')}
              className={`inline-flex items-center gap-2 px-3 py-1.5 rounded-lg border text-xs font-semibold transition-colors cursor-pointer ${
                subView === 'pdp_decisions'
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <ShieldCheck className="w-3.5 h-3.5" />
              <span>PDP Access Decisions</span>
              <span className="px-1.5 py-0.5 rounded bg-slate-900 text-[10px] font-mono tabular-nums">
                {decisionLogs.length}
              </span>
            </button>
          </div>

          {/* Interactive Real-Time Event Triggers */}
          {subView === 'governance_trail' && (
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-[10px] font-mono uppercase tracking-wider text-slate-500 mr-1 flex items-center gap-1">
                <Zap className="w-3 h-3 text-cyan-400" />
                Live Emit:
              </span>
              <button
                type="button"
                onClick={triggerTestRoleAssignment}
                className="px-2.5 py-1 rounded-md bg-emerald-500/10 hover:bg-emerald-500/20 border border-emerald-500/35 text-[11px] font-mono text-emerald-300 transition-colors cursor-pointer"
              >
                + Role Assignment
              </button>
              <button
                type="button"
                onClick={triggerTestPrivilegeEscalation}
                className="px-2.5 py-1 rounded-md bg-rose-500/10 hover:bg-rose-500/20 border border-rose-500/40 text-[11px] font-mono text-rose-300 transition-colors cursor-pointer"
              >
                + Privilege Escalation
              </button>
              <button
                type="button"
                onClick={triggerTestPermissionOverride}
                className="px-2.5 py-1 rounded-md bg-amber-500/10 hover:bg-amber-500/20 border border-amber-500/40 text-[11px] font-mono text-amber-200 transition-colors cursor-pointer"
              >
                + Permission Override
              </button>
            </div>
          )}
        </div>
      </div>

      {/* ===================================================================== */}
      {/* SUB-VIEW 1: REAL-TIME GOVERNANCE AUDIT TRAIL (MASTER-DETAIL)          */}
      {/* ===================================================================== */}
      {subView === 'governance_trail' && (
        <div className="space-y-4">
          {/* Filters, Quick-Filter Escalation Toggle & Search Bar */}
          <div className="bg-slate-900/80 border border-slate-800 rounded-2xl p-3.5 space-y-3">
            <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
              {/* Dedicated Privilege Escalation Quick-Filter Toggle Switch */}
              <div className="flex flex-wrap items-center gap-2.5">
                <button
                  type="button"
                  role="switch"
                  aria-checked={escalationsOnly}
                  aria-label="Isolate privilege escalation audit events"
                  onClick={handleToggleEscalationsOnly}
                  className={`inline-flex items-center gap-2.5 px-3 py-1.5 rounded-xl border text-xs font-mono font-semibold transition-all cursor-pointer ${
                    escalationsOnly
                      ? 'bg-rose-500/18 border-rose-500/65 text-rose-100 escalation-toggle-active'
                      : 'bg-slate-950 border-slate-700/90 text-slate-300 hover:border-rose-500/45 hover:text-rose-200'
                  }`}
                >
                  <span
                    className={`relative inline-flex h-4 w-7 items-center rounded-full transition-colors ${
                      escalationsOnly ? 'bg-rose-500' : 'bg-slate-700'
                    }`}
                  >
                    <span
                      className={`inline-block h-3 w-3 transform rounded-full bg-white transition-transform ${
                        escalationsOnly ? 'translate-x-3.5' : 'translate-x-0.5'
                      }`}
                    />
                  </span>
                  <ShieldAlert
                    className={`w-3.5 h-3.5 ${
                      escalationsOnly ? 'text-rose-300' : 'text-rose-400/80'
                    }`}
                  />
                  <span>Privilege Escalations Only</span>
                  <span
                    className={`px-1.5 py-0.5 rounded text-[10px] font-bold tabular-nums ${
                      escalationsOnly
                        ? 'bg-rose-500/30 text-rose-100 border border-rose-400/50'
                        : 'bg-slate-900 text-rose-300 border border-slate-700'
                    }`}
                  >
                    {kpiCounts.escalationCount}
                  </span>
                  {escalationsOnly && (
                    <span className="rbac-status-pulse rbac-status-pulse-rose" />
                  )}
                </button>

                {escalationsOnly && (
                  <span className="text-[11px] font-mono text-rose-300/90">
                    Isolating {filteredGovernanceEvents.length} privilege escalation record
                    {filteredGovernanceEvents.length === 1 ? '' : 's'} ({kpiCounts.blockedEscalations}{' '}
                    blocked)
                  </span>
                )}
              </div>

              <div className="flex flex-wrap items-center gap-2">
                <select
                  value={severityFilter}
                  onChange={(e) => setSeverityFilter(e.target.value as SeverityFilter)}
                  aria-label="Filter audit events by severity"
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">CRITICAL</option>
                  <option value="ELEVATED">ELEVATED</option>
                  <option value="INFO">INFO</option>
                </select>

                <div className="relative flex-1 sm:flex-initial">
                  <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
                  <input
                    type="text"
                    value={searchQuery}
                    onChange={(e) => setSearchQuery(e.target.value)}
                    placeholder="Search actor, target, policy, diff..."
                    className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 w-full sm:w-64"
                  />
                </div>
              </div>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800/70">
              <div className="flex flex-wrap items-center gap-1.5">
                <Filter className="w-3.5 h-3.5 text-slate-500 mr-1 shrink-0" />
                {(
                  [
                    { id: 'ALL', label: 'All Events' },
                    { id: 'ROLE_ASSIGNMENT', label: 'Role Assignments' },
                    { id: 'PRIVILEGE_ESCALATION', label: 'Escalations' },
                    { id: 'PERMISSION_OVERRIDE', label: 'Overrides' },
                    { id: 'ABAC_CONDITION_CHANGE', label: 'ABAC Conditions' },
                    { id: 'PERSONA_ASSUMED', label: 'Persona' },
                  ] as Array<{ id: CategoryFilter; label: string }>
                ).map((cat) => {
                  const active = categoryFilter === cat.id;
                  const isEsc = cat.id === 'PRIVILEGE_ESCALATION';
                  return (
                    <button
                      key={`${cat.id}-${active ? filterCycleTick : 'idle'}`}
                      type="button"
                      onClick={() => applyCategoryFilter(cat.id)}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[11px] font-mono font-semibold border transition-colors cursor-pointer ${
                        active && isEsc
                          ? 'bg-rose-500/20 border-rose-500/60 text-rose-100 audit-filter-chip-pulse-rose'
                          : active
                          ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 audit-filter-chip-pulse'
                          : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                      }`}
                    >
                      {active && (
                        <span
                          className={
                            isEsc
                              ? 'rbac-status-pulse rbac-status-pulse-rose'
                              : 'rbac-status-pulse rbac-status-pulse-cyan'
                          }
                        />
                      )}
                      <span>{cat.label}</span>
                    </button>
                  );
                })}
              </div>

              <div className="flex items-center gap-2 text-[10px] font-mono">
                <span
                  key={`filter-status-${filterCycleTick}`}
                  className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded border transition-colors ${
                    filterPulseActive
                      ? escalationsOnly
                        ? 'bg-rose-500/15 border-rose-500/50 text-rose-200 audit-filter-chip-pulse-rose'
                        : 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 audit-filter-chip-pulse'
                      : 'bg-slate-950/75 border-slate-800 text-slate-400'
                  }`}
                >
                  <span
                    className={
                      escalationsOnly
                        ? 'rbac-status-pulse rbac-status-pulse-rose'
                        : activeFilterCount > 0 || filterPulseActive
                        ? 'rbac-status-pulse rbac-status-pulse-cyan'
                        : 'rbac-status-pulse rbac-status-pulse-emerald'
                    }
                  />
                  <span className="tabular-nums">
                    {filterPulseActive
                      ? `Chronological Sync · ${filteredGovernanceEvents.length} matched`
                      : activeFilterCount > 0
                      ? `${activeFilterCount} filter${activeFilterCount === 1 ? '' : 's'} active`
                      : 'Full Chronological Feed'}
                  </span>
                </span>
                {activeFilterCount > 0 && (
                  <button
                    type="button"
                    onClick={handleResetFilters}
                    className="px-2 py-0.5 rounded border border-slate-700 bg-slate-950 hover:border-cyan-500/50 text-slate-300 hover:text-cyan-200 transition-colors cursor-pointer"
                  >
                    Reset
                  </button>
                )}
              </div>
            </div>
          </div>

          {/* Master-Detail Split Grid */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
            {/* Left Stream List */}
            <div className="xl:col-span-7 bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden flex flex-col">
              <div className="px-4 py-3 border-b border-slate-800 bg-slate-950/60 flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <span className="inline-flex items-center gap-2">
                  <span
                    className={
                      escalationsOnly
                        ? 'rbac-status-pulse rbac-status-pulse-rose'
                        : filterPulseActive
                        ? 'rbac-status-pulse rbac-status-pulse-cyan'
                        : 'rbac-status-pulse rbac-status-pulse-emerald'
                    }
                  />
                  <span>Chronological Event Feed ({filteredGovernanceEvents.length})</span>
                </span>
                <span>Newest → Oldest · Click to inspect diff</span>
              </div>

              <div className="divide-y divide-slate-800/70 max-h-[540px] overflow-y-auto">
                {filteredGovernanceEvents.length === 0 ? (
                  <div className="px-5 py-12 text-center text-xs font-mono text-slate-400">
                    No governance audit events match your active filters.
                  </div>
                ) : (
                  filteredGovernanceEvents.map((ev, idx) => {
                    const meta = getEventTypeMeta(ev.eventType);
                    const Icon = meta.icon;
                    const isSelected = selectedEvent?.eventId === ev.eventId;
                    const isFresh = recentArrivalIds.has(ev.eventId);
                    const isEscalationRow =
                      ev.eventType === 'PRIVILEGE_ESCALATION' || ev.escalationBlocked;
                    const staggerDelayMs = Math.min(idx, 10) * 44;

                    return (
                      <button
                        key={`${ev.eventId}-f${filterCycleTick}`}
                        type="button"
                        onClick={() => setSelectedEventId(ev.eventId)}
                        style={{ animationDelay: `${staggerDelayMs}ms` }}
                        className={`w-full text-left px-4 py-3.5 audit-event-row cursor-pointer relative ${
                          isFresh
                            ? 'audit-event-row-enter'
                            : isEscalationRow
                            ? 'audit-chrono-row-transition-rose'
                            : 'audit-chrono-row-transition'
                        } ${
                          isSelected
                            ? 'bg-cyan-500/10 shadow-[inset_3px_0_0_#22d3ee]'
                            : 'hover:bg-slate-800/35'
                        }`}
                      >
                        <div className="flex items-start justify-between gap-3">
                          <div className="flex items-start gap-3 min-w-0">
                            {/* Chronological Timeline Node & Rail */}
                            <div className="flex flex-col items-center pt-1 shrink-0">
                              <span className={meta.pulseClass} />
                              {idx < filteredGovernanceEvents.length - 1 && (
                                <span
                                  style={{ animationDelay: `${staggerDelayMs + 60}ms` }}
                                  className="w-px h-14 mt-1.5 bg-slate-700/80 audit-chrono-rail"
                                />
                              )}
                            </div>

                            <div className="min-w-0 space-y-1.5">
                              <div className="flex flex-wrap items-center gap-1.5">
                                <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                                  #{String(idx + 1).padStart(2, '0')}
                                </span>
                                <span
                                  className={`inline-flex items-center gap-1 px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${meta.badgeClass}`}
                                >
                                  <Icon className="w-3 h-3" />
                                  {meta.shortLabel}
                                </span>
                                <span
                                  className={`px-1.5 py-0.5 rounded border text-[10px] font-mono font-semibold ${getSeverityStyle(
                                    ev.severity
                                  )}`}
                                >
                                  {ev.severity}
                                </span>
                                {ev.escalationBlocked && (
                                  <span className="px-1.5 py-0.5 rounded bg-rose-500/20 border border-rose-500/50 text-[10px] font-mono font-bold text-rose-200">
                                    BLOCKED
                                  </span>
                                )}
                                {ev.overrideFlag && (
                                  <span className="px-1.5 py-0.5 rounded bg-amber-500/20 border border-amber-500/50 text-[10px] font-mono font-bold text-amber-200">
                                    OVERRIDE
                                  </span>
                                )}
                                {ev.persisted && (
                                  <span title="Immutable Firestore Record" className="inline-flex">
                                    <Cloud className="w-3 h-3 text-emerald-400" />
                                  </span>
                                )}
                              </div>

                              <div className="text-xs font-semibold text-slate-100 truncate">
                                {ev.targetPrincipal}
                              </div>
                              <p className="text-[11px] text-slate-400 line-clamp-2">
                                {ev.summary}
                              </p>

                              {/* Inline Chronological State-Transition Preview Strip */}
                              <div
                                style={{ animationDelay: `${staggerDelayMs + 70}ms` }}
                                className="flex flex-wrap items-center gap-1.5 px-2 py-1 rounded-md bg-slate-950/75 border border-slate-800/90 text-[10px] font-mono audit-chrono-diff-highlight"
                              >
                                <span className="text-slate-400 truncate max-w-[175px]">
                                  {ev.previousState}
                                </span>
                                <ArrowRight className="w-3 h-3 text-cyan-400 shrink-0" />
                                <span
                                  className={`truncate max-w-[205px] font-semibold ${
                                    ev.escalationBlocked
                                      ? 'text-rose-300'
                                      : ev.overrideFlag
                                      ? 'text-amber-300'
                                      : 'text-emerald-300'
                                  }`}
                                >
                                  {ev.newState}
                                </span>
                              </div>

                              <div className="flex flex-wrap items-center gap-2 text-[10px] font-mono text-slate-500">
                                <span>Actor: {ev.actorEmail}</span>
                                <span>·</span>
                                <span>{ev.policyRef}</span>
                              </div>
                            </div>
                          </div>

                          <div className="text-right shrink-0 font-mono text-[10px] text-slate-400 tabular-nums space-y-1">
                            <div>{ev.occurredAtUtc.replace('T', ' ').slice(11, 19)} UTC</div>
                            <div className="text-slate-500">{ev.eventId}</div>
                          </div>
                        </div>
                      </button>
                    );
                  })
                )}
              </div>
            </div>

            {/* Right Forensic Event Detail Inspector */}
            <div className="xl:col-span-5 bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden flex flex-col">
              <div className="px-4 py-3 border-b border-slate-800 bg-slate-950/60 flex items-center justify-between text-[11px] font-mono uppercase tracking-wider text-slate-400">
                <span>Forensic Event Inspector</span>
                <span className="inline-flex items-center gap-1 text-emerald-400">
                  <Lock className="w-3 h-3" />
                  WORM Immutable
                </span>
              </div>

              {!selectedEvent ? (
                <div className="p-8 text-center text-xs font-mono text-slate-400">
                  Select an audit event to inspect its state transition diff and compliance
                  evidence.
                </div>
              ) : (
                <div
                  key={selectedEvent.eventId}
                  className="p-4 sm:p-5 space-y-4 audit-detail-enter"
                >
                  {/* Event Identity & Status */}
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className={getEventTypeMeta(selectedEvent.eventType).pulseClass} />
                      <span className="text-xs font-mono font-bold text-cyan-300">
                        {selectedEvent.eventId}
                      </span>
                    </div>
                    <span
                      className={`px-2 py-0.5 rounded border text-[10px] font-mono font-bold ${getSeverityStyle(
                        selectedEvent.severity
                      )}`}
                    >
                      {selectedEvent.severity}
                    </span>
                  </div>

                  <div>
                    <div className="text-[11px] font-mono uppercase tracking-wider text-slate-400">
                      {getEventTypeMeta(selectedEvent.eventType).label}
                    </div>
                    <h4 className="text-sm font-bold text-slate-100 mt-0.5">
                      {selectedEvent.targetPrincipal}
                    </h4>
                    <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">
                      {selectedEvent.summary}
                    </p>
                  </div>

                  {/* Special Escalation / Override Guardrail Alerts */}
                  {selectedEvent.escalationBlocked && (
                    <div className="p-3 rounded-xl bg-rose-500/12 border border-rose-500/45 text-xs font-mono text-rose-200 flex items-start gap-2">
                      <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="font-bold">Anti-Privilege-Escalation Guardrail Enforced</div>
                        <div className="text-[11px] text-rose-200/85 mt-0.5">
                          Requested elevation exceeded authorized boundary and was automatically
                          intercepted and logged for SOC review.
                        </div>
                      </div>
                    </div>
                  )}

                  {selectedEvent.overrideFlag && (
                    <div className="p-3 rounded-xl bg-amber-500/12 border border-amber-500/45 text-xs font-mono text-amber-200 flex items-start gap-2">
                      <AlertTriangle className="w-4 h-4 text-amber-400 shrink-0 mt-0.5" />
                      <div>
                        <div className="font-bold">Permission Override Flagged (4-Eyes Review)</div>
                        <div className="text-[11px] text-amber-200/85 mt-0.5">
                          An ABAC DENY guardrail was suspended or an explicit ALLOW override was
                          introduced. Immutable receipt sealed for regulatory inspection.
                        </div>
                      </div>
                    </div>
                  )}

                  {/* State Transition Diff */}
                  <div className="space-y-2">
                    <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                      State Transition Diff (Before → After)
                    </div>
                    <div
                      key={`${selectedEvent.eventId}-diff-${filterCycleTick}`}
                      className="rounded-xl bg-slate-950/90 border border-slate-800 p-3 space-y-2.5 font-mono text-[11px] audit-chrono-diff-highlight"
                    >
                      <div>
                        <div className="text-[10px] uppercase text-slate-500 mb-0.5">
                          Previous State
                        </div>
                        <div className="px-2.5 py-1.5 rounded bg-slate-900 border border-slate-800 text-slate-300 break-words">
                          {selectedEvent.previousState}
                        </div>
                      </div>
                      <div className="flex items-center gap-1.5 text-cyan-400 text-[10px]">
                        <ArrowRight className="w-3.5 h-3.5" />
                        <span>Transitioned To</span>
                      </div>
                      <div>
                        <div className="text-[10px] uppercase text-slate-500 mb-0.5">New State</div>
                        <div
                          className={`px-2.5 py-1.5 rounded border break-words ${
                            selectedEvent.escalationBlocked
                              ? 'bg-rose-500/10 border-rose-500/40 text-rose-200'
                              : selectedEvent.overrideFlag
                              ? 'bg-amber-500/10 border-amber-500/40 text-amber-200'
                              : 'bg-emerald-500/10 border-emerald-500/35 text-emerald-200'
                          }`}
                        >
                          {selectedEvent.newState}
                        </div>
                      </div>
                    </div>
                  </div>

                  {/* Forensic Metadata Grid */}
                  <div className="grid grid-cols-2 gap-2.5 text-[11px] font-mono">
                    <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/90">
                      <div className="text-[10px] text-slate-500 uppercase">Actor Identity</div>
                      <div className="text-slate-200 truncate mt-0.5">
                        {selectedEvent.actorEmail}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/90">
                      <div className="text-[10px] text-slate-500 uppercase">Actor Role</div>
                      <div className="text-cyan-300 truncate mt-0.5">{selectedEvent.actorRole}</div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/90">
                      <div className="text-[10px] text-slate-500 uppercase">Timestamp (UTC)</div>
                      <div className="text-slate-200 tabular-nums mt-0.5">
                        {selectedEvent.occurredAtUtc.replace('T', ' ').slice(0, 19)}
                      </div>
                    </div>
                    <div className="p-2.5 rounded-lg bg-slate-950/75 border border-slate-800/90">
                      <div className="text-[10px] text-slate-500 uppercase">Compliance Ref</div>
                      <div className="text-slate-200 truncate mt-0.5">
                        {selectedEvent.policyRef}
                      </div>
                    </div>
                  </div>
                </div>
              )}
            </div>
          </div>
        </div>
      )}

      {/* ===================================================================== */}
      {/* SUB-VIEW 2: PDP ACCESS DECISION LOGS                                  */}
      {/* ===================================================================== */}
      {subView === 'pdp_decisions' && (
        <div className="bg-slate-900/85 border border-slate-800 rounded-2xl overflow-hidden">
          <div className="px-4 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-2">
              {(['ALL', 'ALLOW', 'DENY'] as const).map((f) => {
                const active = pdpDecisionFilter === f;
                return (
                  <button
                    key={`${f}-${active ? filterCycleTick : 'idle'}`}
                    type="button"
                    onClick={() => setPdpDecisionFilter(f)}
                    className={`inline-flex items-center gap-1.5 px-3 py-1 rounded-lg text-xs font-mono font-semibold border transition-colors cursor-pointer ${
                      active && f === 'DENY'
                        ? 'bg-rose-500/18 border-rose-500/55 text-rose-200 audit-filter-chip-pulse-rose'
                        : active
                        ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 audit-filter-chip-pulse'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {active && (
                      <span
                        className={
                          f === 'DENY'
                            ? 'rbac-status-pulse rbac-status-pulse-rose'
                            : f === 'ALLOW'
                            ? 'rbac-status-pulse rbac-status-pulse-emerald'
                            : 'rbac-status-pulse rbac-status-pulse-cyan'
                        }
                      />
                    )}
                    <span>{f}</span>
                  </button>
                );
              })}
            </div>

            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter by email, role, action, zone, policy..."
                className="pl-8 pr-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-200 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500 w-64"
              />
            </div>
          </div>

          <div className="overflow-x-auto">
            <table className="w-full text-left text-xs">
              <thead className="bg-slate-950/80 text-[11px] font-mono uppercase text-slate-400 border-b border-slate-800">
                <tr>
                  <th className="px-4 py-3">Timestamp (UTC)</th>
                  <th className="px-4 py-3">Verdict</th>
                  <th className="px-4 py-3">Subject &amp; Role</th>
                  <th className="px-4 py-3">Action / Target</th>
                  <th className="px-4 py-3">Policy</th>
                  <th className="px-4 py-3">Reason</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredPdpDecisions.length === 0 ? (
                  <tr>
                    <td colSpan={6} className="px-4 py-8 text-center text-slate-400 font-mono">
                      No matching PDP access decision entries found.
                    </td>
                  </tr>
                ) : (
                  filteredPdpDecisions.map((log, idx) => (
                    <tr
                      key={`${log.id}-f${filterCycleTick}`}
                      style={{ animationDelay: `${Math.min(idx, 10) * 38}ms` }}
                      className={`audit-event-row hover:bg-slate-800/30 ${
                        log.decision === 'DENY'
                          ? 'audit-chrono-row-transition-rose'
                          : 'audit-chrono-row-transition'
                      }`}
                    >
                      <td className="px-4 py-3 font-mono text-[11px] text-slate-400 whitespace-nowrap tabular-nums">
                        {log.evaluatedAtUtc.replace('T', ' ').slice(0, 19)}
                      </td>
                      <td className="px-4 py-3">
                        <span
                          className={`inline-flex items-center gap-1.5 px-2 py-0.5 rounded text-[10px] font-mono font-bold border ${
                            log.decision === 'ALLOW'
                              ? 'bg-emerald-500/15 border-emerald-500/40 text-emerald-300'
                              : 'bg-rose-500/15 border-rose-500/45 text-rose-300'
                          }`}
                        >
                          <span
                            className={
                              log.decision === 'ALLOW'
                                ? 'rbac-status-pulse rbac-status-pulse-emerald'
                                : 'rbac-status-pulse rbac-status-pulse-rose'
                            }
                          />
                          {log.decision}
                        </span>
                      </td>
                      <td className="px-4 py-3">
                        <div className="font-mono text-[11px] text-slate-200">
                          {log.subjectEmail}
                        </div>
                        <div className="text-[10px] font-mono text-slate-500">
                          {log.subjectRole}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px]">
                        <div className="text-cyan-300">{log.action}</div>
                        <div className="text-[10px] text-slate-500">
                          {log.resourceType} · {log.securityZone} · {log.tenantId}
                        </div>
                      </td>
                      <td className="px-4 py-3 font-mono text-[11px] text-amber-300 whitespace-nowrap">
                        {log.matchedPolicyId}
                      </td>
                      <td className="px-4 py-3 text-slate-300 max-w-md">{log.reason}</td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
};
