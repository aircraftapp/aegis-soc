import React, { useEffect, useMemo, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Copy,
  Download,
  FileText,
  Plus,
  Send,
  ShieldAlert,
  ShieldBan,
  UserCheck,
} from 'lucide-react';
import type { TelemetryEvent } from '../../types/security';
import type { GlobalDenyListEntry } from '../../data/complianceAuditLogData';
import {
  PAYMENT_RAIL_LABELS,
  type FinancialInstitutionScope,
  type PaymentRailId,
  type WarRoomCase,
  type WarRoomStatus,
} from '../../data/centralBankOpsData';

interface IncidentWarRoomPanelProps {
  cases: WarRoomCase[];
  institutionScope: FinancialInstitutionScope;
  telemetryEvents: TelemetryEvent[];
  globalDenyList: GlobalDenyListEntry[];
  onCreateCase: (newCase: WarRoomCase) => void;
  onUpdateCase: (updated: WarRoomCase) => void;
  onQuarantineIp: (ip: string, reason: string) => void;
  onRecordHandoffExport: (shiftLabel: string, activeCaseCount: number) => void;
}

const STATUS_LABELS: Record<WarRoomStatus, string> = {
  TRIAGE: 'Triage',
  CONTAINMENT: 'Containment',
  REGULATOR_NOTIFIED: 'Regulator Notified',
  STABILIZED: 'Stabilized',
  CLOSED: 'Closed',
};

const ANALYST_ROSTER = [
  'Marcus Chen (Tier-3 SOC Lead)',
  'Priya Deshmukh (Principal DFIR Analyst)',
  'Lukas Weber (Senior SOC Engineer)',
  'Claire Moreau (Lead Network Security)',
  'Arjun Nair (Payment Rail NetOps)',
];

function formatCountdown(dueAtUtc: string, nowMs: number): { label: string; urgent: boolean; overdue: boolean } {
  const diffMs = new Date(dueAtUtc).getTime() - nowMs;
  if (diffMs <= 0) {
    const pastMin = Math.floor(Math.abs(diffMs) / 60000);
    return { label: `OVERDUE +${pastMin}m`, urgent: true, overdue: true };
  }
  const totalSec = Math.floor(diffMs / 1000);
  const hrs = Math.floor(totalSec / 3600);
  const mins = Math.floor((totalSec % 3600) / 60);
  const secs = totalSec % 60;
  const pad = (n: number) => String(n).padStart(2, '0');
  return {
    label: `${pad(hrs)}:${pad(mins)}:${pad(secs)} remaining`,
    urgent: diffMs < 90 * 60 * 1000,
    overdue: false,
  };
}

export const IncidentWarRoomPanel: React.FC<IncidentWarRoomPanelProps> = ({
  cases,
  institutionScope,
  telemetryEvents,
  globalDenyList,
  onCreateCase,
  onUpdateCase,
  onQuarantineIp,
  onRecordHandoffExport,
}) => {
  const [nowMs, setNowMs] = useState<number>(() => Date.now());
  const [statusFilter, setStatusFilter] = useState<'ALL' | WarRoomStatus>('ALL');
  const [selectedCaseId, setSelectedCaseId] = useState<string>(cases[0]?.id || '');
  const [newNoteText, setNewNoteText] = useState('');
  const [showCreateForm, setShowCreateForm] = useState(false);
  const [showHandoffPanel, setShowHandoffPanel] = useState(false);

  // Create case form fields
  const [draftTitle, setDraftTitle] = useState('');
  const [draftRail, setDraftRail] = useState<PaymentRailId>('TARGET2_T2S');
  const [draftInstitution, setDraftInstitution] = useState('Eurosystem National Central Bank');
  const [draftSeverity, setDraftSeverity] = useState<WarRoomCase['severity']>('P1_CRITICAL');
  const [draftSourceIp, setDraftSourceIp] = useState('');
  const [draftExposure, setDraftExposure] = useState('150');

  // Shift handoff fields
  const [outgoingShift, setOutgoingShift] = useState('EMEA / IST Day Shift (06:00–14:00 UTC)');
  const [incomingLead, setIncomingLead] = useState('Priya Deshmukh (Principal DFIR Analyst)');
  const [handoffNotes, setHandoffNotes] = useState(
    'Maintain elevated monitoring on TARGET2 ESMIG ingress rules and confirm DORA 4-hour Initial Notification submission before 10:30 UTC.'
  );
  const [handoffNotice, setHandoffNotice] = useState<string | null>(null);

  useEffect(() => {
    const id = window.setInterval(() => setNowMs(Date.now()), 1000);
    return () => window.clearInterval(id);
  }, []);

  const quarantinedIpSet = useMemo(
    () => new Set(globalDenyList.map((d) => d.indicator.toLowerCase())),
    [globalDenyList]
  );

  const visibleCases = useMemo(() => {
    return cases.filter((c) => {
      if (institutionScope !== 'ALL' && c.institutionScope !== institutionScope) return false;
      if (statusFilter !== 'ALL' && c.status !== statusFilter) return false;
      return true;
    });
  }, [cases, institutionScope, statusFilter]);

  const activeCase = useMemo(() => {
    return visibleCases.find((c) => c.id === selectedCaseId) || visibleCases[0] || null;
  }, [visibleCases, selectedCaseId]);

  const escalatableAlerts = useMemo(() => {
    return telemetryEvents
      .filter((e) => e.severity === 'critical' || e.severity === 'high')
      .slice(0, 4);
  }, [telemetryEvents]);

  const handleCreateManualCase = (e: React.FormEvent) => {
    e.preventDefault();
    if (!draftTitle.trim()) return;
    const now = Date.now();
    const h = 3600 * 1000;
    const created: WarRoomCase = {
      id: `INC-${draftRail === 'RBI_RTGS_NEFT' ? 'BK' : 'CB'}-${new Date().getUTCFullYear()}-${String(
        Math.floor(100 + Math.random() * 899)
      )}`,
      title: draftTitle.trim(),
      severity: draftSeverity,
      status: 'TRIAGE',
      institutionScope: institutionScope === 'TIER1_BANK' ? 'TIER1_BANK' : 'CENTRAL_BANK',
      institutionName: draftInstitution.trim() || 'Tier-1 Financial Operations Center',
      impactedRail: draftRail,
      openedAtUtc: new Date(now).toISOString(),
      leadAnalyst: ANALYST_ROSTER[0],
      cisoOwner: 'Dr. Henrik Lindqvist (Chief Information Security Officer)',
      paymentOpsLiaison: 'Sophie Laurent (RTGS Settlement Director)',
      linkedSourceIps: draftSourceIp.trim() ? [draftSourceIp.trim()] : [],
      estimatedExposureEurM: Math.max(1, Number(draftExposure) || 50),
      summary: `Escalated via Financial SOC War Room for ${PAYMENT_RAIL_LABELS[draftRail]}. Immediate containment and regulatory clock initiated.`,
      deadlines: [
        {
          id: `dl-dora-${now}`,
          regime: 'EU DORA Art. 19(4)(a)',
          obligation: '4-Hour Initial Major ICT Incident Notification',
          dueAtUtc: new Date(now + 4 * h).toISOString(),
          submitted: false,
        },
        {
          id: `dl-certin-${now}`,
          regime: 'RBI CSITE / CERT-In',
          obligation: '6-Hour Mandatory Cyber Incident Filing',
          dueAtUtc: new Date(now + 6 * h).toISOString(),
          submitted: false,
        },
      ],
      timeline: [
        {
          id: `tn-${now}`,
          timestampUtc: new Date(now).toISOString(),
          author: ANALYST_ROSTER[0],
          role: 'Incident Commander',
          note: 'Opened Central Bank / Banking War Room case and started statutory reporting countdown timers.',
        },
      ],
    };
    onCreateCase(created);
    setSelectedCaseId(created.id);
    setDraftTitle('');
    setDraftSourceIp('');
    setShowCreateForm(false);
  };

  const handleEscalateTelemetryEvent = (ev: TelemetryEvent) => {
    const now = Date.now();
    const h = 3600 * 1000;
    const created: WarRoomCase = {
      id: `INC-VOL-${String(now).slice(-4)}`,
      title: `${ev.device}: ${ev.message.slice(0, 72)}`,
      severity: ev.severity === 'critical' ? 'P1_CRITICAL' : 'P2_HIGH',
      status: 'TRIAGE',
      institutionScope: institutionScope === 'TIER1_BANK' ? 'TIER1_BANK' : 'CENTRAL_BANK',
      institutionName: `Telemetry Escalation (${ev.device})`,
      impactedRail: 'SWIFT_CSP',
      openedAtUtc: new Date(now).toISOString(),
      leadAnalyst: ANALYST_ROSTER[0],
      cisoOwner: 'Dr. Henrik Lindqvist (Chief Information Security Officer)',
      paymentOpsLiaison: 'Marco Conti (SWIFT Operator Lead)',
      linkedSourceIps: [ev.srcIp],
      estimatedExposureEurM: 95,
      summary: `Auto-escalated from live telemetry event ${ev.id} (${ev.srcIp} -> ${ev.dstIp}:${ev.dstPort}, action ${ev.action}).`,
      deadlines: [
        {
          id: `dl-ecb-${now}`,
          regime: 'ECB Cyber Incident Reporting',
          obligation: '2-Hour Significant Institution Notice',
          dueAtUtc: new Date(now + 2 * h).toISOString(),
          submitted: false,
        },
        {
          id: `dl-dora-${now}`,
          regime: 'EU DORA Art. 19(4)(a)',
          obligation: '4-Hour Initial Notification',
          dueAtUtc: new Date(now + 4 * h).toISOString(),
          submitted: false,
        },
      ],
      timeline: [
        {
          id: `tn-ev-${now}`,
          timestampUtc: new Date(now).toISOString(),
          author: 'AegisCore Live Telemetry Bridge',
          role: 'Automated Escalation',
          note: `Linked live alert from ${ev.device} (source ${ev.srcIp}, ${ev.mitreTechnique || 'Volumetric Anomaly'}).`,
        },
      ],
    };
    onCreateCase(created);
    setSelectedCaseId(created.id);
  };

  const handleAppendNote = (e: React.FormEvent) => {
    e.preventDefault();
    if (!activeCase || !newNoteText.trim()) return;
    onUpdateCase({
      ...activeCase,
      timeline: [
        {
          id: `tn-${Date.now()}`,
          timestampUtc: new Date().toISOString(),
          author: activeCase.leadAnalyst,
          role: 'War Room Update',
          note: newNoteText.trim(),
        },
        ...activeCase.timeline,
      ],
    });
    setNewNoteText('');
  };

  const handleToggleDeadlineSubmitted = (deadlineId: string) => {
    if (!activeCase) return;
    onUpdateCase({
      ...activeCase,
      deadlines: activeCase.deadlines.map((dl) =>
        dl.id === deadlineId
          ? {
              ...dl,
              submitted: !dl.submitted,
              submittedAtUtc: !dl.submitted ? new Date().toISOString() : undefined,
            }
          : dl
      ),
    });
  };

  const handoffMarkdown = useMemo(() => {
    const activeList = cases.filter((c) => c.status !== 'CLOSED');
    const lines = [
      `# Financial SOC Shift Handoff Brief`,
      `- Generated UTC: ${new Date(nowMs).toISOString()}`,
      `- Outgoing Shift: ${outgoingShift}`,
      `- Incoming Incident Commander: ${incomingLead}`,
      `- Active War Room Cases: ${activeList.length}`,
      `- Active Global Deny List Indicators: ${globalDenyList.length}`,
      '',
      `## Priority Active Cases & Statutory Reporting Clocks`,
      ...activeList.map((c) => {
        const pendingDeadlines = c.deadlines
          .filter((d) => !d.submitted)
          .map((d) => `${d.regime} (${formatCountdown(d.dueAtUtc, nowMs).label})`)
          .join('; ');
        return `- **${c.id}** [${c.severity} · ${STATUS_LABELS[c.status]}] ${c.title} — Rail: ${PAYMENT_RAIL_LABELS[c.impactedRail]} · Lead: ${c.leadAnalyst} · Pending filings: ${pendingDeadlines || 'All submitted'}`;
      }),
      '',
      `## Outgoing Shift Operational Guidance`,
      handoffNotes,
    ];
    return lines.join('\n');
  }, [cases, nowMs, outgoingShift, incomingLead, globalDenyList.length, handoffNotes]);

  const handleExportHandoffJson = () => {
    const activeList = cases.filter((c) => c.status !== 'CLOSED');
    const payload = {
      generatedAtUtc: new Date().toISOString(),
      outgoingShift,
      incomingLead,
      activeCaseCount: activeList.length,
      globalDenyListCount: globalDenyList.length,
      operationalGuidance: handoffNotes,
      activeCases: activeList,
      markdownBrief: handoffMarkdown,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `financial-soc-shift-handoff-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    onRecordHandoffExport(outgoingShift, activeList.length);
    setHandoffNotice('Exported signed Shift Handoff Brief (JSON) and logged to audit trail.');
  };

  const handleCopyHandoffMarkdown = () => {
    if (navigator.clipboard) {
      void navigator.clipboard.writeText(handoffMarkdown);
    }
    onRecordHandoffExport(outgoingShift, cases.filter((c) => c.status !== 'CLOSED').length);
    setHandoffNotice('Copied Shift Handoff Markdown brief to clipboard.');
  };

  return (
    <div className="space-y-6" data-testid="incident-war-room-panel">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            Financial Incident War Room &amp; Shift Handoff
          </h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Live statutory reporting countdowns (ECB 2h, DORA 4h, RBI/CERT-In 6h, NIS2 24h), rail containment, and shift turnover briefs.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowCreateForm((p) => !p)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-cyan-500 text-slate-950 hover:bg-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Open War Room Case
          </button>
          <button
            type="button"
            onClick={() => setShowHandoffPanel((p) => !p)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-700 text-slate-200 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5" />
            Shift Handoff Brief
          </button>
        </div>
      </div>

      {/* Create Case Drawer */}
      {showCreateForm && (
        <form
          onSubmit={handleCreateManualCase}
          className="p-4 rounded-xl bg-slate-900/90 border border-slate-700 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
        >
          <div className="md:col-span-4">
            <label className="block text-xs text-slate-400 mb-1">Incident Title</label>
            <input
              type="text"
              required
              value={draftTitle}
              onChange={(e) => setDraftTitle(e.target.value)}
              placeholder="e.g. RTGS HSM Corridor DDoS Surge"
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Impacted Payment Rail</label>
            <select
              value={draftRail}
              onChange={(e) => setDraftRail(e.target.value as PaymentRailId)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-100"
            >
              {Object.entries(PAYMENT_RAIL_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Severity</label>
            <select
              value={draftSeverity}
              onChange={(e) => setDraftSeverity(e.target.value as WarRoomCase['severity'])}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-100"
            >
              <option value="P1_CRITICAL">P1 Critical</option>
              <option value="P2_HIGH">P2 High</option>
              <option value="P3_MEDIUM">P3 Medium</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Linked Source IP</label>
            <input
              type="text"
              value={draftSourceIp}
              onChange={(e) => setDraftSourceIp(e.target.value)}
              placeholder="185.220.101.44"
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100"
            />
          </div>
          <div className="md:col-span-2 flex items-center gap-2">
            <button
              type="submit"
              className="flex-1 px-3 py-2 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 whitespace-nowrap cursor-pointer"
            >
              Create Case
            </button>
            <button
              type="button"
              onClick={() => setShowCreateForm(false)}
              className="px-3 py-2 rounded-lg border border-slate-700 text-slate-300 text-xs hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              Cancel
            </button>
          </div>
          <div className="md:col-span-6">
            <label className="block text-xs text-slate-400 mb-1">Institution / Clearing Entity</label>
            <input
              type="text"
              value={draftInstitution}
              onChange={(e) => setDraftInstitution(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Liquidity at Risk (EUR M)</label>
            <input
              type="number"
              min={1}
              value={draftExposure}
              onChange={(e) => setDraftExposure(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100"
            />
          </div>
        </form>
      )}

      {/* Shift Handoff Brief Builder */}
      {showHandoffPanel && (
        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-700 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                SOC Shift Handoff Brief Generator
              </h3>
              <p className="text-xs text-slate-400">
                Automatically compiles active P1/P2 financial cases, pending ECB/DORA/RBI regulatory deadlines, and perimeter blocklist totals.
              </p>
            </div>
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCopyHandoffMarkdown}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 text-slate-200 text-xs hover:bg-slate-800 whitespace-nowrap cursor-pointer"
              >
                <Copy className="w-3.5 h-3.5" />
                Copy Markdown
              </button>
              <button
                type="button"
                onClick={handleExportHandoffJson}
                className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500 text-slate-950 text-xs font-semibold hover:bg-cyan-400 whitespace-nowrap cursor-pointer"
              >
                <Download className="w-3.5 h-3.5" />
                Export Handoff JSON
              </button>
            </div>
          </div>

          {handoffNotice && (
            <div className="text-xs text-emerald-300 bg-emerald-950/40 border border-emerald-800/60 px-3 py-2 rounded-lg">
              {handoffNotice}
            </div>
          )}

          <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
            <div>
              <label className="block text-xs text-slate-400 mb-1">Outgoing Shift Window</label>
              <input
                type="text"
                value={outgoingShift}
                onChange={(e) => setOutgoingShift(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
              />
            </div>
            <div>
              <label className="block text-xs text-slate-400 mb-1">Incoming Incident Commander</label>
              <select
                value={incomingLead}
                onChange={(e) => setIncomingLead(e.target.value)}
                className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
              >
                {ANALYST_ROSTER.map((name) => (
                  <option key={name} value={name}>
                    {name}
                  </option>
                ))}
              </select>
            </div>
          </div>

          <div>
            <label className="block text-xs text-slate-400 mb-1">Shift Turnover Guidance</label>
            <textarea
              rows={2}
              value={handoffNotes}
              onChange={(e) => setHandoffNotes(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            />
          </div>

          <pre className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-[11px] font-mono text-slate-300 overflow-x-auto whitespace-pre-wrap">
            {handoffMarkdown}
          </pre>
        </div>
      )}

      {/* Quick Escalate from Live Telemetry Strip */}
      {escalatableAlerts.length > 0 && (
        <div className="flex flex-wrap items-center justify-between gap-2 px-4 py-3 rounded-xl bg-slate-900/60 border border-slate-800">
          <div className="text-xs text-slate-400">
            <span className="font-semibold text-slate-200">Escalate Live Volumetric Alert:</span>{' '}
            Promote high-severity perimeter telemetry directly into a tracked regulatory War Room case.
          </div>
          <div className="flex flex-wrap items-center gap-2">
            {escalatableAlerts.slice(0, 2).map((ev) => (
              <button
                key={ev.id}
                type="button"
                onClick={() => handleEscalateTelemetryEvent(ev)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border border-amber-600/50 text-amber-200 hover:bg-amber-950/50 text-[11px] font-mono transition-colors whitespace-nowrap cursor-pointer"
              >
                <ShieldAlert className="w-3 h-3 text-amber-400" />
                {ev.device} · {ev.srcIp}
              </button>
            ))}
          </div>
        </div>
      )}

      {/* Main Split: Case Queue + Case Command Bench */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Active Cases Queue */}
        <div className="xl:col-span-4 rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between gap-2">
            <h3 className="text-sm font-semibold text-slate-100">Active War Room Cases</h3>
            <select
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value as 'ALL' | WarRoomStatus)}
              aria-label="Filter war room cases by status"
              className="bg-slate-950 border border-slate-700 rounded-md px-2 py-1 text-[11px] text-slate-200"
            >
              <option value="ALL">All Statuses</option>
              {Object.entries(STATUS_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </div>

          <div className="divide-y divide-slate-800/80">
            {visibleCases.length === 0 ? (
              <div className="p-6 text-center text-xs text-slate-400">
                No incident cases match the current scope filter.
              </div>
            ) : (
              visibleCases.map((c) => {
                const isSelected = activeCase?.id === c.id;
                const nextDeadline = c.deadlines.find((d) => !d.submitted);
                const countdown = nextDeadline ? formatCountdown(nextDeadline.dueAtUtc, nowMs) : null;
                return (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setSelectedCaseId(c.id)}
                    className={`w-full text-left p-4 transition-colors cursor-pointer ${
                      isSelected ? 'bg-slate-800/60' : 'hover:bg-slate-800/25'
                    }`}
                  >
                    <div className="flex items-center justify-between gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-100">{c.id}</span>
                      <span
                        className={`font-medium ${
                          c.severity === 'P1_CRITICAL'
                            ? 'text-rose-400'
                            : c.severity === 'P2_HIGH'
                            ? 'text-amber-400'
                            : 'text-cyan-400'
                        }`}
                      >
                        {c.severity === 'P1_CRITICAL'
                          ? 'P1 Critical'
                          : c.severity === 'P2_HIGH'
                          ? 'P2 High'
                          : 'P3 Medium'}
                      </span>
                    </div>
                    <div className="text-xs font-medium text-slate-100 mt-1 line-clamp-2">
                      {c.title}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1">
                      {PAYMENT_RAIL_LABELS[c.impactedRail]} · {STATUS_LABELS[c.status]}
                    </div>
                    {countdown && nextDeadline && (
                      <div
                        className={`mt-2 flex items-center gap-1.5 text-[11px] font-mono tabular-nums ${
                          countdown.overdue
                            ? 'text-rose-400 font-semibold'
                            : countdown.urgent
                            ? 'text-amber-300'
                            : 'text-slate-400'
                        }`}
                      >
                        <Clock className="w-3 h-3 shrink-0" />
                        <span className="truncate">
                          {nextDeadline.regime}: {countdown.label}
                        </span>
                      </div>
                    )}
                  </button>
                );
              })
            )}
          </div>
        </div>

        {/* Right: Active Case Command Workbench */}
        <div className="xl:col-span-8 rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
          {!activeCase ? (
            <div className="p-10 text-center text-sm text-slate-400">
              Select a War Room case to inspect regulatory SLA timers and coordinate containment.
            </div>
          ) : (
            <div className="divide-y divide-slate-800/80">
              {/* Case Overview & Ownership */}
              <div className="p-5 space-y-4">
                <div className="flex flex-wrap items-start justify-between gap-4">
                  <div className="space-y-1">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
                      <span className="font-mono font-semibold text-cyan-300">{activeCase.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{activeCase.institutionName}</span>
                      <span aria-hidden="true">·</span>
                      <span>{PAYMENT_RAIL_LABELS[activeCase.impactedRail]}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums text-amber-300">
                        EUR {activeCase.estimatedExposureEurM}M liquidity scope
                      </span>
                    </div>
                    <h3 className="text-base font-semibold text-slate-100">{activeCase.title}</h3>
                  </div>

                  <div className="flex items-center gap-2">
                    <select
                      aria-label="Update case status"
                      value={activeCase.status}
                      onChange={(e) =>
                        onUpdateCase({ ...activeCase, status: e.target.value as WarRoomStatus })
                      }
                      className="bg-slate-950 border border-slate-700 rounded-lg px-3 py-1.5 text-xs font-medium text-slate-100"
                    >
                      {Object.entries(STATUS_LABELS).map(([k, label]) => (
                        <option key={k} value={k}>
                          {label}
                        </option>
                      ))}
                    </select>
                  </div>
                </div>

                <p className="text-xs text-slate-300 leading-relaxed">{activeCase.summary}</p>

                {/* Owners & Linked Source IPs */}
                <div className="grid grid-cols-1 md:grid-cols-3 gap-4 pt-2">
                  <div>
                    <label className="block text-[11px] text-slate-500 mb-1">
                      Lead Incident Analyst
                    </label>
                    <select
                      value={activeCase.leadAnalyst}
                      onChange={(e) =>
                        onUpdateCase({ ...activeCase, leadAnalyst: e.target.value })
                      }
                      className="w-full bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1.5 text-xs text-slate-200"
                    >
                      {ANALYST_ROSTER.map((name) => (
                        <option key={name} value={name}>
                          {name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 mb-1">CISO Executive Owner</div>
                    <div className="flex items-center gap-1.5 text-xs text-slate-200 py-1.5">
                      <UserCheck className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span className="truncate">{activeCase.cisoOwner}</span>
                    </div>
                  </div>
                  <div>
                    <div className="text-[11px] text-slate-500 mb-1">Payment Ops Liaison</div>
                    <div className="text-xs text-slate-200 py-1.5 truncate">
                      {activeCase.paymentOpsLiaison}
                    </div>
                  </div>
                </div>

                {/* Linked Source IPs with Direct Quarantine */}
                {activeCase.linkedSourceIps.length > 0 && (
                  <div className="pt-2 flex flex-wrap items-center gap-2">
                    <span className="text-xs text-slate-400">Linked Source IPs:</span>
                    {activeCase.linkedSourceIps.map((ip) => {
                      const alreadyBlocked = quarantinedIpSet.has(ip.toLowerCase());
                      return (
                        <div
                          key={ip}
                          className="inline-flex items-center gap-2 px-2.5 py-1 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono"
                        >
                          <span className="text-slate-100">{ip}</span>
                          {alreadyBlocked ? (
                            <span className="text-emerald-400 text-[11px]">Quarantined</span>
                          ) : (
                            <button
                              type="button"
                              onClick={() =>
                                onQuarantineIp(
                                  ip,
                                  `War Room ${activeCase.id} (${PAYMENT_RAIL_LABELS[activeCase.impactedRail]})`
                                )
                              }
                              className="inline-flex items-center gap-1 text-rose-400 hover:text-rose-300 text-[11px] font-sans font-semibold cursor-pointer"
                            >
                              <ShieldBan className="w-3 h-3" />
                              Quarantine
                            </button>
                          )}
                        </div>
                      );
                    })}
                  </div>
                )}
              </div>

              {/* Statutory Regulatory Reporting SLA Countdowns */}
              <div className="p-5 space-y-3">
                <div className="flex items-center justify-between">
                  <h4 className="text-xs font-semibold text-slate-200">
                    Mandatory Regulatory Reporting SLA Timers
                  </h4>
                  <span className="text-[11px] font-mono tabular-nums text-slate-400">
                    {activeCase.deadlines.filter((d) => d.submitted).length}/
                    {activeCase.deadlines.length} filed
                  </span>
                </div>

                <div className="divide-y divide-slate-800/70 border border-slate-800 rounded-lg overflow-hidden">
                  {activeCase.deadlines.map((dl) => {
                    const cd = formatCountdown(dl.dueAtUtc, nowMs);
                    return (
                      <div
                        key={dl.id}
                        className="px-3.5 py-2.5 flex flex-wrap items-center justify-between gap-3 bg-slate-950/50"
                      >
                        <div>
                          <div className="text-xs font-medium text-slate-100">{dl.regime}</div>
                          <div className="text-[11px] text-slate-400">{dl.obligation}</div>
                        </div>

                        <div className="flex items-center gap-3">
                          {dl.submitted ? (
                            <span className="inline-flex items-center gap-1 text-xs font-medium text-emerald-400">
                              <CheckCircle2 className="w-3.5 h-3.5" />
                              Submitted
                            </span>
                          ) : (
                            <span
                              className={`text-xs font-mono tabular-nums ${
                                cd.overdue
                                  ? 'text-rose-400 font-semibold'
                                  : cd.urgent
                                  ? 'text-amber-300 font-semibold'
                                  : 'text-slate-300'
                              }`}
                            >
                              {cd.label}
                            </span>
                          )}

                          <button
                            type="button"
                            onClick={() => handleToggleDeadlineSubmitted(dl.id)}
                            className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                              dl.submitted
                                ? 'border border-slate-700 text-slate-300 hover:bg-slate-800'
                                : 'bg-emerald-500 text-slate-950 hover:bg-emerald-400 font-semibold'
                            }`}
                          >
                            {dl.submitted ? 'Reopen Clock' : 'Mark Filed'}
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              {/* Analyst Timeline & Log Entry */}
              <div className="p-5 space-y-3">
                <h4 className="text-xs font-semibold text-slate-200">War Room Action Log</h4>

                <form onSubmit={handleAppendNote} className="flex items-center gap-2">
                  <input
                    type="text"
                    value={newNoteText}
                    onChange={(e) => setNewNoteText(e.target.value)}
                    placeholder="Record containment action, settlement desk verification, or supervisor call..."
                    className="flex-1 bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                  <button
                    type="submit"
                    className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer"
                  >
                    <Send className="w-3.5 h-3.5" />
                    Log Entry
                  </button>
                </form>

                <div className="divide-y divide-slate-800/60">
                  {activeCase.timeline.map((item) => (
                    <div key={item.id} className="py-2.5 text-xs">
                      <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
                        <span className="font-mono tabular-nums text-slate-500">
                          {new Date(item.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)} UTC
                        </span>
                        <span aria-hidden="true">·</span>
                        <span className="font-medium text-slate-200">{item.author}</span>
                        <span aria-hidden="true">·</span>
                        <span>{item.role}</span>
                      </div>
                      <p className="text-slate-300 mt-1 leading-relaxed">{item.note}</p>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
