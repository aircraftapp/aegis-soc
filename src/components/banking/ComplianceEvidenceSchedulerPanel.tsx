import React, { useMemo, useState } from 'react';
import {
  AlertTriangle,
  CalendarClock,
  CheckCircle2,
  Download,
  Play,
  Plus,
  ShieldCheck,
} from 'lucide-react';
import {
  deterministicSha256Hex,
  EVIDENCE_FRAMEWORK_LABELS,
  type ComplianceScheduleItem,
  type EvidenceCadence,
  type EvidenceFramework,
  type FinancialInstitutionScope,
} from '../../data/centralBankOpsData';

interface ComplianceEvidenceSchedulerPanelProps {
  schedules: ComplianceScheduleItem[];
  institutionScope: FinancialInstitutionScope;
  onRunSnapshotNow: (scheduleId: string) => void;
  onAttestSchedule: (scheduleId: string) => void;
  onAddSchedule: (item: ComplianceScheduleItem) => void;
}

export const ComplianceEvidenceSchedulerPanel: React.FC<
  ComplianceEvidenceSchedulerPanelProps
> = ({
  schedules,
  institutionScope,
  onRunSnapshotNow,
  onAttestSchedule,
  onAddSchedule,
}) => {
  const [frameworkFilter, setFrameworkFilter] = useState<'ALL' | EvidenceFramework>('ALL');
  const [statusFilter, setStatusFilter] = useState<'ALL' | 'OVERDUE' | 'DUE_SOON' | 'ON_TRACK'>(
    'ALL'
  );
  const [showAddForm, setShowAddForm] = useState(false);
  const [notice, setNotice] = useState<string | null>(null);

  // Add schedule form state
  const [controlRef, setControlRef] = useState('DORA Art. 25 / TIBER-EU');
  const [title, setTitle] = useState('');
  const [framework, setFramework] = useState<EvidenceFramework>('EU_DORA');
  const [cadence, setCadence] = useState<EvidenceCadence>('Weekly');
  const [supervisor, setSupervisor] = useState('ECB / National Competent Authority');
  const [owner, setOwner] = useState('Elena Rossi');
  const [ownerRole, setOwnerRole] = useState('Head of Operational Resilience');
  const [artifactScope, setArtifactScope] = useState(
    'Automated firewall policy proof, PQC cipher attestation, and signed incident SLA ledger'
  );

  const visibleSchedules = useMemo(() => {
    return schedules.filter((item) => {
      if (institutionScope !== 'ALL' && item.institutionScope !== institutionScope) return false;
      if (frameworkFilter !== 'ALL' && item.framework !== frameworkFilter) return false;
      if (statusFilter !== 'ALL' && item.status !== statusFilter) return false;
      return true;
    });
  }, [schedules, institutionScope, frameworkFilter, statusFilter]);

  const summary = useMemo(() => {
    const overdue = visibleSchedules.filter((s) => s.status === 'OVERDUE').length;
    const dueSoon = visibleSchedules.filter((s) => s.status === 'DUE_SOON').length;
    const attested = visibleSchedules.filter((s) => s.attested).length;
    return { overdue, dueSoon, attested, total: visibleSchedules.length };
  }, [visibleSchedules]);

  const handleDownloadEvidencePackage = (item: ComplianceScheduleItem) => {
    const payload = {
      packageType: 'AEGISCORE_SIGNED_COMPLIANCE_EVIDENCE_SNAPSHOT',
      generatedAtUtc: new Date().toISOString(),
      scheduleId: item.id,
      framework: EVIDENCE_FRAMEWORK_LABELS[item.framework],
      controlRef: item.controlRef,
      supervisor: item.supervisor,
      institutionScope: item.institutionScope,
      cadence: item.cadence,
      attestation: {
        attested: item.attested,
        owner: item.owner,
        ownerRole: item.ownerRole,
        attestedAtUtc: item.attestedAtUtc || null,
      },
      lastRunUtc: item.lastRunUtc,
      nextDueUtc: item.nextDueUtc,
      artifactScope: item.artifactScope,
      cryptographicSealSha256: item.evidenceSealSha256,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `evidence-${item.id.toLowerCase()}-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setNotice(`Exported signed evidence bundle for ${item.controlRef} (${item.id}).`);
  };

  const handleCreateSchedule = (e: React.FormEvent) => {
    e.preventDefault();
    if (!title.trim()) return;
    const now = Date.now();
    const daysMap: Record<EvidenceCadence, number> = {
      Daily: 1,
      Weekly: 7,
      Monthly: 30,
      Quarterly: 90,
    };
    const id = `SCH-${framework.slice(0, 4)}-${String(now).slice(-3)}`;
    const newItem: ComplianceScheduleItem = {
      id,
      controlRef: controlRef.trim() || 'GRC-CTRL-01',
      title: title.trim(),
      framework,
      institutionScope: institutionScope === 'TIER1_BANK' ? 'TIER1_BANK' : 'CENTRAL_BANK',
      supervisor: supervisor.trim() || 'Supervisory Oversight Desk',
      cadence,
      owner: owner.trim() || 'Compliance Officer',
      ownerRole: ownerRole.trim() || 'GRC Lead',
      lastRunUtc: new Date(now).toISOString(),
      nextDueUtc: new Date(now + daysMap[cadence] * 24 * 3600 * 1000).toISOString(),
      attested: false,
      evidenceSealSha256: deterministicSha256Hex(`${id}:${now}`),
      artifactScope: artifactScope.trim(),
      status: 'ON_TRACK',
    };
    onAddSchedule(newItem);
    setTitle('');
    setShowAddForm(false);
    setNotice(`Scheduled recurring ${cadence.toLowerCase()} evidence job ${id} (${newItem.controlRef}).`);
  };

  return (
    <div className="space-y-6" data-testid="compliance-evidence-scheduler">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            Automated Compliance Evidence Scheduler
          </h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Recurring supervisory snapshots and owner attestations for Central Banks &amp; Tier-1 Banks (EU DORA, NIS2, TIBER-EU, SWIFT CSP, RBI CSF, NASSCOM, BIS CPMI-IOSCO).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowAddForm((p) => !p)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-cyan-500 text-slate-950 hover:bg-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            New Evidence Schedule
          </button>
        </div>
      </div>

      {notice && (
        <div className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-lg bg-emerald-950/50 border border-emerald-700/60 text-xs text-emerald-200">
          <span>{notice}</span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-emerald-300 hover:text-white text-xs font-medium cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Overdue Alert Banner if overdue items exist */}
      {summary.overdue > 0 && (
        <div className="px-4 py-3 rounded-xl bg-rose-950/35 border border-rose-800/70 flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex items-center gap-2.5 text-rose-200">
            <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            <span>
              <span className="font-semibold">{summary.overdue} overdue supervisory evidence package(s)</span>{' '}
              require immediate snapshot capture and control owner attestation.
            </span>
          </div>
          <button
            type="button"
            onClick={() => setStatusFilter(statusFilter === 'OVERDUE' ? 'ALL' : 'OVERDUE')}
            className="px-3 py-1.5 rounded-lg bg-rose-500/20 border border-rose-500/50 text-rose-200 hover:bg-rose-500/30 font-medium whitespace-nowrap cursor-pointer"
          >
            {statusFilter === 'OVERDUE' ? 'Show All Schedules' : 'Filter Overdue Only'}
          </button>
        </div>
      )}

      {/* Add Schedule Form */}
      {showAddForm && (
        <form
          onSubmit={handleCreateSchedule}
          className="p-4 rounded-xl bg-slate-900/90 border border-slate-700 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
        >
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Framework</label>
            <select
              value={framework}
              onChange={(e) => setFramework(e.target.value as EvidenceFramework)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-100"
            >
              {Object.entries(EVIDENCE_FRAMEWORK_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Control Reference</label>
            <input
              type="text"
              value={controlRef}
              onChange={(e) => setControlRef(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100"
            />
          </div>
          <div className="md:col-span-4">
            <label className="block text-xs text-slate-400 mb-1">Evidence Snapshot Title</label>
            <input
              type="text"
              required
              value={title}
              onChange={(e) => setTitle(e.target.value)}
              placeholder="e.g. Monthly TARGET2 Firewall Rule Change Attestation"
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="md:col-span-2">
            <label className="block text-xs text-slate-400 mb-1">Cadence</label>
            <select
              value={cadence}
              onChange={(e) => setCadence(e.target.value as EvidenceCadence)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-100"
            >
              <option value="Daily">Daily</option>
              <option value="Weekly">Weekly</option>
              <option value="Monthly">Monthly</option>
              <option value="Quarterly">Quarterly</option>
            </select>
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Supervisory Authority</label>
            <input
              type="text"
              value={supervisor}
              onChange={(e) => setSupervisor(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Attestation Owner</label>
            <input
              type="text"
              value={owner}
              onChange={(e) => setOwner(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="md:col-span-4">
            <label className="block text-xs text-slate-400 mb-1">Artifact Scope</label>
            <input
              type="text"
              value={artifactScope}
              onChange={(e) => setArtifactScope(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100"
            />
          </div>
          <div className="md:col-span-2 flex items-center gap-2">
            <button
              type="submit"
              className="flex-1 px-3 py-2 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 whitespace-nowrap cursor-pointer"
            >
              Schedule
            </button>
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-3 py-2 rounded-lg border border-slate-700 text-slate-300 text-xs hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* Filter Bar + Metrics */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={frameworkFilter}
            onChange={(e) => setFrameworkFilter(e.target.value as 'ALL' | EvidenceFramework)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="ALL">All Regulatory Frameworks</option>
            {Object.entries(EVIDENCE_FRAMEWORK_LABELS).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>

          <div className="flex items-center p-0.5 rounded-lg bg-slate-900 border border-slate-800">
            {(
              [
                { id: 'ALL', label: 'All' },
                { id: 'OVERDUE', label: 'Overdue' },
                { id: 'DUE_SOON', label: 'Due Soon' },
                { id: 'ON_TRACK', label: 'On Track' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setStatusFilter(tab.id)}
                className={`px-2.5 py-1.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                  statusFilter === tab.id
                    ? 'bg-slate-800 text-slate-100'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        <div className="text-xs font-mono tabular-nums text-slate-400">
          Attested: <span className="text-emerald-400">{summary.attested}/{summary.total}</span> · Due Soon:{' '}
          <span className="text-amber-400">{summary.dueSoon}</span> · Overdue:{' '}
          <span className="text-rose-400">{summary.overdue}</span>
        </div>
      </div>

      {/* Evidence Schedule Table */}
      <div className="rounded-xl bg-slate-900/70 border border-slate-800 overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] text-slate-400">
              <th className="py-2.5 px-3 font-medium">Framework &amp; Control</th>
              <th className="py-2.5 px-3 font-medium">Attestation Owner</th>
              <th className="py-2.5 px-3 font-medium">Cadence &amp; Schedule</th>
              <th className="py-2.5 px-3 font-medium">Status &amp; Evidence Seal</th>
              <th className="py-2.5 px-3 font-medium text-right">Actions</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {visibleSchedules.map((item) => (
              <tr key={item.id} className="hover:bg-slate-800/25 transition-colors">
                <td className="py-3.5 px-3 max-w-md">
                  <div className="flex flex-wrap items-center gap-1.5 text-[11px] text-slate-400">
                    <span className="font-mono text-cyan-300">{item.controlRef}</span>
                    <span aria-hidden="true">·</span>
                    <span>{EVIDENCE_FRAMEWORK_LABELS[item.framework]}</span>
                    <span aria-hidden="true">·</span>
                    <span>{item.supervisor}</span>
                  </div>
                  <div className="font-medium text-slate-100 mt-0.5">{item.title}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{item.artifactScope}</div>
                </td>
                <td className="py-3.5 px-3">
                  <div className="text-slate-100 font-medium">{item.owner}</div>
                  <div className="text-[11px] text-slate-400">{item.ownerRole}</div>
                  <div className="text-[11px] mt-1">
                    {item.attested ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400">
                        <CheckCircle2 className="w-3 h-3" />
                        Attested {item.attestedAtUtc ? item.attestedAtUtc.slice(0, 10) : ''}
                      </span>
                    ) : (
                      <span className="text-amber-400">Awaiting owner sign-off</span>
                    )}
                  </div>
                </td>
                <td className="py-3.5 px-3 font-mono tabular-nums">
                  <div className="flex items-center gap-1.5 text-slate-200">
                    <CalendarClock className="w-3.5 h-3.5 text-slate-400" />
                    <span>{item.cadence}</span>
                  </div>
                  <div className="text-[11px] text-slate-500 mt-1">
                    Last: {item.lastRunUtc.slice(0, 10)}
                  </div>
                  <div className="text-[11px] text-slate-400">
                    Next: {item.nextDueUtc.slice(0, 10)}
                  </div>
                </td>
                <td className="py-3.5 px-3">
                  <div
                    className={`font-semibold ${
                      item.status === 'OVERDUE'
                        ? 'text-rose-400'
                        : item.status === 'DUE_SOON'
                        ? 'text-amber-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {item.status === 'OVERDUE'
                      ? 'Overdue'
                      : item.status === 'DUE_SOON'
                      ? 'Due Soon'
                      : 'On Track'}
                  </div>
                  <div className="text-[11px] font-mono text-slate-500 mt-1">
                    SHA-256 {item.evidenceSealSha256.slice(0, 14)}
                  </div>
                </td>
                <td className="py-3.5 px-3 text-right">
                  <div className="inline-flex flex-wrap items-center justify-end gap-1.5">
                    <button
                      type="button"
                      onClick={() => {
                        onRunSnapshotNow(item.id);
                        setNotice(`Captured fresh SHA-256 evidence snapshot for ${item.controlRef}.`);
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-cyan-500/15 border border-cyan-500/40 text-cyan-200 hover:bg-cyan-500/25 text-[11px] font-medium whitespace-nowrap cursor-pointer"
                    >
                      <Play className="w-3 h-3" />
                      Run Snapshot
                    </button>
                    <button
                      type="button"
                      onClick={() => {
                        onAttestSchedule(item.id);
                        setNotice(`Recorded control owner attestation for ${item.controlRef}.`);
                      }}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-emerald-600/50 text-emerald-200 hover:bg-emerald-950/60 text-[11px] font-medium whitespace-nowrap cursor-pointer"
                    >
                      <ShieldCheck className="w-3 h-3" />
                      {item.attested ? 'Re-Attest' : 'Attest'}
                    </button>
                    <button
                      type="button"
                      onClick={() => handleDownloadEvidencePackage(item)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-700 text-slate-200 hover:bg-slate-800 text-[11px] whitespace-nowrap cursor-pointer"
                    >
                      <Download className="w-3 h-3" />
                      JSON
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
};
