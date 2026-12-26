import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  AlertTriangle,
  ShieldAlert,
  Plus,
  Download,
  FileText,
  Scale,
} from 'lucide-react';
import {
  UsptoPatentDocket,
  UsptoClaimItem,
  auditPatentClaimStatutes,
  buildUsptoProvisionalSpecMarkdown,
} from '../../data/usptoIpData';

interface UsptoClaimArchitectPanelProps {
  dockets: UsptoPatentDocket[];
  selectedDocketId: string;
  onSelectDocket: (docketId: string) => void;
  onUpdateClaimText: (docketId: string, claimNumber: number, nextText: string) => void;
  onAddClaim: (docketId: string, claim: UsptoClaimItem) => void;
  onExportSpecDraft: (docket: UsptoPatentDocket, markdown: string) => void;
}

export const UsptoClaimArchitectPanel: React.FC<UsptoClaimArchitectPanelProps> = ({
  dockets,
  selectedDocketId,
  onSelectDocket,
  onUpdateClaimText,
  onAddClaim,
  onExportSpecDraft,
}) => {
  const activeDocket = useMemo(
    () => dockets.find((d) => d.docketId === selectedDocketId) || dockets[0],
    [dockets, selectedDocketId]
  );

  const [newClaimType, setNewClaimType] = useState<UsptoClaimItem['type']>('DEPENDENT');
  const [newDependsOn, setNewDependsOn] = useState<number>(1);
  const [newClaimText, setNewClaimText] = useState('');
  const [showAddForm, setShowAddForm] = useState(false);

  const auditedClaims = useMemo(() => {
    if (!activeDocket) return [];
    return activeDocket.claims.map((claim) => ({
      claim,
      audit: auditPatentClaimStatutes(claim),
    }));
  }, [activeDocket]);

  const summaryStats = useMemo(() => {
    const total = auditedClaims.length;
    const independent = auditedClaims.filter((c) => c.claim.type !== 'DEPENDENT').length;
    const strong101 = auditedClaims.filter(
      (c) => c.audit.alice101Status === 'STRONG_TECHNICAL_IMPROVEMENT'
    ).length;
    const highAlerts = auditedClaims.reduce(
      (acc, c) => acc + c.audit.issues.filter((i) => i.severity === 'HIGH').length,
      0
    );
    const warnings = auditedClaims.reduce(
      (acc, c) => acc + c.audit.issues.filter((i) => i.severity === 'WARN').length,
      0
    );
    return { total, independent, strong101, highAlerts, warnings };
  }, [auditedClaims]);

  if (!activeDocket) return null;

  const handleCreateClaim = (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = newClaimText.trim();
    if (!trimmed) return;
    const nextNum =
      activeDocket.claims.reduce((max, c) => Math.max(max, c.claimNumber), 0) + 1;
    onAddClaim(activeDocket.docketId, {
      claimNumber: nextNum,
      type: newClaimType,
      dependsOn: newClaimType === 'DEPENDENT' ? newDependsOn : undefined,
      text: trimmed,
    });
    setNewClaimText('');
    setShowAddForm(false);
  };

  return (
    <div className="space-y-6">
      {/* Docket Selector & Top Action Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1 min-w-0">
          <h3 className="text-base font-semibold text-slate-100">
            Claim Architect &amp; Statutory Readiness Audit (35 U.S.C. § 101 / § 112)
          </h3>
          <p className="text-xs text-slate-400">
            Inspect independent and dependent claim sets against MPEP § 2106 (Alice/Mayo Step 2A), § 112(b) definiteness, and § 112(f) means-plus-function triggers.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <select
            aria-label="Select USPTO patent docket"
            value={activeDocket.docketId}
            onChange={(e) => onSelectDocket(e.target.value)}
            className="px-3 py-2 rounded-lg bg-slate-900 border border-slate-700 text-xs text-slate-100 font-mono focus:outline-none focus:border-cyan-500"
          >
            {dockets.map((d) => (
              <option key={d.docketId} value={d.docketId}>
                {d.docketId} — {d.title.slice(0, 48)}
                {d.title.length > 48 ? '…' : ''}
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setShowAddForm((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0 cursor-pointer transition-colors"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>Add Claim</span>
          </button>

          <button
            type="button"
            onClick={() =>
              onExportSpecDraft(activeDocket, buildUsptoProvisionalSpecMarkdown(activeDocket))
            }
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer transition-colors"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Specification Draft</span>
          </button>
        </div>
      </div>

      {/* Claim Set Summary Metrics */}
      <div className="grid grid-cols-2 md:grid-cols-5 gap-3">
        <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800">
          <div className="text-[11px] text-slate-400">Total / Independent</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-slate-100">
            {summaryStats.total} / {summaryStats.independent}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">
            Free limit: 20 total · 3 indep.
          </div>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800">
          <div className="text-[11px] text-slate-400">§ 101 Technical Anchor</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-emerald-400">
            {summaryStats.strong101}/{summaryStats.total}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Alice Step 2A Prong 2</div>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800">
          <div className="text-[11px] text-slate-400">§ 112 Warnings</div>
          <div
            className={`mt-1 text-lg font-semibold font-mono tabular-nums ${
              summaryStats.warnings > 0 ? 'text-amber-400' : 'text-emerald-400'
            }`}
          >
            {summaryStats.warnings}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">Relative terms / preambles</div>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800">
          <div className="text-[11px] text-slate-400">High Statutory Risks</div>
          <div
            className={`mt-1 text-lg font-semibold font-mono tabular-nums ${
              summaryStats.highAlerts > 0 ? 'text-rose-400' : 'text-emerald-400'
            }`}
          >
            {summaryStats.highAlerts}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5">§ 112(f) MPF / Abstract</div>
        </div>
        <div className="p-3.5 rounded-lg bg-slate-900/70 border border-slate-800">
          <div className="text-[11px] text-slate-400">Target Art Unit</div>
          <div className="mt-1 text-lg font-semibold font-mono tabular-nums text-cyan-300">
            AU {activeDocket.artUnit}
          </div>
          <div className="text-[11px] text-slate-500 mt-0.5 truncate" title={activeDocket.techCenter}>
            {activeDocket.techCenter}
          </div>
        </div>
      </div>

      {/* Add Claim Form */}
      {showAddForm && (
        <form
          onSubmit={handleCreateClaim}
          className="p-4 rounded-lg bg-slate-900 border border-slate-700 space-y-3"
        >
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h4 className="text-sm font-semibold text-slate-100">
              Append New Claim to {activeDocket.docketId}
            </h4>
            <div className="flex items-center gap-2 text-xs">
              <label className="text-slate-400">
                Type:
                <select
                  value={newClaimType}
                  onChange={(e) => setNewClaimType(e.target.value as UsptoClaimItem['type'])}
                  className="ml-2 px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100"
                >
                  <option value="DEPENDENT">Dependent Claim (35 U.S.C. § 112(d))</option>
                  <option value="INDEPENDENT_SYSTEM">Independent System Claim</option>
                  <option value="INDEPENDENT_METHOD">Independent Method Claim</option>
                  <option value="INDEPENDENT_CRM">Computer-Readable Medium (Beauregard)</option>
                </select>
              </label>
              {newClaimType === 'DEPENDENT' && (
                <label className="text-slate-400">
                  Depends on Claim:
                  <input
                    type="number"
                    min={1}
                    max={Math.max(1, activeDocket.claims.length)}
                    value={newDependsOn}
                    onChange={(e) => setNewDependsOn(Math.max(1, Number(e.target.value) || 1))}
                    className="ml-2 w-16 px-2 py-1 rounded bg-slate-950 border border-slate-700 text-slate-100 font-mono tabular-nums"
                  />
                </label>
              )}
            </div>
          </div>

          <textarea
            rows={3}
            value={newClaimText}
            onChange={(e) => setNewClaimText(e.target.value)}
            placeholder={
              newClaimType === 'DEPENDENT'
                ? `The system of claim ${newDependsOn}, wherein the kernel packet-filter daemon further commits an ECDSA-P256 signed snapshot to an immutable audit ledger...`
                : 'A non-transitory computer-readable storage medium storing instructions that, when executed by a hardware processor, cause the processor to perform operations comprising: ...'
            }
            className="w-full p-3 rounded-lg bg-slate-950 border border-slate-700 text-xs text-slate-100 font-mono leading-relaxed focus:outline-none focus:border-cyan-500"
          />

          <div className="flex items-center justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-3 py-1.5 rounded-lg border border-slate-700 text-xs text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white cursor-pointer"
            >
              Save Claim &amp; Run Audit
            </button>
          </div>
        </form>
      )}

      {/* Enablement & § 101 Anchor Bar */}
      <div className="p-4 rounded-lg bg-slate-900/50 border border-slate-800 space-y-2 text-xs">
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-slate-400">
          <Scale className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span className="font-semibold text-slate-200">§ 101 Technical Improvement Basis:</span>
          <span className="text-slate-300">{activeDocket.technicalImprovement101}</span>
        </div>
        <div className="flex flex-wrap items-center gap-x-2 gap-y-1 text-[11px] text-slate-400">
          <FileText className="w-3.5 h-3.5 text-slate-500 shrink-0" />
          <span>§ 112(a) Reference Source Modules:</span>
          <span className="font-mono text-cyan-300">
            {activeDocket.mappedAegisModules.join(' · ')}
          </span>
        </div>
      </div>

      {/* Live Editable Claim List & Statutory Findings */}
      <div className="space-y-4">
        {auditedClaims.map(({ claim, audit }) => (
          <div
            key={`${activeDocket.docketId}-claim-${claim.claimNumber}`}
            className="rounded-lg bg-slate-900/60 border border-slate-800 p-4 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800/80">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <span className="font-mono font-bold text-cyan-300 tabular-nums">
                  Claim {claim.claimNumber}
                </span>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className="text-slate-300 font-medium">
                  {claim.type === 'INDEPENDENT_SYSTEM'
                    ? 'Independent System Claim'
                    : claim.type === 'INDEPENDENT_METHOD'
                    ? 'Independent Method Claim'
                    : claim.type === 'INDEPENDENT_CRM'
                    ? 'Independent CRM (Beauregard) Claim'
                    : `Dependent on Claim ${claim.dependsOn ?? 1}`}
                </span>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span className="font-mono text-slate-400 tabular-nums">
                  {audit.wordCount} words
                </span>
              </div>

              <div className="flex items-center gap-1.5 text-xs font-medium">
                {audit.alice101Status === 'STRONG_TECHNICAL_IMPROVEMENT' ? (
                  <>
                    <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400" />
                    <span className="text-emerald-400">§ 101 Technical Anchor Verified</span>
                  </>
                ) : audit.alice101Status === 'NEEDS_HARDWARE_TIE' ? (
                  <>
                    <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
                    <span className="text-amber-400">Strengthen Hardware / Kernel Tie</span>
                  </>
                ) : (
                  <>
                    <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                    <span className="text-rose-400">High § 101 Abstract Risk</span>
                  </>
                )}
              </div>
            </div>

            <textarea
              aria-label={`Edit text for Claim ${claim.claimNumber}`}
              rows={4}
              value={claim.text}
              onChange={(e) =>
                onUpdateClaimText(activeDocket.docketId, claim.claimNumber, e.target.value)
              }
              className="w-full p-3 rounded-lg bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-xs text-slate-200 font-mono leading-relaxed"
            />

            {/* Statutory Audit Findings */}
            <div className="divide-y divide-slate-800/70">
              {audit.issues.map((issue, idx) => (
                <div key={`${issue.code}-${idx}`} className="py-2 first:pt-0 last:pb-0 space-y-0.5 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    {issue.severity === 'PASS' ? (
                      <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                    ) : issue.severity === 'WARN' ? (
                      <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                    ) : (
                      <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                    )}
                    <span
                      className={`font-semibold ${
                        issue.severity === 'PASS'
                          ? 'text-emerald-300'
                          : issue.severity === 'WARN'
                          ? 'text-amber-300'
                          : 'text-rose-300'
                      }`}
                    >
                      {issue.title}
                    </span>
                    <span className="text-slate-600" aria-hidden="true">·</span>
                    <span className="font-mono text-[11px] text-slate-400">{issue.statute}</span>
                  </div>
                  <p className="text-slate-400 pl-5">{issue.detail}</p>
                  {issue.severity !== 'PASS' && (
                    <p className="text-cyan-300/90 pl-5">
                      Recommended fix: {issue.remediation}
                    </p>
                  )}
                </div>
              ))}
            </div>
          </div>
        ))}
      </div>
    </div>
  );
};
