import React, { useMemo, useState } from 'react';
import {
  Camera,
  Check,
  Columns2,
  Download,
  GitCompare,
  History,
  List,
  RotateCcw,
  ShieldCheck,
} from 'lucide-react';
import type { FirewallNode } from '../../types/security';
import {
  computePolicyDiff,
  deterministicSha256Hex,
  PAYMENT_RAIL_LABELS,
  type FinancialInstitutionScope,
  type PolicyRuleLine,
  type PolicySnapshot,
} from '../../data/centralBankOpsData';

interface PolicyDiffRollbackPanelProps {
  firewalls: FirewallNode[];
  institutionScope: FinancialInstitutionScope;
  snapshotsByFirewall: Record<string, PolicySnapshot[]>;
  onCaptureSnapshot: (firewallId: string, snapshot: PolicySnapshot) => void;
  onRollbackSnapshot: (firewallId: string, targetSnapshot: PolicySnapshot, fourEyesApprover: string) => void;
}

export const PolicyDiffRollbackPanel: React.FC<PolicyDiffRollbackPanelProps> = ({
  firewalls,
  institutionScope,
  snapshotsByFirewall,
  onCaptureSnapshot,
  onRollbackSnapshot,
}) => {
  const [selectedFwId, setSelectedFwId] = useState<string>(firewalls[0]?.id || 'fw-openbsd-01');
  const [viewMode, setViewMode] = useState<'side_by_side' | 'unified'>('side_by_side');
  const [showUnchanged, setShowUnchanged] = useState(true);
  const [pendingRollbackId, setPendingRollbackId] = useState<string | null>(null);
  const [fourEyesApprover, setFourEyesApprover] = useState('Dr. Henrik Lindqvist (Deputy CISO)');
  const [captureNote, setCaptureNote] = useState('');
  const [captureTicket, setCaptureTicket] = useState('CHG-CB-2026-9105');
  const [showCaptureForm, setShowCaptureForm] = useState(false);
  const [actionBanner, setActionBanner] = useState<string | null>(null);

  const selectedFw = useMemo(
    () => firewalls.find((f) => f.id === selectedFwId) || firewalls[0],
    [firewalls, selectedFwId]
  );

  const nodeSnapshots = useMemo(() => {
    const list = snapshotsByFirewall[selectedFw?.id || ''] || [];
    if (institutionScope === 'ALL') return list;
    const scoped = list.filter((s) => s.institutionScope === institutionScope);
    return scoped.length > 0 ? scoped : list;
  }, [snapshotsByFirewall, selectedFw, institutionScope]);

  const activeSnapshot = nodeSnapshots[0];
  const [compareFromId, setCompareFromId] = useState<string>('');
  const [compareToId, setCompareToId] = useState<string>('');

  const resolvedTo = useMemo(() => {
    return nodeSnapshots.find((s) => s.id === compareToId) || nodeSnapshots[0];
  }, [nodeSnapshots, compareToId]);

  const resolvedFrom = useMemo(() => {
    const candidate = nodeSnapshots.find((s) => s.id === compareFromId);
    if (candidate && candidate.id !== resolvedTo?.id) return candidate;
    return nodeSnapshots[1] || nodeSnapshots[0];
  }, [nodeSnapshots, compareFromId, resolvedTo]);

  const diffRows = useMemo(() => {
    if (!resolvedFrom || !resolvedTo) return [];
    return computePolicyDiff(resolvedFrom.rules, resolvedTo.rules);
  }, [resolvedFrom, resolvedTo]);

  const diffCounts = useMemo(() => {
    return diffRows.reduce(
      (acc, row) => {
        acc[row.status] += 1;
        return acc;
      },
      { added: 0, removed: 0, modified: 0, unchanged: 0 }
    );
  }, [diffRows]);

  const visibleDiffRows = useMemo(
    () => (showUnchanged ? diffRows : diffRows.filter((r) => r.status !== 'unchanged')),
    [diffRows, showUnchanged]
  );

  const handleCreateSnapshot = (e: React.FormEvent) => {
    e.preventDefault();
    if (!selectedFw || !activeSnapshot) return;
    const nextPatch = nodeSnapshots.length + 1;
    const nextVersion = `v4.14.${nextPatch + 1}`;
    const clonedRules: PolicyRuleLine[] = activeSnapshot.rules.map((r) => ({ ...r }));
    const snapshot: PolicySnapshot = {
      id: `snap-${selectedFw.id}-${Date.now()}`,
      firewallId: selectedFw.id,
      version: nextVersion,
      timestampUtc: new Date().toISOString(),
      changeTicketId: captureTicket.trim() || `CHG-CB-${Date.now().toString().slice(-4)}`,
      author: 'Marcus Chen (Tier-3 SOC Lead)',
      approver: fourEyesApprover.trim() || 'Dr. Henrik Lindqvist (Deputy CISO)',
      institutionScope:
        institutionScope === 'ALL' ? activeSnapshot.institutionScope : institutionScope,
      summary:
        captureNote.trim() ||
        `Live checkpoint captured from ${selectedFw.name} (${selectedFw.activeRulesCount} active kernel rules).`,
      configSha256: deterministicSha256Hex(`${selectedFw.id}:${nextVersion}:${Date.now()}`),
      rules: clonedRules,
    };
    onCaptureSnapshot(selectedFw.id, snapshot);
    setCompareFromId(activeSnapshot.id);
    setCompareToId(snapshot.id);
    setCaptureNote('');
    setShowCaptureForm(false);
    setActionBanner(
      `Captured signed snapshot ${snapshot.version} (${snapshot.changeTicketId}) for ${selectedFw.name}.`
    );
  };

  const handleConfirmRollback = (target: PolicySnapshot) => {
    if (!selectedFw) return;
    onRollbackSnapshot(selectedFw.id, target, fourEyesApprover);
    setPendingRollbackId(null);
    setCompareFromId(activeSnapshot?.id || target.id);
    setCompareToId('');
    setActionBanner(
      `Rolled back ${selectedFw.name} to ${target.version} under Four-Eyes approval by ${fourEyesApprover}.`
    );
  };

  const handleExportDiffJson = () => {
    if (!selectedFw || !resolvedFrom || !resolvedTo) return;
    const payload = {
      exportedAtUtc: new Date().toISOString(),
      firewallNode: {
        id: selectedFw.id,
        name: selectedFw.name,
        ip: selectedFw.ip,
        osVersion: selectedFw.osVersion,
        location: selectedFw.location,
      },
      baselineVersion: resolvedFrom.version,
      targetVersion: resolvedTo.version,
      baselineSha256: resolvedFrom.configSha256,
      targetSha256: resolvedTo.configSha256,
      deltaSummary: diffCounts,
      diffEntries: diffRows,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `policy-diff-${selectedFw.id}-${resolvedFrom.version}-to-${resolvedTo.version}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6" data-testid="policy-diff-rollback-panel">
      {/* Control Header */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            Firewall Policy Diff &amp; Rollback Timeline
          </h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Four-eyes change control across TARGET2, SWIFT Alliance, RBI RTGS, and Core Treasury perimeter nodes.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <label className="sr-only" htmlFor="policy-fw-select">
            Select firewall node
          </label>
          <select
            id="policy-fw-select"
            value={selectedFw?.id || ''}
            onChange={(e) => {
              setSelectedFwId(e.target.value);
              setCompareFromId('');
              setCompareToId('');
              setPendingRollbackId(null);
            }}
            className="bg-slate-900 border border-slate-700 text-slate-100 text-xs font-mono rounded-lg px-3 py-2 focus:outline-none focus:border-cyan-500"
          >
            {firewalls.map((fw) => (
              <option key={fw.id} value={fw.id}>
                {fw.name} ({fw.ip})
              </option>
            ))}
          </select>

          <button
            type="button"
            onClick={() => setShowCaptureForm((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-cyan-500 text-slate-950 hover:bg-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Camera className="w-3.5 h-3.5" />
            Capture Live Snapshot
          </button>

          <button
            type="button"
            onClick={handleExportDiffJson}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-700 text-slate-200 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export Signed Diff
          </button>
        </div>
      </div>

      {actionBanner && (
        <div className="flex items-center justify-between gap-3 px-4 py-2.5 rounded-lg bg-emerald-950/50 border border-emerald-700/60 text-xs text-emerald-200">
          <div className="flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{actionBanner}</span>
          </div>
          <button
            type="button"
            onClick={() => setActionBanner(null)}
            className="text-emerald-300 hover:text-white text-xs font-medium whitespace-nowrap cursor-pointer"
          >
            Dismiss
          </button>
        </div>
      )}

      {showCaptureForm && (
        <form
          onSubmit={handleCreateSnapshot}
          className="p-4 rounded-xl bg-slate-900/90 border border-slate-700 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
        >
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Change Ticket ID</label>
            <input
              type="text"
              value={captureTicket}
              onChange={(e) => setCaptureTicket(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              placeholder="CHG-CB-2026-9105"
            />
          </div>
          <div className="md:col-span-3">
            <label className="block text-xs text-slate-400 mb-1">Four-Eyes Approver</label>
            <input
              type="text"
              value={fourEyesApprover}
              onChange={(e) => setFourEyesApprover(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="md:col-span-4">
            <label className="block text-xs text-slate-400 mb-1">Checkpoint Rationale</label>
            <input
              type="text"
              value={captureNote}
              onChange={(e) => setCaptureNote(e.target.value)}
              placeholder="Pre-TARGET2 liquidity cutoff golden backup..."
              className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <div className="md:col-span-2 flex items-center gap-2">
            <button
              type="submit"
              className="flex-1 px-3 py-2 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 transition-colors whitespace-nowrap cursor-pointer"
            >
              Commit
            </button>
            <button
              type="button"
              onClick={() => setShowCaptureForm(false)}
              className="px-3 py-2 rounded-lg border border-slate-700 text-slate-300 text-xs hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              Cancel
            </button>
          </div>
        </form>
      )}

      {/* Main Split: Revision Timeline + Visual Rule Diff */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {/* Left: Revision Timeline */}
        <div className="xl:col-span-4 rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <History className="w-4 h-4 text-cyan-400" />
              <h3 className="text-sm font-semibold text-slate-100">Policy Snapshot Timeline</h3>
            </div>
            <span className="text-xs font-mono tabular-nums text-slate-400">
              {nodeSnapshots.length} revisions
            </span>
          </div>

          <div className="divide-y divide-slate-800/80">
            {nodeSnapshots.map((snap, idx) => {
              const isLive = idx === 0;
              const isSelectedFrom = resolvedFrom?.id === snap.id;
              const isSelectedTo = resolvedTo?.id === snap.id;
              const isConfirmingRollback = pendingRollbackId === snap.id;

              return (
                <div
                  key={snap.id}
                  className={`p-4 transition-colors ${
                    isSelectedTo || isSelectedFrom ? 'bg-slate-800/40' : 'hover:bg-slate-800/20'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <div className="flex items-center gap-2 text-xs">
                      <span className="font-mono font-semibold text-slate-100 tabular-nums">
                        {snap.version}
                      </span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="font-mono text-slate-400">{snap.changeTicketId}</span>
                      {isLive && (
                        <>
                          <span className="text-slate-600" aria-hidden="true">·</span>
                          <span className="font-medium text-emerald-400">Live Active</span>
                        </>
                      )}
                      {snap.isRollback && (
                        <>
                          <span className="text-slate-600" aria-hidden="true">·</span>
                          <span className="font-medium text-amber-400">Rollback</span>
                        </>
                      )}
                    </div>
                    <span className="text-[11px] font-mono tabular-nums text-slate-500">
                      {snap.rules.length} rules
                    </span>
                  </div>

                  <p className="text-xs text-slate-300 mt-1.5 leading-relaxed">{snap.summary}</p>

                  <div className="mt-2 text-[11px] text-slate-400 space-y-0.5">
                    <div>
                      Author: <span className="text-slate-300">{snap.author}</span>
                    </div>
                    <div>
                      Approver: <span className="text-slate-300">{snap.approver}</span>
                    </div>
                    <div className="font-mono tabular-nums text-slate-500">
                      {new Date(snap.timestampUtc).toISOString().replace('T', ' ').slice(0, 19)} UTC · SHA-256 {snap.configSha256.slice(0, 12)}
                    </div>
                  </div>

                  <div className="mt-3 flex flex-wrap items-center gap-2">
                    <button
                      type="button"
                      onClick={() => setCompareFromId(snap.id)}
                      className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                        isSelectedFrom
                          ? 'bg-amber-500/20 text-amber-200 border border-amber-500/40'
                          : 'text-slate-300 border border-slate-700 hover:bg-slate-800'
                      }`}
                    >
                      Base {isSelectedFrom ? '(A)' : ''}
                    </button>
                    <button
                      type="button"
                      onClick={() => setCompareToId(snap.id)}
                      className={`px-2.5 py-1 rounded text-[11px] font-medium transition-colors whitespace-nowrap cursor-pointer ${
                        isSelectedTo
                          ? 'bg-cyan-500/20 text-cyan-200 border border-cyan-500/40'
                          : 'text-slate-300 border border-slate-700 hover:bg-slate-800'
                      }`}
                    >
                      Target {isSelectedTo ? '(B)' : ''}
                    </button>

                    {!isLive && (
                      <button
                        type="button"
                        onClick={() =>
                          setPendingRollbackId(isConfirmingRollback ? null : snap.id)
                        }
                        className="ml-auto inline-flex items-center gap-1 px-2.5 py-1 rounded text-[11px] font-semibold text-rose-200 border border-rose-500/40 hover:bg-rose-950/60 transition-colors whitespace-nowrap cursor-pointer"
                      >
                        <RotateCcw className="w-3 h-3" />
                        Rollback
                      </button>
                    )}
                  </div>

                  {isConfirmingRollback && (
                    <div className="mt-3 p-3 rounded-lg bg-rose-950/40 border border-rose-800/70 space-y-2">
                      <p className="text-xs text-rose-200">
                        Confirm four-eyes rollback to <span className="font-mono font-semibold">{snap.version}</span> on {selectedFw?.name}?
                      </p>
                      <input
                        type="text"
                        value={fourEyesApprover}
                        onChange={(e) => setFourEyesApprover(e.target.value)}
                        aria-label="Four-eyes rollback approver"
                        className="w-full bg-slate-950 border border-rose-800/80 rounded px-2.5 py-1.5 text-xs text-slate-100 focus:outline-none"
                      />
                      <div className="flex items-center gap-2">
                        <button
                          type="button"
                          onClick={() => handleConfirmRollback(snap)}
                          className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-rose-500 text-white text-xs font-semibold hover:bg-rose-400 transition-colors whitespace-nowrap cursor-pointer"
                        >
                          <Check className="w-3.5 h-3.5" />
                          Execute Rollback
                        </button>
                        <button
                          type="button"
                          onClick={() => setPendingRollbackId(null)}
                          className="px-3 py-1.5 rounded border border-slate-700 text-slate-300 text-xs hover:bg-slate-800 whitespace-nowrap cursor-pointer"
                        >
                          Cancel
                        </button>
                      </div>
                    </div>
                  )}
                </div>
              );
            })}
          </div>
        </div>

        {/* Right: Side-by-Side / Unified Rule Diff Inspector */}
        <div className="xl:col-span-8 rounded-xl bg-slate-900/70 border border-slate-800 overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2 text-xs">
              <GitCompare className="w-4 h-4 text-cyan-400 shrink-0" />
              <span className="font-semibold text-slate-100">Rule Comparison</span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="font-mono text-amber-300 tabular-nums">
                A: {resolvedFrom?.version}
              </span>
              <span className="text-slate-500">→</span>
              <span className="font-mono text-cyan-300 tabular-nums">
                B: {resolvedTo?.version}
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span className="font-mono tabular-nums text-emerald-400">
                +{diffCounts.added} added
              </span>
              <span className="text-slate-600" aria-hidden="true">/</span>
              <span className="font-mono tabular-nums text-rose-400">
                -{diffCounts.removed} removed
              </span>
              <span className="text-slate-600" aria-hidden="true">/</span>
              <span className="font-mono tabular-nums text-amber-400">
                ~{diffCounts.modified} modified
              </span>
            </div>

            <div className="flex items-center gap-2">
              <label className="inline-flex items-center gap-1.5 text-xs text-slate-400 cursor-pointer">
                <input
                  type="checkbox"
                  checked={showUnchanged}
                  onChange={(e) => setShowUnchanged(e.target.checked)}
                  className="rounded border-slate-700 bg-slate-950 text-cyan-500"
                />
                Show unchanged
              </label>

              <div className="flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800">
                <button
                  type="button"
                  onClick={() => setViewMode('side_by_side')}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    viewMode === 'side_by_side'
                      ? 'bg-slate-800 text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <Columns2 className="w-3.5 h-3.5" />
                  Side by Side
                </button>
                <button
                  type="button"
                  onClick={() => setViewMode('unified')}
                  className={`inline-flex items-center gap-1 px-2.5 py-1 rounded-md text-xs font-medium transition-colors whitespace-nowrap cursor-pointer ${
                    viewMode === 'unified'
                      ? 'bg-slate-800 text-slate-100'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  <List className="w-3.5 h-3.5" />
                  Unified
                </button>
              </div>
            </div>
          </div>

          {visibleDiffRows.length === 0 ? (
            <div className="p-10 text-center text-sm text-slate-400">
              No policy differences between {resolvedFrom?.version} and {resolvedTo?.version}.
            </div>
          ) : viewMode === 'side_by_side' ? (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] text-slate-400">
                    <th className="py-2.5 px-3 font-medium w-28">Rule ID</th>
                    <th className="py-2.5 px-3 font-medium">
                      Baseline ({resolvedFrom?.version})
                    </th>
                    <th className="py-2.5 px-3 font-medium border-l border-slate-800">
                      Target ({resolvedTo?.version})
                    </th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {visibleDiffRows.map((entry) => {
                    const rowTone =
                      entry.status === 'added'
                        ? 'bg-emerald-950/25'
                        : entry.status === 'removed'
                        ? 'bg-rose-950/25'
                        : entry.status === 'modified'
                        ? 'bg-amber-950/20'
                        : '';
                    return (
                      <tr key={entry.ruleId} className={rowTone}>
                        <td className="py-3 px-3 align-top font-mono">
                          <div className="text-slate-100 font-semibold">{entry.ruleId}</div>
                          <div
                            className={`text-[11px] mt-0.5 ${
                              entry.status === 'added'
                                ? 'text-emerald-400'
                                : entry.status === 'removed'
                                ? 'text-rose-400'
                                : entry.status === 'modified'
                                ? 'text-amber-400'
                                : 'text-slate-500'
                            }`}
                          >
                            {entry.status === 'added'
                              ? 'Added'
                              : entry.status === 'removed'
                              ? 'Removed'
                              : entry.status === 'modified'
                              ? `Changed: ${entry.changedFields?.join(', ')}`
                              : 'Unchanged'}
                          </div>
                        </td>
                        <td className="py-3 px-3 align-top">
                          {entry.before ? (
                            <div className="space-y-1">
                              <div className="font-mono text-slate-200 tabular-nums">
                                <span
                                  className={
                                    entry.before.action === 'DENY'
                                      ? 'text-rose-400 font-semibold'
                                      : entry.before.action === 'INSPECT_MTLS'
                                      ? 'text-cyan-400 font-semibold'
                                      : 'text-emerald-400 font-semibold'
                                  }
                                >
                                  {entry.before.action}
                                </span>{' '}
                                {entry.before.protocol} {entry.before.source} → {entry.before.destination}:{entry.before.port}
                              </div>
                              <div className="text-[11px] text-slate-400">
                                {PAYMENT_RAIL_LABELS[entry.before.enclave]} · {entry.before.comment}
                              </div>
                            </div>
                          ) : (
                            <span className="text-slate-600 font-mono">— not present —</span>
                          )}
                        </td>
                        <td className="py-3 px-3 align-top border-l border-slate-800/80">
                          {entry.after ? (
                            <div className="space-y-1">
                              <div className="font-mono text-slate-100 tabular-nums">
                                <span
                                  className={
                                    entry.after.action === 'DENY'
                                      ? 'text-rose-400 font-semibold'
                                      : entry.after.action === 'INSPECT_MTLS'
                                      ? 'text-cyan-400 font-semibold'
                                      : 'text-emerald-400 font-semibold'
                                  }
                                >
                                  {entry.after.action}
                                </span>{' '}
                                {entry.after.protocol} {entry.after.source} → {entry.after.destination}:{entry.after.port}
                              </div>
                              <div className="text-[11px] text-slate-400">
                                {PAYMENT_RAIL_LABELS[entry.after.enclave]} · {entry.after.comment}
                              </div>
                            </div>
                          ) : (
                            <span className="text-rose-400/80 font-mono">— removed in target —</span>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          ) : (
            <div className="divide-y divide-slate-800/70 font-mono text-xs">
              {visibleDiffRows.map((entry) => (
                <div key={entry.ruleId} className="px-4 py-2.5 space-y-1">
                  {entry.before && (entry.status === 'removed' || entry.status === 'modified') && (
                    <div className="px-2.5 py-1.5 rounded bg-rose-950/40 text-rose-200 tabular-nums">
                      - {entry.ruleId} | {entry.before.action} {entry.before.protocol} {entry.before.source} → {entry.before.destination}:{entry.before.port} ({entry.before.comment})
                    </div>
                  )}
                  {entry.after && (entry.status === 'added' || entry.status === 'modified') && (
                    <div className="px-2.5 py-1.5 rounded bg-emerald-950/40 text-emerald-200 tabular-nums">
                      + {entry.ruleId} | {entry.after.action} {entry.after.protocol} {entry.after.source} → {entry.after.destination}:{entry.after.port} ({entry.after.comment})
                    </div>
                  )}
                  {entry.status === 'unchanged' && entry.after && (
                    <div className="px-2.5 py-1 text-slate-400 tabular-nums">
                      &nbsp; {entry.ruleId} | {entry.after.action} {entry.after.protocol} {entry.after.source} → {entry.after.destination}:{entry.after.port}
                    </div>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>
    </div>
  );
};
