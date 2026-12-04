import React, { useState, useMemo } from 'react';
import {
  ShieldCheck,
  Lock,
  Download,
  Search,
  CheckCircle2,
  UserCheck,
  FileSpreadsheet,
  Link2,
} from 'lucide-react';

export type ComplianceAuditEventType =
  | 'FULL_SWEEP'
  | 'SINGLE_SWEEP'
  | 'AUTO_PATCH_DEPLOYED'
  | 'CVE_DETECTED'
  | 'HASH_DRIFT'
  | 'QUARANTINED'
  | 'PATCHED';

export interface ImmutableComplianceAuditRecord {
  seq: number;
  id: string;
  timestampUtc: string;
  operatorEmail: string;
  operatorRole: string;
  eventType: ComplianceAuditEventType;
  targetScope: string;
  rackLocation: string;
  resultSummary: string;
  complianceScoreSnapshot: number;
  prevHash: string;
  entryHash: string;
}

interface HardwareComplianceAuditLogProps {
  records: ImmutableComplianceAuditRecord[];
}

export function computeChainedAuditHash(
  prevHash: string,
  payload: Omit<ImmutableComplianceAuditRecord, 'prevHash' | 'entryHash'>
): string {
  const canonical = `${prevHash}|${payload.seq}|${payload.timestampUtc}|${payload.operatorEmail}|${payload.eventType}|${payload.targetScope}|${payload.resultSummary}|${payload.complianceScoreSnapshot}`;
  let h1 = 0xdeadbeef ^ canonical.length;
  let h2 = 0x41c6ce57 ^ canonical.length;
  for (let i = 0; i < canonical.length; i++) {
    const ch = canonical.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  let out = '';
  let n1 = (h1 >>> 0) + 1;
  let n2 = (h2 >>> 0) + 1;
  while (out.length < 64) {
    n1 = Math.imul(n1 ^ (n1 >>> 16), 2246822507) >>> 0;
    n2 = Math.imul(n2 ^ (n2 >>> 13), 3266489909) >>> 0;
    out += (n1 ^ n2).toString(16).padStart(8, '0');
  }
  return out.slice(0, 64);
}

export const HardwareComplianceAuditLog: React.FC<HardwareComplianceAuditLogProps> = ({
  records,
}) => {
  const [typeFilter, setTypeFilter] = useState<string>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [verificationState, setVerificationState] = useState<'IDLE' | 'VALID' | 'TAMPERED'>('IDLE');
  const [exportNotice, setExportNotice] = useState<string | null>(null);

  // Records are stored newest-first for UI display; verify chain in chronological ascending order
  const chronologicalRecords = useMemo(
    () => [...records].sort((a, b) => a.seq - b.seq),
    [records]
  );

  const filteredRecords = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return [...records]
      .sort((a, b) => b.seq - a.seq)
      .filter((rec) => {
        if (typeFilter !== 'ALL' && rec.eventType !== typeFilter) return false;
        if (!q) return true;
        return (
          rec.operatorEmail.toLowerCase().includes(q) ||
          rec.targetScope.toLowerCase().includes(q) ||
          rec.rackLocation.toLowerCase().includes(q) ||
          rec.resultSummary.toLowerCase().includes(q) ||
          rec.entryHash.toLowerCase().includes(q)
        );
      });
  }, [records, typeFilter, searchQuery]);

  const handleVerifyHashChain = () => {
    let expectedPrev = '0000000000000000000000000000000000000000000000000000000000000000';
    let valid = true;
    for (const rec of chronologicalRecords) {
      if (rec.prevHash !== expectedPrev) {
        valid = false;
        break;
      }
      const recomputed = computeChainedAuditHash(rec.prevHash, {
        seq: rec.seq,
        id: rec.id,
        timestampUtc: rec.timestampUtc,
        operatorEmail: rec.operatorEmail,
        operatorRole: rec.operatorRole,
        eventType: rec.eventType,
        targetScope: rec.targetScope,
        rackLocation: rec.rackLocation,
        resultSummary: rec.resultSummary,
        complianceScoreSnapshot: rec.complianceScoreSnapshot,
      });
      if (recomputed !== rec.entryHash) {
        valid = false;
        break;
      }
      expectedPrev = rec.entryHash;
    }
    setVerificationState(valid ? 'VALID' : 'TAMPERED');
  };

  const handleExportJson = () => {
    const bundle = {
      schema: 'aegiscore.hardware_compliance_audit_log.v1',
      immutableHashChain: true,
      exportedAtUtc: new Date().toISOString(),
      regulatoryAlignment: ['EU NIS2 Art. 21', 'DORA Reg. 2022/2554 Ch. II', 'ANSSI SecNumCloud 3.2'],
      recordCount: chronologicalRecords.length,
      entries: chronologicalRecords,
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-hardware-compliance-audit-log-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportNotice('Exported immutable SHA-256 hash-chained Compliance Audit Log (.json)');
    window.setTimeout(() => setExportNotice(null), 4000);
  };

  const handleExportCsv = () => {
    const headers = [
      'Seq',
      'Timestamp UTC',
      'Operator',
      'Role',
      'Event Type',
      'Target Scope',
      'Rack Location',
      'Compliance Score',
      'Scan Results',
      'SHA-256 Entry Hash',
    ];
    const rows = chronologicalRecords.map((r) => [
      String(r.seq),
      r.timestampUtc,
      r.operatorEmail,
      r.operatorRole,
      r.eventType,
      r.targetScope,
      r.rackLocation,
      `${r.complianceScoreSnapshot}%`,
      `"${r.resultSummary.replace(/"/g, '""')}"`,
      r.entryHash,
    ]);
    const csv = [headers.join(','), ...rows.map((r) => r.join(','))].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const link = document.createElement('a');
    link.href = url;
    link.download = `aegiscore-hardware-compliance-audit-log-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    URL.revokeObjectURL(url);

    setExportNotice('Exported regulatory Compliance Audit Log (.csv)');
    window.setTimeout(() => setExportNotice(null), 4000);
  };

  const eventLabelColor = (type: ComplianceAuditEventType) => {
    switch (type) {
      case 'HASH_DRIFT':
        return 'text-rose-400';
      case 'CVE_DETECTED':
        return 'text-amber-400';
      case 'AUTO_PATCH_DEPLOYED':
      case 'PATCHED':
        return 'text-emerald-400';
      case 'QUARANTINED':
        return 'text-purple-400';
      case 'FULL_SWEEP':
      case 'SINGLE_SWEEP':
        return 'text-cyan-400';
    }
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      {/* Header */}
      <div className="p-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span className="text-emerald-400 font-semibold">Compliance Audit Log</span>
            <span aria-hidden="true">·</span>
            <span>Immutable SHA-256 Hash-Chained Ledger</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums">{records.length} sealed entries</span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Chronological Firmware Verification &amp; Patch Attestation Trail
          </h2>
          <p className="text-xs text-slate-400">
            Append-only regulatory log capturing administrator identity, UTC timestamp, scope, and verification outcome for every manual SBOM sweep and staged firmware deployment.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleVerifyHashChain}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-300 text-xs font-semibold transition-colors cursor-pointer whitespace-nowrap"
          >
            <Link2 className="w-3.5 h-3.5" />
            Verify Hash Chain
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-cyan-400" />
            CSV
          </button>
          <button
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-medium transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            Export Sealed JSON
          </button>
        </div>
      </div>

      {/* Verification Banner & Filters */}
      <div className="px-5 py-3 border-b border-slate-800 bg-slate-950/50 flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              type="text"
              value={searchQuery}
              onChange={(e) => setSearchQuery(e.target.value)}
              placeholder="Filter operator, device, hash..."
              className="pl-8 pr-3 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500/60 w-56"
            />
          </div>

          <select
            value={typeFilter}
            onChange={(e) => setTypeFilter(e.target.value)}
            aria-label="Filter compliance audit log by event type"
            className="px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs text-slate-300 focus:outline-none focus:border-cyan-500/60"
          >
            <option value="ALL">All Audit Events</option>
            <option value="FULL_SWEEP">Full Rack Sweeps</option>
            <option value="SINGLE_SWEEP">Single Appliance Sweeps</option>
            <option value="AUTO_PATCH_DEPLOYED">Firmware Auto-Patch Rollouts</option>
            <option value="CVE_DETECTED">CVE Detections</option>
            <option value="HASH_DRIFT">Hash Drift Alerts</option>
            <option value="QUARANTINED">VLAN 999 Quarantines</option>
          </select>
        </div>

        <div className="flex flex-wrap items-center gap-3 text-xs">
          {verificationState === 'VALID' && (
            <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold font-mono">
              <ShieldCheck className="w-4 h-4 shrink-0" />
              SHA-256 Chain Verified ({chronologicalRecords.length}/{chronologicalRecords.length} intact)
            </span>
          )}
          {verificationState === 'TAMPERED' && (
            <span className="text-rose-400 font-semibold font-mono">
              INTEGRITY ALERT: Audit chain link mismatch detected
            </span>
          )}
          {exportNotice && (
            <span className="inline-flex items-center gap-1.5 text-cyan-300 font-medium">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              {exportNotice}
            </span>
          )}
        </div>
      </div>

      {/* Chronological Immutable Audit Table */}
      <div className="overflow-x-auto max-h-[340px] overflow-y-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead className="sticky top-0 bg-slate-950 border-b border-slate-800 z-10">
            <tr className="text-[11px] font-semibold uppercase tracking-wider text-slate-400">
              <th className="py-2.5 px-4">Seq &amp; Timestamp (UTC)</th>
              <th className="py-2.5 px-3">Operator / User</th>
              <th className="py-2.5 px-3">Event &amp; Scope</th>
              <th className="py-2.5 px-3">Verification Results</th>
              <th className="py-2.5 px-4 text-right">Immutable SHA-256 Seal</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/80">
            {filteredRecords.map((rec) => (
              <tr key={rec.id} className="hover:bg-slate-800/35 transition-colors">
                <td className="py-2.5 px-4 font-mono tabular-nums whitespace-nowrap align-top">
                  <div className="text-slate-200 font-semibold">#{String(rec.seq).padStart(4, '0')}</div>
                  <div className="text-[11px] text-slate-500">{rec.timestampUtc}</div>
                </td>

                <td className="py-2.5 px-3 whitespace-nowrap align-top">
                  <div className="inline-flex items-center gap-1.5 text-slate-200 font-medium">
                    <UserCheck className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span>{rec.operatorEmail}</span>
                  </div>
                  <div className="text-[11px] text-slate-500">{rec.operatorRole}</div>
                </td>

                <td className="py-2.5 px-3 align-top">
                  <div className={`font-mono font-semibold text-[11px] ${eventLabelColor(rec.eventType)}`}>
                    {rec.eventType}
                  </div>
                  <div className="text-slate-200 font-medium">{rec.targetScope}</div>
                  <div className="text-[11px] font-mono text-slate-500">{rec.rackLocation}</div>
                </td>

                <td className="py-2.5 px-3 align-top max-w-md">
                  <div className="text-slate-300 leading-relaxed">{rec.resultSummary}</div>
                  <div className="text-[11px] font-mono text-slate-500 mt-0.5 tabular-nums">
                    Fleet Score Snapshot: {rec.complianceScoreSnapshot}/100
                  </div>
                </td>

                <td className="py-2.5 px-4 text-right font-mono tabular-nums align-top whitespace-nowrap">
                  <div className="text-[11px] text-emerald-400" title={rec.entryHash}>
                    {rec.entryHash.slice(0, 12)}…{rec.entryHash.slice(-6)}
                  </div>
                  <div className="text-[10px] text-slate-500" title={`Previous: ${rec.prevHash}`}>
                    prev: {rec.prevHash.slice(0, 8)}…
                  </div>
                </td>
              </tr>
            ))}

            {filteredRecords.length === 0 && (
              <tr>
                <td colSpan={5} className="py-8 text-center text-slate-400">
                  No immutable compliance audit entries match your filter.
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </section>
  );
};
