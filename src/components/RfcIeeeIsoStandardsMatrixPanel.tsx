import React, { useMemo, useState } from 'react';
import { BookOpen, Check, Copy, Download, Search, ShieldCheck } from 'lucide-react';
import {
  exportStandardsLegalMatrixMarkdown,
  getStandardsSummaryCounts,
  RFC_IEEE_ISO_STANDARDS,
  STANDARDS_BODY_LABELS,
  StandardsBody,
} from '../data/standardsComplianceMatrix';

interface RfcIeeeIsoStandardsMatrixPanelProps {
  defaultBody?: 'ALL' | StandardsBody;
  compact?: boolean;
  title?: string;
  subtitle?: string;
}

export const RfcIeeeIsoStandardsMatrixPanel: React.FC<RfcIeeeIsoStandardsMatrixPanelProps> = ({
  defaultBody = 'ALL',
  compact = false,
  title = 'Normative IETF RFC, IEEE & ISO/IEC Legal Conformance Matrix',
  subtitle = 'Complete mapping of network protocol RFCs, IEEE link/time/OT standards, and ISO/IEC management, forensic, and cryptographic requirements to AegisCore technical controls and statutory obligations.',
}) => {
  const [bodyFilter, setBodyFilter] = useState<'ALL' | StandardsBody>(defaultBody);
  const [searchQuery, setSearchQuery] = useState('');
  const [copied, setCopied] = useState(false);

  const counts = useMemo(() => getStandardsSummaryCounts(), []);

  const filteredStandards = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return RFC_IEEE_ISO_STANDARDS.filter((item) => {
      if (bodyFilter !== 'ALL' && item.body !== bodyFilter) return false;
      if (!q) return true;
      return (
        item.code.toLowerCase().includes(q) ||
        item.title.toLowerCase().includes(q) ||
        item.domain.toLowerCase().includes(q) ||
        item.aegisModule.toLowerCase().includes(q) ||
        item.mandatoryControl.toLowerCase().includes(q) ||
        item.legalBasis.toLowerCase().includes(q)
      );
    });
  }, [bodyFilter, searchQuery]);

  const handleDownloadMatrix = () => {
    const md = exportStandardsLegalMatrixMarkdown();
    const blob = new Blob([md], { type: 'text/markdown;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `AegisCore-RFC-IEEE-ISO-Legal-Matrix-${new Date().toISOString().slice(0, 10)}.md`;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  };

  const handleCopyMatrix = () => {
    if (typeof navigator !== 'undefined' && navigator.clipboard) {
      void navigator.clipboard.writeText(exportStandardsLegalMatrixMarkdown());
    }
    setCopied(true);
    window.setTimeout(() => setCopied(false), 1800);
  };

  return (
    <section
      aria-label="IETF RFC, IEEE, and ISO/IEC Legal Standards Compliance Matrix"
      className="rounded-xl border border-slate-800 bg-slate-950/85 p-5 space-y-4"
    >
      <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-3 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <BookOpen className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <span className="text-cyan-300 font-semibold">
              Normative Technical &amp; Legal Standards Schedule
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono tabular-nums text-slate-300">
              {counts.rfc} IETF RFC · {counts.ieee} IEEE · {counts.iso} ISO/IEC
            </span>
          </div>
          <h3 className="text-sm sm:text-base font-bold text-slate-100">{title}</h3>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">{subtitle}</p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={handleCopyMatrix}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs font-medium text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            {copied ? (
              <Check className="w-3.5 h-3.5 text-emerald-400" />
            ) : (
              <Copy className="w-3.5 h-3.5 text-cyan-400" />
            )}
            <span>{copied ? 'Copied Schedule' : 'Copy Matrix'}</span>
          </button>
          <button
            type="button"
            onClick={handleDownloadMatrix}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg border border-cyan-700/80 bg-cyan-950/60 hover:bg-cyan-900/60 text-xs font-semibold text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Legal Matrix (.md)</span>
          </button>
        </div>
      </div>

      {/* Filter Bar & Search */}
      <div className="flex flex-col md:flex-row md:items-center justify-between gap-3">
        <div className="inline-flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-900 border border-slate-800">
          {(
            [
              { id: 'ALL', label: `All (${counts.total})` },
              { id: 'IETF_RFC', label: `IETF RFC (${counts.rfc})` },
              { id: 'IEEE', label: `IEEE (${counts.ieee})` },
              { id: 'ISO_IEC', label: `ISO/IEC (${counts.iso})` },
            ] as const
          ).map((tab) => (
            <button
              key={tab.id}
              type="button"
              onClick={() => setBodyFilter(tab.id)}
              className={`px-3 py-1.5 rounded-md text-xs font-medium transition-colors cursor-pointer whitespace-nowrap tabular-nums ${
                bodyFilter === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {tab.label}
            </button>
          ))}
        </div>

        <div className="relative w-full md:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter RFC 6811, IEEE 1588, ISO 27037..."
            aria-label="Search RFC, IEEE, and ISO standards"
            className="w-full rounded-lg border border-slate-800 bg-slate-900 pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder-slate-500 focus:border-cyan-500 focus:outline-none"
          />
        </div>
      </div>

      {/* Standards Compliance Table */}
      <div className="border border-slate-800 rounded-lg overflow-hidden">
        <div className={`overflow-x-auto ${compact ? 'max-h-[360px] overflow-y-auto' : ''}`}>
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-900/90 text-[11px] font-mono text-slate-400 sticky top-0 z-10">
                <th className="py-2.5 px-3 font-medium whitespace-nowrap">Standard &amp; Body</th>
                <th className="py-2.5 px-3 font-medium">Specification &amp; Control</th>
                <th className="py-2.5 px-3 font-medium">Mapped AegisCore Module</th>
                <th className="py-2.5 px-3 font-medium">Legal &amp; Regulatory Basis</th>
                <th className="py-2.5 px-3 font-medium text-right">Posture</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {filteredStandards.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 text-center text-slate-400">
                    No RFC, IEEE, or ISO/IEC standard matches "{searchQuery}".
                  </td>
                </tr>
              ) : (
                filteredStandards.map((item) => {
                  const bodyColor =
                    item.body === 'IETF_RFC'
                      ? 'text-cyan-300'
                      : item.body === 'IEEE'
                        ? 'text-amber-300'
                        : 'text-emerald-300';
                  const statusColor =
                    item.status === 'ENFORCED'
                      ? 'text-emerald-400'
                      : item.status === 'AUDIT_READY'
                        ? 'text-cyan-300'
                        : 'text-amber-300';
                  return (
                    <tr key={item.id} className="hover:bg-slate-900/60 transition-colors">
                      <td className="py-2.5 px-3 align-top whitespace-nowrap font-mono">
                        <div className={`font-semibold ${bodyColor}`}>{item.code}</div>
                        <div className="text-[10px] text-slate-500 mt-0.5">
                          {STANDARDS_BODY_LABELS[item.body]} · {item.domain}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 align-top max-w-md">
                        <div className="font-semibold text-slate-100">{item.title}</div>
                        <div className="text-[11px] text-slate-400 mt-0.5 leading-relaxed">
                          {item.mandatoryControl}
                        </div>
                      </td>
                      <td className="py-2.5 px-3 align-top text-slate-300 text-[11px]">
                        {item.aegisModule}
                      </td>
                      <td className="py-2.5 px-3 align-top text-slate-400 text-[11px] font-mono">
                        {item.legalBasis}
                      </td>
                      <td className="py-2.5 px-3 align-top text-right whitespace-nowrap font-mono text-[11px]">
                        <span className={`font-semibold ${statusColor}`}>
                          {item.status === 'AUDIT_READY' ? 'Audit Ready' : item.status === 'ENFORCED' ? 'Enforced' : 'Aligned'}
                        </span>
                      </td>
                    </tr>
                  );
                })
              )}
            </tbody>
          </table>
        </div>
      </div>

      {/* Concise Legal Attribution Footer */}
      <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] text-slate-400 pt-1">
        <span className="inline-flex items-center gap-1.5">
          <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span>
            IETF RFC, IEEE, and ISO/IEC identifiers are referenced solely for technical conformance and legal traceability; formal third-party organizational certification remains Customer responsibility.
          </span>
        </span>
        <span className="font-mono text-slate-500 tabular-nums">
          Showing {filteredStandards.length} of {counts.total} mapped standards
        </span>
      </div>
    </section>
  );
};
