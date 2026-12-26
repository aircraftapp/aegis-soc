import React, { useMemo, useState } from 'react';
import {
  CheckCircle2,
  Clock,
  Download,
  Plus,
  Search,
  ShieldCheck,
} from 'lucide-react';
import {
  IdsTimingWindow,
  OSS_PATENT_GRANT_FTO_MATRIX,
  PriorArtCategory,
  UsptoIdsCitation,
  UsptoPatentDocket,
} from '../../data/usptoIpData';

interface UsptoIdsAndFtoPanelProps {
  citations: UsptoIdsCitation[];
  dockets: UsptoPatentDocket[];
  onAddCitation: (citation: UsptoIdsCitation) => void;
  onToggleSubmitted: (citationId: string) => void;
  onExportIdsPackage: () => void;
}

const CATEGORY_LABELS: Record<PriorArtCategory, string> = {
  US_PATENT: 'U.S. Patent',
  US_PUB: 'U.S. Pre-Grant Pub',
  FOREIGN_PATENT: 'Foreign Patent (EP/WO)',
  NPL_STANDARD: 'Non-Patent Lit (RFC/NIST)',
};

const WINDOW_LABELS: Record<IdsTimingWindow, string> = {
  WINDOW_1_ZERO_FEE: 'Rule 97(b) · $0 Fee Window',
  WINDOW_2_RULE_97C: 'Rule 97(c) · Post-1st OA',
  WINDOW_3_RULE_97D: 'Rule 97(d) · Post-Final OA',
};

export const UsptoIdsAndFtoPanel: React.FC<UsptoIdsAndFtoPanelProps> = ({
  citations,
  dockets,
  onAddCitation,
  onToggleSubmitted,
  onExportIdsPackage,
}) => {
  const [search, setSearch] = useState('');
  const [categoryFilter, setCategoryFilter] = useState<'ALL' | PriorArtCategory>('ALL');
  const [showAddForm, setShowAddForm] = useState(false);

  const [docNumber, setDocNumber] = useState('');
  const [title, setTitle] = useState('');
  const [author, setAuthor] = useState('');
  const [pubDate, setPubDate] = useState('2025-01-15');
  const [category, setCategory] = useState<PriorArtCategory>('US_PATENT');
  const [docketId, setDocketId] = useState(dockets[0]?.docketId || 'AEGIS-PAT-2026-001');
  const [relevance, setRelevance] = useState('');
  const [distinction, setDistinction] = useState('');

  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    return citations.filter((item) => {
      if (categoryFilter !== 'ALL' && item.category !== categoryFilter) return false;
      if (!q) return true;
      return `${item.documentNumber} ${item.title} ${item.authorOrAssignee} ${item.docketIds.join(' ')} ${item.distinctionOverAegisCore}`
        .toLowerCase()
        .includes(q);
    });
  }, [citations, search, categoryFilter]);

  const pendingCount = useMemo(
    () => citations.filter((c) => !c.submittedOnSb08a).length,
    [citations]
  );

  const handleSubmit = (e: React.FormEvent) => {
    e.preventDefault();
    if (!docNumber.trim() || !title.trim()) return;
    onAddCitation({
      id: `IDS-${String(citations.length + 1).padStart(3, '0')}`,
      docketIds: [docketId],
      category,
      documentNumber: docNumber.trim(),
      title: title.trim(),
      authorOrAssignee: author.trim() || 'External Assignee / Author',
      publicationDate: pubDate,
      countryCode: category === 'FOREIGN_PATENT' ? 'EP' : 'US',
      relevanceSummary:
        relevance.trim() || 'Identified during prior-art search and Rule 56 materiality review.',
      distinctionOverAegisCore:
        distinction.trim() ||
        'Does not disclose AegisCore multi-OS kernel enforcement, RFC-8785 deterministic canonicalization, or zero-leak VRF orchestration.',
      timingWindow: 'WINDOW_1_ZERO_FEE',
      submittedOnSb08a: false,
    });
    setDocNumber('');
    setTitle('');
    setAuthor('');
    setRelevance('');
    setDistinction('');
    setShowAddForm(false);
  };

  return (
    <div className="space-y-6">
      {/* Header & Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <h3 className="text-base font-semibold text-slate-100">
            Information Disclosure Statement (Form PTO/SB/08a) &amp; Rule 56 Duty of Candor
          </h3>
          <p className="text-xs text-slate-400">
            Track material U.S. patents, foreign publications, and RFC/NIST standards under 37 C.F.R. § 1.56 &amp; § 1.97 ({pendingCount} citation{pendingCount === 1 ? '' : 's'} pending SB/08a submission).
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => setShowAddForm((v) => !v)}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg border border-slate-700 bg-slate-900 hover:bg-slate-800 text-xs font-medium text-slate-200 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5 text-cyan-400" />
            <span>Add Prior Art Reference</span>
          </button>
          <button
            type="button"
            onClick={onExportIdsPackage}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-xs font-semibold text-white whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Form PTO/SB/08a</span>
          </button>
        </div>
      </div>

      {/* Add Prior Art Form */}
      {showAddForm && (
        <form
          onSubmit={handleSubmit}
          className="p-4 rounded-lg bg-slate-900 border border-slate-700 space-y-3 text-xs"
        >
          <h4 className="text-sm font-semibold text-slate-100">
            Log Material Prior Art Reference (37 C.F.R. § 1.56)
          </h4>
          <div className="grid grid-cols-1 md:grid-cols-3 gap-3">
            <label className="space-y-1 block">
              <span className="text-slate-400">Document / Patent / RFC Number *</span>
              <input
                required
                value={docNumber}
                onChange={(e) => setDocNumber(e.target.value)}
                placeholder="e.g. US 11,902,341 B2 or RFC 9420"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              />
            </label>
            <label className="space-y-1 block">
              <span className="text-slate-400">Category</span>
              <select
                value={category}
                onChange={(e) => setCategory(e.target.value as PriorArtCategory)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
              >
                {Object.entries(CATEGORY_LABELS).map(([k, label]) => (
                  <option key={k} value={k}>
                    {label}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1 block">
              <span className="text-slate-400">Mapped AegisCore Docket</span>
              <select
                value={docketId}
                onChange={(e) => setDocketId(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              >
                {dockets.map((d) => (
                  <option key={d.docketId} value={d.docketId}>
                    {d.docketId}
                  </option>
                ))}
              </select>
            </label>
            <label className="space-y-1 block md:col-span-2">
              <span className="text-slate-400">Reference Title *</span>
              <input
                required
                value={title}
                onChange={(e) => setTitle(e.target.value)}
                placeholder="Title of patent, publication, or technical standard"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
              />
            </label>
            <label className="space-y-1 block">
              <span className="text-slate-400">Publication Date</span>
              <input
                type="date"
                value={pubDate}
                onChange={(e) => setPubDate(e.target.value)}
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100 font-mono"
              />
            </label>
            <label className="space-y-1 block">
              <span className="text-slate-400">Assignee / Author</span>
              <input
                value={author}
                onChange={(e) => setAuthor(e.target.value)}
                placeholder="e.g. IETF / Cisco Systems / NIST"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
              />
            </label>
            <label className="space-y-1 block md:col-span-2">
              <span className="text-slate-400">Technical Distinction Over AegisCore Claims (§ 102 / § 103)</span>
              <input
                value={distinction}
                onChange={(e) => setDistinction(e.target.value)}
                placeholder="Explain why AegisCore claims remain novel and non-obvious over this reference"
                className="w-full px-3 py-2 rounded-lg bg-slate-950 border border-slate-700 text-slate-100"
              />
            </label>
          </div>
          <div className="flex justify-end gap-2">
            <button
              type="button"
              onClick={() => setShowAddForm(false)}
              className="px-3 py-1.5 rounded-lg border border-slate-700 text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              Cancel
            </button>
            <button
              type="submit"
              className="px-4 py-1.5 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-semibold cursor-pointer"
            >
              Add to IDS Ledger
            </button>
          </div>
        </form>
      )}

      {/* Search & Category Filter */}
      <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="relative flex-1 max-w-md">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by patent no., RFC, assignee, or docket..."
            className="w-full pl-8 pr-3 py-2 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-1 p-1 rounded-lg bg-slate-900 border border-slate-800">
          {(['ALL', 'US_PATENT', 'US_PUB', 'FOREIGN_PATENT', 'NPL_STANDARD'] as const).map(
            (cat) => (
              <button
                key={cat}
                type="button"
                onClick={() => setCategoryFilter(cat)}
                className={`px-2.5 py-1 rounded-md text-[11px] font-medium whitespace-nowrap cursor-pointer transition-colors ${
                  categoryFilter === cat
                    ? 'bg-slate-800 text-cyan-300'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {cat === 'ALL' ? 'All Sources' : CATEGORY_LABELS[cat]}
              </button>
            )
          )}
        </div>
      </div>

      {/* IDS Citations Table */}
      <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/40">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] text-slate-400 bg-slate-900/70">
              <th className="py-2.5 px-3 font-medium">Reference &amp; Date</th>
              <th className="py-2.5 px-3 font-medium">Title &amp; § 102/§ 103 Distinction</th>
              <th className="py-2.5 px-3 font-medium">Mapped Dockets</th>
              <th className="py-2.5 px-3 font-medium">37 C.F.R. § 1.97 Window</th>
              <th className="py-2.5 px-3 font-medium text-right">SB/08a Filing</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {filtered.length === 0 ? (
              <tr>
                <td colSpan={5} className="py-8 text-center text-slate-400">
                  No prior art references match your filter.
                </td>
              </tr>
            ) : (
              filtered.map((item) => (
                <tr key={item.id} className="hover:bg-slate-900/60 align-top">
                  <td className="py-3 px-3 whitespace-nowrap">
                    <div className="font-mono font-semibold text-cyan-300">
                      {item.documentNumber}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {CATEGORY_LABELS[item.category]} ·{' '}
                      <span className="font-mono tabular-nums">{item.publicationDate}</span>
                    </div>
                  </td>
                  <td className="py-3 px-3 max-w-md">
                    <div className="font-medium text-slate-100">{item.title}</div>
                    <div className="text-[11px] text-slate-400 mt-0.5">
                      {item.authorOrAssignee}
                    </div>
                    <div className="text-[11px] text-slate-300 mt-1.5">
                      <span className="text-emerald-400 font-medium">Distinction: </span>
                      {item.distinctionOverAegisCore}
                    </div>
                  </td>
                  <td className="py-3 px-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                    {item.docketIds.join(', ')}
                  </td>
                  <td className="py-3 px-3 text-[11px] text-slate-300 whitespace-nowrap">
                    {WINDOW_LABELS[item.timingWindow]}
                  </td>
                  <td className="py-3 px-3 text-right whitespace-nowrap">
                    <button
                      type="button"
                      onClick={() => onToggleSubmitted(item.id)}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-medium cursor-pointer transition-colors ${
                        item.submittedOnSb08a
                          ? 'border-emerald-500/40 bg-emerald-950/40 text-emerald-300 hover:bg-emerald-950/70'
                          : 'border-amber-500/40 bg-amber-950/40 text-amber-300 hover:bg-amber-950/70'
                      }`}
                    >
                      {item.submittedOnSb08a ? (
                        <>
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Filed on SB/08a</span>
                        </>
                      ) : (
                        <>
                          <Clock className="w-3 h-3" />
                          <span>Mark Filed</span>
                        </>
                      )}
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>

      {/* Open-Source Patent Grant & Freedom-to-Operate Boundary Matrix */}
      <div className="space-y-3 pt-2">
        <div className="flex items-center gap-2">
          <ShieldCheck className="w-4 h-4 text-emerald-400" />
          <h4 className="text-sm font-semibold text-slate-100">
            Open-Source Patent Grant &amp; Freedom-to-Operate (FTO) Boundary Matrix
          </h4>
        </div>
        <p className="text-xs text-slate-400">
          Verifies clean-room separation between permissive open-source dependencies (Apache-2.0 Section 3 patent grants, BSD/ISC/MIT) and AegisCore’s proprietary USPTO patent claims, plus human-inventorship compliance under Thaler v. Vidal (Fed. Cir. 2022).
        </p>

        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-900/40">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 text-[11px] text-slate-400 bg-slate-900/70">
                <th className="py-2.5 px-3 font-medium">Upstream Component</th>
                <th className="py-2.5 px-3 font-medium">License</th>
                <th className="py-2.5 px-3 font-medium">Patent Grant Provision</th>
                <th className="py-2.5 px-3 font-medium">Copyleft Risk</th>
                <th className="py-2.5 px-3 font-medium">AegisCore Claim Clean-Room Boundary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {OSS_PATENT_GRANT_FTO_MATRIX.map((row) => (
                <tr key={row.component} className="hover:bg-slate-900/60">
                  <td className="py-2.5 px-3 font-medium text-slate-100 whitespace-nowrap">
                    {row.component}
                  </td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-cyan-300 whitespace-nowrap">
                    {row.license}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{row.expressPatentGrant}</td>
                  <td className="py-2.5 px-3 font-mono text-[11px] text-emerald-400 whitespace-nowrap">
                    {row.copyleftContaminationRisk}
                  </td>
                  <td className="py-2.5 px-3 text-slate-300">{row.aegisClaimBoundary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
