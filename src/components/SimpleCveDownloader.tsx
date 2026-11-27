import React, { useEffect, useMemo, useState } from 'react';
import {
  FileSpreadsheet,
  FileJson,
  ShieldCheck,
  RefreshCw,
  CheckCircle2,
  Search,
} from 'lucide-react';

interface CveRiskRecord {
  cveId: string;
  cvssScore: number;
  severity: 'CRITICAL' | 'HIGH' | 'MEDIUM' | 'LOW';
  vendor: string;
  product: string;
  publishedDate: string;
  inCisaKev: boolean;
  summary: string;
  recommendedAction: string;
}

type ThresholdMode = 'at_or_above' | 'at_or_below' | 'all';

interface RiskPreset {
  id: string;
  label: string;
  helper: string;
  mode: ThresholdMode;
  threshold: number;
}

const RISK_PRESETS: RiskPreset[] = [
  {
    id: 'high_and_critical',
    label: 'High & Critical (7.0+)',
    helper: 'Standard risk management baseline',
    mode: 'at_or_above',
    threshold: 7.0,
  },
  {
    id: 'critical_only',
    label: 'Critical Only (9.0+)',
    helper: 'Emergency 24-72h patching focus',
    mode: 'at_or_above',
    threshold: 9.0,
  },
  {
    id: 'strict_4_plus',
    label: 'Strict Policy (4.0+)',
    helper: 'Includes Medium, High & Critical',
    mode: 'at_or_above',
    threshold: 4.0,
  },
  {
    id: 'under_7',
    label: 'Below 7.0 (Medium & Low)',
    helper: 'Routine maintenance watchlist',
    mode: 'at_or_below',
    threshold: 6.9,
  },
  {
    id: 'all_cves',
    label: 'All CVEs (0.0 – 10.0)',
    helper: 'Complete vulnerability inventory',
    mode: 'all',
    threshold: 0.0,
  },
];

export const SimpleCveDownloader: React.FC = () => {
  const [cves, setCves] = useState<CveRiskRecord[]>([]);
  const [sourceLabel, setSourceLabel] = useState<string>('NIST NVD + CISA KEV');
  const [isLoading, setIsLoading] = useState<boolean>(true);
  const [mode, setMode] = useState<ThresholdMode>('at_or_above');
  const [cvssThreshold, setCvssThreshold] = useState<number>(7.0);
  const [onlyExploited, setOnlyExploited] = useState<boolean>(false);
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [downloadNote, setDownloadNote] = useState<string | null>(null);

  const loadCveCatalog = async () => {
    setIsLoading(true);
    try {
      const res = await fetch('/api/live-security/cves');
      if (res.ok) {
        const data = await res.json();
        if (Array.isArray(data.items)) {
          setCves(data.items);
        }
        if (data.source) {
          setSourceLabel(String(data.source));
        }
      }
    } catch {
      // Keep current list on transient fetch error
    } finally {
      setIsLoading(false);
    }
  };

  useEffect(() => {
    void loadCveCatalog();
  }, []);

  const filteredCves = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return cves.filter((item) => {
      if (onlyExploited && !item.inCisaKev) return false;
      if (mode === 'at_or_above' && item.cvssScore < cvssThreshold) return false;
      if (mode === 'at_or_below' && item.cvssScore > cvssThreshold) return false;
      if (q) {
        const hay = `${item.cveId} ${item.vendor} ${item.product} ${item.summary}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });
  }, [cves, mode, cvssThreshold, onlyExploited, searchQuery]);

  const applyPreset = (preset: RiskPreset) => {
    setMode(preset.mode);
    setCvssThreshold(preset.threshold);
    setDownloadNote(null);
  };

  const fileTag =
    mode === 'all'
      ? 'all-scores'
      : mode === 'at_or_above'
      ? `cvss-above-${cvssThreshold.toFixed(1)}`
      : `cvss-below-${cvssThreshold.toFixed(1)}`;

  const handleDownloadCsv = () => {
    const headers = [
      'CVE_ID',
      'CVSS_Score',
      'Severity',
      'Actively_Exploited_CISA_KEV',
      'Vendor',
      'Product',
      'Published_Date',
      'Plain_Summary',
      'Recommended_Action',
    ];
    const escapeCsv = (val: string | number | boolean) =>
      `"${String(val).replace(/"/g, '""')}"`;

    const rows = filteredCves.map((c) =>
      [
        c.cveId,
        c.cvssScore.toFixed(1),
        c.severity,
        c.inCisaKev ? 'Yes' : 'No',
        c.vendor,
        c.product,
        c.publishedDate,
        c.summary,
        c.recommendedAction,
      ]
        .map(escapeCsv)
        .join(',')
    );

    const csv = [headers.join(','), ...rows].join('\n');
    const blob = new Blob([csv], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cves-${fileTag}-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setDownloadNote(
      `Downloaded ${filteredCves.length} CVE records to CSV (${fileTag}).`
    );
  };

  const handleDownloadJson = () => {
    const payload = {
      exportedAt: new Date().toISOString(),
      source: sourceLabel,
      riskFilter: {
        mode,
        cvssThreshold: mode === 'all' ? null : cvssThreshold,
        onlyActivelyExploitedCisaKev: onlyExploited,
      },
      matchedCount: filteredCves.length,
      cves: filteredCves,
    };
    const blob = new Blob([JSON.stringify(payload, null, 2)], {
      type: 'application/json;charset=utf-8;',
    });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `cves-${fileTag}-${new Date().toISOString().slice(0, 10)}.json`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setDownloadNote(
      `Downloaded ${filteredCves.length} CVE records to JSON (${fileTag}).`
    );
  };

  const severityColor = (sev: CveRiskRecord['severity']) => {
    if (sev === 'CRITICAL') return 'text-rose-400';
    if (sev === 'HIGH') return 'text-amber-400';
    if (sev === 'MEDIUM') return 'text-sky-400';
    return 'text-emerald-400';
  };

  return (
    <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
      {/* Friendly Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-slate-950/60 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>Simple CVE &amp; CVSS Risk Exporter</span>
          </h2>
          <p className="text-xs text-slate-400">
            Choose your risk comfort level (CVSS 7.0+ or lower), check the matching vulnerabilities, and download a clean spreadsheet or JSON list in one click.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => void loadCveCatalog()}
            disabled={isLoading}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs text-slate-300 transition-colors disabled:opacity-50"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            <span>Refresh List</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadJson}
            disabled={filteredCves.length === 0}
            className="inline-flex items-center gap-1.5 px-3 py-2 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-700 text-xs font-medium text-slate-100 transition-colors disabled:opacity-40"
          >
            <FileJson className="w-3.5 h-3.5 text-cyan-400" />
            <span>Download JSON ({filteredCves.length})</span>
          </button>

          <button
            type="button"
            onClick={handleDownloadCsv}
            disabled={filteredCves.length === 0}
            className="inline-flex items-center gap-1.5 px-4 py-2 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-bold transition-colors disabled:opacity-40"
          >
            <FileSpreadsheet className="w-3.5 h-3.5" />
            <span>Download CSV ({filteredCves.length})</span>
          </button>
        </div>
      </div>

      {/* Simple 3-Step Controls */}
      <div className="p-5 space-y-4">
        {/* Step 1: One-Click Risk Presets */}
        <div className="space-y-2">
          <div className="text-xs font-medium text-slate-300">
            1. Pick a Risk Management Preset
          </div>
          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-2">
            {RISK_PRESETS.map((preset) => {
              const isSelected =
                mode === preset.mode &&
                (preset.mode === 'all' || Math.abs(cvssThreshold - preset.threshold) < 0.05);
              return (
                <button
                  key={preset.id}
                  type="button"
                  onClick={() => applyPreset(preset)}
                  className={`p-3 rounded-lg border text-left transition-colors ${
                    isSelected
                      ? 'bg-cyan-500/12 border-cyan-500/50 text-slate-100'
                      : 'bg-slate-950/70 border-slate-800 text-slate-300 hover:border-slate-700'
                  }`}
                >
                  <div className="text-xs font-semibold">{preset.label}</div>
                  <div className="text-[11px] text-slate-400 mt-0.5">{preset.helper}</div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Step 2: Optional Fine-Tune Slider + Search */}
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-3 items-center p-3.5 rounded-xl bg-slate-950 border border-slate-800">
          <div className="lg:col-span-5 space-y-1.5">
            <div className="flex items-center justify-between text-xs">
              <span className="text-slate-300 font-medium">2. Custom CVSS Score Threshold</span>
              <span className="font-mono font-bold text-cyan-300 tabular-nums">
                {mode === 'all'
                  ? 'All (0.0 – 10.0)'
                  : mode === 'at_or_above'
                  ? `CVSS ≥ ${cvssThreshold.toFixed(1)}`
                  : `CVSS ≤ ${cvssThreshold.toFixed(1)}`}
              </span>
            </div>
            <input
              type="range"
              min={0}
              max={10}
              step={0.1}
              value={cvssThreshold}
              onChange={(e) => {
                setCvssThreshold(Number(e.target.value));
                if (mode === 'all') setMode('at_or_above');
              }}
              className="w-full accent-cyan-400 cursor-pointer"
            />
          </div>

          <div className="lg:col-span-3 flex items-center gap-1.5 font-mono text-xs">
            <button
              type="button"
              onClick={() => setMode('at_or_above')}
              className={`flex-1 py-1.5 px-2 rounded-md border transition-colors ${
                mode === 'at_or_above'
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Above (≥)
            </button>
            <button
              type="button"
              onClick={() => setMode('at_or_below')}
              className={`flex-1 py-1.5 px-2 rounded-md border transition-colors ${
                mode === 'at_or_below'
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Below (≤)
            </button>
            <button
              type="button"
              onClick={() => setMode('all')}
              className={`py-1.5 px-2.5 rounded-md border transition-colors ${
                mode === 'all'
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                  : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              All
            </button>
          </div>

          <div className="lg:col-span-4 flex flex-wrap sm:flex-nowrap items-center gap-2">
            <div className="relative flex-1 min-w-[140px]">
              <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-1/2 -translate-y-1/2" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Filter vendor or CVE..."
                className="w-full pl-8 pr-2.5 py-1.5 rounded-lg bg-slate-900 border border-slate-800 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
              />
            </div>

            <label className="inline-flex items-center gap-1.5 text-xs text-slate-300 whitespace-nowrap cursor-pointer select-none">
              <input
                type="checkbox"
                checked={onlyExploited}
                onChange={(e) => setOnlyExploited(e.target.checked)}
                className="rounded border-slate-700 bg-slate-900 accent-emerald-400"
              />
              <span>Exploited only</span>
            </label>
          </div>
        </div>

        {downloadNote && (
          <div className="p-3 rounded-lg bg-emerald-950/35 border border-emerald-800/60 text-xs text-emerald-200 flex items-center gap-2">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>{downloadNote}</span>
          </div>
        )}

        {/* Step 3: Clean, Readable Preview Table */}
        <div className="rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
          <div className="px-3.5 py-2 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span>
              Showing <strong className="text-slate-100 tabular-nums">{filteredCves.length}</strong> of{' '}
              <span className="tabular-nums">{cves.length}</span> CVEs ready for download
            </span>
            <span>Source: {sourceLabel}</span>
          </div>

          <div className="overflow-x-auto max-h-72 overflow-y-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead className="sticky top-0 bg-slate-950 border-b border-slate-800 text-[11px] font-mono text-slate-400">
                <tr>
                  <th className="py-2.5 px-3">CVE ID</th>
                  <th className="py-2.5 px-3">CVSS</th>
                  <th className="py-2.5 px-3">Software</th>
                  <th className="py-2.5 px-3">What It Means</th>
                  <th className="py-2.5 px-3">Recommended Fix</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredCves.length === 0 ? (
                  <tr>
                    <td colSpan={5} className="py-8 text-center text-slate-500">
                      No CVEs match your current threshold. Try lowering the score or clicking &ldquo;All CVEs&rdquo;.
                    </td>
                  </tr>
                ) : (
                  filteredCves.map((item) => (
                    <tr key={item.cveId} className="hover:bg-slate-900/60">
                      <td className="py-2.5 px-3 font-mono whitespace-nowrap">
                        <div className="text-cyan-300 font-semibold">{item.cveId}</div>
                        {item.inCisaKev && (
                          <div className="text-[10px] text-rose-400">Actively Exploited</div>
                        )}
                      </td>
                      <td className="py-2.5 px-3 font-mono whitespace-nowrap tabular-nums">
                        <span className={`font-bold ${severityColor(item.severity)}`}>
                          {item.cvssScore.toFixed(1)}
                        </span>
                        <span className="block text-[10px] text-slate-500">{item.severity}</span>
                      </td>
                      <td className="py-2.5 px-3">
                        <div className="text-slate-100 font-medium">{item.vendor}</div>
                        <div className="text-[11px] text-slate-400">{item.product}</div>
                      </td>
                      <td className="py-2.5 px-3 text-slate-300 max-w-xs">{item.summary}</td>
                      <td className="py-2.5 px-3 text-emerald-300/90 max-w-xs">
                        {item.recommendedAction}
                      </td>
                    </tr>
                  ))
                )}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    </div>
  );
};
