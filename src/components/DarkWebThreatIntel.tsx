import React, { useState, useEffect, useCallback } from 'react';
import {
  Eye,
  Search,
  RefreshCw,
  ExternalLink,
  AlertTriangle,
  ShieldAlert,
  ShieldCheck,
  Download,
  Plus,
  X,
  KeyRound,
  Server,
  Globe,
  CheckCircle2,
  Loader2,
} from 'lucide-react';

interface GroundedSource {
  title: string;
  uri: string;
  domain: string;
}

interface DarkWebSearchResult {
  scannedAtUtc: string;
  model: string;
  targets: string[];
  focus: 'all' | 'infrastructure' | 'credentials' | 'ransomware';
  customQuery: string;
  summaryMarkdown: string;
  sources: GroundedSource[];
  searchQueries: string[];
}

interface WatchlistComponent {
  id: string;
  label: string;
  category: 'INFRASTRUCTURE' | 'CREDENTIAL_DOMAIN' | 'OT_MARITIME';
  defaultEnabled: boolean;
}

const DEFAULT_WATCHLIST: WatchlistComponent[] = [
  { id: 'w-panos', label: 'Palo Alto PAN-OS', category: 'INFRASTRUCTURE', defaultEnabled: true },
  { id: 'w-forti', label: 'Fortinet FortiOS FortiManager', category: 'INFRASTRUCTURE', defaultEnabled: true },
  { id: 'w-cisco', label: 'Cisco ASA FTD', category: 'INFRASTRUCTURE', defaultEnabled: true },
  { id: 'w-openbsd', label: 'OpenBSD PF OpenSSH', category: 'INFRASTRUCTURE', defaultEnabled: true },
  { id: 'w-siemens', label: 'Siemens SCALANCE ECDIS', category: 'OT_MARITIME', defaultEnabled: true },
  { id: 'w-thales', label: 'Open-Source HSM (Nitrokey NetHSM / CrypTech)', category: 'INFRASTRUCTURE', defaultEnabled: false },
  { id: 'w-satcom', label: 'Maritime VSAT SATCOM GCF SCF', category: 'OT_MARITIME', defaultEnabled: false },
  { id: 'w-creds', label: 'Enterprise VPN SSO infostealer credentials', category: 'CREDENTIAL_DOMAIN', defaultEnabled: true },
];

export const DarkWebThreatIntel: React.FC = () => {
  const [watchlist, setWatchlist] = useState<WatchlistComponent[]>(DEFAULT_WATCHLIST);
  const [selectedIds, setSelectedIds] = useState<string[]>(
    DEFAULT_WATCHLIST.filter((w) => w.defaultEnabled).map((w) => w.id)
  );
  const [newWatchItem, setNewWatchItem] = useState('');
  const [focus, setFocus] = useState<'all' | 'infrastructure' | 'credentials' | 'ransomware'>('all');
  const [customQuery, setCustomQuery] = useState('');
  const [isSearching, setIsSearching] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<DarkWebSearchResult | null>(null);
  const [history, setHistory] = useState<DarkWebSearchResult[]>([]);

  const executeGoogleSearchScan = useCallback(
    async (overrideFocus?: typeof focus) => {
      const activeTargets = watchlist
        .filter((item) => selectedIds.includes(item.id))
        .map((item) => item.label);

      if (activeTargets.length === 0 && !customQuery.trim()) {
        setErrorMsg('Select at least one enterprise infrastructure component or enter a search query.');
        return;
      }

      setIsSearching(true);
      setErrorMsg(null);
      const effectiveFocus = overrideFocus ?? focus;

      try {
        const res = await fetch('/api/darkweb-intel/search', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({
            targets: activeTargets,
            focus: effectiveFocus,
            customQuery: customQuery.trim(),
          }),
        });
        const data = await res.json();
        if (!res.ok) {
          setErrorMsg(data?.error || `Search request failed (HTTP ${res.status}).`);
          return;
        }
        setResult(data);
        setHistory((prev) => [data, ...prev.slice(0, 4)]);
      } catch {
        setErrorMsg('Network error reaching the Google Search threat intelligence endpoint.');
      } finally {
        setIsSearching(false);
      }
    },
    [watchlist, selectedIds, focus, customQuery]
  );

  // Run an initial live Google Search aggregation on first load
  useEffect(() => {
    void executeGoogleSearchScan('all');
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const toggleWatchlistItem = (id: string) => {
    setSelectedIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
  };

  const handleAddWatchItem = (e: React.FormEvent) => {
    e.preventDefault();
    const cleaned = newWatchItem.trim();
    if (!cleaned || cleaned.length < 2) return;
    const newId = `w-custom-${Date.now()}`;
    const nextItem: WatchlistComponent = {
      id: newId,
      label: cleaned.slice(0, 80),
      category: cleaned.includes('.') || cleaned.includes('@') ? 'CREDENTIAL_DOMAIN' : 'INFRASTRUCTURE',
      defaultEnabled: true,
    };
    setWatchlist((prev) => [...prev, nextItem]);
    setSelectedIds((prev) => [...prev, newId]);
    setNewWatchItem('');
  };

  const handleRemoveCustomItem = (id: string) => {
    setWatchlist((prev) => prev.filter((w) => w.id !== id));
    setSelectedIds((prev) => prev.filter((x) => x !== id));
  };

  const handleExportBrief = () => {
    if (!result) return;
    const blob = new Blob([JSON.stringify(result, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `darkweb-threat-intel-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  // Safe React rendering of structured Markdown lines (zero dangerouslySetInnerHTML)
  const renderSafeMarkdown = (text: string) => {
    const lines = text.split('\n');
    return lines.map((rawLine, idx) => {
      const line = rawLine.trim();
      if (!line) return <div key={idx} className="h-2" />;
      if (line.startsWith('### ')) {
        return (
          <h4
            key={idx}
            className="text-xs font-mono font-bold uppercase tracking-wide text-cyan-300 pt-3 pb-1 border-b border-slate-800"
          >
            {line.replace(/^###\s+/, '')}
          </h4>
        );
      }
      if (line.startsWith('## ')) {
        return (
          <h3 key={idx} className="text-sm font-bold text-slate-100 pt-3">
            {line.replace(/^##\s+/, '')}
          </h3>
        );
      }
      if (line.startsWith('- ') || line.startsWith('* ') || /^\d+\.\s/.test(line)) {
        const cleanBullet = line.replace(/^([-*]|\d+\.)\s+/, '').replace(/\*\*/g, '');
        return (
          <div key={idx} className="flex items-start gap-2 text-xs text-slate-300 leading-relaxed pl-1">
            <span className="text-rose-400 font-mono shrink-0">›</span>
            <span>{cleanBullet}</span>
          </div>
        );
      }
      return (
        <p key={idx} className="text-xs text-slate-300 leading-relaxed">
          {line.replace(/\*\*/g, '')}
        </p>
      );
    });
  };

  return (
    <div className="space-y-6 font-sans">
      {/* Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div className="flex items-start gap-3">
            <div className="p-2.5 rounded-xl bg-rose-950/70 border border-rose-800/80 text-rose-400 shrink-0">
              <Eye className="w-5 h-5" />
            </div>
            <div>
              <h1 className="text-xl font-bold text-slate-100">
                Dark Web Threat Intelligence Feed
              </h1>
              <p className="text-xs text-slate-400 font-mono mt-0.5">
                Google Search API Grounding · Enterprise Infrastructure Mentions · Leaked Credentials &amp; Infostealer Watch · Verified Citation Extraction
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            <button
              type="button"
              disabled={isSearching}
              onClick={() => void executeGoogleSearchScan()}
              className="px-3.5 py-2 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white font-bold flex items-center gap-1.5 transition-colors"
            >
              {isSearching ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Search className="w-4 h-4" />
              )}
              <span>{isSearching ? 'Querying Google Search...' : 'Scan via Google Search API'}</span>
            </button>
            <button
              type="button"
              disabled={!result}
              onClick={handleExportBrief}
              className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 disabled:opacity-40 border border-slate-700 text-slate-200 font-semibold flex items-center gap-1.5 transition-colors"
            >
              <Download className="w-4 h-4 text-cyan-400" />
              <span>Export Intel JSON</span>
            </button>
          </div>
        </div>

        {/* KPI Strip */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Monitored Infrastructure</span>
            <div className="text-xl font-bold text-slate-100 mt-0.5 tabular-nums">
              {selectedIds.length} / {watchlist.length} Active
            </div>
            <span className="text-[11px] text-slate-400">Firewalls · OT · Domains</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Grounded Web Sources</span>
            <div className="text-xl font-bold text-cyan-300 mt-0.5 tabular-nums">
              {result ? result.sources.length : 0} Citations
            </div>
            <span className="text-[11px] text-slate-400">Live Google Search Chunks</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Executed Search Queries</span>
            <div className="text-xl font-bold text-amber-300 mt-0.5 tabular-nums">
              {result ? result.searchQueries.length : 0} Queries
            </div>
            <span className="text-[11px] text-slate-400">Legal Clearnet &amp; Leak Trackers</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Last Aggregation</span>
            <div className="text-sm font-bold text-emerald-400 mt-1.5 tabular-nums truncate">
              {result ? result.scannedAtUtc.replace('T', ' ').slice(0, 19) + ' UTC' : 'Pending Scan'}
            </div>
            <span className="text-[11px] text-slate-400">Server-Side Grounding</span>
          </div>
        </div>
      </div>

      {/* Query Builder & Enterprise Component Watchlist */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-3 pb-3 border-b border-slate-800">
          <div className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
            <Server className="w-4 h-4 text-rose-400" />
            <span>ENTERPRISE INFRASTRUCTURE &amp; CREDENTIAL WATCHLIST</span>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
            {(
              [
                { id: 'all', label: 'All Dark Web Mentions' },
                { id: 'infrastructure', label: 'Infrastructure & Exploits' },
                { id: 'credentials', label: 'Leaked Credentials' },
                { id: 'ransomware', label: 'Ransomware Leaks' },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFocus(tab.id)}
                className={`px-2.5 py-1 rounded border transition-colors ${
                  focus === tab.id
                    ? 'bg-rose-950/80 border-rose-600 text-rose-200 font-bold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>
        </div>

        {/* Selectable Watchlist Buttons */}
        <div className="flex flex-wrap gap-2 font-mono text-xs">
          {watchlist.map((item) => {
            const active = selectedIds.includes(item.id);
            const isCustom = item.id.startsWith('w-custom-');
            return (
              <div
                key={item.id}
                className={`inline-flex items-center rounded-lg border transition-colors ${
                  active
                    ? 'bg-cyan-950/70 border-cyan-700 text-cyan-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400'
                }`}
              >
                <button
                  type="button"
                  onClick={() => toggleWatchlistItem(item.id)}
                  className="px-2.5 py-1.5 flex items-center gap-1.5 text-left"
                >
                  {item.category === 'CREDENTIAL_DOMAIN' ? (
                    <KeyRound className="w-3 h-3 shrink-0" />
                  ) : (
                    <Server className="w-3 h-3 shrink-0" />
                  )}
                  <span>{item.label}</span>
                </button>
                {isCustom && (
                  <button
                    type="button"
                    onClick={() => handleRemoveCustomItem(item.id)}
                    className="pr-2 pl-1 text-slate-400 hover:text-rose-400"
                    aria-label={`Remove ${item.label}`}
                  >
                    <X className="w-3 h-3" />
                  </button>
                )}
              </div>
            );
          })}
        </div>

        {/* Add Component or Run Custom Investigation Query */}
        <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 pt-1">
          <form onSubmit={handleAddWatchItem} className="flex items-center gap-2">
            <input
              type="text"
              value={newWatchItem}
              onChange={(e) => setNewWatchItem(e.target.value)}
              placeholder="Add domain, brand, or appliance (e.g. corp.example.eu, Juniper SRX)..."
              className="flex-1 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-600"
            />
            <button
              type="submit"
              className="px-3 py-1.5 rounded-lg bg-slate-800 hover:bg-slate-700 border border-slate-700 text-slate-200 text-xs font-mono font-semibold flex items-center gap-1"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Add Target</span>
            </button>
          </form>

          <div className="flex items-center gap-2">
            <input
              type="text"
              value={customQuery}
              onChange={(e) => setCustomQuery(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void executeGoogleSearchScan();
                }
              }}
              placeholder="Optional targeted investigation query (e.g. 'FortiManager zero-day leak 2026')..."
              className="flex-1 px-3 py-1.5 rounded-lg bg-slate-950 border border-slate-800 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-rose-600"
            />
            <button
              type="button"
              disabled={isSearching}
              onClick={() => void executeGoogleSearchScan()}
              className="px-3 py-1.5 rounded-lg bg-cyan-500 hover:bg-cyan-400 disabled:opacity-50 text-slate-950 text-xs font-mono font-bold flex items-center gap-1"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isSearching ? 'animate-spin' : ''}`} />
              <span>Run</span>
            </button>
          </div>
        </div>
      </div>

      {/* Error State (Transparent — Never Masking API Failures) */}
      {errorMsg && (
        <div className="p-4 rounded-xl bg-rose-950/50 border border-rose-700 text-rose-200 text-xs font-mono flex items-start gap-3">
          <AlertTriangle className="w-5 h-5 text-rose-400 shrink-0 mt-0.5" />
          <div className="space-y-1">
            <div className="font-bold text-rose-100">Google Search Grounding Notice</div>
            <p className="text-rose-200/90 font-sans leading-relaxed">{errorMsg}</p>
          </div>
        </div>
      )}

      {/* Main Output Split: Left Synthesis Briefing + Right Verified Grounded Sources */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
              <ShieldAlert className="w-4 h-4 text-rose-400" />
              <span>AGGREGATED DARK WEB &amp; CREDENTIAL EXPOSURE INTELLIGENCE</span>
            </div>
            {result && (
              <span className="text-[11px] font-mono text-slate-400">
                Engine: {result.model}
              </span>
            )}
          </div>

          {isSearching && !result ? (
            <div className="py-12 text-center space-y-2.5 text-slate-400 font-mono text-xs">
              <Loader2 className="w-6 h-6 animate-spin mx-auto text-cyan-400" />
              <div>Running live Google Search grounding across threat intelligence &amp; leak trackers...</div>
            </div>
          ) : result ? (
            <div className="space-y-1.5">
              {renderSafeMarkdown(result.summaryMarkdown)}
            </div>
          ) : (
            <div className="py-10 text-center text-xs font-mono text-slate-500">
              Click "Scan via Google Search API" above to aggregate live mentions of your enterprise infrastructure and credential exposure advisories.
            </div>
          )}

          {result && result.searchQueries.length > 0 && (
            <div className="pt-3 border-t border-slate-800 space-y-1.5">
              <div className="text-[10px] font-mono uppercase text-slate-500">
                Google Search Queries Executed
              </div>
              <div className="flex flex-wrap gap-x-3 gap-y-1 text-[11px] font-mono text-slate-400">
                {result.searchQueries.map((q, i) => (
                  <span key={`${q}-${i}`}>“{q}”</span>
                ))}
              </div>
            </div>
          )}
        </div>

        {/* Right Column: Verified Google Search Grounding Sources */}
        <div className="xl:col-span-5 bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
          <div className="flex items-center justify-between pb-3 border-b border-slate-800">
            <div className="flex items-center gap-2 text-xs font-mono font-bold text-slate-100">
              <Globe className="w-4 h-4 text-cyan-400" />
              <span>VERIFIED GOOGLE SEARCH CITATIONS</span>
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              {result ? result.sources.length : 0} live links
            </span>
          </div>

          {result && result.sources.length > 0 ? (
            <div className="space-y-2.5 max-h-[460px] overflow-y-auto pr-1">
              {result.sources.map((src, idx) => (
                <a
                  key={src.uri}
                  href={src.uri}
                  target="_blank"
                  rel="noopener noreferrer"
                  className="block p-3 rounded-lg bg-slate-950 hover:bg-slate-950/60 border border-slate-800 hover:border-cyan-700/80 transition-colors space-y-1"
                >
                  <div className="flex items-start justify-between gap-2">
                    <span className="text-xs font-semibold text-slate-100 leading-snug">
                      {idx + 1}. {src.title}
                    </span>
                    <ExternalLink className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  </div>
                  <div className="text-[11px] font-mono text-cyan-400 truncate">
                    {src.domain}
                  </div>
                </a>
              ))}
            </div>
          ) : (
            <div className="p-6 rounded-lg bg-slate-950 border border-slate-800 text-center text-xs text-slate-500 font-mono">
              {isSearching
                ? 'Collecting verified Google Search citations...'
                : 'Verified web citations from Google Search grounding will appear here.'}
            </div>
          )}

          {/* Previous Scan History Switcher */}
          {history.length > 1 && (
            <div className="pt-3 border-t border-slate-800 space-y-2">
              <div className="text-[10px] font-mono uppercase text-slate-500">Recent Scan Snapshots</div>
              <div className="space-y-1.5">
                {history.map((snap) => (
                  <button
                    key={snap.scannedAtUtc}
                    type="button"
                    onClick={() => setResult(snap)}
                    className={`w-full text-left px-2.5 py-1.5 rounded-lg border text-[11px] font-mono flex items-center justify-between transition-colors ${
                      result?.scannedAtUtc === snap.scannedAtUtc
                        ? 'bg-cyan-950/60 border-cyan-700 text-cyan-200'
                        : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    <span className="truncate pr-2">
                      {snap.focus.toUpperCase()} · {snap.targets.length} targets
                    </span>
                    <span className="shrink-0 tabular-nums">{snap.sources.length} sources</span>
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="pt-2 border-t border-slate-800 text-[11px] font-mono text-slate-400 flex items-start gap-2">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <span>
              All dark web monitoring uses legal clearnet Google Search grounding over public breach disclosures, PSIRTs, and threat-research leak indexes.
            </span>
          </div>
        </div>
      </div>

      {/* Quick Verification Footer */}
      {result && (
        <div className="px-4 py-2.5 rounded-xl bg-slate-900 border border-slate-800 text-[11px] font-mono text-slate-400 flex flex-wrap items-center justify-between gap-2">
          <span className="flex items-center gap-1.5 text-emerald-400">
            <CheckCircle2 className="w-3.5 h-3.5" />
            <span>Grounded live search completed for {result.targets.join(' · ')}</span>
          </span>
          <span>Scope: {result.focus.toUpperCase()}</span>
        </div>
      )}
    </div>
  );
};
