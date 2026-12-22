import React, { useEffect, useMemo, useState } from 'react';
import {
  Bookmark,
  BookmarkPlus,
  Download,
  FileJson,
  FileCode2,
  Share2,
  Trash2,
  Check,
  Sparkles,
  Filter,
} from 'lucide-react';

export type WatchlistExportFormat = 'json' | 'cef' | 'stix21';

export interface ThreatWatchlistIocLike {
  id: string;
  indicator: string;
  type: string;
  source: string;
  severity: 'critical' | 'high' | 'medium';
  confidence: number;
  countryCode: string;
  countryName: string;
  asn: string;
  asOrg: string;
  threatFamily: string;
  description: string;
  lastUpdated: string;
  mitreTactics?: string[];
}

export interface SavedThreatWatchlistPreset {
  id: string;
  name: string;
  shiftTag: string;
  asnCountryFilter: string;
  searchTerm: string;
  severity: string;
  defaultExportFormat: WatchlistExportFormat;
  createdAt: string;
  builtIn?: boolean;
}

const STORAGE_KEY = 'aegiscore_saved_threat_watchlists_v1';

const DEFAULT_PRESETS: SavedThreatWatchlistPreset[] = [
  {
    id: 'WL-APT-EE',
    name: 'Eastern Europe Bulletproof ASNs',
    shiftTag: 'SOC-SHIFT-A',
    asnCountryFilter: 'RU',
    searchTerm: '',
    severity: 'critical_high',
    defaultExportFormat: 'stix21',
    createdAt: '2026-12-01',
    builtIn: true,
  },
  {
    id: 'WL-SEA-BGP',
    name: 'Southeast Asia C2 & Proxy ASNs',
    shiftTag: 'SOC-SHIFT-B',
    asnCountryFilter: 'VN',
    searchTerm: '',
    severity: 'critical_high',
    defaultExportFormat: 'cef',
    createdAt: '2026-12-03',
    builtIn: true,
  },
  {
    id: 'WL-CRIT-ALL',
    name: 'Critical-Only Zero-Day & Ransomware',
    shiftTag: 'IR-ESCALATION',
    asnCountryFilter: '',
    searchTerm: '',
    severity: 'critical',
    defaultExportFormat: 'json',
    createdAt: '2026-12-05',
    builtIn: true,
  },
  {
    id: 'WL-CN-APT',
    name: 'Volt Typhoon / China Edge Watch',
    shiftTag: 'CTI-HUNT',
    asnCountryFilter: 'CN',
    searchTerm: '',
    severity: 'all',
    defaultExportFormat: 'stix21',
    createdAt: '2026-12-08',
    builtIn: true,
  },
];

function triggerDownload(filename: string, content: string, mimeType: string) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function buildCefPayload(preset: SavedThreatWatchlistPreset, iocs: ThreatWatchlistIocLike[]): string {
  const headerComment = `# AegisCore Saved Watchlist CEF Export | Preset: ${preset.name} | Exported: ${new Date().toISOString()} | Count: ${iocs.length}`;
  const lines = iocs.map((ioc) => {
    const sevNum = ioc.severity === 'critical' ? 10 : ioc.severity === 'high' ? 8 : 5;
    const safeMsg = (ioc.threatFamily || ioc.description || 'Threat Indicator').replace(/\|/g, '/').replace(/=/g, ':');
    return `CEF:0|AegisCore|XDR-ThreatIntel|4.2|${ioc.id}|${safeMsg}|${sevNum}|src=${ioc.indicator} cs1=${ioc.asn} cs1Label=OriginASN cs2=${ioc.countryCode} cs2Label=CountryCode cs3=${preset.name.replace(/\s+/g, '_')} cs3Label=WatchlistPreset cn1=${ioc.confidence} cn1Label=ConfidenceScore msg=${safeMsg}`;
  });
  return [headerComment, ...lines].join('\n');
}

function buildStix21Bundle(preset: SavedThreatWatchlistPreset, iocs: ThreatWatchlistIocLike[]): string {
  const nowIso = new Date().toISOString();
  const bundleId = `bundle--${preset.id.toLowerCase().replace(/[^a-z0-9]/g, '')}-${Date.now().toString(16)}`;
  const objects = iocs.map((ioc, idx) => {
    const isIp = /^(?:\d{1,3}\.){3}\d{1,3}$/.test(ioc.indicator);
    const isDomain = !isIp && ioc.indicator.includes('.');
    const stixPattern = isIp
      ? `[ipv4-addr:value = '${ioc.indicator}']`
      : isDomain
        ? `[domain-name:value = '${ioc.indicator}']`
        : `[file:hashes.'SHA-256' = '${ioc.indicator}']`;

    return {
      type: 'indicator',
      spec_version: '2.1',
      id: `indicator--aegiscore-${ioc.id.toLowerCase().replace(/[^a-z0-9]/g, '')}-${idx}`,
      created: nowIso,
      modified: nowIso,
      name: `${ioc.threatFamily} (${ioc.indicator})`,
      description: ioc.description,
      indicator_types: [ioc.severity === 'critical' ? 'malicious-activity' : 'anomalous-activity'],
      pattern: stixPattern,
      pattern_type: 'stix',
      valid_from: nowIso,
      confidence: ioc.confidence,
      labels: [
        `severity:${ioc.severity}`,
        `asn:${ioc.asn}`,
        `country:${ioc.countryCode}`,
        `watchlist:${preset.name}`,
      ],
      external_references: [
        {
          source_name: ioc.source,
          external_id: ioc.id,
        },
      ],
    };
  });

  return JSON.stringify(
    {
      type: 'bundle',
      id: bundleId,
      spec_version: '2.1',
      x_aegiscore_watchlist: {
        presetId: preset.id,
        presetName: preset.name,
        shiftTag: preset.shiftTag,
        exportedAtUtc: nowIso,
        indicatorCount: objects.length,
      },
      objects,
    },
    null,
    2
  );
}

function buildJsonPayload(preset: SavedThreatWatchlistPreset, iocs: ThreatWatchlistIocLike[]): string {
  return JSON.stringify(
    {
      schema: 'aegiscore.saved_threat_watchlist_export.v1',
      exportedAtUtc: new Date().toISOString(),
      preset,
      summary: {
        totalIndicators: iocs.length,
        critical: iocs.filter((i) => i.severity === 'critical').length,
        high: iocs.filter((i) => i.severity === 'high').length,
        medium: iocs.filter((i) => i.severity === 'medium').length,
      },
      indicators: iocs,
    },
    null,
    2
  );
}

function matchIocsForPreset(allIocs: ThreatWatchlistIocLike[], preset: SavedThreatWatchlistPreset): ThreatWatchlistIocLike[] {
  const asnQ = preset.asnCountryFilter.trim().toLowerCase();
  const q = preset.searchTerm.trim().toLowerCase();
  return allIocs.filter((ioc) => {
    const sevOk =
      preset.severity === 'all' ||
      (preset.severity === 'critical_high'
        ? ioc.severity === 'critical' || ioc.severity === 'high'
        : ioc.severity === preset.severity);
    const asnOk =
      !asnQ ||
      ioc.asn.toLowerCase().includes(asnQ) ||
      ioc.asOrg.toLowerCase().includes(asnQ) ||
      ioc.countryCode.toLowerCase().includes(asnQ) ||
      ioc.countryName.toLowerCase().includes(asnQ);
    const qOk =
      !q ||
      ioc.indicator.toLowerCase().includes(q) ||
      ioc.threatFamily.toLowerCase().includes(q) ||
      ioc.description.toLowerCase().includes(q) ||
      ioc.asn.toLowerCase().includes(q);
    return sevOk && asnOk && qOk;
  });
}

interface SavedThreatWatchlistPresetsBarProps {
  allIocs: ThreatWatchlistIocLike[];
  currentAsnCountryFilter: string;
  currentSearchTerm: string;
  currentSeverity: string;
  onApplyPreset: (preset: SavedThreatWatchlistPreset) => void;
}

export const SavedThreatWatchlistPresetsBar: React.FC<SavedThreatWatchlistPresetsBarProps> = ({
  allIocs,
  currentAsnCountryFilter,
  currentSearchTerm,
  currentSeverity,
  onApplyPreset,
}) => {
  const [presets, setPresets] = useState<SavedThreatWatchlistPreset[]>(() => {
    try {
      const saved = localStorage.getItem(STORAGE_KEY);
      if (saved) {
        const parsed = JSON.parse(saved);
        if (Array.isArray(parsed) && parsed.length > 0) return parsed;
      }
    } catch {
      // ignore
    }
    return DEFAULT_PRESETS;
  });

  const [activePresetId, setActivePresetId] = useState<string | null>(null);
  const [isAdding, setIsAdding] = useState<boolean>(false);
  const [newName, setNewName] = useState<string>('');
  const [newShiftTag, setNewShiftTag] = useState<string>('SOC-SHIFT-A');
  const [newFormat, setNewFormat] = useState<WatchlistExportFormat>('stix21');
  const [exportToast, setExportToast] = useState<string | null>(null);

  useEffect(() => {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify(presets));
    } catch {
      // ignore
    }
  }, [presets]);

  const presetMatches = useMemo(() => {
    const map: Record<string, ThreatWatchlistIocLike[]> = {};
    for (const p of presets) {
      map[p.id] = matchIocsForPreset(allIocs, p);
    }
    return map;
  }, [allIocs, presets]);

  const handleSaveCurrentPreset = (e: React.FormEvent) => {
    e.preventDefault();
    const label =
      newName.trim() ||
      [
        currentAsnCountryFilter.trim() ? `ASN/Geo: ${currentAsnCountryFilter.trim()}` : null,
        currentSearchTerm.trim() ? `Query: ${currentSearchTerm.trim()}` : null,
        currentSeverity !== 'all' ? `Sev: ${currentSeverity}` : null,
      ]
        .filter(Boolean)
        .join(' · ') ||
      'Pinned SOC Triage Watchlist';

    const created: SavedThreatWatchlistPreset = {
      id: `WL-${Date.now().toString(36).toUpperCase()}`,
      name: label,
      shiftTag: newShiftTag.trim() || 'SOC-SHIFT',
      asnCountryFilter: currentAsnCountryFilter.trim(),
      searchTerm: currentSearchTerm.trim(),
      severity: currentSeverity,
      defaultExportFormat: newFormat,
      createdAt: new Date().toISOString().slice(0, 10),
    };

    setPresets((prev) => [created, ...prev]);
    setActivePresetId(created.id);
    setNewName('');
    setIsAdding(false);
  };

  const handleExportPreset = (preset: SavedThreatWatchlistPreset, format: WatchlistExportFormat) => {
    const matched = presetMatches[preset.id] || [];
    const slug = preset.name.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '');
    const dateStamp = new Date().toISOString().slice(0, 10);

    if (format === 'json') {
      triggerDownload(`aegiscore-watchlist-${slug}-${dateStamp}.json`, buildJsonPayload(preset, matched), 'application/json;charset=utf-8');
    } else if (format === 'cef') {
      triggerDownload(`aegiscore-watchlist-${slug}-${dateStamp}.cef`, buildCefPayload(preset, matched), 'text/plain;charset=utf-8');
    } else {
      triggerDownload(
        `aegiscore-watchlist-${slug}-${dateStamp}.stix21.json`,
        buildStix21Bundle(preset, matched),
        'application/stix+json;charset=utf-8'
      );
    }

    setExportToast(`Exported ${matched.length} IOCs (${format.toUpperCase()}) · ${preset.name}`);
    window.setTimeout(() => setExportToast(null), 3200);
  };

  const handleDeletePreset = (id: string) => {
    setPresets((prev) => prev.filter((p) => p.id !== id));
    if (activePresetId === id) setActivePresetId(null);
  };

  return (
    <div
      data-testid="saved-threat-watchlists-bar"
      className="bg-slate-950/90 border border-cyan-500/25 rounded-xl p-4 space-y-3"
    >
      <div className="flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <Bookmark className="w-4 h-4 text-cyan-400" />
          <span className="text-xs font-mono font-bold text-slate-100 uppercase tracking-wide">
            Saved Threat Watchlists &amp; Shift Export Presets ({presets.length})
          </span>
          {exportToast && (
            <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-emerald-500/15 border border-emerald-500/40 text-[10px] font-mono text-emerald-300">
              <Check className="w-3 h-3" />
              {exportToast}
            </span>
          )}
        </div>

        <button
          type="button"
          data-testid="pin-current-watchlist-btn"
          onClick={() => setIsAdding((prev) => !prev)}
          className="px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 text-cyan-200 border border-cyan-500/40 text-xs font-mono font-semibold inline-flex items-center gap-1.5 transition-colors cursor-pointer"
        >
          <BookmarkPlus className="w-3.5 h-3.5 text-cyan-300" />
          <span>{isAdding ? 'Cancel Pin' : 'Pin Current Filter View'}</span>
        </button>
      </div>

      {/* Inline Pin Current View Form */}
      {isAdding && (
        <form
          onSubmit={handleSaveCurrentPreset}
          className="bg-slate-900 border border-cyan-500/30 rounded-lg p-3 grid grid-cols-1 md:grid-cols-12 gap-2.5 items-end"
        >
          <div className="md:col-span-5 space-y-1">
            <label className="block text-[10px] font-mono text-slate-400 uppercase">Watchlist Name</label>
            <input
              type="text"
              value={newName}
              onChange={(e) => setNewName(e.target.value)}
              placeholder="e.g. APT41 Critical ASN Watchlist..."
              className="w-full bg-slate-950 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>
          <div className="md:col-span-2 space-y-1">
            <label className="block text-[10px] font-mono text-slate-400 uppercase">Shift Tag</label>
            <input
              type="text"
              value={newShiftTag}
              onChange={(e) => setNewShiftTag(e.target.value)}
              className="w-full bg-slate-950 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
            />
          </div>
          <div className="md:col-span-3 space-y-1">
            <label className="block text-[10px] font-mono text-slate-400 uppercase">Default Export Profile</label>
            <select
              value={newFormat}
              onChange={(e) => setNewFormat(e.target.value as WatchlistExportFormat)}
              className="w-full bg-slate-950 border border-slate-700 rounded-md px-2.5 py-1.5 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-400"
            >
              <option value="stix21">STIX 2.1 Bundle (.stix21.json)</option>
              <option value="cef">CEF SIEM Format (.cef)</option>
              <option value="json">Structured JSON (.json)</option>
            </select>
          </div>
          <div className="md:col-span-2">
            <button
              type="submit"
              className="w-full px-3 py-1.5 rounded-md bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-mono font-bold transition-colors cursor-pointer"
            >
              Save Preset
            </button>
          </div>
          <div className="md:col-span-12 text-[10px] font-mono text-slate-400 flex flex-wrap items-center gap-2">
            <Sparkles className="w-3 h-3 text-cyan-400" />
            <span>
              Capturing active filters → Severity: <strong className="text-slate-200">{currentSeverity}</strong> · ASN/Country:{' '}
              <strong className="text-slate-200">{currentAsnCountryFilter || 'Any'}</strong> · Search:{' '}
              <strong className="text-slate-200">{currentSearchTerm || 'Any'}</strong>
            </span>
          </div>
        </form>
      )}

      {/* Pinned Watchlist Cards */}
      <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-2.5">
        {presets.map((preset) => {
          const matchedCount = (presetMatches[preset.id] || []).length;
          const isSelected = activePresetId === preset.id;
          return (
            <div
              key={preset.id}
              className={`rounded-lg border p-3 transition-all flex flex-col justify-between gap-2.5 ${
                isSelected
                  ? 'bg-cyan-950/35 border-cyan-400/70 shadow-md shadow-cyan-950/30'
                  : 'bg-slate-900/75 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="space-y-1.5">
                <div className="flex items-start justify-between gap-2">
                  <button
                    type="button"
                    onClick={() => {
                      setActivePresetId(preset.id);
                      onApplyPreset(preset);
                    }}
                    className="text-left group cursor-pointer flex-1 min-w-0"
                  >
                    <div className="text-xs font-bold text-slate-100 group-hover:text-cyan-300 truncate transition-colors">
                      {preset.name}
                    </div>
                    <div className="text-[10px] font-mono text-slate-400 flex items-center gap-1.5 mt-0.5">
                      <span className="text-cyan-400">{preset.shiftTag}</span>
                      <span>·</span>
                      <span className="tabular-nums text-emerald-300 font-semibold">{matchedCount} IOCs</span>
                    </div>
                  </button>

                  {!preset.builtIn && (
                    <button
                      type="button"
                      onClick={() => handleDeletePreset(preset.id)}
                      aria-label={`Remove watchlist ${preset.name}`}
                      className="text-slate-500 hover:text-rose-400 p-0.5 cursor-pointer"
                    >
                      <Trash2 className="w-3.5 h-3.5" />
                    </button>
                  )}
                </div>

                <div className="text-[10px] font-mono text-slate-400 truncate">
                  <Filter className="w-2.5 h-2.5 inline mr-1 text-slate-500" />
                  {[
                    preset.severity !== 'all' ? `sev:${preset.severity}` : 'sev:all',
                    preset.asnCountryFilter ? `geo/asn:${preset.asnCountryFilter}` : null,
                    preset.searchTerm ? `q:${preset.searchTerm}` : null,
                  ]
                    .filter(Boolean)
                    .join(' · ')}
                </div>
              </div>

              {/* One-Click Export Profile Buttons (JSON / CEF / STIX 2.1) */}
              <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between gap-1">
                <button
                  type="button"
                  onClick={() => {
                    setActivePresetId(preset.id);
                    onApplyPreset(preset);
                  }}
                  className="px-2 py-1 rounded bg-slate-950 hover:bg-slate-800 text-[10px] font-mono text-cyan-300 border border-slate-800 transition-colors cursor-pointer"
                >
                  Apply
                </button>

                <div className="flex items-center gap-1">
                  <button
                    type="button"
                    onClick={() => handleExportPreset(preset, 'json')}
                    title="Export matched IOCs as JSON"
                    className={`px-1.5 py-1 rounded text-[10px] font-mono border inline-flex items-center gap-1 transition-colors cursor-pointer ${
                      preset.defaultExportFormat === 'json'
                        ? 'bg-emerald-500/20 text-emerald-200 border-emerald-500/50 font-bold'
                        : 'bg-slate-950 text-slate-300 border-slate-800 hover:text-emerald-300'
                    }`}
                  >
                    <FileJson className="w-2.5 h-2.5" />
                    <span>JSON</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleExportPreset(preset, 'cef')}
                    title="Export matched IOCs as ArcSight/Netcool CEF"
                    className={`px-1.5 py-1 rounded text-[10px] font-mono border inline-flex items-center gap-1 transition-colors cursor-pointer ${
                      preset.defaultExportFormat === 'cef'
                        ? 'bg-amber-500/20 text-amber-200 border-amber-500/50 font-bold'
                        : 'bg-slate-950 text-slate-300 border-slate-800 hover:text-amber-300'
                    }`}
                  >
                    <FileCode2 className="w-2.5 h-2.5" />
                    <span>CEF</span>
                  </button>
                  <button
                    type="button"
                    onClick={() => handleExportPreset(preset, 'stix21')}
                    title="Export matched IOCs as STIX 2.1 Bundle"
                    className={`px-1.5 py-1 rounded text-[10px] font-mono border inline-flex items-center gap-1 transition-colors cursor-pointer ${
                      preset.defaultExportFormat === 'stix21'
                        ? 'bg-purple-500/20 text-purple-200 border-purple-500/50 font-bold'
                        : 'bg-slate-950 text-slate-300 border-slate-800 hover:text-purple-300'
                    }`}
                  >
                    <Share2 className="w-2.5 h-2.5" />
                    <span>STIX 2.1</span>
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </div>
  );
};
