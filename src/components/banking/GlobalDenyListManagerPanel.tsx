import React, { useMemo, useState } from 'react';
import {
  Download,
  Plus,
  RefreshCw,
  Search,
  ShieldBan,
  Trash2,
  Upload,
} from 'lucide-react';
import type { GlobalDenyListEntry } from '../../data/complianceAuditLogData';
import {
  isValidIpv4Address,
  isValidIpv4Cidr,
  matchesSourceIpOrCidrFilter,
} from '../../utils/ipCidrFilter';
import {
  buildDefaultDenyListMeta,
  PAYMENT_RAIL_LABELS,
  THREAT_FEED_LABELS,
  type DenyListMeta,
  type FinancialInstitutionScope,
  type PaymentRailId,
  type ThreatFeedSource,
} from '../../data/centralBankOpsData';

interface GlobalDenyListManagerPanelProps {
  globalDenyList: GlobalDenyListEntry[];
  metaByIndicator: Record<string, DenyListMeta>;
  institutionScope: FinancialInstitutionScope;
  firewallCount: number;
  onAddIndicator: (
    entry: {
      indicator: string;
      type: 'IPv4' | 'SHA256';
      severity: 'critical' | 'high' | 'medium';
      reason: string;
    },
    meta: DenyListMeta
  ) => void;
  onRemoveIndicator: (indicator: string) => void;
  onSyncAllFirewalls: () => void;
  onUpdateIndicatorMeta: (indicator: string, meta: DenyListMeta) => void;
}

interface ParsedImportRow {
  indicator: string;
  type: 'IPv4' | 'SHA256';
  severity: 'critical' | 'high' | 'medium';
  ttlLabel: DenyListMeta['ttlLabel'];
  feedSource: ThreatFeedSource;
  reason: string;
  valid: boolean;
  duplicate: boolean;
  error?: string;
}

function ttlToExpiryIso(ttl: DenyListMeta['ttlLabel']): string | null {
  const now = Date.now();
  if (ttl === '24h') return new Date(now + 24 * 3600 * 1000).toISOString();
  if (ttl === '7d') return new Date(now + 7 * 24 * 3600 * 1000).toISOString();
  if (ttl === '30d') return new Date(now + 30 * 24 * 3600 * 1000).toISOString();
  return null;
}

function isValidSha256(v: string): boolean {
  return /^[a-fA-F0-9]{64}$/.test(v.trim());
}

function isValidIndicator(v: string): { valid: boolean; type: 'IPv4' | 'SHA256' } {
  const trimmed = v.trim();
  if (isValidIpv4Address(trimmed) || isValidIpv4Cidr(trimmed)) {
    return { valid: true, type: 'IPv4' };
  }
  if (isValidSha256(trimmed)) {
    return { valid: true, type: 'SHA256' };
  }
  return { valid: false, type: 'IPv4' };
}

function parseBulkInput(
  raw: string,
  existingSet: Set<string>,
  defaultFeed: ThreatFeedSource
): ParsedImportRow[] {
  const trimmed = raw.trim();
  if (!trimmed) return [];

  // Attempt STIX 2.1 JSON bundle parsing
  if (trimmed.startsWith('{') || trimmed.startsWith('[')) {
    try {
      const parsed = JSON.parse(trimmed);
      const objects: Array<Record<string, unknown>> = Array.isArray(parsed)
        ? parsed
        : Array.isArray(parsed?.objects)
        ? parsed.objects
        : [];
      const rows: ParsedImportRow[] = [];
      for (const obj of objects) {
        if (obj?.type !== 'indicator' || typeof obj?.pattern !== 'string') continue;
        const ipv4Match = obj.pattern.match(/ipv4-addr:value\s*=\s*'([^']+)'/i);
        const shaMatch = obj.pattern.match(/SHA-256'\s*=\s*'([a-fA-F0-9]{64})'/i);
        const indicator = (ipv4Match?.[1] || shaMatch?.[1] || '').trim();
        if (!indicator) continue;
        const check = isValidIndicator(indicator);
        const dup = existingSet.has(indicator.toLowerCase());
        rows.push({
          indicator,
          type: check.type,
          severity: 'critical',
          ttlLabel: '7d',
          feedSource: defaultFeed,
          reason:
            typeof obj.name === 'string' && obj.name.trim()
              ? obj.name.trim()
              : 'Imported from STIX 2.1 Financial Threat Bundle',
          valid: check.valid,
          duplicate: dup,
          error: check.valid ? undefined : 'Unsupported STIX indicator value',
        });
      }
      if (rows.length > 0) return rows;
    } catch {
      // Fall through to CSV/line parsing
    }
  }

  // CSV / newline parser: indicator[,severity[,ttl[,reason]]]
  const lines = trimmed.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  return lines
    .filter((line) => !line.toLowerCase().startsWith('indicator,'))
    .map((line) => {
      const cols = line.split(',').map((c) => c.trim());
      const indicator = cols[0] || '';
      const check = isValidIndicator(indicator);
      const sevRaw = (cols[1] || 'high').toLowerCase();
      const severity: 'critical' | 'high' | 'medium' =
        sevRaw === 'critical' || sevRaw === 'high' || sevRaw === 'medium' ? sevRaw : 'high';
      const ttlRaw = cols[2] || '7d';
      const ttlLabel: DenyListMeta['ttlLabel'] =
        ttlRaw === '24h' || ttlRaw === '7d' || ttlRaw === '30d' || ttlRaw === 'Permanent'
          ? ttlRaw
          : '7d';
      const reason = cols.slice(3).join(', ') || 'Bulk CIDR/IP import via Banking SOC';
      const duplicate = existingSet.has(indicator.toLowerCase());
      return {
        indicator,
        type: check.type,
        severity,
        ttlLabel,
        feedSource: defaultFeed,
        reason,
        valid: check.valid,
        duplicate,
        error: check.valid ? undefined : 'Must be valid IPv4, IPv4 CIDR (/0-/32), or 64-char SHA-256',
      };
    });
}

export const GlobalDenyListManagerPanel: React.FC<GlobalDenyListManagerPanelProps> = ({
  globalDenyList,
  metaByIndicator,
  institutionScope,
  firewallCount,
  onAddIndicator,
  onRemoveIndicator,
  onSyncAllFirewalls,
  onUpdateIndicatorMeta,
}) => {
  const [searchQuery, setSearchQuery] = useState('');
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'critical' | 'high' | 'medium'>('ALL');
  const [feedFilter, setFeedFilter] = useState<'ALL' | ThreatFeedSource>('ALL');
  const [expiryFilter, setExpiryFilter] = useState<'ALL' | 'ACTIVE' | 'EXPIRING_SOON' | 'EXPIRED'>('ALL');

  // Single quick-add state
  const [newIndicator, setNewIndicator] = useState('');
  const [newSeverity, setNewSeverity] = useState<'critical' | 'high' | 'medium'>('critical');
  const [newTtl, setNewTtl] = useState<DenyListMeta['ttlLabel']>('7d');
  const [newFeed, setNewFeed] = useState<ThreatFeedSource>('FS_ISAC');
  const [newRail, setNewRail] = useState<PaymentRailId | 'ALL_RAILS'>('SWIFT_CSP');
  const [newReason, setNewReason] = useState('');
  const [formError, setFormError] = useState<string | null>(null);

  // Bulk import panel
  const [showBulkImport, setShowBulkImport] = useState(false);
  const [bulkRaw, setBulkRaw] = useState(
    '194.26.135.0/24,critical,7d,FS-ISAC TLP:AMBER TARGET2 SYN flood cluster\n45.155.205.88,high,24h,RBI RTGS credential spray source\n185.220.102.0/24,critical,30d,SWIFT Alliance web probe exit range'
  );
  const [bulkFeed, setBulkFeed] = useState<ThreatFeedSource>('FS_ISAC');
  const [notice, setNotice] = useState<string | null>(null);

  const existingSet = useMemo(
    () => new Set(globalDenyList.map((e) => e.indicator.toLowerCase())),
    [globalDenyList]
  );

  const enrichedRows = useMemo(() => {
    const now = Date.now();
    return globalDenyList.map((entry) => {
      const meta = metaByIndicator[entry.indicator] || buildDefaultDenyListMeta(entry.indicator);
      const expMs = meta.expiresAtUtc ? new Date(meta.expiresAtUtc).getTime() : null;
      const status: 'ACTIVE' | 'EXPIRING_SOON' | 'EXPIRED' =
        expMs === null
          ? 'ACTIVE'
          : expMs <= now
          ? 'EXPIRED'
          : expMs - now <= 48 * 3600 * 1000
          ? 'EXPIRING_SOON'
          : 'ACTIVE';
      return { entry, meta, status };
    });
  }, [globalDenyList, metaByIndicator]);

  const filteredRows = useMemo(() => {
    return enrichedRows.filter(({ entry, meta, status }) => {
      if (
        institutionScope !== 'ALL' &&
        meta.institutionScope !== 'ALL' &&
        meta.institutionScope !== institutionScope
      ) {
        return false;
      }
      if (severityFilter !== 'ALL' && entry.severity !== severityFilter) return false;
      if (feedFilter !== 'ALL' && meta.feedSource !== feedFilter) return false;
      if (expiryFilter !== 'ALL' && status !== expiryFilter) return false;
      if (searchQuery.trim()) {
        const q = searchQuery.trim();
        const ipMatch = matchesSourceIpOrCidrFilter(q, entry.indicator, entry.indicator);
        const textMatch =
          entry.indicator.toLowerCase().includes(q.toLowerCase()) ||
          entry.reason.toLowerCase().includes(q.toLowerCase()) ||
          THREAT_FEED_LABELS[meta.feedSource].toLowerCase().includes(q.toLowerCase());
        if (!ipMatch && !textMatch) return false;
      }
      return true;
    });
  }, [enrichedRows, institutionScope, severityFilter, feedFilter, expiryFilter, searchQuery]);

  const expiredCount = useMemo(
    () => enrichedRows.filter((r) => r.status === 'EXPIRED').length,
    [enrichedRows]
  );

  const parsedBulkRows = useMemo(
    () => parseBulkInput(bulkRaw, existingSet, bulkFeed),
    [bulkRaw, existingSet, bulkFeed]
  );

  const validImportableRows = useMemo(
    () => parsedBulkRows.filter((r) => r.valid && !r.duplicate),
    [parsedBulkRows]
  );

  const handleQuickAdd = (e: React.FormEvent) => {
    e.preventDefault();
    const check = isValidIndicator(newIndicator);
    if (!check.valid) {
      setFormError('Enter a valid IPv4 address, IPv4 CIDR (e.g. 194.26.135.0/24), or 64-character SHA-256 hash.');
      return;
    }
    setFormError(null);
    onAddIndicator(
      {
        indicator: newIndicator.trim(),
        type: check.type,
        severity: newSeverity,
        reason: newReason.trim() || `Blocked via ${THREAT_FEED_LABELS[newFeed]}`,
      },
      {
        feedSource: newFeed,
        expiresAtUtc: ttlToExpiryIso(newTtl),
        ttlLabel: newTtl,
        protectedRail: newRail,
        institutionScope,
      }
    );
    setNotice(`Added ${newIndicator.trim()} to Global Deny List and pushed to ${firewallCount} perimeter firewalls.`);
    setNewIndicator('');
    setNewReason('');
  };

  const handleCommitBulkImport = () => {
    if (validImportableRows.length === 0) return;
    validImportableRows.forEach((row) => {
      onAddIndicator(
        {
          indicator: row.indicator,
          type: row.type,
          severity: row.severity,
          reason: row.reason,
        },
        {
          feedSource: row.feedSource,
          expiresAtUtc: ttlToExpiryIso(row.ttlLabel),
          ttlLabel: row.ttlLabel,
          protectedRail: 'ALL_RAILS',
          institutionScope,
        }
      );
    });
    setNotice(
      `Imported ${validImportableRows.length} indicator(s) and synchronized across ${firewallCount} firewall nodes.`
    );
    setShowBulkImport(false);
  };

  const handlePurgeExpired = () => {
    const expired = enrichedRows.filter((r) => r.status === 'EXPIRED');
    expired.forEach(({ entry }) => onRemoveIndicator(entry.indicator));
    setNotice(`Purged ${expired.length} expired indicator(s) from perimeter blocklists.`);
  };

  const handleExportCsv = () => {
    const header = 'indicator,type,severity,feed_source,ttl,expires_at_utc,protected_rail,reason';
    const body = filteredRows.map(({ entry, meta }) =>
      [
        entry.indicator,
        entry.type,
        entry.severity,
        meta.feedSource,
        meta.ttlLabel,
        meta.expiresAtUtc || 'PERMANENT',
        meta.protectedRail,
        `"${entry.reason.replace(/"/g, '""')}"`,
      ].join(',')
    );
    const blob = new Blob([[header, ...body].join('\n')], { type: 'text/csv' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-financial-deny-list-${new Date().toISOString().slice(0, 10)}.csv`;
    a.click();
    URL.revokeObjectURL(url);
  };

  const handleExportStix = () => {
    const bundle = {
      type: 'bundle',
      id: `bundle--aegiscore-financial-${Date.now()}`,
      spec_version: '2.1',
      created: new Date().toISOString(),
      objects: filteredRows.map(({ entry, meta }) => ({
        type: 'indicator',
        spec_version: '2.1',
        id: `indicator--${entry.id}`,
        created: entry.addedAtUtc,
        modified: entry.addedAtUtc,
        name: entry.reason,
        indicator_types: ['malicious-activity'],
        pattern_type: 'stix',
        pattern:
          entry.type === 'SHA256'
            ? `[file:hashes.'SHA-256' = '${entry.indicator}']`
            : `[ipv4-addr:value = '${entry.indicator}']`,
        valid_from: entry.addedAtUtc,
        valid_until: meta.expiresAtUtc || undefined,
        labels: [entry.severity, meta.feedSource, meta.protectedRail],
      })),
    };
    const blob = new Blob([JSON.stringify(bundle, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-stix21-deny-list-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="space-y-6" data-testid="global-deny-list-manager">
      {/* Header & Global Actions */}
      <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4 pb-4 border-b border-slate-800">
        <div>
          <h2 className="text-lg font-semibold text-slate-100">
            Global Deny List Manager &amp; Bulk CIDR / STIX Sync
          </h2>
          <p className="text-sm text-slate-400 mt-0.5">
            Live synchronized with all {firewallCount} firewall cards, FS-ISAC / CERT-EU / RBI CSITE feeds, and automated TTL expiry.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setShowBulkImport((prev) => !prev)}
            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-semibold rounded-lg bg-cyan-500 text-slate-950 hover:bg-cyan-400 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Upload className="w-3.5 h-3.5" />
            Bulk Import CSV / STIX
          </button>
          <button
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-700 text-slate-200 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export CSV
          </button>
          <button
            type="button"
            onClick={handleExportStix}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-700 text-slate-200 hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            Export STIX 2.1
          </button>
          <button
            type="button"
            onClick={() => {
              onSyncAllFirewalls();
              setNotice(`Verified & force-synced ${globalDenyList.length} indicators across ${firewallCount} perimeter nodes.`);
            }}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-emerald-700/70 text-emerald-200 hover:bg-emerald-950/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Sync Fleet
          </button>
          {expiredCount > 0 && (
            <button
              type="button"
              onClick={handlePurgeExpired}
              className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-rose-700/70 text-rose-200 hover:bg-rose-950/60 transition-colors whitespace-nowrap shrink-0 cursor-pointer"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Purge Expired ({expiredCount})
            </button>
          )}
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

      {/* Bulk CSV / STIX 2.1 Import Panel */}
      {showBulkImport && (
        <div className="p-4 rounded-xl bg-slate-900/90 border border-slate-700 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h3 className="text-sm font-semibold text-slate-100">
                Bulk CIDR / IPv4 / STIX 2.1 Importer
              </h3>
              <p className="text-xs text-slate-400">
                Paste CSV rows (<span className="font-mono">indicator,severity,ttl,reason</span>) or a STIX 2.1 JSON bundle.
              </p>
            </div>
            <select
              value={bulkFeed}
              onChange={(e) => setBulkFeed(e.target.value as ThreatFeedSource)}
              className="bg-slate-950 border border-slate-700 text-slate-200 text-xs rounded-lg px-3 py-1.5"
            >
              {Object.entries(THREAT_FEED_LABELS).map(([k, label]) => (
                <option key={k} value={k}>
                  {label}
                </option>
              ))}
            </select>
          </div>

          <textarea
            rows={4}
            value={bulkRaw}
            onChange={(e) => setBulkRaw(e.target.value)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg p-3 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
          />

          <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="font-mono tabular-nums text-slate-400">
              Parsed: <span className="text-slate-100">{parsedBulkRows.length}</span> · Ready to import:{' '}
              <span className="text-emerald-400">{validImportableRows.length}</span> · Duplicates:{' '}
              <span className="text-amber-400">
                {parsedBulkRows.filter((r) => r.duplicate).length}
              </span>{' '}
              · Invalid:{' '}
              <span className="text-rose-400">
                {parsedBulkRows.filter((r) => !r.valid).length}
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={handleCommitBulkImport}
                disabled={validImportableRows.length === 0}
                className="px-3.5 py-2 rounded-lg bg-emerald-500 text-slate-950 text-xs font-semibold hover:bg-emerald-400 disabled:opacity-40 transition-colors whitespace-nowrap cursor-pointer"
              >
                Import {validImportableRows.length} Indicator(s)
              </button>
              <button
                type="button"
                onClick={() => setShowBulkImport(false)}
                className="px-3 py-2 rounded-lg border border-slate-700 text-slate-300 text-xs hover:bg-slate-800 whitespace-nowrap cursor-pointer"
              >
                Close
              </button>
            </div>
          </div>
        </div>
      )}

      {/* Quick-Add Single Indicator Bar */}
      <form
        onSubmit={handleQuickAdd}
        className="p-4 rounded-xl bg-slate-900/70 border border-slate-800 grid grid-cols-1 md:grid-cols-12 gap-3 items-end"
      >
        <div className="md:col-span-3">
          <label className="block text-xs text-slate-400 mb-1">IPv4, CIDR Range, or SHA-256</label>
          <input
            type="text"
            value={newIndicator}
            onChange={(e) => setNewIndicator(e.target.value)}
            placeholder="e.g. 198.51.100.0/24"
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs text-slate-400 mb-1">Feed Attribution</label>
          <select
            value={newFeed}
            onChange={(e) => setNewFeed(e.target.value as ThreatFeedSource)}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-100"
          >
            {Object.entries(THREAT_FEED_LABELS).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs text-slate-400 mb-1">Protected Rail</label>
          <select
            value={newRail}
            onChange={(e) => setNewRail(e.target.value as PaymentRailId | 'ALL_RAILS')}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2.5 py-2 text-xs text-slate-100"
          >
            <option value="ALL_RAILS">All Financial Rails</option>
            {Object.entries(PAYMENT_RAIL_LABELS).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>
        </div>
        <div className="md:col-span-1">
          <label className="block text-xs text-slate-400 mb-1">TTL</label>
          <select
            value={newTtl}
            onChange={(e) => setNewTtl(e.target.value as DenyListMeta['ttlLabel'])}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2 py-2 text-xs font-mono text-slate-100"
          >
            <option value="24h">24h</option>
            <option value="7d">7d</option>
            <option value="30d">30d</option>
            <option value="Permanent">Perm</option>
          </select>
        </div>
        <div className="md:col-span-1">
          <label className="block text-xs text-slate-400 mb-1">Severity</label>
          <select
            value={newSeverity}
            onChange={(e) => setNewSeverity(e.target.value as 'critical' | 'high' | 'medium')}
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-2 py-2 text-xs text-slate-100"
          >
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>
        </div>
        <div className="md:col-span-2">
          <label className="block text-xs text-slate-400 mb-1">Rationale</label>
          <input
            type="text"
            value={newReason}
            onChange={(e) => setNewReason(e.target.value)}
            placeholder="SWIFT SYN surge..."
            className="w-full bg-slate-950 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>
        <div className="md:col-span-1">
          <button
            type="submit"
            className="w-full inline-flex items-center justify-center gap-1 px-3 py-2 rounded-lg bg-rose-500 text-white text-xs font-semibold hover:bg-rose-400 transition-colors whitespace-nowrap cursor-pointer"
          >
            <Plus className="w-3.5 h-3.5" />
            Block
          </button>
        </div>
        {formError && (
          <div className="md:col-span-12 text-xs text-rose-400">{formError}</div>
        )}
      </form>

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="relative flex-1 min-w-[240px] max-w-md">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Filter by IP, CIDR range (e.g. 185.220.0.0/16), feed, or reason..."
            className="w-full bg-slate-900 border border-slate-700 rounded-lg pl-9 pr-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <select
            value={severityFilter}
            onChange={(e) => setSeverityFilter(e.target.value as typeof severityFilter)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="ALL">All Severities</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
          </select>

          <select
            value={feedFilter}
            onChange={(e) => setFeedFilter(e.target.value as typeof feedFilter)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="ALL">All Feeds</option>
            {Object.entries(THREAT_FEED_LABELS).map(([k, label]) => (
              <option key={k} value={k}>
                {label}
              </option>
            ))}
          </select>

          <select
            value={expiryFilter}
            onChange={(e) => setExpiryFilter(e.target.value as typeof expiryFilter)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-3 py-2 text-xs text-slate-200"
          >
            <option value="ALL">All TTL States</option>
            <option value="ACTIVE">Active</option>
            <option value="EXPIRING_SOON">Expiring &lt;48h</option>
            <option value="EXPIRED">Expired</option>
          </select>

          <span className="text-xs font-mono tabular-nums text-slate-400 pl-1">
            {filteredRows.length}/{globalDenyList.length} indicators
          </span>
        </div>
      </div>

      {/* High-Density Deny List Table */}
      <div className="rounded-xl bg-slate-900/70 border border-slate-800 overflow-x-auto">
        <table className="w-full text-left border-collapse text-xs">
          <thead>
            <tr className="border-b border-slate-800 bg-slate-950/60 text-[11px] text-slate-400">
              <th className="py-2.5 px-3 font-medium">Indicator (IP / CIDR / Hash)</th>
              <th className="py-2.5 px-3 font-medium">Severity &amp; Feed</th>
              <th className="py-2.5 px-3 font-medium">Protected Rail</th>
              <th className="py-2.5 px-3 font-medium">TTL / Expiry</th>
              <th className="py-2.5 px-3 font-medium">Rationale</th>
              <th className="py-2.5 px-3 font-medium text-right">Action</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70">
            {filteredRows.length === 0 ? (
              <tr>
                <td colSpan={6} className="py-8 text-center text-slate-400">
                  No deny list indicators match your current filter criteria.
                </td>
              </tr>
            ) : (
              filteredRows.map(({ entry, meta, status }) => (
                <tr key={entry.id} className="hover:bg-slate-800/30 transition-colors">
                  <td className="py-3 px-3 font-mono text-slate-100 tabular-nums">
                    <div className="flex items-center gap-2">
                      <ShieldBan className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                      <span className="truncate max-w-[200px]" title={entry.indicator}>
                        {entry.indicator}
                      </span>
                    </div>
                    <div className="text-[11px] text-slate-500 mt-0.5">
                      {entry.type} · Synced to {entry.syncedFirewallsCount} nodes
                    </div>
                  </td>
                  <td className="py-3 px-3">
                    <div className="flex items-center gap-1.5">
                      <span
                        className={`font-semibold ${
                          entry.severity === 'critical'
                            ? 'text-rose-400'
                            : entry.severity === 'high'
                            ? 'text-amber-400'
                            : 'text-cyan-400'
                        }`}
                      >
                        {entry.severity === 'critical'
                          ? 'Critical'
                          : entry.severity === 'high'
                          ? 'High'
                          : 'Medium'}
                      </span>
                      <span className="text-slate-600" aria-hidden="true">·</span>
                      <span className="text-slate-300">{THREAT_FEED_LABELS[meta.feedSource]}</span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-500 mt-0.5">
                      Added by {entry.addedBy}
                    </div>
                  </td>
                  <td className="py-3 px-3 text-slate-300">
                    {meta.protectedRail === 'ALL_RAILS'
                      ? 'All Financial Rails'
                      : PAYMENT_RAIL_LABELS[meta.protectedRail]}
                  </td>
                  <td className="py-3 px-3 font-mono tabular-nums">
                    <select
                      aria-label={`Update TTL for ${entry.indicator}`}
                      value={meta.ttlLabel}
                      onChange={(e) => {
                        const nextTtl = e.target.value as DenyListMeta['ttlLabel'];
                        onUpdateIndicatorMeta(entry.indicator, {
                          ...meta,
                          ttlLabel: nextTtl,
                          expiresAtUtc: ttlToExpiryIso(nextTtl),
                        });
                      }}
                      className="bg-slate-950 border border-slate-700 rounded px-2 py-1 text-[11px] text-slate-200"
                    >
                      <option value="24h">24h</option>
                      <option value="7d">7d</option>
                      <option value="30d">30d</option>
                      <option value="Permanent">Permanent</option>
                    </select>
                    <div
                      className={`text-[11px] mt-1 ${
                        status === 'EXPIRED'
                          ? 'text-rose-400'
                          : status === 'EXPIRING_SOON'
                          ? 'text-amber-400'
                          : 'text-slate-500'
                      }`}
                    >
                      {status === 'EXPIRED'
                        ? 'Expired'
                        : meta.expiresAtUtc
                        ? `Until ${meta.expiresAtUtc.slice(0, 10)}`
                        : 'No expiration'}
                    </div>
                  </td>
                  <td className="py-3 px-3 text-slate-300 max-w-xs">
                    <p className="line-clamp-2 leading-relaxed">{entry.reason}</p>
                  </td>
                  <td className="py-3 px-3 text-right">
                    <button
                      type="button"
                      onClick={() => onRemoveIndicator(entry.indicator)}
                      className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border border-slate-700 text-slate-300 hover:border-rose-500/60 hover:text-rose-300 transition-colors whitespace-nowrap cursor-pointer"
                    >
                      <Trash2 className="w-3 h-3" />
                      Release
                    </button>
                  </td>
                </tr>
              ))
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
};
