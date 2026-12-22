import React, { useEffect, useMemo, useRef, useState } from 'react';
import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { Check, Copy, Filter, Network, ShieldAlert, ShieldCheck, Terminal, X, Zap } from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { useI18n } from '../i18n/translations';

export interface ThreatSeverityDonutAndAsnFilterBarProps {
  allIocs: ThreatIntelIoc[];
  filteredIocs: ThreatIntelIoc[];
  selectedSeverity: string;
  onSelectSeverity: (severity: string) => void;
  asnFilterInput: string;
  onAsnFilterInputChange: (value: string) => void;
  newlyIngestedCount?: number;
  ingestWave?: number;
  onJumpToFeed?: () => void;
  onEnforceAsnTargets?: (targets: ThreatIntelIoc[], asnSummary: string) => void;
}

const DONUT_TIERS = [
  { key: 'critical' as const, color: '#f43f5e', en: 'Critical', fr: 'Critique', badgeClass: 'text-rose-300 border-rose-800/80 bg-rose-950/60' },
  { key: 'high' as const, color: '#f59e0b', en: 'High', fr: 'Élevée', badgeClass: 'text-amber-300 border-amber-800/80 bg-amber-950/60' },
  { key: 'medium' as const, color: '#38bdf8', en: 'Medium', fr: 'Moyenne', badgeClass: 'text-sky-300 border-sky-800/80 bg-sky-950/60' },
  { key: 'low' as const, color: '#10b981', en: 'Low', fr: 'Faible', badgeClass: 'text-emerald-300 border-emerald-800/80 bg-emerald-950/60' },
];

function extractAsnMeta(rawAsn?: string): { code: string; org: string } | null {
  if (!rawAsn) return null;
  const codeMatch = rawAsn.match(/AS\d+/i);
  if (!codeMatch) return null;
  const code = codeMatch[0].toUpperCase();
  const orgMatch = rawAsn.match(/\(([^)]+)\)/);
  const org = orgMatch ? orgMatch[1].trim() : rawAsn.replace(codeMatch[0], '').replace(/^[\s·:-]+/, '').trim();
  return { code, org };
}

export const ThreatSeverityDonutAndAsnFilterBar: React.FC<ThreatSeverityDonutAndAsnFilterBarProps> = ({
  allIocs,
  filteredIocs,
  selectedSeverity,
  onSelectSeverity,
  asnFilterInput,
  onAsnFilterInputChange,
  newlyIngestedCount = 0,
  ingestWave = 0,
  onJumpToFeed,
  onEnforceAsnTargets,
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [isAsnMenuOpen, setIsAsnMenuOpen] = useState(false);
  const [showZtbsdPolicy, setShowZtbsdPolicy] = useState(false);
  const [copiedZtbsdPolicy, setCopiedZtbsdPolicy] = useState(false);
  const [enforcedZtbsdNotice, setEnforcedZtbsdNotice] = useState(false);
  const asnInputContainerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!isAsnMenuOpen) return;
    const handleClickOutside = (event: MouseEvent) => {
      if (
        asnInputContainerRef.current &&
        !asnInputContainerRef.current.contains(event.target as Node)
      ) {
        setIsAsnMenuOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsAsnMenuOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isAsnMenuOpen]);

  const severitySeries = useMemo(() => {
    const counts: Record<'critical' | 'high' | 'medium' | 'low', number> = {
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    for (const ioc of filteredIocs) {
      counts[ioc.severity] = (counts[ioc.severity] || 0) + 1;
    }
    const total = filteredIocs.length;
    return DONUT_TIERS.map((tier) => ({
      key: tier.key,
      name: isFr ? tier.fr : tier.en,
      value: counts[tier.key],
      pct: total > 0 ? Math.round((counts[tier.key] / total) * 100) : 0,
      color: tier.color,
      badgeClass: tier.badgeClass,
    }));
  }, [filteredIocs, isFr]);

  const allOriginatingAsns = useMemo(() => {
    const map = new Map<
      string,
      { code: string; org: string; countryCode: string; count: number; criticalCount: number }
    >();
    for (const ioc of allIocs) {
      const meta = extractAsnMeta(ioc.geolocation?.asn);
      if (!meta) continue;
      const existing = map.get(meta.code) || {
        code: meta.code,
        org: meta.org || 'Origin Network',
        countryCode: ioc.geolocation?.countryCode || 'GL',
        count: 0,
        criticalCount: 0,
      };
      existing.count += 1;
      if (ioc.severity === 'critical') existing.criticalCount += 1;
      map.set(meta.code, existing);
    }
    return Array.from(map.values()).sort(
      (a, b) => b.count - a.count || b.criticalCount - a.criticalCount || a.code.localeCompare(b.code)
    );
  }, [allIocs]);

  const topOriginatingAsns = useMemo(() => allOriginatingAsns.slice(0, 6), [allOriginatingAsns]);

  const activeAsnTrimmed = asnFilterInput.trim();

  const matchingAsnSuggestions = useMemo(() => {
    const tokens = activeAsnTrimmed.split(/[,\s]+/).filter(Boolean);
    const lastToken = (tokens[tokens.length - 1] || '').replace(/^[!-]/, '').toLowerCase();
    if (!lastToken) return allOriginatingAsns.slice(0, 8);
    const digitsOnly = lastToken.replace(/^as/i, '');
    return allOriginatingAsns
      .filter((item) => {
        const codeLower = item.code.toLowerCase();
        const orgLower = item.org.toLowerCase();
        return (
          codeLower.includes(lastToken) ||
          orgLower.includes(lastToken) ||
          item.countryCode.toLowerCase().includes(lastToken) ||
          (/^\d+$/.test(digitsOnly) && codeLower.replace(/^as/, '').includes(digitsOnly))
        );
      })
      .slice(0, 8);
  }, [activeAsnTrimmed, allOriginatingAsns]);

  const matchedAsnCount = filteredIocs.length;

  const activeAsnCodes = useMemo(() => {
    const fromInput = activeAsnTrimmed
      .split(/[,;\s]+/)
      .map((tok) => tok.replace(/^[!-]/, '').trim())
      .map((tok) => {
        const m = tok.match(/^(?:AS)?(\d+)$/i);
        return m ? `AS${m[1]}` : null;
      })
      .filter((v): v is string => Boolean(v));
    if (fromInput.length > 0) return Array.from(new Set(fromInput));
    const fromFiltered = filteredIocs
      .map((ioc) => extractAsnMeta(ioc.geolocation?.asn)?.code || null)
      .filter((v): v is string => Boolean(v));
    return Array.from(new Set(fromFiltered)).slice(0, 3);
  }, [activeAsnTrimmed, filteredIocs]);

  const ztbsdAsnPolicySnippet = useMemo(() => {
    const codes = activeAsnCodes.length > 0 ? activeAsnCodes : ['AS24940'];
    const bgpLines = codes.map(
      (c) => `match from any source-as ${c.replace(/^AS/i, '')} set community 65001:666  # ZeroTrustBSD CE RTBH (${c})`
    );
    const ips = filteredIocs
      .filter((i) => i.type === 'IPv4' || i.type === 'CIDR')
      .slice(0, 5)
      .map((i) => i.indicatorValue);
    const ipList = ips.length > 0 ? ips.join(', ') : '198.51.100.187';
    return [
      `# ZeroTrustBSD CE Policy (github.com/vimanasystems/ZeroTrustBSD · NIS2/GDPR)`,
      `# openbgpd RPKI + Originating ASN Filter (/etc/bgpd.conf)`,
      `deny from any ovs invalid`,
      ...bgpLines,
      `# FreeBSD/OpenBSD PF Sovereign Enclave Anchor (VXLAN / WireGuard / L2TPv3)`,
      `table <ztbsd_asn_drop> persist { ${ipList} }`,
      `anchor "ztbsd/asn_enclave_drop" on { $vxlan_enclave, $wg_ce } { block drop in quick from <ztbsd_asn_drop> }`,
    ].join('\n');
  }, [activeAsnCodes, filteredIocs]);

  const hasChartData = severitySeries.some((s) => s.value > 0);
  const donutData = hasChartData
    ? severitySeries
    : [{ key: 'empty', name: isFr ? 'Aucun indicateur' : 'No indicators', value: 1, pct: 0, color: '#1e293b', badgeClass: '' }];

  return (
    <section
      data-testid="threat-severity-donut-asn-strip"
      className="grid grid-cols-1 xl:grid-cols-12 gap-4"
    >
      {/* Live Recharts Severity Breakdown Donut Card (Critical / High / Medium / Low) */}
      <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            <div className="min-w-0">
              <h2 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-100 truncate">
                {isFr
                  ? 'Répartition Sévérité Live (Critique · Élevée · Moyenne · Faible)'
                  : 'Live Severity Breakdown (Critical · High · Medium · Low)'}
              </h2>
              <p className="text-[11px] text-slate-400 truncate">
                {isFr
                  ? 'Cliquez sur un segment du donut pour isoler instantanément un niveau de sévérité'
                  : 'Click any donut slice or tier row to filter active feed indicators'}
              </p>
            </div>
          </div>
          {selectedSeverity !== 'all' && (
            <button
              type="button"
              onClick={() => onSelectSeverity('all')}
              className="px-2 py-0.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-[10px] font-mono text-cyan-300 whitespace-nowrap cursor-pointer transition-colors"
            >
              {isFr ? 'Tous les niveaux' : 'All tiers'}
            </button>
          )}
        </div>

        <div className="grid grid-cols-1 sm:grid-cols-12 gap-3 items-center">
          <div
            data-testid="threat-severity-donut-chart"
            className="sm:col-span-5 h-[170px] relative"
          >
            <ResponsiveContainer
              width="100%"
              height="100%"
              minWidth={150}
              minHeight={150}
              initialDimension={{ width: 190, height: 170 }}
            >
              <PieChart>
                <Pie
                  data={donutData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={48}
                  outerRadius={72}
                  paddingAngle={hasChartData ? 3 : 0}
                  stroke="#0f172a"
                  strokeWidth={2}
                  onClick={(entry: any) => {
                    if (!entry?.key || entry.key === 'empty') return;
                    onSelectSeverity(selectedSeverity === entry.key ? 'all' : entry.key);
                  }}
                  className="cursor-pointer"
                >
                  {donutData.map((slice) => {
                    const isDimmed =
                      slice.key !== 'empty' &&
                      selectedSeverity !== 'all' &&
                      selectedSeverity !== 'critical_high' &&
                      selectedSeverity !== slice.key;
                    return (
                      <Cell
                        key={slice.key}
                        fill={slice.color}
                        fillOpacity={isDimmed ? 0.3 : 0.96}
                      />
                    );
                  })}
                </Pie>
                {hasChartData && (
                  <Tooltip
                    formatter={(val: any, name: any) => [
                      `${val} ${isFr ? 'indicateurs' : 'indicators'}`,
                      String(name),
                    ]}
                    contentStyle={{
                      backgroundColor: '#020617',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: '#f1f5f9',
                    }}
                  />
                )}
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-2xl font-mono font-bold text-slate-100 tabular-nums leading-none">
                {filteredIocs.length}
              </span>
              <span className="text-[10px] font-mono uppercase tracking-wider text-slate-400 mt-1">
                {isFr ? 'Actifs' : 'Live IOCs'}
              </span>
            </div>
          </div>

          <div className="sm:col-span-7 grid grid-cols-2 gap-2">
            {severitySeries.map((row) => {
              const isSelected = selectedSeverity === row.key;
              return (
                <button
                  key={row.key}
                  type="button"
                  data-testid={`severity-donut-tier-${row.key}`}
                  onClick={() => onSelectSeverity(isSelected ? 'all' : row.key)}
                  className={`text-left rounded-lg border px-3 py-2 transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-slate-800 border-cyan-500/80 ring-1 ring-cyan-500/35'
                      : 'bg-slate-950/85 border-slate-800 hover:border-slate-700 hover:bg-slate-950'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="inline-flex items-center gap-1.5 text-[11px] font-mono font-semibold text-slate-200">
                      <span
                        className="w-2.5 h-2.5 rounded-sm shrink-0"
                        style={{ backgroundColor: row.color }}
                      />
                      <span>{row.name}</span>
                    </span>
                    <span className="text-[10px] font-mono text-slate-400 tabular-nums">
                      {row.pct}%
                    </span>
                  </div>
                  <div className="mt-1 flex items-baseline justify-between gap-2">
                    <span className="text-lg font-mono font-bold text-slate-100 tabular-nums">
                      {row.value}
                    </span>
                    <span className="text-[10px] font-mono text-slate-500 uppercase">
                      {isSelected ? (isFr ? 'Isolé' : 'Active') : 'IOC'}
                    </span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Dedicated Autonomous System Number (ASN) Originating Network Filter Panel */}
      <div className="xl:col-span-6 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
        <div className="flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 min-w-0">
            <Network className="w-4 h-4 text-cyan-400 shrink-0" />
            <div className="min-w-0">
              <h2 className="text-xs font-mono font-bold uppercase tracking-wider text-slate-100 truncate">
                {isFr
                  ? 'Filtre dédié par Numéro de Système Autonome (ASN)'
                  : 'Dedicated Autonomous System Number (ASN) Filter'}
              </h2>
              <p className="text-[11px] text-slate-400 truncate">
                {isFr
                  ? 'Isolez les indicateurs par réseau d’origine (ex. AS24940, 16509, AS13335, Hetzner, Cloudflare)'
                  : 'Filter threat indicators by originating BGP network (e.g. AS24940, 16509, AS13335, Hetzner)'}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-1.5 shrink-0">
            {newlyIngestedCount > 0 && (
              <span
                key={`asn-ingested-badge-${ingestWave}`}
                data-testid="asn-panel-ingested-badge"
                className="px-2 py-0.5 rounded-md bg-cyan-950/85 border border-cyan-500/80 text-[10px] font-mono font-bold text-cyan-200 tabular-nums ioc-counter-badge-live"
              >
                +{newlyIngestedCount} {isFr ? 'nouv.' : 'new'}
              </span>
            )}
            <span
              key={`asn-counter-${ingestWave}`}
              data-testid="asn-panel-ioc-counter-badge"
              className={`px-2 py-0.5 rounded-md border text-[10px] font-mono text-cyan-300 tabular-nums ${
                newlyIngestedCount > 0
                  ? 'bg-cyan-950/60 border-cyan-600/80 ioc-counter-badge-pulse'
                  : 'bg-slate-950 border-slate-800'
              }`}
            >
              {matchedAsnCount}/{allIocs.length}
            </span>
          </div>
        </div>

        <div className="space-y-2.5">
          <div className="flex items-center gap-2">
            <div ref={asnInputContainerRef} className="relative flex-1">
              <Filter className="w-3.5 h-3.5 text-cyan-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                data-testid="dedicated-asn-filter-input"
                aria-label={
                  isFr
                    ? 'Filtrer les indicateurs par Numéro de Système Autonome (ASN)'
                    : 'Filter threat indicators by Autonomous System Number (ASN)'
                }
                aria-expanded={isAsnMenuOpen}
                aria-autocomplete="list"
                placeholder={
                  isFr
                    ? 'ASN ou réseau (ex. AS24940, 16509, AS13335, Hetzner, !AS14061)...'
                    : 'ASN or network (e.g. AS24940, 16509, AS13335, Hetzner, !AS14061)...'
                }
                value={asnFilterInput}
                onFocus={() => setIsAsnMenuOpen(true)}
                onChange={(e) => {
                  onAsnFilterInputChange(e.target.value);
                  setIsAsnMenuOpen(true);
                }}
                className={`w-full bg-slate-950 border rounded-lg pl-9 pr-9 py-2 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none transition-colors ${
                  activeAsnTrimmed
                    ? 'border-cyan-400 ring-1 ring-cyan-500/35'
                    : 'border-slate-700 focus:border-cyan-400'
                }`}
              />
              {activeAsnTrimmed && (
                <button
                  type="button"
                  data-testid="clear-dedicated-asn-filter-btn"
                  onClick={() => {
                    onAsnFilterInputChange('');
                    setIsAsnMenuOpen(false);
                  }}
                  aria-label={isFr ? 'Effacer le filtre ASN' : 'Clear ASN filter'}
                  className="absolute right-2.5 top-1/2 -translate-y-1/2 text-slate-400 hover:text-slate-100 cursor-pointer"
                >
                  <X className="w-3.5 h-3.5" />
                </button>
              )}

              {/* Live Originating ASN Autocomplete Popover */}
              {isAsnMenuOpen && matchingAsnSuggestions.length > 0 && (
                <div
                  role="listbox"
                  data-testid="asn-filter-autocomplete-list"
                  aria-label={
                    isFr
                      ? 'Suggestions de réseaux ASN d’origine'
                      : 'Originating ASN network suggestions'
                  }
                  className="absolute left-0 right-0 top-full mt-1.5 z-40 bg-slate-950 border border-slate-700/90 rounded-xl shadow-2xl overflow-hidden"
                >
                  <div className="px-3 py-1.5 bg-slate-900/95 border-b border-slate-800 flex items-center justify-between text-[10px] font-mono text-slate-400">
                    <span>
                      {isFr
                        ? 'Réseaux ASN observés (séparez par virgule pour multi-ASN)'
                        : 'Observed Originating ASNs (comma-separate for multi-ASN)'}
                    </span>
                    <span className="tabular-nums text-cyan-300">
                      {matchingAsnSuggestions.length}/{allOriginatingAsns.length}
                    </span>
                  </div>
                  <div className="max-h-56 overflow-y-auto divide-y divide-slate-800/70">
                    {matchingAsnSuggestions.map((item) => {
                      const isSelected = activeAsnTrimmed
                        .toUpperCase()
                        .split(/[,\s]+/)
                        .includes(item.code);
                      return (
                        <button
                          key={item.code}
                          type="button"
                          role="option"
                          aria-selected={isSelected}
                          onMouseDown={(e) => {
                            e.preventDefault();
                            onAsnFilterInputChange(isSelected ? '' : item.code);
                            setIsAsnMenuOpen(false);
                          }}
                          className={`w-full px-3 py-2 text-left flex items-center justify-between gap-2 text-xs transition-colors cursor-pointer ${
                            isSelected
                              ? 'bg-cyan-950/60 text-cyan-100'
                              : 'hover:bg-slate-900 text-slate-200'
                          }`}
                        >
                          <div className="min-w-0 flex items-center gap-2">
                            <span className="font-mono font-bold text-cyan-300 shrink-0">
                              {item.code}
                            </span>
                            <span className="text-[10px] font-mono text-slate-400 shrink-0">
                              {item.countryCode}
                            </span>
                            <span className="text-slate-300 truncate text-[11px]">
                              {item.org}
                            </span>
                            {isSelected && <Check className="w-3.5 h-3.5 text-cyan-300 shrink-0" />}
                          </div>
                          <div className="flex items-center gap-1.5 font-mono text-[10px] tabular-nums shrink-0">
                            {item.criticalCount > 0 && (
                              <span className="text-rose-400 font-semibold">
                                {item.criticalCount} {isFr ? 'CRIT' : 'CRIT'}
                              </span>
                            )}
                            <span className="text-slate-400">
                              {item.count} IOC
                            </span>
                          </div>
                        </button>
                      );
                    })}
                  </div>
                </div>
              )}
            </div>

            {activeAsnTrimmed && onJumpToFeed && (
              <button
                type="button"
                onClick={onJumpToFeed}
                className="px-3 py-2 rounded-lg bg-cyan-950/75 hover:bg-cyan-900/75 border border-cyan-700/80 text-cyan-200 text-xs font-mono font-semibold whitespace-nowrap transition-colors cursor-pointer"
              >
                {isFr ? 'Voir le flux' : 'View Matches'}
              </button>
            )}
          </div>

          {/* Quick-Select Originating Network ASN Chips */}
          <div className="space-y-1">
            <div className="flex items-center justify-between text-[10px] font-mono text-slate-400">
              <span>
                {isFr
                  ? 'Réseaux ASN d’origine détectés dans le flux actif :'
                  : 'Top originating ASNs observed in live feed:'}
              </span>
              {activeAsnTrimmed && (
                <span className="text-cyan-300">
                  {isFr ? `Filtre actif : ${activeAsnTrimmed}` : `Active ASN: ${activeAsnTrimmed}`}
                </span>
              )}
            </div>
            <div className="flex flex-wrap items-center gap-1.5">
              {topOriginatingAsns.map((item) => {
                const isActive =
                  activeAsnTrimmed.toUpperCase() === item.code ||
                  activeAsnTrimmed.replace(/^AS/i, '') === item.code.replace(/^AS/i, '');
                const shortOrg = item.org.split(/[,\s]+/).slice(0, 2).join(' ');
                return (
                  <button
                    key={item.code}
                    type="button"
                    onClick={() => onAsnFilterInputChange(isActive ? '' : item.code)}
                    className={`inline-flex items-center gap-1.5 px-2 py-1 rounded-md border text-[11px] font-mono transition-colors cursor-pointer tabular-nums ${
                      isActive
                        ? 'bg-cyan-950/80 border-cyan-500 text-cyan-200 font-semibold'
                        : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-cyan-700/70 hover:text-cyan-200'
                    }`}
                    title={`${item.code} · ${item.org} (${item.count} IOCs)`}
                  >
                    <span className="font-bold text-cyan-300">{item.code}</span>
                    <span className="text-slate-400 truncate max-w-[95px] font-sans text-[10px]">
                      {shortOrg}
                    </span>
                    <span className="text-[10px] text-slate-500">({item.count})</span>
                  </button>
                );
              })}

              <button
                type="button"
                data-testid="toggle-ztbsd-asn-policy-btn"
                onClick={() => setShowZtbsdPolicy((prev) => !prev)}
                className={`ml-auto inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono transition-colors cursor-pointer ${
                  showZtbsdPolicy || activeAsnTrimmed
                    ? 'bg-emerald-950/75 border-emerald-600/80 text-emerald-200 font-semibold'
                    : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-emerald-700/70 hover:text-emerald-200'
                }`}
                title="Generate ZeroTrustBSD openbgpd RPKI + pf.conf VXLAN/WireGuard enforcement policy for filtered ASN"
              >
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
                <span>{isFr ? 'Politique ZeroTrustBSD' : 'ZeroTrustBSD Policy'}</span>
              </button>
            </div>
          </div>

          {/* Live ZeroTrustBSD CE BGP/RPKI + PF Enclave Policy Preview */}
          {(showZtbsdPolicy || Boolean(activeAsnTrimmed)) && (
            <div
              data-testid="ztbsd-asn-policy-preview"
              className="mt-2 p-2.5 rounded-lg bg-slate-950 border border-emerald-800/60 space-y-2"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
                <span className="inline-flex items-center gap-1.5 text-emerald-300 font-semibold">
                  <Terminal className="w-3 h-3 shrink-0" />
                  <span>
                    ZeroTrustBSD CE · openbgpd RPKI + PF Anchor ({activeAsnCodes.join(', ') || 'ALL'})
                  </span>
                </span>
                <div className="flex items-center gap-1.5">
                  <button
                    type="button"
                    onClick={() => {
                      navigator.clipboard?.writeText(ztbsdAsnPolicySnippet).catch(() => {});
                      setCopiedZtbsdPolicy(true);
                      window.setTimeout(() => setCopiedZtbsdPolicy(false), 1800);
                    }}
                    className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-200 cursor-pointer transition-colors"
                  >
                    {copiedZtbsdPolicy ? (
                      <>
                        <Check className="w-3 h-3 text-emerald-400" />
                        <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                      </>
                    ) : (
                      <>
                        <Copy className="w-3 h-3 text-cyan-400" />
                        <span>{isFr ? 'Copier BGP/PF' : 'Copy BGP/PF'}</span>
                      </>
                    )}
                  </button>
                  {onEnforceAsnTargets && filteredIocs.length > 0 && (
                    <button
                      type="button"
                      data-testid="enforce-ztbsd-asn-btn"
                      onClick={() => {
                        onEnforceAsnTargets(
                          filteredIocs.filter((i) => i.type === 'IPv4' || i.type === 'CIDR').slice(0, 12),
                          activeAsnCodes.join(', ') || activeAsnTrimmed || 'ASN-FILTER'
                        );
                        setEnforcedZtbsdNotice(true);
                        window.setTimeout(() => setEnforcedZtbsdNotice(false), 2200);
                      }}
                      className="inline-flex items-center gap-1 px-2 py-0.5 rounded bg-rose-950/80 hover:bg-rose-900/80 border border-rose-700/80 text-rose-100 font-semibold cursor-pointer transition-colors"
                    >
                      <Zap className="w-3 h-3 text-rose-300 shrink-0" />
                      <span>
                        {enforcedZtbsdNotice
                          ? isFr
                            ? 'Appliqué sur flotte CE'
                            : 'Enforced on CE Fleet'
                          : isFr
                            ? 'Bloquer via ZeroTrustBSD'
                            : 'Enforce on ZeroTrustBSD CE'}
                      </span>
                    </button>
                  )}
                </div>
              </div>
              <pre className="text-[10px] font-mono text-emerald-300/95 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                {ztbsdAsnPolicySnippet}
              </pre>
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
