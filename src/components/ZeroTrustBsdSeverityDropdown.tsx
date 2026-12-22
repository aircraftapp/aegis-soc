import React, { useEffect, useMemo, useRef, useState } from 'react';
import {
  Check,
  ChevronDown,
  Copy,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  X,
  Zap,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { useI18n } from '../i18n/translations';

export type SeverityFilterOption = 'all' | 'critical_high' | 'critical' | 'high' | 'medium' | 'low';

export interface ZeroTrustBsdSeverityDropdownProps {
  value: string;
  onChange: (nextSeverity: SeverityFilterOption) => void;
  iocs: ThreatIntelIoc[];
  isolatedIocs: ThreatIntelIoc[];
  testId?: string;
  compact?: boolean;
  align?: 'left' | 'right';
  onEnforceIsolatedBatch?: (indicators: ThreatIntelIoc[]) => void;
}

interface SeverityTierDefinition {
  id: SeverityFilterOption;
  label: string;
  count: number;
  ztbsdAnchor: string;
  postureHint: string;
  dotClass: string;
  accentTextClass: string;
  activeRowClass: string;
}

export const ZeroTrustBsdSeverityDropdown: React.FC<ZeroTrustBsdSeverityDropdownProps> = ({
  value,
  onChange,
  iocs,
  isolatedIocs,
  testId = 'severity-filter-dropdown',
  compact = false,
  align = 'left',
  onEnforceIsolatedBatch,
}) => {
  const { lang, t } = useI18n();
  const isFr = lang === 'fr';
  const [isOpen, setIsOpen] = useState(false);
  const [copiedRule, setCopiedRule] = useState(false);
  const [enforcedNotice, setEnforcedNotice] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);
  const copyTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const enforceTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);

  useEffect(() => {
    if (!isOpen) return;
    const handleClickOutside = (event: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(event.target as Node)) {
        setIsOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsOpen(false);
      }
    };
    document.addEventListener('mousedown', handleClickOutside);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handleClickOutside);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isOpen]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
      if (enforceTimerRef.current) clearTimeout(enforceTimerRef.current);
    };
  }, []);

  const counts = useMemo(() => {
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    for (const ioc of iocs) {
      if (ioc.severity === 'critical') critical += 1;
      else if (ioc.severity === 'high') high += 1;
      else if (ioc.severity === 'medium') medium += 1;
      else if (ioc.severity === 'low') low += 1;
    }
    return {
      all: iocs.length,
      critical_high: critical + high,
      critical,
      high,
      medium,
      low,
    };
  }, [iocs]);

  const tiers: SeverityTierDefinition[] = useMemo(
    () => [
      {
        id: 'critical_high',
        label: t.threatCard.severityCritHigh,
        count: counts.critical_high,
        ztbsdAnchor: 'anchor "ztbsd/enclave_block"',
        postureHint: isFr
          ? 'Blocage VXLAN + conformité NIS2 Art. 21'
          : 'VXLAN enclave block · NIS2 Art. 21 mandatory',
        dotClass: 'bg-rose-500 ioc-severity-dot-pulse',
        accentTextClass: 'text-rose-300',
        activeRowClass: 'bg-rose-950/60 border-rose-700/80',
      },
      {
        id: 'critical',
        label: t.threatCard.severityCritical,
        count: counts.critical,
        ztbsdAnchor: 'pfctl -a ztbsd/drop -t <crit_drop>',
        postureHint: isFr
          ? 'EMCON drop silencieux + quarantaine immédiate'
          : 'EMCON silent drop + immediate quarantine',
        dotClass: 'bg-rose-500 ioc-severity-dot-pulse',
        accentTextClass: 'text-rose-400',
        activeRowClass: 'bg-rose-950/75 border-rose-600/85',
      },
      {
        id: 'high',
        label: t.threatCard.severityHigh,
        count: counts.high,
        ztbsdAnchor: 'ipfw table 98 · BGP 65001:666',
        postureHint: isFr
          ? 'Limitation de débit BSD + contrôle mTLS renforcé'
          : 'BSD dummynet throttle + mTLS step-up',
        dotClass: 'bg-amber-400',
        accentTextClass: 'text-amber-300',
        activeRowClass: 'bg-amber-950/55 border-amber-700/80',
      },
      {
        id: 'medium',
        label: t.threatCard.severityMedium,
        count: counts.medium,
        ztbsdAnchor: 'syslog/gRPC · ztbsd/audit',
        postureHint: isFr
          ? 'Surveillance JSON structurée + piste d’audit'
          : 'Structured JSON telemetry & audit trail',
        dotClass: 'bg-sky-400',
        accentTextClass: 'text-sky-300',
        activeRowClass: 'bg-sky-950/50 border-sky-700/75',
      },
      {
        id: 'low',
        label: isFr ? 'Faible' : 'Low',
        count: counts.low,
        ztbsdAnchor: 'ztbsd/baseline · passive log',
        postureHint: isFr
          ? 'Télémétrie informative et sondes réseau bénignes'
          : 'Informational telemetry & baseline recon logging',
        dotClass: 'bg-emerald-400',
        accentTextClass: 'text-emerald-300',
        activeRowClass: 'bg-emerald-950/50 border-emerald-700/75',
      },
      {
        id: 'all',
        label: t.threatCard.severityAll,
        count: counts.all,
        ztbsdAnchor: 'ztbsd/observe (all feeds)',
        postureHint: isFr
          ? 'Visibilité complète multi-flux sans filtrage'
          : 'Full multi-feed visibility across all risk tiers',
        dotClass: 'bg-slate-400',
        accentTextClass: 'text-slate-200',
        activeRowClass: 'bg-slate-800/80 border-slate-700',
      },
    ],
    [counts, isFr, t.threatCard]
  );

  const normalizedValue: SeverityFilterOption =
    value === 'critical_high' ||
    value === 'critical' ||
    value === 'high' ||
    value === 'medium' ||
    value === 'low'
      ? value
      : 'all';

  const activeTier = tiers.find((tier) => tier.id === normalizedValue) || tiers[tiers.length - 1];

  const isolatedNetworkTargets = useMemo(
    () =>
      isolatedIocs.filter(
        (ioc) =>
          (ioc.severity === 'critical' || ioc.severity === 'high') &&
          (ioc.type === 'IPv4' || ioc.type === 'CIDR')
      ),
    [isolatedIocs]
  );

  const ztbsdRuleSnippet = useMemo(() => {
    const ips = isolatedNetworkTargets.slice(0, 5).map((i) => i.indicatorValue);
    const listStr = ips.length > 0 ? ips.join(', ') : '185.220.101.45';
    if (normalizedValue === 'high') {
      return [
        `# ZeroTrustBSD (FreeBSD IPFW + BGP Community 65001:666)`,
        `ipfw table 98 add ${ips[0] || '185.220.101.45'} 1`,
        `pfctl -a ztbsd/high_rate -t ztbsd_high_watch -T add ${listStr.replace(/,/g, '')}`,
      ].join('\n');
    }
    return [
      `# ZeroTrustBSD Sovereign Enclave Anchor (pf.conf + VXLAN Edge)`,
      `table <ztbsd_crit_drop> persist { ${listStr} }`,
      `anchor "ztbsd/crit_drop" { block drop in quick on $vxlan_enclave from <ztbsd_crit_drop> }`,
    ].join('\n');
  }, [isolatedNetworkTargets, normalizedValue]);

  const handleCopyRule = () => {
    navigator.clipboard?.writeText(ztbsdRuleSnippet).catch(() => {});
    setCopiedRule(true);
    if (copyTimerRef.current) clearTimeout(copyTimerRef.current);
    copyTimerRef.current = setTimeout(() => setCopiedRule(false), 1800);
  };

  const handleEnforceBatch = () => {
    if (!onEnforceIsolatedBatch || isolatedNetworkTargets.length === 0) return;
    onEnforceIsolatedBatch(isolatedNetworkTargets.slice(0, 10));
    setEnforcedNotice(true);
    if (enforceTimerRef.current) clearTimeout(enforceTimerRef.current);
    enforceTimerRef.current = setTimeout(() => setEnforcedNotice(false), 2400);
  };

  const borderClasses =
    normalizedValue === 'critical' || normalizedValue === 'critical_high'
      ? 'border-rose-500/85 ring-1 ring-rose-500/35 text-rose-200'
      : normalizedValue === 'high'
        ? 'border-amber-500/80 ring-1 ring-amber-500/30 text-amber-200'
        : normalizedValue === 'medium'
          ? 'border-cyan-500/80 ring-1 ring-cyan-500/30 text-cyan-200'
          : normalizedValue === 'low'
            ? 'border-emerald-500/80 ring-1 ring-emerald-500/30 text-emerald-200'
            : 'border-rose-800/70 text-slate-200 hover:border-rose-600/80';

  return (
    <div ref={containerRef} className="relative inline-flex items-center shrink-0">
      <div
        className={`inline-flex items-center gap-1.5 bg-slate-950 border rounded-lg transition-colors font-mono ${
          compact ? 'px-2 py-1 text-[11px]' : 'px-2.5 py-1 text-xs'
        } ${borderClasses}`}
      >
        <button
          type="button"
          data-testid={testId}
          role="combobox"
          aria-expanded={isOpen}
          aria-haspopup="listbox"
          aria-label={
            isFr
              ? 'Filtre de sévérité ZeroTrustBSD pour isoler les indicateurs Critiques ou Élevés'
              : 'ZeroTrustBSD severity filter to isolate Critical or High risk indicators'
          }
          onClick={() => setIsOpen((prev) => !prev)}
          className="inline-flex items-center gap-1.5 cursor-pointer focus:outline-none whitespace-nowrap"
        >
          <ShieldAlert
            className={`w-3.5 h-3.5 shrink-0 ${
              normalizedValue === 'high'
                ? 'text-amber-400'
                : normalizedValue === 'medium'
                  ? 'text-sky-400'
                  : normalizedValue === 'low'
                    ? 'text-emerald-400'
                    : 'text-rose-400'
            }`}
          />
          <span className={`w-1.5 h-1.5 rounded-full shrink-0 ${activeTier.dotClass}`} />
          <span className="text-slate-100 font-semibold">{activeTier.label}</span>
          <span className="text-slate-400 tabular-nums">({activeTier.count})</span>
          <ChevronDown
            className={`w-3.5 h-3.5 text-slate-400 transition-transform ${
              isOpen ? 'rotate-180' : ''
            }`}
          />
        </button>

        {normalizedValue !== 'all' && (
          <button
            type="button"
            onClick={(e) => {
              e.stopPropagation();
              onChange('all');
            }}
            aria-label={isFr ? 'Réinitialiser le filtre de sévérité' : 'Clear severity filter'}
            title={isFr ? 'Réinitialiser le filtre de sévérité' : 'Clear severity filter'}
            className="text-rose-300 hover:text-rose-100 pl-0.5 cursor-pointer"
          >
            <X className="w-3 h-3" />
          </button>
        )}
      </div>

      {isOpen && (
        <div
          role="listbox"
          aria-label={isFr ? 'Niveaux de sévérité ZeroTrustBSD' : 'ZeroTrustBSD Severity Tiers'}
          className={`absolute top-full mt-2 z-50 w-[340px] sm:w-[375px] bg-slate-950 border border-slate-700/90 rounded-xl shadow-2xl overflow-hidden ${
            align === 'right' ? 'right-0' : 'left-0'
          }`}
        >
          {/* ZeroTrustBSD Sovereign Policy Header */}
          <div className="px-3.5 py-2.5 bg-slate-900/95 border-b border-slate-800 flex items-center justify-between gap-2">
            <div className="min-w-0">
              <div className="text-[11px] font-mono font-bold text-slate-100 flex items-center gap-1.5">
                <ShieldCheck className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>
                  {isFr
                    ? 'Isolation Sévérité · Profil ZeroTrustBSD'
                    : 'Severity Isolation · ZeroTrustBSD Profile'}
                </span>
              </div>
              <div className="text-[10px] font-sans text-slate-400 truncate mt-0.5">
                {isFr
                  ? 'Isolez instantanément les IOC Critiques / Élevés avec ancres PF & NIS2.'
                  : 'Instantly isolate Critical / High IOCs with BSD PF anchors & NIS2 posture.'}
              </div>
            </div>
            <span className="text-[10px] font-mono text-cyan-300 tabular-nums shrink-0">
              {counts.critical_high}/{counts.all}
            </span>
          </div>

          {/* Selectable Severity Isolation Options */}
          <div className="p-2 space-y-1">
            {tiers.map((tier) => {
              const selected = normalizedValue === tier.id;
              return (
                <button
                  key={tier.id}
                  type="button"
                  role="option"
                  aria-selected={selected}
                  data-testid={`${testId}-option-${tier.id}`}
                  onClick={() => {
                    onChange(tier.id);
                    setIsOpen(false);
                  }}
                  className={`w-full text-left px-2.5 py-2 rounded-lg border transition-colors cursor-pointer flex items-start justify-between gap-2.5 ${
                    selected
                      ? tier.activeRowClass
                      : 'bg-slate-950 border-transparent hover:bg-slate-900 hover:border-slate-800'
                  }`}
                >
                  <div className="min-w-0 space-y-0.5">
                    <div className="flex items-center gap-2 font-mono text-xs">
                      <span className={`w-2 h-2 rounded-full shrink-0 ${tier.dotClass}`} />
                      <span className={`font-semibold ${tier.accentTextClass}`}>{tier.label}</span>
                      {selected && <Check className="w-3.5 h-3.5 text-cyan-300 shrink-0" />}
                    </div>
                    <div className="text-[10.5px] font-sans text-slate-400 leading-snug pl-4">
                      {tier.postureHint}
                    </div>
                    <div className="text-[10px] font-mono text-slate-500 pl-4 truncate">
                      {tier.ztbsdAnchor}
                    </div>
                  </div>
                  <span className="font-mono text-xs font-bold text-slate-200 tabular-nums shrink-0 pt-0.5">
                    {tier.count}
                  </span>
                </button>
              );
            })}
          </div>

          {/* ZeroTrustBSD Live Enforcement Policy Preview for Critical / High */}
          {(normalizedValue === 'critical' ||
            normalizedValue === 'high' ||
            normalizedValue === 'critical_high') && (
            <div className="px-3 py-2.5 bg-slate-900/90 border-t border-slate-800 space-y-2">
              <div className="flex items-center justify-between gap-2 font-mono text-[10px] text-slate-300">
                <span className="inline-flex items-center gap-1 text-cyan-300 font-semibold">
                  <Terminal className="w-3 h-3" />
                  <span>
                    {isFr
                      ? `Politique ZeroTrustBSD (${isolatedNetworkTargets.length} IP/CIDR)`
                      : `ZeroTrustBSD Anchor (${isolatedNetworkTargets.length} IP/CIDR)`}
                  </span>
                </span>
                <button
                  type="button"
                  onClick={handleCopyRule}
                  className="inline-flex items-center gap-1 text-slate-300 hover:text-cyan-300 cursor-pointer"
                >
                  {copiedRule ? (
                    <>
                      <Check className="w-3 h-3 text-emerald-400" />
                      <span className="text-emerald-300">{isFr ? 'Copié' : 'Copied'}</span>
                    </>
                  ) : (
                    <>
                      <Copy className="w-3 h-3" />
                      <span>{isFr ? 'Copier PF' : 'Copy PF'}</span>
                    </>
                  )}
                </button>
              </div>

              <pre className="p-2 rounded-md bg-slate-950 border border-slate-800 text-[10px] font-mono text-emerald-300/95 overflow-x-auto whitespace-pre-wrap break-all leading-relaxed">
                {ztbsdRuleSnippet}
              </pre>

              {onEnforceIsolatedBatch && isolatedNetworkTargets.length > 0 && (
                <button
                  type="button"
                  onClick={handleEnforceBatch}
                  className="w-full px-2.5 py-1.5 rounded-lg bg-rose-950/80 hover:bg-rose-900/80 border border-rose-700/80 text-rose-100 font-mono text-[11px] font-semibold inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                >
                  <Zap className="w-3.5 h-3.5 text-rose-300 shrink-0" />
                  <span>
                    {enforcedNotice
                      ? isFr
                        ? 'Isolé et poussé vers la liste de blocage'
                        : 'Enforced to Global Perimeter Deny-List'
                      : isFr
                        ? `Bloquer ${Math.min(10, isolatedNetworkTargets.length)} IOC Critiques/Élevés`
                        : `Enforce ${Math.min(10, isolatedNetworkTargets.length)} Isolated Critical/High IOCs`}
                  </span>
                </button>
              )}
            </div>
          )}
        </div>
      )}
    </div>
  );
};
