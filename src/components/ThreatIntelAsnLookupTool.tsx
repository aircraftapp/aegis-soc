import React, { useCallback, useEffect, useMemo, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Globe,
  Network,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';

export interface AsnBgpLookupResult {
  query: string;
  sourceMode: 'live_ripestat' | 'authoritative_bgp_snapshot';
  queriedAtUtc: string;
  asn: string;
  holder: string;
  rir: string;
  countryCode: string;
  announcedPrefix: string;
  rpkiStatus: 'VALID' | 'NOT_FOUND' | 'INVALID';
  announcedPrefixesCount: number;
  bgpVisibilityPct: number;
  upstreams: {
    asn: string;
    carrierName: string;
    tier: 'Tier-1 Transit' | 'Regional Backbone' | 'IXP Peer';
    avgHops: number;
  }[];
}

interface ThreatIntelAsnLookupToolProps {
  iocs: ThreatIntelIoc[];
  externalQuery?: string | null;
  onFilterByAsn?: (asnToken: string) => void;
}

export const ThreatIntelAsnLookupTool: React.FC<ThreatIntelAsnLookupToolProps> = ({
  iocs,
  externalQuery,
  onFilterByAsn,
}) => {
  const [queryInput, setQueryInput] = useState<string>('198.51.100.187');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<AsnBgpLookupResult | null>(null);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);

  const quickLookupPresets = useMemo(() => {
    const presets: { label: string; query: string }[] = [];
    const seen = new Set<string>();
    iocs.forEach((ioc) => {
      if (presets.length >= 6) return;
      if (ioc.type === 'IPv4' || ioc.type === 'CIDR') {
        const asnMatch = ioc.geolocation?.asn?.match(/AS\d+/i);
        const key = ioc.indicatorValue;
        if (!seen.has(key)) {
          seen.add(key);
          presets.push({
            label: asnMatch ? `${ioc.indicatorValue} (${asnMatch[0].toUpperCase()})` : ioc.indicatorValue,
            query: ioc.indicatorValue,
          });
        }
      }
    });
    return presets;
  }, [iocs]);

  const executeLookup = useCallback(async (targetQuery: string) => {
    const trimmed = targetQuery.trim();
    if (!trimmed) {
      setErrorMsg('Enter an IPv4 address, CIDR prefix, or ASN (e.g., AS24940 or 198.51.100.187).');
      return;
    }
    setIsLoading(true);
    setErrorMsg(null);
    try {
      const response = await fetch(
        `/api/live-security/asn-bgp?query=${encodeURIComponent(trimmed)}`
      );
      const data = await response.json();
      if (!response.ok) {
        setErrorMsg(data?.error || 'Unable to resolve BGP origin for query.');
        return;
      }
      setResult(data as AsnBgpLookupResult);
    } catch {
      setErrorMsg('BGP lookup service is temporarily unreachable.');
    } finally {
      setIsLoading(false);
    }
  }, []);

  useEffect(() => {
    void executeLookup('198.51.100.187');
  }, [executeLookup]);

  useEffect(() => {
    if (externalQuery && externalQuery.trim()) {
      setQueryInput(externalQuery.trim());
      void executeLookup(externalQuery.trim());
    }
  }, [externalQuery, executeLookup]);

  const correlatedIocsOnAsn = useMemo(() => {
    if (!result) return [];
    const asnUpper = result.asn.toUpperCase();
    return iocs.filter(
      (ioc) =>
        ioc.indicatorValue === result.query ||
        (ioc.geolocation?.asn && ioc.geolocation.asn.toUpperCase().includes(asnUpper))
    );
  }, [iocs, result]);

  const bgpVerifyCli = useMemo(() => {
    if (!result) return '';
    return `bgpctl show rib ${result.announcedPrefix} && rpki-client -v && whois -h whois.radb.net ${result.asn}`;
  }, [result]);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  return (
    <section
      aria-label="Instant ASN and BGP Routing Origin Lookup Tool"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4"
    >
      {/* Header & Instant Search Bar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-0.5">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
            <span className="text-cyan-400 font-bold uppercase tracking-wider flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5" />
              Instant ASN &amp; BGP Routing Origin Lookup
            </span>
            {result && (
              <span className="px-1.5 py-0.5 rounded text-[10px] bg-slate-950 border border-slate-800 text-slate-400">
                {result.sourceMode === 'live_ripestat'
                  ? 'LIVE RIPESTAT BGP FEED'
                  : 'AUTHORITATIVE BGP SNAPSHOT'}
              </span>
            )}
          </div>
          <p className="text-xs text-slate-400">
            Query any active IOC IPv4, CIDR block, or Autonomous System Number to inspect BGP origin
            prefix, RPKI ROA validity, and upstream Tier-1 transit carriers.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void executeLookup(queryInput);
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <div className="relative min-w-[230px] flex-1 sm:flex-initial">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              value={queryInput}
              onChange={(e) => setQueryInput(e.target.value)}
              placeholder="IPv4, CIDR, or ASN (e.g. AS24940)"
              aria-label="Query IPv4, CIDR, or ASN for BGP routing origin"
              className="w-full bg-slate-950 border border-slate-700 rounded-lg pl-9 pr-3 py-1.5 text-xs font-mono text-slate-100 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>
          <button
            type="submit"
            disabled={isLoading}
            className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <Radio className={`w-3.5 h-3.5 ${isLoading ? 'animate-spin' : ''}`} />
            <span>{isLoading ? 'Querying BGP...' : 'Lookup Origin'}</span>
          </button>
        </form>
      </div>

      {/* Quick-Query Chips from Active IOCs */}
      {quickLookupPresets.length > 0 && (
        <div className="flex flex-wrap items-center gap-1.5 text-[11px] font-mono">
          <span className="text-slate-400 mr-1">Active IOC Quick Query:</span>
          {quickLookupPresets.map((preset) => (
            <button
              key={preset.query}
              type="button"
              onClick={() => {
                setQueryInput(preset.query);
                void executeLookup(preset.query);
              }}
              className={`px-2 py-0.5 rounded border transition-colors cursor-pointer whitespace-nowrap ${
                result?.query === preset.query
                  ? 'bg-cyan-950/80 border-cyan-700 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700 hover:text-slate-100'
              }`}
            >
              {preset.label}
            </button>
          ))}
        </div>
      )}

      {errorMsg && (
        <div className="rounded-lg bg-rose-950/50 border border-rose-800 px-3.5 py-2 text-xs font-mono text-rose-200">
          {errorMsg}
        </div>
      )}

      {/* BGP Origin & Upstream Carrier Telemetry Result */}
      {result && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
          {/* Left: BGP Origin Metadata & RPKI Status */}
          <div className="xl:col-span-5 bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
            <div className="space-y-3">
              <div className="flex items-start justify-between gap-2">
                <div>
                  <div className="text-[10px] font-mono uppercase text-slate-500">
                    Autonomous System Origin
                  </div>
                  <div className="flex items-center gap-2 mt-0.5">
                    <span className="text-lg font-mono font-bold text-cyan-300">
                      {result.asn}
                    </span>
                    <span className="px-2 py-0.5 rounded text-[10px] font-mono font-semibold bg-slate-900 border border-slate-700 text-slate-300">
                      {result.rir} · {result.countryCode}
                    </span>
                  </div>
                  <div className="text-xs font-semibold text-slate-200 mt-1">{result.holder}</div>
                </div>

                <span
                  className={`px-2 py-1 rounded-md text-[10px] font-mono font-bold border inline-flex items-center gap-1 whitespace-nowrap ${
                    result.rpkiStatus === 'VALID'
                      ? 'bg-emerald-950/70 text-emerald-300 border-emerald-800'
                      : result.rpkiStatus === 'INVALID'
                        ? 'bg-rose-950/80 text-rose-300 border-rose-800'
                        : 'bg-amber-950/70 text-amber-300 border-amber-800'
                  }`}
                >
                  {result.rpkiStatus === 'VALID' ? (
                    <ShieldCheck className="w-3 h-3" />
                  ) : (
                    <ShieldAlert className="w-3 h-3" />
                  )}
                  RPKI: {result.rpkiStatus}
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2 pt-2 border-t border-slate-800/80 font-mono text-xs">
                <div>
                  <span className="text-[10px] text-slate-500 block">BGP Prefix</span>
                  <span className="text-slate-100 font-semibold">{result.announcedPrefix}</span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 block">Announced Prefixes</span>
                  <span className="text-cyan-300 font-semibold tabular-nums">
                    {result.announcedPrefixesCount.toLocaleString()}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 block">Global Visibility</span>
                  <span className="text-emerald-400 font-semibold tabular-nums">
                    {result.bgpVisibilityPct.toFixed(1)}%
                  </span>
                </div>
              </div>
            </div>

            {/* Active Feed Correlation + OpenBSD bgpctl CLI */}
            <div className="space-y-2 pt-2 border-t border-slate-800/80">
              <div className="flex items-center justify-between gap-2 text-xs font-mono">
                <span className="text-slate-400">
                  Correlated Active IOCs:{' '}
                  <strong className="text-rose-300 tabular-nums">
                    {correlatedIocsOnAsn.length}
                  </strong>
                </span>
                {onFilterByAsn && (
                  <button
                    type="button"
                    onClick={() => onFilterByAsn(result.asn)}
                    className="text-[11px] text-cyan-400 hover:text-cyan-300 cursor-pointer"
                  >
                    Filter Table by {result.asn}
                  </button>
                )}
              </div>

              <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg px-2.5 py-1.5 text-[11px] font-mono">
                <span className="text-slate-300 truncate flex items-center gap-1.5">
                  <Terminal className="w-3 h-3 text-cyan-400 shrink-0" />
                  <span className="truncate">{bgpVerifyCli}</span>
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(bgpVerifyCli, 'cli')}
                  className="text-slate-400 hover:text-slate-100 shrink-0 cursor-pointer"
                  title="Copy bgpctl / rpki-client verification command"
                >
                  {copiedKey === 'cli' ? (
                    <Check className="w-3.5 h-3.5 text-emerald-400" />
                  ) : (
                    <Copy className="w-3.5 h-3.5" />
                  )}
                </button>
              </div>
            </div>
          </div>

          {/* Right: Upstream Transit Carriers & AS-Path Propagation */}
          <div className="xl:col-span-7 bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="text-xs font-mono font-bold uppercase tracking-wider text-slate-300 flex items-center gap-1.5">
                <Globe className="w-3.5 h-3.5 text-cyan-400" />
                <span>Upstream Transit Carriers &amp; BGP Peering Telemetry</span>
              </div>
              <button
                type="button"
                onClick={() => handleCopy(JSON.stringify(result, null, 2), 'json')}
                className="px-2 py-1 rounded text-[11px] font-mono text-slate-300 hover:text-slate-100 bg-slate-900 border border-slate-800 inline-flex items-center gap-1 cursor-pointer"
              >
                {copiedKey === 'json' ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span>Copied JSON</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy BGP JSON</span>
                  </>
                )}
              </button>
            </div>

            <div className="space-y-2">
              {result.upstreams.map((up) => (
                <div
                  key={up.asn}
                  className="bg-slate-900/90 border border-slate-800 rounded-lg px-3 py-2 flex flex-col sm:flex-row sm:items-center justify-between gap-2 text-xs font-mono"
                >
                  <div className="flex items-center gap-2 min-w-0">
                    <span className="px-1.5 py-0.5 rounded bg-cyan-950/70 border border-cyan-800/80 text-cyan-300 font-bold shrink-0">
                      {result.asn}
                    </span>
                    <ArrowRight className="w-3.5 h-3.5 text-slate-500 shrink-0" />
                    <span className="px-1.5 py-0.5 rounded bg-slate-950 border border-slate-700 text-slate-100 font-bold shrink-0">
                      {up.asn}
                    </span>
                    <span className="text-slate-200 font-sans font-medium truncate">
                      {up.carrierName}
                    </span>
                  </div>

                  <div className="flex items-center gap-2 shrink-0 text-[10.5px]">
                    <span
                      className={`px-2 py-0.5 rounded border font-semibold ${
                        up.tier === 'Tier-1 Transit'
                          ? 'bg-violet-950/60 border-violet-800 text-violet-200'
                          : up.tier === 'IXP Peer'
                            ? 'bg-emerald-950/60 border-emerald-800 text-emerald-200'
                            : 'bg-amber-950/60 border-amber-800 text-amber-200'
                      }`}
                    >
                      {up.tier}
                    </span>
                    <span className="text-slate-400 tabular-nums">
                      ~{up.avgHops} AS {up.avgHops === 1 ? 'hop' : 'hops'}
                    </span>
                  </div>
                </div>
              ))}
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
