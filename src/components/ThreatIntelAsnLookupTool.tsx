import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  ArrowRight,
  Check,
  Copy,
  Download,
  Globe,
  History,
  Network,
  Radio,
  Search,
  ShieldAlert,
  ShieldCheck,
  Terminal,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { useTheme } from '../context/ThemeContext';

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
  onQuarantineIndicator?: (indicator: string) => void;
}

export const ThreatIntelAsnLookupTool: React.FC<ThreatIntelAsnLookupToolProps> = ({
  iocs,
  externalQuery,
  onFilterByAsn,
  onQuarantineIndicator,
}) => {
  const { isSocLight } = useTheme();
  const [queryInput, setQueryInput] = useState<string>('198.51.100.187');
  const [isLoading, setIsLoading] = useState<boolean>(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [result, setResult] = useState<AsnBgpLookupResult | null>(null);
  const [selectedUpstreamAsn, setSelectedUpstreamAsn] = useState<string | null>(null);
  const [lookupHistory, setLookupHistory] = useState<string[]>([]);
  const [copiedKey, setCopiedKey] = useState<string | null>(null);
  const [svgSavedNotice, setSvgSavedNotice] = useState<boolean>(false);
  const [policyTab, setPolicyTab] = useState<'bgpctl' | 'openbgpd' | 'frr'>('bgpctl');

  const bgpSvgRef = useRef<SVGSVGElement | null>(null);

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
            label: asnMatch
              ? `${ioc.indicatorValue} (${asnMatch[0].toUpperCase()})`
              : ioc.indicatorValue,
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
      setErrorMsg(
        'Enter an IPv4 address, CIDR prefix, or ASN (e.g., AS24940 or 198.51.100.187).'
      );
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
      const typed = data as AsnBgpLookupResult;
      setResult(typed);
      setSelectedUpstreamAsn(typed.upstreams[0]?.asn || null);
      setLookupHistory((prev) => {
        const next = [trimmed, ...prev.filter((item) => item !== trimmed)];
        return next.slice(0, 5);
      });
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

  const activeUpstream = useMemo(() => {
    if (!result || result.upstreams.length === 0) return null;
    return (
      result.upstreams.find((u) => u.asn === selectedUpstreamAsn) || result.upstreams[0]
    );
  }, [result, selectedUpstreamAsn]);

  const activeCliCommand = useMemo(() => {
    if (!result) return '';
    const originNum = result.asn.replace(/^AS/i, '');
    const upstreamNum = activeUpstream ? activeUpstream.asn.replace(/^AS/i, '') : '1299';
    if (policyTab === 'openbgpd') {
      return `deny from any prefix ${result.announcedPrefix} # RPKI:${result.rpkiStatus} origin AS${originNum} via AS${upstreamNum}`;
    }
    if (policyTab === 'frr') {
      return `ip prefix-list BLOCK_CTI seq 10 deny ${result.announcedPrefix} && bgp as-path access-list BLOCK_AS deny _${originNum}$`;
    }
    return `bgpctl show rib ${result.announcedPrefix} && rpki-client -v && whois -h whois.radb.net ${result.asn}`;
  }, [result, activeUpstream, policyTab]);

  const handleCopy = (text: string, key: string) => {
    navigator.clipboard.writeText(text);
    setCopiedKey(key);
    setTimeout(() => setCopiedKey(null), 2000);
  };

  const handleExportBgpSvg = () => {
    const svg = bgpSvgRef.current;
    if (!svg || !result) return;
    const raw = new XMLSerializer().serializeToString(svg);
    const withXmlns = raw.includes('xmlns=')
      ? raw
      : raw.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
    const blob = new Blob([withXmlns], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_bgp_aspath_${result.asn.toLowerCase()}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setSvgSavedNotice(true);
    setTimeout(() => setSvgSavedNotice(false), 2600);
  };

  // Theme-aware SVG palette for crisp contrast in Dark & SOC Light modes
  const pal = useMemo(() => {
    if (isSocLight) {
      return {
        bg: '#f8fafc',
        grid: '#e2e8f0',
        panel: '#ffffff',
        border: '#cbd5e1',
        textPrimary: '#0f172a',
        textSecondary: '#334155',
        textMuted: '#64748b',
        iocFill: '#fff1f2',
        iocStroke: '#e11d48',
        iocText: '#be123c',
        originFill: '#e0f2fe',
        originStroke: '#0284c7',
        originText: '#0369a1',
        tier1Fill: '#f3e8ff',
        tier1Stroke: '#7c3aed',
        tier1Text: '#6d28d9',
        ixpFill: '#ecfdf5',
        ixpStroke: '#059669',
        ixpText: '#047857',
        regionalFill: '#fef3c7',
        regionalStroke: '#d97706',
        regionalText: '#b45309',
        edgeFill: '#f1f5f9',
        edgeStroke: '#475569',
        valid: '#059669',
        invalid: '#e11d48',
        notFound: '#d97706',
        selectedStroke: '#020617',
      };
    }
    return {
      bg: '#020617',
      grid: '#0f172a',
      panel: '#0b1224',
      border: '#1e293b',
      textPrimary: '#f1f5f9',
      textSecondary: '#cbd5e1',
      textMuted: '#94a3b8',
      iocFill: '#4c0519',
      iocStroke: '#fb7185',
      iocText: '#fda4af',
      originFill: '#082f49',
      originStroke: '#38bdf8',
      originText: '#7dd3fc',
      tier1Fill: '#2e1065',
      tier1Stroke: '#a855f7',
      tier1Text: '#d8b4fe',
      ixpFill: '#052e2b',
      ixpStroke: '#10b981',
      ixpText: '#6ee7b7',
      regionalFill: '#451a03',
      regionalStroke: '#f59e0b',
      regionalText: '#fcd34d',
      edgeFill: '#0f172a',
      edgeStroke: '#475569',
      valid: '#10b981',
      invalid: '#fb7185',
      notFound: '#f59e0b',
      selectedStroke: '#ffffff',
    };
  }, [isSocLight]);

  const rpkiColor = useMemo(() => {
    if (!result) return pal.notFound;
    if (result.rpkiStatus === 'VALID') return pal.valid;
    if (result.rpkiStatus === 'INVALID') return pal.invalid;
    return pal.notFound;
  }, [result, pal]);

  // Visibility radial gauge arc calculation
  const gaugeRadius = 24;
  const gaugeCircumference = 2 * Math.PI * gaugeRadius;
  const visibilityPct = result ? Math.max(0, Math.min(100, result.bgpVisibilityPct)) : 0;
  const gaugeDashOffset = gaugeCircumference * (1 - visibilityPct / 100);

  return (
    <section
      aria-label="Instant ASN and BGP Routing Origin Lookup Tool"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4"
    >
      {/* Header & Instant Search Bar */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3 pb-3 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <span className="text-cyan-400 font-bold flex items-center gap-1.5">
              <Network className="w-4 h-4 shrink-0" />
              <span>Instant ASN &amp; BGP Routing Origin Lookup</span>
            </span>
            {result && (
              <>
                <span className="text-slate-600" aria-hidden="true">
                  ·
                </span>
                <span className="text-[11px] text-slate-400">
                  {result.sourceMode === 'live_ripestat'
                    ? 'Live RIPEstat BGP Feed'
                    : 'Authoritative BGP Routing Snapshot'}
                </span>
              </>
            )}
          </div>
          <p className="text-xs text-slate-400">
            Inspect BGP routing origin prefixes, RPKI ROA validity, global DFZ reachability, and
            upstream Tier-1 transit carrier paths for any active IOC IPv4, CIDR, or ASN.
          </p>
        </div>

        <form
          onSubmit={(e) => {
            e.preventDefault();
            void executeLookup(queryInput);
          }}
          className="flex flex-wrap items-center gap-2"
        >
          <div className="relative min-w-[235px] flex-1 sm:flex-initial">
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
            className="px-3.5 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 disabled:opacity-50 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
          >
            <Radio className={`w-3.5 h-3.5 shrink-0 ${isLoading ? 'animate-spin' : ''}`} />
            <span>{isLoading ? 'Querying BGP...' : 'Lookup Origin'}</span>
          </button>
          {result && (
            <button
              type="button"
              onClick={handleExportBgpSvg}
              className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-mono inline-flex items-center gap-1.5 whitespace-nowrap shrink-0 transition-colors cursor-pointer"
              title="Download the BGP AS-Path topology graphic as an SVG"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>{svgSavedNotice ? 'SVG Saved' : 'Export Graph SVG'}</span>
            </button>
          )}
        </form>
      </div>

      {/* Quick-Query Controls from Active IOCs + Recent History */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-2 text-[11px] font-mono">
        {quickLookupPresets.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5">
            <span className="text-slate-400 mr-1 whitespace-nowrap">Active IOC Quick Query:</span>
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

        {lookupHistory.length > 1 && (
          <div className="flex items-center gap-1.5 shrink-0">
            <History className="w-3 h-3 text-slate-500 shrink-0" />
            <span className="text-slate-500 whitespace-nowrap">Recent:</span>
            {lookupHistory.slice(0, 3).map((item) => (
              <button
                key={item}
                type="button"
                onClick={() => {
                  setQueryInput(item);
                  void executeLookup(item);
                }}
                className="text-slate-400 hover:text-cyan-300 underline decoration-slate-700 hover:decoration-cyan-500 cursor-pointer whitespace-nowrap"
              >
                {item}
              </button>
            ))}
          </div>
        )}
      </div>

      {errorMsg && (
        <div className="rounded-lg bg-rose-950/50 border border-rose-800 px-3.5 py-2 text-xs font-mono text-rose-200">
          {errorMsg}
        </div>
      )}

      {/* Enhanced Interactive SVG BGP AS-Path & Upstream Carrier Routing Graph */}
      {result && (
        <div className="space-y-4">
          <div className="rounded-xl border border-slate-800 bg-slate-950 overflow-hidden">
            <svg
              ref={bgpSvgRef}
              data-theme-aware="true"
              viewBox="0 0 1060 278"
              className="w-full h-auto block select-none"
              role="img"
              aria-label={`BGP AS-Path and upstream transit carrier routing diagram for ${result.asn}`}
            >
              <defs>
                <pattern
                  id="bgp-topo-grid"
                  width="28"
                  height="28"
                  patternUnits="userSpaceOnUse"
                >
                  <path
                    d="M 28 0 L 0 0 0 28"
                    fill="none"
                    stroke={pal.grid}
                    strokeWidth="0.7"
                  />
                </pattern>
                <linearGradient id="bgpLinkCyan" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stopColor={pal.iocStroke} />
                  <stop offset="100%" stopColor={pal.originStroke} />
                </linearGradient>
                <marker
                  id="bgpArrowCyan"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={pal.originStroke} />
                </marker>
                <marker
                  id="bgpArrowViolet"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={pal.tier1Stroke} />
                </marker>
                <marker
                  id="bgpArrowEmerald"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={pal.ixpStroke} />
                </marker>
              </defs>

              {/* Background & Technical Grid */}
              <rect width="1060" height="278" fill={pal.bg} />
              <rect width="1060" height="278" fill="url(#bgp-topo-grid)" />

              {/* Stage Headers */}
              <text
                x={24}
                y={22}
                fontSize="10"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.textMuted}
              >
                1. QUERIED INDICATOR &amp; PREFIX
              </text>
              <text
                x={252}
                y={22}
                fontSize="10"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.originText}
              >
                2. ORIGIN AUTONOMOUS SYSTEM
              </text>
              <text
                x={548}
                y={22}
                fontSize="10"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.tier1Text}
              >
                3. UPSTREAM TRANSIT CARRIERS &amp; IXP PEERS
              </text>
              <text
                x={888}
                y={22}
                fontSize="10"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.textMuted}
              >
                4. GLOBAL DFZ / EDGE
              </text>

              {/* Stage 1: Queried Indicator / Announced Prefix */}
              <rect
                x={24}
                y={74}
                width={186}
                height={128}
                rx={10}
                fill={pal.iocFill}
                stroke={pal.iocStroke}
                strokeWidth={1.6}
              />
              <text
                x={117}
                y={102}
                textAnchor="middle"
                fontSize="9.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.iocText}
              >
                ACTIVE CTI TARGET
              </text>
              <text
                x={117}
                y={128}
                textAnchor="middle"
                fontSize="13"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={800}
                fill={pal.textPrimary}
              >
                {result.query.length > 18 ? `${result.query.slice(0, 17)}…` : result.query}
              </text>
              <line
                x1={42}
                y1={142}
                x2={192}
                y2={142}
                stroke={pal.iocStroke}
                strokeOpacity={0.35}
                strokeWidth={1}
              />
              <text
                x={117}
                y={161}
                textAnchor="middle"
                fontSize="9.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.textSecondary}
              >
                BGP Prefix
              </text>
              <text
                x={117}
                y={179}
                textAnchor="middle"
                fontSize="11.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.iocText}
              >
                {result.announcedPrefix}
              </text>

              {/* Link 1 -> 2 */}
              <line
                x1={210}
                y1={138}
                x2={248}
                y2={138}
                stroke="url(#bgpLinkCyan)"
                strokeWidth={2.2}
                markerEnd="url(#bgpArrowCyan)"
              />

              {/* Stage 2: Origin Autonomous System Node + Radial DFZ Gauge */}
              <rect
                x={252}
                y={46}
                width={236}
                height={186}
                rx={12}
                fill={pal.originFill}
                stroke={pal.originStroke}
                strokeWidth={1.8}
              />
              <text
                x={268}
                y={72}
                fontSize="16"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={800}
                fill={pal.originText}
              >
                {result.asn}
              </text>
              <text
                x={472}
                y={70}
                textAnchor="end"
                fontSize="9.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.textSecondary}
              >
                {result.rir} · {result.countryCode}
              </text>
              <text
                x={268}
                y={92}
                fontSize="10.5"
                fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
                fontWeight={600}
                fill={pal.textPrimary}
              >
                {result.holder.length > 30 ? `${result.holder.slice(0, 29)}…` : result.holder}
              </text>

              {/* RPKI ROA Status Box inside Origin Node */}
              <rect
                x={268}
                y={106}
                width={204}
                height={32}
                rx={6}
                fill={pal.panel}
                stroke={rpkiColor}
                strokeWidth={1.2}
              />
              <text
                x={278}
                y={126}
                fontSize="10"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={rpkiColor}
              >
                RPKI ROA: {result.rpkiStatus}
              </text>
              <text
                x={462}
                y={126}
                textAnchor="end"
                fontSize="9.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.textMuted}
              >
                RFC 6811
              </text>

              {/* Radial DFZ Visibility Ring + Prefix Counter */}
              <g transform="translate(304, 184)">
                <circle
                  r={gaugeRadius}
                  fill="none"
                  stroke={pal.border}
                  strokeWidth={5}
                />
                <circle
                  r={gaugeRadius}
                  fill="none"
                  stroke={pal.valid}
                  strokeWidth={5}
                  strokeLinecap="round"
                  strokeDasharray={gaugeCircumference}
                  strokeDashoffset={gaugeDashOffset}
                  transform="rotate(-90)"
                />
                <text
                  x={0}
                  y={3}
                  textAnchor="middle"
                  fontSize="10"
                  fontFamily="JetBrains Mono, ui-monospace, monospace"
                  fontWeight={800}
                  fill={pal.textPrimary}
                >
                  {visibilityPct.toFixed(0)}%
                </text>
              </g>
              <text
                x={344}
                y={170}
                fontSize="9"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.textMuted}
              >
                DFZ Global Visibility
              </text>
              <text
                x={344}
                y={186}
                fontSize="11"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.valid}
              >
                {result.bgpVisibilityPct.toFixed(1)}% Reachable
              </text>
              <text
                x={344}
                y={204}
                fontSize="9.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.textSecondary}
              >
                {result.announcedPrefixesCount.toLocaleString()} Announced Prefixes
              </text>

              {/* Stage 3: Dynamic Curved BGP Links & Clickable Upstream Carrier Nodes */}
              {result.upstreams.slice(0, 4).map((up, idx, arr) => {
                const count = arr.length;
                const totalH = count * 52 + (count - 1) * 10;
                const topStart = Math.max(36, (278 - totalH) / 2);
                const nodeY = topStart + idx * 62;
                const centerY = nodeY + 26;
                const isSelected = activeUpstream?.asn === up.asn;

                const isTier1 = up.tier === 'Tier-1 Transit';
                const isIxp = up.tier === 'IXP Peer';
                const fill = isTier1
                  ? pal.tier1Fill
                  : isIxp
                    ? pal.ixpFill
                    : pal.regionalFill;
                const stroke = isTier1
                  ? pal.tier1Stroke
                  : isIxp
                    ? pal.ixpStroke
                    : pal.regionalStroke;
                const accent = isTier1
                  ? pal.tier1Text
                  : isIxp
                    ? pal.ixpText
                    : pal.regionalText;
                const marker = isIxp ? 'url(#bgpArrowEmerald)' : 'url(#bgpArrowViolet)';

                const curveIn = `M 488 138 C 516 138, 518 ${centerY}, 544 ${centerY}`;
                const curveOut = `M 822 ${centerY} C 854 ${centerY}, 856 138, 884 138`;

                return (
                  <g key={up.asn}>
                    {/* Origin -> Upstream BGP Peering Path */}
                    <path
                      d={curveIn}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={isSelected ? 2.4 : 1.5}
                      strokeOpacity={isSelected ? 1 : 0.65}
                      markerEnd={marker}
                    />
                    {/* Upstream -> Global DFZ / AegisCore Edge Path */}
                    <path
                      d={curveOut}
                      fill="none"
                      stroke={stroke}
                      strokeWidth={isSelected ? 2.1 : 1.2}
                      strokeOpacity={isSelected ? 0.95 : 0.45}
                      strokeDasharray={isIxp ? '4 3' : undefined}
                    />

                    {/* Clickable Upstream Carrier Card */}
                    <g
                      onClick={() => setSelectedUpstreamAsn(up.asn)}
                      style={{ cursor: 'pointer' }}
                      role="button"
                      tabIndex={0}
                      aria-label={`Inspect upstream carrier ${up.asn} ${up.carrierName}`}
                      onKeyDown={(e) => {
                        if (e.key === 'Enter' || e.key === ' ') {
                          e.preventDefault();
                          setSelectedUpstreamAsn(up.asn);
                        }
                      }}
                    >
                      <rect
                        x={548}
                        y={nodeY}
                        width={274}
                        height={52}
                        rx={8}
                        fill={fill}
                        stroke={isSelected ? pal.selectedStroke : stroke}
                        strokeWidth={isSelected ? 2.1 : 1.3}
                      />
                      <text
                        x={562}
                        y={nodeY + 21}
                        fontSize="11.5"
                        fontFamily="JetBrains Mono, ui-monospace, monospace"
                        fontWeight={800}
                        fill={accent}
                      >
                        {up.asn}
                      </text>
                      <text
                        x={808}
                        y={nodeY + 21}
                        textAnchor="end"
                        fontSize="9.5"
                        fontFamily="JetBrains Mono, ui-monospace, monospace"
                        fontWeight={700}
                        fill={pal.textSecondary}
                      >
                        {up.tier} · ~{up.avgHops}h
                      </text>
                      <text
                        x={562}
                        y={nodeY + 39}
                        fontSize="10.5"
                        fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
                        fontWeight={600}
                        fill={pal.textPrimary}
                      >
                        {up.carrierName.length > 34
                          ? `${up.carrierName.slice(0, 33)}…`
                          : up.carrierName}
                      </text>
                    </g>
                  </g>
                );
              })}

              {/* Stage 4: Global Internet DFZ / AegisCore Perimeter Edge */}
              <rect
                x={888}
                y={74}
                width={148}
                height={128}
                rx={10}
                fill={pal.edgeFill}
                stroke={pal.edgeStroke}
                strokeWidth={1.6}
              />
              <text
                x={962}
                y={104}
                textAnchor="middle"
                fontSize="9.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fontWeight={700}
                fill={pal.textMuted}
              >
                DFZ &amp; PERIMETER
              </text>
              <text
                x={962}
                y={128}
                textAnchor="middle"
                fontSize="11.5"
                fontFamily="Plus Jakarta Sans, system-ui, sans-serif"
                fontWeight={700}
                fill={pal.textPrimary}
              >
                AegisCore Edge
              </text>
              <text
                x={962}
                y={149}
                textAnchor="middle"
                fontSize="9.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.originText}
              >
                {correlatedIocsOnAsn.length} Correlated IOC{correlatedIocsOnAsn.length === 1 ? '' : 's'}
              </text>
              <text
                x={962}
                y={170}
                textAnchor="middle"
                fontSize="9"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.valid}
              >
                eBGP + GTSM + RPKI
              </text>
              <text
                x={962}
                y={187}
                textAnchor="middle"
                fontSize="8.5"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.textMuted}
              >
                Click carrier to inspect
              </text>

              {/* Footer Caption */}
              <text
                x={24}
                y={264}
                fontSize="9"
                fontFamily="JetBrains Mono, ui-monospace, monospace"
                fill={pal.textMuted}
              >
                AS-Path Propagation: {result.announcedPrefix} → {result.asn} ({result.countryCode}) →{' '}
                {result.upstreams.map((u) => u.asn).join(' / ')} → Global Internet DFZ · Queried{' '}
                {result.queriedAtUtc.slice(11, 19)} UTC
              </text>
            </svg>
          </div>

          {/* Lower Detail Split: Selected Upstream Carrier Telemetry + Actionable BGP Mitigation CLI */}
          <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
            {/* Left: Origin & Active Upstream Peering Telemetry */}
            <div className="xl:col-span-5 bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
              <div className="space-y-2.5">
                <div className="flex items-start justify-between gap-2">
                  <div>
                    <div className="text-[11px] font-mono text-slate-400">
                      Origin Autonomous System · {result.rir} ({result.countryCode})
                    </div>
                    <div className="flex items-center gap-2 mt-0.5">
                      <span className="text-base font-mono font-bold text-cyan-300">
                        {result.asn}
                      </span>
                      <span className="text-xs font-semibold text-slate-100 truncate">
                        {result.holder}
                      </span>
                    </div>
                  </div>
                  <span
                    className={`inline-flex items-center gap-1 text-[11px] font-mono font-bold whitespace-nowrap shrink-0 ${
                      result.rpkiStatus === 'VALID'
                        ? 'text-emerald-400'
                        : result.rpkiStatus === 'INVALID'
                          ? 'text-rose-400'
                          : 'text-amber-400'
                    }`}
                  >
                    {result.rpkiStatus === 'VALID' ? (
                      <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                    ) : (
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                    )}
                    <span>RPKI {result.rpkiStatus}</span>
                  </span>
                </div>

                {activeUpstream && (
                  <div className="pt-2.5 border-t border-slate-800/80 space-y-1 text-xs">
                    <div className="text-[11px] font-mono text-slate-400">
                      Selected Upstream Transit Path
                    </div>
                    <div className="flex flex-wrap items-center gap-1.5 font-mono text-slate-200">
                      <span className="text-cyan-300 font-bold">{result.asn}</span>
                      <ArrowRight className="w-3 h-3 text-slate-500 shrink-0" />
                      <span className="text-violet-300 font-bold">{activeUpstream.asn}</span>
                      <span className="font-sans font-medium text-slate-100">
                        {activeUpstream.carrierName}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-slate-400 tabular-nums">
                      Tier: {activeUpstream.tier} · Est. Distance: ~{activeUpstream.avgHops} AS{' '}
                      {activeUpstream.avgHops === 1 ? 'hop' : 'hops'} · Prefix:{' '}
                      {result.announcedPrefix}
                    </div>
                  </div>
                )}
              </div>

              <div className="flex flex-wrap items-center justify-between gap-2 pt-2.5 border-t border-slate-800/80 text-xs font-mono">
                <span className="text-slate-400 tabular-nums">
                  Correlated Active IOCs:{' '}
                  <strong className="text-rose-300">{correlatedIocsOnAsn.length}</strong>
                </span>
                <div className="flex items-center gap-2">
                  {onFilterByAsn && (
                    <button
                      type="button"
                      onClick={() => onFilterByAsn(result.asn)}
                      className="text-[11px] text-cyan-400 hover:text-cyan-300 whitespace-nowrap cursor-pointer"
                    >
                      Filter Feed by {result.asn}
                    </button>
                  )}
                  {onQuarantineIndicator && (
                    <button
                      type="button"
                      onClick={() => onQuarantineIndicator(result.announcedPrefix)}
                      className="px-2 py-0.5 rounded bg-rose-950/70 hover:bg-rose-900/70 border border-rose-800 text-rose-200 text-[11px] whitespace-nowrap transition-colors cursor-pointer"
                    >
                      Quarantine Prefix
                    </button>
                  )}
                </div>
              </div>
            </div>

            {/* Right: Upstream Carriers Quick Selector + Multi-NOS BGP Policy CLI */}
            <div className="xl:col-span-7 bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-3">
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="text-xs font-mono font-semibold text-slate-200 flex items-center gap-1.5">
                    <Globe className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span>Upstream Carriers &amp; BGP Route Verification</span>
                  </div>
                  <div className="flex items-center gap-1.5">
                    <div
                      className="inline-flex p-0.5 rounded-md bg-slate-900 border border-slate-800 text-[10.5px] font-mono"
                      role="tablist"
                      aria-label="Select BGP verification or mitigation syntax"
                    >
                      {(
                        [
                          { id: 'bgpctl', label: 'Verify CLI' },
                          { id: 'openbgpd', label: 'OpenBGPD' },
                          { id: 'frr', label: 'FRRouting' },
                        ] as const
                      ).map((tab) => (
                        <button
                          key={tab.id}
                          type="button"
                          role="tab"
                          aria-selected={policyTab === tab.id}
                          onClick={() => setPolicyTab(tab.id)}
                          className={`px-2 py-0.5 rounded transition-colors whitespace-nowrap cursor-pointer ${
                            policyTab === tab.id
                              ? 'bg-cyan-950 text-cyan-200 font-semibold'
                              : 'text-slate-400 hover:text-slate-200'
                          }`}
                        >
                          {tab.label}
                        </button>
                      ))}
                    </div>
                    <button
                      type="button"
                      onClick={() => handleCopy(JSON.stringify(result, null, 2), 'json')}
                      className="px-2 py-1 rounded text-[11px] font-mono text-slate-300 hover:text-slate-100 bg-slate-900 border border-slate-800 inline-flex items-center gap-1 whitespace-nowrap cursor-pointer"
                    >
                      {copiedKey === 'json' ? (
                        <>
                          <Check className="w-3 h-3 text-emerald-400 shrink-0" />
                          <span>Copied JSON</span>
                        </>
                      ) : (
                        <>
                          <Copy className="w-3 h-3 shrink-0" />
                          <span>Copy BGP JSON</span>
                        </>
                      )}
                    </button>
                  </div>
                </div>

                <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                  {result.upstreams.map((up) => {
                    const isSelected = activeUpstream?.asn === up.asn;
                    return (
                      <button
                        key={up.asn}
                        type="button"
                        onClick={() => setSelectedUpstreamAsn(up.asn)}
                        className={`text-left rounded-lg px-3 py-2 border transition-colors cursor-pointer flex items-center justify-between gap-2 text-xs font-mono ${
                          isSelected
                            ? 'bg-cyan-950/40 border-cyan-700 text-slate-100'
                            : 'bg-slate-900/80 border-slate-800 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="flex items-center gap-1.5">
                            <span className="font-bold text-cyan-300">{up.asn}</span>
                            <span className="text-slate-500" aria-hidden="true">
                              ·
                            </span>
                            <span className="font-sans text-slate-200 font-medium truncate">
                              {up.carrierName}
                            </span>
                          </div>
                          <div className="text-[10.5px] text-slate-400 mt-0.5 tabular-nums">
                            {up.tier} · ~{up.avgHops} AS {up.avgHops === 1 ? 'hop' : 'hops'}
                          </div>
                        </div>
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className="flex items-center justify-between gap-2 bg-slate-900 border border-slate-800 rounded-lg px-3 py-2 text-[11px] font-mono">
                <span className="text-slate-200 truncate flex items-center gap-1.5">
                  <Terminal className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                  <span className="truncate">{activeCliCommand}</span>
                </span>
                <button
                  type="button"
                  onClick={() => handleCopy(activeCliCommand, 'cli')}
                  className="text-slate-400 hover:text-slate-100 shrink-0 cursor-pointer"
                  title="Copy BGP verification or mitigation command"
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
        </div>
      )}
    </section>
  );
};
