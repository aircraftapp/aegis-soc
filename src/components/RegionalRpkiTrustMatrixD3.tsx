import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Globe2,
  ShieldAlert,
  ShieldCheck,
  AlertTriangle,
  ArrowRight,
  Ban,
  Network,
  Eye,
} from 'lucide-react';
import { RpkiInvalidAnnouncement } from './RpkiHijackAlertCenter';

interface RegionalRpkiTrustMatrixD3Props {
  invalidAnnouncements: RpkiInvalidAnnouncement[];
  mitigatedAlertIds: string[];
  onInitiateRouteMapRejection: (announcement: RpkiInvalidAnnouncement) => void;
}

type RpkiRegion = 'EMEA' | 'APAC' | 'AMER';

interface RegionRoaSummary {
  region: RpkiRegion;
  label: string;
  validCount: number;
  unknownCount: number;
  invalidCount: number;
  validPct: number;
  highRiskPeeringPoints: string[];
}

const REGION_BASELINES: Record<
  RpkiRegion,
  { label: string; validCount: number; unknownCount: number; highRiskPeeringPoints: string[] }
> = {
  EMEA: {
    label: 'EMEA · RIPE NCC',
    validCount: 14820,
    unknownCount: 1120,
    highRiskPeeringPoints: ['DE-CIX Frankfurt IXP', 'AMS-IX Amsterdam', 'LINX LON1'],
  },
  APAC: {
    label: 'APAC · APNIC',
    validCount: 11240,
    unknownCount: 1690,
    highRiskPeeringPoints: ['Equinix SG1 Singapore', 'BBIX Tokyo IX', 'HKIX Hong Kong'],
  },
  AMER: {
    label: 'AMER · ARIN / LACNIC',
    validCount: 16410,
    unknownCount: 1430,
    highRiskPeeringPoints: ['Equinix Ashburn US-East', 'Any2Exchange Los Angeles', 'IX.br São Paulo'],
  },
};

export const RegionalRpkiTrustMatrixD3: React.FC<RegionalRpkiTrustMatrixD3Props> = ({
  invalidAnnouncements,
  mitigatedAlertIds,
  onInitiateRouteMapRejection,
}) => {
  const chartContainerRef = useRef<HTMLDivElement | null>(null);
  const [selectedRegion, setSelectedRegion] = useState<'ALL' | RpkiRegion>('ALL');
  const [selectedAnnouncementId, setSelectedAnnouncementId] = useState<string | null>(
    invalidAnnouncements[0]?.id || null
  );
  const [highContrastMode, setHighContrastMode] = useState(false);

  // Aggregate ROA stats dynamically by region including any live simulated Invalid announcements
  const regionalStats = useMemo<RegionRoaSummary[]>(() => {
    return (['EMEA', 'APAC', 'AMER'] as RpkiRegion[]).map((region) => {
      const base = REGION_BASELINES[region];
      const regionInvalids = invalidAnnouncements.filter((a) => a.region === region);
      const invalidCount = regionInvalids.length;
      const total = base.validCount + base.unknownCount + invalidCount;
      const validPct = Number(((base.validCount / Math.max(1, total)) * 100).toFixed(2));
      return {
        region,
        label: base.label,
        validCount: base.validCount,
        unknownCount: base.unknownCount,
        invalidCount,
        validPct,
        highRiskPeeringPoints: base.highRiskPeeringPoints,
      };
    });
  }, [invalidAnnouncements]);

  // Render D3.js Regional RPKI Trust Matrix (Regions x ROA States + Risk Highlighting)
  useEffect(() => {
    const container = chartContainerRef.current;
    if (!container) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;

    const drawMatrix = () => {
      const width = Math.max(460, container.clientWidth);
      const height = 250;
      const margin = { top: 34, right: 20, bottom: 26, left: 144 };
      const innerW = width - margin.left - margin.right;
      const innerH = height - margin.top - margin.bottom;

      const root = d3.select(container);
      root.selectAll('*').remove();

      const svg = root
        .append('svg')
        .attr('width', width)
        .attr('height', height)
        .attr('viewBox', `0 0 ${width} ${height}`)
        .attr('role', 'img')
        .attr('aria-label', 'Regional RPKI ROA Trust Matrix across EMEA, APAC, and AMER');

      const g = svg.append('g').attr('transform', `translate(${margin.left},${margin.top})`);

      const columns = ['ROA Valid', 'NotFound / Unknown', 'Invalid (High-Risk)', 'Trust Ratio %'] as const;

      const xScale = d3
        .scaleBand<string>()
        .domain([...columns])
        .range([0, innerW])
        .padding(0.09);

      const yScale = d3
        .scaleBand<string>()
        .domain(regionalStats.map((r) => r.region))
        .range([0, innerH])
        .padding(0.16);

      // Column Headers
      g.append('g')
        .selectAll('text')
        .data([...columns])
        .join('text')
        .attr('x', (d) => (xScale(d) || 0) + xScale.bandwidth() / 2)
        .attr('y', -12)
        .attr('text-anchor', 'middle')
        .attr('fill', (d) => (d.includes('Invalid') ? '#fca5a5' : '#94a3b8'))
        .attr('font-size', width < 640 ? '9.5px' : '10.5px')
        .attr('font-weight', (d) => (d.includes('Invalid') ? '700' : '500'))
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d);

      // Row Headers (clickable region filter)
      g.append('g')
        .selectAll('text')
        .data(regionalStats)
        .join('text')
        .attr('x', -12)
        .attr('y', (d) => (yScale(d.region) || 0) + yScale.bandwidth() / 2)
        .attr('dy', '0.35em')
        .attr('text-anchor', 'end')
        .attr('fill', (d) => (selectedRegion === d.region ? '#22d3ee' : '#cbd5e1'))
        .attr('font-size', '11px')
        .attr('font-weight', (d) => (selectedRegion === d.region ? '700' : '500'))
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .style('cursor', 'pointer')
        .text((d) => d.label)
        .on('click', (_ev, d) => {
          setSelectedRegion((prev) => (prev === d.region ? 'ALL' : d.region));
        });

      interface MatrixCell {
        region: RpkiRegion;
        col: (typeof columns)[number];
        displayValue: string;
        subLabel: string;
        fill: string;
        stroke: string;
        isHighRisk: boolean;
      }

      const cells: MatrixCell[] = [];
      regionalStats.forEach((stat) => {
        const unmitigatedInvalid = invalidAnnouncements.filter(
          (a) => a.region === stat.region && !mitigatedAlertIds.includes(a.id)
        ).length;

        cells.push(
          {
            region: stat.region,
            col: 'ROA Valid',
            displayValue: stat.validCount.toLocaleString(),
            subLabel: 'Signed ROA',
            fill: highContrastMode ? '#059669' : '#064e3b',
            stroke: '#10b981',
            isHighRisk: false,
          },
          {
            region: stat.region,
            col: 'NotFound / Unknown',
            displayValue: stat.unknownCount.toLocaleString(),
            subLabel: 'Unregistered',
            fill: highContrastMode ? '#d97706' : '#451a03',
            stroke: '#f59e0b',
            isHighRisk: false,
          },
          {
            region: stat.region,
            col: 'Invalid (High-Risk)',
            displayValue: `${stat.invalidCount} Prefixes`,
            subLabel: unmitigatedInvalid > 0 ? `${unmitigatedInvalid} Active Hijack` : 'All Filtered',
            fill:
              unmitigatedInvalid > 0
                ? highContrastMode
                  ? '#dc2626'
                  : '#7f1d1d'
                : '#1e293b',
            stroke: unmitigatedInvalid > 0 ? '#f87171' : '#334155',
            isHighRisk: unmitigatedInvalid > 0,
          },
          {
            region: stat.region,
            col: 'Trust Ratio %',
            displayValue: `${stat.validPct}%`,
            subLabel: stat.validPct >= 90 ? 'Sovereign Tier-1' : 'Watchlist',
            fill: stat.validPct >= 90 ? '#0c4a6e' : '#3b0764',
            stroke: '#38bdf8',
            isHighRisk: false,
          }
        );
      });

      const cellGroups = g
        .selectAll('g.rpki-cell')
        .data(cells)
        .join('g')
        .attr('class', 'rpki-cell')
        .style('cursor', 'pointer')
        .on('click', (_ev, d) => {
          setSelectedRegion(d.region);
          const firstInRegion = invalidAnnouncements.find((a) => a.region === d.region);
          if (firstInRegion) {
            setSelectedAnnouncementId(firstInRegion.id);
          }
        });

      const rects = cellGroups
        .append('rect')
        .attr('x', (d) => xScale(d.col) || 0)
        .attr('y', (d) => yScale(d.region) || 0)
        .attr('width', xScale.bandwidth())
        .attr('height', yScale.bandwidth())
        .attr('rx', 7)
        .attr('fill', '#0f172a')
        .attr('stroke', (d) =>
          selectedRegion === d.region ? '#22d3ee' : d.stroke
        )
        .attr('stroke-width', (d) =>
          d.isHighRisk || selectedRegion === d.region ? 2 : 1
        );

      if (prefersReducedMotion) {
        rects.attr('fill', (d) => d.fill);
      } else {
        rects
          .transition()
          .duration(380)
          .ease(d3.easeCubicOut)
          .attr('fill', (d) => d.fill);
      }

      cellGroups
        .append('text')
        .attr('x', (d) => (xScale(d.col) || 0) + xScale.bandwidth() / 2)
        .attr('y', (d) => (yScale(d.region) || 0) + yScale.bandwidth() / 2 - 4)
        .attr('text-anchor', 'middle')
        .attr('fill', '#f8fafc')
        .attr('font-size', '12.5px')
        .attr('font-weight', '700')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d.displayValue);

      cellGroups
        .append('text')
        .attr('x', (d) => (xScale(d.col) || 0) + xScale.bandwidth() / 2)
        .attr('y', (d) => (yScale(d.region) || 0) + yScale.bandwidth() / 2 + 12)
        .attr('text-anchor', 'middle')
        .attr('fill', (d) => (d.isHighRisk ? '#fecaca' : '#cbd5e1'))
        .attr('font-size', '9.5px')
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text((d) => d.subLabel);
    };

    drawMatrix();
    const ro = new ResizeObserver(() => drawMatrix());
    ro.observe(container);
    return () => ro.disconnect();
  }, [regionalStats, invalidAnnouncements, mitigatedAlertIds, selectedRegion, highContrastMode]);

  const filteredInvalids = useMemo(() => {
    if (selectedRegion === 'ALL') return invalidAnnouncements;
    return invalidAnnouncements.filter((a) => a.region === selectedRegion);
  }, [invalidAnnouncements, selectedRegion]);

  const activeDrilldown = useMemo(() => {
    const found = filteredInvalids.find((a) => a.id === selectedAnnouncementId);
    return found || filteredInvalids[0] || null;
  }, [filteredInvalids, selectedAnnouncementId]);

  return (
    <section
      aria-label="Regional RPKI Trust Matrix"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header Row */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
            <span className="text-cyan-400 font-semibold uppercase tracking-wider flex items-center gap-1.5">
              <Globe2 className="w-3.5 h-3.5" />
              Regional RPKI Trust Matrix (D3.js)
            </span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-slate-300">APAC · EMEA · AMER ROA Validation</span>
            <span aria-hidden="true">·</span>
            <span className="font-mono text-red-400 font-semibold tabular-nums">
              {invalidAnnouncements.length} Invalid Announcements Tracked
            </span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Regional ROA Validation &amp; High-Risk Peering Point ASN Path Inspector
          </h2>
          <p className="text-xs text-slate-400">
            Click any region row or high-risk Invalid cell in the D3 matrix to filter and inspect the full BGP ASN path for every invalid prefix announcement.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {(['ALL', 'EMEA', 'APAC', 'AMER'] as const).map((reg) => (
            <button
              key={reg}
              type="button"
              onClick={() => setSelectedRegion(reg)}
              className={`px-2.5 py-1 rounded-md border text-xs font-mono cursor-pointer ${
                selectedRegion === reg
                  ? 'bg-cyan-500/15 border-cyan-500/50 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              {reg === 'ALL' ? 'All Regions' : reg}
            </button>
          ))}
          <button
            type="button"
            onClick={() => setHighContrastMode((v) => !v)}
            className="px-2.5 py-1 rounded-md bg-slate-800 hover:bg-slate-700 border border-slate-700 text-xs text-slate-300 flex items-center gap-1 cursor-pointer"
          >
            <Eye className="w-3.5 h-3.5" />
            {highContrastMode ? 'Standard' : 'High-Contrast'}
          </button>
        </div>
      </div>

      {/* D3.js Regional Trust Matrix SVG Container */}
      <div ref={chartContainerRef} className="w-full min-h-[250px]" />

      {/* Drill-Down Section: Invalid Prefix List (Left) + Full ASN Path & Route-Map Rejection (Right) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 pt-2 border-t border-slate-800">
        {/* Left: Invalid Announcements List */}
        <div className="xl:col-span-5 space-y-2.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-200 flex items-center gap-1.5">
              <ShieldAlert className="w-4 h-4 text-red-400" />
              Detected &apos;Invalid&apos; Prefix Announcements ({filteredInvalids.length})
            </span>
            <span className="font-mono text-[11px] text-slate-500">Region: {selectedRegion}</span>
          </div>

          <div className="space-y-2 max-h-[290px] overflow-y-auto pr-1">
            {filteredInvalids.map((item) => {
              const isSelected = activeDrilldown?.id === item.id;
              const isMitigated = mitigatedAlertIds.includes(item.id);
              return (
                <button
                  key={item.id}
                  type="button"
                  onClick={() => setSelectedAnnouncementId(item.id)}
                  className={`w-full text-left p-3 rounded-lg border transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-red-950/35 border-red-500/60'
                      : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2 font-mono text-xs">
                    <span className="text-slate-100 font-bold">{item.prefix}</span>
                    <span
                      className={`text-[10px] font-bold ${
                        isMitigated ? 'text-emerald-400' : 'text-red-400'
                      }`}
                    >
                      {isMitigated ? 'ROUTE-MAP REJECTED' : `INVALID · ${item.region}`}
                    </span>
                  </div>
                  <div className="text-[11px] text-slate-400 mt-1 flex items-center justify-between gap-2 font-mono">
                    <span className="truncate">Peering: {item.peeringPoint}</span>
                    <span className="text-amber-300 shrink-0">Origin AS{item.originAsn}</span>
                  </div>
                </button>
              );
            })}
          </div>
        </div>

        {/* Right: Detailed ASN Path Drill-Down Panel */}
        <div className="xl:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4">
          {activeDrilldown ? (
            <>
              <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 pb-3 border-b border-slate-800">
                <div>
                  <div className="flex items-center gap-2 font-mono text-xs">
                    <span className="text-red-400 font-bold">{activeDrilldown.prefix}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-amber-300">{activeDrilldown.peeringPoint}</span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-400">{activeDrilldown.region}</span>
                  </div>
                  <h3 className="text-sm font-bold text-slate-100 mt-1">
                    ASN Path Drill-Down &amp; ROA Conflict Verification
                  </h3>
                </div>

                {mitigatedAlertIds.includes(activeDrilldown.id) ? (
                  <span className="px-3 py-1.5 rounded-lg bg-emerald-950/60 border border-emerald-700 text-emerald-300 text-xs font-mono font-semibold flex items-center gap-1.5 shrink-0">
                    <ShieldCheck className="w-3.5 h-3.5" />
                    Upstream Route-Map Active
                  </span>
                ) : (
                  <button
                    type="button"
                    onClick={() => onInitiateRouteMapRejection(activeDrilldown)}
                    className="px-3 py-1.5 rounded-lg bg-red-600 hover:bg-red-500 text-white text-xs font-semibold flex items-center gap-1.5 shrink-0 cursor-pointer"
                  >
                    <Ban className="w-3.5 h-3.5" />
                    Reject via Firewall Fleet
                  </button>
                )}
              </div>

              {/* ROA Conflict Metadata */}
              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5 text-xs font-mono">
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                  <div className="text-[10px] text-slate-500 uppercase">Observed Origin</div>
                  <div className="text-red-400 font-bold mt-0.5">AS{activeDrilldown.originAsn}</div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                  <div className="text-[10px] text-slate-500 uppercase">Expected ROA ASN</div>
                  <div className="text-emerald-400 font-bold mt-0.5">AS{activeDrilldown.expectedRoaAsn}</div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                  <div className="text-[10px] text-slate-500 uppercase">ROA Violation</div>
                  <div className="text-amber-300 font-semibold mt-0.5 truncate">
                    {activeDrilldown.violationReason}
                  </div>
                </div>
                <div className="bg-slate-900 border border-slate-800 rounded-lg p-2.5">
                  <div className="text-[10px] text-slate-500 uppercase">BGP Monitor</div>
                  <div className="text-cyan-300 font-semibold mt-0.5 truncate">
                    {activeDrilldown.bgpMonitorNode}
                  </div>
                </div>
              </div>

              {/* Visual BGP ASN Path Hop Chain */}
              <div className="space-y-2">
                <div className="text-[11px] font-mono text-slate-400 uppercase flex items-center gap-1.5">
                  <Network className="w-3.5 h-3.5 text-cyan-400" />
                  Observed BGP AS_PATH Propagation ({activeDrilldown.asnPath.length} Hops)
                </div>
                <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 overflow-x-auto">
                  <div className="flex items-center gap-2 min-w-max">
                    {activeDrilldown.asnPath.map((hop, idx) => {
                      const isOrigin = idx === activeDrilldown.asnPath.length - 1;
                      const isHighRiskTransit = hop.highRisk;
                      return (
                        <React.Fragment key={`${hop.asn}-${idx}`}>
                          <div
                            className={`px-3 py-2 rounded-lg border font-mono text-xs ${
                              isOrigin
                                ? 'bg-red-950/70 border-red-500/70 text-red-200'
                                : isHighRiskTransit
                                ? 'bg-amber-950/50 border-amber-500/60 text-amber-200'
                                : 'bg-slate-950 border-slate-700 text-slate-200'
                            }`}
                          >
                            <div className="font-bold">AS{hop.asn}</div>
                            <div className="text-[10px] opacity-85">{hop.org}</div>
                            <div className="text-[9px] uppercase mt-0.5 text-slate-400">
                              {isOrigin ? 'ROGUE ORIGIN' : isHighRiskTransit ? 'HIGH-RISK PEER' : 'TRANSIT'}
                            </div>
                          </div>
                          {idx < activeDrilldown.asnPath.length - 1 && (
                            <ArrowRight className="w-4 h-4 text-slate-600 shrink-0" />
                          )}
                        </React.Fragment>
                      );
                    })}
                  </div>
                </div>
              </div>

              <div className="text-[11px] font-mono text-slate-400 flex items-center gap-2 bg-slate-900/70 border border-slate-800 rounded-lg px-3 py-2">
                <AlertTriangle className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                <span>
                  Upstream Route-Map Action: <code className="text-cyan-300">route-map RPKI-INVALID-DENY deny 10 match ip address prefix-list {activeDrilldown.prefix}</code>
                </span>
              </div>
            </>
          ) : (
            <div className="py-12 text-center text-xs text-slate-500">
              Select an invalid prefix announcement to inspect its BGP AS_PATH.
            </div>
          )}
        </div>
      </div>
    </section>
  );
};
