import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Flame,
  ShieldAlert,
  CheckCircle2,
  ArrowUpRight,
  SlidersHorizontal,
  Layers,
} from 'lucide-react';
import { FirewallNode, TelemetryEvent, ThreatIntelIoc } from '../types/security';

export interface RegionalThreatIntensityHeatmapD3Props {
  iocs: ThreatIntelIoc[];
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  deniedIndicators?: Set<string>;
  onPrioritizeRegionalRuleUpdate?: (payload: {
    regionId: string;
    regionLabel: string;
    indicators: { indicator: string; severity: 'critical' | 'high' | 'medium'; reason: string }[];
  }) => void;
}

type ThreatCategoryKey =
  | 'C2_BOTNET'
  | 'EXPLOIT_KEV'
  | 'EXFILTRATION'
  | 'OT_ICS'
  | 'PQC_LATERAL';

interface ThreatCategoryMeta {
  key: ThreatCategoryKey;
  label: string;
  shortLabel: string;
}

const THREAT_CATEGORIES: ThreatCategoryMeta[] = [
  { key: 'C2_BOTNET', label: 'C2 & Botnet', shortLabel: 'C2 / Botnet' },
  { key: 'EXPLOIT_KEV', label: 'Exploit & KEV', shortLabel: 'Exploit / KEV' },
  { key: 'EXFILTRATION', label: 'Exfiltration', shortLabel: 'Exfiltration' },
  { key: 'OT_ICS', label: 'OT / ICS Probe', shortLabel: 'OT / ICS' },
  { key: 'PQC_LATERAL', label: 'PQC & Lateral', shortLabel: 'PQC / Lateral' },
];

interface RegionDefinition {
  id: string;
  label: string;
  shortLabel: string;
  countryCodes: string[];
  gatewayHint: string;
  firewallKeywords: string[];
}

const REGION_DEFINITIONS: RegionDefinition[] = [
  {
    id: 'eu-west',
    label: 'Western & Central Europe',
    shortLabel: 'EU-West / Central',
    countryCodes: ['DE', 'NL', 'FR', 'CH', 'BE', 'LU', 'AT', 'IE'],
    gatewayHint: 'DE-CIX Frankfurt · AMS-IX · Zurich',
    firewallKeywords: ['openbsd', 'linux', 'ebpf', 'paloalto', 'frankfurt', 'eu', 'zurich'],
  },
  {
    id: 'uk-north',
    label: 'United Kingdom & North Sea',
    shortLabel: 'UK / LINX',
    countryCodes: ['GB', 'UK', 'NO', 'SE', 'DK', 'FI'],
    gatewayHint: 'London LINX · North Sea Subsea',
    firewallKeywords: ['openbsd', 'london', 'uk', 'paloalto'],
  },
  {
    id: 'na-east',
    label: 'North America East & Cloud',
    shortLabel: 'NA-East / US',
    countryCodes: ['US', 'CA'],
    gatewayHint: 'Ashburn US-East · Miami NAP',
    firewallKeywords: ['freebsd', 'ashburn', 'us', 'fortigate'],
  },
  {
    id: 'apac-hub',
    label: 'APAC & Maritime Corridors',
    shortLabel: 'APAC Hubs',
    countryCodes: ['SG', 'JP', 'TW', 'KR', 'HK', 'AU'],
    gatewayHint: 'Singapore · Tokyo · Taipei Edge',
    firewallKeywords: ['fortigate', 'paloalto', 'apac', 'sg'],
  },
  {
    id: 'ee-transit',
    label: 'Eastern Transit & High-Risk Peers',
    shortLabel: 'EE / Transit',
    countryCodes: ['RU', 'BY', 'UA', 'PL', 'RO', 'BG', 'TR'],
    gatewayHint: 'Border BGP Peering & Scrubbing',
    firewallKeywords: ['linux', 'ebpf', 'openbsd'],
  },
];

interface HeatmapCellData {
  regionId: string;
  regionLabel: string;
  regionShort: string;
  categoryKey: ThreatCategoryKey;
  categoryLabel: string;
  iocCount: number;
  criticalCount: number;
  telemetryHits: number;
  intensityScore: number; // 0..100
  indicators: ThreatIntelIoc[];
}

interface RegionPrioritySummary {
  region: RegionDefinition;
  compositeIntensity: number;
  totalIocs: number;
  criticalIocs: number;
  liveTelemetryHits: number;
  priorityTier: 'P1 IMMEDIATE' | 'P2 HIGH' | 'P3 MONITOR';
  mappedFirewalls: FirewallNode[];
  actionableIpv4s: ThreatIntelIoc[];
  unblockedIpv4s: ThreatIntelIoc[];
  topCategory: string;
}

function classifyIocCategory(ioc: ThreatIntelIoc): ThreatCategoryKey {
  const haystack = `${ioc.mitreTactic} ${ioc.description} ${ioc.targetSector} ${ioc.feedSource} ${ioc.threatActor}`.toLowerCase();
  if (
    haystack.includes('scada') ||
    haystack.includes('ics') ||
    haystack.includes('ot ') ||
    haystack.includes('substation') ||
    haystack.includes('iec 60870') ||
    haystack.includes('purdue')
  ) {
    return 'OT_ICS';
  }
  if (
    haystack.includes('pqc') ||
    haystack.includes('kyber') ||
    haystack.includes('lateral') ||
    haystack.includes('persistence') ||
    haystack.includes('dilithium')
  ) {
    return 'PQC_LATERAL';
  }
  if (haystack.includes('exfil') || haystack.includes('stealbit') || haystack.includes('t1048')) {
    return 'EXFILTRATION';
  }
  if (
    haystack.includes('c2') ||
    haystack.includes('botnet') ||
    haystack.includes('feodo') ||
    haystack.includes('beacon') ||
    haystack.includes('t1071')
  ) {
    return 'C2_BOTNET';
  }
  return 'EXPLOIT_KEV';
}

function classifyTelemetryCategory(ev: TelemetryEvent): ThreatCategoryKey {
  const msg = `${ev.message} ${ev.platform} ${ev.device}`.toLowerCase();
  if (msg.includes('scada') || msg.includes('modbus') || msg.includes('ot') || msg.includes('iec')) {
    return 'OT_ICS';
  }
  if (msg.includes('exfil') || msg.includes('dns tunnel') || msg.includes('upload')) {
    return 'EXFILTRATION';
  }
  if (msg.includes('c2') || msg.includes('beacon') || msg.includes('botnet') || msg.includes('tor')) {
    return 'C2_BOTNET';
  }
  if (msg.includes('lateral') || msg.includes('memfd') || msg.includes('pqc') || msg.includes('smb')) {
    return 'PQC_LATERAL';
  }
  return 'EXPLOIT_KEV';
}

function mapCountryToRegionId(countryCode?: string): string {
  const cc = (countryCode || '').toUpperCase();
  const matched = REGION_DEFINITIONS.find((r) => r.countryCodes.includes(cc));
  return matched ? matched.id : 'eu-west';
}

function mapTelemetryEventToRegionId(ev: TelemetryEvent, iocByIp: Map<string, ThreatIntelIoc>): string {
  const matchedIoc = iocByIp.get(ev.srcIp) || iocByIp.get(ev.dstIp);
  if (matchedIoc?.geolocation?.countryCode) {
    return mapCountryToRegionId(matchedIoc.geolocation.countryCode);
  }
  const text = `${ev.device} ${ev.platform} ${ev.srcIp}`.toLowerCase();
  if (text.includes('freebsd') || text.includes('ashburn') || text.includes('us')) return 'na-east';
  if (text.includes('forti') || text.includes('apac') || text.includes('sg')) return 'apac-hub';
  if (text.includes('91.') || text.includes('185.')) return 'ee-transit';
  if (text.includes('london') || text.includes('uk')) return 'uk-north';
  return 'eu-west';
}

export const RegionalThreatIntensityHeatmapD3: React.FC<
  RegionalThreatIntensityHeatmapD3Props
> = ({
  iocs,
  telemetryEvents,
  firewalls,
  deniedIndicators,
  onPrioritizeRegionalRuleUpdate,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const [severityFilter, setSeverityFilter] = useState<'ALL' | 'critical' | 'high'>('ALL');
  const [metricMode, setMetricMode] = useState<'intensity' | 'count'>('intensity');
  const [selectedCell, setSelectedCell] = useState<HeatmapCellData | null>(null);
  const [hoveredCell, setHoveredCell] = useState<HeatmapCellData | null>(null);
  const [pushedRegions, setPushedRegions] = useState<Record<string, { count: number; at: string }>>({});

  const filteredIocs = useMemo(() => {
    if (severityFilter === 'ALL') return iocs;
    if (severityFilter === 'critical') return iocs.filter((i) => i.severity === 'critical');
    return iocs.filter((i) => i.severity === 'critical' || i.severity === 'high');
  }, [iocs, severityFilter]);

  const { cells, regionSummaries, peakIntensity } = useMemo(() => {
    const iocByIp = new Map<string, ThreatIntelIoc>();
    filteredIocs.forEach((ioc) => {
      if (ioc.type === 'IPv4') iocByIp.set(ioc.indicatorValue, ioc);
    });

    const cellMap = new Map<string, HeatmapCellData>();
    REGION_DEFINITIONS.forEach((region) => {
      THREAT_CATEGORIES.forEach((cat) => {
        const key = `${region.id}::${cat.key}`;
        cellMap.set(key, {
          regionId: region.id,
          regionLabel: region.label,
          regionShort: region.shortLabel,
          categoryKey: cat.key,
          categoryLabel: cat.label,
          iocCount: 0,
          criticalCount: 0,
          telemetryHits: 0,
          intensityScore: 0,
          indicators: [],
        });
      });
    });

    // Bucket active IOCs into Region × Threat Category cells
    filteredIocs.forEach((ioc) => {
      const regionId = mapCountryToRegionId(ioc.geolocation?.countryCode);
      const catKey = classifyIocCategory(ioc);
      const cell = cellMap.get(`${regionId}::${catKey}`);
      if (!cell) return;
      cell.iocCount += 1;
      if (ioc.severity === 'critical') cell.criticalCount += 1;
      cell.indicators.push(ioc);
    });

    // Layer live telemetry events into corresponding regional clusters
    telemetryEvents.forEach((ev) => {
      if (ev.severity === 'info' || ev.severity === 'low') return;
      if (severityFilter === 'critical' && ev.severity !== 'critical') return;
      const regionId = mapTelemetryEventToRegionId(ev, iocByIp);
      const catKey = classifyTelemetryCategory(ev);
      const cell = cellMap.get(`${regionId}::${catKey}`);
      if (!cell) return;
      cell.telemetryHits += 1;
    });

    const allCells = Array.from(cellMap.values()).map((cell) => {
      const rawScore =
        cell.criticalCount * 28 +
        (cell.iocCount - cell.criticalCount) * 16 +
        cell.telemetryHits * 9;
      return {
        ...cell,
        intensityScore: Math.min(100, rawScore),
      };
    });

    const summaries: RegionPrioritySummary[] = REGION_DEFINITIONS.map((region) => {
      const regionCells = allCells.filter((c) => c.regionId === region.id);
      const totalIocs = regionCells.reduce((acc, c) => acc + c.iocCount, 0);
      const criticalIocs = regionCells.reduce((acc, c) => acc + c.criticalCount, 0);
      const liveTelemetryHits = regionCells.reduce((acc, c) => acc + c.telemetryHits, 0);
      const maxCell = regionCells.reduce(
        (best, cur) => (cur.intensityScore > best.intensityScore ? cur : best),
        regionCells[0]
      );
      const compositeIntensity = Math.min(
        100,
        Math.round(
          regionCells.reduce((acc, c) => acc + c.intensityScore, 0) /
            Math.max(1, regionCells.filter((c) => c.intensityScore > 0).length) *
            0.75 +
            Math.min(25, criticalIocs * 8 + liveTelemetryHits * 2)
        )
      );

      const actionableIpv4s = regionCells
        .flatMap((c) => c.indicators)
        .filter((ioc) => ioc.type === 'IPv4');
      const unblockedIpv4s = actionableIpv4s.filter(
        (ioc) => !deniedIndicators?.has(ioc.indicatorValue.toLowerCase())
      );

      const matchedFws = firewalls.filter((fw) => {
        const hay = `${fw.id} ${fw.name} ${fw.type} ${fw.osVersion} ${fw.location}`.toLowerCase();
        return region.firewallKeywords.some((kw) => hay.includes(kw));
      });

      const priorityTier: RegionPrioritySummary['priorityTier'] =
        compositeIntensity >= 70 || criticalIocs >= 2
          ? 'P1 IMMEDIATE'
          : compositeIntensity >= 35 || totalIocs >= 2
            ? 'P2 HIGH'
            : 'P3 MONITOR';

      return {
        region,
        compositeIntensity: totalIocs === 0 && liveTelemetryHits === 0 ? 0 : compositeIntensity,
        totalIocs,
        criticalIocs,
        liveTelemetryHits,
        priorityTier,
        mappedFirewalls: matchedFws.length > 0 ? matchedFws : firewalls.slice(0, 2),
        actionableIpv4s,
        unblockedIpv4s,
        topCategory: maxCell && maxCell.intensityScore > 0 ? maxCell.categoryLabel : 'Baseline',
      };
    }).sort((a, b) => b.compositeIntensity - a.compositeIntensity);

    const peak = Math.max(0, ...allCells.map((c) => c.intensityScore));

    return { cells: allCells, regionSummaries: summaries, peakIntensity: peak };
  }, [filteredIocs, telemetryEvents, firewalls, deniedIndicators, severityFilter]);

  // Render D3.js Heatmap SVG
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const width = 760;
    const height = 296;
    const margin = { top: 34, right: 20, bottom: 26, left: 138 };
    const innerWidth = width - margin.left - margin.right;
    const innerHeight = height - margin.top - margin.bottom;

    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();

    const root = svg
      .append('g')
      .attr('transform', `translate(${margin.left},${margin.top})`);

    const xScale = d3
      .scaleBand<string>()
      .domain(THREAT_CATEGORIES.map((c) => c.key))
      .range([0, innerWidth])
      .padding(0.08);

    const yScale = d3
      .scaleBand<string>()
      .domain(REGION_DEFINITIONS.map((r) => r.id))
      .range([0, innerHeight])
      .padding(0.12);

    const maxCount = Math.max(1, d3.max(cells, (d) => d.iocCount + d.telemetryHits) || 1);

    const colorScale = d3
      .scaleLinear<string>()
      .domain([0, 22, 48, 76, 100])
      .range(['#0b1220', '#163554', '#9a5b13', '#c2410c', '#dc2626'])
      .clamp(true);

    // X-axis column headers (top)
    root
      .selectAll('text.x-label')
      .data(THREAT_CATEGORIES)
      .enter()
      .append('text')
      .attr('class', 'x-label')
      .attr('x', (d) => (xScale(d.key) || 0) + xScale.bandwidth() / 2)
      .attr('y', -12)
      .attr('text-anchor', 'middle')
      .attr('fill', '#94a3b8')
      .attr('font-size', 11)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 600)
      .text((d) => d.shortLabel);

    // Y-axis row labels (left)
    root
      .selectAll('text.y-label')
      .data(REGION_DEFINITIONS)
      .enter()
      .append('text')
      .attr('class', 'y-label')
      .attr('x', -12)
      .attr('y', (d) => (yScale(d.id) || 0) + yScale.bandwidth() / 2 + 4)
      .attr('text-anchor', 'end')
      .attr('fill', '#cbd5e1')
      .attr('font-size', 11)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 600)
      .text((d) => d.shortLabel);

    // Heatmap cell groups
    const cellGroups = root
      .selectAll<SVGGElement, HeatmapCellData>('g.hm-cell')
      .data(cells)
      .enter()
      .append('g')
      .attr('class', 'hm-cell')
      .attr(
        'transform',
        (d) => `translate(${xScale(d.categoryKey) || 0},${yScale(d.regionId) || 0})`
      )
      .style('cursor', 'pointer')
      .on('mouseenter', (_event, d) => setHoveredCell(d))
      .on('mouseleave', () => setHoveredCell(null))
      .on('click', (_event, d) =>
        setSelectedCell((prev) =>
          prev && prev.regionId === d.regionId && prev.categoryKey === d.categoryKey
            ? null
            : d
        )
      );

    cellGroups
      .append('rect')
      .attr('width', xScale.bandwidth())
      .attr('height', yScale.bandwidth())
      .attr('rx', 6)
      .attr('ry', 6)
      .attr('fill', (d) => {
        const val =
          metricMode === 'intensity'
            ? d.intensityScore
            : ((d.iocCount + d.telemetryHits) / maxCount) * 100;
        return colorScale(val);
      })
      .attr('stroke', (d) => {
        const isSelected =
          selectedCell &&
          selectedCell.regionId === d.regionId &&
          selectedCell.categoryKey === d.categoryKey;
        if (isSelected) return '#22d3ee';
        if (d.intensityScore >= 70) return '#f87171';
        return '#1e293b';
      })
      .attr('stroke-width', (d) => {
        const isSelected =
          selectedCell &&
          selectedCell.regionId === d.regionId &&
          selectedCell.categoryKey === d.categoryKey;
        return isSelected ? 2 : 1;
      });

    // Primary metric value inside cell
    cellGroups
      .append('text')
      .attr('x', xScale.bandwidth() / 2)
      .attr('y', yScale.bandwidth() / 2 - 2)
      .attr('text-anchor', 'middle')
      .attr('fill', (d) => (d.intensityScore >= 40 ? '#f8fafc' : '#94a3b8'))
      .attr('font-size', 12.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .attr('font-weight', 700)
      .text((d) =>
        metricMode === 'intensity'
          ? d.intensityScore > 0
            ? `${d.intensityScore}`
            : '0'
          : `${d.iocCount + d.telemetryHits}`
      );

    // Secondary sub-label (IOC count + live hits)
    cellGroups
      .append('text')
      .attr('x', xScale.bandwidth() / 2)
      .attr('y', yScale.bandwidth() / 2 + 12)
      .attr('text-anchor', 'middle')
      .attr('fill', (d) => (d.intensityScore >= 40 ? '#e2e8f0' : '#64748b'))
      .attr('font-size', 9.5)
      .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
      .text((d) =>
        d.iocCount > 0 || d.telemetryHits > 0
          ? `${d.iocCount} IOC · ${d.telemetryHits} live`
          : 'Quiet'
      );

    // Bottom intensity scale legend
    const legendStops = [
      { label: '0 Quiet', color: '#0b1220' },
      { label: '25 Elevated', color: '#163554' },
      { label: '50 High', color: '#9a5b13' },
      { label: '75 Severe', color: '#c2410c' },
      { label: '90+ Critical', color: '#dc2626' },
    ];
    const legendGroup = svg
      .append('g')
      .attr('transform', `translate(${margin.left},${height - 10})`);

    legendStops.forEach((stop, idx) => {
      const gx = idx * 118;
      legendGroup
        .append('rect')
        .attr('x', gx)
        .attr('y', -9)
        .attr('width', 12)
        .attr('height', 10)
        .attr('rx', 2)
        .attr('fill', stop.color)
        .attr('stroke', '#334155')
        .attr('stroke-width', 0.75);

      legendGroup
        .append('text')
        .attr('x', gx + 17)
        .attr('y', 0)
        .attr('fill', '#94a3b8')
        .attr('font-size', 10)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .text(stop.label);
    });
  }, [cells, metricMode, selectedCell]);

  const inspectedCell = selectedCell || hoveredCell;

  const handlePushRegionRules = (summary: RegionPrioritySummary) => {
    const targets =
      summary.unblockedIpv4s.length > 0 ? summary.unblockedIpv4s : summary.actionableIpv4s;
    if (targets.length === 0) return;

    if (onPrioritizeRegionalRuleUpdate) {
      onPrioritizeRegionalRuleUpdate({
        regionId: summary.region.id,
        regionLabel: summary.region.label,
        indicators: targets.map((ioc) => ({
          indicator: ioc.indicatorValue,
          severity: ioc.severity === 'critical' ? 'critical' : ioc.severity === 'high' ? 'high' : 'medium',
          reason: `Regional Heatmap Priority (${summary.region.shortLabel} · ${ioc.threatActor})`,
        })),
      });
    }

    setPushedRegions((prev) => ({
      ...prev,
      [summary.region.id]: {
        count: targets.length,
        at: new Date().toISOString().slice(11, 19) + 'Z',
      },
    }));
  };

  return (
    <section
      aria-label="Regional Threat Intensity Heatmap"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header & Interactive Controls */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Flame className="w-4 h-4 text-amber-400 shrink-0" />
            <h2 className="text-base font-semibold text-slate-100">
              Regional Threat Intensity Heatmap
            </h2>
          </div>
          <p className="text-xs text-slate-400">
            Real-time D3.js clustering of active IOC feeds and live telemetry bursts by operational region to prioritize perimeter firewall rule updates.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
          {/* Severity Filter */}
          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800"
            role="group"
            aria-label="Filter regional heatmap by severity"
          >
            {(
              [
                { id: 'ALL', label: 'All Severities' },
                { id: 'critical', label: 'Critical Only' },
                { id: 'high', label: 'High+' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setSeverityFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  severityFilter === opt.id
                    ? 'bg-slate-800 text-cyan-300 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Display Metric Mode */}
          <div
            className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800"
            role="group"
            aria-label="Heatmap cell metric"
          >
            <button
              type="button"
              onClick={() => setMetricMode('intensity')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer inline-flex items-center gap-1 ${
                metricMode === 'intensity'
                  ? 'bg-slate-800 text-amber-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <SlidersHorizontal className="w-3 h-3" />
              <span>Intensity Index</span>
            </button>
            <button
              type="button"
              onClick={() => setMetricMode('count')}
              className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer inline-flex items-center gap-1 ${
                metricMode === 'count'
                  ? 'bg-slate-800 text-amber-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Layers className="w-3 h-3" />
              <span>Cluster Count</span>
            </button>
          </div>
        </div>
      </div>

      {/* Main 2-Column Split: D3 Heatmap Matrix + Regional Firewall Rule Priority Queue */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        {/* Left: D3 SVG Matrix & Cell Drill-Down */}
        <div className="xl:col-span-7 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
            <span>
              Evaluating <strong className="text-slate-200 tabular-nums">{filteredIocs.length}</strong> active IOCs &amp;{' '}
              <strong className="text-slate-200 tabular-nums">{telemetryEvents.length}</strong> telemetry packets
            </span>
            <span className="tabular-nums">
              Peak Cell Intensity:{' '}
              <strong className={peakIntensity >= 70 ? 'text-rose-400' : 'text-amber-300'}>
                {peakIntensity}/100
              </strong>
            </span>
          </div>

          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3 overflow-x-auto">
            <svg
              ref={svgRef}
              viewBox="0 0 760 296"
              className="w-full h-auto min-w-[560px]"
              role="img"
              aria-label="D3 Regional Threat Intensity Heatmap Matrix"
            />
          </div>

          {/* Selected / Hovered Cell Inspector Bar */}
          <div className="rounded-lg bg-slate-950 border border-slate-800 p-3.5 min-h-[82px] flex flex-col justify-center">
            {inspectedCell ? (
              <div className="space-y-2">
                <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
                  <div className="flex items-center gap-2">
                    <span className="font-semibold text-slate-100">
                      {inspectedCell.regionLabel}
                    </span>
                    <span className="text-slate-600">/</span>
                    <span className="text-cyan-300">{inspectedCell.categoryLabel}</span>
                    {selectedCell && (
                      <button
                        type="button"
                        onClick={() => setSelectedCell(null)}
                        className="text-[11px] text-slate-400 hover:text-slate-200 underline ml-1 cursor-pointer"
                      >
                        Clear Pin
                      </button>
                    )}
                  </div>
                  <div className="flex items-center gap-3 tabular-nums text-[11px]">
                    <span className="text-amber-300 font-semibold">
                      Intensity {inspectedCell.intensityScore}/100
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-300">
                      {inspectedCell.iocCount} IOCs ({inspectedCell.criticalCount} critical)
                    </span>
                    <span className="text-slate-600">·</span>
                    <span className="text-slate-300">
                      {inspectedCell.telemetryHits} live hits
                    </span>
                  </div>
                </div>

                {inspectedCell.indicators.length > 0 ? (
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-slate-300">
                    <span className="text-slate-500">Active Cluster IOCs:</span>
                    {inspectedCell.indicators.slice(0, 5).map((ioc) => (
                      <span key={ioc.id} className="text-cyan-300">
                        {ioc.indicatorValue}{' '}
                        <span className="text-slate-500">({ioc.feedSource})</span>
                      </span>
                    ))}
                    {inspectedCell.indicators.length > 5 && (
                      <span className="text-slate-500">
                        +{inspectedCell.indicators.length - 5} more
                      </span>
                    )}
                  </div>
                ) : (
                  <div className="text-[11px] font-mono text-slate-500">
                    No static IOC nodes mapped to this cluster; intensity reflects live packet telemetry baseline.
                  </div>
                )}
              </div>
            ) : (
              <div className="text-xs text-slate-400 font-mono">
                Hover or click any heatmap cell to inspect clustered IOC indicators, live telemetry matches, and regional firewall targets.
              </div>
            )}
          </div>
        </div>

        {/* Right: Regional Firewall Rule Update Priority Queue */}
        <div className="xl:col-span-5 space-y-2.5">
          <div className="flex items-center justify-between text-xs font-mono">
            <span className="font-semibold text-slate-200 flex items-center gap-1.5">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
              <span>Regional Firewall Update Priority</span>
            </span>
            <span className="text-slate-500">Sorted by live intensity</span>
          </div>

          <div className="divide-y divide-slate-800 rounded-lg bg-slate-950 border border-slate-800">
            {regionSummaries.map((item) => {
              const tierColor =
                item.priorityTier === 'P1 IMMEDIATE'
                  ? 'text-rose-400'
                  : item.priorityTier === 'P2 HIGH'
                    ? 'text-amber-400'
                    : 'text-emerald-400';
              const pushedInfo = pushedRegions[item.region.id];
              const hasActionable = item.actionableIpv4s.length > 0;

              return (
                <div key={item.region.id} className="p-3.5 space-y-2">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-2 text-xs font-semibold text-slate-100">
                        <span className="truncate">{item.region.label}</span>
                        <span className={`font-mono text-[11px] shrink-0 ${tierColor}`}>
                          {item.priorityTier}
                        </span>
                      </div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5 tabular-nums">
                        Score {item.compositeIntensity}/100 · {item.totalIocs} IOCs ·{' '}
                        {item.liveTelemetryHits} live hits · Top: {item.topCategory}
                      </div>
                    </div>

                    <button
                      type="button"
                      disabled={!hasActionable}
                      onClick={() => handlePushRegionRules(item)}
                      className="px-2.5 py-1.5 rounded-lg text-[11px] font-mono font-semibold bg-slate-900 hover:bg-slate-800 border border-slate-700 hover:border-cyan-500 text-cyan-300 disabled:opacity-40 disabled:cursor-not-allowed inline-flex items-center gap-1 shrink-0 whitespace-nowrap transition-colors cursor-pointer"
                    >
                      <span>
                        {item.unblockedIpv4s.length > 0
                          ? `Prioritize (${item.unblockedIpv4s.length})`
                          : hasActionable
                            ? 'Re-Sync Rules'
                            : 'No IPv4 IOCs'}
                      </span>
                      {hasActionable && <ArrowUpRight className="w-3 h-3" />}
                    </button>
                  </div>

                  {/* Intensity bar */}
                  <div className="h-1.5 w-full rounded-full bg-slate-900 overflow-hidden">
                    <div
                      className={`h-full transition-all duration-200 ${
                        item.compositeIntensity >= 70
                          ? 'bg-rose-500'
                          : item.compositeIntensity >= 35
                            ? 'bg-amber-500'
                            : 'bg-cyan-500'
                      }`}
                      style={{ width: `${Math.max(4, item.compositeIntensity)}%` }}
                    />
                  </div>

                  <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono text-slate-500">
                    <span>
                      Target Edge:{' '}
                      <span className="text-slate-300">
                        {item.mappedFirewalls.map((fw) => fw.name).slice(0, 2).join(', ')}
                      </span>
                    </span>
                    {pushedInfo && (
                      <span className="inline-flex items-center gap-1 text-emerald-400 tabular-nums">
                        <CheckCircle2 className="w-3 h-3 shrink-0" />
                        <span>
                          Pushed {pushedInfo.count} rules at {pushedInfo.at}
                        </span>
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>
    </section>
  );
};
