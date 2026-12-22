import React, { useMemo, useRef, useState } from 'react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { Activity, BarChart3, ChevronDown, ChevronUp, Network, Radar, ShieldAlert } from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';
import { INITIAL_HIGH_RISK_EE_SEA_ASNS } from '../data/asnGeofencingCatalog';

import { useI18n } from '../i18n/translations';

interface ThreatIntelVisualAnalyticsPanelProps {
  allIocs: ThreatIntelIoc[];
  filteredIocs: ThreatIntelIoc[];
  selectedAsnGeofence: string;
  onSelectAsnGeofence: (asn: string) => void;
  newlyIngestedCount: number;
  ingestWave?: number;
  selectedSeverity?: string;
  onSelectSeverity?: (severity: string) => void;
}

const SEVERITY_COLORS: Record<'critical' | 'high' | 'medium' | 'low', string> = {
  critical: '#f43f5e',
  high: '#f59e0b',
  medium: '#38bdf8',
  low: '#10b981',
};

const HIGH_RISK_ASN_SET = new Set(INITIAL_HIGH_RISK_EE_SEA_ASNS.map((a) => a.asn.toUpperCase()));

function extractAsnCode(raw?: string): string | null {
  if (!raw) return null;
  const match = raw.match(/AS\d+/i);
  return match ? match[0].toUpperCase() : null;
}

export const ThreatIntelVisualAnalyticsPanel: React.FC<ThreatIntelVisualAnalyticsPanelProps> = ({
  allIocs,
  filteredIocs,
  selectedAsnGeofence,
  onSelectAsnGeofence,
  newlyIngestedCount,
  ingestWave = 0,
  selectedSeverity = 'all',
  onSelectSeverity,
}) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [expanded, setExpanded] = useState(true);
  const geofenceRadarSvgRef = useRef<SVGSVGElement | null>(null);

  const severityBreakdown = useMemo(() => {
    const counts = { critical: 0, high: 0, medium: 0, low: 0 };
    filteredIocs.forEach((ioc) => {
      counts[ioc.severity] = (counts[ioc.severity] || 0) + 1;
    });
    const total = Math.max(1, filteredIocs.length);
    return [
      {
        name: isFr ? 'Critique' : 'Critical',
        key: 'critical' as const,
        value: counts.critical,
        pct: Math.round((counts.critical / total) * 100),
        color: SEVERITY_COLORS.critical,
      },
      {
        name: isFr ? 'Élevée' : 'High',
        key: 'high' as const,
        value: counts.high,
        pct: Math.round((counts.high / total) * 100),
        color: SEVERITY_COLORS.high,
      },
      {
        name: isFr ? 'Moyenne' : 'Medium',
        key: 'medium' as const,
        value: counts.medium,
        pct: Math.round((counts.medium / total) * 100),
        color: SEVERITY_COLORS.medium,
      },
      {
        name: isFr ? 'Faible' : 'Low',
        key: 'low' as const,
        value: counts.low,
        pct: Math.round((counts.low / total) * 100),
        color: SEVERITY_COLORS.low,
      },
    ];
  }, [filteredIocs, isFr]);

  const topAsnChartData = useMemo(() => {
    const map = new Map<
      string,
      { asn: string; count: number; critical: number; confidenceSum: number; isHighRisk: boolean; regionLabel: string }
    >();

    allIocs.forEach((ioc) => {
      const asnCode = extractAsnCode(ioc.geolocation?.asn);
      if (!asnCode) return;
      const catalogMatch = INITIAL_HIGH_RISK_EE_SEA_ASNS.find((c) => c.asn.toUpperCase() === asnCode);
      const current = map.get(asnCode) || {
        asn: asnCode,
        count: 0,
        critical: 0,
        confidenceSum: 0,
        isHighRisk: HIGH_RISK_ASN_SET.has(asnCode),
        regionLabel: catalogMatch
          ? `${catalogMatch.country} · ${catalogMatch.region === 'EASTERN_EUROPE' ? 'EE' : 'SEA'}`
          : ioc.geolocation?.countryCode || 'GL',
      };
      current.count += 1;
      if (ioc.severity === 'critical') current.critical += 1;
      current.confidenceSum += ioc.confidenceScore;
      map.set(asnCode, current);
    });

    // Ensure flagship high-risk catalog ASNs appear for instant click-to-isolate even if currently 0 live rows
    INITIAL_HIGH_RISK_EE_SEA_ASNS.slice(0, 6).forEach((entry) => {
      const code = entry.asn.toUpperCase();
      if (!map.has(code)) {
        map.set(code, {
          asn: code,
          count: 1,
          critical: entry.riskLevel === 'CRITICAL' ? 1 : 0,
          confidenceSum: entry.abuseScore,
          isHighRisk: true,
          regionLabel: `${entry.country} · ${entry.region === 'EASTERN_EUROPE' ? 'EE' : 'SEA'}`,
        });
      }
    });

    return Array.from(map.values())
      .map((item) => ({
        ...item,
        avgConfidence: Math.round(item.confidenceSum / Math.max(1, item.count)),
      }))
      .sort((a, b) => b.count - a.count || b.avgConfidence - a.avgConfidence)
      .slice(0, 7);
  }, [allIocs]);

  const feedSourceVelocityData = useMemo(() => {
    const sources: Record<string, { source: string; critical: number; high: number; medium: number; low: number; total: number }> = {};
    filteredIocs.forEach((ioc) => {
      const key = ioc.feedSource;
      if (!sources[key]) {
        sources[key] = { source: key.replace('AlienVault ', ''), critical: 0, high: 0, medium: 0, low: 0, total: 0 };
      }
      sources[key][ioc.severity] += 1;
      sources[key].total += 1;
    });
    return Object.values(sources).sort((a, b) => b.total - a.total);
  }, [filteredIocs]);

  const highRiskCount = useMemo(
    () =>
      filteredIocs.filter((ioc) => {
        const code = extractAsnCode(ioc.geolocation?.asn);
        return code ? HIGH_RISK_ASN_SET.has(code) : false;
      }).length,
    [filteredIocs]
  );

  const criticalCount = severityBreakdown[0].value;
  const avgConfidence = useMemo(() => {
    if (filteredIocs.length === 0) return 0;
    return Math.round(filteredIocs.reduce((sum, i) => sum + i.confidenceScore, 0) / filteredIocs.length);
  }, [filteredIocs]);

  return (
    <section
      aria-label="Threat intelligence visual telemetry and ASN geofencing charts"
      className="bg-slate-900/95 border border-slate-800 rounded-2xl p-4 sm:p-5 space-y-4"
    >
      {/* Header Strip */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-2.5 min-w-0">
          <div className="p-2 rounded-lg bg-cyan-950/70 border border-cyan-800/70 text-cyan-300 shrink-0">
            <BarChart3 className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="flex flex-wrap items-center gap-2">
              <h3 className="text-sm font-bold text-slate-100">
                Threat Telemetry Visuals &amp; High-Risk ASN Analytics
              </h3>
              <span className="text-[11px] font-mono text-cyan-300">
                Click any ASN bar to isolate geofence
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Live severity distribution, source velocity, and Autonomous System risk telemetry synchronized with active feed filters.
            </p>
          </div>
        </div>

        <div className="flex items-center gap-2 font-mono text-[11px] tabular-nums">
          <span className="px-2.5 py-1 rounded-md bg-rose-950/60 border border-rose-800/70 text-rose-300">
            {criticalCount} Critical
          </span>
          <span className="px-2.5 py-1 rounded-md bg-amber-950/60 border border-amber-800/70 text-amber-300">
            {highRiskCount} High-Risk ASN Hits
          </span>
          {newlyIngestedCount > 0 && (
            <span
              key={`analytics-ingested-badge-${ingestWave}`}
              className="px-2.5 py-1 rounded-md bg-cyan-950/80 border border-cyan-500/80 text-cyan-200 font-semibold ioc-counter-badge-live"
            >
              +{newlyIngestedCount} Updated
            </span>
          )}
          <button
            type="button"
            onClick={() => setExpanded((prev) => !prev)}
            className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 inline-flex items-center gap-1 cursor-pointer transition-colors"
            aria-expanded={expanded}
          >
            <span>{expanded ? 'Collapse Charts' : 'Expand Charts'}</span>
            {expanded ? <ChevronUp className="w-3.5 h-3.5" /> : <ChevronDown className="w-3.5 h-3.5" />}
          </button>
        </div>
      </div>

      {expanded && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4">
          {/* Chart 1: Interactive High-Risk ASN Bar Chart (5 cols) */}
          <div className="lg:col-span-5 rounded-xl bg-slate-950/90 border border-slate-800 p-4 flex flex-col justify-between">
            <div className="flex items-center justify-between gap-2 mb-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <Network className="w-3.5 h-3.5 text-cyan-400" />
                <span>High-Risk Autonomous Systems (Click to Filter)</span>
              </div>
              {selectedAsnGeofence !== 'all' && (
                <button
                  type="button"
                  onClick={() => onSelectAsnGeofence('all')}
                  className="text-[10px] font-mono text-cyan-300 hover:text-cyan-200 underline cursor-pointer"
                >
                  Clear {selectedAsnGeofence}
                </button>
              )}
            </div>

            <div className="h-[205px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={topAsnChartData}
                  layout="vertical"
                  margin={{ top: 4, right: 16, left: 4, bottom: 2 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                  <XAxis
                    type="number"
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    axisLine={{ stroke: '#334155' }}
                    tickLine={false}
                    allowDecimals={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="asn"
                    width={72}
                    tick={{ fill: '#cbd5e1', fontSize: 10, fontFamily: 'monospace' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(34, 211, 238, 0.08)' }}
                    contentStyle={{
                      backgroundColor: '#020617',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: '#f1f5f9',
                    }}
                    formatter={(val, _name, props: any) => [
                      `${val ?? 0} IOCs · ${props?.payload?.avgConfidence ?? 90}% avg conf (${props?.payload?.regionLabel ?? ''})`,
                      'Volume',
                    ]}
                  />
                  <Bar
                    dataKey="count"
                    radius={[0, 4, 4, 0]}
                    barSize={16}
                    onClick={(barData: any) => {
                      const clickedAsn = barData?.asn;
                      if (clickedAsn) {
                        onSelectAsnGeofence(selectedAsnGeofence === clickedAsn ? 'all' : clickedAsn);
                      }
                    }}
                    className="cursor-pointer"
                  >
                    {topAsnChartData.map((entry) => {
                      const isSelected = selectedAsnGeofence === entry.asn;
                      const fill = isSelected
                        ? '#22d3ee'
                        : entry.isHighRisk
                          ? '#f43f5e'
                          : '#6366f1';
                      return <Cell key={entry.asn} fill={fill} fillOpacity={isSelected ? 1 : 0.85} />;
                    })}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>
          </div>

          {/* Chart 2: Severity Donut + Feed Source Velocity AreaChart (4 cols) */}
          <div className="lg:col-span-4 rounded-xl bg-slate-950/90 border border-slate-800 p-4 flex flex-col justify-between gap-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <ShieldAlert className="w-3.5 h-3.5 text-rose-400" />
                <span>Severity &amp; Feed Velocity</span>
              </div>
              <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                Avg Conf: <strong className="text-cyan-300">{avgConfidence}%</strong>
              </span>
            </div>

            <div className="grid grid-cols-12 gap-2 items-center">
              <div className="col-span-6 h-[132px] relative">
                <ResponsiveContainer
                  width="100%"
                  height="100%"
                  minWidth={120}
                  minHeight={120}
                  initialDimension={{ width: 150, height: 132 }}
                >
                  <PieChart>
                    <Pie
                      data={severityBreakdown}
                      dataKey="value"
                      nameKey="name"
                      cx="50%"
                      cy="50%"
                      innerRadius={34}
                      outerRadius={54}
                      paddingAngle={3}
                      stroke="none"
                      onClick={(entry: any) => {
                        if (!onSelectSeverity || !entry?.key) return;
                        onSelectSeverity(selectedSeverity === entry.key ? 'all' : entry.key);
                      }}
                      className={onSelectSeverity ? 'cursor-pointer' : undefined}
                    >
                      {severityBreakdown.map((entry) => {
                        const isDimmed =
                          selectedSeverity !== 'all' &&
                          selectedSeverity !== 'critical_high' &&
                          selectedSeverity !== entry.key;
                        return (
                          <Cell
                            key={entry.key}
                            fill={entry.color}
                            fillOpacity={isDimmed ? 0.32 : 0.95}
                          />
                        );
                      })}
                    </Pie>
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#020617',
                        border: '1px solid #334155',
                        borderRadius: '8px',
                        fontSize: '11px',
                        fontFamily: 'monospace',
                        color: '#f1f5f9',
                      }}
                    />
                  </PieChart>
                </ResponsiveContainer>
                <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
                  <span className="text-base font-mono font-bold text-slate-100 tabular-nums leading-none">
                    {filteredIocs.length}
                  </span>
                  <span className="text-[9px] font-mono uppercase tracking-wider text-slate-400 mt-0.5">
                    IOCs
                  </span>
                </div>
              </div>
              <div className="col-span-6 space-y-1.5 font-mono text-[11px] tabular-nums">
                {severityBreakdown.map((row) => {
                  const isActive = selectedSeverity === row.key;
                  return (
                    <button
                      key={row.key}
                      type="button"
                      onClick={() =>
                        onSelectSeverity?.(isActive ? 'all' : row.key)
                      }
                      className={`w-full flex items-center justify-between gap-1.5 px-1.5 py-0.5 rounded transition-colors cursor-pointer ${
                        isActive
                          ? 'bg-slate-800/90 ring-1 ring-cyan-500/50'
                          : 'hover:bg-slate-900/90'
                      }`}
                    >
                      <span className="inline-flex items-center gap-1.5 text-slate-300 truncate">
                        <span
                          className="w-2.5 h-2.5 rounded-sm shrink-0"
                          style={{ backgroundColor: row.color }}
                        />
                        <span>{row.name}</span>
                      </span>
                      <span className="font-bold text-slate-100 shrink-0">
                        {row.value}{' '}
                        <span className="text-[10px] font-normal text-slate-400">
                          ({row.pct}%)
                        </span>
                      </span>
                    </button>
                  );
                })}
              </div>
            </div>

            <div className="pt-2 border-t border-slate-800/80">
              <div className="text-[10px] font-mono text-slate-400 mb-1 flex items-center gap-1">
                <Activity className="w-3 h-3 text-cyan-400" />
                <span>Indicators by CTI Source</span>
              </div>
              <div className="h-[72px] w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <AreaChart data={feedSourceVelocityData} margin={{ top: 4, right: 6, left: -24, bottom: 0 }}>
                    <defs>
                      <linearGradient id="ctiCritGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#f43f5e" stopOpacity={0.55} />
                        <stop offset="95%" stopColor="#f43f5e" stopOpacity={0.04} />
                      </linearGradient>
                      <linearGradient id="ctiTotalGrad" x1="0" y1="0" x2="0" y2="1">
                        <stop offset="5%" stopColor="#22d3ee" stopOpacity={0.4} />
                        <stop offset="95%" stopColor="#22d3ee" stopOpacity={0.03} />
                      </linearGradient>
                    </defs>
                    <XAxis
                      dataKey="source"
                      tick={{ fill: '#64748b', fontSize: 9, fontFamily: 'monospace' }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <YAxis hide allowDecimals={false} />
                    <Tooltip
                      contentStyle={{
                        backgroundColor: '#020617',
                        border: '1px solid #334155',
                        borderRadius: '8px',
                        fontSize: '10px',
                        fontFamily: 'monospace',
                        color: '#f1f5f9',
                      }}
                    />
                    <Area
                      type="monotone"
                      dataKey="total"
                      stroke="#22d3ee"
                      strokeWidth={1.8}
                      fill="url(#ctiTotalGrad)"
                      name="Total IOCs"
                    />
                    <Area
                      type="monotone"
                      dataKey="critical"
                      stroke="#f43f5e"
                      strokeWidth={1.8}
                      fill="url(#ctiCritGrad)"
                      name="Critical"
                    />
                  </AreaChart>
                </ResponsiveContainer>
              </div>
            </div>
          </div>

          {/* Visual 3: Tactical ASN Geofencing Perimeter Radar Graphic (3 cols) */}
          <div className="lg:col-span-3 rounded-xl bg-slate-950/90 border border-slate-800 p-4 flex flex-col justify-between">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-200">
                <Radar className="w-3.5 h-3.5 text-emerald-400" />
                <span>ASN Geofence Vector</span>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="text-[10px] font-mono text-emerald-400">eBPF / PF</span>
                <DiagramExportButtons
                  svgRef={geofenceRadarSvgRef}
                  filenameBase="aegiscore_asn_geofence_vector_radar"
                  svgBackground="#020617"
                  svgTitle="ASN Geofence Vector Radar — eBPF / OpenBSD pf"
                  compact
                  testIdPrefix="asn-geofence-radar-export"
                  getArchimateModel={(): ArchimateModelSpec => ({
                    modelId: 'asn-geofence-vector-radar',
                    modelName: 'AegisCore ASN Geofence Vector Radar (eBPF / OpenBSD pf)',
                    documentation: `High-risk ASN perimeter geofencing intercept topology covering ${filteredIocs.length} active threat indicators.`,
                    viewName: 'ASN Geofence Vector Perimeter',
                    nodes: [
                      {
                        id: 'as49505',
                        name: 'AS49505 (High-Risk Source ASN)',
                        type: 'CommunicationNetwork',
                        x: 40,
                        y: 40,
                        w: 195,
                        h: 65,
                        fillRgb: [255, 228, 230],
                        lineRgb: [244, 63, 94],
                      },
                      {
                        id: 'as44477',
                        name: 'AS44477 (Elevated Source ASN)',
                        type: 'CommunicationNetwork',
                        x: 520,
                        y: 40,
                        w: 195,
                        h: 65,
                        fillRgb: [254, 243, 199],
                        lineRgb: [245, 158, 11],
                      },
                      {
                        id: 'as135905',
                        name: 'AS135905 (High-Risk Source ASN)',
                        type: 'CommunicationNetwork',
                        x: 520,
                        y: 230,
                        w: 195,
                        h: 65,
                        fillRgb: [255, 228, 230],
                        lineRgb: [244, 63, 94],
                      },
                      {
                        id: 'as202425',
                        name: 'AS202425 (Observed Source ASN)',
                        type: 'CommunicationNetwork',
                        x: 40,
                        y: 230,
                        w: 195,
                        h: 65,
                        fillRgb: [207, 250, 254],
                        lineRgb: [6, 182, 212],
                      },
                      {
                        id: 'sovereign-perimeter-shield',
                        name: 'Sovereign Perimeter Shield (eBPF XDP + OpenBSD pf)',
                        type: 'Node',
                        documentation: 'Central geofencing enforcement perimeter dropping unauthorized ASN ingress at wire speed.',
                        x: 270,
                        y: 130,
                        w: 220,
                        h: 82,
                        fillRgb: [209, 250, 229],
                        lineRgb: [16, 185, 129],
                        properties: {
                          Engines: 'Linux eBPF XDP + OpenBSD pf',
                          ActiveIndicators: String(filteredIocs.length),
                        },
                      },
                    ],
                    relationships: [
                      { id: 'r1', type: 'Flow', sourceId: 'as49505', targetId: 'sovereign-perimeter-shield', name: 'Blocked Ingress' },
                      { id: 'r2', type: 'Flow', sourceId: 'as44477', targetId: 'sovereign-perimeter-shield', name: 'Rate-Limited / Drop' },
                      { id: 'r3', type: 'Flow', sourceId: 'as135905', targetId: 'sovereign-perimeter-shield', name: 'Blocked Ingress' },
                      { id: 'r4', type: 'Flow', sourceId: 'as202425', targetId: 'sovereign-perimeter-shield', name: 'Telemetry Monitored' },
                    ],
                  })}
                />
              </div>
            </div>

            <div className="flex items-center justify-center py-1">
              <svg
                ref={geofenceRadarSvgRef}
                viewBox="0 0 220 155"
                className="w-full max-w-[230px] h-auto"
                role="img"
                aria-label="ASN Geofencing tactical radar diagram showing high-risk Eastern Europe and Southeast Asia ASN drop vectors"
              >
                <defs>
                  <radialGradient id="radarSweepBg" cx="50%" cy="50%" r="50%">
                    <stop offset="0%" stopColor="#0891b2" stopOpacity="0.22" />
                    <stop offset="65%" stopColor="#0f172a" stopOpacity="0.08" />
                    <stop offset="100%" stopColor="#020617" stopOpacity="0" />
                  </radialGradient>
                </defs>
                {/* Concentric Defense Rings */}
                <circle cx="110" cy="78" r="64" fill="url(#radarSweepBg)" stroke="#1e293b" strokeWidth="1" />
                <circle cx="110" cy="78" r="44" fill="none" stroke="#1e293b" strokeWidth="1" strokeDasharray="3 3" />
                <circle cx="110" cy="78" r="24" fill="none" stroke="#0e7490" strokeWidth="1" strokeOpacity="0.65" />
                {/* Crosshair */}
                <line x1="42" y1="78" x2="178" y2="78" stroke="#1e293b" strokeWidth="1" />
                <line x1="110" y1="10" x2="110" y2="146" stroke="#1e293b" strokeWidth="1" />

                {/* Intercept Vector Arcs from High-Risk ASNs */}
                <line x1="56" y1="38" x2="96" y2="68" stroke="#f43f5e" strokeWidth="1.4" strokeDasharray="3 2" />
                <line x1="164" y1="42" x2="124" y2="68" stroke="#f59e0b" strokeWidth="1.4" strokeDasharray="3 2" />
                <line x1="166" y1="114" x2="124" y2="88" stroke="#f43f5e" strokeWidth="1.4" strokeDasharray="3 2" />
                <line x1="54" y1="116" x2="96" y2="88" stroke="#22d3ee" strokeWidth="1.2" strokeDasharray="3 2" />

                {/* High-Risk ASN Radar Blips */}
                <circle cx="56" cy="38" r="5" fill="#f43f5e" fillOpacity="0.28" />
                <circle cx="56" cy="38" r="2.6" fill="#fb7185" />
                <text x="16" y="34" fill="#fda4af" fontSize="8" fontFamily="monospace">AS49505</text>

                <circle cx="164" cy="42" r="5" fill="#f59e0b" fillOpacity="0.28" />
                <circle cx="164" cy="42" r="2.6" fill="#fbbf24" />
                <text x="168" y="36" fill="#fde68a" fontSize="8" fontFamily="monospace">AS44477</text>

                <circle cx="166" cy="114" r="5" fill="#f43f5e" fillOpacity="0.28" />
                <circle cx="166" cy="114" r="2.6" fill="#fb7185" />
                <text x="166" y="130" fill="#fda4af" fontSize="8" fontFamily="monospace">AS135905</text>

                <circle cx="54" cy="116" r="5" fill="#22d3ee" fillOpacity="0.24" />
                <circle cx="54" cy="116" r="2.6" fill="#22d3ee" />
                <text x="14" y="130" fill="#67e8f9" fontSize="8" fontFamily="monospace">AS202425</text>

                {/* Sovereign Perimeter Shield Core */}
                <polygon
                  points="110,63 123,71 123,85 110,93 97,85 97,71"
                  fill="#083344"
                  stroke="#22d3ee"
                  strokeWidth="1.6"
                />
                <text x="110" y="81" textAnchor="middle" fill="#67e8f9" fontSize="7.5" fontFamily="monospace" fontWeight="bold">
                  XDP
                </text>
              </svg>
            </div>

            <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between text-[11px] font-mono tabular-nums">
              <span className="text-slate-400">
                Active Scope:{' '}
                <strong className="text-cyan-300">
                  {selectedAsnGeofence === 'all'
                    ? 'Global'
                    : selectedAsnGeofence === 'ALL_HIGH_RISK'
                      ? 'EE / SEA High-Risk'
                      : selectedAsnGeofence}
                </strong>
              </span>
              <span className="text-emerald-400">{filteredIocs.length}/{allIocs.length}</span>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
