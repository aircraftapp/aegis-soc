import React, { useMemo, useRef } from 'react';
import {
  BarChart,
  Bar,
  XAxis,
  YAxis,
  Tooltip,
  ResponsiveContainer,
  Cell,
  PieChart,
  Pie,
} from 'recharts';
import {
  Activity,
  AlertOctagon,
  AlertTriangle,
  Crosshair,
  Flame,
  Network,
  Radio,
  ShieldAlert,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import { ThreatIntelIoc } from '../types/security';
import { useTheme } from '../context/ThemeContext';
import { useI18n } from '../i18n/translations';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

interface ThreatMetricsVisualDiagramProps {
  iocs: ThreatIntelIoc[];
  filteredIocs: ThreatIntelIoc[];
  asnFilterInput: string;
  selectedAsnGeofence: string;
  onSelectAsn: (asn: string) => void;
  onOpenRtbhPfModal: () => void;
  newlyIngestedCount: number;
}

interface AsnBarDatum {
  asn: string;
  org: string;
  total: number;
  critical: number;
  high: number;
  severityTier: 'critical' | 'high' | 'medium';
}

function parseAsnFromGeolocation(raw?: string): { code: string; org: string } | null {
  if (!raw) return null;
  const match = raw.match(/(AS\d+)\s*(.*)/i);
  if (!match) return null;
  return {
    code: match[1].toUpperCase(),
    org: match[2]?.trim() || 'Autonomous System',
  };
}

export const ThreatMetricsVisualDiagram: React.FC<ThreatMetricsVisualDiagramProps> = ({
  iocs,
  filteredIocs,
  asnFilterInput,
  selectedAsnGeofence,
  onSelectAsn,
  onOpenRtbhPfModal,
  newlyIngestedCount,
}) => {
  const { isSocLight } = useTheme();
  const isLight = isSocLight;
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const pipelineSvgRef = useRef<SVGSVGElement | null>(null);
  const asnChartRef = useRef<HTMLDivElement | null>(null);

  const hasSpecificAsnFilter = Boolean(
    asnFilterInput.trim() ||
      (selectedAsnGeofence && selectedAsnGeofence.toLowerCase() !== 'all')
  );

  const activeAsnLabel = useMemo(() => {
    const trimmed = asnFilterInput.trim();
    if (trimmed) return trimmed.toUpperCase();
    if (selectedAsnGeofence && selectedAsnGeofence.toLowerCase() !== 'all') {
      return selectedAsnGeofence.toUpperCase();
    }
    return 'ALL_ACTIVE_ASNS';
  }, [asnFilterInput, selectedAsnGeofence]);

  // Severity distribution across currently isolated / visible indicators
  const severityMetrics = useMemo(() => {
    const source = filteredIocs.length > 0 ? filteredIocs : iocs;
    let critical = 0;
    let high = 0;
    let medium = 0;
    let low = 0;
    let ipCount = 0;
    const uniqueAsns = new Set<string>();

    for (const item of source) {
      if (item.severity === 'critical') critical += 1;
      else if (item.severity === 'high') high += 1;
      else if (item.severity === 'medium') medium += 1;
      else low += 1;

      if (item.type === 'IPv4' || item.type === 'CIDR') {
        ipCount += 1;
      }
      const parsed = parseAsnFromGeolocation(item.geolocation?.asn);
      if (parsed) uniqueAsns.add(parsed.code);
    }

    const total = source.length;
    const elevatedRatio = total > 0 ? Math.round(((critical + high) / total) * 100) : 0;

    return {
      critical,
      high,
      medium,
      low,
      total,
      ipCount,
      uniqueAsnCount: uniqueAsns.size,
      elevatedRatio,
      donutData: [
        { name: 'Critical', value: critical, color: '#f43f5e' },
        { name: 'High', value: high, color: '#f59e0b' },
        { name: 'Medium', value: medium, color: '#06b6d4' },
        { name: 'Low', value: low, color: '#64748b' },
      ].filter((d) => d.value > 0),
    };
  }, [filteredIocs, iocs]);

  // Top originating ASNs across the entire feed so the analyst can click any bar to isolate
  const asnConcentration = useMemo<AsnBarDatum[]>(() => {
    const map = new Map<string, AsnBarDatum>();
    for (const item of iocs) {
      const parsed = parseAsnFromGeolocation(item.geolocation?.asn);
      if (!parsed) continue;
      const existing = map.get(parsed.code);
      if (existing) {
        existing.total += 1;
        if (item.severity === 'critical') existing.critical += 1;
        if (item.severity === 'high') existing.high += 1;
      } else {
        map.set(parsed.code, {
          asn: parsed.code,
          org: parsed.org || item.geolocation?.country || 'Autonomous System',
          total: 1,
          critical: item.severity === 'critical' ? 1 : 0,
          high: item.severity === 'high' ? 1 : 0,
          severityTier: 'medium',
        });
      }
    }

    return Array.from(map.values())
      .map((entry) => ({
        ...entry,
        severityTier:
          entry.critical > 0
            ? ('critical' as const)
            : entry.high > 0
              ? ('high' as const)
              : ('medium' as const),
      }))
      .sort((a, b) => b.total - a.total || b.critical - a.critical)
      .slice(0, 7);
  }, [iocs]);

  const pfTableSlug = useMemo(() => {
    if (!hasSpecificAsnFilter) return 'aegiscore_asn_batch';
    const clean = activeAsnLabel.toLowerCase().replace(/[^a-z0-9]/g, '');
    return `aegiscore_${clean.slice(0, 14) || 'asn'}`;
  }, [activeAsnLabel, hasSpecificAsnFilter]);

  const targetIpsLabel = `${severityMetrics.ipCount} IP/CIDR`;

  const buildPipelineArchimateModel = (): ArchimateModelSpec => ({
    modelId: `aegiscore-rtbh-pf-${pfTableSlug}`,
    modelName: `AegisCore BGP RTBH & OpenBSD pf Mitigation (${activeAsnLabel})`,
    documentation: `Live dual-layer network mitigation architecture isolating ${activeAsnLabel} (${severityMetrics.total} IOCs: ${severityMetrics.critical} critical, ${severityMetrics.high} high, ${severityMetrics.ipCount} IP/CIDR) via RFC 7999 BGP RTBH (65535:666 -> Null0) and OpenBSD pf persistent table <${pfTableSlug}>.`,
    viewName: `BGP RTBH + OpenBSD pf Pipeline (${activeAsnLabel})`,
    nodes: [
      {
        id: 'threat-origin-asn',
        name: `Threat Origin ${activeAsnLabel}`,
        type: 'CommunicationNetwork',
        documentation: `Originating hostile Autonomous System scope (${severityMetrics.critical} critical, ${severityMetrics.high} high, ${targetIpsLabel}).`,
        x: 40,
        y: 120,
        w: 200,
        h: 88,
        fillRgb: [255, 228, 230],
        lineRgb: [225, 29, 72],
        properties: {
          ASN: activeAsnLabel,
          CriticalIOCs: String(severityMetrics.critical),
          HighIOCs: String(severityMetrics.high),
          IpCidrCount: String(severityMetrics.ipCount),
        },
      },
      {
        id: 'bgp-rtbh-router',
        name: 'Upstream BGP RTBH Router (RFC 7999 · 65535:666)',
        type: 'Device',
        documentation: 'Carrier/IXP border router executing Remote Triggered Black Hole discard to Null0 via next-hop 192.0.2.1/32.',
        x: 310,
        y: 120,
        w: 230,
        h: 88,
        fillRgb: [254, 243, 199],
        lineRgb: [217, 119, 6],
        properties: {
          Standard: 'RFC 5635 / RFC 7999',
          Community: '65535:666',
          NextHop: '192.0.2.1/32 (Null0)',
          ControlPlane: 'OpenBGPD + FRRouting',
        },
      },
      {
        id: 'openbsd-pf-edge',
        name: `OpenBSD pf Edge Table <${pfTableSlug}>`,
        type: 'SystemSoftware',
        documentation: `Kernel-level OpenBSD Packet Filter persistent table enforcing atomic block drop quick via pfctl -t ${pfTableSlug} -T replace.`,
        x: 610,
        y: 120,
        w: 230,
        h: 88,
        fillRgb: [209, 250, 229],
        lineRgb: [16, 185, 129],
        properties: {
          Platform: 'OpenBSD 7.6 pf',
          TableName: `<${pfTableSlug}>`,
          TableFile: `/etc/pf.tables/${pfTableSlug}.tbl`,
          Policy: 'block drop in quick',
        },
      },
      {
        id: 'sovereign-core-lan',
        name: 'Sovereign Core LAN (0% Leak Path)',
        type: 'Node',
        documentation: 'Protected internal enterprise infrastructure isolated behind BGP RTBH and OpenBSD pf.',
        x: 910,
        y: 120,
        w: 200,
        h: 88,
        fillRgb: [207, 250, 254],
        lineRgb: [8, 145, 178],
        properties: {
          Posture: 'Zero-Leak Enforced',
          ElevatedThreatRatio: `${severityMetrics.elevatedRatio}%`,
        },
      },
    ],
    relationships: [
      {
        id: 'flow-origin-to-rtbh',
        type: 'Flow',
        sourceId: 'threat-origin-asn',
        targetId: 'bgp-rtbh-router',
        name: `${targetIpsLabel} hostile traffic`,
      },
      {
        id: 'trigger-rtbh-to-pf',
        type: 'Triggering',
        sourceId: 'bgp-rtbh-router',
        targetId: 'openbsd-pf-edge',
        name: 'Residual traffic + RTBH sync',
      },
      {
        id: 'serve-pf-to-core',
        type: 'Serving',
        sourceId: 'openbsd-pf-edge',
        targetId: 'sovereign-core-lan',
        name: 'Filtered clean ingress',
      },
    ],
  });

  const buildAsnConcentrationArchimateModel = (): ArchimateModelSpec => ({
    modelId: 'aegiscore-asn-threat-concentration',
    modelName: 'Originating ASN Threat Concentration Landscape',
    documentation: `Top ${asnConcentration.length} threat-originating Autonomous Systems observed across ${iocs.length} active CTI indicators.`,
    viewName: 'Originating ASN Threat Concentration',
    nodes: [
      ...asnConcentration.map((entry, idx) => ({
        id: `asn-${entry.asn.toLowerCase()}`,
        name: `${entry.asn} — ${entry.org}`,
        type: 'CommunicationNetwork' as const,
        documentation: `${entry.total} indicators (${entry.critical} critical, ${entry.high} high).`,
        x: 40,
        y: 40 + idx * 96,
        w: 280,
        h: 72,
        fillRgb:
          entry.severityTier === 'critical'
            ? ([255, 228, 230] as [number, number, number])
            : entry.severityTier === 'high'
              ? ([254, 243, 199] as [number, number, number])
              : ([207, 250, 254] as [number, number, number]),
        lineRgb:
          entry.severityTier === 'critical'
            ? ([225, 29, 72] as [number, number, number])
            : entry.severityTier === 'high'
              ? ([217, 119, 6] as [number, number, number])
              : ([8, 145, 178] as [number, number, number]),
        properties: {
          ASN: entry.asn,
          Organization: entry.org,
          TotalIOCs: String(entry.total),
          CriticalIOCs: String(entry.critical),
          HighIOCs: String(entry.high),
        },
      })),
      {
        id: 'aegiscore-cti-engine',
        name: 'AegisCore CTI Telemetry & ASN Isolation Engine',
        type: 'ApplicationComponent',
        documentation: 'Aggregates multi-feed threat indicators and dispatches ASN-scoped BGP RTBH and OpenBSD pf rules.',
        x: 430,
        y: 220,
        w: 260,
        h: 110,
        fillRgb: [224, 242, 254],
        lineRgb: [2, 132, 199],
        properties: {
          TotalIndicators: String(iocs.length),
          UniqueASNs: String(severityMetrics.uniqueAsnCount),
        },
      },
    ],
    relationships: asnConcentration.map((entry) => ({
      id: `flow-${entry.asn.toLowerCase()}-to-cti`,
      type: 'Flow',
      sourceId: `asn-${entry.asn.toLowerCase()}`,
      targetId: 'aegiscore-cti-engine',
      name: `${entry.total} IOCs (${entry.critical} CRIT)`,
    })),
  });

  return (
    <section
      data-testid="threat-metrics-visual-diagram"
      className={`rounded-xl border overflow-hidden transition-colors ${
        isLight
          ? 'bg-white border-slate-200/90 shadow-sm'
          : 'bg-slate-950/85 border-slate-800/90 shadow-lg shadow-black/30'
      }`}
    >
      {/* Top Updated Threat Metrics Strip — Smooth Pulsing ONLY on Critical & High Severity Badges */}
      <div
        className={`px-4 py-3 border-b flex flex-wrap items-center justify-between gap-3 ${
          isLight
            ? 'bg-slate-50/90 border-slate-200'
            : 'bg-gradient-to-r from-slate-950 via-slate-900/90 to-slate-950 border-slate-800/90'
        }`}
      >
        <div className="flex items-center gap-2.5 min-w-0">
          <div
            className={`w-8 h-8 rounded-lg border flex items-center justify-center shrink-0 ${
              isLight
                ? 'bg-rose-50 border-rose-200 text-rose-600'
                : 'bg-rose-500/15 border-rose-500/35 text-rose-400'
            }`}
          >
            <Activity className="w-4 h-4" />
          </div>
          <div className="min-w-0">
            <div className="flex items-center gap-2 flex-wrap">
              <h3
                className={`text-xs font-bold uppercase tracking-wider ${
                  isLight ? 'text-slate-900' : 'text-slate-100'
                }`}
              >
                {isFr
                  ? 'Métriques de Menaces & Architecture BGP RTBH / OpenBSD pf'
                  : 'Live Threat Metrics & BGP RTBH / OpenBSD pf Visual Telemetry'}
              </h3>
              {newlyIngestedCount > 0 && (
                <span className="inline-flex items-center gap-1 px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-emerald-500/15 text-emerald-400 border border-emerald-500/35">
                  <Radio className="w-3 h-3 animate-pulse" />
                  +{newlyIngestedCount} {isFr ? 'MIS À JOUR' : 'UPDATED'}
                </span>
              )}
            </div>
            <p
              className={`text-[11px] font-mono truncate ${
                isLight ? 'text-slate-500' : 'text-slate-400'
              }`}
            >
              {hasSpecificAsnFilter
                ? isFr
                  ? `Périmètre isolé : ${activeAsnLabel} · ${severityMetrics.total} indicateurs (${severityMetrics.elevatedRatio}% critique/élevé)`
                  : `Isolated Scope: ${activeAsnLabel} · ${severityMetrics.total} indicators (${severityMetrics.elevatedRatio}% critical/high)`
                : isFr
                  ? `Flux global : ${severityMetrics.total} indicateurs sur ${severityMetrics.uniqueAsnCount} ASN · Cliquez sur une barre ASN pour isoler`
                  : `Global Feed: ${severityMetrics.total} indicators across ${severityMetrics.uniqueAsnCount} ASNs · Click any ASN bar to isolate`}
            </p>
          </div>
        </div>

        {/* Severity Metric Badges — Smooth Pulsing CSS Keyframe ONLY on Critical & High */}
        <div className="flex flex-wrap items-center gap-2">
          <div
            data-testid="metric-badge-critical"
            className="ioc-severity-badge-critical ioc-severity-badge-critical-updated inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono font-extrabold tracking-wide bg-rose-500/15 text-rose-400 border-rose-500/45"
            title={
              isFr
                ? 'Indicateurs critiques mis à jour — pulsation active'
                : 'Updated Critical severity threat metric — live pulse active'
            }
          >
            <span className="w-2 h-2 rounded-full bg-rose-500 ioc-severity-dot-pulse" />
            <AlertOctagon className="w-3.5 h-3.5" />
            <span>{isFr ? 'CRITIQUE' : 'CRITICAL'}</span>
            <span className="px-1.5 py-0.5 rounded bg-rose-500/25 text-rose-200 font-black tabular-nums">
              {severityMetrics.critical}
            </span>
          </div>

          <div
            data-testid="metric-badge-high"
            className="ioc-severity-badge-high ioc-severity-badge-high-updated inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono font-extrabold tracking-wide bg-amber-500/15 text-amber-400 border-amber-500/45"
            title={
              isFr
                ? 'Indicateurs élevés mis à jour — pulsation active'
                : 'Updated High severity threat metric — live pulse active'
            }
          >
            <span className="w-2 h-2 rounded-full bg-amber-400 ioc-severity-dot-pulse" />
            <AlertTriangle className="w-3.5 h-3.5" />
            <span>{isFr ? 'ÉLEVÉ' : 'HIGH'}</span>
            <span className="px-1.5 py-0.5 rounded bg-amber-500/25 text-amber-200 font-black tabular-nums">
              {severityMetrics.high}
            </span>
          </div>

          {/* Static calm Medium & Low badges (intentionally non-pulsing) */}
          <div
            data-testid="metric-badge-medium"
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono font-semibold tabular-nums ${
              isLight
                ? 'bg-cyan-50 text-cyan-700 border-cyan-200'
                : 'bg-cyan-500/10 text-cyan-300 border-cyan-500/30'
            }`}
          >
            <span>{isFr ? 'MOYEN' : 'MEDIUM'}</span>
            <span className="font-bold">{severityMetrics.medium}</span>
          </div>

          <div
            data-testid="metric-badge-low"
            className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md border text-[11px] font-mono font-semibold tabular-nums ${
              isLight
                ? 'bg-slate-100 text-slate-600 border-slate-200'
                : 'bg-slate-800/70 text-slate-400 border-slate-700'
            }`}
          >
            <span>{isFr ? 'FAIBLE' : 'LOW'}</span>
            <span className="font-bold">{severityMetrics.low}</span>
          </div>
        </div>
      </div>

      {/* 3-Column Visual Analytics & Tactical Pipeline Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 divide-y lg:divide-y-0 lg:divide-x divide-slate-800/70">
        {/* Column 1: Interactive ASN Concentration Bar Chart (5 cols) */}
        <div className="lg:col-span-5 p-4 flex flex-col justify-between">
          <div className="flex items-center justify-between gap-2 mb-2.5">
            <div className="flex items-center gap-1.5">
              <Network className="w-3.5 h-3.5 text-cyan-400" />
              <span
                className={`text-[11px] font-bold uppercase tracking-wider ${
                  isLight ? 'text-slate-700' : 'text-slate-200'
                }`}
              >
                {isFr ? 'Concentration par ASN d’Origine' : 'Originating ASN Threat Concentration'}
              </span>
            </div>
            <div className="flex items-center gap-2 shrink-0">
              {hasSpecificAsnFilter && (
                <button
                  type="button"
                  onClick={() => onSelectAsn('')}
                  className="text-[10px] font-mono font-semibold text-cyan-400 hover:text-cyan-300 underline cursor-pointer"
                >
                  {isFr ? 'Réinitialiser ASN' : 'Reset ASN'}
                </button>
              )}
              <DiagramExportButtons
                containerRef={asnChartRef}
                filenameBase="aegiscore_asn_threat_concentration"
                getArchimateModel={buildAsnConcentrationArchimateModel}
                svgBackground={isLight ? '#ffffff' : '#020617'}
                svgTitle="Originating ASN Threat Concentration"
                compact
                testIdPrefix="asn-chart-export"
              />
            </div>
          </div>

          <div ref={asnChartRef} className="h-[175px] w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={asnConcentration}
                layout="vertical"
                margin={{ top: 2, right: 16, left: 4, bottom: 2 }}
              >
                <XAxis type="number" hide />
                <YAxis
                  type="category"
                  dataKey="asn"
                  width={76}
                  tick={{
                    fill: isLight ? '#334155' : '#94a3b8',
                    fontSize: 10,
                    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                  }}
                  axisLine={false}
                  tickLine={false}
                />
                <Tooltip
                  cursor={{ fill: isLight ? 'rgba(15,23,42,0.05)' : 'rgba(148,163,184,0.08)' }}
                  contentStyle={{
                    backgroundColor: isLight ? '#ffffff' : '#020617',
                    borderColor: isLight ? '#cbd5e1' : '#334155',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                    color: isLight ? '#0f172a' : '#e2e8f0',
                  }}
                  formatter={(value: unknown, _name: unknown, entry: { payload?: AsnBarDatum }) => {
                    const p = entry?.payload;
                    if (!p) return [String(value), 'IOCs'];
                    return [`${p.total} IOCs (${p.critical} CRIT / ${p.high} HIGH)`, p.org];
                  }}
                />
                <Bar
                  dataKey="total"
                  radius={[0, 4, 4, 0]}
                  barSize={15}
                  className="cursor-pointer"
                  onClick={(barData) => {
                    const asnVal = (barData as unknown as AsnBarDatum)?.asn;
                    if (asnVal) {
                      onSelectAsn(asnFilterInput.trim().toUpperCase() === asnVal ? '' : asnVal);
                    }
                  }}
                >
                  {asnConcentration.map((entry) => {
                    const isSelected =
                      asnFilterInput.trim().toUpperCase() === entry.asn ||
                      selectedAsnGeofence.toUpperCase() === entry.asn;
                    const fill =
                      entry.severityTier === 'critical'
                        ? isSelected
                          ? '#fb7185'
                          : '#e11d48'
                        : entry.severityTier === 'high'
                          ? isSelected
                            ? '#fbbf24'
                            : '#d97706'
                          : isSelected
                            ? '#22d3ee'
                            : '#0891b2';
                    return (
                      <Cell
                        key={entry.asn}
                        fill={fill}
                        stroke={isSelected ? '#ffffff' : 'none'}
                        strokeWidth={isSelected ? 1.5 : 0}
                      />
                    );
                  })}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>

          <div className="mt-1.5 flex items-center justify-between text-[10px] font-mono text-slate-400">
            <span className="flex items-center gap-3">
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-rose-600" />
                Crit-Bearing
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-amber-600" />
                High-Bearing
              </span>
              <span className="inline-flex items-center gap-1">
                <span className="w-2 h-2 rounded-sm bg-cyan-600" />
                Observed
              </span>
            </span>
            <span>{isFr ? 'Cliquez pour filtrer' : 'Click bar to filter'}</span>
          </div>
        </div>

        {/* Column 2: Severity Posture Donut Visual (2 cols) */}
        <div className="lg:col-span-2 p-4 flex flex-col items-center justify-between">
          <div className="w-full flex items-center justify-between mb-1">
            <span
              className={`text-[10px] font-bold uppercase tracking-wider flex items-center gap-1 ${
                isLight ? 'text-slate-700' : 'text-slate-300'
              }`}
            >
              <Flame className="w-3.5 h-3.5 text-rose-400" />
              {isFr ? 'Indice Risque' : 'Risk Split'}
            </span>
            <span className="text-[10px] font-mono font-bold text-rose-400 tabular-nums">
              {severityMetrics.elevatedRatio}%
            </span>
          </div>

          <div className="relative w-full h-[142px] flex items-center justify-center">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={severityMetrics.donutData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={38}
                  outerRadius={56}
                  paddingAngle={3}
                  stroke="none"
                >
                  {severityMetrics.donutData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: isLight ? '#ffffff' : '#020617',
                    borderColor: isLight ? '#cbd5e1' : '#334155',
                    borderRadius: '8px',
                    fontSize: '11px',
                    fontFamily: 'ui-monospace, SFMono-Regular, Menlo, monospace',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="absolute inset-0 flex flex-col items-center justify-center pointer-events-none">
              <span
                className={`text-lg font-mono font-black leading-none tabular-nums ${
                  isLight ? 'text-slate-900' : 'text-white'
                }`}
              >
                {severityMetrics.critical + severityMetrics.high}
              </span>
              <span className="text-[9px] font-mono uppercase tracking-wider text-rose-400 font-bold mt-0.5">
                CRIT+HIGH
              </span>
            </div>
          </div>

          <div className="w-full text-center text-[10px] font-mono text-slate-400 tabular-nums">
            {severityMetrics.total} {isFr ? 'indicateurs actifs' : 'scoped IOCs'}
          </div>
        </div>

        {/* Column 3: Live Tactical SVG Diagram — BGP RTBH + OpenBSD pf Pipeline & One-Click Trigger (5 cols) */}
        <div className="lg:col-span-5 p-4 flex flex-col justify-between gap-2.5">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-1.5 min-w-0">
              <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
              <span
                className={`text-[11px] font-bold uppercase tracking-wider truncate ${
                  isLight ? 'text-slate-700' : 'text-slate-200'
                }`}
              >
                {isFr
                  ? 'Pipeline BGP RTBH (65535:666) + Table OpenBSD pf'
                  : 'BGP RTBH (65535:666) + OpenBSD pf Pipeline'}
              </span>
            </div>
            <div className="flex items-center gap-1.5 shrink-0">
              <DiagramExportButtons
                svgRef={pipelineSvgRef}
                filenameBase={`aegiscore_bgp_rtbh_pf_${pfTableSlug}`}
                getArchimateModel={buildPipelineArchimateModel}
                svgBackground="#020617"
                svgTitle={`BGP RTBH (65535:666) + OpenBSD pf Mitigation Pipeline (${activeAsnLabel})`}
                compact
                testIdPrefix="rtbh-pipeline-export"
              />
              <button
                type="button"
                data-testid="visual-panel-one-click-rtbh-pf-btn"
                onClick={onOpenRtbhPfModal}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-[10px] font-mono font-extrabold uppercase tracking-wider bg-gradient-to-r from-rose-600 to-amber-600 hover:from-rose-500 hover:to-amber-500 text-white shadow-sm shadow-rose-950/50 transition-all cursor-pointer shrink-0"
              >
                <Zap className="w-3 h-3" />
                {isFr ? 'Générer RTBH + PF' : '1-Click RTBH + PF'}
              </button>
            </div>
          </div>

          {/* Interactive Tactical SVG Pipeline Diagram */}
          <div
            className={`rounded-lg border p-2 overflow-hidden ${
              isLight
                ? 'bg-slate-950 border-slate-300'
                : 'bg-slate-950/90 border-slate-800/90'
            }`}
          >
            <svg
              ref={pipelineSvgRef}
              viewBox="0 0 500 132"
              className="w-full h-[132px] block"
              role="img"
              aria-label="BGP Route-Based Remote Triggered Black Hole and OpenBSD pf table enforcement diagram"
            >
              <defs>
                <linearGradient id="diagThreatLine" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stopColor="#f43f5e" />
                  <stop offset="100%" stopColor="#f59e0b" />
                </linearGradient>
                <linearGradient id="diagSafeLine" x1="0%" y1="0%" x2="100%" y2="0%">
                  <stop offset="0%" stopColor="#06b6d4" />
                  <stop offset="100%" stopColor="#10b981" />
                </linearGradient>
              </defs>

              {/* Subtle Blueprint Grid */}
              <g stroke="#1e293b" strokeWidth="0.6" opacity="0.55">
                <line x1="0" y1="33" x2="500" y2="33" />
                <line x1="0" y1="66" x2="500" y2="66" />
                <line x1="0" y1="99" x2="500" y2="99" />
                <line x1="125" y1="0" x2="125" y2="132" />
                <line x1="250" y1="0" x2="250" y2="132" />
                <line x1="375" y1="0" x2="375" y2="132" />
              </g>

              {/* Node 1: Origin ASN Threat Source */}
              <g transform="translate(10, 26)">
                <rect
                  x="0"
                  y="0"
                  width="116"
                  height="80"
                  rx="8"
                  fill="#1f0a14"
                  stroke="#f43f5e"
                  strokeWidth="1.5"
                />
                <circle cx="14" cy="15" r="3.5" fill="#f43f5e" />
                <text
                  x="23"
                  y="18"
                  fill="#fda4af"
                  fontSize="8"
                  fontWeight="700"
                  fontFamily="ui-monospace, monospace"
                >
                  THREAT ORIGIN
                </text>
                <text
                  x="10"
                  y="40"
                  fill="#ffffff"
                  fontSize="10.5"
                  fontWeight="800"
                  fontFamily="ui-monospace, monospace"
                >
                  {activeAsnLabel.length > 14
                    ? `${activeAsnLabel.slice(0, 14)}…`
                    : activeAsnLabel}
                </text>
                <text
                  x="10"
                  y="56"
                  fill="#fb7185"
                  fontSize="8.5"
                  fontFamily="ui-monospace, monospace"
                >
                  {severityMetrics.critical} CRIT · {severityMetrics.high} HIGH
                </text>
                <text
                  x="10"
                  y="70"
                  fill="#94a3b8"
                  fontSize="8"
                  fontFamily="ui-monospace, monospace"
                >
                  {targetIpsLabel}
                </text>
              </g>

              {/* Animated Flow 1 -> 2 */}
              <path
                d="M 126 66 L 164 66"
                fill="none"
                stroke="url(#diagThreatLine)"
                strokeWidth="2.4"
                strokeDasharray="6 4"
                className="cti-arc-energy-stream"
              />
              <polygon points="164,61 173,66 164,71" fill="#f59e0b" />

              {/* Node 2: Upstream BGP RTBH Blackhole */}
              <g transform="translate(174, 14)">
                <rect
                  x="0"
                  y="0"
                  width="130"
                  height="104"
                  rx="8"
                  fill="#1c1306"
                  stroke="#f59e0b"
                  strokeWidth="1.5"
                />
                <text
                  x="10"
                  y="17"
                  fill="#fcd34d"
                  fontSize="8"
                  fontWeight="700"
                  fontFamily="ui-monospace, monospace"
                >
                  L1 · BGP RTBH (RFC 7999)
                </text>
                <text
                  x="10"
                  y="35"
                  fill="#ffffff"
                  fontSize="10"
                  fontWeight="800"
                  fontFamily="ui-monospace, monospace"
                >
                  65535:666 → Null0
                </text>
                <rect
                  x="10"
                  y="44"
                  width="110"
                  height="22"
                  rx="4"
                  fill="#451a03"
                  stroke="#d97706"
                  strokeWidth="0.9"
                />
                <text
                  x="65"
                  y="58"
                  textAnchor="middle"
                  fill="#fde68a"
                  fontSize="8"
                  fontWeight="700"
                  fontFamily="ui-monospace, monospace"
                >
                  OPENBGPD + FRR DROP
                </text>
                <text
                  x="10"
                  y="81"
                  fill="#fbbf24"
                  fontSize="7.8"
                  fontFamily="ui-monospace, monospace"
                >
                  next-hop 192.0.2.1/32
                </text>
                <text
                  x="10"
                  y="95"
                  fill="#94a3b8"
                  fontSize="7.6"
                  fontFamily="ui-monospace, monospace"
                >
                  Upstream transit discard
                </text>
              </g>

              {/* Animated Flow 2 -> 3 */}
              <path
                d="M 304 66 L 340 66"
                fill="none"
                stroke="url(#diagSafeLine)"
                strokeWidth="2.2"
                strokeDasharray="5 4"
                className="cti-arc-energy-stream"
              />
              <polygon points="340,61 349,66 340,71" fill="#10b981" />

              {/* Node 3: OpenBSD pf Persistent Table */}
              <g transform="translate(350, 14)">
                <rect
                  x="0"
                  y="0"
                  width="140"
                  height="104"
                  rx="8"
                  fill="#05201a"
                  stroke="#10b981"
                  strokeWidth="1.5"
                />
                <text
                  x="10"
                  y="17"
                  fill="#6ee7b7"
                  fontSize="8"
                  fontWeight="700"
                  fontFamily="ui-monospace, monospace"
                >
                  L2 · OPENBSD PF TABLE
                </text>
                <text
                  x="10"
                  y="35"
                  fill="#ffffff"
                  fontSize="9.2"
                  fontWeight="800"
                  fontFamily="ui-monospace, monospace"
                >
                  &lt;{pfTableSlug}&gt;
                </text>
                <rect
                  x="10"
                  y="44"
                  width="120"
                  height="22"
                  rx="4"
                  fill="#064e3b"
                  stroke="#10b981"
                  strokeWidth="0.9"
                />
                <text
                  x="70"
                  y="58"
                  textAnchor="middle"
                  fill="#a7f3d0"
                  fontSize="8"
                  fontWeight="700"
                  fontFamily="ui-monospace, monospace"
                >
                  BLOCK DROP QUICK
                </text>
                <text
                  x="10"
                  y="81"
                  fill="#34d399"
                  fontSize="7.8"
                  fontFamily="ui-monospace, monospace"
                >
                  pfctl -t ... -T replace
                </text>
                <text
                  x="10"
                  y="95"
                  fill="#94a3b8"
                  fontSize="7.6"
                  fontFamily="ui-monospace, monospace"
                >
                  Core LAN · 0% Leak Path
                </text>
              </g>
            </svg>
          </div>

          {/* Bottom Readiness Summary Row */}
          <div className="flex flex-wrap items-center justify-between gap-2 text-[10px] font-mono">
            <span className="inline-flex items-center gap-1.5 text-emerald-400">
              <ShieldCheck className="w-3.5 h-3.5" />
              {isFr ? 'Prêt pour déploiement atomique' : 'Atomic RTBH + pfctl Bundle Ready'}
            </span>
            <span className="inline-flex items-center gap-1.5 text-slate-400">
              <Crosshair className="w-3 h-3 text-cyan-400" />
              <Terminal className="w-3 h-3 text-amber-400" />
              <span>{pfTableSlug}.tbl</span>
            </span>
          </div>
        </div>
      </div>
    </section>
  );
};
