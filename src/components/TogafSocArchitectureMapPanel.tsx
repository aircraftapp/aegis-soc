import React, { useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  BellOff,
  CheckCircle2,
  Eye,
  Layers,
  Map as MapIcon,
  ShieldCheck,
} from 'lucide-react';
import { factualCountryBorders, factualWorldLand } from '../utils/geoCartography';
import togafArchGraphic from '../assets/images/togaf_security_architecture_1796567767692.jpg';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

type TogafLayerId = 'ALL' | 'BUSINESS' | 'DATA' | 'APPLICATION' | 'TECHNOLOGY';
type FatigueMode = 'CALM_ACTIONABLE' | 'CORRELATED' | 'RAW_STREAM';

interface TogafLayerSpec {
  id: Exclude<TogafLayerId, 'ALL'>;
  admPhase: string;
  sabsaTier: string;
  title: string;
  healthPct: number;
  controls: string;
  outcome: string;
}

interface SocMapSite {
  id: string;
  name: string;
  region: string;
  lon: number;
  lat: number;
  togafLayer: Exclude<TogafLayerId, 'ALL'>;
  hardenedPct: number;
  rawEventsPerMin: number;
  actionableAlerts: number;
  status: 'CALM' | 'ACTION_REQUIRED';
  finding: string;
}

const TOGAF_LAYERS: TogafLayerSpec[] = [
  {
    id: 'BUSINESS',
    admPhase: 'TOGAF Phase A–B',
    sabsaTier: 'Contextual & Governance',
    title: 'Business Resilience, ARTEX Governance & Regulatory Assurance',
    healthPct: 99.4,
    controls: 'DORA Art. 5–30 · EU CRA SBOM · ARTEX Defensive Framework (DC-01..DC-06)',
    outcome: 'Automated 4h incident clock, live Coverage Delta auditing, Tier-1 insurability',
  },
  {
    id: 'DATA',
    admPhase: 'TOGAF Phase C (Data)',
    sabsaTier: 'Logical & Cryptographic Custody',
    title: 'Immutable Evidence Vault & Open-Source HSM (Nitrokey NetHSM / CrypTech) Cluster',
    healthPct: 97.4,
    controls: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) (EU-PQC-HA01) · Ceph WORM (90d) · ML-KEM-1024 / ML-DSA-65',
    outcome: 'FIPS 140-3 L3 root key custody, PED tamper monitoring, cryptographic non-repudiation',
  },
  {
    id: 'APPLICATION',
    admPhase: 'TOGAF Phase C (App)',
    sabsaTier: 'Component & Runtime Containment',
    title: 'OpenStack, Kubernetes CNF, eBPF LSM & ARTEX SOAR Plane',
    healthPct: 97.8,
    controls: 'eBPF LSM (memfd/ptrace deny) · ARTEX Playbook Repository · CycloneDX 1.5 SBOM',
    outcome: 'Efficacy-ranked automated containment (<2.5s) and zero standing root PAM',
  },
  {
    id: 'TECHNOLOGY',
    admPhase: 'TOGAF Phase D–F',
    sabsaTier: 'Physical, ZTNA & Optical Fabric',
    title: 'Post-Quantum ZTNA Backbone & Regional RPKI Peering',
    healthPct: 98.9,
    controls: 'ML-KEM-768 ZTNA + Posture Gate · Regional RPKI-ROV Strict Reject · 8-Way ECMP',
    outcome: 'APAC/EMEA/AMER BGP hijack immunity with hardware-attested ZTNA failover',
  },
];

const INITIAL_SOC_SITES: SocMapSite[] = [
  {
    id: 'pa4',
    name: 'Paris PA4 Sovereign Core',
    region: 'France · EU-West',
    lon: 2.35,
    lat: 48.86,
    togafLayer: 'BUSINESS',
    hardenedPct: 99.2,
    rawEventsPerMin: 310,
    actionableAlerts: 0,
    status: 'CALM',
    finding: 'All DORA Art. 19 controls & ML-KEM-768 gateways nominal; 310 benign scans suppressed.',
  },
  {
    id: 'fr5',
    name: 'Frankfurt FR5 DE-CIX Hub',
    region: 'Germany · EU-Central',
    lon: 8.68,
    lat: 50.11,
    togafLayer: 'TECHNOLOGY',
    hardenedPct: 96.4,
    rawEventsPerMin: 420,
    actionableAlerts: 1,
    status: 'ACTION_REQUIRED',
    finding: '1 correlated RPKI INVALID sub-prefix hijack attempt (AS209842) staged for edge ROV drop.',
  },
  {
    id: 'zh4',
    name: 'Zurich ZH4 HSM Vault',
    region: 'Switzerland · Sovereign',
    lon: 8.54,
    lat: 47.37,
    togafLayer: 'DATA',
    hardenedPct: 99.8,
    rawEventsPerMin: 165,
    actionableAlerts: 0,
    status: 'CALM',
    finding: 'Air-gapped Ceph WORM snapshots & HSM Ed25519 digest sealing 100% verified.',
  },
  {
    id: 'am5',
    name: 'Amsterdam AM5 K8s CNF',
    region: 'Netherlands · EU-North',
    lon: 4.9,
    lat: 52.37,
    togafLayer: 'APPLICATION',
    hardenedPct: 97.5,
    rawEventsPerMin: 205,
    actionableAlerts: 0,
    status: 'CALM',
    finding: 'eBPF/XDP kernel policies aligned with CIS baseline; zero pod restart anomalies.',
  },
  {
    id: 'fjr',
    name: 'Fujairah UAE-IX Subsea',
    region: 'UAE · Middle East',
    lon: 56.33,
    lat: 25.13,
    togafLayer: 'TECHNOLOGY',
    hardenedPct: 94.1,
    rawEventsPerMin: 190,
    actionableAlerts: 1,
    status: 'ACTION_REQUIRED',
    finding: '1 correlated ECMP elephant-flow polarization + APNIC origin mismatch on subsea landing.',
  },
  {
    id: 'mb2',
    name: 'Mumbai MB2 Equinix Edge',
    region: 'India · South Asia',
    lon: 72.88,
    lat: 19.08,
    togafLayer: 'DATA',
    hardenedPct: 98.4,
    rawEventsPerMin: 130,
    actionableAlerts: 0,
    status: 'CALM',
    finding: 'Dual subsea cables + OneWeb LEO failover warm; RGW bucket replication lag < 40ms.',
  },
];

const CORRIDOR_PAIRS: Array<[string, string]> = [
  ['pa4', 'fr5'],
  ['pa4', 'zh4'],
  ['fr5', 'am5'],
  ['zh4', 'fjr'],
  ['fr5', 'fjr'],
  ['fjr', 'mb2'],
];

export const TogafSocArchitectureMapPanel: React.FC = () => {
  const [selectedLayer, setSelectedLayer] = useState<TogafLayerId>('ALL');
  const [fatigueMode, setFatigueMode] = useState<FatigueMode>('CALM_ACTIONABLE');
  const [acknowledgedIds, setAcknowledgedIds] = useState<string[]>([]);
  const [selectedSiteId, setSelectedSiteId] = useState<string>('fr5');

  const sites = useMemo(
    () =>
      INITIAL_SOC_SITES.map((site) => {
        const isAck = acknowledgedIds.includes(site.id);
        return {
          ...site,
          effectiveAlerts: isAck ? 0 : site.actionableAlerts,
          effectiveStatus: isAck ? ('CALM' as const) : site.status,
        };
      }),
    [acknowledgedIds]
  );

  const selectedSite = useMemo(
    () => sites.find((s) => s.id === selectedSiteId) ?? sites[0],
    [sites, selectedSiteId]
  );

  const fatigueStats = useMemo(() => {
    const totalRaw = sites.reduce((sum, s) => sum + s.rawEventsPerMin, 0);
    const totalActionable = sites.reduce((sum, s) => sum + s.effectiveAlerts, 0);
    const suppressionPct =
      totalRaw > 0 ? Number((((totalRaw - totalActionable) / totalRaw) * 100).toFixed(2)) : 100;
    return { totalRaw, totalActionable, suppressionPct };
  }, [sites]);

  // Project EMEA + India corridor cleanly onto a calm dark-slate SOC map
  const mapGeometry = useMemo(() => {
    const width = 660;
    const height = 280;
    const projection = d3
      .geoNaturalEarth1()
      .center([35, 36])
      .scale(470)
      .translate([width / 2, height / 2 + 12]);

    const pathGen = d3.geoPath().projection(projection);
    const landPath = pathGen(factualWorldLand) ?? '';
    const borderPath = pathGen(factualCountryBorders) ?? '';

    const projectedById: Record<string, [number, number]> = {};
    sites.forEach((site) => {
      const pt = projection([site.lon, site.lat]);
      if (pt) projectedById[site.id] = pt;
    });

    const corridors = CORRIDOR_PAIRS.map(([fromId, toId]) => {
      const a = projectedById[fromId];
      const b = projectedById[toId];
      if (!a || !b) return null;
      const fromSite = sites.find((s) => s.id === fromId);
      const toSite = sites.find((s) => s.id === toId);
      const isAlertCorridor =
        fromSite?.effectiveStatus === 'ACTION_REQUIRED' ||
        toSite?.effectiveStatus === 'ACTION_REQUIRED';
      const ctrlX = (a[0] + b[0]) / 2;
      const ctrlY = Math.min(a[1], b[1]) - 22;
      return {
        id: `${fromId}-${toId}`,
        d: `M ${a[0].toFixed(1)} ${a[1].toFixed(1)} Q ${ctrlX.toFixed(1)} ${ctrlY.toFixed(1)} ${b[0].toFixed(
          1
        )} ${b[1].toFixed(1)}`,
        isAlertCorridor,
      };
    }).filter((c): c is { id: string; d: string; isAlertCorridor: boolean } => c !== null);

    return { width, height, landPath, borderPath, projectedById, corridors };
  }, [sites]);

  const handleAcknowledgeSite = (id: string) => {
    setAcknowledgedIds((prev) => (prev.includes(id) ? prev : [...prev, id]));
  };

  const socMapSvgRef = useRef<SVGSVGElement | null>(null);

  const handleResetDemoAlerts = () => {
    setAcknowledgedIds([]);
  };

  return (
    <section
      aria-label="TOGAF 10 Enterprise Security Architecture and Low-Fatigue SOC Live Map"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400 tabular-nums">
            <span className="text-emerald-300 font-semibold">
              {fatigueStats.suppressionPct}% Alert Noise Suppressed
            </span>
            <span aria-hidden="true">·</span>
            <span className="text-slate-200">
              {fatigueStats.totalRaw.toLocaleString()} raw/min → {fatigueStats.totalActionable} actionable
            </span>
            <span aria-hidden="true">·</span>
            <span>TOGAF 10 ADM + SABSA Layered Assurance</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Layers className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>
              TOGAF 10 / SABSA Enterprise Security Architecture &amp; Calm SOC Live Map
            </span>
          </h2>
        </div>

        {/* Anti-Alert-Fatigue Display Mode Selector */}
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <div
            role="group"
            aria-label="SOC Map Alert Fatigue Suppression Mode"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800"
          >
            {(
              [
                { id: 'CALM_ACTIONABLE', label: 'Calm Focus (Actionable)' },
                { id: 'CORRELATED', label: 'Correlated Corridors' },
                { id: 'RAW_STREAM', label: 'All Telemetry' },
              ] as const
            ).map((mode) => (
              <button
                key={mode.id}
                type="button"
                onClick={() => setFatigueMode(mode.id)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  fatigueMode === mode.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {mode.label}
              </button>
            ))}
          </div>

          {acknowledgedIds.length > 0 && (
            <button
              type="button"
              onClick={handleResetDemoAlerts}
              className="px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
            >
              Restore Alerts
            </button>
          )}
        </div>
      </div>

      {/* Top Row: TOGAF Isometric Architectural Graphic (5 cols) + Interactive 4-Tier TOGAF/SABSA Stack (7 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div className="xl:col-span-5 relative rounded-xl overflow-hidden border border-slate-800 bg-slate-950 min-h-[240px] flex flex-col justify-end">
          <img
            src={togafArchGraphic}
            alt="Isometric four-tier TOGAF 10 enterprise security architecture showing governance, encrypted data vaults, Kubernetes compute clusters, and optical fiber backbone planes"
            referrerPolicy="no-referrer"
            className="absolute inset-0 w-full h-full object-cover object-center opacity-90"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-slate-950/95 via-slate-950/35 to-transparent pointer-events-none" />
          <div className="relative p-4 space-y-1">
            <div className="text-[11px] font-mono text-cyan-300 font-semibold">
              TOGAF 10 ADM · SABSA Defense-in-Depth Blueprint
            </div>
            <div className="text-sm font-bold text-slate-100">
              Four-Tier Sovereign Resilience Architecture
            </div>
            <p className="text-[11px] text-slate-300 leading-relaxed">
              Select any TOGAF architectural tier on the right to isolate its live datacenter sites
              and suppress unrelated telemetry on the SOC map below.
            </p>
          </div>
        </div>

        <div className="xl:col-span-7 flex flex-col justify-between gap-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
            <span>Click a TOGAF layer to cross-filter the Live SOC Map</span>
            <button
              type="button"
              onClick={() => setSelectedLayer('ALL')}
              className={`px-2 py-0.5 rounded border transition-colors cursor-pointer ${
                selectedLayer === 'ALL'
                  ? 'bg-slate-800 border-cyan-600/60 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Show All 4 Tiers
            </button>
          </div>

          <div className="grid grid-cols-1 gap-2">
            {TOGAF_LAYERS.map((layer) => {
              const isSelected = selectedLayer === layer.id;
              return (
                <button
                  key={layer.id}
                  type="button"
                  onClick={() => setSelectedLayer(isSelected ? 'ALL' : layer.id)}
                  className={`w-full text-left p-3 rounded-lg border transition-colors cursor-pointer ${
                    isSelected
                      ? 'bg-slate-800/80 border-cyan-500/70'
                      : 'bg-slate-950/70 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2 text-[10.5px] font-mono">
                      <span className="text-cyan-300 font-semibold">{layer.admPhase}</span>
                      <span aria-hidden="true" className="text-slate-600">
                        ·
                      </span>
                      <span className="text-slate-400">{layer.sabsaTier}</span>
                    </div>
                    <span className="text-xs font-mono font-bold text-emerald-300 tabular-nums">
                      {layer.healthPct}% Assured
                    </span>
                  </div>
                  <div className="text-xs font-bold text-slate-100 mt-0.5">{layer.title}</div>
                  <div className="text-[11px] font-mono text-slate-400 mt-0.5">{layer.controls}</div>
                  <div className="text-[11px] text-slate-300 mt-0.5">{layer.outcome}</div>
                </button>
              );
            })}
          </div>
        </div>
      </div>

      {/* Bottom Row: Calm Low-Fatigue Live SOC Global Map (8 cols) + Focused SOC Site Inspector (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-8 p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-2.5">
          <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
            <span className="text-slate-200 font-semibold flex items-center gap-1.5">
              <MapIcon className="w-3.5 h-3.5 text-emerald-400" />
              <span>
                Live Sovereign SOC Corridor Map ({selectedLayer === 'ALL' ? 'All TOGAF Tiers' : `${selectedLayer} Tier`})
              </span>
            </span>
            <div className="flex flex-wrap items-center gap-2.5">
              <span className="text-slate-400 tabular-nums">
                {fatigueMode === 'CALM_ACTIONABLE'
                  ? 'Quiet Mode: Non-actionable chatter visually muted'
                  : fatigueMode === 'CORRELATED'
                  ? 'Showing correlated backbone corridors'
                  : 'Displaying full raw sensor volume per site'}
              </span>
              <DiagramExportButtons
                svgRef={socMapSvgRef}
                filenameBase="aegiscore_togaf_sovereign_soc_corridor_map"
                svgBackground="#040b18"
                svgTitle="TOGAF 10 Sovereign SOC Global Corridor Map"
                compact
                testIdPrefix="togaf-soc-map-export"
                getArchimateModel={(): ArchimateModelSpec => ({
                  modelId: 'aegiscore-togaf-sabsa-soc-architecture',
                  modelName: 'AegisCore TOGAF 10 / SABSA Sovereign SOC Architecture',
                  documentation:
                    'Multi-layer TOGAF 10 and SABSA enterprise security architecture spanning European, Middle East, and Indian sovereign SOC datacenters.',
                  viewName: 'TOGAF 10 Tiers & Sovereign SOC Corridors',
                  nodes: [
                    ...TOGAF_LAYERS.map((layer, idx) => ({
                      id: `togaf-${layer.id.toLowerCase()}`,
                      name: `${layer.admPhase}: ${layer.title}`,
                      type:
                        layer.id === 'BUSINESS'
                          ? ('BusinessActor' as const)
                          : layer.id === 'DATA'
                            ? ('Artifact' as const)
                            : layer.id === 'APPLICATION'
                              ? ('ApplicationComponent' as const)
                              : ('Node' as const),
                      documentation: `${layer.sabsaTier} — Controls: ${layer.controls}. Outcome: ${layer.outcome}.`,
                      x: 40,
                      y: 40 + idx * 105,
                      w: 320,
                      h: 82,
                      fillRgb: [224, 242, 254] as [number, number, number],
                      lineRgb: [2, 132, 199] as [number, number, number],
                      properties: {
                        ADMPhase: layer.admPhase,
                        SABSATier: layer.sabsaTier,
                        HealthPct: `${layer.healthPct}%`,
                      },
                    })),
                    ...sites.map((site, idx) => ({
                      id: `soc-${site.id}`,
                      name: `${site.name} (${site.region})`,
                      type: 'Node' as const,
                      documentation: `TOGAF Layer: ${site.togafLayer}. Hardened ${site.hardenedPct}%. Finding: ${site.finding}`,
                      x: 450 + (idx % 2) * 260,
                      y: 40 + Math.floor(idx / 2) * 110,
                      w: 230,
                      h: 82,
                      fillRgb:
                        site.effectiveStatus === 'ACTION_REQUIRED'
                          ? ([254, 243, 199] as [number, number, number])
                          : ([209, 250, 229] as [number, number, number]),
                      lineRgb:
                        site.effectiveStatus === 'ACTION_REQUIRED'
                          ? ([217, 119, 6] as [number, number, number])
                          : ([16, 185, 129] as [number, number, number]),
                      properties: {
                        Region: site.region,
                        TogafLayer: site.togafLayer,
                        HardenedPct: `${site.hardenedPct}%`,
                        Status: site.effectiveStatus,
                      },
                    })),
                  ],
                  relationships: [
                    ...sites.map((site) => ({
                      id: `realize-${site.id}`,
                      type: 'Realization' as const,
                      sourceId: `soc-${site.id}`,
                      targetId: `togaf-${site.togafLayer.toLowerCase()}`,
                      name: `${site.hardenedPct}% assured`,
                    })),
                    ...CORRIDOR_PAIRS.map(([fromId, toId], idx) => ({
                      id: `corridor-${idx}-${fromId}-${toId}`,
                      type: 'Flow' as const,
                      sourceId: `soc-${fromId}`,
                      targetId: `soc-${toId}`,
                      name: 'PQC Sovereign Backbone',
                    })),
                  ],
                })}
              />
            </div>
          </div>

          <div className="rounded-lg overflow-hidden border border-slate-800/90 bg-[#040b18]">
            <svg
              ref={socMapSvgRef}
              viewBox={`0 0 ${mapGeometry.width} ${mapGeometry.height}`}
              className="w-full h-auto block"
              role="img"
              aria-label="Live low-fatigue SOC global corridor map showing European, Middle East, and Indian sovereign datacenters"
            >
              <rect x="0" y="0" width={mapGeometry.width} height={mapGeometry.height} fill="#040b18" />

              {/* Restrained landmass & borders (calm low-glare palette) */}
              <path d={mapGeometry.landPath} fill="#111c30" stroke="#1e293b" strokeWidth="0.7" />
              <path d={mapGeometry.borderPath} fill="none" stroke="#1e293b" strokeWidth="0.55" />

              {/* Sovereign backbone corridors */}
              {mapGeometry.corridors.map((arc) => {
                const muted = fatigueMode === 'CALM_ACTIONABLE' && !arc.isAlertCorridor;
                return (
                  <path
                    key={arc.id}
                    d={arc.d}
                    fill="none"
                    stroke={arc.isAlertCorridor ? '#f59e0b' : '#10b981'}
                    strokeWidth={arc.isAlertCorridor ? 2 : 1.2}
                    strokeOpacity={muted ? 0.25 : 0.78}
                    strokeDasharray={arc.isAlertCorridor ? '5 3' : undefined}
                  />
                );
              })}

              {/* Sovereign Datacenter Nodes */}
              {sites.map((site) => {
                const pt = mapGeometry.projectedById[site.id];
                if (!pt) return null;
                const layerMatch = selectedLayer === 'ALL' || site.togafLayer === selectedLayer;
                const isAction = site.effectiveStatus === 'ACTION_REQUIRED';
                const isSelected = selectedSite.id === site.id;
                const nodeOpacity = !layerMatch
                  ? 0.22
                  : fatigueMode === 'CALM_ACTIONABLE' && !isAction && !isSelected
                  ? 0.45
                  : 1;

                return (
                  <g
                    key={site.id}
                    transform={`translate(${pt[0].toFixed(1)}, ${pt[1].toFixed(1)})`}
                    opacity={nodeOpacity}
                    style={{ cursor: 'pointer' }}
                    onClick={() => setSelectedSiteId(site.id)}
                  >
                    {/* Crisp selection ring */}
                    {isSelected && (
                      <circle r="13" fill="none" stroke="#38bdf8" strokeWidth="1.4" strokeDasharray="3 2" />
                    )}

                    {/* Calm status halo only for genuine actionable alerts */}
                    {isAction && (
                      <circle r="9.5" fill="#f43f5e" fillOpacity="0.22" stroke="#fb7185" strokeWidth="1.2" />
                    )}

                    <circle
                      r={isAction ? 4.5 : 3.8}
                      fill={isAction ? '#f43f5e' : '#10b981'}
                      stroke="#020617"
                      strokeWidth="1.2"
                    />

                    {/* Clean single-line label */}
                    <text
                      y={site.id === 'zh4' ? 16 : -10}
                      textAnchor="middle"
                      fill={isAction ? '#fecdd3' : isSelected ? '#e0f2fe' : '#cbd5e1'}
                      fontSize="9.5"
                      fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
                      fontWeight={isAction || isSelected ? 700 : 500}
                    >
                      {site.id.toUpperCase()}
                      {fatigueMode === 'RAW_STREAM'
                        ? ` (${site.rawEventsPerMin}/m)`
                        : isAction
                        ? ` [${site.effectiveAlerts}]`
                        : ''}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>
        </div>

        {/* Focused Calm SOC Site Inspector (Anti-Fatigue Single-Site View) */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950 border border-slate-800 space-y-3.5">
          <div className="flex items-start justify-between gap-2 pb-2.5 border-b border-slate-800">
            <div>
              <div className="text-[10.5px] font-mono text-slate-400">
                {selectedSite.region} · {selectedSite.togafLayer} Tier
              </div>
              <div className="text-sm font-bold text-slate-100 mt-0.5">{selectedSite.name}</div>
            </div>
            <span
              className={`text-[11px] font-mono font-bold whitespace-nowrap ${
                selectedSite.effectiveStatus === 'ACTION_REQUIRED'
                  ? 'text-rose-300'
                  : 'text-emerald-300'
              }`}
            >
              {selectedSite.effectiveStatus === 'ACTION_REQUIRED' ? 'ACTION NEEDED' : 'CALM / NOMINAL'}
            </span>
          </div>

          <div className="grid grid-cols-2 gap-2.5 font-mono text-xs tabular-nums">
            <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800">
              <div className="text-[10px] text-slate-400">Hardening Posture</div>
              <div className="text-base font-bold text-emerald-300 mt-0.5">
                {selectedSite.hardenedPct}%
              </div>
            </div>
            <div className="p-2.5 rounded bg-slate-900/90 border border-slate-800">
              <div className="text-[10px] text-slate-400">Actionable Signals</div>
              <div
                className={`text-base font-bold mt-0.5 ${
                  selectedSite.effectiveAlerts > 0 ? 'text-rose-300' : 'text-emerald-300'
                }`}
              >
                {selectedSite.effectiveAlerts}
                <span className="text-[10px] text-slate-500 font-normal ml-1">
                  / {selectedSite.rawEventsPerMin} raw
                </span>
              </div>
            </div>
          </div>

          <div className="p-3 rounded bg-slate-900/70 border border-slate-800 space-y-1.5">
            <div className="text-[10.5px] font-mono text-cyan-300 flex items-center gap-1.5">
              <Eye className="w-3.5 h-3.5 shrink-0" />
              <span>Correlated SOC Triage Summary</span>
            </div>
            <p className="text-xs text-slate-300 leading-relaxed">{selectedSite.finding}</p>
          </div>

          {selectedSite.effectiveAlerts > 0 ? (
            <button
              type="button"
              onClick={() => handleAcknowledgeSite(selectedSite.id)}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-2 rounded-md bg-emerald-500 hover:bg-emerald-400 text-slate-950 font-bold text-xs font-mono transition-colors cursor-pointer"
            >
              <BellOff className="w-3.5 h-3.5" />
              <span>Acknowledge &amp; Quiet Site</span>
            </button>
          ) : (
            <div className="flex items-center gap-1.5 text-[11px] font-mono text-emerald-400 pt-1">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>Zero unacknowledged alerts — SOC noise floor optimal.</span>
            </div>
          )}

          {/* Compact site switcher for keyboard/quick triage */}
          <div className="pt-2 border-t border-slate-800 flex flex-wrap gap-1.5 font-mono text-[10px]">
            {sites.map((s) => (
              <button
                key={s.id}
                type="button"
                onClick={() => setSelectedSiteId(s.id)}
                className={`px-2 py-1 rounded border transition-colors cursor-pointer ${
                  selectedSite.id === s.id
                    ? 'bg-slate-800 border-cyan-500/70 text-cyan-200 font-semibold'
                    : s.effectiveAlerts > 0
                    ? 'bg-rose-950/30 border-rose-800/70 text-rose-200'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {s.id.toUpperCase()}
                {s.effectiveAlerts > 0 ? ' !' : ''}
              </button>
            ))}
          </div>
        </div>
      </div>

      {/* Zero-fatigue verification footer strip */}
      <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800 text-[11px] font-mono text-slate-400">
        <span className="inline-flex items-center gap-1.5 text-slate-300">
          <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
          <span>
            Calm-by-Design SOC Ergonomics: Low-glare slate surfaces, correlated incident suppression,
            and TOGAF tier isolation prevent operator alarm fatigue.
          </span>
        </span>
        <span className="tabular-nums text-cyan-300">6 Sovereign Sites Monitored</span>
      </div>
    </section>
  );
};
