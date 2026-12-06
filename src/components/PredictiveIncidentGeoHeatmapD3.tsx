import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  Clock,
  Crosshair,
  Eye,
  Globe,
  Radar,
  ShieldCheck,
  Zap,
} from 'lucide-react';
import { IncidentAnalysisResult, TelemetryEvent } from '../types/security';
import { factualCountries, factualCountryBorders } from '../utils/geoCartography';

export type ThreatIntelFeedSource = 'ALL' | 'CISA_KEV' | 'OPENCTI_STIX' | 'MISP_ISAC' | 'DARKNET_LEAK';
export type ForecastHorizon = '1H' | '6H' | '24H';

interface ProjectedAttackCluster {
  id: string;
  region: string;
  city: string;
  coords: [number, number]; // [lon, lat]
  targetHub: string;
  targetCoords: [number, number];
  vectorName: string;
  mitreId: string;
  feedSource: Exclude<ThreatIntelFeedSource, 'ALL'>;
  feedLabel: string;
  baseProbabilityPct: number;
  projectedEvents: number;
  cveOrIndicator: string;
  recommendedControl: string;
}

const BASE_CLUSTERS: ProjectedAttackCluster[] = [
  {
    id: 'clu-de-cix',
    region: 'Central Europe',
    city: 'Frankfurt · DE-CIX',
    coords: [8.68, 50.11],
    targetHub: 'Paris PA4 Core',
    targetCoords: [2.35, 48.85],
    vectorName: 'RPKI /24 BGP Sub-Prefix Hijack & ECMP Skew',
    mitreId: 'T1584.008',
    feedSource: 'OPENCTI_STIX',
    feedLabel: 'OpenCTI STIX 2.1',
    baseProbabilityPct: 86,
    projectedEvents: 412,
    cveOrIndicator: 'AS199883 · MaxLength Anomaly',
    recommendedControl: 'Enforce strict RPKI ROA drop filter & route dampening on FR5 edge',
  },
  {
    id: 'clu-east-eu',
    region: 'Eastern Europe',
    city: 'Moscow · External Transit',
    coords: [37.62, 55.75],
    targetHub: 'Frankfurt FR5 Edge',
    targetCoords: [8.68, 50.11],
    vectorName: 'Fileless memfd_create C2 Beacon & SSH Spray',
    mitreId: 'T1071.001 / T1620',
    feedSource: 'CISA_KEV',
    feedLabel: 'CISA KEV Live',
    baseProbabilityPct: 92,
    projectedEvents: 684,
    cveOrIndicator: 'CVE-2025-24813 · Active Exploitation',
    recommendedControl: 'Arm eBPF XDP NIC-ring drop + Falco/Tetragon syscall kill rule',
  },
  {
    id: 'clu-ashburn',
    region: 'North America East',
    city: 'Ashburn · US-East IXP',
    coords: [-77.49, 39.04],
    targetHub: 'Paris PA4 Core',
    targetCoords: [2.35, 48.85],
    vectorName: 'Distributed TLS 1.3 Credential Stuffing Wave',
    mitreId: 'T1110.004',
    feedSource: 'DARKNET_LEAK',
    feedLabel: 'Darknet Leak Intel',
    baseProbabilityPct: 79,
    projectedEvents: 520,
    cveOrIndicator: 'BreachForums · OAuth Token Dump',
    recommendedControl: 'Trigger ZTNA FIDO2 Step-Up MFA & revoke stale refresh tokens',
  },
  {
    id: 'clu-singapore',
    region: 'APAC Maritime Hub',
    city: 'Singapore · Jurong Subsea',
    coords: [103.82, 1.35],
    targetHub: 'Fujairah Landing',
    targetCoords: [56.33, 25.12],
    vectorName: 'Third-Party SCADA Jumpbox Lateral Probe',
    mitreId: 'T0855 / T0846',
    feedSource: 'MISP_ISAC',
    feedLabel: 'MISP OT-ISAC',
    baseProbabilityPct: 83,
    projectedEvents: 295,
    cveOrIndicator: 'Modbus FC05 Coil Enumeration',
    recommendedControl: 'Lock Level 3.5 Hardware Optical Diode & enforce Tofino FC03 allowlist',
  },
  {
    id: 'clu-east-asia',
    region: 'East Asia',
    city: 'Beijing · State APT Relay',
    coords: [116.4, 39.9],
    targetHub: 'Amsterdam AMS-IX',
    targetCoords: [4.9, 52.37],
    vectorName: 'Edge SSL-VPN Zero-Day & Firmware Persistence',
    mitreId: 'T1190 / T1542',
    feedSource: 'CISA_KEV',
    feedLabel: 'CISA KEV Live',
    baseProbabilityPct: 89,
    projectedEvents: 590,
    cveOrIndicator: 'CVE-2025-0282 · Edge Gateway KEV',
    recommendedControl: 'Run Bulk OOB Firmware Attestation & quarantine unpatched SSL-VPN nodes',
  },
  {
    id: 'clu-gulf',
    region: 'Middle East Corridor',
    city: 'Fujairah · Arabian Sea Cable',
    coords: [56.33, 25.12],
    targetHub: 'Frankfurt FR5 Edge',
    targetCoords: [8.68, 50.11],
    vectorName: 'Subsea Transit Classical Downgrade Attempt',
    mitreId: 'T1557.002',
    feedSource: 'OPENCTI_STIX',
    feedLabel: 'OpenCTI STIX 2.1',
    baseProbabilityPct: 74,
    projectedEvents: 218,
    cveOrIndicator: 'TLS Handshake ML-KEM Strip Probe',
    recommendedControl: 'Enforce strict ML-KEM-768 PQC Fallback Guard with zero RSA fallback',
  },
  {
    id: 'clu-latam',
    region: 'South America',
    city: 'São Paulo · EllaLink Terminus',
    coords: [-46.63, -23.55],
    targetHub: 'Paris PA4 Core',
    targetCoords: [2.35, 48.85],
    vectorName: 'DNS Tunneling Slow-Drip Exfiltration Staging',
    mitreId: 'T1048.003',
    feedSource: 'MISP_ISAC',
    feedLabel: 'MISP Financial-ISAC',
    baseProbabilityPct: 68,
    projectedEvents: 184,
    cveOrIndicator: 'High-Entropy TXT Query Burst',
    recommendedControl: 'Apply Zeek DNS entropy sinkhole & egress bandwidth ceiling',
  },
  {
    id: 'clu-nl-ams',
    region: 'Western Europe',
    city: 'Amsterdam · AMS-IX',
    coords: [4.9, 52.37],
    targetHub: 'Paris PA4 Core',
    targetCoords: [2.35, 48.85],
    vectorName: 'Kubernetes API RBAC Escalation & Supply-Chain Pull',
    mitreId: 'T1610 / T1078',
    feedSource: 'DARKNET_LEAK',
    feedLabel: 'Darknet Leak Intel',
    baseProbabilityPct: 76,
    projectedEvents: 310,
    cveOrIndicator: 'Exposed Kubeconfig / ServiceAccount',
    recommendedControl: 'Rotate K8s short-lived OIDC certs & enforce Cilium L7 NetworkPolicy',
  },
];

interface PredictiveIncidentGeoHeatmapD3Props {
  latestAnalysis: IncidentAnalysisResult | null;
  telemetryEvents: TelemetryEvent[];
  onNavigateTab?: (tab: string) => void;
}

export const PredictiveIncidentGeoHeatmapD3: React.FC<PredictiveIncidentGeoHeatmapD3Props> = ({
  latestAnalysis,
  telemetryEvents,
  onNavigateTab,
}) => {
  const [feedFilter, setFeedFilter] = useState<ThreatIntelFeedSource>('ALL');
  const [horizon, setHorizon] = useState<ForecastHorizon>('6H');
  const [selectedClusterId, setSelectedClusterId] = useState<string>('clu-east-eu');
  const [showArcs, setShowArcs] = useState<boolean>(true);
  const [highContrast, setHighContrast] = useState<boolean>(false);

  const mapWrapRef = useRef<HTMLDivElement>(null);
  const svgRef = useRef<SVGSVGElement>(null);
  const [mapWidth, setMapWidth] = useState<number>(760);

  // Responsive ResizeObserver
  useEffect(() => {
    const el = mapWrapRef.current;
    if (!el) return;
    const obs = new ResizeObserver((entries) => {
      for (const entry of entries) {
        if (entry.contentRect.width > 220) {
          setMapWidth(Math.floor(entry.contentRect.width));
        }
      }
    });
    obs.observe(el);
    setMapWidth(Math.max(320, Math.floor(el.getBoundingClientRect().width)));
    return () => obs.disconnect();
  }, []);

  // Compute live-weighted projected clusters using telemetryEvents + latestAnalysis + forecast horizon
  const projectedClusters = useMemo(() => {
    const critBoost = Math.min(8, telemetryEvents.filter((e) => e.severity === 'critical').length);
    const analysisBoost =
      latestAnalysis && latestAnalysis.severity === 'CRITICAL' ? 4 : 0;
    const horizonMult = horizon === '1H' ? 0.92 : horizon === '6H' ? 1.0 : 1.07;

    return BASE_CLUSTERS.map((clu) => {
      const probability = Math.min(
        99,
        Math.max(28, Math.round((clu.baseProbabilityPct + critBoost * 0.4 + analysisBoost * 0.5) * horizonMult))
      );
      const events = Math.round(clu.projectedEvents * (horizon === '1H' ? 0.25 : horizon === '6H' ? 1 : 2.9));
      const severity: 'CRITICAL' | 'HIGH' | 'ELEVATED' =
        probability >= 85 ? 'CRITICAL' : probability >= 74 ? 'HIGH' : 'ELEVATED';
      return {
        ...clu,
        probability,
        events,
        severity,
      };
    });
  }, [telemetryEvents, latestAnalysis, horizon]);

  const filteredClusters = useMemo(() => {
    if (feedFilter === 'ALL') return projectedClusters;
    return projectedClusters.filter((c) => c.feedSource === feedFilter);
  }, [projectedClusters, feedFilter]);

  const activeCluster = useMemo(() => {
    const match = filteredClusters.find((c) => c.id === selectedClusterId);
    return match ?? filteredClusters[0] ?? projectedClusters[0];
  }, [filteredClusters, projectedClusters, selectedClusterId]);

  // Render D3 Geographic Predictive Incident Heatmap
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl || mapWidth < 260) return;

    const prefersReducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia &&
      window.matchMedia('(prefers-reduced-motion: reduce)').matches;
    const duration = prefersReducedMotion ? 0 : 420;

    const height = Math.max(300, Math.min(410, Math.round(mapWidth * 0.48)));
    const svg = d3.select(svgEl);
    svg.selectAll('*').remove();
    svg.attr('viewBox', `0 0 ${mapWidth} ${height}`);

    const projection = d3
      .geoNaturalEarth1()
      .fitExtent(
        [
          [12, 12],
          [mapWidth - 12, height - 14],
        ],
        factualCountries
      );

    const pathGen = d3.geoPath().projection(projection);

    const defs = svg.append('defs');

    // Radial heat gradients for geographic clustering plumes
    const heatTiers = [
      { id: 'heat-crit', color: highContrast ? '#ff3b5c' : '#ef4444' },
      { id: 'heat-high', color: highContrast ? '#fb923c' : '#f97316' },
      { id: 'heat-elev', color: highContrast ? '#facc15' : '#eab308' },
    ];
    heatTiers.forEach((tier) => {
      const grad = defs.append('radialGradient').attr('id', tier.id);
      grad.append('stop').attr('offset', '0%').attr('stop-color', tier.color).attr('stop-opacity', 0.62);
      grad.append('stop').attr('offset', '45%').attr('stop-color', tier.color).attr('stop-opacity', 0.24);
      grad.append('stop').attr('offset', '100%').attr('stop-color', tier.color).attr('stop-opacity', 0);
    });

    // Subtle ocean & graticule
    svg.append('rect').attr('width', mapWidth).attr('height', height).attr('rx', 10).attr('fill', '#040b16');

    const graticule = d3.geoGraticule10();
    svg
      .append('path')
      .datum(graticule)
      .attr('d', pathGen)
      .attr('fill', 'none')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 0.55)
      .attr('stroke-opacity', 0.55);

    // Countries landmass
    svg
      .append('g')
      .selectAll('path')
      .data((factualCountries as { features: unknown[] }).features)
      .enter()
      .append('path')
      .attr('d', (d) => pathGen(d as d3.GeoPermissibleObjects) ?? '')
      .attr('fill', highContrast ? '#111c2e' : '#0f172a')
      .attr('stroke', '#1e293b')
      .attr('stroke-width', 0.6);

    // Country borders
    svg
      .append('path')
      .datum(factualCountryBorders)
      .attr('d', pathGen)
      .attr('fill', 'none')
      .attr('stroke', '#334155')
      .attr('stroke-width', 0.45)
      .attr('stroke-opacity', 0.6);

    const radiusScale = d3.scaleSqrt().domain([25, 100]).range([18, 56]);

    // 1. Geographic Heat Plumes Layer
    const heatLayer = svg.append('g').attr('class', 'heat-plumes');
    filteredClusters.forEach((clu) => {
      const pt = projection(clu.coords);
      if (!pt) return;
      const gradId =
        clu.severity === 'CRITICAL'
          ? 'url(#heat-crit)'
          : clu.severity === 'HIGH'
          ? 'url(#heat-high)'
          : 'url(#heat-elev)';

      heatLayer
        .append('circle')
        .attr('cx', pt[0])
        .attr('cy', pt[1])
        .attr('r', 0)
        .attr('fill', gradId)
        .transition()
        .duration(duration)
        .ease(d3.easeCubicOut)
        .attr('r', radiusScale(clu.probability));
    });

    // 2. Projected Attack Vector Geodesic Arcs Layer
    if (showArcs) {
      const arcLayer = svg.append('g').attr('class', 'projected-arcs');
      filteredClusters.forEach((clu) => {
        const isSelected = activeCluster?.id === clu.id;
        const color =
          clu.severity === 'CRITICAL'
            ? highContrast
              ? '#ff3b5c'
              : '#f87171'
            : clu.severity === 'HIGH'
            ? '#fb923c'
            : '#facc15';

        const geoLine: GeoJSON.LineString = {
          type: 'LineString',
          coordinates: [clu.coords, clu.targetCoords],
        };

        arcLayer
          .append('path')
          .datum(geoLine)
          .attr('d', pathGen)
          .attr('fill', 'none')
          .attr('stroke', color)
          .attr('stroke-width', isSelected ? 2.2 : 1.2)
          .attr('stroke-dasharray', isSelected ? '5,3' : '3,3')
          .attr('stroke-opacity', isSelected ? 0.95 : 0.45);
      });
    }

    // 3. Defended Hub Anchor Markers (Paris PA4, Frankfurt FR5)
    const hubs: { name: string; coords: [number, number] }[] = [
      { name: 'PA4', coords: [2.35, 48.85] },
      { name: 'FR5', coords: [8.68, 50.11] },
    ];
    const hubLayer = svg.append('g');
    hubs.forEach((hub) => {
      const pt = projection(hub.coords);
      if (!pt) return;
      hubLayer
        .append('rect')
        .attr('x', pt[0] - 4)
        .attr('y', pt[1] - 4)
        .attr('width', 8)
        .attr('height', 8)
        .attr('rx', 2)
        .attr('fill', '#020617')
        .attr('stroke', '#22d3ee')
        .attr('stroke-width', 1.5);
    });

    // 4. Interactive Cluster Core Markers
    const markerLayer = svg.append('g').attr('class', 'cluster-markers');
    filteredClusters.forEach((clu) => {
      const pt = projection(clu.coords);
      if (!pt) return;
      const isSelected = activeCluster?.id === clu.id;
      const color =
        clu.severity === 'CRITICAL'
          ? highContrast
            ? '#ff3b5c'
            : '#ef4444'
          : clu.severity === 'HIGH'
          ? '#f97316'
          : '#facc15';

      const g = markerLayer
        .append('g')
        .attr('transform', `translate(${pt[0]},${pt[1]})`)
        .style('cursor', 'pointer')
        .on('click', () => setSelectedClusterId(clu.id));

      if (isSelected) {
        g.append('circle')
          .attr('r', 13)
          .attr('fill', 'none')
          .attr('stroke', '#f8fafc')
          .attr('stroke-width', 1.4)
          .attr('stroke-dasharray', '3,2');
      }

      g.append('circle')
        .attr('r', isSelected ? 6.5 : 5)
        .attr('fill', color)
        .attr('stroke', '#020617')
        .attr('stroke-width', 1.6);

      g.append('text')
        .attr('x', 9)
        .attr('y', 3)
        .attr('font-size', isSelected ? 10 : 8.8)
        .attr('font-weight', isSelected ? 700 : 600)
        .attr('font-family', 'ui-monospace, SFMono-Regular, Menlo, monospace')
        .attr('fill', isSelected ? '#f8fafc' : '#cbd5e1')
        .text(`${clu.probability}%`);
    });
  }, [filteredClusters, activeCluster, mapWidth, showArcs, highContrast]);

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-5">
      {/* Header Row */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-amber-400 font-semibold">
            <Globe className="w-4 h-4 shrink-0" />
            <span>Predictive Incident Heatmap</span>
            <span aria-hidden="true" className="text-slate-600">·</span>
            <span className="text-slate-400">D3.js Geographic Attack-Vector Clustering</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Projected Geographic Attack Vector Density from Live Threat Intelligence Feeds
          </h2>
          <p className="text-xs text-slate-400">
            Clusters forward attack probabilities across global transit origins by fusing CISA KEV, OpenCTI STIX 2.1, MISP ISAC, and darknet credential leak streams.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
          {/* Forecast Horizon Selector */}
          <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 p-1 rounded-lg">
            <Clock className="w-3.5 h-3.5 text-slate-400 ml-1.5 mr-0.5" />
            {(['1H', '6H', '24H'] as const).map((h) => (
              <button
                key={h}
                type="button"
                onClick={() => setHorizon(h)}
                className={`px-2 py-1 rounded transition-colors cursor-pointer ${
                  horizon === h
                    ? 'bg-cyan-950 text-cyan-200 font-bold border border-cyan-700'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                +{h}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={() => setShowArcs((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg border transition-colors cursor-pointer ${
              showArcs
                ? 'bg-slate-950 border-cyan-700/80 text-cyan-300 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400'
            }`}
          >
            {showArcs ? 'Vector Arcs: ON' : 'Vector Arcs: OFF'}
          </button>

          <button
            type="button"
            onClick={() => setHighContrast((prev) => !prev)}
            className={`px-3 py-1.5 rounded-lg border transition-colors inline-flex items-center gap-1.5 cursor-pointer ${
              highContrast
                ? 'bg-amber-950/60 border-amber-500 text-amber-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
          >
            <Eye className="w-3.5 h-3.5" />
            <span>High-Contrast</span>
          </button>
        </div>
      </div>

      {/* Threat Intelligence Feed Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-1.5 bg-slate-950 border border-slate-800 p-1 rounded-lg text-xs font-mono">
          {(
            [
              { id: 'ALL', label: `All Intel Feeds (${projectedClusters.length})` },
              { id: 'CISA_KEV', label: 'CISA KEV' },
              { id: 'OPENCTI_STIX', label: 'OpenCTI STIX 2.1' },
              { id: 'MISP_ISAC', label: 'MISP ISAC' },
              { id: 'DARKNET_LEAK', label: 'Darknet Leaks' },
            ] as const
          ).map((f) => (
            <button
              key={f.id}
              type="button"
              onClick={() => setFeedFilter(f.id)}
              className={`px-2.5 py-1.5 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                feedFilter === f.id
                  ? 'bg-slate-800 text-slate-100 font-semibold border border-slate-700'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {f.label}
            </button>
          ))}
        </div>

        <div className="flex flex-wrap items-center gap-3 text-[11px] font-mono text-slate-400">
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-red-500 inline-block" />
            <span>Critical (&ge;85%)</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-orange-500 inline-block" />
            <span>High (74–84%)</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className="w-2.5 h-2.5 rounded-full bg-yellow-400 inline-block" />
            <span>Elevated (&lt;74%)</span>
          </span>
        </div>
      </div>

      {/* Main Split: D3 World Geo Heatmap (8 cols) + Selected Cluster Forecast Dossier (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
        <div ref={mapWrapRef} className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-xl p-2 overflow-hidden">
          <svg
            ref={svgRef}
            className="w-full select-none overflow-visible"
            role="img"
            aria-label="D3 Geographic Predictive Incident Heatmap clustering projected attack vectors worldwide from threat intelligence feeds"
          />
        </div>

        {/* Right: Active Projected Cluster Intelligence Card */}
        {activeCluster && (
          <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
            <div className="space-y-3">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-cyan-400 font-semibold flex items-center gap-1.5">
                  <Crosshair className="w-3.5 h-3.5" />
                  <span>{activeCluster.feedLabel}</span>
                </span>
                <span
                  className={`font-bold ${
                    activeCluster.severity === 'CRITICAL'
                      ? 'text-red-400'
                      : activeCluster.severity === 'HIGH'
                      ? 'text-orange-400'
                      : 'text-amber-300'
                  }`}
                >
                  {activeCluster.severity} · +{horizon}
                </span>
              </div>

              <div>
                <div className="text-sm font-bold text-slate-100">{activeCluster.city}</div>
                <div className="text-xs font-mono text-slate-400 mt-0.5">
                  {activeCluster.region} → Target: <span className="text-cyan-300">{activeCluster.targetHub}</span>
                </div>
              </div>

              <div className="grid grid-cols-2 gap-2.5 font-mono">
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Projected Likelihood</div>
                  <div className="text-2xl font-bold tabular-nums text-red-400 mt-0.5">
                    {activeCluster.probability}%
                  </div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-[10px] text-slate-400 uppercase">Forecast Events</div>
                  <div className="text-2xl font-bold tabular-nums text-slate-100 mt-0.5">
                    {activeCluster.events.toLocaleString()}
                  </div>
                </div>
              </div>

              <div className="p-3 rounded-lg bg-slate-900 border border-slate-800 space-y-1.5 text-xs">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-amber-300 font-semibold flex items-center gap-1">
                    <Radar className="w-3.5 h-3.5" />
                    <span>Projected Attack Vector</span>
                  </span>
                  <span className="text-slate-400">{activeCluster.mitreId}</span>
                </div>
                <div className="font-semibold text-slate-100">{activeCluster.vectorName}</div>
                <div className="text-[11px] font-mono text-cyan-300">{activeCluster.cveOrIndicator}</div>
              </div>

              <div className="p-3 rounded-lg bg-slate-900 border border-emerald-900/60 space-y-1 text-xs">
                <div className="font-mono text-[10px] text-emerald-400 uppercase flex items-center gap-1">
                  <ShieldCheck className="w-3.5 h-3.5" />
                  <span>Pre-Emptive Mitigation</span>
                </div>
                <div className="text-slate-200 leading-relaxed">{activeCluster.recommendedControl}</div>
              </div>
            </div>

            {/* Quick Cluster Jump List + SOAR Action */}
            <div className="space-y-2.5 pt-2 border-t border-slate-800">
              <div className="flex flex-wrap gap-1.5">
                {filteredClusters.slice(0, 6).map((c) => (
                  <button
                    key={c.id}
                    type="button"
                    onClick={() => setSelectedClusterId(c.id)}
                    className={`px-2 py-1 rounded text-[10px] font-mono border transition-colors cursor-pointer ${
                      c.id === activeCluster.id
                        ? 'bg-cyan-950 border-cyan-600 text-cyan-200 font-bold'
                        : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {c.city.split('·')[0].trim()} ({c.probability}%)
                  </button>
                ))}
              </div>

              {onNavigateTab && (
                <button
                  type="button"
                  onClick={() => onNavigateTab('soar')}
                  className="w-full py-2 px-3 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-mono font-semibold text-xs inline-flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                >
                  <Zap className="w-3.5 h-3.5" />
                  <span>Pre-Stage Containment Playbook in SOAR</span>
                </button>
              )}
            </div>
          </div>
        )}
      </div>
    </section>
  );
};
