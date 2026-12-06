import React, { useState, useMemo } from 'react';
import { 
  Satellite, 
  Anchor, 
  Activity, 
  Radio, 
  AlertTriangle, 
  CheckCircle2, 
  Zap, 
  Wifi, 
  RefreshCw, 
  ShieldAlert, 
  TrendingUp, 
  Globe, 
  ArrowUpRight, 
  ExternalLink, 
  SlidersHorizontal, 
  Clock, 
  Layers,
  ArrowRight,
  Server,
  Crosshair,
  Compass,
  Search,
  ShieldCheck,
  Cpu,
  Flame,
  Waves,
  Download,
  FileText,
  Check
} from 'lucide-react';
import * as d3 from 'd3';
import { AeroMaritimeSecurityOverlay } from './AeroMaritimeSecurityOverlay';
import { GlobalFiberSubseaPartnersDirectory } from './GlobalFiberSubseaPartnersDirectory';
import { OpenStackControllerHealthMonitor } from './OpenStackControllerHealthMonitor';
import { SovereignEdgeGatewayNode } from './SovereignEdgeGatewayNode';
import { factualWorldLand, factualCountryBorders } from '../utils/geoCartography';
import { 
  GLOBAL_SUBSEA_CABLES, 
  GLOBAL_SATELLITE_FLEET, 
  GLOBAL_SATELLITE_JAMMING_ZONES,
  GLOBAL_SEISMIC_FAULT_ZONES,
  SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC,
  SIMULATED_INTER_SATELLITE_LINKS,
  MAJOR_INFRASTRUCTURE_STATIONS,
  SubmarineCable,
  SatelliteAsset,
  SatelliteVulnerabilityZone,
  SeismicFaultZone,
  SubseaCableSegment,
  InterSatelliteLinkTelemetry,
  MajorInfrastructureStation
} from '../utils/satelliteSubseaInfrastructure';

export interface InfrastructureHealthRecord {
  id: string;
  name: string;
  medium: 'LEO_SATELLITE' | 'MEO_GEO_SATELLITE' | 'SUBSEA_FIBER';
  category: string;
  rttLatencyMs: number;
  nominalLatencyMs: number;
  jitterMs: number;
  packetLossPercent: number;
  litCapacityTbps: number;
  designCapacityTbps: number;
  healthStatus: 'NOMINAL' | 'DEGRADED' | 'CRITICAL_FAULT';
  primaryChokepointOrTeleport: string;
  correlatedXdrImpact: string;
  affectedRegionalGateways: string[];
  activeJammingZoneId?: string;
}

export interface LeoConstellationNode {
  id: string;
  name: string;
  constellation: 'Starlink V2' | 'Iridium NEXT' | 'Starlink Polar' | 'OneWeb' | 'Telesat Lightspeed';
  altitudeKm: number;
  inclinationDeg: number;
  currentLat: number;
  currentLng: number;
  downlinkTarget: { name: string; city: string; lat: number; lng: number };
  snrDb: number;
  nominalSnrDb: number;
  rttLatencyMs: number;
  nominalLatencyMs: number;
  jitterMs: number;
  packetLossPercent: number;
  stabilityScorePct: number; // 0-100%
  stabilityStatus: 'STABLE' | 'FLUCTUATING' | 'DEGRADED';
  pulsePeriodSec: number;
  opticalCrosslinksActive: number;
  frequencyBand: string;
  transponderStatus: string;
}

interface GlobalInfrastructureStatusProps {
  onNavigateToMap?: () => void;
  onSelectZoneOnMap?: (zoneId: string) => void;
}

export const GlobalInfrastructureStatus: React.FC<GlobalInfrastructureStatusProps> = ({
  onNavigateToMap,
  onSelectZoneOnMap
}) => {
  const [overlayMode, setOverlayMode] = useState<'fleet' | 'openstack_controllers' | 'aero_maritime'>('fleet');
  const [simulatedCuts, setSimulatedCuts] = useState<Record<string, boolean>>({});
  const [simulatedJammings, setSimulatedJammings] = useState<Record<string, boolean>>({});
  const [simulatedSolarStorm, setSimulatedSolarStorm] = useState<boolean>(false);
  const [filterMedium, setFilterMedium] = useState<'ALL' | 'LEO' | 'MEO_GEO' | 'SUBSEA'>('ALL');
  const [filterStatus, setFilterStatus] = useState<'ALL' | 'ISSUES_ONLY' | 'NOMINAL'>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedItem, setSelectedItem] = useState<InfrastructureHealthRecord | null>(null);

  // Station Directory States
  const [activeStationTab, setActiveStationTab] = useState<'ALL' | 'CABLE_LANDING' | 'SATELLITE_TELEPORT' | 'ALERT_ONLY'>('ALL');
  const [stationSearchQuery, setStationSearchQuery] = useState<string>('');
  const [selectedStation, setSelectedStation] = useState<MajorInfrastructureStation | null>(MAJOR_INFRASTRUCTURE_STATIONS[0]);
  const [selectedIslLink, setSelectedIslLink] = useState<InterSatelliteLinkTelemetry | null>(SIMULATED_INTER_SATELLITE_LINKS[0]);
  const [selectedFaultZone, setSelectedFaultZone] = useState<SeismicFaultZone | null>(GLOBAL_SEISMIC_FAULT_ZONES[0]);
  const [selectedLeoNode, setSelectedLeoNode] = useState<LeoConstellationNode | null>(null);
  const [downloadToast, setDownloadToast] = useState<{ show: boolean; filename: string }>({ show: false, filename: '' });
  const [pulseFilter, setPulseFilter] = useState<'ALL' | 'STABLE' | 'DEGRADED'>('ALL');

  // Coherent Natural Earth 1 2D Cartographic Engine for the Active LEO Constellation Map
  const leoMapGeo = useMemo(() => {
    const projection = d3
      .geoNaturalEarth1()
      .fitExtent(
        [
          [18, 18],
          [982, 482],
        ],
        { type: 'Sphere' }
      );
    const pathGen = d3.geoPath(projection);

    const buildParallel = (lat: number): string =>
      pathGen({
        type: 'LineString',
        coordinates: Array.from({ length: 73 }, (_, i) => [-180 + i * 5, lat]),
      }) || '';

    const buildSinusoidOrbit = (inclinationDeg: number, phaseDeg: number): string =>
      pathGen({
        type: 'LineString',
        coordinates: Array.from({ length: 73 }, (_, i) => {
          const lng = -180 + i * 5;
          const lat = inclinationDeg * Math.sin(((lng + phaseDeg) * Math.PI) / 180);
          return [lng, lat];
        }),
      }) || '';

    const buildPolarOrbit = (lngDeg: number): string =>
      pathGen({
        type: 'LineString',
        coordinates: Array.from({ length: 35 }, (_, i) => [lngDeg, -85 + i * 5]),
      }) || '';

    const projectPoint = (lng: number, lat: number): [number, number] => {
      const clampedLat = Math.max(-85, Math.min(85, lat));
      const pt = projection([lng, clampedLat]);
      return pt ? [pt[0], pt[1]] : [500, 250];
    };

    const projectCablePath = (coords: [number, number][]): string =>
      pathGen({ type: 'LineString', coordinates: coords }) || '';

    return {
      spherePath: pathGen({ type: 'Sphere' }) || '',
      graticulePath: pathGen(d3.geoGraticule10()) || '',
      landPath: pathGen(factualWorldLand) || '',
      bordersPath: pathGen(factualCountryBorders) || '',
      equatorPath: buildParallel(0),
      arcticPath: buildParallel(66.5),
      antarcticPath: buildParallel(-66.5),
      primeMeridianPath: buildPolarOrbit(0),
      orbit53Primary: buildSinusoidOrbit(53, 18),
      orbit53Secondary: buildSinusoidOrbit(53, 198),
      orbitPolarEu: buildPolarOrbit(18),
      orbitPolarPacific: buildPolarOrbit(148),
      equatorLabelPt: projectPoint(-170, 0),
      arcticLabelPt: projectPoint(-145, 66.5),
      antarcticLabelPt: projectPoint(-145, -66.5),
      primeMeridianLabelPt: projectPoint(0, -82),
      projectPoint,
      projectCablePath,
    };
  }, []);

  // Dynamic ISL Telemetry with Solar Storm degradation
  const islTelemetry = useMemo(() => {
    return SIMULATED_INTER_SATELLITE_LINKS.map(link => {
      if (!simulatedSolarStorm) return link;
      const degradedSnr = Math.max(8.0, link.snrDb - 11.5);
      const elevatedJitter = Number((link.laserPointingJitterUrad * 2.8).toFixed(2));
      const elevatedLatency = Number((link.islLatencyMs * 1.6).toFixed(1));
      const state: 'OPTIMAL' | 'JITTER_FLUX' | 'DEGRADED' = 
        degradedSnr < 15 ? 'DEGRADED' : degradedSnr < 22 ? 'JITTER_FLUX' : 'OPTIMAL';
      return {
        ...link,
        snrDb: Number(degradedSnr.toFixed(1)),
        laserPointingJitterUrad: elevatedJitter,
        islLatencyMs: elevatedLatency,
        linkState: state
      };
    });
  }, [simulatedSolarStorm]);

  // Filtered Infrastructure Stations
  const filteredStations = useMemo(() => {
    return MAJOR_INFRASTRUCTURE_STATIONS.filter(st => {
      if (activeStationTab === 'CABLE_LANDING' && st.type !== 'SUBSEA_LANDING_STATION') return false;
      if (activeStationTab === 'SATELLITE_TELEPORT' && st.type !== 'LEO_MEO_GROUND_TELEPORT') return false;
      if (activeStationTab === 'ALERT_ONLY' && st.connectionStatus === 'ONLINE_REDUNDANT') return false;
      if (stationSearchQuery.trim()) {
        const q = stationSearchQuery.toLowerCase();
        return st.name.toLowerCase().includes(q) ||
          st.city.toLowerCase().includes(q) ||
          st.country.toLowerCase().includes(q) ||
          st.facilityName.toLowerCase().includes(q) ||
          st.operator.toLowerCase().includes(q);
      }
      return true;
    });
  }, [activeStationTab, stationSearchQuery]);

  // Compute live health records combining satellite and subsea cable telemetry
  const healthRecords = useMemo<InfrastructureHealthRecord[]>(() => {
    const list: InfrastructureHealthRecord[] = [];

    // 1. Satellite Constellations
    GLOBAL_SATELLITE_FLEET.forEach(sat => {
      const isSimulatedJammed = simulatedJammings[sat.id];
      const hasRealVulnerability = sat.threatLevel === 'CRITICAL';
      const isDegraded = isSimulatedJammed || hasRealVulnerability || sat.threatLevel === 'HIGH';
      
      const nominalLat = sat.orbitType === 'LEO' ? 24 : sat.orbitType === 'MEO' ? 120 : 560;
      const rttLatencyMs = isSimulatedJammed 
        ? nominalLat + 185 
        : isDegraded 
        ? nominalLat + 35 
        : nominalLat;
      const jitterMs = isSimulatedJammed ? 28.4 : isDegraded ? 8.2 : 1.4;
      const packetLossPercent = isSimulatedJammed ? 16.8 : isDegraded ? 4.2 : 0.02;

      list.push({
        id: sat.id,
        name: sat.name,
        medium: sat.orbitType === 'LEO' ? 'LEO_SATELLITE' : 'MEO_GEO_SATELLITE',
        category: `${sat.constellation} (${sat.orbitType} ${sat.altitudeKm}km)`,
        rttLatencyMs,
        nominalLatencyMs: nominalLat,
        jitterMs,
        packetLossPercent,
        litCapacityTbps: sat.orbitType === 'LEO' ? 8.5 : 2.4,
        designCapacityTbps: sat.orbitType === 'LEO' ? 10.0 : 3.0,
        healthStatus: isSimulatedJammed || (sat.threatLevel === 'CRITICAL' && isSimulatedJammed) 
          ? 'CRITICAL_FAULT' 
          : isDegraded 
          ? 'DEGRADED' 
          : 'NOMINAL',
        primaryChokepointOrTeleport: `${sat.downlinkTarget.city} Ground Teleport`,
        correlatedXdrImpact: isSimulatedJammed
          ? 'Telemetry buffer overflow alert: +185ms delay in EDR syslog stream from forward tactical perimeters.'
          : isDegraded
          ? 'Slight jitter on Ka-band uplink; TCP fast-retransmit detected on BGP peering.'
          : 'Zero packet discard; nominal post-quantum encrypted stream.',
        affectedRegionalGateways: [sat.downlinkTarget.city, 'Equinix DC2 Ashburn']
      });
    });

    // 2. Submarine Optical Fiber Cables
    GLOBAL_SUBSEA_CABLES.forEach(cable => {
      const isSimulatedCut = simulatedCuts[cable.id];
      const isHighRisk = cable.strategicRisk === 'CRITICAL';
      const isDegraded = isSimulatedCut || isHighRisk;

      const nominalLat = cable.lengthKm > 15000 ? 115 : cable.lengthKm > 8000 ? 68 : 42;
      const rttLatencyMs = isSimulatedCut 
        ? nominalLat + 240 // rerouted around the world
        : isHighRisk 
        ? nominalLat + 18 
        : nominalLat;
      const jitterMs = isSimulatedCut ? 42.1 : isHighRisk ? 5.8 : 0.8;
      const packetLossPercent = isSimulatedCut ? 24.5 : isHighRisk ? 1.8 : 0.01;

      list.push({
        id: cable.id,
        name: cable.name,
        medium: 'SUBSEA_FIBER',
        category: `Transoceanic Optical (${cable.lengthKm.toLocaleString()} km)`,
        rttLatencyMs,
        nominalLatencyMs: nominalLat,
        jitterMs,
        packetLossPercent,
        litCapacityTbps: Math.round(cable.capacityTbps * 0.78),
        designCapacityTbps: cable.capacityTbps,
        healthStatus: isSimulatedCut 
          ? 'CRITICAL_FAULT' 
          : isHighRisk 
          ? 'DEGRADED' 
          : 'NOMINAL',
        primaryChokepointOrTeleport: cable.chokepoints[0] || 'Continental Shelf Break',
        correlatedXdrImpact: isSimulatedCut
          ? 'Subsea line severed: Autonomous BGP failover in effect! Rerouting over LEO Starlink/O3b mesh (+240ms latency).'
          : isHighRisk
          ? 'Elevated acoustic seabed tampering alerts reported near repeater points.'
          : 'DWDM transponders operating at optical SNR 22.4 dB.',
        affectedRegionalGateways: cable.landingStations.map(ls => ls.city)
      });
    });

    return list;
  }, [simulatedCuts, simulatedJammings]);

  // Filtered list
  const filteredRecords = useMemo(() => {
    return healthRecords.filter(item => {
      // Medium filter
      if (filterMedium === 'LEO' && item.medium !== 'LEO_SATELLITE') return false;
      if (filterMedium === 'MEO_GEO' && item.medium !== 'MEO_GEO_SATELLITE') return false;
      if (filterMedium === 'SUBSEA' && item.medium !== 'SUBSEA_FIBER') return false;

      // Status filter
      if (filterStatus === 'ISSUES_ONLY' && item.healthStatus === 'NOMINAL') return false;
      if (filterStatus === 'NOMINAL' && item.healthStatus !== 'NOMINAL') return false;

      // Search query
      if (searchQuery.trim()) {
        const q = searchQuery.toLowerCase();
        return item.name.toLowerCase().includes(q) ||
          item.category.toLowerCase().includes(q) ||
          item.primaryChokepointOrTeleport.toLowerCase().includes(q);
      }

      return true;
    });
  }, [healthRecords, filterMedium, filterStatus, searchQuery]);

  // Aggregate Metrics
  const summaryMetrics = useMemo(() => {
    const total = healthRecords.length;
    const criticalCount = healthRecords.filter(r => r.healthStatus === 'CRITICAL_FAULT').length;
    const degradedCount = healthRecords.filter(r => r.healthStatus === 'DEGRADED').length;
    const nominalCount = healthRecords.filter(r => r.healthStatus === 'NOMINAL').length;
    const avgLatency = Math.round(healthRecords.reduce((acc, curr) => acc + curr.rttLatencyMs, 0) / total);
    const avgLoss = (healthRecords.reduce((acc, curr) => acc + curr.packetLossPercent, 0) / total).toFixed(2);

    return { total, criticalCount, degradedCount, nominalCount, avgLatency, avgLoss };
  }, [healthRecords]);

  // Active LEO Constellation Nodes with Real-Time Transmission Stability & Signal Integrity Pulse
  const leoConstellationNodes = useMemo<LeoConstellationNode[]>(() => {
    const rawNodes: Omit<LeoConstellationNode, 'stabilityScorePct' | 'stabilityStatus' | 'pulsePeriodSec'>[] = [
      {
        id: 'LEO-STARLINK-V2-8821',
        name: 'Starlink-v2M #8821 (SpaceX)',
        constellation: 'Starlink V2',
        altitudeKm: 550,
        inclinationDeg: 53.2,
        currentLat: 41.5,
        currentLng: -68.5,
        downlinkTarget: { name: 'Equinix DC2 Ashburn Gateway', city: 'Ashburn, VA', lat: 39.0438, lng: -77.4874 },
        snrDb: 28.6,
        nominalSnrDb: 29.0,
        rttLatencyMs: 24,
        nominalLatencyMs: 24,
        jitterMs: 1.4,
        packetLossPercent: 0.02,
        opticalCrosslinksActive: 4,
        frequencyBand: 'Ku/Ka-Band + 1550nm Laser ISL',
        transponderStatus: 'ACTIVE_POLAR_ROUTE'
      },
      {
        id: 'LEO-IRIDIUM-NEXT-142',
        name: 'Iridium NEXT SV-142',
        constellation: 'Iridium NEXT',
        altitudeKm: 780,
        inclinationDeg: 86.4,
        currentLat: 56.8,
        currentLng: -2.5,
        downlinkTarget: { name: 'Hawley Teleport UK', city: 'Hawley, UK', lat: 51.3200, lng: -0.7800 },
        snrDb: 25.4,
        nominalSnrDb: 26.0,
        rttLatencyMs: 32,
        nominalLatencyMs: 30,
        jitterMs: 2.1,
        packetLossPercent: 0.05,
        opticalCrosslinksActive: 2,
        frequencyBand: 'L-Band (1.6 GHz) + Ka Crosslink',
        transponderStatus: 'ACTIVE_INTERLOCK'
      },
      {
        id: 'LEO-STARLINK-POLAR-09',
        name: 'Starlink Polar-LEO-09',
        constellation: 'Starlink Polar',
        altitudeKm: 560,
        inclinationDeg: 97.6,
        currentLat: 76.5,
        currentLng: 17.2,
        downlinkTarget: { name: 'Svalbard Arctic Teleport', city: 'Longyearbyen, NO', lat: 78.2300, lng: 15.4000 },
        snrDb: 27.2,
        nominalSnrDb: 28.0,
        rttLatencyMs: 36,
        nominalLatencyMs: 34,
        jitterMs: 1.8,
        packetLossPercent: 0.03,
        opticalCrosslinksActive: 4,
        frequencyBand: 'Optical Laser OISL 1550nm',
        transponderStatus: 'ARCTIC_LINK_HEALTHY'
      },
      {
        id: 'LEO-STARLINK-MED-05',
        name: 'Starlink V2-LEO-05 (Eastern Med Corridor)',
        constellation: 'Starlink V2',
        altitudeKm: 550,
        inclinationDeg: 53.2,
        currentLat: 34.6,
        currentLng: 32.5,
        downlinkTarget: { name: 'Makarios Teleport & Ground Station', city: 'Nicosia, CY', lat: 34.9800, lng: 33.3200 },
        snrDb: 14.8, // affected by EW Jamming Zone EASTMED!
        nominalSnrDb: 28.5,
        rttLatencyMs: 68,
        nominalLatencyMs: 26,
        jitterMs: 18.5,
        packetLossPercent: 12.4,
        opticalCrosslinksActive: 1,
        frequencyBand: 'Ka-Band Steered Spot (Severe RF Flux)',
        transponderStatus: 'EW_INTERFERENCE_FLUX'
      },
      {
        id: 'LEO-STARLINK-BREWSTER-02',
        name: 'Starlink Gen2 Gateway-02',
        constellation: 'Starlink V2',
        altitudeKm: 550,
        inclinationDeg: 53.2,
        currentLat: 48.6,
        currentLng: -121.2,
        downlinkTarget: { name: 'Brewster Earth Teleport', city: 'Brewster, WA', lat: 48.1500, lng: -119.7000 },
        snrDb: 29.1,
        nominalSnrDb: 29.5,
        rttLatencyMs: 22,
        nominalLatencyMs: 22,
        jitterMs: 1.2,
        packetLossPercent: 0.01,
        opticalCrosslinksActive: 4,
        frequencyBand: 'Ku/Ka-Band Phased Array',
        transponderStatus: 'OPTIMAL_ROUTING'
      },
      {
        id: 'LEO-STARLINK-BALTIC-31',
        name: 'Starlink Baltic Transit SV-31',
        constellation: 'Starlink V2',
        altitudeKm: 550,
        inclinationDeg: 53.2,
        currentLat: 54.9,
        currentLng: 21.0,
        downlinkTarget: { name: 'Telehouse London / Warsaw Demarcation', city: 'London, GB', lat: 51.5074, lng: -0.1278 },
        snrDb: 11.2, // affected by Baltic High-Power Jamming!
        nominalSnrDb: 27.5,
        rttLatencyMs: 92,
        nominalLatencyMs: 28,
        jitterMs: 24.8,
        packetLossPercent: 18.6,
        opticalCrosslinksActive: 2,
        frequencyBand: 'Ka/Ku Chirp Intercepted',
        transponderStatus: 'CRITICAL_JAMMING_ALERT'
      },
      {
        id: 'LEO-OPTUS-DUBBO-07',
        name: 'Optus / Starlink Dubbo Relay SV-07',
        constellation: 'Starlink V2',
        altitudeKm: 550,
        inclinationDeg: 53.2,
        currentLat: -31.4,
        currentLng: 147.2,
        downlinkTarget: { name: 'Dubbo Earth Gateway', city: 'Dubbo, AU', lat: -32.2500, lng: 148.6000 },
        snrDb: 28.4,
        nominalSnrDb: 29.0,
        rttLatencyMs: 26,
        nominalLatencyMs: 25,
        jitterMs: 1.5,
        packetLossPercent: 0.02,
        opticalCrosslinksActive: 4,
        frequencyBand: 'Ka-Band Downlink',
        transponderStatus: 'OCEANIA_BACKBONE_OK'
      },
      {
        id: 'LEO-AWARUA-POLAR-11',
        name: 'Awarua Deep Polar Relay LEO-11',
        constellation: 'Starlink Polar',
        altitudeKm: 560,
        inclinationDeg: 97.6,
        currentLat: -47.1,
        currentLng: 167.5,
        downlinkTarget: { name: 'Southland Space Ground Station', city: 'Invercargill, NZ', lat: -46.5300, lng: 168.3800 },
        snrDb: 26.8,
        nominalSnrDb: 27.0,
        rttLatencyMs: 38,
        nominalLatencyMs: 35,
        jitterMs: 1.9,
        packetLossPercent: 0.04,
        opticalCrosslinksActive: 3,
        frequencyBand: 'Optical Laser (OISL 1550nm)',
        transponderStatus: 'POLAR_ORBITAL_PASS'
      }
    ];

    return rawNodes.map(node => {
      let finalSnr = node.snrDb;
      let finalLatency = node.rttLatencyMs;
      let finalJitter = node.jitterMs;
      let finalLoss = node.packetLossPercent;

      if (simulatedSolarStorm) {
        finalSnr = Math.max(6.0, finalSnr - 11.5);
        finalLatency = Math.round(finalLatency * 1.55);
        finalJitter = Number((finalJitter * 2.8).toFixed(1));
        finalLoss = Number((finalLoss + 8.5).toFixed(2));
      }

      if (simulatedJammings[node.id]) {
        finalSnr = Math.max(5.0, finalSnr - 16.0);
        finalLatency += 125;
        finalJitter += 28.0;
        finalLoss += 24.5;
      }

      // Stability score calculation 0-100%
      let stabilityScore = 100 - (finalLoss * 2.5) - (finalJitter * 1.2) - (Math.max(0, 30 - finalSnr) * 1.8);
      stabilityScore = Math.max(12, Math.min(100, Number(stabilityScore.toFixed(1))));

      let stabilityStatus: 'STABLE' | 'FLUCTUATING' | 'DEGRADED';
      let pulsePeriodSec: number;

      if (stabilityScore >= 90) {
        stabilityStatus = 'STABLE';
        pulsePeriodSec = 2.2;
      } else if (stabilityScore >= 75) {
        stabilityStatus = 'FLUCTUATING';
        pulsePeriodSec = 1.4;
      } else {
        stabilityStatus = 'DEGRADED';
        pulsePeriodSec = 0.8;
      }

      return {
        ...node,
        snrDb: Number(finalSnr.toFixed(1)),
        rttLatencyMs: finalLatency,
        jitterMs: finalJitter,
        packetLossPercent: finalLoss,
        stabilityScorePct: stabilityScore,
        stabilityStatus,
        pulsePeriodSec
      };
    });
  }, [simulatedSolarStorm, simulatedJammings]);

  // Filtered LEO Nodes for Map
  const filteredLeoNodes = useMemo(() => {
    return leoConstellationNodes.filter(n => {
      if (pulseFilter === 'STABLE') return n.stabilityStatus === 'STABLE';
      if (pulseFilter === 'DEGRADED') return n.stabilityStatus !== 'STABLE';
      return true;
    });
  }, [leoConstellationNodes, pulseFilter]);

  // Export current satellite & subsea metrics as formatted JSON
  const handleDownloadHealthLog = () => {
    const filename = `aegiscore-infrastructure-health-log-${new Date().toISOString().replace(/[:.]/g, '-')}.json`;
    const exportData = {
      reportType: "AEGISCORE_GLOBAL_INFRASTRUCTURE_HEALTH_LOG",
      exportTimestamp: new Date().toISOString(),
      securityClassification: "SOVEREIGN DEFENSE SOC // TOP-SECRET RESTRICTED",
      systemGenerator: "AegisCore Telemetry Matrix v4.8",
      globalDiagnosticsSummary: {
        totalMonitoredBackhauls: summaryMetrics.total,
        criticalFaultsCount: summaryMetrics.criticalCount,
        degradedRoutesCount: summaryMetrics.degradedCount,
        nominalRoutesCount: summaryMetrics.nominalCount,
        meanTransitRttMs: summaryMetrics.avgLatency,
        meanPacketLossPercent: parseFloat(summaryMetrics.avgLoss),
        activeJammingZonesCount: GLOBAL_SATELLITE_JAMMING_ZONES.length,
        spaceWeatherState: simulatedSolarStorm ? "GEOMAGNETIC_STORM_FLUX" : "NOMINAL"
      },
      currentTelemetryRecords: healthRecords.map(item => ({
        id: item.id,
        name: item.name,
        medium: item.medium,
        category: item.category,
        latencyMetrics: {
          currentRttLatencyMs: item.rttLatencyMs,
          nominalBaselineLatencyMs: item.nominalLatencyMs,
          latencyDeltaMs: item.rttLatencyMs - item.nominalLatencyMs,
          jitterMs: item.jitterMs
        },
        transmissionHealth: {
          packetLossPercent: item.packetLossPercent,
          healthStatus: item.healthStatus,
          litCapacityTbps: item.litCapacityTbps,
          designCapacityTbps: item.designCapacityTbps,
          capacityUtilizationPct: Number(((item.litCapacityTbps / item.designCapacityTbps) * 100).toFixed(1))
        },
        routingTopology: {
          primaryChokepointOrTeleport: item.primaryChokepointOrTeleport,
          connectedEdgeGateways: item.affectedRegionalGateways,
          correlatedXdrImpact: item.correlatedXdrImpact
        },
        simulationFlags: {
          isSimulatedCut: simulatedCuts[item.id] || false,
          isSimulatedJammed: simulatedJammings[item.id] || false
        }
      })),
      leoConstellationTransmissionStability: leoConstellationNodes.map(node => ({
        nodeId: node.id,
        satelliteName: node.name,
        constellation: node.constellation,
        orbitalAltitudeKm: node.altitudeKm,
        orbitalInclinationDeg: node.inclinationDeg,
        telemetryPosition: { latitude: node.currentLat, longitude: node.currentLng },
        downlinkTarget: node.downlinkTarget,
        realtimeTransmissionStability: {
          stabilityScorePct: node.stabilityScorePct,
          stabilityStatus: node.stabilityStatus,
          signalToNoiseRatioDb: node.snrDb,
          nominalSnrDb: node.nominalSnrDb,
          rttLatencyMs: node.rttLatencyMs,
          nominalLatencyMs: node.nominalLatencyMs,
          jitterMs: node.jitterMs,
          packetLossPercent: node.packetLossPercent,
          pulsePeriodSeconds: node.pulsePeriodSec,
          opticalLaserCrosslinksActive: node.opticalCrosslinksActive,
          frequencyBand: node.frequencyBand,
          transponderStatus: node.transponderStatus
        }
      })),
      interSatelliteLinksTelemetry: islTelemetry.map(link => ({
        id: link.id,
        constellation: link.constellation,
        orbitType: link.orbitType,
        primarySatellite: link.primarySat,
        targetSatellite: link.targetSat,
        linkType: link.linkType,
        telemetry: {
          islLatencyMs: link.islLatencyMs,
          nominalLatencyMs: link.nominalLatencyMs,
          signalToNoiseRatioDb: link.snrDb,
          laserPointingJitterUrad: link.laserPointingJitterUrad,
          opticalPowerMarginDb: link.opticalPowerMarginDb,
          dopplerShiftKhz: link.dopplerShiftKhz,
          throughputGbps: link.throughputGbps
        },
        transmissionStabilityState: link.linkState,
        orbitalPlane: link.orbitalPlane
      })),
      transoceanicSubseaCableDegradation: SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.map(segment => ({
        segmentId: segment.id,
        cableId: segment.cableId,
        cableName: segment.cableName,
        fromPoint: { name: segment.fromName, coordinates: segment.fromCoord },
        toPoint: { name: segment.toName, coordinates: segment.toCoord },
        seismicDegradation: {
          seismicRisk: segment.seismicRisk,
          simulatedMagnitudeRichter: segment.simulatedMagnitude,
          packetLossPct: segment.packetLossPct,
          physicalIntegrityPct: segment.physicalIntegrityPct,
          associatedFaultZone: segment.associatedFault,
          seabedGeology: segment.seabedGeology
        }
      })),
      majorLandingStationsAndTeleports: MAJOR_INFRASTRUCTURE_STATIONS.map(st => ({
        stationId: st.id,
        stationName: st.name,
        facilityType: st.type,
        facilityName: st.facilityName,
        location: {
          city: st.city,
          country: st.country,
          countryCode: st.countryCode,
          coordinates: { lat: st.lat, lng: st.lng }
        },
        telemetry: {
          rttLatencyMs: st.rttLatencyMs,
          connectionStatus: st.connectionStatus
        },
        infrastructureDetails: {
          operator: st.operator,
          powerGridResilience: st.powerGridStatus,
          physicalSecurityLevel: st.physicalSecurityLevel,
          connectedSystems: st.connectedSystems
        }
      }))
    };

    const jsonString = `data:text/json;charset=utf-8,${encodeURIComponent(JSON.stringify(exportData, null, 2))}`;
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', jsonString);
    downloadAnchor.setAttribute('download', filename);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();

    setDownloadToast({ show: true, filename });
    setTimeout(() => {
      setDownloadToast({ show: false, filename: '' });
    }, 4000);
  };

  const toggleSimulateCut = (cableId: string) => {
    setSimulatedCuts(prev => ({
      ...prev,
      [cableId]: !prev[cableId]
    }));
  };

  const toggleSimulateJamming = (satId: string) => {
    setSimulatedJammings(prev => ({
      ...prev,
      [satId]: !prev[satId]
    }));
  };

  const resetAllSimulations = () => {
    setSimulatedCuts({});
    setSimulatedJammings({});
  };

  return (
    <div className="space-y-6">
      {/* Top Overlay Switcher: Satellite/Subsea Backhaul vs Aero-Maritime Security Overlay */}
      <div className="flex flex-wrap items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl px-4 py-3">
        <div className="inline-flex flex-wrap items-center gap-1.5 font-mono text-xs">
          <button
            type="button"
            onClick={() => setOverlayMode('fleet')}
            className={`px-3 py-1.5 rounded-lg border transition-colors ${
              overlayMode === 'fleet'
                ? 'bg-cyan-950 border-cyan-700 text-cyan-300 font-bold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            Satellite &amp; Subsea Backhaul Fleet (GCF · SCF · NAP)
          </button>
          <button
            type="button"
            onClick={() => setOverlayMode('openstack_controllers')}
            className={`px-3 py-1.5 rounded-lg border transition-colors cursor-pointer ${
              overlayMode === 'openstack_controllers'
                ? 'bg-emerald-950 border-emerald-600 text-emerald-200 font-bold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            OpenStack Controller Health (Nova · Neutron · Cinder)
          </button>
          <button
            type="button"
            onClick={() => setOverlayMode('aero_maritime')}
            className={`px-3 py-1.5 rounded-lg border transition-colors cursor-pointer ${
              overlayMode === 'aero_maritime'
                ? 'bg-sky-950 border-sky-600 text-sky-200 font-bold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            Aero-Maritime Security Overlay (SATCOM · AIS · ADS-B · ML-DSA Firmware)
          </button>
        </div>
        <span className="text-[11px] font-mono text-slate-400">
          Switch between subsea/orbital health, OpenStack cloud controllers, and RF/firmware attestation
        </span>
      </div>

      {overlayMode === 'aero_maritime' ? (
        <AeroMaritimeSecurityOverlay />
      ) : overlayMode === 'openstack_controllers' ? (
        <OpenStackControllerHealthMonitor />
      ) : (
      <>
      {/* 1. Header & Quick Diagnostics Ribbon */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-lg relative overflow-hidden">
        <div className="absolute top-0 right-0 w-96 h-96 bg-cyan-500/5 rounded-full blur-3xl pointer-events-none" />
        
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2 mb-1">
              <span className="p-1.5 rounded-lg bg-cyan-950 border border-cyan-800 text-cyan-400">
                <Globe className="w-5 h-5 animate-spin" style={{ animationDuration: '24s' }} />
              </span>
              <h2 className="text-xl font-bold text-slate-100 flex items-center gap-2">
                <span>Global Infrastructure Health &amp; Subsea Backhaul Status</span>
                <span className="text-[11px] font-mono px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 uppercase">
                  Telemetry Interlock Active
                </span>
              </h2>
            </div>
            <p className="text-xs text-slate-400 max-w-3xl">
              Real-time connectivity monitoring for LEO/MEO/GEO satellite constellations, transcontinental submarine fiber optic cables, and active electronic warfare jamming zones. Detects physical chokepoint severance before it impacts XDR telemetry ingestion.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <button
              type="button"
              onClick={handleDownloadHealthLog}
              className="px-3.5 py-2 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs flex items-center gap-1.5 transition-colors shadow-sm font-mono"
              title="Export complete satellite, subsea cable, and landing station latency metrics as formatted JSON"
            >
              <Download className="w-4 h-4" />
              <span>Download Health Log</span>
            </button>

            {onNavigateToMap && (
              <button
                type="button"
                onClick={onNavigateToMap}
                className="px-3.5 py-2 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center gap-1.5 transition-colors shadow-sm font-mono"
              >
                <Globe className="w-4 h-4" />
                <span>Pivot to 3D Geo-Radar</span>
              </button>
            )}

            {(Object.keys(simulatedCuts).some(k => simulatedCuts[k]) || Object.keys(simulatedJammings).some(k => simulatedJammings[k])) && (
              <button
                type="button"
                onClick={resetAllSimulations}
                className="px-3 py-2 rounded-lg bg-red-950/80 hover:bg-red-900 border border-red-700 text-red-200 text-xs font-mono font-semibold flex items-center gap-1.5 transition-colors"
                title="Reset all simulated cable breaks and electronic jamming flares"
              >
                <RefreshCw className="w-3.5 h-3.5" />
                <span>Reset Simulations</span>
              </button>
            )}
          </div>
        </div>

        {/* KPI Counter Cards */}
        <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 mt-5 font-mono">
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] text-slate-400 uppercase block">Monitored Assets</span>
            <div className="text-xl font-bold text-slate-100 mt-0.5">{summaryMetrics.total} Backhauls</div>
            <span className="text-[10px] text-cyan-400 flex items-center gap-1 mt-0.5">
              <Satellite className="w-3 h-3" /> 6 Space · <Anchor className="w-3 h-3" /> 6 Subsea
            </span>
          </div>

          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] text-slate-400 uppercase block">Critical Faults</span>
            <div className={`text-xl font-bold mt-0.5 ${summaryMetrics.criticalCount > 0 ? 'text-red-400 animate-pulse' : 'text-emerald-400'}`}>
              {summaryMetrics.criticalCount} Severed/Jammed
            </div>
            <span className="text-[10px] text-slate-400 mt-0.5 block">
              {summaryMetrics.criticalCount > 0 ? 'Failover mesh active' : 'Zero severed routes'}
            </span>
          </div>

          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] text-slate-400 uppercase block">Degraded Routes</span>
            <div className="text-xl font-bold text-amber-400 mt-0.5">
              {summaryMetrics.degradedCount} Degraded
            </div>
            <span className="text-[10px] text-amber-400/80 mt-0.5 block">
              Elevated RF/Bathymetry Risk
            </span>
          </div>

          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] text-slate-400 uppercase block">Mean Transit RTT</span>
            <div className="text-xl font-bold text-cyan-400 mt-0.5">{summaryMetrics.avgLatency} ms</div>
            <span className="text-[10px] text-slate-400 mt-0.5 block">Intercontinental avg</span>
          </div>

          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] text-slate-400 uppercase block">Mean Packet Loss</span>
            <div className={`text-xl font-bold mt-0.5 ${parseFloat(summaryMetrics.avgLoss) > 5 ? 'text-rose-400' : 'text-emerald-400'}`}>
              {summaryMetrics.avgLoss}%
            </div>
            <span className="text-[10px] text-slate-400 mt-0.5 block">Target: &lt; 0.05%</span>
          </div>

          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] text-slate-400 uppercase block">Active Jamming Zones</span>
            <div className="text-xl font-bold text-rose-400 mt-0.5">
              {GLOBAL_SATELLITE_JAMMING_ZONES.length} EW Zones
            </div>
            <span className="text-[10px] text-rose-300/80 mt-0.5 block">GPS/Ka-Band Affected</span>
          </div>
        </div>
      </div>

      {/* 1b. Sovereign Edge Gateway Node (Live Firestore Trust Score & TPM 2.0 Hardware Integrity) */}
      <SovereignEdgeGatewayNode />

      {/* 2. Active Satellite Vulnerability & Jamming Zones Alert Strip */}
      <div className="bg-gradient-to-r from-rose-950/40 via-purple-950/30 to-slate-950 border border-rose-900/60 rounded-xl p-4 shadow-sm space-y-3">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-rose-900/40 pb-2.5">
          <div className="flex items-center gap-2">
            <span className="p-1 rounded bg-rose-950 border border-rose-700 text-rose-400 animate-pulse">
              <Radio className="w-4 h-4" />
            </span>
            <h3 className="text-sm font-bold text-rose-200 font-mono flex items-center gap-2">
              <span>REPORTED SATELLITE VULNERABILITY &amp; SIGNAL JAMMING ZONES</span>
              <span className="px-1.5 py-0.2 rounded text-[10px] bg-rose-900 text-rose-100">
                {GLOBAL_SATELLITE_JAMMING_ZONES.length} Active Corridors
              </span>
            </h3>
          </div>
          <span className="text-[11px] text-slate-400 font-mono">
            Correlated with Physical SCADA / Perimeter Node Destabilization
          </span>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {GLOBAL_SATELLITE_JAMMING_ZONES.map(zone => (
            <div 
              key={zone.id} 
              className="bg-slate-950/80 border border-rose-900/60 rounded-lg p-3 space-y-2 hover:border-rose-500/80 transition-all cursor-pointer group"
              onClick={() => onSelectZoneOnMap && onSelectZoneOnMap(zone.id)}
            >
              <div className="flex items-start justify-between gap-2">
                <div>
                  <span className="text-[9.5px] font-mono text-rose-400 uppercase font-semibold">
                    [{zone.countryCode}] {zone.region}
                  </span>
                  <h4 className="font-bold text-slate-100 text-xs font-sans group-hover:text-cyan-300 transition-colors">
                    {zone.name}
                  </h4>
                </div>
                <span className={`px-1.5 py-0.5 rounded text-[9px] font-mono font-bold uppercase border ${
                  zone.severity === 'CRITICAL' 
                    ? 'bg-rose-950 text-rose-300 border-rose-800' 
                    : 'bg-amber-950 text-amber-300 border-amber-800'
                }`}>
                  {zone.severity}
                </span>
              </div>

              <div className="space-y-1 text-[10px] font-mono text-slate-300">
                <div className="flex items-center justify-between text-slate-400">
                  <span>Interference:</span>
                  <span className="text-amber-300 font-semibold">{zone.interferenceType}</span>
                </div>
                <div className="flex items-center justify-between text-slate-400">
                  <span>Radius / Intensity:</span>
                  <span className="text-rose-400">{zone.radiusKm} km · {zone.intensityDbmPerHz} dBm/Hz</span>
                </div>
                <div className="flex items-center justify-between text-slate-400">
                  <span>Affected:</span>
                  <span className="text-cyan-300 truncate max-w-[170px]">{zone.affectedConstellations.join(', ')}</span>
                </div>
              </div>

              <div className="pt-1.5 border-t border-slate-900 text-[10px] text-slate-400 font-sans leading-tight">
                <strong className="text-rose-300 font-mono block mb-0.5">XDR Telemetry Impact:</strong>
                {zone.correlatedTelemetryImpact}
              </div>
            </div>
          ))}
        </div>
      </div>

      {/* 2b. LEO/MEO Satellite Constellation Health: Dedicated Inter-Satellite Link (ISL) Optical Crosslink Telemetry Row */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-md space-y-3 font-mono">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
          <div className="flex items-center gap-2">
            <span className="p-1 rounded bg-cyan-950 border border-cyan-700 text-cyan-400">
              <Satellite className="w-4 h-4 animate-pulse" />
            </span>
            <div>
              <h3 className="text-xs font-bold text-slate-100 flex items-center gap-2 uppercase tracking-wide">
                <span>Real-Time LEO/MEO Inter-Satellite Link (ISL) Optical Laser &amp; RF Telemetry</span>
                <span className={`px-1.5 py-0.2 rounded text-[9.5px] border ${
                  simulatedSolarStorm 
                    ? 'bg-rose-950 text-rose-300 border-rose-800 animate-pulse' 
                    : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                }`}>
                  {simulatedSolarStorm ? 'SPACE WEATHER: GEOMAGNETIC FLUX' : 'SPACE WEATHER: NOMINAL'}
                </span>
              </h3>
              <p className="text-[10px] text-slate-400 font-sans mt-0.5">
                Simulated real-time optical laser (OISL 1550nm) and Ka/V-band crosslink telemetry between constellation orbital planes. Monitors laser pointing jitter and signal-to-noise ratios.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => setSimulatedSolarStorm(!simulatedSolarStorm)}
              className={`px-3 py-1.5 rounded-lg text-xs font-bold transition-all flex items-center gap-1.5 border ${
                simulatedSolarStorm
                  ? 'bg-amber-600 hover:bg-amber-500 text-slate-950 border-amber-400 shadow-sm'
                  : 'bg-slate-950 hover:bg-slate-800 text-cyan-300 border-cyan-800'
              }`}
              title="Inject CME / solar flare particle flux causing optical laser pointing jitter and SNR degradation"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>{simulatedSolarStorm ? 'Clear Solar Flare' : 'Simulate Solar Storm (-11.5 dB SNR)'}</span>
            </button>
          </div>
        </div>

        {/* ISL Telemetry Cards Row */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 xl:grid-cols-6 gap-2.5">
          {islTelemetry.map(link => {
            const isSelected = selectedIslLink?.id === link.id;
            const isDeg = link.linkState === 'DEGRADED';
            const isFlux = link.linkState === 'JITTER_FLUX';

            return (
              <div
                key={link.id}
                onClick={() => setSelectedIslLink(link)}
                className={`p-2.5 rounded-lg border transition-all cursor-pointer space-y-2 ${
                  isSelected
                    ? 'bg-slate-800/90 border-cyan-400 ring-1 ring-cyan-500/50'
                    : isDeg
                    ? 'bg-rose-950/30 border-rose-800/80 hover:bg-rose-950/40'
                    : isFlux
                    ? 'bg-amber-950/25 border-amber-800/70 hover:bg-amber-950/35'
                    : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-1">
                  <div>
                    <span className="text-[9px] text-cyan-400 uppercase font-bold block truncate max-w-[130px]">
                      {link.constellation}
                    </span>
                    <span className="text-[10px] text-slate-200 font-bold font-sans block truncate max-w-[130px]">
                      {link.primarySat}
                    </span>
                  </div>
                  <span className={`px-1.5 py-0.5 rounded text-[8.5px] font-bold uppercase border shrink-0 ${
                    isDeg
                      ? 'bg-rose-950 text-rose-300 border-rose-800'
                      : isFlux
                      ? 'bg-amber-950 text-amber-300 border-amber-800'
                      : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                  }`}>
                    {link.linkState}
                  </span>
                </div>

                {/* Key Metrics: Latency, SNR, Pointing Jitter */}
                <div className="space-y-1 text-[9.5px]">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">ISL RTT:</span>
                    <span className={`font-bold tabular-nums ${link.islLatencyMs > link.nominalLatencyMs * 1.3 ? 'text-amber-400' : 'text-slate-200'}`}>
                      {link.islLatencyMs} ms
                    </span>
                  </div>

                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">SNR Ratio:</span>
                    <span className={`font-bold tabular-nums ${
                      link.snrDb < 15 ? 'text-rose-400' : link.snrDb < 22 ? 'text-amber-400' : 'text-emerald-400'
                    }`}>
                      {link.snrDb} dB
                    </span>
                  </div>

                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Jitter:</span>
                    <span className={`tabular-nums ${link.laserPointingJitterUrad > 2.0 ? 'text-rose-300' : 'text-slate-300'}`}>
                      {link.laserPointingJitterUrad} µrad
                    </span>
                  </div>

                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Throughput:</span>
                    <span className="text-cyan-300 font-bold">{link.throughputGbps} Gbps</span>
                  </div>
                </div>

                {/* SNR Bar */}
                <div className="pt-1">
                  <div className="h-1 w-full bg-slate-900 rounded-full overflow-hidden">
                    <div 
                      className={`h-full rounded-full transition-all duration-500 ${
                        link.snrDb < 15 ? 'bg-rose-500' : link.snrDb < 22 ? 'bg-amber-500' : 'bg-cyan-400'
                      }`}
                      style={{ width: `${Math.min(100, (link.snrDb / 35) * 100)}%` }}
                    />
                  </div>
                  <span className="text-[8px] text-slate-500 truncate block mt-0.5">{link.linkType}</span>
                </div>
              </div>
            );
          })}
        </div>

        {/* Selected ISL Crosslink Extended Telemetry Inspector */}
        {selectedIslLink && (
          <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 text-[10px] flex flex-col md:flex-row md:items-center justify-between gap-3 font-mono">
            <div className="flex items-center gap-3">
              <span className="p-1 rounded bg-slate-900 border border-slate-700 text-cyan-400">
                <Compass className="w-3.5 h-3.5" />
              </span>
              <div>
                <span className="text-slate-400 block">Active Optical Crosslink Vector:</span>
                <span className="text-xs font-bold text-slate-200">
                  {selectedIslLink.primarySat} ➔ {selectedIslLink.targetSat} ({selectedIslLink.constellation})
                </span>
                <span className="text-[9.5px] text-cyan-400 block font-sans">
                  {selectedIslLink.orbitalPlane}
                </span>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-4 text-slate-300">
              <div>
                <span className="text-slate-500 block">Link Technology:</span>
                <span className="font-semibold text-slate-200">{selectedIslLink.linkType}</span>
              </div>
              <div>
                <span className="text-slate-500 block">Doppler Shift:</span>
                <span className="font-semibold text-cyan-300">{selectedIslLink.dopplerShiftKhz} kHz</span>
              </div>
              <div>
                <span className="text-slate-500 block">Power Margin:</span>
                <span className="font-semibold text-emerald-400">+{selectedIslLink.opticalPowerMarginDb} dB</span>
              </div>
              <div>
                <span className="text-slate-500 block">Nominal Baseline SNR:</span>
                <span className="font-semibold text-slate-300">{selectedIslLink.nominalSnrDb} dB</span>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* 2c. Active LEO Constellation Signal Integrity Orbital Map & Transmission Radar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-4 font-mono">
        <style>{`
          @keyframes signalPulseStable {
            0% { r: 10px; opacity: 0.95; stroke-width: 2.8px; }
            50% { opacity: 0.55; }
            100% { r: 44px; opacity: 0; stroke-width: 0.8px; }
          }
          @keyframes signalPulseFlux {
            0% { r: 10px; opacity: 1; stroke-width: 3.2px; }
            50% { opacity: 0.65; }
            100% { r: 40px; opacity: 0; stroke-width: 0.8px; }
          }
          @keyframes signalPulseDegraded {
            0% { r: 9px; opacity: 1; stroke-width: 3.8px; }
            50% { opacity: 0.75; }
            100% { r: 36px; opacity: 0; stroke-width: 1px; }
          }
          @keyframes laserDashTravel {
            to { stroke-dashoffset: -40; }
          }
          .pulse-ring-stable {
            animation: signalPulseStable 2.2s cubic-bezier(0.2, 0.8, 0.4, 1) infinite;
          }
          .pulse-ring-flux {
            animation: signalPulseFlux 1.4s cubic-bezier(0.2, 0.8, 0.4, 1) infinite;
          }
          .pulse-ring-degraded {
            animation: signalPulseDegraded 0.8s cubic-bezier(0.2, 0.8, 0.4, 1) infinite;
          }
          .laser-stream-line {
            stroke-dasharray: 6, 5;
            animation: laserDashTravel 1.4s linear infinite;
          }
        `}</style>

        {/* Section Header */}
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-cyan-950 border border-cyan-700 text-cyan-400">
              <Radio className="w-5 h-5 animate-pulse" />
            </span>
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 uppercase tracking-wide">
                <span>Active LEO Constellation Signal Integrity &amp; Transmission Stability Map</span>
                <span className="text-[10px] px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
                  {filteredLeoNodes.length} of {leoConstellationNodes.length} Orbital Nodes Active
                </span>
              </h3>
              <p className="text-xs text-slate-400 font-sans mt-0.5">
                High-contrast orbital tracking with concentric <strong>Signal Integrity Pulse</strong> animations, glowing optical downlink beams, ground teleports, and subsea fiber trunk corridors.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs">
            {/* Filter Pills */}
            <div className="flex items-center gap-1 bg-slate-950 p-1 rounded-lg border border-slate-800">
              <button
                type="button"
                onClick={() => setPulseFilter('ALL')}
                className={`px-2.5 py-1 rounded text-[10px] font-bold transition-all ${
                  pulseFilter === 'ALL'
                    ? 'bg-cyan-950 text-cyan-300 border border-cyan-700'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                All Nodes ({leoConstellationNodes.length})
              </button>
              <button
                type="button"
                onClick={() => setPulseFilter('STABLE')}
                className={`px-2.5 py-1 rounded text-[10px] font-bold transition-all flex items-center gap-1 ${
                  pulseFilter === 'STABLE'
                    ? 'bg-emerald-950 text-emerald-300 border border-emerald-700'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <span className="w-1.5 h-1.5 rounded-full bg-emerald-400" />
                <span>Stable (≥90%)</span>
              </button>
              <button
                type="button"
                onClick={() => setPulseFilter('DEGRADED')}
                className={`px-2.5 py-1 rounded text-[10px] font-bold transition-all flex items-center gap-1 ${
                  pulseFilter === 'DEGRADED'
                    ? 'bg-rose-950 text-rose-300 border border-rose-700'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <span className="w-1.5 h-1.5 rounded-full bg-rose-400" />
                <span>Flux / Jammed (&lt;90%)</span>
              </button>
            </div>

            <button
              type="button"
              onClick={handleDownloadHealthLog}
              className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs flex items-center gap-1.5 transition-colors shadow-sm font-mono"
              title="Download current satellite telemetry as formatted JSON"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download Health Log</span>
            </button>
          </div>
        </div>

        {/* Pulse Legend Ribbon */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-[11px] bg-slate-950 p-2.5 rounded-lg border border-slate-800">
          <div className="flex flex-wrap items-center gap-4">
            <span className="text-slate-400 font-bold uppercase text-[10px]">Asset Legend:</span>
            <div className="flex items-center gap-2">
              <span className="relative flex h-2.5 w-2.5">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-emerald-400 opacity-75" style={{ animationDuration: '2.2s' }} />
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-emerald-400" />
              </span>
              <span className="text-emerald-300 font-semibold">STABLE LEO (≥90%)</span>
            </div>

            <div className="flex items-center gap-2">
              <span className="relative flex h-2.5 w-2.5">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-amber-400 opacity-75" style={{ animationDuration: '1.4s' }} />
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-amber-400" />
              </span>
              <span className="text-amber-300 font-semibold">FLUX (75–89%)</span>
            </div>

            <div className="flex items-center gap-2">
              <span className="relative flex h-2.5 w-2.5">
                <span className="animate-ping absolute inline-flex h-full w-full rounded-full bg-rose-500 opacity-90" style={{ animationDuration: '0.8s' }} />
                <span className="relative inline-flex rounded-full h-2.5 w-2.5 bg-rose-500" />
              </span>
              <span className="text-rose-300 font-semibold">EW JAMMED (&lt;75%)</span>
            </div>

            <div className="flex items-center gap-1.5 text-cyan-300">
              <span className="inline-block w-4 h-0.5 bg-cyan-400" />
              <span>Subsea Fiber Trunks</span>
            </div>

            <div className="flex items-center gap-1.5 text-violet-300">
              <span className="inline-block w-2.5 h-2.5 rotate-45 bg-violet-400 border border-white" />
              <span>Ground Teleports</span>
            </div>
          </div>

          <div className="text-[10px] text-cyan-400 font-mono">
            High-Contrast Telemetry Mode
          </div>
        </div>

        {/* Interactive SVG Orbital Map Canvas */}
        <div className="relative bg-slate-950 rounded-xl border border-slate-700/80 overflow-hidden shadow-inner">
          <svg
            viewBox="0 0 1000 500"
            className="w-full h-auto max-h-[540px] select-none"
            style={{ background: 'radial-gradient(ellipse at 50% 45%, #0c1b33 0%, #030712 100%)' }}
          >
            <defs>
              {/* Luminous Asset Glow Filter */}
              <filter id="leoAssetGlow" x="-60%" y="-60%" width="220%" height="220%">
                <feGaussianBlur stdDeviation="3.2" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
              <filter id="cableGlow" x="-20%" y="-20%" width="140%" height="140%">
                <feGaussianBlur stdDeviation="2" result="blur" />
                <feMerge>
                  <feMergeNode in="blur" />
                  <feMergeNode in="SourceGraphic" />
                </feMerge>
              </filter>
              <linearGradient id="orbitLineGrad53" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.2" />
                <stop offset="50%" stopColor="#38bdf8" stopOpacity="0.65" />
                <stop offset="100%" stopColor="#22d3ee" stopOpacity="0.2" />
              </linearGradient>
              <linearGradient id="orbitLineGradPolar" x1="0%" y1="0%" x2="0%" y2="100%">
                <stop offset="0%" stopColor="#a78bfa" stopOpacity="0.6" />
                <stop offset="50%" stopColor="#c084fc" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#a78bfa" stopOpacity="0.6" />
              </linearGradient>
              <linearGradient id="solarPanelBlue" x1="0%" y1="0%" x2="100%" y2="100%">
                <stop offset="0%" stopColor="#38bdf8" />
                <stop offset="100%" stopColor="#0284c7" />
              </linearGradient>
            </defs>

            {/* Coherent Natural Earth 1 Projection: Ocean Sphere, Graticule & Factual 110m Landmasses */}
            <path
              d={leoMapGeo.spherePath}
              fill="#071327"
              stroke="#1e3a5f"
              strokeWidth="1.1"
            />
            <path
              d={leoMapGeo.graticulePath}
              fill="none"
              stroke="#1e3a5f"
              strokeWidth="0.6"
              strokeDasharray="2.5,3.5"
              opacity="0.55"
            />

            {/* Factual Natural Earth 110m Continents & Sovereign Borders */}
            <path
              d={leoMapGeo.landPath}
              fill="#162544"
              stroke="#38bdf8"
              strokeOpacity="0.5"
              strokeWidth="0.95"
            />
            <path
              d={leoMapGeo.bordersPath}
              fill="none"
              stroke="#38bdf8"
              strokeOpacity="0.22"
              strokeWidth="0.55"
            />

            {/* Mathematically Projected Equator, Polar Circles & Prime Meridian */}
            <path
              d={leoMapGeo.equatorPath}
              fill="none"
              stroke="#38bdf8"
              strokeWidth="1.15"
              strokeDasharray="6,4"
              strokeOpacity="0.55"
            />
            <path
              d={leoMapGeo.arcticPath}
              fill="none"
              stroke="#64748b"
              strokeWidth="0.75"
              strokeDasharray="3,4"
              strokeOpacity="0.5"
            />
            <path
              d={leoMapGeo.antarcticPath}
              fill="none"
              stroke="#64748b"
              strokeWidth="0.75"
              strokeDasharray="3,4"
              strokeOpacity="0.5"
            />
            <path
              d={leoMapGeo.primeMeridianPath}
              fill="none"
              stroke="#64748b"
              strokeWidth="0.75"
              strokeDasharray="3,4"
              strokeOpacity="0.45"
            />
            <text
              x={leoMapGeo.equatorLabelPt[0] + 6}
              y={leoMapGeo.equatorLabelPt[1] - 6}
              fill="#38bdf8"
              fontSize="9"
              fontWeight="bold"
              opacity="0.85"
            >
              EQUATOR 0°00&apos;
            </text>
            <text
              x={leoMapGeo.arcticLabelPt[0] + 4}
              y={leoMapGeo.arcticLabelPt[1] - 5}
              fill="#94a3b8"
              fontSize="8"
              opacity="0.85"
            >
              ARCTIC 66.5°N
            </text>
            <text
              x={leoMapGeo.antarcticLabelPt[0] + 4}
              y={leoMapGeo.antarcticLabelPt[1] - 5}
              fill="#94a3b8"
              fontSize="8"
              opacity="0.85"
            >
              ANTARCTIC 66.5°S
            </text>
            <text
              x={leoMapGeo.primeMeridianLabelPt[0]}
              y={leoMapGeo.primeMeridianLabelPt[1] + 10}
              fill="#94a3b8"
              fontSize="8"
              textAnchor="middle"
              opacity="0.85"
            >
              NATURAL EARTH 1 · PRIME MERIDIAN 0°
            </text>

            {/* Active Subsea Optical Fiber Cable Corridors (GeoJSON Natural Earth Projected) */}
            <g filter="url(#cableGlow)">
              {GLOBAL_SUBSEA_CABLES.map(cable => {
                const isCut = simulatedCuts[cable.id];
                const dPath = leoMapGeo.projectCablePath(cable.path);
                const strokeColor = isCut
                  ? '#f43f5e'
                  : cable.strategicRisk === 'CRITICAL'
                  ? '#34d399'
                  : '#22d3ee';

                return (
                  <g key={`subsea-backdrop-${cable.id}`}>
                    <path
                      d={dPath}
                      fill="none"
                      stroke={strokeColor}
                      strokeWidth={isCut ? 5 : 4}
                      strokeOpacity={isCut ? 0.35 : 0.18}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                    <path
                      d={dPath}
                      fill="none"
                      stroke={strokeColor}
                      strokeWidth={isCut ? 2.4 : 1.7}
                      strokeOpacity={isCut ? 0.95 : 0.72}
                      strokeDasharray={isCut ? '6,4' : undefined}
                      strokeLinecap="round"
                      strokeLinejoin="round"
                    />
                  </g>
                );
              })}
            </g>

            {/* Active EW Satellite Jamming Corridors (Natural Earth Projected) */}
            {GLOBAL_SATELLITE_JAMMING_ZONES.map(zone => {
              const [jx, jy] = leoMapGeo.projectPoint(zone.lng, zone.lat);
              const isCrit = zone.severity === 'CRITICAL';
              return (
                <g key={`jam-halo-${zone.id}`} transform={`translate(${jx}, ${jy})`}>
                  <circle
                    r={isCrit ? 26 : 20}
                    fill={isCrit ? '#f43f5e' : '#f59e0b'}
                    fillOpacity="0.14"
                    stroke={isCrit ? '#fb7185' : '#fbbf24'}
                    strokeWidth="1.2"
                    strokeDasharray="4,3"
                  />
                </g>
              );
            })}

            {/* Geographically Projected LEO 53° & Polar 97° Orbital Ground Tracks */}
            <path
              d={leoMapGeo.orbit53Primary}
              fill="none"
              stroke="url(#orbitLineGrad53)"
              strokeWidth="1.7"
              strokeDasharray="6,5"
            />
            <path
              d={leoMapGeo.orbit53Secondary}
              fill="none"
              stroke="url(#orbitLineGrad53)"
              strokeWidth="1.7"
              strokeDasharray="6,5"
            />
            <path
              d={leoMapGeo.orbitPolarEu}
              fill="none"
              stroke="url(#orbitLineGradPolar)"
              strokeWidth="1.4"
              strokeDasharray="4,4"
            />
            <path
              d={leoMapGeo.orbitPolarPacific}
              fill="none"
              stroke="url(#orbitLineGradPolar)"
              strokeWidth="1.4"
              strokeDasharray="4,4"
            />

            {/* Ground Teleports Markers & Downlink Feeder Rays (Natural Earth Projected) */}
            {filteredLeoNodes.map(node => {
              const [cx, cy] = leoMapGeo.projectPoint(node.currentLng, node.currentLat);
              const [tx, ty] = leoMapGeo.projectPoint(
                node.downlinkTarget.lng,
                node.downlinkTarget.lat
              );

              const isSelected = selectedLeoNode?.id === node.id;
              const statusColor =
                node.stabilityStatus === 'STABLE'
                  ? '#34d399'
                  : node.stabilityStatus === 'FLUCTUATING'
                  ? '#fbbf24'
                  : '#fb7185';
              const cityShort = node.downlinkTarget.city.split(',')[0];
              const flipLeft = tx > 830;

              return (
                <g key={`feeder-${node.id}`}>
                  {/* Soft Outer Glow on Downlink Beam */}
                  <line
                    x1={cx}
                    y1={cy}
                    x2={tx}
                    y2={ty}
                    stroke={statusColor}
                    strokeWidth={isSelected ? '6' : '4'}
                    strokeOpacity={isSelected ? 0.35 : 0.2}
                    strokeLinecap="round"
                  />
                  {/* Animated Downlink Beam to Teleport */}
                  <line
                    x1={cx}
                    y1={cy}
                    x2={tx}
                    y2={ty}
                    stroke={statusColor}
                    strokeWidth={isSelected ? '3' : '2.2'}
                    strokeOpacity={isSelected ? 1 : 0.85}
                    className="laser-stream-line"
                  />

                  {/* High-Visibility Ground Teleport Diamond Marker */}
                  <g transform={`translate(${tx}, ${ty})`} filter="url(#leoAssetGlow)">
                    <circle r="9" fill={statusColor} fillOpacity="0.2" />
                    <rect
                      x="-5"
                      y="-5"
                      width="10"
                      height="10"
                      rx="1.5"
                      transform="rotate(45)"
                      fill="#1e1b4b"
                      stroke="#e9d5ff"
                      strokeWidth="1.8"
                    />
                    <circle r="2.2" fill={statusColor} />

                    {/* Crisp Pill-Backed Ground Teleport Label */}
                    <g transform={flipLeft ? 'translate(-96, 12)' : 'translate(10, 8)'}>
                      <rect
                        x="0"
                        y="-9"
                        width="86"
                        height="15"
                        rx="3"
                        fill="#020617"
                        fillOpacity="0.92"
                        stroke="#7c3aed"
                        strokeWidth="0.9"
                      />
                      <text
                        x="5"
                        y="1.5"
                        fill="#e9d5ff"
                        fontSize="8.5"
                        fontFamily="monospace"
                        fontWeight="bold"
                      >
                        {cityShort} GW
                      </text>
                    </g>
                  </g>
                </g>
              );
            })}

            {/* Active LEO Constellation Nodes with Enlarged Spacecraft Icons & Signal Integrity Pulse */}
            {filteredLeoNodes.map(node => {
              const [cx, cy] = leoMapGeo.projectPoint(node.currentLng, node.currentLat);
              const isSelected = selectedLeoNode?.id === node.id;

              const statusColor =
                node.stabilityStatus === 'STABLE'
                  ? '#34d399'
                  : node.stabilityStatus === 'FLUCTUATING'
                  ? '#fbbf24'
                  : '#fb7185';

              const pulseClass =
                node.stabilityStatus === 'STABLE'
                  ? 'pulse-ring-stable'
                  : node.stabilityStatus === 'FLUCTUATING'
                  ? 'pulse-ring-flux'
                  : 'pulse-ring-degraded';

              // Smart edge-aware label placement so right-edge & top-edge satellites never clip
              const labelOnLeft = cx > 740;
              const labelOffsetX = labelOnLeft ? -172 : 24;
              const labelOffsetY = cy < 65 ? 16 : cy > 430 ? -42 : -22;

              return (
                <g
                  key={node.id}
                  transform={`translate(${cx}, ${cy})`}
                  className="cursor-pointer group"
                  onClick={() => setSelectedLeoNode(node)}
                >
                  {/* Signal Integrity Pulse Animation - Primary Expanding Wave */}
                  <circle
                    r="11"
                    className={pulseClass}
                    fill="none"
                    stroke={statusColor}
                  />

                  {/* Signal Integrity Pulse Animation - Secondary Offset Wave */}
                  <circle
                    r="11"
                    className={pulseClass}
                    style={{ animationDelay: `${node.pulsePeriodSec * 0.5}s` }}
                    fill="none"
                    stroke={statusColor}
                  />

                  {/* Luminous Outer Halo Disk */}
                  <circle
                    r={isSelected ? 18 : 14}
                    fill={statusColor}
                    fillOpacity={isSelected ? 0.28 : 0.16}
                  />

                  {/* Static Rotating Target Reticle on Selection */}
                  {isSelected && (
                    <circle
                      r="23"
                      fill="none"
                      stroke="#38bdf8"
                      strokeWidth="2"
                      strokeDasharray="5,4"
                      className="animate-spin"
                      style={{ animationDuration: '8s' }}
                    />
                  )}

                  {/* Enlarged High-Visibility Spacecraft Icon with Dual Solar Panels */}
                  <g filter="url(#leoAssetGlow)">
                    {/* Left Solar Array Wing */}
                    <rect
                      x="-20"
                      y="-4.5"
                      width="11"
                      height="9"
                      rx="1.2"
                      fill="url(#solarPanelBlue)"
                      stroke="#e0f2fe"
                      strokeWidth="1.1"
                    />
                    <line x1="-14.5" y1="-4.5" x2="-14.5" y2="4.5" stroke="#bae6fd" strokeWidth="0.7" />
                    <line x1="-20" y1="0" x2="-9" y2="0" stroke="#bae6fd" strokeWidth="0.7" />

                    {/* Right Solar Array Wing */}
                    <rect
                      x="9"
                      y="-4.5"
                      width="11"
                      height="9"
                      rx="1.2"
                      fill="url(#solarPanelBlue)"
                      stroke="#e0f2fe"
                      strokeWidth="1.1"
                    />
                    <line x1="14.5" y1="-4.5" x2="14.5" y2="4.5" stroke="#bae6fd" strokeWidth="0.7" />
                    <line x1="9" y1="0" x2="20" y2="0" stroke="#bae6fd" strokeWidth="0.7" />

                    {/* Spacecraft Central Bus */}
                    <circle
                      r={isSelected ? 9.5 : 8.5}
                      fill="#0f172a"
                      stroke={statusColor}
                      strokeWidth={isSelected ? 3 : 2.4}
                    />

                    {/* Crisp White Inner Core & Optical Transceiver Beacon */}
                    <circle r="4" fill={statusColor} />
                    <circle r="1.8" fill="#ffffff" />
                  </g>

                  {/* Connector Leader Line to Callout Card */}
                  <line
                    x1={labelOnLeft ? -18 : 18}
                    y1={0}
                    x2={labelOnLeft ? labelOffsetX + 150 : labelOffsetX}
                    y2={labelOffsetY + 14}
                    stroke={isSelected ? '#38bdf8' : statusColor}
                    strokeWidth="1.2"
                    strokeOpacity="0.8"
                  />

                  {/* High-Contrast Edge-Safe Satellite Callout Card */}
                  <g transform={`translate(${labelOffsetX}, ${labelOffsetY})`}>
                    <rect
                      x="0"
                      y="0"
                      width="150"
                      height="36"
                      rx="5"
                      fill="#020617"
                      fillOpacity="0.95"
                      stroke={isSelected ? '#38bdf8' : statusColor}
                      strokeWidth={isSelected ? '1.8' : '1.2'}
                    />

                    {/* Satellite Name */}
                    <text
                      x="8"
                      y="14"
                      fill="#f8fafc"
                      fontSize="10"
                      fontFamily="sans-serif"
                      fontWeight="bold"
                    >
                      {node.name.length > 20 ? `${node.name.substring(0, 19)}…` : node.name}
                    </text>

                    {/* Stability Score & RTT Readout */}
                    <rect
                      x="8"
                      y="19"
                      width="134"
                      height="13"
                      rx="2.5"
                      fill={statusColor}
                      fillOpacity="0.22"
                    />
                    <text
                      x="12"
                      y="28.5"
                      fill={statusColor}
                      fontSize="8.5"
                      fontFamily="monospace"
                      fontWeight="bold"
                    >
                      {node.stabilityScorePct}% {node.stabilityStatus} · {node.rttLatencyMs}ms
                    </text>
                  </g>
                </g>
              );
            })}
          </svg>
        </div>

        {/* Selected LEO Constellation Node Telemetry Scorecard */}
        {selectedLeoNode ? (
          <div className="bg-slate-950 p-4 rounded-xl border border-slate-800 space-y-3 font-mono text-xs">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2.5">
                <span className="p-1.5 rounded-lg bg-cyan-950 border border-cyan-700 text-cyan-400">
                  <Satellite className="w-4 h-4 animate-spin" style={{ animationDuration: '30s' }} />
                </span>
                <div>
                  <div className="flex items-center gap-2">
                    <h4 className="font-bold text-slate-100 text-sm font-sans">{selectedLeoNode.name}</h4>
                    <span className="text-[10px] px-1.5 py-0.2 rounded bg-slate-800 text-cyan-300">
                      {selectedLeoNode.constellation}
                    </span>
                  </div>
                  <span className="text-[10px] text-slate-400 font-mono">
                    Orbital Plane: {selectedLeoNode.altitudeKm} km LEO · {selectedLeoNode.inclinationDeg}° Inclination
                  </span>
                </div>
              </div>

              <div className="flex items-center gap-2">
                <span className={`px-2.5 py-1 rounded text-[10px] font-bold uppercase border flex items-center gap-1.5 ${
                  selectedLeoNode.stabilityStatus === 'STABLE'
                    ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                    : selectedLeoNode.stabilityStatus === 'FLUCTUATING'
                    ? 'bg-amber-950 text-amber-300 border-amber-800'
                    : 'bg-rose-950 text-rose-300 border-rose-800 animate-pulse'
                }`}>
                  <span className={`w-2 h-2 rounded-full ${
                    selectedLeoNode.stabilityStatus === 'STABLE' ? 'bg-emerald-400' : selectedLeoNode.stabilityStatus === 'FLUCTUATING' ? 'bg-amber-400' : 'bg-rose-500'
                  }`} />
                  <span>{selectedLeoNode.stabilityScorePct}% Transmission Stability ({selectedLeoNode.stabilityStatus})</span>
                </span>

                <button
                  type="button"
                  onClick={() => toggleSimulateJamming(selectedLeoNode.id)}
                  className={`px-2.5 py-1 rounded text-[10px] font-bold transition-all border ${
                    simulatedJammings[selectedLeoNode.id]
                      ? 'bg-emerald-600 hover:bg-emerald-500 text-slate-950 border-emerald-400'
                      : 'bg-rose-950/80 hover:bg-rose-900 text-rose-300 border-rose-700'
                  }`}
                  title="Simulate jamming flare on this satellite to observe real-time pulse period switch"
                >
                  {simulatedJammings[selectedLeoNode.id] ? 'Deactivate Jamming' : 'Simulate RF Jamming Flare'}
                </button>
              </div>
            </div>

            {/* Scorecard Detailed Metrics Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 text-[11px]">
              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-slate-400 text-[10px] block">Signal-to-Noise (SNR):</span>
                <span className={`text-base font-bold tabular-nums ${
                  selectedLeoNode.snrDb < 15 ? 'text-rose-400' : selectedLeoNode.snrDb < 22 ? 'text-amber-400' : 'text-emerald-400'
                }`}>
                  {selectedLeoNode.snrDb} dB
                </span>
                <span className="text-[9px] text-slate-500 block mt-0.5">Nominal: {selectedLeoNode.nominalSnrDb} dB</span>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-slate-400 text-[10px] block">Downlink RTT Latency:</span>
                <span className={`text-base font-bold tabular-nums ${
                  selectedLeoNode.rttLatencyMs > 50 ? 'text-rose-400' : 'text-cyan-300'
                }`}>
                  {selectedLeoNode.rttLatencyMs} ms
                </span>
                <span className="text-[9px] text-slate-500 block mt-0.5">Jitter: ±{selectedLeoNode.jitterMs} ms</span>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-slate-400 text-[10px] block">Pulse Period / Discard:</span>
                <span className="text-base font-bold text-slate-200 tabular-nums">
                  {selectedLeoNode.pulsePeriodSec}s <span className="text-xs font-normal text-slate-400">({selectedLeoNode.packetLossPercent}% loss)</span>
                </span>
                <span className="text-[9px] text-slate-500 block mt-0.5">Transmission Heartbeat</span>
              </div>

              <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                <span className="text-slate-400 text-[10px] block">Active Optical Crosslinks:</span>
                <span className="text-base font-bold text-cyan-400 tabular-nums">
                  {selectedLeoNode.opticalCrosslinksActive} <span className="text-xs font-normal text-slate-400">/ 4 OISL</span>
                </span>
                <span className="text-[9px] text-slate-500 block mt-0.5">{selectedLeoNode.transponderStatus}</span>
              </div>
            </div>

            {/* Downlink Target & RF Spectrum Details */}
            <div className="flex flex-wrap items-center justify-between gap-3 text-[10px] bg-slate-900/60 p-2.5 rounded-lg border border-slate-800/80">
              <div className="flex items-center gap-2">
                <span className="text-slate-400">Downlink Teleport Gateway:</span>
                <span className="font-bold text-slate-200">{selectedLeoNode.downlinkTarget.name}</span>
                <span className="text-cyan-400">({selectedLeoNode.downlinkTarget.city})</span>
              </div>
              <div className="flex items-center gap-2">
                <span className="text-slate-400">RF Spectrum:</span>
                <span className="text-emerald-400 font-semibold">{selectedLeoNode.frequencyBand}</span>
              </div>
            </div>
          </div>
        ) : (
          <div className="bg-slate-950 p-3 rounded-lg border border-slate-800 text-[11px] text-slate-400 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <Crosshair className="w-4 h-4 text-cyan-400" />
              <span>Click on any satellite node above to inspect real-time RF/laser crosslink metrics and trigger jamming simulations.</span>
            </div>
            <span className="text-slate-500 font-mono text-[10px]">8 Global LEO Nodes Monitored</span>
          </div>
        )}
      </div>

      {/* 3. Controls & Filter Bar */}
      <div className="flex flex-wrap items-center justify-between gap-3 p-3 bg-slate-950 border border-slate-800 rounded-xl font-mono text-xs">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-400 font-semibold uppercase text-[11px] flex items-center gap-1.5 mr-1">
            <SlidersHorizontal className="w-3.5 h-3.5 text-cyan-400" />
            <span>Filter Medium:</span>
          </span>

          <button
            type="button"
            onClick={() => setFilterMedium('ALL')}
            className={`px-2.5 py-1 rounded-md border transition-all ${
              filterMedium === 'ALL'
                ? 'bg-cyan-950 border-cyan-600 text-cyan-300 font-bold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            All Backhauls ({healthRecords.length})
          </button>

          <button
            type="button"
            onClick={() => setFilterMedium('LEO')}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1 transition-all ${
              filterMedium === 'LEO'
                ? 'bg-cyan-950 border-cyan-600 text-cyan-300 font-bold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Satellite className="w-3 h-3 text-cyan-400" />
            <span>LEO Space Mesh (2)</span>
          </button>

          <button
            type="button"
            onClick={() => setFilterMedium('MEO_GEO')}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1 transition-all ${
              filterMedium === 'MEO_GEO'
                ? 'bg-purple-950 border-purple-600 text-purple-300 font-bold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Radio className="w-3 h-3 text-purple-400" />
            <span>MEO / GEO (4)</span>
          </button>

          <button
            type="button"
            onClick={() => setFilterMedium('SUBSEA')}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1 transition-all ${
              filterMedium === 'SUBSEA'
                ? 'bg-emerald-950 border-emerald-600 text-emerald-300 font-bold'
                : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Anchor className="w-3 h-3 text-emerald-400" />
            <span>Subsea Fiber (6)</span>
          </button>
        </div>

        <div className="flex items-center gap-2">
          {/* Health Status Filter */}
          <select
            value={filterStatus}
            onChange={(e) => setFilterStatus(e.target.value as any)}
            className="text-xs bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1 text-slate-200 font-mono focus:outline-none focus:ring-1 focus:ring-cyan-500"
          >
            <option value="ALL">Status: All</option>
            <option value="ISSUES_ONLY">Degraded / Faults Only</option>
            <option value="NOMINAL">Nominal Only</option>
          </select>

          {/* Search */}
          <input
            type="text"
            placeholder="Search backhaul or landing..."
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            className="bg-slate-900 border border-slate-700 rounded-lg px-2.5 py-1 text-slate-200 placeholder-slate-500 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-cyan-500 w-44"
          />
        </div>
      </div>

      {/* 4. Main Infrastructure Grid / Matrix */}
      <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
        {/* Left: Health List (2 Columns on large screens) */}
        <div className="lg:col-span-2 space-y-3">
          <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden shadow-lg font-mono">
            <div className="p-3 bg-slate-950 border-b border-slate-800 flex items-center justify-between text-xs text-slate-400">
              <span className="font-bold text-slate-300 uppercase">Backhaul Channel &amp; Orbit / Bathymetry</span>
              <div className="flex items-center gap-6">
                <span>Latency (RTT)</span>
                <span>Jitter</span>
                <span>Packet Loss</span>
                <span>Health</span>
              </div>
            </div>

            <div className="divide-y divide-slate-800/80 max-h-[580px] overflow-y-auto">
              {filteredRecords.map(item => {
                const isSelected = selectedItem?.id === item.id;
                const isCrit = item.healthStatus === 'CRITICAL_FAULT';
                const isDeg = item.healthStatus === 'DEGRADED';

                return (
                  <div
                    key={item.id}
                    onClick={() => setSelectedItem(item)}
                    className={`p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-3 cursor-pointer transition-all ${
                      isSelected
                        ? 'bg-slate-800/90 border-l-4 border-cyan-400'
                        : isCrit
                        ? 'bg-red-950/20 hover:bg-red-950/30'
                        : isDeg
                        ? 'bg-amber-950/15 hover:bg-amber-950/25'
                        : 'bg-slate-900/60 hover:bg-slate-800/40'
                    }`}
                  >
                    <div>
                      <div className="flex items-center gap-2">
                        {item.medium === 'SUBSEA_FIBER' ? (
                          <span className="p-1 rounded bg-emerald-950 border border-emerald-800 text-emerald-400">
                            <Anchor className="w-3.5 h-3.5" />
                          </span>
                        ) : (
                          <span className="p-1 rounded bg-cyan-950 border border-cyan-800 text-cyan-400">
                            <Satellite className="w-3.5 h-3.5" />
                          </span>
                        )}
                        <span className="font-bold text-slate-100 text-xs font-sans">
                          {item.name}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-400 mt-1 flex items-center gap-2">
                        <span>{item.category}</span>
                        <span>·</span>
                        <span className="text-cyan-400">{item.primaryChokepointOrTeleport}</span>
                      </div>
                    </div>

                    <div className="flex items-center justify-between sm:justify-end gap-5 text-xs font-mono">
                      {/* Latency */}
                      <div className="text-right">
                        <div className={`font-bold tabular-nums ${
                          item.rttLatencyMs > item.nominalLatencyMs * 1.5 ? 'text-rose-400' : 'text-slate-200'
                        }`}>
                          {item.rttLatencyMs} ms
                        </div>
                        <div className="text-[9px] text-slate-500">Nominal: {item.nominalLatencyMs}ms</div>
                      </div>

                      {/* Jitter */}
                      <div className="text-right w-16">
                        <div className={`tabular-nums ${item.jitterMs > 15 ? 'text-amber-400 font-bold' : 'text-slate-300'}`}>
                          ±{item.jitterMs} ms
                        </div>
                        <div className="text-[9px] text-slate-500">Jitter</div>
                      </div>

                      {/* Packet Loss */}
                      <div className="text-right w-16">
                        <div className={`font-bold tabular-nums ${
                          item.packetLossPercent > 5 
                            ? 'text-red-400 animate-pulse' 
                            : item.packetLossPercent > 1 
                            ? 'text-amber-400' 
                            : 'text-emerald-400'
                        }`}>
                          {item.packetLossPercent}%
                        </div>
                        <div className="text-[9px] text-slate-500">Discard</div>
                      </div>

                      {/* Status Badge */}
                      <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border shrink-0 ${
                        isCrit
                          ? 'bg-red-950 text-red-300 border-red-800'
                          : isDeg
                          ? 'bg-amber-950 text-amber-300 border-amber-800'
                          : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                      }`}>
                        {item.healthStatus.replace('_', ' ')}
                      </span>
                    </div>
                  </div>
                );
              })}
            </div>
          </div>
        </div>

        {/* Right: Detailed Backhaul Inspector & Failover Diagnostics */}
        <div className="space-y-4">
          {selectedItem ? (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 shadow-xl space-y-4 font-mono text-xs">
              <div className="flex items-start justify-between border-b border-slate-800 pb-3">
                <div>
                  <span className="text-[10px] uppercase font-bold text-cyan-400">
                    {selectedItem.medium.replace('_', ' ')} INSPECTION
                  </span>
                  <h3 className="text-base font-bold text-slate-100 font-sans mt-0.5">
                    {selectedItem.name}
                  </h3>
                  <p className="text-[11px] text-slate-400">{selectedItem.category}</p>
                </div>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                  selectedItem.healthStatus === 'CRITICAL_FAULT'
                    ? 'bg-red-950 text-red-300 border-red-800'
                    : selectedItem.healthStatus === 'DEGRADED'
                    ? 'bg-amber-950 text-amber-300 border-amber-800'
                    : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                }`}>
                  {selectedItem.healthStatus.replace('_', ' ')}
                </span>
              </div>

              {/* Real-time Telemetry Metrics */}
              <div className="grid grid-cols-2 gap-2 bg-slate-950 p-2.5 rounded-lg border border-slate-800">
                <div>
                  <span className="text-[10px] text-slate-500 block">Round-Trip Time:</span>
                  <span className="text-sm font-bold text-cyan-300">{selectedItem.rttLatencyMs} ms</span>
                  <span className="text-[9px] text-slate-400 block mt-0.5">
                    Δ {selectedItem.rttLatencyMs - selectedItem.nominalLatencyMs > 0 ? `+${selectedItem.rttLatencyMs - selectedItem.nominalLatencyMs}ms` : 'Baseline'}
                  </span>
                </div>
                <div>
                  <span className="text-[10px] text-slate-500 block">Packet Discard Rate:</span>
                  <span className={`text-sm font-bold ${selectedItem.packetLossPercent > 5 ? 'text-red-400' : 'text-emerald-400'}`}>
                    {selectedItem.packetLossPercent}% Loss
                  </span>
                  <span className="text-[9px] text-slate-400 block mt-0.5">Jitter: ±{selectedItem.jitterMs}ms</span>
                </div>
                <div className="col-span-2 pt-1 border-t border-slate-800/80">
                  <span className="text-[10px] text-slate-500 block">Capacity Utilization:</span>
                  <div className="flex items-center justify-between text-[11px] text-slate-200 mt-0.5">
                    <span>{selectedItem.litCapacityTbps} Tbps Lit</span>
                    <span className="text-slate-400">/ {selectedItem.designCapacityTbps} Tbps Design</span>
                  </div>
                  <div className="h-1.5 w-full bg-slate-900 rounded-full overflow-hidden mt-1">
                    <div 
                      className="h-full bg-cyan-400 rounded-full" 
                      style={{ width: `${Math.min(100, (selectedItem.litCapacityTbps / selectedItem.designCapacityTbps) * 100)}%` }} 
                    />
                  </div>
                </div>
              </div>

              {/* Correlated XDR Impact Assessment */}
              <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-1.5 font-sans">
                <span className="text-[10px] font-mono text-amber-400 font-bold uppercase flex items-center gap-1">
                  <ShieldAlert className="w-3.5 h-3.5 text-amber-400" />
                  <span>Correlated XDR Telemetry Impact</span>
                </span>
                <p className="text-xs text-slate-300 leading-relaxed">
                  {selectedItem.correlatedXdrImpact}
                </p>
              </div>

              {/* Primary Landing / Downlink Gateways */}
              <div>
                <span className="text-[10px] text-slate-400 uppercase font-bold block mb-1">
                  Connected Critical Edge Gateways:
                </span>
                <div className="flex flex-wrap gap-1">
                  {selectedItem.affectedRegionalGateways.map((gw, idx) => (
                    <span key={idx} className="px-2 py-0.5 rounded bg-slate-950 border border-slate-800 text-cyan-300 text-[10px]">
                      {gw}
                    </span>
                  ))}
                </div>
              </div>

              {/* Simulator Actions */}
              <div className="space-y-2 pt-2 border-t border-slate-800">
                <span className="text-[10px] text-slate-400 uppercase font-bold block">
                  Incident Simulation &amp; Failover Controls:
                </span>
                
                {selectedItem.medium === 'SUBSEA_FIBER' ? (
                  <button
                    type="button"
                    onClick={() => toggleSimulateCut(selectedItem.id)}
                    className={`w-full py-2 px-3 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-2 ${
                      simulatedCuts[selectedItem.id]
                        ? 'bg-emerald-600 hover:bg-emerald-500 text-slate-950'
                        : 'bg-red-950/80 hover:bg-red-900 border border-red-700 text-red-200'
                    }`}
                  >
                    <Anchor className="w-3.5 h-3.5" />
                    <span>
                      {simulatedCuts[selectedItem.id] ? 'Restore Subsea Optical Line' : 'Simulate Physical Cable Cut in Chokepoint'}
                    </span>
                  </button>
                ) : (
                  <button
                    type="button"
                    onClick={() => toggleSimulateJamming(selectedItem.id)}
                    className={`w-full py-2 px-3 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-2 ${
                      simulatedJammings[selectedItem.id]
                        ? 'bg-emerald-600 hover:bg-emerald-500 text-slate-950'
                        : 'bg-rose-950/80 hover:bg-rose-900 border border-rose-700 text-rose-200'
                    }`}
                  >
                    <Radio className="w-3.5 h-3.5" />
                    <span>
                      {simulatedJammings[selectedItem.id] ? 'Deactivate Jamming Simulation' : 'Inject High-Power Ka/Ku Chirp Jamming Flare'}
                    </span>
                  </button>
                )}

                {/* Download Health Log in Detail Inspector */}
                <button
                  type="button"
                  onClick={handleDownloadHealthLog}
                  className="w-full py-2 px-3 rounded-lg text-xs font-bold transition-all flex items-center justify-center gap-2 bg-slate-800 hover:bg-slate-700 border border-slate-700 text-cyan-300 font-mono shadow-sm"
                  title="Export complete backhaul and satellite telemetry metrics as formatted JSON"
                >
                  <Download className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Download Health Log (Formatted JSON)</span>
                </button>

                <div className="text-[9.5px] text-slate-500 leading-tight">
                  Simulating failures triggers automated autonomous BGP route retraction across OpenBSD/FreeBSD/eBPF perimeters to verify telemetry continuity.
                </div>
              </div>
            </div>
          ) : (
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-6 text-center font-mono text-xs text-slate-400 space-y-2">
              <Server className="w-8 h-8 text-slate-600 mx-auto" />
              <div className="font-bold text-slate-300">Select a Backhaul to Inspect</div>
              <p className="text-[11px] text-slate-500 max-w-xs mx-auto">
                Click any satellite constellation or submarine fiber cable from the matrix to inspect RTT latency, packet discard rates, and trigger failover simulations.
              </p>
              <div className="pt-2">
                <button
                  type="button"
                  onClick={handleDownloadHealthLog}
                  className="py-1.5 px-3.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 transition-colors shadow-sm font-mono mx-auto"
                >
                  <Download className="w-3.5 h-3.5" />
                  <span>Download Health Log (JSON)</span>
                </button>
              </div>
            </div>
          )}

          {/* Quick Guidance Box */}
          <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 space-y-2 font-mono text-[11px] text-slate-400">
            <div className="flex items-center gap-1.5 text-cyan-400 font-bold text-xs">
              <Zap className="w-3.5 h-3.5" />
              <span>Multi-OS Telemetry Interlock Rule</span>
            </div>
            <p className="font-sans leading-relaxed text-slate-300 text-[11px]">
              If transoceanic packet loss exceeds <strong>10%</strong>, AegisCore edge firewalls automatically activate <em>eBPF XDP zero-loss packet buffering</em> and pivot syslog streams to post-quantum encrypted LEO satellite uplinks.
            </p>
          </div>
        </div>
      </div>

      {/* 5. Major Submarine Cable Landing Stations & LEO/MEO Satellite Ground Teleports Interactive Directory Panel */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-4 font-mono">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-cyan-950 border border-cyan-700 text-cyan-400">
              <Server className="w-5 h-5" />
            </span>
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 uppercase tracking-wide">
                <span>Global Infrastructure Status: Major Landing Stations &amp; Satellite Teleports</span>
                <span className="text-[10px] px-2 py-0.5 rounded bg-slate-800 text-cyan-300 border border-slate-700">
                  {filteredStations.length} of {MAJOR_INFRASTRUCTURE_STATIONS.length} Stations Monitored
                </span>
              </h3>
              <p className="text-xs text-slate-400 font-sans mt-0.5">
                Authoritative directory of key transoceanic cable landing stations (CLS) and LEO/MEO ground tracking teleports providing physical ingress into terrestrial clouds and defense networks.
              </p>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2 self-start lg:self-auto">
            <button
              type="button"
              onClick={handleDownloadHealthLog}
              className="px-3 py-1.5 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs flex items-center gap-1.5 transition-colors shadow-sm font-mono"
              title="Export current landing stations and satellite telemetry as formatted JSON"
            >
              <Download className="w-3.5 h-3.5" />
              <span>Download Health Log</span>
            </button>

            {onNavigateToMap && (
              <button
                type="button"
                onClick={onNavigateToMap}
                className="px-3 py-1.5 rounded-lg bg-cyan-500/10 hover:bg-cyan-500/20 text-cyan-300 border border-cyan-800 text-xs font-bold flex items-center gap-1.5 transition-colors"
              >
                <Globe className="w-3.5 h-3.5" />
                <span>Inspect All on Map Overlay</span>
              </button>
            )}
          </div>
        </div>

        {/* Directory Filter Tabs & Search */}
        <div className="flex flex-wrap items-center justify-between gap-3 text-xs">
          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setActiveStationTab('ALL')}
              className={`px-3 py-1 rounded-md border transition-all ${
                activeStationTab === 'ALL'
                  ? 'bg-cyan-950 border-cyan-600 text-cyan-300 font-bold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              All Facilities ({MAJOR_INFRASTRUCTURE_STATIONS.length})
            </button>

            <button
              type="button"
              onClick={() => setActiveStationTab('CABLE_LANDING')}
              className={`px-3 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
                activeStationTab === 'CABLE_LANDING'
                  ? 'bg-emerald-950 border-emerald-600 text-emerald-300 font-bold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <Anchor className="w-3.5 h-3.5 text-emerald-400" />
              <span>Cable Landing Stations (8)</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveStationTab('SATELLITE_TELEPORT')}
              className={`px-3 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
                activeStationTab === 'SATELLITE_TELEPORT'
                  ? 'bg-purple-950 border-purple-600 text-purple-300 font-bold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <Satellite className="w-3.5 h-3.5 text-purple-400" />
              <span>LEO/MEO Satellite Teleports (8)</span>
            </button>

            <button
              type="button"
              onClick={() => setActiveStationTab('ALERT_ONLY')}
              className={`px-3 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
                activeStationTab === 'ALERT_ONLY'
                  ? 'bg-amber-950 border-amber-600 text-amber-300 font-bold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <AlertTriangle className="w-3.5 h-3.5 text-amber-400" />
              <span>Seismic Alert / Issues (2)</span>
            </button>
          </div>

          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-500 absolute left-2.5 top-2.5" />
            <input
              type="text"
              placeholder="Search station, city, operator..."
              value={stationSearchQuery}
              onChange={(e) => setStationSearchQuery(e.target.value)}
              className="bg-slate-950 border border-slate-700 rounded-lg pl-8 pr-3 py-1.5 text-slate-200 placeholder-slate-500 text-xs font-mono focus:outline-none focus:ring-1 focus:ring-cyan-500 w-64"
            />
          </div>
        </div>

        {/* Directory Grid + Detail Inspector */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4">
          {/* Station List (2 cols) */}
          <div className="lg:col-span-2 grid grid-cols-1 sm:grid-cols-2 gap-3 max-h-[500px] overflow-y-auto pr-1">
            {filteredStations.map(station => {
              const isSelected = selectedStation?.id === station.id;
              const isLanding = station.type === 'SUBSEA_LANDING_STATION';
              const isSeismic = station.connectionStatus === 'SEISMIC_ALERT';
              const isDegraded = station.connectionStatus === 'DEGRADED_JITTER';

              return (
                <div
                  key={station.id}
                  onClick={() => setSelectedStation(station)}
                  className={`p-3 rounded-lg border transition-all cursor-pointer space-y-2.5 ${
                    isSelected
                      ? 'bg-slate-800/90 border-cyan-400 ring-1 ring-cyan-500/50'
                      : isSeismic
                      ? 'bg-rose-950/20 border-rose-800/70 hover:bg-rose-950/30'
                      : isDegraded
                      ? 'bg-amber-950/20 border-amber-800/70 hover:bg-amber-950/30'
                      : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                  }`}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-start gap-2">
                      <span className={`p-1.5 rounded border mt-0.5 ${
                        isLanding 
                          ? 'bg-emerald-950/80 border-emerald-700 text-emerald-400' 
                          : 'bg-purple-950/80 border-purple-700 text-purple-400'
                      }`}>
                        {isLanding ? <Anchor className="w-3.5 h-3.5" /> : <Satellite className="w-3.5 h-3.5" />}
                      </span>
                      <div>
                        <span className="text-[9.5px] font-mono text-slate-400 uppercase font-semibold block">
                          [{station.countryCode}] {station.city}
                        </span>
                        <h4 className="font-bold text-slate-100 text-xs font-sans leading-tight mt-0.5">
                          {station.name}
                        </h4>
                      </div>
                    </div>

                    <span className={`px-1.5 py-0.5 rounded text-[8.5px] font-mono font-bold uppercase border shrink-0 ${
                      isSeismic
                        ? 'bg-rose-950 text-rose-300 border-rose-800 animate-pulse'
                        : isDegraded
                        ? 'bg-amber-950 text-amber-300 border-amber-800'
                        : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                    }`}>
                      {station.connectionStatus.replace('_', ' ')}
                    </span>
                  </div>

                  <div className="text-[10px] space-y-1 text-slate-300 font-mono bg-slate-900/60 p-2 rounded border border-slate-800">
                    <div className="flex items-center justify-between text-slate-400">
                      <span>Core RTT Latency:</span>
                      <span className={`font-bold tabular-nums ${station.rttLatencyMs > 40 ? 'text-amber-400' : 'text-cyan-300'}`}>
                        {station.rttLatencyMs} ms
                      </span>
                    </div>
                    <div className="flex items-center justify-between text-slate-400">
                      <span>Operator:</span>
                      <span className="text-slate-200 truncate max-w-[130px]">{station.operator}</span>
                    </div>
                  </div>

                  <div className="flex flex-wrap gap-1">
                    {station.connectedSystems.slice(0, 3).map((sys, idx) => (
                      <span key={idx} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[9px] text-cyan-400 truncate max-w-[140px]">
                        {sys}
                      </span>
                    ))}
                    {station.connectedSystems.length > 3 && (
                      <span className="px-1 py-0.5 rounded bg-slate-900 border border-slate-800 text-[9px] text-slate-400">
                        +{station.connectedSystems.length - 3}
                      </span>
                    )}
                  </div>
                </div>
              );
            })}
          </div>

          {/* Station Detail Inspector Card */}
          <div>
            {selectedStation ? (
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3.5">
                <div className="flex items-start justify-between border-b border-slate-800 pb-2.5">
                  <div>
                    <span className="text-[9.5px] uppercase font-bold text-cyan-400">
                      {selectedStation.type === 'SUBSEA_LANDING_STATION' ? 'Subsea Cable Landing Hub' : 'Satellite Ground Teleport'}
                    </span>
                    <h4 className="text-sm font-bold text-slate-100 font-sans mt-0.5">
                      {selectedStation.name}
                    </h4>
                    <p className="text-[11px] text-slate-400">{selectedStation.facilityName}</p>
                  </div>
                  <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase border ${
                    selectedStation.connectionStatus === 'SEISMIC_ALERT'
                      ? 'bg-rose-950 text-rose-300 border-rose-800'
                      : selectedStation.connectionStatus === 'DEGRADED_JITTER'
                      ? 'bg-amber-950 text-amber-300 border-amber-800'
                      : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                  }`}>
                    {selectedStation.connectionStatus.replace('_', ' ')}
                  </span>
                </div>

                <div className="space-y-2 text-xs">
                  <div className="p-2.5 rounded-lg bg-slate-900/80 border border-slate-800 space-y-1.5 text-[10.5px]">
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Location:</span>
                      <span className="text-slate-200">{selectedStation.city}, {selectedStation.country}</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Coordinates:</span>
                      <span className="text-cyan-400">{selectedStation.lat.toFixed(4)}°N, {selectedStation.lng.toFixed(4)}°E</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Transit Latency:</span>
                      <span className="text-cyan-300 font-bold">{selectedStation.rttLatencyMs} ms</span>
                    </div>
                    <div className="flex items-center justify-between">
                      <span className="text-slate-400">Primary Operator:</span>
                      <span className="text-slate-200">{selectedStation.operator}</span>
                    </div>
                  </div>

                  <div className="space-y-1">
                    <span className="text-[10px] text-slate-400 uppercase font-bold block">
                      Connected Fiber Optics / Constellations:
                    </span>
                    <div className="flex flex-wrap gap-1">
                      {selectedStation.connectedSystems.map((sys, idx) => (
                        <span key={idx} className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-cyan-300 text-[10px]">
                          {sys}
                        </span>
                      ))}
                    </div>
                  </div>

                  <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800 space-y-1 text-[10px]">
                    <span className="text-slate-400 font-bold block uppercase text-[9.5px]">Power Grid Resilience:</span>
                    <span className="text-emerald-400 block font-sans">{selectedStation.powerGridStatus}</span>
                  </div>

                  <div className="p-2.5 rounded-lg bg-slate-900/60 border border-slate-800 space-y-1 text-[10px]">
                    <span className="text-slate-400 font-bold block uppercase text-[9.5px]">Physical Security Certification:</span>
                    <span className="text-slate-300 block font-sans">{selectedStation.physicalSecurityLevel}</span>
                  </div>

                  <button
                    type="button"
                    onClick={handleDownloadHealthLog}
                    className="w-full py-2 px-3 rounded-lg bg-emerald-600 hover:bg-emerald-500 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 transition-colors shadow-sm font-mono mt-2"
                    title="Export health log JSON including this station's metrics"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Download Health Log (JSON)</span>
                  </button>

                  {onNavigateToMap && (
                    <button
                      type="button"
                      onClick={onNavigateToMap}
                      className="w-full py-2 px-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold text-xs flex items-center justify-center gap-1.5 transition-colors shadow-sm mt-1"
                    >
                      <Crosshair className="w-3.5 h-3.5" />
                      <span>View Station on Map Overlay</span>
                    </button>
                  )}
                </div>
              </div>
            ) : (
              <div className="bg-slate-950 border border-slate-800 rounded-xl p-6 text-center text-xs text-slate-500">
                Select a landing station or teleport from the list
              </div>
            )}
          </div>
        </div>
      </div>

      {/* 6. Subsea Cable Regional Seismic Risk & Physical Degradation Analysis */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 shadow-xl space-y-4 font-mono">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3 border-b border-slate-800 pb-3">
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-amber-950 border border-amber-700 text-amber-400">
              <Waves className="w-5 h-5 animate-pulse" />
            </span>
            <div>
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 uppercase tracking-wide">
                <span>Subsea Cable Regional Seismic Risk &amp; Physical Degradation Analysis</span>
                <span className="text-[10px] px-2 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800">
                  {GLOBAL_SEISMIC_FAULT_ZONES.length} Active Bathymetric Fault Zones
                </span>
              </h3>
              <p className="text-xs text-slate-400 font-sans mt-0.5">
                Simulated benthic seismic strain, undersea turbidity slides, and ocean trench subduction telemetry correlated with transoceanic optical cable packet loss and physical integrity.
              </p>
            </div>
          </div>

          <div className="flex items-center gap-2 text-xs">
            <span className="px-2 py-0.5 rounded bg-emerald-950 text-emerald-300 border border-emerald-800 text-[10px]">
              &lt;1% Loss: Nominal
            </span>
            <span className="px-2 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800 text-[10px]">
              3-5%: Elevated
            </span>
            <span className="px-2 py-0.5 rounded bg-rose-950 text-rose-300 border-rose-800 text-[10px]">
              &gt;10%: Critical Shear
            </span>
          </div>
        </div>

        {/* Seismic Fault Zones Cards */}
        <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
          {GLOBAL_SEISMIC_FAULT_ZONES.map(fault => {
            const isSelected = selectedFaultZone?.id === fault.id;
            const isCrit = fault.riskLevel === 'CRITICAL';

            return (
              <div
                key={fault.id}
                onClick={() => setSelectedFaultZone(fault)}
                className={`p-3 rounded-lg border transition-all cursor-pointer space-y-2 ${
                  isSelected
                    ? 'bg-slate-800/90 border-amber-400 ring-1 ring-amber-500/50'
                    : isCrit
                    ? 'bg-rose-950/20 border-rose-800/70 hover:bg-rose-950/30'
                    : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-start justify-between gap-1">
                  <div>
                    <span className="text-[9px] font-mono text-amber-400 uppercase font-semibold block">
                      Magnitude {fault.simulatedMagnitude} Richter · Depth {fault.depthKm} km
                    </span>
                    <h4 className="font-bold text-slate-100 text-xs font-sans mt-0.5">
                      {fault.name}
                    </h4>
                  </div>
                  <span className={`px-1.5 py-0.5 rounded text-[8.5px] font-bold uppercase border shrink-0 ${
                    isCrit 
                      ? 'bg-rose-950 text-rose-300 border-rose-800' 
                      : 'bg-amber-950 text-amber-300 border-amber-800'
                  }`}>
                    {fault.seismicStrainStatus.replace(/_/g, ' ')}
                  </span>
                </div>

                <div className="text-[10px] space-y-1 text-slate-300 font-mono bg-slate-900/70 p-2 rounded border border-slate-800">
                  <div className="flex items-center justify-between text-slate-400">
                    <span>Projected Packet Discard:</span>
                    <span className={`font-bold tabular-nums ${fault.projectedPacketLossPct > 10 ? 'text-rose-400' : 'text-amber-400'}`}>
                      {fault.projectedPacketLossPct}% Loss
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-slate-400">
                    <span>Tectonic Boundary:</span>
                    <span className="text-slate-300 truncate max-w-[150px]">{fault.tectonicPlateBoundary}</span>
                  </div>
                </div>

                <div className="text-[9.5px] text-slate-400 font-sans leading-relaxed">
                  {fault.geologicalDescription}
                </div>

                <div className="flex flex-wrap gap-1 pt-1 border-t border-slate-900">
                  {fault.associatedSubseaCables.map((c, idx) => (
                    <span key={idx} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[9px] text-cyan-300">
                      {c}
                    </span>
                  ))}
                </div>
              </div>
            );
          })}
        </div>

        {/* Color-Coded Transoceanic Cable Segments Table */}
        <div className="bg-slate-950 rounded-lg border border-slate-800 overflow-hidden text-xs">
          <div className="p-3 bg-slate-900/80 border-b border-slate-800 flex items-center justify-between text-slate-300 font-bold text-[11px] uppercase">
            <span>Color-Coded Transoceanic Cable Segments &amp; Real-Time Degradation Risk</span>
            <span className="text-cyan-400">{SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.length} Key Segments</span>
          </div>

          <div className="divide-y divide-slate-800/80 max-h-64 overflow-y-auto">
            {SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.map(segment => {
              return (
                <div key={segment.id} className="p-3 flex flex-col md:flex-row md:items-center justify-between gap-3 hover:bg-slate-900/50 transition-colors">
                  <div className="flex items-center gap-3">
                    <div 
                      className="w-3 h-3 rounded-full shrink-0 shadow-sm"
                      style={{ backgroundColor: segment.colorHex }}
                    />
                    <div>
                      <div className="font-bold text-slate-100 flex items-center gap-2">
                        <span>{segment.cableName}</span>
                        <span className="text-[10px] text-slate-400 font-mono">[{segment.id}]</span>
                      </div>
                      <div className="text-[10px] text-slate-400 mt-0.5">
                        <span className="text-cyan-300">{segment.fromName}</span>
                        <span className="mx-1.5 text-slate-600">➔</span>
                        <span className="text-cyan-300">{segment.toName}</span>
                      </div>
                    </div>
                  </div>

                  <div className="flex items-center justify-between md:justify-end gap-5 text-xs font-mono">
                    <div className="text-right">
                      <div className={`font-bold tabular-nums ${segment.packetLossPct > 10 ? 'text-rose-400' : segment.packetLossPct > 2 ? 'text-amber-400' : 'text-emerald-400'}`}>
                        {segment.packetLossPct}% Loss
                      </div>
                      <div className="text-[9px] text-slate-500">Packet Discard</div>
                    </div>

                    <div className="text-right">
                      <div className={`font-bold tabular-nums ${segment.physicalIntegrityPct < 85 ? 'text-rose-400' : segment.physicalIntegrityPct < 95 ? 'text-amber-400' : 'text-emerald-400'}`}>
                        {segment.physicalIntegrityPct}%
                      </div>
                      <div className="text-[9px] text-slate-500">Physical Integrity</div>
                    </div>

                    <div className="text-right w-24">
                      <div className="text-amber-400 font-bold tabular-nums">M {segment.simulatedMagnitude}</div>
                      <div className="text-[9px] text-slate-500 truncate">{segment.associatedFault.split(' ')[0]}</div>
                    </div>

                    <span 
                      className="px-2 py-0.5 rounded text-[9.5px] font-bold uppercase border shrink-0"
                      style={{ 
                        backgroundColor: `${segment.colorHex}20`, 
                        borderColor: segment.colorHex, 
                        color: segment.colorHex 
                      }}
                    >
                      {segment.seismicRisk}
                    </span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      </div>

      {/* Worldwide Researched Subsea Cable & Terrestrial Dark Fiber Partner Directory */}
      <GlobalFiberSubseaPartnersDirectory />

      {/* Download Health Log Notification Toast */}
      {downloadToast.show && (
        <div className="fixed bottom-6 right-6 z-50 bg-emerald-950 border border-emerald-500 text-emerald-200 px-4 py-3 rounded-xl shadow-2xl flex items-center gap-3 animate-in fade-in slide-in-from-bottom-4 duration-300 font-mono">
          <span className="p-1.5 rounded-full bg-emerald-900 border border-emerald-600 text-emerald-300 shrink-0">
            <Check className="w-4 h-4" />
          </span>
          <div>
            <div className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
              <span>Infrastructure Health Log Exported</span>
              <span className="text-[10px] px-1.5 py-0.2 rounded bg-emerald-900/80 text-emerald-300 border border-emerald-700">JSON</span>
            </div>
            <div className="text-[10.5px] text-emerald-400 font-mono mt-0.5 truncate max-w-sm">
              {downloadToast.filename}
            </div>
            <div className="text-[9.5px] text-slate-400 font-sans mt-0.5">
              Includes satellite RTT, subsea segments, ISL crosslinks, and landing facilities.
            </div>
          </div>
        </div>
      )}
      </>
      )}
    </div>
  );
};

