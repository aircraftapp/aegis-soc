import React, { useState, useEffect } from 'react';
import { 
  APIProvider, 
  Map, 
  AdvancedMarker, 
  Pin, 
  InfoWindow,
  useMap
} from '@vis.gl/react-google-maps';
import { 
  Radio, 
  Server, 
  ShieldAlert, 
  Zap, 
  Layers, 
  Compass, 
  ExternalLink,
  Shield,
  Activity,
  Anchor,
  Satellite,
  Waves
} from 'lucide-react';
import { 
  CriticalInfrastructureNode, 
  SubmarineCable, 
  SatelliteAsset,
  SatelliteVulnerabilityZone,
  MajorInfrastructureStation,
  SeismicFaultZone,
  CRITICAL_EDGE_NODES,
  GLOBAL_SUBSEA_CABLES,
  GLOBAL_SATELLITE_FLEET,
  GLOBAL_SATELLITE_JAMMING_ZONES,
  MAJOR_INFRASTRUCTURE_STATIONS,
  GLOBAL_SEISMIC_FAULT_ZONES,
  SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC
} from '../utils/satelliteSubseaInfrastructure';
import { GeoThreatPoint, ACCURATE_CTI_THREAT_LOCATIONS } from './GlobalThreatGeoHeatmap';

interface MapInfrastructureOverlaysProps {
  subseaCables: SubmarineCable[];
  satellites: SatelliteAsset[];
  showSubseaLayer: boolean;
  showSeismicLayer: boolean;
  showSatUplinks: boolean;
  onSelectCable?: (cable: SubmarineCable) => void;
}

const MapInfrastructureOverlays: React.FC<MapInfrastructureOverlaysProps> = ({
  subseaCables,
  satellites,
  showSubseaLayer,
  showSeismicLayer,
  showSatUplinks,
  onSelectCable
}) => {
  const map = useMap();

  useEffect(() => {
    const gMaps = (window as any).google?.maps;
    if (!map || !gMaps) return;
    const polylines: any[] = [];

    // 1. High-Visibility Subsea Optical Fiber Cables (Outer Glow + Bright Core)
    if (showSubseaLayer) {
      subseaCables.forEach(cable => {
        const path = cable.path.map(([lng, lat]) => ({ lat, lng }));
        const strokeColor = cable.strategicRisk === 'CRITICAL' ? '#34d399' : '#22d3ee';

        const haloLine = new gMaps.Polyline({
          path,
          geodesic: true,
          strokeColor,
          strokeOpacity: 0.35,
          strokeWeight: 8,
          map,
          zIndex: 10
        });
        polylines.push(haloLine);

        const coreLine = new gMaps.Polyline({
          path,
          geodesic: true,
          strokeColor,
          strokeOpacity: 0.96,
          strokeWeight: 3.5,
          map,
          zIndex: 12
        });
        if (onSelectCable) {
          coreLine.addListener('click', () => onSelectCable(cable));
        }
        polylines.push(coreLine);
      });
    }

    // 2. Color-Coded Seismic Risk Cable Segments
    if (showSeismicLayer) {
      SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.forEach(seg => {
        const path = [
          { lat: seg.fromCoord[1], lng: seg.fromCoord[0] },
          { lat: seg.toCoord[1], lng: seg.toCoord[0] }
        ];
        const segLine = new gMaps.Polyline({
          path,
          geodesic: true,
          strokeColor: seg.colorHex,
          strokeOpacity: 0.98,
          strokeWeight: seg.packetLossPct > 10 ? 5.5 : 4.2,
          map,
          zIndex: 16
        });
        polylines.push(segLine);
      });
    }

    // 3. Active SATCOM Downlink Laser Beams (Satellite Sub-Point -> Ground Teleport)
    if (showSatUplinks) {
      satellites.forEach(sat => {
        const satLat = Math.max(-72, Math.min(72, sat.downlinkTarget.lat + 8));
        const satLng = sat.downlinkTarget.lng + (sat.orbitType === 'LEO' ? 6 : -10);
        const beamLine = new gMaps.Polyline({
          path: [
            { lat: satLat, lng: satLng },
            { lat: sat.downlinkTarget.lat, lng: sat.downlinkTarget.lng }
          ],
          geodesic: true,
          strokeColor: sat.colorHex,
          strokeOpacity: 0.9,
          strokeWeight: 3,
          map,
          zIndex: 18
        });
        polylines.push(beamLine);
      });
    }

    return () => {
      polylines.forEach(pl => pl.setMap(null));
    };
  }, [map, subseaCables, satellites, showSubseaLayer, showSeismicLayer, showSatUplinks, onSelectCable]);

  return null;
};

export interface GoogleMapsThreatViewProps {
  edgeNodes?: CriticalInfrastructureNode[];
  threats?: GeoThreatPoint[];
  subseaCables?: SubmarineCable[];
  satellites?: SatelliteAsset[];
  jammingZones?: SatelliteVulnerabilityZone[];
  selectedNode?: CriticalInfrastructureNode | null;
  onSelectNode?: (node: CriticalInfrastructureNode) => void;
  onSelectEdgeNode?: (node: CriticalInfrastructureNode) => void;
  onSelectThreat?: (threat: GeoThreatPoint) => void;
  onSelectCable?: (cable: SubmarineCable) => void;
  onSelectJammingZone?: (zone: SatelliteVulnerabilityZone) => void;
  onSwitchMode?: (mode: 'd3_globe' | '3d_webgl' | '2d_map') => void;
}

export const GoogleMapsThreatView: React.FC<GoogleMapsThreatViewProps> = ({
  edgeNodes = CRITICAL_EDGE_NODES,
  threats = ACCURATE_CTI_THREAT_LOCATIONS,
  subseaCables = GLOBAL_SUBSEA_CABLES,
  satellites = GLOBAL_SATELLITE_FLEET,
  jammingZones = GLOBAL_SATELLITE_JAMMING_ZONES,
  selectedNode = null,
  onSelectNode,
  onSelectEdgeNode,
  onSelectThreat,
  onSelectCable,
  onSelectJammingZone,
  onSwitchMode,
}) => {
  const handleSelectNode = onSelectEdgeNode || onSelectNode || (() => {});
  const [apiKey, setApiKey] = useState<string>(
    (import.meta.env.VITE_GOOGLE_MAPS_API_KEY as string) || ''
  );
  const [keyChecked, setKeyChecked] = useState<boolean>(
    Boolean(import.meta.env.VITE_GOOGLE_MAPS_API_KEY)
  );
  const [mapType, setMapType] = useState<'hybrid' | 'satellite' | 'roadmap'>('hybrid');
  const [activeInfoWindowNode, setActiveInfoWindowNode] = useState<CriticalInfrastructureNode | null>(selectedNode);
  const [activeThreatMarker, setActiveThreatMarker] = useState<GeoThreatPoint | null>(null);
  const [activeJammingMarker, setActiveJammingMarker] = useState<SatelliteVulnerabilityZone | null>(null);
  const [activeStationMarker, setActiveStationMarker] = useState<MajorInfrastructureStation | null>(null);
  const [activeFaultMarker, setActiveFaultMarker] = useState<SeismicFaultZone | null>(null);
  const [activeSatelliteMarker, setActiveSatelliteMarker] = useState<SatelliteAsset | null>(null);
  const [showSubseaLayer, setShowSubseaLayer] = useState<boolean>(true);
  const [showSatUplinks, setShowSatUplinks] = useState<boolean>(true);
  const [showJammingLayer, setShowJammingLayer] = useState<boolean>(true);
  const [showSeismicLayer, setShowSeismicLayer] = useState<boolean>(true);
  const [showStationsLayer, setShowStationsLayer] = useState<boolean>(true);

  // Fetch API key from backend if not present in client env
  useEffect(() => {
    if (!apiKey) {
      fetch('/api/config/maps-key')
        .then(res => res.json())
        .then(data => {
          if (data && data.apiKey) {
            setApiKey(data.apiKey);
          }
        })
        .catch(err => console.warn('Could not fetch maps API key from proxy:', err))
        .finally(() => setKeyChecked(true));
    }
  }, [apiKey]);

  useEffect(() => {
    if (selectedNode) {
      setActiveInfoWindowNode(selectedNode);
    }
  }, [selectedNode]);

  return (
    <div className="flex flex-col w-full bg-slate-950 rounded-xl overflow-hidden border border-slate-800">
      {/* Docked Top Controls Bar (Unobstructed Map Viewport) */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-900/95 border-b border-slate-800 px-3 py-2 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-2">
          <div className="flex items-center gap-1.5 text-cyan-300 font-semibold pr-2 border-r border-slate-800">
            <Satellite className="w-3.5 h-3.5 text-cyan-400" />
            <span>Google Maps Satellite</span>
          </div>

          {/* Map Type Switcher */}
          <div className="flex items-center gap-1 bg-slate-950 border border-slate-800 rounded-lg p-0.5">
            <button
              type="button"
              onClick={() => setMapType('hybrid')}
              className={`px-2 py-1 rounded transition-colors whitespace-nowrap ${
                mapType === 'hybrid' ? 'bg-cyan-500 text-slate-950 font-bold' : 'text-slate-300 hover:text-white'
              }`}
            >
              Hybrid
            </button>
            <button
              type="button"
              onClick={() => setMapType('satellite')}
              className={`px-2 py-1 rounded transition-colors whitespace-nowrap ${
                mapType === 'satellite' ? 'bg-cyan-500 text-slate-950 font-bold' : 'text-slate-300 hover:text-white'
              }`}
            >
              Satellite
            </button>
            <button
              type="button"
              onClick={() => setMapType('roadmap')}
              className={`px-2 py-1 rounded transition-colors whitespace-nowrap ${
                mapType === 'roadmap' ? 'bg-cyan-500 text-slate-950 font-bold' : 'text-slate-300 hover:text-white'
              }`}
            >
              Terrain
            </button>
          </div>

          {/* Layer Toggles */}
          <button
            type="button"
            onClick={() => setShowSubseaLayer(!showSubseaLayer)}
            className={`px-2 py-1 rounded border transition-colors flex items-center gap-1 whitespace-nowrap ${
              showSubseaLayer ? 'bg-emerald-950/80 border-emerald-700 text-emerald-300' : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Anchor className="w-3 h-3" />
            <span>Cables ({subseaCables.length})</span>
          </button>

          <button
            type="button"
            onClick={() => setShowSatUplinks(!showSatUplinks)}
            className={`px-2 py-1 rounded border transition-colors flex items-center gap-1 whitespace-nowrap ${
              showSatUplinks ? 'bg-purple-950/80 border-purple-700 text-purple-300' : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Radio className="w-3 h-3" />
            <span>SATCOM ({satellites.length})</span>
          </button>

          <button
            type="button"
            onClick={() => setShowJammingLayer(!showJammingLayer)}
            className={`px-2 py-1 rounded border transition-colors flex items-center gap-1 whitespace-nowrap ${
              showJammingLayer ? 'bg-rose-950/80 border-rose-700 text-rose-300' : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
            title="Toggle Satellite Vulnerability & Electronic Warfare Signal Jamming Zones"
          >
            <ShieldAlert className="w-3 h-3 text-rose-400" />
            <span>Jamming ({jammingZones.length})</span>
          </button>

          <button
            type="button"
            onClick={() => setShowSeismicLayer(!showSeismicLayer)}
            className={`px-2 py-1 rounded border transition-colors flex items-center gap-1 whitespace-nowrap ${
              showSeismicLayer ? 'bg-amber-950/80 border-amber-700 text-amber-300' : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
            title="Toggle Undersea Seismic Fault Zones & Cable Degradation Risks"
          >
            <Waves className="w-3 h-3 text-amber-400" />
            <span>Seismic ({GLOBAL_SEISMIC_FAULT_ZONES.length})</span>
          </button>

          <button
            type="button"
            onClick={() => setShowStationsLayer(!showStationsLayer)}
            className={`px-2 py-1 rounded border transition-colors flex items-center gap-1 whitespace-nowrap ${
              showStationsLayer ? 'bg-purple-950/80 border-purple-700 text-purple-300' : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
            title="Toggle Submarine Cable Landing Stations & Satellite Earth Teleports"
          >
            <Server className="w-3 h-3 text-purple-400" />
            <span>Stations ({MAJOR_INFRASTRUCTURE_STATIONS.length})</span>
          </button>
        </div>

        <a
          href="https://earth.google.com/web/"
          target="_blank"
          rel="noopener noreferrer"
          className="px-2.5 py-1 text-xs font-mono font-medium rounded-lg bg-slate-950 border border-slate-800 text-cyan-300 hover:text-white hover:border-cyan-600 flex items-center gap-1.5 transition-colors whitespace-nowrap"
        >
          <span>Google Earth</span>
          <ExternalLink className="w-3 h-3" />
        </a>
      </div>

      {/* Main Map Viewport (500px Unobstructed Height) */}
      <div className="relative w-full h-[500px] bg-slate-950">
        {!apiKey ? (
          <div className="w-full h-full flex items-center justify-center p-6 bg-slate-950">
            <div className="max-w-lg w-full bg-slate-900 border border-slate-800 rounded-xl p-6 text-center space-y-4">
              <div className="w-11 h-11 rounded-xl bg-cyan-950 border border-cyan-800 text-cyan-400 flex items-center justify-center mx-auto">
                <Satellite className="w-5 h-5" />
              </div>
              <div className="space-y-1.5">
                <h3 className="text-sm font-bold text-slate-100">
                  {keyChecked ? 'Google Maps Platform API Key Not Configured' : 'Checking Google Maps Platform Configuration...'}
                </h3>
                <p className="text-xs text-slate-400 leading-relaxed">
                  Satellite raster tiles require <code className="font-mono text-cyan-300">VITE_GOOGLE_MAPS_API_KEY</code> in the environment. All interactive geospatial overlays ({edgeNodes.length} edge nodes, {subseaCables.length} subsea cables, {satellites.length} satellites, and {threats.length} APT clusters) are available right now in our local vector cartography engines with zero API key required.
                </p>
              </div>
              {onSwitchMode && (
                <div className="flex flex-wrap items-center justify-center gap-2 pt-2">
                  <button
                    type="button"
                    onClick={() => onSwitchMode('2d_map')}
                    className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold transition-colors"
                  >
                    Open 2D Natural Earth Map
                  </button>
                  <button
                    type="button"
                    onClick={() => onSwitchMode('d3_globe')}
                    className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-medium transition-colors"
                  >
                    Open 3D d3-globe
                  </button>
                  <button
                    type="button"
                    onClick={() => onSwitchMode('3d_webgl')}
                    className="px-3.5 py-2 rounded-lg bg-slate-800 hover:bg-slate-700 text-slate-100 border border-slate-700 text-xs font-medium transition-colors"
                  >
                    Open 3D WebGL Globe
                  </button>
                </div>
              )}
            </div>
          </div>
        ) : (
      /* Actual Google Maps Rendering */
      <APIProvider apiKey={apiKey}>
        <div style={{ width: '100%', height: '100%' }}>
          <Map
            defaultCenter={{ lat: 25.0, lng: 10.0 }}
            defaultZoom={2}
            gestureHandling="greedy"
            disableDefaultUI={false}
            mapTypeId={mapType}
            mapId="DEMO_MAP_ID"
            // Mandatory internal usage attribution per Google Maps Platform specifications
            internalUsageAttributionIds={['gmp_mcp_codeassist_v1_aistudio']}
            style={{ width: '100%', height: '100%' }}
          >
            {/* Live Polylines for Subsea Cables, Seismic Segments & SATCOM Beams */}
            <MapInfrastructureOverlays
              subseaCables={subseaCables}
              satellites={satellites}
              showSubseaLayer={showSubseaLayer}
              showSeismicLayer={showSeismicLayer}
              showSatUplinks={showSatUplinks}
              onSelectCable={onSelectCable}
            />

            {/* 1. Critical Infrastructure Edge Nodes (Enlarged High-Contrast Markers + Labels) */}
            {edgeNodes.map((node) => {
              const isSelected = activeInfoWindowNode?.id === node.id;
              const isCritical = node.threatLevel === 'CRITICAL';
              const pinColor = isCritical ? '#ef4444' : node.threatLevel === 'HIGH' ? '#f59e0b' : '#06b6d4';

              return (
                <AdvancedMarker
                  key={node.id}
                  position={{ lat: node.lat, lng: node.lng }}
                  onClick={() => {
                    setActiveInfoWindowNode(node);
                    setActiveThreatMarker(null);
                    setActiveSatelliteMarker(null);
                    handleSelectNode(node);
                  }}
                  title={`${node.name} (${node.facilityType})`}
                >
                  <div className="flex flex-col items-center cursor-pointer group">
                    <Pin
                      background={pinColor}
                      borderColor="#ffffff"
                      glyphColor="#ffffff"
                      scale={isSelected ? 1.45 : 1.2}
                    />
                    <span className="mt-0.5 px-1.5 py-0.5 rounded bg-slate-950/95 border border-cyan-400/80 text-[10px] font-mono font-bold text-white shadow-lg whitespace-nowrap">
                      {node.name.split(' ')[0]}
                    </span>
                  </div>
                </AdvancedMarker>
              );
            })}

            {/* 2. CTI Ingress Threat Cluster Vectors (Enlarged Luminous Beacons) */}
            {threats.map((threat) => {
              const isCrit = threat.severity === 'critical';
              return (
                <AdvancedMarker
                  key={threat.id}
                  position={{ lat: threat.lat, lng: threat.lng }}
                  onClick={() => {
                    setActiveThreatMarker(threat);
                    setActiveInfoWindowNode(null);
                    setActiveSatelliteMarker(null);
                    if (onSelectThreat) onSelectThreat(threat);
                  }}
                  title={`[THREAT VECTOR] ${threat.aptGroup} - ${threat.primaryTarget}`}
                >
                  <div className="relative cursor-pointer group flex flex-col items-center">
                    <div className="relative flex items-center justify-center">
                      <div className={`w-6 h-6 rounded-full border-2 border-white flex items-center justify-center shadow-[0_0_16px_rgba(239,68,68,0.9)] ${
                        isCrit ? 'bg-red-600' : 'bg-amber-500'
                      }`}>
                        <ShieldAlert className="w-3.5 h-3.5 text-white" />
                      </div>
                      <div className={`absolute -inset-1.5 rounded-full ${
                        isCrit ? 'bg-red-500/45' : 'bg-amber-500/35'
                      } animate-ping`} />
                    </div>
                    <span className="mt-1 px-1.5 py-0.5 rounded bg-red-950/95 border border-red-400 text-[9.5px] font-mono font-bold text-red-100 shadow-md whitespace-nowrap">
                      {threat.name}
                    </span>
                  </div>
                </AdvancedMarker>
              );
            })}

            {/* 2b. Orbiting Satellite Constellation Assets (High-Contrast Spacecraft Markers) */}
            {showSatUplinks && satellites.map((sat) => {
              const satLat = Math.max(-72, Math.min(72, sat.downlinkTarget.lat + 8));
              const satLng = sat.downlinkTarget.lng + (sat.orbitType === 'LEO' ? 6 : -10);
              const isSelected = activeSatelliteMarker?.id === sat.id;

              return (
                <AdvancedMarker
                  key={sat.id}
                  position={{ lat: satLat, lng: satLng }}
                  onClick={() => {
                    setActiveSatelliteMarker(sat);
                    setActiveInfoWindowNode(null);
                    setActiveThreatMarker(null);
                    setActiveJammingMarker(null);
                    setActiveStationMarker(null);
                    setActiveFaultMarker(null);
                  }}
                  title={`[SATELLITE] ${sat.name} (${sat.orbitType} ${sat.altitudeKm}km)`}
                >
                  <div className="relative cursor-pointer group flex flex-col items-center">
                    <div className="relative flex items-center justify-center">
                      <div
                        className="w-9 h-9 rounded-full border-2 border-white flex items-center justify-center shadow-xl"
                        style={{
                          backgroundColor: '#0f172a',
                          boxShadow: `0 0 18px ${sat.colorHex}`
                        }}
                      >
                        <Satellite className="w-4.5 h-4.5" style={{ color: sat.colorHex }} />
                      </div>
                      <div
                        className="absolute -inset-2 rounded-full border-2 animate-ping"
                        style={{ borderColor: sat.colorHex, animationDuration: sat.threatLevel === 'CRITICAL' ? '1.1s' : '2.2s' }}
                      />
                    </div>
                    <span
                      className={`mt-1 px-1.5 py-0.5 rounded bg-slate-950/95 border text-[9.5px] font-mono font-bold text-white shadow-lg whitespace-nowrap ${
                        isSelected ? 'ring-2 ring-cyan-400' : ''
                      }`}
                      style={{ borderColor: sat.colorHex }}
                    >
                      {sat.name.split(' ')[0]} · {sat.orbitType}
                    </span>
                  </div>
                </AdvancedMarker>
              );
            })}

            {/* 3. Satellite Vulnerability & Electronic Warfare Jamming Zones */}
            {showJammingLayer && jammingZones.map((zone) => {
              const isCrit = zone.severity === 'CRITICAL';
              return (
                <AdvancedMarker
                  key={zone.id}
                  position={{ lat: zone.lat, lng: zone.lng }}
                  onClick={() => {
                    setActiveJammingMarker(zone);
                    setActiveInfoWindowNode(null);
                    setActiveThreatMarker(null);
                    setActiveSatelliteMarker(null);
                    if (onSelectJammingZone) onSelectJammingZone(zone);
                  }}
                  title={`[EW JAMMING ZONE] ${zone.name} (${zone.interferenceType})`}
                >
                  <div className="relative cursor-pointer group flex flex-col items-center">
                    <div className="relative flex items-center justify-center">
                      <div className={`w-9 h-9 rounded-full border-2 ${
                        isCrit ? 'border-rose-300 bg-rose-950/95 shadow-[0_0_18px_#f43f5e]' : 'border-amber-300 bg-amber-950/95 shadow-[0_0_18px_#f59e0b]'
                      } flex items-center justify-center text-white animate-pulse`}>
                        <Radio className="w-4.5 h-4.5 text-white" />
                      </div>
                      <div className={`absolute -inset-2.5 rounded-full border-2 border-dashed ${
                        isCrit ? 'border-rose-400/80' : 'border-amber-400/80'
                      } animate-spin`} style={{ animationDuration: '8s' }} />
                    </div>
                    <span className="mt-1 px-1.5 py-0.5 rounded bg-rose-950/95 border border-amber-400 text-[9.5px] font-mono font-bold text-amber-200 shadow-lg whitespace-nowrap">
                      EW JAM: {zone.name.split(' ')[0]}
                    </span>
                  </div>
                </AdvancedMarker>
              );
            })}

            {/* InfoWindow for Selected Critical Infrastructure Edge Node */}
            {activeInfoWindowNode && (
              <InfoWindow
                position={{ lat: activeInfoWindowNode.lat, lng: activeInfoWindowNode.lng }}
                onCloseClick={() => setActiveInfoWindowNode(null)}
              >
                <div className="p-1 max-w-xs text-slate-900 font-sans space-y-2">
                  <div className="flex items-start justify-between gap-2 border-b pb-1.5">
                    <div>
                      <div className="font-bold text-xs text-slate-900 leading-tight">
                        {activeInfoWindowNode.name}
                      </div>
                      <div className="text-[10px] text-cyan-700 font-mono font-semibold">
                        {activeInfoWindowNode.facilityType} · {activeInfoWindowNode.countryCode}
                      </div>
                    </div>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold font-mono uppercase ${
                      activeInfoWindowNode.threatLevel === 'CRITICAL'
                        ? 'bg-red-100 text-red-700'
                        : 'bg-amber-100 text-amber-800'
                    }`}>
                      {activeInfoWindowNode.threatLevel}
                    </span>
                  </div>

                  <div className="text-[10px] space-y-1 font-mono text-slate-700 bg-slate-50 p-2 rounded border border-slate-200">
                    <div><strong>GPS Coords:</strong> {activeInfoWindowNode.lat.toFixed(4)}° N, {activeInfoWindowNode.lng.toFixed(4)}° E</div>
                    <div><strong>BGP Routing:</strong> {activeInfoWindowNode.bgpAsn}</div>
                    <div><strong>Peak Ingress:</strong> {activeInfoWindowNode.peakThroughputTbps} Tbps</div>
                    <div><strong>Anomaly Delta:</strong> <span className="text-red-600 font-bold">{activeInfoWindowNode.anomalyDelta > 0 ? `+${activeInfoWindowNode.anomalyDelta}` : activeInfoWindowNode.anomalyDelta}%</span></div>
                    <div><strong>ZTNA Policy:</strong> {activeInfoWindowNode.ztnaEnforced ? 'ENFORCED (Strict)' : 'DEGRADED / BYPASS'}</div>
                  </div>

                  {activeInfoWindowNode.connectedCables.length > 0 && (
                    <div className="text-[10px]">
                      <span className="font-bold text-slate-800">Connected Subsea Fibers:</span>
                      <div className="flex flex-wrap gap-1 mt-0.5">
                        {activeInfoWindowNode.connectedCables.map((c, i) => (
                          <span key={i} className="px-1.5 py-0.5 rounded bg-blue-50 text-blue-700 border border-blue-200 text-[9px] font-mono">
                            {c}
                          </span>
                        ))}
                      </div>
                    </div>
                  )}

                  <div className="text-[10px] text-red-700 bg-red-50 p-1.5 rounded border border-red-200">
                    <strong className="block">Active Cyber Ingress:</strong>
                    {activeInfoWindowNode.activeAttacks.join(' · ')}
                  </div>
                </div>
              </InfoWindow>
            )}

            {/* InfoWindow for Active Jamming Zone Marker */}
            {activeJammingMarker && (
              <InfoWindow
                position={{ lat: activeJammingMarker.lat, lng: activeJammingMarker.lng }}
                onCloseClick={() => setActiveJammingMarker(null)}
              >
                <div className="p-1.5 max-w-xs text-slate-900 font-sans space-y-2">
                  <div className="flex items-start justify-between gap-2 border-b pb-1">
                    <div>
                      <div className="text-[9px] font-bold text-rose-700 font-mono uppercase">
                        [SATELLITE JAMMING ZONE]
                      </div>
                      <div className="font-bold text-xs text-slate-900">
                        {activeJammingMarker.name}
                      </div>
                    </div>
                    <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold font-mono uppercase ${
                      activeJammingMarker.severity === 'CRITICAL' ? 'bg-red-100 text-red-800' : 'bg-amber-100 text-amber-800'
                    }`}>
                      {activeJammingMarker.severity}
                    </span>
                  </div>

                  <div className="text-[10px] font-mono space-y-1 bg-slate-50 p-2 rounded border border-slate-200 text-slate-700">
                    <div><strong>Interference:</strong> <span className="text-amber-700 font-semibold">{activeJammingMarker.interferenceType}</span></div>
                    <div><strong>Radius / Power:</strong> {activeJammingMarker.radiusKm} km · {activeJammingMarker.intensityDbmPerHz} dBm/Hz</div>
                    <div><strong>Constellations:</strong> {activeJammingMarker.affectedConstellations.join(', ')}</div>
                    <div><strong>Reported:</strong> {activeJammingMarker.reportedSince} ({activeJammingMarker.activeEmittersCount} emitters)</div>
                  </div>

                  <div className="text-[10px] text-rose-800 bg-rose-50 p-2 rounded border border-rose-200">
                    <strong>Correlated XDR Telemetry Impact:</strong>
                    <p className="mt-0.5 text-[9.5px] leading-tight">{activeJammingMarker.correlatedTelemetryImpact}</p>
                  </div>

                  <div className="text-[9.5px] text-slate-600 border-t pt-1">
                    <strong>Remediation:</strong> {activeJammingMarker.mitigationRecommendation}
                  </div>
                </div>
              </InfoWindow>
            )}

            {/* InfoWindow for Active Threat Marker */}
            {activeThreatMarker && (
              <InfoWindow
                position={{ lat: activeThreatMarker.lat, lng: activeThreatMarker.lng }}
                onCloseClick={() => setActiveThreatMarker(null)}
              >
                <div className="p-1 max-w-xs text-slate-900 font-sans space-y-1.5">
                  <div className="flex items-center justify-between border-b pb-1">
                    <span className="font-bold text-xs text-red-600 font-mono">
                      [THREAT APT CLUSTER]
                    </span>
                    <span className="text-[9px] font-bold bg-red-100 text-red-800 px-1.5 py-0.5 rounded font-mono uppercase">
                      {activeThreatMarker.severity}
                    </span>
                  </div>
                  <div className="font-bold text-xs text-slate-900">
                    {activeThreatMarker.aptGroup} ({activeThreatMarker.name}, {activeThreatMarker.countryCode})
                  </div>
                  <div className="text-[10px] text-slate-600 font-mono space-y-0.5">
                    <div>Targeting: <strong>{activeThreatMarker.primaryTarget}</strong></div>
                    <div>Recent Ingress IP: <span className="text-cyan-700">{activeThreatMarker.recentIp}</span></div>
                    <div>Packet Rate: {(activeThreatMarker.velocityPps / 1000).toFixed(1)}k pps</div>
                    <div>Risk Score: {activeThreatMarker.riskScore}/100</div>
                  </div>
                </div>
              </InfoWindow>
            )}

            {/* 4. Major Submarine Cable Landing Stations & Satellite Earth Teleports (Enlarged + Labeled) */}
            {showStationsLayer && MAJOR_INFRASTRUCTURE_STATIONS.map((station) => {
              const isSelected = activeStationMarker?.id === station.id;
              const isLanding = station.type === 'SUBSEA_LANDING_STATION';
              const isAlert = station.connectionStatus === 'SEISMIC_ALERT';

              return (
                <AdvancedMarker
                  key={station.id}
                  position={{ lat: station.lat, lng: station.lng }}
                  onClick={() => {
                    setActiveStationMarker(station);
                    setActiveInfoWindowNode(null);
                    setActiveThreatMarker(null);
                    setActiveJammingMarker(null);
                    setActiveFaultMarker(null);
                    setActiveSatelliteMarker(null);
                  }}
                  title={`[STATION] ${station.name} (${station.rttLatencyMs}ms)`}
                >
                  <div className="relative cursor-pointer group flex flex-col items-center">
                    <div className="relative flex items-center justify-center">
                      <div className={`w-8 h-8 rounded-full border-2 ${
                        isAlert
                          ? 'border-rose-300 bg-rose-950/95 shadow-[0_0_16px_#f43f5e]'
                          : isLanding
                          ? 'border-emerald-300 bg-emerald-950/95 shadow-[0_0_16px_#10b981]'
                          : 'border-purple-300 bg-purple-950/95 shadow-[0_0_16px_#a855f7]'
                      } flex items-center justify-center text-white font-bold`}>
                        {isLanding ? <Anchor className="w-4 h-4 text-emerald-200" /> : <Server className="w-4 h-4 text-purple-200" />}
                      </div>
                      {isSelected && (
                        <div className="absolute -inset-1.5 rounded-full border-2 border-cyan-400 animate-ping" />
                      )}
                    </div>
                    <span className={`mt-1 px-1.5 py-0.5 rounded bg-slate-950/95 border text-[9px] font-mono font-bold shadow-md whitespace-nowrap ${
                      isLanding ? 'border-emerald-400 text-emerald-200' : 'border-purple-400 text-purple-200'
                    }`}>
                      {station.city.split(' ')[0]} · {station.rttLatencyMs}ms
                    </span>
                  </div>
                </AdvancedMarker>
              );
            })}

            {/* 5. Undersea Seismic Fault Zones & Epicenters (Enlarged + Labeled) */}
            {showSeismicLayer && GLOBAL_SEISMIC_FAULT_ZONES.map((fault) => {
              const isCrit = fault.riskLevel === 'CRITICAL';

              return (
                <AdvancedMarker
                  key={fault.id}
                  position={{ lat: fault.lat, lng: fault.lng }}
                  onClick={() => {
                    setActiveFaultMarker(fault);
                    setActiveInfoWindowNode(null);
                    setActiveThreatMarker(null);
                    setActiveJammingMarker(null);
                    setActiveStationMarker(null);
                    setActiveSatelliteMarker(null);
                  }}
                  title={`[SEISMIC FAULT] ${fault.name} (M ${fault.simulatedMagnitude})`}
                >
                  <div className="relative cursor-pointer group flex flex-col items-center">
                    <div className="relative flex items-center justify-center">
                      <div className={`w-8 h-8 rounded-full border-2 ${
                        isCrit ? 'border-red-300 bg-red-950/95 shadow-[0_0_16px_#ef4444]' : 'border-amber-300 bg-amber-950/95 shadow-[0_0_16px_#f59e0b]'
                      } flex items-center justify-center text-white font-bold animate-pulse`}>
                        <Waves className="w-4 h-4 text-white" />
                      </div>
                      <div className="absolute -inset-2 rounded-full border-2 border-dashed border-red-400/80 animate-spin" style={{ animationDuration: '6s' }} />
                    </div>
                    <span className="mt-1 px-1.5 py-0.5 rounded bg-red-950/95 border border-red-400 text-[9px] font-mono font-bold text-red-100 shadow-md whitespace-nowrap">
                      M{fault.simulatedMagnitude} {fault.name.split(' ')[0]}
                    </span>
                  </div>
                </AdvancedMarker>
              );
            })}

            {/* InfoWindow for Selected Satellite Asset */}
            {activeSatelliteMarker && (
              <InfoWindow
                position={{
                  lat: Math.max(-72, Math.min(72, activeSatelliteMarker.downlinkTarget.lat + 8)),
                  lng: activeSatelliteMarker.downlinkTarget.lng + (activeSatelliteMarker.orbitType === 'LEO' ? 6 : -10)
                }}
                onCloseClick={() => setActiveSatelliteMarker(null)}
              >
                <div className="p-1.5 max-w-xs text-slate-900 font-sans space-y-1.5">
                  <div className="flex items-center justify-between border-b pb-1">
                    <span className="font-bold text-xs text-cyan-700 font-mono">
                      [{activeSatelliteMarker.orbitType} SPACECRAFT]
                    </span>
                    <span className="text-[9px] font-bold bg-cyan-100 text-cyan-800 px-1.5 py-0.5 rounded font-mono uppercase">
                      {activeSatelliteMarker.threatLevel}
                    </span>
                  </div>
                  <div className="font-bold text-xs text-slate-900">{activeSatelliteMarker.name}</div>
                  <div className="text-[10px] text-slate-600 font-mono space-y-0.5">
                    <div>Constellation: <strong>{activeSatelliteMarker.constellation}</strong></div>
                    <div>Altitude: {activeSatelliteMarker.altitudeKm.toLocaleString()} km · {activeSatelliteMarker.inclinationDeg}° incl.</div>
                    <div>Downlink Hub: <strong>{activeSatelliteMarker.downlinkTarget.city}</strong></div>
                    <div>RF Bands: {activeSatelliteMarker.frequencyBands.join(', ')}</div>
                  </div>
                </div>
              </InfoWindow>
            )}

            {/* InfoWindow for Selected Station Marker */}
            {activeStationMarker && (
              <InfoWindow
                position={{ lat: activeStationMarker.lat, lng: activeStationMarker.lng }}
                onCloseClick={() => setActiveStationMarker(null)}
              >
                <div className="p-1 max-w-xs text-slate-900 font-sans space-y-1.5">
                  <div className="flex items-center justify-between border-b pb-1">
                    <span className="font-bold text-xs text-purple-700 font-mono">
                      {activeStationMarker.type === 'SUBSEA_LANDING_STATION' ? '[CABLE LANDING HUB]' : '[SATELLITE TELEPORT]'}
                    </span>
                    <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded font-mono uppercase ${
                      activeStationMarker.connectionStatus === 'SEISMIC_ALERT' ? 'bg-red-100 text-red-800' : 'bg-emerald-100 text-emerald-800'
                    }`}>
                      {activeStationMarker.connectionStatus.replace('_', ' ')}
                    </span>
                  </div>
                  <div className="font-bold text-xs text-slate-900 leading-tight">
                    {activeStationMarker.name}
                  </div>
                  <div className="text-[10px] text-slate-600 font-mono space-y-0.5">
                    <div>Facility: <strong>{activeStationMarker.facilityName}</strong></div>
                    <div>Location: {activeStationMarker.city}, {activeStationMarker.country}</div>
                    <div>Core Transit Latency: <strong className="text-cyan-700">{activeStationMarker.rttLatencyMs} ms</strong></div>
                    <div>Operator: {activeStationMarker.operator}</div>
                    <div>Connected: {activeStationMarker.connectedSystems.slice(0, 2).join(', ')}</div>
                  </div>
                </div>
              </InfoWindow>
            )}

            {/* InfoWindow for Selected Seismic Fault Marker */}
            {activeFaultMarker && (
              <InfoWindow
                position={{ lat: activeFaultMarker.lat, lng: activeFaultMarker.lng }}
                onCloseClick={() => setActiveFaultMarker(null)}
              >
                <div className="p-1 max-w-xs text-slate-900 font-sans space-y-1.5">
                  <div className="flex items-center justify-between border-b pb-1">
                    <span className="font-bold text-xs text-red-600 font-mono">
                      [UNDERSEA FAULT ZONE]
                    </span>
                    <span className="text-[9px] font-bold bg-red-100 text-red-800 px-1.5 py-0.5 rounded font-mono">
                      M {activeFaultMarker.simulatedMagnitude} Richter
                    </span>
                  </div>
                  <div className="font-bold text-xs text-slate-900 leading-tight">
                    {activeFaultMarker.name}
                  </div>
                  <div className="text-[10px] text-slate-600 font-mono space-y-0.5">
                    <div>Depth: {activeFaultMarker.depthKm} km · Strain: {activeFaultMarker.seismicStrainStatus}</div>
                    <div>Projected Loss: <strong className="text-red-600">{activeFaultMarker.projectedPacketLossPct}% Discard</strong></div>
                    <div>Affected Cables: {activeFaultMarker.associatedSubseaCables.join(', ')}</div>
                    <div className="text-[9px] text-slate-500 font-sans pt-1 border-t">{activeFaultMarker.geologicalDescription}</div>
                  </div>
                </div>
              </InfoWindow>
            )}
          </Map>
        </div>
      </APIProvider>
        )}
      </div>

      {/* Docked Bottom Subsea Cable Legend */}
      <div className="flex flex-wrap items-center justify-between gap-2 bg-slate-900/95 border-t border-slate-800 px-3 py-2 text-xs font-mono text-slate-300">
        <div className="flex items-center gap-3">
          <div className="flex items-center gap-1.5 text-emerald-400">
            <Anchor className="w-3.5 h-3.5" />
            <span className="font-bold">Subsea Fiber Grid:</span>
          </div>
          <div className="flex flex-wrap items-center gap-2 text-[11px] text-slate-400">
            {subseaCables.slice(0, 4).map(cable => (
              <button
                key={cable.id}
                type="button"
                onClick={() => onSelectCable && onSelectCable(cable)}
                className="hover:text-cyan-300 transition-colors underline flex items-center gap-1"
                title={`${cable.name} (${cable.capacityTbps} Tbps, ${cable.lengthKm} km)`}
              >
                <span>{cable.name.split(' ')[0]} ({cable.capacityTbps}T)</span>
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-3 text-[11px] text-slate-400 tabular-nums">
          <span>Edge Nodes: <strong className="text-cyan-400">{edgeNodes.length}</strong></span>
          <span aria-hidden="true">·</span>
          <span>Threat Clusters: <strong className="text-rose-400">{threats.length}</strong></span>
          <span aria-hidden="true">·</span>
          <span>{apiKey ? 'Satellite Layer Active' : 'Local Vector Mode Recommended'}</span>
        </div>
      </div>
    </div>
  );
};
