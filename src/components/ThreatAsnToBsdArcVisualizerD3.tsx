import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Activity,
  Check,
  Copy,
  Crosshair,
  Download,
  Filter,
  Globe,
  Network,
  RotateCcw,
  Server,
  Shield,
  ShieldAlert,
  Terminal,
  X,
  ZoomIn,
  ZoomOut,
} from 'lucide-react';
import { FirewallNode, ThreatIntelIoc } from '../types/security';
import { factualCountryBorders, factualWorldLand } from '../utils/geoCartography';
import { useI18n } from '../i18n/translations';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

interface ThreatAsnToBsdArcVisualizerD3Props {
  filteredIocs: ThreatIntelIoc[];
  firewalls: FirewallNode[];
  activeAsnFilter: string;
  onSelectAsnFilter: (asn: string) => void;
  onQuarantineIp?: (ip: string) => void;
}

interface BsdDestinationNode {
  id: string;
  name: string;
  osFamily: 'openbsd_pf' | 'freebsd_ipfw' | 'opnsense';
  osLabel: string;
  osVersion: string;
  ip: string;
  city: string;
  countryCode: string;
  lat: number;
  lng: number;
  status: 'enforcing' | 'monitoring' | 'degraded';
  activeRulesCount: number;
  blockedToday: number;
  latencyMs: number;
  tableName: string;
  liveFromFleet: boolean;
}

interface SourceAsnNode {
  asn: string;
  org: string;
  countryCode: string;
  city: string;
  lat: number;
  lng: number;
  iocCount: number;
  criticalCount: number;
  highCount: number;
  maxSeverity: 'critical' | 'high' | 'medium' | 'low';
  avgConfidence: number;
  sampleIps: string[];
  threatActors: string[];
  targetBsdId: string;
}

interface AsnToBsdArc {
  id: string;
  source: SourceAsnNode;
  target: BsdDestinationNode;
  severity: 'critical' | 'high' | 'medium' | 'low';
  iocCount: number;
  volumeGbps: number;
  enforcementAction: 'PF_TABLE_DROP' | 'IPFW_BLACKHOLE' | 'RPKI_INVALID_REJECT';
}

const CITY_GEO_HINTS: Array<{ match: RegExp; city: string; countryCode: string; lat: number; lng: number }> = [
  { match: /ashburn|virginia|us-east/i, city: 'Ashburn, US', countryCode: 'US', lat: 39.04, lng: -77.49 },
  { match: /frankfurt|de-cix|germany/i, city: 'Frankfurt, DE', countryCode: 'DE', lat: 50.11, lng: 8.68 },
  { match: /paris|versailles|france|eu-west/i, city: 'Paris, FR', countryCode: 'FR', lat: 48.86, lng: 2.35 },
  { match: /luxembourg|cjeu/i, city: 'Luxembourg, LU', countryCode: 'LU', lat: 49.61, lng: 6.13 },
  { match: /zurich|switzerland/i, city: 'Zurich, CH', countryCode: 'CH', lat: 47.37, lng: 8.54 },
  { match: /amsterdam|nl|eu-edge/i, city: 'Amsterdam, NL', countryCode: 'NL', lat: 52.37, lng: 4.9 },
  { match: /london|uk|gb/i, city: 'London, UK', countryCode: 'GB', lat: 51.51, lng: -0.13 },
  { match: /singapore|apac/i, city: 'Singapore, SG', countryCode: 'SG', lat: 1.35, lng: 103.82 },
];

const FALLBACK_ASN_COORDS: Record<string, { city: string; countryCode: string; lat: number; lng: number }> = {
  RU: { city: 'Moscow', countryCode: 'RU', lat: 55.76, lng: 37.62 },
  CN: { city: 'Beijing', countryCode: 'CN', lat: 39.9, lng: 116.41 },
  KP: { city: 'Pyongyang', countryCode: 'KP', lat: 39.04, lng: 125.76 },
  IR: { city: 'Tehran', countryCode: 'IR', lat: 35.69, lng: 51.39 },
  VN: { city: 'Hanoi', countryCode: 'VN', lat: 21.03, lng: 105.85 },
  SG: { city: 'Singapore', countryCode: 'SG', lat: 1.35, lng: 103.82 },
  HK: { city: 'Hong Kong', countryCode: 'HK', lat: 22.32, lng: 114.17 },
  UA: { city: 'Kyiv', countryCode: 'UA', lat: 50.45, lng: 30.52 },
  RO: { city: 'Bucharest', countryCode: 'RO', lat: 44.43, lng: 26.1 },
  BG: { city: 'Sofia', countryCode: 'BG', lat: 42.7, lng: 23.32 },
  NL: { city: 'Amsterdam', countryCode: 'NL', lat: 52.37, lng: 4.9 },
  DE: { city: 'Frankfurt', countryCode: 'DE', lat: 50.11, lng: 8.68 },
  US: { city: 'New York', countryCode: 'US', lat: 40.71, lng: -74.01 },
  BR: { city: 'São Paulo', countryCode: 'BR', lat: -23.55, lng: -46.63 },
  IN: { city: 'Mumbai', countryCode: 'IN', lat: 19.08, lng: 72.88 },
  KR: { city: 'Seoul', countryCode: 'KR', lat: 37.57, lng: 126.98 },
};

const SOVEREIGN_BSD_SUPPLEMENTAL_NODES: BsdDestinationNode[] = [
  {
    id: 'fw-obsd-paris-ztbsd',
    name: 'obsd-pf-paris-oiv01',
    osFamily: 'openbsd_pf',
    osLabel: 'OpenBSD PF',
    osVersion: 'OpenBSD 7.6-STABLE (ZeroTrustBSD CE)',
    ip: '198.51.100.14',
    city: 'Paris, FR',
    countryCode: 'FR',
    lat: 48.86,
    lng: 2.35,
    status: 'enforcing',
    activeRulesCount: 248,
    blockedToday: 62840,
    latencyMs: 0.6,
    tableName: '<ztbsd_asn_drop>',
    liveFromFleet: false,
  },
  {
    id: 'fw-obsd-lux-cjeu',
    name: 'obsd-pf-lux-sovereign',
    osFamily: 'openbsd_pf',
    osLabel: 'OpenBSD PF',
    osVersion: 'OpenBSD 7.6 CARP/pfsync HA',
    ip: '198.51.100.28',
    city: 'Luxembourg, LU',
    countryCode: 'LU',
    lat: 49.61,
    lng: 6.13,
    status: 'enforcing',
    activeRulesCount: 192,
    blockedToday: 38910,
    latencyMs: 0.7,
    tableName: '<asn_blackhole>',
    liveFromFleet: false,
  },
  {
    id: 'fw-fbsd-sg-apac',
    name: 'fbsd-ipfw-sg-edge01',
    osFamily: 'freebsd_ipfw',
    osLabel: 'FreeBSD IPFW',
    osVersion: 'FreeBSD 14.1-RELEASE Dummynet',
    ip: '203.0.113.42',
    city: 'Singapore, SG',
    countryCode: 'SG',
    lat: 1.35,
    lng: 103.82,
    status: 'enforcing',
    activeRulesCount: 144,
    blockedToday: 29450,
    latencyMs: 1.1,
    tableName: 'table(10)',
    liveFromFleet: false,
  },
];

const SEVERITY_RANK: Record<'critical' | 'high' | 'medium' | 'low', number> = {
  critical: 4,
  high: 3,
  medium: 2,
  low: 1,
};

function parseAsnFromIoc(ioc: ThreatIntelIoc): { asn: string; org: string } {
  const raw = ioc.geolocation?.asn || '';
  const match = raw.match(/AS\d+/i);
  if (match) {
    const asn = match[0].toUpperCase();
    const org = raw.replace(match[0], '').replace(/^[\s\-·:]+/, '').trim() || ioc.threatActor || 'Unverified Transit AS';
    return { asn, org };
  }
  // Deterministic fallback ASN hash for indicators without explicit ASN tag
  let h = 0;
  for (let i = 0; i < ioc.indicatorValue.length; i += 1) {
    h = (h * 31 + ioc.indicatorValue.charCodeAt(i)) % 59000;
  }
  return {
    asn: `AS${13000 + h}`,
    org: ioc.threatActor || 'External Origin AS',
  };
}

function resolveBsdCoords(fw: FirewallNode): { city: string; countryCode: string; lat: number; lng: number } {
  const haystack = `${fw.location} ${fw.name}`;
  for (const hint of CITY_GEO_HINTS) {
    if (hint.match.test(haystack)) {
      return { city: hint.city, countryCode: hint.countryCode, lat: hint.lat, lng: hint.lng };
    }
  }
  if (fw.type === 'openbsd_pf') {
    return { city: 'Ashburn, US', countryCode: 'US', lat: 39.04, lng: -77.49 };
  }
  if (fw.type === 'freebsd_ipfw') {
    return { city: 'Frankfurt, DE', countryCode: 'DE', lat: 50.11, lng: 8.68 };
  }
  return { city: 'Amsterdam, NL', countryCode: 'NL', lat: 52.37, lng: 4.9 };
}

function haversineApprox(lat1: number, lng1: number, lat2: number, lng2: number): number {
  const dLat = lat2 - lat1;
  const dLng = lng2 - lng1;
  return Math.hypot(dLat, dLng);
}

export const ThreatAsnToBsdArcVisualizerD3: React.FC<ThreatAsnToBsdArcVisualizerD3Props> = ({
  filteredIocs,
  firewalls,
  activeAsnFilter,
  onSelectAsnFilter,
  onQuarantineIp,
}) => {
  const { lang } = useI18n();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomLayerRef = useRef<SVGGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const [projectionType, setProjectionType] = useState<'naturalEarth' | 'equirectangular'>('naturalEarth');
  const [bsdFilter, setBsdFilter] = useState<'all' | 'openbsd_pf' | 'freebsd_ipfw'>('all');
  const [severityFilter, setSeverityFilter] = useState<'all' | 'critical' | 'high_plus'>('all');
  const [selectedBsdId, setSelectedBsdId] = useState<string | null>(null);
  const [hoveredArcId, setHoveredArcId] = useState<string | null>(null);
  const [hoveredAsn, setHoveredAsn] = useState<string | null>(null);
  const [hoveredBsdId, setHoveredBsdId] = useState<string | null>(null);
  const [zoomScale, setZoomScale] = useState<number>(1);
  const [copiedCmdId, setCopiedCmdId] = useState<string | null>(null);
  const [exportNotice, setExportNotice] = useState<boolean>(false);
  const [quarantinedNote, setQuarantinedNote] = useState<string | null>(null);

  // 1. Build Destination OpenBSD / FreeBSD / OPNsense Firewall Nodes from live fleet + sovereign BSD edge relays
  const bsdNodes = useMemo<BsdDestinationNode[]>(() => {
    const fleetBsd = firewalls
      .filter((fw) => fw.type === 'openbsd_pf' || fw.type === 'freebsd_ipfw' || fw.type === 'opnsense')
      .map((fw): BsdDestinationNode => {
        const geo = resolveBsdCoords(fw);
        const osFamily = fw.type === 'openbsd_pf' ? 'openbsd_pf' : fw.type === 'freebsd_ipfw' ? 'freebsd_ipfw' : 'opnsense';
        return {
          id: fw.id,
          name: fw.name,
          osFamily,
          osLabel:
            osFamily === 'openbsd_pf'
              ? 'OpenBSD PF'
              : osFamily === 'freebsd_ipfw'
                ? 'FreeBSD IPFW'
                : 'OPNsense (FreeBSD)',
          osVersion: fw.osVersion,
          ip: fw.ip,
          city: geo.city,
          countryCode: geo.countryCode,
          lat: geo.lat,
          lng: geo.lng,
          status: fw.status,
          activeRulesCount: fw.activeRulesCount,
          blockedToday: fw.blockedToday,
          latencyMs: fw.latencyMs,
          tableName:
            fw.activeDynamicTables?.[0]?.tableName ||
            (osFamily === 'openbsd_pf' ? '<bruteforce>' : 'table(1)'),
          liveFromFleet: true,
        };
      });

    const merged = [...fleetBsd];
    SOVEREIGN_BSD_SUPPLEMENTAL_NODES.forEach((extra) => {
      const alreadyNear = merged.some(
        (n) => n.id === extra.id || (n.countryCode === extra.countryCode && n.osFamily === extra.osFamily)
      );
      if (!alreadyNear) {
        merged.push(extra);
      }
    });

    return merged.filter((node) => {
      if (bsdFilter === 'all') return true;
      if (bsdFilter === 'openbsd_pf') return node.osFamily === 'openbsd_pf';
      return node.osFamily === 'freebsd_ipfw' || node.osFamily === 'opnsense';
    });
  }, [firewalls, bsdFilter]);

  // 2. Aggregate Source ASNs from filteredIocs & map each ASN to its nearest / primary OpenBSD or FreeBSD Firewall Node
  const { sourceAsns, arcs } = useMemo(() => {
    if (bsdNodes.length === 0) {
      return { sourceAsns: [] as SourceAsnNode[], arcs: [] as AsnToBsdArc[] };
    }

    const byAsn = new Map<
      string,
      {
        asn: string;
        org: string;
        countryCode: string;
        city: string;
        lat: number;
        lng: number;
        iocCount: number;
        criticalCount: number;
        highCount: number;
        maxSeverity: 'critical' | 'high' | 'medium' | 'low';
        confidenceSum: number;
        sampleIps: Set<string>;
        threatActors: Set<string>;
      }
    >();

    filteredIocs.forEach((ioc) => {
      if (severityFilter === 'critical' && ioc.severity !== 'critical') return;
      if (severityFilter === 'high_plus' && ioc.severity !== 'critical' && ioc.severity !== 'high') return;

      const { asn, org } = parseAsnFromIoc(ioc);
      const cc = (ioc.geolocation?.countryCode || 'RU').toUpperCase();
      const fallback = FALLBACK_ASN_COORDS[cc] || FALLBACK_ASN_COORDS.RU;
      const lat = typeof ioc.geolocation?.lat === 'number' ? ioc.geolocation.lat : fallback.lat;
      const lng = typeof ioc.geolocation?.lng === 'number' ? ioc.geolocation.lng : fallback.lng;
      const city = ioc.geolocation?.city || fallback.city;

      const existing = byAsn.get(asn);
      if (!existing) {
        byAsn.set(asn, {
          asn,
          org,
          countryCode: cc,
          city,
          lat,
          lng,
          iocCount: 1,
          criticalCount: ioc.severity === 'critical' ? 1 : 0,
          highCount: ioc.severity === 'high' ? 1 : 0,
          maxSeverity: ioc.severity,
          confidenceSum: ioc.confidenceScore,
          sampleIps: new Set(ioc.type === 'IPv4' || ioc.type === 'CIDR' ? [ioc.indicatorValue] : []),
          threatActors: new Set([ioc.threatActor]),
        });
      } else {
        existing.iocCount += 1;
        if (ioc.severity === 'critical') existing.criticalCount += 1;
        if (ioc.severity === 'high') existing.highCount += 1;
        if (SEVERITY_RANK[ioc.severity] > SEVERITY_RANK[existing.maxSeverity]) {
          existing.maxSeverity = ioc.severity;
        }
        existing.confidenceSum += ioc.confidenceScore;
        if (ioc.type === 'IPv4' || ioc.type === 'CIDR') existing.sampleIps.add(ioc.indicatorValue);
        existing.threatActors.add(ioc.threatActor);
      }
    });

    const builtSources: SourceAsnNode[] = [];
    const builtArcs: AsnToBsdArc[] = [];

    Array.from(byAsn.values())
      .sort((a, b) => SEVERITY_RANK[b.maxSeverity] - SEVERITY_RANK[a.maxSeverity] || b.iocCount - a.iocCount)
      .slice(0, 28)
      .forEach((entry, idx) => {
        // Choose primary target BSD node based on geographic proximity + balanced OpenBSD/FreeBSD coverage
        const rankedTargets = [...bsdNodes].sort((n1, n2) => {
          const d1 = haversineApprox(entry.lat, entry.lng, n1.lat, n1.lng);
          const d2 = haversineApprox(entry.lat, entry.lng, n2.lat, n2.lng);
          return d1 - d2;
        });

        // Spread load across top 2 closest BSD gateways so both OpenBSD PF and FreeBSD IPFW nodes receive rich arcs
        const primaryTarget = rankedTargets[idx % Math.min(2, rankedTargets.length)] || rankedTargets[0];
        const sourceNode: SourceAsnNode = {
          asn: entry.asn,
          org: entry.org,
          countryCode: entry.countryCode,
          city: entry.city,
          lat: entry.lat,
          lng: entry.lng,
          iocCount: entry.iocCount,
          criticalCount: entry.criticalCount,
          highCount: entry.highCount,
          maxSeverity: entry.maxSeverity,
          avgConfidence: Math.round(entry.confidenceSum / Math.max(1, entry.iocCount)),
          sampleIps: Array.from(entry.sampleIps).slice(0, 4),
          threatActors: Array.from(entry.threatActors).slice(0, 3),
          targetBsdId: primaryTarget.id,
        };
        builtSources.push(sourceNode);

        builtArcs.push({
          id: `${sourceNode.asn}->${primaryTarget.id}`,
          source: sourceNode,
          target: primaryTarget,
          severity: sourceNode.maxSeverity,
          iocCount: sourceNode.iocCount,
          volumeGbps: Number((0.4 + sourceNode.iocCount * 0.65 + (sourceNode.criticalCount > 0 ? 1.8 : 0.3)).toFixed(1)),
          enforcementAction:
            primaryTarget.osFamily === 'openbsd_pf'
              ? sourceNode.maxSeverity === 'critical'
                ? 'RPKI_INVALID_REJECT'
                : 'PF_TABLE_DROP'
              : 'IPFW_BLACKHOLE',
        });

        // For critical ASNs, also draw a secondary failover sync arc to an alternate BSD OS family node if available
        if (sourceNode.maxSeverity === 'critical' && rankedTargets.length > 1) {
          const altTarget = rankedTargets.find((t) => t.osFamily !== primaryTarget.osFamily) || rankedTargets[1];
          if (altTarget && altTarget.id !== primaryTarget.id) {
            builtArcs.push({
              id: `${sourceNode.asn}->${altTarget.id}`,
              source: sourceNode,
              target: altTarget,
              severity: sourceNode.maxSeverity,
              iocCount: sourceNode.iocCount,
              volumeGbps: Number((0.3 + sourceNode.iocCount * 0.35).toFixed(1)),
              enforcementAction: altTarget.osFamily === 'openbsd_pf' ? 'PF_TABLE_DROP' : 'IPFW_BLACKHOLE',
            });
          }
        }
      });

    return { sourceAsns: builtSources, arcs: builtArcs };
  }, [filteredIocs, bsdNodes, severityFilter]);

  // 3. D3 Geo Projection & Great-Circle Geodesic Path Generator
  const width = 1040;
  const height = 490;

  const { projection, landPath, bordersPath, graticulePath } = useMemo(() => {
    const proj =
      projectionType === 'naturalEarth'
        ? d3.geoNaturalEarth1().scale(190).translate([width / 2, height / 2 + 12])
        : d3.geoEquirectangular().scale(width / (2 * Math.PI)).translate([width / 2, height / 2]);
    const pathGen = d3.geoPath().projection(proj);
    const graticule = d3.geoGraticule10();
    return {
      projection: proj,
      landPath: pathGen(factualWorldLand) || '',
      bordersPath: pathGen(factualCountryBorders) || '',
      graticulePath: pathGen(graticule) || '',
    };
  }, [projectionType]);

  // Compute D3 Great-Circle Geodesic SVG path strings + midpoint control for smooth elevation
  const projectedArcs = useMemo(() => {
    return arcs
      .map((arc) => {
        const p1 = projection([arc.source.lng, arc.source.lat]);
        const p2 = projection([arc.target.lng, arc.target.lat]);
        if (!p1 || !p2) return null;

        // Use d3.geoInterpolate to sample true geodesic great-circle waypoints across the globe
        const interp = d3.geoInterpolate([arc.source.lng, arc.source.lat], [arc.target.lng, arc.target.lat]);
        const steps = 28;
        const pts: Array<[number, number]> = [];
        const distPx = Math.hypot(p2[0] - p1[0], p2[1] - p1[1]);
        const archLift = Math.min(68, Math.max(16, distPx * 0.16));

        for (let i = 0; i <= steps; i += 1) {
          const t = i / steps;
          const coord = interp(t);
          const projected = projection(coord);
          if (!projected) continue;
          // Add subtle parabolic elevation lift so overlapping corridors separate cleanly
          const liftY = Math.sin(t * Math.PI) * archLift;
          pts.push([projected[0], Math.max(12, projected[1] - liftY)]);
        }

        // Guard against antimeridian horizontal wrap artifacts by falling back to quadratic arc when jump > 480px
        let hasWrapJump = false;
        for (let i = 1; i < pts.length; i += 1) {
          if (Math.abs(pts[i][0] - pts[i - 1][0]) > 480) {
            hasWrapJump = true;
            break;
          }
        }

        let pathD = '';
        if (hasWrapJump || pts.length < 2) {
          const mx = (p1[0] + p2[0]) / 2;
          const my = Math.max(16, (p1[1] + p2[1]) / 2 - Math.min(95, distPx * 0.25));
          pathD = `M ${p1[0].toFixed(1)} ${p1[1].toFixed(1)} Q ${mx.toFixed(1)} ${my.toFixed(1)} ${p2[0].toFixed(1)} ${p2[1].toFixed(1)}`;
        } else {
          const lineGen = d3.line<[number, number]>().curve(d3.curveCatmullRom.alpha(0.5));
          pathD = lineGen(pts) || '';
        }

        return {
          arc,
          srcPt: p1,
          dstPt: p2,
          pathD,
          midPt: pts[Math.floor(pts.length / 2)] || [(p1[0] + p2[0]) / 2, (p1[1] + p2[1]) / 2],
        };
      })
      .filter((item): item is NonNullable<typeof item> => item !== null);
  }, [arcs, projection]);

  // 4. Attach D3 Zoom & Pan behavior directly to SVG
  useEffect(() => {
    if (!svgRef.current || !zoomLayerRef.current) return;
    const svgSel = d3.select(svgRef.current);
    const layerSel = d3.select(zoomLayerRef.current);

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([1, 5.5])
      .translateExtent([
        [-120, -80],
        [width + 120, height + 80],
      ])
      .on('zoom', (event: d3.D3ZoomEvent<SVGSVGElement, unknown>) => {
        layerSel.attr('transform', event.transform.toString());
        setZoomScale(Number(event.transform.k.toFixed(2)));
      });

    zoomBehaviorRef.current = zoom;
    svgSel.call(zoom);
    return () => {
      svgSel.on('.zoom', null);
    };
  }, []);

  const handleZoomBy = (factor: number) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(260).call(zoomBehaviorRef.current.scaleBy, factor);
  };

  const handleResetZoom = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current).transition().duration(320).call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
  };

  const selectedBsdNode = useMemo(
    () => bsdNodes.find((n) => n.id === selectedBsdId) || null,
    [bsdNodes, selectedBsdId]
  );

  const selectedBsdInboundArcs = useMemo(
    () => (selectedBsdId ? arcs.filter((a) => a.target.id === selectedBsdId) : []),
    [arcs, selectedBsdId]
  );

  const activeHoveredArc = useMemo(
    () => projectedArcs.find((p) => p.arc.id === hoveredArcId) || null,
    [projectedArcs, hoveredArcId]
  );

  const bsdEnforcementSnippet = useMemo(() => {
    if (!selectedBsdNode) return '';
    const inboundAsns = Array.from(new Set(selectedBsdInboundArcs.map((a) => a.source.asn)));
    const sampleIps = Array.from(
      new Set(selectedBsdInboundArcs.flatMap((a) => a.source.sampleIps))
    ).slice(0, 6);

    if (selectedBsdNode.osFamily === 'openbsd_pf') {
      const ipLines = sampleIps.length > 0 ? sampleIps.join(' ') : '185.220.101.5 91.240.118.172';
      return `# ${selectedBsdNode.name} (${selectedBsdNode.osVersion}) · ${selectedBsdNode.city}
# Inbound Source ASNs (${inboundAsns.length}): ${inboundAsns.join(', ') || 'ALL'}
pfctl -t ${selectedBsdNode.tableName.replace(/[<>]/g, '')} -T add ${ipLines}
# /etc/bgpd.conf (OpenBGPD RPKI + Sovereign ASN Drop)
deny from any source-as { ${inboundAsns.map((a) => a.replace(/^AS/i, '')).join(', ') || '4134'} }
bgpctl reload`;
    }

    const tableNum = selectedBsdNode.tableName.match(/\d+/)?.[0] || '1';
    const ipCmds = (sampleIps.length > 0 ? sampleIps : ['185.220.101.5', '45.154.255.8'])
      .map((ip) => `ipfw table ${tableNum} add ${ip}`)
      .join('\n');
    return `# ${selectedBsdNode.name} (${selectedBsdNode.osVersion}) · ${selectedBsdNode.city}
# Inbound Source ASNs (${inboundAsns.length}): ${inboundAsns.join(', ') || 'ALL'}
${ipCmds}
ipfw add 105 deny log ip from "table(${tableNum})" to any via ix0`;
  }, [selectedBsdNode, selectedBsdInboundArcs]);

  const handleCopySnippet = async (text: string, id: string) => {
    try {
      await navigator.clipboard.writeText(text);
      setCopiedCmdId(id);
      setTimeout(() => setCopiedCmdId(null), 1800);
    } catch {
      // Clipboard fallback ignored
    }
  };

  const handleExportSvg = () => {
    if (!svgRef.current) return;
    const serializer = new XMLSerializer();
    const raw = serializer.serializeToString(svgRef.current);
    const blob = new Blob([raw], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-d3-asn-to-bsd-topology-${new Date().toISOString().slice(0, 10)}.svg`;
    a.click();
    URL.revokeObjectURL(url);
    setExportNotice(true);
    setTimeout(() => setExportNotice(false), 2200);
  };

  const normalizedFilterAsn = activeAsnFilter.trim().toUpperCase();

  return (
    <section
      data-testid="d3-asn-to-bsd-arc-visualizer"
      className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4"
    >
      {/* Header & Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div>
          <div className="flex flex-wrap items-center gap-2">
            <Network className="w-4 h-4 text-emerald-400 shrink-0" />
            <h2 className="text-sm font-bold text-slate-100">
              {lang === 'fr'
                ? 'Visualiseur d’Arcs Géodésiques D3 — ASN Sources → Pare-feu OpenBSD PF / FreeBSD IPFW'
                : 'D3 Geodesic Arc Visualizer — Source ASNs → OpenBSD PF & FreeBSD IPFW Firewall Nodes'}
            </h2>
            <span className="text-[11px] font-mono text-emerald-400 tabular-nums">
              · {sourceAsns.length} {lang === 'fr' ? 'ASN Sources' : 'Source ASNs'} → {bsdNodes.length}{' '}
              {lang === 'fr' ? 'Nœuds BSD' : 'BSD Firewalls'} · {arcs.length} {lang === 'fr' ? 'Arcs' : 'Arcs'}
            </span>
          </div>
          <p className="text-xs text-slate-400 mt-0.5">
            {lang === 'fr'
              ? 'Cliquez sur un ASN source pour filtrer le flux Threat Intel, ou sur un pare-feu OpenBSD/FreeBSD pour isoler ses arcs entrants et générer les commandes pfctl / ipfw / bgpd.'
              : 'Click any Source ASN to filter the Threat Intel Feed directly, or click a destination OpenBSD PF / FreeBSD IPFW node to isolate inbound arcs and generate ready-to-enforce pfctl / ipfw / bgpd rules.'}
          </p>
        </div>

        {/* Interactive Toolbar */}
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono">
          {/* BSD OS Target Filter */}
          <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800">
            {(
              [
                { id: 'all', label: lang === 'fr' ? 'Tous BSD' : 'All BSD' },
                { id: 'openbsd_pf', label: 'OpenBSD PF' },
                { id: 'freebsd_ipfw', label: 'FreeBSD / OPNsense' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => {
                  setBsdFilter(opt.id);
                  setSelectedBsdId(null);
                }}
                className={`px-2 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  bsdFilter === opt.id
                    ? 'bg-emerald-500/20 text-emerald-300 border border-emerald-500/40 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Severity Filter */}
          <div className="inline-flex items-center p-0.5 rounded-lg bg-slate-950 border border-slate-800">
            {(
              [
                { id: 'all', label: lang === 'fr' ? 'Toutes Sév.' : 'All Sev' },
                { id: 'high_plus', label: 'High+' },
                { id: 'critical', label: 'Critical' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setSeverityFilter(opt.id)}
                className={`px-2 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  severityFilter === opt.id
                    ? 'bg-rose-500/20 text-rose-300 border border-rose-500/40 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Projection Toggle */}
          <button
            type="button"
            onClick={() =>
              setProjectionType((prev) => (prev === 'naturalEarth' ? 'equirectangular' : 'naturalEarth'))
            }
            className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
          >
            <Globe className="w-3 h-3 text-cyan-400 shrink-0" />
            <span>{projectionType === 'naturalEarth' ? 'Natural Earth' : 'Equirectangular'}</span>
          </button>

          {/* Zoom Controls */}
          <div className="inline-flex items-center rounded-md bg-slate-950 border border-slate-800 overflow-hidden">
            <button
              type="button"
              onClick={() => handleZoomBy(1.35)}
              title="Zoom In"
              className="px-2 py-1 text-slate-300 hover:bg-slate-800 cursor-pointer"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => handleZoomBy(0.75)}
              title="Zoom Out"
              className="px-2 py-1 text-slate-300 hover:bg-slate-800 border-x border-slate-800 cursor-pointer"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleResetZoom}
              title="Reset Map View"
              className="px-2 py-1 text-slate-300 hover:bg-slate-800 cursor-pointer inline-flex items-center gap-1"
            >
              <RotateCcw className="w-3 h-3" />
              <span className="tabular-nums">{zoomScale.toFixed(1)}x</span>
            </button>
          </div>

          {/* SVG & ArchiMate 3.1 XML Export */}
          <DiagramExportButtons
            svgRef={svgRef}
            filenameBase={`aegiscore_d3_asn_to_bsd_topology_${new Date().toISOString().slice(0, 10)}`}
            svgBackground="#020617"
            svgTitle="D3 Geodesic Arc Visualizer — Source ASNs to OpenBSD PF & FreeBSD IPFW Firewall Nodes"
            testIdPrefix="d3-asn-bsd-export"
            getArchimateModel={(): ArchimateModelSpec => {
              const exportedAsns = sourceAsns.slice(0, 12);
              const exportedBsd = bsdNodes.slice(0, 10);
              const asnIds = new Set(exportedAsns.map((a) => `src-${a.asn.toLowerCase()}`));
              const bsdIds = new Set(exportedBsd.map((b) => `bsd-${b.id}`));
              return {
                modelId: 'd3-asn-to-bsd-geodesic-topology',
                modelName: 'AegisCore Source ASN to OpenBSD/FreeBSD Firewall Arc Topology',
                documentation: `Geodesic threat telemetry topology connecting ${exportedAsns.length} hostile Source ASNs to ${exportedBsd.length} OpenBSD pf / FreeBSD ipfw perimeter firewalls across ${arcs.length} active threat arcs.`,
                viewName: 'Source ASN -> BSD Firewalls Geodesic Topology',
                nodes: [
                  ...exportedAsns.map((asn, i) => ({
                    id: `src-${asn.asn.toLowerCase()}`,
                    name: `${asn.asn} (${asn.countryCode}) — ${asn.org}`,
                    type: 'CommunicationNetwork' as const,
                    documentation: `City: ${asn.city}. ${asn.iocCount} indicators (${asn.criticalCount} critical).`,
                    x: 40,
                    y: 40 + i * 86,
                    w: 260,
                    h: 68,
                    fillRgb:
                      asn.criticalCount > 0
                        ? ([255, 228, 230] as [number, number, number])
                        : ([254, 243, 199] as [number, number, number]),
                    lineRgb:
                      asn.criticalCount > 0
                        ? ([225, 29, 72] as [number, number, number])
                        : ([217, 119, 6] as [number, number, number]),
                    properties: {
                      ASN: asn.asn,
                      Country: asn.countryCode,
                      City: asn.city,
                      IOCs: String(asn.iocCount),
                      CriticalIOCs: String(asn.criticalCount),
                    },
                  })),
                  ...exportedBsd.map((fw, i) => ({
                    id: `bsd-${fw.id}`,
                    name: `${fw.name} (${fw.osLabel} · ${fw.city})`,
                    type: 'Node' as const,
                    documentation: `${fw.osVersion} — IP ${fw.ip}, table ${fw.tableName}, ${fw.activeRulesCount} rules, ${fw.blockedToday} drops today.`,
                    x: 460,
                    y: 40 + i * 96,
                    w: 270,
                    h: 74,
                    fillRgb: [209, 250, 229] as [number, number, number],
                    lineRgb: [16, 185, 129] as [number, number, number],
                    properties: {
                      OS: fw.osVersion,
                      IP: fw.ip,
                      Table: fw.tableName,
                      Status: fw.status,
                      BlockedToday: String(fw.blockedToday),
                    },
                  })),
                ],
                relationships: arcs
                  .filter(
                    (arc) =>
                      asnIds.has(`src-${arc.source.asn.toLowerCase()}`) &&
                      bsdIds.has(`bsd-${arc.target.id}`)
                  )
                  .slice(0, 30)
                  .map((arc, idx) => ({
                    id: `arc-${idx}-${arc.source.asn.toLowerCase()}-${arc.target.id}`,
                    type: 'Flow' as const,
                    sourceId: `src-${arc.source.asn.toLowerCase()}`,
                    targetId: `bsd-${arc.target.id}`,
                    name: `${arc.severity.toUpperCase()} (${arc.iocCount} IOCs)`,
                  })),
              };
            }}
          />
        </div>
      </div>

      {/* Active Filter Indicators */}
      {(normalizedFilterAsn || selectedBsdNode) && (
        <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono bg-slate-950 border border-slate-800 rounded-xl px-3 py-2">
          <Filter className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
          <span className="text-slate-400">{lang === 'fr' ? 'Isolation active :' : 'Active Isolation:'}</span>
          {normalizedFilterAsn && (
            <button
              type="button"
              onClick={() => onSelectAsnFilter('')}
              className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-cyan-950/70 border border-cyan-700 text-cyan-200 hover:bg-cyan-900 cursor-pointer"
            >
              <span>ASN: {normalizedFilterAsn}</span>
              <X className="w-3 h-3" />
            </button>
          )}
          {selectedBsdNode && (
            <button
              type="button"
              onClick={() => setSelectedBsdId(null)}
              className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded bg-emerald-950/70 border border-emerald-700 text-emerald-200 hover:bg-emerald-900 cursor-pointer"
            >
              <span>
                {selectedBsdNode.osLabel}: {selectedBsdNode.name} ({selectedBsdNode.city})
              </span>
              <X className="w-3 h-3" />
            </button>
          )}
        </div>
      )}

      {/* Main D3 Interactive SVG Global Map */}
      <div className="relative w-full aspect-[1040/490] max-h-[470px] bg-slate-950 rounded-xl border border-slate-800 overflow-hidden">
        <svg
          ref={svgRef}
          viewBox={`0 0 ${width} ${height}`}
          className="w-full h-full cursor-grab active:cursor-grabbing select-none"
          role="img"
          aria-label="Interactive D3 geodesic arc visualizer connecting source ASNs to destination OpenBSD and FreeBSD firewall nodes"
        >
          <defs>
            <radialGradient id="d3BsdOceanGlow" cx="50%" cy="46%" r="60%">
              <stop offset="0%" stopColor="#0f172a" />
              <stop offset="100%" stopColor="#020617" />
            </radialGradient>
            <linearGradient id="d3ArcCrit" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#f43f5e" stopOpacity="0.95" />
              <stop offset="60%" stopColor="#fb7185" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#10b981" stopOpacity="0.95" />
            </linearGradient>
            <linearGradient id="d3ArcHigh" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#f59e0b" stopOpacity="0.9" />
              <stop offset="100%" stopColor="#38bdf8" stopOpacity="0.9" />
            </linearGradient>
            <linearGradient id="d3ArcMed" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.85" />
              <stop offset="100%" stopColor="#10b981" stopOpacity="0.85" />
            </linearGradient>
            <filter id="d3GlowSoft" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="2.2" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
          </defs>

          <rect width={width} height={height} fill="url(#d3BsdOceanGlow)" />

          <g ref={zoomLayerRef}>
            {/* D3 Graticule Grid */}
            <path d={graticulePath} fill="none" stroke="#1e293b" strokeWidth={0.55} strokeOpacity={0.55} />

            {/* Natural Earth 110m Landmasses & Sovereign Borders */}
            <path d={landPath} fill="#0f172a" stroke="#334155" strokeWidth={0.85} strokeLinejoin="round" />
            <path d={bordersPath} fill="none" stroke="#1e293b" strokeWidth={0.5} strokeDasharray="2 2" />

            {/* Geodesic D3 Arcs: Source ASN -> Destination OpenBSD / FreeBSD Firewall */}
            <g>
              {projectedArcs.map(({ arc, pathD }) => {
                const isCrit = arc.severity === 'critical';
                const isHigh = arc.severity === 'high';
                const matchesSelectedBsd = !selectedBsdId || arc.target.id === selectedBsdId;
                const matchesSelectedAsn =
                  !normalizedFilterAsn || arc.source.asn.includes(normalizedFilterAsn);
                const isHovered =
                  hoveredArcId === arc.id ||
                  hoveredAsn === arc.source.asn ||
                  hoveredBsdId === arc.target.id;
                const hasFocus = Boolean(selectedBsdId || hoveredArcId || hoveredAsn || hoveredBsdId);
                const isEmphasized = isHovered || (selectedBsdId && matchesSelectedBsd);
                const strokeUrl = isCrit ? 'url(#d3ArcCrit)' : isHigh ? 'url(#d3ArcHigh)' : 'url(#d3ArcMed)';
                const pulseColor = isCrit ? '#fb7185' : isHigh ? '#fbbf24' : '#38bdf8';

                return (
                  <g
                    key={arc.id}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredArcId(arc.id)}
                    onMouseLeave={() => setHoveredArcId(null)}
                    onClick={() => {
                      setSelectedBsdId(arc.target.id);
                      onSelectAsnFilter(arc.source.asn);
                    }}
                  >
                    {/* Wide invisible hit target for easy hovering */}
                    <path d={pathD} fill="none" stroke="transparent" strokeWidth={10} />

                    {/* Base Geodesic Arc */}
                    <path
                      d={pathD}
                      fill="none"
                      stroke={strokeUrl}
                      strokeWidth={isEmphasized ? 2.6 : isCrit ? 1.7 : 1.25}
                      strokeOpacity={
                        !matchesSelectedBsd || !matchesSelectedAsn
                          ? 0.08
                          : isEmphasized
                            ? 0.98
                            : hasFocus
                              ? 0.22
                              : 0.72
                      }
                      strokeDasharray={isCrit ? '6 3' : '4 3'}
                      filter={isEmphasized ? 'url(#d3GlowSoft)' : undefined}
                    />

                    {/* Animated Packet Photon Traveling Source ASN -> Destination BSD Firewall */}
                    {matchesSelectedBsd && matchesSelectedAsn && (
                      <circle
                        r={isEmphasized ? 3.2 : isCrit ? 2.5 : 2.0}
                        fill={pulseColor}
                        opacity={hasFocus && !isEmphasized ? 0.25 : 0.95}
                      >
                        <animateMotion
                          dur={`${isCrit ? 2.4 : isHigh ? 3.2 : 4.0}s`}
                          repeatCount="indefinite"
                          path={pathD}
                        />
                      </circle>
                    )}
                  </g>
                );
              })}
            </g>

            {/* Source ASN Origin Nodes */}
            <g>
              {sourceAsns.map((src) => {
                const pt = projection([src.lng, src.lat]);
                if (!pt) return null;
                const [x, y] = pt;
                const isSelected = normalizedFilterAsn === src.asn;
                const isHovered = hoveredAsn === src.asn;
                const isConnectedToBsd = !selectedBsdId || arcs.some((a) => a.source.asn === src.asn && a.target.id === selectedBsdId);
                const color =
                  src.maxSeverity === 'critical'
                    ? '#f43f5e'
                    : src.maxSeverity === 'high'
                      ? '#f59e0b'
                      : '#38bdf8';

                return (
                  <g
                    key={`src-${src.asn}`}
                    className="cursor-pointer"
                    opacity={isConnectedToBsd ? 1 : 0.22}
                    onMouseEnter={() => setHoveredAsn(src.asn)}
                    onMouseLeave={() => setHoveredAsn(null)}
                    onClick={() => onSelectAsnFilter(isSelected ? '' : src.asn)}
                  >
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 11 : 7}
                      fill={color}
                      fillOpacity={0.18}
                    />
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 5.6 : 4.2}
                      fill="#020617"
                      stroke={color}
                      strokeWidth={isSelected || isHovered ? 2.4 : 1.7}
                    />
                    <circle cx={x} cy={y} r={2} fill={color} />
                    <text
                      x={x + 7}
                      y={y - 5}
                      fill={isSelected || isHovered ? '#f8fafc' : '#cbd5e1'}
                      fontSize={isSelected || isHovered ? '9.5' : '8.2'}
                      fontFamily="JetBrains Mono, ui-monospace, monospace"
                      fontWeight={isSelected || isHovered ? 800 : 600}
                    >
                      {src.asn}
                    </text>
                  </g>
                );
              })}
            </g>

            {/* Destination OpenBSD PF & FreeBSD IPFW Firewall Nodes (Hexagonal Sovereign Shields) */}
            <g>
              {bsdNodes.map((node) => {
                const pt = projection([node.lng, node.lat]);
                if (!pt) return null;
                const [x, y] = pt;
                const isSelected = selectedBsdId === node.id;
                const isHovered = hoveredBsdId === node.id;
                const isOpenBsd = node.osFamily === 'openbsd_pf';
                const accent = isOpenBsd ? '#10b981' : '#38bdf8';
                const r = isSelected || isHovered ? 10 : 7.8;
                const hexPoints = Array.from({ length: 6 }, (_, i) => {
                  const angle = (Math.PI / 3) * i - Math.PI / 6;
                  return `${(x + r * Math.cos(angle)).toFixed(1)},${(y + r * Math.sin(angle)).toFixed(1)}`;
                }).join(' ');

                const inboundCount = arcs.filter((a) => a.target.id === node.id).length;

                return (
                  <g
                    key={`bsd-${node.id}`}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredBsdId(node.id)}
                    onMouseLeave={() => setHoveredBsdId(null)}
                    onClick={() => setSelectedBsdId((prev) => (prev === node.id ? null : node.id))}
                  >
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 17 : 13}
                      fill={accent}
                      fillOpacity={isSelected || isHovered ? 0.25 : 0.14}
                    />
                    <polygon
                      points={hexPoints}
                      fill="#020617"
                      stroke={accent}
                      strokeWidth={isSelected || isHovered ? 2.5 : 1.9}
                    />
                    <circle cx={x} cy={y} r={3} fill={accent} />

                    {/* Node Tag */}
                    <g transform={`translate(${x + 11}, ${y + 3})`}>
                      <rect
                        x={-2}
                        y={-10}
                        width={Math.max(92, node.name.length * 5.6 + 26)}
                        height={15}
                        rx={3}
                        fill="#020617"
                        fillOpacity={0.9}
                        stroke={accent}
                        strokeOpacity={isSelected || isHovered ? 0.95 : 0.45}
                        strokeWidth={0.8}
                      />
                      <text
                        x={3}
                        y={0.5}
                        fill={accent}
                        fontSize="8.3"
                        fontFamily="JetBrains Mono, ui-monospace, monospace"
                        fontWeight={700}
                      >
                        {isOpenBsd ? 'PF' : 'IPFW'} · {node.name} ({inboundCount})
                      </text>
                    </g>
                  </g>
                );
              })}
            </g>
          </g>
        </svg>

        {/* Live Floating Hover Callout */}
        {activeHoveredArc && (
          <div className="pointer-events-none absolute top-3 left-3 max-w-xs bg-slate-950/95 border border-slate-700 rounded-xl p-3 text-[11px] font-mono shadow-lg space-y-1">
            <div className="flex items-center justify-between gap-2">
              <span className="text-rose-400 font-bold">
                {activeHoveredArc.arc.source.asn} ({activeHoveredArc.arc.source.countryCode})
              </span>
              <span className="text-slate-500">→</span>
              <span
                className={
                  activeHoveredArc.arc.target.osFamily === 'openbsd_pf'
                    ? 'text-emerald-400 font-bold'
                    : 'text-cyan-400 font-bold'
                }
              >
                {activeHoveredArc.arc.target.name}
              </span>
            </div>
            <div className="text-slate-300 truncate">{activeHoveredArc.arc.source.org}</div>
            <div className="flex flex-wrap items-center gap-2 text-[10px] text-slate-400 pt-0.5">
              <span>{activeHoveredArc.arc.iocCount} IOCs</span>
              <span>·</span>
              <span>{activeHoveredArc.arc.volumeGbps} Gbps</span>
              <span>·</span>
              <span className="text-emerald-300">{activeHoveredArc.arc.enforcementAction}</span>
            </div>
          </div>
        )}

        {/* Bottom Legend Overlay */}
        <div className="absolute bottom-3 left-3 right-3 flex flex-wrap items-center justify-between gap-2 pointer-events-none">
          <div className="pointer-events-auto bg-slate-950/95 border border-slate-800 rounded-lg px-3 py-1.5 text-[10.5px] font-mono text-slate-300 flex flex-wrap items-center gap-3">
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-rose-500 inline-block" />
              <span>Critical ASN</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-400 inline-block" />
              <span>High ASN</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rotate-45 bg-emerald-400 inline-block" />
              <span>OpenBSD PF Gateway</span>
            </span>
            <span className="inline-flex items-center gap-1.5">
              <span className="w-2.5 h-2.5 rotate-45 bg-cyan-400 inline-block" />
              <span>FreeBSD IPFW / OPNsense</span>
            </span>
          </div>
          <div className="pointer-events-auto bg-slate-950/95 border border-slate-800 rounded-lg px-2.5 py-1 text-[10px] font-mono text-slate-400">
            {lang === 'fr' ? 'Molette = Zoom · Glisser = Panoramique' : 'Scroll to Zoom · Drag to Pan'}
          </div>
        </div>
      </div>

      {/* Destination OpenBSD / FreeBSD Firewall Node Quick Selector Strip */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 xl:grid-cols-5 gap-2.5">
        {bsdNodes.map((node) => {
          const isSelected = selectedBsdId === node.id;
          const inboundArcs = arcs.filter((a) => a.target.id === node.id);
          const critInbound = inboundArcs.filter((a) => a.severity === 'critical').length;
          const isOpenBsd = node.osFamily === 'openbsd_pf';

          return (
            <button
              key={node.id}
              type="button"
              onClick={() => setSelectedBsdId((prev) => (prev === node.id ? null : node.id))}
              className={`text-left rounded-xl p-3 border transition-colors cursor-pointer ${
                isSelected
                  ? isOpenBsd
                    ? 'bg-emerald-950/50 border-emerald-500/70'
                    : 'bg-cyan-950/50 border-cyan-500/70'
                  : 'bg-slate-950 border-slate-800 hover:border-slate-700'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span
                  className={`text-[10px] font-mono font-bold uppercase px-1.5 py-0.5 rounded ${
                    isOpenBsd
                      ? 'bg-emerald-500/15 text-emerald-300 border border-emerald-500/30'
                      : 'bg-cyan-500/15 text-cyan-300 border border-cyan-500/30'
                  }`}
                >
                  {node.osLabel}
                </span>
                <span className="text-[10px] font-mono text-slate-400 tabular-nums">
                  {node.latencyMs}ms
                </span>
              </div>
              <div className="mt-1.5 text-xs font-mono font-bold text-slate-100 truncate flex items-center gap-1.5">
                <Server className="w-3.5 h-3.5 text-slate-400 shrink-0" />
                <span className="truncate">{node.name}</span>
              </div>
              <div className="text-[10.5px] text-slate-400 mt-0.5 flex items-center justify-between gap-1 font-mono">
                <span>{node.city}</span>
                <span className="tabular-nums text-slate-300">{inboundArcs.length} ASNs</span>
              </div>
              {critInbound > 0 && (
                <div className="mt-1.5 text-[10px] font-mono text-rose-400 flex items-center gap-1">
                  <ShieldAlert className="w-3 h-3 shrink-0" />
                  <span>{critInbound} critical inbound arcs</span>
                </div>
              )}
            </button>
          );
        })}
      </div>

      {/* Selected Destination BSD Firewall Enforcement Drawer */}
      {selectedBsdNode && (
        <div className="bg-slate-950 border border-emerald-800/60 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex items-center gap-2.5">
              <Shield className="w-4 h-4 text-emerald-400 shrink-0" />
              <div>
                <h3 className="text-xs font-bold font-mono text-slate-100">
                  {selectedBsdNode.name} · {selectedBsdNode.osVersion} ({selectedBsdNode.ip})
                </h3>
                <p className="text-[11px] text-slate-400">
                  {selectedBsdNode.city} · {selectedBsdInboundArcs.length} active inbound ASN arcs · Table{' '}
                  <span className="font-mono text-emerald-300">{selectedBsdNode.tableName}</span>
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              {onQuarantineIp && selectedBsdInboundArcs.some((a) => a.source.sampleIps.length > 0) && (
                <button
                  type="button"
                  onClick={() => {
                    const firstIp = selectedBsdInboundArcs.flatMap((a) => a.source.sampleIps)[0];
                    if (firstIp) {
                      onQuarantineIp(firstIp);
                      setQuarantinedNote(`Injected ${firstIp} into ${selectedBsdNode.name} (${selectedBsdNode.tableName})`);
                      setTimeout(() => setQuarantinedNote(null), 3000);
                    }
                  }}
                  className="px-2.5 py-1.5 rounded-lg bg-rose-500/20 hover:bg-rose-500/30 border border-rose-500/50 text-rose-200 font-mono text-[11px] font-semibold inline-flex items-center gap-1.5 cursor-pointer"
                >
                  <Crosshair className="w-3.5 h-3.5" />
                  <span>{lang === 'fr' ? 'Injecter IP dans PF/IPFW' : 'Enforce Top IP in BSD Table'}</span>
                </button>
              )}
              <button
                type="button"
                onClick={() => void handleCopySnippet(bsdEnforcementSnippet, selectedBsdNode.id)}
                className="px-2.5 py-1.5 rounded-lg bg-emerald-500/15 hover:bg-emerald-500/25 border border-emerald-500/40 text-emerald-200 font-mono text-[11px] font-semibold inline-flex items-center gap-1.5 cursor-pointer"
              >
                {copiedCmdId === selectedBsdNode.id ? (
                  <>
                    <Check className="w-3.5 h-3.5" />
                    <span>{lang === 'fr' ? 'Copié' : 'Copied'}</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3.5 h-3.5" />
                    <span>{lang === 'fr' ? 'Copier règles BSD' : 'Copy BSD Enforcement CLI'}</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() => setSelectedBsdId(null)}
                className="p-1.5 rounded-lg bg-slate-900 border border-slate-800 text-slate-400 hover:text-slate-200 cursor-pointer"
                aria-label="Close BSD firewall enforcement drawer"
              >
                <X className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {quarantinedNote && (
            <div className="text-[11px] font-mono text-emerald-300 bg-emerald-950/60 border border-emerald-800 rounded-lg px-3 py-1.5 flex items-center gap-2">
              <Activity className="w-3.5 h-3.5 shrink-0" />
              <span>{quarantinedNote}</span>
            </div>
          )}

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-3">
            {/* Inbound Source ASNs list */}
            <div className="lg:col-span-5 bg-slate-900/70 border border-slate-800 rounded-lg p-3 space-y-2 max-h-44 overflow-y-auto">
              <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400">
                {lang === 'fr' ? 'ASN Sources connectés (cliquer pour filtrer)' : 'Connected Source ASNs (click to filter feed)'}
              </div>
              {selectedBsdInboundArcs.length === 0 ? (
                <div className="text-xs text-slate-500 font-mono">No active inbound ASN arcs match current filters.</div>
              ) : (
                selectedBsdInboundArcs.map((arc) => (
                  <button
                    key={arc.id}
                    type="button"
                    onClick={() => onSelectAsnFilter(arc.source.asn)}
                    className="w-full text-left flex items-center justify-between gap-2 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] font-mono cursor-pointer"
                  >
                    <div className="truncate">
                      <span className="text-cyan-300 font-bold">{arc.source.asn}</span>{' '}
                      <span className="text-slate-400">· {arc.source.countryCode}</span>{' '}
                      <span className="text-slate-500">({arc.source.org.slice(0, 22)})</span>
                    </div>
                    <span
                      className={`shrink-0 font-bold tabular-nums ${
                        arc.severity === 'critical'
                          ? 'text-rose-400'
                          : arc.severity === 'high'
                            ? 'text-amber-400'
                            : 'text-cyan-400'
                      }`}
                    >
                      {arc.iocCount} IOCs
                    </span>
                  </button>
                ))
              )}
            </div>

            {/* Live Generated OpenBSD PF / FreeBSD IPFW CLI */}
            <div className="lg:col-span-7 bg-slate-900/70 border border-slate-800 rounded-lg p-3 space-y-1.5">
              <div className="text-[10px] font-mono uppercase tracking-wider text-emerald-400 flex items-center gap-1.5">
                <Terminal className="w-3.5 h-3.5" />
                <span>
                  {selectedBsdNode.osFamily === 'openbsd_pf'
                    ? 'OpenBSD PF + OpenBGPD Enforcement Commands'
                    : 'FreeBSD IPFW + Dummynet Table Enforcement Commands'}
                </span>
              </div>
              <pre className="text-[11px] font-mono text-slate-200 bg-slate-950 border border-slate-800/80 rounded-lg p-2.5 overflow-x-auto leading-relaxed">
                {bsdEnforcementSnippet}
              </pre>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
