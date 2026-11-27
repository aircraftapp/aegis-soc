import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Flame,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Crosshair,
  Layers,
  Network,
  ShieldAlert,
  Shield,
  Cpu,
  Activity,
  MapPin,
  Filter,
  ArrowUpRight,
  Globe,
  Radio,
  Download,
  Ban,
} from 'lucide-react';
import { TelemetryEvent, FirewallNode, EdrSensor } from '../types/security';
import { factualWorldLand, factualCountryBorders } from '../utils/geoCartography';

interface ThreatDensityHeatmapProps {
  telemetryEvents: TelemetryEvent[];
  firewalls: FirewallNode[];
  edrSensors: EdrSensor[];
  onQuarantineIp?: (ip: string) => void;
  onInspectFirewalls?: () => void;
  onInspectEdr?: () => void;
  onSimulateEuropeSurge?: () => void;
}

type RegionId = 'global' | 'europe' | 'north_america' | 'caribbean_nap' | 'apac' | 'latam';
type SeverityFilter = 'all' | 'high_plus' | 'critical';

interface TopologyHubDefinition {
  id: string;
  name: string;
  city: string;
  country: string;
  regionId: Exclude<RegionId, 'global'>;
  regionLabel: string;
  coords: [number, number]; // [lon, lat]
  platform: string;
  role: string;
  baseLoad: number;
  deviceHints: string[];
}

interface TopologyBackboneLink {
  id: string;
  source: string;
  target: string;
  label: string;
  capacityGbps: number;
  latencyMs: number;
}

interface RegionPreset {
  id: RegionId;
  label: string;
  center: [number, number]; // [lon, lat]
  zoomScale: number;
}

const SVG_WIDTH = 1000;
const SVG_HEIGHT = 500;

const REGION_PRESETS: RegionPreset[] = [
  { id: 'global', label: 'Global View', center: [10, 20], zoomScale: 1 },
  { id: 'europe', label: 'Western Europe', center: [5.5, 49.8], zoomScale: 4.2 },
  { id: 'north_america', label: 'North America', center: [-76.5, 39.8], zoomScale: 3.6 },
  { id: 'caribbean_nap', label: 'Caribbean & NAP Americas', center: [-70.5, 18.2], zoomScale: 3.5 },
  { id: 'apac', label: 'Asia-Pacific', center: [120, 18], zoomScale: 2.8 },
  { id: 'latam', label: 'Latin America', center: [-52, -18], zoomScale: 3.1 },
];

const TOPOLOGY_HUBS: TopologyHubDefinition[] = [
  {
    id: 'fra-core',
    name: 'fra-edge-pf01',
    city: 'Frankfurt',
    country: 'DE',
    regionId: 'europe',
    regionLabel: 'Western Europe',
    coords: [8.6821, 50.1109],
    platform: 'OpenBSD 7.6 PF + Linux eBPF',
    role: 'Primary EU Perimeter & IX Peering',
    baseLoad: 14,
    deviceHints: ['obsd-gw-edge-alpha', 'openbsd', 'fra', 'gateway'],
  },
  {
    id: 'par-dc',
    name: 'par-sovereign-xdp01',
    city: 'Paris',
    country: 'FR',
    regionId: 'europe',
    regionLabel: 'Western Europe',
    coords: [2.3522, 48.8566],
    platform: 'Linux eBPF XDP + ML-KEM-768 ZTNA',
    role: 'ANSSI Sovereign Datacenter Fabric',
    baseLoad: 11,
    deviceHints: ['lin-ebpf-nft-node01', 'linux', 'k8s', 'par', 'edr-lin'],
  },
  {
    id: 'lon-edge',
    name: 'lon-fin-panos01',
    city: 'London',
    country: 'GB',
    regionId: 'europe',
    regionLabel: 'Western Europe',
    coords: [-0.1276, 51.5072],
    platform: 'Palo Alto PAN-OS + DORA Gateway',
    role: 'Financial Services Ingress & TLPT',
    baseLoad: 9,
    deviceHints: ['palo', 'pan', 'lon'],
  },
  {
    id: 'ams-ix',
    name: 'ams-scrub-ipfw01',
    city: 'Amsterdam',
    country: 'NL',
    regionId: 'europe',
    regionLabel: 'Western Europe',
    coords: [4.9041, 52.3676],
    platform: 'FreeBSD 14.1 IPFW + Dummynet',
    role: 'DDoS Scrubbing & Peering Hub',
    baseLoad: 10,
    deviceHints: ['fbsd', 'freebsd', 'dummynet', 'ams'],
  },
  {
    id: 'zrh-hsm',
    name: 'zrh-hsm-diode01',
    city: 'Zurich',
    country: 'CH',
    regionId: 'europe',
    regionLabel: 'Western Europe',
    coords: [8.5417, 47.3769],
    platform: 'Optical PQC Diode + Tofino OT',
    role: 'FIPS 140-3 HSM & OT/ICS Enclave',
    baseLoad: 6,
    deviceHints: ['tofino', 'scada', 'plc', 'zrh'],
  },
  {
    id: 'iad-east',
    name: 'iad-cloud-fg01',
    city: 'Ashburn',
    country: 'US',
    regionId: 'north_america',
    regionLabel: 'North America',
    coords: [-77.4874, 39.0438],
    platform: 'FortiGate FortiOS + Cloud VPC',
    role: 'US-East Sovereign Cloud Interconnect',
    baseLoad: 12,
    deviceHints: ['fortinet', 'forti', 'iad', 'us-east'],
  },
  {
    id: 'nyc-fin',
    name: 'nyc-core-ftd01',
    city: 'New York',
    country: 'US',
    regionId: 'north_america',
    regionLabel: 'North America',
    coords: [-74.006, 40.7128],
    platform: 'Cisco Firepower + Kernel EDR',
    role: 'Transatlantic Low-Latency POP',
    baseLoad: 8,
    deviceHints: ['cisco', 'win', 'nyc', 'edr-win'],
  },
  {
    id: 'sgp-hub',
    name: 'sgp-apac-xdp02',
    city: 'Singapore',
    country: 'SG',
    regionId: 'apac',
    regionLabel: 'Asia-Pacific',
    coords: [103.8198, 1.3521],
    platform: 'Linux nftables + eBPF XDP',
    role: 'APAC Transit & Subsea Cable Gateway',
    baseLoad: 11,
    deviceHints: ['sgp', 'apac', 'edr'],
  },
  {
    id: 'tyo-dc',
    name: 'tyo-liquid-dc01',
    city: 'Tokyo',
    country: 'JP',
    regionId: 'apac',
    regionLabel: 'Asia-Pacific',
    coords: [139.6917, 35.6895],
    platform: 'FreeBSD IPFW + K8s Cilium eBPF',
    role: 'APAC Liquid-Cooled Compute Cluster',
    baseLoad: 7,
    deviceHints: ['tyo', 'jp', 'k8s-worker'],
  },
  {
    id: 'mia-nap',
    name: 'mia-nap-mi1-xdp01',
    city: 'Miami NAP',
    country: 'US',
    regionId: 'caribbean_nap',
    regionLabel: 'Caribbean & NAP Americas',
    coords: [-80.1936, 25.7824],
    platform: 'Equinix MI1 · OpenBSD PF + Linux XDP',
    role: 'NAP of the Americas (ARCOS-1 · AMX-1 · SAm-1 · Monet · PCCS · MAYA-1 · GCF)',
    baseLoad: 13,
    deviceHints: ['mia', 'nap', 'miami', 'arcos', 'amx-1', 'sam-1', 'monet', 'pccs', 'maya-1'],
  },
  {
    id: 'ptp-gcf',
    name: 'gp-gcf-sovereign01',
    city: 'Guadeloupe',
    country: 'FR/EU',
    regionId: 'caribbean_nap',
    regionLabel: 'Caribbean & NAP Americas',
    coords: [-61.5331, 16.2415],
    platform: 'Linux nftables + ML-KEM-768 PQC',
    role: 'EU Outermost Region CLS (Global & Southern Caribbean Fiber)',
    baseLoad: 10,
    deviceHints: ['gcf', 'guadeloupe', 'jarry', 'pointe', 'caribbean', 'martinique'],
  },
  {
    id: 'pos-scf',
    name: 'tt-scf-edge01',
    city: 'Port of Spain',
    country: 'TT',
    regionId: 'caribbean_nap',
    regionLabel: 'Caribbean & NAP Americas',
    coords: [-61.5086, 10.6596],
    platform: 'FreeBSD IPFW + Subsea BGP Guard',
    role: 'Southern Caribbean Fiber (SCF) Southern Terminus & Energy Grid Relay',
    baseLoad: 7,
    deviceHints: ['scf', 'trinidad', 'barbados', 'pos', 'southern caribbean'],
  },
  {
    id: 'gru-edge',
    name: 'gru-latam-pf02',
    city: 'São Paulo',
    country: 'BR',
    regionId: 'latam',
    regionLabel: 'Latin America',
    coords: [-46.6333, -23.5505],
    platform: 'OpenBSD PF Border Gateway',
    role: 'LATAM Perimeter & Telemetry Relay',
    baseLoad: 5,
    deviceHints: ['gru', 'latam', 'br'],
  },
];

const TOPOLOGY_LINKS: TopologyBackboneLink[] = [
  { id: 'l-fra-par', source: 'fra-core', target: 'par-dc', label: '400GbE PQC Dark Fiber', capacityGbps: 400, latencyMs: 8.2 },
  { id: 'l-fra-ams', source: 'fra-core', target: 'ams-ix', label: 'DE-CIX <-> AMS-IX Trunk', capacityGbps: 400, latencyMs: 6.4 },
  { id: 'l-fra-zrh', source: 'fra-core', target: 'zrh-hsm', label: 'ML-KEM-768 HSM Ring', capacityGbps: 100, latencyMs: 5.8 },
  { id: 'l-par-zrh', source: 'par-dc', target: 'zrh-hsm', label: 'Sovereign Optical Corridor', capacityGbps: 100, latencyMs: 7.5 },
  { id: 'l-ams-lon', source: 'ams-ix', target: 'lon-edge', label: 'North Sea Subsea Link', capacityGbps: 200, latencyMs: 5.1 },
  { id: 'l-lon-nyc', source: 'lon-edge', target: 'nyc-fin', label: 'Transatlantic AEC-2 / Grace Hopper', capacityGbps: 200, latencyMs: 66.4 },
  { id: 'l-nyc-iad', source: 'nyc-fin', target: 'iad-east', label: 'US-East Spine Interconnect', capacityGbps: 400, latencyMs: 5.9 },
  { id: 'l-iad-mia', source: 'iad-east', target: 'mia-nap', label: 'BRUSA / US-East to NAP MI1', capacityGbps: 400, latencyMs: 21.4 },
  { id: 'l-mia-ptp', source: 'mia-nap', target: 'ptp-gcf', label: 'Global Caribbean Fiber (GCF) & ARCOS-1', capacityGbps: 100, latencyMs: 31.8 },
  { id: 'l-ptp-pos', source: 'ptp-gcf', target: 'pos-scf', label: 'Southern Caribbean Fiber (SCF)', capacityGbps: 100, latencyMs: 14.2 },
  { id: 'l-mia-gru', source: 'mia-nap', target: 'gru-edge', label: 'Monet · AMX-1 · SAm-1 · PCCS · MAYA-1', capacityGbps: 200, latencyMs: 96.4 },
  { id: 'l-par-ptp', source: 'par-dc', target: 'ptp-gcf', label: 'EU Sovereign Failover (France <-> Guadeloupe)', capacityGbps: 100, latencyMs: 89.5 },
  { id: 'l-par-gru', source: 'par-dc', target: 'gru-edge', label: 'EllaLink South Atlantic', capacityGbps: 100, latencyMs: 118.0 },
  { id: 'l-fra-sgp', source: 'fra-core', target: 'sgp-hub', label: 'SEA-ME-WE 6 Corridor', capacityGbps: 200, latencyMs: 154.0 },
  { id: 'l-sgp-tyo', source: 'sgp-hub', target: 'tyo-dc', label: 'APG East-Asia Backbone', capacityGbps: 200, latencyMs: 68.2 },
  { id: 'l-tyo-iad', source: 'tyo-dc', target: 'iad-east', label: 'Trans-Pacific PC-1 PQC Tunnel', capacityGbps: 100, latencyMs: 142.0 },
];

function stableHash(input: string): number {
  let hash = 0;
  for (let i = 0; i < input.length; i++) {
    hash = (hash * 31 + input.charCodeAt(i)) >>> 0;
  }
  return hash;
}

function mapEventToHubId(ev: TelemetryEvent): string {
  const hay = `${ev.device} ${ev.platform} ${ev.message}`.toLowerCase();
  for (const hub of TOPOLOGY_HUBS) {
    if (hub.deviceHints.some((hint) => hay.includes(hint))) {
      return hub.id;
    }
  }
  const idx = stableHash(`${ev.srcIp}-${ev.device}`) % TOPOLOGY_HUBS.length;
  return TOPOLOGY_HUBS[idx].id;
}

interface ThreatOriginSource {
  id: string;
  city: string;
  country: string;
  countryCode: string;
  coords: [number, number];
  asn: string;
  ispLabel: string;
  mitreId: string;
  iocType: 'C2 Domain' | 'JA4 Fingerprint' | 'SHA-256 Loader' | 'Exploit CVE' | 'Botnet Relay';
  iocValue: string;
  vector: string;
}

const WORLDWIDE_ATTACK_ORIGINS: ThreatOriginSource[] = [
  {
    id: 'orig-msk',
    city: 'Moscow',
    country: 'Russia',
    countryCode: 'RU',
    coords: [37.6173, 55.7558],
    asn: 'AS49505',
    ispLabel: 'Selectel / Bulletproof VPS',
    mitreId: 'T1190',
    iocType: 'C2 Domain',
    iocValue: 'cdn-sync-eu84[.]top',
    vector: 'BGP Route Hijack & Edge VPN Exploit',
  },
  {
    id: 'orig-bjs',
    city: 'Beijing',
    country: 'China',
    countryCode: 'CN',
    coords: [116.4074, 39.9042],
    asn: 'AS4134',
    ispLabel: 'Chinanet Backbone Relay',
    mitreId: 'T1071.001',
    iocType: 'JA4 Fingerprint',
    iocValue: 't13d1516h2_8daaf6152771_b0da82dd1658',
    vector: 'HTTPS C2 Beacon & Harvest-Now-Decrypt-Later',
  },
  {
    id: 'orig-fnj',
    city: 'Pyongyang',
    country: 'North Korea',
    countryCode: 'KP',
    coords: [125.7625, 39.0392],
    asn: 'AS131279',
    ispLabel: 'Star JV / Transit Proxy',
    mitreId: 'T1059.004',
    iocType: 'SHA-256 Loader',
    iocValue: '9f86d081884c7d659a2feaa0c55ad015',
    vector: 'SWIFT / Financial Supply-Chain Implant',
  },
  {
    id: 'orig-thr',
    city: 'Tehran',
    country: 'Iran',
    countryCode: 'IR',
    coords: [51.389, 35.6892],
    asn: 'AS58224',
    ispLabel: 'TCI / ICS Scanner Node',
    mitreId: 'T0855',
    iocType: 'Exploit CVE',
    iocValue: 'CVE-2024-3400 / Modbus-TCP Probe',
    vector: 'OT/ICS SCADA & Subsea Energy Probing',
  },
  {
    id: 'orig-otp',
    city: 'Bucharest',
    country: 'Romania',
    countryCode: 'RO',
    coords: [26.1025, 44.4268],
    asn: 'AS9009',
    ispLabel: 'M247 Anonymizer Exit',
    mitreId: 'T1110.003',
    iocType: 'Botnet Relay',
    iocValue: 'socks5://185.220.101.44:9050',
    vector: 'Credential Stuffing & SSH Brute-Force',
  },
  {
    id: 'orig-los',
    city: 'Lagos',
    country: 'Nigeria',
    countryCode: 'NG',
    coords: [3.3792, 6.5244],
    asn: 'AS37148',
    ispLabel: 'Edge Proxy Cluster',
    mitreId: 'T1566.002',
    iocType: 'C2 Domain',
    iocValue: 'auth-verify-swift[.]xyz',
    vector: 'Spearphishing Token Theft & BEC Relay',
  },
  {
    id: 'orig-han',
    city: 'Hanoi',
    country: 'Vietnam',
    countryCode: 'VN',
    coords: [105.8342, 21.0278],
    asn: 'AS45899',
    ispLabel: 'VNPT Residential Botnet',
    mitreId: 'T1498.001',
    iocType: 'Botnet Relay',
    iocValue: 'udp-amp-cluster-vn-443',
    vector: 'Volumetric SYN/UDP DDoS Reflection',
  },
  {
    id: 'orig-led',
    city: 'St. Petersburg',
    country: 'Russia',
    countryCode: 'RU',
    coords: [30.3351, 59.9343],
    asn: 'AS44477',
    ispLabel: 'Stark Industries Hosting',
    mitreId: 'T1486',
    iocType: 'SHA-256 Loader',
    iocValue: '4d2a19c8e7b3f1029a8c7654d3e2f109',
    vector: 'Ransomware Lateral SMB / Kerberoasting',
  },
  {
    id: 'orig-hkg',
    city: 'Hong Kong',
    country: 'China SAR',
    countryCode: 'HK',
    coords: [114.1694, 22.3193],
    asn: 'AS45102',
    ispLabel: 'Cloud Edge Transit',
    mitreId: 'T1090.003',
    iocType: 'C2 Domain',
    iocValue: 'telemetry-gw-ap2[.]net',
    vector: 'Multi-Hop Proxy & API Scraping',
  },
  {
    id: 'orig-msq',
    city: 'Minsk',
    country: 'Belarus',
    countryCode: 'BY',
    coords: [27.5615, 53.9045],
    asn: 'AS6697',
    ispLabel: 'Beltelecom Transit',
    mitreId: 'T1595.002',
    iocType: 'Exploit CVE',
    iocValue: 'CVE-2024-21762 / FortiOS SSL-VPN',
    vector: 'Perimeter Firewall Zero-Day Sweep',
  },
];

function mapEventToOrigin(ev: TelemetryEvent): ThreatOriginSource {
  const ip = ev.srcIp || '';
  if (ip.startsWith('185.220.') || ip.startsWith('185.100.')) return WORLDWIDE_ATTACK_ORIGINS[4];
  if (ip.startsWith('91.') || ip.startsWith('194.')) return WORLDWIDE_ATTACK_ORIGINS[0];
  if (ip.startsWith('45.155.') || ip.startsWith('77.')) return WORLDWIDE_ATTACK_ORIGINS[7];
  if (ip.startsWith('218.') || ip.startsWith('103.')) return WORLDWIDE_ATTACK_ORIGINS[1];
  if (ip.startsWith('175.45.')) return WORLDWIDE_ATTACK_ORIGINS[2];
  if (ip.startsWith('5.200.') || ip.startsWith('2.180.')) return WORLDWIDE_ATTACK_ORIGINS[3];
  const idx = stableHash(`${ev.srcIp}-${ev.proto}-${ev.id}`) % WORLDWIDE_ATTACK_ORIGINS.length;
  return WORLDWIDE_ATTACK_ORIGINS[idx];
}

export const ThreatDensityHeatmap: React.FC<ThreatDensityHeatmapProps> = ({
  telemetryEvents,
  firewalls,
  edrSensors,
  onQuarantineIp,
  onInspectFirewalls,
  onInspectEdr,
  onSimulateEuropeSurge,
}) => {
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomLayerRef = useRef<SVGGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const [severityFilter, setSeverityFilter] = useState<SeverityFilter>('all');
  const [showHeatContours, setShowHeatContours] = useState<boolean>(true);
  const [showTopologyLinks, setShowTopologyLinks] = useState<boolean>(true);
  const [showAttackOrigins, setShowAttackOrigins] = useState<boolean>(true);
  const [activeRegion, setActiveRegion] = useState<RegionId>('global');
  const [selectedHubId, setSelectedHubId] = useState<string>('fra-core');
  const [selectedArcId, setSelectedArcId] = useState<string | null>(null);
  const [blockedIocIps, setBlockedIocIps] = useState<Record<string, boolean>>({});
  const [zoomScale, setZoomScale] = useState<number>(1);

  // Build deterministic Natural Earth projection + GeoPath
  const { projection, landPath, bordersPath, graticulePath } = useMemo(() => {
    const proj = d3
      .geoNaturalEarth1()
      .fitExtent(
        [
          [16, 16],
          [SVG_WIDTH - 16, SVG_HEIGHT - 16],
        ],
        factualWorldLand as any
      );
    const pathGen = d3.geoPath(proj);
    return {
      projection: proj,
      landPath: pathGen(factualWorldLand as any) || '',
      bordersPath: pathGen(factualCountryBorders as any) || '',
      graticulePath: pathGen(d3.geoGraticule10()) || '',
    };
  }, []);

  // Aggregate real-time incident frequency & risk density per geographical topology hub
  const hubMetrics = useMemo(() => {
    const filteredEvents = telemetryEvents.filter((ev) => {
      if (severityFilter === 'critical') return ev.severity === 'critical';
      if (severityFilter === 'high_plus') {
        return ev.severity === 'critical' || ev.severity === 'high';
      }
      return true;
    });

    const buckets = new Map<string, TelemetryEvent[]>();
    TOPOLOGY_HUBS.forEach((h) => buckets.set(h.id, []));

    filteredEvents.forEach((ev) => {
      const hubId = mapEventToHubId(ev);
      buckets.get(hubId)?.push(ev);
    });

    const degradedFwBonus = firewalls.filter((f) => f.status === 'degraded').length * 6;
    const highEdrBonus = edrSensors.filter((s) => s.anomalyScore >= 70 || s.status === 'quarantined').length * 8;

    const rawStats = TOPOLOGY_HUBS.map((hub) => {
      const events = buckets.get(hub.id) || [];
      const criticalCount = events.filter((e) => e.severity === 'critical').length;
      const highCount = events.filter((e) => e.severity === 'high').length;
      const mediumCount = events.filter((e) => e.severity === 'medium').length;
      const blockedCount = events.filter(
        (e) => e.action === 'BLOCK' || e.action === 'QUARANTINE'
      ).length;

      // Weighted incident frequency combining live stream + hub baseline + active host alerts
      const liveWeighted =
        criticalCount * 16 + highCount * 9 + mediumCount * 4 + events.length * 1.5;
      const hostPressure =
        hub.id === 'fra-core'
          ? degradedFwBonus
          : hub.id === 'par-dc'
          ? highEdrBonus
          : 0;
      const baselineFactor =
        severityFilter === 'critical' ? hub.baseLoad * 0.25 : severityFilter === 'high_plus' ? hub.baseLoad * 0.5 : hub.baseLoad;
      const rawDensity = Math.round(baselineFactor + liveWeighted + hostPressure);

      // Compute most frequent external source IP in this hub
      const ipCounts = new Map<string, number>();
      events.forEach((e) => {
        if (e.srcIp) ipCounts.set(e.srcIp, (ipCounts.get(e.srcIp) || 0) + 1);
      });
      let topSourceIp: string | null = null;
      let topIpCount = 0;
      ipCounts.forEach((cnt, ip) => {
        if (cnt > topIpCount) {
          topIpCount = cnt;
          topSourceIp = ip;
        }
      });

      const projected = projection(hub.coords) || [SVG_WIDTH / 2, SVG_HEIGHT / 2];

      return {
        hub,
        x: projected[0],
        y: projected[1],
        events,
        totalIncidents: events.length + Math.round(baselineFactor),
        liveEventCount: events.length,
        criticalCount,
        highCount,
        mediumCount,
        blockedCount,
        rawDensity,
        topSourceIp,
      };
    });

    const maxDensity = Math.max(40, ...rawStats.map((s) => s.rawDensity));

    return rawStats.map((item) => {
      const densityScore = Math.min(100, Math.round((item.rawDensity / maxDensity) * 100));
      const riskTier: 'CRITICAL' | 'HIGH' | 'ELEVATED' | 'NOMINAL' =
        densityScore >= 75 || item.criticalCount >= 2
          ? 'CRITICAL'
          : densityScore >= 52 || item.highCount >= 3
          ? 'HIGH'
          : densityScore >= 30
          ? 'ELEVATED'
          : 'NOMINAL';
      return {
        ...item,
        densityScore,
        riskTier,
      };
    });
  }, [telemetryEvents, firewalls, edrSensors, severityFilter, projection]);

  const hubMetricById = useMemo(() => {
    const map = new Map<string, (typeof hubMetrics)[number]>();
    hubMetrics.forEach((m) => map.set(m.hub.id, m));
    return map;
  }, [hubMetrics]);

  // Aggregate metrics per geographical region for quick-zoom cards
  const regionSummaries = useMemo(() => {
    const regions: Exclude<RegionId, 'global'>[] = [
      'europe',
      'caribbean_nap',
      'north_america',
      'apac',
      'latam',
    ];
    return regions.map((rid) => {
      const preset = REGION_PRESETS.find((p) => p.id === rid)!;
      const members = hubMetrics.filter((m) => m.hub.regionId === rid);
      const totalIncidents = members.reduce((sum, m) => sum + m.totalIncidents, 0);
      const criticalCount = members.reduce((sum, m) => sum + m.criticalCount, 0);
      const maxDensity = Math.max(0, ...members.map((m) => m.densityScore));
      const hottestHub = [...members].sort((a, b) => b.densityScore - a.densityScore)[0];
      return {
        id: rid,
        label: preset.label,
        totalIncidents,
        criticalCount,
        maxDensity,
        hubCount: members.length,
        hottestHubId: hottestHub?.hub.id || 'fra-core',
      };
    });
  }, [hubMetrics]);

  const peakHotspot = useMemo(() => {
    return [...hubMetrics].sort((a, b) => b.densityScore - a.densityScore)[0] || hubMetrics[0];
  }, [hubMetrics]);

  const selectedHubMetric =
    hubMetricById.get(selectedHubId) || peakHotspot || hubMetrics[0];

  const connectedLinks = useMemo(() => {
    if (!selectedHubMetric) return [];
    return TOPOLOGY_LINKS.filter(
      (l) => l.source === selectedHubMetric.hub.id || l.target === selectedHubMetric.hub.id
    );
  }, [selectedHubMetric]);

  // Real-time Worldwide Attack Origin Trajectories & IoCs derived from live telemetry stream
  const liveAttackFlows = useMemo(() => {
    const filtered = telemetryEvents.filter((ev) => {
      if (severityFilter === 'critical') return ev.severity === 'critical';
      if (severityFilter === 'high_plus') {
        return ev.severity === 'critical' || ev.severity === 'high';
      }
      return true;
    });

    return filtered.slice(0, 14).map((ev) => {
      const origin = mapEventToOrigin(ev);
      const targetHubId = mapEventToHubId(ev);
      const targetHub = hubMetricById.get(targetHubId) || hubMetrics[0];
      const originProjected = projection(origin.coords) || [SVG_WIDTH / 2, SVG_HEIGHT / 2];

      return {
        id: ev.id,
        timestamp: ev.timestamp,
        srcIp: ev.srcIp || '185.220.101.44',
        dstIp: ev.dstIp || '10.42.0.10',
        protocol: ev.proto,
        severity: ev.severity,
        action: ev.action,
        message: ev.message,
        device: ev.device,
        origin,
        originX: originProjected[0],
        originY: originProjected[1],
        targetHubId: targetHub.hub.id,
        targetHubCity: targetHub.hub.city,
        targetHubName: targetHub.hub.name,
        targetX: targetHub.x,
        targetY: targetHub.y,
      };
    });
  }, [telemetryEvents, severityFilter, hubMetricById, hubMetrics, projection]);

  const handleBlockIocIp = (ip: string) => {
    setBlockedIocIps((prev) => ({ ...prev, [ip]: true }));
    if (onQuarantineIp) onQuarantineIp(ip);
  };

  const handleExportIocCsv = () => {
    const header =
      'Timestamp,Origin_Country,Origin_City,ASN,Source_IP,Target_Hub,Severity,Action,MITRE_ID,IoC_Type,IoC_Value,Message';
    const rows = liveAttackFlows.map((f) =>
      [
        f.timestamp,
        f.origin.country,
        f.origin.city,
        f.origin.asn,
        f.srcIp,
        `${f.targetHubCity} (${f.targetHubName})`,
        f.severity,
        f.action,
        f.origin.mitreId,
        f.origin.iocType,
        f.origin.iocValue,
        `"${f.message.replace(/"/g, '""')}"`,
      ].join(',')
    );
    const blob = new Blob([[header, ...rows].join('\n')], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-live-iocs-${new Date().toISOString().slice(0, 10)}.csv`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  };

  // Initialize D3 zoom behavior
  useEffect(() => {
    if (!svgRef.current || !zoomLayerRef.current) return;
    const svg = d3.select(svgRef.current);
    const layer = d3.select(zoomLayerRef.current);

    const zoomBehavior = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([1, 7])
      .translateExtent([
        [-80, -60],
        [SVG_WIDTH + 80, SVG_HEIGHT + 60],
      ])
      .on('zoom', (event) => {
        layer.attr('transform', event.transform.toString());
        setZoomScale(Number(event.transform.k.toFixed(2)));
      });

    svg.call(zoomBehavior);
    zoomBehaviorRef.current = zoomBehavior;

    return () => {
      svg.on('.zoom', null);
    };
  }, []);

  const zoomToCoords = (coords: [number, number], scale: number, regionId: RegionId) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    const svg = d3.select(svgRef.current);
    setActiveRegion(regionId);

    if (scale <= 1.01) {
      svg
        .transition()
        .duration(600)
        .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
      return;
    }

    const projected = projection(coords);
    if (!projected) return;
    const [px, py] = projected;
    const tx = SVG_WIDTH / 2 - px * scale;
    const ty = SVG_HEIGHT / 2 - py * scale;
    const targetTransform = d3.zoomIdentity.translate(tx, ty).scale(scale);

    svg
      .transition()
      .duration(650)
      .call(zoomBehaviorRef.current.transform, targetTransform);
  };

  const handleSelectRegionPreset = (preset: RegionPreset) => {
    zoomToCoords(preset.center, preset.zoomScale, preset.id);
    if (preset.id !== 'global') {
      const regionSummary = regionSummaries.find((r) => r.id === preset.id);
      if (regionSummary) setSelectedHubId(regionSummary.hottestHubId);
    }
  };

  const handleZoomStep = (factor: number) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    const svg = d3.select(svgRef.current);
    svg.transition().duration(300).call(zoomBehaviorRef.current.scaleBy, factor);
  };

  const handleResetView = () => {
    zoomToCoords([10, 20], 1, 'global');
  };

  const handleFocusPeakHotspot = () => {
    if (!peakHotspot) return;
    setSelectedHubId(peakHotspot.hub.id);
    zoomToCoords(peakHotspot.hub.coords, 4.4, peakHotspot.hub.regionId);
  };

  const totalGlobalIncidents = useMemo(
    () => hubMetrics.reduce((sum, m) => sum + m.totalIncidents, 0),
    [hubMetrics]
  );
  const totalGlobalCritical = useMemo(
    () => hubMetrics.reduce((sum, m) => sum + m.criticalCount, 0),
    [hubMetrics]
  );

  // Inverse scale factor for crisp marker geometry at high zoom levels
  const markerScale = 1 / Math.pow(Math.max(1, zoomScale), 0.55);

  return (
    <div className="space-y-4">
      {/* Top Toolbar: Severity Filters, Layer Toggles & Zoom Controls */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="space-y-1">
          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Flame className="w-4 h-4 text-rose-400 shrink-0" />
            <span>Global Network Topology — Real-Time Threat Density Heatmap</span>
          </h2>
          <p className="text-xs text-slate-400">
            Live incident frequency overlaid across 13 sovereign backbone hubs including Europe, NAP of the Americas (Miami), Global Caribbean Fiber (GCF), and Southern Caribbean Fiber (SCF).
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 text-xs">
          {/* Severity Filter */}
          <div className="inline-flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5 font-mono">
            <Filter className="w-3.5 h-3.5 text-slate-500 ml-2 mr-1 shrink-0" />
            {(
              [
                { id: 'all', label: 'All' },
                { id: 'high_plus', label: 'High+' },
                { id: 'critical', label: 'Critical' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setSeverityFilter(opt.id)}
                className={`px-2 py-1 rounded-md text-[11px] transition-colors ${
                  severityFilter === opt.id
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          {/* Layer Toggles */}
          <button
            type="button"
            onClick={() => setShowHeatContours((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
              showHeatContours
                ? 'bg-rose-500/12 border-rose-500/40 text-rose-200'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Layers className="w-3.5 h-3.5" />
            <span>Heat Layer</span>
          </button>

          <button
            type="button"
            onClick={() => setShowTopologyLinks((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
              showTopologyLinks
                ? 'bg-cyan-500/12 border-cyan-500/40 text-cyan-200'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Network className="w-3.5 h-3.5" />
            <span>Backbone</span>
          </button>

          <button
            type="button"
            onClick={() => setShowAttackOrigins((v) => !v)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-medium transition-colors ${
              showAttackOrigins
                ? 'bg-amber-500/15 border-amber-500/45 text-amber-200'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Radio className="w-3.5 h-3.5" />
            <span>Live Attack Arcs ({liveAttackFlows.length})</span>
          </button>

          {onSimulateEuropeSurge && (
            <button
              type="button"
              onClick={() => {
                onSimulateEuropeSurge();
                const euPreset = REGION_PRESETS.find((p) => p.id === 'europe');
                if (euPreset) handleSelectRegionPreset(euPreset);
              }}
              className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-rose-200 font-semibold text-xs transition-colors whitespace-nowrap"
            >
              <Flame className="w-3.5 h-3.5 text-rose-400" />
              <span>Simulate EU Surge</span>
            </button>
          )}

          {/* Peak Hotspot Auto-Zoom */}
          <button
            type="button"
            onClick={handleFocusPeakHotspot}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-semibold text-xs transition-colors whitespace-nowrap"
          >
            <Crosshair className="w-3.5 h-3.5" />
            <span>Zoom Peak Hotspot</span>
          </button>
        </div>
      </div>

      {/* Main Layout: Interactive D3 Heatmap Canvas + Docked Regional Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-stretch">
        {/* Left 8 Columns: Interactive Global Topology & Threat Density Map */}
        <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col">
          {/* Regional Quick-Zoom Strip (Docked above canvas) */}
          <div className="px-4 py-2.5 border-b border-slate-800 bg-slate-950/60 flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1.5">
              {REGION_PRESETS.map((preset) => {
                const active = activeRegion === preset.id;
                return (
                  <button
                    key={preset.id}
                    type="button"
                    onClick={() => handleSelectRegionPreset(preset)}
                    className={`px-2.5 py-1 rounded-md text-[11px] font-mono transition-colors border ${
                      active
                        ? 'bg-cyan-500/15 border-cyan-500/45 text-cyan-200 font-semibold'
                        : 'bg-slate-900 border-slate-800 text-slate-300 hover:text-white hover:border-slate-700'
                    }`}
                  >
                    {preset.label}
                  </button>
                );
              })}
            </div>

            {/* Zoom Stepper + Readout */}
            <div className="flex items-center gap-1 font-mono text-[11px]">
              <span className="text-slate-400 tabular-nums mr-1.5">{zoomScale.toFixed(1)}x</span>
              <button
                type="button"
                onClick={() => handleZoomStep(1.45)}
                className="p-1.5 rounded-md bg-slate-900 border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700"
                title="Zoom in"
                aria-label="Zoom in"
              >
                <ZoomIn className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => handleZoomStep(0.7)}
                className="p-1.5 rounded-md bg-slate-900 border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700"
                title="Zoom out"
                aria-label="Zoom out"
              >
                <ZoomOut className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={handleResetView}
                className="p-1.5 rounded-md bg-slate-900 border border-slate-800 text-slate-300 hover:text-white hover:border-slate-700"
                title="Reset global view"
                aria-label="Reset global view"
              >
                <RotateCcw className="w-3.5 h-3.5" />
              </button>
            </div>
          </div>

          {/* Interactive D3 SVG Canvas */}
          <div className="relative bg-slate-950 flex-1 min-h-[340px]">
            <svg
              ref={svgRef}
              viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
              width={SVG_WIDTH}
              height={SVG_HEIGHT}
              preserveAspectRatio="xMidYMid meet"
              className="w-full h-auto aspect-[2/1] block cursor-grab active:cursor-grabbing select-none"
              role="img"
              aria-label="Global network topology threat density heatmap"
            >
              <defs>
                {/* Threat Density Heat Kernels */}
                <radialGradient id="heat-critical" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#fb7185" stopOpacity="0.88" />
                  <stop offset="35%" stopColor="#e11d48" stopOpacity="0.48" />
                  <stop offset="70%" stopColor="#f97316" stopOpacity="0.18" />
                  <stop offset="100%" stopColor="#f97316" stopOpacity="0" />
                </radialGradient>
                <radialGradient id="heat-high" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#fbbf24" stopOpacity="0.82" />
                  <stop offset="40%" stopColor="#f59e0b" stopOpacity="0.4" />
                  <stop offset="75%" stopColor="#ea580c" stopOpacity="0.14" />
                  <stop offset="100%" stopColor="#ea580c" stopOpacity="0" />
                </radialGradient>
                <radialGradient id="heat-elevated" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.65" />
                  <stop offset="45%" stopColor="#0284c7" stopOpacity="0.28" />
                  <stop offset="100%" stopColor="#0284c7" stopOpacity="0" />
                </radialGradient>
                <radialGradient id="heat-nominal" cx="50%" cy="50%" r="50%">
                  <stop offset="0%" stopColor="#34d399" stopOpacity="0.52" />
                  <stop offset="50%" stopColor="#059669" stopOpacity="0.2" />
                  <stop offset="100%" stopColor="#059669" stopOpacity="0" />
                </radialGradient>
                <marker
                  id="attack-arrow-critical"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="5"
                  markerHeight="5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#fb7185" />
                </marker>
                <marker
                  id="attack-arrow-high"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="5"
                  markerHeight="5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#fbbf24" />
                </marker>
                <marker
                  id="attack-arrow-default"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="5"
                  markerHeight="5"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1.5 L 10 5 L 0 8.5 z" fill="#38bdf8" />
                </marker>
              </defs>

              <rect width={SVG_WIDTH} height={SVG_HEIGHT} fill="#020617" />

              <g ref={zoomLayerRef}>
                {/* Subtle Coordinate Graticule */}
                <path
                  d={graticulePath}
                  fill="none"
                  stroke="#1e293b"
                  strokeWidth={0.5 * markerScale}
                  strokeOpacity={0.55}
                />

                {/* Factual World Landmasses */}
                <path
                  d={landPath}
                  fill="#0f172a"
                  stroke="#334155"
                  strokeWidth={0.75 * markerScale}
                />

                {/* Crisp Sovereign Country Borders */}
                <path
                  d={bordersPath}
                  fill="none"
                  stroke="#1e293b"
                  strokeWidth={0.55 * markerScale}
                />

                {/* Layer 1: Threat Density Heat Contours */}
                {showHeatContours &&
                  hubMetrics.map((item) => {
                    const radius = (22 + item.densityScore * 0.62) * markerScale;
                    const gradId =
                      item.riskTier === 'CRITICAL'
                        ? 'url(#heat-critical)'
                        : item.riskTier === 'HIGH'
                        ? 'url(#heat-high)'
                        : item.riskTier === 'ELEVATED'
                        ? 'url(#heat-elevated)'
                        : 'url(#heat-nominal)';
                    return (
                      <g key={`heat-${item.hub.id}`} pointerEvents="none">
                        <circle cx={item.x} cy={item.y} r={radius} fill={gradId} />
                        <circle
                          cx={item.x}
                          cy={item.y}
                          r={radius * 0.52}
                          fill="none"
                          stroke={
                            item.riskTier === 'CRITICAL'
                              ? '#fb7185'
                              : item.riskTier === 'HIGH'
                              ? '#fbbf24'
                              : '#38bdf8'
                          }
                          strokeOpacity={0.35}
                          strokeWidth={0.8 * markerScale}
                          strokeDasharray={`${3 * markerScale} ${3 * markerScale}`}
                        />
                      </g>
                    );
                  })}

                {/* Layer 2: Global Network Topology Backbone Links */}
                {showTopologyLinks &&
                  TOPOLOGY_LINKS.map((link) => {
                    const src = hubMetricById.get(link.source);
                    const dst = hubMetricById.get(link.target);
                    if (!src || !dst) return null;
                    const maxLinkRisk = Math.max(src.densityScore, dst.densityScore);
                    const isSelectedLink =
                      link.source === selectedHubId || link.target === selectedHubId;

                    // Gentle quadratic arc for clear visual separation
                    const midX = (src.x + dst.x) / 2;
                    const midY = (src.y + dst.y) / 2 - Math.abs(dst.x - src.x) * 0.08;
                    const strokeColor =
                      maxLinkRisk >= 75
                        ? '#f43f5e'
                        : maxLinkRisk >= 52
                        ? '#f59e0b'
                        : '#22d3ee';

                    return (
                      <path
                        key={link.id}
                        d={`M ${src.x} ${src.y} Q ${midX} ${midY} ${dst.x} ${dst.y}`}
                        fill="none"
                        stroke={strokeColor}
                        strokeOpacity={isSelectedLink ? 0.9 : 0.42}
                        strokeWidth={(isSelectedLink ? 2.1 : 1.15) * markerScale}
                      />
                    );
                  })}

                {/* Layer 2B: Real-Time Worldwide Attack Origin Trajectories (Source Country -> Target Hub) */}
                {showAttackOrigins &&
                  liveAttackFlows.map((flow) => {
                    const isFocused =
                      selectedArcId === flow.id || flow.targetHubId === selectedHubId;
                    const dx = flow.targetX - flow.originX;
                    const dy = flow.targetY - flow.originY;
                    const dist = Math.hypot(dx, dy);
                    const lift = Math.min(95, Math.max(22, dist * 0.22));
                    const ctrlX = (flow.originX + flow.targetX) / 2;
                    const ctrlY = (flow.originY + flow.targetY) / 2 - lift;
                    const strokeColor =
                      flow.severity === 'critical'
                        ? '#fb7185'
                        : flow.severity === 'high'
                        ? '#fbbf24'
                        : '#38bdf8';
                    const markerUrl =
                      flow.severity === 'critical'
                        ? 'url(#attack-arrow-critical)'
                        : flow.severity === 'high'
                        ? 'url(#attack-arrow-high)'
                        : 'url(#attack-arrow-default)';

                    return (
                      <g
                        key={`attack-arc-${flow.id}`}
                        className="cursor-pointer"
                        onClick={(e) => {
                          e.stopPropagation();
                          setSelectedArcId(flow.id);
                          setSelectedHubId(flow.targetHubId);
                        }}
                      >
                        <path
                          d={`M ${flow.originX} ${flow.originY} Q ${ctrlX} ${ctrlY} ${flow.targetX} ${flow.targetY}`}
                          fill="none"
                          stroke={strokeColor}
                          strokeOpacity={isFocused ? 0.92 : 0.45}
                          strokeWidth={(isFocused ? 2.0 : 1.15) * markerScale}
                          strokeDasharray={`${5 * markerScale} ${3.5 * markerScale}`}
                          markerEnd={markerUrl}
                        />
                        {/* Attacker Origin Marker */}
                        <g transform={`translate(${flow.originX}, ${flow.originY})`}>
                          <circle
                            r={(isFocused ? 5.2 : 3.8) * markerScale}
                            fill="#020617"
                            stroke={strokeColor}
                            strokeWidth={1.6 * markerScale}
                          />
                          <circle r={1.6 * markerScale} fill={strokeColor} />
                          <text
                            y={-7.5 * markerScale}
                            textAnchor="middle"
                            fill={strokeColor}
                            fontSize={7.2 * markerScale}
                            fontFamily="ui-monospace, SFMono-Regular, monospace"
                            fontWeight="700"
                          >
                            {flow.origin.countryCode} · {flow.origin.city}
                          </text>
                        </g>
                      </g>
                    );
                  })}

                {/* Layer 3: Interactive Topology Hub Markers + Frequency Counters */}
                {hubMetrics.map((item) => {
                  const isSelected = item.hub.id === selectedHubMetric?.hub.id;
                  const nodeRadius = (isSelected ? 9.5 : 7.5) * markerScale;
                  const ringColor =
                    item.riskTier === 'CRITICAL'
                      ? '#fb7185'
                      : item.riskTier === 'HIGH'
                      ? '#fbbf24'
                      : item.riskTier === 'ELEVATED'
                      ? '#38bdf8'
                      : '#34d399';

                  return (
                    <g
                      key={item.hub.id}
                      transform={`translate(${item.x}, ${item.y})`}
                      onClick={(e) => {
                        e.stopPropagation();
                        setSelectedHubId(item.hub.id);
                      }}
                      onDoubleClick={(e) => {
                        e.stopPropagation();
                        setSelectedHubId(item.hub.id);
                        zoomToCoords(item.hub.coords, 4.4, item.hub.regionId);
                      }}
                      className="cursor-pointer"
                    >
                      {isSelected && (
                        <circle
                          r={nodeRadius + 5 * markerScale}
                          fill="none"
                          stroke="#22d3ee"
                          strokeWidth={1.6 * markerScale}
                        />
                      )}
                      <circle
                        r={nodeRadius}
                        fill="#020617"
                        stroke={ringColor}
                        strokeWidth={2 * markerScale}
                      />
                      <text
                        textAnchor="middle"
                        dominantBaseline="central"
                        fill="#f8fafc"
                        fontSize={7.5 * markerScale}
                        fontFamily="ui-monospace, SFMono-Regular, monospace"
                        fontWeight="700"
                      >
                        {item.totalIncidents}
                      </text>
                      <text
                        y={nodeRadius + 10 * markerScale}
                        textAnchor="middle"
                        fill={isSelected ? '#67e8f9' : '#cbd5e1'}
                        fontSize={8.5 * markerScale}
                        fontFamily="ui-monospace, SFMono-Regular, monospace"
                        fontWeight={isSelected ? '700' : '500'}
                      >
                        {item.hub.city}
                      </text>
                    </g>
                  );
                })}
              </g>
            </svg>
          </div>

          {/* Docked Heat Scale Legend + Global Summary Bar (Outside canvas — zero map obstruction) */}
          <div className="px-4 py-2.5 border-t border-slate-800 bg-slate-950/70 flex flex-wrap items-center justify-between gap-3 text-[11px] font-mono">
            <div className="flex flex-wrap items-center gap-4">
              <span className="text-slate-400">Density Scale:</span>
              <span className="inline-flex items-center gap-1.5 text-emerald-300">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-400/80" />
                Nominal
              </span>
              <span className="inline-flex items-center gap-1.5 text-sky-300">
                <span className="w-2.5 h-2.5 rounded-full bg-sky-400/80" />
                Elevated
              </span>
              <span className="inline-flex items-center gap-1.5 text-amber-300">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-400/80" />
                High Risk
              </span>
              <span className="inline-flex items-center gap-1.5 text-rose-300">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500/90" />
                Critical Hotspot
              </span>
            </div>

            <div className="flex items-center gap-4 text-slate-300 tabular-nums">
              <span>
                Correlated Events:{' '}
                <strong className="text-cyan-300">{totalGlobalIncidents}</strong>
              </span>
              <span>
                Critical:{' '}
                <strong className="text-rose-400">{totalGlobalCritical}</strong>
              </span>
            </div>
          </div>
        </div>

        {/* Right 4 Columns: Docked Regional Hub Inspector */}
        <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-4">
          {selectedHubMetric && (
            <>
              <div className="space-y-4">
                {/* Hub Header */}
                <div className="flex items-start justify-between gap-2 pb-3 border-b border-slate-800">
                  <div>
                    <div className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
                      <MapPin className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                      <span>
                        {selectedHubMetric.hub.city}, {selectedHubMetric.hub.country} ·{' '}
                        {selectedHubMetric.hub.regionLabel}
                      </span>
                    </div>
                    <h3 className="text-sm font-bold text-slate-100 mt-1 font-mono">
                      {selectedHubMetric.hub.name}
                    </h3>
                    <p className="text-xs text-slate-400 mt-0.5">
                      {selectedHubMetric.hub.role}
                    </p>
                  </div>

                  <span
                    className={`text-[11px] font-mono font-bold uppercase shrink-0 ${
                      selectedHubMetric.riskTier === 'CRITICAL'
                        ? 'text-rose-400'
                        : selectedHubMetric.riskTier === 'HIGH'
                        ? 'text-amber-400'
                        : selectedHubMetric.riskTier === 'ELEVATED'
                        ? 'text-sky-400'
                        : 'text-emerald-400'
                    }`}
                  >
                    {selectedHubMetric.riskTier}
                  </span>
                </div>

                {/* Live Incident Frequency KPIs */}
                <div className="grid grid-cols-3 gap-2 font-mono">
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
                    <span className="block text-[10px] text-slate-500 uppercase">Density</span>
                    <span className="block text-base font-bold text-slate-100 tabular-nums mt-0.5">
                      {selectedHubMetric.densityScore}
                      <span className="text-[10px] text-slate-500">/100</span>
                    </span>
                  </div>
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
                    <span className="block text-[10px] text-slate-500 uppercase">Incidents</span>
                    <span className="block text-base font-bold text-cyan-300 tabular-nums mt-0.5">
                      {selectedHubMetric.totalIncidents}
                    </span>
                  </div>
                  <div className="bg-slate-950 border border-slate-800 rounded-lg p-2.5">
                    <span className="block text-[10px] text-slate-500 uppercase">Critical</span>
                    <span className="block text-base font-bold text-rose-400 tabular-nums mt-0.5">
                      {selectedHubMetric.criticalCount}
                    </span>
                  </div>
                </div>

                {/* Platform + Connected Topology Trunks */}
                <div className="space-y-2 text-xs">
                  <div className="flex items-center justify-between text-[11px] font-mono text-slate-400">
                    <span>Enforcement Stack</span>
                    <span className="text-slate-200 truncate max-w-[200px]">
                      {selectedHubMetric.hub.platform}
                    </span>
                  </div>
                  <div className="space-y-1.5 pt-2 border-t border-slate-800">
                    <span className="block text-[10px] font-mono uppercase tracking-wider text-slate-500">
                      Connected Backbone Links ({connectedLinks.length})
                    </span>
                    <div className="space-y-1">
                      {connectedLinks.slice(0, 3).map((link) => {
                        const peerId =
                          link.source === selectedHubMetric.hub.id ? link.target : link.source;
                        const peer = hubMetricById.get(peerId);
                        return (
                          <div
                            key={link.id}
                            className="flex items-center justify-between text-[11px] font-mono bg-slate-950 border border-slate-800/80 rounded-md px-2.5 py-1.5"
                          >
                            <span className="text-slate-200 truncate">
                              {peer?.hub.city || peerId} · {link.label}
                            </span>
                            <span className="text-cyan-400 shrink-0 tabular-nums ml-2">
                              {link.latencyMs}ms
                            </span>
                          </div>
                        );
                      })}
                    </div>
                  </div>
                </div>

                {/* Recent Live Telemetry Mapped to Hub */}
                <div className="space-y-1.5 pt-2 border-t border-slate-800">
                  <span className="block text-[10px] font-mono uppercase tracking-wider text-slate-500">
                    Recent Regional Telemetry ({selectedHubMetric.events.length})
                  </span>
                  {selectedHubMetric.events.length === 0 ? (
                    <p className="text-xs text-slate-500 py-2">
                      Baseline traffic only under current severity filter.
                    </p>
                  ) : (
                    <div className="space-y-1.5 max-h-40 overflow-y-auto pr-1">
                      {selectedHubMetric.events.slice(0, 5).map((ev) => (
                        <div
                          key={ev.id}
                          className="p-2 rounded-lg bg-slate-950 border border-slate-800 text-[11px] space-y-0.5"
                        >
                          <div className="flex items-center justify-between gap-2 font-mono">
                            <span
                              className={`font-semibold uppercase ${
                                ev.severity === 'critical'
                                  ? 'text-rose-400'
                                  : ev.severity === 'high'
                                  ? 'text-amber-400'
                                  : 'text-cyan-400'
                              }`}
                            >
                              {ev.severity} · {ev.action}
                            </span>
                            <span className="text-slate-500 tabular-nums">{ev.srcIp}</span>
                          </div>
                          <p className="text-slate-300 truncate" title={ev.message}>
                            {ev.message}
                          </p>
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>

              {/* Action Footer */}
              <div className="pt-3 border-t border-slate-800 space-y-2">
                <button
                  type="button"
                  onClick={() =>
                    zoomToCoords(
                      selectedHubMetric.hub.coords,
                      4.6,
                      selectedHubMetric.hub.regionId
                    )
                  }
                  className="w-full py-2 px-3 rounded-lg bg-slate-950 hover:bg-slate-800 border border-cyan-500/40 text-xs font-mono font-semibold text-cyan-300 flex items-center justify-center gap-1.5 transition-colors"
                >
                  <ZoomIn className="w-3.5 h-3.5" />
                  <span>Zoom to {selectedHubMetric.hub.city} Cluster</span>
                </button>

                <div className="grid grid-cols-2 gap-2">
                  {selectedHubMetric.topSourceIp && onQuarantineIp ? (
                    <button
                      type="button"
                      onClick={() => onQuarantineIp(selectedHubMetric.topSourceIp!)}
                      className="py-1.5 px-2.5 rounded-lg bg-rose-950/50 hover:bg-rose-950 border border-rose-800/70 text-[11px] font-mono text-rose-200 flex items-center justify-center gap-1 transition-colors truncate"
                      title={`Block ${selectedHubMetric.topSourceIp}`}
                    >
                      <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                      <span className="truncate">Block {selectedHubMetric.topSourceIp}</span>
                    </button>
                  ) : (
                    onInspectFirewalls && (
                      <button
                        type="button"
                        onClick={onInspectFirewalls}
                        className="py-1.5 px-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] font-medium text-slate-200 flex items-center justify-center gap-1 transition-colors"
                      >
                        <Shield className="w-3.5 h-3.5 text-sky-400" />
                        <span>Firewalls</span>
                      </button>
                    )
                  )}

                  {onInspectEdr && (
                    <button
                      type="button"
                      onClick={onInspectEdr}
                      className="py-1.5 px-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-800 text-[11px] font-medium text-slate-200 flex items-center justify-center gap-1 transition-colors"
                    >
                      <Cpu className="w-3.5 h-3.5 text-amber-400" />
                      <span>EDR Fleet</span>
                      <ArrowUpRight className="w-3 h-3 text-slate-500" />
                    </button>
                  )}
                </div>
              </div>
            </>
          )}
        </div>
      </div>

      {/* Regional Risk Breakdown & Click-to-Zoom Cards */}
      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3">
        {regionSummaries.map((reg) => {
          const preset = REGION_PRESETS.find((p) => p.id === reg.id)!;
          const isActive = activeRegion === reg.id;
          const barColor =
            reg.maxDensity >= 75
              ? 'bg-rose-500'
              : reg.maxDensity >= 52
              ? 'bg-amber-400'
              : 'bg-cyan-400';

          return (
            <button
              key={reg.id}
              type="button"
              onClick={() => handleSelectRegionPreset(preset)}
              className={`p-3.5 rounded-xl border text-left transition-colors space-y-2.5 ${
                isActive
                  ? 'bg-slate-900 border-cyan-500/60'
                  : 'bg-slate-900/70 border-slate-800 hover:border-slate-700 hover:bg-slate-900'
              }`}
            >
              <div className="flex items-center justify-between gap-2">
                <span className="text-xs font-semibold text-slate-100">{reg.label}</span>
                <span className="text-[11px] font-mono text-slate-400 tabular-nums">
                  {reg.hubCount} hubs
                </span>
              </div>

              <div className="w-full h-1.5 rounded-full bg-slate-950 overflow-hidden">
                <div
                  className={`h-full rounded-full transition-all duration-300 ${barColor}`}
                  style={{ width: `${Math.max(8, reg.maxDensity)}%` }}
                />
              </div>

              <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                <span className="text-slate-300 flex items-center gap-1">
                  <Activity className="w-3 h-3 text-cyan-400" />
                  {reg.totalIncidents} events
                </span>
                <span
                  className={
                    reg.criticalCount > 0 ? 'text-rose-400 font-semibold' : 'text-slate-500'
                  }
                >
                  {reg.criticalCount} critical
                </span>
              </div>
            </button>
          );
        })}
      </div>

      {/* Real-Time Worldwide Attack Sources & Live IoC Feed */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl overflow-hidden">
        <div className="px-4 py-3 border-b border-slate-800 bg-slate-950/60 flex flex-wrap items-center justify-between gap-2">
          <div>
            <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
              <Globe className="w-4 h-4 text-rose-400 shrink-0" />
              <span>Real-Time Worldwide Attack Sources &amp; Correlated IoC Feed</span>
            </h3>
            <p className="text-xs text-slate-400 mt-0.5">
              Live attacker geolocation, ASN attribution, MITRE ATT&amp;CK mapping, and Indicators of Compromise targeting sovereign hubs. Click any row to highlight its trajectory arc.
            </p>
          </div>
          <button
            type="button"
            onClick={handleExportIocCsv}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors"
          >
            <Download className="w-3.5 h-3.5 text-cyan-400" />
            <span>Export Live IoCs (.csv)</span>
          </button>
        </div>

        <div className="overflow-x-auto font-mono text-xs">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="bg-slate-950 text-slate-400 border-b border-slate-800 text-[11px]">
                <th className="py-2.5 px-3">Origin (Country / ASN)</th>
                <th className="py-2.5 px-3">Source IP</th>
                <th className="py-2.5 px-3">Target Sovereign Hub</th>
                <th className="py-2.5 px-3">MITRE</th>
                <th className="py-2.5 px-3">Correlated IoC</th>
                <th className="py-2.5 px-3">Severity / Action</th>
                <th className="py-2.5 px-3 text-right">Containment</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80">
              {liveAttackFlows.map((flow) => {
                const isSelected = selectedArcId === flow.id;
                const isBlocked = Boolean(blockedIocIps[flow.srcIp]) || flow.action === 'BLOCK' || flow.action === 'QUARANTINE';
                return (
                  <tr
                    key={flow.id}
                    onClick={() => {
                      setSelectedArcId(flow.id);
                      setSelectedHubId(flow.targetHubId);
                    }}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/30' : 'hover:bg-slate-850/60'
                    }`}
                  >
                    <td className="py-2.5 px-3">
                      <div className="text-slate-100 font-semibold">
                        {flow.origin.country} ({flow.origin.city})
                      </div>
                      <div className="text-[10px] text-slate-400">
                        {flow.origin.asn} · {flow.origin.ispLabel}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-rose-300 tabular-nums whitespace-nowrap">
                      {flow.srcIp}
                    </td>
                    <td className="py-2.5 px-3">
                      <div className="text-cyan-300 font-semibold">{flow.targetHubCity}</div>
                      <div className="text-[10px] text-slate-400">{flow.targetHubName}</div>
                    </td>
                    <td className="py-2.5 px-3 text-amber-300 whitespace-nowrap">
                      {flow.origin.mitreId}
                    </td>
                    <td className="py-2.5 px-3 max-w-[240px]">
                      <div className="text-[10px] text-slate-500 uppercase">
                        {flow.origin.iocType}
                      </div>
                      <div className="text-slate-200 truncate" title={flow.origin.iocValue}>
                        {flow.origin.iocValue}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 whitespace-nowrap">
                      <span
                        className={`font-bold uppercase ${
                          flow.severity === 'critical'
                            ? 'text-rose-400'
                            : flow.severity === 'high'
                            ? 'text-amber-400'
                            : 'text-sky-400'
                        }`}
                      >
                        {flow.severity}
                      </span>
                      <span className="text-slate-500 mx-1">·</span>
                      <span className="text-slate-300">{flow.action}</span>
                    </td>
                    <td className="py-2.5 px-3 text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          handleBlockIocIp(flow.srcIp);
                        }}
                        className={`inline-flex items-center gap-1 px-2.5 py-1 rounded border text-[11px] transition-colors ${
                          isBlocked
                            ? 'bg-emerald-950/40 border-emerald-800/70 text-emerald-300'
                            : 'bg-rose-950/40 hover:bg-rose-900/60 border-rose-800/70 text-rose-200'
                        }`}
                      >
                        <Ban className="w-3 h-3" />
                        <span>{isBlocked ? 'IoC Blocked' : 'Block IoC'}</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
    </div>
  );
};
