import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  Crosshair,
  Globe,
  ShieldAlert,
  ShieldCheck,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Layers,
  Target,
  Activity,
  AlertTriangle,
  Lock,
  CheckCircle2,
  Ticket,
  Radar,
  Zap,
  GitFork,
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';
import { factualWorldLand, factualCountryBorders } from '../utils/geoCartography';
import { useTheme } from '../context/ThemeContext';
import {
  useFirebase,
  SupportPriority,
  SupportTicketStatus,
} from '../context/FirebaseContext';
import {
  MULTI_GIGABIT_ENCRYPTED_TUNNELS,
  TOTAL_ENCRYPTED_TUNNEL_GBPS,
  TOTAL_ENCRYPTED_TUNNEL_MPPS,
  type EncryptedTunnelCorridor,
} from '../data/encryptedTunnelCorridors';

interface GlobalCtiIntelligenceMapProps {
  telemetryEvents: TelemetryEvent[];
  onQuarantineIp?: (ip: string) => void;
}

interface MonitoredHub {
  id: string;
  name: string;
  shortLabel: string;
  provider: string;
  coords: [number, number]; // [lng, lat]
}

interface ThreatActorProfile {
  id: string;
  name: string;
  aliases: string;
  motivation: string;
  originProfile: string;
  darkColor: string;
  lightColor: string;
  confidenceAvg: number;
}

interface AttackOriginNode {
  id: string;
  city: string;
  country: string;
  coords: [number, number]; // [lng, lat]
  actorId: string;
  severity: 'critical' | 'high' | 'medium';
  asn: string;
  sampleIp: string;
  blockedEvents: number;
  velocityPps: number;
  confidencePct: number;
  mitreTechniques: string[];
  cveRefs: string[];
  targetHubId: string;
  vectorSummary: string;
}

interface ComputedAttackCluster {
  id: string;
  cx: number;
  cy: number;
  lngLat: [number, number];
  origins: AttackOriginNode[];
  dominantActorId: string;
  severity: 'critical' | 'high' | 'medium';
  totalBlocked: number;
  totalVelocityPps: number;
  avgConfidencePct: number;
  targetHubIds: string[];
  label: string;
}

const MONITORED_INFRA_HUBS: MonitoredHub[] = [
  {
    id: 'hub-paris',
    name: 'Paris Sovereign Core (SecNumCloud 3.2)',
    shortLabel: 'Paris SNC',
    provider: '3DS OUTSCALE · Scaleway · S3NS',
    coords: [2.3522, 48.8566],
  },
  {
    id: 'hub-frankfurt',
    name: 'Frankfurt DE-CIX / IONOS Enclave',
    shortLabel: 'Frankfurt IXP',
    provider: 'IONOS Cloud BSI C5',
    coords: [8.6821, 50.1109],
  },
  {
    id: 'hub-amsterdam',
    name: 'Amsterdam Sovereign DR (nl-ams)',
    shortLabel: 'Amsterdam DR',
    provider: 'Scaleway EU DR',
    coords: [4.9041, 52.3676],
  },
  {
    id: 'hub-miami',
    name: 'Miami NAP of the Americas (ARCOS-1)',
    shortLabel: 'Miami NAP',
    provider: 'Subsea Transit Core',
    coords: [-80.1918, 25.7617],
  },
  {
    id: 'hub-guadeloupe',
    name: 'Pointe-à-Pitre GCF Subsea Hub',
    shortLabel: 'GCF Hub',
    provider: 'Global Caribbean Fiber',
    coords: [-61.5331, 16.2413],
  },
  {
    id: 'hub-singapore',
    name: 'Singapore APAC Sovereign Relay',
    shortLabel: 'Singapore Relay',
    provider: 'APAC PQC Mesh',
    coords: [103.8198, 1.3521],
  },
];

const THREAT_ACTORS: ThreatActorProfile[] = [
  {
    id: 'apt28',
    name: 'APT28 (Fancy Bear)',
    aliases: 'Forest Blizzard · Sofacy',
    motivation: 'State-Sponsored Espionage & Sovereign Cloud Intrusion',
    originProfile: 'Eastern Europe / Bulletproof Relay Mesh',
    darkColor: '#f43f5e',
    lightColor: '#be123c',
    confidenceAvg: 94,
  },
  {
    id: 'volt_typhoon',
    name: 'Volt Typhoon',
    aliases: 'Bronze Silhouette · Vanguard Panda',
    motivation: 'SOHO Edge Hijack & Critical Telecom / Subsea Persistence',
    originProfile: 'Distributed SOHO Proxy Clusters (APAC / US Edge)',
    darkColor: '#f59e0b',
    lightColor: '#b45309',
    confidenceAvg: 91,
  },
  {
    id: 'sandworm',
    name: 'Sandworm (Unit 74455)',
    aliases: 'Seashell Blizzard · Voodoo Bear',
    motivation: 'Energy Grid SCADA / ICS Disruption & Firmware Tampering',
    originProfile: 'Eurasia / Industrial Targeting Infrastructure',
    darkColor: '#ef4444',
    lightColor: '#991b1b',
    confidenceAvg: 95,
  },
  {
    id: 'lazarus',
    name: 'Lazarus Group',
    aliases: 'Hidden Cobra · Diamond Sleet',
    motivation: 'Financial Clearing, Trade Finance & Crypto Treasury Theft',
    originProfile: 'East Asia / Multi-Hop Proxy Relays',
    darkColor: '#a855f7',
    lightColor: '#6d28d9',
    confidenceAvg: 89,
  },
  {
    id: 'ransomhub',
    name: 'RansomHub / LockBit Cluster',
    aliases: 'Affiliate Extortion Network',
    motivation: 'Financially Motivated Ransomware & Data Exfiltration',
    originProfile: 'Western / Eastern EU Compromised VPS Clusters',
    darkColor: '#ec4899',
    lightColor: '#9d174d',
    confidenceAvg: 87,
  },
  {
    id: 'cyberav3ngers',
    name: 'CyberAv3ngers / MuddyWater',
    aliases: 'Seedworm · Static Kitten',
    motivation: 'Maritime Port PLC & Industrial Water/Energy OT Targeting',
    originProfile: 'Middle East / Regional Telecom Relays',
    darkColor: '#fb923c',
    lightColor: '#c2410c',
    confidenceAvg: 88,
  },
];

const INITIAL_ATTACK_ORIGINS: AttackOriginNode[] = [
  {
    id: 'orig-moscow-1',
    city: 'Moscow Relay Cluster',
    country: 'Russia',
    coords: [37.6173, 55.7558],
    actorId: 'apt28',
    severity: 'critical',
    asn: 'AS49505 (Selectel Relay)',
    sampleIp: '185.220.101.44',
    blockedEvents: 4820,
    velocityPps: 2640,
    confidencePct: 96,
    mitreTechniques: ['T1071.001', 'T1190'],
    cveRefs: ['CVE-2024-3400'],
    targetHubId: 'hub-paris',
    vectorSummary: 'Jittered HTTPS C2 beaconing & perimeter credential spray against Paris SecNumCloud gateways',
  },
  {
    id: 'orig-spb-2',
    city: 'St. Petersburg Edge Node',
    country: 'Russia',
    coords: [30.3351, 59.9343],
    actorId: 'sandworm',
    severity: 'critical',
    asn: 'AS12389 (Rostelecom Transit)',
    sampleIp: '91.214.124.88',
    blockedEvents: 3910,
    velocityPps: 2180,
    confidencePct: 95,
    mitreTechniques: ['T1542.001', 'T1486'],
    cveRefs: ['CVE-2024-21887'],
    targetHubId: 'hub-frankfurt',
    vectorSummary: 'Coordinated BGP route flap probes & SCADA IEC-104 substation reconnaissance',
  },
  {
    id: 'orig-minsk-3',
    city: 'Minsk Proxy Cluster',
    country: 'Belarus',
    coords: [27.5615, 53.9045],
    actorId: 'apt28',
    severity: 'high',
    asn: 'AS6697 (Belpak Transit)',
    sampleIp: '178.124.132.19',
    blockedEvents: 2240,
    velocityPps: 1190,
    confidencePct: 92,
    mitreTechniques: ['T1110.003', 'T1078'],
    cveRefs: ['CVE-2023-38606'],
    targetHubId: 'hub-frankfurt',
    vectorSummary: 'Password-spraying campaign targeting federated OIDC & corporate VPN concentrators',
  },
  {
    id: 'orig-chisinau-4',
    city: 'Chisinau Bulletproof VPS',
    country: 'Moldova',
    coords: [28.8638, 47.0105],
    actorId: 'ransomhub',
    severity: 'high',
    asn: 'AS200019 (AlexHost SRL)',
    sampleIp: '176.123.7.211',
    blockedEvents: 2790,
    velocityPps: 1480,
    confidencePct: 89,
    mitreTechniques: ['T1490', 'T1041'],
    cveRefs: ['CVE-2024-27198'],
    targetHubId: 'hub-amsterdam',
    vectorSummary: 'Automated shadow-copy deletion staging & ESXi hypervisor scanner sweep',
  },
  {
    id: 'orig-bucharest-5',
    city: 'Bucharest Affiliate Node',
    country: 'Romania',
    coords: [26.1025, 44.4268],
    actorId: 'ransomhub',
    severity: 'medium',
    asn: 'AS9009 (M247 Europe)',
    sampleIp: '146.70.118.42',
    blockedEvents: 1580,
    velocityPps: 810,
    confidencePct: 86,
    mitreTechniques: ['T1021.001', 'T1047'],
    cveRefs: ['CVE-2024-38077'],
    targetHubId: 'hub-paris',
    vectorSummary: 'RDP brute-force and lateral WMI execution probe dropped at OpenBSD PF edge',
  },
  {
    id: 'orig-ashburn-6',
    city: 'Ashburn Compromised SOHO Hive',
    country: 'United States',
    coords: [-77.4874, 39.0438],
    actorId: 'volt_typhoon',
    severity: 'critical',
    asn: 'AS7018 (Hijacked SOHO Fleet)',
    sampleIp: '198.51.100.187',
    blockedEvents: 6140,
    velocityPps: 3890,
    confidencePct: 93,
    mitreTechniques: ['T1059.004', 'T1090.002'],
    cveRefs: ['CVE-2024-21893'],
    targetHubId: 'hub-miami',
    vectorSummary: 'Living-off-the-Land SOHO router botnet proxying SYN/TLS floods toward NAP of the Americas',
  },
  {
    id: 'orig-dallas-7',
    city: 'Dallas Edge Router Botnet',
    country: 'United States',
    coords: [-96.797, 32.7767],
    actorId: 'volt_typhoon',
    severity: 'high',
    asn: 'AS7922 (Compromised CPE Cluster)',
    sampleIp: '198.51.100.204',
    blockedEvents: 2980,
    velocityPps: 1740,
    confidencePct: 90,
    mitreTechniques: ['T1090.003', 'T1133'],
    cveRefs: ['CVE-2023-27997'],
    targetHubId: 'hub-miami',
    vectorSummary: 'Encrypted multi-hop relay attempting ARCOS-1 subsea transit enumeration',
  },
  {
    id: 'orig-caracas-8',
    city: 'Caracas Transit Relay',
    country: 'Venezuela',
    coords: [-66.9036, 10.4806],
    actorId: 'volt_typhoon',
    severity: 'high',
    asn: 'AS8048 (CANTV Proxy Node)',
    sampleIp: '200.44.32.71',
    blockedEvents: 1920,
    velocityPps: 1120,
    confidencePct: 88,
    mitreTechniques: ['T1046', 'T1071.004'],
    cveRefs: ['CVE-2024-1709'],
    targetHubId: 'hub-guadeloupe',
    vectorSummary: 'DNS tunneling and edge firewall port sweep targeting Caribbean GCF subsea landing station',
  },
  {
    id: 'orig-saopaulo-9',
    city: 'São Paulo Botnet Staging',
    country: 'Brazil',
    coords: [-46.6333, -23.5505],
    actorId: 'ransomhub',
    severity: 'medium',
    asn: 'AS26599 (Compromised Cloud VM)',
    sampleIp: '177.54.148.93',
    blockedEvents: 1340,
    velocityPps: 690,
    confidencePct: 84,
    mitreTechniques: ['T1190', 'T1505.003'],
    cveRefs: ['CVE-2024-4577'],
    targetHubId: 'hub-guadeloupe',
    vectorSummary: 'Web-shell exploitation attempts against trade-finance portal endpoints',
  },
  {
    id: 'orig-tehran-10',
    city: 'Tehran OT Targeting Cluster',
    country: 'Iran',
    coords: [51.389, 35.6892],
    actorId: 'cyberav3ngers',
    severity: 'critical',
    asn: 'AS44244 (Irancell / Regional Transit)',
    sampleIp: '5.160.247.34',
    blockedEvents: 3560,
    velocityPps: 1920,
    confidencePct: 91,
    mitreTechniques: ['T0855', 'T1133'],
    cveRefs: ['CVE-2023-6448'],
    targetHubId: 'hub-paris',
    vectorSummary: 'Unitronics / Modbus TCP industrial PLC scanning aimed at European maritime & water OT zones',
  },
  {
    id: 'orig-dubai-11',
    city: 'Dubai Maritime Relay Hop',
    country: 'UAE',
    coords: [55.2708, 25.2048],
    actorId: 'cyberav3ngers',
    severity: 'medium',
    asn: 'AS5384 (Proxy Exit Node)',
    sampleIp: '94.200.112.18',
    blockedEvents: 1210,
    velocityPps: 540,
    confidencePct: 85,
    mitreTechniques: ['T1595.002', 'T1133'],
    cveRefs: ['CVE-2024-21762'],
    targetHubId: 'hub-frankfurt',
    vectorSummary: 'Automated SSL-VPN vulnerability scanning routed through commercial proxy hops',
  },
  {
    id: 'orig-pyongyang-12',
    city: 'Shenyang / East Asia Financial Relay',
    country: 'China',
    coords: [123.4315, 41.8057],
    actorId: 'lazarus',
    severity: 'critical',
    asn: 'AS4837 (Cross-Border Proxy)',
    sampleIp: '218.25.144.62',
    blockedEvents: 4410,
    velocityPps: 2310,
    confidencePct: 92,
    mitreTechniques: ['T1566.001', 'T1027'],
    cveRefs: ['CVE-2024-3094'],
    targetHubId: 'hub-singapore',
    vectorSummary: 'Spear-phishing payload delivery & SWIFT/settlement API token harvesting attempts',
  },
  {
    id: 'orig-hongkong-13',
    city: 'Hong Kong Trade-API Proxy',
    country: 'Hong Kong',
    coords: [114.1694, 22.3193],
    actorId: 'lazarus',
    severity: 'high',
    asn: 'AS45102 (Cloud Transit Relay)',
    sampleIp: '47.242.91.155',
    blockedEvents: 2860,
    velocityPps: 1510,
    confidencePct: 88,
    mitreTechniques: ['T1055', 'T1071.001'],
    cveRefs: ['CVE-2024-24919'],
    targetHubId: 'hub-singapore',
    vectorSummary: 'Memory-resident loader beaconing blocked by Linux eBPF/XDP kernel hooks',
  },
  {
    id: 'orig-beijing-14',
    city: 'Beijing Telecom Research Cluster',
    country: 'China',
    coords: [116.4074, 39.9042],
    actorId: 'volt_typhoon',
    severity: 'high',
    asn: 'AS4134 (Backbone Probe Origin)',
    sampleIp: '202.97.33.109',
    blockedEvents: 3320,
    velocityPps: 1850,
    confidencePct: 90,
    mitreTechniques: ['T1190', 'T1562.001'],
    cveRefs: ['CVE-2024-21887'],
    targetHubId: 'hub-singapore',
    vectorSummary: 'Zero-day edge appliance fingerprinting & post-quantum handshake downgrade probe',
  },
  {
    id: 'orig-almaty-15',
    city: 'Almaty Transit Cluster',
    country: 'Kazakhstan',
    coords: [76.8897, 43.2389],
    actorId: 'sandworm',
    severity: 'high',
    asn: 'AS9198 (Kazakhtelecom Relay)',
    sampleIp: '95.56.234.14',
    blockedEvents: 2150,
    velocityPps: 1090,
    confidencePct: 91,
    mitreTechniques: ['T1542.001', 'T1078'],
    cveRefs: ['CVE-2024-3400'],
    targetHubId: 'hub-amsterdam',
    vectorSummary: 'Signed firmware verification bypass attempt targeting European energy telemetry relays',
  },
  {
    id: 'orig-lagos-16',
    city: 'Lagos BEC & Credential Cluster',
    country: 'Nigeria',
    coords: [3.3792, 6.5244],
    actorId: 'ransomhub',
    severity: 'medium',
    asn: 'AS37148 (Regional Mobile Exit)',
    sampleIp: '102.89.45.212',
    blockedEvents: 1180,
    velocityPps: 490,
    confidencePct: 83,
    mitreTechniques: ['T1566.002', 'T1539'],
    cveRefs: ['CVE-2023-23397'],
    targetHubId: 'hub-paris',
    vectorSummary: 'Session-cookie theft & invoice-tampering phishing infrastructure targeting European finance ops',
  },
];

const SEVERITY_RANK: Record<'critical' | 'high' | 'medium', number> = {
  critical: 3,
  high: 2,
  medium: 1,
};

interface BgpPrefixHijackEvent {
  id: string;
  prefix: string;
  hijackType: 'ORIGIN_HIJACK' | 'SUBPREFIX_24' | 'AS_PATH_LEAK';
  legitimateAsn: string;
  rogueAsn: string;
  originCity: string;
  rogueCity: string;
  targetHubLabel: string;
  sourceCoords: [number, number];
  rogueCoords: [number, number];
  targetCoords: [number, number];
  divertedGbps: number;
  rpkiStatus: 'INVALID_ORIGIN' | 'INVALID_MAXLEN';
  rfcRef: string;
}

const BGP_PREFIX_HIJACK_EVENTS: BgpPrefixHijackEvent[] = [
  {
    id: 'bgp-hijack-de-fr',
    prefix: '198.51.100.0/24',
    hijackType: 'SUBPREFIX_24',
    legitimateAsn: 'AS6695 (DE-CIX)',
    rogueAsn: 'AS49505 (Rogue Transit)',
    originCity: 'Frankfurt FR5',
    rogueCity: 'St. Petersburg Collector',
    targetHubLabel: 'Paris PA4',
    sourceCoords: [8.6821, 50.1109],
    rogueCoords: [30.3351, 59.9343],
    targetCoords: [2.3522, 48.8566],
    divertedGbps: 42.8,
    rpkiStatus: 'INVALID_MAXLEN',
    rfcRef: 'RFC 6811 / RFC 8481',
  },
  {
    id: 'bgp-hijack-sg-eu',
    prefix: '203.0.113.0/24',
    hijackType: 'ORIGIN_HIJACK',
    legitimateAsn: 'AS4657 (SGIX)',
    rogueAsn: 'AS4837 (Cross-Border Leak)',
    originCity: 'Singapore SGIX',
    rogueCity: 'Beijing Transit Hub',
    targetHubLabel: 'Frankfurt FR5',
    sourceCoords: [103.8198, 1.3521],
    rogueCoords: [116.4074, 39.9042],
    targetCoords: [8.6821, 50.1109],
    divertedGbps: 31.4,
    rpkiStatus: 'INVALID_ORIGIN',
    rfcRef: 'RFC 6811 / RFC 8205',
  },
  {
    id: 'bgp-hijack-us-nl',
    prefix: '192.0.2.0/24',
    hijackType: 'AS_PATH_LEAK',
    legitimateAsn: 'AS7018 (Equinix Ashburn)',
    rogueAsn: 'AS200019 (Chisinau Relay)',
    originCity: 'Miami NAP',
    rogueCity: 'Chisinau Transit',
    targetHubLabel: 'Amsterdam AMS-IX',
    sourceCoords: [-80.1918, 25.7617],
    rogueCoords: [28.8638, 47.0105],
    targetCoords: [4.9041, 52.3676],
    divertedGbps: 19.6,
    rpkiStatus: 'INVALID_ORIGIN',
    rfcRef: 'RFC 7908 / RFC 9234',
  },
];

const SVG_WIDTH = 960;
const SVG_HEIGHT = 470;

export const GlobalCtiIntelligenceMap: React.FC<GlobalCtiIntelligenceMapProps> = ({
  telemetryEvents,
  onQuarantineIp,
}) => {
  const { isSocLight } = useTheme();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const surgeCanvasRef = useRef<HTMLCanvasElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);
  const zoomTransformRef = useRef<d3.ZoomTransform>(d3.zoomIdentity);

  const { user, createSupportTicket, updateSupportTicket } = useFirebase();
  const [selectedActorId, setSelectedActorId] = useState<string>('all');
  const [clusterRadiusPx, setClusterRadiusPx] = useState<number>(38);
  const [showArcs, setShowArcs] = useState<boolean>(true);
  const [showBgpHijacks, setShowBgpHijacks] = useState<boolean>(true);
  const [showTicketsOnMap, setShowTicketsOnMap] = useState<boolean>(true);
  const [surgeIntensity, setSurgeIntensity] = useState<'normal' | 'elevated' | 'critical'>('elevated');
  const [surgeWaveActive, setSurgeWaveActive] = useState<boolean>(false);
  const [bgpHijackBurstActive, setBgpHijackBurstActive] = useState<boolean>(false);
  const [mitigatedHijackIds, setMitigatedHijackIds] = useState<string[]>([]);
  const surgeWaveUntilRef = useRef<number>(0);
  const bgpHijackBurstUntilRef = useRef<number>(0);
  const [zoomK, setZoomK] = useState<number>(1);
  const [selectedClusterId, setSelectedClusterId] = useState<string | null>(null);
  const [hoveredClusterId, setHoveredClusterId] = useState<string | null>(null);
  const [quarantinedIps, setQuarantinedIps] = useState<string[]>([]);
  const [ctiTickets, setCtiTickets] = useState<
    {
      id: string;
      ticketId: string;
      clusterId: string;
      title: string;
      priority: SupportPriority;
      status: SupportTicketStatus;
      coords: [number, number];
      srcIp: string;
      actorName: string;
      persisted?: boolean;
    }[]
  >([
    {
      id: 'cti-tkt-1',
      ticketId: 'SOC-CTI-401',
      clusterId: 'cluster-0',
      title: 'Sandworm Modbus/TCP Reconnaissance Cluster',
      priority: 'P1_CRITICAL',
      status: 'TRIAGING',
      coords: [37.6173, 55.7558],
      srcIp: '91.199.212.52',
      actorName: 'Sandworm (APT44)',
    },
    {
      id: 'cti-tkt-2',
      ticketId: 'SOC-CTI-408',
      clusterId: 'cluster-1',
      title: 'Lazarus SWIFT API Token Harvesting Wave',
      priority: 'P2_HIGH',
      status: 'OPEN',
      coords: [123.4315, 41.8057],
      srcIp: '218.25.144.62',
      actorName: 'Lazarus Group',
    },
  ]);
  const [ticketNotice, setTicketNotice] = useState<string | null>(null);
  const [showTelemetryFx, setShowTelemetryFx] = useState<boolean>(true);
  const [showEncryptedTunnels, setShowEncryptedTunnels] = useState<boolean>(true);
  const [selectedTunnelId, setSelectedTunnelId] = useState<string>(
    MULTI_GIGABIT_ENCRYPTED_TUNNELS[0].id
  );

  // Live telemetry amplification from the SOC stream
  const liveBlockedBoost = useMemo(
    () =>
      telemetryEvents.filter(
        (e) => e.action === 'BLOCK' || e.action === 'QUARANTINE' || e.severity === 'critical'
      ).length,
    [telemetryEvents]
  );

  // Filter origins by selected threat actor and enrich with live SOC telemetry volume
  const activeOrigins = useMemo(() => {
    const filtered =
      selectedActorId === 'all'
        ? INITIAL_ATTACK_ORIGINS
        : INITIAL_ATTACK_ORIGINS.filter((o) => o.actorId === selectedActorId);

    return filtered.map((origin, idx) => {
      const dynamicAdd = liveBlockedBoost > 0 ? ((liveBlockedBoost * (idx + 3)) % 47) : 0;
      return {
        ...origin,
        blockedEvents: origin.blockedEvents + dynamicAdd,
      };
    });
  }, [selectedActorId, liveBlockedBoost]);

  // D3 Natural Earth projection
  const projection = useMemo(() => {
    return d3
      .geoNaturalEarth1()
      .fitExtent(
        [
          [16, 16],
          [SVG_WIDTH - 16, SVG_HEIGHT - 16],
        ],
        factualWorldLand
      );
  }, []);

  const geoPath = useMemo(() => d3.geoPath(projection), [projection]);

  // Dynamic spatial clustering Engine (re-clusters smoothly as radius slider or zoom scale changes)
  const clusters = useMemo<ComputedAttackCluster[]>(() => {
    const effectiveRadius = clusterRadiusPx <= 2 ? 0 : clusterRadiusPx / Math.pow(zoomK, 0.72);
    const projected = activeOrigins
      .map((origin) => {
        const pt = projection(origin.coords);
        return pt ? { origin, x: pt[0], y: pt[1] } : null;
      })
      .filter((item): item is { origin: AttackOriginNode; x: number; y: number } => item !== null)
      .sort((a, b) => b.origin.blockedEvents - a.origin.blockedEvents);

    const groups: {
      items: { origin: AttackOriginNode; x: number; y: number }[];
      cx: number;
      cy: number;
    }[] = [];

    for (const item of projected) {
      let matchedGroup: (typeof groups)[number] | null = null;
      if (effectiveRadius > 0) {
        let bestDist = Infinity;
        for (const g of groups) {
          const dist = Math.hypot(item.x - g.cx, item.y - g.cy);
          if (dist <= effectiveRadius && dist < bestDist) {
            bestDist = dist;
            matchedGroup = g;
          }
        }
      }

      if (matchedGroup) {
        matchedGroup.items.push(item);
        const totalWeight = matchedGroup.items.reduce((s, m) => s + m.origin.blockedEvents, 0);
        matchedGroup.cx =
          matchedGroup.items.reduce((s, m) => s + m.x * m.origin.blockedEvents, 0) / totalWeight;
        matchedGroup.cy =
          matchedGroup.items.reduce((s, m) => s + m.y * m.origin.blockedEvents, 0) / totalWeight;
      } else {
        groups.push({
          items: [item],
          cx: item.x,
          cy: item.y,
        });
      }
    }

    return groups.map((g, idx) => {
      const origins = g.items.map((m) => m.origin);
      const totalBlocked = origins.reduce((sum, o) => sum + o.blockedEvents, 0);
      const totalVelocityPps = origins.reduce((sum, o) => sum + o.velocityPps, 0);
      const avgConfidencePct = Math.round(
        origins.reduce((sum, o) => sum + o.confidencePct, 0) / origins.length
      );

      // Dominant actor by blocked volume
      const actorScores: Record<string, number> = {};
      origins.forEach((o) => {
        actorScores[o.actorId] = (actorScores[o.actorId] || 0) + o.blockedEvents;
      });
      const dominantActorId =
        Object.entries(actorScores).sort((a, b) => b[1] - a[1])[0]?.[0] || origins[0].actorId;

      const severity = origins.reduce<'critical' | 'high' | 'medium'>(
        (acc, o) => (SEVERITY_RANK[o.severity] > SEVERITY_RANK[acc] ? o.severity : acc),
        'medium'
      );

      const targetHubIds = Array.from(new Set(origins.map((o) => o.targetHubId)));
      const inverted = projection.invert?.([g.cx, g.cy]) || origins[0].coords;
      const label =
        origins.length === 1
          ? `${origins[0].city} (${origins[0].country})`
          : `${origins[0].country} & Regional Cluster (${origins.length} sources)`;

      return {
        id: `cluster-${origins.map((o) => o.id).join('_')}-${idx}`,
        cx: g.cx,
        cy: g.cy,
        lngLat: [inverted[0], inverted[1]],
        origins,
        dominantActorId,
        severity,
        totalBlocked,
        totalVelocityPps,
        avgConfidencePct,
        targetHubIds,
        label,
      };
    });
  }, [activeOrigins, projection, clusterRadiusPx, zoomK]);

  // Keep selected cluster valid across re-clustering or actor filters
  const activeCluster = useMemo(() => {
    if (clusters.length === 0) return null;
    if (selectedClusterId) {
      const exact = clusters.find((c) => c.id === selectedClusterId);
      if (exact) return exact;
    }
    return clusters[0];
  }, [clusters, selectedClusterId]);

  const hoveredCluster = useMemo(
    () => (hoveredClusterId ? clusters.find((c) => c.id === hoveredClusterId) || null : null),
    [clusters, hoveredClusterId]
  );

  // Initialize D3 Zoom once on mount
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const svg = d3.select(svgEl);
    const zoomGroup = svg.select<SVGGElement>('.cti-zoom-layer');

    const zoom = d3
      .zoom<SVGSVGElement, unknown>()
      .scaleExtent([1, 5.5])
      .translateExtent([
        [-60, -40],
        [SVG_WIDTH + 60, SVG_HEIGHT + 40],
      ])
      .on('zoom', (event) => {
        zoomTransformRef.current = event.transform;
        zoomGroup.attr('transform', event.transform.toString());
        setZoomK(Number(event.transform.k.toFixed(2)));
      });

    svg.call(zoom);
    zoomBehaviorRef.current = zoom;

    return () => {
      svg.on('.zoom', null);
    };
  }, []);

  // Render D3 Cartographic Map, Geodesic Attribution Arcs, Infrastructure Hubs & Attack Clusters
  useEffect(() => {
    const svgEl = svgRef.current;
    if (!svgEl) return;

    const svg = d3.select(svgEl);
    const rootG = svg.select<SVGGElement>('.cti-zoom-layer');

    // Theme-specific high-contrast cartographic palettes
    const palette = isSocLight
      ? {
          ocean: '#e2e8f0',
          graticule: '#cbd5e1',
          landFill: '#ffffff',
          landStroke: '#64748b',
          borderStroke: '#94a3b8',
          hubFill: '#0284c7',
          hubStroke: '#0f172a',
          hubLabelFill: '#0f172a',
          hubLabelBg: '#f8fafc',
          clusterText: '#ffffff',
          selectionRing: '#0f172a',
        }
      : {
          ocean: '#020617',
          graticule: '#1e293b',
          landFill: '#0f172a',
          landStroke: '#334155',
          borderStroke: '#1e293b',
          hubFill: '#22d3ee',
          hubStroke: '#020617',
          hubLabelFill: '#e2e8f0',
          hubLabelBg: '#0f172a',
          clusterText: '#ffffff',
          selectionRing: '#f8fafc',
        };

    // 1. Base geography layer (BlackOps tactical dark cartography)
    const geoLayer = rootG.select<SVGGElement>('.layer-geo');
    geoLayer.selectAll('*').remove();

    geoLayer
      .append('rect')
      .attr('x', -120)
      .attr('y', -120)
      .attr('width', SVG_WIDTH + 240)
      .attr('height', SVG_HEIGHT + 240)
      .attr('fill', isSocLight ? palette.ocean : 'url(#cti-ocean-vignette)');

    geoLayer
      .append('path')
      .datum(d3.geoGraticule10())
      .attr('d', geoPath as unknown as string)
      .attr('fill', 'none')
      .attr('stroke', palette.graticule)
      .attr('stroke-width', 0.45 / Math.sqrt(zoomK))
      .attr('stroke-opacity', isSocLight ? 0.85 : 0.48)
      .attr('stroke-dasharray', '2 3');

    geoLayer
      .append('path')
      .datum(factualWorldLand)
      .attr('d', geoPath as unknown as string)
      .attr('fill', isSocLight ? palette.landFill : '#0b1324')
      .attr('stroke', isSocLight ? palette.landStroke : '#1e3a5f')
      .attr('stroke-width', 0.9 / Math.sqrt(zoomK));

    geoLayer
      .append('path')
      .datum(factualCountryBorders)
      .attr('d', geoPath as unknown as string)
      .attr('fill', 'none')
      .attr('stroke', palette.borderStroke)
      .attr('stroke-width', 0.45 / Math.sqrt(zoomK))
      .attr('stroke-opacity', isSocLight ? 0.8 : 0.6);

    // 2. Geodesic Attribution Arcs + Glowing Telemetry Photon Streams Layer
    const arcLayer = rootG.select<SVGGElement>('.layer-arcs');
    arcLayer.selectAll('*').remove();

    if (showArcs) {
      const lineGen = d3
        .line<[number, number]>()
        .curve(d3.curveCatmullRom.alpha(0.5));

      let arcIndex = 0;
      clusters.forEach((cluster) => {
        const actor = THREAT_ACTORS.find((a) => a.id === cluster.dominantActorId);
        const strokeColor = actor
          ? isSocLight
            ? actor.lightColor
            : actor.darkColor
          : isSocLight
            ? '#be123c'
            : '#f43f5e';
        const isFocused = activeCluster?.id === cluster.id;

        cluster.targetHubIds.forEach((hubId) => {
          const hub = MONITORED_INFRA_HUBS.find((h) => h.id === hubId);
          if (!hub) return;

          const interp = d3.geoInterpolate(cluster.lngLat, hub.coords);
          const pts: [number, number][] = [];
          const steps = 24;
          for (let i = 0; i <= steps; i++) {
            const p = projection(interp(i / steps));
            if (p) pts.push(p);
          }

          if (pts.length >= 2) {
            const pathD = lineGen(pts) || '';
            const arcId = `cti-arc-${arcIndex++}`;

            // Ambient glowing trajectory under-halo
            if (showTelemetryFx && !isSocLight) {
              arcLayer
                .append('path')
                .attr('d', pathD)
                .attr('fill', 'none')
                .attr('stroke', strokeColor)
                .attr('stroke-width', (isFocused ? 4.4 : 2.6) / Math.sqrt(zoomK))
                .attr('stroke-opacity', isFocused ? 0.34 : 0.16)
                .attr('filter', 'url(#cti-particle-glow)');
            }

            // Primary animated strike vector line
            arcLayer
              .append('path')
              .attr('id', arcId)
              .attr('d', pathD)
              .attr('fill', 'none')
              .attr('stroke', strokeColor)
              .attr('stroke-width', (isFocused ? 2.1 : 1.15) / Math.sqrt(zoomK))
              .attr('stroke-opacity', isFocused ? 0.96 : isSocLight ? 0.62 : 0.54)
              .attr(
                'class',
                showTelemetryFx
                  ? isFocused
                    ? 'cti-arc-energy-stream-focused'
                    : 'cti-arc-energy-stream'
                  : ''
              );

            // Glowing telemetry particle packets streaking along geodesic strike arc
            if (showTelemetryFx) {
              const packetCount = isFocused || cluster.severity === 'critical' ? 2 : 1;
              const baseDuration =
                cluster.severity === 'critical' ? 2.2 : cluster.severity === 'high' ? 2.9 : 3.6;

              for (let pIdx = 0; pIdx < packetCount; pIdx++) {
                const particle = arcLayer
                  .append('circle')
                  .attr('r', (isFocused ? 3.2 : 2.35) / Math.sqrt(zoomK))
                  .attr('fill', '#ffffff')
                  .attr('stroke', strokeColor)
                  .attr('stroke-width', 1.4 / Math.sqrt(zoomK))
                  .attr('filter', isSocLight ? null : 'url(#cti-particle-glow)')
                  .attr('pointer-events', 'none');

                particle
                  .append('animateMotion')
                  .attr('dur', `${(baseDuration + (arcIndex % 3) * 0.35).toFixed(2)}s`)
                  .attr('begin', `${(pIdx * (baseDuration / packetCount) + (arcIndex % 5) * 0.25).toFixed(2)}s`)
                  .attr('repeatCount', 'indefinite')
                  .attr('path', pathD);
              }
            }
          }
        });
      });
    }

    // 2B. Multi-Gigabit Encrypted Tunnel Corridors (High-FPS Native SVG Bidirectional Packet Trains)
    const tunnelLayer = rootG.select<SVGGElement>('.layer-tunnels');
    tunnelLayer.selectAll('*').remove();

    if (showEncryptedTunnels) {
      const reducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;
      const tunnelLineGen = d3
        .line<[number, number]>()
        .curve(d3.curveCatmullRom.alpha(0.5));
      const scaleInv = 1 / Math.sqrt(zoomK);

      MULTI_GIGABIT_ENCRYPTED_TUNNELS.forEach((tunnel, tIdx) => {
        const interp = d3.geoInterpolate(tunnel.sourceCoords, tunnel.targetCoords);
        const pts: [number, number][] = [];
        const steps = 28;
        for (let i = 0; i <= steps; i++) {
          const p = projection(interp(i / steps));
          if (p) pts.push(p);
        }
        if (pts.length < 2) return;

        const pathD = tunnelLineGen(pts) || '';
        const isSelected = selectedTunnelId === tunnel.id;
        const laneStroke = isSocLight ? '#047857' : tunnel.color;
        const laneGlow = isSocLight ? '#059669' : tunnel.glowColor;
        const bandwidthWeight = tunnel.throughputGbps >= 100 ? 2.4 : tunnel.throughputGbps >= 80 ? 2.0 : 1.65;

        // Luminous encrypted fiber sheath under-glow
        if (!isSocLight) {
          tunnelLayer
            .append('path')
            .attr('d', pathD)
            .attr('fill', 'none')
            .attr('stroke', laneGlow)
            .attr('stroke-width', (isSelected ? bandwidthWeight * 3.1 : bandwidthWeight * 2.2) * scaleInv)
            .attr('stroke-opacity', isSelected ? 0.34 : 0.17)
            .attr('filter', 'url(#cti-particle-glow)')
            .attr('pointer-events', 'none');
        }

        // Primary clickable multi-gigabit encrypted conduit line
        tunnelLayer
          .append('path')
          .attr('d', pathD)
          .attr('fill', 'none')
          .attr('stroke', laneStroke)
          .attr('stroke-width', (isSelected ? bandwidthWeight * 1.35 : bandwidthWeight) * scaleInv)
          .attr('stroke-opacity', isSelected ? 0.96 : 0.72)
          .attr('stroke-linecap', 'round')
          .style('cursor', 'pointer')
          .on('click', (event) => {
            event.stopPropagation();
            setSelectedTunnelId(tunnel.id);
          });

        // High-FPS GPU-composited bidirectional SVG packet-train capsules along geodesic path
        if (showTelemetryFx && !reducedMotion) {
          const fwdDur = tunnel.durationSec;
          const capW = (tunnel.throughputGbps >= 80 ? 8.2 : 6.6) * scaleInv;
          const capH = (tunnel.throughputGbps >= 80 ? 2.5 : 2.1) * scaleInv;

          for (let p = 0; p < tunnel.forwardPackets; p++) {
            const beginSec = ((fwdDur / tunnel.forwardPackets) * p + tIdx * 0.13).toFixed(2);

            const packetGroup = tunnelLayer
              .append('g')
              .attr('pointer-events', 'none');

            packetGroup
              .append('rect')
              .attr('x', -capW / 2)
              .attr('y', -capH / 2)
              .attr('width', capW)
              .attr('height', capH)
              .attr('rx', capH / 2)
              .attr('fill', isSocLight ? '#047857' : '#ecfeff')
              .attr('stroke', laneGlow)
              .attr('stroke-width', 0.9 * scaleInv)
              .attr('filter', isSocLight ? null : 'url(#cti-particle-glow)');

            packetGroup
              .append('animateMotion')
              .attr('dur', `${fwdDur.toFixed(2)}s`)
              .attr('begin', `${beginSec}s`)
              .attr('repeatCount', 'indefinite')
              .attr('rotate', 'auto')
              .attr('path', pathD);
          }

          // Reverse full-duplex encrypted return telemetry bursts
          const revDur = fwdDur * 1.18;
          const revCapW = capW * 0.72;
          const revCapH = capH * 0.78;
          for (let r = 0; r < tunnel.reversePackets; r++) {
            const beginSec = ((revDur / tunnel.reversePackets) * r + tIdx * 0.21).toFixed(2);
            const revGroup = tunnelLayer
              .append('g')
              .attr('pointer-events', 'none')
              .attr('opacity', 0.82);

            revGroup
              .append('rect')
              .attr('x', -revCapW / 2)
              .attr('y', -revCapH / 2)
              .attr('width', revCapW)
              .attr('height', revCapH)
              .attr('rx', revCapH / 2)
              .attr('fill', laneGlow);

            revGroup
              .append('animateMotion')
              .attr('dur', `${revDur.toFixed(2)}s`)
              .attr('begin', `${beginSec}s`)
              .attr('repeatCount', 'indefinite')
              .attr('rotate', 'auto')
              .attr('keyPoints', '1;0')
              .attr('keyTimes', '0;1')
              .attr('calcMode', 'linear')
              .attr('path', pathD);
          }
        }

        // Compact geodesic midpoint throughput callout
        const midPt = pts[Math.floor(pts.length / 2)];
        if (midPt) {
          tunnelLayer
            .append('text')
            .attr('x', midPt[0])
            .attr('y', midPt[1] - 6 * scaleInv)
            .attr('text-anchor', 'middle')
            .attr('font-size', `${8 * scaleInv}px`)
            .attr('font-family', 'JetBrains Mono, monospace')
            .attr('font-weight', '700')
            .attr('fill', isSelected ? '#ecfeff' : laneGlow)
            .attr('paint-order', 'stroke')
            .attr('stroke', isSocLight ? '#ffffff' : '#020617')
            .attr('stroke-width', 2.4 * scaleInv)
            .style('cursor', 'pointer')
            .text(`${tunnel.throughputGbps}G PQC`)
            .on('click', (event) => {
              event.stopPropagation();
              setSelectedTunnelId(tunnel.id);
            });
        }
      });
    }

    // 3. Monitored AegisCore Sovereign Hubs Layer (with tactical defense halo)
    const hubLayer = rootG.select<SVGGElement>('.layer-hubs');
    hubLayer.selectAll('*').remove();

    MONITORED_INFRA_HUBS.forEach((hub, hubIdx) => {
      const pt = projection(hub.coords);
      if (!pt) return;

      const g = hubLayer
        .append('g')
        .attr('transform', `translate(${pt[0]}, ${pt[1]})`);

      const size = 5.6 / Math.sqrt(zoomK);

      // Rotating dashed tactical defense shield ring
      if (showTelemetryFx) {
        g.append('circle')
          .attr('r', size * 2.05)
          .attr('fill', 'none')
          .attr('stroke', palette.hubFill)
          .attr('stroke-width', 0.9 / Math.sqrt(zoomK))
          .attr('stroke-opacity', isSocLight ? 0.55 : 0.62)
          .attr('stroke-dasharray', `${3 / Math.sqrt(zoomK)} ${2.4 / Math.sqrt(zoomK)}`)
          .attr('class', 'cti-hub-shield-ring')
          .style('animation-delay', `${(hubIdx * 0.45).toFixed(2)}s`);
      }

      // Diamond marker for monitored sovereign infrastructure
      g.append('path')
        .attr('d', `M 0 ${-size} L ${size} 0 L 0 ${size} L ${-size} 0 Z`)
        .attr('fill', palette.hubFill)
        .attr('stroke', palette.hubStroke)
        .attr('stroke-width', 1.2 / Math.sqrt(zoomK))
        .attr('filter', showTelemetryFx && !isSocLight ? 'url(#cti-hub-glow)' : null);

      g.append('text')
        .attr('x', size + 4.5 / Math.sqrt(zoomK))
        .attr('y', 3 / Math.sqrt(zoomK))
        .attr('font-size', `${9.5 / Math.sqrt(zoomK)}px`)
        .attr('font-family', 'JetBrains Mono, monospace')
        .attr('font-weight', '700')
        .attr('fill', palette.hubLabelFill)
        .attr('paint-order', 'stroke')
        .attr('stroke', palette.hubLabelBg)
        .attr('stroke-width', 2.5 / Math.sqrt(zoomK))
        .text(hub.shortLabel);
    });

    // 4. Localized Attack Source Clusters Layer (Custom CSS Pulses + Glowing Orbiting Particles)
    const clusterLayer = rootG.select<SVGGElement>('.layer-clusters');
    clusterLayer.selectAll('*').remove();

    const maxBlocked = d3.max(clusters, (c) => c.totalBlocked) || 5000;
    const radiusScale = d3.scaleSqrt().domain([500, maxBlocked]).range([6.5, 18.5]);

    clusters.forEach((cluster, clusterIdx) => {
      const actor = THREAT_ACTORS.find((a) => a.id === cluster.dominantActorId);
      const fillColor = actor
        ? isSocLight
          ? actor.lightColor
          : actor.darkColor
        : isSocLight
          ? '#be123c'
          : '#f43f5e';
      const isSelected = activeCluster?.id === cluster.id;
      const isCritical = cluster.severity === 'critical';
      const baseR = radiusScale(cluster.totalBlocked) / Math.sqrt(zoomK);
      const scaleInv = 1 / Math.sqrt(zoomK);

      const g = clusterLayer
        .append('g')
        .attr('transform', `translate(${cluster.cx}, ${cluster.cy})`)
        .style('cursor', 'pointer')
        .on('click', (event) => {
          event.stopPropagation();
          setSelectedClusterId(cluster.id);
        })
        .on('mouseenter', () => setHoveredClusterId(cluster.id))
        .on('mouseleave', () => setHoveredClusterId((prev) => (prev === cluster.id ? null : prev)));

      // Dual staggered custom CSS sonar pulse waves radiating from active real-time telemetry node
      if (showTelemetryFx) {
        g.append('circle')
          .attr('r', baseR * 1.12)
          .attr('fill', fillColor)
          .attr('fill-opacity', isSocLight ? 0.14 : 0.22)
          .attr('stroke', fillColor)
          .attr('stroke-width', (isCritical ? 1.5 : 1.05) * scaleInv)
          .attr('stroke-opacity', 0.85)
          .attr('class', isCritical ? 'cti-node-pulse-ring-critical' : 'cti-node-pulse-ring')
          .style('animation-delay', `${((clusterIdx % 5) * 0.28).toFixed(2)}s`)
          .attr('pointer-events', 'none');

        g.append('circle')
          .attr('r', baseR * 1.12)
          .attr('fill', 'none')
          .attr('stroke', fillColor)
          .attr('stroke-width', 0.9 * scaleInv)
          .attr('stroke-opacity', 0.7)
          .attr(
            'class',
            isCritical ? 'cti-node-pulse-ring-critical-delay' : 'cti-node-pulse-ring-delay'
          )
          .style('animation-delay', `${(((clusterIdx % 5) * 0.28) + (isCritical ? 0.72 : 0.95)).toFixed(2)}s`)
          .attr('pointer-events', 'none');

        // Glowing orbiting particle field around active threat telemetry node
        const orbitRadius = baseR * 1.95;
        const particleCount = isCritical ? 4 : cluster.severity === 'high' ? 3 : 2;
        const orbitGroup = g
          .append('g')
          .attr('class', clusterIdx % 2 === 0 ? 'cti-particle-orbit-cw' : 'cti-particle-orbit-ccw')
          .style('animation-duration', `${(isCritical ? 5.8 : 8.4) + (clusterIdx % 3) * 1.1}s`)
          .attr('pointer-events', 'none');

        for (let i = 0; i < particleCount; i++) {
          const angle = (i * (Math.PI * 2)) / particleCount + clusterIdx * 0.7;
          const px = Math.cos(angle) * orbitRadius;
          const py = Math.sin(angle) * orbitRadius;
          orbitGroup
            .append('circle')
            .attr('cx', px)
            .attr('cy', py)
            .attr('r', (i === 0 ? 2.4 : 1.7) * scaleInv)
            .attr('fill', i === 0 ? '#ffffff' : fillColor)
            .attr('stroke', fillColor)
            .attr('stroke-width', 0.8 * scaleInv)
            .attr('filter', isSocLight ? null : 'url(#cti-particle-glow)')
            .attr('class', 'cti-particle-spark')
            .style('animation-delay', `${(i * 0.42).toFixed(2)}s`);
        }
      }

      // Concentric outer density halo
      g.append('circle')
        .attr('r', baseR * 1.55)
        .attr('fill', fillColor)
        .attr('fill-opacity', isSelected ? 0.28 : isSocLight ? 0.16 : 0.18)
        .attr('stroke', fillColor)
        .attr('stroke-opacity', isSelected ? 0.95 : 0.48)
        .attr('stroke-width', (isSelected ? 1.5 : 0.8) * scaleInv);

      // Tactical rotating target-lock reticle on the active selected node
      if (isSelected) {
        const lockR = baseR * 2.15;
        g.append('circle')
          .attr('r', lockR)
          .attr('fill', 'none')
          .attr('stroke', palette.selectionRing)
          .attr('stroke-width', 1.35 * scaleInv)
          .attr('stroke-dasharray', `${5.5 * scaleInv} ${4.5 * scaleInv}`)
          .attr('class', showTelemetryFx ? 'cti-target-lock-ring' : '')
          .attr('pointer-events', 'none');
      }

      // Core cluster circle with luminous BlackOps glow
      g.append('circle')
        .attr('r', baseR)
        .attr('fill', fillColor)
        .attr('fill-opacity', 0.95)
        .attr('stroke', isSelected ? palette.selectionRing : isSocLight ? '#ffffff' : '#020617')
        .attr('stroke-width', (isSelected ? 2.2 : 1.15) * scaleInv)
        .attr('filter', showTelemetryFx && !isSocLight ? 'url(#cti-node-glow)' : null)
        .attr('class', showTelemetryFx ? 'cti-node-core-glow' : '');

      // Cluster source count label inside proportional circle
      if (cluster.origins.length > 1 || baseR * Math.sqrt(zoomK) >= 9) {
        g.append('text')
          .attr('text-anchor', 'middle')
          .attr('dominant-baseline', 'central')
          .attr('font-size', `${(cluster.origins.length > 1 ? 9.5 : 8) * scaleInv}px`)
          .attr('font-family', 'JetBrains Mono, monospace')
          .attr('font-weight', '700')
          .attr('fill', palette.clusterText)
          .attr('pointer-events', 'none')
          .text(cluster.origins.length > 1 ? String(cluster.origins.length) : '1');
      }
    });

    // 5. SOC Ticket Pins Layer
    const ticketLayer = rootG.select<SVGGElement>('.layer-tickets');
    ticketLayer.selectAll('*').remove();

    if (showTicketsOnMap) {
      ctiTickets.forEach((tkt) => {
        const pt = projection(tkt.coords);
        if (!pt) return;
        const scaleInv = 1 / Math.sqrt(zoomK);
        const badgeColor =
          tkt.status === 'RESOLVED'
            ? '#10b981'
            : tkt.priority === 'P1_CRITICAL'
              ? '#f43f5e'
              : '#f59e0b';

        const tg = ticketLayer
          .append('g')
          .attr('transform', `translate(${pt[0]}, ${pt[1] - 18 * scaleInv})`)
          .style('cursor', 'pointer')
          .on('click', (event) => {
            event.stopPropagation();
            const match = clusters.find((c) => c.origins.some((o) => o.sampleIp === tkt.srcIp));
            if (match) setSelectedClusterId(match.id);
          });

        const w = 68 * scaleInv;
        const h = 15 * scaleInv;
        tg.append('rect')
          .attr('x', -w / 2)
          .attr('y', -h / 2)
          .attr('width', w)
          .attr('height', h)
          .attr('rx', 3 * scaleInv)
          .attr('fill', isSocLight ? '#ffffff' : '#020617')
          .attr('fill-opacity', 0.95)
          .attr('stroke', badgeColor)
          .attr('stroke-width', 1.2 * scaleInv);

        tg.append('text')
          .attr('text-anchor', 'middle')
          .attr('dominant-baseline', 'central')
          .attr('font-size', `${8 * scaleInv}px`)
          .attr('font-family', 'JetBrains Mono, monospace')
          .attr('font-weight', '700')
          .attr('fill', badgeColor)
          .text(tkt.ticketId);
      });
    }
  }, [clusters, activeCluster, geoPath, projection, showArcs, showEncryptedTunnels, selectedTunnelId, showTelemetryFx, showTicketsOnMap, ctiTickets, isSocLight, zoomK]);

  // High-FPS smooth Canvas particle animations for cross-border traffic surges
  useEffect(() => {
    const canvas = surgeCanvasRef.current;
    if (!canvas) return;
    const ctx = canvas.getContext('2d');
    if (!ctx) return;

    const reducedMotion =
      typeof window !== 'undefined' &&
      window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

    if (!showTelemetryFx || !showArcs || reducedMotion) {
      ctx.clearRect(0, 0, canvas.width, canvas.height);
      return;
    }

    const dpr = Math.min(window.devicePixelRatio || 1, 2);
    canvas.width = SVG_WIDTH * dpr;
    canvas.height = SVG_HEIGHT * dpr;

    interface SurgeCorridor {
      points: [number, number][];
      color: string;
      velocityPps: number;
      severity: 'critical' | 'high' | 'medium';
      isFocused: boolean;
    }

    const corridors: SurgeCorridor[] = [];
    clusters.forEach((cluster) => {
      const actor = THREAT_ACTORS.find((a) => a.id === cluster.dominantActorId);
      const color = actor
        ? isSocLight
          ? actor.lightColor
          : actor.darkColor
        : isSocLight
          ? '#be123c'
          : '#f43f5e';
      const isFocused = activeCluster?.id === cluster.id;

      cluster.targetHubIds.forEach((hubId) => {
        const hub = MONITORED_INFRA_HUBS.find((h) => h.id === hubId);
        if (!hub) return;
        const interp = d3.geoInterpolate(cluster.lngLat, hub.coords);
        const pts: [number, number][] = [];
        const steps = 32;
        for (let i = 0; i <= steps; i++) {
          const p = projection(interp(i / steps));
          if (p) pts.push(p);
        }
        if (pts.length >= 2) {
          corridors.push({
            points: pts,
            color,
            velocityPps: cluster.totalVelocityPps,
            severity: cluster.severity,
            isFocused,
          });
        }
      });
    });

    const densityMultiplier =
      surgeIntensity === 'critical' ? 3 : surgeIntensity === 'elevated' ? 2 : 1;
    const speedMultiplier =
      surgeIntensity === 'critical' ? 1.75 : surgeIntensity === 'elevated' ? 1.25 : 0.85;

    interface SurgeParticle {
      corridorIdx: number;
      t: number;
      speed: number;
      size: number;
      trailLen: number;
      lateralOffset: number;
    }

    const particles: SurgeParticle[] = [];
    corridors.forEach((c, cIdx) => {
      const baseCount =
        (c.severity === 'critical' ? 6 : c.severity === 'high' ? 4 : 3) * densityMultiplier +
        (c.isFocused ? 4 : 0);
      for (let i = 0; i < baseCount; i++) {
        const baseSpeed =
          (0.14 + Math.min(0.22, c.velocityPps / 22000)) *
          speedMultiplier *
          (0.82 + ((i * 37) % 35) / 100);
        particles.push({
          corridorIdx: cIdx,
          t: (i / baseCount + (cIdx * 0.13) % 1) % 1,
          speed: baseSpeed,
          size: (c.isFocused ? 2.8 : c.severity === 'critical' ? 2.4 : 1.9) * (0.85 + (i % 3) * 0.15),
          trailLen: 0.055 + (c.severity === 'critical' ? 0.035 : 0.015),
          lateralOffset: (((i % 5) - 2) * 1.15),
        });
      }
    });

    const samplePoint = (pts: [number, number][], u: number): [number, number] => {
      const clamped = Math.max(0, Math.min(1, u));
      const scaled = clamped * (pts.length - 1);
      const idx = Math.min(pts.length - 2, Math.floor(scaled));
      const frac = scaled - idx;
      return [
        pts[idx][0] + (pts[idx + 1][0] - pts[idx][0]) * frac,
        pts[idx][1] + (pts[idx + 1][1] - pts[idx][1]) * frac,
      ];
    };

    // Precompute BGP prefix hijack detour paths (source -> rogue ASN -> target hub)
    interface ProjectedBgpHijack {
      event: BgpPrefixHijackEvent;
      leg1: [number, number][];
      leg2: [number, number][];
      roguePt: [number, number];
      mitigated: boolean;
    }

    const bgpHijackPaths: ProjectedBgpHijack[] = [];
    if (showBgpHijacks) {
      BGP_PREFIX_HIJACK_EVENTS.forEach((ev) => {
        const roguePt = projection(ev.rogueCoords);
        if (!roguePt) return;
        const interp1 = d3.geoInterpolate(ev.sourceCoords, ev.rogueCoords);
        const interp2 = d3.geoInterpolate(ev.rogueCoords, ev.targetCoords);
        const leg1: [number, number][] = [];
        const leg2: [number, number][] = [];
        const segSteps = 22;
        for (let s = 0; s <= segSteps; s++) {
          const p1 = projection(interp1(s / segSteps));
          const p2 = projection(interp2(s / segSteps));
          if (p1) leg1.push(p1);
          if (p2) leg2.push(p2);
        }
        if (leg1.length >= 2 && leg2.length >= 2) {
          bgpHijackPaths.push({
            event: ev,
            leg1,
            leg2,
            roguePt,
            mitigated: mitigatedHijackIds.includes(ev.id),
          });
        }
      });
    }

    interface BgpHijackParticle {
      hijackIdx: number;
      t: number; // 0..1 across leg1, 1..2 across leg2
      speed: number;
      size: number;
      lateral: number;
    }

    const bgpParticles: BgpHijackParticle[] = [];
    bgpHijackPaths.forEach((hp, hIdx) => {
      const count = hp.mitigated ? 3 : 8 * densityMultiplier;
      for (let i = 0; i < count; i++) {
        bgpParticles.push({
          hijackIdx: hIdx,
          t: (i / count) * 2,
          speed: (hp.mitigated ? 0.22 : 0.42) * speedMultiplier * (0.88 + ((i * 29) % 25) / 100),
          size: hp.mitigated ? 1.8 : 2.5 + (i % 2) * 0.5,
          lateral: ((i % 3) - 1) * 1.4,
        });
      }
    });

    let rafId = 0;
    let lastTs = performance.now();

    const renderFrame = (now: number) => {
      const dt = Math.min(0.05, Math.max(0.004, (now - lastTs) / 1000));
      lastTs = now;

      // Smoothly ease cross-border surge burst boost over 6 seconds
      const waveRemainingMs = Math.max(0, surgeWaveUntilRef.current - now);
      const waveFactor = waveRemainingMs > 0 ? Math.sin(Math.min(1, waveRemainingMs / 6000) * Math.PI) : 0;
      const dynamicSpeedBoost = 1 + waveFactor * 1.35;
      const dynamicTrailBoost = 1 + waveFactor * 0.7;

      // Smoothly ease BGP prefix hijack diversion burst over 7 seconds
      const hijackBurstRem = Math.max(0, bgpHijackBurstUntilRef.current - now);
      const hijackBurstFactor =
        hijackBurstRem > 0 ? Math.sin(Math.min(1, hijackBurstRem / 7000) * Math.PI) : 0;

      ctx.save();
      ctx.setTransform(dpr, 0, 0, dpr, 0, 0);
      ctx.clearRect(0, 0, SVG_WIDTH, SVG_HEIGHT);

      const tr = zoomTransformRef.current;
      ctx.translate(tr.x, tr.y);
      ctx.scale(tr.k, tr.k);
      const invScale = 1 / Math.sqrt(Math.max(1, tr.k));

      // Subtle glowing cross-border surge pulse wave along each active corridor during bursts
      if (waveFactor > 0.04) {
        const waveFront = 1 - waveRemainingMs / 6000;
        for (let cIdx = 0; cIdx < corridors.length; cIdx++) {
          const corridor = corridors[cIdx];
          const wfPos = samplePoint(corridor.points, waveFront);
          const ringR = (5 + waveFactor * 10) * invScale;
          ctx.beginPath();
          ctx.arc(wfPos[0], wfPos[1], ringR, 0, Math.PI * 2);
          ctx.strokeStyle = corridor.color;
          ctx.globalAlpha = waveFactor * 0.52;
          ctx.lineWidth = 1.6 * invScale;
          ctx.stroke();
          ctx.globalAlpha = 1;
        }
      }

      // 1. Render Cross-Border Traffic Surge Particles
      for (let i = 0; i < particles.length; i++) {
        const p = particles[i];
        p.t = (p.t + p.speed * dynamicSpeedBoost * dt) % 1;
        const corridor = corridors[p.corridorIdx];
        if (!corridor) continue;

        const effectiveTrail = p.trailLen * dynamicTrailBoost;
        const head = samplePoint(corridor.points, p.t);
        const tail = samplePoint(corridor.points, Math.max(0, p.t - effectiveTrail));

        const dx = head[0] - tail[0];
        const dy = head[1] - tail[1];
        const len = Math.hypot(dx, dy) || 1;
        const nx = (-dy / len) * p.lateralOffset * invScale;
        const ny = (dx / len) * p.lateralOffset * invScale;

        const hx = head[0] + nx;
        const hy = head[1] + ny;
        const tx = tail[0] + nx;
        const ty = tail[1] + ny;

        // Multi-segment curved geodesic ribbon trail (stays tangent along long trans-oceanic arcs)
        const grad = ctx.createLinearGradient(tx, ty, hx, hy);
        grad.addColorStop(0, 'rgba(34, 211, 238, 0)');
        grad.addColorStop(0.45, `${corridor.color}66`);
        grad.addColorStop(0.85, `${corridor.color}cc`);
        grad.addColorStop(1, isSocLight ? corridor.color : '#ffffff');

        ctx.beginPath();
        const trailSteps = 5;
        for (let s = 0; s <= trailSteps; s++) {
          const frac = s / trailSteps;
          const u = Math.max(0, p.t - effectiveTrail * (1 - frac));
          const sp = samplePoint(corridor.points, u);
          const px = sp[0] + nx;
          const py = sp[1] + ny;
          if (s === 0) ctx.moveTo(px, py);
          else ctx.lineTo(px, py);
        }
        ctx.strokeStyle = grad;
        ctx.lineWidth = (p.size * (1.1 + waveFactor * 0.45)) * invScale;
        ctx.lineCap = 'round';
        ctx.lineJoin = 'round';
        ctx.stroke();

        // Luminous outer photon halo on dark mode
        if (!isSocLight) {
          ctx.beginPath();
          ctx.arc(hx, hy, p.size * (2.1 + waveFactor * 0.7) * invScale, 0, Math.PI * 2);
          ctx.fillStyle = `${corridor.color}33`;
          ctx.fill();
        }

        // Bright surge head photon
        ctx.beginPath();
        ctx.arc(hx, hy, p.size * (1 + waveFactor * 0.25) * invScale, 0, Math.PI * 2);
        ctx.fillStyle = isSocLight ? corridor.color : '#ffffff';
        ctx.fill();

        // Mid-corridor cross-border transit checkpoint flare (t near 0.5)
        if (Math.abs(p.t - 0.5) < 0.025 && (corridor.severity === 'critical' || waveFactor > 0.1)) {
          ctx.beginPath();
          ctx.arc(hx, hy, (4.2 + waveFactor * 4) * invScale, 0, Math.PI * 2);
          ctx.strokeStyle = corridor.color;
          ctx.globalAlpha = 0.45;
          ctx.lineWidth = 1.0 * invScale;
          ctx.stroke();
          ctx.globalAlpha = 1;
        }

        // Dual-ring impact arrival ripple at sovereign hub border
        if (p.t > 0.90) {
          const arrivalPct = (p.t - 0.90) / 0.10;
          ctx.beginPath();
          ctx.arc(
            head[0],
            head[1],
            (3 + arrivalPct * 12) * invScale,
            0,
            Math.PI * 2
          );
          ctx.strokeStyle = corridor.color;
          ctx.globalAlpha = (1 - arrivalPct) * 0.7;
          ctx.lineWidth = 1.3 * invScale;
          ctx.stroke();

          if (corridor.severity === 'critical' || waveFactor > 0.15) {
            ctx.beginPath();
            ctx.arc(
              head[0],
              head[1],
              (6 + arrivalPct * 18) * invScale,
              0,
              Math.PI * 2
            );
            ctx.strokeStyle = isSocLight ? corridor.color : '#22d3ee';
            ctx.globalAlpha = (1 - arrivalPct) * 0.35;
            ctx.lineWidth = 0.9 * invScale;
            ctx.stroke();
          }
          ctx.globalAlpha = 1;
        }
      }

      // 2. Render BGP Prefix Hijack Detour Curves, Rogue ASN Shockwaves & Diverted Particles
      if (bgpHijackPaths.length > 0) {
        const pulsePhase = (now / 1200) % 1;
        for (let hIdx = 0; hIdx < bgpHijackPaths.length; hIdx++) {
          const hp = bgpHijackPaths[hIdx];
          const hijackStroke = hp.mitigated
            ? isSocLight
              ? '#047857'
              : '#10b981'
            : isSocLight
              ? '#b45309'
              : '#f59e0b';
          const hijackAccent = hp.mitigated ? '#34d399' : '#e879f9';

          // Dashed BGP hijack detour trajectory (source -> rogue ASN -> victim hub)
          ctx.save();
          ctx.setLineDash([4 * invScale, 3.5 * invScale]);
          ctx.lineDashOffset = -(now / 45) * invScale;
          ctx.strokeStyle = hijackStroke;
          ctx.globalAlpha = hp.mitigated ? 0.35 : 0.62 + hijackBurstFactor * 0.25;
          ctx.lineWidth = (hp.mitigated ? 1.0 : 1.45 + hijackBurstFactor * 0.6) * invScale;

          for (const leg of [hp.leg1, hp.leg2]) {
            ctx.beginPath();
            for (let k = 0; k < leg.length; k++) {
              if (k === 0) ctx.moveTo(leg[k][0], leg[k][1]);
              else ctx.lineTo(leg[k][0], leg[k][1]);
            }
            ctx.stroke();
          }
          ctx.restore();

          // Pulsing RPKI-INVALID hijack collector beacon at rogue ASN
          const [rx, ry] = hp.roguePt;
          const shockR = (6 + pulsePhase * (hp.mitigated ? 8 : 16 + hijackBurstFactor * 10)) * invScale;
          ctx.beginPath();
          ctx.arc(rx, ry, shockR, 0, Math.PI * 2);
          ctx.strokeStyle = hijackAccent;
          ctx.globalAlpha = (1 - pulsePhase) * (hp.mitigated ? 0.45 : 0.8);
          ctx.lineWidth = 1.3 * invScale;
          ctx.stroke();
          ctx.globalAlpha = 1;

          // Diamond BGP Hijacker marker
          const dSize = (hp.mitigated ? 4.2 : 5.6 + hijackBurstFactor * 1.4) * invScale;
          ctx.beginPath();
          ctx.moveTo(rx, ry - dSize);
          ctx.lineTo(rx + dSize, ry);
          ctx.lineTo(rx, ry + dSize);
          ctx.lineTo(rx - dSize, ry);
          ctx.closePath();
          ctx.fillStyle = hijackStroke;
          ctx.fill();
          ctx.strokeStyle = isSocLight ? '#ffffff' : '#020617';
          ctx.lineWidth = 1.1 * invScale;
          ctx.stroke();

          // Compact prefix tag beside active hijacker
          ctx.font = `700 ${Math.max(7.5, 8.5 * invScale)}px "JetBrains Mono", monospace`;
          ctx.fillStyle = isSocLight ? '#0f172a' : hp.mitigated ? '#6ee7b7' : '#fde68a';
          ctx.fillText(
            `${hp.event.prefix} ${hp.mitigated ? 'ROV OK' : 'HIJACK'}`,
            rx + dSize + 4 * invScale,
            ry + 3 * invScale
          );
        }

        // Diverted BGP hijack traffic particles streaming through the rogue ASN
        for (let i = 0; i < bgpParticles.length; i++) {
          const bp = bgpParticles[i];
          const hp = bgpHijackPaths[bp.hijackIdx];
          if (!hp) continue;
          bp.t = (bp.t + bp.speed * (1 + hijackBurstFactor * 1.1) * dt) % 2;
          const isLeg1 = bp.t < 1;
          const localU = isLeg1 ? bp.t : bp.t - 1;
          const activeLeg = isLeg1 ? hp.leg1 : hp.leg2;
          const trailSpan = 0.14 + hijackBurstFactor * 0.06;

          const head = samplePoint(activeLeg, localU);
          const tail = samplePoint(activeLeg, Math.max(0, localU - trailSpan));
          const dx = head[0] - tail[0];
          const dy = head[1] - tail[1];
          const len = Math.hypot(dx, dy) || 1;
          const nx = (-dy / len) * bp.lateral * invScale;
          const ny = (dx / len) * bp.lateral * invScale;

          const color = hp.mitigated
            ? '#10b981'
            : isLeg1
              ? '#f59e0b'
              : '#e879f9';

          const grad = ctx.createLinearGradient(tail[0] + nx, tail[1] + ny, head[0] + nx, head[1] + ny);
          grad.addColorStop(0, 'rgba(245, 158, 11, 0)');
          grad.addColorStop(0.75, `${color}cc`);
          grad.addColorStop(1, isSocLight ? color : '#ffffff');

          ctx.beginPath();
          ctx.moveTo(tail[0] + nx, tail[1] + ny);
          ctx.lineTo(head[0] + nx, head[1] + ny);
          ctx.strokeStyle = grad;
          ctx.lineWidth = bp.size * invScale;
          ctx.lineCap = 'round';
          ctx.stroke();

          ctx.beginPath();
          ctx.arc(head[0] + nx, head[1] + ny, bp.size * 0.9 * invScale, 0, Math.PI * 2);
          ctx.fillStyle = isSocLight ? color : '#ffffff';
          ctx.fill();
        }
      }

      ctx.restore();
      rafId = window.requestAnimationFrame(renderFrame);
    };

    rafId = window.requestAnimationFrame(renderFrame);
    return () => {
      window.cancelAnimationFrame(rafId);
    };
  }, [
    clusters,
    activeCluster,
    projection,
    showArcs,
    showBgpHijacks,
    mitigatedHijackIds,
    showTelemetryFx,
    surgeIntensity,
    isSocLight,
  ]);

  const handleTriggerSurgeWave = () => {
    surgeWaveUntilRef.current = performance.now() + 6000;
    setSurgeWaveActive(true);
    setSurgeIntensity('critical');
    window.setTimeout(() => {
      setSurgeWaveActive(false);
    }, 6100);
  };

  const handleTriggerBgpHijackBurst = () => {
    setShowBgpHijacks(true);
    setMitigatedHijackIds([]);
    bgpHijackBurstUntilRef.current = performance.now() + 7000;
    setBgpHijackBurstActive(true);
    window.setTimeout(() => {
      setBgpHijackBurstActive(false);
    }, 7100);
  };

  const handleToggleRpkiRovMitigation = (hijackId: string) => {
    setMitigatedHijackIds((prev) =>
      prev.includes(hijackId) ? prev.filter((id) => id !== hijackId) : [...prev, hijackId]
    );
  };

  const handleZoomStep = (factor: number) => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(260)
      .call(zoomBehaviorRef.current.scaleBy, factor);
  };

  const handleResetZoom = () => {
    if (!svgRef.current || !zoomBehaviorRef.current) return;
    d3.select(svgRef.current)
      .transition()
      .duration(300)
      .call(zoomBehaviorRef.current.transform, d3.zoomIdentity);
  };

  const handleQuarantineCluster = (cluster: ComputedAttackCluster) => {
    const ips = cluster.origins.map((o) => o.sampleIp);
    ips.forEach((ip) => {
      onQuarantineIp?.(ip);
    });
    setQuarantinedIps((prev) => Array.from(new Set([...prev, ...ips])));
  };

  const handleOpenClusterSocTicket = async (cluster: ComputedAttackCluster) => {
    const actor = THREAT_ACTORS.find((a) => a.id === cluster.dominantActorId);
    const primaryOrigin = cluster.origins[0];
    const priority: SupportPriority =
      cluster.severity === 'critical'
        ? 'P1_CRITICAL'
        : cluster.severity === 'high'
          ? 'P2_HIGH'
          : 'P3_MEDIUM';
    const localCode = `SOC-CTI-${Math.floor(410 + Math.random() * 580)}`;
    let finalId = localCode;
    let persisted = false;

    if (user && user.emailVerified) {
      try {
        finalId = await createSupportTicket({
          title: `${actor?.name ?? 'Threat Cluster'}: ${cluster.label}`,
          priority,
          escalationTier: cluster.severity === 'critical' ? 'L2_DFIR_KERNEL' : 'L1_SOC_NETOPS',
          affectedAsset: cluster.targetHubIds.join(', '),
          srcIp: primaryOrigin.sampleIp,
          dstIp: '10.10.0.1',
          protocol: 'TCP/TLS',
          wiresharkFilter: `ip.src == ${primaryOrigin.sampleIp}`,
          ebpfTraceId: `ebpf-cti-${Date.now().toString(36)}`,
          chainHash: `sha256:${Math.random().toString(16).slice(2, 18)}`,
          assignee: 'CTI Response Desk',
          summary: `${cluster.origins.length} localized source(s), ${cluster.totalBlocked.toLocaleString()} blocked events at ${cluster.totalVelocityPps.toLocaleString()} pps.`,
        });
        persisted = true;
      } catch {
        persisted = false;
      }
    }

    setCtiTickets((prev) => [
      {
        id: `cti-tkt-${Date.now()}`,
        ticketId: finalId,
        clusterId: cluster.id,
        title: `${actor?.name ?? 'Cluster'}: ${cluster.label}`,
        priority,
        status: 'OPEN',
        coords: cluster.lngLat,
        srcIp: primaryOrigin.sampleIp,
        actorName: actor?.name ?? 'Attributed Cluster',
        persisted,
      },
      ...prev,
    ]);
    setShowTicketsOnMap(true);
    setTicketNotice(
      persisted
        ? `Ticket ${finalId} pinned to CTI map & synced to Firestore.`
        : `Ticket ${finalId} pinned to CTI map (active session queue).`
    );
  };

  const handleToggleCtiTicketStatus = async (id: string, nextStatus: SupportTicketStatus) => {
    const target = ctiTickets.find((t) => t.id === id);
    setCtiTickets((prev) =>
      prev.map((t) => (t.id === id ? { ...t, status: nextStatus } : t))
    );
    if (target?.persisted && user && user.emailVerified) {
      try {
        await updateSupportTicket(id, { status: nextStatus });
      } catch {
        // Local state updated cleanly
      }
    }
  };

  const totalBlockedEvents = activeOrigins.reduce((s, o) => s + o.blockedEvents, 0);
  const totalVelocityPps = activeOrigins.reduce((s, o) => s + o.velocityPps, 0);
  const activeActorMeta = activeCluster
    ? THREAT_ACTORS.find((a) => a.id === activeCluster.dominantActorId)
    : null;

  // Visual telemetry analytics for BlackOps graphic HUD cards
  const severityBreakdown = useMemo(() => {
    const critical = clusters.filter((c) => c.severity === 'critical').length;
    const high = clusters.filter((c) => c.severity === 'high').length;
    const medium = clusters.filter((c) => c.severity === 'medium').length;
    const total = Math.max(1, critical + high + medium);
    return { critical, high, medium, total };
  }, [clusters]);

  const actorVelocitySeries = useMemo(() => {
    const map = new Map<string, { id: string; short: string; color: string; pps: number; blocked: number }>();
    THREAT_ACTORS.forEach((a) => {
      map.set(a.id, {
        id: a.id,
        short: a.name.split(' ')[0],
        color: isSocLight ? a.lightColor : a.darkColor,
        pps: 0,
        blocked: 0,
      });
    });
    activeOrigins.forEach((o) => {
      const entry = map.get(o.actorId);
      if (entry) {
        entry.pps += o.velocityPps;
        entry.blocked += o.blockedEvents;
      }
    });
    const list = Array.from(map.values()).sort((a, b) => b.pps - a.pps);
    const maxPps = Math.max(1, ...list.map((x) => x.pps));
    return { list, maxPps };
  }, [activeOrigins, isSocLight]);

  const quarantinedNodePct = useMemo(() => {
    if (activeOrigins.length === 0) return 0;
    const q = activeOrigins.filter((o) => quarantinedIps.includes(o.sampleIp)).length;
    return Math.round((q / activeOrigins.length) * 100);
  }, [activeOrigins, quarantinedIps]);

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 sm:p-6 space-y-5">
      {/* Compact BlackOps Command Header & Map Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">Global CTI Command Surface</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">{clusters.length} Active Nodes</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Zoom {zoomK.toFixed(1)}x</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Globe className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Global CTI Intelligence Map</span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
          <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5">
            <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <label htmlFor="cti-cluster-radius" className="text-[11px] text-slate-400 whitespace-nowrap">
              Radius:
            </label>
            <input
              id="cti-cluster-radius"
              type="range"
              min={0}
              max={70}
              step={5}
              value={clusterRadiusPx}
              onChange={(e) => setClusterRadiusPx(Number(e.target.value))}
              className="w-20 accent-cyan-400 cursor-pointer"
            />
            <span className="text-[11px] text-cyan-300 tabular-nums w-9 text-right">
              {clusterRadiusPx === 0 ? 'Off' : `${clusterRadiusPx}px`}
            </span>
          </div>

          <button
            type="button"
            onClick={() => setShowTelemetryFx((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              showTelemetryFx
                ? 'bg-emerald-950 border-emerald-700 text-emerald-300 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Radar className="w-3.5 h-3.5 shrink-0" />
            <span>{showTelemetryFx ? 'Pulses & Particles: ON' : 'Pulses & Particles: OFF'}</span>
          </button>

          <button
            type="button"
            onClick={() =>
              setSurgeIntensity((prev) =>
                prev === 'normal' ? 'elevated' : prev === 'elevated' ? 'critical' : 'normal'
              )
            }
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              surgeIntensity === 'critical'
                ? 'bg-rose-950 border-rose-700 text-rose-200 font-semibold'
                : surgeIntensity === 'elevated'
                ? 'bg-amber-950/70 border-amber-700 text-amber-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:text-white'
            }`}
          >
            <Activity className="w-3.5 h-3.5 shrink-0" />
            <span>
              Surge Particles:{' '}
              {surgeIntensity === 'critical'
                ? '3x Surge'
                : surgeIntensity === 'elevated'
                ? '2x Elevated'
                : '1x Baseline'}
            </span>
          </button>

          <button
            type="button"
            onClick={handleTriggerSurgeWave}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              surgeWaveActive
                ? 'bg-rose-950 border-rose-500 text-rose-200 font-semibold'
                : 'bg-slate-950 border-cyan-800/80 text-cyan-300 hover:bg-cyan-950/60'
            }`}
          >
            <Zap className="w-3.5 h-3.5 shrink-0" />
            <span>{surgeWaveActive ? 'Cross-Border Surge Active' : 'Simulate Surge Wave'}</span>
          </button>

          <button
            type="button"
            onClick={() => setShowBgpHijacks((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              showBgpHijacks
                ? 'bg-amber-950/75 border-amber-600 text-amber-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <GitFork className="w-3.5 h-3.5 shrink-0" />
            <span>{showBgpHijacks ? 'BGP Hijacks: ON' : 'BGP Hijacks: OFF'}</span>
          </button>

          <button
            type="button"
            onClick={handleTriggerBgpHijackBurst}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              bgpHijackBurstActive
                ? 'bg-fuchsia-950 border-fuchsia-500 text-fuchsia-200 font-semibold'
                : 'bg-slate-950 border-amber-800/80 text-amber-300 hover:bg-amber-950/50'
            }`}
          >
            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
            <span>{bgpHijackBurstActive ? 'BGP Hijack Diverting' : 'Simulate BGP Hijack'}</span>
          </button>

          <button
            type="button"
            onClick={() => setShowArcs((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              showArcs
                ? 'bg-cyan-950 border-cyan-800 text-cyan-300 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Crosshair className="w-3.5 h-3.5 shrink-0" />
            <span>{showArcs ? 'Strike Arcs: ON' : 'Strike Arcs: OFF'}</span>
          </button>

          <button
            type="button"
            data-testid="toggle-cti-encrypted-tunnels-btn"
            onClick={() => setShowEncryptedTunnels((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              showEncryptedTunnels
                ? 'bg-emerald-950/80 border-emerald-700 text-emerald-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span>
              Encrypted Tunnels ({TOTAL_ENCRYPTED_TUNNEL_GBPS} Gbps)
            </span>
          </button>

          <button
            type="button"
            onClick={() => setShowTicketsOnMap((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              showTicketsOnMap
                ? 'bg-rose-950 border-rose-700 text-rose-200 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Ticket className="w-3.5 h-3.5 text-rose-400 shrink-0" />
            <span>
              Tickets ({ctiTickets.filter((t) => t.status !== 'RESOLVED').length})
            </span>
          </button>

          <div className="inline-flex items-center bg-slate-950 border border-slate-800 rounded-lg p-0.5">
            <button
              type="button"
              onClick={() => handleZoomStep(1.4)}
              aria-label="Zoom in CTI map"
              title="Zoom in"
              className="p-1.5 text-slate-300 hover:text-white hover:bg-slate-800 rounded transition-colors cursor-pointer"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={() => handleZoomStep(0.7)}
              aria-label="Zoom out CTI map"
              title="Zoom out"
              className="p-1.5 text-slate-300 hover:text-white hover:bg-slate-800 rounded transition-colors cursor-pointer"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleResetZoom}
              aria-label="Reset CTI map zoom"
              title="Reset view"
              className="p-1.5 text-slate-300 hover:text-white hover:bg-slate-800 rounded transition-colors cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>
      </div>

      {/* Threat Actor Attribution Filter Bar */}
      <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
        <button
          type="button"
          onClick={() => setSelectedActorId('all')}
          className={`px-3 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
            selectedActorId === 'all'
              ? 'bg-cyan-950 border-cyan-700 text-cyan-300 font-semibold'
              : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
          }`}
        >
          All Actors ({INITIAL_ATTACK_ORIGINS.length})
        </button>

        {THREAT_ACTORS.map((actor) => {
          const isSelected = selectedActorId === actor.id;
          const swatch = isSocLight ? actor.lightColor : actor.darkColor;
          return (
            <button
              key={actor.id}
              type="button"
              onClick={() => setSelectedActorId(actor.id)}
              className={`px-3 py-1.5 rounded-lg border transition-colors whitespace-nowrap inline-flex items-center gap-1.5 cursor-pointer ${
                isSelected
                  ? 'bg-slate-800 border-slate-600 text-slate-100 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              <span
                aria-hidden="true"
                className="w-2 h-2 rounded-full shrink-0"
                style={{ backgroundColor: swatch }}
              />
              <span>{actor.name}</span>
            </button>
          );
        })}
      </div>

      {/* BlackOps Graphic-First Tactical Telemetry Strip (SVG Gauges, Equalizer & Shield Ring) */}
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-3 font-mono">
        {/* Graphic 1: Semicircular Threat Node Severity Gauge */}
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 flex items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="text-[11px] text-slate-400 font-sans">Threat Telemetry Nodes</div>
            <div className="text-2xl font-bold text-slate-100 tabular-nums leading-none">
              {clusters.length}
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              <span className="text-rose-400 font-semibold">{severityBreakdown.critical} Crit</span>
              <span aria-hidden="true"> · </span>
              <span className="text-amber-400 font-semibold">{severityBreakdown.high} High</span>
              <span aria-hidden="true"> · </span>
              <span className="text-cyan-400 font-semibold">{severityBreakdown.medium} Med</span>
            </div>
          </div>
          <svg
            viewBox="0 0 92 56"
            className="w-24 h-14 shrink-0"
            aria-label="Threat node severity radial arc gauge"
          >
            <path
              d="M 10 48 A 36 36 0 0 1 82 48"
              fill="none"
              stroke={isSocLight ? '#cbd5e1' : '#1e293b'}
              strokeWidth="8"
              strokeLinecap="round"
            />
            <path
              d="M 10 48 A 36 36 0 0 1 82 48"
              fill="none"
              stroke="#f43f5e"
              strokeWidth="8"
              strokeLinecap="round"
              strokeDasharray={`${Math.round((severityBreakdown.critical / severityBreakdown.total) * 113)} 114`}
            />
            <path
              d="M 10 48 A 36 36 0 0 1 82 48"
              fill="none"
              stroke="#f59e0b"
              strokeWidth="8"
              strokeDasharray={`${Math.round((severityBreakdown.high / severityBreakdown.total) * 113)} 114`}
              strokeDashoffset={`-${Math.round((severityBreakdown.critical / severityBreakdown.total) * 113)}`}
            />
            <text
              x="46"
              y="44"
              textAnchor="middle"
              fontSize="11"
              fontWeight="700"
              fill={isSocLight ? '#0f172a' : '#f8fafc'}
            >
              {activeOrigins.length} ASNs
            </text>
          </svg>
        </div>

        {/* Graphic 2: Live Threat Actor Velocity Waveform Equalizer */}
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 flex items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="text-[11px] text-slate-400 font-sans">Peak Strike Velocity</div>
            <div className="text-2xl font-bold text-amber-400 tabular-nums leading-none">
              {(totalVelocityPps / 1000).toFixed(1)}k
              <span className="text-xs font-normal text-slate-400 ml-1">pps</span>
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              {totalBlockedEvents.toLocaleString()} blocked pkts
            </div>
          </div>
          <svg
            viewBox="0 0 96 52"
            className="w-24 h-13 shrink-0"
            aria-label="Threat actor packet velocity equalizer graphic"
          >
            {actorVelocitySeries.list.map((item, i) => {
              const barH = Math.max(6, Math.round((item.pps / actorVelocitySeries.maxPps) * 40));
              const x = 4 + i * 15;
              const y = 46 - barH;
              return (
                <g key={item.id}>
                  <rect
                    x={x}
                    y={6}
                    width={10}
                    height={40}
                    rx={2}
                    fill={isSocLight ? '#e2e8f0' : '#0f172a'}
                  />
                  <rect
                    x={x}
                    y={y}
                    width={10}
                    height={barH}
                    rx={2}
                    fill={item.color}
                    fillOpacity={0.9}
                  />
                  <rect
                    x={x}
                    y={Math.max(4, y - 3)}
                    width={10}
                    height={2}
                    rx={1}
                    fill="#ffffff"
                    fillOpacity={0.85}
                  />
                </g>
              );
            })}
          </svg>
        </div>

        {/* Graphic 3: Proportional Actor Attribution Share Bar */}
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between text-[11px]">
            <span className="text-slate-400 font-sans">Actor Volume Share</span>
            <span className="text-rose-400 font-bold tabular-nums">
              {actorVelocitySeries.list[0]?.short || 'APT'} Peak
            </span>
          </div>
          <div className="w-full h-3.5 rounded-md overflow-hidden flex bg-slate-900 border border-slate-800">
            {actorVelocitySeries.list
              .filter((a) => a.blocked > 0)
              .map((a) => {
                const pct = Math.max(4, Math.round((a.blocked / Math.max(1, totalBlockedEvents)) * 100));
                return (
                  <div
                    key={a.id}
                    title={`${a.short}: ${a.blocked.toLocaleString()} blocked`}
                    style={{ width: `${pct}%`, backgroundColor: a.color }}
                    className="h-full border-r border-slate-950/70 last:border-r-0"
                  />
                );
              })}
          </div>
          <div className="grid grid-cols-3 gap-1.5 text-[10px] text-slate-400 tabular-nums">
            {actorVelocitySeries.list.slice(0, 3).map((a) => (
              <div key={a.id} className="truncate flex items-center gap-1">
                <span
                  className="w-1.5 h-1.5 rounded-full shrink-0"
                  style={{ backgroundColor: a.color }}
                />
                <span className="truncate text-slate-300">{a.short}</span>
              </div>
            ))}
          </div>
        </div>

        {/* Graphic 4: 6-Hub Sovereign Defense Shield Ring */}
        <div className="bg-slate-950 border border-slate-800 rounded-xl p-3.5 flex items-center justify-between gap-3">
          <div className="space-y-1 min-w-0">
            <div className="text-[11px] text-slate-400 font-sans">Sovereign Shield</div>
            <div className="text-2xl font-bold text-emerald-400 tabular-nums leading-none">
              {MONITORED_INFRA_HUBS.length}/{MONITORED_INFRA_HUBS.length}
            </div>
            <div className="text-[10px] text-slate-400 tabular-nums">
              {quarantinedNodePct}% origins quarantined
            </div>
          </div>
          <svg
            viewBox="0 0 60 60"
            className="w-14 h-14 shrink-0"
            aria-label="Sovereign hub 6-node defense ring"
          >
            <circle
              cx="30"
              cy="30"
              r="22"
              fill="none"
              stroke={isSocLight ? '#cbd5e1' : '#1e293b'}
              strokeWidth="4"
            />
            <circle
              cx="30"
              cy="30"
              r="22"
              fill="none"
              stroke="#10b981"
              strokeWidth="4"
              strokeDasharray="19 4"
              strokeLinecap="round"
            />
            <circle
              cx="30"
              cy="30"
              r="14"
              fill="none"
              stroke="#22d3ee"
              strokeWidth="2.5"
              strokeDasharray={`${Math.max(8, Math.round((quarantinedNodePct / 100) * 88))} 88`}
              transform="rotate(-90 30 30)"
            />
            <polygon
              points="30,22 36,30 30,38 24,30"
              fill="#22d3ee"
            />
          </svg>
        </div>
      </div>

      {/* Main Split: D3 BlackOps Cartographic SVG Canvas + Threat Actor Cluster Inspection Dossier */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: D3 SVG Projection Canvas with Radar Sweep & Glowing Particle Filters */}
        <div className="xl:col-span-8 relative rounded-xl border border-slate-800 overflow-hidden bg-slate-950">
          <div className="relative overflow-hidden">
            {/* Subtle BlackOps Radar Sweep Beam */}
            {showTelemetryFx && (
              <div
                aria-hidden="true"
                className="cti-blackops-radar-sweep"
              />
            )}

            {/* Tactical Corner Crosshair Reticles */}
            <div
              aria-hidden="true"
              className="pointer-events-none absolute top-2.5 left-2.5 w-4 h-4 border-t-2 border-l-2 border-cyan-400/50 z-10"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute top-2.5 right-2.5 w-4 h-4 border-t-2 border-r-2 border-cyan-400/50 z-10"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute bottom-2.5 left-2.5 w-4 h-4 border-b-2 border-l-2 border-cyan-400/50 z-10"
            />
            <div
              aria-hidden="true"
              className="pointer-events-none absolute bottom-2.5 right-2.5 w-4 h-4 border-b-2 border-r-2 border-cyan-400/50 z-10"
            />

            <svg
              ref={svgRef}
              data-theme-aware="true"
              viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
              className="w-full h-[380px] sm:h-[470px] block select-none relative z-0"
              role="img"
              aria-label="D3.js Global CTI Intelligence Map visualizing real-time pulsing threat telemetry nodes, glowing particle streams, and localized attack source clusters"
            >
              <defs>
                <radialGradient id="cti-ocean-vignette" cx="50%" cy="46%" r="64%">
                  <stop offset="0%" stopColor="#071122" />
                  <stop offset="68%" stopColor="#030916" />
                  <stop offset="100%" stopColor="#02050d" />
                </radialGradient>

                <filter id="cti-node-glow" x="-60%" y="-60%" width="220%" height="220%">
                  <feGaussianBlur stdDeviation="3.4" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>

                <filter id="cti-particle-glow" x="-120%" y="-120%" width="340%" height="340%">
                  <feGaussianBlur stdDeviation="2.6" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>

                <filter id="cti-hub-glow" x="-80%" y="-80%" width="260%" height="260%">
                  <feGaussianBlur stdDeviation="2.8" result="blur" />
                  <feMerge>
                    <feMergeNode in="blur" />
                    <feMergeNode in="SourceGraphic" />
                  </feMerge>
                </filter>
              </defs>

              <g className="cti-zoom-layer">
                <g className="layer-geo" />
                <g className="layer-tunnels" />
                <g className="layer-arcs" />
                <g className="layer-hubs" />
                <g className="layer-clusters" />
                <g className="layer-tickets" />
              </g>
            </svg>

            {/* 60fps Canvas Cross-Border Traffic Surge Particle Stream Overlay */}
            <canvas
              ref={surgeCanvasRef}
              aria-hidden="true"
              className="pointer-events-none absolute inset-0 w-full h-full z-10"
            />
          </div>

          {/* Hover Tooltip Overlay */}
          {hoveredCluster && (
            <div className="pointer-events-none absolute top-4 left-4 z-20 max-w-xs rounded-lg bg-slate-900/95 border border-cyan-500/40 p-3 shadow-xl text-xs space-y-1">
              <div className="font-bold text-slate-100">{hoveredCluster.label}</div>
              <div className="font-mono text-[11px] text-cyan-400">
                {THREAT_ACTORS.find((a) => a.id === hoveredCluster.dominantActorId)?.name} ·{' '}
                {hoveredCluster.avgConfidencePct}% confidence
              </div>
              <div className="font-mono text-[11px] text-slate-300 tabular-nums">
                {hoveredCluster.totalBlocked.toLocaleString()} blocked ·{' '}
                {hoveredCluster.totalVelocityPps.toLocaleString()} pps
              </div>
            </div>
          )}

          {/* Bottom-Left Compact Legend */}
          <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-2 border-t border-slate-800 bg-slate-900 text-[11px] font-mono text-slate-400">
            <div className="flex flex-wrap items-center gap-4">
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rotate-45 inline-block bg-cyan-400 border border-slate-700" />
                <span>Sovereign Hub</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full inline-block bg-rose-500 shadow-[0_0_8px_rgba(244,63,94,0.85)]" />
                <span>Pulsing Threat Telemetry Node + Orbiting Particles</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-0.5 inline-block bg-amber-400" />
                <span>Live Photon Strike Vector</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-0.5 inline-block border-t-2 border-dashed border-fuchsia-400" />
                <span>BGP Prefix Hijack Detour (RPKI ROV)</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-4 h-1 rounded-sm inline-block bg-emerald-400 shadow-[0_0_8px_rgba(16,185,129,0.75)]" />
                <span>Multi-Gbps Encrypted PQC Tunnel Flow</span>
              </span>
            </div>
            <span>Drag pan · Scroll zoom</span>
          </div>

          {/* Multi-Gigabit Encrypted Tunnel Telemetry Strip */}
          {showEncryptedTunnels && (() => {
            const activeTunnel: EncryptedTunnelCorridor =
              MULTI_GIGABIT_ENCRYPTED_TUNNELS.find((t) => t.id === selectedTunnelId) ??
              MULTI_GIGABIT_ENCRYPTED_TUNNELS[0];
            return (
              <div
                data-testid="cti-encrypted-tunnel-strip"
                className="border-t border-slate-800 bg-slate-950/95 px-3.5 py-2.5 space-y-2"
              >
                <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                  <span className="text-emerald-300 font-semibold flex items-center gap-1.5">
                    <Lock className="w-3.5 h-3.5 shrink-0" />
                    <span>Multi-Gigabit Encrypted PQC / QKD Tunnel Flows (High-FPS SVG Particle Streams)</span>
                  </span>
                  <span className="text-slate-400 tabular-nums">
                    {TOTAL_ENCRYPTED_TUNNEL_GBPS} Gbps aggregate · {TOTAL_ENCRYPTED_TUNNEL_MPPS} Mpps · 6 sovereign corridors
                  </span>
                </div>
                <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-2">
                  {MULTI_GIGABIT_ENCRYPTED_TUNNELS.map((tun) => {
                    const selected = tun.id === activeTunnel.id;
                    return (
                      <button
                        key={tun.id}
                        type="button"
                        onClick={() => setSelectedTunnelId(tun.id)}
                        className={`text-left px-2.5 py-1.5 rounded-lg border transition-colors cursor-pointer ${
                          selected
                            ? 'bg-emerald-950/50 border-emerald-500/60 text-emerald-100'
                            : 'bg-slate-900/70 border-slate-800 text-slate-300 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-1 font-mono text-[10px]">
                          <span className="font-bold truncate">{tun.label}</span>
                          <span className="text-emerald-300 font-bold tabular-nums shrink-0">
                            {tun.throughputGbps}G
                          </span>
                        </div>
                        <div className="text-[10px] font-mono text-slate-400 tabular-nums mt-0.5 truncate">
                          {tun.packetRateMpps} Mpps · {tun.rttMs}ms
                        </div>
                      </button>
                    );
                  })}
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-mono text-slate-300 border-t border-slate-800/70">
                  <span className="truncate">
                    <span className="text-emerald-300 font-semibold">{activeTunnel.sourceName} ↔ {activeTunnel.targetName}</span>
                    {' · '}
                    <span className="text-cyan-300">{activeTunnel.cipherSuite}</span>
                  </span>
                  <span className="text-slate-400 tabular-nums shrink-0">
                    HSM: {activeTunnel.hsmSlotBinding} · Rekey {activeTunnel.rekeyIntervalSec}s
                  </span>
                </div>
              </div>
            );
          })()}

          {/* Live BGP Prefix Hijack & RPKI ROV Interception Telemetry Strip */}
          {showBgpHijacks && (
            <div className="border-t border-slate-800 bg-slate-950/90 px-3.5 py-2.5 space-y-2">
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
                <span className="text-amber-300 font-semibold flex items-center gap-1.5">
                  <GitFork className="w-3.5 h-3.5 shrink-0" />
                  <span>Active Cross-Border BGP Prefix Hijacks (RFC 6811 / RFC 8481)</span>
                </span>
                <span className="text-slate-400 tabular-nums">
                  {BGP_PREFIX_HIJACK_EVENTS.length - mitigatedHijackIds.length} active ·{' '}
                  {mitigatedHijackIds.length} RPKI ROV dropped
                </span>
              </div>
              <div className="grid grid-cols-1 md:grid-cols-3 gap-2">
                {BGP_PREFIX_HIJACK_EVENTS.map((ev) => {
                  const isMitigated = mitigatedHijackIds.includes(ev.id);
                  return (
                    <div
                      key={ev.id}
                      className="rounded-lg border border-slate-800 bg-slate-900/80 px-2.5 py-2 flex items-center justify-between gap-2 text-[11px] font-mono"
                    >
                      <div className="min-w-0">
                        <div className="text-slate-100 font-semibold truncate">
                          {ev.prefix} ·{' '}
                          <span className={isMitigated ? 'text-emerald-400' : 'text-amber-300'}>
                            {isMitigated ? 'ROV DROPPED' : ev.rpkiStatus}
                          </span>
                        </div>
                        <div className="text-[10px] text-slate-400 truncate tabular-nums">
                          {ev.rogueAsn} · {ev.divertedGbps.toFixed(1)} Gbps · {ev.rfcRef}
                        </div>
                      </div>
                      <button
                        type="button"
                        onClick={() => handleToggleRpkiRovMitigation(ev.id)}
                        className={`px-2 py-1 rounded border text-[10px] font-semibold whitespace-nowrap shrink-0 cursor-pointer transition-colors ${
                          isMitigated
                            ? 'border-emerald-700 bg-emerald-950/60 text-emerald-300 hover:bg-emerald-900/60'
                            : 'border-amber-700 bg-amber-950/60 text-amber-200 hover:bg-amber-900/60'
                        }`}
                      >
                        {isMitigated ? 'ROV Active' : 'Enforce ROV'}
                      </button>
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>

        {/* Right: Attributed Cluster Dossier Panel */}
        <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-5 flex flex-col justify-between space-y-4">
          {activeCluster && activeActorMeta ? (
            <>
              <div className="space-y-4">
                <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-3">
                  <div>
                    <div className="text-[11px] font-mono text-cyan-400 font-semibold">
                      Selected Attack Source Cluster
                    </div>
                    <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                      {activeCluster.label}
                    </h3>
                  </div>
                  <span
                    className={`text-[11px] font-mono font-bold uppercase ${
                      activeCluster.severity === 'critical'
                        ? 'text-rose-400'
                        : activeCluster.severity === 'high'
                          ? 'text-amber-400'
                          : 'text-cyan-400'
                    }`}
                  >
                    {activeCluster.severity}
                  </span>
                </div>

                {/* Threat Actor Attribution Box */}
                <div className="rounded-lg bg-slate-900 border border-slate-800 p-3.5 space-y-1.5">
                  <div className="flex items-center justify-between text-xs">
                    <span className="font-bold text-slate-100 flex items-center gap-1.5">
                      <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
                      <span>{activeActorMeta.name}</span>
                    </span>
                    <span className="font-mono text-[11px] text-emerald-400 font-semibold tabular-nums">
                      {activeCluster.avgConfidencePct}% Attr.
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-slate-400">
                    Aliases: {activeActorMeta.aliases}
                  </div>
                  <p className="text-xs text-slate-300 leading-relaxed">
                    {activeActorMeta.motivation}
                  </p>
                </div>

                {/* Cluster Stats */}
                <div className="grid grid-cols-2 gap-2.5 font-mono text-xs">
                  <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                    <div className="text-[10px] text-slate-500 font-sans">Blocked Volume</div>
                    <div className="font-bold text-slate-100 tabular-nums mt-0.5">
                      {activeCluster.totalBlocked.toLocaleString()}
                    </div>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                    <div className="text-[10px] text-slate-500 font-sans">Cluster Velocity</div>
                    <div className="font-bold text-amber-400 tabular-nums mt-0.5">
                      {activeCluster.totalVelocityPps.toLocaleString()} pps
                    </div>
                  </div>
                </div>

                {/* Targeted AegisCore Infrastructure */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                    <Target className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                    <span>Targeted AegisCore Infrastructure</span>
                  </div>
                  <div className="space-y-1">
                    {activeCluster.targetHubIds.map((hubId) => {
                      const hub = MONITORED_INFRA_HUBS.find((h) => h.id === hubId);
                      if (!hub) return null;
                      return (
                        <div
                          key={hub.id}
                          className="px-2.5 py-1.5 rounded-md bg-slate-900 border border-slate-800 text-xs flex items-center justify-between gap-2"
                        >
                          <span className="font-semibold text-slate-200 truncate">{hub.name}</span>
                          <span className="text-[10px] font-mono text-emerald-400 shrink-0">
                            Protected
                          </span>
                        </div>
                      );
                    })}
                  </div>
                </div>

                {/* Member Origins in Cluster */}
                <div className="space-y-1.5">
                  <div className="text-[11px] font-mono text-slate-400 flex items-center gap-1.5">
                    <Activity className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                    <span>Localized Source Nodes ({activeCluster.origins.length})</span>
                  </div>
                  <div className="space-y-1.5 max-h-[165px] overflow-y-auto pr-1">
                    {activeCluster.origins.map((orig) => (
                      <div
                        key={orig.id}
                        className="p-2.5 rounded-md bg-slate-900 border border-slate-800 space-y-1 text-[11px]"
                      >
                        <div className="flex items-center justify-between gap-2 font-mono">
                          <span className="font-semibold text-slate-100">{orig.sampleIp}</span>
                          <span className="text-slate-400 truncate">{orig.city}</span>
                        </div>
                        <div className="text-[10px] font-mono text-cyan-400">
                          {orig.asn} · {orig.mitreTechniques.join(', ')} · {orig.cveRefs.join(', ')}
                        </div>
                        <p className="text-[11px] text-slate-400 leading-snug">
                          {orig.vectorSummary}
                        </p>
                      </div>
                    ))}
                  </div>
                </div>
              </div>

              {/* Containment & SOC Ticketing CTAs */}
              <div className="pt-3 border-t border-slate-800 space-y-2.5">
                {activeCluster.origins.every((o) => quarantinedIps.includes(o.sampleIp)) ? (
                  <div className="w-full py-2 px-3 rounded-lg bg-emerald-950 border border-emerald-700 text-emerald-300 text-xs font-mono font-semibold flex items-center justify-center gap-1.5">
                    <CheckCircle2 className="w-4 h-4 shrink-0" />
                    <span>Cluster IPs Enforced in OpenBSD PF &lt;bruteforce&gt;</span>
                  </div>
                ) : (
                  <button
                    type="button"
                    onClick={() => handleQuarantineCluster(activeCluster)}
                    className="w-full py-2 px-3 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Lock className="w-3.5 h-3.5 shrink-0" />
                    <span>
                      Quarantine {activeCluster.origins.length} Cluster IP
                      {activeCluster.origins.length > 1 ? 's' : ''} to OpenBSD PF
                    </span>
                  </button>
                )}

                <button
                  type="button"
                  onClick={() => void handleOpenClusterSocTicket(activeCluster)}
                  className="w-full py-2 px-3 rounded-lg bg-rose-950/90 hover:bg-rose-900 border border-rose-700 text-rose-200 text-xs font-mono font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                >
                  <Ticket className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                  <span>Open Geo-Pinned SOC Ticket for Cluster</span>
                </button>

                {ticketNotice && (
                  <div className="text-[11px] font-mono text-emerald-300 bg-emerald-950/40 border border-emerald-800/70 rounded px-2.5 py-1.5">
                    {ticketNotice}
                  </div>
                )}

                {/* Active Map SOC Tickets */}
                <div className="pt-2 border-t border-slate-800/80 space-y-1.5">
                  <div className="text-[10px] font-mono uppercase tracking-wider text-slate-400 flex items-center justify-between">
                    <span>Map SOC Ticket Queue</span>
                    <span className="text-rose-400 tabular-nums">
                      {ctiTickets.filter((t) => t.status !== 'RESOLVED').length} Open
                    </span>
                  </div>
                  <div className="space-y-1 max-h-[110px] overflow-y-auto pr-1">
                    {ctiTickets.slice(0, 4).map((tkt) => (
                      <div
                        key={tkt.id}
                        className="px-2 py-1.5 rounded bg-slate-900 border border-slate-800 flex items-center justify-between gap-2 text-[11px]"
                      >
                        <div className="min-w-0">
                          <div className="font-mono font-semibold text-slate-200 truncate">
                            {tkt.ticketId} · {tkt.actorName}
                          </div>
                          <div className="text-[10px] text-slate-400 font-mono truncate">
                            {tkt.srcIp}
                          </div>
                        </div>
                        <button
                          type="button"
                          onClick={() =>
                            void handleToggleCtiTicketStatus(
                              tkt.id,
                              tkt.status === 'RESOLVED' ? 'TRIAGING' : 'RESOLVED'
                            )
                          }
                          className={`px-2 py-0.5 rounded text-[10px] font-mono border shrink-0 cursor-pointer ${
                            tkt.status === 'RESOLVED'
                              ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300'
                              : 'bg-slate-950 hover:bg-slate-800 border-slate-700 text-amber-300'
                          }`}
                        >
                          {tkt.status === 'RESOLVED' ? 'Resolved' : 'Mark Resolved'}
                        </button>
                      </div>
                    ))}
                  </div>
                </div>
              </div>
            </>
          ) : (
            <div className="text-xs text-slate-400">
              Select a cluster on the map to inspect threat actor attribution.
            </div>
          )}
        </div>
      </div>

      {/* Forensic Cluster & Attribution Table (Optimized for Dark & SOC Light High Contrast) */}
      <div className="overflow-x-auto border border-slate-800 rounded-xl bg-slate-950">
        <table className="w-full text-left border-collapse">
          <thead>
            <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-500">
              <th className="py-2.5 px-3 font-semibold">Localized Attack Cluster</th>
              <th className="py-2.5 px-2 font-semibold">Attributed Threat Actor</th>
              <th className="py-2.5 px-2 font-semibold">Primary Source IP / ASN</th>
              <th className="py-2.5 px-2 font-semibold">Targeted Hub</th>
              <th className="py-2.5 px-2 font-semibold text-right">Blocked / Velocity</th>
              <th className="py-2.5 px-3 font-semibold text-right">Status</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-slate-800/70 text-xs">
            {clusters.map((cluster) => {
              const actor = THREAT_ACTORS.find((a) => a.id === cluster.dominantActorId);
              const firstOrigin = cluster.origins[0];
              const targetHub = MONITORED_INFRA_HUBS.find((h) => h.id === cluster.targetHubIds[0]);
              const isSelected = activeCluster?.id === cluster.id;
              const isQuarantined = cluster.origins.every((o) =>
                quarantinedIps.includes(o.sampleIp)
              );

              return (
                <tr
                  key={cluster.id}
                  onClick={() => setSelectedClusterId(cluster.id)}
                  className={`cursor-pointer transition-colors ${
                    isSelected ? 'bg-cyan-950/40' : 'hover:bg-slate-900/60'
                  }`}
                >
                  <td className="py-2.5 px-3">
                    <div className="font-semibold text-slate-100">{cluster.label}</div>
                    <div className="text-[11px] font-mono text-slate-400">
                      {cluster.origins.length} localized origin{cluster.origins.length > 1 ? 's' : ''} ·{' '}
                      {cluster.avgConfidencePct}% attribution confidence
                    </div>
                  </td>
                  <td className="py-2.5 px-2">
                    <div className="font-semibold text-slate-200 flex items-center gap-1.5">
                      <span
                        aria-hidden="true"
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{
                          backgroundColor: actor
                            ? isSocLight
                              ? actor.lightColor
                              : actor.darkColor
                            : '#f43f5e',
                        }}
                      />
                      <span>{actor?.name}</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400">
                      {firstOrigin.mitreTechniques.join(' · ')}
                    </div>
                  </td>
                  <td className="py-2.5 px-2 font-mono text-[11px] whitespace-nowrap">
                    <div className="text-cyan-400 font-semibold">{firstOrigin.sampleIp}</div>
                    <div className="text-slate-500">{firstOrigin.asn}</div>
                  </td>
                  <td className="py-2.5 px-2 text-xs text-slate-300 whitespace-nowrap">
                    {targetHub?.shortLabel || 'Sovereign Core'}
                  </td>
                  <td className="py-2.5 px-2 font-mono text-[11px] text-right tabular-nums whitespace-nowrap">
                    <div className="text-slate-100 font-semibold">
                      {cluster.totalBlocked.toLocaleString()}
                    </div>
                    <div className="text-amber-400">{cluster.totalVelocityPps.toLocaleString()} pps</div>
                  </td>
                  <td className="py-2.5 px-3 text-right font-mono text-[11px] whitespace-nowrap">
                    {isQuarantined ? (
                      <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>Quarantined</span>
                      </span>
                    ) : (
                      <span className="inline-flex items-center gap-1 text-rose-400 font-semibold">
                        <AlertTriangle className="w-3.5 h-3.5" />
                        <span>Active Cluster</span>
                      </span>
                    )}
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      </div>
    </section>
  );
};
