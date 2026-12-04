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
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';
import { factualWorldLand, factualCountryBorders } from '../utils/geoCartography';
import { useTheme } from '../context/ThemeContext';
import {
  useFirebase,
  SupportPriority,
  SupportTicketStatus,
} from '../context/FirebaseContext';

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

const SVG_WIDTH = 960;
const SVG_HEIGHT = 470;

export const GlobalCtiIntelligenceMap: React.FC<GlobalCtiIntelligenceMapProps> = ({
  telemetryEvents,
  onQuarantineIp,
}) => {
  const { isSocLight } = useTheme();
  const svgRef = useRef<SVGSVGElement | null>(null);
  const zoomBehaviorRef = useRef<d3.ZoomBehavior<SVGSVGElement, unknown> | null>(null);

  const { user, createSupportTicket, updateSupportTicket } = useFirebase();
  const [selectedActorId, setSelectedActorId] = useState<string>('all');
  const [clusterRadiusPx, setClusterRadiusPx] = useState<number>(38);
  const [showArcs, setShowArcs] = useState<boolean>(true);
  const [showTicketsOnMap, setShowTicketsOnMap] = useState<boolean>(true);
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

    // 1. Base geography layer
    const geoLayer = rootG.select<SVGGElement>('.layer-geo');
    geoLayer.selectAll('*').remove();

    geoLayer
      .append('rect')
      .attr('x', -120)
      .attr('y', -120)
      .attr('width', SVG_WIDTH + 240)
      .attr('height', SVG_HEIGHT + 240)
      .attr('fill', palette.ocean);

    geoLayer
      .append('path')
      .datum(d3.geoGraticule10())
      .attr('d', geoPath as unknown as string)
      .attr('fill', 'none')
      .attr('stroke', palette.graticule)
      .attr('stroke-width', 0.5 / Math.sqrt(zoomK))
      .attr('stroke-opacity', isSocLight ? 0.9 : 0.65);

    geoLayer
      .append('path')
      .datum(factualWorldLand)
      .attr('d', geoPath as unknown as string)
      .attr('fill', palette.landFill)
      .attr('stroke', palette.landStroke)
      .attr('stroke-width', 0.85 / Math.sqrt(zoomK));

    geoLayer
      .append('path')
      .datum(factualCountryBorders)
      .attr('d', geoPath as unknown as string)
      .attr('fill', 'none')
      .attr('stroke', palette.borderStroke)
      .attr('stroke-width', 0.45 / Math.sqrt(zoomK))
      .attr('stroke-opacity', 0.8);

    // 2. Geodesic Attribution Arcs Layer
    const arcLayer = rootG.select<SVGGElement>('.layer-arcs');
    arcLayer.selectAll('*').remove();

    if (showArcs) {
      const lineGen = d3
        .line<[number, number]>()
        .curve(d3.curveCatmullRom.alpha(0.5));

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
          const steps = 22;
          for (let i = 0; i <= steps; i++) {
            const p = projection(interp(i / steps));
            if (p) pts.push(p);
          }

          if (pts.length >= 2) {
            arcLayer
              .append('path')
              .attr('d', lineGen(pts) || '')
              .attr('fill', 'none')
              .attr('stroke', strokeColor)
              .attr('stroke-width', (isFocused ? 2.2 : 1.15) / Math.sqrt(zoomK))
              .attr('stroke-opacity', isFocused ? 0.92 : isSocLight ? 0.55 : 0.42)
              .attr('stroke-dasharray', isFocused ? 'none' : '4 3');
          }
        });
      });
    }

    // 3. Monitored AegisCore Infrastructure Hubs Layer
    const hubLayer = rootG.select<SVGGElement>('.layer-hubs');
    hubLayer.selectAll('*').remove();

    MONITORED_INFRA_HUBS.forEach((hub) => {
      const pt = projection(hub.coords);
      if (!pt) return;

      const g = hubLayer
        .append('g')
        .attr('transform', `translate(${pt[0]}, ${pt[1]})`);

      const size = 5.5 / Math.sqrt(zoomK);
      // Diamond marker for monitored sovereign infrastructure
      g.append('path')
        .attr('d', `M 0 ${-size} L ${size} 0 L 0 ${size} L ${-size} 0 Z`)
        .attr('fill', palette.hubFill)
        .attr('stroke', palette.hubStroke)
        .attr('stroke-width', 1.2 / Math.sqrt(zoomK));

      g.append('text')
        .attr('x', size + 3 / Math.sqrt(zoomK))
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

    // 4. Localized Attack Source Clusters Layer
    const clusterLayer = rootG.select<SVGGElement>('.layer-clusters');
    clusterLayer.selectAll('*').remove();

    const maxBlocked = d3.max(clusters, (c) => c.totalBlocked) || 5000;
    const radiusScale = d3.scaleSqrt().domain([500, maxBlocked]).range([6.5, 19]);

    clusters.forEach((cluster) => {
      const actor = THREAT_ACTORS.find((a) => a.id === cluster.dominantActorId);
      const fillColor = actor
        ? isSocLight
          ? actor.lightColor
          : actor.darkColor
        : isSocLight
          ? '#be123c'
          : '#f43f5e';
      const isSelected = activeCluster?.id === cluster.id;
      const baseR = radiusScale(cluster.totalBlocked) / Math.sqrt(zoomK);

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

      // Concentric outer density halo
      g.append('circle')
        .attr('r', baseR * 1.65)
        .attr('fill', fillColor)
        .attr('fill-opacity', isSelected ? 0.28 : isSocLight ? 0.18 : 0.2)
        .attr('stroke', fillColor)
        .attr('stroke-opacity', isSelected ? 0.9 : 0.45)
        .attr('stroke-width', (isSelected ? 1.5 : 0.8) / Math.sqrt(zoomK));

      // Core cluster circle
      g.append('circle')
        .attr('r', baseR)
        .attr('fill', fillColor)
        .attr('fill-opacity', 0.92)
        .attr('stroke', isSelected ? palette.selectionRing : isSocLight ? '#ffffff' : '#020617')
        .attr('stroke-width', (isSelected ? 2.2 : 1.1) / Math.sqrt(zoomK));

      // Cluster source count label inside proportional circle
      if (cluster.origins.length > 1 || baseR * Math.sqrt(zoomK) >= 9) {
        g.append('text')
          .attr('text-anchor', 'middle')
          .attr('dominant-baseline', 'central')
          .attr('font-size', `${(cluster.origins.length > 1 ? 9.5 : 8) / Math.sqrt(zoomK)}px`)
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
  }, [clusters, activeCluster, geoPath, projection, showArcs, showTicketsOnMap, ctiTickets, isSocLight, zoomK]);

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

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-5">
      {/* Header & Map Controls */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">D3.js Global CTI Intelligence Engine</span>
            <span aria-hidden="true">·</span>
            <span>Threat Actor Attribution &amp; Localized Attack Source Clustering</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Zoom {zoomK.toFixed(1)}x</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
            <Globe className="w-5 h-5 text-cyan-400 shrink-0" />
            <span>Global CTI Intelligence Map</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Projects real-time attributed threat actor campaigns and localized ASN attack clusters against AegisCore-monitored sovereign infrastructure hubs. Zoom in or tune cluster radius to split regional clusters into city-level origins.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0 font-mono text-xs">
          <div className="flex items-center gap-2 bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5">
            <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <label htmlFor="cti-cluster-radius" className="text-[11px] text-slate-400 whitespace-nowrap">
              Cluster Radius:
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
            onClick={() => setShowArcs((prev) => !prev)}
            className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border transition-colors whitespace-nowrap cursor-pointer ${
              showArcs
                ? 'bg-cyan-950 border-cyan-800 text-cyan-300 font-semibold'
                : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
            }`}
          >
            <Crosshair className="w-3.5 h-3.5" />
            <span>{showArcs ? 'Attack Arcs: ON' : 'Attack Arcs: OFF'}</span>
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
            <Ticket className="w-3.5 h-3.5 text-rose-400" />
            <span>
              SOC Tickets ({ctiTickets.filter((t) => t.status !== 'RESOLVED').length})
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
          All Attributed Actors ({INITIAL_ATTACK_ORIGINS.length} origins)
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

      {/* 4-Column CTI Intelligence Summary KPIs */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Active Source Clusters</div>
          <div className="text-xl font-bold text-slate-100 mt-1 tabular-nums">
            {clusters.length}
            <span className="text-xs font-normal text-slate-400 ml-1.5">
              ({activeOrigins.length} ASN origins)
            </span>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Blocked Attributed Events</div>
          <div className="text-xl font-bold text-rose-400 mt-1 tabular-nums">
            {totalBlockedEvents.toLocaleString()}
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Peak Threat Velocity</div>
          <div className="text-xl font-bold text-amber-400 mt-1 tabular-nums">
            {totalVelocityPps.toLocaleString()} pps
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[11px] text-slate-400 font-sans">Protected Sovereign Hubs</div>
          <div className="text-xl font-bold text-emerald-400 mt-1 tabular-nums">
            {MONITORED_INFRA_HUBS.length} / {MONITORED_INFRA_HUBS.length} Defended
          </div>
        </div>
      </div>

      {/* Main Split: D3 Cartographic SVG Canvas + Threat Actor Cluster Inspection Dossier */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        {/* Left: D3 SVG Projection Canvas */}
        <div className="xl:col-span-8 relative rounded-xl border border-slate-800 overflow-hidden bg-slate-950">
          <svg
            ref={svgRef}
            data-theme-aware="true"
            viewBox={`0 0 ${SVG_WIDTH} ${SVG_HEIGHT}`}
            className="w-full h-[360px] sm:h-[440px] block select-none"
            role="img"
            aria-label="D3.js Global CTI Intelligence Map visualizing threat actor attribution and localized attack source clusters"
          >
            <g className="cti-zoom-layer">
              <g className="layer-geo" />
              <g className="layer-arcs" />
              <g className="layer-hubs" />
              <g className="layer-clusters" />
              <g className="layer-tickets" />
            </g>
          </svg>

          {/* Hover Tooltip Overlay */}
          {hoveredCluster && (
            <div className="pointer-events-none absolute top-3 left-3 max-w-xs rounded-lg bg-slate-900/95 border border-slate-700 p-3 shadow-xl text-xs space-y-1">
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
                <span>AegisCore Sovereign Hub</span>
              </span>
              <span className="inline-flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full inline-block bg-rose-500" />
                <span>Localized Attack Source Cluster (sized by volume)</span>
              </span>
            </div>
            <span>Drag to pan · Scroll to zoom &amp; decluster</span>
          </div>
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
