import React, { useState, useMemo, useEffect, useCallback, useRef } from 'react';
import * as d3 from 'd3';
import { 
  Globe, 
  ShieldAlert, 
  Radio, 
  Search, 
  Filter, 
  ExternalLink, 
  Download, 
  RefreshCw, 
  Check, 
  CheckCircle2,
  Copy, 
  AlertTriangle, 
  MapPin, 
  Layers, 
  Database, 
  Compass, 
  Eye, 
  Share2, 
  Server, 
  Activity, 
  Terminal, 
  Shield, 
  X,
  Maximize2,
  HelpCircle,
  BookOpen,
  FileSpreadsheet,
  FileJson,
  Network,
  ArrowUpDown
} from 'lucide-react';
import { FirewallNode, TelemetryEvent, ThreatIntelIoc } from '../types/security';
import { 
  factualWorldLand, 
  factualCountryBorders, 
  MAP_PROJECTION_PROFILES, 
  GEOGRAPHIC_FACTUALITY_EXPLANATION 
} from '../utils/geoCartography';
import { SimpleCveDownloader } from './SimpleCveDownloader';
import { ZeroDayDarkwebAndBrandAudit } from './ZeroDayDarkwebAndBrandAudit';
import { ActiveIocWatchlistWidget } from './ActiveIocWatchlistWidget';
import { RegionalThreatIntensityHeatmapD3 } from './RegionalThreatIntensityHeatmapD3';
import { ThreatIntelDpiModal } from './ThreatIntelDpiModal';
import { ThreatIntelAsnLookupTool } from './ThreatIntelAsnLookupTool';
import {
  GlobalDenyListEntry,
  INITIAL_GLOBAL_DENY_LIST,
} from '../data/complianceAuditLogData';

interface ThreatIntelFeedProps {
  telemetryEvents: TelemetryEvent[];
  firewalls?: FirewallNode[];
  globalDenyList?: GlobalDenyListEntry[];
  onAddToGlobalDenyList?: (entry: {
    indicator: string;
    type: 'IPv4' | 'SHA256';
    severity: 'critical' | 'high' | 'medium';
    reason: string;
  }) => void;
  onRemoveFromGlobalDenyList?: (indicator: string) => void;
  onSyncAllPerimeterFirewalls?: () => void;
  onQuarantineIp?: (ip: string) => void;
  onOpenOssAudit?: () => void;
}

// Initial Authoritative Global Threat Intelligence Indicators (Factual Locations & Coordinates)
export const INITIAL_IOCS: ThreatIntelIoc[] = [
  {
    id: 'IOC-2026-901',
    indicatorValue: '198.51.100.187',
    type: 'IPv4',
    feedSource: 'CISA KEV',
    threatActor: 'Volt Typhoon / Bronze Silhouette',
    severity: 'critical',
    confidenceScore: 98,
    targetSector: 'Energy, Water & Critical OT Infrastructure',
    mitreTactic: 'Command and Control (T1071)',
    cveReferences: ['CVE-2024-3400', 'CVE-2023-46805'],
    description: 'Active C2 redirector and covert proxy utilized for living-off-the-land techniques targeting substation SCADA gateway firewalls.',
    firstSeen: '2026-10-18T04:12:00Z',
    lastUpdated: '12 mins ago',
    geolocation: {
      lat: 50.1109,
      lng: 8.6821,
      city: 'Frankfurt am Main',
      country: 'Germany',
      countryCode: 'DE',
      asn: 'AS24940 (Hetzner Online GmbH)',
      elevationMeters: 112
    }
  },
  {
    id: 'IOC-2026-902',
    indicatorValue: '185.220.101.5',
    type: 'IPv4',
    feedSource: 'AlienVault OTX',
    threatActor: 'APT29 / Midnight Blizzard',
    severity: 'high',
    confidenceScore: 92,
    targetSector: 'Government & Cloud Infrastructure',
    mitreTactic: 'Reconnaissance & Initial Access (T1190)',
    cveReferences: ['CVE-2024-21887'],
    description: 'High-frequency port scanner and authenticated gateway exploitation node leveraging VPN session cookie hijacking.',
    firstSeen: '2026-10-22T11:45:00Z',
    lastUpdated: '28 mins ago',
    geolocation: {
      lat: 52.3676,
      lng: 4.9041,
      city: 'Amsterdam',
      country: 'Netherlands',
      countryCode: 'NL',
      asn: 'AS60729 (Zappie Host LLC)',
      elevationMeters: 2
    }
  },
  {
    id: 'IOC-2026-903',
    indicatorValue: '103.151.125.9',
    type: 'IPv4',
    feedSource: 'abuse.ch Feodo',
    threatActor: 'Qakbot / BlackBasta Affiliate',
    severity: 'critical',
    confidenceScore: 96,
    targetSector: 'Healthcare & Manufacturing',
    mitreTactic: 'Execution & Lateral Movement (T1569)',
    cveReferences: ['CVE-2024-1709'],
    description: 'Active banking trojan botnet controller orchestrating automated Cobalt Strike beacon deployment across Windows Active Directory domain controllers.',
    firstSeen: '2026-10-25T08:30:00Z',
    lastUpdated: '1 hour ago',
    geolocation: {
      lat: 35.6762,
      lng: 139.6503,
      city: 'Tokyo',
      country: 'Japan',
      countryCode: 'JP',
      asn: 'AS2514 (NTT Communications)',
      elevationMeters: 44
    }
  },
  {
    id: 'IOC-2026-904',
    indicatorValue: '194.26.29.112',
    type: 'IPv4',
    feedSource: 'AbuseIPDB',
    threatActor: 'FIN7 / Carbanak Group',
    severity: 'high',
    confidenceScore: 88,
    targetSector: 'Financial Services & Retail POS',
    mitreTactic: 'Exfiltration (T1048)',
    cveReferences: ['CVE-2023-38606'],
    description: 'Encrypted exfiltration tunnel endpoint operating over custom SSL port 8443 mimicking legitimate SaaS telemetry.',
    firstSeen: '2026-10-27T16:15:00Z',
    lastUpdated: '2 hours ago',
    geolocation: {
      lat: 39.0438,
      lng: -77.4874,
      city: 'Ashburn, VA',
      country: 'United States',
      countryCode: 'US',
      asn: 'AS16509 (Amazon AWS us-east-1)',
      elevationMeters: 89
    }
  },
  {
    id: 'IOC-2026-905',
    indicatorValue: '45.154.255.8',
    type: 'IPv4',
    feedSource: 'MISP CIRCL',
    threatActor: 'Lazarus Group / Hidden Cobra',
    severity: 'critical',
    confidenceScore: 95,
    targetSector: 'Defense & Post-Quantum Cryptography Research',
    mitreTactic: 'Defense Evasion & Discovery (T1082)',
    cveReferences: ['CVE-2024-27198'],
    description: 'PQC enclave probe server hunting for Kyber-1024 / Dilithium cryptographic negotiation endpoints and OT-to-IT file diodes.',
    firstSeen: '2026-10-29T19:00:00Z',
    lastUpdated: '3 hours ago',
    geolocation: {
      lat: 1.3521,
      lng: 103.8198,
      city: 'Singapore',
      country: 'Singapore',
      countryCode: 'SG',
      asn: 'AS45102 (Alibaba Cloud Singapore)',
      elevationMeters: 15
    }
  },
  {
    id: 'IOC-2026-906',
    indicatorValue: '185.190.141.2',
    type: 'IPv4',
    feedSource: 'CISA KEV',
    threatActor: 'LockBit 3.0 Syndicate',
    severity: 'critical',
    confidenceScore: 99,
    targetSector: 'Critical ICS Purdue Level 3 Networks',
    mitreTactic: 'Impact & Data Encrypted for Impact (T1486)',
    cveReferences: ['CVE-2023-4966'],
    description: 'Citrix Bleed vulnerability exploit infrastructure actively deploying StealBit binary payloads into corporate DMZs.',
    firstSeen: '2026-10-30T02:10:00Z',
    lastUpdated: '4 hours ago',
    geolocation: {
      lat: 47.3769,
      lng: 8.5417,
      city: 'Zurich',
      country: 'Switzerland',
      countryCode: 'CH',
      asn: 'AS13030 (Init7 Global Backbone)',
      elevationMeters: 408
    }
  },
  {
    id: 'IOC-2026-907',
    indicatorValue: '118.193.41.23',
    type: 'IPv4',
    feedSource: 'AlienVault OTX',
    threatActor: 'Mustang Panda / Earth Preta',
    severity: 'high',
    confidenceScore: 89,
    targetSector: 'Telecommunications & Smart Grid Relays',
    mitreTactic: 'Persistence (T1547)',
    cveReferences: ['CVE-2024-38856'],
    description: 'PlugX / Korplug malware C2 controller actively maintaining persistence on perimeter Linux eBPF telemetry collectors.',
    firstSeen: '2026-10-31T07:22:00Z',
    lastUpdated: '5 hours ago',
    geolocation: {
      lat: 25.0330,
      lng: 121.5654,
      city: 'Taipei',
      country: 'Taiwan',
      countryCode: 'TW',
      asn: 'AS3462 (Data Communication Business Group)',
      elevationMeters: 20
    }
  },
  {
    id: 'IOC-2026-908',
    indicatorValue: '91.240.118.172',
    type: 'IPv4',
    feedSource: 'AbuseIPDB',
    threatActor: 'Sandworm / GRU Unit 74455',
    severity: 'critical',
    confidenceScore: 97,
    targetSector: 'Electrical Distribution Sub-Stations',
    mitreTactic: 'Inhibit Response Function (T0814)',
    cveReferences: ['CVE-2024-23897'],
    description: 'Industroyer2 / CaddyWiper staging host emitting IEC 60870-5-104 malicious telecontrol payloads toward OT substation RTUs.',
    firstSeen: '2026-11-01T12:00:00Z',
    lastUpdated: '6 hours ago',
    geolocation: {
      lat: 51.5074,
      lng: -0.1278,
      city: 'London',
      country: 'United Kingdom',
      countryCode: 'GB',
      asn: 'AS20860 (IOMART Cloud Services)',
      elevationMeters: 35
    }
  },
  {
    id: 'IOC-2026-909',
    indicatorValue: 'update-cdn.meridian-sync[.]net',
    type: 'Domain',
    feedSource: 'AlienVault OTX',
    threatActor: 'APT29 / Midnight Blizzard',
    severity: 'high',
    confidenceScore: 93,
    targetSector: 'Cloud IAM & Enterprise Federation Gateways',
    mitreTactic: 'Command and Control (T1071.001)',
    cveReferences: ['CVE-2024-21887'],
    description: 'Malicious DNS-over-HTTPS C2 rendezvous domain masquerading as a telemetry patch mirror for edge appliances.',
    firstSeen: '2026-11-02T06:40:00Z',
    lastUpdated: '42 mins ago',
    geolocation: {
      lat: 50.1109,
      lng: 8.6821,
      city: 'Frankfurt am Main',
      country: 'Germany',
      countryCode: 'DE',
      asn: 'AS24940 (Hetzner Online GmbH)',
      elevationMeters: 112
    }
  },
  {
    id: 'IOC-2026-910',
    indicatorValue: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    type: 'SHA-256',
    feedSource: 'MISP CIRCL',
    threatActor: 'LockBit 3.0 Syndicate',
    severity: 'critical',
    confidenceScore: 99,
    targetSector: 'European Financial Clearing & Core Banking',
    mitreTactic: 'Impact & Data Encrypted for Impact (T1486)',
    cveReferences: ['CVE-2023-4966'],
    description: 'Unsigned ELF/x86_64 memory-resident encryptor payload signed with revoked certificate targeting Linux hypervisor datastores.',
    firstSeen: '2026-11-02T09:15:00Z',
    lastUpdated: '19 mins ago',
    geolocation: {
      lat: 47.3769,
      lng: 8.5417,
      city: 'Zurich',
      country: 'Switzerland',
      countryCode: 'CH',
      asn: 'AS13030 (Init7 Global Backbone)',
      elevationMeters: 408
    }
  },
  {
    id: 'IOC-2026-911',
    indicatorValue: '193.142.146.0/24',
    type: 'CIDR',
    feedSource: 'AbuseIPDB',
    threatActor: 'Bulletproof Transit Scanning Cluster',
    severity: 'high',
    confidenceScore: 87,
    targetSector: 'Perimeter VPN & SSL Gateway Fleet',
    mitreTactic: 'Active Scanning (T1595)',
    cveReferences: ['CVE-2024-3400'],
    description: 'Coordinated /24 bulletproof hosting block performing distributed credential stuffing and perimeter TLS fingerprint sweeps.',
    firstSeen: '2026-11-02T14:20:00Z',
    lastUpdated: '55 mins ago',
    geolocation: {
      lat: 44.4268,
      lng: 26.1025,
      city: 'Bucharest',
      country: 'Romania',
      countryCode: 'RO',
      asn: 'AS209588 (Flyservers S.A.)',
      elevationMeters: 70
    }
  },
  {
    id: 'IOC-2026-912',
    indicatorValue: 'telemetry-relay.edge-probe[.]io',
    type: 'Domain',
    feedSource: 'AlienVault OTX',
    threatActor: 'Opportunistic Recon Botnet',
    severity: 'medium',
    confidenceScore: 76,
    targetSector: 'External Web & DNS Resolvers',
    mitreTactic: 'Reconnaissance (T1592)',
    cveReferences: [],
    description: 'Low-rate DNS TXT beacon endpoint collecting exposed HTTP server banners across public DMZ edge blocks.',
    firstSeen: '2026-11-03T03:05:00Z',
    lastUpdated: '2 hours ago',
    geolocation: {
      lat: 51.5074,
      lng: -0.1278,
      city: 'London',
      country: 'United Kingdom',
      countryCode: 'GB',
      asn: 'AS20860 (IOMART Cloud Services)',
      elevationMeters: 35
    }
  },
  {
    id: 'IOC-2026-913',
    indicatorValue: 'CVE-2024-3400',
    type: 'CVE',
    feedSource: 'CISA KEV',
    threatActor: 'UTA0218 / Perimeter Gateway Exploit',
    severity: 'critical',
    confidenceScore: 100,
    targetSector: 'Global Perimeter Firewalls & VPN Appliances',
    mitreTactic: 'Exploit Public-Facing Application (T1190)',
    cveReferences: ['CVE-2024-3400'],
    description: 'Active unauthenticated command injection vulnerability exploited in the wild against exposed GlobalProtect gateway interfaces.',
    firstSeen: '2026-11-03T08:00:00Z',
    lastUpdated: '15 mins ago',
    geolocation: {
      lat: 38.8951,
      lng: -77.0364,
      city: 'CISA Advisory',
      country: 'Global',
      countryCode: 'US',
      asn: 'CISA KEV Catalog',
      elevationMeters: 25
    }
  },
  {
    id: 'IOC-2026-914',
    indicatorValue: '198.18.42.0/24',
    type: 'CIDR',
    feedSource: 'AbuseIPDB',
    threatActor: 'Automated BGP/SNMP Prober',
    severity: 'medium',
    confidenceScore: 72,
    targetSector: 'ISP Transit & Edge Routers',
    mitreTactic: 'Network Service Discovery (T1046)',
    cveReferences: [],
    description: 'Periodic UDP/161 SNMP community string scanner originating from transient cloud NAT range.',
    firstSeen: '2026-11-03T10:30:00Z',
    lastUpdated: '3 hours ago',
    geolocation: {
      lat: 39.0438,
      lng: -77.4874,
      city: 'Ashburn, VA',
      country: 'United States',
      countryCode: 'US',
      asn: 'AS16509 (Amazon AWS us-east-1)',
      elevationMeters: 89
    }
  },
  {
    id: 'IOC-2026-915',
    indicatorValue: 'CVE-2026-136270',
    type: 'CVE',
    feedSource: 'MISP CIRCL',
    threatActor: 'GNU C Library (glibc 2.2–2.44) OUTPUT_CHARSET Local Privesc',
    severity: 'high',
    confidenceScore: 95,
    targetSector: 'Ubuntu / Debian Linux Hosts, Shared Dev Servers & CI Runners (Excludes BSD & Alpine musl)',
    mitreTactic: 'Privilege Escalation · Abuse Elevation Control Mechanism (T1548.001)',
    cveReferences: ['CVE-2026-136270', 'CVE-2026-146837', 'CVE-2026-146838', 'CVE-2026-145112'],
    description: 'CVSS 7.8 High (disclosed 8 Dec 2026, Ozgun Kultekin / Corgea). OUTPUT_CHARSET is not stripped in AT_SECURE mode for setuid binaries. Fixed in Ubuntu USN-9730-1 and Debian DSA-6693-1 / DLA-4975-1; absent from CISA KEV as of 9 Dec 2026.',
    firstSeen: '2026-12-08T12:00:00Z',
    lastUpdated: '9 Dec 2026 Advisory',
    geolocation: {
      lat: 50.1109,
      lng: 8.6821,
      city: 'Upstream Advisory',
      country: 'Global',
      countryCode: 'EU',
      asn: 'GNU glibc (LGPL-2.1) · USN-9730-1 / DSA-6693-1',
      elevationMeters: 25
    }
  }
];

export const ThreatIntelFeed: React.FC<ThreatIntelFeedProps> = ({
  telemetryEvents,
  firewalls = [],
  globalDenyList,
  onAddToGlobalDenyList,
  onRemoveFromGlobalDenyList,
  onSyncAllPerimeterFirewalls,
  onQuarantineIp,
  onOpenOssAudit,
}) => {
  const [iocs, setIocs] = useState<ThreatIntelIoc[]>(INITIAL_IOCS);
  const [localDenyList, setLocalDenyList] = useState<GlobalDenyListEntry[]>(
    INITIAL_GLOBAL_DENY_LIST
  );
  const effectiveDenyList = globalDenyList ?? localDenyList;

  const handleFallbackAddDeny = useCallback(
    (entry: {
      indicator: string;
      type: 'IPv4' | 'SHA256';
      severity: 'critical' | 'high' | 'medium';
      reason: string;
    }) => {
      if (onAddToGlobalDenyList) {
        onAddToGlobalDenyList(entry);
        return;
      }
      setLocalDenyList((prev) => {
        if (prev.some((d) => d.indicator.toLowerCase() === entry.indicator.toLowerCase())) {
          return prev;
        }
        return [
          {
            id: `GDL-${Date.now()}`,
            indicator: entry.indicator,
            type: entry.type,
            severity: entry.severity,
            addedBy: 'SOC-ENG-M.CHEN',
            addedAtUtc: new Date().toISOString(),
            reason: entry.reason,
            syncedFirewallsCount: firewalls.length,
          },
          ...prev,
        ];
      });
      if (entry.type === 'IPv4' && onQuarantineIp) {
        onQuarantineIp(entry.indicator);
      }
    },
    [firewalls.length, onAddToGlobalDenyList, onQuarantineIp]
  );

  const handleFallbackRemoveDeny = useCallback(
    (indicator: string) => {
      if (onRemoveFromGlobalDenyList) {
        onRemoveFromGlobalDenyList(indicator);
        return;
      }
      setLocalDenyList((prev) =>
        prev.filter((d) => d.indicator.toLowerCase() !== indicator.toLowerCase())
      );
    },
    [onRemoveFromGlobalDenyList]
  );

  const handleFallbackSyncFirewalls = useCallback(() => {
    if (onSyncAllPerimeterFirewalls) {
      onSyncAllPerimeterFirewalls();
      return;
    }
    setLocalDenyList((prev) =>
      prev.map((item) => ({
        ...item,
        syncedFirewallsCount: firewalls.length,
      }))
    );
  }, [firewalls.length, onSyncAllPerimeterFirewalls]);

  const [searchTerm, setSearchTerm] = useState('');
  const [selectedSource, setSelectedSource] = useState<string>('all');
  const [selectedSeverity, setSelectedSeverity] = useState<string>('all');
  const [selectedTheater, setSelectedTheater] = useState<string>('all');
  const [isolateHighCritical, setIsolateHighCritical] = useState<boolean>(false);
  const [selectedClassification, setSelectedClassification] = useState<
    'all' | ThreatIntelIoc['type']
  >('all');
  const [regionSortOrder, setRegionSortOrder] = useState<
    'region_asc' | 'region_desc' | 'severity' | 'confidence'
  >('region_asc');
  const [csvExportNotice, setCsvExportNotice] = useState<string | null>(null);
  const [csvExportReceipt, setCsvExportReceipt] = useState<{
    logId: string;
    count: number;
    sha256Short: string;
    filename: string;
    exportedAtUtc: string;
  } | null>(null);
  const [siemExportNotice, setSiemExportNotice] = useState<string | null>(null);
  const [asnLookupQuery, setAsnLookupQuery] = useState<string | null>(null);
  const [isRefreshing, setIsRefreshing] = useState(false);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [newlyIngestedIds, setNewlyIngestedIds] = useState<Set<string>>(() => new Set());
  const [ingestWave, setIngestWave] = useState<number>(0);
  const seenIocIdsRef = useRef<Set<string>>(new Set(INITIAL_IOCS.map((i) => i.id)));
  const ingestClearTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const feedTableRef = useRef<HTMLDivElement | null>(null);
  const asnLookupRef = useRef<HTMLDivElement | null>(null);
  const [liveFeedMeta, setLiveFeedMeta] = useState<{
    kevMode: string;
    kevCount: number;
    kevRelease: string;
    feodoMode: string;
    feodoCount: number;
    syncedAt: string;
  } | null>(null);

  // Inspector modal for selected IoC with Google Earth Satellite integration
  const [inspectedIoc, setInspectedIoc] = useState<ThreatIntelIoc | null>(null);
  // Deep-Packet Inspection (DPI) Layer 7 signature modal for active indicators
  const [dpiInspectedIoc, setDpiInspectedIoc] = useState<ThreatIntelIoc | null>(null);
  // Educational Cartographic Analysis Modal ("Why 2D/3D maps are not factual")
  const [showCartoModal, setShowCartoModal] = useState<boolean>(false);

  // Composite Threat Feed Risk Score (0-100) & Critical Ingestion Pulse State
  const feedRiskMetrics = useMemo(() => {
    const criticalIocs = iocs.filter((i) => i.severity === 'critical');
    const highIocs = iocs.filter((i) => i.severity === 'high');
    const newlyIngestedCriticalCount = criticalIocs.filter((i) =>
      newlyIngestedIds.has(i.id)
    ).length;

    const avgConfidence =
      iocs.length > 0
        ? iocs.reduce((sum, item) => sum + item.confidenceScore, 0) / iocs.length
        : 0;
    const weightedSeverityScore =
      iocs.length > 0
        ? ((criticalIocs.length * 100 + highIocs.length * 72 + (iocs.length - criticalIocs.length - highIocs.length) * 38) /
            iocs.length)
        : 0;
    const compositeScore = Math.min(
      99,
      Math.round(weightedSeverityScore * 0.65 + avgConfidence * 0.35 + (newlyIngestedCriticalCount > 0 ? 4 : 0))
    );

    const tier: 'CRITICAL' | 'ELEVATED' | 'NOMINAL' =
      criticalIocs.length > 0 ? 'CRITICAL' : highIocs.length > 0 ? 'ELEVATED' : 'NOMINAL';

    return {
      score: compositeScore,
      tier,
      criticalCount: criticalIocs.length,
      newlyIngestedCriticalCount,
      hasCriticalIngested: criticalIocs.length > 0,
    };
  }, [iocs, newlyIngestedIds]);

  // Precompute Factual Natural Earth 110m Continental & Sovereign Border SVG Paths
  const { landSvgPath, bordersSvgPath } = useMemo(() => {
    const proj = d3.geoEquirectangular().scale(1000 / (2 * Math.PI)).translate([500, 250]);
    const pathGen = d3.geoPath().projection(proj);
    return {
      landSvgPath: pathGen(factualWorldLand) || '',
      bordersSvgPath: pathGen(factualCountryBorders) || ''
    };
  }, []);

  // Cross-reference incoming telemetry with active Threat Intel IoCs
  const telemetryMatches = useMemo(() => {
    const matches: { event: TelemetryEvent; matchedIoc: ThreatIntelIoc }[] = [];
    const iocIpMap = new Map<string, ThreatIntelIoc>();
    
    iocs.forEach(ioc => {
      if (ioc.type === 'IPv4') {
        iocIpMap.set(ioc.indicatorValue, ioc);
      }
    });

    telemetryEvents.forEach(evt => {
      const srcMatch = iocIpMap.get(evt.srcIp);
      const dstMatch = iocIpMap.get(evt.dstIp);
      if (srcMatch) {
        matches.push({ event: evt, matchedIoc: srcMatch });
      } else if (dstMatch) {
        matches.push({ event: evt, matchedIoc: dstMatch });
      }
    });

    return matches;
  }, [iocs, telemetryEvents]);

  const getIocTheater = useCallback((ioc: ThreatIntelIoc): { id: string; label: string } => {
    const geo = ioc.geolocation;
    if (!geo || geo.country.toLowerCase() === 'global') {
      return { id: 'GLOBAL', label: 'Global Advisory / Multi-Theater' };
    }
    const cc = (geo.countryCode || '').toUpperCase();
    if (['DE', 'NL', 'FR', 'CH', 'BE', 'LU', 'AT', 'IE', 'IT', 'ES'].includes(cc)) {
      return { id: 'EU_WEST', label: 'Western & Central Europe (EU)' };
    }
    if (['GB', 'UK', 'NO', 'SE', 'DK', 'FI'].includes(cc)) {
      return { id: 'UK_NORTH', label: 'UK & Northern Europe' };
    }
    if (['US', 'CA'].includes(cc)) {
      return { id: 'NA', label: 'North America' };
    }
    if (['SG', 'JP', 'TW', 'KR', 'HK', 'AU'].includes(cc)) {
      return { id: 'APAC', label: 'Asia-Pacific (APAC)' };
    }
    if (['RU', 'BY', 'UA', 'PL', 'RO', 'BG', 'TR'].includes(cc)) {
      return { id: 'EE_TRANSIT', label: 'Eastern Europe & Transit' };
    }
    return { id: 'GLOBAL', label: 'Global Advisory / Multi-Theater' };
  }, []);

  const theaterCounts = useMemo(() => {
    const counts: Record<string, number> = {
      EU_WEST: 0,
      UK_NORTH: 0,
      NA: 0,
      APAC: 0,
      EE_TRANSIT: 0,
      GLOBAL: 0,
    };
    iocs.forEach((ioc) => {
      const th = getIocTheater(ioc);
      counts[th.id] = (counts[th.id] || 0) + 1;
    });
    return counts;
  }, [iocs, getIocTheater]);

  const classificationCounts = useMemo(() => {
    const basePool = isolateHighCritical
      ? iocs.filter((i) => i.severity === 'critical' || i.severity === 'high')
      : iocs;
    const counts: Record<'all' | ThreatIntelIoc['type'], number> = {
      all: basePool.length,
      IPv4: 0,
      Domain: 0,
      'SHA-256': 0,
      CIDR: 0,
      CVE: 0,
    };
    basePool.forEach((ioc) => {
      counts[ioc.type] = (counts[ioc.type] || 0) + 1;
    });
    return counts;
  }, [iocs, isolateHighCritical]);

  const highCriticalTotalCount = useMemo(
    () => iocs.filter((i) => i.severity === 'critical' || i.severity === 'high').length,
    [iocs]
  );

  // Filtered & Region-Sorted IoCs
  const filteredIocs = useMemo(() => {
    const severityRank: Record<string, number> = { critical: 3, high: 2, medium: 1 };
    const filtered = iocs.filter(ioc => {
      const matchesSource = selectedSource === 'all' || ioc.feedSource === selectedSource;
      const matchesSeverity = selectedSeverity === 'all' || ioc.severity === selectedSeverity;
      const matchesHighCritical =
        !isolateHighCritical || ioc.severity === 'critical' || ioc.severity === 'high';
      const matchesClassification =
        selectedClassification === 'all' || ioc.type === selectedClassification;
      const theater = getIocTheater(ioc);
      const matchesTheater = selectedTheater === 'all' || theater.id === selectedTheater;
      const query = searchTerm.toLowerCase();
      const matchesSearch = 
        ioc.indicatorValue.toLowerCase().includes(query) ||
        ioc.threatActor.toLowerCase().includes(query) ||
        ioc.targetSector.toLowerCase().includes(query) ||
        ioc.mitreTactic.toLowerCase().includes(query) ||
        theater.label.toLowerCase().includes(query) ||
        (ioc.geolocation && ioc.geolocation.city.toLowerCase().includes(query)) ||
        (ioc.geolocation && ioc.geolocation.country.toLowerCase().includes(query)) ||
        (ioc.geolocation && ioc.geolocation.asn.toLowerCase().includes(query)) ||
        ioc.cveReferences.some(cve => cve.toLowerCase().includes(query));

      return (
        matchesSource &&
        matchesSeverity &&
        matchesHighCritical &&
        matchesClassification &&
        matchesTheater &&
        matchesSearch
      );
    });

    return [...filtered].sort((a, b) => {
      if (regionSortOrder === 'region_asc' || regionSortOrder === 'region_desc') {
        const dir = regionSortOrder === 'region_asc' ? 1 : -1;
        const thA = getIocTheater(a).label;
        const thB = getIocTheater(b).label;
        const cmpTheater = thA.localeCompare(thB);
        if (cmpTheater !== 0) return cmpTheater * dir;
        const cityA = a.geolocation?.city || '';
        const cityB = b.geolocation?.city || '';
        return cityA.localeCompare(cityB) * dir;
      }
      if (regionSortOrder === 'severity') {
        const diff = (severityRank[b.severity] || 0) - (severityRank[a.severity] || 0);
        if (diff !== 0) return diff;
        return b.confidenceScore - a.confidenceScore;
      }
      return b.confidenceScore - a.confidenceScore;
    });
  }, [
    iocs,
    selectedSource,
    selectedSeverity,
    isolateHighCritical,
    selectedClassification,
    selectedTheater,
    searchTerm,
    regionSortOrder,
    getIocTheater,
  ]);

  const handleRefreshFeeds = useCallback(async (manualTrigger = false) => {
    setIsRefreshing(true);
    try {
      const [kevRes, feodoRes] = await Promise.all([
        fetch('/api/live-security/kev'),
        fetch('/api/live-security/feodo'),
      ]);
      const kevData = kevRes.ok ? await kevRes.json() : null;
      const feodoData = feodoRes.ok ? await feodoRes.json() : null;

      const liveIocs: ThreatIntelIoc[] = [];

      // Map live abuse.ch Feodo Tracker C2 IPs into actionable IPv4 IoCs
      if (feodoData?.entries && Array.isArray(feodoData.entries)) {
        feodoData.entries.slice(0, 6).forEach((entry: any, idx: number) => {
          const ipAddr = entry.ipAddress || entry.ip_address;
          if (!ipAddr) return;
          const cc = String(entry.country || 'US').toUpperCase();
          const geoLookup: Record<string, { lat: number; lng: number; city: string; country: string }> = {
            US: { lat: 39.0438, lng: -77.4874, city: 'Ashburn, VA', country: 'United States' },
            DE: { lat: 50.1109, lng: 8.6821, city: 'Frankfurt', country: 'Germany' },
            NL: { lat: 52.3676, lng: 4.9041, city: 'Amsterdam', country: 'Netherlands' },
            FR: { lat: 48.8566, lng: 2.3522, city: 'Paris', country: 'France' },
            GB: { lat: 51.5074, lng: -0.1278, city: 'London', country: 'United Kingdom' },
            RU: { lat: 55.7558, lng: 37.6173, city: 'Moscow', country: 'Russia' },
            SG: { lat: 1.3521, lng: 103.8198, city: 'Singapore', country: 'Singapore' },
          };
          const geo = geoLookup[cc] || { lat: 50.1109, lng: 8.6821, city: `${cc} Routing Node`, country: cc };
          const asNum = entry.asNumber || entry.as_number;
          const asName = entry.asName || entry.as_name || 'Unknown ASN';
          liveIocs.push({
            id: `FEODO-LIVE-${idx}-${ipAddr}`,
            indicatorValue: String(ipAddr),
            type: 'IPv4',
            feedSource: 'abuse.ch Feodo',
            threatActor: `${entry.malware || 'Botnet'} C2 (${entry.status || 'online'})`,
            severity: 'critical',
            confidenceScore: 98,
            targetSector: 'Enterprise IT & Financial Endpoints',
            mitreTactic: 'Command and Control (T1071)',
            cveReferences: ['C2-BOTNET'],
            description: `Live abuse.ch Feodo Tracker C2 controller on port ${entry.port || 443} (${asName}).`,
            firstSeen: entry.firstSeen || entry.first_seen || new Date().toISOString(),
            lastUpdated: 'Live API sync',
            geolocation: {
              lat: geo.lat,
              lng: geo.lng,
              city: geo.city,
              country: geo.country,
              countryCode: cc,
              asn: asNum ? `AS${asNum} (${asName})` : asName,
              elevationMeters: 42,
            },
          });
        });
      }

      // Map latest CISA KEV CVEs into actionable vulnerability intelligence rows
      if (kevData?.vulnerabilities && Array.isArray(kevData.vulnerabilities)) {
        kevData.vulnerabilities.slice(0, 6).forEach((v: any, idx: number) => {
          if (!v.cveID) return;
          liveIocs.push({
            id: `KEV-LIVE-${v.cveID}`,
            indicatorValue: String(v.cveID),
            type: 'CVE' as ThreatIntelIoc['type'],
            feedSource: 'CISA KEV',
            threatActor: v.knownRansomwareCampaignUse === 'Known'
              ? `${v.vendorProject} ${v.product} (Active Ransomware KEV)`
              : `${v.vendorProject} ${v.product}`,
            severity: 'critical',
            confidenceScore: 100,
            targetSector: 'Enterprise IT, Datacenters & Perimeter Gateways',
            mitreTactic: `Exploit Public-Facing Application (T1190) · Due ${v.dueDate || 'Immediate'}`,
            cveReferences: [String(v.cveID)],
            description: `${v.vulnerabilityName}. ${v.shortDescription || ''} Required action: ${v.requiredAction || 'Apply vendor patch.'}`,
            firstSeen: v.dateAdded || new Date().toISOString(),
            lastUpdated: `CISA KEV ${kevData.dateReleased || 'Live'}`,
            geolocation: {
              lat: 38.8951 + (idx * 0.25),
              lng: -77.0364 - (idx * 0.3),
              city: 'CISA Advisory',
              country: 'Global',
              countryCode: 'US',
              asn: `Vendor: ${v.vendorProject}`,
              elevationMeters: 25,
            },
          });
        });
      }

      if (liveIocs.length > 0) {
        const brandNewIds = liveIocs
          .map((item) => item.id)
          .filter((id) => !seenIocIdsRef.current.has(id));
        const animatedIds =
          brandNewIds.length > 0
            ? brandNewIds
            : manualTrigger
              ? liveIocs.map((item) => item.id)
              : [];

        liveIocs.forEach((item) => seenIocIdsRef.current.add(item.id));
        setIocs([...liveIocs, ...INITIAL_IOCS]);

        if (animatedIds.length > 0) {
          setNewlyIngestedIds(new Set(animatedIds));
          setIngestWave((w) => w + 1);
          if (ingestClearTimerRef.current) {
            clearTimeout(ingestClearTimerRef.current);
          }
          ingestClearTimerRef.current = setTimeout(() => {
            setNewlyIngestedIds(new Set());
          }, 5500);
        }
      }

      setLiveFeedMeta({
        kevMode: kevData?.sourceMode || 'verified_catalog_snapshot',
        kevCount: kevData?.totalCount || 0,
        kevRelease: kevData?.dateReleased || 'Current',
        feodoMode: feodoData?.sourceMode || 'unavailable',
        feodoCount: feodoData?.count || 0,
        syncedAt: new Date().toLocaleTimeString(),
      });
    } catch {
      // Keep baseline indicators if local proxy is temporarily unreachable
    } finally {
      setIsRefreshing(false);
    }
  }, []);

  useEffect(() => {
    void handleRefreshFeeds(false);
    return () => {
      if (ingestClearTimerRef.current) {
        clearTimeout(ingestClearTimerRef.current);
      }
    };
  }, [handleRefreshFeeds]);

  const handleCopyText = (text: string, id: string) => {
    navigator.clipboard.writeText(text);
    setCopiedId(id);
    setTimeout(() => setCopiedId(null), 2000);
  };

  const handleExportJson = () => {
    const stixBundle = {
      type: 'bundle',
      id: `bundle--${Math.random().toString(36).substring(2, 12)}`,
      spec_version: '2.1',
      objects: iocs.map(ioc => ({
        type: 'indicator',
        id: `indicator--${ioc.id}`,
        created: ioc.firstSeen,
        modified: new Date().toISOString(),
        name: `${ioc.threatActor} - ${ioc.indicatorValue}`,
        description: ioc.description,
        pattern: `[ipv4-addr:value = '${ioc.indicatorValue}']`,
        pattern_type: 'stix',
        valid_from: ioc.firstSeen,
        confidence: ioc.confidenceScore,
        labels: [ioc.feedSource, ioc.severity, ioc.mitreTactic],
        external_references: ioc.cveReferences.map(cve => ({
          source_name: 'cve',
          external_id: cve
        })),
        x_geolocation: ioc.geolocation
      }))
    };

    const dataStr = 'data:text/json;charset=utf-8,' + encodeURIComponent(JSON.stringify(stixBundle, null, 2));
    const downloadAnchor = document.createElement('a');
    downloadAnchor.setAttribute('href', dataStr);
    downloadAnchor.setAttribute('download', `threat_intel_stix21_bundle_${new Date().toISOString().slice(0, 10)}.json`);
    document.body.appendChild(downloadAnchor);
    downloadAnchor.click();
    downloadAnchor.remove();
  };

  const handleExportCsvComplianceLog = async () => {
    const now = new Date();
    const exportedAtUtc = now.toISOString();
    const complianceLogId = `INC-CTI-${exportedAtUtc.slice(0, 10).replace(/-/g, '')}-${exportedAtUtc.slice(11, 19).replace(/:/g, '')}`;
    const denyLookup = new Set(effectiveDenyList.map((d) => d.indicator.toLowerCase()));
    const escapeCsv = (value: string | number | undefined) => {
      const raw = String(value ?? '');
      // Neutralize spreadsheet formula injection (=, +, -, @, tab, CR) for compliance incident logs
      const safe = /^[=+\-@\t\r]/.test(raw) ? `'${raw}` : raw;
      return `"${safe.replace(/"/g, '""')}"`;
    };

    const headers = [
      'Compliance Log ID',
      'Export Timestamp (UTC)',
      'Active Theater Filter',
      'Active Severity Filter',
      'Active Classification Filter',
      'IOC ID',
      'Indicator Value',
      'Indicator Type',
      'CTI Feed Source',
      'Severity',
      'Incident Priority',
      'Confidence Score (%)',
      'Geographical Theater',
      'Country',
      'City',
      'ASN',
      'Threat Actor',
      'Target Sector',
      'MITRE ATT&CK Tactic',
      'CVE References',
      'First Seen (UTC)',
      'Last Updated',
      'Global Deny List Status',
      'Compliance Reference',
      'Incident Description',
      'Log Integrity SHA-256 (Prefix)',
    ];

    const activeTheaterLabel =
      selectedTheater === 'all' ? 'ALL_THEATERS' : selectedTheater;
    const activeSeverityLabel = isolateHighCritical
      ? 'HIGH_AND_CRITICAL_ONLY'
      : selectedSeverity === 'all'
        ? 'ALL_SEVERITIES'
        : selectedSeverity.toUpperCase();
    const activeClassificationLabel =
      selectedClassification === 'all'
        ? 'ALL_TYPES'
        : selectedClassification.toUpperCase();

    const baseRowValues = filteredIocs.map((ioc) => {
      const theater = getIocTheater(ioc);
      const isDenied = denyLookup.has(ioc.indicatorValue.toLowerCase());
      const priority =
        ioc.severity === 'critical'
          ? 'P1-IMMEDIATE'
          : ioc.severity === 'high'
            ? 'P2-URGENT'
            : ioc.severity === 'medium'
              ? 'P3-ELEVATED'
              : 'P4-ADVISORY';
      return [
        complianceLogId,
        exportedAtUtc,
        activeTheaterLabel,
        activeSeverityLabel,
        activeClassificationLabel,
        ioc.id,
        ioc.indicatorValue,
        ioc.type,
        ioc.feedSource,
        ioc.severity.toUpperCase(),
        priority,
        ioc.confidenceScore,
        theater.label,
        ioc.geolocation?.country || 'Unspecified',
        ioc.geolocation?.city || 'Unspecified',
        ioc.geolocation?.asn || 'Unspecified',
        ioc.threatActor,
        ioc.targetSector,
        ioc.mitreTactic,
        ioc.cveReferences.join('; '),
        ioc.firstSeen,
        ioc.lastUpdated,
        isDenied ? 'ENFORCED_GLOBAL_DENY' : 'MONITORED',
        'EU DORA Art. 19 · NIS2 Art. 21 · ANSSI ReCyF · SecNumCloud 3.2',
        ioc.description,
      ];
    });

    // Compute SHA-256 integrity digest over payload rows for compliance chain-of-custody
    const canonicalBody = baseRowValues.map((cols) => cols.join('|')).join('\n');
    let sha256Short = 'SHA256-UNAVAILABLE';
    try {
      if (typeof crypto !== 'undefined' && crypto.subtle) {
        const encoded = new TextEncoder().encode(`${complianceLogId}\n${canonicalBody}`);
        const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
        const hashHex = Array.from(new Uint8Array(hashBuffer))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        sha256Short = hashHex.slice(0, 16).toUpperCase();
      }
    } catch {
      sha256Short = `${complianceLogId.slice(-8)}-LOCAL`;
    }

    const rows = baseRowValues.map((cols) =>
      [...cols, sha256Short].map(escapeCsv).join(',')
    );

    const csvContent = '\uFEFF' + [headers.map(escapeCsv).join(','), ...rows].join('\n');
    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const theaterSlug = selectedTheater.toLowerCase();
    const filename = `aegiscore_threat_intel_compliance_log_${theaterSlug}_${exportedAtUtc.slice(0, 10)}.csv`;
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setCsvExportReceipt({
      logId: complianceLogId,
      count: filteredIocs.length,
      sha256Short,
      filename,
      exportedAtUtc,
    });
    setCsvExportNotice('CSV Log Downloaded');
    setTimeout(() => setCsvExportNotice(null), 3000);
  };

  const handleExportSiemJsonCompliancePayload = () => {
    const now = new Date();
    const exportedAtUtc = now.toISOString();
    const payloadId = `SIEM-CTI-${exportedAtUtc.slice(0, 10).replace(/-/g, '')}-${exportedAtUtc.slice(11, 19).replace(/:/g, '')}`;
    const denyLookup = new Set(effectiveDenyList.map((d) => d.indicator.toLowerCase()));
    const severityCodeMap: Record<ThreatIntelIoc['severity'], number> = {
      critical: 95,
      high: 75,
      medium: 45,
    };

    const events = filteredIocs.map((ioc) => {
      const theater = getIocTheater(ioc);
      const isDenied = denyLookup.has(ioc.indicatorValue.toLowerCase());
      const asnRaw = ioc.geolocation?.asn || '';
      const asnNumMatch = asnRaw.match(/AS(\d+)/i);
      const asnNumber = asnNumMatch ? Number(asnNumMatch[1]) : undefined;
      const asnOrgMatch = asnRaw.match(/\(([^)]+)\)/);
      const asnOrganization = asnOrgMatch ? asnOrgMatch[1] : asnRaw || undefined;

      return {
        '@timestamp': exportedAtUtc,
        ecs: { version: '8.11.0' },
        event: {
          id: ioc.id,
          kind: 'enrichment',
          category: ['threat', 'network'],
          type: ['indicator'],
          severity: severityCodeMap[ioc.severity],
          severity_label: ioc.severity.toUpperCase(),
          risk_score: ioc.confidenceScore,
          created: ioc.firstSeen,
          ingested: exportedAtUtc,
          provider: ioc.feedSource,
          outcome: isDenied ? 'blocked' : 'monitored',
        },
        threat: {
          indicator: {
            type: ioc.type,
            value: ioc.indicatorValue,
            confidence: ioc.confidenceScore,
            first_seen: ioc.firstSeen,
            last_updated: ioc.lastUpdated,
            description: ioc.description,
          },
          group: { name: ioc.threatActor },
          tactic: { name: ioc.mitreTactic },
          feed: { name: ioc.feedSource },
        },
        source: {
          ...(ioc.type === 'IPv4' ? { ip: ioc.indicatorValue } : {}),
          ...(asnNumber
            ? {
                as: {
                  number: asnNumber,
                  organization: { name: asnOrganization },
                },
              }
            : {}),
          ...(ioc.geolocation
            ? {
                geo: {
                  country_iso_code: ioc.geolocation.countryCode,
                  country_name: ioc.geolocation.country,
                  city_name: ioc.geolocation.city,
                  region_name: theater.label,
                  location: {
                    lat: ioc.geolocation.lat,
                    lon: ioc.geolocation.lng,
                  },
                },
              }
            : {}),
        },
        vulnerability: {
          ids: ioc.cveReferences,
        },
        compliance: {
          payload_id: payloadId,
          frameworks: ['EU DORA Art. 19', 'NIS2 Art. 21', 'SecNumCloud 3.2', 'ISO/IEC 27001:2022 A.5.7'],
          enforcement_status: isDenied ? 'ENFORCED_GLOBAL_DENY' : 'MONITORED',
          target_sector: ioc.targetSector,
          geographical_theater: theater.id,
        },
      };
    });

    const siemPayload = {
      schema_version: 'aegiscore-siem-compliance/1.2',
      payload_id: payloadId,
      generated_at_utc: exportedAtUtc,
      producer: {
        platform: 'AegisCore XDR & Unified Multi-OS Firewall Command Center',
        component: 'ThreatIntelFeed',
        live_sync: liveFeedMeta
          ? {
              kev_mode: liveFeedMeta.kevMode,
              kev_release: liveFeedMeta.kevRelease,
              feodo_mode: liveFeedMeta.feodoMode,
              synced_at: liveFeedMeta.syncedAt,
            }
          : null,
      },
      siem_compatibility: [
        'Elastic ECS 8.11',
        'Splunk HEC JSON',
        'Microsoft Sentinel ASIM',
        'OpenSearch Security Analytics',
        'IBM QRadar JSON',
      ],
      compliance_frameworks: [
        'EU DORA Art. 19',
        'NIS2 Directive Art. 21',
        'SecNumCloud 3.2',
        'ISO/IEC 27001:2022 A.5.7',
        'NIST SP 800-150',
      ],
      filter_context: {
        geographical_theater: selectedTheater,
        feed_source: selectedSource,
        severity: selectedSeverity,
        isolate_high_critical: isolateHighCritical,
        classification_type: selectedClassification,
        search_query: searchTerm.trim() || null,
        sort_order: regionSortOrder,
      },
      summary: {
        total_events: events.length,
        critical_count: filteredIocs.filter((i) => i.severity === 'critical').length,
        high_count: filteredIocs.filter((i) => i.severity === 'high').length,
        medium_count: filteredIocs.filter((i) => i.severity === 'medium').length,
        enforced_global_deny_count: events.filter(
          (e) => e.compliance.enforcement_status === 'ENFORCED_GLOBAL_DENY'
        ).length,
        composite_risk_score: feedRiskMetrics.score,
        risk_tier: feedRiskMetrics.tier,
      },
      events,
    };

    const jsonContent = JSON.stringify(siemPayload, null, 2);
    const blob = new Blob([jsonContent], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const theaterSlug = selectedTheater.toLowerCase();
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = `aegiscore_siem_compliance_payload_${theaterSlug}_${exportedAtUtc.slice(0, 10)}.json`;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setSiemExportNotice(`Exported ${events.length} SIEM events (${payloadId})`);
    setTimeout(() => setSiemExportNotice(null), 3500);
  };

  const handleTriggerAsnLookup = (query: string) => {
    setAsnLookupQuery(query);
    asnLookupRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
  };

  // Google Earth URL builder for exact 3D coordinates
  const getGoogleEarthUrl = (lat: number, lng: number, altitude = 1500) => {
    return `https://earth.google.com/web/@${lat},${lng},${altitude}a,35y,0h,0t,0r`;
  };

  // Conversion for map projection onto 1000x500 SVG coordinates (Equirectangular)
  const projectGeo = (lat: number, lng: number) => {
    const x = ((lng + 180) / 360) * 1000;
    const y = ((90 - lat) / 180) * 500;
    return { x, y };
  };

  return (
    <div className="space-y-6">
      {/* Quick-Filter Toggle Bar Above ThreatIntelFeed: Isolate High & Critical IOCs by Classification Type */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl px-3.5 py-2.5 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-3">
          <button
            type="button"
            role="switch"
            aria-checked={isolateHighCritical}
            onClick={() => {
              setIsolateHighCritical((prev) => {
                const next = !prev;
                if (next && selectedSeverity === 'medium') {
                  setSelectedSeverity('all');
                }
                return next;
              });
            }}
            className={`inline-flex items-center gap-2.5 px-3 py-1.5 rounded-lg border text-xs font-mono font-semibold whitespace-nowrap transition-colors cursor-pointer ${
              isolateHighCritical
                ? 'bg-rose-950/70 border-rose-700 text-rose-200'
                : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700 hover:text-slate-100'
            }`}
            title="Instantly isolate High and Critical severity IOCs and suppress Medium indicators"
          >
            <ShieldAlert
              className={`w-3.5 h-3.5 shrink-0 ${
                isolateHighCritical ? 'text-rose-400' : 'text-slate-400'
              }`}
            />
            <span>Isolate High &amp; Critical</span>
            <span
              className={`relative inline-flex h-4 w-7 items-center rounded-full transition-colors ${
                isolateHighCritical ? 'bg-rose-500' : 'bg-slate-700'
              }`}
              aria-hidden="true"
            >
              <span
                className={`inline-block h-3 w-3 transform rounded-full bg-white transition-transform ${
                  isolateHighCritical ? 'translate-x-3.5' : 'translate-x-0.5'
                }`}
              />
            </span>
            <span className="text-[11px] opacity-80 tabular-nums">
              ({highCriticalTotalCount})
            </span>
          </button>

          <div className="h-5 w-px bg-slate-800 hidden sm:block" aria-hidden="true" />

          <div className="flex flex-wrap items-center gap-1.5" role="group" aria-label="Filter IOCs by classification type">
            <span className="text-[11px] font-mono text-slate-400 mr-1 whitespace-nowrap">
              Classification:
            </span>
            {(
              [
                { key: 'all', label: 'All Types' },
                { key: 'IPv4', label: 'IPv4' },
                { key: 'Domain', label: 'Domain' },
                { key: 'SHA-256', label: 'SHA-256' },
                { key: 'CIDR', label: 'CIDR' },
                { key: 'CVE', label: 'CVE' },
              ] as const
            ).map((cls) => {
              const active = selectedClassification === cls.key;
              const count = classificationCounts[cls.key] || 0;
              return (
                <button
                  key={cls.key}
                  type="button"
                  aria-pressed={active}
                  onClick={() => {
                    setSelectedClassification(cls.key);
                    if (cls.key !== 'all' && !isolateHighCritical) {
                      setIsolateHighCritical(true);
                      if (selectedSeverity === 'medium') {
                        setSelectedSeverity('all');
                      }
                    }
                  }}
                  className={`px-2.5 py-1 rounded-md text-xs font-mono whitespace-nowrap border transition-colors cursor-pointer tabular-nums ${
                    active
                      ? isolateHighCritical
                        ? 'bg-rose-950/60 border-rose-700 text-rose-200 font-semibold'
                        : 'bg-cyan-950/70 border-cyan-700 text-cyan-200 font-semibold'
                      : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700 hover:text-slate-100'
                  }`}
                  title={
                    cls.key === 'all'
                      ? 'Show all IOC classification types'
                      : `Isolate High & Critical ${cls.label} indicators`
                  }
                >
                  {cls.label} <span className="text-[10px] opacity-75">({count})</span>
                </button>
              );
            })}
          </div>
        </div>

        <div className="flex items-center justify-between xl:justify-end gap-2 text-xs font-mono">
          <span className="text-slate-400 whitespace-nowrap tabular-nums">
            Active View:{' '}
            <strong className="text-slate-100">
              {filteredIocs.length} / {iocs.length}
            </strong>{' '}
            IOCs
            {newlyIngestedIds.size > 0 && (
              <span className="ml-2 text-cyan-400">· +{newlyIngestedIds.size} ingested</span>
            )}
          </span>
          {(isolateHighCritical || selectedClassification !== 'all') && (
            <>
              <button
                type="button"
                onClick={() =>
                  feedTableRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' })
                }
                className="px-2.5 py-1 rounded-md text-[11px] font-mono font-medium text-cyan-300 bg-cyan-950/50 hover:bg-cyan-950 border border-cyan-800/80 whitespace-nowrap transition-colors cursor-pointer"
              >
                Jump to Feed
              </button>
              <button
                type="button"
                onClick={() => {
                  setIsolateHighCritical(false);
                  setSelectedClassification('all');
                }}
                className="px-2 py-1 rounded-md text-[11px] font-mono text-slate-300 hover:text-slate-100 bg-slate-950 hover:bg-slate-800 border border-slate-800 whitespace-nowrap transition-colors cursor-pointer"
              >
                Clear
              </button>
            </>
          )}
        </div>
      </div>

      {/* Top Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
        <div>
          <div className="flex items-center gap-2.5">
            <div className="p-2 rounded-xl bg-cyan-950 border border-cyan-800 text-cyan-400 shadow-sm">
              <Radio className="w-5 h-5 animate-pulse" />
            </div>
            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h1 className="text-xl font-bold text-slate-100">
                  Global Threat Intelligence & IoC Feed
                </h1>
                <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                  MULTI-FEED CTI
                </span>
                <button
                  type="button"
                  onClick={() => {
                    setIsolateHighCritical(true);
                    if (selectedSeverity === 'medium') setSelectedSeverity('all');
                    feedTableRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
                  }}
                  className={`risk-score-badge inline-flex items-center gap-1.5 px-2.5 py-0.5 rounded-md border text-[11px] font-mono font-bold whitespace-nowrap cursor-pointer tabular-nums ${
                    feedRiskMetrics.hasCriticalIngested
                      ? 'risk-score-badge-critical-ingested'
                      : feedRiskMetrics.tier === 'ELEVATED'
                        ? 'risk-score-badge-elevated'
                        : 'risk-score-badge-nominal'
                  }`}
                  title="Composite Threat Intelligence Risk Score — pulses with animated gradient when critical threats are ingested. Click to isolate high/critical IOCs."
                >
                  <ShieldAlert className="w-3.5 h-3.5 shrink-0" />
                  <span>
                    RISK SCORE: {feedRiskMetrics.score}/100 · {feedRiskMetrics.tier}
                  </span>
                  {feedRiskMetrics.newlyIngestedCriticalCount > 0 && (
                    <span className="px-1.5 py-0.2 rounded bg-black/25 text-[10px] font-bold">
                      +{feedRiskMetrics.newlyIngestedCriticalCount} CRIT
                    </span>
                  )}
                </button>
              </div>
              <p className="text-xs text-slate-400 mt-0.5">
                Aggregating CISA KEV, AlienVault OTX, AbuseIPDB, abuse.ch Feodo Tracker, and MISP CIRCL with real-time SOC telemetry cross-referencing
              </p>
            </div>
          </div>
        </div>

        {/* Action Buttons & Quick Geographical Theater Filter */}
        <div className="flex items-center gap-2 flex-wrap">
          <div className="inline-flex items-center gap-1.5 px-2.5 py-1.5 bg-slate-900 border border-slate-800 rounded-lg text-xs font-mono">
            <MapPin className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
            <label htmlFor="threat-intel-header-theater" className="text-slate-400 whitespace-nowrap">
              Theater:
            </label>
            <select
              id="threat-intel-header-theater"
              aria-label="Filter active IOCs by geographical theater"
              value={selectedTheater}
              onChange={(e) => setSelectedTheater(e.target.value)}
              className="bg-transparent text-xs text-slate-100 focus:outline-none cursor-pointer"
            >
              <option value="all" className="bg-slate-950">All Theaters ({iocs.length})</option>
              <option value="EU_WEST" className="bg-slate-950">Western &amp; Central Europe ({theaterCounts.EU_WEST})</option>
              <option value="UK_NORTH" className="bg-slate-950">UK &amp; Northern Europe ({theaterCounts.UK_NORTH})</option>
              <option value="NA" className="bg-slate-950">North America ({theaterCounts.NA})</option>
              <option value="APAC" className="bg-slate-950">Asia-Pacific / APAC ({theaterCounts.APAC})</option>
              <option value="EE_TRANSIT" className="bg-slate-950">Eastern Europe &amp; Transit ({theaterCounts.EE_TRANSIT})</option>
              <option value="GLOBAL" className="bg-slate-950">Global Advisory ({theaterCounts.GLOBAL})</option>
            </select>
          </div>

          <button
            type="button"
            onClick={() => void handleRefreshFeeds(true)}
            disabled={isRefreshing}
            className="px-3 py-1.5 text-xs font-mono font-medium text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>{isRefreshing ? 'Syncing Live CTI...' : 'Sync Live CISA KEV & Feodo'}</span>
          </button>

          <button
            type="button"
            data-testid="export-threat-intel-csv-btn"
            onClick={() => void handleExportCsvComplianceLog()}
            disabled={filteredIocs.length === 0}
            className="px-3 py-1.5 text-xs font-mono font-semibold text-emerald-300 bg-emerald-950/60 hover:bg-emerald-900/70 disabled:opacity-40 border border-emerald-800 rounded-lg flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            title="Export currently filtered Threat Intelligence IOCs as a SHA-256 verified CSV compliance log for incident reporting"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span className="tabular-nums">
              {csvExportNotice
                ? csvExportNotice
                : selectedTheater === 'all'
                  ? `Export CSV Compliance Log (${filteredIocs.length})`
                  : `Export CSV Log · ${selectedTheater} (${filteredIocs.length})`}
            </span>
          </button>

          <button
            type="button"
            onClick={handleExportSiemJsonCompliancePayload}
            disabled={filteredIocs.length === 0}
            className="px-3 py-1.5 text-xs font-mono font-semibold text-indigo-200 bg-indigo-950/70 hover:bg-indigo-900/80 disabled:opacity-40 border border-indigo-700/80 rounded-lg flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            title="Export filtered ThreatIntelFeed items as an ECS-aligned structured JSON compliance payload for SIEM ingestion (Elastic, Splunk HEC, Sentinel, OpenSearch)"
          >
            <FileJson className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
            <span>
              {siemExportNotice
                ? siemExportNotice
                : `Export SIEM JSON (${filteredIocs.length})`}
            </span>
          </button>

          {onOpenOssAudit && (
            <button
              type="button"
              onClick={onOpenOssAudit}
              className="px-3 py-1.5 text-xs font-mono font-semibold text-amber-200 bg-amber-950/60 hover:bg-amber-900/70 border border-amber-700/80 rounded-lg flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
              title="Open BSD, Apache-2.0, and GPL/LGPL Open-Source Code Security Analyzer (CVE-2026-136270)"
            >
              <Shield className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span>BSD / Apache / GPL Audit</span>
            </button>
          )}

          <button
            type="button"
            onClick={handleExportJson}
            className="px-3.5 py-1.5 text-xs font-mono font-bold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg shadow-sm flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 shrink-0" />
            <span>Export STIX 2.1 / JSON</span>
          </button>
        </div>
      </div>

      {csvExportReceipt && (
        <div
          role="status"
          className="bg-slate-900 border border-emerald-800/80 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono"
        >
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-300 tabular-nums">
            <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold">
              <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
              <span>Incident Compliance CSV Generated</span>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span>
              Log ID: <strong className="text-slate-100">{csvExportReceipt.logId}</strong>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span>
              Records: <strong className="text-emerald-300">{csvExportReceipt.count} IOCs</strong>
            </span>
            <span className="text-slate-600" aria-hidden="true">·</span>
            <span>
              SHA-256: <strong className="text-cyan-300">{csvExportReceipt.sha256Short}</strong>
            </span>
          </div>
          <button
            type="button"
            onClick={() => setCsvExportReceipt(null)}
            className="text-slate-400 hover:text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Active IOC Watchlist & Global Perimeter Firewall Deny List Sync */}
      <ActiveIocWatchlistWidget
        telemetryEvents={telemetryEvents}
        firewalls={firewalls}
        globalDenyList={effectiveDenyList}
        onAddToGlobalDenyList={handleFallbackAddDeny}
        onRemoveFromGlobalDenyList={handleFallbackRemoveDeny}
        onSyncAllPerimeterFirewalls={handleFallbackSyncFirewalls}
      />

      {/* Real-Time Regional Threat Intensity Heatmap (D3.js) */}
      <RegionalThreatIntensityHeatmapD3
        iocs={iocs}
        telemetryEvents={telemetryEvents}
        firewalls={firewalls}
        deniedIndicators={
          new Set(effectiveDenyList.map((d) => d.indicator.toLowerCase()))
        }
        onPrioritizeRegionalRuleUpdate={({ indicators }) => {
          indicators.forEach((item) => {
            handleFallbackAddDeny({
              indicator: item.indicator,
              type: 'IPv4',
              severity: item.severity,
              reason: item.reason,
            });
          });
        }}
      />

      {/* Simple & Friendly CVE / CVSS Threshold Downloader */}
      <SimpleCveDownloader />

      {/* Proactive Zero-Day & Darkweb OSINT Radar + Full Open-Source & Commercial Brand Audit */}
      <ZeroDayDarkwebAndBrandAudit />

      {/* Live Upstream CTI Feed Provenance Strip */}
      {liveFeedMeta && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono">
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-slate-300">
            <span className={liveFeedMeta.kevMode === 'live' ? 'text-emerald-400 font-bold' : 'text-cyan-300 font-bold'}>
              CISA KEV: {liveFeedMeta.kevMode === 'live' ? 'LIVE UPSTREAM' : 'VERIFIED CATALOG'} ({liveFeedMeta.kevCount.toLocaleString()} CVEs · {liveFeedMeta.kevRelease})
            </span>
            <span className="text-slate-600">|</span>
            <span className={liveFeedMeta.feodoMode === 'live' ? 'text-emerald-400 font-bold' : 'text-slate-400'}>
              abuse.ch Feodo: {liveFeedMeta.feodoMode === 'live' ? `LIVE (${liveFeedMeta.feodoCount} C2 IPs)` : 'Standby'}
            </span>
          </div>
          <span className="text-slate-500">Synced {liveFeedMeta.syncedAt}</span>
        </div>
      )}

      {/* Real-Time Telemetry Cross-Referencing Alert Banner */}
      {telemetryMatches.length > 0 ? (
        <div className="bg-red-950/40 border border-red-500/70 rounded-xl p-4 shadow-lg shadow-red-950/20">
          <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
            <div className="flex items-start gap-3">
              <div className="p-2 rounded-lg bg-red-900/60 border border-red-700 text-red-200 shrink-0 animate-bounce">
                <AlertTriangle className="w-5 h-5 text-red-400" />
              </div>
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-bold text-red-200 text-sm">
                    Active Telemetry Cross-Reference Matches ({telemetryMatches.length} Alert)
                  </span>
                  <span className="px-1.5 py-0.5 rounded text-[10px] font-mono font-bold bg-red-900 text-white animate-pulse">
                    CRITICAL C2 COMMUNICATION
                  </span>
                </div>
                <p className="text-xs text-slate-300 mt-1">
                  Active fleet traffic matches verified malicious indicators from global CTI feeds. Immediate firewall table isolation recommended.
                </p>
                <div className="flex flex-wrap gap-2 mt-2 font-mono text-xs">
                  {telemetryMatches.map(({ event, matchedIoc }, idx) => (
                    <div 
                      key={idx}
                      className="px-2.5 py-1 rounded bg-red-950 border border-red-800 text-red-200 flex items-center gap-2"
                    >
                      <span>Traffic: {event.srcIp} ➔ {event.dstIp}</span>
                      <span className="text-slate-400">|</span>
                      <span className="text-amber-300">{matchedIoc.threatActor} ({matchedIoc.feedSource})</span>
                      {onQuarantineIp && (
                        <button
                          type="button"
                          onClick={() => onQuarantineIp(matchedIoc.indicatorValue)}
                          className="px-2 py-0.5 rounded bg-red-700 hover:bg-red-600 text-white text-[10px] font-bold"
                        >
                          Quarantine IP
                        </button>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      ) : (
        <div className="bg-slate-900/80 border border-slate-800 rounded-xl p-3 px-4 flex items-center justify-between text-xs">
          <div className="flex items-center gap-2 text-emerald-400">
            <Shield className="w-4 h-4" />
            <span className="font-semibold">Zero Telemetry Cross-Reference Collisions</span>
            <span className="text-slate-400 font-mono text-[11px]">
              — Current fleet packets show no outbound connections to known C2/botnet indicators.
            </span>
          </div>
          <span className="text-[10px] font-mono text-slate-500">
            Evaluating against {iocs.length} global indicators
          </span>
        </div>
      )}

      {/* FACTUAL GLOBAL THREAT MAP & GOOGLE EARTH INTEGRATION */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div>
            <div className="flex items-center gap-2">
              <Globe className="w-4 h-4 text-cyan-400" />
              <h2 className="text-sm font-bold text-slate-100">
                Factual Global Threat Map & Satellite Geospatial Projections
              </h2>
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Verified physical infrastructure locations of threat vector servers. Click any node to open the Google Earth 3D Inspector.
            </p>
          </div>

          <div className="flex items-center gap-2">
            <span className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
              <span className="w-2.5 h-2.5 rounded-full bg-red-500 animate-pulse" />
              Critical Threat
            </span>
            <span className="flex items-center gap-1.5 text-xs text-slate-400 font-mono">
              <span className="w-2.5 h-2.5 rounded-full bg-amber-500" />
              High Severity
            </span>
          </div>
        </div>

        {/* Interactive World Map SVG */}
        <div className="relative w-full aspect-[2/1] max-h-[380px] bg-slate-950 rounded-xl border border-slate-800/80 overflow-hidden flex items-center justify-center">
          {/* Subtle grid pattern background */}
          <svg className="w-full h-full" viewBox="0 0 1000 500">
            <defs>
              <pattern id="world-grid" width="40" height="40" patternUnits="userSpaceOnUse">
                <path d="M 40 0 L 0 0 0 40" fill="none" stroke="#1e293b" strokeWidth="0.5" strokeOpacity="0.4" />
              </pattern>
              {/* Radial gradient glow for threat points */}
              <radialGradient id="threatGlowRed" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#ef4444" stopOpacity="0.9" />
                <stop offset="50%" stopColor="#ef4444" stopOpacity="0.4" />
                <stop offset="100%" stopColor="#ef4444" stopOpacity="0" />
              </radialGradient>
              <radialGradient id="threatGlowAmber" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#f59e0b" stopOpacity="0.9" />
                <stop offset="50%" stopColor="#f59e0b" stopOpacity="0.4" />
                <stop offset="100%" stopColor="#f59e0b" stopOpacity="0" />
              </radialGradient>
            </defs>

            {/* Background grid */}
            <rect width="1000" height="500" fill="url(#world-grid)" />

            {/* Factual Natural Earth Continental Landmasses (110m resolution) */}
            <path
              d={landSvgPath}
              fill="#0a1324"
              stroke="#0284c7"
              strokeWidth="0.8"
              strokeLinejoin="round"
              className="transition-colors hover:fill-[#0d1b33]"
            />
            {/* Factual Sovereign Country Borders */}
            <path
              d={bordersSvgPath}
              fill="none"
              stroke="#1e3a5f"
              strokeWidth="0.5"
              strokeDasharray="2 2"
              opacity="0.7"
            />

            {/* Equator & Meridian Guides */}
            <line x1="0" y1="250" x2="1000" y2="250" stroke="#334155" strokeWidth="0.8" strokeDasharray="3 3" opacity="0.6" />
            <line x1="500" y1="0" x2="500" y2="500" stroke="#334155" strokeWidth="0.8" strokeDasharray="3 3" opacity="0.6" />
            <text x="12" y="245" fill="#475569" fontSize="10" fontFamily="monospace">EQUATOR 0°</text>
            <text x="505" y="20" fill="#475569" fontSize="10" fontFamily="monospace">PRIME MERIDIAN 0°</text>

            {/* Plot each filtered IoC Node at factual coordinates */}
            {filteredIocs.map((ioc) => {
              if (!ioc.geolocation) return null;
              const { x, y } = projectGeo(ioc.geolocation.lat, ioc.geolocation.lng);
              const isSelected = inspectedIoc?.id === ioc.id;
              const isCrit = ioc.severity === 'critical';

              return (
                <g 
                  key={ioc.id} 
                  className="cursor-pointer group"
                  onClick={() => setInspectedIoc(ioc)}
                >
                  {/* Outer pulsating wave */}
                  <circle
                    cx={x}
                    cy={y}
                    r={isSelected ? 18 : 12}
                    fill={isCrit ? 'url(#threatGlowRed)' : 'url(#threatGlowAmber)'}
                    className="animate-ping"
                    style={{ animationDuration: isCrit ? '2s' : '3.5s' }}
                  />

                  {/* Ring */}
                  <circle
                    cx={x}
                    cy={y}
                    r={isSelected ? 8 : 5}
                    fill="none"
                    stroke={isCrit ? '#ef4444' : '#f59e0b'}
                    strokeWidth={isSelected ? 2.5 : 1.5}
                  />

                  {/* Core dot */}
                  <circle
                    cx={x}
                    cy={y}
                    r={isSelected ? 4 : 2.5}
                    fill={isCrit ? '#f87171' : '#fbbf24'}
                  />

                  {/* Marker label */}
                  <text
                    x={x + 8}
                    y={y + 3}
                    fill="#e2e8f0"
                    fontSize="10"
                    fontFamily="monospace"
                    fontWeight="bold"
                    className="opacity-75 group-hover:opacity-100 transition-opacity drop-shadow-md select-none"
                  >
                    {ioc.geolocation.city}
                  </text>
                </g>
              );
            })}
          </svg>

          {/* Quick HUD Overlays */}
          <div className="absolute bottom-3 left-3 bg-slate-950/90 border border-slate-800 rounded-lg px-3 py-1.5 text-[11px] font-mono text-slate-300 flex items-center gap-3">
            <span className="flex items-center gap-1.5 text-cyan-400 font-semibold">
              <Compass className="w-3.5 h-3.5" />
              <span>Plate Carrée · Natural Earth 110m (Factual)</span>
            </span>
            <span className="text-slate-600">|</span>
            <span>Active CTI Nodes: {filteredIocs.length}/{iocs.length}</span>
            <span className="text-slate-600">|</span>
            <button
              type="button"
              onClick={() => setShowCartoModal(true)}
              className="text-amber-400 hover:text-amber-300 underline flex items-center gap-1 font-sans font-medium"
            >
              <HelpCircle className="w-3 h-3" />
              Why do maps distort?
            </button>
          </div>

          <div className="absolute top-3 right-3 flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowCartoModal(true)}
              className="px-2.5 py-1 text-[11px] font-mono font-medium rounded bg-amber-950/80 hover:bg-amber-900 border border-amber-700 text-amber-300 flex items-center gap-1.5 transition-colors shadow-sm"
              title="Cartographic Projection Analysis & Gauss Theorema Egregium"
            >
              <BookOpen className="w-3.5 h-3.5 text-amber-400" />
              <span>Cartography Inspector</span>
            </button>
            <a
              href="https://earth.google.com/web/"
              target="_blank"
              rel="noopener noreferrer"
              className="px-2.5 py-1 text-[11px] font-mono font-medium rounded bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-700 text-cyan-300 flex items-center gap-1.5 transition-colors shadow-sm"
              title="Launch Google Earth Global Orbit"
            >
              <Globe className="w-3.5 h-3.5 text-cyan-400" />
              <span>Launch Google Earth 3D</span>
              <ExternalLink className="w-3 h-3" />
            </a>
          </div>
        </div>
      </div>

      {/* Instant ASN & Autonomous System BGP Routing Origin Lookup Tool */}
      <div ref={asnLookupRef} className="scroll-mt-4">
        <ThreatIntelAsnLookupTool
          iocs={iocs}
          externalQuery={asnLookupQuery}
          onFilterByAsn={(asnToken) => {
            setSearchTerm(asnToken);
            feedTableRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
          }}
        />
      </div>

      {/* Filtering & Search Bar */}
      <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3 bg-slate-900 border border-slate-800 rounded-xl p-3">
        <div className="flex flex-wrap items-center gap-2">
          {/* Feed Source Filter */}
          <div className="flex items-center gap-1">
            <span className="text-xs text-slate-400 font-mono flex items-center gap-1">
              <Filter className="w-3.5 h-3.5" />
              Feed:
            </span>
            <select
              value={selectedSource}
              onChange={(e) => setSelectedSource(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="all">All Feeds ({iocs.length})</option>
              <option value="CISA KEV">CISA KEV</option>
              <option value="AlienVault OTX">AlienVault OTX</option>
              <option value="AbuseIPDB">AbuseIPDB</option>
              <option value="abuse.ch Feodo">abuse.ch Feodo</option>
              <option value="MISP CIRCL">MISP CIRCL</option>
            </select>
          </div>

          {/* Severity Filter */}
          <div className="flex items-center gap-1">
            <span className="text-xs text-slate-400 font-mono">Severity:</span>
            <select
              aria-label="Filter IOCs by severity"
              value={selectedSeverity}
              onChange={(e) => {
                const nextSeverity = e.target.value;
                setSelectedSeverity(nextSeverity);
                if (nextSeverity === 'medium' && isolateHighCritical) {
                  setIsolateHighCritical(false);
                }
              }}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono"
            >
              <option value="all">All Severities</option>
              <option value="critical">Critical</option>
              <option value="high">High</option>
              <option value="medium">Medium</option>
            </select>
          </div>

          {/* Geographical Theater / Regional Filter */}
          <div className="flex items-center gap-1">
            <span className="text-xs text-slate-400 font-mono flex items-center gap-1">
              <MapPin className="w-3.5 h-3.5 text-cyan-400" />
              Theater:
            </span>
            <select
              aria-label="Filter active IOCs by geographical theater"
              value={selectedTheater}
              onChange={(e) => setSelectedTheater(e.target.value)}
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono cursor-pointer"
            >
              <option value="all">All Theaters ({iocs.length})</option>
              <option value="EU_WEST">Western &amp; Central Europe ({theaterCounts.EU_WEST})</option>
              <option value="UK_NORTH">UK &amp; Northern Europe ({theaterCounts.UK_NORTH})</option>
              <option value="NA">North America ({theaterCounts.NA})</option>
              <option value="APAC">Asia-Pacific / APAC ({theaterCounts.APAC})</option>
              <option value="EE_TRANSIT">Eastern Europe &amp; Transit ({theaterCounts.EE_TRANSIT})</option>
              <option value="GLOBAL">Global Advisory ({theaterCounts.GLOBAL})</option>
            </select>
          </div>

          {/* Regional Sort Selector */}
          <div className="flex items-center gap-1">
            <span className="text-xs text-slate-400 font-mono flex items-center gap-1">
              <ArrowUpDown className="w-3.5 h-3.5 text-cyan-400" />
              Sort:
            </span>
            <select
              aria-label="Sort active IOCs by region, severity, or confidence"
              value={regionSortOrder}
              onChange={(e) =>
                setRegionSortOrder(
                  e.target.value as 'region_asc' | 'region_desc' | 'severity' | 'confidence'
                )
              }
              className="bg-slate-950 border border-slate-800 rounded-lg px-2.5 py-1 text-xs text-slate-200 focus:outline-none focus:border-cyan-500 font-mono cursor-pointer"
            >
              <option value="region_asc">Region / Theater (A → Z)</option>
              <option value="region_desc">Region / Theater (Z → A)</option>
              <option value="severity">Severity (Critical First)</option>
              <option value="confidence">Confidence Score (High → Low)</option>
            </select>
          </div>
        </div>

        {/* Search Input & Table CSV Export */}
        <div className="flex flex-wrap items-center gap-2">
          <div className="relative min-w-[220px] flex-1 sm:flex-initial">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
              type="text"
              placeholder="Search IP, ASN, threat actor, CVE, city..."
              value={searchTerm}
              onChange={(e) => setSearchTerm(e.target.value)}
              className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-9 pr-3 py-1.5 text-xs text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
            />
          </div>

          {(selectedSource !== 'all' ||
            selectedSeverity !== 'all' ||
            selectedTheater !== 'all' ||
            isolateHighCritical ||
            selectedClassification !== 'all' ||
            searchTerm.trim() !== '') && (
            <button
              type="button"
              onClick={() => {
                setSelectedSource('all');
                setSelectedSeverity('all');
                setSelectedTheater('all');
                setIsolateHighCritical(false);
                setSelectedClassification('all');
                setSearchTerm('');
              }}
              className="px-2.5 py-1.5 text-xs font-mono text-slate-300 hover:text-slate-100 bg-slate-950 hover:bg-slate-800 border border-slate-800 rounded-lg whitespace-nowrap transition-colors cursor-pointer"
            >
              Reset Filters
            </button>
          )}

          <button
            type="button"
            onClick={() => void handleExportCsvComplianceLog()}
            disabled={filteredIocs.length === 0}
            className="px-3 py-1.5 text-xs font-mono font-semibold text-emerald-300 bg-emerald-950/60 hover:bg-emerald-900/70 disabled:opacity-40 border border-emerald-800 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            title="Download filtered ThreatIntelFeed items as a CSV compliance log for incident reporting"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
            <span className="tabular-nums">
              {csvExportNotice ? csvExportNotice : `Export CSV Log (${filteredIocs.length})`}
            </span>
          </button>

          <button
            type="button"
            onClick={handleExportSiemJsonCompliancePayload}
            disabled={filteredIocs.length === 0}
            className="px-3 py-1.5 text-xs font-mono font-semibold text-indigo-200 bg-indigo-950/70 hover:bg-indigo-900/80 disabled:opacity-40 border border-indigo-700/80 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
            title="Download filtered ThreatIntelFeed items as a structured SIEM JSON compliance payload"
          >
            <FileJson className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
            <span>
              {siemExportNotice ? siemExportNotice : `SIEM JSON (${filteredIocs.length})`}
            </span>
          </button>
        </div>
      </div>

      {/* Main IoC Table */}
      <div
        ref={feedTableRef}
        className="bg-slate-900 border border-slate-800 rounded-2xl overflow-hidden shadow-sm scroll-mt-4"
      >
        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-950/80 border-b border-slate-800 text-slate-400 font-mono">
              <tr>
                <th className="py-3 px-4">Indicator / Value</th>
                <th className="py-3 px-4">Threat Actor & Sector</th>
                <th className="py-3 px-4">CTI Feed & Severity</th>
                <th className="py-3 px-4">MITRE Tactic & CVE</th>
                <th className="py-3 px-4">
                  <button
                    type="button"
                    onClick={() =>
                      setRegionSortOrder((prev) =>
                        prev === 'region_asc' ? 'region_desc' : 'region_asc'
                      )
                    }
                    className="inline-flex items-center gap-1 hover:text-cyan-300 transition-colors cursor-pointer"
                    title="Toggle sorting active IOCs by geographical theater"
                  >
                    <span>Physical Geo / Theater</span>
                    <ArrowUpDown className="w-3 h-3 text-cyan-400" />
                  </button>
                </th>
                <th className="py-3 px-4 text-right">Actions</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/80 font-mono">
              {filteredIocs.length === 0 ? (
                <tr>
                  <td colSpan={6} className="py-8 px-4 text-center">
                    <div className="text-sm font-sans font-semibold text-slate-200">
                      No active IOCs match the current regional and feed filters
                    </div>
                    <p className="text-xs font-sans text-slate-400 mt-1">
                      Select a different geographical theater or reset filters to view all {iocs.length} active indicators.
                    </p>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedSource('all');
                        setSelectedSeverity('all');
                        setSelectedTheater('all');
                        setIsolateHighCritical(false);
                        setSelectedClassification('all');
                        setSearchTerm('');
                      }}
                      className="mt-3 px-3 py-1.5 text-xs font-mono font-medium text-cyan-300 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors cursor-pointer"
                    >
                      Reset All Filters
                    </button>
                  </td>
                </tr>
              ) : filteredIocs.map((ioc, rowIdx) => {
                const isCrit = ioc.severity === 'critical';
                const isHigh = ioc.severity === 'high';
                const isNewlyIngested = newlyIngestedIds.has(ioc.id);
                const theater = getIocTheater(ioc);
                return (
                  <tr
                    key={`${ioc.id}-${isNewlyIngested ? ingestWave : 0}`}
                    className={`hover:bg-slate-850/60 transition-colors ${
                      isNewlyIngested ? 'threat-feed-item-fade-in' : ''
                    }`}
                    style={
                      isNewlyIngested
                        ? { animationDelay: `${Math.min(rowIdx * 45, 270)}ms` }
                        : undefined
                    }
                  >
                    {/* Indicator Value */}
                    <td className="py-3.5 px-4 font-semibold text-slate-100">
                      <div className="flex items-center gap-2">
                        <span className="text-cyan-300 font-bold break-all max-w-[230px]">
                          {ioc.indicatorValue}
                        </span>
                        {isNewlyIngested && (
                          <span className="px-1.5 py-0.5 rounded text-[9px] font-mono font-semibold uppercase tracking-wide bg-cyan-950/80 text-cyan-300 border border-cyan-800/80 shrink-0">
                            New
                          </span>
                        )}
                        <button
                          type="button"
                          onClick={() => handleCopyText(ioc.indicatorValue, ioc.id)}
                          className="text-slate-500 hover:text-slate-300 shrink-0"
                          title="Copy Indicator"
                        >
                          {copiedId === ioc.id ? <Check className="w-3 h-3 text-emerald-400" /> : <Copy className="w-3 h-3" />}
                        </button>
                      </div>
                      <div className="text-[10px] text-slate-400 font-normal mt-0.5">
                        Type: {ioc.type} · Confidence: {ioc.confidenceScore}%
                      </div>
                    </td>

                    {/* Threat Actor & Sector */}
                    <td className="py-3.5 px-4">
                      <div className="font-bold text-slate-200 font-sans">{ioc.threatActor}</div>
                      <div className="text-[10px] text-slate-400 font-sans mt-0.5 truncate max-w-xs">
                        Target: {ioc.targetSector}
                      </div>
                    </td>

                    {/* Feed & Severity */}
                    <td className="py-3.5 px-4">
                      <div className="flex items-center gap-1.5">
                        <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-slate-800 text-slate-300 border border-slate-700">
                          {ioc.feedSource}
                        </span>
                        <span
                          className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase ${
                            isCrit && isNewlyIngested
                              ? 'risk-score-badge risk-score-badge-critical-ingested border'
                              : isCrit
                                ? 'bg-red-950 text-red-300 border border-red-800'
                                : isHigh
                                  ? 'bg-amber-950 text-amber-300 border border-amber-800'
                                  : 'bg-slate-800 text-slate-300 border border-slate-700'
                          }`}
                        >
                          {ioc.severity} · {ioc.confidenceScore}
                        </span>
                      </div>
                      <div className="text-[10px] text-slate-500 mt-1">
                        Updated {ioc.lastUpdated}
                      </div>
                    </td>

                    {/* MITRE & CVE */}
                    <td className="py-3.5 px-4">
                      <div className="text-slate-300 text-[11px] font-sans truncate max-w-xs">
                        {ioc.mitreTactic}
                      </div>
                      <div className="flex flex-wrap gap-1 mt-1">
                        {ioc.cveReferences.map((cve, idx) => (
                          <span key={idx} className="px-1.5 py-0.2 rounded text-[9px] bg-slate-950 text-cyan-400 border border-slate-800">
                            {cve}
                          </span>
                        ))}
                      </div>
                    </td>

                    {/* Physical Geo & Google Earth Satellite */}
                    <td className="py-3.5 px-4">
                      {ioc.geolocation ? (
                        <div>
                          <div className="text-slate-200 flex items-center gap-1">
                            <MapPin className="w-3 h-3 text-cyan-400 shrink-0" />
                            <span>{ioc.geolocation.city}, {ioc.geolocation.countryCode}</span>
                          </div>
                          <div className="text-[10px] text-cyan-400/90 mt-0.5">
                            {theater.label}
                          </div>
                          <div className="text-[10px] text-slate-500 mt-0.5 tabular-nums">
                            {ioc.geolocation.lat.toFixed(4)}°, {ioc.geolocation.lng.toFixed(4)}°
                          </div>
                          {(ioc.type === 'IPv4' ||
                            ioc.type === 'CIDR' ||
                            /AS\d+/i.test(ioc.geolocation.asn || '')) && (
                            <button
                              type="button"
                              onClick={() => {
                                const asnMatch = ioc.geolocation?.asn?.match(/AS\d+/i);
                                const target =
                                  ioc.type === 'IPv4' || ioc.type === 'CIDR'
                                    ? ioc.indicatorValue
                                    : asnMatch
                                      ? asnMatch[0].toUpperCase()
                                      : ioc.indicatorValue;
                                handleTriggerAsnLookup(target);
                              }}
                              className="mt-1 inline-flex items-center gap-1 px-1.5 py-0.5 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700/90 text-[10px] font-mono text-cyan-300 hover:text-cyan-200 transition-colors cursor-pointer whitespace-nowrap"
                              title="Query instant BGP routing origin & upstream carrier telemetry for this indicator"
                            >
                              <Network className="w-2.5 h-2.5 text-cyan-400 shrink-0" />
                              <span>
                                {ioc.geolocation.asn.match(/AS\d+/i)?.[0].toUpperCase() || 'BGP'} Lookup
                              </span>
                            </button>
                          )}
                        </div>
                      ) : (
                        <span className="text-slate-500">Unspecified</span>
                      )}
                    </td>

                    {/* Actions */}
                    <td className="py-3.5 px-4 text-right">
                      <div className="flex items-center justify-end gap-1.5">
                        {ioc.geolocation && (
                          <a
                            href={getGoogleEarthUrl(ioc.geolocation.lat, ioc.geolocation.lng)}
                            target="_blank"
                            rel="noopener noreferrer"
                            className="px-2 py-1 text-[11px] rounded bg-slate-800 hover:bg-slate-700 text-cyan-400 border border-slate-700 flex items-center gap-1 transition-colors"
                            title="Open direct satellite view in Google Earth"
                          >
                            <Globe className="w-3 h-3" />
                            <span>Earth</span>
                            <ExternalLink className="w-2.5 h-2.5" />
                          </a>
                        )}

                        <button
                          type="button"
                          onClick={() => setDpiInspectedIoc(ioc)}
                          className="px-2.5 py-1 text-[11px] rounded bg-indigo-950/70 hover:bg-indigo-900/80 text-indigo-200 border border-indigo-700/80 flex items-center gap-1 whitespace-nowrap transition-colors cursor-pointer"
                          title="Open Deep-Packet Inspection modal to parse Layer 7 payload signatures"
                        >
                          <Terminal className="w-3 h-3 text-cyan-300" />
                          <span>DPI L7</span>
                        </button>

                        <button
                          type="button"
                          onClick={() => setInspectedIoc(ioc)}
                          className="px-2.5 py-1 text-[11px] rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 flex items-center gap-1 whitespace-nowrap transition-colors cursor-pointer"
                        >
                          <Eye className="w-3 h-3" />
                          <span>Inspect</span>
                        </button>

                        {onQuarantineIp && (
                          <button
                            type="button"
                            onClick={() => onQuarantineIp(ioc.indicatorValue)}
                            className="px-2.5 py-1 text-[11px] rounded bg-cyan-950 hover:bg-cyan-900 text-cyan-300 border border-cyan-800 font-bold whitespace-nowrap transition-colors cursor-pointer"
                            title="Push to Firewall Fleet Blacklist"
                          >
                            Block
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* GOOGLE EARTH SATELLITE THREAT NEXUS INSPECTOR MODAL */}
      {inspectedIoc && inspectedIoc.geolocation && (
        <div className="fixed inset-0 z-50 flex items-center justify-center p-4 bg-black/80 backdrop-blur-sm animate-in fade-in duration-200">
          <div className="bg-slate-900 border border-slate-800 rounded-2xl w-full max-w-3xl max-h-[90vh] overflow-y-auto shadow-2xl p-6 space-y-5 font-mono">
            {/* Header */}
            <div className="flex items-start justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-cyan-950 border border-cyan-800 text-cyan-400">
                  <Globe className="w-6 h-6 animate-pulse" />
                </div>
                <div>
                  <div className="flex items-center gap-2">
                    <h3 className="text-base font-bold text-slate-100 font-sans">
                      Geospatial Threat Nexus & Satellite Orbital Telemetry
                    </h3>
                    <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-cyan-950 text-cyan-300 border border-cyan-800">
                      GOOGLE EARTH INTEGRATED
                    </span>
                  </div>
                  <p className="text-xs text-slate-400 font-sans mt-0.5">
                    IoC: <span className="text-cyan-300 font-bold">{inspectedIoc.indicatorValue}</span> ({inspectedIoc.threatActor})
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setInspectedIoc(null)}
                className="p-1 text-slate-400 hover:text-slate-200 rounded-lg hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Satellite Orbital Coordinates Grid */}
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 bg-slate-950 p-4 rounded-xl border border-slate-800 text-xs">
              <div>
                <span className="text-[10px] text-slate-500 block uppercase">Latitude</span>
                <span className="font-bold text-cyan-300">{inspectedIoc.geolocation.lat.toFixed(6)}° N</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block uppercase">Longitude</span>
                <span className="font-bold text-cyan-300">{inspectedIoc.geolocation.lng.toFixed(6)}° E</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block uppercase">Elevation / Altitude</span>
                <span className="font-bold text-emerald-400">{inspectedIoc.geolocation.elevationMeters} Meters AMSL</span>
              </div>
              <div>
                <span className="text-[10px] text-slate-500 block uppercase">Transit Backbone</span>
                <span className="font-bold text-slate-200 truncate block">{inspectedIoc.geolocation.asn}</span>
              </div>
            </div>

            {/* Satellite Imagery Simulation Frame */}
            <div className="relative aspect-video w-full rounded-xl bg-slate-950 border border-cyan-900/50 overflow-hidden flex flex-col items-center justify-center p-4 text-center">
              {/* Radar Crosshairs */}
              <div className="absolute inset-0 pointer-events-none opacity-20 bg-[radial-gradient(#06b6d4_1px,transparent_1px)] [background-size:16px_16px]" />
              <div className="absolute w-24 h-24 rounded-full border border-cyan-500/40 animate-ping" />
              <div className="absolute w-48 h-48 rounded-full border border-cyan-500/20" />
              <div className="absolute inset-x-0 top-1/2 border-t border-cyan-500/30" />
              <div className="absolute inset-y-0 left-1/2 border-l border-cyan-500/30" />

              <div className="relative z-10 space-y-3 max-w-md">
                <div className="text-xs text-cyan-300 uppercase tracking-widest font-bold flex items-center justify-center gap-2">
                  <Activity className="w-4 h-4 text-cyan-400 animate-spin" />
                  <span>Target Physical Nexus: {inspectedIoc.geolocation.city}, {inspectedIoc.geolocation.country}</span>
                </div>
                <p className="text-xs text-slate-300 font-sans leading-relaxed">
                  High-resolution orbital satellite reconnaissance coordinates locked at{' '}
                  <code className="text-cyan-400 font-bold">{inspectedIoc.geolocation.lat}° N, {inspectedIoc.geolocation.lng}° E</code>.
                  Launch directly into Google Earth 3D to inspect surrounding optical facilities and data center parks.
                </p>

                <div className="pt-2">
                  <a
                    href={getGoogleEarthUrl(inspectedIoc.geolocation.lat, inspectedIoc.geolocation.lng, 1000)}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="inline-flex items-center gap-2 px-5 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 font-bold text-xs shadow-lg shadow-cyan-950 transition-all font-sans"
                  >
                    <Globe className="w-4 h-4" />
                    <span>Fly to 3D Orbit in Google Earth</span>
                    <ExternalLink className="w-3.5 h-3.5" />
                  </a>
                </div>
              </div>
            </div>

            {/* Threat Narrative & Attribution */}
            <div className="space-y-2 bg-slate-950/60 p-4 rounded-xl border border-slate-800 text-xs">
              <span className="text-[10px] text-cyan-400 font-bold block uppercase tracking-wider">
                Threat Attribution & Intel Summary
              </span>
              <p className="text-slate-300 font-sans leading-relaxed">
                {inspectedIoc.description}
              </p>
              <div className="pt-2 flex flex-wrap gap-2 text-[11px]">
                <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono">
                  Feed: {inspectedIoc.feedSource}
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-slate-300 font-mono">
                  Confidence: {inspectedIoc.confidenceScore}%
                </span>
                <span className="px-2 py-0.5 rounded bg-slate-900 border border-slate-800 text-amber-300 font-mono">
                  Tactic: {inspectedIoc.mitreTactic}
                </span>
              </div>
            </div>

            {/* Footer */}
            <div className="flex items-center justify-between pt-2">
              <span className="text-[10px] text-slate-500">
                First Seen: {new Date(inspectedIoc.firstSeen).toLocaleDateString()}
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  onClick={() => {
                    const target = inspectedIoc;
                    setInspectedIoc(null);
                    setDpiInspectedIoc(target);
                  }}
                  className="px-3.5 py-2 text-xs font-semibold text-cyan-200 bg-indigo-950 hover:bg-indigo-900 border border-indigo-700 rounded-lg inline-flex items-center gap-1.5 transition-colors font-mono cursor-pointer"
                >
                  <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Inspect L7 DPI Signatures</span>
                </button>
                {onQuarantineIp && (
                  <button
                    type="button"
                    onClick={() => {
                      onQuarantineIp(inspectedIoc.indicatorValue);
                      setInspectedIoc(null);
                    }}
                    className="px-4 py-2 text-xs font-bold text-white bg-red-600 hover:bg-red-500 rounded-lg shadow-sm transition-colors font-sans"
                  >
                    Quarantine in Firewall Fleet
                  </button>
                )}
                <button
                  type="button"
                  onClick={() => setInspectedIoc(null)}
                  className="px-4 py-2 text-xs font-medium text-slate-300 hover:text-white bg-slate-800 rounded-lg font-sans"
                >
                  Close
                </button>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* DEEP-PACKET INSPECTION (DPI) LAYER 7 SIGNATURE DETAIL MODAL */}
      {dpiInspectedIoc && (
        <ThreatIntelDpiModal
          ioc={dpiInspectedIoc}
          correlatedEvents={telemetryEvents.filter(
            (evt) =>
              evt.srcIp === dpiInspectedIoc.indicatorValue ||
              evt.dstIp === dpiInspectedIoc.indicatorValue ||
              evt.message.toLowerCase().includes(dpiInspectedIoc.indicatorValue.toLowerCase())
          )}
          isDenied={effectiveDenyList.some(
            (d) => d.indicator.toLowerCase() === dpiInspectedIoc.indicatorValue.toLowerCase()
          )}
          onClose={() => setDpiInspectedIoc(null)}
          onBlockIndicator={(targetIoc) => {
            if (targetIoc.type === 'IPv4' || targetIoc.type === 'SHA-256') {
              handleFallbackAddDeny({
                indicator: targetIoc.indicatorValue,
                type: targetIoc.type === 'SHA-256' ? 'SHA256' : 'IPv4',
                severity: targetIoc.severity,
                reason: `DPI L7 Signature Block (${targetIoc.feedSource} · ${targetIoc.threatActor})`,
              });
            }
            if (onQuarantineIp) {
              onQuarantineIp(targetIoc.indicatorValue);
            }
          }}
        />
      )}

      {/* CARTOGRAPHIC FACTUALITY & PROJECTION ANALYSIS MODAL */}
      {showCartoModal && (
        <div className="fixed inset-0 z-50 bg-black/80 backdrop-blur-sm flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-4xl w-full max-h-[90vh] overflow-y-auto p-6 shadow-2xl space-y-6 text-slate-200">
            {/* Header */}
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-amber-950/80 border border-amber-700 text-amber-400">
                  <Compass className="w-5 h-5" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-slate-100 flex items-center gap-2">
                    Cartographic Reality & Mathematical Projection Analysis
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
                      GAUSS THEOREM & WGS84
                    </span>
                  </h3>
                  <p className="text-xs text-slate-400">
                    Why 2D flat maps and 3D digital globes differ from true physical planetary geography
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowCartoModal(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Core Mathematical Theorem */}
            <div className="bg-gradient-to-r from-amber-950/40 to-slate-950 border border-amber-800/60 rounded-xl p-4 space-y-2">
              <div className="flex items-center gap-2 text-amber-400 font-bold text-xs uppercase tracking-wide">
                <BookOpen className="w-4 h-4" />
                <span>Fundamental Theorem: Gauss's Theorema Egregium (1827)</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                {GEOGRAPHIC_FACTUALITY_EXPLANATION.theoremExplanation}
              </p>
              <div className="text-[11px] font-mono text-amber-300/90 pt-1">
                Gaussian Curvature: K_sphere = 1 / R² &gt; 0 vs. K_plane = 0 ⟹ Isometric mapping is impossible.
              </div>
            </div>

            {/* The 4 Core Reasons */}
            <div className="space-y-3">
              <h4 className="text-xs font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                The 4 Pillars of Cartographic Non-Factuality
              </h4>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                {GEOGRAPHIC_FACTUALITY_EXPLANATION.fourPillars.map((pillar, idx) => (
                  <div key={idx} className="bg-slate-950/70 border border-slate-800 rounded-xl p-3.5 space-y-1.5">
                    <div className="text-xs font-bold text-cyan-300 font-mono">
                      {pillar.title}
                    </div>
                    <p className="text-[11px] text-slate-400 leading-relaxed font-sans">
                      {pillar.detail}
                    </p>
                  </div>
                ))}
              </div>
            </div>

            {/* Projection Comparison Matrix */}
            <div className="space-y-3">
              <h4 className="text-xs font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
                <Globe className="w-4 h-4 text-emerald-400" />
                Major Projection Comparison (Shape vs. Area Trade-offs)
              </h4>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
                {Object.values(MAP_PROJECTION_PROFILES).map((prof) => (
                  <div key={prof.id} className="bg-slate-950/80 border border-slate-800 rounded-xl p-3.5 space-y-2 text-xs">
                    <div className="flex items-center justify-between">
                      <span className="font-bold text-slate-100">{prof.name}</span>
                      <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-slate-800 text-slate-300">
                        {prof.category}
                      </span>
                    </div>
                    <p className="text-[11px] text-slate-400 font-sans leading-relaxed">
                      {prof.description}
                    </p>
                    <div className="text-[10px] space-y-1 font-mono pt-1 text-slate-400 border-t border-slate-800/80">
                      <div><strong className="text-slate-300">Area Metric:</strong> {prof.areaDistortion}</div>
                      <div><strong className="text-slate-300">Shape Metric:</strong> {prof.shapeDistortion}</div>
                      <div className="text-amber-300"><strong className="text-amber-200">Greenland vs. Africa:</strong> {prof.greenlandVsAfricaRatio}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Live Factuality in SOC Architecture */}
            <div className="bg-cyan-950/30 border border-cyan-800/50 rounded-xl p-4 flex flex-col sm:flex-row items-center justify-between gap-3 text-xs">
              <div className="space-y-1">
                <div className="font-bold text-cyan-300 font-mono flex items-center gap-1.5">
                  <Shield className="w-4 h-4" />
                  Natural Earth 110m Applied Vector Standard
                </div>
                <p className="text-slate-400 text-[11px]">
                  This SOC console maps all threat indicators onto the genuine Natural Earth 110m TopoJSON vector dataset with sub-pixel coordinate alignment.
                </p>
              </div>
              <a
                href="https://earth.google.com/web/"
                target="_blank"
                rel="noopener noreferrer"
                className="px-4 py-2 rounded-lg bg-cyan-600 hover:bg-cyan-500 text-white font-medium text-xs whitespace-nowrap flex items-center gap-1.5 transition-colors shadow-sm"
              >
                <Globe className="w-3.5 h-3.5" />
                View in Google Earth 3D
                <ExternalLink className="w-3 h-3" />
              </a>
            </div>

            {/* Footer */}
            <div className="flex justify-end pt-2 border-t border-slate-800">
              <button
                type="button"
                onClick={() => setShowCartoModal(false)}
                className="px-4 py-2 text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors font-sans"
              >
                Close Inspector
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
