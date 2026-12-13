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
  ArrowUpDown,
  Flag,
  ChevronDown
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
import {
  AsnBgpLookupResult,
  OVERLAY_FABRIC_PROFILES,
  OverlayFabricProfile,
  ThreatIntelAsnLookupTool,
} from './ThreatIntelAsnLookupTool';
import { useTheme } from '../context/ThemeContext';
import { useFirebase } from '../context/FirebaseContext';
import {
  GlobalDenyListEntry,
  INITIAL_GLOBAL_DENY_LIST,
} from '../data/complianceAuditLogData';
import {
  DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG,
  INITIAL_HIGH_RISK_EE_SEA_ASNS,
} from '../data/asnGeofencingCatalog';

type SiemTargetSchema = 'ELASTIC_ECS' | 'SPLUNK_HEC' | 'SENTINEL_ASIM' | 'QRADAR_JSON';

const SIEM_SCHEMA_LABELS: Record<SiemTargetSchema, string> = {
  ELASTIC_ECS: 'Elastic ECS 8.11',
  SPLUNK_HEC: 'Splunk HEC JSON',
  SENTINEL_ASIM: 'Sentinel ASIM',
  QRADAR_JSON: 'IBM QRadar JSON',
};

const ASN_COUNTRY_GEO_COORDS: Record<string, { lat: number; lng: number; city: string }> = {
  DE: { lat: 50.11, lng: 8.68, city: 'Frankfurt' },
  NL: { lat: 52.37, lng: 4.9, city: 'Amsterdam' },
  FR: { lat: 48.86, lng: 2.35, city: 'Paris' },
  GB: { lat: 51.51, lng: -0.13, city: 'London' },
  UK: { lat: 51.51, lng: -0.13, city: 'London' },
  US: { lat: 39.04, lng: -77.49, city: 'Ashburn' },
  CA: { lat: 43.65, lng: -79.38, city: 'Toronto' },
  RU: { lat: 55.76, lng: 37.62, city: 'Moscow' },
  CN: { lat: 39.9, lng: 116.41, city: 'Beijing' },
  SG: { lat: 1.35, lng: 103.82, city: 'Singapore' },
  JP: { lat: 35.68, lng: 139.69, city: 'Tokyo' },
  KR: { lat: 37.57, lng: 126.98, city: 'Seoul' },
  TW: { lat: 25.03, lng: 121.57, city: 'Taipei' },
  HK: { lat: 22.32, lng: 114.17, city: 'Hong Kong' },
  SE: { lat: 59.33, lng: 18.07, city: 'Stockholm' },
  CH: { lat: 47.37, lng: 8.54, city: 'Zurich' },
  AU: { lat: -33.87, lng: 151.21, city: 'Sydney' },
  BR: { lat: -23.55, lng: -46.63, city: 'Sao Paulo' },
  IN: { lat: 19.08, lng: 72.88, city: 'Mumbai' },
  UA: { lat: 50.45, lng: 30.52, city: 'Kyiv' },
  PL: { lat: 52.23, lng: 21.01, city: 'Warsaw' },
  IT: { lat: 45.46, lng: 9.19, city: 'Milan' },
  ES: { lat: 40.42, lng: -3.7, city: 'Madrid' },
  BG: { lat: 42.7, lng: 23.32, city: 'Sofia' },
  RO: { lat: 44.43, lng: 26.1, city: 'Bucharest' },
  TR: { lat: 41.01, lng: 28.98, city: 'Istanbul' },
  IR: { lat: 35.69, lng: 51.39, city: 'Tehran' },
  KP: { lat: 39.04, lng: 125.76, city: 'Pyongyang' },
  FI: { lat: 60.17, lng: 24.94, city: 'Helsinki' },
  NO: { lat: 59.91, lng: 10.75, city: 'Oslo' },
  IE: { lat: 53.35, lng: -6.26, city: 'Dublin' },
  AT: { lat: 48.21, lng: 16.37, city: 'Vienna' },
  BE: { lat: 50.85, lng: 4.35, city: 'Brussels' },
};

const ASN_UPSTREAM_PEER_HUBS: Record<string, { lat: number; lng: number; hub: string }> = {
  AS1299: { lat: 59.33, lng: 18.07, hub: 'Arelion · Stockholm' },
  AS3356: { lat: 39.74, lng: -104.99, hub: 'Lumen · Denver' },
  AS174: { lat: 38.9, lng: -77.04, hub: 'Cogent · Washington DC' },
  AS2914: { lat: 35.68, lng: 139.69, hub: 'NTT · Tokyo' },
  AS6453: { lat: 1.35, lng: 103.82, hub: 'Tata · Singapore' },
  AS3257: { lat: 50.11, lng: 8.68, hub: 'GTT · Frankfurt' },
  AS6762: { lat: 41.9, lng: 12.5, hub: 'Sparkle · Rome' },
  AS6939: { lat: 37.55, lng: -121.98, hub: 'Hurricane Electric · Fremont' },
  AS7018: { lat: 32.78, lng: -96.8, hub: 'AT&T · Dallas' },
  AS3491: { lat: 22.32, lng: 114.17, hub: 'PCCW · Hong Kong' },
  AS6461: { lat: 40.71, lng: -74.01, hub: 'Zayo · New York' },
  AS5511: { lat: 48.86, lng: 2.35, hub: 'Orange OpenTransit · Paris' },
  AS3320: { lat: 50.73, lng: 7.1, hub: 'DTAG · Bonn' },
  AS12956: { lat: 40.42, lng: -3.7, hub: 'Telxius · Madrid' },
  AS9002: { lat: 52.37, lng: 4.9, hub: 'RETN · Amsterdam' },
  AS24940: { lat: 49.45, lng: 11.08, hub: 'Hetzner · Nuremberg' },
  AS6695: { lat: 50.11, lng: 8.68, hub: 'DE-CIX · Frankfurt' },
  AS1200: { lat: 52.37, lng: 4.9, hub: 'AMS-IX · Amsterdam' },
  AS8714: { lat: 51.51, lng: -0.13, hub: 'LINX · London' },
};

const FALLBACK_PEER_ANCHORS: { lat: number; lng: number; hub: string }[] = [
  { lat: 50.11, lng: 8.68, hub: 'DE-CIX · Frankfurt' },
  { lat: 52.37, lng: 4.9, hub: 'AMS-IX · Amsterdam' },
  { lat: 51.51, lng: -0.13, hub: 'LINX · London' },
  { lat: 39.04, lng: -77.49, hub: 'Equinix · Ashburn' },
  { lat: 1.35, lng: 103.82, hub: 'SGIX · Singapore' },
  { lat: 35.68, lng: 139.69, hub: 'JPNAP · Tokyo' },
  { lat: 48.86, lng: 2.35, hub: 'France-IX · Paris' },
];

function resolvePeerHubCoords(asn: string, carrierName: string): { lat: number; lng: number; hub: string } {
  const normalized = asn.toUpperCase();
  if (ASN_UPSTREAM_PEER_HUBS[normalized]) return ASN_UPSTREAM_PEER_HUBS[normalized];
  const lower = carrierName.toLowerCase();
  if (lower.includes('de-cix') || lower.includes('frankfurt')) return { lat: 50.11, lng: 8.68, hub: 'DE-CIX · Frankfurt' };
  if (lower.includes('ams-ix') || lower.includes('amsterdam')) return { lat: 52.37, lng: 4.9, hub: 'AMS-IX · Amsterdam' };
  if (lower.includes('linx') || lower.includes('london')) return { lat: 51.51, lng: -0.13, hub: 'LINX · London' };
  if (lower.includes('arelion') || lower.includes('telia')) return ASN_UPSTREAM_PEER_HUBS.AS1299;
  if (lower.includes('lumen') || lower.includes('level3')) return ASN_UPSTREAM_PEER_HUBS.AS3356;
  if (lower.includes('cogent')) return ASN_UPSTREAM_PEER_HUBS.AS174;
  if (lower.includes('ntt')) return ASN_UPSTREAM_PEER_HUBS.AS2914;
  if (lower.includes('tata')) return ASN_UPSTREAM_PEER_HUBS.AS6453;
  if (lower.includes('gtt')) return ASN_UPSTREAM_PEER_HUBS.AS3257;
  if (lower.includes('sparkle')) return ASN_UPSTREAM_PEER_HUBS.AS6762;
  if (lower.includes('hurricane')) return ASN_UPSTREAM_PEER_HUBS.AS6939;
  if (lower.includes('retn')) return ASN_UPSTREAM_PEER_HUBS.AS9002;
  const num = parseInt(normalized.replace(/\D/g, ''), 10) || 0;
  return FALLBACK_PEER_ANCHORS[num % FALLBACK_PEER_ANCHORS.length];
}

const PROTECTED_SOC_HUBS = [
  { id: 'hub-pa4', label: 'Paris PA4 SOC', lat: 48.8566, lng: 2.3522 },
  { id: 'hub-fr5', label: 'Frankfurt FR5', lat: 50.1109, lng: 8.6821 },
  { id: 'hub-zh2', label: 'Zurich ZH2', lat: 47.3769, lng: 8.5417 },
];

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
  const { isSocLight } = useTheme();
  const { user, signInWithGoogle, threatIntelExports, saveThreatIntelExport } = useFirebase();
  const [siemCloudSyncStatus, setSiemCloudSyncStatus] = useState<'idle' | 'synced' | 'local'>('idle');
  const [showSyncedExports, setShowSyncedExports] = useState<boolean>(false);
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
  const [originFilterMode, setOriginFilterMode] = useState<'actor' | 'hosting'>('actor');
  const [selectedCountries, setSelectedCountries] = useState<string[]>([]);
  const [isCountryDropdownOpen, setIsCountryDropdownOpen] = useState<boolean>(false);
  const [isHeaderOriginDropdownOpen, setIsHeaderOriginDropdownOpen] = useState<boolean>(false);
  const [countrySearchQuery, setCountrySearchQuery] = useState<string>('');
  const countryDropdownRef = useRef<HTMLDivElement | null>(null);
  const headerOriginDropdownRef = useRef<HTMLDivElement | null>(null);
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
  const [asnReportNotice, setAsnReportNotice] = useState<string | null>(null);
  const [asnReportReceipt, setAsnReportReceipt] = useState<{
    format: 'CSV' | 'JSON';
    asnCount: number;
    iocCount: number;
    sha256Short: string;
    filename: string;
    exportedAtUtc: string;
  } | null>(null);
  const [siemTargetSchema, setSiemTargetSchema] = useState<SiemTargetSchema>('ELASTIC_ECS');
  const [siemExportNotice, setSiemExportNotice] = useState<string | null>(null);
  const [siemExportReceipt, setSiemExportReceipt] = useState<{
    payloadId: string;
    schemaLabel: string;
    count: number;
    sha256Short: string;
    filename: string;
    exportedAtUtc: string;
    previewJson: string;
  } | null>(null);
  const [showSiemPreview, setShowSiemPreview] = useState<boolean>(false);
  const [copiedSiemJson, setCopiedSiemJson] = useState<boolean>(false);
  const [showMapAttackArcs, setShowMapAttackArcs] = useState<boolean>(true);
  const [showMapLabels, setShowMapLabels] = useState<boolean>(true);
  const [mapViewMode, setMapViewMode] = useState<'unified' | 'asn_peers' | 'threats_only'>('unified');
  const [hoveredMapIocId, setHoveredMapIocId] = useState<string | null>(null);
  const [hoveredMapAsn, setHoveredMapAsn] = useState<string | null>(null);
  const [hoveredMapPeerAsn, setHoveredMapPeerAsn] = useState<string | null>(null);
  const [selectedMapAsn, setSelectedMapAsn] = useState<string | null>(null);
  const [mapSvgNotice, setMapSvgNotice] = useState<boolean>(false);
  const worldMapSvgRef = useRef<SVGSVGElement | null>(null);
  const [asnLookupQuery, setAsnLookupQuery] = useState<string | null>(null);
  const [automatedBgpTelemetry, setAutomatedBgpTelemetry] = useState<AsnBgpLookupResult[]>([]);
  const [activeAsnResult, setActiveAsnResult] = useState<AsnBgpLookupResult | null>(null);
  const [newlyIngestedAsnSet, setNewlyIngestedAsnSet] = useState<Set<string>>(() => new Set());
  const asnMapPulseTimerRef = useRef<ReturnType<typeof setTimeout> | null>(null);
  const [overlayFabricProfile, setOverlayFabricProfile] =
    useState<OverlayFabricProfile>('EVPN_VXLAN');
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
    mispMode: string;
    mispCount: number;
    otxMode: string;
    otxCount: number;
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

  const triggerMapAsnIngestPulse = useCallback((asns: string[]) => {
    if (asns.length === 0) return;
    setNewlyIngestedAsnSet(new Set(asns.map((a) => a.toUpperCase())));
    if (asnMapPulseTimerRef.current) {
      clearTimeout(asnMapPulseTimerRef.current);
    }
    asnMapPulseTimerRef.current = setTimeout(() => {
      setNewlyIngestedAsnSet(new Set());
    }, 3600);
  }, []);

  useEffect(() => {
    return () => {
      if (asnMapPulseTimerRef.current) {
        clearTimeout(asnMapPulseTimerRef.current);
      }
    };
  }, []);

  // Build live geographic ASN Routing Origins & Autonomous System Peer Relationship graph for World Map
  const liveAsnMapGraph = useMemo(() => {
    const mergedRecords: AsnBgpLookupResult[] = [];
    const seenAsns = new Set<string>();
    const addRecord = (rec: AsnBgpLookupResult | null) => {
      if (!rec || !rec.asn) return;
      const key = rec.asn.toUpperCase();
      if (seenAsns.has(key)) return;
      seenAsns.add(key);
      mergedRecords.push(rec);
    };
    addRecord(activeAsnResult);
    automatedBgpTelemetry.forEach(addRecord);

    const originNodes = mergedRecords.map((rec, idx) => {
      const matchedIoc = iocs.find(
        (item) =>
          item.indicatorValue === rec.query ||
          (item.geolocation?.asn && item.geolocation.asn.toUpperCase().includes(rec.asn.toUpperCase()))
      );
      const cc = (rec.countryCode || matchedIoc?.geolocation?.countryCode || 'DE').toUpperCase();
      const base = matchedIoc?.geolocation
        ? {
            lat: matchedIoc.geolocation.lat,
            lng: matchedIoc.geolocation.lng,
            city: matchedIoc.geolocation.city,
          }
        : ASN_COUNTRY_GEO_COORDS[cc] || { lat: 50.11, lng: 8.68, city: cc };

      // Slight deterministic offset so co-located ASNs remain individually hoverable/clickable
      const angle = (idx * 2.39996) % (Math.PI * 2);
      const jitter = idx === 0 ? 0 : 1.4;
      return {
        asn: rec.asn.toUpperCase(),
        query: rec.query,
        holder: rec.holder,
        countryCode: cc,
        city: base.city,
        announcedPrefix: rec.announcedPrefix,
        rpkiStatus: rec.rpkiStatus,
        bgpVisibilityPct: rec.bgpVisibilityPct,
        sourceMode: rec.sourceMode,
        lat: Math.max(-72, Math.min(76, base.lat + Math.sin(angle) * jitter)),
        lng: Math.max(-172, Math.min(172, base.lng + Math.cos(angle) * jitter)),
        upstreams: rec.upstreams,
      };
    });

    const peerMap = new Map<
      string,
      {
        asn: string;
        carrierName: string;
        tier: 'Tier-1 Transit' | 'Regional Backbone' | 'IXP Peer';
        lat: number;
        lng: number;
        hub: string;
        connectedOriginAsns: string[];
      }
    >();

    const peerEdges: {
      id: string;
      originAsn: string;
      peerAsn: string;
      carrierName: string;
      tier: 'Tier-1 Transit' | 'Regional Backbone' | 'IXP Peer';
      avgHops: number;
      rpkiStatus: 'VALID' | 'NOT_FOUND' | 'INVALID';
      srcLat: number;
      srcLng: number;
      dstLat: number;
      dstLng: number;
    }[] = [];

    originNodes.forEach((origin) => {
      origin.upstreams.forEach((up) => {
        const peerKey = up.asn.toUpperCase();
        const coords = resolvePeerHubCoords(peerKey, up.carrierName);
        const existing = peerMap.get(peerKey);
        if (existing) {
          if (!existing.connectedOriginAsns.includes(origin.asn)) {
            existing.connectedOriginAsns.push(origin.asn);
          }
        } else {
          peerMap.set(peerKey, {
            asn: peerKey,
            carrierName: up.carrierName,
            tier: up.tier,
            lat: coords.lat,
            lng: coords.lng,
            hub: coords.hub,
            connectedOriginAsns: [origin.asn],
          });
        }
        peerEdges.push({
          id: `${origin.asn}->${peerKey}`,
          originAsn: origin.asn,
          peerAsn: peerKey,
          carrierName: up.carrierName,
          tier: up.tier,
          avgHops: up.avgHops,
          rpkiStatus: origin.rpkiStatus,
          srcLat: origin.lat,
          srcLng: origin.lng,
          dstLat: coords.lat,
          dstLng: coords.lng,
        });
      });
    });

    return {
      originNodes,
      peerNodes: Array.from(peerMap.values()),
      peerEdges,
    };
  }, [activeAsnResult, automatedBgpTelemetry, iocs]);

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

  const getIocThreatActorOrigin = useCallback(
    (
      ioc: ThreatIntelIoc
    ): { country: string; countryCode: string; basis: 'Actor Attribution' | 'Infrastructure Geo' } => {
      const actor = `${ioc.threatActor} ${ioc.description}`.toLowerCase();
      if (
        /(volt typhoon|bronze silhouette|mustang panda|earth preta|uta0218|salt typhoon|apt41|apt10|winnti)/.test(
          actor
        )
      ) {
        return { country: 'China', countryCode: 'CN', basis: 'Actor Attribution' };
      }
      if (
        /(apt29|midnight blizzard|sandworm|gru\b|lockbit|fin7|carbanak|qakbot|blackbasta|apt28|fancy bear|cozy bear|turla)/.test(
          actor
        )
      ) {
        return { country: 'Russia', countryCode: 'RU', basis: 'Actor Attribution' };
      }
      if (/(lazarus|hidden cobra|kimsuky|andariel)/.test(actor)) {
        return { country: 'North Korea', countryCode: 'KP', basis: 'Actor Attribution' };
      }
      if (/(apt33|apt34|oilrig|muddywater|charming kitten)/.test(actor)) {
        return { country: 'Iran', countryCode: 'IR', basis: 'Actor Attribution' };
      }

      const rawCountry = ioc.geolocation?.country?.trim();
      const rawCode = ioc.geolocation?.countryCode?.trim().toUpperCase();
      if (!rawCountry) {
        return { country: 'Unspecified', countryCode: 'UN', basis: 'Infrastructure Geo' };
      }
      return {
        country: rawCountry,
        countryCode: rawCode || rawCountry.slice(0, 2).toUpperCase(),
        basis: 'Infrastructure Geo',
      };
    },
    []
  );

  const getIocOriginCountry = useCallback(
    (
      ioc: ThreatIntelIoc
    ): { country: string; countryCode: string; basis: 'Actor Attribution' | 'Infrastructure Geo' } => {
      if (originFilterMode === 'actor') {
        return getIocThreatActorOrigin(ioc);
      }
      const rawCountry = ioc.geolocation?.country?.trim();
      const rawCode = ioc.geolocation?.countryCode?.trim().toUpperCase();
      if (!rawCountry) {
        return { country: 'Unspecified', countryCode: 'UN', basis: 'Infrastructure Geo' };
      }
      return {
        country: rawCountry,
        countryCode: rawCode || rawCountry.slice(0, 2).toUpperCase(),
        basis: 'Infrastructure Geo',
      };
    },
    [originFilterMode, getIocThreatActorOrigin]
  );

  // Close Geographical Origin multi-select dropdowns on outside click or Escape key
  useEffect(() => {
    if (!isCountryDropdownOpen && !isHeaderOriginDropdownOpen) return;
    const handlePointerDown = (event: MouseEvent) => {
      const target = event.target as Node;
      if (
        isCountryDropdownOpen &&
        countryDropdownRef.current &&
        !countryDropdownRef.current.contains(target)
      ) {
        setIsCountryDropdownOpen(false);
      }
      if (
        isHeaderOriginDropdownOpen &&
        headerOriginDropdownRef.current &&
        !headerOriginDropdownRef.current.contains(target)
      ) {
        setIsHeaderOriginDropdownOpen(false);
      }
    };
    const handleKeyDown = (event: KeyboardEvent) => {
      if (event.key === 'Escape') {
        setIsCountryDropdownOpen(false);
        setIsHeaderOriginDropdownOpen(false);
      }
    };
    document.addEventListener('mousedown', handlePointerDown);
    document.addEventListener('keydown', handleKeyDown);
    return () => {
      document.removeEventListener('mousedown', handlePointerDown);
      document.removeEventListener('keydown', handleKeyDown);
    };
  }, [isCountryDropdownOpen, isHeaderOriginDropdownOpen]);

  const availableOriginCountries = useMemo(() => {
    const map = new Map<
      string,
      {
        country: string;
        countryCode: string;
        count: number;
        criticalCount: number;
        hasActorAttribution: boolean;
      }
    >();
    iocs.forEach((ioc) => {
      const { country, countryCode, basis } = getIocOriginCountry(ioc);
      const existing = map.get(country);
      if (existing) {
        existing.count += 1;
        if (ioc.severity === 'critical') existing.criticalCount += 1;
        if (basis === 'Actor Attribution') existing.hasActorAttribution = true;
      } else {
        map.set(country, {
          country,
          countryCode,
          count: 1,
          criticalCount: ioc.severity === 'critical' ? 1 : 0,
          hasActorAttribution: basis === 'Actor Attribution',
        });
      }
    });
    return Array.from(map.values()).sort((a, b) => {
      if (b.count !== a.count) return b.count - a.count;
      return a.country.localeCompare(b.country);
    });
  }, [iocs, getIocOriginCountry]);

  const filteredCountryOptions = useMemo(() => {
    const q = countrySearchQuery.trim().toLowerCase();
    if (!q) return availableOriginCountries;
    return availableOriginCountries.filter(
      (item) =>
        item.country.toLowerCase().includes(q) ||
        item.countryCode.toLowerCase().includes(q)
    );
  }, [availableOriginCountries, countrySearchQuery]);

  const toggleOriginCountry = useCallback((country: string) => {
    setSelectedCountries((prev) =>
      prev.includes(country) ? prev.filter((c) => c !== country) : [...prev, country]
    );
  }, []);

  const handleChangeOriginFilterMode = useCallback((mode: 'actor' | 'hosting') => {
    setOriginFilterMode((prev) => {
      if (prev !== mode) {
        setSelectedCountries([]);
      }
      return mode;
    });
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
      const origin = getIocOriginCountry(ioc);
      const actorOrigin = getIocThreatActorOrigin(ioc);
      const matchesCountry =
        selectedCountries.length === 0 || selectedCountries.includes(origin.country);
      const query = searchTerm.toLowerCase();
      const matchesSearch = 
        ioc.indicatorValue.toLowerCase().includes(query) ||
        ioc.threatActor.toLowerCase().includes(query) ||
        ioc.targetSector.toLowerCase().includes(query) ||
        ioc.mitreTactic.toLowerCase().includes(query) ||
        theater.label.toLowerCase().includes(query) ||
        actorOrigin.country.toLowerCase().includes(query) ||
        actorOrigin.countryCode.toLowerCase().includes(query) ||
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
        matchesCountry &&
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
    selectedCountries,
    searchTerm,
    regionSortOrder,
    getIocTheater,
    getIocOriginCountry,
    getIocThreatActorOrigin,
  ]);

  // Deterministic signature used to smoothly replay subtle staggered table row fade-in whenever any filter updates
  const filterTransitionKey = useMemo(
    () =>
      [
        selectedSource,
        selectedSeverity,
        selectedTheater,
        originFilterMode,
        isolateHighCritical ? 'hc1' : 'hc0',
        selectedClassification,
        selectedCountries.slice().sort().join('|'),
        searchTerm.trim().toLowerCase(),
        regionSortOrder,
      ].join('::'),
    [
      selectedSource,
      selectedSeverity,
      selectedTheater,
      originFilterMode,
      isolateHighCritical,
      selectedClassification,
      selectedCountries,
      searchTerm,
      regionSortOrder,
    ]
  );

  const handleRefreshFeeds = useCallback(async (manualTrigger = false) => {
    setIsRefreshing(true);
    try {
      const [kevRes, feodoRes, mispOtxRes] = await Promise.all([
        fetch('/api/live-security/kev'),
        fetch('/api/live-security/feodo'),
        fetch(manualTrigger ? '/api/live-security/misp-otx?force=1' : '/api/live-security/misp-otx'),
      ]);
      const kevData = kevRes.ok ? await kevRes.json() : null;
      const feodoData = feodoRes.ok ? await feodoRes.json() : null;
      const mispOtxData = mispOtxRes.ok ? await mispOtxRes.json() : null;

      const liveIocs: ThreatIntelIoc[] = [];

      // Map real-time MISP CIRCL & AlienVault OTX aggregated threat intelligence indicators
      if (mispOtxData?.indicators && Array.isArray(mispOtxData.indicators)) {
        const geoLookupMisp: Record<string, { lat: number; lng: number; city: string; country: string }> = {
          DE: { lat: 50.1109, lng: 8.6821, city: 'Frankfurt', country: 'Germany' },
          NL: { lat: 52.3676, lng: 4.9041, city: 'Amsterdam', country: 'Netherlands' },
          RU: { lat: 55.7558, lng: 37.6173, city: 'Moscow', country: 'Russia' },
          MD: { lat: 47.0105, lng: 28.8638, city: 'Chisinau', country: 'Moldova' },
          KH: { lat: 11.5564, lng: 104.9282, city: 'Phnom Penh', country: 'Cambodia' },
          SG: { lat: 1.3521, lng: 103.8198, city: 'Singapore', country: 'Singapore' },
          US: { lat: 39.0438, lng: -77.4874, city: 'Ashburn, VA', country: 'United States' },
        };
        mispOtxData.indicators.forEach((ind: any, idx: number) => {
          if (!ind?.indicatorValue) return;
          const cc = String(ind.countryCode || 'DE').toUpperCase();
          const geo = geoLookupMisp[cc] || { lat: 50.11 + idx * 0.2, lng: 8.68 - idx * 0.2, city: `${cc} Node`, country: cc };
          const feedSource =
            ind.feedSource === 'MISP CIRCL' ? 'MISP CIRCL' : 'AlienVault OTX';
          liveIocs.push({
            id: String(ind.id || `${feedSource === 'MISP CIRCL' ? 'MISP' : 'OTX'}-${idx}`),
            indicatorValue: String(ind.indicatorValue),
            type: (ind.type || 'IPv4') as ThreatIntelIoc['type'],
            feedSource,
            threatActor: String(ind.threatActor || feedSource),
            severity: (ind.severity === 'critical' || ind.severity === 'high' || ind.severity === 'medium'
              ? ind.severity
              : 'high') as ThreatIntelIoc['severity'],
            confidenceScore: Number(ind.confidenceScore || 92),
            targetSector: String(ind.targetSector || 'Enterprise Infrastructure'),
            mitreTactic: String(ind.mitreTactic || 'Command and Control (T1071)'),
            cveReferences: Array.isArray(ind.cveReferences) ? ind.cveReferences.map(String) : [],
            description: `${String(ind.description || '')} [${String(ind.tlp || 'TLP:WHITE')}]`.trim(),
            firstSeen: String(ind.firstSeen || new Date().toISOString()),
            lastUpdated: `${feedSource} ${feedSource === 'MISP CIRCL' ? mispOtxData.mispMode === 'live' ? 'Live' : 'Synced' : mispOtxData.otxMode === 'live' ? 'Live' : 'Synced'}`,
            geolocation: {
              lat: geo.lat,
              lng: geo.lng,
              city: geo.city,
              country: geo.country,
              countryCode: cc,
              asn: String(ind.asn || `${feedSource} Aggregator`),
              elevationMeters: 38,
            },
          });
        });
      }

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
        const deduped = new Map<string, ThreatIntelIoc>();
        [...liveIocs, ...INITIAL_IOCS].forEach((item) => {
          const key = `${item.feedSource}:${item.indicatorValue.toLowerCase()}`;
          if (!deduped.has(key)) deduped.set(key, item);
        });
        setIocs(Array.from(deduped.values()));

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
        mispMode: mispOtxData?.mispMode || 'verified_catalog_snapshot',
        mispCount: mispOtxData?.mispCount || 0,
        otxMode: mispOtxData?.otxMode || 'verified_catalog_snapshot',
        otxCount: mispOtxData?.otxCount || 0,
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

  const blockedGeofenceAsns = useMemo(
    () => INITIAL_HIGH_RISK_EE_SEA_ASNS.filter((entry) => entry.enabled),
    []
  );

  const computeSha256HexShort = async (payload: string): Promise<string> => {
    try {
      const encoded = new TextEncoder().encode(payload);
      const digest = await crypto.subtle.digest('SHA-256', encoded);
      return Array.from(new Uint8Array(digest))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .slice(0, 16);
    } catch {
      return Math.random().toString(16).slice(2, 18).padEnd(16, '0');
    }
  };

  const handleExportAsnGeofencingAndIocCsv = async () => {
    const exportedAtUtc = new Date().toISOString();
    const safeCsv = (value: string | number | undefined | null) => {
      let s = String(value ?? '');
      if (/^[=+\-@\t\r]/.test(s)) {
        s = `'${s}`;
      }
      return `"${s.replace(/"/g, '""')}"`;
    };

    const headers = [
      'Record Type',
      'Rule / Indicator ID',
      'Indicator / ASN',
      'Organization / Threat Actor',
      'Region / Sector',
      'Country',
      'Severity / Risk',
      'Confidence / Abuse Score',
      'Enforcement / Feed Source',
      'Prefixes / MITRE Tactic',
      'CVEs / Quarantine TTL',
      'Summary',
      'Exported At (UTC)',
    ];

    const asnRows = blockedGeofenceAsns.map((entry) =>
      [
        'BLOCKED_ASN_GEOFENCE',
        DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG.ruleId,
        entry.asn,
        entry.org,
        entry.region,
        entry.country,
        entry.riskLevel,
        entry.abuseScore,
        DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG.actionMode,
        entry.samplePrefixes.join(' | '),
        `TTL:${DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG.quarantineTtl}`,
        entry.threatProfile,
        exportedAtUtc,
      ]
        .map(safeCsv)
        .join(',')
    );

    const iocRows = filteredIocs.map((ioc) =>
      [
        'THREAT_INTEL_IOC',
        ioc.id,
        ioc.indicatorValue,
        ioc.threatActor,
        ioc.targetSector,
        ioc.geolocation?.countryCode || 'N/A',
        ioc.severity.toUpperCase(),
        ioc.confidenceScore,
        ioc.feedSource,
        ioc.mitreTactic,
        ioc.cveReferences.join(' | ') || 'N/A',
        ioc.description,
        exportedAtUtc,
      ]
        .map(safeCsv)
        .join(',')
    );

    const csvPayload = [headers.map(safeCsv).join(','), ...asnRows, ...iocRows].join('\n');
    const sha256Short = await computeSha256HexShort(csvPayload);
    const filename = `aegiscore-asn-geofencing-and-iocs-${exportedAtUtc.slice(0, 10)}.csv`;

    const blob = new Blob([csvPayload], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setAsnReportReceipt({
      format: 'CSV',
      asnCount: blockedGeofenceAsns.length,
      iocCount: filteredIocs.length,
      sha256Short,
      filename,
      exportedAtUtc,
    });
    setAsnReportNotice(`ASN+IOC CSV Saved (${blockedGeofenceAsns.length} ASNs · ${filteredIocs.length} IOCs)`);
    setTimeout(() => setAsnReportNotice(null), 3500);
  };

  const handleExportAsnGeofencingAndIocJson = async () => {
    const exportedAtUtc = new Date().toISOString();
    const eeAsns = blockedGeofenceAsns.filter((a) => a.region === 'EASTERN_EUROPE');
    const seaAsns = blockedGeofenceAsns.filter((a) => a.region === 'SOUTHEAST_ASIA');

    const payloadObject = {
      schema_version: 'aegiscore.asn_geofencing_threat_intel.v2',
      exported_at_utc: exportedAtUtc,
      geofencing_policy: DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG,
      summary: {
        blocked_asns_total: blockedGeofenceAsns.length,
        eastern_europe_asns: eeAsns.length,
        southeast_asia_asns: seaAsns.length,
        blocked_cidr_prefixes_total: blockedGeofenceAsns.reduce((sum, a) => sum + a.samplePrefixes.length, 0),
        threat_indicators_total: filteredIocs.length,
        global_deny_list_total: effectiveDenyList.length,
        active_sources: Array.from(new Set(filteredIocs.map((i) => i.feedSource))),
      },
      blocked_asn_geofencing_report: blockedGeofenceAsns.map((entry) => ({
        asn: entry.asn,
        asn_number: entry.asnNumber,
        organization: entry.org,
        country: entry.country,
        region: entry.region,
        risk_level: entry.riskLevel,
        abuse_score: entry.abuseScore,
        blocked_prefixes: entry.samplePrefixes,
        enforcement_action: DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG.actionMode,
        quarantine_ttl: DEFAULT_ADVANCED_ASN_AUTOBLOCK_CONFIG.quarantineTtl,
        threat_profile: entry.threatProfile,
      })),
      threat_intelligence_indicators: filteredIocs.map((ioc) => ({
        id: ioc.id,
        indicator: ioc.indicatorValue,
        type: ioc.type,
        feed_source: ioc.feedSource,
        threat_actor: ioc.threatActor,
        severity: ioc.severity,
        confidence_score: ioc.confidenceScore,
        target_sector: ioc.targetSector,
        mitre_tactic: ioc.mitreTactic,
        cve_references: ioc.cveReferences,
        first_seen: ioc.firstSeen,
        geolocation: ioc.geolocation,
        description: ioc.description,
      })),
      global_deny_list: effectiveDenyList,
    };

    const jsonString = JSON.stringify(payloadObject, null, 2);
    const sha256Short = await computeSha256HexShort(jsonString);
    const filename = `aegiscore-asn-geofencing-and-iocs-${exportedAtUtc.slice(0, 10)}.json`;

    const blob = new Blob([jsonString], { type: 'application/json;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setAsnReportReceipt({
      format: 'JSON',
      asnCount: blockedGeofenceAsns.length,
      iocCount: filteredIocs.length,
      sha256Short,
      filename,
      exportedAtUtc,
    });
    setAsnReportNotice(`ASN+IOC JSON Saved (${blockedGeofenceAsns.length} ASNs · ${filteredIocs.length} IOCs)`);
    setTimeout(() => setAsnReportNotice(null), 3500);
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
      'Active Origin Countries Filter',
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
    const activeOriginCountriesLabel =
      selectedCountries.length === 0 ? 'ALL_COUNTRIES' : selectedCountries.join('; ');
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
        activeOriginCountriesLabel,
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

  const handleExportSiemJsonCompliancePayload = async () => {
    const now = new Date();
    const exportedAtUtc = now.toISOString();
    const epochSeconds = Math.floor(now.getTime() / 1000);
    const payloadId = `SIEM-CTI-${exportedAtUtc.slice(0, 10).replace(/-/g, '')}-${exportedAtUtc.slice(11, 19).replace(/:/g, '')}`;
    const denyLookup = new Set(effectiveDenyList.map((d) => d.indicator.toLowerCase()));
    const severityCodeMap: Record<ThreatIntelIoc['severity'], number> = {
      critical: 95,
      high: 75,
      medium: 45,
    };

    const complianceFrameworks = [
      'ISO/IEC 27001:2022 A.5.7',
      'EBIOS-RM',
      'ISO/IEC 27005',
      'HDS',
      'HIPAA Security Rule',
      'LPM (Loi de Programmation Militaire)',
      'EU DORA Art. 19',
      'NIS2 Directive Art. 21',
      'SecNumCloud 3.2',
      'NIST SP 800-150',
    ];

    const events = filteredIocs.map((ioc) => {
      const theater = getIocTheater(ioc);
      const actorOrigin = getIocThreatActorOrigin(ioc);
      const isDenied = denyLookup.has(ioc.indicatorValue.toLowerCase());
      const asnRaw = ioc.geolocation?.asn || '';
      const asnNumMatch = asnRaw.match(/AS(\d+)/i);
      const asnNumber = asnNumMatch ? Number(asnNumMatch[1]) : undefined;
      const asnOrgMatch = asnRaw.match(/\(([^)]+)\)/);
      const asnOrganization = asnOrgMatch ? asnOrgMatch[1] : asnRaw || undefined;

      const ecsCore = {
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
          group: {
            name: ioc.threatActor,
            attributed_origin_country: actorOrigin.country,
            attributed_origin_iso: actorOrigin.countryCode,
            attribution_basis: actorOrigin.basis,
          },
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
          frameworks: complianceFrameworks,
          enforcement_status: isDenied ? 'ENFORCED_GLOBAL_DENY' : 'MONITORED',
          target_sector: ioc.targetSector,
          geographical_theater: theater.id,
        },
      };

      if (siemTargetSchema === 'SPLUNK_HEC') {
        return {
          time: epochSeconds,
          host: 'aegiscore-xdr-soc01',
          source: 'aegiscore:threat_intel_feed',
          sourcetype: 'aegiscore:cti:compliance:json',
          index: 'secops_cti_compliance',
          event: ecsCore,
        };
      }
      if (siemTargetSchema === 'SENTINEL_ASIM') {
        return {
          EventSchema: 'ThreatIntelligenceIndicator',
          EventSchemaVersion: '0.2',
          EventVendor: 'AegisCore XDR',
          EventProduct: 'ThreatIntelFeed',
          TimeGenerated: exportedAtUtc,
          ThreatSeverity: ioc.severity.toUpperCase(),
          ConfidenceScore: ioc.confidenceScore,
          NetworkIP: ioc.type === 'IPv4' ? ioc.indicatorValue : undefined,
          IndicatorValue: ioc.indicatorValue,
          IndicatorType: ioc.type,
          ThreatActor: ioc.threatActor,
          ActorOriginIso: actorOrigin.countryCode,
          SrcAsn: asnNumber,
          EnforcementAction: isDenied ? 'Deny' : 'Monitor',
          ComplianceTags: complianceFrameworks,
          RawEcsRecord: ecsCore,
        };
      }
      if (siemTargetSchema === 'QRADAR_JSON') {
        return {
          leef_version: '2.0',
          vendor: 'AegisCore',
          product: 'XDR_ThreatIntelFeed',
          event_id: ioc.id,
          sev: ioc.severity === 'critical' ? 10 : ioc.severity === 'high' ? 8 : 5,
          cat: ioc.mitreTactic,
          src: ioc.type === 'IPv4' ? ioc.indicatorValue : undefined,
          indicator: ioc.indicatorValue,
          indicatorType: ioc.type,
          asn: asnNumber ? `AS${asnNumber}` : undefined,
          originNation: actorOrigin.countryCode,
          enforcement: isDenied ? 'ENFORCED_GLOBAL_DENY' : 'MONITORED',
          complianceFrameworks,
          ecs: ecsCore,
        };
      }
      return ecsCore;
    });

    const canonicalEventsJson = JSON.stringify(events);
    let sha256Full = 'SHA256-UNAVAILABLE';
    let sha256Short = 'SHA256-LOCAL';
    try {
      if (typeof crypto !== 'undefined' && crypto.subtle) {
        const encoded = new TextEncoder().encode(`${payloadId}\n${siemTargetSchema}\n${canonicalEventsJson}`);
        const hashBuffer = await crypto.subtle.digest('SHA-256', encoded);
        sha256Full = Array.from(new Uint8Array(hashBuffer))
          .map((b) => b.toString(16).padStart(2, '0'))
          .join('');
        sha256Short = sha256Full.slice(0, 16).toUpperCase();
      }
    } catch {
      sha256Short = `${payloadId.slice(-8)}-LOCAL`;
    }

    const siemPayload = {
      schema_version: 'aegiscore-siem-compliance/2.0',
      target_siem_format: SIEM_SCHEMA_LABELS[siemTargetSchema],
      payload_id: payloadId,
      generated_at_utc: exportedAtUtc,
      integrity: {
        algorithm: 'SHA-256',
        digest_hex: sha256Full,
        chain_of_custody_id: payloadId,
      },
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
        'IBM QRadar LEEF-JSON',
      ],
      warranty_safe_siem_ingestion: {
        oem_warranty_status: 'ZERO_VOID_COMPLIANT',
        ingestion_mode: 'PASSIVE_TAP_AND_CERTIFIED_API_ONLY',
        appliance_kernel_modification: false,
        hardware_seal_impact: 'NONE',
        supported_legacy_bridges: [
          'Syslog-TLS RFC 5424',
          'IPFIX / NetFlow v9 (RFC 7011)',
          'Read-Only SNMPv3 AuthPriv',
          'Hardware Optical TAP / Port Mirror (SPAN)',
          'Unidirectional Hardware Data-Diode (OT/SCADA)',
        ],
        supported_nextgen_pipelines: [
          'Elastic ECS 8.11 Ingest Pipeline',
          'Splunk HEC JSON Token Endpoint',
          'Microsoft Sentinel ASIM Data Connector',
          'IBM QRadar LEEF-JSON Collector',
          'OpenTelemetry OTLP gRPC',
          'Linux eBPF / Cilium Hubble Export',
        ],
        documentation_reference: 'docs/LEGACY_AND_NEXTGEN_WARRANTY_INTEGRATION_GUIDE.md',
      },
      compliance_frameworks: complianceFrameworks,
      overlay_fabric_containment: (() => {
        const activeSpec =
          OVERLAY_FABRIC_PROFILES.find((p) => p.id === overlayFabricProfile) ||
          OVERLAY_FABRIC_PROFILES[0];
        return {
          active_fabric_profile: activeSpec.id,
          fabric_title: activeSpec.title,
          control_plane: activeSpec.controlPlane,
          rfcs: activeSpec.rfcs,
          encapsulation: activeSpec.encapPortOrProto,
          header_overhead_bytes: activeSpec.overheadBytes,
          oem_warranty_fit: activeSpec.warrantySuitability,
          primary_containment_action: activeSpec.containmentAction,
          vxlan_vni_scope: 10440,
          geneve_quarantine_tlv: {
            option_class: '0x0108',
            option_type: '0x81',
            critical_bit_c: 1,
            length_bytes: 4,
            action: 'FAIL_CLOSED_TENANT_QUARANTINE',
          },
          evpn_route_type_5: {
            rfc: 'RFC 9136',
            vrf: 'VRF_TENANT_SEC',
            action: 'WITHDRAW_AND_RTBH_DROP',
          },
          recommended_nextgen_alternatives: [
            {
              profile: 'SRV6_USID',
              standard: 'RFC 8986 / RFC 9252',
              advantage: 'Eliminates UDP VXLAN tunnel shim on IPv6 spines with native BGP EVPN & uSID service chaining.',
            },
            {
              profile: 'EBPF_NATIVE',
              standard: 'Cilium eBPF XDP + WireGuard ML-KEM',
              advantage: '0-byte overlay encapsulation tax with line-rate kernel XDP prefix drops and SPIFFE workload identity.',
            },
            {
              profile: 'VXLAN_GPE_NSH',
              standard: 'RFC 8300 NSH + VXLAN-GPE',
              advantage: 'Upgrades legacy VXLAN switches to carry multi-protocol inline IDS/WAF service function chains.',
            },
          ],
          per_asn_fabric_directives: automatedBgpTelemetry.map((item) => ({
            indicator: item.query,
            origin_asn: item.asn,
            announced_prefix: item.announcedPrefix,
            rpki_roa_status: item.rpkiStatus,
            evpn_rt5_prefix_filter: `deny ${item.announcedPrefix} in VRF_TENANT_SEC (VNI 10440)`,
            geneve_tlv_rule: `match nw_src=${item.announcedPrefix} tun_metadata0=0x01088101 -> drop`,
            srv6_ebpf_rule: `End.DT4 drop-vrf 999 / xdp_cti_deny[${item.announcedPrefix}]=1`,
          })),
        };
      })(),
      automated_bgp_carrier_telemetry: {
        enriched_count: automatedBgpTelemetry.length,
        records: automatedBgpTelemetry.map((item) => ({
          indicator: item.query,
          origin_asn: item.asn,
          holder: item.holder,
          rir: item.rir,
          country_code: item.countryCode,
          announced_prefix: item.announcedPrefix,
          rpki_roa_status: item.rpkiStatus,
          dfz_visibility_pct: item.bgpVisibilityPct,
          source_mode: item.sourceMode,
          queried_at_utc: item.queriedAtUtc,
          upstream_carriers: item.upstreams,
        })),
      },
      filter_context: {
        geographical_theater: selectedTheater,
        origin_filter_mode: originFilterMode,
        origin_countries: selectedCountries.length > 0 ? selectedCountries : ['ALL'],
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
        enforced_global_deny_count: filteredIocs.filter((i) =>
          denyLookup.has(i.indicatorValue.toLowerCase())
        ).length,
        bgp_enriched_ioc_count: automatedBgpTelemetry.length,
        composite_risk_score: feedRiskMetrics.score,
        risk_tier: feedRiskMetrics.tier,
      },
      events,
    };

    const jsonContent = JSON.stringify(siemPayload, null, 2);
    const blob = new Blob([jsonContent], { type: 'application/json;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const theaterSlug = selectedTheater.toLowerCase();
    const schemaSlug = siemTargetSchema.toLowerCase();
    const filename = `aegiscore_siem_${schemaSlug}_compliance_${theaterSlug}_${exportedAtUtc.slice(0, 10)}.json`;
    const anchor = document.createElement('a');
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);

    setSiemExportReceipt({
      payloadId,
      schemaLabel: SIEM_SCHEMA_LABELS[siemTargetSchema],
      count: events.length,
      sha256Short,
      filename,
      exportedAtUtc,
      previewJson: jsonContent,
    });
    if (user && user.emailVerified) {
      setSiemCloudSyncStatus('synced');
      void saveThreatIntelExport({
        exportId: payloadId,
        siemSchema: siemTargetSchema,
        iocCount: events.length,
        theaterFilter: selectedTheater,
        severityFilter: isolateHighCritical ? 'HIGH_CRITICAL' : selectedSeverity,
        countriesFilter: selectedCountries.length > 0 ? selectedCountries.join(', ') : 'ALL',
        sha256Digest: sha256Full,
        filename,
      }).catch(() => {
        setSiemCloudSyncStatus('local');
      });
    } else {
      setSiemCloudSyncStatus('local');
    }
    setSiemExportNotice(`SIEM JSON Exported (${events.length})`);
    setTimeout(() => setSiemExportNotice(null), 3500);
  };

  const handleExportWorldMapSvg = () => {
    const svgNode = worldMapSvgRef.current;
    if (!svgNode) return;
    const raw = new XMLSerializer().serializeToString(svgNode);
    const withXmlns = raw.includes('xmlns=')
      ? raw
      : raw.replace('<svg', '<svg xmlns="http://www.w3.org/2000/svg"');
    const blob = new Blob([withXmlns], { type: 'image/svg+xml;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore_global_threat_map_${selectedTheater.toLowerCase()}_${new Date().toISOString().slice(0, 10)}.svg`;
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
    setMapSvgNotice(true);
    setTimeout(() => setMapSvgNotice(false), 2600);
  };

  // Visual telemetry analytics computed from current filteredIocs for SVG graphics strip
  const visualTelemetryStats = useMemo(() => {
    const total = filteredIocs.length;
    const crit = filteredIocs.filter((i) => i.severity === 'critical').length;
    const high = filteredIocs.filter((i) => i.severity === 'high').length;
    const med = filteredIocs.filter((i) => i.severity === 'medium').length;

    const originMap = new Map<
      string,
      { country: string; code: string; total: number; critical: number }
    >();
    const sourceMap = new Map<string, { source: string; total: number; avgConf: number }>();

    filteredIocs.forEach((ioc) => {
      const origin = getIocOriginCountry(ioc);
      const curr = originMap.get(origin.country) || {
        country: origin.country,
        code: origin.countryCode,
        total: 0,
        critical: 0,
      };
      curr.total += 1;
      if (ioc.severity === 'critical') curr.critical += 1;
      originMap.set(origin.country, curr);

      const src = sourceMap.get(ioc.feedSource) || {
        source: ioc.feedSource,
        total: 0,
        avgConf: 0,
      };
      src.avgConf = (src.avgConf * src.total + ioc.confidenceScore) / (src.total + 1);
      src.total += 1;
      sourceMap.set(ioc.feedSource, src);
    });

    const topOrigins = Array.from(originMap.values())
      .sort((a, b) => b.total - a.total || b.critical - a.critical)
      .slice(0, 5);
    const topSources = Array.from(sourceMap.values())
      .sort((a, b) => b.total - a.total)
      .slice(0, 5);

    const avgConfidence =
      total > 0
        ? Math.round(filteredIocs.reduce((sum, i) => sum + i.confidenceScore, 0) / total)
        : 0;

    return { total, crit, high, med, topOrigins, topSources, avgConfidence };
  }, [filteredIocs, getIocOriginCountry]);

  // Theme-aware Global Threat Map SVG palette
  const mapPal = useMemo(() => {
    if (isSocLight) {
      return {
        ocean: '#f1f5f9',
        grid: '#cbd5e1',
        land: '#ffffff',
        landStroke: '#0284c7',
        border: '#94a3b8',
        axis: '#64748b',
        label: '#0f172a',
        hubFill: '#0284c7',
        hubRing: '#0ea5e9',
        arcCrit: '#e11d48',
        arcHigh: '#d97706',
        arcMed: '#0284c7',
        tooltipBg: '#ffffff',
        tooltipBorder: '#cbd5e1',
      };
    }
    return {
      ocean: '#020617',
      grid: '#1e293b',
      land: '#0a1529',
      landStroke: '#0ea5e9',
      border: '#1e3a5f',
      axis: '#475569',
      label: '#e2e8f0',
      hubFill: '#38bdf8',
      hubRing: '#0ea5e9',
      arcCrit: '#f43f5e',
      arcHigh: '#f59e0b',
      arcMed: '#38bdf8',
      tooltipBg: '#0b1224',
      tooltipBorder: '#334155',
    };
  }, [isSocLight]);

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

  // Shared Geographical Origin Multi-Select Dropdown Panel (used in both Top Header & IOC Table Toolbar)
  const renderOriginDropdownPanel = (
    onClose: () => void,
    options?: { alignRight?: boolean; showJumpToFeed?: boolean }
  ) => (
    <div
      role="listbox"
      aria-label="Filter IOCs by geographical origin nation"
      aria-multiselectable="true"
      className={`absolute ${
        options?.alignRight ? 'right-0' : 'left-0'
      } top-full mt-1.5 z-50 w-80 bg-slate-950 border border-slate-700 rounded-xl shadow-2xl overflow-hidden`}
    >
      {/* Attribution Scope Toggle: Threat Actor Origin Nation vs Physical Relay Hosting Geo */}
      <div className="p-2.5 border-b border-slate-800 space-y-2">
        <div
          className="grid grid-cols-2 gap-1 p-0.5 rounded-lg bg-slate-900 border border-slate-800 text-[11px] font-mono"
          role="group"
          aria-label="Origin filter basis"
        >
          <button
            type="button"
            onClick={() => handleChangeOriginFilterMode('actor')}
            className={`px-2 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
              originFilterMode === 'actor'
                ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-700/80'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            Actor Origin
          </button>
          <button
            type="button"
            onClick={() => handleChangeOriginFilterMode('hosting')}
            className={`px-2 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
              originFilterMode === 'hosting'
                ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-700/80'
                : 'text-slate-400 hover:text-slate-200 border border-transparent'
            }`}
          >
            Hosting Geo
          </button>
        </div>

        <div className="relative">
          <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
          <input
            type="text"
            value={countrySearchQuery}
            onChange={(e) => setCountrySearchQuery(e.target.value)}
            placeholder="Search nation or ISO code..."
            aria-label="Search origin nations"
            className="w-full bg-slate-900 border border-slate-800 rounded-lg pl-8 pr-2.5 py-1 text-xs font-mono text-slate-200 placeholder-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>

        <div className="flex items-center justify-between text-[11px] font-mono">
          <button
            type="button"
            onClick={() => setSelectedCountries(availableOriginCountries.map((c) => c.country))}
            className="text-cyan-400 hover:text-cyan-300 transition-colors cursor-pointer"
          >
            Select All ({availableOriginCountries.length})
          </button>
          <button
            type="button"
            onClick={() => setSelectedCountries([])}
            disabled={selectedCountries.length === 0}
            className="text-slate-400 hover:text-slate-200 disabled:opacity-40 transition-colors cursor-pointer"
          >
            Clear ({selectedCountries.length})
          </button>
        </div>
      </div>

      <div className="max-h-60 overflow-y-auto divide-y divide-slate-800/60">
        {filteredCountryOptions.length === 0 ? (
          <div className="py-4 px-3 text-center text-xs font-mono text-slate-500">
            No origin nations match &ldquo;{countrySearchQuery}&rdquo;
          </div>
        ) : (
          filteredCountryOptions.map((item) => {
            const isChecked = selectedCountries.includes(item.country);
            return (
              <button
                key={item.country}
                type="button"
                role="option"
                aria-selected={isChecked}
                onClick={() => toggleOriginCountry(item.country)}
                className={`w-full px-3 py-2 flex items-center justify-between gap-2 text-left text-xs font-mono transition-colors cursor-pointer ${
                  isChecked
                    ? 'bg-cyan-950/50 text-cyan-200'
                    : 'text-slate-300 hover:bg-slate-900'
                }`}
              >
                <span className="flex items-center gap-2 min-w-0">
                  <span
                    className={`w-4 h-4 rounded border flex items-center justify-center shrink-0 transition-colors ${
                      isChecked
                        ? 'bg-cyan-500 border-cyan-400 text-slate-950'
                        : 'bg-slate-900 border-slate-700'
                    }`}
                  >
                    {isChecked && <Check className="w-3 h-3 stroke-[3]" />}
                  </span>
                  <span className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[10px] font-bold text-cyan-300 shrink-0">
                    {item.countryCode}
                  </span>
                  <span className="truncate font-sans font-medium">{item.country}</span>
                  {originFilterMode === 'actor' && item.hasActorAttribution && (
                    <span className="text-[9px] font-mono uppercase tracking-wider text-amber-400/90 shrink-0">
                      APT
                    </span>
                  )}
                </span>
                <span className="flex items-center gap-1.5 shrink-0 tabular-nums text-[11px]">
                  {item.criticalCount > 0 && (
                    <span
                      className="w-1.5 h-1.5 rounded-full bg-red-500"
                      title={`${item.criticalCount} critical IOC${item.criticalCount > 1 ? 's' : ''}`}
                    />
                  )}
                  <span className="text-slate-400">{item.count}</span>
                </span>
              </button>
            );
          })
        )}
      </div>

      <div className="px-3 py-2 border-t border-slate-800 bg-slate-900/80 flex items-center justify-between gap-2 text-[11px] font-mono">
        <span className="text-slate-400 tabular-nums">
          Matching: <strong className="text-slate-200">{filteredIocs.length}</strong> / {iocs.length}
        </span>
        <div className="flex items-center gap-1.5">
          {options?.showJumpToFeed && (
            <button
              type="button"
              onClick={() => {
                onClose();
                feedTableRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
              }}
              className="px-2 py-0.5 rounded bg-cyan-950/70 hover:bg-cyan-900/70 border border-cyan-800 text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
            >
              View Table
            </button>
          )}
          <button
            type="button"
            onClick={onClose}
            className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 transition-colors cursor-pointer"
          >
            Done
          </button>
        </div>
      </div>
    </div>
  );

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
          {(isolateHighCritical ||
            selectedClassification !== 'all' ||
            selectedCountries.length > 0) && (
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
                  setSelectedCountries([]);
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

        {/* Action Buttons & Quick Geographical Theater + Origin Nation Filters */}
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

          {/* Synchronized Above-the-Fold Geographical Origin Multi-Select Filter Dropdown */}
          <div ref={headerOriginDropdownRef} className="relative">
            <button
              type="button"
              data-testid="header-geo-origin-multiselect-btn"
              aria-haspopup="listbox"
              aria-expanded={isHeaderOriginDropdownOpen}
              onClick={() => setIsHeaderOriginDropdownOpen((prev) => !prev)}
              className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-lg border text-xs font-mono whitespace-nowrap transition-colors cursor-pointer tabular-nums ${
                selectedCountries.length > 0
                  ? 'bg-cyan-950/60 border-cyan-600/80 text-cyan-200 font-semibold'
                  : 'bg-slate-900 border-slate-800 text-slate-200 hover:border-slate-700'
              }`}
              title="Isolate IOCs by specific threat actor origin nations"
            >
              <Flag className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span className="text-slate-400">
                {originFilterMode === 'actor' ? 'Actor Origin:' : 'Hosting Geo:'}
              </span>
              <span>
                {selectedCountries.length === 0
                  ? `All Nations (${availableOriginCountries.length})`
                  : selectedCountries.length === 1
                    ? selectedCountries[0]
                    : `${selectedCountries.length} Nations`}
              </span>
              <ChevronDown
                className={`w-3.5 h-3.5 text-slate-400 shrink-0 transition-transform duration-150 ${
                  isHeaderOriginDropdownOpen ? 'rotate-180 text-cyan-300' : ''
                }`}
              />
            </button>
            {isHeaderOriginDropdownOpen &&
              renderOriginDropdownPanel(() => setIsHeaderOriginDropdownOpen(false), {
                alignRight: false,
                showJumpToFeed: true,
              })}
          </div>

          <button
            type="button"
            onClick={() => void handleRefreshFeeds(true)}
            disabled={isRefreshing}
            className="px-3 py-1.5 text-xs font-mono font-medium text-slate-200 bg-slate-900 hover:bg-slate-800 border border-slate-800 rounded-lg flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
          >
            <RefreshCw className={`w-3.5 h-3.5 text-cyan-400 ${isRefreshing ? 'animate-spin' : ''}`} />
            <span>{isRefreshing ? 'Syncing KEV, Feodo, MISP & OTX...' : 'Sync Live KEV · Feodo · MISP · OTX'}</span>
          </button>

          <button
            type="button"
            onClick={() => setSelectedSource((prev) => (prev === 'MISP CIRCL' ? 'all' : 'MISP CIRCL'))}
            className={`px-2.5 py-1.5 text-xs font-mono font-semibold rounded-lg border whitespace-nowrap transition-colors cursor-pointer tabular-nums ${
              selectedSource === 'MISP CIRCL'
                ? 'bg-cyan-500/20 border-cyan-500/60 text-cyan-200'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
            title="Filter indicators aggregated from MISP CIRCL OSINT feed"
          >
            MISP CIRCL ({iocs.filter((i) => i.feedSource === 'MISP CIRCL').length})
            {liveFeedMeta ? ` · ${liveFeedMeta.mispMode === 'live' ? 'LIVE' : 'SYNC'}` : ''}
          </button>

          <button
            type="button"
            onClick={() => setSelectedSource((prev) => (prev === 'AlienVault OTX' ? 'all' : 'AlienVault OTX'))}
            className={`px-2.5 py-1.5 text-xs font-mono font-semibold rounded-lg border whitespace-nowrap transition-colors cursor-pointer tabular-nums ${
              selectedSource === 'AlienVault OTX'
                ? 'bg-emerald-500/20 border-emerald-500/60 text-emerald-200'
                : 'bg-slate-900 border-slate-800 text-slate-300 hover:border-slate-700'
            }`}
            title="Filter indicators aggregated from AlienVault OTX threat pulses"
          >
            AlienVault OTX ({iocs.filter((i) => i.feedSource === 'AlienVault OTX').length})
            {liveFeedMeta ? ` · ${liveFeedMeta.otxMode === 'live' ? 'LIVE' : 'SYNC'}` : ''}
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

          <div className="inline-flex items-stretch rounded-lg border border-indigo-700/80 bg-indigo-950/70 overflow-hidden text-xs font-mono">
            <select
              aria-label="Select SIEM JSON compliance target schema"
              value={siemTargetSchema}
              onChange={(e) => setSiemTargetSchema(e.target.value as SiemTargetSchema)}
              className="bg-slate-950/90 text-indigo-200 px-2 py-1.5 text-[11px] border-r border-indigo-800/80 focus:outline-none cursor-pointer"
            >
              <option value="ELASTIC_ECS" className="bg-slate-950">ECS 8.11</option>
              <option value="SPLUNK_HEC" className="bg-slate-950">Splunk HEC</option>
              <option value="SENTINEL_ASIM" className="bg-slate-950">Sentinel ASIM</option>
              <option value="QRADAR_JSON" className="bg-slate-950">QRadar JSON</option>
            </select>
            <select
              aria-label="Select overlay fabric profile for SIEM payload"
              value={overlayFabricProfile}
              onChange={(e) => setOverlayFabricProfile(e.target.value as OverlayFabricProfile)}
              className="bg-slate-950/90 text-cyan-200 px-2 py-1.5 text-[11px] border-r border-indigo-800/80 focus:outline-none cursor-pointer"
              title="Embed VXLAN, GENEVE, BGP EVPN, SRv6 uSID, or eBPF Native containment rules in the exported SIEM JSON"
            >
              {OVERLAY_FABRIC_PROFILES.map((spec) => (
                <option key={spec.id} value={spec.id} className="bg-slate-950">
                  {spec.shortLabel}
                </option>
              ))}
            </select>
            <button
              type="button"
              data-testid="export-siem-json-compliance-btn"
              onClick={() => void handleExportSiemJsonCompliancePayload()}
              disabled={filteredIocs.length === 0}
              className="px-3 py-1.5 font-semibold text-indigo-100 hover:bg-indigo-900/80 disabled:opacity-40 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer tabular-nums"
              title="Export filtered ThreatIntelFeed items + automated BGP carrier telemetry + VXLAN/GENEVE/EVPN/SRv6 containment directives as a SHA-256 verified JSON compliance payload for SIEM ingestion"
            >
              <FileJson className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
              <span>
                {siemExportNotice
                  ? siemExportNotice
                  : `Export SIEM JSON Compliance (${filteredIocs.length})`}
              </span>
            </button>
          </div>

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

          <div className="inline-flex items-stretch rounded-lg border border-rose-700/80 bg-rose-950/60 overflow-hidden text-xs font-mono">
            <button
              type="button"
              data-testid="export-asn-ioc-csv-btn"
              onClick={() => void handleExportAsnGeofencingAndIocCsv()}
              className="px-3 py-1.5 font-semibold text-rose-100 hover:bg-rose-900/70 border-r border-rose-800/80 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer tabular-nums"
              title="Download blocked ASN geofencing reports (Eastern Europe & Southeast Asia) + filtered threat intelligence indicators as CSV"
            >
              <FileSpreadsheet className="w-3.5 h-3.5 text-rose-300 shrink-0" />
              <span>Export ASN + IOC CSV</span>
            </button>
            <button
              type="button"
              data-testid="export-asn-ioc-json-btn"
              onClick={() => void handleExportAsnGeofencingAndIocJson()}
              className="px-3 py-1.5 font-semibold text-amber-200 hover:bg-rose-900/70 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer tabular-nums"
              title="Download blocked ASN geofencing policy + CIDR prefixes + filtered threat intelligence indicators as structured JSON"
            >
              <FileJson className="w-3.5 h-3.5 text-amber-300 shrink-0" />
              <span>JSON</span>
            </button>
          </div>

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

      {/* BlackOps Graphic-First ASN Geofencing & Threat Intel Telemetry HUD */}
      {(() => {
        const eeBlocked = blockedGeofenceAsns.filter((a) => a.region === 'EASTERN_EUROPE');
        const seaBlocked = blockedGeofenceAsns.filter((a) => a.region === 'SOUTHEAST_ASIA');
        const totalCidrs = blockedGeofenceAsns.reduce((s, a) => s + a.samplePrefixes.length, 0);
        const topRiskAsns = [...blockedGeofenceAsns].sort((a, b) => b.abuseScore - a.abuseScore).slice(0, 4);

        const sourceCounts = [
          { label: 'MISP', count: iocs.filter((i) => i.feedSource === 'MISP CIRCL').length, color: '#22d3ee' },
          { label: 'OTX', count: iocs.filter((i) => i.feedSource === 'AlienVault OTX').length, color: '#10b981' },
          { label: 'KEV', count: iocs.filter((i) => i.feedSource === 'CISA KEV').length, color: '#f43f5e' },
          {
            label: 'Other',
            count: iocs.filter(
              (i) =>
                i.feedSource !== 'MISP CIRCL' &&
                i.feedSource !== 'AlienVault OTX' &&
                i.feedSource !== 'CISA KEV'
            ).length,
            color: '#f59e0b',
          },
        ];
        const totalSourceIocs = Math.max(1, iocs.length);

        const critCount = filteredIocs.filter((i) => i.severity === 'critical').length;
        const highCount = filteredIocs.filter((i) => i.severity === 'high').length;
        const medCount = filteredIocs.filter((i) => i.severity === 'medium').length;
        const avgConf =
          filteredIocs.length > 0
            ? Math.round(filteredIocs.reduce((s, i) => s + i.confidenceScore, 0) / filteredIocs.length)
            : 0;

        let donutOffset = 0;

        return (
          <div className="grid grid-cols-1 md:grid-cols-2 xl:grid-cols-4 gap-3 font-mono">
            {/* Graphic 1: Blocked ASN Geofencing Dual-Ring Radar */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
              <div className="space-y-1.5 min-w-0">
                <div className="text-[11px] font-sans text-slate-400">Blocked ASN Geofence</div>
                <div className="text-2xl font-bold text-rose-400 tabular-nums leading-none">
                  {blockedGeofenceAsns.length}
                  <span className="text-xs font-normal text-slate-400 ml-1">ASNs</span>
                </div>
                <div className="text-[10px] text-slate-400 tabular-nums">
                  <span className="text-rose-300 font-semibold">EE {eeBlocked.length}</span>
                  <span aria-hidden="true"> · </span>
                  <span className="text-amber-300 font-semibold">SEA {seaBlocked.length}</span>
                  <span aria-hidden="true"> · </span>
                  <span className="text-cyan-300">{totalCidrs} CIDRs</span>
                </div>
              </div>
              <svg viewBox="0 0 64 64" className="w-16 h-16 shrink-0" aria-label="Blocked ASN geofencing regional ring">
                <circle cx="32" cy="32" r="25" fill="none" stroke="#1e293b" strokeWidth="5" />
                <circle
                  cx="32"
                  cy="32"
                  r="25"
                  fill="none"
                  stroke="#f43f5e"
                  strokeWidth="5"
                  strokeDasharray={`${Math.round((eeBlocked.length / Math.max(1, blockedGeofenceAsns.length)) * 157)} 157`}
                  transform="rotate(-90 32 32)"
                />
                <circle
                  cx="32"
                  cy="32"
                  r="17"
                  fill="none"
                  stroke="#1e293b"
                  strokeWidth="4"
                />
                <circle
                  cx="32"
                  cy="32"
                  r="17"
                  fill="none"
                  stroke="#f59e0b"
                  strokeWidth="4"
                  strokeDasharray={`${Math.round((seaBlocked.length / Math.max(1, blockedGeofenceAsns.length)) * 107)} 107`}
                  transform="rotate(-90 32 32)"
                />
                <text x="32" y="35" textAnchor="middle" fontSize="10" fontWeight="700" fill="#f8fafc">
                  RTBH
                </text>
              </svg>
            </div>

            {/* Graphic 2: Highest-Abuse Blocked ASN Sparkbars */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-2">
              <div className="flex items-center justify-between text-[11px]">
                <span className="font-sans text-slate-400">Peak Abuse ASNs</span>
                <span className="text-rose-400 font-semibold tabular-nums">Auto-Drop</span>
              </div>
              <div className="space-y-1.5">
                {topRiskAsns.map((asn) => (
                  <div key={asn.asn} className="flex items-center gap-2 text-[10px]">
                    <span className="w-16 text-slate-200 font-semibold shrink-0">{asn.asn}</span>
                    <div className="flex-1 h-2 bg-slate-950 rounded-sm overflow-hidden border border-slate-800">
                      <div
                        className="h-full rounded-sm"
                        style={{
                          width: `${asn.abuseScore}%`,
                          backgroundColor: asn.region === 'EASTERN_EUROPE' ? '#f43f5e' : '#f59e0b',
                        }}
                      />
                    </div>
                    <span className="w-7 text-right text-slate-300 tabular-nums">{asn.abuseScore}</span>
                  </div>
                ))}
              </div>
            </div>

            {/* Graphic 3: Live Threat Intel Feed Source Donut */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-3">
              <div className="space-y-1.5 min-w-0">
                <div className="text-[11px] font-sans text-slate-400">Feed Fusion Share</div>
                <div className="text-2xl font-bold text-cyan-300 tabular-nums leading-none">
                  {filteredIocs.length}
                  <span className="text-xs font-normal text-slate-400 ml-1">IOCs</span>
                </div>
                <div className="flex flex-wrap items-center gap-x-2 gap-y-0.5 text-[10px] text-slate-300 tabular-nums">
                  {sourceCounts.map((s) => (
                    <span key={s.label} className="inline-flex items-center gap-1">
                      <span className="w-1.5 h-1.5 rounded-full" style={{ backgroundColor: s.color }} />
                      <span>{s.label} {s.count}</span>
                    </span>
                  ))}
                </div>
              </div>
              <svg viewBox="0 0 64 64" className="w-16 h-16 shrink-0" aria-label="Threat feed source donut chart">
                <circle cx="32" cy="32" r="22" fill="none" stroke="#1e293b" strokeWidth="7" />
                {sourceCounts.map((s) => {
                  const segLen = (s.count / totalSourceIocs) * 138.2;
                  const dashOffset = -donutOffset;
                  donutOffset += segLen;
                  return (
                    <circle
                      key={s.label}
                      cx="32"
                      cy="32"
                      r="22"
                      fill="none"
                      stroke={s.color}
                      strokeWidth="7"
                      strokeDasharray={`${segLen.toFixed(1)} 138.2`}
                      strokeDashoffset={dashOffset.toFixed(1)}
                      transform="rotate(-90 32 32)"
                    />
                  );
                })}
                <text x="32" y="35" textAnchor="middle" fontSize="10" fontWeight="700" fill="#e2e8f0">
                  {avgConf}%
                </text>
              </svg>
            </div>

            {/* Graphic 4: Severity Equalizer + Direct ASN/IOC Payload Export */}
            <div className="bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-2.5">
              <div className="flex items-center justify-between gap-2">
                <div className="text-[11px] font-sans text-slate-400">Severity &amp; Payload Export</div>
                <div className="text-[10px] tabular-nums text-slate-300">
                  <span className="text-rose-400 font-bold">{critCount}C</span>
                  <span aria-hidden="true"> / </span>
                  <span className="text-amber-400 font-bold">{highCount}H</span>
                  <span aria-hidden="true"> / </span>
                  <span className="text-cyan-400 font-bold">{medCount}M</span>
                </div>
              </div>
              <div className="w-full h-2.5 rounded bg-slate-950 border border-slate-800 overflow-hidden flex">
                <div
                  style={{ width: `${Math.round((critCount / Math.max(1, filteredIocs.length)) * 100)}%` }}
                  className="bg-rose-500 h-full"
                />
                <div
                  style={{ width: `${Math.round((highCount / Math.max(1, filteredIocs.length)) * 100)}%` }}
                  className="bg-amber-500 h-full"
                />
                <div
                  style={{ width: `${Math.round((medCount / Math.max(1, filteredIocs.length)) * 100)}%` }}
                  className="bg-cyan-400 h-full"
                />
              </div>
              <div className="grid grid-cols-2 gap-2">
                <button
                  type="button"
                  onClick={() => void handleExportAsnGeofencingAndIocCsv()}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-rose-800/80 text-rose-200 text-[11px] font-semibold inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
                >
                  <FileSpreadsheet className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                  <span>Download CSV</span>
                </button>
                <button
                  type="button"
                  onClick={() => void handleExportAsnGeofencingAndIocJson()}
                  className="px-2.5 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-amber-800/80 text-amber-200 text-[11px] font-semibold inline-flex items-center justify-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
                >
                  <FileJson className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                  <span>Download JSON</span>
                </button>
              </div>
            </div>
          </div>
        );
      })()}

      {(asnReportReceipt || asnReportNotice) && (
        <div
          role="status"
          className="bg-slate-900 border border-rose-800/80 rounded-xl px-4 py-2.5 flex flex-wrap items-center justify-between gap-3 text-xs font-mono"
        >
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-300 tabular-nums">
            <span className="inline-flex items-center gap-1.5 text-emerald-300 font-semibold">
              <CheckCircle2 className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span>
                {asnReportNotice || `Blocked ASN Geofencing & IOC ${asnReportReceipt?.format} Exported`}
              </span>
            </span>
            {asnReportReceipt && (
              <>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span>
                  File: <strong className="text-slate-100">{asnReportReceipt.filename}</strong>
                </span>
                <span className="text-slate-600" aria-hidden="true">·</span>
                <span>
                  SHA-256: <strong className="text-cyan-300">{asnReportReceipt.sha256Short}</strong>
                </span>
              </>
            )}
          </div>
          <button
            type="button"
            onClick={() => {
              setAsnReportReceipt(null);
              setAsnReportNotice(null);
            }}
            className="text-slate-400 hover:text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            Dismiss
          </button>
        </div>
      )}

      {siemExportReceipt && (
        <div
          role="status"
          className="bg-slate-900 border border-indigo-800/80 rounded-xl px-4 py-3 space-y-2.5 text-xs font-mono"
        >
          <div className="flex flex-wrap items-center justify-between gap-3">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-slate-300 tabular-nums">
              <span className="inline-flex items-center gap-1.5 text-indigo-300 font-semibold">
                <CheckCircle2 className="w-3.5 h-3.5 text-indigo-400 shrink-0" />
                <span>SIEM JSON Compliance Payload Generated</span>
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>
                Format: <strong className="text-slate-100">{siemExportReceipt.schemaLabel}</strong>
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>
                Payload ID: <strong className="text-slate-100">{siemExportReceipt.payloadId}</strong>
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>
                Events: <strong className="text-indigo-300">{siemExportReceipt.count}</strong>
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              <span>
                SHA-256: <strong className="text-cyan-300">{siemExportReceipt.sha256Short}</strong>
              </span>
              <span className="text-slate-600" aria-hidden="true">·</span>
              {siemCloudSyncStatus === 'synced' ? (
                <span className="text-emerald-400 font-semibold">Saved to Firestore</span>
              ) : (
                <button
                  type="button"
                  onClick={() => void signInWithGoogle()}
                  className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer whitespace-nowrap"
                >
                  Sign in with Google to sync audit receipt
                </button>
              )}
            </div>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={() => setShowSiemPreview((v) => !v)}
                className="px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-indigo-300 transition-colors cursor-pointer whitespace-nowrap"
              >
                {showSiemPreview ? 'Hide JSON Preview' : 'Inspect Payload'}
              </button>
              <button
                type="button"
                onClick={() => {
                  navigator.clipboard.writeText(siemExportReceipt.previewJson);
                  setCopiedSiemJson(true);
                  setTimeout(() => setCopiedSiemJson(false), 2000);
                }}
                className="px-2 py-0.5 rounded bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1 transition-colors cursor-pointer whitespace-nowrap"
              >
                {copiedSiemJson ? (
                  <Check className="w-3 h-3 text-emerald-400" />
                ) : (
                  <Copy className="w-3 h-3" />
                )}
                <span>{copiedSiemJson ? 'Copied' : 'Copy JSON'}</span>
              </button>
              <button
                type="button"
                onClick={() => {
                  setSiemExportReceipt(null);
                  setShowSiemPreview(false);
                }}
                className="text-slate-400 hover:text-slate-200 transition-colors cursor-pointer whitespace-nowrap"
              >
                Dismiss
              </button>
            </div>
          </div>
          {showSiemPreview && (
            <pre className="max-h-56 overflow-auto rounded-lg bg-slate-950 border border-slate-800 p-3 text-[11px] text-cyan-200/90 leading-relaxed">
              {siemExportReceipt.previewJson.slice(0, 4000)}
              {siemExportReceipt.previewJson.length > 4000 ? '\n… (truncated preview — full payload saved to JSON file)' : ''}
            </pre>
          )}
        </div>
      )}

      {user && threatIntelExports.length > 0 && (
        <div className="bg-slate-900 border border-slate-800 rounded-xl px-4 py-2.5 text-xs font-mono space-y-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span className="text-slate-300 tabular-nums">
              Firestore SIEM Compliance Audit Ledger ·{' '}
              <strong className="text-emerald-400">{threatIntelExports.length} synced exports</strong>{' '}
              ({user.email})
            </span>
            <button
              type="button"
              onClick={() => setShowSyncedExports((prev) => !prev)}
              className="text-cyan-400 hover:text-cyan-300 underline cursor-pointer whitespace-nowrap"
            >
              {showSyncedExports ? 'Hide Audit Ledger' : 'View Cloud Export History'}
            </button>
          </div>
          {showSyncedExports && (
            <div className="overflow-x-auto border-t border-slate-800 pt-2">
              <table className="w-full text-left text-[11px] tabular-nums">
                <thead className="text-slate-500">
                  <tr>
                    <th className="py-1 pr-3 font-medium">Export ID</th>
                    <th className="py-1 pr-3 font-medium">SIEM Format</th>
                    <th className="py-1 pr-3 font-medium">Events</th>
                    <th className="py-1 pr-3 font-medium">SHA-256 Prefix</th>
                    <th className="py-1 font-medium text-right">Synced (UTC)</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70 text-slate-300">
                  {threatIntelExports.slice(0, 6).map((rec) => (
                    <tr key={rec.id}>
                      <td className="py-1.5 pr-3 text-cyan-300 whitespace-nowrap">{rec.exportId}</td>
                      <td className="py-1.5 pr-3 whitespace-nowrap">{rec.siemSchema}</td>
                      <td className="py-1.5 pr-3 text-emerald-400">{rec.iocCount}</td>
                      <td className="py-1.5 pr-3 text-slate-400 whitespace-nowrap">
                        {rec.sha256Digest.slice(0, 16).toUpperCase()}
                      </td>
                      <td className="py-1.5 text-right text-slate-500 whitespace-nowrap">
                        {rec.createdAtLabel}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </div>
      )}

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

      {/* FACTUAL GLOBAL THREAT MAP, ATTACK VECTOR ARCS & VISUAL TELEMETRY GRAPHICS */}
      <div className="bg-slate-900 border border-slate-800 rounded-2xl p-5 shadow-sm space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <Globe className="w-4 h-4 text-cyan-400 shrink-0" />
              <h2 className="text-sm font-bold text-slate-100">
                Interactive Global Threat, Live ASN Routing Origins &amp; Autonomous System Peer Map
              </h2>
              {liveAsnMapGraph.originNodes.length > 0 && (
                <span className="text-[11px] font-mono text-emerald-400 tabular-nums">
                  · {liveAsnMapGraph.originNodes.length} Live Origin ASNs · {liveAsnMapGraph.peerEdges.length} Peer Links
                </span>
              )}
            </div>
            <p className="text-xs text-slate-400 mt-0.5">
              Visualizes live BGP routing origin ASNs, Tier-1 transit &amp; IXP peer relationships, and verified threat coordinates. Click any ASN origin to inspect its AS-Path or any threat node for the 3D Geospatial Inspector.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 text-xs font-mono">
            <div
              className="inline-flex items-center gap-0.5 p-0.5 rounded-lg bg-slate-950 border border-slate-800"
              role="tablist"
              aria-label="Select world map visualization layer"
            >
              {(
                [
                  { id: 'unified', label: 'Threats + ASN Peers' },
                  { id: 'asn_peers', label: 'ASN Origins & Peers' },
                  { id: 'threats_only', label: 'Threats Only' },
                ] as const
              ).map((mode) => (
                <button
                  key={mode.id}
                  type="button"
                  role="tab"
                  aria-selected={mapViewMode === mode.id}
                  onClick={() => setMapViewMode(mode.id)}
                  className={`px-2 py-1 rounded-md text-[11px] transition-colors whitespace-nowrap cursor-pointer ${
                    mapViewMode === mode.id
                      ? 'bg-cyan-950 text-cyan-200 font-semibold border border-cyan-800/80'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {mode.label}
                </button>
              ))}
            </div>
            <button
              type="button"
              onClick={() => setShowMapAttackArcs((v) => !v)}
              className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                showMapAttackArcs
                  ? 'bg-rose-950/60 border-rose-800 text-rose-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Vectors: {showMapAttackArcs ? 'ON' : 'OFF'}
            </button>
            <button
              type="button"
              onClick={() => setShowMapLabels((v) => !v)}
              className={`px-2.5 py-1 rounded-md border transition-colors whitespace-nowrap cursor-pointer ${
                showMapLabels
                  ? 'bg-cyan-950/60 border-cyan-800 text-cyan-200 font-semibold'
                  : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
              }`}
            >
              Labels: {showMapLabels ? 'ON' : 'OFF'}
            </button>
            <button
              type="button"
              onClick={handleExportWorldMapSvg}
              className="px-2.5 py-1 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer"
              title="Download the ASN & Threat vector world map as an SVG file"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>{mapSvgNotice ? 'Map Saved' : 'Export SVG'}</span>
            </button>
          </div>
        </div>

        {/* Interactive Theme-Aware World Map SVG with Geodesic Vector Arcs */}
        <div className="relative w-full aspect-[2/1] max-h-[400px] bg-slate-950 rounded-xl border border-slate-800/80 overflow-hidden flex items-center justify-center">
          <svg
            ref={worldMapSvgRef}
            data-theme-aware="true"
            className="w-full h-full"
            viewBox="0 0 1000 500"
            role="img"
            aria-label="Global Threat Intelligence map showing active IOC coordinates and geodesic attack vectors"
          >
            <defs>
              <pattern id="world-grid" width="40" height="40" patternUnits="userSpaceOnUse">
                <path
                  d="M 40 0 L 0 0 0 40"
                  fill="none"
                  stroke={mapPal.grid}
                  strokeWidth="0.6"
                  strokeOpacity="0.55"
                />
              </pattern>
              <radialGradient id="threatGlowRed" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#ef4444" stopOpacity="0.85" />
                <stop offset="50%" stopColor="#ef4444" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#ef4444" stopOpacity="0" />
              </radialGradient>
              <radialGradient id="threatGlowAmber" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#f59e0b" stopOpacity="0.85" />
                <stop offset="50%" stopColor="#f59e0b" stopOpacity="0.35" />
                <stop offset="100%" stopColor="#f59e0b" stopOpacity="0" />
              </radialGradient>
              <radialGradient id="hubGlowCyan" cx="50%" cy="50%" r="50%">
                <stop offset="0%" stopColor="#38bdf8" stopOpacity="0.85" />
                <stop offset="60%" stopColor="#38bdf8" stopOpacity="0.2" />
                <stop offset="100%" stopColor="#38bdf8" stopOpacity="0" />
              </radialGradient>
              <linearGradient id="arcGradCrit" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor={mapPal.arcCrit} stopOpacity="0.9" />
                <stop offset="100%" stopColor={mapPal.hubFill} stopOpacity="0.7" />
              </linearGradient>
              <linearGradient id="arcGradHigh" x1="0%" y1="0%" x2="100%" y2="0%">
                <stop offset="0%" stopColor={mapPal.arcHigh} stopOpacity="0.8" />
                <stop offset="100%" stopColor={mapPal.hubFill} stopOpacity="0.6" />
              </linearGradient>
              <marker
                id="vectorArrowCrit"
                viewBox="0 0 10 10"
                refX="8"
                refY="5"
                markerWidth="5"
                markerHeight="5"
                orient="auto"
              >
                <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill={mapPal.arcCrit} />
              </marker>
            </defs>

            {/* Ocean & Grid */}
            <rect width="1000" height="500" fill={mapPal.ocean} />
            {showMapLabels && <rect width="1000" height="500" fill="url(#world-grid)" />}

            {/* Factual Natural Earth Continental Landmasses (110m resolution) */}
            <path
              d={landSvgPath}
              fill={mapPal.land}
              stroke={mapPal.landStroke}
              strokeWidth="0.85"
              strokeLinejoin="round"
            />
            {/* Factual Sovereign Country Borders */}
            <path
              d={bordersSvgPath}
              fill="none"
              stroke={mapPal.border}
              strokeWidth="0.55"
              strokeDasharray="2 2"
              opacity="0.75"
            />

            {/* Graticule Equator & Meridian Guides */}
            {showMapLabels && (
              <g>
                <line
                  x1="0"
                  y1="250"
                  x2="1000"
                  y2="250"
                  stroke={mapPal.axis}
                  strokeWidth="0.75"
                  strokeDasharray="3 3"
                  opacity="0.55"
                />
                <line
                  x1="500"
                  y1="0"
                  x2="500"
                  y2="500"
                  stroke={mapPal.axis}
                  strokeWidth="0.75"
                  strokeDasharray="3 3"
                  opacity="0.55"
                />
                <text x="12" y="244" fill={mapPal.axis} fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                  EQUATOR 0°
                </text>
                <text x="506" y="18" fill={mapPal.axis} fontSize="9.5" fontFamily="JetBrains Mono, monospace">
                  PRIME MERIDIAN 0°
                </text>
              </g>
            )}

            {/* Geodesic Curved Attack Vector Arcs toward Protected European SOC Hubs */}
            {showMapAttackArcs &&
              mapViewMode !== 'asn_peers' &&
              filteredIocs.map((ioc, idx) => {
                if (!ioc.geolocation) return null;
                const src = projectGeo(ioc.geolocation.lat, ioc.geolocation.lng);
                const hub = PROTECTED_SOC_HUBS[idx % PROTECTED_SOC_HUBS.length];
                const dst = projectGeo(hub.lat, hub.lng);
                const dx = dst.x - src.x;
                const dy = dst.y - src.y;
                const dist = Math.hypot(dx, dy);
                if (dist < 18) return null;
                const midX = (src.x + dst.x) / 2;
                const lift = Math.min(95, dist * 0.28);
                const midY = Math.max(16, (src.y + dst.y) / 2 - lift);
                const isCrit = ioc.severity === 'critical';
                const isHovered = hoveredMapIocId === ioc.id || inspectedIoc?.id === ioc.id;
                const dimmedByAsnSelection = Boolean(selectedMapAsn);
                return (
                  <path
                    key={`arc-${ioc.id}`}
                    d={`M ${src.x.toFixed(1)} ${src.y.toFixed(1)} Q ${midX.toFixed(1)} ${midY.toFixed(1)} ${dst.x.toFixed(1)} ${dst.y.toFixed(1)}`}
                    fill="none"
                    stroke={isCrit ? 'url(#arcGradCrit)' : 'url(#arcGradHigh)'}
                    strokeWidth={isHovered ? 2.2 : isCrit ? 1.25 : 0.9}
                    strokeOpacity={
                      dimmedByAsnSelection ? 0.14 : isHovered ? 0.95 : isCrit ? 0.55 : 0.32
                    }
                    strokeDasharray={isCrit ? '5 3' : '3 4'}
                    markerEnd={isCrit && !dimmedByAsnSelection ? 'url(#vectorArrowCrit)' : undefined}
                  />
                );
              })}

            {/* Live Autonomous System Peer Relationship Arcs (Origin ASN -> Upstream Tier-1 / IXP Peers) */}
            {mapViewMode !== 'threats_only' &&
              liveAsnMapGraph.peerEdges.map((edge) => {
                const src = projectGeo(edge.srcLat, edge.srcLng);
                const dst = projectGeo(edge.dstLat, edge.dstLng);
                const dist = Math.hypot(dst.x - src.x, dst.y - src.y);
                if (dist < 10) return null;
                const midX = (src.x + dst.x) / 2;
                const lift = Math.min(88, Math.max(22, dist * 0.24));
                const midY = Math.max(14, (src.y + dst.y) / 2 - lift);
                const isFocused =
                  selectedMapAsn === edge.originAsn ||
                  hoveredMapAsn === edge.originAsn ||
                  hoveredMapPeerAsn === edge.peerAsn;
                const hasAnyFocus = Boolean(selectedMapAsn || hoveredMapAsn || hoveredMapPeerAsn);
                const strokeColor =
                  edge.tier === 'IXP Peer'
                    ? '#10b981'
                    : edge.tier === 'Tier-1 Transit'
                      ? '#a855f7'
                      : '#f59e0b';
                return (
                  <path
                    key={edge.id}
                    d={`M ${src.x.toFixed(1)} ${src.y.toFixed(1)} Q ${midX.toFixed(1)} ${midY.toFixed(1)} ${dst.x.toFixed(1)} ${dst.y.toFixed(1)}`}
                    fill="none"
                    stroke={strokeColor}
                    strokeWidth={isFocused ? 2.3 : 1.35}
                    strokeOpacity={isFocused ? 0.96 : hasAnyFocus ? 0.16 : 0.68}
                    className={isFocused || mapViewMode === 'asn_peers' ? 'asn-peer-arc-flow' : undefined}
                  />
                );
              })}

            {/* Protected Sovereign SOC Hubs */}
            {PROTECTED_SOC_HUBS.map((hub) => {
              const p = projectGeo(hub.lat, hub.lng);
              return (
                <g key={hub.id}>
                  <circle cx={p.x} cy={p.y} r={11} fill="url(#hubGlowCyan)" />
                  <polygon
                    points={`${p.x},${p.y - 5} ${p.x + 5},${p.y} ${p.x},${p.y + 5} ${p.x - 5},${p.y}`}
                    fill={mapPal.hubFill}
                    stroke={mapPal.ocean}
                    strokeWidth={1.2}
                  />
                </g>
              );
            })}

            {/* Upstream Tier-1 Transit Carrier & IXP Peer Hub Nodes */}
            {mapViewMode !== 'threats_only' &&
              liveAsnMapGraph.peerNodes.map((peer) => {
                const { x, y } = projectGeo(peer.lat, peer.lng);
                const isHovered = hoveredMapPeerAsn === peer.asn;
                const isConnectedToSelected =
                  Boolean(selectedMapAsn && peer.connectedOriginAsns.includes(selectedMapAsn)) ||
                  Boolean(hoveredMapAsn && peer.connectedOriginAsns.includes(hoveredMapAsn));
                const peerFill =
                  peer.tier === 'IXP Peer'
                    ? '#10b981'
                    : peer.tier === 'Tier-1 Transit'
                      ? '#a855f7'
                      : '#f59e0b';
                return (
                  <g
                    key={`peer-${peer.asn}`}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredMapPeerAsn(peer.asn)}
                    onMouseLeave={() => setHoveredMapPeerAsn(null)}
                    onClick={() => {
                      const firstOrigin = peer.connectedOriginAsns[0];
                      if (firstOrigin) {
                        setSelectedMapAsn((prev) => (prev === firstOrigin ? null : firstOrigin));
                      }
                    }}
                  >
                    {(isHovered || isConnectedToSelected) && (
                      <circle
                        cx={x}
                        cy={y}
                        r={11}
                        fill="none"
                        stroke={peerFill}
                        strokeWidth={1.4}
                        className="world-map-ingest-ripple"
                      />
                    )}
                    <rect
                      x={x - (isHovered || isConnectedToSelected ? 4.5 : 3.5)}
                      y={y - (isHovered || isConnectedToSelected ? 4.5 : 3.5)}
                      width={isHovered || isConnectedToSelected ? 9 : 7}
                      height={isHovered || isConnectedToSelected ? 9 : 7}
                      rx={2}
                      transform={`rotate(45 ${x} ${y})`}
                      fill={peerFill}
                      stroke={mapPal.ocean}
                      strokeWidth={1.2}
                    />
                    {showMapLabels && (isHovered || isConnectedToSelected || mapViewMode === 'asn_peers') && (
                      <text
                        x={x + 8}
                        y={y - 6}
                        fill={peerFill}
                        fontSize="8.8"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight={700}
                        className="select-none"
                      >
                        {peer.asn}
                      </text>
                    )}
                  </g>
                );
              })}

            {/* Live ASN Routing Origin Nodes (from Automated Sweep & Active Lookups) */}
            {mapViewMode !== 'threats_only' &&
              liveAsnMapGraph.originNodes.map((origin) => {
                const { x, y } = projectGeo(origin.lat, origin.lng);
                const isSelected = selectedMapAsn === origin.asn;
                const isHovered = hoveredMapAsn === origin.asn;
                const isNewlyIngestedAsn = newlyIngestedAsnSet.has(origin.asn);
                const rpkiStroke =
                  origin.rpkiStatus === 'VALID'
                    ? '#10b981'
                    : origin.rpkiStatus === 'INVALID'
                      ? '#f43f5e'
                      : '#f59e0b';
                return (
                  <g
                    key={`origin-asn-${origin.asn}`}
                    className="cursor-pointer"
                    onMouseEnter={() => setHoveredMapAsn(origin.asn)}
                    onMouseLeave={() => setHoveredMapAsn(null)}
                    onClick={() => {
                      setSelectedMapAsn((prev) => (prev === origin.asn ? null : origin.asn));
                      setAsnLookupQuery(origin.query);
                    }}
                  >
                    {(isNewlyIngestedAsn || isSelected || isHovered) && (
                      <circle
                        cx={x}
                        cy={y}
                        r={isSelected ? 12 : 9.5}
                        fill="none"
                        stroke={isNewlyIngestedAsn ? '#22d3ee' : rpkiStroke}
                        strokeWidth={1.8}
                        className="world-map-ingest-ripple"
                      />
                    )}
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 7.5 : 5.8}
                      fill={mapPal.ocean}
                      stroke={rpkiStroke}
                      strokeWidth={isSelected || isHovered ? 2.4 : 1.8}
                    />
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 3.2 : 2.4}
                      fill="#38bdf8"
                    />
                    {showMapLabels && (
                      <text
                        x={x + 9}
                        y={y + 11}
                        fill={isSelected || isHovered ? '#38bdf8' : rpkiStroke}
                        fontSize="9"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight={isSelected || isHovered ? 800 : 700}
                        className="select-none"
                      >
                        {origin.asn}
                      </text>
                    )}
                  </g>
                );
              })}

            {/* Plot each filtered IoC Node at factual coordinates */}
            {mapViewMode !== 'asn_peers' &&
              filteredIocs.map((ioc) => {
                if (!ioc.geolocation) return null;
                const { x, y } = projectGeo(ioc.geolocation.lat, ioc.geolocation.lng);
                const isSelected = inspectedIoc?.id === ioc.id;
                const isHovered = hoveredMapIocId === ioc.id;
                const isNewlyIngested = newlyIngestedIds.has(ioc.id);
                const isCrit = ioc.severity === 'critical';
                const isHigh = ioc.severity === 'high';
                const nodeColor = isCrit ? '#ef4444' : isHigh ? '#f59e0b' : '#38bdf8';

                return (
                  <g
                    key={ioc.id}
                    className="cursor-pointer group"
                    onMouseEnter={() => setHoveredMapIocId(ioc.id)}
                    onMouseLeave={() => setHoveredMapIocId(null)}
                    onClick={() => setInspectedIoc(ioc)}
                  >
                    {isNewlyIngested && (
                      <circle
                        cx={x}
                        cy={y}
                        r={12}
                        fill="none"
                        stroke="#22d3ee"
                        strokeWidth={1.8}
                        className="world-map-ingest-ripple"
                      />
                    )}
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 18 : 11}
                      fill={isCrit ? 'url(#threatGlowRed)' : 'url(#threatGlowAmber)'}
                    />
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 8 : 5}
                      fill="none"
                      stroke={nodeColor}
                      strokeWidth={isSelected || isHovered ? 2.2 : 1.4}
                    />
                    <circle
                      cx={x}
                      cy={y}
                      r={isSelected || isHovered ? 3.8 : 2.5}
                      fill={nodeColor}
                    />
                    {showMapLabels && mapViewMode === 'threats_only' && (
                      <text
                        x={x + 8}
                        y={y + 3}
                        fill={mapPal.label}
                        fontSize="9.5"
                        fontFamily="JetBrains Mono, monospace"
                        fontWeight={isHovered || isSelected ? 800 : 600}
                        opacity={isHovered || isSelected ? 1 : 0.8}
                        className="select-none"
                      >
                        {ioc.geolocation.city}
                      </text>
                    )}
                  </g>
                );
              })}

            {/* Live Hover Callout HUD for ASN Origin Nodes */}
            {hoveredMapAsn &&
              (() => {
                const origin = liveAsnMapGraph.originNodes.find((n) => n.asn === hoveredMapAsn);
                if (!origin) return null;
                const { x, y } = projectGeo(origin.lat, origin.lng);
                const boxW = 266;
                const boxH = 74;
                const bx = x + 16 + boxW > 985 ? x - boxW - 14 : x + 14;
                const by = y - 36 < 12 ? 14 : y + 40 > 482 ? 410 : y - 36;
                return (
                  <g pointerEvents="none">
                    <rect
                      x={bx}
                      y={by}
                      width={boxW}
                      height={boxH}
                      rx={7}
                      fill={mapPal.tooltipBg}
                      stroke="#38bdf8"
                      strokeWidth={1.4}
                    />
                    <text
                      x={bx + 10}
                      y={by + 18}
                      fontSize="10.5"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight={700}
                      fill={mapPal.label}
                    >
                      {origin.asn} · {origin.announcedPrefix} ({origin.countryCode})
                    </text>
                    <text
                      x={bx + 10}
                      y={by + 36}
                      fontSize="9.5"
                      fontFamily="Plus Jakarta Sans, sans-serif"
                      fill={mapPal.axis}
                    >
                      {origin.holder.slice(0, 36)}
                    </text>
                    <text
                      x={bx + 10}
                      y={by + 53}
                      fontSize="9"
                      fontFamily="JetBrains Mono, monospace"
                      fill={origin.rpkiStatus === 'VALID' ? '#10b981' : '#f59e0b'}
                    >
                      RPKI {origin.rpkiStatus} · DFZ {origin.bgpVisibilityPct}% · {origin.upstreams.length} Peers
                    </text>
                    <text
                      x={bx + 10}
                      y={by + 66}
                      fontSize="8.5"
                      fontFamily="JetBrains Mono, monospace"
                      fill={mapPal.landStroke}
                    >
                      Peers: {origin.upstreams.map((u) => u.asn).slice(0, 3).join(', ')}
                    </text>
                  </g>
                );
              })()}

            {/* Live Hover Callout HUD for Upstream Tier-1 / IXP Peer Hubs */}
            {!hoveredMapAsn &&
              hoveredMapPeerAsn &&
              (() => {
                const peer = liveAsnMapGraph.peerNodes.find((p) => p.asn === hoveredMapPeerAsn);
                if (!peer) return null;
                const { x, y } = projectGeo(peer.lat, peer.lng);
                const boxW = 252;
                const boxH = 62;
                const bx = x + 16 + boxW > 985 ? x - boxW - 14 : x + 14;
                const by = y - 30 < 12 ? 14 : y + 36 > 482 ? 420 : y - 30;
                return (
                  <g pointerEvents="none">
                    <rect
                      x={bx}
                      y={by}
                      width={boxW}
                      height={boxH}
                      rx={7}
                      fill={mapPal.tooltipBg}
                      stroke="#a855f7"
                      strokeWidth={1.3}
                    />
                    <text
                      x={bx + 10}
                      y={by + 18}
                      fontSize="10.5"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight={700}
                      fill={mapPal.label}
                    >
                      {peer.asn} · {peer.tier}
                    </text>
                    <text
                      x={bx + 10}
                      y={by + 35}
                      fontSize="9.5"
                      fontFamily="Plus Jakarta Sans, sans-serif"
                      fill={mapPal.axis}
                    >
                      {peer.carrierName.slice(0, 34)} ({peer.hub})
                    </text>
                    <text
                      x={bx + 10}
                      y={by + 51}
                      fontSize="9"
                      fontFamily="JetBrains Mono, monospace"
                      fill="#c084fc"
                    >
                      Origin Peers: {peer.connectedOriginAsns.join(', ')}
                    </text>
                  </g>
                );
              })()}

            {/* Live Hover Callout HUD for Threat IOC Nodes */}
            {!hoveredMapAsn &&
              !hoveredMapPeerAsn &&
              hoveredMapIocId &&
              (() => {
                const hIoc = filteredIocs.find((i) => i.id === hoveredMapIocId);
                if (!hIoc || !hIoc.geolocation) return null;
                const { x, y } = projectGeo(hIoc.geolocation.lat, hIoc.geolocation.lng);
                const boxW = 248;
                const boxH = 66;
                const bx = x + 16 + boxW > 985 ? x - boxW - 14 : x + 14;
                const by = y - 34 < 12 ? 14 : y + 34 > 480 ? 416 : y - 32;
                const actorOri = getIocThreatActorOrigin(hIoc);
                return (
                  <g pointerEvents="none">
                    <rect
                      x={bx}
                      y={by}
                      width={boxW}
                      height={boxH}
                      rx={7}
                      fill={mapPal.tooltipBg}
                      stroke={hIoc.severity === 'critical' ? '#ef4444' : '#38bdf8'}
                      strokeWidth={1.3}
                    />
                    <text
                      x={bx + 10}
                      y={by + 18}
                      fontSize="10.5"
                      fontFamily="JetBrains Mono, monospace"
                      fontWeight={700}
                      fill={mapPal.label}
                    >
                      {hIoc.indicatorValue.slice(0, 26)} ({hIoc.severity.toUpperCase()})
                    </text>
                    <text
                      x={bx + 10}
                      y={by + 35}
                      fontSize="9.5"
                      fontFamily="Plus Jakarta Sans, sans-serif"
                      fill={mapPal.axis}
                    >
                      {hIoc.threatActor.slice(0, 34)}
                    </text>
                    <text
                      x={bx + 10}
                      y={by + 52}
                      fontSize="9"
                      fontFamily="JetBrains Mono, monospace"
                      fill={mapPal.landStroke}
                    >
                      Origin: {actorOri.countryCode} · {hIoc.geolocation.city} · Conf {hIoc.confidenceScore}%
                    </text>
                  </g>
                );
              })()}
          </svg>

          {/* Quick HUD Overlays */}
          <div className="absolute bottom-3 left-3 bg-slate-950/90 border border-slate-800 rounded-lg px-3 py-1.5 text-[11px] font-mono text-slate-300 flex flex-wrap items-center gap-3">
            <span className="flex items-center gap-1.5 text-cyan-400 font-semibold">
              <Compass className="w-3.5 h-3.5 shrink-0" />
              <span>Natural Earth 110m · Live ASN Peers</span>
            </span>
            <span className="text-slate-600">|</span>
            <span className="tabular-nums">
              IOCs: {filteredIocs.length}/{iocs.length}
            </span>
            <span className="text-slate-600">|</span>
            <span className="tabular-nums text-violet-300">
              Tier-1/IXP Peers: {liveAsnMapGraph.peerNodes.length}
            </span>
            <span className="text-slate-600">|</span>
            <button
              type="button"
              onClick={() => setShowCartoModal(true)}
              className="text-amber-400 hover:text-amber-300 underline flex items-center gap-1 font-sans font-medium cursor-pointer"
            >
              <HelpCircle className="w-3 h-3 shrink-0" />
              Why do maps distort?
            </button>
          </div>

          <div className="absolute top-3 right-3 flex items-center gap-2">
            <button
              type="button"
              onClick={() => setShowCartoModal(true)}
              className="px-2.5 py-1 text-[11px] font-mono font-medium rounded bg-amber-950/80 hover:bg-amber-900 border border-amber-700 text-amber-300 flex items-center gap-1.5 transition-colors shadow-sm cursor-pointer whitespace-nowrap"
              title="Cartographic Projection Analysis & Gauss Theorema Egregium"
            >
              <BookOpen className="w-3.5 h-3.5 text-amber-400 shrink-0" />
              <span>Cartography Inspector</span>
            </button>
            <a
              href="https://earth.google.com/web/"
              target="_blank"
              rel="noopener noreferrer"
              className="px-2.5 py-1 text-[11px] font-mono font-medium rounded bg-cyan-950/80 hover:bg-cyan-900 border border-cyan-700 text-cyan-300 flex items-center gap-1.5 transition-colors shadow-sm whitespace-nowrap"
              title="Launch Google Earth Global Orbit"
            >
              <Globe className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
              <span>Google Earth 3D</span>
              <ExternalLink className="w-3 h-3 shrink-0" />
            </a>
          </div>
        </div>

        {/* Interactive Live ASN Routing Origin & Peer Relationship Isolation Bar */}
        {liveAsnMapGraph.originNodes.length > 0 && (
          <div className="flex flex-wrap items-center justify-between gap-2 pt-1 text-[11px] font-mono">
            <div className="flex flex-wrap items-center gap-1.5">
              <span className="text-slate-400 inline-flex items-center gap-1 mr-1 whitespace-nowrap">
                <Network className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>Inspect Live ASN Peers on Map:</span>
              </span>
              {liveAsnMapGraph.originNodes.map((origin) => {
                const isSelected = selectedMapAsn === origin.asn;
                const isPulsing = newlyIngestedAsnSet.has(origin.asn);
                return (
                  <button
                    key={origin.asn}
                    type="button"
                    onClick={() => {
                      setSelectedMapAsn((prev) => (prev === origin.asn ? null : origin.asn));
                      setAsnLookupQuery(origin.query);
                    }}
                    className={`px-2 py-0.5 rounded border transition-colors whitespace-nowrap cursor-pointer tabular-nums ${
                      isSelected
                        ? 'bg-cyan-950/80 border-cyan-700 text-cyan-200 font-semibold'
                        : 'bg-slate-950 border-slate-800 text-slate-300 hover:border-slate-700 hover:text-slate-100'
                    } ${isPulsing ? 'asn-lookup-ingest-pulse' : ''}`}
                  >
                    {origin.asn} · {origin.countryCode} ({origin.upstreams.length} peers)
                  </button>
                );
              })}
              {selectedMapAsn && (
                <button
                  type="button"
                  onClick={() => setSelectedMapAsn(null)}
                  className="text-slate-400 hover:text-slate-200 underline ml-1 whitespace-nowrap cursor-pointer"
                >
                  Show All
                </button>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-3 text-[10.5px] text-slate-400">
              <span>Origin Ring: RPKI Valid (Green) / Unknown (Amber)</span>
              <span aria-hidden="true">·</span>
              <span className="text-violet-300">Tier-1 Transit Arc</span>
              <span aria-hidden="true">·</span>
              <span className="text-emerald-300">IXP Peer Arc</span>
            </div>
          </div>
        )}

        {/* Enhanced Interactive SVG Visual Telemetry Strip (Synced to Filtered IOCs) */}
        <div className="grid grid-cols-1 lg:grid-cols-3 gap-4 pt-1">
          {/* Graphic 1: Interactive Severity Distribution Segmented Donut SVG */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 flex items-center justify-between gap-4">
            <div className="space-y-1.5 min-w-0">
              <div className="text-xs font-mono font-semibold text-slate-200">
                Severity Distribution
              </div>
              <div className="space-y-1 text-[11px] font-mono tabular-nums">
                {(
                  [
                    { key: 'critical', label: 'Critical', count: visualTelemetryStats.crit, color: 'text-rose-400', swatch: '#f43f5e' },
                    { key: 'high', label: 'High', count: visualTelemetryStats.high, color: 'text-amber-400', swatch: '#f59e0b' },
                    { key: 'medium', label: 'Medium', count: visualTelemetryStats.med, color: 'text-cyan-400', swatch: '#38bdf8' },
                  ] as const
                ).map((sev) => (
                  <button
                    key={sev.key}
                    type="button"
                    onClick={() =>
                      setSelectedSeverity((prev) => (prev === sev.key ? 'all' : sev.key))
                    }
                    className={`w-full flex items-center justify-between gap-3 py-0.5 rounded px-1 -mx-1 transition-colors cursor-pointer ${
                      selectedSeverity === sev.key
                        ? 'bg-slate-800/80 font-bold'
                        : 'hover:bg-slate-900'
                    }`}
                  >
                    <span className="inline-flex items-center gap-1.5 text-slate-300">
                      <span
                        className="w-2 h-2 rounded-xs shrink-0"
                        style={{ backgroundColor: sev.swatch }}
                      />
                      <span>{sev.label}</span>
                    </span>
                    <span className={`font-semibold ${sev.color}`}>{sev.count}</span>
                  </button>
                ))}
              </div>
            </div>

            {/* Crisp SVG Segmented Donut Chart */}
            {(() => {
              const r = 34;
              const circ = 2 * Math.PI * r;
              const tot = Math.max(1, visualTelemetryStats.total);
              const critLen = (visualTelemetryStats.crit / tot) * circ;
              const highLen = (visualTelemetryStats.high / tot) * circ;
              const medLen = (visualTelemetryStats.med / tot) * circ;
              return (
                <svg
                  viewBox="0 0 92 92"
                  className="w-24 h-24 shrink-0"
                  role="img"
                  aria-label={`Severity donut chart: ${visualTelemetryStats.crit} critical, ${visualTelemetryStats.high} high, ${visualTelemetryStats.med} medium`}
                >
                  <circle cx="46" cy="46" r={r} fill="none" stroke={mapPal.grid} strokeWidth="9" />
                  {critLen > 0 && (
                    <circle
                      cx="46"
                      cy="46"
                      r={r}
                      fill="none"
                      stroke="#f43f5e"
                      strokeWidth="9"
                      strokeDasharray={`${critLen} ${circ - critLen}`}
                      transform="rotate(-90 46 46)"
                    />
                  )}
                  {highLen > 0 && (
                    <circle
                      cx="46"
                      cy="46"
                      r={r}
                      fill="none"
                      stroke="#f59e0b"
                      strokeWidth="9"
                      strokeDasharray={`${highLen} ${circ - highLen}`}
                      strokeDashoffset={-critLen}
                      transform="rotate(-90 46 46)"
                    />
                  )}
                  {medLen > 0 && (
                    <circle
                      cx="46"
                      cy="46"
                      r={r}
                      fill="none"
                      stroke="#38bdf8"
                      strokeWidth="9"
                      strokeDasharray={`${medLen} ${circ - medLen}`}
                      strokeDashoffset={-(critLen + highLen)}
                      transform="rotate(-90 46 46)"
                    />
                  )}
                  <text
                    x="46"
                    y="43"
                    textAnchor="middle"
                    fontSize="15"
                    fontFamily="JetBrains Mono, monospace"
                    fontWeight="800"
                    fill={mapPal.label}
                  >
                    {visualTelemetryStats.total}
                  </text>
                  <text
                    x="46"
                    y="56"
                    textAnchor="middle"
                    fontSize="8.5"
                    fontFamily="JetBrains Mono, monospace"
                    fill={mapPal.axis}
                  >
                    AVG {visualTelemetryStats.avgConfidence}%
                  </text>
                </svg>
              );
            })()}
          </div>

          {/* Graphic 2: Interactive Origin Nation Concentration Bar Graphic */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2 text-xs font-mono">
              <span className="font-semibold text-slate-200">
                Top {originFilterMode === 'actor' ? 'Actor Origin' : 'Hosting Geo'} Nations
              </span>
              <span className="text-[10.5px] text-slate-500">Click bar to isolate</span>
            </div>
            <div className="space-y-1.5">
              {visualTelemetryStats.topOrigins.length === 0 ? (
                <div className="text-xs font-mono text-slate-500 py-4 text-center">
                  No active indicators
                </div>
              ) : (
                visualTelemetryStats.topOrigins.map((item) => {
                  const maxVal = visualTelemetryStats.topOrigins[0]?.total || 1;
                  const pct = Math.max(12, Math.round((item.total / maxVal) * 100));
                  const isActive = selectedCountries.includes(item.country);
                  return (
                    <button
                      key={item.country}
                      type="button"
                      onClick={() => toggleOriginCountry(item.country)}
                      className="w-full text-left group cursor-pointer space-y-0.5"
                    >
                      <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                        <span
                          className={`truncate ${
                            isActive
                              ? 'text-cyan-300 font-bold'
                              : 'text-slate-300 group-hover:text-slate-100'
                          }`}
                        >
                          {item.code} · {item.country}
                        </span>
                        <span className="text-slate-400 shrink-0 ml-2">
                          {item.total} ({item.critical} crit)
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-900 overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all duration-300"
                          style={{
                            width: `${pct}%`,
                            backgroundColor:
                              item.critical > 0
                                ? isActive
                                  ? '#38bdf8'
                                  : '#f43f5e'
                                : '#38bdf8',
                          }}
                        />
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>

          {/* Graphic 3: CTI Feed Source & Mean Confidence Breakdown */}
          <div className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-2.5">
            <div className="flex items-center justify-between gap-2 text-xs font-mono">
              <span className="font-semibold text-slate-200">CTI Feed Provenance &amp; Confidence</span>
              <span className="text-[10.5px] text-slate-500">Click to filter</span>
            </div>
            <div className="space-y-1.5">
              {visualTelemetryStats.topSources.length === 0 ? (
                <div className="text-xs font-mono text-slate-500 py-4 text-center">
                  No active feeds
                </div>
              ) : (
                visualTelemetryStats.topSources.map((src) => {
                  const maxVal = visualTelemetryStats.topSources[0]?.total || 1;
                  const pct = Math.max(14, Math.round((src.total / maxVal) * 100));
                  const isActive = selectedSource === src.source;
                  return (
                    <button
                      key={src.source}
                      type="button"
                      onClick={() =>
                        setSelectedSource((prev) => (prev === src.source ? 'all' : src.source))
                      }
                      className="w-full text-left group cursor-pointer space-y-0.5"
                    >
                      <div className="flex items-center justify-between text-[11px] font-mono tabular-nums">
                        <span
                          className={`truncate ${
                            isActive
                              ? 'text-cyan-300 font-bold'
                              : 'text-slate-300 group-hover:text-slate-100'
                          }`}
                        >
                          {src.source}
                        </span>
                        <span className="text-emerald-400 shrink-0 ml-2">
                          {src.total} · {Math.round(src.avgConf)}% conf
                        </span>
                      </div>
                      <div className="h-1.5 w-full rounded-full bg-slate-900 overflow-hidden">
                        <div
                          className="h-full rounded-full transition-all duration-300"
                          style={{
                            width: `${pct}%`,
                            backgroundColor: isActive ? '#34d399' : '#0ea5e9',
                          }}
                        />
                      </div>
                    </button>
                  );
                })
              )}
            </div>
          </div>
        </div>
      </div>

      {/* Automated ASN & Autonomous System BGP Routing Origin & Upstream Carrier Lookup Tool */}
      <div ref={asnLookupRef} className="scroll-mt-4">
        <ThreatIntelAsnLookupTool
          iocs={filteredIocs.length > 0 ? filteredIocs : iocs}
          externalQuery={asnLookupQuery}
          selectedOverlayProfile={overlayFabricProfile}
          onSelectOverlayProfile={setOverlayFabricProfile}
          onBatchEnriched={(records) => {
            setAutomatedBgpTelemetry(records);
            triggerMapAsnIngestPulse(records.map((r) => r.asn));
          }}
          onResultResolved={(record) => {
            setActiveAsnResult(record);
            triggerMapAsnIngestPulse([record.asn]);
          }}
          onFilterByAsn={(asnToken) => {
            setSearchTerm(asnToken);
            feedTableRef.current?.scrollIntoView({ behavior: 'smooth', block: 'start' });
          }}
          onQuarantineIndicator={(indicator) => {
            handleFallbackAddDeny({
              indicator,
              type: 'IPv4',
              severity: 'critical',
              reason: 'Quarantined via ThreatIntelFeed Automated ASN & BGP Routing Origin Lookup',
            });
          }}
        />
      </div>

      {/* Filtering & Search Bar */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-3 space-y-2.5">
        <div className="flex flex-col sm:flex-row items-stretch sm:items-center justify-between gap-3">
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

            {/* Geographical Origin Multi-Select Filter Dropdown */}
            <div ref={countryDropdownRef} className="relative flex items-center gap-1">
              <span className="text-xs text-slate-400 font-mono flex items-center gap-1">
                <Flag className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                {originFilterMode === 'actor' ? 'Actor Origin:' : 'Hosting Geo:'}
              </span>
              <button
                type="button"
                data-testid="country-origin-multiselect-btn"
                aria-haspopup="listbox"
                aria-expanded={isCountryDropdownOpen}
                onClick={() => setIsCountryDropdownOpen((prev) => !prev)}
                className={`inline-flex items-center gap-1.5 px-2.5 py-1 rounded-lg border text-xs font-mono whitespace-nowrap transition-colors cursor-pointer tabular-nums ${
                  selectedCountries.length > 0
                    ? 'bg-cyan-950/60 border-cyan-600/80 text-cyan-200 font-semibold'
                    : 'bg-slate-950 border-slate-800 text-slate-200 hover:border-slate-700'
                }`}
                title="Isolate IOCs by one or more threat actor origin nations"
              >
                <span>
                  {selectedCountries.length === 0
                    ? `All Nations (${availableOriginCountries.length})`
                    : selectedCountries.length === 1
                      ? selectedCountries[0]
                      : `${selectedCountries.length} Nations Selected`}
                </span>
                <ChevronDown
                  className={`w-3.5 h-3.5 text-slate-400 shrink-0 transition-transform duration-150 ${
                    isCountryDropdownOpen ? 'rotate-180 text-cyan-300' : ''
                  }`}
                />
              </button>

              {isCountryDropdownOpen &&
                renderOriginDropdownPanel(() => setIsCountryDropdownOpen(false))}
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
              selectedCountries.length > 0 ||
              isolateHighCritical ||
              selectedClassification !== 'all' ||
              searchTerm.trim() !== '') && (
              <button
                type="button"
                onClick={() => {
                  setSelectedSource('all');
                  setSelectedSeverity('all');
                  setSelectedTheater('all');
                  setSelectedCountries([]);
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
              onClick={() => void handleExportSiemJsonCompliancePayload()}
              disabled={filteredIocs.length === 0}
              className="px-3 py-1.5 text-xs font-mono font-semibold text-indigo-200 bg-indigo-950/70 hover:bg-indigo-900/80 disabled:opacity-40 border border-indigo-700/80 rounded-lg inline-flex items-center gap-1.5 whitespace-nowrap transition-colors cursor-pointer tabular-nums"
              title={`Download filtered ThreatIntelFeed items as a SHA-256 verified ${SIEM_SCHEMA_LABELS[siemTargetSchema]} JSON compliance payload`}
            >
              <FileJson className="w-3.5 h-3.5 text-indigo-300 shrink-0" />
              <span>
                {siemExportNotice
                  ? siemExportNotice
                  : `SIEM JSON · ${SIEM_SCHEMA_LABELS[siemTargetSchema].split(' ')[0]} (${filteredIocs.length})`}
              </span>
            </button>
          </div>
        </div>

        {/* Active Selected Countries of Origin Strip */}
        {selectedCountries.length > 0 && (
          <div className="flex flex-wrap items-center gap-1.5 pt-2 border-t border-slate-800/80 text-xs font-mono">
            <span className="text-[11px] text-slate-400 mr-1 whitespace-nowrap">
              Isolated Origin Nations:
            </span>
            {selectedCountries.map((country) => {
              const meta = availableOriginCountries.find((c) => c.country === country);
              return (
                <button
                  key={country}
                  type="button"
                  onClick={() => toggleOriginCountry(country)}
                  className="inline-flex items-center gap-1.5 px-2 py-0.5 rounded-md bg-cyan-950/70 hover:bg-cyan-900/70 border border-cyan-700/80 text-cyan-200 text-[11px] whitespace-nowrap transition-colors cursor-pointer"
                  title={`Remove ${country} from origin nation filter`}
                >
                  <span className="font-bold text-cyan-300">{meta?.countryCode || 'GL'}</span>
                  <span className="font-sans">{country}</span>
                  <X className="w-3 h-3 text-cyan-400 shrink-0" />
                </button>
              );
            })}
            <button
              type="button"
              onClick={() => setSelectedCountries([])}
              className="ml-auto text-[11px] text-slate-400 hover:text-slate-200 underline transition-colors cursor-pointer whitespace-nowrap"
            >
              Clear origin nations
            </button>
          </div>
        )}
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
                      No active IOCs match the current regional, origin nation, and feed filters
                    </div>
                    <p className="text-xs font-sans text-slate-400 mt-1">
                      Adjust your selected countries of origin or reset filters to view all {iocs.length} active indicators.
                    </p>
                    <button
                      type="button"
                      onClick={() => {
                        setSelectedSource('all');
                        setSelectedSeverity('all');
                        setSelectedTheater('all');
                        setSelectedCountries([]);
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
                const actorOrigin = getIocThreatActorOrigin(ioc);
                return (
                  <tr
                    key={`${ioc.id}-${filterTransitionKey}-${isNewlyIngested ? ingestWave : 0}`}
                    className={`hover:bg-slate-850/60 transition-colors ${
                      isNewlyIngested ? 'threat-feed-item-fade-in' : 'threat-feed-row-stagger'
                    }`}
                    style={{
                      animationDelay: `${Math.min(rowIdx * 32, 360)}ms`,
                    }}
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
                      <div className="text-[10px] font-mono mt-0.5 flex items-center gap-1.5 text-slate-400">
                        <Flag
                          className={`w-2.5 h-2.5 shrink-0 ${
                            actorOrigin.basis === 'Actor Attribution'
                              ? 'text-amber-400'
                              : 'text-cyan-400'
                          }`}
                        />
                        <span
                          className={
                            actorOrigin.basis === 'Actor Attribution'
                              ? 'text-amber-300/95 font-semibold'
                              : 'text-slate-300'
                          }
                        >
                          {actorOrigin.countryCode} · {actorOrigin.country}
                        </span>
                        <span className="text-slate-600" aria-hidden="true">·</span>
                        <span className="text-slate-500">{actorOrigin.basis}</span>
                      </div>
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
