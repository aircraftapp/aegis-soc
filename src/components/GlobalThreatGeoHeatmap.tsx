import React, { useEffect, useRef, useState, useMemo } from 'react';
import * as d3 from 'd3';
import * as THREE from 'three';
import { OrbitControls } from 'three/examples/jsm/controls/OrbitControls.js';
import { 
  Globe, 
  ShieldAlert, 
  Radio, 
  Filter, 
  MapPin, 
  Gauge, 
  Activity, 
  Layers, 
  RotateCw, 
  Crosshair, 
  Zap, 
  Maximize2, 
  Minimize2,
  ExternalLink,
  ChevronRight,
  TrendingUp,
  Cpu,
  Eye,
  Skull,
  Flame,
  Bug,
  ZoomIn,
  ZoomOut,
  RotateCcw,
  Compass,
  AlertCircle,
  AlertTriangle,
  Terminal,
  FileCode,
  ShieldCheck,
  HelpCircle,
  Info,
  ChevronDown,
  ChevronUp,
  Check,
  BookOpen,
  X,
  Satellite,
  Anchor,
  Wifi,
  Waves,
  Server,
  Ticket,
  Plus,
  CheckCircle2
} from 'lucide-react';
import { TelemetryEvent } from '../types/security';
import {
  useFirebase,
  SupportPriority,
  SupportTier,
  SupportTicketStatus,
} from '../context/FirebaseContext';
import { 
  factualWorldLand, 
  factualCountryBorders, 
  factualCountries,
  getFactualCoastlineSegments, 
  getFactualBorderSegments, 
  generateFactualLandDots,
  MAP_PROJECTION_PROFILES, 
  GEOGRAPHIC_FACTUALITY_EXPLANATION,
  getCountryMetadata,
  SovereignCountryMeta
} from '../utils/geoCartography';
import { GoogleMapsThreatView } from './GoogleMapsThreatView';
import { 
  GLOBAL_SUBSEA_CABLES, 
  GLOBAL_SATELLITE_FLEET, 
  SATELLITE_CYBER_VULNERABILITIES, 
  CRITICAL_EDGE_NODES,
  GLOBAL_SATELLITE_JAMMING_ZONES,
  GLOBAL_SEISMIC_FAULT_ZONES,
  SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC,
  MAJOR_INFRASTRUCTURE_STATIONS,
  CriticalInfrastructureNode,
  SubmarineCable,
  SatelliteAsset,
  SatelliteVulnerability,
  SatelliteVulnerabilityZone,
  SeismicFaultZone,
  SubseaCableSegment,
  MajorInfrastructureStation
} from '../utils/satelliteSubseaInfrastructure';
import {
  MULTI_GIGABIT_ENCRYPTED_TUNNELS,
  TOTAL_ENCRYPTED_TUNNEL_GBPS,
} from '../data/encryptedTunnelCorridors';

// Threat Point Interface
export interface GeoThreatPoint {
  id: string;
  name: string;
  country: string;
  countryCode: string;
  lat: number;
  lng: number;
  blockedCount: number;
  velocityPps: number;
  riskScore: number; // 0 to 100
  threatDensity: number; // incidents / km²
  historicalFrequencyIdx: number; // 0 - 10
  severity: 'critical' | 'high' | 'medium' | 'low';
  aptGroup: string;
  cveRefs: string[];
  asn: string;
  primaryTarget: string;
  targetCoords: { lat: number; lng: number };
  primaryVector: string;
  recentIp: string;
}

// CVE Exploit Density Overlay Interface
export interface CveExploitOverlayItem {
  id: string;
  cveId: string;
  vulnTitle: string;
  vendorProduct: string;
  locationName: string;
  country: string;
  lat: number;
  lng: number;
  cvssScore: number;
  epssPercentile: number; // 0 - 100
  inTheWildExploited: boolean;
  activeAttackingIps: number;
  exploitType: string;
  remediationGuidance: string;
}

// Dark-Web Telemetry Indicator Interface
export interface DarkWebIndicatorItem {
  id: string;
  title: string;
  sourceType: 'BreachForums' | 'Ransomware DLS' | 'Telegram Channel' | 'Exploit.in' | 'TOR Onion Relays';
  threatActorHandle: string;
  locationName: string;
  country: string;
  lat: number;
  lng: number;
  chatterVolumeScore: number; // 0 - 100
  compromisedAssetsCount: number;
  leakTimestamp: string;
  summary: string;
  sampleLeakPreview: string;
  recommendedAction: string;
}

export const ACCURATE_CTI_THREAT_LOCATIONS: GeoThreatPoint[] = [
  {
    id: 'geo-1',
    name: 'Frankfurt Core IXP',
    country: 'Germany',
    countryCode: 'DE',
    lat: 50.1109,
    lng: 8.6821,
    blockedCount: 4210,
    velocityPps: 2450,
    riskScore: 94,
    threatDensity: 88.2,
    historicalFrequencyIdx: 9.4,
    severity: 'critical',
    aptGroup: 'APT28 (Fancy Bear)',
    cveRefs: ['CVE-2024-3400', 'CVE-2023-38606'],
    asn: 'AS51167 (Contabo GmbH)',
    primaryTarget: 'FreeBSD dummynet & Core DB',
    targetCoords: { lat: 38.9072, lng: -77.0369 },
    primaryVector: 'C2 Jittered TLS Beaconing & Kerberos Injection',
    recentIp: '185.220.101.5',
  },
  {
    id: 'geo-2',
    name: 'Ashburn Transit Hub',
    country: 'United States',
    countryCode: 'US',
    lat: 39.0438,
    lng: -77.4874,
    blockedCount: 8940,
    velocityPps: 4890,
    riskScore: 91,
    threatDensity: 94.5,
    historicalFrequencyIdx: 9.8,
    severity: 'critical',
    aptGroup: 'Volt Typhoon Proxy Hive',
    cveRefs: ['CVE-2024-21887', 'CVE-2024-21893'],
    asn: 'AS7018 (AT&T Global Transit)',
    primaryTarget: 'OpenBSD PF Perimeter',
    targetCoords: { lat: 51.5074, lng: -0.1278 },
    primaryVector: 'Stateful SYN Flood & Table Exhaustion',
    recentIp: '198.51.100.187',
  },
  {
    id: 'geo-3',
    name: 'Amsterdam Tor Demarcation',
    country: 'Netherlands',
    countryCode: 'NL',
    lat: 52.3676,
    lng: 4.9041,
    blockedCount: 5120,
    velocityPps: 1820,
    riskScore: 86,
    threatDensity: 79.1,
    historicalFrequencyIdx: 8.7,
    severity: 'high',
    aptGroup: 'Sandworm (Unit 74455)',
    cveRefs: ['CVE-2024-27198', 'CVE-2023-46805'],
    asn: 'AS60781 (LeaseWeb Transit)',
    primaryTarget: 'Hirschmann Tofino OT SCADA',
    targetCoords: { lat: 48.1351, lng: 11.5820 },
    primaryVector: 'Modbus FC05 Write Coils Probe',
    recentIp: '194.26.29.112',
  },
  {
    id: 'geo-4',
    name: 'Singapore Maritime Gateway',
    country: 'Singapore',
    countryCode: 'SG',
    lat: 1.3521,
    lng: 103.8198,
    blockedCount: 3410,
    velocityPps: 1190,
    riskScore: 68,
    threatDensity: 61.4,
    historicalFrequencyIdx: 6.9,
    severity: 'medium',
    aptGroup: 'Lazarus Group (Andariel)',
    cveRefs: ['CVE-2023-48795', 'CVE-2024-23897'],
    asn: 'AS4657 (StarHub Maritime)',
    primaryTarget: 'Cisco Firepower Snort3',
    targetCoords: { lat: 35.6762, lng: 139.6503 },
    primaryVector: 'DNP3 ICS Outstation Scan',
    recentIp: '103.151.125.9',
  },
  {
    id: 'geo-5',
    name: 'Tokyo Kanto Transit',
    country: 'Japan',
    countryCode: 'JP',
    lat: 35.6762,
    lng: 139.6503,
    blockedCount: 1840,
    velocityPps: 760,
    riskScore: 52,
    threatDensity: 42.0,
    historicalFrequencyIdx: 4.9,
    severity: 'medium',
    aptGroup: 'BlackTech (Palmerworm)',
    cveRefs: ['CVE-2023-3519', 'CVE-2024-1086'],
    asn: 'AS2516 (KDDI Corporation)',
    primaryTarget: 'Linux eBPF Ingress Node',
    targetCoords: { lat: 37.7749, lng: -122.4194 },
    primaryVector: 'Distributed SSH Key Spray',
    recentIp: '203.0.113.88',
  },
  {
    id: 'geo-6',
    name: 'São Paulo Exchange',
    country: 'Brazil',
    countryCode: 'BR',
    lat: -23.5505,
    lng: -46.6333,
    blockedCount: 2190,
    velocityPps: 940,
    riskScore: 76,
    threatDensity: 71.8,
    historicalFrequencyIdx: 7.6,
    severity: 'high',
    aptGroup: 'FIN7 (Carbanak Syndicate)',
    cveRefs: ['CVE-2024-21413', 'CVE-2023-38831'],
    asn: 'AS28573 (Claro Brasil BGP)',
    primaryTarget: 'FortiGate Rugged 70F',
    targetCoords: { lat: 25.7617, lng: -80.1918 },
    primaryVector: 'OPC UA Unauthorized Session Attempt',
    recentIp: '177.18.210.4',
  },
  {
    id: 'geo-7',
    name: 'London Canary Gateway',
    country: 'United Kingdom',
    countryCode: 'GB',
    lat: 51.5074,
    lng: -0.1278,
    blockedCount: 2950,
    velocityPps: 1350,
    riskScore: 72,
    threatDensity: 66.3,
    historicalFrequencyIdx: 7.2,
    severity: 'medium',
    aptGroup: 'Cozy Bear (APT29)',
    cveRefs: ['CVE-2024-3094', 'CVE-2024-21762'],
    asn: 'AS2856 (BT Global Telecom)',
    primaryTarget: 'Palo Alto PA-5450 Enclave',
    targetCoords: { lat: 40.7128, lng: -74.0060 },
    primaryVector: 'Cobalt Strike Malleable C2 Beacon',
    recentIp: '185.190.141.2',
  },
  {
    id: 'geo-8',
    name: 'Sydney Pacific Landing',
    country: 'Australia',
    countryCode: 'AU',
    lat: -33.8688,
    lng: 151.2093,
    blockedCount: 1120,
    velocityPps: 430,
    riskScore: 38,
    threatDensity: 29.5,
    historicalFrequencyIdx: 3.4,
    severity: 'low',
    aptGroup: 'UNC1151 Ghostwriter',
    cveRefs: ['CVE-2023-22515', 'CVE-2024-0204'],
    asn: 'AS1221 (Telstra Global)',
    primaryTarget: 'OpenBSD pflog0 Sensor',
    targetCoords: { lat: 1.3521, lng: 103.8198 },
    primaryVector: 'Reconnaissance Ephemeral Port Sweep',
    recentIp: '139.130.4.5',
  },
  {
    id: 'geo-9',
    name: 'Reykjavik Subsea Link',
    country: 'Iceland',
    countryCode: 'IS',
    lat: 64.1466,
    lng: -21.9426,
    blockedCount: 780,
    velocityPps: 290,
    riskScore: 42,
    threatDensity: 31.0,
    historicalFrequencyIdx: 3.8,
    severity: 'low',
    aptGroup: 'Turla (Waterbug)',
    cveRefs: ['CVE-2023-36884'],
    asn: 'AS6677 (Iceland Telecom)',
    primaryTarget: 'FreeBSD IPFW Edge',
    targetCoords: { lat: 51.5074, lng: -0.1278 },
    primaryVector: 'Satellite Hijacking / BGP Route Leak',
    recentIp: '82.221.139.8',
  },
  {
    id: 'geo-10',
    name: 'Seoul Digital Media City',
    country: 'South Korea',
    countryCode: 'KR',
    lat: 37.5665,
    lng: 126.9780,
    blockedCount: 3890,
    velocityPps: 2110,
    riskScore: 89,
    threatDensity: 84.6,
    historicalFrequencyIdx: 9.1,
    severity: 'critical',
    aptGroup: 'Kimsuky (Thallium)',
    cveRefs: ['CVE-2024-27198', 'CVE-2024-21410'],
    asn: 'AS4766 (Korea Telecom)',
    primaryTarget: 'Siemens SCALANCE S615',
    targetCoords: { lat: 35.6762, lng: 139.6503 },
    primaryVector: 'Supply Chain Kernel Backdoor Insertion',
    recentIp: '175.207.29.41',
  }
];

export interface CrossBorderVectorStream {
  id: string;
  streamType: 'DDOS_SURGE' | 'BGP_ROUTE_LEAK';
  label: string;
  originCity: string;
  originCountry: string;
  originLat: number;
  originLng: number;
  targetCity: string;
  targetCountry: string;
  targetLat: number;
  targetLng: number;
  originAsn: string;
  targetAsn: string;
  volumeGbps?: number;
  packetRateMpps?: number;
  leakedPrefix?: string;
  rpkiStatus?: 'INVALID' | 'NOT_FOUND' | 'VALID';
  vectorSignature: string;
  mitigationAction: string;
  severity: 'critical' | 'high';
  particleCount: number;
  durationSec: number;
}

export const CROSS_BORDER_DDOS_BGP_STREAMS: CrossBorderVectorStream[] = [
  {
    id: 'stream-ddos-1',
    streamType: 'DDOS_SURGE',
    label: 'Trans-Atlantic SYN / QUIC Flood',
    originCity: 'Ashburn',
    originCountry: 'US',
    originLat: 39.0438,
    originLng: -77.4874,
    targetCity: 'London',
    targetCountry: 'GB',
    targetLat: 51.5074,
    targetLng: -0.1278,
    originAsn: 'AS7018',
    targetAsn: 'AS2856',
    volumeGbps: 184.6,
    packetRateMpps: 31.4,
    vectorSignature: 'QUIC Initial + TCP SYN Reflection',
    mitigationAction: 'eBPF XDP 84ns Drop Ring Active',
    severity: 'critical',
    particleCount: 5,
    durationSec: 2.2,
  },
  {
    id: 'stream-ddos-2',
    streamType: 'DDOS_SURGE',
    label: 'Central EU UDP Amplification Burst',
    originCity: 'Frankfurt',
    originCountry: 'DE',
    originLat: 50.1109,
    originLng: 8.6821,
    targetCity: 'Paris',
    targetCountry: 'FR',
    targetLat: 48.8566,
    targetLng: 2.3522,
    originAsn: 'AS51167',
    targetAsn: 'AS65100',
    volumeGbps: 142.8,
    packetRateMpps: 24.9,
    vectorSignature: 'CLDAP / Memcached UDP/11211',
    mitigationAction: 'OpenBSD PF Scrub + Anycast ECMP',
    severity: 'critical',
    particleCount: 5,
    durationSec: 1.9,
  },
  {
    id: 'stream-ddos-3',
    streamType: 'DDOS_SURGE',
    label: 'East Asia HTTP/2 Rapid Reset Wave',
    originCity: 'Seoul',
    originCountry: 'KR',
    originLat: 37.5665,
    originLng: 126.978,
    targetCity: 'Tokyo',
    targetCountry: 'JP',
    targetLat: 35.6762,
    targetLng: 139.6503,
    originAsn: 'AS4766',
    targetAsn: 'AS2516',
    volumeGbps: 96.4,
    packetRateMpps: 18.2,
    vectorSignature: 'CVE-2023-44487 HTTP/2 RST_STREAM',
    mitigationAction: 'SmartNIC TCAM Rate Limiter',
    severity: 'high',
    particleCount: 4,
    durationSec: 2.4,
  },
  {
    id: 'stream-ddos-4',
    streamType: 'DDOS_SURGE',
    label: 'LATAM-to-NA DNS Anycast Flood',
    originCity: 'São Paulo',
    originCountry: 'BR',
    originLat: -23.5505,
    originLng: -46.6333,
    targetCity: 'Miami',
    targetCountry: 'US',
    targetLat: 25.7617,
    targetLng: -80.1918,
    originAsn: 'AS28573',
    targetAsn: 'AS13335',
    volumeGbps: 68.2,
    packetRateMpps: 12.7,
    vectorSignature: 'DNSSEC ANY Query Amplification',
    mitigationAction: 'FreeBSD dummynet + RRL Active',
    severity: 'high',
    particleCount: 4,
    durationSec: 2.8,
  },
  {
    id: 'stream-ddos-5',
    streamType: 'DDOS_SURGE',
    label: 'APAC-to-US Volumetric GRE Surge',
    originCity: 'Tokyo',
    originCountry: 'JP',
    originLat: 35.6762,
    originLng: 139.6503,
    targetCity: 'San Francisco',
    targetCountry: 'US',
    targetLat: 37.7749,
    targetLng: -122.4194,
    originAsn: 'AS2516',
    targetAsn: 'AS15169',
    volumeGbps: 112.5,
    packetRateMpps: 19.6,
    vectorSignature: 'Malformed GRE + Fragmentation Flood',
    mitigationAction: 'XDP_DROP + RFC 7999 RTBH',
    severity: 'critical',
    particleCount: 5,
    durationSec: 2.6,
  },
  {
    id: 'stream-bgp-1',
    streamType: 'BGP_ROUTE_LEAK',
    label: 'North Atlantic RPKI-Invalid Prefix Leak',
    originCity: 'Reykjavik',
    originCountry: 'IS',
    originLat: 64.1466,
    originLng: -21.9426,
    targetCity: 'London',
    targetCountry: 'GB',
    targetLat: 51.5074,
    targetLng: -0.1278,
    originAsn: 'AS6677',
    targetAsn: 'AS2856',
    leakedPrefix: '198.51.100.0/24',
    rpkiStatus: 'INVALID',
    vectorSignature: 'RFC 7908 Type-1 Lateral Peer Route Leak',
    mitigationAction: 'rpki-client ROA Reject · BFD Drain',
    severity: 'critical',
    particleCount: 4,
    durationSec: 3.1,
  },
  {
    id: 'stream-bgp-2',
    streamType: 'BGP_ROUTE_LEAK',
    label: 'Amsterdam-Frankfurt AS-Path Hijack',
    originCity: 'Amsterdam',
    originCountry: 'NL',
    originLat: 52.3676,
    originLng: 4.9041,
    targetCity: 'Frankfurt',
    targetCountry: 'DE',
    targetLat: 50.1109,
    targetLng: 8.6821,
    originAsn: 'AS60781',
    targetAsn: 'AS3320',
    leakedPrefix: '203.0.113.0/24',
    rpkiStatus: 'INVALID',
    vectorSignature: 'More-Specific /24 Sub-Prefix Hijack',
    mitigationAction: 'OpenBGPD Max-Prefix + ROA Drop',
    severity: 'critical',
    particleCount: 4,
    durationSec: 2.7,
  },
  {
    id: 'stream-bgp-3',
    streamType: 'BGP_ROUTE_LEAK',
    label: 'SEA-to-Oceania Valley-Free Violation',
    originCity: 'Singapore',
    originCountry: 'SG',
    originLat: 1.3521,
    originLng: 103.8198,
    targetCity: 'Sydney',
    targetCountry: 'AU',
    targetLat: -33.8688,
    targetLng: 151.2093,
    originAsn: 'AS4657',
    targetAsn: 'AS1221',
    leakedPrefix: '192.0.2.0/24',
    rpkiStatus: 'INVALID',
    vectorSignature: 'RFC 9234 OTC Role Mismatch Leak',
    mitigationAction: 'BGP Only-to-Customer Filter Applied',
    severity: 'high',
    particleCount: 3,
    durationSec: 3.4,
  },
  {
    id: 'stream-bgp-4',
    streamType: 'BGP_ROUTE_LEAK',
    label: 'Trans-European Transit Route Leak',
    originCity: 'Frankfurt',
    originCountry: 'DE',
    originLat: 50.1109,
    originLng: 8.6821,
    targetCity: 'Ashburn',
    targetCountry: 'US',
    targetLat: 39.0438,
    targetLng: -77.4874,
    originAsn: 'AS51167',
    targetAsn: 'AS7018',
    leakedPrefix: '198.18.42.0/23',
    rpkiStatus: 'NOT_FOUND',
    vectorSignature: 'Unauthenticated AS-SET Re-Origination',
    mitigationAction: 'IRR Prefix-List Strict Dampening',
    severity: 'high',
    particleCount: 3,
    durationSec: 3.6,
  },
];

// Real-Time CVE Exploit Density Overlay Dataset
export const REALTIME_CVE_EXPLOITS: CveExploitOverlayItem[] = [
  {
    id: 'cve-item-1',
    cveId: 'CVE-2024-3400',
    vulnTitle: 'Palo Alto PAN-OS GlobalProtect Command Injection',
    vendorProduct: 'PAN-OS 10.2 / 11.0 / 11.1',
    locationName: 'Silicon Valley Hub',
    country: 'United States',
    lat: 37.7749,
    lng: -122.4194,
    cvssScore: 10.0,
    epssPercentile: 98.7,
    inTheWildExploited: true,
    activeAttackingIps: 1420,
    exploitType: 'Unauthenticated Remote Code Execution',
    remediationGuidance: 'Apply hotfix PAN-OS 11.1.2-h3; disable device telemetry pending upgrade.'
  },
  {
    id: 'cve-item-2',
    cveId: 'CVE-2024-21887',
    vulnTitle: 'Ivanti Connect Secure & Policy Secure Web Shell Injection',
    vendorProduct: 'Ivanti Connect Secure 9.x/22.x',
    locationName: 'Frankfurt Demarcation',
    country: 'Germany',
    lat: 50.1109,
    lng: 8.6821,
    cvssScore: 9.1,
    epssPercentile: 96.9,
    inTheWildExploited: true,
    activeAttackingIps: 980,
    exploitType: 'Command Injection via Admin API Component',
    remediationGuidance: 'Run Ivanti Integrity Checker Tool (ICT) and isolate external appliance ports.'
  },
  {
    id: 'cve-item-3',
    cveId: 'CVE-2024-3094',
    vulnTitle: 'XZ-Utils Malicious Upstream Backdoor in Liblzma',
    vendorProduct: 'Debian / Fedora / OpenSSH Daemons',
    locationName: 'Amsterdam Interchange',
    country: 'Netherlands',
    lat: 52.3676,
    lng: 4.9041,
    cvssScore: 10.0,
    epssPercentile: 99.2,
    inTheWildExploited: true,
    activeAttackingIps: 2150,
    exploitType: 'Pre-auth Remote SSH Authentication Bypass',
    remediationGuidance: 'Downgrade xz-utils to 5.4.x and audit running SSH daemons with Capsicum/pledge.'
  },
  {
    id: 'cve-item-4',
    cveId: 'CVE-2024-21762',
    vulnTitle: 'Fortinet FortiOS SSL-VPN Out-of-Bounds Write RCE',
    vendorProduct: 'FortiOS 7.4.0-7.4.2 / 7.2.0-7.2.6',
    locationName: 'Singapore Maritime Edge',
    country: 'Singapore',
    lat: 1.3521,
    lng: 103.8198,
    cvssScore: 9.8,
    epssPercentile: 95.8,
    inTheWildExploited: true,
    activeAttackingIps: 840,
    exploitType: 'Remote Unauthenticated Memory Corruption',
    remediationGuidance: 'Disable SSL-VPN web portal interface or patch to FortiOS 7.4.3+ immediately.'
  },
  {
    id: 'cve-item-5',
    cveId: 'CVE-2024-6387',
    vulnTitle: 'OpenSSH regreSSHion Signal Handler Race Condition',
    vendorProduct: 'OpenSSH 8.5p1 to 9.7p1 (glibc)',
    locationName: 'London Financial Core',
    country: 'United Kingdom',
    lat: 51.5074,
    lng: -0.1278,
    cvssScore: 8.1,
    epssPercentile: 89.4,
    inTheWildExploited: true,
    activeAttackingIps: 620,
    exploitType: 'SIGALRM Race Condition to Root Shell',
    remediationGuidance: 'Set LoginGraceTime 0 in sshd_config or deploy OpenBSD PF max-conn-rate rule.'
  },
  {
    id: 'cve-item-6',
    cveId: 'CVE-2024-27198',
    vulnTitle: 'JetBrains TeamCity CI/CD Authentication Bypass',
    vendorProduct: 'TeamCity Server < 2023.11.4',
    locationName: 'Seoul Tech Corridor',
    country: 'South Korea',
    lat: 37.5665,
    lng: 126.9780,
    cvssScore: 9.8,
    epssPercentile: 94.6,
    inTheWildExploited: true,
    activeAttackingIps: 710,
    exploitType: 'Direct Admin Account Creation Bypass',
    remediationGuidance: 'Upgrade TeamCity to 2023.11.4+ or apply security plugin from JetBrains.'
  },
  {
    id: 'cve-item-7',
    cveId: 'CVE-2023-3519',
    vulnTitle: 'Citrix NetScaler ADC & Gateway Unauthenticated RCE',
    vendorProduct: 'NetScaler ADC / NetScaler Gateway 13.x',
    locationName: 'Tokyo Kanto Network',
    country: 'Japan',
    lat: 35.6762,
    lng: 139.6503,
    cvssScore: 9.8,
    epssPercentile: 93.5,
    inTheWildExploited: true,
    activeAttackingIps: 450,
    exploitType: 'Stack Buffer Overflow in AAA Service',
    remediationGuidance: 'Apply Citrix security bulletin fix; audit persistence scripts in /var/netscaler.'
  },
  {
    id: 'cve-item-8',
    cveId: 'CVE-2024-20353',
    vulnTitle: 'Cisco Adaptive Security Appliance (ASA) WebVPN DoS & RCE',
    vendorProduct: 'Cisco ASA & FTD Software',
    locationName: 'Sydney Landing Hub',
    country: 'Australia',
    lat: -33.8688,
    lng: 151.2093,
    cvssScore: 8.6,
    epssPercentile: 86.1,
    inTheWildExploited: true,
    activeAttackingIps: 340,
    exploitType: 'Memory Heap Exhaustion via Crafted WebVPN Headers',
    remediationGuidance: 'Update Cisco ASA/FTD software; restrict SSL VPN access via access lists.'
  }
];

// Dark-Web Telemetry Indicators Overlay Dataset
export const DARKWEB_TELEMETRY_ITEMS: DarkWebIndicatorItem[] = [
  {
    id: 'dw-item-1',
    title: 'BreachForums Dump: 48,000 Corporate VPN Credentials & Active JWT Tokens',
    sourceType: 'BreachForums',
    threatActorHandle: 'IntelBroker',
    locationName: 'Geneva / Rhine Basin',
    country: 'Switzerland',
    lat: 46.2044,
    lng: 6.1432,
    chatterVolumeScore: 97,
    compromisedAssetsCount: 48200,
    leakTimestamp: '14 minutes ago',
    summary: 'Auctioning corporate Single Sign-On (SSO) session cookies and Active Directory hashes extracted from an unpatched enterprise gateway.',
    sampleLeakPreview: '{"user":"j.doe@enclave-core.corp","vpn_realm":"corp-globalprotect","session_token":"eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9...","status":"VERIFIED_ACTIVE"}',
    recommendedAction: 'Force global session termination on all VPN clusters; reset AD domain service account keys.'
  },
  {
    id: 'dw-item-2',
    title: 'Initial Access Broker (IAB) Auction: Root SCADA Terminal Access',
    sourceType: 'Exploit.in',
    threatActorHandle: 'Bassterlord',
    locationName: 'Ashburn Transit Enclave',
    country: 'United States',
    lat: 39.0438,
    lng: -77.4874,
    chatterVolumeScore: 93,
    compromisedAssetsCount: 3,
    leakTimestamp: '32 minutes ago',
    summary: 'Advertising unconstrained network pivot into an industrial energy control network with Modbus PLC endpoints. Buy-it-now: 4.5 XMR (~$7,800).',
    sampleLeakPreview: 'PROOF: [Modbus RTU master polling Level 2 PLC at 10.240.12.14] - Siemens SCALANCE firewall bypassed via stale contractor credentials.',
    recommendedAction: 'Sever Level 3 to Level 2 Purdue model crossing; isolate Hirschmann and SCALANCE switches.'
  },
  {
    id: 'dw-item-3',
    title: 'LockBit 3.0 Ransomware DLS: 240GB Exfiltrated Industrial Firmware Schematics',
    sourceType: 'Ransomware DLS',
    threatActorHandle: 'LockBitSupp',
    locationName: 'Frankfurt Cyber Hub',
    country: 'Germany',
    lat: 50.1109,
    lng: 8.6821,
    chatterVolumeScore: 95,
    compromisedAssetsCount: 18400,
    leakTimestamp: '1 hour ago',
    summary: 'Ransom countdown active (42 hours remaining). Contains proprietary FPGA bitstreams and cryptographic private signing keys.',
    sampleLeakPreview: 'PUBLISHED FOLDER: /opt/aegis/firmware/ot_hmi_v4.2.bin (SHA256 verified) + unredacted customer network architecture diagrams.',
    recommendedAction: 'Engage legal breach counsel; revoke all code-signing certificates and deploy EDR containment.'
  },
  {
    id: 'dw-item-4',
    title: 'Telegram Underground: Zero-Day RCE Exploit Kit Targeting Commercial Firewalls',
    sourceType: 'Telegram Channel',
    threatActorHandle: 'CyberArmyOfRussia_Reborn',
    locationName: 'Eastern Mediterranean Relay',
    country: 'Cyprus / Levant',
    lat: 35.1264,
    lng: 33.4299,
    chatterVolumeScore: 89,
    compromisedAssetsCount: 8,
    leakTimestamp: '2 hours ago',
    summary: 'Threat group circulating compiled Python weaponization script demonstrating pre-authentication buffer overflow on edge security appliances.',
    sampleLeakPreview: 'def exploit_overflow(target_ip, port=443):\n  payload = b"POST /api/v2/mgmt HTTP/1.1\\r\\nHost: " + b"A"*1024 + b"\\x90"*32\n  # Memory write achieved',
    recommendedAction: 'Verify IPS signature feeds on Palo Alto and Fortinet appliances; enforce strict geofencing.'
  },
  {
    id: 'dw-item-5',
    title: 'TOR Onion Relay Cluster: High-Volume Bulletproof Proxy Exit Nodes Routing C2',
    sourceType: 'TOR Onion Relays',
    threatActorHandle: 'TorMesh-Anon99',
    locationName: 'Reykjavik Geothermal Node',
    country: 'Iceland',
    lat: 64.1466,
    lng: -21.9426,
    chatterVolumeScore: 81,
    compromisedAssetsCount: 320,
    leakTimestamp: '3 hours ago',
    summary: 'Distributed mesh of fast-flux Onion relays acting as egress proxy for Cobalt Strike and Sliver C2 operators.',
    sampleLeakPreview: 'ONION EXIT: http://aegisblackhole7uvq...onion -> Egress IP 82.221.139.8 routing multi-hop encrypted TLS sockets.',
    recommendedAction: 'Load TOR exit node blacklist into OpenBSD PF table <bruteforce> and FreeBSD ipfw table(1).'
  },
  {
    id: 'dw-item-6',
    title: 'XSS.is Cybercrime Forum: Leaked Cloud Service Principal Credentials',
    sourceType: 'Exploit.in',
    threatActorHandle: 'ShadowViper',
    locationName: 'Singapore Marine Hub',
    country: 'Singapore',
    lat: 1.3521,
    lng: 103.8198,
    chatterVolumeScore: 85,
    compromisedAssetsCount: 140,
    leakTimestamp: '4 hours ago',
    summary: 'Hardcoded OAuth client credentials and cloud admin keys scraped from public GitHub repository belonging to security vendor.',
    sampleLeakPreview: 'CLIENT_ID: aegis-prod-sec-agent\nCLIENT_SECRET: sec_live_9f81a7b... [Access Level: Tenant Global Administrator]',
    recommendedAction: 'Rotate cloud service principal secret; review audit logs for unauthorized role assignments.'
  }
];

// Infrastructure Target Zone Interface for Risk Density Overlay
export interface InfrastructureTargetZone {
  id: string;
  name: string;
  facility: string;
  country: string;
  countryCode: string;
  lat: number;
  lng: number;
  riskDensityScore: number; // 0 - 100
  activeAttackerClusters: number;
  severity: 'critical' | 'high' | 'medium';
  targetedSector: string;
  purdueLevel: string;
  blastRadiusKm: number;
  ppsIntensity: number;
  activeCves: string[];
  threatSources: string[];
  mitigationInterlock: string;
  recentTelemetry: string;
}

// Active High-Severity Infrastructure Targeting Zones
export const INFRASTRUCTURE_TARGET_ZONES: InfrastructureTargetZone[] = [
  {
    id: 'target-zone-1',
    name: 'Frankfurt Financial & Transit IXP',
    facility: 'DE-CIX Peering Exchange & BGP Core Enclave',
    country: 'Germany',
    countryCode: 'DE',
    lat: 50.1109,
    lng: 8.6821,
    riskDensityScore: 96,
    activeAttackerClusters: 5,
    severity: 'critical',
    targetedSector: 'Financial Settlement & Terabit Telecommunications',
    purdueLevel: 'Level 4 Enterprise / Level 3 Interconnect',
    blastRadiusKm: 85,
    ppsIntensity: 28400,
    activeCves: ['CVE-2024-3400', 'CVE-2024-21887', 'CVE-2023-38606'],
    threatSources: ['APT28 (Fancy Bear)', 'Volt Typhoon Hive', 'LockBit 3.0'],
    mitigationInterlock: 'FreeBSD dummynet rate-limiting + OpenBSD PF dynamic table drop <bruteforce>',
    recentTelemetry: 'Synchronized BGP route leak attempt & TLS jittered C2 beacons targeting settlement cluster.'
  },
  {
    id: 'target-zone-2',
    name: 'Ashburn Data Center Corridor',
    facility: 'Federal Transit Hub & US-East Hyperscale Grid',
    country: 'United States',
    countryCode: 'US',
    lat: 39.0438,
    lng: -77.4874,
    riskDensityScore: 98,
    activeAttackerClusters: 6,
    severity: 'critical',
    targetedSector: 'Federal Defense Cloud & Backbone Transit',
    purdueLevel: 'Level 4 Cloud / Level 3 Perimeter',
    blastRadiusKm: 120,
    ppsIntensity: 34100,
    activeCves: ['CVE-2024-21887', 'CVE-2024-21893', 'CVE-2024-3094'],
    threatSources: ['Volt Typhoon Proxy Hive', 'Sandworm (Unit 74455)', 'FIN7 Syndicate'],
    mitigationInterlock: 'Linux eBPF/XDP zero-overhead SYN drop + Palo Alto PAN-OS hardware microsegmentation',
    recentTelemetry: 'Distributed stateful SYN exhaustion & unauthenticated edge API web shell probes.'
  },
  {
    id: 'target-zone-3',
    name: 'Texas Gulf Coast Energy Corridor',
    facility: 'Houston Petrochemical Refinery Complex & Pipeline Terminal',
    country: 'United States',
    countryCode: 'US',
    lat: 29.7604,
    lng: -95.3698,
    riskDensityScore: 94,
    activeAttackerClusters: 4,
    severity: 'critical',
    targetedSector: 'Petroleum Refining, Storage & Pipeline Telemetry',
    purdueLevel: 'Level 2 Supervisory HMI / Level 1 Field Controllers',
    blastRadiusKm: 65,
    ppsIntensity: 19800,
    activeCves: ['CVE-2024-27198', 'CVE-2023-3519', 'CVE-2023-48795'],
    threatSources: ['Sandworm', 'Bassterlord IAB', 'BlackTech'],
    mitigationInterlock: 'Hirschmann Tofino Modbus FC05 coil write enforcement + PQC-shielded OT/IT gateway',
    recentTelemetry: 'Unauthorized Modbus TCP command injection & level-crossing lateral traversal from corporate subnet.'
  },
  {
    id: 'target-zone-4',
    name: 'Tokyo Subsea Cable & Power Grid',
    facility: 'TEPCO Kanto Regional Grid SCADA & Pacific Optical Demarcation',
    country: 'Japan',
    countryCode: 'JP',
    lat: 35.6762,
    lng: 139.6503,
    riskDensityScore: 89,
    activeAttackerClusters: 3,
    severity: 'high',
    targetedSector: 'Electrical Power Transmission & Transpacific Fiber Landing',
    purdueLevel: 'Level 2 RTU Gateway / Level 3 Operations',
    blastRadiusKm: 70,
    ppsIntensity: 14500,
    activeCves: ['CVE-2023-3519', 'CVE-2024-1086'],
    threatSources: ['BlackTech (Palmerworm)', 'Kimsuky (Thallium)'],
    mitigationInterlock: 'OpenBSD PF synproxy inspection + Siemens SCALANCE security module interlock',
    recentTelemetry: 'DNP3 outstation poll anomalies coupled with SSH brute-force credential stuffing on edge jumpbox.'
  },
  {
    id: 'target-zone-5',
    name: 'Singapore Jurong Industrial Complex',
    facility: 'Jurong Island Desalination & Chemical Refining Hub',
    country: 'Singapore',
    countryCode: 'SG',
    lat: 1.3521,
    lng: 103.8198,
    riskDensityScore: 92,
    activeAttackerClusters: 4,
    severity: 'critical',
    targetedSector: 'Potable Water Desalination & Petrochemical Processing',
    purdueLevel: 'Level 2 Safety Systems / Level 1 DCS Controllers',
    blastRadiusKm: 45,
    ppsIntensity: 18200,
    activeCves: ['CVE-2024-21762', 'CVE-2023-48795'],
    threatSources: ['Lazarus Group (Andariel)', 'Volt Typhoon Hive'],
    mitigationInterlock: 'FortiGate Rugged 70F IPS signature enforcement + ML-KEM-768 post-quantum key encapsulation',
    recentTelemetry: 'Memory heap corruption attempt targeting SSL-VPN portal; abnormal Yokogawa DCS polling frequency.'
  },
  {
    id: 'target-zone-6',
    name: 'Amsterdam Port & AMS-IX Node',
    facility: 'Europort Marine Terminal SCADA & Global BGP Routing Nexus',
    country: 'Netherlands',
    countryCode: 'NL',
    lat: 52.3676,
    lng: 4.9041,
    riskDensityScore: 91,
    activeAttackerClusters: 3,
    severity: 'critical',
    targetedSector: 'Maritime Container Logistics & Internet Exchange Point',
    purdueLevel: 'Level 3 Terminal Automation / Level 4 Logistics',
    blastRadiusKm: 55,
    ppsIntensity: 16900,
    activeCves: ['CVE-2024-3094', 'CVE-2024-27198'],
    threatSources: ['Sandworm (Unit 74455)', 'IntelBroker Syndicate'],
    mitigationInterlock: 'OpenBSD PF packet rate limits + automated memory integrity attestation on SSH daemons',
    recentTelemetry: 'Targeted exploitation of Liblzma upstream backdoor signature against perimeter jump hosts.'
  },
  {
    id: 'target-zone-7',
    name: 'Marseille Subsea Landing Consortium',
    facility: 'MRS1-MRS4 Transcontinental Optical Repeater Station',
    country: 'France',
    countryCode: 'FR',
    lat: 43.2965,
    lng: 5.3698,
    riskDensityScore: 87,
    activeAttackerClusters: 3,
    severity: 'high',
    targetedSector: 'Transoceanic Submarine Telemetry & DWDM Repeaters',
    purdueLevel: 'Level 3 Optical Supervisory / Level 2 Repeater Telemetry',
    blastRadiusKm: 40,
    ppsIntensity: 12800,
    activeCves: ['CVE-2024-21413', 'CVE-2023-36884'],
    threatSources: ['Turla (Waterbug)', 'Cozy Bear (APT29)'],
    mitigationInterlock: 'FreeBSD IPFW strict geofencing + Capsicum capability-mode sandboxing',
    recentTelemetry: 'BGP AS-path prepend manipulation and encrypted reverse shell tunnels originating from Tor exits.'
  },
  {
    id: 'target-zone-8',
    name: 'Jubail Industrial City SIS Complex',
    facility: 'Petrochemical Safety Instrumented Systems (SIS) & Emergency Shutdown',
    country: 'Saudi Arabia',
    countryCode: 'SA',
    lat: 26.4207,
    lng: 50.0888,
    riskDensityScore: 95,
    activeAttackerClusters: 4,
    severity: 'critical',
    targetedSector: 'Heavy Petrochemical Safety & Critical Emergency Shutdown',
    purdueLevel: 'Level 1 Safety Instrumented Systems (Triconex SIS)',
    blastRadiusKm: 90,
    ppsIntensity: 22100,
    activeCves: ['CVE-2024-20353', 'CVE-2023-3519'],
    threatSources: ['Xenotime (TRITON Malware Syndicate)', 'MuddyWater'],
    mitigationInterlock: 'Hirschmann Tofino deep packet inspection for Triconex TriStation protocol + strict airgap interlock',
    recentTelemetry: 'Unauthorized TriStation 1131 program download attempts and firmware integrity checksum mismatches.'
  }
];

// Global Metropolitan Night Radiance Points (Satellite Imagery City Lights)
export const METROPOLITAN_NIGHT_LIGHTS: { lat: number; lng: number; radius: number; intensity: number }[] = [
  // North America
  { lat: 40.7128, lng: -74.0060, radius: 4.5, intensity: 0.9 }, // NYC / Megalopolis
  { lat: 38.9072, lng: -77.0369, radius: 3.8, intensity: 0.85 }, // DC / Ashburn
  { lat: 41.8781, lng: -87.6298, radius: 3.5, intensity: 0.8 }, // Chicago
  { lat: 29.7604, lng: -95.3698, radius: 3.6, intensity: 0.85 }, // Houston Energy Corridor
  { lat: 34.0522, lng: -118.2437, radius: 4.2, intensity: 0.85 }, // Los Angeles
  { lat: 37.7749, lng: -122.4194, radius: 3.4, intensity: 0.85 }, // SF Bay Area
  { lat: 47.6062, lng: -122.3321, radius: 3.0, intensity: 0.75 }, // Seattle
  { lat: 25.7617, lng: -80.1918, radius: 3.2, intensity: 0.75 }, // Miami
  // Western Europe
  { lat: 51.5074, lng: -0.1278, radius: 4.2, intensity: 0.9 }, // London
  { lat: 48.8566, lng: 2.3522, radius: 3.8, intensity: 0.85 }, // Paris
  { lat: 50.1109, lng: 8.6821, radius: 3.6, intensity: 0.88 }, // Frankfurt Rhein-Main
  { lat: 52.3676, lng: 4.9041, radius: 3.2, intensity: 0.82 }, // Amsterdam / Randstad
  { lat: 50.8503, lng: 4.3517, radius: 3.0, intensity: 0.78 }, // Brussels
  { lat: 41.9028, lng: 12.4964, radius: 3.0, intensity: 0.75 }, // Rome
  { lat: 40.4168, lng: -3.7038, radius: 3.2, intensity: 0.75 }, // Madrid
  // East & Southeast Asia
  { lat: 35.6762, lng: 139.6503, radius: 5.0, intensity: 0.95 }, // Tokyo Greater Area
  { lat: 34.6937, lng: 135.5023, radius: 3.8, intensity: 0.85 }, // Osaka-Kobe
  { lat: 37.5665, lng: 126.9780, radius: 4.0, intensity: 0.9 }, // Seoul-Incheon
  { lat: 31.2304, lng: 121.4737, radius: 4.5, intensity: 0.9 }, // Shanghai
  { lat: 22.3193, lng: 114.1694, radius: 4.2, intensity: 0.9 }, // Pearl River Delta / HK
  { lat: 1.3521, lng: 103.8198, radius: 3.5, intensity: 0.88 }, // Singapore
  { lat: 13.7563, lng: 100.5018, radius: 3.2, intensity: 0.8 }, // Bangkok
  // Middle East & Latin America & Oceania
  { lat: 25.2048, lng: 55.2708, radius: 3.6, intensity: 0.88 }, // Dubai / Gulf Coast
  { lat: 26.4207, lng: 50.0888, radius: 3.0, intensity: 0.8 }, // Jubail / Dammam
  { lat: 30.0444, lng: 31.2357, radius: 3.5, intensity: 0.82 }, // Cairo / Nile Delta
  { lat: -23.5505, lng: -46.6333, radius: 4.0, intensity: 0.85 }, // São Paulo
  { lat: -34.6037, lng: -58.3816, radius: 3.2, intensity: 0.78 }, // Buenos Aires
  { lat: -33.8688, lng: 151.2093, radius: 3.5, intensity: 0.8 } // Sydney
];

// Continents, sovereign borders, and land point clouds are now powered by the
// official Natural Earth 110m dataset via ../utils/geoCartography

interface GeoSocTicket {
  id: string;
  ticketId: string;
  title: string;
  priority: SupportPriority;
  escalationTier: SupportTier;
  status: SupportTicketStatus;
  affectedAsset: string;
  city: string;
  country: string;
  lat: number;
  lng: number;
  srcIp: string;
  dstIp: string;
  protocol: string;
  wiresharkFilter: string;
  assignee: string;
  summary: string;
  createdAtLabel: string;
  persistedToCloud?: boolean;
}

const INITIAL_GEO_SOC_TICKETS: GeoSocTicket[] = [
  {
    id: 'geo-tkt-eu-9412',
    ticketId: 'SOC-EU-9412',
    title: 'Rhône Dark Fiber >15ms Latency Spike & BGP Flap',
    priority: 'P1_CRITICAL',
    escalationTier: 'L2_DFIR_KERNEL',
    status: 'OPEN',
    affectedAsset: 'Interxion MRS2 · 2Africa CLS',
    city: 'Marseille',
    country: 'FR',
    lat: 43.2965,
    lng: 5.3698,
    srcIp: '185.220.101.44',
    dstIp: '10.44.12.2',
    protocol: 'BGP / DWDM',
    wiresharkFilter: 'bgp && ip.addr == 185.220.101.44',
    assignee: 'L2 Sovereign NetOps',
    summary: 'Cross-connect latency between PA4 Paris and MRS2 breached 15.0ms threshold (16.42ms observed).',
    createdAtLabel: '14m ago',
  },
  {
    id: 'geo-tkt-eu-9408',
    ticketId: 'SOC-EU-9408',
    title: 'Sandworm Modbus TCP Recon Blocked on PA4 IDMZ',
    priority: 'P1_CRITICAL',
    escalationTier: 'L3_VENDOR_ARCH',
    status: 'TRIAGING',
    affectedAsset: 'Equinix PA4 Sovereign Core',
    city: 'Paris',
    country: 'FR',
    lat: 48.8566,
    lng: 2.3522,
    srcIp: '91.199.212.52',
    dstIp: '10.10.35.14',
    protocol: 'MODBUS/TCP',
    wiresharkFilter: 'mbtcp && ip.src == 91.199.212.52',
    assignee: 'L3 OT/ICS DFIR',
    summary: 'Repeated unauthorized Modbus function code 0x05 write probes dropped by OpenBSD PF + Data Diode.',
    createdAtLabel: '38m ago',
  },
  {
    id: 'geo-tkt-eu-9394',
    ticketId: 'SOC-EU-9394',
    title: 'CVE-2024-21762 Edge SSL-VPN Probe Surge at DE-CIX',
    priority: 'P2_HIGH',
    escalationTier: 'L1_SOC_NETOPS',
    status: 'ESCALATED',
    affectedAsset: 'Equinix FR5 DE-CIX Edge',
    city: 'Frankfurt',
    country: 'DE',
    lat: 50.1109,
    lng: 8.6821,
    srcIp: '45.142.120.19',
    dstIp: '10.22.4.1',
    protocol: 'HTTPS / TLS 1.3',
    wiresharkFilter: 'tls.handshake && ip.src == 45.142.120.19',
    assignee: 'L1 EU SOC Shift',
    summary: 'High-velocity TLS boundary exploit scan mitigated at eBPF XDP ingress; firmware verification queued.',
    createdAtLabel: '1h ago',
  },
  {
    id: 'geo-tkt-ap-9381',
    ticketId: 'SOC-AP-9381',
    title: 'Lazarus SWIFT API Token Harvest Contained at SG3',
    priority: 'P2_HIGH',
    escalationTier: 'L2_DFIR_KERNEL',
    status: 'CONTAINED',
    affectedAsset: 'Equinix SG3 APAC Relay',
    city: 'Singapore',
    country: 'SG',
    lat: 1.3521,
    lng: 103.8198,
    srcIp: '218.25.144.62',
    dstIp: '10.88.1.9',
    protocol: 'HTTPS / REST',
    wiresharkFilter: 'http2 && ip.src == 218.25.144.62',
    assignee: 'APAC Threat Hunt',
    summary: 'Memory-resident loader beaconing blocked by Linux eBPF hooks and isolated in PF quarantine table.',
    createdAtLabel: '2h ago',
  },
];

interface GlobalThreatGeoHeatmapProps {
  telemetryEvents: TelemetryEvent[];
  isStandalone?: boolean;
  onNavigateToInfraStatus?: () => void;
}

export const GlobalThreatGeoHeatmap: React.FC<GlobalThreatGeoHeatmapProps> = ({
  telemetryEvents,
  isStandalone = false,
  onNavigateToInfraStatus,
}) => {
  // Navigation / View Modes: d3_globe (D3 3D Orthographic Globe), 3d_webgl (Three.js WebGL), 2d_map (D3 Natural Earth), google_maps (Real Satellite Nexus)
  const [viewMode, setViewMode] = useState<'d3_globe' | '3d_webgl' | '2d_map' | 'google_maps'>('d3_globe');
  
  // Selection States
  const [selectedThreat, setSelectedThreat] = useState<GeoThreatPoint>(ACCURATE_CTI_THREAT_LOCATIONS[0]);
  const [selectedCve, setSelectedCve] = useState<CveExploitOverlayItem | null>(null);
  const [selectedDarkWeb, setSelectedDarkWeb] = useState<DarkWebIndicatorItem | null>(null);
  const [selectedRiskZone, setSelectedRiskZone] = useState<InfrastructureTargetZone>(INFRASTRUCTURE_TARGET_ZONES[0]);
  const [selectedJammingZone, setSelectedJammingZone] = useState<SatelliteVulnerabilityZone>(GLOBAL_SATELLITE_JAMMING_ZONES[0]);
  const [hoveredCountry, setHoveredCountry] = useState<SovereignCountryMeta | null>(null);
  const [dossierTab, setDossierTab] = useState<'threat_apt' | 'cve_density' | 'dark_web' | 'risk_density' | 'sat_space' | 'subsea_fiber' | 'sat_jamming' | 'seismic_risk' | 'landing_stations' | 'soc_tickets'>('risk_density');

  // SOC Ticketing System State (Geo-Pinned on 2D Maps & 3D Globes)
  const { user, supportTickets, createSupportTicket, updateSupportTicket } = useFirebase();
  const [showSocTicketsOverlay, setShowSocTicketsOverlay] = useState<boolean>(true);
  const [localGeoTickets, setLocalGeoTickets] = useState<GeoSocTicket[]>(INITIAL_GEO_SOC_TICKETS);
  const [selectedGeoTicket, setSelectedGeoTicket] = useState<GeoSocTicket | null>(INITIAL_GEO_SOC_TICKETS[0]);
  const [ticketDraftTitle, setTicketDraftTitle] = useState<string>('');
  const [ticketDraftAsset, setTicketDraftAsset] = useState<string>('Equinix PA4 Sovereign Core');
  const [ticketDraftCity, setTicketDraftCity] = useState<string>('Paris');
  const [ticketDraftLat, setTicketDraftLat] = useState<number>(48.8566);
  const [ticketDraftLng, setTicketDraftLng] = useState<number>(2.3522);
  const [ticketDraftSrcIp, setTicketDraftSrcIp] = useState<string>('185.220.101.44');
  const [ticketDraftPriority, setTicketDraftPriority] = useState<SupportPriority>('P1_CRITICAL');
  const [ticketDraftTier, setTicketDraftTier] = useState<SupportTier>('L2_DFIR_KERNEL');
  const [ticketDraftSummary, setTicketDraftSummary] = useState<string>('');
  const [ticketStatusFilter, setTicketStatusFilter] = useState<'ALL' | 'ACTIVE' | 'RESOLVED'>('ALL');
  const [ticketFeedback, setTicketFeedback] = useState<string | null>(null);
  const [isCreatingTicket, setIsCreatingTicket] = useState<boolean>(false);

  const allGeoTickets = useMemo<GeoSocTicket[]>(() => {
    const existingIds = new Set(localGeoTickets.map((t) => t.ticketId));
    const cloudMapped: GeoSocTicket[] = supportTickets
      .filter((st) => !existingIds.has(st.ticketId))
      .map((st, idx) => {
        const assetLower = `${st.affectedAsset} ${st.title}`.toLowerCase();
        const coords = assetLower.includes('marseille') || assetLower.includes('mrs')
          ? { city: 'Marseille', country: 'FR', lat: 43.2965, lng: 5.3698 }
          : assetLower.includes('frankfurt') || assetLower.includes('fr5')
            ? { city: 'Frankfurt', country: 'DE', lat: 50.1109, lng: 8.6821 }
            : assetLower.includes('london') || assetLower.includes('ld8')
              ? { city: 'London', country: 'GB', lat: 51.5072, lng: -0.1276 }
              : assetLower.includes('amsterdam') || assetLower.includes('am5')
                ? { city: 'Amsterdam', country: 'NL', lat: 52.3676, lng: 4.9041 }
                : assetLower.includes('singapore') || assetLower.includes('sg3')
                  ? { city: 'Singapore', country: 'SG', lat: 1.3521, lng: 103.8198 }
                  : { city: 'Paris', country: 'FR', lat: 48.8566 + (idx % 3) * 0.25, lng: 2.3522 + (idx % 3) * 0.25 };
        return {
          id: st.id,
          ticketId: st.ticketId,
          title: st.title,
          priority: st.priority,
          escalationTier: st.escalationTier,
          status: st.status,
          affectedAsset: st.affectedAsset,
          city: coords.city,
          country: coords.country,
          lat: coords.lat,
          lng: coords.lng,
          srcIp: st.srcIp,
          dstIp: st.dstIp,
          protocol: st.protocol,
          wiresharkFilter: st.wiresharkFilter,
          assignee: st.assignee,
          summary: st.summary,
          createdAtLabel: st.createdAtLabel || 'Cloud Synced',
          persistedToCloud: true,
        };
      });
    return [...localGeoTickets, ...cloudMapped];
  }, [localGeoTickets, supportTickets]);

  const openTicketCount = useMemo(
    () => allGeoTickets.filter((t) => t.status !== 'RESOLVED').length,
    [allGeoTickets]
  );

  const openGeoTicketFromCurrentContext = () => {
    if (dossierTab === 'landing_stations' && selectedStation) {
      setTicketDraftTitle(`CLS/Teleport Anomaly: ${selectedStation.name}`);
      setTicketDraftAsset(selectedStation.name);
      setTicketDraftCity(selectedStation.city);
      setTicketDraftLat(selectedStation.lat);
      setTicketDraftLng(selectedStation.lng);
      setTicketDraftSrcIp('198.51.100.24');
      setTicketDraftSummary(
        `Station ${selectedStation.name} (${selectedStation.operator}) RTT ${selectedStation.rttLatencyMs}ms — SOC verification requested.`
      );
    } else if (dossierTab === 'subsea_fiber' && selectedEdgeNode) {
      setTicketDraftTitle(`Edge Node Telemetry Alert: ${selectedEdgeNode.name}`);
      setTicketDraftAsset(selectedEdgeNode.name);
      setTicketDraftCity(selectedEdgeNode.city);
      setTicketDraftLat(selectedEdgeNode.lat);
      setTicketDraftLng(selectedEdgeNode.lng);
      setTicketDraftSrcIp(selectedThreat.recentIp);
      setTicketDraftSummary(
        `Investigate sovereign optical interconnect & threat vector targeting ${selectedEdgeNode.name} (${selectedEdgeNode.country}).`
      );
    } else if (dossierTab === 'risk_density' && selectedRiskZone) {
      setTicketDraftTitle(`High-Risk Target Escalation: ${selectedRiskZone.name}`);
      setTicketDraftAsset(selectedRiskZone.name);
      setTicketDraftCity(selectedRiskZone.country);
      setTicketDraftLat(selectedRiskZone.lat);
      setTicketDraftLng(selectedRiskZone.lng);
      setTicketDraftSrcIp(selectedThreat.recentIp);
      setTicketDraftSummary(
        `${selectedRiskZone.targetedSector} facility under elevated recon (Risk ${selectedRiskZone.riskDensityScore}/100, ${selectedRiskZone.activeAttackerClusters} active clusters).`
      );
    } else {
      setTicketDraftTitle(`${selectedThreat.aptGroup}: ${selectedThreat.primaryVector}`);
      setTicketDraftAsset(selectedThreat.primaryTarget);
      setTicketDraftCity(selectedThreat.name);
      setTicketDraftLat(selectedThreat.lat);
      setTicketDraftLng(selectedThreat.lng);
      setTicketDraftSrcIp(selectedThreat.recentIp);
      setTicketDraftSummary(
        `Attributed ${selectedThreat.aptGroup} campaign originating from ${selectedThreat.name} (${selectedThreat.recentIp}) targeting ${selectedThreat.primaryTarget}.`
      );
    }
    setTicketFeedback(null);
    setDossierTab('soc_tickets');
  };

  const handleCreateGeoSocTicket = async (e: React.FormEvent) => {
    e.preventDefault();
    const cleanTitle = ticketDraftTitle.trim();
    if (!cleanTitle) return;

    setIsCreatingTicket(true);
    setTicketFeedback(null);
    const localCode = `SOC-GEO-${Math.floor(1000 + Math.random() * 8999)}`;
    const wiresharkFilter = `ip.addr == ${ticketDraftSrcIp || '10.0.0.1'}`;
    let persisted = false;
    let finalTicketId = localCode;

    if (user && user.emailVerified) {
      try {
        const cloudId = await createSupportTicket({
          title: cleanTitle,
          priority: ticketDraftPriority,
          escalationTier: ticketDraftTier,
          affectedAsset: ticketDraftAsset || `${ticketDraftCity} Sovereign Node`,
          srcIp: ticketDraftSrcIp || '0.0.0.0',
          dstIp: '10.24.0.1',
          protocol: 'TCP/TLS',
          wiresharkFilter,
          ebpfTraceId: `ebpf-geo-${Date.now().toString(36)}`,
          chainHash: `sha256:${Math.random().toString(16).slice(2, 18)}`,
          assignee: ticketDraftTier === 'L1_SOC_NETOPS' ? 'L1 SOC Watch' : 'L2 DFIR Unit',
          summary:
            ticketDraftSummary.trim() ||
            `Geo-pinned SOC incident opened from 2D/3D threat map at (${ticketDraftLat.toFixed(2)}, ${ticketDraftLng.toFixed(2)}).`,
        });
        persisted = true;
        finalTicketId = cloudId;
      } catch {
        persisted = false;
      }
    }

    const newTicket: GeoSocTicket = {
      id: `geo-tkt-${Date.now()}`,
      ticketId: finalTicketId,
      title: cleanTitle,
      priority: ticketDraftPriority,
      escalationTier: ticketDraftTier,
      status: 'OPEN',
      affectedAsset: ticketDraftAsset || `${ticketDraftCity} Node`,
      city: ticketDraftCity || 'Paris',
      country: 'EU',
      lat: ticketDraftLat,
      lng: ticketDraftLng,
      srcIp: ticketDraftSrcIp || '0.0.0.0',
      dstIp: '10.24.0.1',
      protocol: 'TCP/TLS',
      wiresharkFilter,
      assignee: ticketDraftTier === 'L1_SOC_NETOPS' ? 'L1 SOC Watch' : 'L2 DFIR Unit',
      summary:
        ticketDraftSummary.trim() ||
        `Geo-pinned SOC incident created at ${ticketDraftCity} (${ticketDraftLat.toFixed(2)}, ${ticketDraftLng.toFixed(2)}).`,
      createdAtLabel: 'Just now',
      persistedToCloud: persisted,
    };

    setLocalGeoTickets((prev) => [newTicket, ...prev]);
    setSelectedGeoTicket(newTicket);
    setShowSocTicketsOverlay(true);
    setTicketDraftTitle('');
    setTicketDraftSummary('');
    setTicketFeedback(
      persisted
        ? `Ticket ${finalTicketId} pinned to map & synced to Firestore SOC queue.`
        : `Ticket ${finalTicketId} pinned to 2D/3D maps (live session queue).`
    );
    setIsCreatingTicket(false);
  };

  const handleAdvanceGeoTicketStatus = async (
    ticket: GeoSocTicket,
    nextStatus: SupportTicketStatus
  ) => {
    setLocalGeoTickets((prev) =>
      prev.map((t) => (t.id === ticket.id ? { ...t, status: nextStatus } : t))
    );
    setSelectedGeoTicket((prev) => (prev?.id === ticket.id ? { ...prev, status: nextStatus } : prev));
    if (ticket.persistedToCloud && user && user.emailVerified) {
      try {
        await updateSupportTicket(ticket.id, { status: nextStatus });
      } catch {
        // Local state already updated cleanly
      }
    }
  };

  // Critical Infrastructure, Satellite & Subsea States
  const [selectedEdgeNode, setSelectedEdgeNode] = useState<CriticalInfrastructureNode | null>(CRITICAL_EDGE_NODES[0]);
  const [hoveredInfrastructure, setHoveredInfrastructure] = useState<CriticalInfrastructureNode | null>(null);
  const [selectedCable, setSelectedCable] = useState<SubmarineCable | null>(GLOBAL_SUBSEA_CABLES[0]);
  const [selectedCableSegment, setSelectedCableSegment] = useState<SubseaCableSegment | null>(SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC[0]);
  const [selectedSeismicFault, setSelectedSeismicFault] = useState<SeismicFaultZone | null>(GLOBAL_SEISMIC_FAULT_ZONES[0]);
  const [selectedStation, setSelectedStation] = useState<MajorInfrastructureStation | null>(MAJOR_INFRASTRUCTURE_STATIONS[0]);
  const [hoveredStation, setHoveredStation] = useState<MajorInfrastructureStation | null>(null);
  const [hoveredCableSegment, setHoveredCableSegment] = useState<SubseaCableSegment | null>(null);
  const [selectedSatellite, setSelectedSatellite] = useState<SatelliteAsset | null>(GLOBAL_SATELLITE_FLEET[0]);
  const [showSatelliteLayer, setShowSatelliteLayer] = useState<boolean>(true);
  const [showSubseaCables, setShowSubseaCables] = useState<boolean>(true);
  const [showSeismicCableSegments, setShowSeismicCableSegments] = useState<boolean>(false);
  const [showStationsOverlay, setShowStationsOverlay] = useState<boolean>(false);
  const [showEdgeNodes, setShowEdgeNodes] = useState<boolean>(true);
  const [showJammingZones, setShowJammingZones] = useState<boolean>(false);
  const [showSatelliteResearchModal, setShowSatelliteResearchModal] = useState<boolean>(false);

  // Selectable Overlays State (clean core view by default; toggle any layer on demand)
  const [showThreatVectors, setShowThreatVectors] = useState<boolean>(true);
  const [showDdosStreams, setShowDdosStreams] = useState<boolean>(true);
  const [showBgpLeakStreams, setShowBgpLeakStreams] = useState<boolean>(true);
  const [showEncryptedTunnels, setShowEncryptedTunnels] = useState<boolean>(true);
  const [selectedVectorStream, setSelectedVectorStream] = useState<CrossBorderVectorStream | null>(
    null
  );
  const [showCveOverlay, setShowCveOverlay] = useState<boolean>(false);
  const [showDarkWebOverlay, setShowDarkWebOverlay] = useState<boolean>(false);
  const [showRiskDensity, setShowRiskDensity] = useState<boolean>(true);
  const [showCityPopovers, setShowCityPopovers] = useState<boolean>(false);
  const [hoveredCityTarget, setHoveredCityTarget] = useState<InfrastructureTargetZone | null>(null);
  const [isLegendExpanded, setIsLegendExpanded] = useState<boolean>(false);
  const [isGlobeHovered, setIsGlobeHovered] = useState<boolean>(false);
  const [isolatedOverlay, setIsolatedOverlay] = useState<string | null>(null);

  // Cartographic Projection for 2D Map ('natural_earth' | 'mercator' | 'equirectangular')
  const [projectionType2D, setProjectionType2D] = useState<'natural_earth' | 'mercator' | 'equirectangular'>('natural_earth');
  const [showCountryBorders, setShowCountryBorders] = useState<boolean>(true);
  const [showCartoModal, setShowCartoModal] = useState<boolean>(false);

  // Filters & Parameters
  const [filterSeverity, setFilterSeverity] = useState<string>('all');
  const [displayMetric, setDisplayMetric] = useState<'risk_index' | 'velocity' | 'apt_attribution'>('risk_index');
  const [autoRotate, setAutoRotate] = useState<boolean>(false);
  const [isFullScreen, setIsFullScreen] = useState<boolean>(isStandalone);

  // D3 Globe Interactive Rotation & Zoom State
  const [d3Rotation, setD3Rotation] = useState<[number, number]>([-20, -20]); // [yaw, pitch]
  const [d3Scale, setD3Scale] = useState<number>(230); // zoom level for d3-globe

  // Refs
  const d3GlobeSvgRef = useRef<SVGSVGElement | null>(null);
  const map2dSvgRef = useRef<SVGSVGElement | null>(null);
  const mount3dWebglRef = useRef<HTMLDivElement | null>(null);

  const filteredThreats = useMemo(() => {
    return ACCURATE_CTI_THREAT_LOCATIONS.filter(t => 
      filterSeverity === 'all' || t.severity === filterSeverity
    );
  }, [filterSeverity]);

  // Color helper
  const getSeverityColor = (sev: string, score: number) => {
    if (displayMetric === 'risk_index') {
      if (score >= 85) return '#ef4444'; // Red
      if (score >= 65) return '#f59e0b'; // Amber
      return '#06b6d4'; // Cyan
    } else if (displayMetric === 'velocity') {
      if (score >= 3000) return '#ec4899'; // Pink
      if (score >= 1500) return '#8b5cf6'; // Purple
      return '#3b82f6'; // Blue
    } else {
      if (sev === 'critical') return '#ef4444';
      if (sev === 'high') return '#f97316';
      return '#10b981';
    }
  };

  // Zoom handlers for D3 Globe
  const handleZoomIn = () => setD3Scale(prev => Math.min(prev + 50, 480));
  const handleZoomOut = () => setD3Scale(prev => Math.max(prev - 50, 130));
  const handleResetView = () => {
    setD3Rotation([-20, -20]);
    setD3Scale(230);
  };

  // Center D3 globe onto specific lat/lng
  const centerD3GlobeOnCoords = (lat: number, lng: number) => {
    setD3Rotation([-lng, -lat]);
  };

  // ==============================================================
  // 1. D3 3D Interactive Orthographic Globe Engine (d3-globe)
  // ==============================================================
  useEffect(() => {
    if (viewMode !== 'd3_globe' || !d3GlobeSvgRef.current) return;

    const width = 840;
    const height = 520;

    const svg = d3.select(d3GlobeSvgRef.current);
    svg.selectAll('*').remove();

    // D3 3D Orthographic Globe Projection
    const projection = d3.geoOrthographic()
      .scale(d3Scale)
      .translate([width / 2, height / 2])
      .clipAngle(90)
      .rotate(d3Rotation);

    const pathGenerator = d3.geoPath().projection(projection);

    // Defs: Gradients, Filters & Atmosphere Glow
    const defs = svg.append('defs');
    
    // Globe Ocean Radial Gradient (High-Contrast Marine Navy vs. Continents)
    const oceanGrad = defs.append('radialGradient')
      .attr('id', 'oceanGrad')
      .attr('cx', '45%').attr('cy', '42%').attr('r', '55%');
    oceanGrad.append('stop').attr('offset', '0%').attr('stop-color', '#0c1b33');
    oceanGrad.append('stop').attr('offset', '70%').attr('stop-color', '#061021');
    oceanGrad.append('stop').attr('offset', '100%').attr('stop-color', '#02060f');

    // Risk Density Heat Gradient
    const riskHeatGrad = defs.append('radialGradient')
      .attr('id', 'riskHeatGrad')
      .attr('cx', '50%').attr('cy', '50%').attr('r', '50%');
    riskHeatGrad.append('stop').attr('offset', '0%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0.85);
    riskHeatGrad.append('stop').attr('offset', '45%').attr('stop-color', '#ef4444').attr('stop-opacity', 0.45);
    riskHeatGrad.append('stop').attr('offset', '80%').attr('stop-color', '#f97316').attr('stop-opacity', 0.18);
    riskHeatGrad.append('stop').attr('offset', '100%').attr('stop-color', '#f43f5e').attr('stop-opacity', 0);

    // Outer Atmospheric Rim Glow
    const haloGrad = defs.append('radialGradient')
      .attr('id', 'haloGrad')
      .attr('cx', '50%').attr('cy', '50%').attr('r', '50%');
    haloGrad.append('stop').attr('offset', '80%').attr('stop-color', showRiskDensity ? '#0284c7' : '#06b6d4').attr('stop-opacity', 0);
    haloGrad.append('stop').attr('offset', '96%').attr('stop-color', '#38bdf8').attr('stop-opacity', 0.28);
    haloGrad.append('stop').attr('offset', '100%').attr('stop-color', '#0284c7').attr('stop-opacity', 0.55);

    const g = svg.append('g');

    // 1. Earth Sphere Backdrop (Ocean with Satellite Night Bathymetry)
    g.append('circle')
      .attr('cx', width / 2)
      .attr('cy', height / 2)
      .attr('r', d3Scale)
      .attr('fill', 'url(#oceanGrad)')
      .attr('stroke', '#38bdf8')
      .attr('stroke-opacity', 0.45)
      .attr('stroke-width', 1.8);

    // 2. Graticule Lat/Lng Coordinate Rings
    const graticule = d3.geoGraticule10();
    g.append('path')
      .datum(graticule)
      .attr('d', pathGenerator as any)
      .attr('fill', 'none')
      .attr('stroke', '#334155')
      .attr('stroke-width', 0.65)
      .attr('stroke-dasharray', '2 4')
      .attr('opacity', 0.5);

    // 3. Factual Continents Landmass Rendering on 3D Sphere (Natural Earth 110m - High Contrast)
    g.append('path')
      .datum(factualWorldLand)
      .attr('class', 'continent')
      .attr('d', pathGenerator as any)
      .attr('fill', '#162b46')
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 1.25)
      .attr('stroke-linejoin', 'round')
      .attr('opacity', 0.98);

    // 3a. Factual Sovereign Country Boundaries & Interactive Defense Attribution
    if (showCountryBorders && factualCountries && factualCountries.features) {
      g.selectAll('.factual-country-globe')
        .data(factualCountries.features)
        .enter()
        .append('path')
        .attr('class', 'factual-country-globe')
        .attr('d', pathGenerator as any)
        .attr('fill', (d: any) => {
          const meta = getCountryMetadata(d.id);
          if (meta.defenseFleetStatus === 'Hardened') return '#193556';
          if (meta.defenseFleetStatus === 'Active EDR') return '#1c304a';
          if (meta.defenseFleetStatus === 'High Risk') return '#3b1728';
          return '#152840';
        })
        .attr('stroke', '#334155')
        .attr('stroke-width', 0.65)
        .attr('opacity', 0.92)
        .attr('cursor', 'pointer')
        .on('mouseenter', (event: any, d: any) => {
          const meta = getCountryMetadata(d.id);
          setHoveredCountry(meta);
          d3.select(event.currentTarget)
            .attr('fill', '#0284c777')
            .attr('stroke', '#7dd3fc')
            .attr('stroke-width', 1.5);
        })
        .on('mouseleave', (event: any, d: any) => {
          setHoveredCountry(null);
          const meta = getCountryMetadata(d.id);
          d3.select(event.currentTarget)
            .attr('fill', meta.defenseFleetStatus === 'Hardened' ? '#193556' : meta.defenseFleetStatus === 'Active EDR' ? '#1c304a' : meta.defenseFleetStatus === 'High Risk' ? '#3b1728' : '#152840')
            .attr('stroke', '#334155')
            .attr('stroke-width', 0.65);
        });

      // Overlay unified shared border mesh for razor-sharp cartographic distinction
      g.append('path')
        .datum(factualCountryBorders)
        .attr('class', 'country-borders')
        .attr('d', pathGenerator as any)
        .attr('fill', 'none')
        .attr('stroke', '#38bdf8')
        .attr('stroke-width', 0.7)
        .attr('stroke-dasharray', '2 2')
        .attr('opacity', 0.7)
        .attr('pointer-events', 'none');
    }

    // 3b. Satellite Imagery Metropolitan Night Radiance (City Lights Grid)
    if (showRiskDensity) {
      METROPOLITAN_NIGHT_LIGHTS.forEach(light => {
        const center: [number, number] = [-d3Rotation[0], -d3Rotation[1]];
        if (d3.geoDistance([light.lng, light.lat], center) >= (Math.PI / 2 - 0.05)) return;
        const coords = projection([light.lng, light.lat]);
        if (!coords) return;
        const [lx, ly] = coords;

        // Radiance Halo
        g.append('circle')
          .attr('cx', lx)
          .attr('cy', ly)
          .attr('r', light.radius * 1.8)
          .attr('fill', '#fde047')
          .attr('opacity', 0.22)
          .attr('pointer-events', 'none');

        // Radiance Core
        g.append('circle')
          .attr('cx', lx)
          .attr('cy', ly)
          .attr('r', light.radius * 0.9)
          .attr('fill', '#fef08a')
          .attr('opacity', light.intensity * 0.7)
          .attr('pointer-events', 'none');
      });
    }

    // Visible Hemisphere Back-Face Culling Calculation
    const isVisibleOnGlobe = (lat: number, lng: number): boolean => {
      const center: [number, number] = [-d3Rotation[0], -d3Rotation[1]];
      return d3.geoDistance([lng, lat], center) < (Math.PI / 2 - 0.05);
    };

    // 4. OVERLAY 1: Great-Circle Geodesic Ballistic Threat Arcs + Animated Vector Particles
    if (showThreatVectors) {
      filteredThreats.forEach((threat, tIdx) => {
        const lineGeo: any = {
          type: 'Feature',
          geometry: {
            type: 'LineString',
            coordinates: [
              [threat.lng, threat.lat],
              [threat.targetCoords.lng, threat.targetCoords.lat]
            ]
          }
        };

        const arcColor = getSeverityColor(threat.severity, threat.riskScore);
        const generatedPath = (pathGenerator as any)(lineGeo) as string | null;

        if (generatedPath) {
          g.append('path')
            .attr('d', generatedPath)
            .attr('fill', 'none')
            .attr('stroke', arcColor)
            .attr('stroke-width', 2)
            .attr('stroke-opacity', 0.65)
            .attr('stroke-dasharray', '6 3');

          // Smooth traveling vector particle along geodesic arc
          const particle = g.append('circle')
            .attr('r', 2.8)
            .attr('fill', '#f8fafc')
            .attr('stroke', arcColor)
            .attr('stroke-width', 1.4)
            .attr('pointer-events', 'none');
          particle
            .append('animateMotion')
            .attr('dur', `${2.6 + (tIdx % 4) * 0.45}s`)
            .attr('begin', `${(tIdx * 0.35).toFixed(2)}s`)
            .attr('repeatCount', 'indefinite')
            .attr('path', generatedPath);
        }

        // Target Defense Node Marker
        if (isVisibleOnGlobe(threat.targetCoords.lat, threat.targetCoords.lng)) {
          const tgt = projection([threat.targetCoords.lng, threat.targetCoords.lat]);
          if (tgt) {
            g.append('circle')
              .attr('cx', tgt[0])
              .attr('cy', tgt[1])
              .attr('r', 4.5)
              .attr('fill', '#10b981')
              .attr('stroke', '#064e3b')
              .attr('stroke-width', 1.5);
          }
        }
      });
    }

    // 4B. OVERLAY 1B: Real-Time Cross-Border DDoS Surge & BGP Route Leak Vector Particle Streams
    if (showDdosStreams || showBgpLeakStreams) {
      const activeStreams = CROSS_BORDER_DDOS_BGP_STREAMS.filter(
        (s) =>
          (s.streamType === 'DDOS_SURGE' && showDdosStreams) ||
          (s.streamType === 'BGP_ROUTE_LEAK' && showBgpLeakStreams)
      );

      activeStreams.forEach((stream) => {
        const lineGeo: any = {
          type: 'Feature',
          geometry: {
            type: 'LineString',
            coordinates: [
              [stream.originLng, stream.originLat],
              [stream.targetLng, stream.targetLat],
            ],
          },
        };
        const generatedPath = (pathGenerator as any)(lineGeo) as string | null;
        if (!generatedPath) return;

        const isDdos = stream.streamType === 'DDOS_SURGE';
        const strokeColor = isDdos ? '#f43f5e' : '#f59e0b';
        const glowColor = isDdos ? '#fb7185' : '#fbbf24';
        const isSelected = selectedVectorStream?.id === stream.id;

        g.append('path')
          .attr('d', generatedPath)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isSelected ? 3.2 : isDdos ? 2.4 : 2.1)
          .attr('stroke-opacity', isSelected ? 0.95 : 0.72)
          .attr('stroke-dasharray', isDdos ? 'none' : '5 4')
          .attr('cursor', 'pointer')
          .on('click', () => setSelectedVectorStream(stream));

        for (let p = 0; p < stream.particleCount; p++) {
          const beginOffset = ((stream.durationSec / stream.particleCount) * p).toFixed(2);
          const halo = g.append('circle')
            .attr('r', isDdos ? 5.2 : 4.6)
            .attr('fill', glowColor)
            .attr('opacity', 0.28)
            .attr('pointer-events', 'none');
          halo
            .append('animateMotion')
            .attr('dur', `${stream.durationSec}s`)
            .attr('begin', `${beginOffset}s`)
            .attr('repeatCount', 'indefinite')
            .attr('path', generatedPath);

          const core = g.append('circle')
            .attr('r', isDdos ? 2.6 : 2.3)
            .attr('fill', isDdos ? '#fff1f2' : '#fef3c7')
            .attr('stroke', strokeColor)
            .attr('stroke-width', 1)
            .attr('pointer-events', 'none');
          core
            .append('animateMotion')
            .attr('dur', `${stream.durationSec}s`)
            .attr('begin', `${beginOffset}s`)
            .attr('repeatCount', 'indefinite')
            .attr('path', generatedPath);
        }
      });
    }

    // 4C. OVERLAY 1C: Multi-Gigabit Encrypted Tunnel High-FPS SVG Particle Flows (3D Globe)
    if (showEncryptedTunnels) {
      const reducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

      MULTI_GIGABIT_ENCRYPTED_TUNNELS.forEach((tunnel, tIdx) => {
        const lineGeo: any = {
          type: 'Feature',
          geometry: {
            type: 'LineString',
            coordinates: [tunnel.sourceCoords, tunnel.targetCoords],
          },
        };
        const generatedPath = (pathGenerator as any)(lineGeo) as string | null;
        if (!generatedPath) return;

        g.append('path')
          .attr('d', generatedPath)
          .attr('fill', 'none')
          .attr('stroke', tunnel.glowColor)
          .attr('stroke-width', tunnel.throughputGbps >= 80 ? 5.2 : 3.8)
          .attr('stroke-opacity', 0.16)
          .attr('pointer-events', 'none');

        g.append('path')
          .attr('d', generatedPath)
          .attr('fill', 'none')
          .attr('stroke', tunnel.color)
          .attr('stroke-width', tunnel.throughputGbps >= 80 ? 2.1 : 1.6)
          .attr('stroke-opacity', 0.78)
          .attr('stroke-linecap', 'round')
          .attr('pointer-events', 'none');

        if (!reducedMotion) {
          for (let p = 0; p < tunnel.forwardPackets; p++) {
            const beginSec = ((tunnel.durationSec / tunnel.forwardPackets) * p + tIdx * 0.12).toFixed(2);
            const pkt = g.append('g').attr('pointer-events', 'none');
            pkt
              .append('rect')
              .attr('x', -3.6)
              .attr('y', -1.2)
              .attr('width', 7.2)
              .attr('height', 2.4)
              .attr('rx', 1.2)
              .attr('fill', '#ecfeff')
              .attr('stroke', tunnel.glowColor)
              .attr('stroke-width', 0.8);
            pkt
              .append('animateMotion')
              .attr('dur', `${tunnel.durationSec}s`)
              .attr('begin', `${beginSec}s`)
              .attr('repeatCount', 'indefinite')
              .attr('rotate', 'auto')
              .attr('path', generatedPath);
          }

          const revDur = tunnel.durationSec * 1.18;
          for (let r = 0; r < tunnel.reversePackets; r++) {
            const beginSec = ((revDur / tunnel.reversePackets) * r + tIdx * 0.18).toFixed(2);
            const revPkt = g.append('g').attr('pointer-events', 'none').attr('opacity', 0.78);
            revPkt
              .append('rect')
              .attr('x', -2.5)
              .attr('y', -0.95)
              .attr('width', 5)
              .attr('height', 1.9)
              .attr('rx', 0.95)
              .attr('fill', tunnel.glowColor);
            revPkt
              .append('animateMotion')
              .attr('dur', `${revDur.toFixed(2)}s`)
              .attr('begin', `${beginSec}s`)
              .attr('repeatCount', 'indefinite')
              .attr('rotate', 'auto')
              .attr('keyPoints', '1;0')
              .attr('keyTimes', '0;1')
              .attr('calcMode', 'linear')
              .attr('path', generatedPath);
          }
        }
      });
    }

    // 5. OVERLAY 2: Real-Time CVE Exploit Density Overlay (Golden Amber Clusters)
    if (showCveOverlay) {
      REALTIME_CVE_EXPLOITS.forEach(cve => {
        if (!isVisibleOnGlobe(cve.lat, cve.lng)) return;
        const coords = projection([cve.lng, cve.lat]);
        if (!coords) return;
        const [x, y] = coords;
        const isSelected = selectedCve?.id === cve.id;

        const pulseRadius = Math.max(12, (cve.cvssScore / 10) * 24);

        // CVE Concentric Pulse Ring
        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', pulseRadius * (isSelected ? 1.5 : 1.2))
          .attr('fill', 'rgba(245, 158, 11, 0.18)')
          .attr('stroke', '#f59e0b')
          .attr('stroke-width', isSelected ? 2 : 1.2)
          .attr('stroke-dasharray', '3 2');

        // CVE Icon/Pin
        const cvePin = g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', isSelected ? 7 : 5)
          .attr('fill', '#f59e0b')
          .attr('stroke', '#78350f')
          .attr('stroke-width', 1.5)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedCve(cve);
            setDossierTab('cve_density');
            centerD3GlobeOnCoords(cve.lat, cve.lng);
          });

        // CVE Badge Label
        g.append('text')
          .attr('x', x)
          .attr('y', y - pulseRadius - 3)
          .attr('text-anchor', 'middle')
          .attr('fill', '#fbbf24')
          .attr('font-size', '9px')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('font-weight', 'bold')
          .attr('pointer-events', 'none')
          .text(cve.cveId);
      });
    }

    // 6. OVERLAY 3: Dark-Web Telemetry Indicators (Neon Purple / Violet Beacons)
    if (showDarkWebOverlay) {
      DARKWEB_TELEMETRY_ITEMS.forEach(dw => {
        if (!isVisibleOnGlobe(dw.lat, dw.lng)) return;
        const coords = projection([dw.lng, dw.lat]);
        if (!coords) return;
        const [x, y] = coords;
        const isSelected = selectedDarkWeb?.id === dw.id;

        const dwRadius = Math.max(10, (dw.chatterVolumeScore / 100) * 22);

        // Pulsing Diamond Polygon
        const diamondPath = `M ${x} ${y - dwRadius} L ${x + dwRadius} ${y} L ${x} ${y + dwRadius} L ${x - dwRadius} ${y} Z`;

        g.append('path')
          .attr('d', diamondPath)
          .attr('fill', 'rgba(168, 85, 247, 0.22)')
          .attr('stroke', '#c084fc')
          .attr('stroke-width', isSelected ? 2 : 1.2)
          .attr('stroke-dasharray', isSelected ? 'none' : '2 2');

        // Core Marker
        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', isSelected ? 6.5 : 4.5)
          .attr('fill', '#a855f7')
          .attr('stroke', '#3b0764')
          .attr('stroke-width', 1.5)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedDarkWeb(dw);
            setDossierTab('dark_web');
            centerD3GlobeOnCoords(dw.lat, dw.lng);
          });

        // Dark Web Label
        g.append('text')
          .attr('x', x)
          .attr('y', y + dwRadius + 11)
          .attr('text-anchor', 'middle')
          .attr('fill', '#e9d5ff')
          .attr('font-size', '8.5px')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('font-weight', 'bold')
          .attr('pointer-events', 'none')
          .text(dw.sourceType);
      });
    }

    // 7. Threat Origin Beacons & Threat Halos (APT Group Nodes)
    if (showThreatVectors) {
      filteredThreats.forEach(threat => {
        if (!isVisibleOnGlobe(threat.lat, threat.lng)) return;
        const coords = projection([threat.lng, threat.lat]);
        if (!coords) return;
        const [x, y] = coords;
        const isSelected = selectedThreat.id === threat.id;

        const color = getSeverityColor(threat.severity, threat.riskScore);
        const radius = displayMetric === 'risk_index' 
          ? Math.max(8, (threat.riskScore / 100) * 20) 
          : Math.max(7, (threat.velocityPps / 4890) * 22);

        // Outer Threat Density Ring
        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', radius * (isSelected ? 1.6 : 1.2))
          .attr('fill', `${color}28`)
          .attr('stroke', color)
          .attr('stroke-width', isSelected ? 2 : 1)
          .attr('stroke-dasharray', isSelected ? 'none' : '3 2');

        // Core Origin Node
        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', isSelected ? 7 : 5)
          .attr('fill', color)
          .attr('stroke', '#020617')
          .attr('stroke-width', 1.5)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedThreat(threat);
            setDossierTab('threat_apt');
            centerD3GlobeOnCoords(threat.lat, threat.lng);
          });

        // Country Tag
        g.append('text')
          .attr('x', x)
          .attr('y', y - radius - 4)
          .attr('text-anchor', 'middle')
          .attr('fill', isSelected ? '#38bdf8' : '#cbd5e1')
          .attr('font-size', isSelected ? '11px' : '9px')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('font-weight', isSelected ? 'bold' : 'normal')
          .attr('pointer-events', 'none')
          .text(threat.countryCode);
      });
    }

    // 7c. OVERLAY 4: Risk Density Clusters & High-Severity Infrastructure Targeting Zones
    if (showRiskDensity) {
      INFRASTRUCTURE_TARGET_ZONES.forEach(zone => {
        if (!isVisibleOnGlobe(zone.lat, zone.lng)) return;
        const coords = projection([zone.lng, zone.lat]);
        if (!coords) return;
        const [zx, zy] = coords;
        const isSelected = selectedRiskZone.id === zone.id;

        const hazardRadius = Math.max(16, (zone.riskDensityScore / 100) * 32);

        // 1. Outer Blast Radius / Hazard Aura
        g.append('circle')
          .attr('cx', zx)
          .attr('cy', zy)
          .attr('r', hazardRadius * (isSelected ? 1.4 : 1.15))
          .attr('fill', 'url(#riskHeatGrad)')
          .attr('stroke', '#f43f5e')
          .attr('stroke-width', isSelected ? 2 : 1.2)
          .attr('stroke-dasharray', isSelected ? '4 2' : '2 3')
          .attr('opacity', 0.85);

        // 2. Converging Attack Vector Beams into Infrastructure Target
        filteredThreats.slice(0, 3).forEach(threat => {
          if (isVisibleOnGlobe(threat.lat, threat.lng)) {
            const threatCoords = projection([threat.lng, threat.lat]);
            if (threatCoords) {
              const [tx, ty] = threatCoords;
              g.append('line')
                .attr('x1', tx)
                .attr('y1', ty)
                .attr('x2', zx)
                .attr('y2', zy)
                .attr('stroke', '#f43f5e')
                .attr('stroke-width', 1.2)
                .attr('stroke-dasharray', '3 3')
                .attr('stroke-opacity', 0.6);
            }
          }
        });

        // 3. High-Contrast Targeting Reticle Crosshairs [ + ]
        const crosshairLen = isSelected ? 12 : 8;
        // Horizontal tick
        g.append('line')
          .attr('x1', zx - crosshairLen)
          .attr('y1', zy)
          .attr('x2', zx + crosshairLen)
          .attr('y2', zy)
          .attr('stroke', '#fda4af')
          .attr('stroke-width', 1.5)
          .attr('pointer-events', 'none');

        // Vertical tick
        g.append('line')
          .attr('x1', zx)
          .attr('y1', zy - crosshairLen)
          .attr('x2', zx)
          .attr('y2', zy + crosshairLen)
          .attr('stroke', '#fda4af')
          .attr('stroke-width', 1.5)
          .attr('pointer-events', 'none');

        // 4. Central Target Core Pin
        g.append('circle')
          .attr('cx', zx)
          .attr('cy', zy)
          .attr('r', isSelected ? 7 : 5)
          .attr('fill', '#e11d48')
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.5)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedRiskZone(zone);
            setDossierTab('risk_density');
            centerD3GlobeOnCoords(zone.lat, zone.lng);
          });

        // 5. Zone Target HUD Label Tag & City-Level Popover Labels
        if (showCityPopovers) {
          const offX = zx > width / 2 ? 18 : -165;
          const offY = zy > height / 2 ? 16 : -38;
          const popX = zx + offX;
          const popY = zy + offY;
          const popW = 158;
          const popH = 42;

          const popGroup = g.append('g')
            .attr('class', 'city-target-popover-3d')
            .attr('cursor', 'pointer')
            .on('click', () => {
              setSelectedRiskZone(zone);
              setDossierTab('risk_density');
              centerD3GlobeOnCoords(zone.lat, zone.lng);
            })
            .on('mouseenter', () => setHoveredCityTarget(zone))
            .on('mouseleave', () => setHoveredCityTarget(null));

          // Leader line
          const anchorX = offX > 0 ? popX : popX + popW;
          const anchorY = popY + popH / 2;
          popGroup.append('path')
            .attr('d', `M ${zx} ${zy} L ${anchorX} ${anchorY}`)
            .attr('fill', 'none')
            .attr('stroke', isSelected ? '#38bdf8' : '#f43f5e')
            .attr('stroke-width', 1.1)
            .attr('stroke-dasharray', '2 2')
            .attr('opacity', 0.85);

          // Card rect
          popGroup.append('rect')
            .attr('x', popX)
            .attr('y', popY)
            .attr('width', popW)
            .attr('height', popH)
            .attr('rx', 5)
            .attr('fill', '#040813f5')
            .attr('stroke', isSelected ? '#38bdf8' : '#f43f5e')
            .attr('stroke-width', isSelected ? 1.6 : 1.1);

          // Header
          popGroup.append('rect')
            .attr('x', popX)
            .attr('y', popY)
            .attr('width', popW)
            .attr('height', 15)
            .attr('rx', 5)
            .attr('fill', isSelected ? '#0d2238' : '#1e0c1a');

          // City & Country
          popGroup.append('text')
            .attr('x', popX + 5)
            .attr('y', popY + 11)
            .attr('fill', isSelected ? '#7dd3fc' : '#fda4af')
            .attr('font-size', '8px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'ui-monospace, monospace')
            .text(`${zone.name.split(' ')[0]}, ${zone.countryCode}`);

          // Score badge
          popGroup.append('text')
            .attr('x', popX + popW - 5)
            .attr('y', popY + 11)
            .attr('text-anchor', 'end')
            .attr('fill', '#fb7185')
            .attr('font-size', '7.5px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'ui-monospace, monospace')
            .text(`${zone.riskDensityScore}%`);

          // Facility Target
          popGroup.append('text')
            .attr('x', popX + 5)
            .attr('y', popY + 26)
            .attr('fill', '#38bdf8')
            .attr('font-size', '7.8px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'system-ui, sans-serif')
            .text(`🎯 ${zone.facility.slice(0, 24)}...`);

          // Sector & Purdue
          popGroup.append('text')
            .attr('x', popX + 5)
            .attr('y', popY + 36)
            .attr('fill', '#94a3b8')
            .attr('font-size', '6.8px')
            .attr('font-family', 'ui-monospace, monospace')
            .text(`${zone.purdueLevel.split('/')[0].slice(0, 16)} · ${(zone.ppsIntensity/1000).toFixed(0)}k pps`);
        } else {
          g.append('text')
            .attr('x', zx)
            .attr('y', zy + hazardRadius + 11)
            .attr('text-anchor', 'middle')
            .attr('fill', isSelected ? '#fda4af' : '#fb7185')
            .attr('font-size', isSelected ? '10px' : '8.5px')
            .attr('font-family', 'ui-monospace, monospace')
            .attr('font-weight', 'bold')
            .attr('pointer-events', 'none')
            .text(`[TARGET] ${zone.countryCode}: ${zone.riskDensityScore}%`);
        }
      });
    }

    // 7d. Submarine Optical Fiber Cables on D3 Globe (High-Visibility Dual-Glow)
    if (showSubseaCables) {
      GLOBAL_SUBSEA_CABLES.forEach(cable => {
        const lineGeo: any = {
          type: 'Feature',
          geometry: {
            type: 'LineString',
            coordinates: cable.path
          }
        };
        const isSel = selectedCable?.id === cable.id;
        const strokeColor = cable.strategicRisk === 'CRITICAL' ? '#34d399' : '#22d3ee';
        // Outer luminous halo
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isSel ? 7.5 : 5.2)
          .attr('stroke-opacity', isSel ? 0.35 : 0.22)
          .attr('pointer-events', 'none');
        // Core optical trunk line
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isSel ? 3.8 : 2.6)
          .attr('stroke-opacity', 0.96)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedCable(cable);
            setDossierTab('subsea_fiber');
          });
      });
    }

    // 7e. Critical Infrastructure Edge Nodes (High-Visibility Beacons + Labels)
    if (showEdgeNodes) {
      CRITICAL_EDGE_NODES.forEach(node => {
        if (!isVisibleOnGlobe(node.lat, node.lng)) return;
        const coords = projection([node.lng, node.lat]);
        if (!coords) return;
        const [nx, ny] = coords;
        const isSelected = selectedEdgeNode?.id === node.id;
        const nodeColor = node.threatLevel === 'CRITICAL' ? '#fb7185' : node.threatLevel === 'HIGH' ? '#fbbf24' : '#38bdf8';

        // Outer Pulse Halo
        g.append('circle')
          .attr('cx', nx)
          .attr('cy', ny)
          .attr('r', isSelected ? 15 : 11)
          .attr('fill', `${nodeColor}30`)
          .attr('stroke', nodeColor)
          .attr('stroke-width', isSelected ? 2.4 : 1.6)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedEdgeNode(node);
            setHoveredInfrastructure(node);
            setDossierTab('sat_space');
          })
          .on('mouseenter', () => setHoveredInfrastructure(node))
          .on('mouseleave', () => setHoveredInfrastructure(null));

        // High-Contrast Core
        g.append('circle')
          .attr('cx', nx)
          .attr('cy', ny)
          .attr('r', isSelected ? 6.5 : 5.2)
          .attr('fill', nodeColor)
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.8)
          .attr('pointer-events', 'none');

        g.append('circle')
          .attr('cx', nx)
          .attr('cy', ny)
          .attr('r', 2)
          .attr('fill', '#ffffff')
          .attr('pointer-events', 'none');

        // Dark-Backed Edge Node Label
        const shortName = node.name.split(' ')[0];
        const pillW = Math.max(46, shortName.length * 6.2 + 12);
        g.append('rect')
          .attr('x', nx - pillW / 2)
          .attr('y', ny - 24)
          .attr('width', pillW)
          .attr('height', 14)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.9)
          .attr('stroke', nodeColor)
          .attr('stroke-width', 0.9)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', nx)
          .attr('y', ny - 14)
          .attr('text-anchor', 'middle')
          .attr('fill', '#f8fafc')
          .attr('font-size', '8.5px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(shortName);
      });
    }

    // 7f. Satellite Vulnerability & Electronic Warfare (EW) Jamming Zones on D3 Globe
    if (showJammingZones) {
      GLOBAL_SATELLITE_JAMMING_ZONES.forEach(zone => {
        if (!isVisibleOnGlobe(zone.lat, zone.lng)) return;

        const radiusDeg = Math.min(18, zone.radiusKm / 111);
        const circleGeo = d3.geoCircle().center([zone.lng, zone.lat]).radius(radiusDeg)();
        const isSelected = selectedJammingZone?.id === zone.id;

        g.append('path')
          .datum(circleGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', '#f59e0b')
          .attr('fill-opacity', isSelected ? 0.42 : 0.28)
          .attr('stroke', '#fbbf24')
          .attr('stroke-width', isSelected ? 2.8 : 2.0)
          .attr('stroke-dasharray', '5 3')
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedJammingZone(zone);
            setDossierTab('sat_jamming');
          });

        const coords = projection([zone.lng, zone.lat]);
        if (coords) {
          const [zx, zy] = coords;
          g.append('circle')
            .attr('cx', zx)
            .attr('cy', zy)
            .attr('r', isSelected ? 22 : 15)
            .attr('fill', 'none')
            .attr('stroke', '#fb7185')
            .attr('stroke-width', 2)
            .attr('stroke-dasharray', '3 2')
            .attr('opacity', 0.95);

          g.append('circle')
            .attr('cx', zx)
            .attr('cy', zy)
            .attr('r', 6.5)
            .attr('fill', '#ef4444')
            .attr('stroke', '#ffffff')
            .attr('stroke-width', 1.8)
            .attr('cursor', 'pointer')
            .on('click', () => {
              setSelectedJammingZone(zone);
              setDossierTab('sat_jamming');
            });

          const jamText = `EW JAM: ${zone.name.split(' ')[0]}`;
          const jw = jamText.length * 5.8 + 12;
          g.append('rect')
            .attr('x', zx - jw / 2)
            .attr('y', zy + 10)
            .attr('width', jw)
            .attr('height', 15)
            .attr('rx', 3)
            .attr('fill', '#1f070c')
            .attr('fill-opacity', 0.92)
            .attr('stroke', '#fbbf24')
            .attr('stroke-width', 1)
            .attr('pointer-events', 'none');
          g.append('text')
            .attr('x', zx)
            .attr('y', zy + 20.5)
            .attr('text-anchor', 'middle')
            .attr('fill', '#fde68a')
            .attr('font-size', '9px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'ui-monospace, monospace')
            .attr('pointer-events', 'none')
            .text(jamText);
        }
      });
    }

    // 7g. Color-Coded Transoceanic Cable Segments with Simulated Seismic Degradation on D3 Globe
    if (showSeismicCableSegments) {
      SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.forEach(segment => {
        const lineGeo: any = {
          type: 'Feature',
          geometry: {
            type: 'LineString',
            coordinates: [segment.fromCoord, segment.toCoord]
          }
        };
        const isSelected = selectedCableSegment?.id === segment.id;
        // Soft glow under-stroke
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', segment.colorHex)
          .attr('stroke-width', isSelected ? 8 : 6)
          .attr('stroke-opacity', 0.28)
          .attr('pointer-events', 'none');
        // Core seismic segment stroke
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', segment.colorHex)
          .attr('stroke-width', isSelected ? 4.8 : 3.4)
          .attr('stroke-dasharray', segment.packetLossPct > 10 ? '6 3' : 'none')
          .attr('stroke-opacity', 1)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedCableSegment(segment);
            setDossierTab('seismic_risk');
          })
          .on('mouseenter', () => setHoveredCableSegment(segment))
          .on('mouseleave', () => setHoveredCableSegment(null));
      });

      // 7h. Global Undersea Seismic Fault Zones & Bathymetric Epicenters on D3 Globe
      GLOBAL_SEISMIC_FAULT_ZONES.forEach(fault => {
        if (!isVisibleOnGlobe(fault.lat, fault.lng)) return;
        const coords = projection([fault.lng, fault.lat]);
        if (!coords) return;
        const [fx, fy] = coords;
        const isSelected = selectedSeismicFault?.id === fault.id;
        const faultColor = fault.riskLevel === 'CRITICAL' ? '#fb7185' : '#fbbf24';

        g.append('circle')
          .attr('cx', fx)
          .attr('cy', fy)
          .attr('r', isSelected ? 22 : 14 + fault.simulatedMagnitude * 1.4)
          .attr('fill', `${faultColor}33`)
          .attr('stroke', faultColor)
          .attr('stroke-width', 2.0)
          .attr('stroke-dasharray', '4 2')
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedSeismicFault(fault);
            setDossierTab('seismic_risk');
          });

        g.append('circle')
          .attr('cx', fx)
          .attr('cy', fy)
          .attr('r', 6.5)
          .attr('fill', faultColor)
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.8)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedSeismicFault(fault);
            setDossierTab('seismic_risk');
          });

        g.append('rect')
          .attr('x', fx - 18)
          .attr('y', fy - 24)
          .attr('width', 36)
          .attr('height', 14)
          .attr('rx', 3)
          .attr('fill', '#1f070c')
          .attr('fill-opacity', 0.92)
          .attr('stroke', faultColor)
          .attr('stroke-width', 0.9)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', fx)
          .attr('y', fy - 14)
          .attr('text-anchor', 'middle')
          .attr('fill', '#fecaca')
          .attr('font-size', '9px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(`M${fault.simulatedMagnitude}`);
      });
    }

    // 7i. Major Infrastructure Stations (Cable Landing Stations & LEO/MEO Teleports) on D3 Globe
    if (showStationsOverlay) {
      MAJOR_INFRASTRUCTURE_STATIONS.forEach(station => {
        if (!isVisibleOnGlobe(station.lat, station.lng)) return;
        const coords = projection([station.lng, station.lat]);
        if (!coords) return;
        const [sx, sy] = coords;
        const isSelected = selectedStation?.id === station.id;
        const isLanding = station.type === 'SUBSEA_LANDING_STATION';
        const isAlert = station.connectionStatus === 'SEISMIC_ALERT';
        const pinColor = isLanding ? '#34d399' : '#c084fc';

        if (isAlert) {
          g.append('circle')
            .attr('cx', sx)
            .attr('cy', sy)
            .attr('r', 14)
            .attr('fill', '#ef444428')
            .attr('stroke', '#fb7185')
            .attr('stroke-width', 2)
            .attr('stroke-dasharray', '3 2');
        }

        // Outer glow halo
        g.append('circle')
          .attr('cx', sx)
          .attr('cy', sy)
          .attr('r', isSelected ? 12 : 9.5)
          .attr('fill', `${pinColor}33`)
          .attr('pointer-events', 'none');

        g.append('circle')
          .attr('cx', sx)
          .attr('cy', sy)
          .attr('r', isSelected ? 8.5 : 6.5)
          .attr('fill', pinColor)
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.8)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedStation(station);
            setDossierTab('landing_stations');
          })
          .on('mouseenter', () => setHoveredStation(station))
          .on('mouseleave', () => setHoveredStation(null));

        // Dark-backed crisp station city label
        const labelTxt = `${station.city.split(' ')[0]} ${station.rttLatencyMs}ms`;
        const lw = labelTxt.length * 5.6 + 10;
        g.append('rect')
          .attr('x', sx - lw / 2)
          .attr('y', sy + 9)
          .attr('width', lw)
          .attr('height', 14)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.9)
          .attr('stroke', pinColor)
          .attr('stroke-width', 0.85)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', sx)
          .attr('y', sy + 19)
          .attr('text-anchor', 'middle')
          .attr('fill', isLanding ? '#a7f3d0' : '#f3e8ff')
          .attr('font-size', '8.5px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(labelTxt);
      });
    }

    // 7j. Active Satellite Constellation Craft & Downlink Beams on D3 Globe
    if (showSatelliteLayer) {
      GLOBAL_SATELLITE_FLEET.forEach(sat => {
        const satLat = Math.max(-72, Math.min(72, sat.downlinkTarget.lat + 8));
        const satLng = sat.downlinkTarget.lng + (sat.orbitType === 'LEO' ? 6 : -10);
        if (!isVisibleOnGlobe(satLat, satLng)) return;
        const satCoords = projection([satLng, satLat]);
        const targetCoords = projection([sat.downlinkTarget.lng, sat.downlinkTarget.lat]);
        if (!satCoords) return;
        const [ox, oy] = satCoords;
        const isSel = selectedSatellite?.id === sat.id;

        if (targetCoords && isVisibleOnGlobe(sat.downlinkTarget.lat, sat.downlinkTarget.lng)) {
          g.append('line')
            .attr('x1', ox)
            .attr('y1', oy)
            .attr('x2', targetCoords[0])
            .attr('y2', targetCoords[1])
            .attr('stroke', sat.colorHex)
            .attr('stroke-width', isSel ? 2.6 : 1.8)
            .attr('stroke-dasharray', '4 3')
            .attr('stroke-opacity', 0.9)
            .attr('pointer-events', 'none');
        }

        // Concentric Signal Integrity Pulse Ring
        g.append('circle')
          .attr('cx', ox)
          .attr('cy', oy)
          .attr('r', isSel ? 17 : 13)
          .attr('fill', `${sat.colorHex}26`)
          .attr('stroke', sat.colorHex)
          .attr('stroke-width', 1.6)
          .attr('stroke-dasharray', '3 2')
          .attr('pointer-events', 'none');

        // Solar Panels + Spacecraft Core Group
        const satG = g.append('g')
          .attr('transform', `translate(${ox}, ${oy})`)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedSatellite(sat);
            setDossierTab('sat_space');
          });

        satG.append('rect')
          .attr('x', -15).attr('y', -3.5).attr('width', 8.5).attr('height', 7).attr('rx', 1)
          .attr('fill', '#38bdf8').attr('stroke', '#ffffff').attr('stroke-width', 0.9);
        satG.append('rect')
          .attr('x', 6.5).attr('y', -3.5).attr('width', 8.5).attr('height', 7).attr('rx', 1)
          .attr('fill', '#38bdf8').attr('stroke', '#ffffff').attr('stroke-width', 0.9);
        satG.append('circle')
          .attr('r', isSel ? 7 : 6)
          .attr('fill', '#0f172a').attr('stroke', sat.colorHex).attr('stroke-width', 2.2);
        satG.append('circle')
          .attr('r', 2.6)
          .attr('fill', '#ffffff');

        // High-Contrast Callout Label
        const satShort = sat.name.split(' ')[0];
        const sw = satShort.length * 6 + 34;
        g.append('rect')
          .attr('x', ox - sw / 2)
          .attr('y', oy - 26)
          .attr('width', sw)
          .attr('height', 15)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.94)
          .attr('stroke', sat.colorHex)
          .attr('stroke-width', 1.1)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', ox)
          .attr('y', oy - 15.5)
          .attr('text-anchor', 'middle')
          .attr('fill', '#f8fafc')
          .attr('font-size', '8.5px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(`${satShort} · ${sat.orbitType}`);
      });
    }

    // 7d. Geo-Pinned SOC Ticketing Overlay on D3 3D Globe
    if (showSocTicketsOverlay) {
      allGeoTickets.forEach((tkt) => {
        const dist = d3.geoDistance([tkt.lng, tkt.lat], [-d3Rotation[0], -d3Rotation[1]]);
        if (dist >= Math.PI / 2) return;
        const projected = projection([tkt.lng, tkt.lat]);
        if (!projected) return;
        const [tx, ty] = projected;
        const isSel = selectedGeoTicket?.id === tkt.id;
        const pinColor =
          tkt.status === 'RESOLVED'
            ? '#10b981'
            : tkt.priority === 'P1_CRITICAL'
              ? '#f43f5e'
              : tkt.priority === 'P2_HIGH'
                ? '#f59e0b'
                : '#38bdf8';

        const tktG = g
          .append('g')
          .attr('transform', `translate(${tx}, ${ty})`)
          .style('cursor', 'pointer')
          .on('click', (event) => {
            event.stopPropagation();
            setSelectedGeoTicket(tkt);
            setDossierTab('soc_tickets');
          });

        tktG
          .append('rect')
          .attr('x', -9)
          .attr('y', -9)
          .attr('width', 18)
          .attr('height', 18)
          .attr('rx', 4)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.94)
          .attr('stroke', pinColor)
          .attr('stroke-width', isSel ? 2.4 : 1.5);

        tktG
          .append('text')
          .attr('y', 3)
          .attr('text-anchor', 'middle')
          .attr('fill', pinColor)
          .attr('font-size', '8px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .text(tkt.priority.slice(0, 2));

        const labelText = `${tkt.ticketId} · ${tkt.status}`;
        const lw = labelText.length * 5.2 + 12;
        g.append('rect')
          .attr('x', tx - lw / 2)
          .attr('y', ty - 25)
          .attr('width', lw)
          .attr('height', 13.5)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.92)
          .attr('stroke', pinColor)
          .attr('stroke-width', 1)
          .attr('pointer-events', 'none');

        g.append('text')
          .attr('x', tx)
          .attr('y', ty - 15.5)
          .attr('text-anchor', 'middle')
          .attr('fill', '#f8fafc')
          .attr('font-size', '8px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(labelText);
      });
    }

    // 8. Outer Atmospheric Glow Overlay
    g.append('circle')
      .attr('cx', width / 2)
      .attr('cy', height / 2)
      .attr('r', d3Scale * 1.02)
      .attr('fill', 'url(#haloGrad)')
      .attr('pointer-events', 'none');

    // 9. D3 Drag Gesture to Rotate Globe (yaw & pitch)
    const dragBehavior = d3.drag<SVGSVGElement, unknown>()
      .on('drag', (event) => {
        const sensitivity = 0.35;
        setD3Rotation(prev => [
          prev[0] + event.dx * sensitivity,
          Math.max(-85, Math.min(85, prev[1] - event.dy * sensitivity))
        ]);
      });

    svg.call(dragBehavior as any);

    // Wheel Zoom on SVG
    const handleWheel = (e: WheelEvent) => {
      e.preventDefault();
      const delta = e.deltaY < 0 ? 15 : -15;
      setD3Scale(prev => Math.max(120, Math.min(480, prev + delta)));
    };

    const currentSvg = d3GlobeSvgRef.current;
    currentSvg.addEventListener('wheel', handleWheel, { passive: false });

    return () => {
      currentSvg.removeEventListener('wheel', handleWheel);
    };
  }, [viewMode, d3Rotation, d3Scale, filteredThreats, selectedThreat, selectedCve, selectedDarkWeb, selectedRiskZone, showThreatVectors, showDdosStreams, showBgpLeakStreams, showEncryptedTunnels, selectedVectorStream, showCveOverlay, showDarkWebOverlay, showRiskDensity, showCityPopovers, displayMetric, showCountryBorders, showSubseaCables, showEdgeNodes, selectedCable, selectedEdgeNode, showJammingZones, selectedJammingZone, showSeismicCableSegments, showStationsOverlay, selectedCableSegment, selectedSeismicFault, selectedStation, showSatelliteLayer, selectedSatellite, showSocTicketsOverlay, allGeoTickets, selectedGeoTicket]);

  // Auto-Rotate Animation for D3 Globe (pauses cleanly while hovering so inspection/clicks never flicker)
  useEffect(() => {
    if (viewMode !== 'd3_globe' || !autoRotate || isGlobeHovered) return;
    const interval = setInterval(() => {
      setD3Rotation(prev => [prev[0] + 0.4, prev[1]]);
    }, 90);
    return () => clearInterval(interval);
  }, [viewMode, autoRotate, isGlobeHovered]);

  // ==============================================================
  // 2. Three.js WebGL 3D Cyber Globe Engine
  // ==============================================================
  useEffect(() => {
    if (viewMode !== '3d_webgl' || !mount3dWebglRef.current) return;

    let animId: number;
    const container = mount3dWebglRef.current;
    const width = container.clientWidth || 800;
    const height = container.clientHeight || 520;

    const scene = new THREE.Scene();
    scene.background = new THREE.Color(0x030712);

    const camera = new THREE.PerspectiveCamera(45, width / height, 0.1, 1000);
    camera.position.set(0, 3.2, 5.8);

    const renderer = new THREE.WebGLRenderer({ antialias: true, alpha: true, powerPreference: 'high-performance' });
    renderer.setSize(width, height);
    renderer.setPixelRatio(Math.min(window.devicePixelRatio, 2));
    container.appendChild(renderer.domElement);

    const controls = new OrbitControls(camera, renderer.domElement);
    controls.enableDamping = true;
    controls.dampingFactor = 0.05;
    controls.minDistance = 3.2;
    controls.maxDistance = 9.5;
    controls.autoRotate = autoRotate;
    controls.autoRotateSpeed = 0.8;

    const EARTH_RADIUS = 2.2;
    const sphereGeo = new THREE.SphereGeometry(EARTH_RADIUS, 48, 48);
    const sphereMat = new THREE.MeshBasicMaterial({ color: 0x0c1b33 });
    const earthMesh = new THREE.Mesh(sphereGeo, sphereMat);
    scene.add(earthMesh);

    const wireGeo = new THREE.SphereGeometry(EARTH_RADIUS * 1.002, 36, 18);
    const wireMat = new THREE.MeshBasicMaterial({ color: 0x1e3a5f, wireframe: true, transparent: true, opacity: 0.25 });
    const wireMesh = new THREE.Mesh(wireGeo, wireMat);
    scene.add(wireMesh);

    const glowGeo = new THREE.SphereGeometry(EARTH_RADIUS * 1.05, 32, 32);
    const glowMat = new THREE.MeshBasicMaterial({ color: 0x0284c7, transparent: true, opacity: 0.16, side: THREE.BackSide });
    const glowMesh = new THREE.Mesh(glowGeo, glowMat);
    scene.add(glowMesh);

    const latLngToVector3 = (lat: number, lng: number, radius: number): THREE.Vector3 => {
      const phi = (90 - lat) * (Math.PI / 180);
      const theta = (lng + 180) * (Math.PI / 180);
      const x = -(radius * Math.sin(phi) * Math.cos(theta));
      const z = radius * Math.sin(phi) * Math.sin(theta);
      const y = radius * Math.cos(phi);
      return new THREE.Vector3(x, y, z);
    };

    // Factual Land Point Cloud (crisp visibility against ocean sphere)
    const landDots = generateFactualLandDots(2600);
    const dotPositions: number[] = [];
    landDots.forEach(pt => {
      const pos = latLngToVector3(pt.lat, pt.lng, EARTH_RADIUS * 1.004);
      dotPositions.push(pos.x, pos.y, pos.z);
    });

    const dotGeo = new THREE.BufferGeometry();
    dotGeo.setAttribute('position', new THREE.Float32BufferAttribute(dotPositions, 3));
    const dotMat = new THREE.PointsMaterial({ color: 0x7dd3fc, size: 0.032, transparent: true, opacity: 0.58 });
    const landPoints = new THREE.Points(dotGeo, dotMat);
    scene.add(landPoints);

    // Factual 3D Vector Coastlines (Natural Earth 110m - High Visibility)
    const coastSegments = getFactualCoastlineSegments(EARTH_RADIUS * 1.003);
    if (coastSegments.length > 0) {
      const coastGeo = new THREE.BufferGeometry();
      coastGeo.setAttribute('position', new THREE.Float32BufferAttribute(coastSegments, 3));
      const coastMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.88 });
      const coastLines = new THREE.LineSegments(coastGeo, coastMat);
      scene.add(coastLines);
    }

    // Factual 3D Sovereign Country Borders
    if (showCountryBorders) {
      const borderSegments = getFactualBorderSegments(EARTH_RADIUS * 1.002);
      if (borderSegments.length > 0) {
        const borderGeo = new THREE.BufferGeometry();
        borderGeo.setAttribute('position', new THREE.Float32BufferAttribute(borderSegments, 3));
        const borderMat = new THREE.LineBasicMaterial({ color: 0x38bdf8, transparent: true, opacity: 0.45 });
        const borderLines = new THREE.LineSegments(borderGeo, borderMat);
        scene.add(borderLines);
      }
    }

    // Ballistic Arcs & Photons
    const photonMeshes: { mesh: THREE.Mesh; curve: THREE.QuadraticBezierCurve3; progress: number; speed: number }[] = [];
    const beaconMeshes: THREE.Mesh[] = [];

    if (showThreatVectors) {
      filteredThreats.forEach((threat) => {
        const sourcePos = latLngToVector3(threat.lat, threat.lng, EARTH_RADIUS * 1.015);
        const targetPos = latLngToVector3(threat.targetCoords.lat, threat.targetCoords.lng, EARTH_RADIUS * 1.015);

        const colorHex = threat.severity === 'critical' ? 0xef4444 : threat.severity === 'high' ? 0xf59e0b : 0x22d3ee;
        const beaconGeo = new THREE.CylinderGeometry(0.015, 0.035, 0.22, 12);
        beaconGeo.translate(0, 0.11, 0);
        const beaconMat = new THREE.MeshBasicMaterial({ color: colorHex });
        const beacon = new THREE.Mesh(beaconGeo, beaconMat);
        beacon.position.copy(sourcePos);
        beacon.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), sourcePos.clone().normalize());
        scene.add(beacon);
        beaconMeshes.push(beacon);

        // Target Defense Node
        const targetGeo = new THREE.SphereGeometry(0.035, 12, 12);
        const targetMat = new THREE.MeshBasicMaterial({ color: 0x10b981 });
        const targetMesh = new THREE.Mesh(targetGeo, targetMat);
        targetMesh.position.copy(targetPos);
        scene.add(targetMesh);

        // 3D Ballistic Trajectory
        const midPoint = sourcePos.clone().add(targetPos).multiplyScalar(0.5);
        const dist = sourcePos.distanceTo(targetPos);
        const arcHeight = Math.max(0.4, dist * 0.45);
        midPoint.normalize().multiplyScalar(EARTH_RADIUS + arcHeight);

        const curve = new THREE.QuadraticBezierCurve3(sourcePos, midPoint, targetPos);
        const points = curve.getPoints(40);
        const curveGeo = new THREE.BufferGeometry().setFromPoints(points);
        const curveMat = new THREE.LineBasicMaterial({ color: colorHex, transparent: true, opacity: 0.6 });
        const arcLine = new THREE.Line(curveGeo, curveMat);
        scene.add(arcLine);

        // Traveling Photon
        const photonGeo = new THREE.SphereGeometry(0.038, 8, 8);
        const photonMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
        const photon = new THREE.Mesh(photonGeo, photonMat);
        scene.add(photon);

        photonMeshes.push({
          mesh: photon,
          curve,
          progress: Math.random(),
          speed: 0.008 + (threat.velocityPps / 10000) * 0.015,
        });
      });
    }

    // CVE Exploit Mesh Indicators on 3D Globe
    if (showCveOverlay) {
      REALTIME_CVE_EXPLOITS.forEach(cve => {
        const cvePos = latLngToVector3(cve.lat, cve.lng, EARTH_RADIUS * 1.02);
        const cveGeo = new THREE.SphereGeometry(0.045, 10, 10);
        const cveMat = new THREE.MeshBasicMaterial({ color: 0xf59e0b });
        const cveMesh = new THREE.Mesh(cveGeo, cveMat);
        cveMesh.position.copy(cvePos);
        scene.add(cveMesh);
      });
    }

    // Dark-Web Indicators on 3D Globe
    if (showDarkWebOverlay) {
      DARKWEB_TELEMETRY_ITEMS.forEach(dw => {
        const dwPos = latLngToVector3(dw.lat, dw.lng, EARTH_RADIUS * 1.02);
        const dwGeo = new THREE.OctahedronGeometry(0.05, 0);
        const dwMat = new THREE.MeshBasicMaterial({ color: 0xc084fc });
        const dwMesh = new THREE.Mesh(dwGeo, dwMat);
        dwMesh.position.copy(dwPos);
        scene.add(dwMesh);
      });
    }

    // Critical Infrastructure Edge Nodes (High-Visibility 3D Illuminated Towers + Base Rings)
    if (showEdgeNodes) {
      const upVec = new THREE.Vector3(0, 1, 0);
      const zVec = new THREE.Vector3(0, 0, 1);
      CRITICAL_EDGE_NODES.forEach(node => {
        const nodePos = latLngToVector3(node.lat, node.lng, EARTH_RADIUS * 1.012);
        const normal = nodePos.clone().normalize();
        const colorHex = node.threatLevel === 'CRITICAL' ? 0xfb7185 : node.threatLevel === 'HIGH' ? 0xfbbf24 : 0x38bdf8;

        const towerGroup = new THREE.Group();
        const spireGeo = new THREE.CylinderGeometry(0.028, 0.062, 0.28, 12);
        spireGeo.translate(0, 0.14, 0);
        const spireMat = new THREE.MeshBasicMaterial({ color: colorHex });
        towerGroup.add(new THREE.Mesh(spireGeo, spireMat));

        // Bright white beacon crown on top of tower
        const crownGeo = new THREE.SphereGeometry(0.048, 12, 12);
        crownGeo.translate(0, 0.29, 0);
        const crownMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
        towerGroup.add(new THREE.Mesh(crownGeo, crownMat));

        towerGroup.position.copy(nodePos);
        towerGroup.quaternion.setFromUnitVectors(upVec, normal);
        scene.add(towerGroup);

        // Luminous base collar ring
        const baseRingGeo = new THREE.RingGeometry(0.068, 0.105, 20);
        const baseRingMat = new THREE.MeshBasicMaterial({
          color: colorHex,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.85
        });
        const baseRing = new THREE.Mesh(baseRingGeo, baseRingMat);
        baseRing.position.copy(nodePos);
        baseRing.quaternion.setFromUnitVectors(zVec, normal);
        scene.add(baseRing);
      });
    }

    // Submarine Optical Fiber Cables on 3D Ocean Surface (Glowing 3D TubeGeometry Conduits)
    if (showSubseaCables) {
      GLOBAL_SUBSEA_CABLES.forEach(cable => {
        const points = cable.path.map(([lng, lat]) => latLngToVector3(lat, lng, EARTH_RADIUS * 1.008));
        if (points.length < 2) return;
        const curve = new THREE.CatmullRomCurve3(points);
        const tubularSegments = Math.max(24, cable.path.length * 10);
        const cableGeo = new THREE.TubeGeometry(curve, tubularSegments, 0.015, 6, false);
        const cableMat = new THREE.MeshBasicMaterial({
          color: cable.strategicRisk === 'CRITICAL' ? 0x34d399 : 0x22d3ee,
          transparent: true,
          opacity: 0.92
        });
        const cableTube = new THREE.Mesh(cableGeo, cableMat);
        scene.add(cableTube);
      });
    }

    // Subsea Cable Segments with Seismic Risk in WebGL (Thick Color-Coded 3D Tubes + Epicenter Rings)
    if (showSeismicCableSegments) {
      SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.forEach(seg => {
        const p1 = latLngToVector3(seg.fromCoord[1], seg.fromCoord[0], EARTH_RADIUS * 1.011);
        const p2 = latLngToVector3(seg.toCoord[1], seg.toCoord[0], EARTH_RADIUS * 1.011);
        const midLat = (seg.fromCoord[1] + seg.toCoord[1]) / 2;
        const midLng = (seg.fromCoord[0] + seg.toCoord[0]) / 2;
        const mid = latLngToVector3(midLat, midLng, EARTH_RADIUS * 1.016);
        const curve = new THREE.CatmullRomCurve3([p1, mid, p2]);
        const segGeo = new THREE.TubeGeometry(curve, 18, 0.024, 8, false);
        const hexVal = parseInt(seg.colorHex.replace('#', '0x'), 16);
        const segMat = new THREE.MeshBasicMaterial({
          color: hexVal,
          transparent: true,
          opacity: 0.98
        });
        const segTube = new THREE.Mesh(segGeo, segMat);
        scene.add(segTube);
      });

      // Undersea Seismic Fault Zones in WebGL (Bold Concentric Warning Rings + Core)
      GLOBAL_SEISMIC_FAULT_ZONES.forEach(fault => {
        const faultPos = latLngToVector3(fault.lat, fault.lng, EARTH_RADIUS * 1.014);
        const faultColor = fault.riskLevel === 'CRITICAL' ? 0xfb7185 : 0xfbbf24;

        const ringGeo = new THREE.RingGeometry(0.075, 0.145, 24);
        const ringMat = new THREE.MeshBasicMaterial({
          color: faultColor,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.92
        });
        const ringMesh = new THREE.Mesh(ringGeo, ringMat);
        ringMesh.position.copy(faultPos);
        ringMesh.lookAt(new THREE.Vector3(0, 0, 0));
        scene.add(ringMesh);

        const coreGeo = new THREE.SphereGeometry(0.048, 12, 12);
        const coreMat = new THREE.MeshBasicMaterial({ color: 0xffffff });
        const coreMesh = new THREE.Mesh(coreGeo, coreMat);
        coreMesh.position.copy(faultPos);
        scene.add(coreMesh);
      });
    }

    // Major Stations in WebGL (Enlarged Luminous Octahedron Beacons + White Halo Rings)
    if (showStationsOverlay) {
      const zVec = new THREE.Vector3(0, 0, 1);
      MAJOR_INFRASTRUCTURE_STATIONS.forEach(st => {
        const stPos = latLngToVector3(st.lat, st.lng, EARTH_RADIUS * 1.015);
        const normal = stPos.clone().normalize();
        const isLanding = st.type === 'SUBSEA_LANDING_STATION';
        const stColor = isLanding ? 0x34d399 : 0xc084fc;

        const stGeo = new THREE.OctahedronGeometry(0.068, 0);
        const stMat = new THREE.MeshBasicMaterial({ color: stColor });
        const stMesh = new THREE.Mesh(stGeo, stMat);
        stMesh.position.copy(stPos);
        scene.add(stMesh);

        const haloGeo = new THREE.RingGeometry(0.078, 0.11, 18);
        const haloMat = new THREE.MeshBasicMaterial({
          color: 0xffffff,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.85
        });
        const haloMesh = new THREE.Mesh(haloGeo, haloMat);
        haloMesh.position.copy(stPos);
        haloMesh.quaternion.setFromUnitVectors(zVec, normal);
        scene.add(haloMesh);
      });
    }

    // Satellite Constellations in Orbital Planes (Composite High-Visibility 3D Craft + Signal Integrity Pulse Halo)
    const satelliteObjects: {
      mesh: THREE.Group;
      pulseRing: THREE.Mesh;
      sat: SatelliteAsset;
      orbitRadius: number;
      speed: number;
      currentAngle: number;
      downlinkLine?: THREE.Line;
      downlinkPositions?: Float32Array;
      targetPos: THREE.Vector3;
    }[] = [];

    if (showSatelliteLayer) {
      const zVec = new THREE.Vector3(0, 0, 1);
      GLOBAL_SATELLITE_FLEET.forEach(sat => {
        const orbitRadius = EARTH_RADIUS * sat.orbitRadiusRatio;
        const satThreeColor = new THREE.Color(sat.colorHex);

        // High-Visibility Orbital Track Ring
        const ringPoints: THREE.Vector3[] = [];
        const segments = 80;
        const incRad = (sat.inclinationDeg * Math.PI) / 180;
        for (let i = 0; i <= segments; i++) {
          const u = (i / segments) * Math.PI * 2;
          const x = orbitRadius * Math.cos(u);
          const z = orbitRadius * Math.sin(u);
          const yRot = z * Math.sin(incRad);
          const zRot = z * Math.cos(incRad);
          ringPoints.push(new THREE.Vector3(x, yRot, zRot));
        }
        const orbitGeo = new THREE.BufferGeometry().setFromPoints(ringPoints);
        const orbitMat = new THREE.LineBasicMaterial({
          color: satThreeColor,
          transparent: true,
          opacity: 0.52
        });
        const orbitRing = new THREE.Line(orbitGeo, orbitMat);
        scene.add(orbitRing);

        // Composite Multi-Part High-Visibility 3D Satellite Craft (~2.2x larger)
        const satGroup = new THREE.Group();

        // 1. Metallic Gold Foil Thermal Spacecraft Bus
        const busGeo = new THREE.BoxGeometry(0.12, 0.12, 0.15);
        const busMat = new THREE.MeshBasicMaterial({ color: 0xfde047 });
        satGroup.add(new THREE.Mesh(busGeo, busMat));

        // 2. White Instrument Collar
        const collarGeo = new THREE.BoxGeometry(0.14, 0.04, 0.16);
        const collarMat = new THREE.MeshBasicMaterial({ color: 0xf8fafc });
        satGroup.add(new THREE.Mesh(collarGeo, collarMat));

        // 3. Wide Luminous Sapphire Solar Array Wings + Bright Rim Bars
        const panelGeo = new THREE.BoxGeometry(0.38, 0.095, 0.014);
        const panelMat = new THREE.MeshBasicMaterial({ color: 0x38bdf8 });
        const trimGeo = new THREE.BoxGeometry(0.39, 0.014, 0.018);
        const trimMat = new THREE.MeshBasicMaterial({ color: 0xe0f2fe });

        const leftPanel = new THREE.Mesh(panelGeo, panelMat);
        leftPanel.position.set(-0.27, 0, 0);
        satGroup.add(leftPanel);
        const leftTrim = new THREE.Mesh(trimGeo, trimMat);
        leftTrim.position.set(-0.27, 0, 0);
        satGroup.add(leftTrim);

        const rightPanel = new THREE.Mesh(panelGeo, panelMat);
        rightPanel.position.set(0.27, 0, 0);
        satGroup.add(rightPanel);
        const rightTrim = new THREE.Mesh(trimGeo, trimMat);
        rightTrim.position.set(0.27, 0, 0);
        satGroup.add(rightTrim);

        // 4. Parabolic Dish Antenna Cone
        const dishGeo = new THREE.ConeGeometry(0.065, 0.055, 12);
        const dishMat = new THREE.MeshBasicMaterial({ color: 0xe2e8f0 });
        const dishMesh = new THREE.Mesh(dishGeo, dishMat);
        dishMesh.position.set(0, -0.09, 0);
        satGroup.add(dishMesh);

        // 5. Glowing Optical Status Beacon Core
        const beaconGeo = new THREE.SphereGeometry(0.06, 12, 12);
        const beaconMat = new THREE.MeshBasicMaterial({ color: satThreeColor });
        const beaconMesh = new THREE.Mesh(beaconGeo, beaconMat);
        beaconMesh.position.set(0, 0.09, 0);
        satGroup.add(beaconMesh);

        // 6. Animated Signal Integrity Pulse Halo Ring
        const pulseRingGeo = new THREE.RingGeometry(0.14, 0.19, 24);
        const pulseRingMat = new THREE.MeshBasicMaterial({
          color: satThreeColor,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.85
        });
        const pulseRing = new THREE.Mesh(pulseRingGeo, pulseRingMat);
        satGroup.add(pulseRing);

        scene.add(satGroup);

        // Ground Target Vector, Ground Teleport Ring & Bright Downlink Laser Ray
        const targetPos = latLngToVector3(sat.downlinkTarget.lat, sat.downlinkTarget.lng, EARTH_RADIUS * 1.015);
        const groundRingGeo = new THREE.RingGeometry(0.045, 0.085, 18);
        const groundRingMat = new THREE.MeshBasicMaterial({
          color: satThreeColor,
          side: THREE.DoubleSide,
          transparent: true,
          opacity: 0.9
        });
        const groundRing = new THREE.Mesh(groundRingGeo, groundRingMat);
        groundRing.position.copy(targetPos);
        groundRing.quaternion.setFromUnitVectors(zVec, targetPos.clone().normalize());
        scene.add(groundRing);

        const downlinkPositions = new Float32Array([
          satGroup.position.x, satGroup.position.y, satGroup.position.z,
          targetPos.x, targetPos.y, targetPos.z
        ]);
        const beamGeo = new THREE.BufferGeometry();
        beamGeo.setAttribute('position', new THREE.BufferAttribute(downlinkPositions, 3));
        const beamMat = new THREE.LineBasicMaterial({
          color: satThreeColor,
          transparent: true,
          opacity: 0.92
        });
        const downlinkLine = new THREE.Line(beamGeo, beamMat);
        scene.add(downlinkLine);

        satelliteObjects.push({
          mesh: satGroup,
          pulseRing,
          sat,
          orbitRadius,
          speed: (sat.speedKmh / 27000) * 0.007,
          currentAngle: sat.initialTheta,
          downlinkLine,
          downlinkPositions,
          targetPos
        });
      });
    }

    // Satellite Jamming & Interference Hazard Zones in 3D WebGL (Larger & Brighter)
    const jammingMeshes: { disk: THREE.Mesh; spire: THREE.Mesh }[] = [];
    if (showJammingZones) {
      GLOBAL_SATELLITE_JAMMING_ZONES.forEach(zone => {
        const centerPos = latLngToVector3(zone.lat, zone.lng, EARTH_RADIUS * 1.018);
        const normal = centerPos.clone().normalize();

        const radiusNorm = Math.max(0.18, (zone.radiusKm / 500) * 0.36);
        const ringGeo = new THREE.RingGeometry(0.055, radiusNorm, 32);
        const ringMat = new THREE.MeshBasicMaterial({
          color: 0xfbbf24,
          transparent: true,
          opacity: 0.68,
          side: THREE.DoubleSide
        });
        const disk = new THREE.Mesh(ringGeo, ringMat);
        disk.position.copy(centerPos);
        disk.quaternion.setFromUnitVectors(new THREE.Vector3(0, 0, 1), normal);
        scene.add(disk);

        const spireGeo = new THREE.CylinderGeometry(0.01, 0.068, 0.42, 12);
        spireGeo.translate(0, 0.21, 0);
        const spireMat = new THREE.MeshBasicMaterial({ color: 0xfb7185, transparent: true, opacity: 0.92 });
        const spire = new THREE.Mesh(spireGeo, spireMat);
        spire.position.copy(centerPos);
        spire.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), normal);
        scene.add(spire);

        jammingMeshes.push({ disk, spire });
      });
    }

    // 3D Composite SOC Ticket Beacons (Base Ring + Mast + Rotating Priority Octahedron)
    const ticketBeaconMeshes: {
      group: THREE.Group;
      gem: THREE.Mesh;
      geometries: THREE.BufferGeometry[];
      materials: THREE.Material[];
    }[] = [];

    if (showSocTicketsOverlay) {
      allGeoTickets.forEach((tkt) => {
        const pos = latLngToVector3(tkt.lat, tkt.lng, EARTH_RADIUS * 1.005);
        const normal = pos.clone().normalize();
        const colorHex =
          tkt.status === 'RESOLVED'
            ? 0x10b981
            : tkt.priority === 'P1_CRITICAL'
              ? 0xf43f5e
              : tkt.priority === 'P2_HIGH'
                ? 0xf59e0b
                : 0x38bdf8;

        const beaconGroup = new THREE.Group();
        beaconGroup.position.copy(pos);
        beaconGroup.quaternion.setFromUnitVectors(new THREE.Vector3(0, 1, 0), normal);

        const baseGeo = new THREE.RingGeometry(0.04, 0.085, 24);
        baseGeo.rotateX(-Math.PI / 2);
        const baseMat = new THREE.MeshBasicMaterial({
          color: colorHex,
          transparent: true,
          opacity: 0.85,
          side: THREE.DoubleSide,
        });
        const baseRing = new THREE.Mesh(baseGeo, baseMat);
        beaconGroup.add(baseRing);

        const mastGeo = new THREE.CylinderGeometry(0.012, 0.018, 0.28, 10);
        mastGeo.translate(0, 0.14, 0);
        const mastMat = new THREE.MeshBasicMaterial({
          color: colorHex,
          transparent: true,
          opacity: 0.9,
        });
        const mast = new THREE.Mesh(mastGeo, mastMat);
        beaconGroup.add(mast);

        const gemGeo = new THREE.OctahedronGeometry(0.075, 0);
        const gemMat = new THREE.MeshBasicMaterial({
          color: colorHex,
        });
        const gem = new THREE.Mesh(gemGeo, gemMat);
        gem.position.set(0, 0.34, 0);
        beaconGroup.add(gem);

        scene.add(beaconGroup);
        ticketBeaconMeshes.push({
          group: beaconGroup,
          gem,
          geometries: [baseGeo, mastGeo, gemGeo],
          materials: [baseMat, mastMat, gemMat],
        });
      });
    }

    const handleResize = () => {
      if (!mount3dWebglRef.current) return;
      const w = mount3dWebglRef.current.clientWidth || 800;
      const h = mount3dWebglRef.current.clientHeight || 540;
      camera.aspect = w / h;
      camera.updateProjectionMatrix();
      renderer.setSize(w, h);
    };
    window.addEventListener('resize', handleResize);
    const resizeObserver = typeof ResizeObserver !== 'undefined' ? new ResizeObserver(handleResize) : null;
    if (resizeObserver) resizeObserver.observe(container);

    const clock = new THREE.Clock();
    const animate = () => {
      animId = requestAnimationFrame(animate);
      controls.update();

      photonMeshes.forEach(p => {
        p.progress += p.speed;
        if (p.progress > 1) p.progress = 0;
        const newPos = p.curve.getPoint(p.progress);
        p.mesh.position.copy(newPos);
      });

      const elapsedTime = clock.getElapsedTime();
      beaconMeshes.forEach((b, idx) => {
        const scale = 1 + Math.sin(elapsedTime * 4 + idx) * 0.25;
        b.scale.set(scale, scale, scale);
      });

      // Animate jamming hazard pulse
      jammingMeshes.forEach((j, idx) => {
        const pulse = 1 + Math.sin(elapsedTime * 3.5 + idx) * 0.25;
        j.disk.scale.set(pulse, pulse, pulse);
        j.spire.scale.set(1, 1 + pulse * 0.25, 1);
      });

      // Animate 3D SOC Ticket Beacons
      ticketBeaconMeshes.forEach((tb, idx) => {
        tb.gem.rotation.y = elapsedTime * 1.8 + idx;
        tb.gem.position.y = 0.34 + Math.sin(elapsedTime * 3 + idx) * 0.03;
      });

      // Animate Orbiting Satellites, Signal Integrity Pulse Rings, and Downlink Laser Rays (zero GC churn)
      satelliteObjects.forEach((obj, idx) => {
        obj.currentAngle += obj.speed;
        const incRad = (obj.sat.inclinationDeg * Math.PI) / 180;
        const x = obj.orbitRadius * Math.cos(obj.currentAngle);
        const z = obj.orbitRadius * Math.sin(obj.currentAngle);
        const yRot = z * Math.sin(incRad);
        const zRot = z * Math.cos(incRad);

        obj.mesh.position.set(x, yRot, zRot);
        obj.mesh.rotation.y += 0.018;

        // Expanding Signal Integrity Pulse Halo around spacecraft
        const pulseSpeed = obj.sat.threatLevel === 'CRITICAL' ? 2.4 : obj.sat.threatLevel === 'HIGH' ? 1.5 : 0.9;
        const cycle = (elapsedTime * pulseSpeed + idx * 0.37) % 1;
        const ringScale = 0.7 + cycle * 2.1;
        obj.pulseRing.scale.set(ringScale, ringScale, ringScale);
        obj.pulseRing.lookAt(camera.position);
        const ringMat = obj.pulseRing.material as THREE.MeshBasicMaterial;
        ringMat.opacity = (1 - cycle) * 0.9;

        if (obj.downlinkLine && obj.downlinkPositions) {
          obj.downlinkPositions[0] = x;
          obj.downlinkPositions[1] = yRot;
          obj.downlinkPositions[2] = zRot;
          obj.downlinkPositions[3] = obj.targetPos.x;
          obj.downlinkPositions[4] = obj.targetPos.y;
          obj.downlinkPositions[5] = obj.targetPos.z;
          obj.downlinkLine.geometry.attributes.position.needsUpdate = true;
        }
      });

      renderer.render(scene, camera);
    };
    animate();

    return () => {
      cancelAnimationFrame(animId);
      window.removeEventListener('resize', handleResize);
      if (resizeObserver) resizeObserver.disconnect();
      ticketBeaconMeshes.forEach((tb) => {
        tb.geometries.forEach((geo) => geo.dispose());
        tb.materials.forEach((mat) => mat.dispose());
      });
      controls.dispose();
      renderer.dispose();
      scene.clear();
      if (container.contains(renderer.domElement)) {
        container.removeChild(renderer.domElement);
      }
    };
  }, [viewMode, filteredThreats, autoRotate, showThreatVectors, showCveOverlay, showDarkWebOverlay, displayMetric, showCountryBorders, showSatelliteLayer, showSubseaCables, showEdgeNodes, showJammingZones, showSeismicCableSegments, showStationsOverlay, showSocTicketsOverlay, allGeoTickets]);

  // ==============================================================
  // 3. 2D Cartographic Natural Earth Map Engine
  // ==============================================================
  useEffect(() => {
    if (viewMode !== '2d_map' || !map2dSvgRef.current) return;

    const width = 940;
    const height = 500;

    const svg = d3.select(map2dSvgRef.current);
    svg.selectAll('*').remove();

    let projection: d3.GeoProjection;
    if (projectionType2D === 'mercator') {
      projection = d3.geoMercator()
        .scale(125)
        .translate([width / 2, height / 2 + 35]);
    } else if (projectionType2D === 'equirectangular') {
      projection = d3.geoEquirectangular()
        .scale(145)
        .translate([width / 2, height / 2 + 15]);
    } else {
      projection = d3.geoNaturalEarth1()
        .scale(165)
        .translate([width / 2, height / 2 + 15]);
    }

    const pathGenerator = d3.geoPath().projection(projection);
    const g = svg.append('g');

    // Ocean Frame Backdrop (Clear Separation From Continents)
    g.append('rect')
      .attr('x', 0)
      .attr('y', 0)
      .attr('width', width)
      .attr('height', height)
      .attr('fill', '#040b18');

    // Graticules
    const graticule = d3.geoGraticule10();
    g.append('path')
      .datum(graticule)
      .attr('d', pathGenerator as any)
      .attr('fill', 'none')
      .attr('stroke', '#1e3a5f')
      .attr('stroke-width', 0.65)
      .attr('stroke-dasharray', '3 4')
      .attr('opacity', 0.55);

    // Continents (Factual Natural Earth 110m - High Contrast)
    g.append('path')
      .datum(factualWorldLand)
      .attr('class', 'continent')
      .attr('d', pathGenerator as any)
      .attr('fill', '#162b46')
      .attr('stroke', '#38bdf8')
      .attr('stroke-width', 1.2)
      .attr('stroke-linejoin', 'round')
      .attr('opacity', 0.98);

    // Sovereign Country Boundaries & Interactive Defense Attribution on 2D Map
    if (showCountryBorders && factualCountries && factualCountries.features) {
      g.selectAll('.factual-country-2d')
        .data(factualCountries.features)
        .enter()
        .append('path')
        .attr('class', 'factual-country-2d')
        .attr('d', pathGenerator as any)
        .attr('fill', (d: any) => {
          const meta = getCountryMetadata(d.id);
          if (meta.defenseFleetStatus === 'Hardened') return '#193556';
          if (meta.defenseFleetStatus === 'Active EDR') return '#1c304a';
          if (meta.defenseFleetStatus === 'High Risk') return '#3b1728';
          return '#152840';
        })
        .attr('stroke', '#334155')
        .attr('stroke-width', 0.65)
        .attr('opacity', 0.92)
        .attr('cursor', 'pointer')
        .on('mouseenter', (event: any, d: any) => {
          const meta = getCountryMetadata(d.id);
          setHoveredCountry(meta);
          d3.select(event.currentTarget)
            .attr('fill', '#0284c777')
            .attr('stroke', '#7dd3fc')
            .attr('stroke-width', 1.5);
        })
        .on('mouseleave', (event: any, d: any) => {
          setHoveredCountry(null);
          const meta = getCountryMetadata(d.id);
          d3.select(event.currentTarget)
            .attr('fill', meta.defenseFleetStatus === 'Hardened' ? '#193556' : meta.defenseFleetStatus === 'Active EDR' ? '#1c304a' : meta.defenseFleetStatus === 'High Risk' ? '#3b1728' : '#152840')
            .attr('stroke', '#334155')
            .attr('stroke-width', 0.65);
        });

      g.append('path')
        .datum(factualCountryBorders)
        .attr('class', 'country-borders')
        .attr('d', pathGenerator as any)
        .attr('fill', 'none')
        .attr('stroke', '#38bdf8')
        .attr('stroke-width', 0.7)
        .attr('stroke-dasharray', '2 2')
        .attr('opacity', 0.7)
        .attr('pointer-events', 'none');
    }

    // Ballistic Cyber Trajectory Arcs + Smooth Traveling Particles
    if (showThreatVectors) {
      filteredThreats.forEach((threat, tIdx) => {
        const src = projection([threat.lng, threat.lat]);
        const dst = projection([threat.targetCoords.lng, threat.targetCoords.lat]);
        if (!src || !dst) return;

        const [x1, y1] = src;
        const [x2, y2] = dst;
        const dx = x2 - x1;
        const dy = y2 - y1;
        const dist = Math.sqrt(dx * dx + dy * dy);
        const midX = (x1 + x2) / 2;
        const midY = (y1 + y2) / 2 - Math.min(80, dist * 0.35);

        const pathData = `M ${x1} ${y1} Q ${midX} ${midY} ${x2} ${y2}`;
        const color = getSeverityColor(threat.severity, threat.riskScore);

        g.append('path')
          .attr('d', pathData)
          .attr('fill', 'none')
          .attr('stroke', color)
          .attr('stroke-width', 1.7)
          .attr('stroke-opacity', 0.6)
          .attr('stroke-dasharray', '6 3');

        const p = g.append('circle')
          .attr('r', 2.4)
          .attr('fill', '#f8fafc')
          .attr('stroke', color)
          .attr('stroke-width', 1.2)
          .attr('pointer-events', 'none');
        p.append('animateMotion')
          .attr('dur', `${2.8 + (tIdx % 4) * 0.4}s`)
          .attr('begin', `${(tIdx * 0.3).toFixed(2)}s`)
          .attr('repeatCount', 'indefinite')
          .attr('path', pathData);

        // Target Node
        g.append('circle')
          .attr('cx', x2)
          .attr('cy', y2)
          .attr('r', 4)
          .attr('fill', '#10b981')
          .attr('stroke', '#064e3b')
          .attr('stroke-width', 1.5);
      });
    }

    // Real-Time Cross-Border DDoS Surge & BGP Route Leak Vector Particle Streams on 2D Map
    if (showDdosStreams || showBgpLeakStreams) {
      const activeStreams = CROSS_BORDER_DDOS_BGP_STREAMS.filter(
        (s) =>
          (s.streamType === 'DDOS_SURGE' && showDdosStreams) ||
          (s.streamType === 'BGP_ROUTE_LEAK' && showBgpLeakStreams)
      );

      activeStreams.forEach((stream) => {
        const src = projection([stream.originLng, stream.originLat]);
        const dst = projection([stream.targetLng, stream.targetLat]);
        if (!src || !dst) return;

        const [x1, y1] = src;
        const [x2, y2] = dst;
        const dx = x2 - x1;
        const dy = y2 - y1;
        const dist = Math.sqrt(dx * dx + dy * dy);
        const isDdos = stream.streamType === 'DDOS_SURGE';
        const curveLift = isDdos ? Math.min(72, dist * 0.28) : -Math.min(58, dist * 0.24);
        const midX = (x1 + x2) / 2;
        const midY = (y1 + y2) / 2 - curveLift;
        const pathData = `M ${x1} ${y1} Q ${midX} ${midY} ${x2} ${y2}`;

        const strokeColor = isDdos ? '#f43f5e' : '#f59e0b';
        const glowColor = isDdos ? '#fb7185' : '#fbbf24';
        const isSelected = selectedVectorStream?.id === stream.id;

        g.append('path')
          .attr('d', pathData)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isSelected ? 3 : isDdos ? 2.1 : 1.9)
          .attr('stroke-opacity', isSelected ? 0.95 : 0.72)
          .attr('stroke-dasharray', isDdos ? 'none' : '5 3')
          .attr('cursor', 'pointer')
          .on('click', () => setSelectedVectorStream(stream));

        for (let p = 0; p < stream.particleCount; p++) {
          const beginOffset = ((stream.durationSec / stream.particleCount) * p).toFixed(2);
          const halo = g.append('circle')
            .attr('r', isDdos ? 5 : 4.2)
            .attr('fill', glowColor)
            .attr('opacity', 0.3)
            .attr('pointer-events', 'none');
          halo
            .append('animateMotion')
            .attr('dur', `${stream.durationSec}s`)
            .attr('begin', `${beginOffset}s`)
            .attr('repeatCount', 'indefinite')
            .attr('path', pathData);

          const core = g.append('circle')
            .attr('r', isDdos ? 2.5 : 2.1)
            .attr('fill', isDdos ? '#fff1f2' : '#fef3c7')
            .attr('stroke', strokeColor)
            .attr('stroke-width', 1)
            .attr('pointer-events', 'none');
          core
            .append('animateMotion')
            .attr('dur', `${stream.durationSec}s`)
            .attr('begin', `${beginOffset}s`)
            .attr('repeatCount', 'indefinite')
            .attr('path', pathData);
        }

        // Inline telemetry label at arc apex
        const apexX = 0.25 * x1 + 0.5 * midX + 0.25 * x2;
        const apexY = 0.25 * y1 + 0.5 * midY + 0.25 * y2;
        const badgeText = isDdos
          ? `${stream.volumeGbps?.toFixed(0)} Gbps`
          : `LEAK ${stream.leakedPrefix}`;
        g.append('text')
          .attr('x', apexX)
          .attr('y', apexY - 6)
          .attr('text-anchor', 'middle')
          .attr('fill', isDdos ? '#fda4af' : '#fde68a')
          .attr('font-size', '8.5px')
          .attr('font-weight', '700')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('cursor', 'pointer')
          .text(badgeText)
          .on('click', () => setSelectedVectorStream(stream));
      });
    }

    // Multi-Gigabit Encrypted Tunnel High-FPS SVG Particle Flows (2D Map)
    if (showEncryptedTunnels) {
      const reducedMotion =
        typeof window !== 'undefined' &&
        window.matchMedia?.('(prefers-reduced-motion: reduce)').matches;

      MULTI_GIGABIT_ENCRYPTED_TUNNELS.forEach((tunnel, tIdx) => {
        const src = projection(tunnel.sourceCoords);
        const tgt = projection(tunnel.targetCoords);
        if (!src || !tgt) return;

        const [x1, y1] = src;
        const [x2, y2] = tgt;
        const dist = Math.hypot(x2 - x1, y2 - y1);
        const midX = (x1 + x2) / 2;
        const midY = (y1 + y2) / 2 - Math.min(70, Math.max(16, dist * 0.16));
        const pathData = `M ${x1} ${y1} Q ${midX} ${midY} ${x2} ${y2}`;

        g.append('path')
          .attr('d', pathData)
          .attr('fill', 'none')
          .attr('stroke', tunnel.glowColor)
          .attr('stroke-width', tunnel.throughputGbps >= 80 ? 4.8 : 3.4)
          .attr('stroke-opacity', 0.18)
          .attr('pointer-events', 'none');

        g.append('path')
          .attr('d', pathData)
          .attr('fill', 'none')
          .attr('stroke', tunnel.color)
          .attr('stroke-width', tunnel.throughputGbps >= 80 ? 2 : 1.5)
          .attr('stroke-opacity', 0.8)
          .attr('stroke-linecap', 'round')
          .attr('pointer-events', 'none');

        if (!reducedMotion) {
          for (let p = 0; p < tunnel.forwardPackets; p++) {
            const beginSec = ((tunnel.durationSec / tunnel.forwardPackets) * p + tIdx * 0.12).toFixed(2);
            const pkt = g.append('g').attr('pointer-events', 'none');
            pkt
              .append('rect')
              .attr('x', -3.6)
              .attr('y', -1.2)
              .attr('width', 7.2)
              .attr('height', 2.4)
              .attr('rx', 1.2)
              .attr('fill', '#ecfeff')
              .attr('stroke', tunnel.glowColor)
              .attr('stroke-width', 0.8);
            pkt
              .append('animateMotion')
              .attr('dur', `${tunnel.durationSec}s`)
              .attr('begin', `${beginSec}s`)
              .attr('repeatCount', 'indefinite')
              .attr('rotate', 'auto')
              .attr('path', pathData);
          }

          const revDur = tunnel.durationSec * 1.18;
          for (let r = 0; r < tunnel.reversePackets; r++) {
            const beginSec = ((revDur / tunnel.reversePackets) * r + tIdx * 0.18).toFixed(2);
            const revPkt = g.append('g').attr('pointer-events', 'none').attr('opacity', 0.78);
            revPkt
              .append('rect')
              .attr('x', -2.5)
              .attr('y', -0.95)
              .attr('width', 5)
              .attr('height', 1.9)
              .attr('rx', 0.95)
              .attr('fill', tunnel.glowColor);
            revPkt
              .append('animateMotion')
              .attr('dur', `${revDur.toFixed(2)}s`)
              .attr('begin', `${beginSec}s`)
              .attr('repeatCount', 'indefinite')
              .attr('rotate', 'auto')
              .attr('keyPoints', '1;0')
              .attr('keyTimes', '0;1')
              .attr('calcMode', 'linear')
              .attr('path', pathData);
          }
        }

        const apexX = 0.25 * x1 + 0.5 * midX + 0.25 * x2;
        const apexY = 0.25 * y1 + 0.5 * midY + 0.25 * y2;
        g.append('text')
          .attr('x', apexX)
          .attr('y', apexY - 5)
          .attr('text-anchor', 'middle')
          .attr('fill', '#6ee7b7')
          .attr('font-size', '8px')
          .attr('font-weight', '700')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(`${tunnel.throughputGbps}G PQC`);
      });
    }

    // CVE Overlay on 2D Map
    if (showCveOverlay) {
      REALTIME_CVE_EXPLOITS.forEach(cve => {
        const coords = projection([cve.lng, cve.lat]);
        if (!coords) return;
        const [x, y] = coords;
        const isSelected = selectedCve?.id === cve.id;

        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', isSelected ? 12 : 9)
          .attr('fill', 'rgba(245, 158, 11, 0.25)')
          .attr('stroke', '#f59e0b')
          .attr('stroke-width', isSelected ? 2 : 1.2)
          .attr('stroke-dasharray', '2 2');

        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', 4.5)
          .attr('fill', '#f59e0b')
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedCve(cve);
            setDossierTab('cve_density');
          });
      });
    }

    // Dark-Web Overlay on 2D Map
    if (showDarkWebOverlay) {
      DARKWEB_TELEMETRY_ITEMS.forEach(dw => {
        const coords = projection([dw.lng, dw.lat]);
        if (!coords) return;
        const [x, y] = coords;
        const isSelected = selectedDarkWeb?.id === dw.id;

        g.append('rect')
          .attr('x', x - 6)
          .attr('y', y - 6)
          .attr('width', 12)
          .attr('height', 12)
          .attr('transform', `rotate(45 ${x} ${y})`)
          .attr('fill', 'rgba(192, 132, 252, 0.25)')
          .attr('stroke', '#c084fc')
          .attr('stroke-width', isSelected ? 2 : 1.2)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedDarkWeb(dw);
            setDossierTab('dark_web');
          });
      });
    }

    // Threat Nodes on 2D Map
    if (showThreatVectors) {
      filteredThreats.forEach(threat => {
        const coords = projection([threat.lng, threat.lat]);
        if (!coords) return;
        const [x, y] = coords;
        const isSelected = selectedThreat.id === threat.id;

        const color = getSeverityColor(threat.severity, threat.riskScore);
        const radius = displayMetric === 'risk_index' 
          ? Math.max(8, (threat.riskScore / 100) * 18) 
          : Math.max(7, (threat.velocityPps / 4890) * 20);

        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', radius * (isSelected ? 1.6 : 1.2))
          .attr('fill', `${color}25`)
          .attr('stroke', color)
          .attr('stroke-width', isSelected ? 2 : 1)
          .attr('stroke-dasharray', isSelected ? 'none' : '3 2');

        g.append('circle')
          .attr('cx', x)
          .attr('cy', y)
          .attr('r', isSelected ? 6.5 : 4.5)
          .attr('fill', color)
          .attr('stroke', '#020617')
          .attr('stroke-width', 1.5)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedThreat(threat);
            setDossierTab('threat_apt');
          });

        g.append('text')
          .attr('x', x)
          .attr('y', y - radius - 4)
          .attr('text-anchor', 'middle')
          .attr('fill', isSelected ? '#38bdf8' : '#94a3b8')
          .attr('font-size', isSelected ? '11px' : '9px')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('font-weight', isSelected ? 'bold' : 'normal')
          .attr('pointer-events', 'none')
          .text(threat.countryCode);
      });
    }

    // Risk Density Clusters & High-Severity Infrastructure Targeting on 2D Map
    if (showRiskDensity) {
      INFRASTRUCTURE_TARGET_ZONES.forEach(zone => {
        const coords = projection([zone.lng, zone.lat]);
        if (!coords) return;
        const [zx, zy] = coords;
        const isSelected = selectedRiskZone.id === zone.id;

        const hazardRadius = Math.max(14, (zone.riskDensityScore / 100) * 28);

        // Blast radius ring
        g.append('circle')
          .attr('cx', zx)
          .attr('cy', zy)
          .attr('r', hazardRadius * (isSelected ? 1.4 : 1.15))
          .attr('fill', 'rgba(244, 63, 94, 0.22)')
          .attr('stroke', '#f43f5e')
          .attr('stroke-width', isSelected ? 2 : 1.2)
          .attr('stroke-dasharray', isSelected ? '4 2' : '2 2');

        // Targeting ticks
        const tLen = isSelected ? 10 : 7;
        g.append('line')
          .attr('x1', zx - tLen).attr('y1', zy)
          .attr('x2', zx + tLen).attr('y2', zy)
          .attr('stroke', '#fda4af').attr('stroke-width', 1.5).attr('pointer-events', 'none');
        g.append('line')
          .attr('x1', zx).attr('y1', zy - tLen)
          .attr('x2', zx).attr('y2', zy + tLen)
          .attr('stroke', '#fda4af').attr('stroke-width', 1.5).attr('pointer-events', 'none');

        // Center Pin
        g.append('circle')
          .attr('cx', zx)
          .attr('cy', zy)
          .attr('r', isSelected ? 6.5 : 4.5)
          .attr('fill', '#e11d48')
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.5)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedRiskZone(zone);
            setDossierTab('risk_density');
          });

        // City-Level Popover Label for Infrastructure Target Zone
        if (showCityPopovers) {
          // Directional offsets to avoid clutter
          let offX = 24;
          let offY = -42;
          if (zone.lng < -60) {
            offX = zone.lat < 35 ? -185 : -190;
            offY = zone.lat < 35 ? 16 : -44;
          } else if (zone.lng > 100) {
            offX = zone.lat < 10 ? 24 : 26;
            offY = zone.lat < 10 ? 16 : -40;
          } else {
            if (zone.countryCode === 'NL' || zone.countryCode === 'GB') {
              offX = -185;
              offY = -46;
            } else if (zone.countryCode === 'CH') {
              offX = 24;
              offY = 16;
            } else {
              offX = 24;
              offY = -42;
            }
          }

          const popX = zx + offX;
          const popY = zy + offY;
          const popW = 176;
          const popH = 46;

          const popGroup = g.append('g')
            .attr('class', 'city-target-popover-2d')
            .attr('cursor', 'pointer')
            .on('click', () => {
              setSelectedRiskZone(zone);
              setDossierTab('risk_density');
            })
            .on('mouseenter', () => setHoveredCityTarget(zone))
            .on('mouseleave', () => setHoveredCityTarget(null));

          // Leader line
          const anchorX = offX > 0 ? popX : popX + popW;
          const anchorY = popY + popH / 2;
          popGroup.append('path')
            .attr('d', `M ${zx} ${zy} L ${anchorX} ${anchorY}`)
            .attr('fill', 'none')
            .attr('stroke', isSelected ? '#38bdf8' : '#f43f5e')
            .attr('stroke-width', isSelected ? 1.5 : 1.1)
            .attr('stroke-dasharray', '2 2')
            .attr('opacity', 0.85);

          // Card backdrop
          popGroup.append('rect')
            .attr('x', popX)
            .attr('y', popY)
            .attr('width', popW)
            .attr('height', popH)
            .attr('rx', 6)
            .attr('fill', '#040813f2')
            .attr('stroke', isSelected ? '#38bdf8' : '#f43f5e')
            .attr('stroke-width', isSelected ? 1.8 : 1.2)
            .attr('filter', 'drop-shadow(0px 2px 6px rgba(0,0,0,0.7))');

          // Header Bar
          popGroup.append('rect')
            .attr('x', popX)
            .attr('y', popY)
            .attr('width', popW)
            .attr('height', 16)
            .attr('rx', 6)
            .attr('fill', isSelected ? '#0e2439' : '#1f0d1b');

          // City Name & Hazard Score
          popGroup.append('text')
            .attr('x', popX + 6)
            .attr('y', popY + 11.5)
            .attr('fill', isSelected ? '#7dd3fc' : '#fda4af')
            .attr('font-size', '8.5px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'ui-monospace, monospace')
            .text(`${zone.name.split(' ')[0]}, ${zone.countryCode}`);

          popGroup.append('text')
            .attr('x', popX + popW - 6)
            .attr('y', popY + 11.5)
            .attr('text-anchor', 'end')
            .attr('fill', zone.severity === 'critical' ? '#fb7185' : '#fbbf24')
            .attr('font-size', '8px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'ui-monospace, monospace')
            .text(`${zone.riskDensityScore}% HAZARD`);

          // Specific Target Facility
          popGroup.append('text')
            .attr('x', popX + 6)
            .attr('y', popY + 27)
            .attr('fill', '#38bdf8')
            .attr('font-size', '8px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'system-ui, sans-serif')
            .text(`🎯 ${zone.facility.slice(0, 27)}...`);

          // Sector & Purdue Level
          popGroup.append('text')
            .attr('x', popX + 6)
            .attr('y', popY + 39)
            .attr('fill', '#94a3b8')
            .attr('font-size', '7.2px')
            .attr('font-family', 'ui-monospace, monospace')
            .text(`${zone.purdueLevel.split('/')[0].slice(0, 16)} · ${(zone.ppsIntensity/1000).toFixed(0)}k pps`);
        } else {
          // Label fallback
          g.append('text')
            .attr('x', zx)
            .attr('y', zy + hazardRadius + 10)
            .attr('text-anchor', 'middle')
            .attr('fill', isSelected ? '#fda4af' : '#fb7185')
            .attr('font-size', '8px')
            .attr('font-family', 'ui-monospace, monospace')
            .attr('font-weight', 'bold')
            .attr('pointer-events', 'none')
            .text(`[TARGET] ${zone.countryCode}`);
        }
      });
    }

    // Submarine Optical Fiber Cables on 2D Map (High-Visibility Dual-Glow)
    if (showSubseaCables) {
      GLOBAL_SUBSEA_CABLES.forEach(cable => {
        const lineGeo: any = {
          type: 'Feature',
          geometry: {
            type: 'LineString',
            coordinates: cable.path
          }
        };
        const isSel = selectedCable?.id === cable.id;
        const strokeColor = cable.strategicRisk === 'CRITICAL' ? '#34d399' : '#22d3ee';
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isSel ? 7 : 4.8)
          .attr('stroke-opacity', isSel ? 0.35 : 0.2)
          .attr('pointer-events', 'none');
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', strokeColor)
          .attr('stroke-width', isSel ? 3.6 : 2.4)
          .attr('stroke-opacity', 0.96)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedCable(cable);
            setDossierTab('subsea_fiber');
          });
      });
    }

    // Critical Edge Nodes on 2D Map (High-Visibility Beacons + Labels)
    if (showEdgeNodes) {
      CRITICAL_EDGE_NODES.forEach(node => {
        const coords = projection([node.lng, node.lat]);
        if (!coords) return;
        const [nx, ny] = coords;
        const isSelected = selectedEdgeNode?.id === node.id;
        const nodeColor = node.threatLevel === 'CRITICAL' ? '#fb7185' : node.threatLevel === 'HIGH' ? '#fbbf24' : '#38bdf8';

        g.append('circle')
          .attr('cx', nx)
          .attr('cy', ny)
          .attr('r', isSelected ? 14 : 10)
          .attr('fill', `${nodeColor}30`)
          .attr('stroke', nodeColor)
          .attr('stroke-width', isSelected ? 2.4 : 1.6)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedEdgeNode(node);
            setHoveredInfrastructure(node);
            setDossierTab('sat_space');
          })
          .on('mouseenter', () => setHoveredInfrastructure(node))
          .on('mouseleave', () => setHoveredInfrastructure(null));

        g.append('circle')
          .attr('cx', nx)
          .attr('cy', ny)
          .attr('r', isSelected ? 6 : 4.8)
          .attr('fill', nodeColor)
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.6)
          .attr('pointer-events', 'none');

        g.append('circle')
          .attr('cx', nx)
          .attr('cy', ny)
          .attr('r', 1.8)
          .attr('fill', '#ffffff')
          .attr('pointer-events', 'none');

        const shortName = node.name.split(' ')[0];
        const pillW = Math.max(44, shortName.length * 6 + 10);
        g.append('rect')
          .attr('x', nx - pillW / 2)
          .attr('y', ny - 23)
          .attr('width', pillW)
          .attr('height', 13.5)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.9)
          .attr('stroke', nodeColor)
          .attr('stroke-width', 0.9)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', nx)
          .attr('y', ny - 13.5)
          .attr('text-anchor', 'middle')
          .attr('fill', '#f8fafc')
          .attr('font-size', '8.5px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(shortName);
      });
    }

    // Satellite Vulnerability & Electronic Warfare (EW) Jamming Zones on 2D Map
    if (showJammingZones) {
      GLOBAL_SATELLITE_JAMMING_ZONES.forEach(zone => {
        const radiusDeg = Math.min(18, zone.radiusKm / 111);
        const circleGeo = d3.geoCircle().center([zone.lng, zone.lat]).radius(radiusDeg)();
        const isSelected = selectedJammingZone?.id === zone.id;

        g.append('path')
          .datum(circleGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', '#f59e0b')
          .attr('fill-opacity', isSelected ? 0.42 : 0.28)
          .attr('stroke', '#fbbf24')
          .attr('stroke-width', isSelected ? 2.8 : 2.0)
          .attr('stroke-dasharray', '5 3')
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedJammingZone(zone);
            setDossierTab('sat_jamming');
          });

        const coords = projection([zone.lng, zone.lat]);
        if (coords) {
          const [zx, zy] = coords;
          g.append('circle')
            .attr('cx', zx)
            .attr('cy', zy)
            .attr('r', isSelected ? 20 : 14)
            .attr('fill', 'none')
            .attr('stroke', '#fb7185')
            .attr('stroke-width', 2)
            .attr('stroke-dasharray', '3 2');

          g.append('circle')
            .attr('cx', zx)
            .attr('cy', zy)
            .attr('r', 6)
            .attr('fill', '#ef4444')
            .attr('stroke', '#ffffff')
            .attr('stroke-width', 1.6)
            .attr('cursor', 'pointer')
            .on('click', () => {
              setSelectedJammingZone(zone);
              setDossierTab('sat_jamming');
            });

          const jamText = `JAM: ${zone.name.split(' ')[0]}`;
          const jw = jamText.length * 5.8 + 12;
          g.append('rect')
            .attr('x', zx - jw / 2)
            .attr('y', zy + 9)
            .attr('width', jw)
            .attr('height', 14.5)
            .attr('rx', 3)
            .attr('fill', '#1f070c')
            .attr('fill-opacity', 0.92)
            .attr('stroke', '#fbbf24')
            .attr('stroke-width', 1)
            .attr('pointer-events', 'none');
          g.append('text')
            .attr('x', zx)
            .attr('y', zy + 19.5)
            .attr('text-anchor', 'middle')
            .attr('fill', '#fde68a')
            .attr('font-size', '9px')
            .attr('font-weight', 'bold')
            .attr('font-family', 'ui-monospace, monospace')
            .attr('pointer-events', 'none')
            .text(jamText);
        }
      });
    }

    // Color-Coded Transoceanic Cable Segments with Simulated Seismic Risk on 2D Map
    if (showSeismicCableSegments) {
      SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.forEach(segment => {
        const lineGeo: any = {
          type: 'Feature',
          geometry: {
            type: 'LineString',
            coordinates: [segment.fromCoord, segment.toCoord]
          }
        };
        const isSelected = selectedCableSegment?.id === segment.id;
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', segment.colorHex)
          .attr('stroke-width', isSelected ? 7.5 : 5.5)
          .attr('stroke-opacity', 0.28)
          .attr('pointer-events', 'none');
        g.append('path')
          .datum(lineGeo)
          .attr('d', pathGenerator as any)
          .attr('fill', 'none')
          .attr('stroke', segment.colorHex)
          .attr('stroke-width', isSelected ? 4.4 : 3.2)
          .attr('stroke-dasharray', segment.packetLossPct > 10 ? '6 3' : 'none')
          .attr('stroke-opacity', 1)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedCableSegment(segment);
            setDossierTab('seismic_risk');
          })
          .on('mouseenter', () => setHoveredCableSegment(segment))
          .on('mouseleave', () => setHoveredCableSegment(null));
      });

      // Undersea Seismic Fault Zones on 2D Map
      GLOBAL_SEISMIC_FAULT_ZONES.forEach(fault => {
        const coords = projection([fault.lng, fault.lat]);
        if (!coords) return;
        const [fx, fy] = coords;
        const isSelected = selectedSeismicFault?.id === fault.id;
        const faultColor = fault.riskLevel === 'CRITICAL' ? '#fb7185' : '#fbbf24';

        g.append('circle')
          .attr('cx', fx)
          .attr('cy', fy)
          .attr('r', isSelected ? 20 : 12 + fault.simulatedMagnitude * 1.2)
          .attr('fill', `${faultColor}33`)
          .attr('stroke', faultColor)
          .attr('stroke-width', 1.8)
          .attr('stroke-dasharray', '4 2')
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedSeismicFault(fault);
            setDossierTab('seismic_risk');
          });

        g.append('circle')
          .attr('cx', fx)
          .attr('cy', fy)
          .attr('r', 6)
          .attr('fill', faultColor)
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.6)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedSeismicFault(fault);
            setDossierTab('seismic_risk');
          });

        g.append('rect')
          .attr('x', fx - 17)
          .attr('y', fy - 22)
          .attr('width', 34)
          .attr('height', 13.5)
          .attr('rx', 3)
          .attr('fill', '#1f070c')
          .attr('fill-opacity', 0.92)
          .attr('stroke', faultColor)
          .attr('stroke-width', 0.9)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', fx)
          .attr('y', fy - 12.5)
          .attr('text-anchor', 'middle')
          .attr('fill', '#fecaca')
          .attr('font-size', '8.5px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(`M${fault.simulatedMagnitude}`);
      });
    }

    // Major Stations on 2D Map (Enlarged + Dark-Backed Labels)
    if (showStationsOverlay) {
      MAJOR_INFRASTRUCTURE_STATIONS.forEach(station => {
        const coords = projection([station.lng, station.lat]);
        if (!coords) return;
        const [sx, sy] = coords;
        const isSelected = selectedStation?.id === station.id;
        const isLanding = station.type === 'SUBSEA_LANDING_STATION';
        const isAlert = station.connectionStatus === 'SEISMIC_ALERT';
        const pinColor = isLanding ? '#34d399' : '#c084fc';

        if (isAlert) {
          g.append('circle')
            .attr('cx', sx)
            .attr('cy', sy)
            .attr('r', 13)
            .attr('fill', '#ef444428')
            .attr('stroke', '#fb7185')
            .attr('stroke-width', 1.8)
            .attr('stroke-dasharray', '3 2');
        }

        g.append('circle')
          .attr('cx', sx)
          .attr('cy', sy)
          .attr('r', isSelected ? 11 : 9)
          .attr('fill', `${pinColor}33`)
          .attr('pointer-events', 'none');

        g.append('circle')
          .attr('cx', sx)
          .attr('cy', sy)
          .attr('r', isSelected ? 8 : 6)
          .attr('fill', pinColor)
          .attr('stroke', '#ffffff')
          .attr('stroke-width', 1.6)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedStation(station);
            setDossierTab('landing_stations');
          })
          .on('mouseenter', () => setHoveredStation(station))
          .on('mouseleave', () => setHoveredStation(null));

        const labelTxt = `${station.city.split(' ')[0]} ${station.rttLatencyMs}ms`;
        const lw = labelTxt.length * 5.4 + 10;
        g.append('rect')
          .attr('x', sx - lw / 2)
          .attr('y', sy + 8)
          .attr('width', lw)
          .attr('height', 13.5)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.9)
          .attr('stroke', pinColor)
          .attr('stroke-width', 0.8)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', sx)
          .attr('y', sy + 17.5)
          .attr('text-anchor', 'middle')
          .attr('fill', isLanding ? '#a7f3d0' : '#f3e8ff')
          .attr('font-size', '8px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(labelTxt);
      });
    }

    // Active Satellite Constellation Craft & Downlink Beams on 2D Map
    if (showSatelliteLayer) {
      GLOBAL_SATELLITE_FLEET.forEach(sat => {
        const satLat = Math.max(-72, Math.min(72, sat.downlinkTarget.lat + 8));
        const satLng = sat.downlinkTarget.lng + (sat.orbitType === 'LEO' ? 6 : -10);
        const satCoords = projection([satLng, satLat]);
        const targetCoords = projection([sat.downlinkTarget.lng, sat.downlinkTarget.lat]);
        if (!satCoords) return;
        const [ox, oy] = satCoords;
        const isSel = selectedSatellite?.id === sat.id;

        if (targetCoords) {
          g.append('line')
            .attr('x1', ox)
            .attr('y1', oy)
            .attr('x2', targetCoords[0])
            .attr('y2', targetCoords[1])
            .attr('stroke', sat.colorHex)
            .attr('stroke-width', isSel ? 2.6 : 1.8)
            .attr('stroke-dasharray', '4 3')
            .attr('stroke-opacity', 0.9)
            .attr('pointer-events', 'none');
        }

        g.append('circle')
          .attr('cx', ox)
          .attr('cy', oy)
          .attr('r', isSel ? 16 : 12.5)
          .attr('fill', `${sat.colorHex}26`)
          .attr('stroke', sat.colorHex)
          .attr('stroke-width', 1.6)
          .attr('stroke-dasharray', '3 2')
          .attr('pointer-events', 'none');

        const satG = g.append('g')
          .attr('transform', `translate(${ox}, ${oy})`)
          .attr('cursor', 'pointer')
          .on('click', () => {
            setSelectedSatellite(sat);
            setDossierTab('sat_space');
          });

        satG.append('rect')
          .attr('x', -14).attr('y', -3.5).attr('width', 8).attr('height', 7).attr('rx', 1)
          .attr('fill', '#38bdf8').attr('stroke', '#ffffff').attr('stroke-width', 0.9);
        satG.append('rect')
          .attr('x', 6).attr('y', -3.5).attr('width', 8).attr('height', 7).attr('rx', 1)
          .attr('fill', '#38bdf8').attr('stroke', '#ffffff').attr('stroke-width', 0.9);
        satG.append('circle')
          .attr('r', isSel ? 6.5 : 5.5)
          .attr('fill', '#0f172a').attr('stroke', sat.colorHex).attr('stroke-width', 2.2);
        satG.append('circle')
          .attr('r', 2.4)
          .attr('fill', '#ffffff');

        const satShort = sat.name.split(' ')[0];
        const sw = satShort.length * 6 + 34;
        g.append('rect')
          .attr('x', ox - sw / 2)
          .attr('y', oy - 25)
          .attr('width', sw)
          .attr('height', 14.5)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.94)
          .attr('stroke', sat.colorHex)
          .attr('stroke-width', 1.1)
          .attr('pointer-events', 'none');
        g.append('text')
          .attr('x', ox)
          .attr('y', oy - 15)
          .attr('text-anchor', 'middle')
          .attr('fill', '#f8fafc')
          .attr('font-size', '8.5px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(`${satShort} · ${sat.orbitType}`);
      });
    }

    // Geo-Pinned SOC Ticketing Markers on 2D Cartographic Map
    if (showSocTicketsOverlay) {
      allGeoTickets.forEach((tkt) => {
        const pt = projection([tkt.lng, tkt.lat]);
        if (!pt) return;
        const [tx, ty] = pt;
        const isSel = selectedGeoTicket?.id === tkt.id;
        const pinColor =
          tkt.status === 'RESOLVED'
            ? '#10b981'
            : tkt.priority === 'P1_CRITICAL'
              ? '#f43f5e'
              : tkt.priority === 'P2_HIGH'
                ? '#f59e0b'
                : '#38bdf8';

        const tktG = g
          .append('g')
          .attr('transform', `translate(${tx}, ${ty})`)
          .style('cursor', 'pointer')
          .on('click', (event) => {
            event.stopPropagation();
            setSelectedGeoTicket(tkt);
            setDossierTab('soc_tickets');
          });

        tktG
          .append('rect')
          .attr('x', -9)
          .attr('y', -9)
          .attr('width', 18)
          .attr('height', 18)
          .attr('rx', 4)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.95)
          .attr('stroke', pinColor)
          .attr('stroke-width', isSel ? 2.4 : 1.5);

        tktG
          .append('text')
          .attr('y', 3)
          .attr('text-anchor', 'middle')
          .attr('fill', pinColor)
          .attr('font-size', '8px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .text(tkt.priority.slice(0, 2));

        const tag = `${tkt.ticketId} · ${tkt.status}`;
        const tw = tag.length * 5.2 + 12;
        g.append('rect')
          .attr('x', tx - tw / 2)
          .attr('y', ty - 25)
          .attr('width', tw)
          .attr('height', 13.5)
          .attr('rx', 3)
          .attr('fill', '#020617')
          .attr('fill-opacity', 0.94)
          .attr('stroke', pinColor)
          .attr('stroke-width', 1)
          .attr('pointer-events', 'none');

        g.append('text')
          .attr('x', tx)
          .attr('y', ty - 15.5)
          .attr('text-anchor', 'middle')
          .attr('fill', '#f8fafc')
          .attr('font-size', '8px')
          .attr('font-weight', 'bold')
          .attr('font-family', 'ui-monospace, monospace')
          .attr('pointer-events', 'none')
          .text(tag);
      });
    }
  }, [viewMode, filteredThreats, selectedThreat, selectedCve, selectedDarkWeb, selectedRiskZone, showThreatVectors, showDdosStreams, showBgpLeakStreams, showEncryptedTunnels, selectedVectorStream, showCveOverlay, showDarkWebOverlay, showRiskDensity, showCityPopovers, projectionType2D, showCountryBorders, showSubseaCables, showEdgeNodes, selectedCable, selectedEdgeNode, showJammingZones, selectedJammingZone, showSeismicCableSegments, showStationsOverlay, selectedCableSegment, selectedSeismicFault, selectedStation, showSatelliteLayer, selectedSatellite, showSocTicketsOverlay, allGeoTickets, selectedGeoTicket]);

  return (
    <div className={`bg-slate-900 border border-slate-800 rounded-xl overflow-hidden flex flex-col ${
      isFullScreen ? 'min-h-[820px]' : ''
    }`}>
      {/* Top Threat Hub Header with View Switcher & Selectable Overlays */}
      <div className="p-4 sm:p-5 border-b border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-4 bg-slate-950/80">
        <div>
          <div className="flex items-center gap-2">
            <span className="p-1.5 rounded-lg bg-cyan-950/80 border border-cyan-800 text-cyan-400">
              <Globe className="w-5 h-5 animate-pulse" />
            </span>
            <div>
              <h2 className="text-base sm:text-lg font-bold text-slate-100 flex items-center gap-2">
                <span>Cyber Threat Intelligence (CTI) 3D Globe &amp; Geo-Radar</span>
                <span className="text-[11px] font-mono font-semibold px-2 py-0.5 rounded bg-red-950 text-red-300 border border-red-800 uppercase">
                  Real-Time Feeds
                </span>
              </h2>
              <p className="text-xs text-slate-400">
                High-fidelity 3D globe visualization (d3-globe &amp; WebGL) and Google Maps satellite overlays with space fleet orbits and subsea fiber corridors.
              </p>
            </div>
          </div>
        </div>

        {/* View Controls & Mode Switcher */}
        <div className="flex flex-wrap items-center gap-2.5">
          {/* 3D D3 Globe vs 3D WebGL vs 2D Map vs Google Maps Switch */}
          <div className="inline-flex rounded-lg p-0.5 bg-slate-900 border border-slate-800 text-xs font-medium font-mono">
            <button
              type="button"
              onClick={() => setViewMode('d3_globe')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md transition-all ${
                viewMode === 'd3_globe'
                  ? 'bg-cyan-500 text-slate-950 font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              title="Interactive 3D Globe via d3-globe with Spherical Geodesics & Drag Inertia"
            >
              <Compass className="w-3.5 h-3.5" />
              <span>3D d3-globe</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('3d_webgl')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md transition-all ${
                viewMode === '3d_webgl'
                  ? 'bg-cyan-500 text-slate-950 font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              title="Three.js WebGL GPU Spheroid with High-Arc Ballistics & Satellite Constellations"
            >
              <Globe className="w-3.5 h-3.5" />
              <span>3D WebGL</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('2d_map')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md transition-all ${
                viewMode === '2d_map'
                  ? 'bg-cyan-500 text-slate-950 font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              title="2D Cartographic Natural Earth 1 Projection"
            >
              <Layers className="w-3.5 h-3.5" />
              <span>2D Map</span>
            </button>
            <button
              type="button"
              onClick={() => setViewMode('google_maps')}
              className={`flex items-center gap-1.5 px-3 py-1.5 rounded-md transition-all ${
                viewMode === 'google_maps'
                  ? 'bg-cyan-500 text-slate-950 font-bold shadow-sm'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
              title="Factual Real Geographic Data Overlays via Google Maps Platform Satellite Imagery"
            >
              <Satellite className="w-3.5 h-3.5 text-amber-400" />
              <span>Google Maps</span>
            </button>
          </div>

          {/* Metric Selector */}
          <div className="inline-flex rounded-lg p-0.5 bg-slate-900 border border-slate-800 text-xs font-medium font-mono">
            <button
              type="button"
              onClick={() => setDisplayMetric('risk_index')}
              className={`px-2.5 py-1.5 rounded-md transition-all ${
                displayMetric === 'risk_index'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Risk Index
            </button>
            <button
              type="button"
              onClick={() => setDisplayMetric('velocity')}
              className={`px-2.5 py-1.5 rounded-md transition-all ${
                displayMetric === 'velocity'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              Velocity (pps)
            </button>
            <button
              type="button"
              onClick={() => setDisplayMetric('apt_attribution')}
              className={`px-2.5 py-1.5 rounded-md transition-all ${
                displayMetric === 'apt_attribution'
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              APT Group
            </button>
          </div>

          {/* Severity Filter */}
          <select
            value={filterSeverity}
            onChange={(e) => setFilterSeverity(e.target.value)}
            className="text-xs bg-slate-900 border border-slate-700/80 rounded-lg px-2.5 py-1.5 text-slate-200 focus:outline-none focus:ring-1 focus:ring-cyan-500 font-mono"
          >
            <option value="all">Severity: All</option>
            <option value="critical">Critical</option>
            <option value="high">High</option>
            <option value="medium">Medium</option>
            <option value="low">Low</option>
          </select>

          {/* 2D Projection Selector (When in 2D Map mode) */}
          {viewMode === '2d_map' && (
            <select
              value={projectionType2D}
              onChange={(e) => setProjectionType2D(e.target.value as any)}
              className="text-xs bg-slate-900 border border-slate-700/80 rounded-lg px-2.5 py-1.5 text-cyan-300 focus:outline-none focus:ring-1 focus:ring-cyan-500 font-mono"
              title="Select 2D Cartographic Map Projection"
            >
              <option value="natural_earth">Proj: Natural Earth 1 (Balanced)</option>
              <option value="mercator">Proj: Mercator (Conformal EPSG:3857)</option>
              <option value="equirectangular">Proj: Equirectangular (Plate Carrée)</option>
            </select>
          )}

          {/* Sovereign Country Borders Toggle */}
          <button
            type="button"
            onClick={() => setShowCountryBorders(!showCountryBorders)}
            className={`px-2.5 py-1.5 rounded-lg border text-xs font-mono transition-colors flex items-center gap-1.5 ${
              showCountryBorders
                ? 'bg-slate-800 border-slate-700 text-slate-200 font-medium'
                : 'bg-slate-950 border-slate-800 text-slate-500'
            }`}
            title="Toggle Factual 177 Sovereign Country Borders"
          >
            <span>Borders: {showCountryBorders ? 'ON' : 'OFF'}</span>
          </button>

          {/* Cartography Factuality Guide & Gauss Inspector */}
          <button
            type="button"
            onClick={() => setShowCartoModal(true)}
            className="px-2.5 py-1.5 rounded-lg bg-amber-950/70 hover:bg-amber-900 border border-amber-700/80 text-amber-300 text-xs font-mono font-medium flex items-center gap-1.5 transition-colors shadow-sm"
            title="Why are 2D/3D maps not factual according to geography? (Gauss Theorem & Projections)"
          >
            <BookOpen className="w-3.5 h-3.5 text-amber-400" />
            <span className="hidden sm:inline">Cartography Analysis</span>
            <span className="sm:hidden">Carto</span>
          </button>

          {/* Auto Rotate (for 3D modes) */}
          {(viewMode === 'd3_globe' || viewMode === '3d_webgl') && (
            <button
              type="button"
              onClick={() => setAutoRotate(!autoRotate)}
              className={`p-1.5 rounded-lg border text-xs flex items-center gap-1 transition-colors ${
                autoRotate
                  ? 'bg-cyan-950/60 border-cyan-800 text-cyan-300'
                  : 'bg-slate-900 border-slate-800 text-slate-400'
              }`}
              title={autoRotate ? 'Pause 3D Globe Spin' : 'Resume Auto Spin'}
            >
              <RotateCw className={`w-4 h-4 ${autoRotate ? 'animate-spin' : ''}`} style={{ animationDuration: '6s' }} />
            </button>
          )}

          {/* Fullscreen Expand */}
          <button
            type="button"
            onClick={() => setIsFullScreen(!isFullScreen)}
            className="p-1.5 rounded-lg bg-slate-900 hover:bg-slate-800 border border-slate-800 text-slate-300 hover:text-cyan-400 transition-colors"
            title={isFullScreen ? 'Collapse View' : 'Expand Fullscreen'}
          >
            {isFullScreen ? <Minimize2 className="w-4 h-4" /> : <Maximize2 className="w-4 h-4" />}
          </button>
        </div>
      </div>

      {/* Selectable CTI Overlays Strip: CVE Exploit Density & Dark-Web Telemetry */}
      <div className="px-4 py-2.5 bg-slate-950/90 border-b border-slate-800/80 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-slate-300 font-semibold text-[11px] flex items-center gap-1.5 mr-1">
            <Layers className="w-3.5 h-3.5 text-cyan-400" />
            <span>Overlays:</span>
          </span>

          {/* Quick Preset: Clean Core View vs Show All Layers */}
          <div className="inline-flex items-center rounded-md bg-slate-900 border border-slate-700/80 p-0.5 mr-1">
            <button
              type="button"
              onClick={() => {
                setShowThreatVectors(true);
                setShowRiskDensity(true);
                setShowSubseaCables(true);
                setShowSatelliteLayer(true);
                setShowEdgeNodes(true);
                setShowCveOverlay(false);
                setShowDarkWebOverlay(false);
                setShowCityPopovers(false);
                setShowJammingZones(false);
                setShowSeismicCableSegments(false);
                setShowStationsOverlay(false);
              }}
              className="px-2 py-0.5 rounded text-[11px] text-slate-200 hover:bg-slate-800 transition-colors"
              title="Keep map clear with core threat trajectories, cables, satellites & edge nodes"
            >
              Core
            </button>
            <button
              type="button"
              onClick={() => {
                setShowThreatVectors(true);
                setShowCveOverlay(true);
                setShowDarkWebOverlay(true);
                setShowRiskDensity(true);
                setShowCityPopovers(true);
                setShowSubseaCables(true);
                setShowSatelliteLayer(true);
                setShowEdgeNodes(true);
                setShowJammingZones(true);
                setShowSeismicCableSegments(true);
                setShowStationsOverlay(true);
              }}
              className="px-2 py-0.5 rounded text-[11px] text-cyan-300 hover:bg-slate-800 transition-colors"
              title="Enable all 11 threat & infrastructure overlays simultaneously"
            >
              All 11
            </button>
          </div>

          {/* Overlay 1 Toggle: Ballistic APT Threat Vectors */}
          <button
            type="button"
            onClick={() => setShowThreatVectors(!showThreatVectors)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all whitespace-nowrap shrink-0 cursor-pointer ${
              showThreatVectors
                ? 'bg-cyan-950/80 border-cyan-700 text-cyan-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
          >
            <Activity className="w-3.5 h-3.5 text-cyan-400" />
            <span>APT Ingress Trajectories ({filteredThreats.length})</span>
          </button>

          {/* Overlay 1B Toggle: Cross-Border DDoS Particle Streams */}
          <button
            type="button"
            data-testid="toggle-geo-ddos-streams-btn"
            onClick={() => setShowDdosStreams((v) => !v)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all whitespace-nowrap shrink-0 cursor-pointer ${
              showDdosStreams
                ? 'bg-rose-950/80 border-rose-700 text-rose-200 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
          >
            <Zap className="w-3.5 h-3.5 text-rose-400" />
            <span>
              DDoS Vector Streams ({CROSS_BORDER_DDOS_BGP_STREAMS.filter((s) => s.streamType === 'DDOS_SURGE').length})
            </span>
          </button>

          {/* Overlay 1C Toggle: BGP Route Leak Particle Streams */}
          <button
            type="button"
            data-testid="toggle-geo-bgp-leak-streams-btn"
            onClick={() => setShowBgpLeakStreams((v) => !v)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all whitespace-nowrap shrink-0 cursor-pointer ${
              showBgpLeakStreams
                ? 'bg-amber-950/80 border-amber-700 text-amber-200 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
          >
            <Radio className="w-3.5 h-3.5 text-amber-400" />
            <span>
              BGP Route Leaks ({CROSS_BORDER_DDOS_BGP_STREAMS.filter((s) => s.streamType === 'BGP_ROUTE_LEAK').length})
            </span>
          </button>

          {/* Overlay 1D Toggle: Multi-Gigabit Encrypted Tunnel SVG Particle Flows */}
          <button
            type="button"
            data-testid="toggle-geo-encrypted-tunnels-btn"
            onClick={() => setShowEncryptedTunnels((v) => !v)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all whitespace-nowrap shrink-0 cursor-pointer ${
              showEncryptedTunnels
                ? 'bg-emerald-950/80 border-emerald-700 text-emerald-200 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
          >
            <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
            <span>Encrypted Tunnels ({TOTAL_ENCRYPTED_TUNNEL_GBPS}G)</span>
          </button>

          {/* Overlay 2 Toggle: Real-Time CVE Exploit Density */}
          <button
            type="button"
            onClick={() => setShowCveOverlay(!showCveOverlay)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showCveOverlay
                ? 'bg-amber-950/80 border-amber-600 text-amber-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
          >
            <Flame className="w-3.5 h-3.5 text-amber-400 animate-pulse" />
            <span>CVE Exploit Density ({REALTIME_CVE_EXPLOITS.length} Zero-Days)</span>
          </button>

          {/* Overlay 3 Toggle: Dark-Web Telemetry Indicators */}
          <button
            type="button"
            onClick={() => setShowDarkWebOverlay(!showDarkWebOverlay)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showDarkWebOverlay
                ? 'bg-purple-950/80 border-purple-600 text-purple-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
          >
            <Skull className="w-3.5 h-3.5 text-purple-400" />
            <span>Dark-Web Telemetry ({DARKWEB_TELEMETRY_ITEMS.length} Indicators)</span>
          </button>

          {/* Overlay 4 Toggle: Risk Density & Satellite Imagery */}
          <button
            type="button"
            onClick={() => setShowRiskDensity(!showRiskDensity)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showRiskDensity
                ? 'bg-rose-950/80 border-rose-600 text-rose-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
          >
            <Flame className="w-3.5 h-3.5 text-rose-400 animate-pulse" />
            <span>Risk Density & Satellite ({INFRASTRUCTURE_TARGET_ZONES.length} Target Zones)</span>
          </button>

          {/* Overlay 5 Toggle: City-Level Popover Labels */}
          <button
            type="button"
            onClick={() => setShowCityPopovers(!showCityPopovers)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showCityPopovers
                ? 'bg-cyan-950/80 border-cyan-500 text-cyan-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle City-Level Popover Labels for Top Threat Clusters & Specific Infrastructure Targets"
          >
            <MapPin className="w-3.5 h-3.5 text-cyan-400" />
            <span>City Popovers ({INFRASTRUCTURE_TARGET_ZONES.length})</span>
          </button>

          {/* Overlay 6 Toggle: Submarine Fiber Optic Cables */}
          <button
            type="button"
            onClick={() => setShowSubseaCables(!showSubseaCables)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showSubseaCables
                ? 'bg-emerald-950/80 border-emerald-600 text-emerald-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle Global Submarine Fiber Optic Cable Arteries & Bathymetric Corridors"
          >
            <Anchor className="w-3.5 h-3.5 text-emerald-400" />
            <span>Subsea Cables ({GLOBAL_SUBSEA_CABLES.length})</span>
          </button>

          {/* Overlay 7 Toggle: Satellite Constellations & Downlinks */}
          <button
            type="button"
            onClick={() => setShowSatelliteLayer(!showSatelliteLayer)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showSatelliteLayer
                ? 'bg-cyan-950/80 border-cyan-600 text-cyan-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle LEO/MEO/GEO Satellite Constellations & Laser Downlink Paths"
          >
            <Satellite className="w-3.5 h-3.5 text-cyan-400" />
            <span>Space Fleet ({GLOBAL_SATELLITE_FLEET.length})</span>
          </button>

          {/* Overlay 8 Toggle: Critical Infrastructure Edge Nodes */}
          <button
            type="button"
            onClick={() => setShowEdgeNodes(!showEdgeNodes)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showEdgeNodes
                ? 'bg-blue-950/80 border-blue-600 text-blue-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle Global BGP Peering Exchanges & Terabit Cable Landing Hubs"
          >
            <Wifi className="w-3.5 h-3.5 text-blue-400" />
            <span>Edge Nodes ({CRITICAL_EDGE_NODES.length})</span>
          </button>

          {/* Overlay 9 Toggle: Satellite Vulnerability & Jamming Zones */}
          <button
            type="button"
            onClick={() => setShowJammingZones(!showJammingZones)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showJammingZones
                ? 'bg-amber-950/80 border-amber-600 text-amber-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle Satellite Vulnerability Zones: GNSS/Uplink Jamming & Physical Interference"
          >
            <Radio className="w-3.5 h-3.5 text-amber-400 animate-pulse" />
            <span>Jamming Zones ({GLOBAL_SATELLITE_JAMMING_ZONES.length})</span>
          </button>

          {/* Overlay 10 Toggle: Subsea Cable Regional Seismic Risk & Degradation */}
          <button
            type="button"
            onClick={() => setShowSeismicCableSegments(!showSeismicCableSegments)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showSeismicCableSegments
                ? 'bg-rose-950/80 border-rose-600 text-rose-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle Transoceanic Cable Segments color-coded by Packet Loss & Seismic Risk"
          >
            <Waves className="w-3.5 h-3.5 text-rose-400 animate-pulse" />
            <span>Seismic Cables ({SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.length})</span>
          </button>

          {/* Overlay 11 Toggle: Major Landing Stations & Satellite Teleports */}
          <button
            type="button"
            onClick={() => setShowStationsOverlay(!showStationsOverlay)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all ${
              showStationsOverlay
                ? 'bg-purple-950/80 border-purple-600 text-purple-300 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle Cable Landing Stations (CLS) & LEO/MEO Satellite Ground Teleports"
          >
            <Server className="w-3.5 h-3.5 text-purple-400" />
            <span>Stations ({MAJOR_INFRASTRUCTURE_STATIONS.length})</span>
          </button>

          {/* Overlay 12 Toggle: Geo-Pinned SOC Ticketing Overlay */}
          <button
            type="button"
            onClick={() => setShowSocTicketsOverlay(!showSocTicketsOverlay)}
            className={`px-2.5 py-1 rounded-md border flex items-center gap-1.5 transition-all cursor-pointer ${
              showSocTicketsOverlay
                ? 'bg-rose-950/80 border-rose-500 text-rose-200 font-bold shadow-sm'
                : 'bg-slate-900 border-slate-800 text-slate-500 hover:text-slate-300'
            }`}
            title="Toggle Geo-Pinned SOC Incident Tickets across 2D Maps & 3D Globes"
          >
            <Ticket className="w-3.5 h-3.5 text-rose-400" />
            <span>SOC Tickets ({openTicketCount})</span>
          </button>

          {/* Satellite Cyber Research Dossier Action */}
          <button
            type="button"
            onClick={() => setShowSatelliteResearchModal(true)}
            className="px-2.5 py-1 rounded-md bg-indigo-950/70 hover:bg-indigo-900 border border-indigo-700/80 text-indigo-300 font-bold flex items-center gap-1.5 transition-all shadow-sm"
            title="Open CISA/NSA Satellite Cyber Vulnerability Research Dossier (AcidRain, GPS Spoofing, TT&C)"
          >
            <ShieldAlert className="w-3.5 h-3.5 text-indigo-400" />
            <span>Sat Research</span>
          </button>

          {/* Global Infrastructure Telemetry Console Shortcut */}
          {onNavigateToInfraStatus && (
            <button
              type="button"
              onClick={onNavigateToInfraStatus}
              className="px-2.5 py-1 rounded-md bg-emerald-950/80 hover:bg-emerald-900 border border-emerald-600 text-emerald-300 font-bold flex items-center gap-1.5 transition-all shadow-sm"
              title="Open Global Infrastructure Status Console (Satellites & Subsea Fiber)"
            >
              <Satellite className="w-3.5 h-3.5 text-emerald-400" />
              <span>Global Infra Telemetry</span>
            </button>
          )}
        </div>

        {/* D3-Globe Zoom & Reset Controls */}
        {viewMode === 'd3_globe' && (
          <div className="flex items-center gap-1 bg-slate-900 border border-slate-800 rounded-lg p-0.5">
            <button
              type="button"
              onClick={handleZoomIn}
              className="p-1 hover:bg-slate-800 text-slate-300 hover:text-cyan-400 rounded"
              title="Zoom In Globe"
            >
              <ZoomIn className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleZoomOut}
              className="p-1 hover:bg-slate-800 text-slate-300 hover:text-cyan-400 rounded"
              title="Zoom Out Globe"
            >
              <ZoomOut className="w-3.5 h-3.5" />
            </button>
            <button
              type="button"
              onClick={handleResetView}
              className="p-1 hover:bg-slate-800 text-slate-300 hover:text-cyan-400 rounded"
              title="Reset Globe View"
            >
              <RotateCcw className="w-3.5 h-3.5" />
            </button>
            <span className="text-[10px] text-slate-500 px-1.5 font-mono">
              {Math.round((d3Scale / 230) * 100)}%
            </span>
          </div>
        )}
      </div>

      {/* Main Map & CTI Intelligence Dossier Grid */}
      <div className="grid grid-cols-1 lg:grid-cols-12 flex-1 relative min-h-[540px]">
        {/* Left: 3D d3-globe / 3D WebGL / 2D Map / Google Maps Canvas (8 Columns) */}
        <div className="lg:col-span-8 bg-slate-950 relative flex items-center justify-center overflow-hidden border-b lg:border-b-0 lg:border-r border-slate-800 min-h-[520px] lg:min-h-[580px]">
          {/* Compact Spatial HUD Overlay (hidden in Google Maps mode to prevent HUD collision) */}
          {viewMode !== 'google_maps' && (
            <div className="hidden sm:flex absolute top-3 left-3 z-10 pointer-events-none flex-col gap-0.5 font-mono text-[10px] text-slate-300 bg-slate-950/85 px-2.5 py-2 rounded-lg border border-slate-800/90 backdrop-blur-sm">
              <div className="text-cyan-400 font-semibold flex items-center gap-1.5">
                <Crosshair className="w-3 h-3 text-cyan-400" />
                <span>
                  {viewMode === 'd3_globe'
                    ? 'D3 Orthographic Globe'
                    : viewMode === '3d_webgl'
                    ? 'WebGL 3D Spheroid'
                    : 'Natural Earth 2D Map'}
                </span>
              </div>
              {viewMode === 'd3_globe' && (
                <div className="text-slate-400 tabular-nums">
                  Drag to rotate · Scroll to zoom · [{d3Rotation[0].toFixed(0)}°, {d3Rotation[1].toFixed(0)}°]
                </div>
              )}
              {viewMode === '3d_webgl' && (
                <div className="text-slate-400">
                  Drag to orbit · Scroll to zoom
                </div>
              )}
              {viewMode === '2d_map' && (
                <div className="text-slate-400">
                  Hover countries or click markers to inspect
                </div>
              )}
            </div>
          )}

          {/* Collapsible Interactive Legend (Collapsed by default so map is 100% unobstructed; hidden in Google Maps mode) */}
          {viewMode !== 'google_maps' && (
          <div className={`absolute top-3 right-3 z-20 ${isLegendExpanded ? 'w-[300px] sm:w-[340px]' : 'w-auto'} bg-slate-900/95 backdrop-blur-md border border-slate-700/90 rounded-xl shadow-2xl overflow-hidden font-mono text-xs transition-all`}>
            {/* Legend Header with Collapse Toggle */}
            <div 
              onClick={() => setIsLegendExpanded(!isLegendExpanded)}
              className="px-3 py-2 bg-slate-950/90 border-b border-slate-800 flex items-center justify-between gap-2 cursor-pointer select-none hover:bg-slate-900 transition-colors"
            >
              <div className="flex items-center gap-2">
                <Layers className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span className="font-bold text-slate-200 text-xs whitespace-nowrap">
                  Map Legend
                </span>
              </div>
              <button 
                type="button" 
                className="text-slate-400 hover:text-cyan-300 p-0.5"
                title={isLegendExpanded ? "Collapse legend" : "Expand full legend"}
              >
                {isLegendExpanded ? <ChevronUp className="w-4 h-4" /> : <ChevronDown className="w-4 h-4" />}
              </button>
            </div>

            {/* Collapsed Preview Pill */}
            {!isLegendExpanded ? (
              <div 
                onClick={() => setIsLegendExpanded(true)}
                className="px-3 py-2 flex items-center justify-between gap-2 text-[10px] text-slate-400 cursor-pointer hover:bg-slate-850"
              >
                <div className="flex items-center gap-2">
                  <span className="flex items-center gap-1 text-amber-400 font-semibold">
                    <span className="w-2 h-2 rounded-full bg-amber-500" /> CVEs
                  </span>
                  <span className="flex items-center gap-1 text-purple-400 font-semibold">
                    <span className="w-2 h-2 rounded-sm bg-purple-500 rotate-45" /> Dark-Web
                  </span>
                  <span className="flex items-center gap-1 text-rose-400 font-semibold">
                    <span className="w-2 h-2 rounded-full bg-rose-500" /> Risk
                  </span>
                </div>
                <span className="text-cyan-400 underline">Show Details</span>
              </div>
            ) : (
              /* Expanded Detailed Legend */
              <div className="p-3 space-y-2.5 max-h-[460px] overflow-y-auto">
                <p className="text-[10px] text-slate-400 leading-tight">
                  Click any category below to isolate that overlay on the map or inspect its deep intelligence dossier:
                </p>

                {/* 1. Real-Time CVE Exploit Density */}
                <div className={`p-2 rounded-lg border transition-all ${
                  showCveOverlay 
                    ? 'bg-amber-950/20 border-amber-800/80 shadow-sm' 
                    : 'bg-slate-950/40 border-slate-800/60 opacity-60'
                }`}>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="w-3 h-3 rounded-full bg-amber-500 shadow-[0_0_8px_#f59e0b] shrink-0" />
                      <div>
                        <span className="font-bold text-amber-300 text-xs block">
                          Real-Time CVE Exploit Density
                        </span>
                        <span className="text-[9px] text-amber-400/80">
                          CVSS 9.0–10.0 · EPSS &gt;85% · In-the-Wild Exploited
                        </span>
                      </div>
                    </div>
                    <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-amber-950 text-amber-300 border border-amber-800 shrink-0">
                      {REALTIME_CVE_EXPLOITS.length} Exploits
                    </span>
                  </div>

                  <p className="text-[10px] text-slate-300 mt-1 leading-snug">
                    <strong className="text-amber-200">Amber nodes</strong> highlight active zero-days &amp; remote unauthenticated exploits (e.g. PAN-OS GlobalProtect, FortiOS RCE, OpenSSH regreSSHion) targeting edge VPNs with high active attacking IP clusters.
                  </p>

                  <div className="flex items-center gap-2 mt-2 pt-1.5 border-t border-amber-900/40 text-[10px]">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowCveOverlay(!showCveOverlay);
                      }}
                      className="px-2 py-0.5 rounded bg-amber-950/80 hover:bg-amber-900 text-amber-300 border border-amber-800 transition-colors"
                    >
                      {showCveOverlay ? 'Hide Layer' : 'Show Layer'}
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowCveOverlay(true);
                        setShowThreatVectors(false);
                        setShowDarkWebOverlay(false);
                        setShowRiskDensity(false);
                        setDossierTab('cve_density');
                        setSelectedCve(REALTIME_CVE_EXPLOITS[0]);
                      }}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
                    >
                      Isolate &amp; Inspect
                    </button>
                  </div>
                </div>

                {/* 2. Dark-Web Telemetry Indicators */}
                <div className={`p-2 rounded-lg border transition-all ${
                  showDarkWebOverlay 
                    ? 'bg-purple-950/20 border-purple-800/80 shadow-sm' 
                    : 'bg-slate-950/40 border-slate-800/60 opacity-60'
                }`}>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="w-3 h-3 rounded-sm bg-purple-500 rotate-45 shadow-[0_0_8px_#a855f7] shrink-0" />
                      <div>
                        <span className="font-bold text-purple-300 text-xs block">
                          Dark-Web Telemetry Indicators
                        </span>
                        <span className="text-[9px] text-purple-400/80">
                          BreachForums · LockBit DLS · Tor Relays · Telegram
                        </span>
                      </div>
                    </div>
                    <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-purple-950 text-purple-300 border border-purple-800 shrink-0">
                      {DARKWEB_TELEMETRY_ITEMS.length} Indicators
                    </span>
                  </div>

                  <p className="text-[10px] text-slate-300 mt-1 leading-snug">
                    <strong className="text-purple-200">Purple diamonds</strong> mark underground forum dumps (BreachForums VPN session tokens, LockBit ransomware firmware extortion, IAB SCADA root auctions, and fast-flux Tor exit relay nodes).
                  </p>

                  <div className="flex items-center gap-2 mt-2 pt-1.5 border-t border-purple-900/40 text-[10px]">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowDarkWebOverlay(!showDarkWebOverlay);
                      }}
                      className="px-2 py-0.5 rounded bg-purple-950/80 hover:bg-purple-900 text-purple-300 border border-purple-800 transition-colors"
                    >
                      {showDarkWebOverlay ? 'Hide Layer' : 'Show Layer'}
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowDarkWebOverlay(true);
                        setShowThreatVectors(false);
                        setShowCveOverlay(false);
                        setShowRiskDensity(false);
                        setDossierTab('dark_web');
                        setSelectedDarkWeb(DARKWEB_TELEMETRY_ITEMS[0]);
                      }}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
                    >
                      Isolate &amp; Inspect
                    </button>
                  </div>
                </div>

                {/* 3. Infrastructure Risk Density Zones */}
                <div className={`p-2 rounded-lg border transition-all ${
                  showRiskDensity 
                    ? 'bg-rose-950/20 border-rose-800/80 shadow-sm' 
                    : 'bg-slate-950/40 border-slate-800/60 opacity-60'
                }`}>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="w-3 h-3 rounded-full bg-rose-500 shadow-[0_0_8px_#f43f5e] shrink-0" />
                      <div>
                        <span className="font-bold text-rose-300 text-xs block">
                          Infrastructure Target Risk Density
                        </span>
                        <span className="text-[9px] text-rose-400/80">
                          Purdue L1–L4 · Petrochemical SIS · Subsea Optical · IXPs
                        </span>
                      </div>
                    </div>
                    <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-rose-950 text-rose-300 border border-rose-800 shrink-0">
                      {INFRASTRUCTURE_TARGET_ZONES.length} Target Zones
                    </span>
                  </div>

                  <p className="text-[10px] text-slate-300 mt-1 leading-snug">
                    <strong className="text-rose-200">Rose/Ruby pulsing rings</strong> designate high-consequence national infrastructure facilities (DE-CIX Frankfurt, Houston Refining, Transatlantic Landing Stations) under active APT attack clusters.
                  </p>

                  <div className="flex items-center gap-2 mt-2 pt-1.5 border-t border-rose-900/40 text-[10px]">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowRiskDensity(!showRiskDensity);
                      }}
                      className="px-2 py-0.5 rounded bg-rose-950/80 hover:bg-rose-900 text-rose-300 border border-rose-800 transition-colors"
                    >
                      {showRiskDensity ? 'Hide Layer' : 'Show Layer'}
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowRiskDensity(true);
                        setShowThreatVectors(false);
                        setShowCveOverlay(false);
                        setShowDarkWebOverlay(false);
                        setDossierTab('risk_density');
                        setSelectedRiskZone(INFRASTRUCTURE_TARGET_ZONES[0]);
                      }}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
                    >
                      Isolate &amp; Inspect
                    </button>
                  </div>
                </div>

                {/* 4. State-Sponsored APT Vectors */}
                <div className={`p-2 rounded-lg border transition-all ${
                  showThreatVectors 
                    ? 'bg-red-950/20 border-red-800/80 shadow-sm' 
                    : 'bg-slate-950/40 border-slate-800/60 opacity-60'
                }`}>
                  <div className="flex items-start justify-between gap-2">
                    <div className="flex items-center gap-2">
                      <span className="w-3 h-3 rounded-full bg-red-500 shadow-[0_0_8px_#ef4444] shrink-0" />
                      <div>
                        <span className="font-bold text-red-300 text-xs block">
                          State-Sponsored APT Threat Vectors
                        </span>
                        <span className="text-[9px] text-red-400/80">
                          APT28 · Volt Typhoon · Sandworm · Lazarus · Kimsuky
                        </span>
                      </div>
                    </div>
                    <span className="px-1.5 py-0.2 rounded text-[9px] font-bold bg-red-950 text-red-300 border border-red-800 shrink-0">
                      {ACCURATE_CTI_THREAT_LOCATIONS.length} Vectors
                    </span>
                  </div>

                  <p className="text-[10px] text-slate-300 mt-1 leading-snug">
                    <strong className="text-red-200">Red beaconing points</strong> trace persistent C2 channels, synchronized packet flood vectors, and Living-off-the-Land adversary activity.
                  </p>

                  <div className="flex items-center gap-2 mt-2 pt-1.5 border-t border-red-900/40 text-[10px]">
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowThreatVectors(!showThreatVectors);
                      }}
                      className="px-2 py-0.5 rounded bg-red-950/80 hover:bg-red-900 text-red-300 border border-red-800 transition-colors"
                    >
                      {showThreatVectors ? 'Hide Layer' : 'Show Layer'}
                    </button>
                    <button
                      type="button"
                      onClick={(e) => {
                        e.stopPropagation();
                        setShowThreatVectors(true);
                        setShowCveOverlay(false);
                        setShowDarkWebOverlay(false);
                        setShowRiskDensity(false);
                        setDossierTab('threat_apt');
                        setSelectedThreat(ACCURATE_CTI_THREAT_LOCATIONS[0]);
                      }}
                      className="px-2 py-0.5 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 border border-slate-700 transition-colors"
                    >
                      Isolate &amp; Inspect
                    </button>
                  </div>
                </div>

                {/* 5. Defensive Enclave Gateways */}
                <div className="p-2 rounded-lg bg-emerald-950/15 border border-emerald-900/50 text-[10px]">
                  <div className="flex items-center gap-2">
                    <span className="w-3 h-3 rounded-full bg-emerald-500 shadow-[0_0_8px_#10b981] shrink-0" />
                    <span className="font-bold text-emerald-300">
                      Defensive Firewall Fleet
                    </span>
                    <span className="text-slate-400 text-[9px] ml-auto">
                      OpenBSD PF · FreeBSD · Linux eBPF · Palo Alto · FortiGate · Tofino
                    </span>
                  </div>
                  <p className="text-[10px] text-slate-400 mt-1">
                    Multi-OS perimeter gateways dynamically enforcing containment rules, rate limits, and post-quantum cryptographic sessions.
                  </p>
                </div>

                {/* Risk Score Color Spectrum Ribbon */}
                <div className="pt-2 border-t border-slate-800 space-y-1">
                  <div className="flex items-center justify-between text-[9px] text-slate-400">
                    <span className="uppercase tracking-wider">Risk Score Grading:</span>
                    <span>Composite Telemetry Index</span>
                  </div>
                  <div className="h-2 rounded-full w-full bg-gradient-to-r from-cyan-500 via-amber-500 to-rose-600 shadow-inner" />
                  <div className="flex items-center justify-between text-[9px] text-slate-400 font-mono">
                    <span className="text-cyan-400">0–64 (Nominal)</span>
                    <span className="text-amber-400">65–84 (Elevated)</span>
                    <span className="text-rose-400 font-bold">85–100 (Critical)</span>
                  </div>
                </div>

                {/* Reset All Overlays Button */}
                {(!showThreatVectors || !showCveOverlay || !showDarkWebOverlay || !showRiskDensity) && (
                  <button
                    type="button"
                    onClick={() => {
                      setShowThreatVectors(true);
                      setShowCveOverlay(true);
                      setShowDarkWebOverlay(true);
                      setShowRiskDensity(true);
                    }}
                    className="w-full py-1 text-[10px] text-center font-bold text-cyan-300 hover:text-cyan-200 bg-cyan-950/60 hover:bg-cyan-950 border border-cyan-800 rounded-lg transition-colors"
                  >
                    Restore All 4 Overlays
                  </button>
                )}
              </div>
            )}
          </div>
          )}

          {/* D3-Globe 3D Interactive Canvas */}
          {viewMode === 'd3_globe' && (
            <div
              onMouseEnter={() => setIsGlobeHovered(true)}
              onMouseLeave={() => setIsGlobeHovered(false)}
              className="w-full h-full flex items-center justify-center p-2 cursor-grab active:cursor-grabbing select-none"
            >
              <svg
                ref={d3GlobeSvgRef}
                width={840}
                height={520}
                viewBox="0 0 840 520"
                preserveAspectRatio="xMidYMid meet"
                className="block w-full h-auto aspect-[840/520] max-h-[560px] drop-shadow-[0_0_40px_rgba(6,182,212,0.16)]"
              />
            </div>
          )}

          {/* 3D Three.js WebGL Mount */}
          {viewMode === '3d_webgl' && (
            <div ref={mount3dWebglRef} className="w-full h-[540px] lg:h-[580px] cursor-grab active:cursor-grabbing" />
          )}

          {/* 2D SVG D3 Map Mount */}
          {viewMode === '2d_map' && (
            <div className="w-full h-full flex items-center justify-center p-2">
              <svg
                ref={map2dSvgRef}
                width={940}
                height={500}
                viewBox="0 0 940 500"
                preserveAspectRatio="xMidYMid meet"
                className="block w-full h-auto aspect-[940/500] max-h-[560px] select-none"
              />
            </div>
          )}

          {/* Active Cross-Border DDoS & BGP Route Leak Vector Stream Telemetry Strip */}
          {(showDdosStreams || showBgpLeakStreams) && (
            <div
              data-testid="cross-border-ddos-bgp-vector-strip"
              className="mx-3 mb-3 rounded-lg border border-slate-800 bg-slate-950/90 px-3.5 py-2.5 space-y-2 text-xs font-mono"
            >
              <div className="flex flex-wrap items-center justify-between gap-2 text-[11px]">
                <div className="flex flex-wrap items-center gap-2 text-slate-200 font-semibold">
                  <span className="text-rose-400">Live Cross-Border DDoS Surges</span>
                  <span className="text-slate-600" aria-hidden="true">·</span>
                  <span className="text-amber-300">Active BGP Route Leaks (RPKI)</span>
                </div>
                <div className="text-slate-400 tabular-nums">
                  Aggregate DDoS:{' '}
                  <strong className="text-rose-300">
                    {CROSS_BORDER_DDOS_BGP_STREAMS.filter((s) => s.streamType === 'DDOS_SURGE')
                      .reduce((sum, s) => sum + (s.volumeGbps || 0), 0)
                      .toFixed(1)}{' '}
                    Gbps
                  </strong>{' '}
                  · Active Leaks:{' '}
                  <strong className="text-amber-300">
                    {CROSS_BORDER_DDOS_BGP_STREAMS.filter((s) => s.streamType === 'BGP_ROUTE_LEAK').length} prefixes
                  </strong>
                </div>
              </div>

              <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-2">
                {CROSS_BORDER_DDOS_BGP_STREAMS.filter(
                  (s) =>
                    (s.streamType === 'DDOS_SURGE' && showDdosStreams) ||
                    (s.streamType === 'BGP_ROUTE_LEAK' && showBgpLeakStreams)
                )
                  .slice(0, 6)
                  .map((stream) => {
                    const isDdos = stream.streamType === 'DDOS_SURGE';
                    const isSelected = selectedVectorStream?.id === stream.id;
                    return (
                      <button
                        key={stream.id}
                        type="button"
                        onClick={() => setSelectedVectorStream(isSelected ? null : stream)}
                        className={`text-left rounded-md border px-2.5 py-1.5 transition-colors cursor-pointer ${
                          isSelected
                            ? isDdos
                              ? 'border-rose-500 bg-rose-950/45'
                              : 'border-amber-500 bg-amber-950/45'
                            : 'border-slate-800 bg-slate-900/70 hover:border-slate-700'
                        }`}
                      >
                        <div className="flex items-center justify-between gap-2 text-[11px]">
                          <span className={isDdos ? 'text-rose-300 font-semibold truncate' : 'text-amber-300 font-semibold truncate'}>
                            {stream.originCity} ({stream.originCountry}) → {stream.targetCity} ({stream.targetCountry})
                          </span>
                          <span className="tabular-nums text-slate-200 shrink-0">
                            {isDdos ? `${stream.volumeGbps?.toFixed(1)} Gbps` : stream.leakedPrefix}
                          </span>
                        </div>
                        <div className="text-[10px] text-slate-400 truncate mt-0.5 tabular-nums">
                          {stream.originAsn} → {stream.targetAsn} · {stream.vectorSignature}
                        </div>
                      </button>
                    );
                  })}
              </div>

              {selectedVectorStream && (
                <div className="flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800 text-[11px] text-slate-300">
                  <div className="flex flex-wrap items-center gap-x-3 gap-y-1 tabular-nums">
                    <strong className={selectedVectorStream.streamType === 'DDOS_SURGE' ? 'text-rose-300' : 'text-amber-300'}>
                      {selectedVectorStream.label}
                    </strong>
                    <span>
                      Path: {selectedVectorStream.originAsn} → {selectedVectorStream.targetAsn}
                    </span>
                    {selectedVectorStream.packetRateMpps && (
                      <span>Rate: {selectedVectorStream.packetRateMpps} Mpps</span>
                    )}
                    {selectedVectorStream.rpkiStatus && (
                      <span>RPKI: {selectedVectorStream.rpkiStatus}</span>
                    )}
                    <span className="text-emerald-400">
                      Mitigation: {selectedVectorStream.mitigationAction}
                    </span>
                  </div>
                  <button
                    type="button"
                    onClick={() => setSelectedVectorStream(null)}
                    className="text-slate-400 hover:text-slate-200 cursor-pointer"
                  >
                    Dismiss
                  </button>
                </div>
              )}
            </div>
          )}

          {/* Google Maps Real Geographic Data Overlay Mount */}
          {viewMode === 'google_maps' && (
            <div className="w-full h-full p-2">
              <GoogleMapsThreatView
                jammingZones={GLOBAL_SATELLITE_JAMMING_ZONES}
                onSwitchMode={(mode) => setViewMode(mode)}
                onSelectThreat={(t: GeoThreatPoint) => {
                  setSelectedThreat(t);
                  setDossierTab('threat_apt');
                }}
                onSelectEdgeNode={(node: CriticalInfrastructureNode) => {
                  setSelectedEdgeNode(node);
                  setHoveredInfrastructure(node);
                  setDossierTab('sat_space');
                }}
                onSelectJammingZone={(zone) => {
                  setSelectedJammingZone(zone);
                  setDossierTab('sat_jamming');
                }}
              />
            </div>
          )}

          {/* Floating Critical Infrastructure Metadata Inspector (Hover/Click on Edge Nodes) */}
          {hoveredInfrastructure && (
            <div className="absolute top-4 left-4 z-30 max-w-md bg-slate-950/95 border border-cyan-400/80 rounded-xl p-4 shadow-2xl backdrop-blur-md font-mono text-xs animate-in fade-in zoom-in-95 duration-150 space-y-3">
              <div className="flex items-start justify-between gap-3 border-b border-slate-800 pb-2.5">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-cyan-400 animate-ping" />
                    <span className="font-bold text-slate-100 text-sm font-sans">{hoveredInfrastructure.name}</span>
                  </div>
                  <div className="text-[11px] text-cyan-300 font-mono mt-0.5 flex items-center gap-1.5">
                    <MapPin className="w-3 h-3 text-cyan-400" />
                    <span>{hoveredInfrastructure.lat.toFixed(4)}° N, {hoveredInfrastructure.lng.toFixed(4)}° E · {hoveredInfrastructure.country}</span>
                  </div>
                </div>
                <div className="text-right">
                  <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border ${
                    hoveredInfrastructure.threatLevel === 'CRITICAL'
                      ? 'bg-red-950 text-red-300 border-red-800'
                      : hoveredInfrastructure.threatLevel === 'HIGH'
                      ? 'bg-amber-950 text-amber-300 border-amber-800'
                      : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                  }`}>
                    {hoveredInfrastructure.threatLevel}
                  </span>
                  <div className="text-[9px] text-slate-400 mt-1">Δ {hoveredInfrastructure.anomalyDelta > 0 ? `+${hoveredInfrastructure.anomalyDelta}%` : `${hoveredInfrastructure.anomalyDelta}%`}</div>
                </div>
              </div>

              {/* Technical Specifications Grid */}
              <div className="grid grid-cols-2 gap-2 text-[10px] bg-slate-900/80 p-2.5 rounded-lg border border-slate-800">
                <div>
                  <span className="text-slate-400 block">BGP ASN &amp; Backbone:</span>
                  <span className="font-bold text-slate-200 font-mono">{hoveredInfrastructure.bgpAsn}</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Peak Optical Capacity:</span>
                  <span className="font-bold text-emerald-400 font-mono">{hoveredInfrastructure.peakThroughputTbps} Tbps</span>
                </div>
                <div className="col-span-2 pt-1 border-t border-slate-800/60">
                  <span className="text-slate-400 block">Facility Role:</span>
                  <span className="text-slate-300">{hoveredInfrastructure.facilityType}</span>
                </div>
              </div>

              {/* Connected Subsea Cables */}
              <div>
                <span className="text-[10px] text-slate-400 uppercase font-semibold block mb-1 flex items-center gap-1">
                  <Anchor className="w-3 h-3 text-emerald-400" />
                  <span>Submarine Cable Landings ({hoveredInfrastructure.connectedCables.length})</span>
                </span>
                <div className="flex flex-wrap gap-1.5">
                  {hoveredInfrastructure.connectedCables.map((cableName: string, i: number) => (
                    <span key={i} className="px-2 py-0.5 rounded bg-emerald-950/60 text-emerald-300 border border-emerald-800 text-[10px] font-mono">
                      {cableName}
                    </span>
                  ))}
                </div>
              </div>

              {/* Downlink Security & Satellite Ground Station Status */}
              <div className="p-2 rounded-lg bg-cyan-950/30 border border-cyan-800/50 text-[10px] space-y-1">
                <div className="flex items-center justify-between text-cyan-300 font-semibold">
                  <span className="flex items-center gap-1"><Satellite className="w-3 h-3 text-cyan-400" /> Space Downlink Teleport:</span>
                  <span>{hoveredInfrastructure.facilityType === 'Satellite Earth Teleport' ? 'ACTIVE (Dual-Band Ka/Ku)' : 'TERRESTRIAL / PEERING HUB'}</span>
                </div>
                <p className="text-slate-400 text-[9.5px]">
                  Protected by Post-Quantum Kyber-768 key encapsulation + hardware HSM with GPS anti-spoofing synchronizers.
                </p>
              </div>

              <div className="flex items-center justify-between pt-1 border-t border-slate-800 text-[10px]">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedEdgeNode(hoveredInfrastructure);
                    setDossierTab('sat_space');
                  }}
                  className="px-2.5 py-1 rounded bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-bold transition-colors"
                >
                  Pin &amp; Inspect in Dossier
                </button>
                <button
                  type="button"
                  onClick={() => setHoveredInfrastructure(null)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          {/* Floating Major Infrastructure Station Inspector (Hover on Landing Stations / Teleports) */}
          {hoveredStation && (
            <div className="absolute top-4 left-4 z-30 max-w-sm bg-slate-950/95 border border-purple-400/80 rounded-xl p-3.5 shadow-2xl backdrop-blur-md font-mono text-xs animate-in fade-in zoom-in-95 duration-150 space-y-2.5">
              <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full bg-purple-400 animate-ping" />
                    <span className="font-bold text-slate-100 text-xs font-sans">{hoveredStation.name}</span>
                  </div>
                  <div className="text-[10px] text-purple-300 font-mono mt-0.5">
                    {hoveredStation.city}, {hoveredStation.country} · {hoveredStation.lat.toFixed(4)}°N, {hoveredStation.lng.toFixed(4)}°E
                  </div>
                </div>
                <span className={`px-2 py-0.5 rounded text-[9px] font-bold uppercase border ${
                  hoveredStation.connectionStatus === 'SEISMIC_ALERT'
                    ? 'bg-rose-950 text-rose-300 border-rose-800 animate-pulse'
                    : hoveredStation.connectionStatus === 'DEGRADED_JITTER'
                    ? 'bg-amber-950 text-amber-300 border-amber-800'
                    : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                }`}>
                  {hoveredStation.connectionStatus.replace('_', ' ')}
                </span>
              </div>

              <div className="grid grid-cols-2 gap-2 text-[10px] bg-slate-900/80 p-2 rounded-lg border border-slate-800">
                <div>
                  <span className="text-slate-400 block">Core RTT Latency:</span>
                  <span className="font-bold text-cyan-300">{hoveredStation.rttLatencyMs} ms</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Operator:</span>
                  <span className="text-slate-200 truncate block">{hoveredStation.operator.split('/')[0]}</span>
                </div>
                <div className="col-span-2 pt-1 border-t border-slate-800/60">
                  <span className="text-slate-400 block">Facility:</span>
                  <span className="text-slate-300 truncate block">{hoveredStation.facilityName}</span>
                </div>
              </div>

              <div className="flex items-center justify-between pt-1 border-t border-slate-800 text-[10px]">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedStation(hoveredStation);
                    setDossierTab('landing_stations');
                  }}
                  className="px-2.5 py-1 rounded bg-purple-600 hover:bg-purple-500 text-slate-950 font-bold transition-colors"
                >
                  Pin in Dossier
                </button>
                <button
                  type="button"
                  onClick={() => setHoveredStation(null)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          {/* Floating Subsea Cable Segment Inspector (Hover on Color-Coded Seismic Cable Segment) */}
          {hoveredCableSegment && (
            <div className="absolute top-4 left-4 z-30 max-w-sm bg-slate-950/95 border border-amber-400/80 rounded-xl p-3.5 shadow-2xl backdrop-blur-md font-mono text-xs animate-in fade-in zoom-in-95 duration-150 space-y-2.5">
              <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-2">
                <div>
                  <div className="flex items-center gap-2">
                    <span className="w-2.5 h-2.5 rounded-full" style={{ backgroundColor: hoveredCableSegment.colorHex }} />
                    <span className="font-bold text-slate-100 text-xs font-sans">{hoveredCableSegment.cableName}</span>
                  </div>
                  <div className="text-[10px] text-amber-300 font-mono mt-0.5">
                    {hoveredCableSegment.fromName} ➔ {hoveredCableSegment.toName}
                  </div>
                </div>
                <span 
                  className="px-2 py-0.5 rounded text-[9px] font-bold uppercase border"
                  style={{
                    backgroundColor: `${hoveredCableSegment.colorHex}25`,
                    borderColor: hoveredCableSegment.colorHex,
                    color: hoveredCableSegment.colorHex
                  }}
                >
                  {hoveredCableSegment.seismicRisk}
                </span>
              </div>

              <div className="grid grid-cols-3 gap-2 text-[10px] bg-slate-900/80 p-2 rounded-lg border border-slate-800">
                <div>
                  <span className="text-slate-400 block">Packet Loss:</span>
                  <span className={`font-bold ${hoveredCableSegment.packetLossPct > 10 ? 'text-rose-400' : 'text-slate-200'}`}>
                    {hoveredCableSegment.packetLossPct}%
                  </span>
                </div>
                <div>
                  <span className="text-slate-400 block">Integrity:</span>
                  <span className="font-bold text-emerald-400">{hoveredCableSegment.physicalIntegrityPct}%</span>
                </div>
                <div>
                  <span className="text-slate-400 block">Seismic:</span>
                  <span className="font-bold text-amber-400">M {hoveredCableSegment.simulatedMagnitude}</span>
                </div>
              </div>

              <div className="text-[9.5px] text-slate-400 font-sans">
                {hoveredCableSegment.seabedGeology}
              </div>

              <div className="flex items-center justify-between pt-1 border-t border-slate-800 text-[10px]">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedCableSegment(hoveredCableSegment);
                    setDossierTab('seismic_risk');
                  }}
                  className="px-2.5 py-1 rounded bg-amber-500 hover:bg-amber-400 text-slate-950 font-bold transition-colors"
                >
                  Inspect Seismic Strain
                </button>
                <button
                  type="button"
                  onClick={() => setHoveredCableSegment(null)}
                  className="text-slate-400 hover:text-slate-200"
                >
                  Dismiss
                </button>
              </div>
            </div>
          )}

          {/* Floating City Infrastructure Target Inspector (Triggered by Hover or Selection) */}
          {hoveredCityTarget && (
            <div className="absolute top-4 right-4 z-20 max-w-sm bg-slate-950/95 border border-cyan-500/70 rounded-xl p-3.5 shadow-2xl backdrop-blur-md font-mono text-xs animate-in fade-in zoom-in-95 duration-150 space-y-2.5">
              <div className="flex items-start justify-between gap-2 border-b border-slate-800 pb-2">
                <div>
                  <div className="flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-rose-500 animate-ping" />
                    <span className="font-bold text-slate-100 text-sm font-sans">{hoveredCityTarget.name}</span>
                  </div>
                  <span className="text-[10px] text-cyan-400 font-mono">
                    {hoveredCityTarget.lat.toFixed(4)}° N, {hoveredCityTarget.lng.toFixed(4)}° E · {hoveredCityTarget.country}
                  </span>
                </div>
                <span className="px-2 py-0.5 rounded text-[10px] font-bold bg-rose-950 text-rose-300 border border-rose-800">
                  {hoveredCityTarget.riskDensityScore}% HAZARD
                </span>
              </div>

              <div className="space-y-1">
                <span className="text-[10px] text-slate-500 uppercase block">Specific Facility Target</span>
                <span className="font-bold text-slate-200 block text-xs font-sans">
                  🎯 {hoveredCityTarget.facility}
                </span>
                <span className="text-[10px] text-slate-400 block">
                  Sector: {hoveredCityTarget.targetedSector} · {hoveredCityTarget.purdueLevel}
                </span>
              </div>

              <div className="flex items-center justify-between pt-1 border-t border-slate-800/80 text-[10px]">
                <span className="text-slate-400">
                  Intensity: <strong className="text-rose-400">{(hoveredCityTarget.ppsIntensity / 1000).toFixed(1)}k pps</strong>
                </span>
                <div className="flex items-center gap-2">
                  <a
                    href={`https://maps.google.com/?q=${hoveredCityTarget.lat},${hoveredCityTarget.lng}`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-cyan-400 hover:text-cyan-300 flex items-center gap-1"
                  >
                    <span>Google Maps</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </a>
                  <span className="text-slate-600">|</span>
                  <a
                    href={`https://earth.google.com/web/@${hoveredCityTarget.lat},${hoveredCityTarget.lng},1500a,35y,0h,0t,0r`}
                    target="_blank"
                    rel="noopener noreferrer"
                    className="text-purple-400 hover:text-purple-300 flex items-center gap-1"
                  >
                    <span>Google Earth</span>
                    <ExternalLink className="w-2.5 h-2.5" />
                  </a>
                </div>
              </div>
            </div>
          )}

          {/* Floating Sovereign Country Inspector (Triggered by Hovering Countries on 2D/3D Map) */}
          {hoveredCountry && (
            <div className="absolute top-4 left-1/2 -translate-x-1/2 z-30 bg-slate-950/95 border border-cyan-400/80 rounded-xl px-4 py-2.5 shadow-2xl backdrop-blur-md font-mono text-xs animate-in fade-in zoom-in-95 duration-150 flex items-center gap-3">
              <div className="flex items-center gap-2">
                <Globe className="w-4 h-4 text-cyan-400" />
                <div>
                  <span className="font-bold text-slate-100 text-sm font-sans block">{hoveredCountry.name}</span>
                  <span className="text-[10px] text-cyan-300 font-mono">
                    ISO: {hoveredCountry.code} ({hoveredCountry.iso3}) · Region: {hoveredCountry.region}
                  </span>
                </div>
              </div>
              <div className="h-6 w-px bg-slate-800" />
              <div>
                <span className="text-[9px] text-slate-400 uppercase block font-mono">SOC Defense Posture</span>
                <span className={`px-2 py-0.5 rounded text-[10px] font-bold uppercase border inline-block ${
                  hoveredCountry.defenseFleetStatus === 'Hardened'
                    ? 'bg-emerald-950 text-emerald-300 border-emerald-800'
                    : hoveredCountry.defenseFleetStatus === 'Active EDR'
                    ? 'bg-cyan-950 text-cyan-300 border-cyan-800'
                    : hoveredCountry.defenseFleetStatus === 'High Risk'
                    ? 'bg-red-950 text-red-300 border-red-800'
                    : 'bg-slate-800 text-slate-300 border-slate-700'
                }`}>
                  {hoveredCountry.defenseFleetStatus}
                </span>
              </div>
            </div>
          )}

          {/* Bottom Legends Strip */}
          <div className="absolute bottom-3 left-3 right-3 z-10 flex flex-wrap items-center justify-between gap-2 p-2 rounded-lg bg-slate-900/90 border border-slate-800 text-[11px] font-mono text-slate-400 backdrop-blur-sm">
            <div className="flex flex-wrap items-center gap-3">
              <span className="text-slate-300 font-bold">Interactive Nodes:</span>
              <span className="flex items-center gap-1 text-rose-400">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500 shadow-[0_0_8px_#f43f5e]" /> Risk Density Target
              </span>
              <span className="flex items-center gap-1 text-red-400">
                <span className="w-2.5 h-2.5 rounded-full bg-red-500 shadow-[0_0_8px_#ef4444]" /> Critical Threat (APT)
              </span>
              <span className="flex items-center gap-1 text-amber-400">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500" /> Real-Time CVE Exploit
              </span>
              <span className="flex items-center gap-1 text-purple-400">
                <span className="w-2.5 h-2.5 rounded-sm bg-purple-500 rotate-45" /> Dark-Web Leak
              </span>
              <span className="flex items-center gap-1 text-amber-300 font-semibold">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500 shadow-[0_0_8px_#f59e0b]" /> ⚡ EW Jamming Zone
              </span>
              <span className="flex items-center gap-1 text-cyan-300 font-semibold">
                <span className="w-2.5 h-2.5 rounded-sm bg-cyan-900 border border-cyan-400" /> Sovereign Nation
              </span>
              <span className="flex items-center gap-1 text-emerald-400">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500" /> Defense Gateway
              </span>
            </div>

            <div className="text-[10px] text-slate-400 flex items-center gap-1.5">
              <Activity className="w-3.5 h-3.5 text-cyan-400 animate-pulse" />
              <span>Drag to rotate · Scroll to zoom · Click node to inspect</span>
            </div>
          </div>
        </div>

        {/* Right: Multi-Tab Threat Intelligence Dossier Panel (4 Columns) */}
        <div className="lg:col-span-4 bg-slate-900/95 p-4 sm:p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-4">
            {/* Dossier Tabs: Risk Density, APT Threat, CVE Density, Dark-Web, Space Fleet, Subsea Fiber, Sat Jamming, Seismic Risk, Stations */}
            <div className="flex flex-wrap gap-1 border-b border-slate-800 pb-2">
              <button
                type="button"
                onClick={() => setDossierTab('risk_density')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'risk_density'
                    ? 'bg-rose-950 text-rose-300 border border-rose-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Flame className="w-3 h-3 text-rose-400 shrink-0" />
                <span className="truncate">Risk</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('threat_apt')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'threat_apt'
                    ? 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <ShieldAlert className="w-3 h-3 text-red-400 shrink-0" />
                <span className="truncate">APT</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('cve_density')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'cve_density'
                    ? 'bg-amber-950 text-amber-300 border border-amber-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Flame className="w-3 h-3 text-amber-400 shrink-0" />
                <span className="truncate">CVEs</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('dark_web')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'dark_web'
                    ? 'bg-purple-950 text-purple-300 border border-purple-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Skull className="w-3 h-3 text-purple-400 shrink-0" />
                <span className="truncate">Dark-Web</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('sat_space')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'sat_space'
                    ? 'bg-cyan-950 text-cyan-300 border border-cyan-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Satellite className="w-3 h-3 text-cyan-400 shrink-0" />
                <span className="truncate">Space</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('subsea_fiber')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'subsea_fiber'
                    ? 'bg-emerald-950 text-emerald-300 border border-emerald-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                <Anchor className="w-3 h-3 text-emerald-400 shrink-0" />
                <span className="truncate">Subsea</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('sat_jamming')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'sat_jamming'
                    ? 'bg-amber-950 text-amber-300 border border-amber-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
                title="Satellite Vulnerability & EW Jamming Zones"
              >
                <Radio className="w-3 h-3 text-amber-400 shrink-0 animate-pulse" />
                <span className="truncate">EW Jam</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('seismic_risk')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'seismic_risk'
                    ? 'bg-rose-950 text-rose-300 border border-rose-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
                title="Subsea Cable Seismic Risk & Segment Degradation"
              >
                <Waves className="w-3 h-3 text-rose-400 shrink-0 animate-pulse" />
                <span className="truncate">Seismic</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('landing_stations')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 ${
                  dossierTab === 'landing_stations'
                    ? 'bg-purple-950 text-purple-300 border border-purple-800'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
                title="Cable Landing Stations & Satellite Earth Teleports"
              >
                <Server className="w-3 h-3 text-purple-400 shrink-0" />
                <span className="truncate">Stations</span>
              </button>

              <button
                type="button"
                onClick={() => setDossierTab('soc_tickets')}
                className={`py-1.5 px-2 text-[11px] font-mono font-semibold rounded-lg text-center transition-colors flex items-center justify-center gap-1 cursor-pointer ${
                  dossierTab === 'soc_tickets'
                    ? 'bg-rose-950 text-rose-200 border border-rose-700'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
                title="Geo-Pinned SOC Incident Ticketing Queue"
              >
                <Ticket className="w-3 h-3 text-rose-400 shrink-0" />
                <span className="truncate">Tickets ({openTicketCount})</span>
              </button>
            </div>

            {/* TAB 0: Risk Density & High-Severity Infrastructure Targeting Dossier */}
            {dossierTab === 'risk_density' && (
              <div className="space-y-3.5">
                <div className="flex items-center justify-between">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-rose-400 font-semibold tracking-wider flex items-center gap-1">
                      <Flame className="w-3 h-3 text-rose-400" />
                      <span>Targeted Infrastructure Facility</span>
                    </span>
                    <h3 className="text-base font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                      <span className="truncate max-w-[210px]">{selectedRiskZone.name}</span>
                      <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border ${
                        selectedRiskZone.severity === 'critical'
                          ? 'bg-rose-950 text-rose-300 border-rose-800'
                          : 'bg-amber-950 text-amber-300 border-amber-800'
                      }`}>
                        {selectedRiskZone.severity}
                      </span>
                    </h3>
                  </div>
                  <div className="text-right">
                    <div className="text-xl font-bold font-mono text-rose-400 tabular-nums">
                      {selectedRiskZone.riskDensityScore} <span className="text-xs font-normal text-slate-400">/ 100</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400">RISK DENSITY</div>
                  </div>
                </div>

                {/* Risk Density Bar */}
                <div className="space-y-1">
                  <div className="flex justify-between text-[10px] font-mono text-slate-400">
                    <span>Hazard Saturation Index</span>
                    <span className="text-rose-400 font-bold">{selectedRiskZone.riskDensityScore}% SATURATED</span>
                  </div>
                  <div className="h-1.5 w-full bg-slate-950 rounded-full overflow-hidden border border-slate-800">
                    <div 
                      className="h-full bg-gradient-to-r from-amber-500 via-rose-500 to-red-600 rounded-full"
                      style={{ width: `${selectedRiskZone.riskDensityScore}%` }}
                    />
                  </div>
                </div>

                {/* Facility Details Box */}
                <div className="bg-slate-950 border border-slate-800/90 rounded-lg p-3 space-y-2 text-xs font-mono">
                  <div className="text-slate-200 font-semibold leading-snug">
                    {selectedRiskZone.facility}
                  </div>
                  <div className="flex items-center justify-between text-slate-400 pt-1 border-t border-slate-800/80">
                    <span>Sector Classification:</span>
                    <span className="text-cyan-300 font-semibold truncate max-w-[190px]">{selectedRiskZone.targetedSector}</span>
                  </div>
                  <div className="flex items-center justify-between text-slate-400">
                    <span>Purdue Hierarchy:</span>
                    <span className="text-amber-300 font-bold">{selectedRiskZone.purdueLevel}</span>
                  </div>
                  <div className="flex items-center justify-between text-slate-400">
                    <span>Targeting Intensity:</span>
                    <span className="text-rose-400 font-bold tabular-nums">
                      {selectedRiskZone.ppsIntensity.toLocaleString()} pps ({selectedRiskZone.activeAttackerClusters} clusters)
                    </span>
                  </div>
                  <div className="flex items-center justify-between text-slate-400">
                    <span>Physical Blast Radius:</span>
                    <span className="text-slate-200 font-semibold">~{selectedRiskZone.blastRadiusKm} km operational perimeter</span>
                  </div>
                </div>

                {/* Active Attacker Attribution & CVEs */}
                <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 space-y-1">
                    <span className="text-slate-500 block text-[10px] uppercase font-bold">Converging Threat Sources</span>
                    <div className="space-y-0.5">
                      {selectedRiskZone.threatSources.map((src, i) => (
                        <div key={i} className="text-red-300 text-[11px] truncate flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-red-400" />
                          <span>{src}</span>
                        </div>
                      ))}
                    </div>
                  </div>

                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800 space-y-1">
                    <span className="text-slate-500 block text-[10px] uppercase font-bold">Active Exploited CVEs</span>
                    <div className="space-y-0.5">
                      {selectedRiskZone.activeCves.map((cve, i) => (
                        <div key={i} className="text-amber-300 text-[11px] font-bold truncate flex items-center gap-1">
                          <span className="w-1 h-1 rounded-full bg-amber-400" />
                          <span>{cve}</span>
                        </div>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Mitigation Interlock Box */}
                <div className="p-2.5 rounded-lg bg-rose-950/20 border border-rose-900/60 space-y-1 text-xs font-mono">
                  <div className="text-rose-300 font-semibold flex items-center gap-1.5">
                    <ShieldCheck className="w-3.5 h-3.5 text-rose-400" />
                    <span>Autonomous Defensive Interlock:</span>
                  </div>
                  <p className="text-slate-300 text-[11px] leading-relaxed">
                    {selectedRiskZone.mitigationInterlock}
                  </p>
                </div>

                {/* Targeted Infrastructure Zones Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono flex items-center justify-between">
                    <span>Critical Target Zones ({INFRASTRUCTURE_TARGET_ZONES.length})</span>
                    <span className="text-[10px] text-rose-400">Satellite Projected</span>
                  </div>
                  <div className="grid grid-cols-2 gap-1.5 max-h-32 overflow-y-auto pr-1 font-mono text-xs">
                    {INFRASTRUCTURE_TARGET_ZONES.map(zone => (
                      <button
                        key={zone.id}
                        type="button"
                        onClick={() => {
                          setSelectedRiskZone(zone);
                          centerD3GlobeOnCoords(zone.lat, zone.lng);
                        }}
                        className={`p-2 rounded-lg text-left transition-all border ${
                          selectedRiskZone.id === zone.id
                            ? 'bg-rose-950 border-rose-600 text-rose-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="font-bold truncate text-[11px]">{zone.name}</div>
                        <div className="text-[10px] text-slate-400 flex items-center justify-between mt-0.5">
                          <span>{zone.countryCode}</span>
                          <span className={zone.severity === 'critical' ? 'text-rose-400 font-bold' : 'text-amber-400'}>
                            {zone.riskDensityScore}%
                          </span>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 1: APT Vector Inspection */}
            {dossierTab === 'threat_apt' && (
              <div className="space-y-3.5">
                <div className="flex items-center justify-between">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-cyan-400 font-semibold tracking-wider">
                      Regional Ingress Threat Vector
                    </span>
                    <h3 className="text-base font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                      <span>{selectedThreat.name}</span>
                      <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border ${
                        selectedThreat.severity === 'critical'
                          ? 'bg-red-950 text-red-300 border-red-800'
                          : 'bg-amber-950 text-amber-300 border-amber-800'
                      }`}>
                        {selectedThreat.severity}
                      </span>
                    </h3>
                  </div>
                  <div className="text-right">
                    <div className="text-xl font-bold font-mono text-cyan-300 tabular-nums">
                      {selectedThreat.riskScore} <span className="text-xs font-normal text-slate-400">/ 100</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400">RISK INDEX</div>
                  </div>
                </div>

                <div className="bg-slate-950 border border-slate-800/90 rounded-lg p-3 space-y-2 text-xs font-mono">
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">APT Attribution:</span>
                    <span className="text-red-300 font-bold">{selectedThreat.aptGroup}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Target ASN:</span>
                    <span className="text-slate-300 truncate max-w-[200px]">{selectedThreat.asn}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Recent Ingress IP:</span>
                    <span className="text-amber-300 font-semibold">{selectedThreat.recentIp}</span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-slate-400">Attack Velocity:</span>
                    <span className="text-cyan-300 font-bold tabular-nums">
                      {selectedThreat.velocityPps.toLocaleString()} pps
                    </span>
                  </div>
                </div>

                <div className="p-3 rounded-lg bg-slate-950/60 border border-slate-800 space-y-1 text-xs">
                  <div className="text-slate-400 font-medium">Target Defense Gateway:</div>
                  <div className="text-emerald-400 font-mono font-semibold flex items-center gap-1.5">
                    <span className="w-2 h-2 rounded-full bg-emerald-400 animate-ping" />
                    <span>{selectedThreat.primaryTarget}</span>
                  </div>
                  <div className="text-[11px] text-slate-400 font-mono">
                    Observed Vector: {selectedThreat.primaryVector}
                  </div>
                </div>

                {/* Quick Threat Vector Switcher */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono">
                    Regional Vectors ({filteredThreats.length})
                  </div>
                  <div className="grid grid-cols-2 gap-1.5 max-h-32 overflow-y-auto pr-1 font-mono text-xs">
                    {filteredThreats.map(threat => (
                      <button
                        key={threat.id}
                        type="button"
                        onClick={() => {
                          setSelectedThreat(threat);
                          centerD3GlobeOnCoords(threat.lat, threat.lng);
                        }}
                        className={`p-2 rounded-lg text-left transition-all border ${
                          selectedThreat.id === threat.id
                            ? 'bg-cyan-950 border-cyan-700 text-cyan-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="font-bold truncate">{threat.name}</div>
                        <div className="text-[10px] text-slate-400 flex items-center justify-between mt-0.5">
                          <span>{threat.countryCode}</span>
                          <span className={threat.severity === 'critical' ? 'text-red-400' : 'text-amber-400'}>
                            {threat.riskScore}
                          </span>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 2: CVE Exploit Density Inspection */}
            {dossierTab === 'cve_density' && (
              <div className="space-y-3.5">
                {selectedCve ? (
                  <>
                    <div className="flex items-center justify-between">
                      <div>
                        <span className="text-[10px] font-mono uppercase text-amber-400 font-semibold tracking-wider flex items-center gap-1">
                          <Flame className="w-3 h-3 text-amber-400" />
                          <span>Active Weaponized Vulnerability</span>
                        </span>
                        <h3 className="text-base font-bold text-slate-100 font-mono mt-0.5">
                          {selectedCve.cveId}
                        </h3>
                      </div>
                      <div className="text-right">
                        <div className="text-xl font-bold font-mono text-amber-400 tabular-nums">
                          {selectedCve.cvssScore.toFixed(1)} <span className="text-xs font-normal text-slate-400">CVSS</span>
                        </div>
                        <div className="text-[10px] font-mono text-slate-400">
                          EPSS: <strong className="text-red-400">{selectedCve.epssPercentile}%</strong>
                        </div>
                      </div>
                    </div>

                    <div className="bg-slate-950 border border-slate-800/90 rounded-lg p-3 space-y-2 text-xs font-mono">
                      <div className="text-slate-300 font-semibold leading-snug">
                        {selectedCve.vulnTitle}
                      </div>
                      <div className="flex items-center justify-between text-slate-400 pt-1 border-t border-slate-800/80">
                        <span>Target Product:</span>
                        <span className="text-cyan-300 font-bold">{selectedCve.vendorProduct}</span>
                      </div>
                      <div className="flex items-center justify-between text-slate-400">
                        <span>Exploit Vector:</span>
                        <span className="text-amber-300 font-semibold">{selectedCve.exploitType}</span>
                      </div>
                      <div className="flex items-center justify-between text-slate-400">
                        <span>Active Exploit IPs:</span>
                        <span className="text-red-400 font-bold tabular-nums">
                          {selectedCve.activeAttackingIps} nodes
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-slate-400">
                        <span>CISA KEV Status:</span>
                        <span className="px-1.5 py-0.5 rounded text-[10px] font-bold bg-red-950 text-red-300 border border-red-800">
                          KNOWN EXPLOITED
                        </span>
                      </div>
                    </div>

                    <div className="p-3 rounded-lg bg-amber-950/20 border border-amber-800/60 space-y-1 text-xs">
                      <div className="text-amber-300 font-semibold flex items-center gap-1.5">
                        <ShieldCheck className="w-3.5 h-3.5" />
                        <span>Recommended Remediation & Defense Rule:</span>
                      </div>
                      <p className="text-slate-300 text-[11px] font-mono leading-relaxed">
                        {selectedCve.remediationGuidance}
                      </p>
                    </div>
                  </>
                ) : (
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400 text-center font-mono">
                    Select a CVE marker from the globe or list below to view exploit intelligence.
                  </div>
                )}

                {/* CVE Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono">
                    Weaponized CVE Clusters ({REALTIME_CVE_EXPLOITS.length})
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1 font-mono text-xs">
                    {REALTIME_CVE_EXPLOITS.map(cve => (
                      <button
                        key={cve.id}
                        type="button"
                        onClick={() => {
                          setSelectedCve(cve);
                          centerD3GlobeOnCoords(cve.lat, cve.lng);
                        }}
                        className={`w-full p-2 rounded-lg text-left transition-all border flex items-center justify-between ${
                          selectedCve?.id === cve.id
                            ? 'bg-amber-950/80 border-amber-600 text-amber-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div>
                          <div className="font-bold flex items-center gap-1.5">
                            <span>{cve.cveId}</span>
                            <span className="text-[10px] text-slate-400 font-normal">({cve.locationName})</span>
                          </div>
                          <div className="text-[10px] text-slate-400 truncate max-w-[210px]">
                            {cve.vendorProduct}
                          </div>
                        </div>
                        <span className="text-red-400 font-bold tabular-nums">
                          {cve.cvssScore.toFixed(1)}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 3: Dark-Web Telemetry Inspection */}
            {dossierTab === 'dark_web' && (
              <div className="space-y-3.5">
                {selectedDarkWeb ? (
                  <>
                    <div className="flex items-center justify-between">
                      <div>
                        <span className="text-[10px] font-mono uppercase text-purple-400 font-semibold tracking-wider flex items-center gap-1">
                          <Skull className="w-3 h-3 text-purple-400" />
                          <span>{selectedDarkWeb.sourceType} Indicator</span>
                        </span>
                        <h3 className="text-sm font-bold text-slate-100 font-mono mt-0.5 line-clamp-1">
                          {selectedDarkWeb.threatActorHandle}
                        </h3>
                      </div>
                      <div className="text-right">
                        <div className="text-lg font-bold font-mono text-purple-300 tabular-nums">
                          {selectedDarkWeb.chatterVolumeScore} <span className="text-xs font-normal text-slate-400">/ 100</span>
                        </div>
                        <div className="text-[10px] font-mono text-slate-400">CHATTER SCORE</div>
                      </div>
                    </div>

                    <div className="bg-slate-950 border border-slate-800/90 rounded-lg p-3 space-y-2 text-xs font-mono">
                      <div className="text-slate-200 font-semibold leading-snug">
                        {selectedDarkWeb.title}
                      </div>
                      <div className="flex items-center justify-between text-slate-400 pt-1 border-t border-slate-800/80">
                        <span>Compromised Records:</span>
                        <span className="text-red-400 font-bold tabular-nums">
                          {selectedDarkWeb.compromisedAssetsCount.toLocaleString()} items
                        </span>
                      </div>
                      <div className="flex items-center justify-between text-slate-400">
                        <span>Observed Timestamp:</span>
                        <span className="text-cyan-300 font-semibold">{selectedDarkWeb.leakTimestamp}</span>
                      </div>
                    </div>

                    {/* Leaked Payload Sample Terminal Box */}
                    <div className="p-2.5 rounded-lg bg-slate-950 border border-purple-900/60 font-mono text-[10.5px] space-y-1">
                      <div className="text-purple-400 font-semibold flex items-center justify-between">
                        <span>INTERCEPTED TELEMETRY ARTIFACT:</span>
                        <span className="text-[9px] text-slate-500">RAW_PAYLOAD</span>
                      </div>
                      <pre className="text-slate-300 p-2 rounded bg-slate-900/90 overflow-x-auto text-[10px] leading-relaxed border border-slate-800">
                        {selectedDarkWeb.sampleLeakPreview}
                      </pre>
                    </div>

                    <div className="p-2.5 rounded-lg bg-purple-950/20 border border-purple-800/60 text-xs text-slate-300 font-mono">
                      <strong className="text-purple-300 block mb-0.5">Mitigation Protocol:</strong>
                      {selectedDarkWeb.recommendedAction}
                    </div>
                  </>
                ) : (
                  <div className="p-4 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-400 text-center font-mono">
                    Select a dark-web telemetry node to inspect leaked artifacts and threat actor postings.
                  </div>
                )}

                {/* Dark-Web Indicators Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono">
                    Underground Signals ({DARKWEB_TELEMETRY_ITEMS.length})
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1 font-mono text-xs">
                    {DARKWEB_TELEMETRY_ITEMS.map(dw => (
                      <button
                        key={dw.id}
                        type="button"
                        onClick={() => {
                          setSelectedDarkWeb(dw);
                          centerD3GlobeOnCoords(dw.lat, dw.lng);
                        }}
                        className={`w-full p-2 rounded-lg text-left transition-all border flex items-center justify-between ${
                          selectedDarkWeb?.id === dw.id
                            ? 'bg-purple-950/80 border-purple-600 text-purple-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="truncate max-w-[210px]">
                          <div className="font-bold flex items-center gap-1.5">
                            <span className="text-purple-300">[{dw.sourceType}]</span>
                            <span className="truncate">{dw.threatActorHandle}</span>
                          </div>
                          <div className="text-[10px] text-slate-400 truncate">
                            {dw.locationName}
                          </div>
                        </div>
                        <span className="text-amber-400 font-bold tabular-nums">
                          {dw.chatterVolumeScore}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 4: Satellite Fleet & Space Asset Security Dossier */}
            {dossierTab === 'sat_space' && (
              <div className="space-y-3.5">
                <div className="flex items-center justify-between">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-cyan-400 font-semibold tracking-wider flex items-center gap-1">
                      <Satellite className="w-3 h-3 text-cyan-400" />
                      <span>Orbital Space Asset Telemetry</span>
                    </span>
                    <h3 className="text-base font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                      <span className="truncate max-w-[210px]">{selectedSatellite?.name || 'Orbital Vehicle'}</span>
                      <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border ${
                        selectedSatellite?.threatLevel === 'CRITICAL'
                          ? 'bg-red-950 text-red-300 border-red-800'
                          : selectedSatellite?.threatLevel === 'HIGH'
                          ? 'bg-amber-950 text-amber-300 border-amber-800'
                          : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                      }`}>
                        {selectedSatellite?.threatLevel || 'NOMINAL'}
                      </span>
                    </h3>
                  </div>
                  <div className="text-right">
                    <div className="text-xl font-bold font-mono text-cyan-400 tabular-nums">
                      {selectedSatellite?.altitudeKm} <span className="text-xs font-normal text-slate-400">km</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400">{selectedSatellite?.orbitType} ORBIT</div>
                  </div>
                </div>

                {selectedSatellite && (
                  <div className="space-y-2 text-xs">
                    <div className="grid grid-cols-2 gap-2 text-[10px] bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 font-mono">
                      <div>
                        <span className="text-slate-400 block">Constellation:</span>
                        <span className="text-slate-200 font-semibold">{selectedSatellite.constellation}</span>
                      </div>
                      <div>
                        <span className="text-slate-400 block">Orbital Inclination:</span>
                        <span className="text-slate-200">{selectedSatellite.inclinationDeg}° Inclination</span>
                      </div>
                      <div className="col-span-2 pt-1 border-t border-slate-800/80">
                        <span className="text-slate-400 block">Downlink Ground Target:</span>
                        <span className="text-emerald-400 font-semibold">{selectedSatellite.downlinkTarget.city} ({selectedSatellite.downlinkTarget.lat.toFixed(2)}°, {selectedSatellite.downlinkTarget.lng.toFixed(2)}°)</span>
                      </div>
                      <div className="col-span-2">
                        <span className="text-slate-400 block">RF Spectrum Bands:</span>
                        <span className="text-cyan-300">{selectedSatellite.frequencyBands.join(', ')}</span>
                      </div>
                    </div>

                    <div className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 text-[11px] text-slate-300 space-y-1">
                      <div className="flex items-center justify-between text-[10px] font-mono">
                        <span className="text-slate-400">Orbital Velocity:</span>
                        <span className="text-emerald-400 font-bold">{selectedSatellite.speedKmh.toLocaleString()} km/h</span>
                      </div>
                      <div className="flex items-center justify-between text-[10px] font-mono">
                        <span className="text-slate-400">Active Vulnerabilities:</span>
                        <span className="text-amber-300 font-bold">{selectedSatellite.activeVulnerabilities.length} CVE Vectors</span>
                      </div>
                      <p className="text-slate-400 text-[10px] pt-1 border-t border-slate-800 font-sans">
                        Mission: {selectedSatellite.primaryMission}
                      </p>
                    </div>

                    <div className="flex items-center gap-2">
                      <button
                        type="button"
                        onClick={() => setShowSatelliteResearchModal(true)}
                        className="w-full py-1.5 px-3 rounded-lg bg-indigo-950/80 hover:bg-indigo-900 border border-indigo-700/80 text-indigo-300 font-mono font-semibold text-xs flex items-center justify-center gap-1.5 transition-colors"
                      >
                        <ShieldAlert className="w-3.5 h-3.5 text-indigo-400" />
                        <span>Inspect Satellite Vulnerabilities (CISA/NSA)</span>
                      </button>
                    </div>
                  </div>
                )}

                {/* Satellite Constellation Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono flex items-center justify-between">
                    <span>Constellation Spacecraft ({GLOBAL_SATELLITE_FLEET.length})</span>
                    <span className="text-[10px] text-cyan-400">Real-Time Ephemeris</span>
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1 font-mono text-xs">
                    {GLOBAL_SATELLITE_FLEET.map(sat => (
                      <button
                        key={sat.id}
                        type="button"
                        onClick={() => setSelectedSatellite(sat)}
                        className={`w-full p-2 rounded-lg text-left transition-all border flex items-center justify-between ${
                          selectedSatellite?.id === sat.id
                            ? 'bg-cyan-950/80 border-cyan-600 text-cyan-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="truncate max-w-[210px]">
                          <div className="font-bold flex items-center gap-1.5">
                            <Satellite className="w-3 h-3 text-cyan-400 shrink-0" />
                            <span className="truncate">{sat.name}</span>
                          </div>
                          <div className="text-[10px] text-slate-400 truncate">
                            {sat.constellation} · {sat.orbitType} ({sat.altitudeKm} km)
                          </div>
                        </div>
                        <span className={`text-[9px] font-bold px-1.5 py-0.5 rounded border uppercase ${
                          sat.threatLevel === 'CRITICAL'
                            ? 'bg-red-950 text-red-300 border-red-800'
                            : sat.threatLevel === 'HIGH'
                            ? 'bg-amber-950 text-amber-300 border-amber-800'
                            : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                        }`}>
                          {sat.threatLevel}
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 5: Submarine Optical Fiber Cables Dossier */}
            {dossierTab === 'subsea_fiber' && (
              <div className="space-y-3.5">
                <div className="flex items-center justify-between">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-emerald-400 font-semibold tracking-wider flex items-center gap-1">
                      <Anchor className="w-3 h-3 text-emerald-400" />
                      <span>Submarine Optical Backbone</span>
                    </span>
                    <h3 className="text-base font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                      <span className="truncate max-w-[210px]">{selectedCable?.name || 'Subsea Cable'}</span>
                      <span className={`text-[10px] font-mono uppercase px-2 py-0.5 rounded border ${
                        selectedCable?.strategicRisk === 'CRITICAL'
                          ? 'bg-red-950 text-red-300 border-red-800'
                          : selectedCable?.strategicRisk === 'HIGH'
                          ? 'bg-amber-950 text-amber-300 border-amber-800'
                          : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                      }`}>
                        {selectedCable?.strategicRisk} RISK
                      </span>
                    </h3>
                  </div>
                  <div className="text-right">
                    <div className="text-xl font-bold font-mono text-emerald-400 tabular-nums">
                      {selectedCable?.capacityTbps} <span className="text-xs font-normal text-slate-400">Tbps</span>
                    </div>
                    <div className="text-[10px] font-mono text-slate-400">DESIGN CAPACITY</div>
                  </div>
                </div>

                {selectedCable && (
                  <div className="space-y-2 text-xs">
                    <div className="grid grid-cols-2 gap-2 text-[10px] bg-slate-950/80 p-2.5 rounded-lg border border-slate-800 font-mono">
                      <div>
                        <span className="text-slate-400 block">Length:</span>
                        <span className="text-slate-200 font-semibold">{selectedCable.lengthKm.toLocaleString()} km</span>
                      </div>
                      <div>
                        <span className="text-slate-400 block">Ready For Service:</span>
                        <span className="text-slate-200">Year {selectedCable.rfsYear}</span>
                      </div>
                      <div className="col-span-2 pt-1 border-t border-slate-800/80">
                        <span className="text-slate-400 block">Consortium / Operators:</span>
                        <span className="text-slate-300">{selectedCable.owners.join(', ')}</span>
                      </div>
                    </div>

                    <div className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 text-[10px] text-slate-300 space-y-1">
                      <span className="text-slate-400 uppercase font-semibold block mb-1">
                        Landing Stations &amp; Chokepoints:
                      </span>
                      <div className="flex flex-wrap gap-1 font-mono">
                        {selectedCable.landingStations.map((lp, i) => (
                          <span key={i} className="px-1.5 py-0.5 rounded bg-emerald-950/70 border border-emerald-800 text-emerald-300 text-[9.5px]">
                            {lp.city}, {lp.countryCode}
                          </span>
                        ))}
                      </div>
                      <p className="text-slate-400 text-[9.5px] pt-1.5 border-t border-slate-800 font-sans">
                        Chokepoints: {selectedCable.chokepoints.join(' · ')}
                      </p>
                    </div>
                  </div>
                )}

                {/* Submarine Cables Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono flex items-center justify-between">
                    <span>Global Subsea Cables ({GLOBAL_SUBSEA_CABLES.length})</span>
                    <span className="text-[10px] text-emerald-400">Bathymetric Routes</span>
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1 font-mono text-xs">
                    {GLOBAL_SUBSEA_CABLES.map(cable => (
                      <button
                        key={cable.id}
                        type="button"
                        onClick={() => setSelectedCable(cable)}
                        className={`w-full p-2 rounded-lg text-left transition-all border flex items-center justify-between ${
                          selectedCable?.id === cable.id
                            ? 'bg-emerald-950/80 border-emerald-600 text-emerald-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="truncate max-w-[210px]">
                          <div className="font-bold flex items-center gap-1.5">
                            <Anchor className="w-3 h-3 text-emerald-400 shrink-0" />
                            <span className="truncate">{cable.name}</span>
                          </div>
                          <div className="text-[10px] text-slate-400 truncate">
                            {cable.lengthKm.toLocaleString()} km · {cable.landingStations[0]?.city || 'Landing'} ➔ {cable.landingStations[cable.landingStations.length - 1]?.city || 'Landing'}
                          </div>
                        </div>
                        <span className="text-emerald-400 font-bold tabular-nums">
                          {cable.capacityTbps} Tbps
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 6: Satellite Vulnerability & Electronic Warfare (EW) Jamming Dossier */}
            {dossierTab === 'sat_jamming' && selectedJammingZone && (
              <div className="space-y-3.5">
                <div className="flex items-center justify-between">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-amber-400 font-semibold tracking-wider flex items-center gap-1">
                      <Radio className="w-3 h-3 text-amber-400 animate-pulse" />
                      <span>Electronic Warfare (EW) Denial Zone</span>
                    </span>
                    <h3 className="text-base font-bold text-slate-100 flex items-center gap-2 mt-0.5">
                      <span className="truncate max-w-[210px]">{selectedJammingZone.name}</span>
                      <span className="px-2 py-0.5 rounded text-[10px] font-mono font-bold bg-amber-950 text-amber-300 border border-amber-800 shrink-0">
                        {selectedJammingZone.severity}
                      </span>
                    </h3>
                    <span className="text-[11px] text-slate-400 font-mono">
                      Region: {selectedJammingZone.region} · Radius: {selectedJammingZone.radiusKm} km
                    </span>
                  </div>
                  <div className="text-right">
                    <span className="text-[10px] text-slate-400 block font-mono">RF Noise Floor</span>
                    <span className="text-lg font-mono font-bold text-amber-400">
                      {selectedJammingZone.intensityDbmPerHz} dBm/Hz
                    </span>
                  </div>
                </div>

                {/* Key RF & Jamming Telemetry Metrics Grid */}
                <div className="grid grid-cols-2 gap-2 text-xs font-mono">
                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                    <span className="text-[10px] text-slate-500 block uppercase">Interference Vector</span>
                    <span className="font-bold text-amber-300 text-[11px] block mt-0.5 leading-snug">
                      {selectedJammingZone.interferenceType}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                    <span className="text-[10px] text-slate-500 block uppercase">Active Emitters</span>
                    <span className="font-bold text-red-300 text-[11px] block mt-0.5 leading-snug">
                      {selectedJammingZone.activeEmittersCount} EW Ground Stations (since {selectedJammingZone.reportedSince})
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                    <span className="text-[10px] text-slate-500 block uppercase">Targeted Infrastructure</span>
                    <span className="font-bold text-cyan-300 text-[11px] block mt-0.5">
                      {selectedJammingZone.targetedCriticalNodes.join(', ')}
                    </span>
                  </div>
                  <div className="p-2.5 rounded-lg bg-slate-950/80 border border-slate-800">
                    <span className="text-[10px] text-slate-500 block uppercase">Coordinates</span>
                    <span className="font-bold text-slate-300 text-[11px] block mt-0.5">
                      {selectedJammingZone.lat.toFixed(2)}° N, {selectedJammingZone.lng.toFixed(2)}° E
                    </span>
                  </div>
                </div>

                {/* Targeted Constellations Badge Strip */}
                <div className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 space-y-1.5 font-mono text-xs">
                  <span className="text-[10px] text-slate-400 font-semibold uppercase block flex items-center gap-1.5">
                    <Satellite className="w-3 h-3 text-cyan-400" />
                    <span>Targeted Satellite Constellations & Uplinks:</span>
                  </span>
                  <div className="flex flex-wrap gap-1.5">
                    {selectedJammingZone.affectedConstellations.map((satName: string, idx: number) => (
                      <span key={idx} className="px-2 py-0.5 rounded bg-cyan-950/60 text-cyan-300 border border-cyan-800/80 text-[10px]">
                        🛰️ {satName}
                      </span>
                    ))}
                  </div>
                </div>

                {/* Correlated XDR Telemetry & Network Instability */}
                <div className="p-3 rounded-lg bg-amber-950/20 border border-amber-900/60 space-y-1.5 text-xs font-mono">
                  <div className="flex items-center justify-between text-amber-300 font-bold">
                    <span className="flex items-center gap-1.5">
                      <AlertCircle className="w-3.5 h-3.5 text-amber-400" />
                      <span>Correlated Network Instability Impact:</span>
                    </span>
                    <span className="text-[10px] px-1.5 py-0.5 rounded bg-amber-950 text-amber-300 border border-amber-800">
                      Active Interference
                    </span>
                  </div>
                  <p className="text-slate-300 text-[11px] leading-relaxed">
                    {selectedJammingZone.correlatedTelemetryImpact}
                  </p>
                </div>

                {/* Sovereign SOC Mitigation Recommendations */}
                <div className="p-3 rounded-lg bg-emerald-950/20 border border-emerald-900/60 space-y-1.5 text-xs font-mono">
                  <div className="flex items-center gap-1.5 text-emerald-300 font-bold">
                    <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                    <span>Sovereign Perimeter Defense Protocol:</span>
                  </div>
                  <p className="text-slate-300 text-[11px] leading-relaxed">
                    {selectedJammingZone.mitigationRecommendation}
                  </p>
                </div>

                {/* Satellite Jamming Zones Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono flex items-center justify-between">
                    <span>Active EW Jamming Zones ({GLOBAL_SATELLITE_JAMMING_ZONES.length})</span>
                    <span className="text-[10px] text-amber-400">Tactical Telemetry</span>
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1 font-mono text-xs">
                    {GLOBAL_SATELLITE_JAMMING_ZONES.map(zone => (
                      <button
                        key={zone.id}
                        type="button"
                        onClick={() => setSelectedJammingZone(zone)}
                        className={`w-full p-2 rounded-lg text-left transition-all border flex items-center justify-between ${
                          selectedJammingZone?.id === zone.id
                            ? 'bg-amber-950/80 border-amber-600 text-amber-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="truncate max-w-[210px]">
                          <div className="font-bold flex items-center gap-1.5">
                            <Radio className="w-3 h-3 text-amber-400 shrink-0" />
                            <span className="truncate">{zone.name}</span>
                          </div>
                          <div className="text-[10px] text-slate-400 truncate">
                            {zone.region} · {zone.radiusKm} km radius · {zone.interferenceType.split(' ')[0]}
                          </div>
                        </div>
                        <span className="text-amber-400 font-bold tabular-nums">
                          {zone.intensityDbmPerHz} dBm
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 7: Subsea Cable Regional Seismic Degradation & Tectonic Strain Dossier */}
            {dossierTab === 'seismic_risk' && (
              <div className="space-y-3.5 font-mono text-xs">
                {selectedCableSegment && (
                  <div className="space-y-3">
                    <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                      <div>
                        <span className="text-[10px] uppercase text-rose-400 font-semibold tracking-wider flex items-center gap-1">
                          <Waves className="w-3 h-3 text-rose-400 animate-pulse" />
                          <span>Transoceanic Cable Seismic Degradation</span>
                        </span>
                        <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 mt-0.5 font-sans">
                          <span className="truncate max-w-[210px]">{selectedCableSegment.cableName}</span>
                          <span 
                            className="text-[9.5px] uppercase px-1.5 py-0.5 rounded font-bold border"
                            style={{
                              backgroundColor: `${selectedCableSegment.colorHex}25`,
                              borderColor: selectedCableSegment.colorHex,
                              color: selectedCableSegment.colorHex
                            }}
                          >
                            {selectedCableSegment.seismicRisk}
                          </span>
                        </h3>
                      </div>
                      <div className="text-right">
                        <div className={`text-base font-bold tabular-nums ${selectedCableSegment.packetLossPct > 10 ? 'text-rose-400' : 'text-amber-400'}`}>
                          {selectedCableSegment.packetLossPct}%
                        </div>
                        <div className="text-[9px] text-slate-400">PACKET LOSS</div>
                      </div>
                    </div>

                    {/* Segment Geometry & Geology */}
                    <div className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 space-y-2">
                      <div className="flex items-center justify-between text-[10.5px]">
                        <span className="text-slate-400">Segment Route:</span>
                        <span className="text-cyan-300 font-semibold truncate max-w-[200px]">
                          {selectedCableSegment.fromName} ➔ {selectedCableSegment.toName}
                        </span>
                      </div>
                      <div className="grid grid-cols-2 gap-2 text-[10px]">
                        <div>
                          <span className="text-slate-500 block">Physical Integrity:</span>
                          <span className="text-emerald-400 font-bold">{selectedCableSegment.physicalIntegrityPct}%</span>
                        </div>
                        <div>
                          <span className="text-slate-500 block">Simulated Seismicity:</span>
                          <span className="text-amber-400 font-bold">M {selectedCableSegment.simulatedMagnitude} Richter</span>
                        </div>
                      </div>
                      <div className="pt-1.5 border-t border-slate-800 text-[10px] text-slate-400 font-sans leading-relaxed">
                        <strong className="text-slate-300 font-mono block mb-0.5">Seabed Geology &amp; Bathymetry:</strong>
                        {selectedCableSegment.seabedGeology}
                      </div>
                    </div>
                  </div>
                )}

                {/* Associated Seismic Fault Zone */}
                {selectedSeismicFault && (
                  <div className="p-3 rounded-lg bg-rose-950/20 border border-rose-900/60 space-y-2">
                    <div className="flex items-start justify-between">
                      <div>
                        <span className="text-[9.5px] uppercase font-bold text-rose-300 flex items-center gap-1">
                          <AlertTriangle className="w-3 h-3 text-rose-400" />
                          <span>Active Undersea Fault: {selectedSeismicFault.name}</span>
                        </span>
                        <div className="text-[10px] text-slate-400 mt-0.5 font-sans">
                          {selectedSeismicFault.tectonicPlateBoundary}
                        </div>
                      </div>
                      <span className="px-1.5 py-0.5 rounded text-[8.5px] font-bold uppercase bg-rose-950 text-rose-300 border border-rose-800">
                        {selectedSeismicFault.seismicStrainStatus.replace(/_/g, ' ')}
                      </span>
                    </div>
                    <div className="text-[10px] text-slate-300 font-sans leading-tight">
                      {selectedSeismicFault.geologicalDescription}
                    </div>
                  </div>
                )}

                {/* Cable Segments Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono flex items-center justify-between">
                    <span>Monitored Cable Segments ({SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.length})</span>
                    <span className="text-[10px] text-cyan-400">Packet Loss Telemetry</span>
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1 font-mono text-xs">
                    {SUBSEA_CABLE_SEGMENTS_WITH_SEISMIC.map(segment => (
                      <button
                        key={segment.id}
                        type="button"
                        onClick={() => setSelectedCableSegment(segment)}
                        className={`w-full p-2 rounded-lg text-left transition-all border flex items-center justify-between ${
                          selectedCableSegment?.id === segment.id
                            ? 'bg-rose-950/80 border-rose-600 text-rose-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="truncate max-w-[200px]">
                          <div className="font-bold flex items-center gap-1.5">
                            <span className="w-2 h-2 rounded-full" style={{ backgroundColor: segment.colorHex }} />
                            <span className="truncate">{segment.cableName}</span>
                          </div>
                          <div className="text-[9.5px] text-slate-400 truncate">
                            {segment.fromName} ➔ {segment.toName}
                          </div>
                        </div>
                        <div className="text-right">
                          <span className={`font-bold tabular-nums block ${segment.packetLossPct > 10 ? 'text-rose-400' : 'text-amber-400'}`}>
                            {segment.packetLossPct}% Loss
                          </span>
                          <span className="text-[8.5px] text-slate-500">M {segment.simulatedMagnitude}</span>
                        </div>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 8: Major Cable Landing Stations & Satellite Teleports Directory */}
            {dossierTab === 'landing_stations' && selectedStation && (
              <div className="space-y-3.5 font-mono text-xs">
                <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                  <div>
                    <span className="text-[10px] uppercase text-purple-400 font-semibold tracking-wider flex items-center gap-1">
                      <Server className="w-3 h-3 text-purple-400" />
                      <span>{selectedStation.type === 'SUBSEA_LANDING_STATION' ? 'Subsea Cable Landing Station' : 'Satellite Earth Teleport'}</span>
                    </span>
                    <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2 mt-0.5 font-sans">
                      <span className="truncate max-w-[210px]">{selectedStation.name}</span>
                    </h3>
                  </div>
                  <span className={`px-1.5 py-0.5 rounded text-[9px] font-bold uppercase border ${
                    selectedStation.connectionStatus === 'SEISMIC_ALERT'
                      ? 'bg-rose-950 text-rose-300 border-rose-800 animate-pulse'
                      : selectedStation.connectionStatus === 'DEGRADED_JITTER'
                      ? 'bg-amber-950 text-amber-300 border-amber-800'
                      : 'bg-emerald-950 text-emerald-300 border-emerald-800'
                  }`}>
                    {selectedStation.connectionStatus.replace('_', ' ')}
                  </span>
                </div>

                <div className="p-2.5 rounded-lg bg-slate-950/90 border border-slate-800 space-y-2">
                  <div className="flex items-center justify-between text-[10.5px]">
                    <span className="text-slate-400">Facility:</span>
                    <span className="text-slate-200 font-semibold truncate max-w-[200px]">{selectedStation.facilityName}</span>
                  </div>
                  <div className="grid grid-cols-2 gap-2 text-[10px]">
                    <div>
                      <span className="text-slate-500 block">Location:</span>
                      <span className="text-slate-300">{selectedStation.city}, {selectedStation.country}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">Core RTT Latency:</span>
                      <span className="text-cyan-300 font-bold">{selectedStation.rttLatencyMs} ms</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">Operator:</span>
                      <span className="text-slate-300 truncate block">{selectedStation.operator}</span>
                    </div>
                    <div>
                      <span className="text-slate-500 block">Power Resilience:</span>
                      <span className="text-emerald-400 truncate block">{selectedStation.powerGridStatus.split(' ')[0]}</span>
                    </div>
                  </div>
                  <div className="pt-1.5 border-t border-slate-800">
                    <span className="text-slate-400 text-[10px] block mb-1">Connected Systems:</span>
                    <div className="flex flex-wrap gap-1">
                      {selectedStation.connectedSystems.map((sys, idx) => (
                        <span key={idx} className="px-1.5 py-0.5 rounded bg-slate-900 border border-slate-800 text-[9px] text-cyan-300">
                          {sys}
                        </span>
                      ))}
                    </div>
                  </div>
                </div>

                {/* Stations Selector List */}
                <div>
                  <div className="text-[11px] font-semibold text-slate-400 uppercase tracking-wider mb-1.5 font-mono flex items-center justify-between">
                    <span>Critical Stations Directory ({MAJOR_INFRASTRUCTURE_STATIONS.length})</span>
                    <span className="text-[10px] text-purple-400">Global Backhaul Ingress</span>
                  </div>
                  <div className="space-y-1.5 max-h-36 overflow-y-auto pr-1 font-mono text-xs">
                    {MAJOR_INFRASTRUCTURE_STATIONS.map(st => (
                      <button
                        key={st.id}
                        type="button"
                        onClick={() => setSelectedStation(st)}
                        className={`w-full p-2 rounded-lg text-left transition-all border flex items-center justify-between ${
                          selectedStation?.id === st.id
                            ? 'bg-purple-950/80 border-purple-600 text-purple-200'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="truncate max-w-[200px]">
                          <div className="font-bold flex items-center gap-1.5">
                            {st.type === 'SUBSEA_LANDING_STATION' ? (
                              <Anchor className="w-3 h-3 text-emerald-400 shrink-0" />
                            ) : (
                              <Satellite className="w-3 h-3 text-purple-400 shrink-0" />
                            )}
                            <span className="truncate">{st.name}</span>
                          </div>
                          <div className="text-[9.5px] text-slate-400 truncate">
                            {st.city}, {st.countryCode} · {st.operator}
                          </div>
                        </div>
                        <span className="text-cyan-300 font-bold tabular-nums">
                          {st.rttLatencyMs} ms
                        </span>
                      </button>
                    ))}
                  </div>
                </div>
              </div>
            )}

            {/* TAB 10: Geo-Pinned SOC Ticketing System */}
            {dossierTab === 'soc_tickets' && (
              <div className="space-y-3.5">
                <div className="flex items-center justify-between gap-2">
                  <div>
                    <span className="text-[10px] font-mono uppercase text-rose-400 font-semibold tracking-wider flex items-center gap-1">
                      <Ticket className="w-3 h-3 text-rose-400" />
                      <span>2D/3D Geo-Pinned SOC Dispatch</span>
                    </span>
                    <h3 className="text-sm font-bold text-slate-100 mt-0.5">
                      Active Map Incident Tickets ({allGeoTickets.length})
                    </h3>
                  </div>
                  <div className="inline-flex bg-slate-950 border border-slate-800 rounded-md p-0.5 text-[10px] font-mono">
                    {(['ALL', 'ACTIVE', 'RESOLVED'] as const).map((f) => (
                      <button
                        key={f}
                        type="button"
                        onClick={() => setTicketStatusFilter(f)}
                        className={`px-2 py-0.5 rounded transition-colors cursor-pointer ${
                          ticketStatusFilter === f
                            ? 'bg-slate-800 text-cyan-300 font-bold'
                            : 'text-slate-400 hover:text-slate-200'
                        }`}
                      >
                        {f}
                      </button>
                    ))}
                  </div>
                </div>

                {/* Selected Ticket Inspector */}
                {selectedGeoTicket && (
                  <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2 text-xs">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="font-mono text-[10px] text-cyan-400 font-semibold">
                          {selectedGeoTicket.ticketId} · {selectedGeoTicket.city}, {selectedGeoTicket.country}
                        </div>
                        <div className="font-bold text-slate-100 mt-0.5">
                          {selectedGeoTicket.title}
                        </div>
                      </div>
                      <span
                        className={`font-mono text-[10px] font-bold uppercase px-1.5 py-0.5 rounded border shrink-0 ${
                          selectedGeoTicket.status === 'RESOLVED'
                            ? 'bg-emerald-950 text-emerald-300 border-emerald-700'
                            : selectedGeoTicket.priority === 'P1_CRITICAL'
                              ? 'bg-rose-950 text-rose-300 border-rose-700'
                              : 'bg-amber-950 text-amber-300 border-amber-700'
                        }`}
                      >
                        {selectedGeoTicket.priority.replace('_', ' ')}
                      </span>
                    </div>

                    <p className="text-[11px] text-slate-300 leading-relaxed">
                      {selectedGeoTicket.summary}
                    </p>

                    <div className="grid grid-cols-2 gap-1.5 text-[10px] font-mono text-slate-400 bg-slate-900/80 rounded p-2">
                      <div>
                        Asset: <span className="text-slate-200">{selectedGeoTicket.affectedAsset}</span>
                      </div>
                      <div>
                        Coords:{' '}
                        <span className="text-cyan-300 tabular-nums">
                          {selectedGeoTicket.lat.toFixed(2)}, {selectedGeoTicket.lng.toFixed(2)}
                        </span>
                      </div>
                      <div>
                        Src IP: <span className="text-amber-300">{selectedGeoTicket.srcIp}</span>
                      </div>
                      <div>
                        Tier: <span className="text-slate-200">{selectedGeoTicket.escalationTier}</span>
                      </div>
                    </div>

                    <div className="flex flex-wrap items-center gap-1.5 pt-1">
                      {(
                        [
                          { status: 'TRIAGING', label: 'Triage' },
                          { status: 'CONTAINED', label: 'Contain' },
                          { status: 'RESOLVED', label: 'Resolve' },
                        ] as const
                      ).map((action) => (
                        <button
                          key={action.status}
                          type="button"
                          disabled={selectedGeoTicket.status === action.status}
                          onClick={() =>
                            void handleAdvanceGeoTicketStatus(selectedGeoTicket, action.status)
                          }
                          className={`px-2 py-1 rounded text-[10px] font-mono font-semibold border transition-colors cursor-pointer ${
                            selectedGeoTicket.status === action.status
                              ? 'bg-emerald-950/60 border-emerald-700 text-emerald-300 cursor-default'
                              : 'bg-slate-900 hover:bg-slate-800 border-slate-700 text-slate-200'
                          }`}
                        >
                          {action.label}
                        </button>
                      ))}
                      <span className="ml-auto text-[10px] font-mono text-slate-400">
                        Status: <strong className="text-cyan-300">{selectedGeoTicket.status}</strong>
                      </span>
                    </div>
                  </div>
                )}

                {/* Live Geo Ticket Queue */}
                <div className="space-y-1.5 max-h-[145px] overflow-y-auto pr-1">
                  {allGeoTickets
                    .filter((t) => {
                      if (ticketStatusFilter === 'ACTIVE') return t.status !== 'RESOLVED';
                      if (ticketStatusFilter === 'RESOLVED') return t.status === 'RESOLVED';
                      return true;
                    })
                    .map((tkt) => (
                      <button
                        key={tkt.id}
                        type="button"
                        onClick={() => {
                          setSelectedGeoTicket(tkt);
                          if (viewMode === 'd3_globe') {
                            setD3Rotation([-tkt.lng, -tkt.lat]);
                          }
                        }}
                        className={`w-full p-2 rounded-lg text-left border transition-colors flex items-center justify-between gap-2 cursor-pointer ${
                          selectedGeoTicket?.id === tkt.id
                            ? 'bg-rose-950/50 border-rose-700 text-slate-100'
                            : 'bg-slate-950/80 hover:bg-slate-800 border-slate-800 text-slate-300'
                        }`}
                      >
                        <div className="min-w-0">
                          <div className="text-[11px] font-mono font-bold truncate">
                            {tkt.ticketId} · {tkt.city}
                          </div>
                          <div className="text-[10px] text-slate-400 truncate">{tkt.title}</div>
                        </div>
                        <span
                          className={`text-[9.5px] font-mono font-semibold shrink-0 ${
                            tkt.status === 'RESOLVED'
                              ? 'text-emerald-400'
                              : tkt.priority === 'P1_CRITICAL'
                                ? 'text-rose-400'
                                : 'text-amber-400'
                          }`}
                        >
                          {tkt.status}
                        </span>
                      </button>
                    ))}
                </div>

                {/* Inline Geo-Pinned SOC Ticket Creator */}
                <form
                  onSubmit={(e) => void handleCreateGeoSocTicket(e)}
                  className="p-3 rounded-lg bg-slate-950 border border-slate-800 space-y-2 text-xs"
                >
                  <div className="flex items-center justify-between">
                    <span className="text-[10px] font-mono uppercase tracking-wider text-cyan-400 font-semibold flex items-center gap-1">
                      <Plus className="w-3 h-3" />
                      <span>Pin New SOC Ticket to Map</span>
                    </span>
                    <span className="text-[10px] font-mono text-slate-500 tabular-nums">
                      {ticketDraftLat.toFixed(2)}, {ticketDraftLng.toFixed(2)}
                    </span>
                  </div>

                  <input
                    type="text"
                    required
                    value={ticketDraftTitle}
                    onChange={(e) => setTicketDraftTitle(e.target.value)}
                    placeholder="Incident title (e.g. Marseille CLS Optical Flap)"
                    className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 text-xs focus:outline-none focus:border-cyan-500"
                  />

                  <div className="grid grid-cols-2 gap-2">
                    <select
                      aria-label="Ticket priority"
                      value={ticketDraftPriority}
                      onChange={(e) => setTicketDraftPriority(e.target.value as SupportPriority)}
                      className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200 text-[11px] font-mono"
                    >
                      <option value="P1_CRITICAL">P1 Critical</option>
                      <option value="P2_HIGH">P2 High</option>
                      <option value="P3_MEDIUM">P3 Medium</option>
                      <option value="P4_LOW">P4 Low</option>
                    </select>
                    <select
                      aria-label="Escalation tier"
                      value={ticketDraftTier}
                      onChange={(e) => setTicketDraftTier(e.target.value as SupportTier)}
                      className="px-2 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-200 text-[11px] font-mono"
                    >
                      <option value="L1_SOC_NETOPS">L1 SOC NetOps</option>
                      <option value="L2_DFIR_KERNEL">L2 DFIR Kernel</option>
                      <option value="L3_VENDOR_ARCH">L3 Vendor Arch</option>
                      <option value="L4_CISO_EXEC">L4 CISO Exec</option>
                    </select>
                  </div>

                  <textarea
                    rows={2}
                    value={ticketDraftSummary}
                    onChange={(e) => setTicketDraftSummary(e.target.value)}
                    placeholder="Forensic notes, affected fiber/node, or IOC summary..."
                    className="w-full px-2.5 py-1.5 rounded bg-slate-900 border border-slate-700 text-slate-100 text-[11px] focus:outline-none focus:border-cyan-500 resize-none"
                  />

                  <button
                    type="submit"
                    disabled={isCreatingTicket}
                    className="w-full py-1.5 px-3 rounded-lg bg-rose-600 hover:bg-rose-500 disabled:opacity-50 text-white font-mono text-xs font-semibold flex items-center justify-center gap-1.5 transition-colors cursor-pointer"
                  >
                    <Ticket className="w-3.5 h-3.5" />
                    <span>{isCreatingTicket ? 'Dispatching...' : 'Dispatch & Pin SOC Ticket'}</span>
                  </button>

                  {ticketFeedback && (
                    <div className="flex items-center gap-1.5 text-[10.5px] font-mono text-emerald-300 bg-emerald-950/40 border border-emerald-800/70 rounded px-2 py-1">
                      <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                      <span>{ticketFeedback}</span>
                    </div>
                  )}
                </form>
              </div>
            )}
          </div>

          {/* Bottom SOAR Quarantine & SOC Ticket Dispatch Actions */}
          <div className="pt-2 border-t border-slate-800 flex flex-col sm:flex-row items-center gap-2">
            <button
              type="button"
              onClick={openGeoTicketFromCurrentContext}
              className="w-full sm:w-auto px-3 py-2 text-xs font-semibold text-rose-200 bg-rose-950/90 hover:bg-rose-900 border border-rose-700 rounded-lg transition-colors flex items-center justify-center gap-1.5 font-mono shrink-0 cursor-pointer"
              title="Open a pre-filled geo-pinned SOC Ticket from the currently selected map node"
            >
              <Ticket className="w-3.5 h-3.5 text-rose-400" />
              <span>Open SOC Ticket</span>
            </button>
            <button
              type="button"
              onClick={() => setDossierTab('threat_apt')}
              className="w-full py-2 px-3 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 active:bg-cyan-500 rounded-lg transition-colors flex items-center justify-center gap-2 shadow-sm font-mono cursor-pointer"
            >
              <Zap className="w-3.5 h-3.5" />
              <span>Correlate Across Perimeter</span>
            </button>
          </div>
        </div>
      </div>

      {/* Real-Time Live Feed Footer Bar */}
      <div className="p-2.5 sm:px-4 bg-slate-950 border-t border-slate-800 flex flex-wrap items-center justify-between gap-3 text-xs font-mono">
        <div className="flex items-center gap-2 text-cyan-400">
          <Activity className="w-3.5 h-3.5 animate-pulse" />
          <span className="font-bold">REAL-TIME CTI STREAM:</span>
          <span className="text-slate-300 font-normal">
            Active Threat Ingress: <span className="text-amber-300 font-semibold">{selectedThreat.recentIp}</span> ➔ {selectedThreat.primaryTarget}
          </span>
        </div>

        <div className="flex flex-wrap items-center gap-4 text-slate-400 text-[11px]">
          <span>Infrastructure Targets: <strong className="text-rose-400">{INFRASTRUCTURE_TARGET_ZONES.length} Zones Under Active Recon</strong></span>
          <span>Exploit Density: <strong className="text-amber-400">{REALTIME_CVE_EXPLOITS.length} Actively Targeted</strong></span>
          <span>Dark-Web Monitor: <strong className="text-purple-400">6 Underground Feeds Connected</strong></span>
        </div>
      </div>

      {/* CARTOGRAPHIC FACTUALITY & MATHEMATICAL PROJECTION INSPECTOR MODAL */}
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
                    Why Are 2D and 3D Maps Not Factual According to Geography?
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-cyan-950 text-cyan-300 border border-cyan-800">
                      MATHEMATICAL CARTOGRAPHY
                    </span>
                  </h3>
                  <p className="text-xs text-slate-400">
                    Rigorous analysis of Gauss's Theorema Egregium, projection compromises, vector decimation, and WGS84 planetary geodesy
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

            {/* Core Mathematical Theorem: Gauss's Theorema Egregium */}
            <div className="bg-gradient-to-r from-amber-950/40 to-slate-950 border border-amber-800/60 rounded-xl p-4 space-y-2">
              <div className="flex items-center gap-2 text-amber-400 font-bold text-xs uppercase tracking-wide">
                <BookOpen className="w-4 h-4" />
                <span>The Mathematical Impossibility: Gauss's Theorema Egregium (1827)</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed font-sans">
                Carl Friedrich Gauss proved that the <em>Gaussian curvature</em> of a surface is an intrinsic invariant. 
                A spherical Earth has constant positive Gaussian curvature (<span className="font-mono text-cyan-300">K = 1 / R² &gt; 0</span>), 
                whereas a flat plane has zero curvature (<span className="font-mono text-cyan-300">K = 0</span>). 
                Because no distance-preserving (isometric) mapping exists between two surfaces with different Gaussian curvatures, 
                <strong> every 2D flat map must mathematically distort at least one fundamental metric: Area, Shape, Distance, or Direction.</strong>
              </p>
            </div>

            {/* The 4 Core Architectural Reasons */}
            <div className="space-y-3">
              <h4 className="text-xs font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
                <Layers className="w-4 h-4 text-cyan-400" />
                The 4 Reasons Why Maps Differ From Physical Reality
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

            {/* Interactive Projection Matrix */}
            <div className="space-y-3">
              <h4 className="text-xs font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
                <Globe className="w-4 h-4 text-emerald-400" />
                Projection Comparison Matrix (Selectable in 2D Map)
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
                      <div><strong className="text-slate-300">Area Distortion:</strong> {prof.areaDistortion}</div>
                      <div><strong className="text-slate-300">Shape Distortion:</strong> {prof.shapeDistortion}</div>
                      <div className="text-amber-300"><strong className="text-amber-200">Greenland vs. Africa:</strong> {prof.greenlandVsAfricaRatio}</div>
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Physical Reality vs Digital Representations */}
            <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 space-y-3 text-xs">
              <div className="font-bold text-slate-200 flex items-center gap-2 font-mono">
                <Crosshair className="w-4 h-4 text-rose-400" />
                Physical Geodesy Factsheet: WGS 84 Planetary Datum
              </div>
              <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 font-mono text-[11px]">
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Equatorial Radius (a)</div>
                  <div className="text-slate-100 font-bold text-sm">6,378.137 km</div>
                  <div className="text-[10px] text-emerald-400 mt-0.5">Bulged by centrifugal spin</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Polar Radius (b)</div>
                  <div className="text-slate-100 font-bold text-sm">6,356.752 km</div>
                  <div className="text-[10px] text-amber-400 mt-0.5">Flattened at the poles</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-slate-400">Equatorial Bulge (Δr)</div>
                  <div className="text-rose-400 font-bold text-sm">+21.385 km</div>
                  <div className="text-[10px] text-slate-400 mt-0.5">Ignored in standard 3D spheres</div>
                </div>
              </div>
            </div>

            {/* Footer */}
            <div className="flex items-center justify-between pt-2 border-t border-slate-800">
              <span className="text-[11px] text-slate-500 font-mono">
                Dataset: Natural Earth 110m Sovereign Boundaries & TopoJSON Standard
              </span>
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

      {/* SATELLITE CYBER VULNERABILITY & SPACE ATTACK SURFACE RESEARCH DOSSIER MODAL */}
      {showSatelliteResearchModal && (
        <div className="fixed inset-0 z-50 bg-black/85 backdrop-blur-md flex items-center justify-center p-4">
          <div className="bg-slate-900 border border-slate-700 rounded-2xl max-w-5xl w-full max-h-[92vh] overflow-y-auto p-6 shadow-2xl space-y-6 text-slate-200">
            {/* Header */}
            <div className="flex items-center justify-between pb-3 border-b border-slate-800">
              <div className="flex items-center gap-3">
                <div className="p-2.5 rounded-xl bg-indigo-950/80 border border-indigo-700 text-indigo-400">
                  <Satellite className="w-5 h-5 animate-pulse" />
                </div>
                <div>
                  <h3 className="text-base font-bold text-slate-100 flex items-center gap-2">
                    Satellite Cyber Vulnerability &amp; Space Defense Dossier
                    <span className="text-[10px] font-mono px-2 py-0.5 rounded bg-indigo-950 text-indigo-300 border border-indigo-800">
                      CISA · NSA · MITRE ATT&amp;CK FOR SPACE
                    </span>
                  </h3>
                  <p className="text-xs text-slate-400">
                    Comprehensive research on orbital space craft vulnerability classes, SATCOM terminal exploits, and subsea fiber chokepoints
                  </p>
                </div>
              </div>
              <button
                type="button"
                onClick={() => setShowSatelliteResearchModal(false)}
                className="p-1.5 rounded-lg text-slate-400 hover:text-white hover:bg-slate-800"
              >
                <X className="w-5 h-5" />
              </button>
            </div>

            {/* Strategic Overview Callout */}
            <div className="bg-gradient-to-r from-indigo-950/40 via-purple-950/30 to-slate-950 border border-indigo-800/60 rounded-xl p-4 space-y-2">
              <div className="flex items-center gap-2 text-indigo-300 font-bold text-xs uppercase tracking-wide">
                <ShieldAlert className="w-4 h-4 text-indigo-400" />
                <span>The Space Cyber Threat Landscape: Ground Teleports, Cross-Links &amp; Spacecraft Payloads</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed font-sans">
                Commercial and defense satellite constellations represent the nervous system of modern critical infrastructure. 
                Modern hybrid threat actors exploit three interconnected attack surfaces: (1) <strong>Ground Station Teleports &amp; BGP Core Routes</strong>, 
                (2) <strong>Radio Frequency (RF) &amp; Laser Cross-Links</strong> (jamming, spoofing, and frame injection), and (3) <strong>Onboard Flight Firmware &amp; Modem Terminals</strong> 
                (as demonstrated in the historic <em>AcidRain</em> wiper attack).
              </p>
            </div>

            {/* In-Depth Research: 6 Core Vulnerability Classes */}
            <div className="space-y-3">
              <h4 className="text-xs font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
                <Bug className="w-4 h-4 text-rose-400" />
                <span>Documented Vulnerability Vectors Mapped to MITRE ATT&amp;CK for Space</span>
              </h4>

              <div className="grid grid-cols-1 md:grid-cols-2 gap-3.5">
                {SATELLITE_CYBER_VULNERABILITIES.map(vuln => (
                  <div key={vuln.id} className="bg-slate-950/80 border border-slate-800 rounded-xl p-4 space-y-2.5">
                    <div className="flex items-start justify-between gap-2">
                      <div>
                        <div className="flex items-center gap-2">
                          <span className={`px-2 py-0.5 rounded text-[9.5px] font-mono font-bold uppercase border ${
                            vuln.severity === 'CRITICAL'
                              ? 'bg-red-950 text-red-300 border-red-800'
                              : 'bg-amber-950 text-amber-300 border-amber-800'
                          }`}>
                            {vuln.severity}
                          </span>
                          <span className="text-[10px] font-mono text-cyan-400 font-semibold">{vuln.cveOrReference}</span>
                        </div>
                        <h5 className="font-bold text-slate-100 text-sm mt-1">{vuln.title}</h5>
                      </div>
                      <span className="text-[9px] font-mono text-indigo-300 bg-indigo-950/60 border border-indigo-800 px-1.5 py-0.5 rounded shrink-0">
                        {vuln.mitreTechniqueId} · {vuln.mitreSpaceTactic}
                      </span>
                    </div>

                    <p className="text-[11px] text-slate-300 font-sans leading-relaxed">
                      {vuln.description}
                    </p>

                    <div className="p-2 rounded-lg bg-slate-900 border border-slate-800 text-[10px] space-y-1 font-mono">
                      <div>
                        <span className="text-slate-400">Attack Vector: </span>
                        <span className="text-amber-300 font-semibold">{vuln.attackVector}</span>
                      </div>
                      <div>
                        <span className="text-slate-400">Real-World Precedent: </span>
                        <span className="text-cyan-300">{vuln.realWorldPrecedent}</span>
                      </div>
                    </div>

                    <div className="p-2 rounded-lg bg-emerald-950/25 border border-emerald-900/50 text-[10.5px] font-sans text-emerald-200">
                      <strong className="text-emerald-400 font-mono block text-[10px] uppercase">SOC Mitigation Protocol:</strong>
                      {vuln.socMitigation}
                    </div>
                  </div>
                ))}
              </div>
            </div>

            {/* Subsea Cable Interdependency & Physical-Cyber Chokepoints */}
            <div className="bg-slate-950/90 border border-slate-800 rounded-xl p-4 space-y-3">
              <div className="flex items-center justify-between">
                <h4 className="text-xs font-bold text-slate-100 font-mono uppercase tracking-wider flex items-center gap-2">
                  <Anchor className="w-4 h-4 text-emerald-400" />
                  <span>Subsea Fiber Optical Chokepoints &amp; Satellite Failover Dynamics</span>
                </h4>
                <span className="text-[10px] font-mono text-emerald-400">99% OF INTERCONTINENTAL TRAFFIC</span>
              </div>
              <p className="text-xs text-slate-400 leading-relaxed font-sans">
                While satellite mega-constellations provide vital low-latency tactical failover, <strong>over 99% of all transoceanic internet and financial telemetry traverses submarine fiber optic cables</strong>. 
                When physical seabed severed events occur at strategic chokepoints (such as the Red Sea / Bab-el-Mandeb cut in 2024 or Luzon Strait seismic breaks), 
                high-priority traffic is forced over LEO/MEO satellite links, instantly congesting transponders and exposing ground teleports to synchronized cyber attacks.
              </p>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5 font-mono text-[10px] pt-1">
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-rose-400 font-bold">1. Bab-el-Mandeb &amp; Red Sea</div>
                  <div className="text-slate-400 mt-0.5">16+ subsea cables bridging Europe and Asia; extreme physical anchor-drag &amp; subsea sabotage risk.</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-amber-400 font-bold">2. Malacca &amp; Singapore Strait</div>
                  <div className="text-slate-400 mt-0.5">Shallow continental shelf with heavy commercial shipping traffic; critical trans-Pacific/Indian Ocean gateway.</div>
                </div>
                <div className="p-2.5 rounded-lg bg-slate-900 border border-slate-800">
                  <div className="text-cyan-400 font-bold">3. Trans-Atlantic Corridors</div>
                  <div className="text-slate-400 mt-0.5">High-capacity MAREA &amp; Grace Hopper lines terminated at Ashburn, Virginia and Bilbao, Spain.</div>
                </div>
              </div>
            </div>

            {/* Footer */}
            <div className="flex items-center justify-between pt-2 border-t border-slate-800">
              <span className="text-[11px] text-slate-500 font-mono">
                Standards: NIST IR 8270 (Space Cybersecurity) · ESA Space Debris &amp; Security Working Group
              </span>
              <button
                type="button"
                onClick={() => setShowSatelliteResearchModal(false)}
                className="px-4 py-2 text-xs font-semibold text-slate-200 bg-slate-800 hover:bg-slate-700 rounded-lg transition-colors font-sans"
              >
                Close Research Dossier
              </button>
            </div>
          </div>
        </div>
      )}
    </div>
  );
};
