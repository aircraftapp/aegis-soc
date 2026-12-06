import React, { useMemo, useState, useEffect } from 'react';
import {
  ResponsiveContainer,
  BarChart,
  Bar,
  XAxis,
  YAxis,
  CartesianGrid,
  Tooltip,
  ReferenceLine,
  Cell,
} from 'recharts';
import {
  Globe,
  Anchor,
  Radio,
  Search,
  Download,
  ShieldCheck,
  AlertTriangle,
  CheckCircle2,
  Activity,
  Building2,
  RefreshCw,
  Lock,
  BellRing,
  ShieldAlert,
  Pause,
  Play,
  Zap,
} from 'lucide-react';
import { UaeIndiaFiberSatcomPanel } from './UaeIndiaFiberSatcomPanel';

export type FiberRouteRegion =
  | 'TRANSATLANTIC'
  | 'LATAM_EUROPE'
  | 'EUROPE_TERRESTRIAL'
  | 'EUROPE_AFRICA_MEA'
  | 'UAE_INDIA_CORRIDOR'
  | 'EUROPE_ASIA'
  | 'TRANS_PACIFIC';

export type SecNumCloudComplianceStatus =
  | 'SECNUMCLOUD_CERTIFIED'
  | 'CONDITIONAL_EU_EQUIVALENT';

export interface SubseaConsortiumHealthRecord {
  id: string;
  linkedRouteId: string;
  cableName: 'EllaLink' | 'Amitié' | 'Grace Hopper';
  consortiumMembers: string;
  corridor: string;
  uptimeStatus: 'OPERATIONAL' | 'WSS_PROTECTED' | 'MAINTENANCE_WATCH';
  uptime30dPct: number;
  opticalSnrMarginDb: number;
  activeFiberPairs: string;
  terrestrialLandingPoints: string;
  sovereignHandoverFacility: string;
  secNumCloudStatus: SecNumCloudComplianceStatus;
  secNumCloudCertRef: string;
  landingSecurityControls: string;
  lastVerifiedUtc: string;
}

const INITIAL_SUBSEA_CONSORTIUM_HEALTH: SubseaConsortiumHealthRecord[] = [
  {
    id: 'consortium-ellalink',
    linkedRouteId: 'audit-ellalink',
    cableName: 'EllaLink',
    consortiumMembers: 'EllaLink Group (Independent EU–LATAM Consortium · Marguerite Fund)',
    corridor: 'Fortaleza (BR) ↔ Sines (PT) → Madrid / Marseille',
    uptimeStatus: 'OPERATIONAL',
    uptime30dPct: 99.998,
    opticalSnrMarginDb: 4.3,
    activeFiberPairs: '4 / 4 Pairs Active (100 Tbps)',
    terrestrialLandingPoints: 'Sines CLS (PT) · Fortaleza CLS (BR)',
    sovereignHandoverFacility: 'Interxion MRS2 (Marseille) & Equinix PA4 (SecNumCloud v3.2)',
    secNumCloudStatus: 'SECNUMCLOUD_CERTIFIED',
    secNumCloudCertRef: 'ANSSI-SNC-3.2-EU-2026-019 · ISO 27001 / EU-Only Transit',
    landingSecurityControls:
      'Dual biometric mantrap, OTDR acoustic tamper monitoring, L1 DWDM AES-256-GCM; bypasses non-EU extraterritorial transit.',
    lastVerifiedUtc: '2026-12-02 21:48:12 UTC',
  },
  {
    id: 'consortium-amitie',
    linkedRouteId: 'audit-amitie',
    cableName: 'Amitié',
    consortiumMembers: 'Orange, Microsoft, Meta, Aqua Comms, Vodafone',
    corridor: 'Lynn, MA (US) ↔ Le Porge / Bordeaux (FR) & Bude (UK)',
    uptimeStatus: 'OPERATIONAL',
    uptime30dPct: 99.995,
    opticalSnrMarginDb: 3.9,
    activeFiberPairs: '16 / 16 SDM Pairs Active (400 Tbps)',
    terrestrialLandingPoints: 'Le Porge CLS (France · Orange) · Bude CLS (UK) · Lynn (US)',
    sovereignHandoverFacility: 'Equinix PA4 (Paris) via Orange LPM Dedicated Dark Fiber',
    secNumCloudStatus: 'SECNUMCLOUD_CERTIFIED',
    secNumCloudCertRef: 'ANSSI-SNC-3.2-FR-2026-044 · LPM OIV French Landing Station',
    landingSecurityControls:
      'French sovereign Le Porge CLS under ANSSI LPM physical surveillance, isolated SecNumCloud OOB cage, dual terrestrial backhaul to PA4.',
    lastVerifiedUtc: '2026-12-02 21:48:14 UTC',
  },
  {
    id: 'consortium-grace-hopper',
    linkedRouteId: 'audit-grace-hopper',
    cableName: 'Grace Hopper',
    consortiumMembers: 'Google (SubCom Build) · Telxius (ES) & Vodafone (UK) Landing Parties',
    corridor: 'Bellport, NY (US) ↔ Sopelana / Bilbao (ES) & Bude (UK)',
    uptimeStatus: 'WSS_PROTECTED',
    uptime30dPct: 99.991,
    opticalSnrMarginDb: 3.4,
    activeFiberPairs: '16 / 16 WSS Optical Switching Pairs (350 Tbps)',
    terrestrialLandingPoints: 'Sopelana / Bilbao CLS (ES · Telxius) · Bude CLS (UK)',
    sovereignHandoverFacility: 'Bilbao Derio CLS → Equinix PA4 (Encrypted Sovereign Enclave)',
    secNumCloudStatus: 'CONDITIONAL_EU_EQUIVALENT',
    secNumCloudCertRef: 'ENS-ALTO-ES-2026-112 · SecNumCloud Compensating Controls',
    landingSecurityControls:
      'EU Bilbao landing certified ENS Alto + ISO 27001; UK Bude branch excluded from sovereign routing; HYOK IPsec/QKD overlay mandated into PA4.',
    lastVerifiedUtc: '2026-12-02 21:48:15 UTC',
  },
];

export type SubseaAlertCategory = 'LATENCY_SPIKE' | 'PHYSICAL_SECURITY_BREACH';
export type SubseaAlertSeverity = 'CRITICAL' | 'HIGH' | 'WARNING';

export interface SubseaConsortiumAlert {
  id: string;
  linkedRouteId: string;
  cableName: string;
  consortiumReporter: string;
  category: SubseaAlertCategory;
  severity: SubseaAlertSeverity;
  headline: string;
  location: string;
  metricDelta: string;
  details: string;
  reportedAtUtc: string;
  acknowledged: boolean;
}

const INITIAL_CONSORTIUM_ALERTS: SubseaConsortiumAlert[] = [
  {
    id: 'alt-seamewe-phys-01',
    linkedRouteId: 'audit-seamewe6',
    cableName: 'SEA-ME-WE 6 & BlueMed',
    consortiumReporter: 'SEA-ME-WE 6 NOC · Telecom Egypt / Orange',
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'CRITICAL',
    headline: 'OTDR Acoustic Tamper & Manhole Seal Alarm',
    location: 'Suez Terrestrial Crossing · Segment S4 (km 18.4)',
    metricDelta: '-2.6 dB Optical Loss',
    details:
      'Unauthorized vault hatch telemetry triggered alongside acoustic fiber backscatter vibration. Consortium field security dispatched; traffic pre-emptively weighted onto 2Africa Cape reverse ring.',
    reportedAtUtc: '14:54:12 UTC',
    acknowledged: false,
  },
  {
    id: 'alt-ellalink-phys-02',
    linkedRouteId: 'audit-ellalink',
    cableName: 'EllaLink',
    consortiumReporter: 'EllaLink Marine Security Desk · Sines CLS',
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'HIGH',
    headline: 'Subsea Vessel Anchor-Drag Proximity Warning',
    location: 'Sines Continental Shelf · 4.2 km Offshore (PT)',
    metricDelta: 'AIS Zone Breach · 0 dB',
    details:
      'Distributed Acoustic Sensing (DAS) detected commercial trawler loitering 180m from buried armored corridor. Portuguese maritime authority notified; optical path remains protected.',
    reportedAtUtc: '14:49:38 UTC',
    acknowledged: false,
  },
  {
    id: 'alt-amitie-lat-03',
    linkedRouteId: 'audit-amitie',
    cableName: 'Amitié',
    consortiumReporter: 'Aqua Comms / Orange Atlantic NOC',
    category: 'LATENCY_SPIKE',
    severity: 'HIGH',
    headline: 'Transatlantic RTT Spike (+11.8 ms Over Baseline)',
    location: 'Le Porge CLS (FR) ↔ Lynn, MA (US)',
    metricDelta: '78.0 ms (+11.8 ms)',
    details:
      'Automated coherent DSP chromatic dispersion re-equalization triggered by North Atlantic geomagnetic & repeaters power-feed ripple; exceeded 72 ms SLA ceiling for 42 seconds.',
    reportedAtUtc: '14:42:05 UTC',
    acknowledged: false,
  },
  {
    id: 'alt-grace-lat-04',
    linkedRouteId: 'audit-grace-hopper',
    cableName: 'Grace Hopper',
    consortiumReporter: 'Telxius Sopelana CLS · SubCom WSS Telemetry',
    category: 'LATENCY_SPIKE',
    severity: 'WARNING',
    headline: 'WSS Optical Branch Switchover Transient',
    location: 'Bilbao Derio CLS (ES) ↔ Bellport, NY (US)',
    metricDelta: '74.9 ms (+9.4 ms)',
    details:
      'Wavelength Selective Switching shifted 4×400G channels onto secondary Bilbao fiber pair during repeater pump-laser calibration. Sovereign HYOK IPsec tunnels stayed uninterrupted.',
    reportedAtUtc: '14:27:51 UTC',
    acknowledged: false,
  },
  {
    id: 'alt-2africa-lat-05',
    linkedRouteId: 'audit-2africa',
    cableName: '2Africa & PEARLS',
    consortiumReporter: 'Orange Wholesale International · Marseille MRS2',
    category: 'LATENCY_SPIKE',
    severity: 'WARNING',
    headline: 'Marseille Terrestrial Backhaul Micro-Burst',
    location: 'Interxion MRS2 ↔ Equinix PA4 Sovereign Duct',
    metricDelta: '97.2 ms (+12.7 ms)',
    details:
      'Transient L1 protection switch on Mediterranean feeder pair briefly increased RTT above 95 ms SLA; auto-recovered within 18 seconds with zero packet drop.',
    reportedAtUtc: '14:11:19 UTC',
    acknowledged: true,
  },
];

const SIMULATED_CONSORTIUM_ALERT_POOL: Omit<SubseaConsortiumAlert, 'id' | 'reportedAtUtc' | 'acknowledged'>[] = [
  {
    linkedRouteId: 'audit-amitie',
    cableName: 'Amitié',
    consortiumReporter: 'Orange LPM Physical Security · Le Porge CLS',
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'CRITICAL',
    headline: 'Biometric Mantrap Tailgating & Cage Tamper Alert',
    location: 'Le Porge SecNumCloud Landing Station · Bay B-04',
    metricDelta: 'LPM OIV Escalation',
    details:
      'Dual-factor biometric airlock blocked unscheduled contractor credential attempt at optical demarcation cage; CCTV forensic clip sealed and ANSSI duty desk alerted.',
  },
  {
    linkedRouteId: 'audit-ellalink',
    cableName: 'EllaLink',
    consortiumReporter: 'EllaLink Optical NOC · Fortaleza ↔ Sines',
    category: 'LATENCY_SPIKE',
    severity: 'HIGH',
    headline: 'EU–LATAM Trunk Latency Spike (+14.3 ms)',
    location: 'Fortaleza CLS (BR) ↔ Sines CLS (PT)',
    metricDelta: '74.1 ms (+14.3 ms)',
    details:
      'Protection wavelength re-routing across Madeira branching unit introduced temporary +14.3 ms RTT surge above 65 ms SLA target; primary pair restoration underway.',
  },
  {
    linkedRouteId: 'audit-grace-hopper',
    cableName: 'Grace Hopper',
    consortiumReporter: 'Telxius Coastal Security · Sopelana CLS',
    category: 'PHYSICAL_SECURITY_BREACH',
    severity: 'HIGH',
    headline: 'Beach Manhole Optical Lid Sensor Opened',
    location: 'Sopelana Beach Manhole #2 (Bilbao, ES)',
    metricDelta: 'Physical Perimeter Trip',
    details:
      'Unscheduled optical seal opening reported outside maintenance window; ENS Alto physical guard patrol confirmed intact armored conduit within 6 minutes.',
  },
  {
    linkedRouteId: 'audit-seamewe6',
    cableName: 'SEA-ME-WE 6 & BlueMed',
    consortiumReporter: 'Sparkle BlueMed / Singtel Joint NOC',
    category: 'LATENCY_SPIKE',
    severity: 'CRITICAL',
    headline: 'Bab el-Mandeb Reroute Latency Surge (+31.4 ms)',
    location: 'Marseille ↔ Mumbai Corridor (Red Sea Segment)',
    metricDelta: '180.6 ms (+31.4 ms)',
    details:
      'Active failover around degraded Red Sea repeater span shifted Europe–Asia flows onto secondary BlueMed + terrestrial bypass; exceeds 155 ms SLA envelope.',
  },
];

export interface AuditedFiberRoute {
  id: string;
  name: string;
  medium: 'SUBSEA' | 'TERRESTRIAL_DARK_FIBER';
  region: FiberRouteRegion;
  corridorLabel: string;
  endpoints: string;
  lengthKm: number;
  observedRttMs: number;
  slaTargetRttMs: number;
  designCapacityTbps: number;
  fiberPairs: string;
  ownershipModel: 'PRIVATE_INDEPENDENT' | 'CONSORTIUM' | 'HYPERSCALER_PRIVATE' | 'CARRIER_DARK_FIBER';
  ownersAndOperators: string;
  redundancyTier: 'TIER_1_DIVERSE' | 'TIER_2_RING' | 'CHOKEPOINT_WATCH';
  backupDiverseRoute: string;
  doraNis2ComplianceNote: string;
}

const AUDITED_GLOBAL_FIBER_ROUTES: AuditedFiberRoute[] = [
  {
    id: 'audit-ellalink',
    name: 'EllaLink',
    medium: 'SUBSEA',
    region: 'LATAM_EUROPE',
    corridorLabel: 'Latin America ↔ Europe',
    endpoints: 'Fortaleza / São Paulo (BR) ↔ Sines (PT) · Madrid / Marseille',
    lengthKm: 6000,
    observedRttMs: 59.8,
    slaTargetRttMs: 65.0,
    designCapacityTbps: 100,
    fiberPairs: '4 High-Capacity Pairs',
    ownershipModel: 'PRIVATE_INDEPENDENT',
    ownersAndOperators: 'EllaLink Group (Independent EU–LATAM Infrastructure Operator)',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'BRUSA / Monet + MAREA (via US East Coast diversity)',
    doraNis2ComplianceNote:
      'Direct GDPR/sovereign EU–Brazil optical corridor bypassing North American transit hubs.',
  },
  {
    id: 'audit-amitie',
    name: 'Amitié',
    medium: 'SUBSEA',
    region: 'TRANSATLANTIC',
    corridorLabel: 'Transatlantic (US ↔ UK / France)',
    endpoints: 'Lynn, Massachusetts (US) ↔ Bude (UK) & Le Porge / Bordeaux (FR)',
    lengthKm: 6800,
    observedRttMs: 66.2,
    slaTargetRttMs: 72.0,
    designCapacityTbps: 400,
    fiberPairs: '16 Fiber Pairs (SDM)',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'Microsoft, Meta, Aqua Comms, Orange, Vodafone',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'MAREA (Virginia ↔ Bilbao) + Dunant (Virginia ↔ Saint-Hilaire)',
    doraNis2ComplianceNote:
      'Dual European branching (UK + French Atlantic coast) eliminates single-country landing failure.',
  },
  {
    id: 'audit-marea',
    name: 'MAREA',
    medium: 'SUBSEA',
    region: 'TRANSATLANTIC',
    corridorLabel: 'Transatlantic Southern Path',
    endpoints: 'Virginia Beach (US) ↔ Sopelana / Bilbao (ES)',
    lengthKm: 6600,
    observedRttMs: 68.4,
    slaTargetRttMs: 74.0,
    designCapacityTbps: 200,
    fiberPairs: '8 Fiber Pairs',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'Telxius (Telefónica Operator), Meta, Microsoft',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'Amitié (North-Central) & Grace Hopper (NYC ↔ Bude/Bilbao)',
    doraNis2ComplianceNote:
      'Southerly route physically avoids North Atlantic fishing & winter storm corridors.',
  },
  {
    id: 'audit-dunant',
    name: 'Dunant',
    medium: 'SUBSEA',
    region: 'TRANSATLANTIC',
    corridorLabel: 'Transatlantic Direct France',
    endpoints: 'Virginia Beach (US) ↔ Saint-Hilaire-de-Riez (FR) → Paris PA4',
    lengthKm: 6600,
    observedRttMs: 67.1,
    slaTargetRttMs: 72.0,
    designCapacityTbps: 250,
    fiberPairs: '12 Fiber Pairs (SDM)',
    ownershipModel: 'HYPERSCALER_PRIVATE',
    ownersAndOperators: 'Google (Private SDM Cable) · Orange French Landing Party',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'Amitié (Le Porge) + MAREA (Bilbao → Paris terrestrial)',
    doraNis2ComplianceNote:
      'First operational long-haul SDM transatlantic cable with direct French backhaul into Paris.',
  },
  {
    id: 'audit-grace-hopper',
    name: 'Grace Hopper',
    medium: 'SUBSEA',
    region: 'TRANSATLANTIC',
    corridorLabel: 'Transatlantic Optical Switching',
    endpoints: 'New York (US) ↔ Bude (UK) & Bilbao (ES)',
    lengthKm: 6300,
    observedRttMs: 65.5,
    slaTargetRttMs: 72.0,
    designCapacityTbps: 350,
    fiberPairs: '16 Fiber Pairs (WSS Optical Switching)',
    ownershipModel: 'HYPERSCALER_PRIVATE',
    ownersAndOperators: 'Google (Built by SubCom)',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'Amitié + Havfrue (Northern Europe Denmark landing)',
    doraNis2ComplianceNote:
      'Subsea Wavelength Selective Switching (WSS) dynamically reroutes wavelengths around branch faults.',
  },
  {
    id: 'audit-2africa',
    name: '2Africa & PEARLS',
    medium: 'SUBSEA',
    region: 'EUROPE_AFRICA_MEA',
    corridorLabel: 'Europe ↔ Africa ↔ Middle East',
    endpoints: 'Marseille / Genoa / Lisbon ↔ 33 African Countries ↔ Mumbai',
    lengthKm: 45000,
    observedRttMs: 84.5,
    slaTargetRttMs: 95.0,
    designCapacityTbps: 180,
    fiberPairs: '16 Fiber Pairs (ASN SDM)',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'Orange, Meta, Vodafone, MTN GlobalConnect, Telecom Egypt, stc, WIOCC',
    redundancyTier: 'TIER_2_RING',
    backupDiverseRoute: 'Equiano (West Coast Africa) + BlueMed (East Med diversity)',
    doraNis2ComplianceNote:
      'Dual East/West African ring protects against isolated Red Sea or Cape anchor drag faults.',
  },
  {
    id: 'audit-seamewe6',
    name: 'SEA-ME-WE 6 & BlueMed',
    medium: 'SUBSEA',
    region: 'EUROPE_ASIA',
    corridorLabel: 'Europe ↔ Middle East ↔ Singapore',
    endpoints: 'Marseille (FR) / Genoa (IT) ↔ Egypt ↔ Mumbai ↔ Singapore (SG3)',
    lengthKm: 21700,
    observedRttMs: 149.2,
    slaTargetRttMs: 155.0,
    designCapacityTbps: 126,
    fiberPairs: '10 Fiber Pairs + BlueMed Med Branches',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'Orange, Singtel, Sparkle (TIM), Telecom Egypt, stc, Bharti Airtel',
    redundancyTier: 'CHOKEPOINT_WATCH',
    backupDiverseRoute: 'Trans-Pacific + Transatlantic Reverse Ring (Tata TGN / NTT) or 2Africa Cape',
    doraNis2ComplianceNote:
      'Red Sea / Bab el-Mandeb seismic & geopolitical chokepoint requires active reverse-ring failover.',
  },
  {
    id: 'audit-jupiter',
    name: 'JUPITER & Bifrost',
    medium: 'SUBSEA',
    region: 'TRANS_PACIFIC',
    corridorLabel: 'Trans-Pacific (Japan / SG ↔ US)',
    endpoints: 'Shima / Maruyama (JP) & Singapore ↔ Guam ↔ Los Angeles (US)',
    lengthKm: 14500,
    observedRttMs: 89.4,
    slaTargetRttMs: 96.0,
    designCapacityTbps: 260,
    fiberPairs: 'Multi-Pair Diverse Pacific / Java Sea',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'NTT, Meta, Amazon, PCCW Global, SoftBank, PLDT, Keppel',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'FASTER + Echo (diverse Java Sea routing avoiding Luzon Strait)',
    doraNis2ComplianceNote:
      'Diverse Japanese and US West Coast landing stations mitigate Pacific Rim seismic risks.',
  },
  {
    id: 'audit-eu-north-df',
    name: 'Eurofiber / Colt North Corridor',
    medium: 'TERRESTRIAL_DARK_FIBER',
    region: 'EUROPE_TERRESTRIAL',
    corridorLabel: 'Sovereign EU DCI (North Duct)',
    endpoints: 'Paris Equinix PA4 ↔ Amsterdam AM5 ↔ Frankfurt FR5',
    lengthKm: 955,
    observedRttMs: 11.6,
    slaTargetRttMs: 15.0,
    designCapacityTbps: 38.4,
    fiberPairs: 'Dedicated Dark Fiber Pair · 96×400G DWDM',
    ownershipModel: 'CARRIER_DARK_FIBER',
    ownersAndOperators: 'Eurofiber (Benelux/FR) + Colt Technology Services + euNetworks',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'Zayo / EXA / GasLINE South Alpine Conduit (PA4 ↔ ZH4 ↔ FR5)',
    doraNis2ComplianceNote:
      'Physically diverse from South conduit; meets <15ms EU Equinix latency SLA with <50ms OPS.',
  },
  {
    id: 'audit-eu-south-df',
    name: 'Zayo / EXA / GasLINE South Corridor',
    medium: 'TERRESTRIAL_DARK_FIBER',
    region: 'EUROPE_TERRESTRIAL',
    corridorLabel: 'Sovereign EU DCI (South Utility Duct)',
    endpoints: 'Paris PA4 ↔ Zurich ZH4 ↔ Frankfurt FR5 + Marseille MRS2 Backhaul',
    lengthKm: 1000,
    observedRttMs: 12.0,
    slaTargetRttMs: 15.0,
    designCapacityTbps: 38.4,
    fiberPairs: 'Dedicated Dark Fiber + 1310nm QKD Strand',
    ownershipModel: 'CARRIER_DARK_FIBER',
    ownersAndOperators: 'Zayo Europe, EXA Infrastructure, GasLINE (German Utility Pipeline)',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'Eurofiber / Colt North Corridor (PA4 ↔ AM5 ↔ FR5)',
    doraNis2ComplianceNote:
      'Buried along high-pressure utility right-of-way away from road/rail excavation hazards; QKD-ready.',
  },
  {
    id: 'audit-uae-india-eig',
    name: 'EIG (UAE ↔ India)',
    medium: 'SUBSEA',
    region: 'UAE_INDIA_CORRIDOR',
    corridorLabel: 'UAE ↔ India (Arabian Sea)',
    endpoints: 'Fujairah CLS (UAE) ↔ Mumbai CLS (IN)',
    lengthKm: 2150,
    observedRttMs: 28.4,
    slaTargetRttMs: 35.0,
    designCapacityTbps: 24,
    fiberPairs: 'Coherent Upgraded Trunk (Outer Gulf of Oman)',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'e& (Etisalat), Bharti Airtel, Vodafone, Verizon, Omantel',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'IMEWE + BBG + Tata TGN-Gulf + Eutelsat OneWeb LEO / O3b mPOWER MEO',
    doraNis2ComplianceNote:
      'Lands on UAE Fujairah east coast outside Strait of Hormuz chokepoint for resilient UAE–Mumbai transit.',
  },
  {
    id: 'audit-uae-india-imewe-bbg',
    name: 'IMEWE & BBG (UAE ↔ India)',
    medium: 'SUBSEA',
    region: 'UAE_INDIA_CORRIDOR',
    corridorLabel: 'UAE ↔ India (Mumbai & Chennai)',
    endpoints: 'Fujairah CLS (UAE) ↔ Mumbai & Chennai (IN)',
    lengthKm: 8100,
    observedRttMs: 27.6,
    slaTargetRttMs: 35.0,
    designCapacityTbps: 79,
    fiberPairs: 'Dual Consortium Systems (IMEWE + BBG)',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'e&, Bharti Airtel, Reliance Jio, Tata Communications, Omantel, Vodafone',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: 'AAE-1 + 2Africa PEARLS + IEX + SES O3b mPOWER MEO Satcom',
    doraNis2ComplianceNote:
      'Dual west/east Indian landings (Mumbai + Chennai) paired with Fujairah diversity.',
  },
  {
    id: 'audit-uae-india-tgn-aae1-falcon',
    name: 'TGN-Gulf · AAE-1 · FALCON',
    medium: 'SUBSEA',
    region: 'UAE_INDIA_CORRIDOR',
    corridorLabel: 'UAE ↔ India Express Financial Ring',
    endpoints: 'Fujairah & Dubai (UAE) ↔ Mumbai & Thiruvananthapuram (IN)',
    lengthKm: 4469,
    observedRttMs: 26.8,
    slaTargetRttMs: 34.0,
    designCapacityTbps: 92.8,
    fiberPairs: 'Multi-Cable Express Ring (TGN-Gulf + AAE-1 + FALCON)',
    ownershipModel: 'CONSORTIUM',
    ownersAndOperators: 'Tata Communications, Reliance Jio, GCX, e&, du, PCCW Global',
    redundancyTier: 'TIER_2_RING',
    backupDiverseRoute: '2Africa PEARLS + IEX + Space42/Yahsat GEO & OneWeb LEO Failover',
    doraNis2ComplianceNote:
      'Inner-Gulf Dubai loops backed by Fujairah outer-coast express fibers and multi-orbit Satcom.',
  },
  {
    id: 'audit-uae-india-iex-raman',
    name: 'IEX & Blue-Raman (Gulf ↔ Mumbai)',
    medium: 'SUBSEA',
    region: 'UAE_INDIA_CORRIDOR',
    corridorLabel: 'UAE / Oman ↔ Mumbai Hyperscale Express',
    endpoints: 'Gulf / Oman–UAE Terrestrial Feed ↔ Mumbai CLS (IN)',
    lengthKm: 9775,
    observedRttMs: 26.1,
    slaTargetRttMs: 32.0,
    designCapacityTbps: 200,
    fiberPairs: 'Next-Gen High-Count SDM (IEX + Raman Bypass)',
    ownershipModel: 'HYPERSCALER_PRIVATE',
    ownersAndOperators: 'Reliance Jio (IEX) · Google / Omantel (Blue-Raman)',
    redundancyTier: 'TIER_1_DIVERSE',
    backupDiverseRoute: '2Africa PEARLS (Kalba/Abu Dhabi) + SEA-ME-WE 6 (Mumbai/Kochi)',
    doraNis2ComplianceNote:
      'Bypasses Egypt/Red Sea single points of failure with 200+ Tbps Arabian Sea express capacity.',
  },
];

export const GlobalFiberConnectivityAudit: React.FC = () => {
  const [regionFilter, setRegionFilter] = useState<'ALL' | FiberRouteRegion>('ALL');
  const [mediumFilter, setMediumFilter] = useState<'ALL' | 'SUBSEA' | 'TERRESTRIAL_DARK_FIBER'>(
    'ALL'
  );
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [selectedRouteId, setSelectedRouteId] = useState<string>(AUDITED_GLOBAL_FIBER_ROUTES[0].id);
  const [consortiumHealth, setConsortiumHealth] = useState<SubseaConsortiumHealthRecord[]>(
    INITIAL_SUBSEA_CONSORTIUM_HEALTH
  );
  const [consortiumFilter, setConsortiumFilter] = useState<'ALL' | SecNumCloudComplianceStatus>(
    'ALL'
  );
  const [isProbingConsortium, setIsProbingConsortium] = useState(false);

  // Active Alert Stream Sidebar state
  const [alerts, setAlerts] = useState<SubseaConsortiumAlert[]>(INITIAL_CONSORTIUM_ALERTS);
  const [alertCategoryFilter, setAlertCategoryFilter] = useState<'ALL' | SubseaAlertCategory>('ALL');
  const [isAlertStreamLive, setIsAlertStreamLive] = useState<boolean>(true);
  const [simCursor, setSimCursor] = useState<number>(0);

  useEffect(() => {
    if (!isAlertStreamLive) return;
    const timer = window.setInterval(() => {
      setSimCursor((prevCursor) => {
        const template =
          SIMULATED_CONSORTIUM_ALERT_POOL[prevCursor % SIMULATED_CONSORTIUM_ALERT_POOL.length];
        const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
        const nextAlert: SubseaConsortiumAlert = {
          ...template,
          id: `alt-live-${Date.now()}-${prevCursor}`,
          reportedAtUtc: nowUtc,
          acknowledged: false,
        };
        setAlerts((curr) => [nextAlert, ...curr].slice(0, 14));
        return prevCursor + 1;
      });
    }, 18000);
    return () => window.clearInterval(timer);
  }, [isAlertStreamLive]);

  const handleInjectConsortiumAlert = () => {
    const template =
      SIMULATED_CONSORTIUM_ALERT_POOL[simCursor % SIMULATED_CONSORTIUM_ALERT_POOL.length];
    const nowUtc = new Date().toISOString().slice(11, 19) + ' UTC';
    const nextAlert: SubseaConsortiumAlert = {
      ...template,
      id: `alt-sim-${Date.now()}`,
      reportedAtUtc: nowUtc,
      acknowledged: false,
    };
    setAlerts((curr) => [nextAlert, ...curr].slice(0, 14));
    setSimCursor((c) => c + 1);
    setSelectedRouteId(nextAlert.linkedRouteId);
  };

  const handleAcknowledgeAlert = (alertId: string) => {
    setAlerts((curr) =>
      curr.map((a) => (a.id === alertId ? { ...a, acknowledged: true } : a))
    );
  };

  const filteredAlerts = useMemo(() => {
    if (alertCategoryFilter === 'ALL') return alerts;
    return alerts.filter((a) => a.category === alertCategoryFilter);
  }, [alerts, alertCategoryFilter]);

  const alertCounts = useMemo(() => {
    const active = alerts.filter((a) => !a.acknowledged);
    return {
      totalActive: active.length,
      physicalActive: active.filter((a) => a.category === 'PHYSICAL_SECURITY_BREACH').length,
      latencyActive: active.filter((a) => a.category === 'LATENCY_SPIKE').length,
    };
  }, [alerts]);

  const filteredConsortiumHealth = useMemo(() => {
    if (consortiumFilter === 'ALL') return consortiumHealth;
    return consortiumHealth.filter((c) => c.secNumCloudStatus === consortiumFilter);
  }, [consortiumHealth, consortiumFilter]);

  const handleProbeConsortiumHealth = () => {
    if (isProbingConsortium) return;
    setIsProbingConsortium(true);
    window.setTimeout(() => {
      const now = new Date();
      const ts = `${now.toISOString().slice(0, 10)} ${now.toISOString().slice(11, 19)} UTC`;
      setConsortiumHealth((prev) =>
        prev.map((row, idx) => {
          const delta = ((now.getSeconds() + idx * 3) % 5 - 2) * 0.05;
          const nextSnr = Number(Math.max(2.8, Math.min(4.8, row.opticalSnrMarginDb + delta)).toFixed(2));
          return {
            ...row,
            opticalSnrMarginDb: nextSnr,
            lastVerifiedUtc: ts,
          };
        })
      );
      setIsProbingConsortium(false);
    }, 420);
  };

  const handleExportConsortiumCsv = () => {
    const headers = [
      'Cable Route',
      'Consortium / Operator',
      'Uptime Status',
      '30d Uptime (%)',
      'Optical SNR Margin (dB)',
      'Terrestrial Landing Points',
      'Sovereign Handover Facility',
      'SecNumCloud Compliance',
      'Certification Ref',
      'Last Verified UTC',
    ].join(',');
    const rows = filteredConsortiumHealth.map((c) =>
      [
        c.cableName,
        c.consortiumMembers,
        c.uptimeStatus,
        c.uptime30dPct.toFixed(3),
        c.opticalSnrMarginDb.toFixed(2),
        c.terrestrialLandingPoints,
        c.sovereignHandoverFacility,
        c.secNumCloudStatus,
        c.secNumCloudCertRef,
        c.lastVerifiedUtc,
      ]
        .map((v) => `"${v.replace(/"/g, '""')}"`)
        .join(',')
    );
    const blob = new Blob([[headers, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegiscore-subsea-consortium-secnumcloud-health.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  const filteredRoutes = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return AUDITED_GLOBAL_FIBER_ROUTES.filter((r) => {
      if (regionFilter !== 'ALL' && r.region !== regionFilter) return false;
      if (mediumFilter !== 'ALL' && r.medium !== mediumFilter) return false;
      if (!q) return true;
      return (
        r.name.toLowerCase().includes(q) ||
        r.endpoints.toLowerCase().includes(q) ||
        r.ownersAndOperators.toLowerCase().includes(q) ||
        r.corridorLabel.toLowerCase().includes(q)
      );
    });
  }, [regionFilter, mediumFilter, searchQuery]);

  const selectedRoute = useMemo(
    () =>
      filteredRoutes.find((r) => r.id === selectedRouteId) ||
      filteredRoutes[0] ||
      AUDITED_GLOBAL_FIBER_ROUTES[0],
    [filteredRoutes, selectedRouteId]
  );

  const summaryStats = useMemo(() => {
    const totalCapacity = filteredRoutes.reduce((acc, r) => acc + r.designCapacityTbps, 0);
    const tier1Count = filteredRoutes.filter((r) => r.redundancyTier === 'TIER_1_DIVERSE').length;
    const chokepointCount = filteredRoutes.filter(
      (r) => r.redundancyTier === 'CHOKEPOINT_WATCH'
    ).length;
    const avgSlaHeadroomPct =
      filteredRoutes.length > 0
        ? Math.round(
            (filteredRoutes.reduce(
              (acc, r) => acc + (r.slaTargetRttMs - r.observedRttMs) / r.slaTargetRttMs,
              0
            ) /
              filteredRoutes.length) *
              100
          )
        : 0;
    return { totalCapacity, tier1Count, chokepointCount, avgSlaHeadroomPct };
  }, [filteredRoutes]);

  const chartData = useMemo(
    () =>
      filteredRoutes.map((r) => ({
        name: r.name.length > 18 ? r.name.slice(0, 17) + '…' : r.name,
        fullName: r.name,
        observedRttMs: r.observedRttMs,
        slaTargetRttMs: r.slaTargetRttMs,
        tier: r.redundancyTier,
      })),
    [filteredRoutes]
  );

  const handleExportAuditCsv = () => {
    const headers = [
      'Route Name',
      'Medium',
      'Corridor',
      'Endpoints',
      'Length (km)',
      'Observed RTT (ms)',
      'SLA Target RTT (ms)',
      'Capacity (Tbps)',
      'Ownership',
      'Redundancy Tier',
      'Backup Diverse Route',
    ].join(',');
    const rows = filteredRoutes.map((r) =>
      [
        r.name,
        r.medium,
        r.corridorLabel,
        r.endpoints,
        String(r.lengthKm),
        String(r.observedRttMs),
        String(r.slaTargetRttMs),
        String(r.designCapacityTbps),
        r.ownersAndOperators,
        r.redundancyTier,
        r.backupDiverseRoute,
      ]
        .map((v) => `"${v.replace(/"/g, '""')}"`)
        .join(',')
    );
    const blob = new Blob([[headers, ...rows].join('\n')], { type: 'text/csv;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'aegiscore-global-fiber-connectivity-audit.csv';
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <section className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5">
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4 border-b border-slate-800 pb-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-cyan-400 font-semibold">
            <Globe className="w-4 h-4 shrink-0" />
            <span>Global Subsea &amp; Terrestrial Dark Fiber Audit · Latency, Redundancy &amp; Ownership</span>
          </div>
          <h2 className="text-base sm:text-lg font-bold text-slate-100">
            Global Fiber Connectivity Audit (EllaLink · Amitié · MAREA · 2Africa · Sovereign Dark Fiber)
          </h2>
          <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
            Audits end-to-end RTT latency against SLA envelopes, physical path diversity, consortium/private ownership, and DORA/NIS2 route-redundancy compliance across worldwide subsea cables and European terrestrial Dark Fiber conduits.
          </p>
        </div>

        <button
          type="button"
          onClick={handleExportAuditCsv}
          className="inline-flex items-center gap-2 px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors whitespace-nowrap shrink-0 cursor-pointer self-start lg:self-auto"
        >
          <Download className="w-3.5 h-3.5 text-cyan-400" />
          <span>Export Audit CSV</span>
        </button>
      </div>

      {/* KPI Summary Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 font-mono tabular-nums">
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400 font-sans">Audited Routes</div>
          <div className="text-xl font-bold text-slate-100 mt-0.5">{filteredRoutes.length}</div>
          <div className="text-[10.5px] text-cyan-400 mt-0.5">Subsea &amp; Dark Fiber</div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400 font-sans">Aggregate Design Capacity</div>
          <div className="text-xl font-bold text-emerald-400 mt-0.5">
            {summaryStats.totalCapacity.toFixed(0)} Tbps
          </div>
          <div className="text-[10.5px] text-slate-500 mt-0.5">SDM &amp; 400G DWDM</div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400 font-sans">Tier-1 Diverse Corridors</div>
          <div className="text-xl font-bold text-cyan-300 mt-0.5">
            {summaryStats.tier1Count} / {filteredRoutes.length}
          </div>
          <div className="text-[10.5px] text-amber-400 mt-0.5">
            {summaryStats.chokepointCount} Chokepoint Watch
          </div>
        </div>
        <div className="bg-slate-950 border border-slate-800 rounded-lg p-3.5">
          <div className="text-[10.5px] text-slate-400 font-sans">Mean Latency SLA Margin</div>
          <div className="text-xl font-bold text-emerald-400 mt-0.5">
            +{summaryStats.avgSlaHeadroomPct}%
          </div>
          <div className="text-[10.5px] text-slate-500 mt-0.5">Below RTT Threshold</div>
        </div>
      </div>

      {/* Primary 12-Column Split: Main Fiber Audit Workspace (8 cols) + Active Alert Stream Sidebar (4 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-start">
        <div className="xl:col-span-8 space-y-5 min-w-0">
          {/* Subsea Consortium Health & SecNumCloud Terrestrial Landing Point Security Compliance */}
          <div className="pt-4 border-t border-slate-800 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3">
          <div className="space-y-1">
            <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
              <Lock className="w-3.5 h-3.5 text-emerald-400 shrink-0" />
              <span className="text-emerald-400 font-semibold">Subsea Consortium Health</span>
              <span aria-hidden="true">·</span>
              <span>EllaLink · Amitié · Grace Hopper</span>
              <span aria-hidden="true">·</span>
              <span>ANSSI SecNumCloud v3.2 Landing Station Audit</span>
            </div>
            <h3 className="text-sm sm:text-base font-bold text-slate-100">
              Subsea Consortium Uptime &amp; SecNumCloud Terrestrial Landing Point Compliance
            </h3>
            <p className="text-xs text-slate-400 max-w-4xl leading-relaxed">
              Maps primary transatlantic and EU–LATAM subsea systems to live consortium uptime, optical SNR headroom, and ANSSI SecNumCloud-certified terrestrial landing station physical and cryptographic security posture.
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div className="inline-flex p-0.5 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
              {(
                [
                  { id: 'ALL', label: `All (${consortiumHealth.length})` },
                  {
                    id: 'SECNUMCLOUD_CERTIFIED',
                    label: `SecNumCloud (${
                      consortiumHealth.filter((c) => c.secNumCloudStatus === 'SECNUMCLOUD_CERTIFIED')
                        .length
                    })`,
                  },
                  {
                    id: 'CONDITIONAL_EU_EQUIVALENT',
                    label: `EU Equivalent (${
                      consortiumHealth.filter(
                        (c) => c.secNumCloudStatus === 'CONDITIONAL_EU_EQUIVALENT'
                      ).length
                    })`,
                  },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setConsortiumFilter(tab.id)}
                  className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    consortiumFilter === tab.id
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={handleProbeConsortiumHealth}
              disabled={isProbingConsortium}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-cyan-500/15 hover:bg-cyan-500/25 border border-cyan-500/40 text-cyan-200 text-xs font-medium transition-colors whitespace-nowrap cursor-pointer disabled:opacity-60"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isProbingConsortium ? 'animate-spin' : ''}`} />
              <span>{isProbingConsortium ? 'Probing CLS...' : 'Verify Consortium Telemetry'}</span>
            </button>

            <button
              type="button"
              onClick={handleExportConsortiumCsv}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-slate-200 transition-colors whitespace-nowrap cursor-pointer"
            >
              <Download className="w-3.5 h-3.5 text-cyan-400" />
              <span>Export CSV</span>
            </button>
          </div>
        </div>

        <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400">
                  <th className="py-2.5 px-3 font-semibold min-w-[175px]">Subsea Route &amp; Consortium</th>
                  <th className="py-2.5 px-3 font-semibold min-w-[165px]">Current Uptime Status</th>
                  <th className="py-2.5 px-3 font-semibold min-w-[230px]">Terrestrial Landing Points &amp; Handover</th>
                  <th className="py-2.5 px-3 font-semibold min-w-[240px]">SecNumCloud Landing Compliance</th>
                  <th className="py-2.5 px-3 font-semibold min-w-[240px]">Physical &amp; Crypto Controls</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-800/70">
                {filteredConsortiumHealth.map((item) => {
                  const isSelected = selectedRoute.id === item.linkedRouteId;
                  return (
                    <tr
                      key={item.id}
                      onClick={() => setSelectedRouteId(item.linkedRouteId)}
                      className={`cursor-pointer transition-colors ${
                        isSelected ? 'bg-cyan-950/35' : 'hover:bg-slate-900/70'
                      }`}
                    >
                      <td className="py-3 px-3 align-top">
                        <div className="font-bold text-slate-100 flex items-center gap-1.5">
                          <Anchor className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                          <span>{item.cableName}</span>
                        </div>
                        <div className="text-[11px] text-slate-400 mt-0.5 leading-snug">
                          {item.consortiumMembers}
                        </div>
                        <div className="text-[10.5px] font-mono text-slate-500 mt-1">
                          {item.activeFiberPairs}
                        </div>
                      </td>

                      <td className="py-3 px-3 align-top font-mono tabular-nums">
                        {item.uptimeStatus === 'OPERATIONAL' ? (
                          <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold text-[11px]">
                            <CheckCircle2 className="w-3.5 h-3.5 shrink-0" />
                            Operational
                          </span>
                        ) : item.uptimeStatus === 'WSS_PROTECTED' ? (
                          <span className="inline-flex items-center gap-1.5 text-cyan-300 font-semibold text-[11px]">
                            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                            Operational · WSS Armed
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-amber-400 font-semibold text-[11px]">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            Maintenance Watch
                          </span>
                        )}
                        <div className="text-slate-100 font-bold text-xs mt-1">
                          {item.uptime30dPct.toFixed(3)}% <span className="text-slate-500 font-normal">30d SLA</span>
                        </div>
                        <div className="text-[10.5px] text-slate-400 mt-0.5">
                          SNR Margin +{item.opticalSnrMarginDb.toFixed(2)} dB
                        </div>
                        <div className="text-[10px] text-slate-500 mt-0.5">
                          Verified {item.lastVerifiedUtc.slice(11)}
                        </div>
                      </td>

                      <td className="py-3 px-3 align-top space-y-1">
                        <div className="text-slate-200 font-medium leading-snug">
                          {item.terrestrialLandingPoints}
                        </div>
                        <div className="text-[11px] font-mono text-cyan-300/90 leading-snug">
                          Handover: {item.sovereignHandoverFacility}
                        </div>
                      </td>

                      <td className="py-3 px-3 align-top space-y-1">
                        {item.secNumCloudStatus === 'SECNUMCLOUD_CERTIFIED' ? (
                          <span className="inline-flex items-center gap-1.5 text-emerald-400 font-semibold text-[11px]">
                            <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
                            SecNumCloud v3.2 Certified
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1.5 text-amber-300 font-semibold text-[11px]">
                            <AlertTriangle className="w-3.5 h-3.5 shrink-0" />
                            EU Sovereign Equivalent (Conditional)
                          </span>
                        )}
                        <div className="text-[10.5px] font-mono text-slate-400 leading-snug">
                          {item.secNumCloudCertRef}
                        </div>
                      </td>

                      <td className="py-3 px-3 align-top text-[11px] text-slate-300 leading-relaxed">
                        {item.landingSecurityControls}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </div>

      {/* Filters */}
      <div className="pt-2 border-t border-slate-800 flex flex-col xl:flex-row xl:items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <div className="inline-flex p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-[11px]">
            {(
              [
                { id: 'ALL', label: 'All Media' },
                { id: 'SUBSEA', label: 'Subsea Cables' },
                { id: 'TERRESTRIAL_DARK_FIBER', label: 'Terrestrial Dark Fiber' },
              ] as const
            ).map((opt) => (
              <button
                key={opt.id}
                type="button"
                onClick={() => setMediumFilter(opt.id)}
                className={`px-2.5 py-1 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                  mediumFilter === opt.id
                    ? 'bg-cyan-500/15 text-cyan-200 font-semibold border border-cyan-500/40'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <select
            aria-label="Filter routes by corridor region"
            value={regionFilter}
            onChange={(e) => setRegionFilter(e.target.value as 'ALL' | FiberRouteRegion)}
            className="bg-slate-950 border border-slate-800 rounded-lg px-3 py-1.5 text-xs font-mono text-slate-200 focus:outline-none focus:border-cyan-500"
          >
            <option value="ALL">All Global Corridors</option>
            <option value="LATAM_EUROPE">Latin America ↔ Europe (EllaLink)</option>
            <option value="TRANSATLANTIC">Transatlantic (Amitié · MAREA · Dunant)</option>
            <option value="EUROPE_TERRESTRIAL">European Terrestrial Dark Fiber</option>
            <option value="EUROPE_AFRICA_MEA">Europe ↔ Africa ↔ MEA (2Africa)</option>
            <option value="UAE_INDIA_CORRIDOR">UAE ↔ India Corridor (EIG · IMEWE · BBG · TGN · IEX)</option>
            <option value="EUROPE_ASIA">Europe ↔ Asia (SEA-ME-WE 6)</option>
            <option value="TRANS_PACIFIC">Trans-Pacific (JUPITER · Bifrost)</option>
          </select>
        </div>

        <div className="relative w-full xl:w-72">
          <Search className="w-3.5 h-3.5 text-slate-500 absolute left-3 top-1/2 -translate-y-1/2" />
          <input
            type="text"
            value={searchQuery}
            onChange={(e) => setSearchQuery(e.target.value)}
            placeholder="Search EllaLink, Amitié, owner..."
            className="w-full bg-slate-950 border border-slate-800 rounded-lg pl-8 pr-3 py-1.5 text-xs text-slate-100 placeholder:text-slate-500 focus:outline-none focus:border-cyan-500"
          />
        </div>
      </div>

      {/* Latency Benchmark Chart + Selected Route Audit Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-7 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="text-xs font-bold text-slate-100 flex items-center gap-2">
              <Activity className="w-4 h-4 text-cyan-400" />
              <span>Observed Round-Trip Latency (RTT ms) by Audited Fiber Corridor</span>
            </div>
            <span className="text-[10.5px] font-mono text-slate-400">
              15ms EU DCI Reference Line
            </span>
          </div>
          <div className="h-64 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} margin={{ top: 10, right: 16, left: 0, bottom: 26 }}>
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="name"
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                  angle={-22}
                  textAnchor="end"
                  interval={0}
                  height={48}
                />
                <YAxis
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                  unit="ms"
                  width={48}
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#334155',
                    borderRadius: 8,
                    fontSize: 11,
                    fontFamily: 'monospace',
                  }}
                  formatter={(value: unknown, name: string | number | undefined) => [
                    `${Number(value ?? 0).toFixed(1)} ms`,
                    name === 'observedRttMs' ? 'Observed RTT' : 'SLA Target',
                  ]}
                />
                <ReferenceLine
                  y={15}
                  stroke="#34d399"
                  strokeDasharray="4 4"
                  label={{
                    value: '15ms EU DCI',
                    position: 'insideTopRight',
                    fill: '#34d399',
                    fontSize: 10,
                  }}
                />
                <Bar dataKey="observedRttMs" name="observedRttMs" radius={[4, 4, 0, 0]}>
                  {chartData.map((entry) => (
                    <Cell
                      key={entry.fullName}
                      fill={
                        entry.tier === 'CHOKEPOINT_WATCH'
                          ? '#f59e0b'
                          : entry.observedRttMs <= 15
                            ? '#10b981'
                            : '#06b6d4'
                      }
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        {/* Selected Route Ownership & Redundancy Inspector */}
        <div className="xl:col-span-5 bg-slate-950 border border-slate-800 rounded-xl p-4 flex flex-col justify-between space-y-3">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2 border-b border-slate-800 pb-2.5">
              <div className="flex items-center gap-2 text-xs font-bold text-slate-100">
                {selectedRoute.medium === 'SUBSEA' ? (
                  <Anchor className="w-4 h-4 text-cyan-400" />
                ) : (
                  <Radio className="w-4 h-4 text-purple-400" />
                )}
                <span>{selectedRoute.name} — Route Audit Dossier</span>
              </div>
              <span
                className={`text-[10.5px] font-mono font-semibold ${
                  selectedRoute.redundancyTier === 'TIER_1_DIVERSE'
                    ? 'text-emerald-400'
                    : selectedRoute.redundancyTier === 'TIER_2_RING'
                      ? 'text-cyan-400'
                      : 'text-amber-400'
                }`}
              >
                {selectedRoute.redundancyTier.replace(/_/g, ' ')}
              </span>
            </div>

            <div className="text-xs text-slate-300 font-medium">{selectedRoute.endpoints}</div>

            <div className="grid grid-cols-3 gap-2 font-mono text-[11px] tabular-nums">
              <div className="bg-slate-900 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-500">Observed RTT</div>
                <div className="text-cyan-300 font-bold">{selectedRoute.observedRttMs} ms</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-500">SLA Ceiling</div>
                <div className="text-slate-200 font-bold">{selectedRoute.slaTargetRttMs} ms</div>
              </div>
              <div className="bg-slate-900 border border-slate-800 rounded p-2">
                <div className="text-[10px] text-slate-500">Length</div>
                <div className="text-slate-200 font-bold">
                  {selectedRoute.lengthKm.toLocaleString()} km
                </div>
              </div>
            </div>

            <div className="space-y-1 text-xs pt-1">
              <div className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
                <Building2 className="w-3.5 h-3.5 text-cyan-400" />
                <span>Ownership &amp; Operating Governance</span>
              </div>
              <div className="text-slate-200">{selectedRoute.ownersAndOperators}</div>
            </div>

            <div className="space-y-1 text-xs pt-1">
              <div className="text-[11px] font-mono text-slate-400">Paired Redundant Backup Path</div>
              <div className="text-emerald-300">{selectedRoute.backupDiverseRoute}</div>
            </div>
          </div>

          <div className="pt-2.5 border-t border-slate-800 flex items-start gap-2 text-xs text-slate-300">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0 mt-0.5" />
            <p className="leading-relaxed">{selectedRoute.doraNis2ComplianceNote}</p>
          </div>
        </div>
      </div>

      {/* Full Route Audit Table */}
      <div className="bg-slate-950 border border-slate-800 rounded-xl overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10.5px] text-slate-400">
                <th className="py-2.5 px-3 font-semibold">Cable / Corridor</th>
                <th className="py-2.5 px-3 font-semibold">Terminals &amp; Endpoints</th>
                <th className="py-2.5 px-3 font-semibold text-right">RTT / SLA</th>
                <th className="py-2.5 px-3 font-semibold text-right">Capacity</th>
                <th className="py-2.5 px-3 font-semibold">Ownership</th>
                <th className="py-2.5 px-3 font-semibold">Redundancy Status</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredRoutes.map((route) => {
                const isSelected = selectedRoute.id === route.id;
                return (
                  <tr
                    key={route.id}
                    onClick={() => setSelectedRouteId(route.id)}
                    className={`cursor-pointer transition-colors ${
                      isSelected ? 'bg-cyan-950/35' : 'hover:bg-slate-900/70'
                    }`}
                  >
                    <td className="py-2.5 px-3">
                      <div className="font-semibold text-slate-100">{route.name}</div>
                      <div className="text-[10.5px] font-mono text-slate-400">
                        {route.corridorLabel}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 max-w-[260px]">{route.endpoints}</td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums whitespace-nowrap">
                      <span className="text-cyan-300 font-semibold">{route.observedRttMs} ms</span>
                      <span className="text-slate-500"> / {route.slaTargetRttMs} ms</span>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-right tabular-nums whitespace-nowrap text-slate-200">
                      {route.designCapacityTbps} Tbps
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 max-w-[230px]">
                      {route.ownersAndOperators}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] whitespace-nowrap">
                      {route.redundancyTier === 'TIER_1_DIVERSE' ? (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          Tier-1 Diverse
                        </span>
                      ) : route.redundancyTier === 'TIER_2_RING' ? (
                        <span className="inline-flex items-center gap-1 text-cyan-400 font-semibold">
                          <ShieldCheck className="w-3.5 h-3.5" />
                          Tier-2 Ring
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-amber-400 font-semibold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          Chokepoint Watch
                        </span>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>
        </div>

        {/* Right Sidebar: Active Alert Stream (Subsea Consortium Latency Spikes & Physical Security Breaches) */}
        <aside
          aria-label="Subsea Consortium Active Alert Stream"
          className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-xl p-4 space-y-4 xl:sticky xl:top-4"
        >
          {/* Sidebar Header */}
          <div className="space-y-2.5 border-b border-slate-800 pb-3.5">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-mono font-semibold text-rose-400">
                <BellRing className="w-4 h-4 shrink-0" />
                <span>Active Alert Stream</span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => setIsAlertStreamLive((prev) => !prev)}
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-slate-900 hover:bg-slate-800 border border-slate-800 text-[10.5px] font-mono text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
                >
                  {isAlertStreamLive ? (
                    <>
                      <Pause className="w-3 h-3 text-amber-400" />
                      <span>Live</span>
                    </>
                  ) : (
                    <>
                      <Play className="w-3 h-3 text-emerald-400" />
                      <span>Paused</span>
                    </>
                  )}
                </button>
                <button
                  type="button"
                  onClick={handleInjectConsortiumAlert}
                  title="Ingest next simulated subsea consortium NOC alert"
                  className="inline-flex items-center gap-1 px-2 py-1 rounded-md bg-rose-500/15 hover:bg-rose-500/25 border border-rose-500/40 text-[10.5px] font-mono text-rose-200 transition-colors cursor-pointer whitespace-nowrap"
                >
                  <Zap className="w-3 h-3" />
                  <span>Simulate Alert</span>
                </button>
              </div>
            </div>

            <div className="text-[11px] text-slate-400 leading-relaxed">
              Real-time subsea consortium NOC notices covering optical latency spikes and physical CLS/cable security breaches. Click any alert to focus its route dossier.
            </div>

            {/* Unboxed Live Counters */}
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono tabular-nums pt-0.5">
              <span className="text-slate-300">
                Open: <strong className="text-slate-100">{alertCounts.totalActive}</strong>
              </span>
              <span aria-hidden="true" className="text-slate-700">·</span>
              <span className="text-rose-400">
                Physical: <strong>{alertCounts.physicalActive}</strong>
              </span>
              <span aria-hidden="true" className="text-slate-700">·</span>
              <span className="text-amber-400">
                Latency: <strong>{alertCounts.latencyActive}</strong>
              </span>
            </div>

            {/* Category Filter Tabs */}
            <div className="grid grid-cols-3 gap-1 p-0.5 bg-slate-900 border border-slate-800 rounded-lg font-mono text-[10.5px]">
              {(
                [
                  { id: 'ALL', label: `All (${alerts.length})` },
                  { id: 'PHYSICAL_SECURITY_BREACH', label: 'Physical' },
                  { id: 'LATENCY_SPIKE', label: 'Latency' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setAlertCategoryFilter(tab.id)}
                  className={`px-2 py-1 rounded-md transition-colors cursor-pointer whitespace-nowrap ${
                    alertCategoryFilter === tab.id
                      ? 'bg-slate-800 text-cyan-300 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>
          </div>

          {/* Scrollable Live Alert Feed */}
          <div className="space-y-2.5 max-h-[680px] overflow-y-auto pr-1">
            {filteredAlerts.length === 0 ? (
              <div className="py-8 text-center text-xs font-mono text-slate-500">
                No consortium alerts match the active filter.
              </div>
            ) : (
              filteredAlerts.map((alert) => {
                const isPhysical = alert.category === 'PHYSICAL_SECURITY_BREACH';
                const isFocused = selectedRoute.id === alert.linkedRouteId;
                return (
                  <article
                    key={alert.id}
                    onClick={() => setSelectedRouteId(alert.linkedRouteId)}
                    className={`p-3 rounded-lg border transition-colors cursor-pointer space-y-2 ${
                      alert.acknowledged
                        ? 'bg-slate-900/35 border-slate-800/70 opacity-75'
                        : isFocused
                          ? 'bg-slate-900 border-cyan-500/50'
                          : isPhysical
                            ? 'bg-rose-950/20 border-rose-800/50 hover:border-rose-700/70'
                            : 'bg-amber-950/15 border-amber-800/45 hover:border-amber-700/70'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="flex items-center gap-1.5 text-[10.5px] font-mono">
                        {isPhysical ? (
                          <ShieldAlert className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                        ) : (
                          <Activity className="w-3.5 h-3.5 text-amber-400 shrink-0" />
                        )}
                        <span
                          className={`font-semibold ${
                            isPhysical ? 'text-rose-400' : 'text-amber-400'
                          }`}
                        >
                          {isPhysical ? 'Physical Breach' : 'Latency Spike'}
                        </span>
                        <span aria-hidden="true" className="text-slate-600">·</span>
                        <span className="text-slate-400">{alert.severity}</span>
                      </div>
                      <span className="text-[10px] font-mono text-slate-500 tabular-nums shrink-0">
                        {alert.reportedAtUtc}
                      </span>
                    </div>

                    <div className="space-y-0.5">
                      <h4 className="text-xs font-bold text-slate-100 leading-snug">
                        {alert.headline}
                      </h4>
                      <div className="flex flex-wrap items-center justify-between gap-1 text-[10.5px] font-mono">
                        <span className="text-cyan-300 font-semibold">{alert.cableName}</span>
                        <span
                          className={`font-bold tabular-nums ${
                            isPhysical ? 'text-rose-300' : 'text-amber-300'
                          }`}
                        >
                          {alert.metricDelta}
                        </span>
                      </div>
                      <div className="text-[10.5px] text-slate-400">{alert.location}</div>
                    </div>

                    <p className="text-[11px] text-slate-300 leading-relaxed">{alert.details}</p>

                    <div className="pt-2 border-t border-slate-800/80 flex items-center justify-between gap-2 text-[10.5px] font-mono">
                      <span className="text-slate-500 truncate">{alert.consortiumReporter}</span>
                      {alert.acknowledged ? (
                        <span className="text-emerald-400 inline-flex items-center gap-1 shrink-0">
                          <CheckCircle2 className="w-3 h-3" />
                          <span>Ack</span>
                        </span>
                      ) : (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            handleAcknowledgeAlert(alert.id);
                          }}
                          className="text-cyan-400 hover:text-cyan-300 font-semibold shrink-0 cursor-pointer"
                        >
                          Acknowledge
                        </button>
                      )}
                    </div>
                  </article>
                );
              })
            )}
          </div>
        </aside>
      </div>

      {/* Dedicated UAE ↔ India Subsea Fibers & Multi-Orbit Satcom Failover Matrix */}
      <UaeIndiaFiberSatcomPanel />
    </section>
  );
};
