import React, { useEffect, useMemo, useRef, useState } from 'react';
import * as d3 from 'd3';
import {
  AlertTriangle,
  Ban,
  CheckCircle2,
  Clock,
  Contrast,
  Crosshair,
  Download,
  Filter,
  Globe2,
  MapPin,
  Pause,
  Play,
  Search,
  ShieldAlert,
  ShieldCheck,
  Wrench,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { formatZuluTime } from '../utils/zuluTime';
import { factualCountryBorders, factualWorldLand } from '../utils/geoCartography';
import rpkiBgpShieldGraphic from '../assets/images/rpki_bgp_shield_graphic_1796561449073.jpg';
import { RoaHourlyTrendPoint, RpkiRoaTrendD3 } from './RpkiRoaTrendD3';

type RoaState = 'VALID' | 'UNKNOWN' | 'INVALID';

interface GeoTraceOrigin {
  city: string;
  country: string;
  countryCode: string;
  lon: number;
  lat: number;
  ixpShortLabel: string;
  ixpLon: number;
  ixpLat: number;
}

interface RpkiPrefixAnnouncement {
  id: string;
  prefix: string;
  observedOriginAsn: number;
  expectedRoaAsn: number | null;
  roaMaxLength: number | null;
  reporterIxp: string;
  rir: 'RIPE NCC' | 'APNIC' | 'ARIN';
  roaState: RoaState;
  hijackIndicator: string;
  droppedByRpkiPolicy: boolean;
  detectedAtZ: string;
  originGeo: GeoTraceOrigin;
}

interface SecurityTimelineEvent {
  id: string;
  timestampZ: string;
  prefix: string;
  sourceAsn: number;
  roaState: 'INVALID' | 'UNKNOWN';
  eventAction: 'DETECTED' | 'DROPPED' | 'ROA_SIGNED';
  reporterIxp: string;
  originCityCountry: string;
  summary: string;
  announcementId: string;
}

const SIMULATED_HIJACK_ORIGINS: Array<{
  prefix: string;
  asn: number;
  expectedAsn: number;
  maxLen: number;
  ixp: string;
  rir: 'RIPE NCC' | 'APNIC';
  geo: GeoTraceOrigin;
}> = [
  {
    prefix: '194.158.194.0/24',
    asn: 49918,
    expectedAsn: 65100,
    maxLen: 20,
    ixp: 'DE-CIX Frankfurt RS-1',
    rir: 'RIPE NCC',
    geo: {
      city: 'Bucharest',
      country: 'Romania',
      countryCode: 'RO',
      lon: 26.1,
      lat: 44.43,
      ixpShortLabel: 'DE-CIX',
      ixpLon: 8.68,
      ixpLat: 50.11,
    },
  },
  {
    prefix: '185.1.126.0/24',
    asn: 212445,
    expectedAsn: 59645,
    maxLen: 22,
    ixp: 'UAE-IX Dubai / Fujairah',
    rir: 'RIPE NCC',
    geo: {
      city: 'Almaty',
      country: 'Kazakhstan',
      countryCode: 'KZ',
      lon: 76.89,
      lat: 43.24,
      ixpShortLabel: 'UAE-IX',
      ixpLon: 55.27,
      ixpLat: 25.2,
    },
  },
  {
    prefix: '80.81.195.0/24',
    asn: 60412,
    expectedAsn: 6695,
    maxLen: 21,
    ixp: 'France-IX Paris PA4',
    rir: 'RIPE NCC',
    geo: {
      city: 'Sofia',
      country: 'Bulgaria',
      countryCode: 'BG',
      lon: 23.32,
      lat: 42.7,
      ixpShortLabel: 'France-IX',
      ixpLon: 2.35,
      ixpLat: 48.86,
    },
  },
];

const INITIAL_RPKI_ANNOUNCEMENTS: RpkiPrefixAnnouncement[] = [
  {
    id: 'rpki-inv-01',
    prefix: '185.199.108.0/24',
    observedOriginAsn: 209842,
    expectedRoaAsn: 65100,
    roaMaxLength: 22,
    reporterIxp: 'DE-CIX Frankfurt RS-1',
    rir: 'RIPE NCC',
    roaState: 'INVALID',
    hijackIndicator:
      'More-specific /24 sub-prefix hijack from unauthorized origin AS209842 (ROA authorizes AS65100 maxLength /22)',
    droppedByRpkiPolicy: false,
    detectedAtZ: '16:41:12Z',
    originGeo: {
      city: 'Chisinau',
      country: 'Moldova',
      countryCode: 'MD',
      lon: 28.86,
      lat: 47.01,
      ixpShortLabel: 'DE-CIX',
      ixpLon: 8.68,
      ixpLat: 50.11,
    },
  },
  {
    id: 'rpki-inv-02',
    prefix: '103.247.18.0/24',
    observedOriginAsn: 138411,
    expectedRoaAsn: 45528,
    roaMaxLength: 24,
    reporterIxp: 'UAE-IX Dubai / Fujairah',
    rir: 'APNIC',
    roaState: 'INVALID',
    hijackIndicator:
      'Origin ASN mismatch on Mumbai Equinix peering block — probable BGP route leak or hijack attempt',
    droppedByRpkiPolicy: false,
    detectedAtZ: '16:42:05Z',
    originGeo: {
      city: 'Karachi',
      country: 'Pakistan',
      countryCode: 'PK',
      lon: 67.01,
      lat: 24.86,
      ixpShortLabel: 'UAE-IX',
      ixpLon: 55.27,
      ixpLat: 25.2,
    },
  },
  {
    id: 'rpki-unk-01',
    prefix: '91.214.124.0/22',
    observedOriginAsn: 51706,
    expectedRoaAsn: null,
    roaMaxLength: null,
    reporterIxp: 'France-IX Paris PA4',
    rir: 'RIPE NCC',
    roaState: 'UNKNOWN',
    hijackIndicator:
      'No covering RPKI ROA record published in RIPE NCC repository — unauthenticated origin',
    droppedByRpkiPolicy: false,
    detectedAtZ: '16:39:44Z',
    originGeo: {
      city: 'Marseille',
      country: 'France',
      countryCode: 'FR',
      lon: 5.37,
      lat: 43.3,
      ixpShortLabel: 'France-IX',
      ixpLon: 2.35,
      ixpLat: 48.86,
    },
  },
  {
    id: 'rpki-unk-02',
    prefix: '196.44.88.0/23',
    observedOriginAsn: 59645,
    expectedRoaAsn: null,
    roaMaxLength: null,
    reporterIxp: 'UAE-IX Dubai / Fujairah',
    rir: 'RIPE NCC',
    roaState: 'UNKNOWN',
    hijackIndicator:
      'Partner transit prefix missing signed ROA — deprioritized via BGP Local-Pref 80 pending attestation',
    droppedByRpkiPolicy: false,
    detectedAtZ: '16:37:19Z',
    originGeo: {
      city: 'Muscat',
      country: 'Oman',
      countryCode: 'OM',
      lon: 58.41,
      lat: 23.59,
      ixpShortLabel: 'UAE-IX',
      ixpLon: 55.27,
      ixpLat: 25.2,
    },
  },
  {
    id: 'rpki-val-01',
    prefix: '194.158.192.0/20',
    observedOriginAsn: 65100,
    expectedRoaAsn: 65100,
    roaMaxLength: 24,
    reporterIxp: 'France-IX Paris PA4',
    rir: 'RIPE NCC',
    roaState: 'VALID',
    hijackIndicator: 'Cryptographic ROA match verified via Routinator RTR v1 (Serial #48219)',
    droppedByRpkiPolicy: false,
    detectedAtZ: '16:44:02Z',
    originGeo: {
      city: 'Paris',
      country: 'France',
      countryCode: 'FR',
      lon: 2.35,
      lat: 48.86,
      ixpShortLabel: 'France-IX',
      ixpLon: 2.35,
      ixpLat: 48.86,
    },
  },
  {
    id: 'rpki-val-02',
    prefix: '185.1.124.0/22',
    observedOriginAsn: 59645,
    expectedRoaAsn: 59645,
    roaMaxLength: 24,
    reporterIxp: 'UAE-IX Dubai / Fujairah',
    rir: 'RIPE NCC',
    roaState: 'VALID',
    hijackIndicator: 'Valid ROA signature matched for Fujairah–Mumbai subsea peering corridor',
    droppedByRpkiPolicy: false,
    detectedAtZ: '16:44:04Z',
    originGeo: {
      city: 'Fujairah',
      country: 'United Arab Emirates',
      countryCode: 'AE',
      lon: 56.33,
      lat: 25.13,
      ixpShortLabel: 'UAE-IX',
      ixpLon: 55.27,
      ixpLat: 25.2,
    },
  },
  {
    id: 'rpki-val-03',
    prefix: '80.81.192.0/21',
    observedOriginAsn: 6695,
    expectedRoaAsn: 6695,
    roaMaxLength: 24,
    reporterIxp: 'DE-CIX Frankfurt RS-1',
    rir: 'RIPE NCC',
    roaState: 'VALID',
    hijackIndicator: 'DE-CIX peering LAN ROA validated (strict RPKI-ROV active)',
    droppedByRpkiPolicy: false,
    detectedAtZ: '16:44:06Z',
    originGeo: {
      city: 'Frankfurt',
      country: 'Germany',
      countryCode: 'DE',
      lon: 8.68,
      lat: 50.11,
      ixpShortLabel: 'DE-CIX',
      ixpLon: 8.68,
      ixpLat: 50.11,
    },
  },
];

const INITIAL_SECURITY_TIMELINE: SecurityTimelineEvent[] = [
  {
    id: 'evt-105',
    timestampZ: '16:42:05Z',
    prefix: '103.247.18.0/24',
    sourceAsn: 138411,
    roaState: 'INVALID',
    eventAction: 'DETECTED',
    reporterIxp: 'UAE-IX Dubai / Fujairah',
    originCityCountry: 'Karachi, Pakistan',
    summary: 'Origin ASN mismatch vs. APNIC ROA AS45528 on Mumbai peering corridor',
    announcementId: 'rpki-inv-02',
  },
  {
    id: 'evt-104',
    timestampZ: '16:41:12Z',
    prefix: '185.199.108.0/24',
    sourceAsn: 209842,
    roaState: 'INVALID',
    eventAction: 'DETECTED',
    reporterIxp: 'DE-CIX Frankfurt RS-1',
    originCityCountry: 'Chisinau, Moldova',
    summary: 'Unauthorized /24 sub-prefix announcement exceeding RIPE ROA maxLength /22',
    announcementId: 'rpki-inv-01',
  },
  {
    id: 'evt-103',
    timestampZ: '16:39:44Z',
    prefix: '91.214.124.0/22',
    sourceAsn: 51706,
    roaState: 'UNKNOWN',
    eventAction: 'DETECTED',
    reporterIxp: 'France-IX Paris PA4',
    originCityCountry: 'Marseille, France',
    summary: 'Missing covering RIPE NCC ROA — BGP route flagged unauthenticated',
    announcementId: 'rpki-unk-01',
  },
  {
    id: 'evt-102',
    timestampZ: '16:37:19Z',
    prefix: '196.44.88.0/23',
    sourceAsn: 59645,
    roaState: 'UNKNOWN',
    eventAction: 'DETECTED',
    reporterIxp: 'UAE-IX Dubai / Fujairah',
    originCityCountry: 'Muscat, Oman',
    summary: 'Partner transit block lacks signed ROA — deprioritized to Local-Pref 80',
    announcementId: 'rpki-unk-02',
  },
  {
    id: 'evt-101',
    timestampZ: '12:04:31Z',
    prefix: '185.199.108.0/24',
    sourceAsn: 209842,
    roaState: 'INVALID',
    eventAction: 'DROPPED',
    reporterIxp: 'DE-CIX Frankfurt RS-1',
    originCityCountry: 'Chisinau, Moldova',
    summary: 'Recurring 8h Window #2 hijack attempt automatically purged by edge ROV policy',
    announcementId: 'rpki-inv-01',
  },
  {
    id: 'evt-100',
    timestampZ: '04:02:18Z',
    prefix: '103.247.18.0/24',
    sourceAsn: 138411,
    roaState: 'INVALID',
    eventAction: 'DROPPED',
    reporterIxp: 'UAE-IX Dubai / Fujairah',
    originCityCountry: 'Karachi, Pakistan',
    summary: 'Recurring 8h Window #1 sub-prefix leak dropped via Routinator RTR Serial #48188',
    announcementId: 'rpki-inv-02',
  },
];

// Compact D3 Geo-Trace embedded vector map snippet showing originating city/country, geodesic distance & hijack trajectory
const GeoTraceMapSnippet: React.FC<{
  geo: GeoTraceOrigin;
  asn: number;
  dropped: boolean;
  highContrast: boolean;
}> = ({ geo, asn, dropped, highContrast }) => {
  const { landPath, borderPath, originPt, ixpPt, arcPath, distanceKm } = useMemo(() => {
    const width = 280;
    const height = 118;
    const midLon = (geo.lon + geo.ixpLon) / 2;
    const midLat = (geo.lat + geo.ixpLat) / 2;
    const lonSpan = Math.max(18, Math.abs(geo.lon - geo.ixpLon) * 1.9);
    const scale = Math.min(480, Math.max(210, (width / lonSpan) * 44));

    const projection = d3
      .geoMercator()
      .center([midLon, midLat])
      .scale(scale)
      .translate([width / 2, height / 2 + 4]);

    const pathGen = d3.geoPath().projection(projection);
    const lPath = pathGen(factualWorldLand) ?? '';
    const bPath = pathGen(factualCountryBorders) ?? '';
    const oPt = projection([geo.lon, geo.lat]) ?? [width * 0.65, height * 0.5];
    const tPt = projection([geo.ixpLon, geo.ixpLat]) ?? [width * 0.35, height * 0.5];

    const ctrlX = (oPt[0] + tPt[0]) / 2;
    const ctrlY = Math.min(oPt[1], tPt[1]) - 18;
    const aPath = `M ${oPt[0].toFixed(1)} ${oPt[1].toFixed(1)} Q ${ctrlX.toFixed(1)} ${ctrlY.toFixed(
      1
    )} ${tPt[0].toFixed(1)} ${tPt[1].toFixed(1)}`;

    const km = Math.round(
      d3.geoDistance([geo.lon, geo.lat], [geo.ixpLon, geo.ixpLat]) * 6371
    );

    return {
      landPath: lPath,
      borderPath: bPath,
      originPt: oPt,
      ixpPt: tPt,
      arcPath: aPath,
      distanceKm: km,
    };
  }, [geo]);

  const latLabel = `${Math.abs(geo.lat).toFixed(2)}°${geo.lat >= 0 ? 'N' : 'S'}`;
  const lonLabel = `${Math.abs(geo.lon).toFixed(2)}°${geo.lon >= 0 ? 'E' : 'W'}`;

  const bgFill = highContrast ? '#000000' : '#020617';
  const landFill = highContrast ? '#1e293b' : '#17253b';
  const landStroke = highContrast ? '#64748b' : '#334155';
  const hijackStroke = dropped ? '#64748b' : highContrast ? '#ff2a55' : '#f43f5e';
  const ixpColor = highContrast ? '#00f5d4' : '#0ea5e9';

  return (
    <div
      className={`rounded-md overflow-hidden border ${
        highContrast ? 'border-slate-600 bg-black' : 'border-slate-800 bg-slate-950'
      }`}
    >
      <div className="px-2.5 py-1 bg-slate-900/95 border-b border-slate-800 flex items-center justify-between gap-2 text-[10px] font-mono tabular-nums">
        <span className="inline-flex items-center gap-1 text-rose-300 font-semibold truncate">
          <Globe2 className="w-3 h-3 shrink-0" />
          <span>
            Origin: {geo.city}, {geo.country} ({geo.countryCode})
          </span>
        </span>
        <span className="text-slate-400 shrink-0">
          {distanceKm.toLocaleString()} km → {geo.ixpShortLabel}
        </span>
      </div>

      <svg
        viewBox="0 0 280 118"
        className="w-full h-28 block"
        role="img"
        aria-label={`Geo-Trace map snippet originating from ${geo.city}, ${geo.country} to ${geo.ixpShortLabel}`}
      >
        <rect x="0" y="0" width="280" height="118" fill={bgFill} />
        {/* Subtle tactical grid lines */}
        <line x1="0" y1="39" x2="280" y2="39" stroke="#0f172a" strokeWidth="1" />
        <line x1="0" y1="78" x2="280" y2="78" stroke="#0f172a" strokeWidth="1" />
        <line x1="70" y1="0" x2="70" y2="118" stroke="#0f172a" strokeWidth="1" />
        <line x1="140" y1="0" x2="140" y2="118" stroke="#0f172a" strokeWidth="1" />
        <line x1="210" y1="0" x2="210" y2="118" stroke="#0f172a" strokeWidth="1" />

        {/* Factual Natural Earth landmasses & country borders */}
        <path d={landPath} fill={landFill} stroke={landStroke} strokeWidth="0.8" />
        <path d={borderPath} fill="none" stroke="#1e293b" strokeWidth="0.6" />

        {/* Hijack announcement trajectory arc */}
        <path
          d={arcPath}
          fill="none"
          stroke={hijackStroke}
          strokeWidth={dropped ? '1.3' : highContrast ? '2.4' : '1.9'}
          strokeDasharray="4 3"
        />

        {/* Target IXP point */}
        <circle cx={ixpPt[0]} cy={ixpPt[1]} r="3.6" fill={ixpColor} stroke="#e0f2fe" strokeWidth="1" />
        <text
          x={ixpPt[0]}
          y={ixpPt[1] - 7}
          textAnchor="middle"
          fill={highContrast ? '#99f6e4' : '#7dd3fc'}
          fontSize="8.2"
          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
          fontWeight="700"
        >
          {geo.ixpShortLabel}
        </text>

        {/* Originating Rogue ASN City Reticle */}
        <circle
          cx={originPt[0]}
          cy={originPt[1]}
          r="9.5"
          fill={dropped ? '#475569' : hijackStroke}
          fillOpacity="0.24"
          stroke={dropped ? '#94a3b8' : '#fb7185'}
          strokeWidth="1.1"
        />
        <circle
          cx={originPt[0]}
          cy={originPt[1]}
          r="3.4"
          fill={dropped ? '#94a3b8' : hijackStroke}
          stroke="#ffffff"
          strokeWidth="1.1"
        />
        <text
          x={originPt[0]}
          y={originPt[1] + 17}
          textAnchor="middle"
          fill={dropped ? '#cbd5e1' : '#ffffff'}
          fontSize="8.5"
          fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace"
          fontWeight="700"
        >
          {geo.city}, {geo.countryCode}
        </text>
      </svg>

      <div className="px-2.5 py-1.5 bg-slate-900/95 border-t border-slate-800 flex items-center justify-between gap-2 text-[10px] font-mono tabular-nums">
        <span className="text-slate-200 truncate">
          {geo.city}, {geo.country}
        </span>
        <span className="text-slate-400 shrink-0">
          {latLabel}, {lonLabel} · AS{asn}
        </span>
      </div>
    </div>
  );
};

const BASE_24H_ROA_TREND: RoaHourlyTrendPoint[] = [
  { hourLabel: '00Z', successRatePct: 98.4, invalidatedPrefixes: 2, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state across all 5 RIR TALs' },
  { hourLabel: '01Z', successRatePct: 98.6, invalidatedPrefixes: 1, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state' },
  { hourLabel: '02Z', successRatePct: 98.2, invalidatedPrefixes: 2, recurringDip: false, patternNote: 'Minor stale ROA refresh at APNIC' },
  { hourLabel: '03Z', successRatePct: 97.9, invalidatedPrefixes: 3, recurringDip: false, patternNote: 'Routine BGP table churn' },
  { hourLabel: '04Z', successRatePct: 91.6, invalidatedPrefixes: 19, recurringDip: true, patternNote: 'Recurring 8h Window #1: Partner /24 sub-prefix leak @ UAE-IX (AS138411)' },
  { hourLabel: '05Z', successRatePct: 95.8, invalidatedPrefixes: 7, recurringDip: false, patternNote: 'Automated RPKI-ROV drop convergence completed' },
  { hourLabel: '06Z', successRatePct: 98.1, invalidatedPrefixes: 2, recurringDip: false, patternNote: 'Recovered above 95% SLA floor' },
  { hourLabel: '07Z', successRatePct: 98.5, invalidatedPrefixes: 1, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state' },
  { hourLabel: '08Z', successRatePct: 98.7, invalidatedPrefixes: 1, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state' },
  { hourLabel: '09Z', successRatePct: 98.3, invalidatedPrefixes: 2, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state' },
  { hourLabel: '10Z', successRatePct: 97.6, invalidatedPrefixes: 4, recurringDip: false, patternNote: 'Transient unauthenticated UNKNOWN prefix burst @ France-IX' },
  { hourLabel: '11Z', successRatePct: 97.2, invalidatedPrefixes: 5, recurringDip: false, patternNote: 'Elevated pre-window BGP route flap' },
  { hourLabel: '12Z', successRatePct: 92.1, invalidatedPrefixes: 17, recurringDip: true, patternNote: 'Recurring 8h Window #2: Sub-prefix maxLength violation @ DE-CIX (AS209842)' },
  { hourLabel: '13Z', successRatePct: 96.4, invalidatedPrefixes: 6, recurringDip: false, patternNote: 'Post-invalidation ROV filter recovery' },
  { hourLabel: '14Z', successRatePct: 98.3, invalidatedPrefixes: 2, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state' },
  { hourLabel: '15Z', successRatePct: 98.8, invalidatedPrefixes: 1, recurringDip: false, patternNote: 'Peak ROA validation integrity across Europe/ME peers' },
  { hourLabel: '16Z', successRatePct: 98.5, invalidatedPrefixes: 2, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state' },
  { hourLabel: '17Z', successRatePct: 98.1, invalidatedPrefixes: 3, recurringDip: false, patternNote: 'Nominal RPKI-ROV steady state' },
  { hourLabel: '18Z', successRatePct: 97.8, invalidatedPrefixes: 3, recurringDip: false, patternNote: 'Minor transit peer ROA expiry notice' },
  { hourLabel: '19Z', successRatePct: 97.1, invalidatedPrefixes: 5, recurringDip: false, patternNote: 'Pre-window invalidation precursors detected' },
  { hourLabel: '20Z', successRatePct: 90.9, invalidatedPrefixes: 22, recurringDip: true, patternNote: 'Recurring 8h Window #3: Coordinated origin mismatch @ UAE-IX & DE-CIX' },
  { hourLabel: '21Z', successRatePct: 95.4, invalidatedPrefixes: 8, recurringDip: false, patternNote: 'Strict ROV reject dampening active' },
  { hourLabel: '22Z', successRatePct: 97.7, invalidatedPrefixes: 3, recurringDip: false, patternNote: 'Validation rate stabilizing above 97%' },
  { hourLabel: 'Now', successRatePct: 96.2, invalidatedPrefixes: 6, recurringDip: false, patternNote: 'Live RTR v1 validation window' },
];

export const RpkiBgpSecurityMonitorPanel: React.FC = () => {
  const [announcements, setAnnouncements] = useState<RpkiPrefixAnnouncement[]>(
    INITIAL_RPKI_ANNOUNCEMENTS
  );
  const [securityTimeline, setSecurityTimeline] = useState<SecurityTimelineEvent[]>(
    INITIAL_SECURITY_TIMELINE
  );
  const [timelineFilter, setTimelineFilter] = useState<'ALL' | 'INVALID' | 'UNKNOWN'>('ALL');
  const [expandedGeoIds, setExpandedGeoIds] = useState<string[]>(['rpki-inv-01', 'rpki-inv-02']);
  const [highlightedGeoId, setHighlightedGeoId] = useState<string | null>(null);
  const [simHijackCursor, setSimHijackCursor] = useState<number>(0);
  const [filterState, setFilterState] = useState<'ALL' | RoaState>('ALL');
  const [searchQuery, setSearchQuery] = useState<string>('');
  const [highContrastNoc, setHighContrastNoc] = useState<boolean>(false);
  const [activeOnlyFocus, setActiveOnlyFocus] = useState<boolean>(false);
  const [maxLengthAutoGuard, setMaxLengthAutoGuard] = useState<boolean>(false);
  const [showInvalidBars, setShowInvalidBars] = useState<boolean>(true);
  const [isStreaming, setIsStreaming] = useState<boolean>(true);
  const [rtrSerial, setRtrSerial] = useState<number>(48219);
  const [lastSyncZ, setLastSyncZ] = useState<string>(() => formatZuluTime());
  const [notice, setNotice] = useState<string | null>(null);
  const geoSectionRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!isStreaming) return;
    const timer = window.setInterval(() => {
      setRtrSerial((s) => s + 1);
      setLastSyncZ(formatZuluTime());
    }, 5000);
    return () => window.clearInterval(timer);
  }, [isStreaming]);

  const stats = useMemo(() => {
    const activeInvalid = announcements.filter(
      (a) => a.roaState === 'INVALID' && !a.droppedByRpkiPolicy
    ).length;
    const mitigatedInvalid = announcements.filter(
      (a) => a.roaState === 'INVALID' && a.droppedByRpkiPolicy
    ).length;
    const unknownCount = announcements.filter((a) => a.roaState === 'UNKNOWN').length;
    const validCount = announcements.filter((a) => a.roaState === 'VALID').length;

    const totalRibPrefixes = 942180;
    const validRib = 648420 + validCount * 120;
    const unknownRib = 293740 - (2 - unknownCount) * 80;
    const invalidRib = activeInvalid * 4 + 2;

    const roaRatioData = [
      { name: 'VALID ROA', value: validCount, color: '#10b981' },
      { name: 'UNKNOWN ROA', value: unknownCount, color: '#f59e0b' },
      { name: 'INVALID (Hijack)', value: activeInvalid, color: '#f43f5e' },
    ];

    const ixpBreakdown = [
      {
        ixp: 'DE-CIX',
        validPct: activeInvalid > 0 ? 74.2 : 76.8,
        invalidCount: announcements.filter(
          (a) => a.reporterIxp.includes('DE-CIX') && a.roaState === 'INVALID' && !a.droppedByRpkiPolicy
        ).length,
      },
      {
        ixp: 'France-IX',
        validPct: 79.4,
        invalidCount: announcements.filter(
          (a) =>
            a.reporterIxp.includes('France-IX') && a.roaState === 'INVALID' && !a.droppedByRpkiPolicy
        ).length,
      },
      {
        ixp: 'UAE-IX',
        validPct: 68.9,
        invalidCount: announcements.filter(
          (a) => a.reporterIxp.includes('UAE-IX') && a.roaState === 'INVALID' && !a.droppedByRpkiPolicy
        ).length,
      },
      {
        ixp: 'Equinix MB2',
        validPct: 71.5,
        invalidCount: announcements.filter(
          (a) => a.reporterIxp.includes('Mumbai') && a.roaState === 'INVALID' && !a.droppedByRpkiPolicy
        ).length,
      },
    ];

    return {
      activeInvalid,
      mitigatedInvalid,
      unknownCount,
      validCount,
      totalRibPrefixes,
      validRib,
      unknownRib,
      invalidRib,
      validPct: Number(((validRib / totalRibPrefixes) * 100).toFixed(1)),
      roaRatioData,
      ixpBreakdown,
    };
  }, [announcements]);

  const filteredAnnouncements = useMemo(() => {
    const q = searchQuery.trim().toLowerCase();
    return announcements.filter((a) => {
      if (filterState !== 'ALL' && a.roaState !== filterState) return false;
      if (activeOnlyFocus && (a.roaState !== 'INVALID' || a.droppedByRpkiPolicy)) return false;
      if (!q) return true;
      return (
        a.prefix.toLowerCase().includes(q) ||
        `as${a.observedOriginAsn}`.includes(q) ||
        String(a.observedOriginAsn).includes(q) ||
        a.originGeo.city.toLowerCase().includes(q) ||
        a.originGeo.country.toLowerCase().includes(q) ||
        a.reporterIxp.toLowerCase().includes(q)
      );
    });
  }, [announcements, filterState, activeOnlyFocus, searchQuery]);

  // 24-Hour ROA validation success trend dynamically coupled to live invalid/unknown posture + auto-guard state
  const historicalTrend24h = useMemo(() => {
    const guardBonus = maxLengthAutoGuard ? 1.4 : 0;
    const liveDropPenalty = stats.activeInvalid * 2.4 + stats.unknownCount * 0.45;
    const liveSuccessRate = Number(
      Math.max(87.2, Math.min(99.5, 98.9 - liveDropPenalty + guardBonus)).toFixed(1)
    );
    const liveInvalidCount = Math.max(0, stats.activeInvalid * 6 + 1 - (maxLengthAutoGuard ? 4 : 0));

    const series = BASE_24H_ROA_TREND.map((pt, idx) => {
      if (idx !== BASE_24H_ROA_TREND.length - 1) return pt;
      return {
        ...pt,
        successRatePct: liveSuccessRate,
        invalidatedPrefixes: liveInvalidCount,
        recurringDip: stats.activeInvalid >= 2 && !maxLengthAutoGuard,
        patternNote:
          stats.activeInvalid > 0
            ? maxLengthAutoGuard
              ? `Live window: MaxLength Auto-Guard dampening ${stats.activeInvalid} active INVALID alert${
                  stats.activeInvalid === 1 ? '' : 's'
                }`
              : `Live window: ${stats.activeInvalid} unmitigated INVALID BGP hijack alert${
                  stats.activeInvalid === 1 ? '' : 's'
                } depressing validation rate`
            : 'Live window: All invalid routes purged — ROA validation rate optimal',
      };
    });

    const mean24h = Number(
      (series.reduce((sum, p) => sum + p.successRatePct, 0) / series.length).toFixed(1)
    );
    const lowestPt = series.reduce((min, p) =>
      p.successRatePct < min.successRatePct ? p : min
    );
    const recurringWindows = series.filter((p) => p.recurringDip);

    return { series, mean24h, lowestPt, recurringWindows };
  }, [stats.activeInvalid, stats.unknownCount, maxLengthAutoGuard]);

  const invalidAlerts = useMemo(() => {
    const base = announcements.filter((a) => a.roaState === 'INVALID');
    return activeOnlyFocus ? base.filter((a) => !a.droppedByRpkiPolicy) : base;
  }, [announcements, activeOnlyFocus]);

  const filteredTimeline = useMemo(() => {
    if (timelineFilter === 'ALL') return securityTimeline;
    return securityTimeline.filter((e) => e.roaState === timelineFilter);
  }, [securityTimeline, timelineFilter]);

  const toggleGeoTrace = (id: string) => {
    setExpandedGeoIds((prev) =>
      prev.includes(id) ? prev.filter((item) => item !== id) : [...prev, id]
    );
    setHighlightedGeoId(id);
  };

  const focusGeoTrace = (id: string) => {
    setExpandedGeoIds((prev) => (prev.includes(id) ? prev : [...prev, id]));
    setHighlightedGeoId(id);
    geoSectionRef.current?.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
  };

  const handleToggleAllGeoMaps = () => {
    const allIds = invalidAlerts.map((a) => a.id);
    const allExpanded = allIds.length > 0 && allIds.every((id) => expandedGeoIds.includes(id));
    setExpandedGeoIds(allExpanded ? [] : allIds);
  };

  const handleSelectRecurringDip = (dip: RoaHourlyTrendPoint) => {
    const targetId =
      dip.hourLabel === '04Z'
        ? 'rpki-inv-02'
        : dip.hourLabel === '12Z'
        ? 'rpki-inv-01'
        : invalidAlerts[0]?.id;
    if (targetId) {
      focusGeoTrace(targetId);
    }
    setNotice(
      `Correlated ${dip.hourLabel} UTC recurring invalidation dip (${dip.successRatePct.toFixed(
        1
      )}% ROA Valid · ${dip.invalidatedPrefixes} invalidated prefixes) — ${dip.patternNote}`
    );
  };

  const handleExportForensicBrief = () => {
    const brief = {
      schema: 'AEGISCORE-RPKI-BGP-FORENSIC-BRIEF-V1',
      generatedAtUtc: new Date().toISOString(),
      rtrSerial,
      summary: {
        activeInvalidAlerts: stats.activeInvalid,
        mitigatedInvalidAlerts: stats.mitigatedInvalid,
        unknownRoaCount: stats.unknownCount,
        mean24hSuccessRatePct: historicalTrend24h.mean24h,
        lowest24hPoint: historicalTrend24h.lowestPt,
        maxLengthAutoGuardEnabled: maxLengthAutoGuard,
      },
      invalidOriginGeoTraces: announcements
        .filter((a) => a.roaState === 'INVALID')
        .map((a) => ({
          prefix: a.prefix,
          observedOriginAsn: a.observedOriginAsn,
          expectedRoaAsn: a.expectedRoaAsn,
          originCity: a.originGeo.city,
          originCountry: a.originGeo.country,
          coordinates: { lat: a.originGeo.lat, lon: a.originGeo.lon },
          reporterIxp: a.reporterIxp,
          droppedByRpkiPolicy: a.droppedByRpkiPolicy,
          detectedAtZ: a.detectedAtZ,
        })),
      trend24h: historicalTrend24h.series,
      securityTimeline,
    };
    const blob = new Blob([JSON.stringify(brief, null, 2)], { type: 'application/json' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = `aegiscore-rpki-bgp-forensic-brief-${new Date().toISOString().slice(0, 10)}.json`;
    a.click();
    URL.revokeObjectURL(url);
    setNotice(
      `[${formatZuluTime()}] Exported 24-hour RPKI ROA trend, Geo-Trace attribution coordinates, and Security Event Timeline JSON brief.`
    );
  };

  const handleDropInvalidPrefix = (id: string) => {
    const nowZ = formatZuluTime();
    const target = announcements.find((a) => a.id === id);
    setAnnouncements((prev) =>
      prev.map((a) => (a.id === id ? { ...a, droppedByRpkiPolicy: true } : a))
    );
    if (target) {
      setSecurityTimeline((prev) => [
        {
          id: `evt-drop-${Date.now()}`,
          timestampZ: nowZ,
          prefix: target.prefix,
          sourceAsn: target.observedOriginAsn,
          roaState: 'INVALID',
          eventAction: 'DROPPED',
          reporterIxp: target.reporterIxp,
          originCityCountry: `${target.originGeo.city}, ${target.originGeo.country}`,
          summary: `RPKI-ROV strict reject applied — rogue route from AS${target.observedOriginAsn} purged from FIB`,
          announcementId: target.id,
        },
        ...prev,
      ]);
      setNotice(
        `[${nowZ}] RPKI-ROV strict reject enforced for ${target.prefix} from AS${target.observedOriginAsn} (${target.originGeo.city}, ${target.originGeo.country}) — hijacked route purged from BGP RIB.`
      );
    }
  };

  const handleDropAllInvalids = () => {
    const nowZ = formatZuluTime();
    const openInvalidItems = announcements.filter(
      (a) => a.roaState === 'INVALID' && !a.droppedByRpkiPolicy
    );
    if (openInvalidItems.length === 0) return;
    setAnnouncements((prev) =>
      prev.map((a) => (a.roaState === 'INVALID' ? { ...a, droppedByRpkiPolicy: true } : a))
    );
    setSecurityTimeline((prev) => [
      ...openInvalidItems.map((item, idx) => ({
        id: `evt-drop-all-${Date.now()}-${idx}`,
        timestampZ: nowZ,
        prefix: item.prefix,
        sourceAsn: item.observedOriginAsn,
        roaState: 'INVALID' as const,
        eventAction: 'DROPPED' as const,
        reporterIxp: item.reporterIxp,
        originCityCountry: `${item.originGeo.city}, ${item.originGeo.country}`,
        summary: `Bulk RPKI-ROV reject executed — AS${item.observedOriginAsn} hijack purged`,
        announcementId: item.id,
      })),
      ...prev,
    ]);
    setNotice(
      `[${nowZ}] Applied strict RPKI-ROV reject policy across ${openInvalidItems.length} invalid BGP announcement${
        openInvalidItems.length === 1 ? '' : 's'
      } — zero unauthenticated hijack routes active in FIB.`
    );
  };

  const handlePublishRoa = (id: string) => {
    const nowZ = formatZuluTime();
    const target = announcements.find((a) => a.id === id);
    setAnnouncements((prev) =>
      prev.map((a) =>
        a.id === id
          ? {
              ...a,
              roaState: 'VALID',
              expectedRoaAsn: a.observedOriginAsn,
              roaMaxLength: Number(a.prefix.split('/')[1] || 24),
              hijackIndicator: `Signed RPKI ROA published to ${a.rir} repository and verified at ${nowZ}`,
              detectedAtZ: nowZ,
            }
          : a
      )
    );
    if (target) {
      setSecurityTimeline((prev) => [
        {
          id: `evt-roa-${Date.now()}`,
          timestampZ: nowZ,
          prefix: target.prefix,
          sourceAsn: target.observedOriginAsn,
          roaState: 'UNKNOWN',
          eventAction: 'ROA_SIGNED',
          reporterIxp: target.reporterIxp,
          originCityCountry: `${target.originGeo.city}, ${target.originGeo.country}`,
          summary: `Published signed ${target.rir} ROA for AS${target.observedOriginAsn} — transitioned UNKNOWN to VALID`,
          announcementId: target.id,
        },
        ...prev,
      ]);
      setNotice(
        `[${nowZ}] Published signed RPKI ROA for ${target.prefix} (AS${target.observedOriginAsn}) via ${target.rir} — prefix transitioned from UNKNOWN to VALID.`
      );
    }
  };

  const handleSimulateHijack = () => {
    const nowZ = formatZuluTime();
    const template = SIMULATED_HIJACK_ORIGINS[simHijackCursor % SIMULATED_HIJACK_ORIGINS.length];
    const newId = `rpki-hijack-${Date.now()}`;
    setSimHijackCursor((c) => c + 1);

    const hijack: RpkiPrefixAnnouncement = {
      id: newId,
      prefix: template.prefix,
      observedOriginAsn: template.asn,
      expectedRoaAsn: template.expectedAsn,
      roaMaxLength: template.maxLen,
      reporterIxp: template.ixp,
      rir: template.rir,
      roaState: 'INVALID',
      hijackIndicator: `ACTIVE BGP HIJACK ALERT: Rogue /24 sub-prefix announced by AS${template.asn} originating from ${template.geo.city}, ${template.geo.country} (ROA authorizes AS${template.expectedAsn} maxLength /${template.maxLen})`,
      droppedByRpkiPolicy: false,
      detectedAtZ: nowZ,
      originGeo: template.geo,
    };
    setAnnouncements((prev) => [hijack, ...prev]);
    setExpandedGeoIds((prev) => [newId, ...prev]);
    setHighlightedGeoId(newId);
    setSecurityTimeline((prev) => [
      {
        id: `evt-hijack-${Date.now()}`,
        timestampZ: nowZ,
        prefix: hijack.prefix,
        sourceAsn: hijack.observedOriginAsn,
        roaState: 'INVALID',
        eventAction: 'DETECTED',
        reporterIxp: hijack.reporterIxp,
        originCityCountry: `${hijack.originGeo.city}, ${hijack.originGeo.country}`,
        summary: `Active /24 sub-prefix hijack originating in ${hijack.originGeo.city}, ${hijack.originGeo.country} targeting AS${hijack.expectedRoaAsn}`,
        announcementId: newId,
      },
      ...prev,
    ]);
    setFilterState('ALL');
    setNotice(
      `[${nowZ}] BGP Hijack Detected: INVALID origin AS${hijack.observedOriginAsn} (${hijack.originGeo.city}, ${hijack.originGeo.country}) announced ${hijack.prefix} at ${hijack.reporterIxp} — enforce RPKI-ROV reject immediately.`
    );
  };

  return (
    <section
      aria-label="RPKI BGP Security Monitor"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-5"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-center justify-between gap-4 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span
              className={
                stats.activeInvalid > 0
                  ? 'text-rose-300 font-semibold'
                  : 'text-emerald-300 font-semibold'
              }
            >
              {stats.activeInvalid > 0
                ? `${stats.activeInvalid} Active RPKI INVALID Hijack Alert${
                    stats.activeInvalid === 1 ? '' : 's'
                  }`
                : 'Zero Active RPKI INVALID Routes in RIB'}
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-amber-300">
              {stats.unknownCount} Unknown ROA Alerts
            </span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums text-cyan-300">Routinator RTR v1 #{rtrSerial}</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Synced {lastSyncZ}</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            {stats.activeInvalid > 0 ? (
              <ShieldAlert className="w-4 h-4 text-rose-400 shrink-0" />
            ) : (
              <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            )}
            <span>
              RPKI BGP Security Monitor — Real-Time ROA Validation &amp; Prefix Hijack Detection
            </span>
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={() => setHighContrastNoc((prev) => !prev)}
            aria-pressed={highContrastNoc}
            title="Switch D3 trend line and Geo-Trace maps to High-Contrast NOC display palette"
            className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
              highContrastNoc
                ? 'bg-amber-400 border-amber-300 text-slate-950 font-bold'
                : 'bg-slate-950 hover:bg-slate-800 border-slate-800 text-slate-300'
            }`}
          >
            <Contrast className="w-3.5 h-3.5" />
            <span>{highContrastNoc ? 'High-Contrast NOC' : 'NOC Contrast'}</span>
          </button>

          <button
            type="button"
            onClick={() => setIsStreaming((prev) => !prev)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-800 text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            {isStreaming ? (
              <>
                <Pause className="w-3 h-3 text-cyan-400" />
                <span>RTR Live</span>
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
            onClick={handleSimulateHijack}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-rose-950/40 border border-slate-700 hover:border-rose-600/60 text-amber-200 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Zap className="w-3 h-3 text-amber-400" />
            <span>Simulate BGP Hijack</span>
          </button>

          <button
            type="button"
            onClick={handleExportForensicBrief}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 transition-colors cursor-pointer whitespace-nowrap"
          >
            <Download className="w-3 h-3" />
            <span>24h Brief</span>
          </button>

          {stats.activeInvalid > 0 && (
            <button
              type="button"
              onClick={handleDropAllInvalids}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold transition-colors cursor-pointer whitespace-nowrap"
            >
              <Ban className="w-3.5 h-3.5" />
              <span>Drop All Invalid ({stats.activeInvalid})</span>
            </button>
          )}
        </div>
      </div>

      {/* Visual Graphics Row: Bespoke RPKI Perimeter Illustration + Interactive SVG Trust-Chain Pipeline */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-5 relative rounded-xl overflow-hidden border border-slate-800 bg-slate-950 min-h-[168px]">
          <img
            src={rpkiBgpShieldGraphic}
            alt="Global BGP cryptographic origin validation graphic showing emerald verified routing arcs passing through a hexagonal trust validator while crimson hijack trajectories deflect at the perimeter"
            referrerPolicy="no-referrer"
            className="w-full h-full object-cover object-center opacity-85"
          />
          <div className="absolute inset-0 bg-gradient-to-t from-slate-950/95 via-slate-950/35 to-slate-950/30 pointer-events-none" />
          <div className="absolute bottom-3.5 left-4 right-4 flex items-end justify-between gap-2">
            <div>
              <div className="text-[10.5px] font-mono text-emerald-400 font-semibold">
                RFC 6811 / RFC 8210 Cryptographic Origin Shield
              </div>
              <div className="text-xs font-bold text-slate-100 mt-0.5">
                Autonomous BGP Hijack &amp; Sub-Prefix Leak Deflection
              </div>
            </div>
            <div className="text-right font-mono text-[10.5px] tabular-nums shrink-0">
              <div className={stats.activeInvalid > 0 ? 'text-rose-300 font-bold' : 'text-emerald-300 font-bold'}>
                {stats.activeInvalid > 0 ? `${stats.activeInvalid} HIJACK ALERT` : 'PERIMETER CLEAR'}
              </div>
              <div className="text-slate-400">5/5 RIR TALs</div>
            </div>
          </div>
        </div>

        {/* Interactive SVG RPKI Trust-Chain & ROV Enforcement Pipeline Graphic */}
        <div className="xl:col-span-7 p-4 rounded-xl bg-slate-950/80 border border-slate-800 flex flex-col justify-between gap-2">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-200 font-semibold">
              Live RPKI-ROV Cryptographic Validation Pipeline
            </span>
            <span className="text-cyan-300 tabular-nums">
              {stats.validRib.toLocaleString()} Signed Prefixes · RTR #{rtrSerial}
            </span>
          </div>

          <svg
            viewBox="0 0 620 122"
            className="w-full h-28 block"
            role="img"
            aria-label="RPKI Route Origin Validation flow from 5 RIR Trust Anchors through Routinator RTR Cache to BGP Edge Policy verdicts"
          >
            {/* Connector Lines */}
            <path d="M 122 61 L 176 61" stroke="#38bdf8" strokeWidth="2" />
            <path d="M 304 61 L 358 61" stroke="#38bdf8" strokeWidth="2" />
            <path d="M 468 50 C 495 50, 495 22, 518 22" fill="none" stroke="#10b981" strokeWidth="2" />
            <path d="M 468 61 L 518 61" fill="none" stroke="#f59e0b" strokeWidth="2" strokeDasharray="4 3" />
            <path
              d="M 468 72 C 495 72, 495 100, 518 100"
              fill="none"
              stroke="#f43f5e"
              strokeWidth={stats.activeInvalid > 0 ? '2.5' : '1.5'}
            />

            {/* Stage 1: 5 RIR Trust Anchors */}
            <rect x="4" y="29" width="118" height="64" rx="7" fill="#0f172a" stroke="#334155" />
            <text x="63" y="51" textAnchor="middle" fill="#38bdf8" fontSize="9.5" fontFamily="monospace" fontWeight="700">
              5 RIR TALs
            </text>
            <text x="63" y="66" textAnchor="middle" fill="#e2e8f0" fontSize="9" fontFamily="monospace">
              RIPE · APNIC · ARIN
            </text>
            <text x="63" y="80" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">
              Signed X.509 ROAs
            </text>

            {/* Stage 2: Routinator RTR Validator */}
            <rect x="176" y="29" width="128" height="64" rx="7" fill="#0f172a" stroke="#0891b2" />
            <text x="240" y="51" textAnchor="middle" fill="#22d3ee" fontSize="9.5" fontFamily="monospace" fontWeight="700">
              ROUTINATOR RTR
            </text>
            <text x="240" y="66" textAnchor="middle" fill="#e2e8f0" fontSize="9" fontFamily="monospace">
              VRP Cache Sync
            </text>
            <text x="240" y="80" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">
              Serial #{rtrSerial}
            </text>

            {/* Stage 3: Edge BGP-ROV Engine */}
            <rect x="358" y="29" width="110" height="64" rx="7" fill="#0f172a" stroke="#10b981" />
            <text x="413" y="51" textAnchor="middle" fill="#34d399" fontSize="9.5" fontFamily="monospace" fontWeight="700">
              BGP-ROV EDGE
            </text>
            <text x="413" y="66" textAnchor="middle" fill="#e2e8f0" fontSize="9" fontFamily="monospace">
              AS65100 Policy
            </text>
            <text x="413" y="80" textAnchor="middle" fill="#94a3b8" fontSize="8.5" fontFamily="monospace">
              Strict Reject
            </text>

            {/* Outcome 1: VALID */}
            <rect x="518" y="7" width="98" height="30" rx="5" fill="#064e3b" fillOpacity="0.45" stroke="#10b981" />
            <text x="567" y="20" textAnchor="middle" fill="#6ee7b7" fontSize="9" fontFamily="monospace" fontWeight="700">
              VALID ({stats.validCount})
            </text>
            <text x="567" y="31" textAnchor="middle" fill="#cbd5e1" fontSize="8" fontFamily="monospace">
              Install FIB
            </text>

            {/* Outcome 2: UNKNOWN */}
            <rect x="518" y="46" width="98" height="30" rx="5" fill="#78350f" fillOpacity="0.45" stroke="#f59e0b" />
            <text x="567" y="59" textAnchor="middle" fill="#fcd34d" fontSize="9" fontFamily="monospace" fontWeight="700">
              UNKNOWN ({stats.unknownCount})
            </text>
            <text x="567" y="70" textAnchor="middle" fill="#cbd5e1" fontSize="8" fontFamily="monospace">
              Local-Pref 80
            </text>

            {/* Outcome 3: INVALID */}
            <rect x="518" y="85" width="98" height="30" rx="5" fill="#881337" fillOpacity="0.55" stroke="#f43f5e" />
            <text x="567" y="98" textAnchor="middle" fill="#fda4af" fontSize="9" fontFamily="monospace" fontWeight="700">
              INVALID ({stats.activeInvalid})
            </text>
            <text x="567" y="109" textAnchor="middle" fill="#fecdd3" fontSize="8" fontFamily="monospace">
              {stats.activeInvalid > 0 ? 'HIJACK ALERT' : 'ALL DROPPED'}
            </text>
          </svg>
        </div>
      </div>

      {notice && (
        <div className="rounded-lg bg-slate-950 border border-slate-800 px-3.5 py-2 text-xs font-mono text-cyan-200 flex items-center justify-between gap-2">
          <span className="flex items-center gap-2">
            {stats.activeInvalid > 0 ? (
              <AlertTriangle className="w-4 h-4 text-rose-400 shrink-0" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            )}
            <span>{notice}</span>
          </span>
          <button
            type="button"
            onClick={() => setNotice(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 cursor-pointer shrink-0"
          >
            Dismiss
          </button>
        </div>
      )}

      {/* Charts Row: ROA Verdict Ratio Donut (4 cols) + IXP Coverage BarChart (5 cols) + KPI Column (3 cols) */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-4">
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/70 border border-slate-800 flex flex-col justify-between">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-200 font-semibold">Live Announcement Verdicts</span>
            <span className="text-slate-400 tabular-nums">{announcements.length} Tracked</span>
          </div>
          <div className="relative h-36 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={stats.roaRatioData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="52%"
                  innerRadius="54%"
                  outerRadius="82%"
                  paddingAngle={3}
                  stroke="none"
                >
                  {stats.roaRatioData.map((entry) => (
                    <Cell key={entry.name} fill={entry.color} />
                  ))}
                </Pie>
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#e2e8f0',
                  }}
                />
              </PieChart>
            </ResponsiveContainer>
            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-base font-bold font-mono tabular-nums text-slate-100">
                {stats.validPct}%
              </span>
              <span className="text-[9.5px] font-mono text-slate-400">RIB Signed</span>
            </div>
          </div>
          <div className="flex items-center justify-between text-[10.5px] font-mono pt-1 border-t border-slate-800/80">
            <span className="text-emerald-300 tabular-nums">Valid: {stats.validCount}</span>
            <span className="text-amber-300 tabular-nums">Unknown: {stats.unknownCount}</span>
            <span className="text-rose-300 tabular-nums">Invalid: {stats.activeInvalid}</span>
          </div>
        </div>

        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-2.5">
          <div className="flex items-center justify-between text-[11px] font-mono">
            <span className="text-slate-200 font-semibold">
              ROA Valid Coverage (%) by Peering Exchange
            </span>
            <span className="text-emerald-400">ROV Enforced</span>
          </div>

          <div className="h-40 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={stats.ixpBreakdown}
                margin={{ top: 6, right: 12, left: -16, bottom: 0 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" />
                <XAxis
                  dataKey="ixp"
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                />
                <YAxis
                  domain={[0, 100]}
                  tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                  unit="%"
                />
                <Tooltip
                  contentStyle={{
                    backgroundColor: '#020617',
                    borderColor: '#1e293b',
                    borderRadius: '6px',
                    fontSize: '11px',
                    fontFamily: 'monospace',
                    color: '#e2e8f0',
                  }}
                  formatter={(value) => [`${Number(value ?? 0).toFixed(1)}%`, 'ROA Valid Share']}
                />
                <Bar dataKey="validPct" radius={[4, 4, 0, 0]} barSize={28}>
                  {stats.ixpBreakdown.map((entry) => (
                    <Cell
                      key={entry.ixp}
                      fill={entry.invalidCount > 0 ? '#f59e0b' : '#10b981'}
                    />
                  ))}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>

        <div className="xl:col-span-3 grid grid-cols-2 xl:grid-cols-1 gap-3 font-mono tabular-nums">
          <div className="p-3.5 rounded-lg bg-slate-950 border border-rose-800/60 flex flex-col justify-center">
            <div className="text-[10.5px] text-slate-400 font-sans">
              INVALID Hijack Alerts
            </div>
            <div
              className={`text-xl font-bold mt-0.5 ${
                stats.activeInvalid > 0 ? 'text-rose-400' : 'text-emerald-400'
              }`}
            >
              {stats.activeInvalid} Active
            </div>
            <div className="text-[10.5px] text-slate-400 mt-0.5">
              {stats.mitigatedInvalid} dropped via ROV reject
            </div>
          </div>

          <div className="p-3.5 rounded-lg bg-slate-950 border border-slate-800 flex flex-col justify-center">
            <div className="text-[10.5px] text-slate-400 font-sans">
              Global Signed RIB Prefixes
            </div>
            <div className="text-xl font-bold text-emerald-400 mt-0.5">
              {stats.validRib.toLocaleString()}
            </div>
            <div className="text-[10.5px] text-slate-400 mt-0.5">
              {stats.unknownCount} unauthenticated UNKNOWN
            </div>
          </div>
        </div>
      </div>

      {/* 24-Hour Historical ROA Validation Success Rate Trend Line (D3.js) */}
      <RpkiRoaTrendD3
        series={historicalTrend24h.series}
        mean24h={historicalTrend24h.mean24h}
        lowestPt={historicalTrend24h.lowestPt}
        recurringCount={historicalTrend24h.recurringWindows.length}
        highContrast={highContrastNoc}
        showInvalidBars={showInvalidBars}
        onToggleInvalidBars={() => setShowInvalidBars((prev) => !prev)}
        onSelectRecurringDip={handleSelectRecurringDip}
      />

      {/* Actionable SOC Visibility & Recurring Pattern Hardening Strip */}
      <div className="p-3.5 rounded-lg bg-slate-950/80 border border-slate-800 flex flex-col lg:flex-row lg:items-center justify-between gap-3">
        <div className="space-y-0.5">
          <div className="text-[11px] font-mono text-cyan-300 font-semibold">
            SOC Visibility &amp; Pattern Mitigation Recommendations
          </div>
          <p className="text-xs text-slate-300 leading-relaxed">
            {stats.activeInvalid > 0
              ? `Recurring 8h sub-prefix leaks detected at 04Z, 12Z, and 20Z. Enable MaxLength Auto-Guard or isolate active INVALID Geo-Trace alerts to reduce alert fatigue.`
              : `All active INVALID announcements are dropped. Keep MaxLength Auto-Guard active to pre-dampen the next 8-hour recurring window.`}
          </p>
        </div>
        <div className="flex flex-wrap items-center gap-2 font-mono text-[11px] shrink-0">
          <button
            type="button"
            onClick={() => {
              setMaxLengthAutoGuard((prev) => {
                const next = !prev;
                setNotice(
                  next
                    ? `[${formatZuluTime()}] Enabled RPKI MaxLength Auto-Guard for recurring 04Z / 12Z / 20Z invalidation windows at DE-CIX & UAE-IX.`
                    : `[${formatZuluTime()}] Disabled RPKI MaxLength Auto-Guard — reverting to standard ROV observation.`
                );
                return next;
              });
            }}
            className={`px-2.5 py-1.5 rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
              maxLengthAutoGuard
                ? 'bg-emerald-950/70 border-emerald-700 text-emerald-300 font-semibold'
                : 'bg-slate-900 border-slate-700 text-slate-200 hover:border-emerald-700'
            }`}
          >
            {maxLengthAutoGuard ? '8h MaxLength Auto-Guard: Active' : 'Enable 8h MaxLength Auto-Guard'}
          </button>

          <button
            type="button"
            onClick={() => setActiveOnlyFocus((prev) => !prev)}
            className={`inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md border transition-colors cursor-pointer whitespace-nowrap ${
              activeOnlyFocus
                ? 'bg-cyan-950/70 border-cyan-600 text-cyan-200 font-semibold'
                : 'bg-slate-900 border-slate-700 text-slate-300 hover:text-slate-100'
            }`}
          >
            <Filter className="w-3 h-3" />
            <span>{activeOnlyFocus ? 'Calm Focus: Active Hijacks Only' : 'Calm Focus: Active Only'}</span>
          </button>
        </div>
      </div>

      {/* Invalid ROA Geo-Trace Alert Cards (Embedded Map Snippets) + Chronological Security Event Timeline */}
      <div
        ref={geoSectionRef}
        className="grid grid-cols-1 xl:grid-cols-12 gap-4 items-start"
      >
        {/* Left (7 cols): Invalid ROA Alert Cards with Geo-Trace Icon & Embedded Map Snippet */}
        <div className="xl:col-span-7 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
            <div>
              <div className="text-[11px] font-mono text-rose-300 font-semibold">
                {stats.activeInvalid > 0
                  ? `${stats.activeInvalid} Active Origin Hijack Trace${
                      stats.activeInvalid === 1 ? '' : 's'
                    }`
                  : 'All Traced Invalid Prefixes Mitigated'}
                <span className="text-slate-500 font-normal"> · </span>
                <span className="text-slate-400 font-normal">
                  Natural Earth Cartographic Origin Pinning
                </span>
              </div>
              <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5 mt-0.5">
                <Crosshair className="w-3.5 h-3.5 text-rose-400 shrink-0" />
                <span>Invalid ROA Alerts — Geo-Trace Origin Attribution</span>
              </h3>
            </div>
            <div className="flex items-center gap-2 font-mono text-[10.5px]">
              <button
                type="button"
                onClick={handleToggleAllGeoMaps}
                className="px-2 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-slate-300 transition-colors cursor-pointer whitespace-nowrap"
              >
                {invalidAlerts.length > 0 &&
                invalidAlerts.every((a) => expandedGeoIds.includes(a.id))
                  ? 'Collapse Maps'
                  : 'Expand All Maps'}
              </button>
              <span className="text-slate-400 tabular-nums">
                {invalidAlerts.length} Invalid Alert{invalidAlerts.length === 1 ? '' : 's'}
              </span>
            </div>
          </div>

          {invalidAlerts.length === 0 ? (
            <div className="rounded-lg border border-emerald-800/60 bg-emerald-950/20 p-5 text-center space-y-1.5 font-mono">
              <div className="text-xs font-bold text-emerald-300">
                Zero Unmitigated INVALID ROA Hijacks
              </div>
              <p className="text-[11px] text-slate-400 font-sans">
                All detected invalid BGP announcements have been dropped by RPKI-ROV. Disable Calm Focus to review mitigated Geo-Trace records or simulate a new hijack event.
              </p>
            </div>
          ) : (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
              {invalidAlerts.map((alert) => {
                const isMapOpen = expandedGeoIds.includes(alert.id);
                const isHighlighted = highlightedGeoId === alert.id;
                return (
                  <div
                    key={alert.id}
                    className={`rounded-lg p-3 border transition-colors space-y-2.5 ${
                      alert.droppedByRpkiPolicy
                        ? 'bg-slate-900/60 border-slate-800'
                        : isHighlighted
                        ? highContrastNoc
                          ? 'bg-black border-rose-400 ring-1 ring-rose-400/70'
                          : 'bg-rose-950/25 border-rose-500/80'
                        : highContrastNoc
                        ? 'bg-black border-rose-500/80'
                        : 'bg-rose-950/15 border-rose-800/60'
                    }`}
                  >
                    <div className="flex items-start justify-between gap-2">
                      <div className="min-w-0">
                        <div className="flex items-center gap-1.5 font-mono text-xs font-bold text-slate-100">
                          <Globe2
                            className={`w-3.5 h-3.5 shrink-0 ${
                              alert.droppedByRpkiPolicy ? 'text-slate-400' : 'text-rose-400'
                            }`}
                          />
                          <span className="truncate">{alert.prefix}</span>
                        </div>
                        <div className="text-[10.5px] font-mono text-slate-400 mt-0.5 tabular-nums">
                          Source{' '}
                          <span
                            className={
                              alert.droppedByRpkiPolicy
                                ? 'text-slate-300 font-semibold'
                                : 'text-rose-300 font-bold'
                            }
                          >
                            AS{alert.observedOriginAsn}
                          </span>{' '}
                          ·{' '}
                          <span className="text-slate-100 font-semibold">
                            {alert.originGeo.city}, {alert.originGeo.country}
                          </span>
                        </div>
                      </div>

                      <button
                        type="button"
                        onClick={() => toggleGeoTrace(alert.id)}
                        aria-expanded={isMapOpen}
                        title="Toggle Geo-Trace embedded origin map"
                        className={`inline-flex items-center gap-1 px-2 py-1 rounded text-[10.5px] font-mono border transition-colors cursor-pointer whitespace-nowrap shrink-0 ${
                          isMapOpen
                            ? 'bg-rose-500/20 border-rose-500/70 text-rose-200 font-semibold'
                            : 'bg-slate-950 border-slate-700 text-slate-300 hover:border-rose-500/60'
                        }`}
                      >
                        <MapPin className="w-3 h-3 text-rose-400 shrink-0" />
                        <span>Geo-Trace</span>
                      </button>
                    </div>

                    {isMapOpen && (
                      <GeoTraceMapSnippet
                        geo={alert.originGeo}
                        asn={alert.observedOriginAsn}
                        dropped={alert.droppedByRpkiPolicy}
                        highContrast={highContrastNoc}
                      />
                    )}

                    <div className="flex items-center justify-between gap-2 pt-1 text-[10.5px] font-mono">
                      <span className="text-slate-400 truncate">
                        {alert.reporterIxp} · {alert.detectedAtZ}
                      </span>
                      {!alert.droppedByRpkiPolicy ? (
                        <button
                          type="button"
                          onClick={() => handleDropInvalidPrefix(alert.id)}
                          className="inline-flex items-center gap-1 px-2 py-1 rounded bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold transition-colors cursor-pointer whitespace-nowrap shrink-0"
                        >
                          <Ban className="w-3 h-3" />
                          <span>Drop</span>
                        </button>
                      ) : (
                        <span className="text-emerald-400 font-semibold whitespace-nowrap shrink-0">
                          ROV Dropped
                        </span>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>
          )}
        </div>

        {/* Right (5 cols): Chronological Security Event Timeline for Forensic Auditing */}
        <div className="xl:col-span-5 p-4 rounded-lg bg-slate-950/70 border border-slate-800 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
            <div>
              <div className="text-[11px] font-mono text-slate-400">
                Forensic Audit Trail · Chronological Invalid &amp; Unknown Events
              </div>
              <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5 mt-0.5">
                <Clock className="w-3.5 h-3.5 text-cyan-400 shrink-0" />
                <span>Security Event Timeline</span>
              </h3>
            </div>

            <div
              role="group"
              aria-label="Filter security event timeline by ROA status"
              className="inline-flex items-center gap-0.5 p-0.5 rounded bg-slate-900 border border-slate-800 font-mono text-[10px]"
            >
              {(['ALL', 'INVALID', 'UNKNOWN'] as const).map((tab) => (
                <button
                  key={tab}
                  type="button"
                  onClick={() => setTimelineFilter(tab)}
                  className={`px-2 py-0.5 rounded transition-colors cursor-pointer whitespace-nowrap ${
                    timelineFilter === tab
                      ? 'bg-slate-800 text-cyan-200 font-semibold'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab === 'ALL' ? 'All' : tab}
                </button>
              ))}
            </div>
          </div>

          <ol className="relative space-y-3 max-h-[340px] overflow-y-auto pr-1">
            {filteredTimeline.map((evt, idx) => {
              const isInvalid = evt.roaState === 'INVALID';
              const isResolved = evt.eventAction === 'DROPPED' || evt.eventAction === 'ROA_SIGNED';
              return (
                <li
                  key={evt.id}
                  className="relative pl-5 pb-3 border-b border-slate-800/70 last:border-b-0 last:pb-0"
                >
                  {/* Vertical hairline connector */}
                  {idx < filteredTimeline.length - 1 && (
                    <span
                      aria-hidden="true"
                      className="absolute left-[5px] top-3 bottom-[-12px] w-px bg-slate-800"
                    />
                  )}
                  {/* Timeline node marker */}
                  <span
                    aria-hidden="true"
                    className={`absolute left-0 top-1.5 w-2.5 h-2.5 rounded-full border ${
                      isResolved
                        ? 'bg-emerald-500/30 border-emerald-400'
                        : isInvalid
                        ? 'bg-rose-500 border-rose-300'
                        : 'bg-amber-400 border-amber-200'
                    }`}
                  />

                  <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[10.5px]">
                    <div className="flex items-center gap-1.5 tabular-nums">
                      <span className="text-cyan-300 font-semibold">{evt.timestampZ}</span>
                      <span aria-hidden="true" className="text-slate-600">
                        ·
                      </span>
                      <span
                        className={
                          isResolved
                            ? 'text-emerald-300 font-semibold'
                            : isInvalid
                            ? 'text-rose-400 font-bold'
                            : 'text-amber-300 font-semibold'
                        }
                      >
                        {evt.eventAction === 'DROPPED'
                          ? 'INVALID · DROPPED'
                          : evt.eventAction === 'ROA_SIGNED'
                          ? 'UNKNOWN · ROA SIGNED'
                          : evt.roaState}
                      </span>
                    </div>

                    <div className="flex items-center gap-2">
                      <span className="text-slate-300 font-semibold tabular-nums">
                        AS{evt.sourceAsn}
                      </span>
                      {isInvalid && (
                        <button
                          type="button"
                          onClick={() => focusGeoTrace(evt.announcementId)}
                          title={`Locate ${evt.originCityCountry} on Geo-Trace map`}
                          className="inline-flex items-center gap-0.5 text-[10px] text-rose-300 hover:text-rose-200 cursor-pointer"
                        >
                          <MapPin className="w-3 h-3" />
                          <span>Trace</span>
                        </button>
                      )}
                    </div>
                  </div>

                  <div className="mt-1 font-mono text-[11px] text-slate-100 flex flex-wrap items-center gap-1.5">
                    <span className="font-bold">{evt.prefix}</span>
                    <span aria-hidden="true" className="text-slate-600">
                      ·
                    </span>
                    <span className="text-slate-400">{evt.originCityCountry}</span>
                    <span aria-hidden="true" className="text-slate-600">
                      ·
                    </span>
                    <span className="text-slate-400">{evt.reporterIxp}</span>
                  </div>

                  <p className="mt-0.5 text-[11px] text-slate-400 leading-snug">{evt.summary}</p>
                </li>
              );
            })}
          </ol>
        </div>
      </div>

      {/* Filter Bar + Real-Time ROA Validation Table */}
      <div className="space-y-3">
        <div className="flex flex-col md:flex-row md:items-center justify-between gap-2.5">
          <div
            role="group"
            aria-label="Filter BGP announcements by RPKI ROA validation status"
            className="inline-flex items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px] self-start"
          >
            {(
              [
                { id: 'ALL', label: `All (${announcements.length})` },
                { id: 'INVALID', label: `INVALID Alerts (${stats.activeInvalid})` },
                { id: 'UNKNOWN', label: `UNKNOWN (${stats.unknownCount})` },
                { id: 'VALID', label: `VALID (${stats.validCount})` },
              ] as const
            ).map((tab) => (
              <button
                key={tab.id}
                type="button"
                onClick={() => setFilterState(tab.id)}
                className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
                  filterState === tab.id
                    ? 'bg-slate-800 text-cyan-200 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {tab.label}
              </button>
            ))}
          </div>

          <div className="flex flex-wrap items-center gap-2.5">
            <div className="relative">
              <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2 pointer-events-none" />
              <input
                type="text"
                value={searchQuery}
                onChange={(e) => setSearchQuery(e.target.value)}
                placeholder="Search prefix, ASN, city, country…"
                aria-label="Search RPKI prefix announcements"
                className="pl-8 pr-3 py-1 rounded-md bg-slate-950 border border-slate-800 focus:border-cyan-500 focus:outline-none text-[11px] font-mono text-slate-100 placeholder:text-slate-500 w-56"
              />
            </div>
            <span className="text-[11px] font-mono text-slate-400">
              RPKI-ROV Policy: Drop INVALID · Deprioritize UNKNOWN
            </span>
          </div>
        </div>

        <div className="overflow-x-auto rounded-lg border border-slate-800 bg-slate-950/60">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 font-mono text-[10.5px] uppercase text-slate-400 bg-slate-950">
                <th className="py-2.5 px-3 font-semibold">Prefix / IXP Reporter</th>
                <th className="py-2.5 px-3 font-semibold">Observed vs. ROA Origin</th>
                <th className="py-2.5 px-3 font-semibold">Hijack / Validation Diagnostic</th>
                <th className="py-2.5 px-3 font-semibold text-right">ROA Verdict</th>
                <th className="py-2.5 px-3 font-semibold text-right">Mitigation</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredAnnouncements.length === 0 ? (
                <tr>
                  <td colSpan={5} className="py-8 px-4 text-center font-mono text-xs text-slate-400">
                    <div className="space-y-2">
                      <div>No RPKI BGP announcements match your active search or filter criteria.</div>
                      <button
                        type="button"
                        onClick={() => {
                          setFilterState('ALL');
                          setSearchQuery('');
                          setActiveOnlyFocus(false);
                        }}
                        className="px-3 py-1 rounded bg-slate-900 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-[11px] cursor-pointer"
                      >
                        Reset Filters
                      </button>
                    </div>
                  </td>
                </tr>
              ) : (
                filteredAnnouncements.map((item) => {
                const isActiveInvalid = item.roaState === 'INVALID' && !item.droppedByRpkiPolicy;
                return (
                  <tr
                    key={item.id}
                    className={
                      isActiveInvalid
                        ? 'bg-rose-950/20 hover:bg-rose-950/30 transition-colors'
                        : item.roaState === 'UNKNOWN'
                        ? 'bg-amber-950/15 hover:bg-amber-950/25 transition-colors'
                        : 'hover:bg-slate-900/60 transition-colors'
                    }
                  >
                    <td className="py-2.5 px-3 font-mono align-top whitespace-nowrap">
                      <div className="font-bold text-slate-100">{item.prefix}</div>
                      <div className="text-[10.5px] text-slate-400">
                        {item.reporterIxp} · {item.rir}
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5">
                        Origin: {item.originGeo.city}, {item.originGeo.country}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-[11px] align-top whitespace-nowrap tabular-nums">
                      <div className={isActiveInvalid ? 'text-rose-300 font-bold' : 'text-slate-200'}>
                        Observed: AS{item.observedOriginAsn}
                      </div>
                      <div className="text-slate-400">
                        {item.expectedRoaAsn !== null
                          ? `ROA: AS${item.expectedRoaAsn} (Max /${item.roaMaxLength})`
                          : 'ROA: None Published'}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 text-slate-300 align-top leading-relaxed max-w-md">
                      {item.hijackIndicator}
                    </td>
                    <td className="py-2.5 px-3 font-mono text-right align-top whitespace-nowrap">
                      {item.roaState === 'INVALID' ? (
                        item.droppedByRpkiPolicy ? (
                          <span className="inline-flex items-center gap-1 text-slate-400 font-semibold">
                            <Ban className="w-3.5 h-3.5 text-rose-400" />
                            <span>INVALID · DROPPED</span>
                          </span>
                        ) : (
                          <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                            <ShieldAlert className="w-3.5 h-3.5" />
                            <span>INVALID · HIJACK</span>
                          </span>
                        )
                      ) : item.roaState === 'UNKNOWN' ? (
                        <span className="inline-flex items-center gap-1 text-amber-300 font-semibold">
                          <AlertTriangle className="w-3.5 h-3.5" />
                          <span>UNKNOWN ROA</span>
                        </span>
                      ) : (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-semibold">
                          <CheckCircle2 className="w-3.5 h-3.5" />
                          <span>VALID ROA</span>
                        </span>
                      )}
                      <div className="text-[10px] text-slate-500 tabular-nums mt-0.5">
                        {item.detectedAtZ}
                      </div>
                    </td>
                    <td className="py-2.5 px-3 font-mono text-right align-top whitespace-nowrap">
                      <div className="inline-flex items-center justify-end gap-1.5">
                        {item.roaState === 'INVALID' && (
                          <button
                            type="button"
                            onClick={() => focusGeoTrace(item.id)}
                            title={`Geo-Trace ${item.originGeo.city}, ${item.originGeo.country}`}
                            className="inline-flex items-center gap-1 px-2 py-1 rounded bg-slate-900 hover:bg-rose-950/60 border border-rose-700/60 text-rose-200 text-[11px] transition-colors cursor-pointer"
                          >
                            <MapPin className="w-3 h-3 text-rose-400" />
                            <span>Geo-Trace</span>
                          </button>
                        )}
                        {isActiveInvalid ? (
                          <button
                            type="button"
                            onClick={() => handleDropInvalidPrefix(item.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-rose-500 hover:bg-rose-400 text-slate-950 font-bold text-[11px] transition-colors cursor-pointer"
                          >
                            <Ban className="w-3 h-3" />
                            <span>Drop Route</span>
                          </button>
                        ) : item.roaState === 'UNKNOWN' ? (
                          <button
                            type="button"
                            onClick={() => handlePublishRoa(item.id)}
                            className="inline-flex items-center gap-1 px-2.5 py-1 rounded bg-amber-400 hover:bg-amber-300 text-slate-950 font-semibold text-[11px] transition-colors cursor-pointer"
                          >
                            <Wrench className="w-3 h-3" />
                            <span>Sign ROA</span>
                          </button>
                        ) : (
                          <span className="text-[10.5px] text-emerald-400">Verified</span>
                        )}
                      </div>
                    </td>
                  </tr>
                );
              })
              )}
            </tbody>
          </table>
        </div>
      </div>
    </section>
  );
};
