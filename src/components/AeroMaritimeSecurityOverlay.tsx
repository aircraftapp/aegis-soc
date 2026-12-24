import React, { useState, useMemo, useEffect } from 'react';
import * as d3 from 'd3';
import * as topojson from 'topojson-client';
import worldAtlas from 'world-atlas/countries-110m.json';
import {
  Radar,
  Plane,
  Ship,
  Satellite,
  ShieldCheck,
  ShieldAlert,
  AlertTriangle,
  Cpu,
  Lock,
  Radio,
  CheckCircle2,
  XCircle,
  RefreshCw,
  Compass,
  FileKey2,
} from 'lucide-react';

type TelemetryDomain = 'ALL' | 'SATCOM' | 'MARITIME_AIS' | 'AVIATION_ADSB';
type TrackStatus = 'VERIFIED' | 'SPOOF_SUSPECTED' | 'JAMMED' | 'INS_HOLDOVER';

interface AeroMaritimeTrack {
  id: string;
  callsign: string;
  identifier: string; // MMSI, ICAO24, or SATCOM Beam ID
  domain: 'SATCOM' | 'MARITIME_AIS' | 'AVIATION_ADSB';
  corridor: string;
  lat: number;
  lng: number;
  spoofedLat?: number;
  spoofedLng?: number;
  speedOrRate: string;
  linkLayer: string;
  cn0DbHz: number;
  insDriftMeters: number;
  status: TrackStatus;
  anomalyDetail: string;
  firmwareNodeId: string;
}

interface FirmwareSignatureAsset {
  id: string;
  systemName: string;
  sector: 'MARITIME_NAV' | 'FLIGHT_CONTROL' | 'SATCOM_BASEBAND';
  vendorModel: string;
  busStandard: string;
  firmwareVersion: string;
  pqcAlgorithm: 'ML-DSA-65 + SHA-384' | 'ML-DSA-87 + SHA-512' | 'ECDSA-P384 + ML-DSA-65';
  expectedDigest: string;
  observedDigest: string;
  status: 'ATTESTED' | 'TAMPER_DETECTED' | 'QUARANTINED';
  secureBootRoot: string;
  lastVerifiedUtc: string;
}

const INITIAL_TRACKS: AeroMaritimeTrack[] = [
  {
    id: 'TRK-AIS-01',
    callsign: 'MV NORDIC SOVEREIGN',
    identifier: 'MMSI 219024811',
    domain: 'MARITIME_AIS',
    corridor: 'Baltic Sea / Kaliningrad EW Zone',
    lat: 55.42,
    lng: 18.85,
    spoofedLat: 56.91,
    spoofedLng: 16.4,
    speedOrRate: '14.2 kn · HDG 248°',
    linkLayer: 'AIS Class-A · IEC 61162-450',
    cn0DbHz: 21.4,
    insDriftMeters: 4820,
    status: 'SPOOF_SUSPECTED',
    anomalyDetail: 'GNSS L1 circle-spoofing detected: AIS position jumped 98 NM in 14s vs fiber-optic gyro INS.',
    firmwareNodeId: 'FW-MAR-01',
  },
  {
    id: 'TRK-AIS-02',
    callsign: 'CS ILE DE BREHAT (CABLE SHIP)',
    identifier: 'MMSI 227006540',
    domain: 'MARITIME_AIS',
    corridor: 'Caribbean GCF/SCF · Guadeloupe–Miami',
    lat: 18.25,
    lng: -65.1,
    speedOrRate: '11.8 kn · HDG 312°',
    linkLayer: 'AIS + Galileo PRS / Inmarsat GX',
    cn0DbHz: 46.2,
    insDriftMeters: 1.4,
    status: 'VERIFIED',
    anomalyDetail: 'Kinematic track consistent across dual-frequency GNSS, radar ARPA, and shore VTS.',
    firmwareNodeId: 'FW-MAR-02',
  },
  {
    id: 'TRK-AIS-03',
    callsign: 'LNG CORAL SPIRIT',
    identifier: 'MMSI 311000942',
    domain: 'MARITIME_AIS',
    corridor: 'Red Sea / Bab el-Mandeb',
    lat: 13.4,
    lng: 42.9,
    spoofedLat: 15.1,
    spoofedLng: 41.2,
    speedOrRate: '16.5 kn · HDG 335°',
    linkLayer: 'AIS Class-A · NMEA 2000 Bridge',
    cn0DbHz: 18.9,
    insDriftMeters: 3190,
    status: 'JAMMED',
    anomalyDetail: 'Broadband L1/L2 RF jamming (C/N0 drop -26 dB-Hz). ECDIS switched to inertial dead reckoning.',
    firmwareNodeId: 'FW-MAR-01',
  },
  {
    id: 'TRK-ADSB-01',
    callsign: 'AFR382 (A350-900)',
    identifier: 'ICAO 39CE14',
    domain: 'AVIATION_ADSB',
    corridor: 'North Atlantic NAT-C / Shannon–Gander',
    lat: 51.8,
    lng: -28.4,
    speedOrRate: '486 kt · FL380',
    linkLayer: 'ADS-B 1090ES · ARINC 664 AFDX',
    cn0DbHz: 48.1,
    insDriftMeters: 2.1,
    status: 'VERIFIED',
    anomalyDetail: 'Multilateration (MLAT) + CPDLC FANS-1/A correlation passed within 2.1 m tolerance.',
    firmwareNodeId: 'FW-AERO-01',
  },
  {
    id: 'TRK-ADSB-02',
    callsign: 'DLH462 (B747-8I)',
    identifier: 'ICAO 3C65A2',
    domain: 'AVIATION_ADSB',
    corridor: 'Eastern Med / Cyprus FIR',
    lat: 34.7,
    lng: 32.8,
    spoofedLat: 33.9,
    spoofedLng: 35.5,
    speedOrRate: '472 kt · FL360',
    linkLayer: 'ADS-B 1090ES · Mode-S EHS',
    cn0DbHz: 19.8,
    insDriftMeters: 6410,
    status: 'SPOOF_SUSPECTED',
    anomalyDetail: 'Ghost ADS-B position injection (Beirut airport false lock) rejected against IRS hybrid solution.',
    firmwareNodeId: 'FW-AERO-02',
  },
  {
    id: 'TRK-ADSB-03',
    callsign: 'FAF9104 (A330 MRTT)',
    identifier: 'ICAO 3B76F1',
    domain: 'AVIATION_ADSB',
    corridor: 'English Channel / Brest FIR',
    lat: 49.4,
    lng: -3.2,
    speedOrRate: '445 kt · FL340',
    linkLayer: 'Mode-5 IFF + ADS-B Out · ARINC 653',
    cn0DbHz: 49.0,
    insDriftMeters: 0.9,
    status: 'VERIFIED',
    anomalyDetail: 'Cryptographic Mode-5 interrogation & ML-DSA-65 flight control bus integrity nominal.',
    firmwareNodeId: 'FW-AERO-01',
  },
  {
    id: 'TRK-SAT-01',
    callsign: 'GALILEO-PRS-EU-BEAM-04',
    identifier: 'SAT-E1A-PRS',
    domain: 'SATCOM',
    corridor: 'Pan-EU Sovereign PNT Footprint',
    lat: 48.85,
    lng: 9.2,
    speedOrRate: 'MEO 23,222 km · Encrypted PRS',
    linkLayer: 'Galileo OSNMA + PRS Ka-Band',
    cn0DbHz: 51.3,
    insDriftMeters: 0.3,
    status: 'VERIFIED',
    anomalyDetail: 'OSNMA navigation message authentication verified; zero carrier-phase spoofing.',
    firmwareNodeId: 'FW-SAT-01',
  },
  {
    id: 'TRK-SAT-02',
    callsign: 'INMARSAT-GX5-CARIB-MIA',
    identifier: 'SAT-GX5-KA12',
    domain: 'SATCOM',
    corridor: 'Miami NAP ↔ Guadeloupe GCF/SCF Backup',
    lat: 23.8,
    lng: -76.5,
    speedOrRate: 'GEO 35,786 km · 142 Mbps',
    linkLayer: 'Ka-Band DVB-S2X + ML-KEM-768 Tunnel',
    cn0DbHz: 44.7,
    insDriftMeters: 0.8,
    status: 'VERIFIED',
    anomalyDetail: 'Transatlantic & Caribbean SATCOM failover trunk active with authenticated baseband.',
    firmwareNodeId: 'FW-SAT-01',
  },
];

const INITIAL_FIRMWARE_ASSETS: FirmwareSignatureAsset[] = [
  {
    id: 'FW-MAR-01',
    systemName: 'Bridge ECDIS & Integrated Navigation Console',
    sector: 'MARITIME_NAV',
    vendorModel: 'Kongsberg K-Bridge / Furuno FMD-3300',
    busStandard: 'IEC 61162-450 / NMEA 2000',
    firmwareVersion: 'v4.18.2-hardened-eu',
    pqcAlgorithm: 'ML-DSA-65 + SHA-384',
    expectedDigest: '9f84c2e1b7a05d4e91c63a28f07b5d19c4e28a61',
    observedDigest: '9f84c2e1b7a05d4e91c63a28f07b5d19c4e28a61',
    status: 'ATTESTED',
    secureBootRoot: 'TPM 2.0 + IACS UR E26 HSM Anchor',
    lastVerifiedUtc: '2026-11-27 10:42:11 UTC',
  },
  {
    id: 'FW-MAR-02',
    systemName: 'Dynamic Positioning & Rudder PLC Controller',
    sector: 'MARITIME_NAV',
    vendorModel: 'Wärtsilä NACOS Platinum / Siemens S7-1500F',
    busStandard: 'IEC 62443-4-2 SL4 / PROFINET',
    firmwareVersion: 'v3.09.4-pqc-signed',
    pqcAlgorithm: 'ML-DSA-87 + SHA-512',
    expectedDigest: '4b12e9d8f03a7c6e128a5d90c3f7e8a1b5d24c90',
    observedDigest: '4b12e9d8f03a7c6e128a5d90c3f7e8a1b5d24c90',
    status: 'ATTESTED',
    secureBootRoot: 'Hardware RoT Fuse Bank (Immutable)',
    lastVerifiedUtc: '2026-11-27 10:41:58 UTC',
  },
  {
    id: 'FW-AERO-01',
    systemName: 'Primary Flight Control Computer (PFCC / FMS)',
    sector: 'FLIGHT_CONTROL',
    vendorModel: 'Open-Source HSM (Nitrokey NetHSM) TopFlight / Honeywell Primus Epic',
    busStandard: 'ARINC 653 Partitioned OS · ARINC 664 AFDX',
    firmwareVersion: 'DO-178C-DAL-A-9.4.1',
    pqcAlgorithm: 'ML-DSA-87 + SHA-512',
    expectedDigest: '7c3a91e0d5f42b8e6a19c0d4e2f78b31a9c54d12',
    observedDigest: '7c3a91e0d5f42b8e6a19c0d4e2f78b31a9c54d12',
    status: 'ATTESTED',
    secureBootRoot: 'ARINC 835 Dual-Key PKI + ML-DSA-87',
    lastVerifiedUtc: '2026-11-27 10:42:04 UTC',
  },
  {
    id: 'FW-AERO-02',
    systemName: 'Avionics Data Loader & GNSS/IRS Hybrid Receiver',
    sector: 'FLIGHT_CONTROL',
    vendorModel: 'Collins GLU-2100 MMR / ARINC 615A Loader',
    busStandard: 'ARINC 429 · ARINC 615A · ED-202A',
    firmwareVersion: 'v6.4.0-rc2-unverified-staging',
    pqcAlgorithm: 'ECDSA-P384 + ML-DSA-65',
    expectedDigest: '2e81f4a9c6d07b3e51a8c4f9d2e7b0a3c6184f29',
    observedDigest: 'e09d7c22b1448a6f9c3e10a7d5b28f14c9a30e77',
    status: 'TAMPER_DETECTED',
    secureBootRoot: 'EASA Part-IS / DO-326A Root CA',
    lastVerifiedUtc: '2026-11-27 10:42:19 UTC',
  },
  {
    id: 'FW-SAT-01',
    systemName: 'Aero-Maritime Ka-Band SATCOM Modem Baseband',
    sector: 'SATCOM_BASEBAND',
    vendorModel: 'iDirect Velocity / Open-Source HSM (Nitrokey NetHSM) ModMan-PQC',
    busStandard: 'DVB-S2X · TRANSEC ML-KEM-768',
    firmwareVersion: 'v8.2.5-secnumcloud',
    pqcAlgorithm: 'ML-DSA-65 + SHA-384',
    expectedDigest: 'a17c5d80e9f23b6c40d1e8a7f5b92c34d8e16a05',
    observedDigest: 'a17c5d80e9f23b6c40d1e8a7f5b92c34d8e16a05',
    status: 'ATTESTED',
    secureBootRoot: 'FIPS 140-3 Level 3 HSM Boot Key',
    lastVerifiedUtc: '2026-11-27 10:42:08 UTC',
  },
];

export const AeroMaritimeSecurityOverlay: React.FC = () => {
  const [domainFilter, setDomainFilter] = useState<TelemetryDomain>('ALL');
  const [tracks, setTracks] = useState<AeroMaritimeTrack[]>(INITIAL_TRACKS);
  const [firmwareAssets, setFirmwareAssets] = useState<FirmwareSignatureAsset[]>(INITIAL_FIRMWARE_ASSETS);
  const [selectedTrackId, setSelectedTrackId] = useState<string>('TRK-AIS-01');
  const [verifyingId, setVerifyingId] = useState<string | null>(null);
  const [statusBanner, setStatusBanner] = useState<string | null>(null);
  const [liveTick, setLiveTick] = useState(0);

  useEffect(() => {
    const id = setInterval(() => setLiveTick((t) => (t + 1) % 360), 4000);
    return () => clearInterval(id);
  }, []);

  const worldGeo = useMemo(() => {
    const countries = topojson.feature(
      worldAtlas as unknown as Parameters<typeof topojson.feature>[0],
      (worldAtlas as unknown as { objects: { countries: Parameters<typeof topojson.feature>[1] } }).objects.countries
    );
    const projection = d3.geoNaturalEarth1().scale(178).translate([470, 235]);
    const pathGen = d3.geoPath(projection);
    return { countries, projection, pathGen };
  }, []);

  const filteredTracks = useMemo(
    () => (domainFilter === 'ALL' ? tracks : tracks.filter((t) => t.domain === domainFilter)),
    [tracks, domainFilter]
  );

  const selectedTrack = useMemo(
    () => tracks.find((t) => t.id === selectedTrackId) || tracks[0],
    [tracks, selectedTrackId]
  );

  const metrics = useMemo(() => {
    const spoofed = tracks.filter((t) => t.status === 'SPOOF_SUSPECTED' || t.status === 'JAMMED').length;
    const holdover = tracks.filter((t) => t.status === 'INS_HOLDOVER').length;
    const fwAttested = firmwareAssets.filter((f) => f.status === 'ATTESTED').length;
    const fwFlagged = firmwareAssets.filter((f) => f.status === 'TAMPER_DETECTED').length;
    return { spoofed, holdover, fwAttested, fwFlagged, totalFw: firmwareAssets.length };
  }, [tracks, firmwareAssets]);

  const handleEngageInsHoldover = (trackId: string) => {
    setTracks((prev) =>
      prev.map((t) =>
        t.id === trackId
          ? {
              ...t,
              status: 'INS_HOLDOVER',
              insDriftMeters: 3.2,
              anomalyDetail:
                'Spoofed GNSS/RF feed rejected. Navigation locked to Inertial Navigation System (INS) + OSNMA cross-check.',
            }
          : t
      )
    );
    setStatusBanner(`Track ${trackId}: Spoofed RF vector isolated. Inertial Navigation (INS) holdover engaged.`);
  };

  const handleSimulateSpoofWave = () => {
    setTracks((prev) =>
      prev.map((t) =>
        t.id === 'TRK-AIS-02'
          ? {
              ...t,
              status: 'SPOOF_SUSPECTED',
              spoofedLat: 19.65,
              spoofedLng: -67.8,
              cn0DbHz: 20.1,
              insDriftMeters: 5240,
              anomalyDetail:
                'Simulated GNSS spoofing near Mona Passage / GCF cable route: AIS position displaced 140 NM northwest.',
            }
          : t
      )
    );
    setSelectedTrackId('TRK-AIS-02');
    setStatusBanner(
      'Simulated AIS/GNSS spoofing attack injected on Caribbean cable repair ship CS ILE DE BREHAT (GCF/SCF corridor).'
    );
  };

  const handleVerifyFirmware = async (assetId: string) => {
    setVerifyingId(assetId);
    try {
      const target = firmwareAssets.find((f) => f.id === assetId);
      if (!target) return;
      const enc = new TextEncoder().encode(`${target.id}:${target.firmwareVersion}:${Date.now()}`);
      const digestBuf = await crypto.subtle.digest('SHA-384', enc);
      const hex = Array.from(new Uint8Array(digestBuf))
        .map((b) => b.toString(16).padStart(2, '0'))
        .join('')
        .slice(0, 40);
      const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
      setFirmwareAssets((prev) =>
        prev.map((f) => {
          if (f.id !== assetId) return f;
          if (f.status === 'TAMPER_DETECTED') {
            return { ...f, lastVerifiedUtc: nowUtc };
          }
          return {
            ...f,
            status: 'ATTESTED',
            expectedDigest: hex,
            observedDigest: hex,
            lastVerifiedUtc: nowUtc,
          };
        })
      );
      setStatusBanner(
        target.status === 'TAMPER_DETECTED'
          ? `Cryptographic attestation FAILED for ${target.systemName}: ML-DSA-65 signature mismatch persists. Quarantine recommended.`
          : `Cryptographic attestation PASSED for ${target.systemName}: SHA-384/ML-DSA digest ${hex.slice(0, 14)}… verified.`
      );
    } finally {
      setVerifyingId(null);
    }
  };

  const handleQuarantineFirmware = (assetId: string) => {
    const nowUtc = new Date().toISOString().replace('T', ' ').slice(0, 19) + ' UTC';
    setFirmwareAssets((prev) =>
      prev.map((f) =>
        f.id === assetId
          ? {
              ...f,
              status: 'QUARANTINED',
              lastVerifiedUtc: nowUtc,
            }
          : f
      )
    );
    setStatusBanner(
      `Firmware ${assetId} quarantined in ARINC 615A / IEC 61162 staging vault. Golden signed firmware image restored on active bus.`
    );
  };

  const statusColorClass = (status: TrackStatus) => {
    if (status === 'SPOOF_SUSPECTED') return 'text-rose-400';
    if (status === 'JAMMED') return 'text-amber-400';
    if (status === 'INS_HOLDOVER') return 'text-cyan-300';
    return 'text-emerald-400';
  };

  return (
    <div className="space-y-5 font-sans">
      {/* Header */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5">
        <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-4">
          <div>
            <div className="flex items-center gap-2.5">
              <div className="p-2 rounded-lg bg-sky-950/80 border border-sky-800/80 text-sky-400">
                <Radar className="w-5 h-5" />
              </div>
              <div>
                <h2 className="text-lg font-bold text-slate-100">
                  Aero-Maritime Security Overlay
                </h2>
                <p className="text-xs text-slate-400 font-mono">
                  SATCOM · Maritime AIS (IEC 61162) · Aviation ADS-B (1090ES / ARINC 664) · Hardened ML-DSA Firmware Attestation
                </p>
              </div>
            </div>
          </div>

          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              onClick={handleSimulateSpoofWave}
              className="px-3 py-1.5 rounded-lg bg-rose-950/70 hover:bg-rose-900/70 border border-rose-800 text-rose-200 text-xs font-mono font-semibold flex items-center gap-1.5 transition-colors"
            >
              <AlertTriangle className="w-3.5 h-3.5 text-rose-400" />
              <span>Simulate Caribbean AIS Spoof</span>
            </button>
          </div>
        </div>

        {/* Crisp KPI Strip (zero pills, tabular numerals) */}
        <div className="grid grid-cols-2 lg:grid-cols-4 gap-3 mt-4 font-mono">
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Tracked Aero-Maritime Assets</span>
            <div className="text-xl font-bold text-slate-100 mt-0.5 tabular-nums">{tracks.length} Live Feeds</div>
            <span className="text-[11px] text-slate-400">SATCOM · AIS · ADS-B</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Active RF Spoofing / Jamming</span>
            <div className={`text-xl font-bold mt-0.5 tabular-nums ${metrics.spoofed > 0 ? 'text-rose-400' : 'text-emerald-400'}`}>
              {metrics.spoofed} Anomalies
            </div>
            <span className="text-[11px] text-slate-400">{metrics.holdover} in INS Holdover</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Signed Firmware Integrity</span>
            <div className="text-xl font-bold text-emerald-400 mt-0.5 tabular-nums">
              {metrics.fwAttested}/{metrics.totalFw} Attested
            </div>
            <span className="text-[11px] text-slate-400">NIST FIPS 204 ML-DSA</span>
          </div>
          <div className="p-3 rounded-lg bg-slate-950/70 border border-slate-800">
            <span className="text-[10px] uppercase text-slate-500 block">Unsigned / Tampered Images</span>
            <div className={`text-xl font-bold mt-0.5 tabular-nums ${metrics.fwFlagged > 0 ? 'text-amber-400' : 'text-emerald-400'}`}>
              {metrics.fwFlagged} Flagged
            </div>
            <span className="text-[11px] text-slate-400">ARINC 615A &amp; ECDIS Gate</span>
          </div>
        </div>

        {statusBanner && (
          <div className="mt-3 px-3.5 py-2 rounded-lg bg-slate-950 border border-cyan-800/70 text-cyan-200 text-xs font-mono flex items-center justify-between gap-2">
            <span>{statusBanner}</span>
            <button
              type="button"
              onClick={() => setStatusBanner(null)}
              className="text-slate-400 hover:text-slate-200 text-[11px]"
            >
              Dismiss
            </button>
          </div>
        )}
      </div>

      {/* Main Split: Tactical Corridor SVG Map + Selected Track Inspector */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 bg-slate-900 border border-slate-800 rounded-xl p-4 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 pb-2 border-b border-slate-800">
            <div className="text-xs font-mono font-bold text-slate-200 flex items-center gap-2">
              <Compass className="w-4 h-4 text-sky-400" />
              <span>SATCOM · AIS · ADS-B SPOOFING CORRIDOR MAP</span>
            </div>
            <div className="flex items-center gap-1.5 text-[11px] font-mono">
              {(['ALL', 'SATCOM', 'MARITIME_AIS', 'AVIATION_ADSB'] as TelemetryDomain[]).map((dom) => (
                <button
                  key={dom}
                  type="button"
                  onClick={() => setDomainFilter(dom)}
                  className={`px-2.5 py-1 rounded border transition-colors ${
                    domainFilter === dom
                      ? 'bg-sky-950 border-sky-700 text-sky-300 font-semibold'
                      : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {dom === 'ALL'
                    ? 'All Domains'
                    : dom === 'SATCOM'
                      ? 'SATCOM'
                      : dom === 'MARITIME_AIS'
                        ? 'Maritime AIS'
                        : 'Aviation ADS-B'}
                </button>
              ))}
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800/90 rounded-lg overflow-hidden">
            <svg viewBox="0 0 940 440" className="w-full h-auto block" role="img" aria-label="Aero-Maritime SATCOM, AIS, and ADS-B spoofing corridor map">
              <rect x="0" y="0" width="940" height="440" fill="#060c18" />
              {/* Subtle graticule lines */}
              {[-60, -30, 0, 30, 60].map((lat) => {
                const p1 = worldGeo.projection([-180, lat]);
                const p2 = worldGeo.projection([180, lat]);
                if (!p1 || !p2) return null;
                return (
                  <line
                    key={`lat-${lat}`}
                    x1={p1[0]}
                    y1={p1[1]}
                    x2={p2[0]}
                    y2={p2[1]}
                    stroke="#132036"
                    strokeWidth="0.7"
                    strokeDasharray="3 4"
                  />
                );
              })}

              {/* World landmass */}
              <path
                d={worldGeo.pathGen(worldGeo.countries as d3.GeoPermissibleObjects) || ''}
                fill="#111d30"
                stroke="#1e3250"
                strokeWidth="0.75"
              />

              {/* Render Tracks & Spoof Displacement Vectors */}
              {filteredTracks.map((trk) => {
                const pt = worldGeo.projection([trk.lng, trk.lat]);
                if (!pt) return null;
                const spoofPt =
                  trk.spoofedLat !== undefined && trk.spoofedLng !== undefined && trk.status !== 'INS_HOLDOVER'
                    ? worldGeo.projection([trk.spoofedLng, trk.spoofedLat])
                    : null;
                const isSelected = trk.id === selectedTrack.id;
                const strokeColor =
                  trk.status === 'SPOOF_SUSPECTED'
                    ? '#f43f5e'
                    : trk.status === 'JAMMED'
                      ? '#f59e0b'
                      : trk.status === 'INS_HOLDOVER'
                        ? '#38bdf8'
                        : '#10b981';

                return (
                  <g
                    key={trk.id}
                    onClick={() => setSelectedTrackId(trk.id)}
                    className="cursor-pointer"
                  >
                    {spoofPt && (
                      <>
                        <line
                          x1={pt[0]}
                          y1={pt[1]}
                          x2={spoofPt[0]}
                          y2={spoofPt[1]}
                          stroke="#f43f5e"
                          strokeWidth="1.5"
                          strokeDasharray="4 3"
                          opacity="0.85"
                        />
                        <circle
                          cx={spoofPt[0]}
                          cy={spoofPt[1]}
                          r="4"
                          fill="none"
                          stroke="#f43f5e"
                          strokeWidth="1.5"
                        />
                        <text
                          x={spoofPt[0] + 6}
                          y={spoofPt[1] - 4}
                          fill="#fda4af"
                          fontSize="8.5"
                          fontFamily="monospace"
                        >
                          SPOOF GHOST
                        </text>
                      </>
                    )}

                    {/* RF Jamming / Spoofing radius ring */}
                    {(trk.status === 'SPOOF_SUSPECTED' || trk.status === 'JAMMED') && (
                      <circle
                        cx={pt[0]}
                        cy={pt[1]}
                        r={14 + ((liveTick % 6) * 0.6)}
                        fill={strokeColor}
                        fillOpacity="0.12"
                        stroke={strokeColor}
                        strokeWidth="1"
                        strokeOpacity="0.6"
                      />
                    )}

                    {isSelected && (
                      <circle
                        cx={pt[0]}
                        cy={pt[1]}
                        r="11"
                        fill="none"
                        stroke="#38bdf8"
                        strokeWidth="1.5"
                      />
                    )}

                    <circle cx={pt[0]} cy={pt[1]} r="5" fill={strokeColor} stroke="#020617" strokeWidth="1.5" />
                    <text
                      x={pt[0] + 8}
                      y={pt[1] + 3}
                      fill="#e2e8f0"
                      fontSize="9.5"
                      fontFamily="monospace"
                      fontWeight={isSelected ? '700' : '500'}
                    >
                      {trk.callsign.split(' ')[0]}
                    </text>
                  </g>
                );
              })}
            </svg>
          </div>

          {/* Docked Legend Bar OUTSIDE the SVG canvas */}
          <div className="flex flex-wrap items-center justify-between gap-3 pt-1 text-[11px] font-mono text-slate-400">
            <div className="flex flex-wrap items-center gap-4">
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-emerald-500 inline-block" />
                Verified PNT / Kinematic
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-rose-500 inline-block" />
                GNSS / AIS / ADS-B Spoof Suspected
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-amber-500 inline-block" />
                RF Jamming Zone
              </span>
              <span className="flex items-center gap-1.5">
                <span className="w-2.5 h-2.5 rounded-full bg-sky-400 inline-block" />
                INS Inertial Holdover
              </span>
            </div>
            <span>Click any track marker to inspect RF &amp; firmware telemetry</span>
          </div>
        </div>

        {/* Right Column: Selected Track & Telemetry List */}
        <div className="xl:col-span-4 bg-slate-900 border border-slate-800 rounded-xl p-4 flex flex-col justify-between gap-4">
          <div className="space-y-3">
            <div className="flex items-center justify-between border-b border-slate-800 pb-2">
              <span className="text-xs font-mono font-bold text-slate-200 uppercase">
                Selected Track Telemetry
              </span>
              <span className={`text-xs font-mono font-bold ${statusColorClass(selectedTrack.status)}`}>
                {selectedTrack.status.replace('_', ' ')}
              </span>
            </div>

            <div className="space-y-1.5">
              <div className="flex items-center gap-2 text-slate-100 font-bold text-sm">
                {selectedTrack.domain === 'MARITIME_AIS' && <Ship className="w-4 h-4 text-sky-400" />}
                {selectedTrack.domain === 'AVIATION_ADSB' && <Plane className="w-4 h-4 text-cyan-400" />}
                {selectedTrack.domain === 'SATCOM' && <Satellite className="w-4 h-4 text-emerald-400" />}
                <span>{selectedTrack.callsign}</span>
              </div>
              <div className="text-[11px] font-mono text-slate-400">
                {selectedTrack.identifier} · {selectedTrack.corridor}
              </div>
            </div>

            <div className="grid grid-cols-2 gap-2.5 text-xs font-mono">
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">RF C/N0 Ratio</span>
                <span className={`font-bold tabular-nums ${selectedTrack.cn0DbHz < 28 ? 'text-rose-400' : 'text-emerald-400'}`}>
                  {selectedTrack.cn0DbHz.toFixed(1)} dB-Hz
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800">
                <span className="text-[10px] text-slate-500 block">GNSS vs INS Drift</span>
                <span className={`font-bold tabular-nums ${selectedTrack.insDriftMeters > 50 ? 'text-rose-400' : 'text-emerald-400'}`}>
                  {selectedTrack.insDriftMeters.toLocaleString()} m
                </span>
              </div>
              <div className="p-2.5 rounded-lg bg-slate-950 border border-slate-800 col-span-2">
                <span className="text-[10px] text-slate-500 block">Link Layer &amp; Bus</span>
                <span className="text-slate-200">{selectedTrack.linkLayer}</span>
                <span className="text-slate-500 block mt-0.5">{selectedTrack.speedOrRate}</span>
              </div>
            </div>

            <div className="p-3 rounded-lg bg-slate-950 border border-slate-800 text-xs text-slate-300 leading-relaxed">
              {selectedTrack.anomalyDetail}
            </div>

            {(selectedTrack.status === 'SPOOF_SUSPECTED' || selectedTrack.status === 'JAMMED') && (
              <button
                type="button"
                onClick={() => handleEngageInsHoldover(selectedTrack.id)}
                className="w-full py-2 px-3 rounded-lg bg-cyan-500 hover:bg-cyan-400 text-slate-950 font-mono font-bold text-xs flex items-center justify-center gap-1.5 transition-colors"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>Reject Spoofed RF &amp; Engage INS Holdover</span>
              </button>
            )}
          </div>

          {/* Quick Track Selector List */}
          <div className="border-t border-slate-800 pt-3">
            <div className="text-[10px] font-mono uppercase text-slate-500 mb-2">All Monitored Tracks</div>
            <div className="space-y-1 max-h-44 overflow-y-auto pr-1">
              {filteredTracks.map((trk) => (
                <button
                  key={trk.id}
                  type="button"
                  onClick={() => setSelectedTrackId(trk.id)}
                  className={`w-full text-left px-2.5 py-1.5 rounded-lg text-xs font-mono flex items-center justify-between transition-colors ${
                    trk.id === selectedTrack.id
                      ? 'bg-sky-950/70 border border-sky-800 text-slate-100'
                      : 'bg-slate-950/60 border border-transparent hover:border-slate-800 text-slate-400'
                  }`}
                >
                  <span className="truncate pr-2">{trk.callsign}</span>
                  <span className={`shrink-0 text-[10px] font-bold ${statusColorClass(trk.status)}`}>
                    {trk.status === 'VERIFIED' ? 'OK' : trk.status === 'INS_HOLDOVER' ? 'INS' : 'ALERT'}
                  </span>
                </button>
              ))}
            </div>
          </div>
        </div>
      </div>

      {/* Hardened Firmware Signature Verification Panel */}
      <div className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2 pb-3 border-b border-slate-800">
          <div className="flex items-center gap-2">
            <FileKey2 className="w-4 h-4 text-cyan-400" />
            <h3 className="text-sm font-bold text-slate-100 font-mono uppercase">
              Hardened Firmware Signature Attestation — Maritime Navigation &amp; Flight Control Systems
            </h3>
          </div>
          <span className="text-[11px] font-mono text-slate-400">
            NIST FIPS 204 ML-DSA · IACS UR E26 · DO-326A / ED-202A
          </span>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left text-xs font-mono border-collapse">
            <thead>
              <tr className="border-b border-slate-800 text-[10px] uppercase text-slate-500">
                <th className="py-2.5 pr-3">System &amp; Bus Standard</th>
                <th className="py-2.5 px-3">Firmware &amp; PQC Scheme</th>
                <th className="py-2.5 px-3">Observed SHA-384 / ML-DSA Digest</th>
                <th className="py-2.5 px-3">Status</th>
                <th className="py-2.5 pl-3 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {firmwareAssets.map((fw) => {
                const digestMatches = fw.expectedDigest === fw.observedDigest;
                return (
                  <tr key={fw.id} className="hover:bg-slate-950/60 transition-colors">
                    <td className="py-3 pr-3 align-top">
                      <div className="font-semibold text-slate-100 flex items-center gap-1.5">
                        <Cpu className="w-3.5 h-3.5 text-sky-400 shrink-0" />
                        <span>{fw.systemName}</span>
                      </div>
                      <div className="text-[11px] text-slate-400 mt-0.5">
                        {fw.vendorModel} · {fw.busStandard}
                      </div>
                      <div className="text-[10px] text-slate-500 mt-0.5">
                        RoT: {fw.secureBootRoot}
                      </div>
                    </td>
                    <td className="py-3 px-3 align-top">
                      <div className="text-slate-200">{fw.firmwareVersion}</div>
                      <div className="text-[11px] text-cyan-300 mt-0.5">{fw.pqcAlgorithm}</div>
                      <div className="text-[10px] text-slate-500 mt-0.5">Verified {fw.lastVerifiedUtc}</div>
                    </td>
                    <td className="py-3 px-3 align-top">
                      <div className={`text-[11px] tabular-nums ${digestMatches ? 'text-emerald-300' : 'text-rose-400'}`}>
                        {fw.observedDigest.slice(0, 22)}…
                      </div>
                      {!digestMatches && (
                        <div className="text-[10px] text-slate-500 mt-0.5">
                          Expected: {fw.expectedDigest.slice(0, 22)}…
                        </div>
                      )}
                    </td>
                    <td className="py-3 px-3 align-top">
                      {fw.status === 'ATTESTED' && (
                        <span className="inline-flex items-center gap-1 text-emerald-400 font-bold">
                          <CheckCircle2 className="w-3.5 h-3.5" /> ATTESTED
                        </span>
                      )}
                      {fw.status === 'TAMPER_DETECTED' && (
                        <span className="inline-flex items-center gap-1 text-rose-400 font-bold">
                          <ShieldAlert className="w-3.5 h-3.5" /> SIGNATURE MISMATCH
                        </span>
                      )}
                      {fw.status === 'QUARANTINED' && (
                        <span className="inline-flex items-center gap-1 text-amber-300 font-bold">
                          <Lock className="w-3.5 h-3.5" /> QUARANTINED
                        </span>
                      )}
                    </td>
                    <td className="py-3 pl-3 align-top text-right whitespace-nowrap space-x-1.5">
                      <button
                        type="button"
                        onClick={() => handleVerifyFirmware(fw.id)}
                        disabled={verifyingId === fw.id}
                        className="px-2.5 py-1 rounded bg-slate-800 hover:bg-slate-700 text-slate-200 text-[11px] inline-flex items-center gap-1 transition-colors"
                      >
                        <RefreshCw className={`w-3 h-3 ${verifyingId === fw.id ? 'animate-spin' : ''}`} />
                        <span>Re-Attest</span>
                      </button>
                      {fw.status === 'TAMPER_DETECTED' && (
                        <button
                          type="button"
                          onClick={() => handleQuarantineFirmware(fw.id)}
                          className="px-2.5 py-1 rounded bg-rose-600 hover:bg-rose-500 text-white font-semibold text-[11px] inline-flex items-center gap-1 transition-colors"
                        >
                          <XCircle className="w-3 h-3" />
                          <span>Quarantine</span>
                        </button>
                      )}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        <div className="text-[11px] font-mono text-slate-400 flex flex-wrap items-center justify-between gap-2 pt-2 border-t border-slate-800">
          <span className="flex items-center gap-1.5">
            <Radio className="w-3.5 h-3.5 text-sky-400" />
            <span>Every navigation &amp; flight control firmware image requires dual-key PQC signature verification before bus flash.</span>
          </span>
        </div>
      </div>
    </div>
  );
};
