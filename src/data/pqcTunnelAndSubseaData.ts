export type PqcHandshakeStatus =
  | 'VERIFIED_PQC'
  | 'REKEYING'
  | 'DOWNGRADED_CLASSICAL'
  | 'QUARANTINED';

export type SubseaRouteKey = 'GCF_PRIMARY' | 'ARCOS1_RING' | 'EU_SOVEREIGN_BACKBONE';

export interface ActivePqcTunnel {
  id: string;
  name: string;
  peerEndpoint: string;
  route: SubseaRouteKey;
  routeLabel: string;
  pqcSuite: 'ML-KEM-768 + X25519' | 'Kyber-1024 + AES-256-GCM' | 'ML-KEM-768 + ChaCha20-Poly1305';
  activeCipher: string;
  classicalFallbackCipher?: string;
  status: PqcHandshakeStatus;
  handshakeMs: number;
  throughputGbps: number;
  lastRekeySecondsAgo: number;
  certSerial: string;
  certFingerprintSha256: string;
  certExpiresAt: string;
}

export const INITIAL_PQC_TUNNELS: ActivePqcTunnel[] = [
  {
    id: 'PQC-TUN-01',
    name: 'Paris-ANSSI <-> Miami-NAP Sovereign Trunk',
    peerEndpoint: '198.51.100.14:51820',
    route: 'GCF_PRIMARY',
    routeLabel: 'GCF (Global & Southern Caribbean Fiber)',
    pqcSuite: 'Kyber-1024 + AES-256-GCM',
    activeCipher: 'TLS_AES_256_GCM_SHA384 / Kyber-1024-Hybrid',
    status: 'VERIFIED_PQC',
    handshakeMs: 44.8,
    throughputGbps: 18.4,
    lastRekeySecondsAgo: 142,
    certSerial: '4A:91:E2:0B:77:C3:10:8F',
    certFingerprintSha256: 'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    certExpiresAt: '2027-06-30',
  },
  {
    id: 'PQC-TUN-02',
    name: 'Guadeloupe CLS <-> Equinix MI1 Failover',
    peerEndpoint: '198.51.100.28:51820',
    route: 'GCF_PRIMARY',
    routeLabel: 'GCF (Global & Southern Caribbean Fiber)',
    pqcSuite: 'ML-KEM-768 + X25519',
    activeCipher: 'X25519MLKEM768 / ChaCha20-Poly1305',
    status: 'VERIFIED_PQC',
    handshakeMs: 31.4,
    throughputGbps: 14.2,
    lastRekeySecondsAgo: 68,
    certSerial: '7C:12:4D:89:AA:04:E1:2B',
    certFingerprintSha256: '9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08',
    certExpiresAt: '2027-08-15',
  },
  {
    id: 'PQC-TUN-03',
    name: 'Miami MI1 <-> San Juan <-> Curacao Ring',
    peerEndpoint: '203.0.113.41:51820',
    route: 'ARCOS1_RING',
    routeLabel: 'ARCOS-1 Subsea Ring',
    pqcSuite: 'ML-KEM-768 + ChaCha20-Poly1305',
    activeCipher: 'X25519MLKEM768 / ChaCha20-Poly1305',
    status: 'VERIFIED_PQC',
    handshakeMs: 39.2,
    throughputGbps: 11.8,
    lastRekeySecondsAgo: 215,
    certSerial: '19:F4:88:21:6D:90:CC:03',
    certFingerprintSha256: '6b86b273ff34fce19d6b804eff5a3f5747ada4eaa22f1d49c01e52ddb7875b4b',
    certExpiresAt: '2027-05-20',
  },
  {
    id: 'PQC-TUN-04',
    name: 'ARCOS-1 Caribbean Clearing Enclave Mesh',
    peerEndpoint: '203.0.113.64:51820',
    route: 'ARCOS1_RING',
    routeLabel: 'ARCOS-1 Subsea Ring',
    pqcSuite: 'Kyber-1024 + AES-256-GCM',
    activeCipher: 'TLS_AES_256_GCM_SHA384 / Kyber-1024-Hybrid',
    status: 'VERIFIED_PQC',
    handshakeMs: 42.6,
    throughputGbps: 9.6,
    lastRekeySecondsAgo: 94,
    certSerial: '88:3E:C0:15:B4:71:99:4D',
    certFingerprintSha256: 'd4735e3a265e16eee03f59718b9b5d03019c07d8b6c51f90da3a666eec13ab35',
    certExpiresAt: '2027-09-01',
  },
  {
    id: 'PQC-TUN-05',
    name: 'Frankfurt DE-CIX <-> Paris Scaleway Vault',
    peerEndpoint: '194.26.29.11:51820',
    route: 'EU_SOVEREIGN_BACKBONE',
    routeLabel: 'EU Sovereign Backbone (SecNumCloud)',
    pqcSuite: 'Kyber-1024 + AES-256-GCM',
    activeCipher: 'TLS_AES_256_GCM_SHA384 / Kyber-1024-Hybrid',
    status: 'VERIFIED_PQC',
    handshakeMs: 11.9,
    throughputGbps: 32.5,
    lastRekeySecondsAgo: 31,
    certSerial: 'C2:08:7A:51:EF:33:14:9A',
    certFingerprintSha256: '4e07408562bedb8b60ce05c1decfe3ad16b72230967de01f640b7e4729b49fce',
    certExpiresAt: '2027-11-12',
  },
  {
    id: 'PQC-TUN-06',
    name: 'Zurich OT Diode <-> Lyon Sovereign Core',
    peerEndpoint: '185.190.141.9:51820',
    route: 'EU_SOVEREIGN_BACKBONE',
    routeLabel: 'EU Sovereign Backbone (SecNumCloud)',
    pqcSuite: 'ML-KEM-768 + X25519',
    activeCipher: 'X25519MLKEM768 / AES-256-GCM',
    status: 'REKEYING',
    handshakeMs: 14.3,
    throughputGbps: 12.1,
    lastRekeySecondsAgo: 4,
    certSerial: '55:A9:10:D7:42:6E:80:1C',
    certFingerprintSha256: '4b227777d4dd1fc61c6f884f48641d02b4d121d3fd328cb08b5531fcacdabf8a',
    certExpiresAt: '2027-10-04',
  },
];

export interface RouteHandshakeBenchmark {
  routeId: string;
  routeLabel: string;
  shortLabel: string;
  fiberRttMs: number;
  tls13TotalMs: number;
  mlKem768TotalMs: number;
  kyber1024TotalMs: number;
  tls13CryptoMs: number;
  mlKem768CryptoMs: number;
  kyber1024CryptoMs: number;
  packetFragmentationRisk: 'None' | 'Minimal (Single MTU Extra)';
}

export const PQC_HANDSHAKE_ROUTE_BENCHMARKS: RouteHandshakeBenchmark[] = [
  {
    routeId: 'gcf-regional',
    routeLabel: 'GCF Caribbean Express (Guadeloupe <-> Miami)',
    shortLabel: 'GCF Express',
    fiberRttMs: 28.5,
    tls13TotalMs: 29.8,
    mlKem768TotalMs: 31.4,
    kyber1024TotalMs: 32.7,
    tls13CryptoMs: 1.3,
    mlKem768CryptoMs: 2.9,
    kyber1024CryptoMs: 4.2,
    packetFragmentationRisk: 'None',
  },
  {
    routeId: 'gcf-transatlantic',
    routeLabel: 'GCF Sovereign Link (Paris <-> Guadeloupe <-> Miami)',
    shortLabel: 'GCF Sovereign',
    fiberRttMs: 40.6,
    tls13TotalMs: 41.9,
    mlKem768TotalMs: 43.5,
    kyber1024TotalMs: 44.8,
    tls13CryptoMs: 1.3,
    mlKem768CryptoMs: 2.9,
    kyber1024CryptoMs: 4.2,
    packetFragmentationRisk: 'None',
  },
  {
    routeId: 'arcos1-primary',
    routeLabel: 'ARCOS-1 Primary Ring (Miami <-> San Juan <-> Curacao)',
    shortLabel: 'ARCOS-1 Ring',
    fiberRttMs: 36.1,
    tls13TotalMs: 37.5,
    mlKem768TotalMs: 39.2,
    kyber1024TotalMs: 40.9,
    tls13CryptoMs: 1.4,
    mlKem768CryptoMs: 3.1,
    kyber1024CryptoMs: 4.8,
    packetFragmentationRisk: 'None',
  },
  {
    routeId: 'arcos1-failover',
    routeLabel: 'ARCOS-1 Resilient Reroute (West Loop Failover)',
    shortLabel: 'ARCOS-1 Failover',
    fiberRttMs: 46.8,
    tls13TotalMs: 48.3,
    mlKem768TotalMs: 50.2,
    kyber1024TotalMs: 52.1,
    tls13CryptoMs: 1.5,
    mlKem768CryptoMs: 3.4,
    kyber1024CryptoMs: 5.3,
    packetFragmentationRisk: 'Minimal (Single MTU Extra)',
  },
];

export type SubseaFailoverMode =
  | 'DUAL_ACTIVE_NOMINAL'
  | 'GCF_DEGRADED_ARCOS_FAILOVER'
  | 'ARCOS_FAULT_GCF_FAILOVER';

export interface SubseaCableTelemetry {
  id: 'GCF' | 'ARCOS-1';
  fullName: string;
  corridor: string;
  landingStations: string;
  status: 'ACTIVE_PRIMARY' | 'ACTIVE_FAILOVER_CARRY' | 'DEGRADED_REROUTED' | 'FAULT_ISOLATED';
  latencyMs: number;
  baselineLatencyMs: number;
  throughputGbps: number;
  capacityGbps: number;
  utilizationPct: number;
  packetLossPct: number;
  opticalSnrDb: number;
  activePqcTunnels: number;
  bgpConvergenceMs: number;
}

export function getSubseaTelemetryForMode(mode: SubseaFailoverMode): {
  modeLabel: string;
  summary: string;
  routes: SubseaCableTelemetry[];
} {
  if (mode === 'GCF_DEGRADED_ARCOS_FAILOVER') {
    return {
      modeLabel: 'GCF Degraded -> ARCOS-1 Active Failover',
      summary:
        'Optical attenuation detected on GCF Guadeloupe–St. Croix repeater span. BGP + WireGuard ML-KEM-768 tunnels automatically shifted 88% of sovereign Caribbean/Transatlantic traffic onto ARCOS-1 with zero session drops.',
      routes: [
        {
          id: 'GCF',
          fullName: 'Global & Southern Caribbean Fiber (GCF/SCF)',
          corridor: 'Guadeloupe CLS <-> Puerto Rico <-> Miami NAP (Equinix MI1)',
          landingStations: 'Baie-Mahault · San Juan · Miami MI1',
          status: 'DEGRADED_REROUTED',
          latencyMs: 68.4,
          baselineLatencyMs: 28.5,
          throughputGbps: 4.6,
          capacityGbps: 40.0,
          utilizationPct: 12,
          packetLossPct: 1.42,
          opticalSnrDb: 11.2,
          activePqcTunnels: 2,
          bgpConvergenceMs: 340,
        },
        {
          id: 'ARCOS-1',
          fullName: 'ARCOS-1 Subsea Fiber Ring',
          corridor: 'Miami MI1 <-> Turks & Caicos <-> San Juan <-> Curacao <-> Cartagena',
          landingStations: 'North Miami Beach · San Juan · Willemstad · Cartagena',
          status: 'ACTIVE_FAILOVER_CARRY',
          latencyMs: 41.2,
          baselineLatencyMs: 36.1,
          throughputGbps: 49.4,
          capacityGbps: 60.0,
          utilizationPct: 82,
          packetLossPct: 0.01,
          opticalSnrDb: 21.8,
          activePqcTunnels: 16,
          bgpConvergenceMs: 340,
        },
      ],
    };
  }

  if (mode === 'ARCOS_FAULT_GCF_FAILOVER') {
    return {
      modeLabel: 'ARCOS-1 Cut -> GCF Sovereign Failover',
      summary:
        'Anchor-drag fiber fault isolated on ARCOS-1 southern landing segment. All sovereign financial and SCADA replication streams converged onto GCF/SCF express optical wavelengths in 290 ms.',
      routes: [
        {
          id: 'GCF',
          fullName: 'Global & Southern Caribbean Fiber (GCF/SCF)',
          corridor: 'Guadeloupe CLS <-> Puerto Rico <-> Miami NAP (Equinix MI1)',
          landingStations: 'Baie-Mahault · San Juan · Miami MI1',
          status: 'ACTIVE_FAILOVER_CARRY',
          latencyMs: 30.8,
          baselineLatencyMs: 28.5,
          throughputGbps: 35.2,
          capacityGbps: 40.0,
          utilizationPct: 88,
          packetLossPct: 0.0,
          opticalSnrDb: 23.4,
          activePqcTunnels: 18,
          bgpConvergenceMs: 290,
        },
        {
          id: 'ARCOS-1',
          fullName: 'ARCOS-1 Subsea Fiber Ring',
          corridor: 'Miami MI1 <-> Turks & Caicos <-> San Juan <-> Curacao <-> Cartagena',
          landingStations: 'North Miami Beach · San Juan · Willemstad · Cartagena',
          status: 'FAULT_ISOLATED',
          latencyMs: 0,
          baselineLatencyMs: 36.1,
          throughputGbps: 0,
          capacityGbps: 60.0,
          utilizationPct: 0,
          packetLossPct: 100.0,
          opticalSnrDb: 0.0,
          activePqcTunnels: 0,
          bgpConvergenceMs: 290,
        },
      ],
    };
  }

  return {
    modeLabel: 'Dual-Active Nominal (GCF + ARCOS-1 ECMP)',
    summary:
      'Both GCF (Global & Southern Caribbean Fiber) and ARCOS-1 subsea routes are operating at optimal optical SNR with active-active ML-KEM-768 / Kyber-1024 load balancing.',
    routes: [
      {
        id: 'GCF',
        fullName: 'Global & Southern Caribbean Fiber (GCF/SCF)',
        corridor: 'Guadeloupe CLS <-> Puerto Rico <-> Miami NAP (Equinix MI1)',
        landingStations: 'Baie-Mahault · San Juan · Miami MI1',
        status: 'ACTIVE_PRIMARY',
        latencyMs: 28.5,
        baselineLatencyMs: 28.5,
        throughputGbps: 26.8,
        capacityGbps: 40.0,
        utilizationPct: 67,
        packetLossPct: 0.0,
        opticalSnrDb: 24.6,
        activePqcTunnels: 10,
        bgpConvergenceMs: 0,
      },
      {
        id: 'ARCOS-1',
        fullName: 'ARCOS-1 Subsea Fiber Ring',
        corridor: 'Miami MI1 <-> Turks & Caicos <-> San Juan <-> Curacao <-> Cartagena',
        landingStations: 'North Miami Beach · San Juan · Willemstad · Cartagena',
        status: 'ACTIVE_PRIMARY',
        latencyMs: 36.1,
        baselineLatencyMs: 36.1,
        throughputGbps: 24.1,
        capacityGbps: 60.0,
        utilizationPct: 40,
        packetLossPct: 0.0,
        opticalSnrDb: 22.9,
        activePqcTunnels: 8,
        bgpConvergenceMs: 0,
      },
    ],
  };
}
