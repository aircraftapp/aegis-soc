export interface EncryptedTunnelCorridor {
  id: string;
  label: string;
  sourceHubId: string;
  targetHubId: string;
  sourceName: string;
  targetName: string;
  sourceCoords: [number, number]; // [lng, lat]
  targetCoords: [number, number]; // [lng, lat]
  throughputGbps: number;
  packetRateMpps: number;
  rttMs: number;
  protocol: 'RFC 9370 IKEv2 + QKD-014' | 'WireGuard PQC Mesh' | 'Subsea MACsec + ML-KEM' | 'HSM NTLS + CARP pfsync';
  cipherSuite: string;
  hsmSlotBinding: string;
  rekeyIntervalSec: number;
  color: string;
  glowColor: string;
  forwardPackets: number;
  reversePackets: number;
  durationSec: number;
}

export const MULTI_GIGABIT_ENCRYPTED_TUNNELS: EncryptedTunnelCorridor[] = [
  {
    id: 'tun-par-fra-100g',
    label: 'PAR-SNC ↔ FRA-IXP',
    sourceHubId: 'hub-paris',
    targetHubId: 'hub-frankfurt',
    sourceName: 'Paris Sovereign Core',
    targetName: 'Frankfurt DE-CIX Enclave',
    sourceCoords: [2.3522, 48.8566],
    targetCoords: [8.6821, 50.1109],
    throughputGbps: 100,
    packetRateMpps: 14.2,
    rttMs: 6.4,
    protocol: 'RFC 9370 IKEv2 + QKD-014',
    cipherSuite: 'AES-256-GCM + ML-KEM-1024 + ETSI QKD',
    hsmSlotBinding: 'LUNA7-PAR-01 (0x0011) ↔ LUNA7-FRA-02 (0x0021)',
    rekeyIntervalSec: 300,
    color: '#10b981',
    glowColor: '#34d399',
    forwardPackets: 7,
    reversePackets: 5,
    durationSec: 1.45,
  },
  {
    id: 'tun-ams-fra-100g',
    label: 'AMS-DR ↔ FRA-IXP',
    sourceHubId: 'hub-amsterdam',
    targetHubId: 'hub-frankfurt',
    sourceName: 'Amsterdam Sovereign DR',
    targetName: 'Frankfurt DE-CIX Enclave',
    sourceCoords: [4.9041, 52.3676],
    targetCoords: [8.6821, 50.1109],
    throughputGbps: 100,
    packetRateMpps: 15.1,
    rttMs: 5.2,
    protocol: 'HSM NTLS + CARP pfsync',
    cipherSuite: 'TLS 1.3 mTLS + ML-DSA-65 + AES-256-KWP',
    hsmSlotBinding: 'NETHSM-AMS-04 (0x0111) ↔ LUNA7-FRA-02 (0x0021)',
    rekeyIntervalSec: 180,
    color: '#22d3ee',
    glowColor: '#67e8f9',
    forwardPackets: 7,
    reversePackets: 5,
    durationSec: 1.35,
  },
  {
    id: 'tun-par-ams-80g',
    label: 'PAR-SNC ↔ AMS-DR',
    sourceHubId: 'hub-paris',
    targetHubId: 'hub-amsterdam',
    sourceName: 'Paris Sovereign Core',
    targetName: 'Amsterdam Sovereign DR',
    sourceCoords: [2.3522, 48.8566],
    targetCoords: [4.9041, 52.3676],
    throughputGbps: 80,
    packetRateMpps: 11.4,
    rttMs: 7.9,
    protocol: 'WireGuard PQC Mesh',
    cipherSuite: 'ChaCha20-Poly1305 + X25519 + ML-KEM-1024',
    hsmSlotBinding: 'LUNA7-PAR-01 (0x0011) ↔ NETHSM-AMS-04 (0x0111)',
    rekeyIntervalSec: 300,
    color: '#14b8a6',
    glowColor: '#5eead4',
    forwardPackets: 6,
    reversePackets: 4,
    durationSec: 1.65,
  },
  {
    id: 'tun-par-mia-60g',
    label: 'PAR-SNC ↔ MIA-NAP',
    sourceHubId: 'hub-paris',
    targetHubId: 'hub-miami',
    sourceName: 'Paris Sovereign Core',
    targetName: 'Miami NAP (ARCOS-1)',
    sourceCoords: [2.3522, 48.8566],
    targetCoords: [-80.1918, 25.7617],
    throughputGbps: 60,
    packetRateMpps: 8.7,
    rttMs: 92.4,
    protocol: 'Subsea MACsec + ML-KEM',
    cipherSuite: 'IEEE 802.1AE GCM-AES-XPN-256 + ML-KEM-1024',
    hsmSlotBinding: 'LUNA7-PAR-01 (0x0011) ↔ LUNA7-NYC-03 (0x0031)',
    rekeyIntervalSec: 600,
    color: '#06b6d4',
    glowColor: '#38bdf8',
    forwardPackets: 6,
    reversePackets: 4,
    durationSec: 2.35,
  },
  {
    id: 'tun-mia-gcf-40g',
    label: 'MIA-NAP ↔ GCF-HUB',
    sourceHubId: 'hub-miami',
    targetHubId: 'hub-guadeloupe',
    sourceName: 'Miami NAP (ARCOS-1)',
    targetName: 'Pointe-à-Pitre GCF Subsea Hub',
    sourceCoords: [-80.1918, 25.7617],
    targetCoords: [-61.5331, 16.2413],
    throughputGbps: 40,
    packetRateMpps: 6.1,
    rttMs: 28.1,
    protocol: 'WireGuard PQC Mesh',
    cipherSuite: 'AES-256-GCM + ML-KEM-1024 + SLH-DSA-256f',
    hsmSlotBinding: 'LUNA7-NYC-03 (0x0031) ↔ GCF Edge HSM',
    rekeyIntervalSec: 300,
    color: '#34d399',
    glowColor: '#6ee7b7',
    forwardPackets: 5,
    reversePackets: 3,
    durationSec: 1.95,
  },
  {
    id: 'tun-fra-sgp-40g',
    label: 'FRA-IXP ↔ SGP-RELAY',
    sourceHubId: 'hub-frankfurt',
    targetHubId: 'hub-singapore',
    sourceName: 'Frankfurt DE-CIX Enclave',
    targetName: 'Singapore APAC Sovereign Relay',
    sourceCoords: [8.6821, 50.1109],
    targetCoords: [103.8198, 1.3521],
    throughputGbps: 40,
    packetRateMpps: 5.8,
    rttMs: 154.6,
    protocol: 'RFC 9370 IKEv2 + QKD-014',
    cipherSuite: 'AES-256-GCM + ML-KEM-1024 + HQC-192',
    hsmSlotBinding: 'LUNA7-FRA-02 (0x0021) ↔ APAC PQC Enclave',
    rekeyIntervalSec: 300,
    color: '#2dd4bf',
    glowColor: '#99f6e4',
    forwardPackets: 5,
    reversePackets: 4,
    durationSec: 2.55,
  },
];

export const TOTAL_ENCRYPTED_TUNNEL_GBPS = MULTI_GIGABIT_ENCRYPTED_TUNNELS.reduce(
  (sum, t) => sum + t.throughputGbps,
  0
);

export const TOTAL_ENCRYPTED_TUNNEL_MPPS = Number(
  MULTI_GIGABIT_ENCRYPTED_TUNNELS.reduce((sum, t) => sum + t.packetRateMpps, 0).toFixed(1)
);
