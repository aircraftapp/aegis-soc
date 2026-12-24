export type OssVpnEngineId =
  | 'strongswan_rfc9370'
  | 'wireguard_rosenpass'
  | 'openvpn_dco_oqs'
  | 'openbsd_iked'
  | 'libreswan_nss';

export type HybridKemProfile =
  | 'X25519 + ML-KEM-1024 (FIPS 203)'
  | 'X25519 + ML-KEM-768 (FIPS 203)'
  | 'Classic McEliece-460896 + ML-KEM-1024'
  | 'sntrup761 + X25519 (OpenBSD Hybrid)'
  | 'X25519 + ML-KEM-1024 + HQC-192 (BSI CatKDF)';

export type TunnelAuthSuite =
  | 'ML-DSA-65 X.509 (FIPS 204)'
  | 'ML-DSA-87 X.509 (FIPS 204)'
  | 'Rosenpass PQ PSK (120s Rotation)'
  | 'Ed25519 + RFC 8784 PPK';

export type DataPlaneCipher = 'AES-256-GCM-16' | 'ChaCha20-Poly1305';

export interface OssVpnEngineSpec {
  id: OssVpnEngineId;
  name: string;
  shortName: string;
  version: string;
  license: string;
  upstreamRepo: string;
  kernelDatapath: string;
  standards: string[];
  defaultKem: HybridKemProfile;
  defaultAuth: TunnelAuthSuite;
  defaultCipher: DataPlaneCipher;
  handshakeBytes: number;
  medianHandshakeMs: number;
  lineRateGbps: number;
  recommendedMtu: number;
  fragmentationNote: string;
  strengths: string[];
  configFilename: string;
}

export interface ActiveVpnPqcTunnel {
  id: string;
  name: string;
  engineId: OssVpnEngineId;
  localEndpoint: string;
  remoteEndpoint: string;
  localCidr: string;
  remoteCidr: string;
  kemProfile: HybridKemProfile;
  authSuite: TunnelAuthSuite;
  cipher: DataPlaneCipher;
  rekeyIntervalSec: number;
  nextRekeySec: number;
  mtu: number;
  latencyMs: number;
  throughputGbps: number;
  handshakeMs: number;
  rekeyCount: number;
  status: 'ESTABLISHED' | 'REKEYING' | 'DEGRADED';
  lastHandshakeIso: string;
  complianceTags: string[];
}

export interface HandshakeTraceEvent {
  id: string;
  timestamp: string;
  tunnelId: string;
  tunnelName: string;
  engineShort: string;
  phase: string;
  detail: string;
  bytesExchanged: number;
  durationMs: number;
  status: 'VERIFIED' | 'ROTATED';
}

export const OSS_VPN_PQC_ENGINES: OssVpnEngineSpec[] = [
  {
    id: 'strongswan_rfc9370',
    name: 'strongSwan 6.0+ (IKEv2 RFC 9370)',
    shortName: 'strongSwan 6.0',
    version: '6.0.1 + liboqs / OpenSSL 3.5',
    license: 'GPL-2.0',
    upstreamRepo: 'github.com/strongswan/strongswan',
    kernelDatapath: 'Linux XFRM / FreeBSD IPsec ESP',
    standards: ['RFC 9370 (Multiple KE)', 'RFC 9242 (IKE_INTERMEDIATE)', 'NIST FIPS 203/204', 'RFC 8784'],
    defaultKem: 'X25519 + ML-KEM-1024 (FIPS 203)',
    defaultAuth: 'ML-DSA-65 X.509 (FIPS 204)',
    defaultCipher: 'AES-256-GCM-16',
    handshakeBytes: 6420,
    medianHandshakeMs: 1.8,
    lineRateGbps: 38.4,
    recommendedMtu: 1420,
    fragmentationNote: 'Uses RFC 7383 IKEv2 fragmentation (1280 B max fragment) for ML-KEM-1024 + ML-DSA-65 IKE_INTERMEDIATE payloads.',
    strengths: [
      'Full IETF RFC 9370 ADDKE1–ADDKE7 multi-exchange hybrid key agreement',
      'Hardware AES-NI / Intel QAT XFRM kernel data-plane offload',
      'Native PKCS#11 v3.0 integration with Open-Source HSM (Nitrokey NetHSM / CrypTech) for ML-DSA-65 identity keys',
    ],
    configFilename: 'swanctl.conf',
  },
  {
    id: 'wireguard_rosenpass',
    name: 'WireGuard + Rosenpass (Hybrid PQ PSK)',
    shortName: 'WireGuard + Rosenpass',
    version: 'wireguard-linux 1.0 + rosenpass 0.2.2 (Rust)',
    license: 'GPL-2.0 + MIT / Apache-2.0',
    upstreamRepo: 'github.com/rosenpass/rosenpass',
    kernelDatapath: 'Linux/OpenBSD/FreeBSD kernel wireguard.ko',
    standards: ['Noise_IKpsk2', 'Classic McEliece-460896', 'NIST FIPS 203 (ML-KEM-1024)', 'RFC 7539'],
    defaultKem: 'Classic McEliece-460896 + ML-KEM-1024',
    defaultAuth: 'Rosenpass PQ PSK (120s Rotation)',
    defaultCipher: 'ChaCha20-Poly1305',
    handshakeBytes: 526120,
    medianHandshakeMs: 4.6,
    lineRateGbps: 44.2,
    recommendedMtu: 1420,
    fragmentationNote: 'Out-of-band Rosenpass UDP/9999 exchanges McEliece + ML-KEM keys and injects fresh 32-byte PQ PSKs into WireGuard every 120s with zero data-plane wire change.',
    strengths: [
      'Zero modification to audited kernel WireGuard ChaCha20-Poly1305 fast-path',
      'Conservative code-based Classic McEliece + lattice ML-KEM dual-assumption resilience',
      'Memory-safe Rust daemon with formally verified ProVerif protocol model',
    ],
    configFilename: 'wg0-rosenpass-bundle.conf',
  },
  {
    id: 'openvpn_dco_oqs',
    name: 'OpenVPN 2.6 DCO + OpenSSL 3.5 / liboqs',
    shortName: 'OpenVPN DCO + OQS',
    version: 'OpenVPN 2.6.13 + ovpn-dco + OpenSSL 3.5',
    license: 'GPL-2.0 + Apache-2.0',
    upstreamRepo: 'github.com/OpenVPN/openvpn',
    kernelDatapath: 'Linux/FreeBSD ovpn-dco Kernel Data Channel Offload',
    standards: ['TLS 1.3 X25519MLKEM768', 'NIST FIPS 203', 'tls-crypt-v2', 'SecNumCloud 3.2'],
    defaultKem: 'X25519 + ML-KEM-768 (FIPS 203)',
    defaultAuth: 'ML-DSA-65 X.509 (FIPS 204)',
    defaultCipher: 'AES-256-GCM-16',
    handshakeBytes: 4980,
    medianHandshakeMs: 2.4,
    lineRateGbps: 18.6,
    recommendedMtu: 1400,
    fragmentationNote: 'Control channel negotiates TLS 1.3 hybrid groups over reliable UDP/TCP framing; ovpn-dco keeps data packets in kernel space.',
    strengths: [
      'TCP/443 traversal capability for restricted enterprise & remote-access gateways',
      'tls-crypt-v2 adds pre-shared 256-bit symmetric PQ confidentiality on initial handshake',
      'Drop-in OpenSSL 3.5 native PQC groups without proprietary appliances',
    ],
    configFilename: 'aegis-pqc-dco.ovpn',
  },
  {
    id: 'openbsd_iked',
    name: 'OpenBSD iked(8) + ipsec(4) Sovereign BSD',
    shortName: 'OpenBSD iked(8)',
    version: 'OpenBSD 7.7 Base System',
    license: 'ISC License (Permissive)',
    upstreamRepo: 'github.com/openbsd/src/tree/master/sbin/iked',
    kernelDatapath: 'OpenBSD kernel ipsec(4) + pf(4) + CARP/pfsync',
    standards: ['RFC 7296 / RFC 9370', 'sntrup761x25519', 'CARP HA', 'pledge(2) / unveil(2)'],
    defaultKem: 'sntrup761 + X25519 (OpenBSD Hybrid)',
    defaultAuth: 'Ed25519 + RFC 8784 PPK',
    defaultCipher: 'ChaCha20-Poly1305',
    handshakeBytes: 3840,
    medianHandshakeMs: 1.5,
    lineRateGbps: 26.8,
    recommendedMtu: 1410,
    fragmentationNote: 'Privilege-separated iked(8) sandboxed with pledge(2)/unveil(2); automatic IKEv2 fragmentation and CARP active/passive state sync.',
    strengths: [
      'Permissive ISC-licensed base-system stack audited line-by-line by OpenBSD',
      'Strict privilege separation (parent/ca/ikev2 processes) mitigates parser CVEs',
      'Native pf(4) anchor integration and sub-second CARP/pfsync HA failover',
    ],
    configFilename: 'iked.conf',
  },
  {
    id: 'libreswan_nss',
    name: 'Libreswan 5.x + NSS (FIPS XFRM)',
    shortName: 'Libreswan 5.2',
    version: 'Libreswan 5.2 + NSS 3.108',
    license: 'GPL-2.0 + MPL-2.0',
    upstreamRepo: 'github.com/libreswan/libreswan',
    kernelDatapath: 'Linux XFRM + NIC ESP Hardware Offload',
    standards: ['RFC 9370 (ADDKE1 ML-KEM-1024)', 'RFC 8784 (PPK)', 'FIPS 140-3 NSS', 'CNSA 2.0'],
    defaultKem: 'X25519 + ML-KEM-1024 + HQC-192 (BSI CatKDF)',
    defaultAuth: 'ML-DSA-87 X.509 (FIPS 204)',
    defaultCipher: 'AES-256-GCM-16',
    handshakeBytes: 7180,
    medianHandshakeMs: 2.1,
    lineRateGbps: 36.5,
    recommendedMtu: 1420,
    fragmentationNote: 'Supports RFC 9370 ADDKE1 ML-KEM-1024 plus mandatory RFC 8784 PPK defense-in-depth for RHEL/AlmaLinux/Debian FIPS nodes.',
    strengths: [
      'SELinux-confined pluto daemon with FIPS 140-3 validated NSS crypto backend',
      'Hardware NIC ESP offload (Mellanox ConnectX / Intel E810) for multi-10G trunks',
      'Simultaneous RFC 9370 hybrid KEM + RFC 8784 static/QKD PPK enforcement',
    ],
    configFilename: 'aegis-libreswan-pqc.conf',
  },
];

export const INITIAL_VPN_PQC_TUNNELS: ActiveVpnPqcTunnel[] = [
  {
    id: 'vpn-par-fra-01',
    name: 'Paris 3DS OUTSCALE ↔ Frankfurt OVHcloud Sovereign DCI',
    engineId: 'strongswan_rfc9370',
    localEndpoint: '195.154.22.10:4500',
    remoteEndpoint: '51.89.144.20:4500',
    localCidr: '10.40.0.0/16',
    remoteCidr: '10.50.0.0/16',
    kemProfile: 'X25519 + ML-KEM-1024 (FIPS 203)',
    authSuite: 'ML-DSA-65 X.509 (FIPS 204)',
    cipher: 'AES-256-GCM-16',
    rekeyIntervalSec: 1800,
    nextRekeySec: 742,
    mtu: 1420,
    latencyMs: 9.4,
    throughputGbps: 18.6,
    handshakeMs: 1.7,
    rekeyCount: 48,
    status: 'ESTABLISHED',
    lastHandshakeIso: '2026-12-23T18:42:10Z',
    complianceTags: ['SecNumCloud 3.2', 'RFC 9370', 'NIS2', 'DORA'],
  },
  {
    id: 'vpn-zrh-muc-02',
    name: 'Zurich HSM-7 Vault ↔ Munich Purdue L3.5 OT Conduit',
    engineId: 'wireguard_rosenpass',
    localEndpoint: '185.19.88.14:51820',
    remoteEndpoint: '194.25.102.41:51820',
    localCidr: '10.90.10.0/24',
    remoteCidr: '172.24.35.0/24',
    kemProfile: 'Classic McEliece-460896 + ML-KEM-1024',
    authSuite: 'Rosenpass PQ PSK (120s Rotation)',
    cipher: 'ChaCha20-Poly1305',
    rekeyIntervalSec: 120,
    nextRekeySec: 54,
    mtu: 1420,
    latencyMs: 6.2,
    throughputGbps: 24.1,
    handshakeMs: 4.4,
    rekeyCount: 312,
    status: 'ESTABLISHED',
    lastHandshakeIso: '2026-12-23T18:51:40Z',
    complianceTags: ['IEC 62443', 'BSI TR-02102', 'FIPS 203'],
  },
  {
    id: 'vpn-mrs-bru-03',
    name: 'Marseille Subsea CLS ↔ Brussels Sovereign SOC Core',
    engineId: 'openbsd_iked',
    localEndpoint: '193.51.40.8:4500',
    remoteEndpoint: '193.190.12.77:4500',
    localCidr: '10.120.0.0/16',
    remoteCidr: '10.130.0.0/16',
    kemProfile: 'sntrup761 + X25519 (OpenBSD Hybrid)',
    authSuite: 'Ed25519 + RFC 8784 PPK',
    cipher: 'ChaCha20-Poly1305',
    rekeyIntervalSec: 900,
    nextRekeySec: 318,
    mtu: 1410,
    latencyMs: 14.1,
    throughputGbps: 14.8,
    handshakeMs: 1.5,
    rekeyCount: 96,
    status: 'ESTABLISHED',
    lastHandshakeIso: '2026-12-23T18:45:02Z',
    complianceTags: ['LPM OIV', 'ANSSI RéCyF', 'CARP HA'],
  },
  {
    id: 'vpn-lyn-tls-04',
    name: 'Lyon HDS Remote Access ↔ Toulouse Atempo WORM Vault',
    engineId: 'openvpn_dco_oqs',
    localEndpoint: '194.199.18.5:1194',
    remoteEndpoint: '195.83.210.12:1194',
    localCidr: '10.72.0.0/16',
    remoteCidr: '10.78.0.0/16',
    kemProfile: 'X25519 + ML-KEM-768 (FIPS 203)',
    authSuite: 'ML-DSA-65 X.509 (FIPS 204)',
    cipher: 'AES-256-GCM-16',
    rekeyIntervalSec: 3600,
    nextRekeySec: 1845,
    mtu: 1400,
    latencyMs: 11.3,
    throughputGbps: 9.7,
    handshakeMs: 2.3,
    rekeyCount: 22,
    status: 'ESTABLISHED',
    lastHandshakeIso: '2026-12-23T18:22:15Z',
    complianceTags: ['HDS', 'ANSSI 3-2-1-1-0', 'OpenSSL 3.5'],
  },
  {
    id: 'vpn-ams-sto-05',
    name: 'Amsterdam IX Edge ↔ Stockholm Exoscale Sovereign Enclave',
    engineId: 'libreswan_nss',
    localEndpoint: '145.100.34.9:4500',
    remoteEndpoint: '194.182.164.22:4500',
    localCidr: '10.210.0.0/16',
    remoteCidr: '10.220.0.0/16',
    kemProfile: 'X25519 + ML-KEM-1024 + HQC-192 (BSI CatKDF)',
    authSuite: 'ML-DSA-87 X.509 (FIPS 204)',
    cipher: 'AES-256-GCM-16',
    rekeyIntervalSec: 1800,
    nextRekeySec: 1090,
    mtu: 1420,
    latencyMs: 17.8,
    throughputGbps: 21.4,
    handshakeMs: 2.1,
    rekeyCount: 64,
    status: 'ESTABLISHED',
    lastHandshakeIso: '2026-12-23T18:36:50Z',
    complianceTags: ['DORA', 'CNSA 2.0', 'FIPS 140-3 NSS'],
  },
];

export const INITIAL_HANDSHAKE_TRACES: HandshakeTraceEvent[] = [
  {
    id: 'tr-101',
    timestamp: '18:51:40 UTC',
    tunnelId: 'vpn-zrh-muc-02',
    tunnelName: 'Zurich HSM-7 Vault ↔ Munich Purdue L3.5 OT Conduit',
    engineShort: 'WireGuard + Rosenpass',
    phase: 'RP_INIT_HELLO → RP_RESP_HELLO → wg set preshared-key',
    detail: 'Classic McEliece-460896 + ML-KEM-1024 hybrid key rotated into kernel wg0 (32-byte PQ PSK)',
    bytesExchanged: 526120,
    durationMs: 4.4,
    status: 'ROTATED',
  },
  {
    id: 'tr-102',
    timestamp: '18:45:02 UTC',
    tunnelId: 'vpn-mrs-bru-03',
    tunnelName: 'Marseille Subsea CLS ↔ Brussels Sovereign SOC Core',
    engineShort: 'OpenBSD iked(8)',
    phase: 'IKE_SA_INIT (sntrup761x25519) → IKE_AUTH (Ed25519 + PPK)',
    detail: 'Hybrid PQ IKEv2 SA installed in ipsec(4) SADB; CARP/pfsync state mirrored to standby',
    bytesExchanged: 3840,
    durationMs: 1.5,
    status: 'VERIFIED',
  },
  {
    id: 'tr-103',
    timestamp: '18:42:10 UTC',
    tunnelId: 'vpn-par-fra-01',
    tunnelName: 'Paris 3DS OUTSCALE ↔ Frankfurt OVHcloud Sovereign DCI',
    engineShort: 'strongSwan 6.0',
    phase: 'IKE_SA_INIT → IKE_INTERMEDIATE (ADDKE1 ML-KEM-1024) → IKE_AUTH (ML-DSA-65)',
    detail: 'RFC 9370 multi-exchange completed with Open-Source HSM (NetHSM / CrypTech) PKCS#11 signing; XFRM ESP AES-256-GCM active',
    bytesExchanged: 6420,
    durationMs: 1.7,
    status: 'VERIFIED',
  },
];

export function generateOssTunnelConfig(tunnel: ActiveVpnPqcTunnel): {
  filename: string;
  language: string;
  configText: string;
  verifyCli: string;
} {
  const localIp = tunnel.localEndpoint.split(':')[0];
  const remoteIp = tunnel.remoteEndpoint.split(':')[0];
  const safeId = tunnel.id.replace(/[^a-zA-Z0-9_-]/g, '_');

  switch (tunnel.engineId) {
    case 'strongswan_rfc9370': {
      const kemProposal = tunnel.kemProfile.includes('ML-KEM-768')
        ? 'aes256gcm16-prfsha384-x25519-ke1_mlkem768'
        : tunnel.kemProfile.includes('HQC')
          ? 'aes256gcm16-prfsha512-x25519-ke1_mlkem1024-ke2_hqc192'
          : 'aes256gcm16-prfsha384-x25519-ke1_mlkem1024';
      const espProposal =
        tunnel.cipher === 'ChaCha20-Poly1305'
          ? 'chacha20poly1305-x25519-ke1_mlkem1024'
          : 'aes256gcm16-x25519-ke1_mlkem1024';

      return {
        filename: `${safeId}-swanctl.conf`,
        language: 'ini',
        configText: `# AegisCore Open-Source PQC IPsec Profile — strongSwan 6.0+ (RFC 9370)
# Tunnel: ${tunnel.name}
connections {
  ${safeId} {
    version = 2
    local_addrs = ${localIp}
    remote_addrs = ${remoteIp}
    fragmentation = yes
    proposals = ${kemProposal}
    rekey_time = ${tunnel.rekeyIntervalSec}s
    dpd_delay = 15s

    local {
      auth = pubkey
      certs = /etc/swanctl/x509/${safeId}-mldsa65.pem
      id = ${safeId}.aegiscore.eu
    }
    remote {
      auth = pubkey
      id = peer-${safeId}.aegiscore.eu
    }
    children {
      ${safeId}_net {
        local_ts = ${tunnel.localCidr}
        remote_ts = ${tunnel.remoteCidr}
        esp_proposals = ${espProposal}
        rekey_time = ${Math.max(300, Math.floor(tunnel.rekeyIntervalSec / 2))}s
        dpd_action = restart
        start_action = trap
        if_id_in = 42
        if_id_out = 42
      }
    }
  }
}

# PKCS#11 v3.0 HSM-7 binding (strongswan.d/charon/pkcs11.conf)
# load = yes ; modules { nethsm_softhsm2 { path = /usr/lib/x86_64-linux-gnu/softhsm/libsofthsm2.so } }`,
        verifyCli: `swanctl --load-all && swanctl --list-sas --ike ${safeId} && ip -s xfrm state`,
      };
    }

    case 'wireguard_rosenpass':
      return {
        filename: `${safeId}-wg-rosenpass.toml`,
        language: 'toml',
        configText: `# ===================================================================
# 1) /etc/wireguard/wg_${safeId}.conf (Kernel WireGuard Fast-Path)
# Tunnel: ${tunnel.name}
# ===================================================================
[Interface]
Address = ${tunnel.localCidr.replace('/16', '/30').replace('/24', '/30')}
ListenPort = 51820
MTU = ${tunnel.mtu}
PrivateKey = <STORED_IN_TPM2_OR_HSM_SEALED_FILE>

[Peer]
PublicKey = <REMOTE_X25519_PUBKEY>
Endpoint = ${tunnel.remoteEndpoint}
AllowedIPs = ${tunnel.remoteCidr}
PersistentKeepalive = 15
# PresharedKey is dynamically rotated every ${tunnel.rekeyIntervalSec}s by Rosenpass

# ===================================================================
# 2) /etc/rosenpass/${safeId}.toml (Rust Classic McEliece + ML-KEM-1024)
# ===================================================================
listen = ["${localIp}:9999"]
verbosity = "Verbose"
public_key = "/etc/rosenpass/pqpk-${safeId}.bin"
secret_key = "/etc/rosenpass/pqsk-${safeId}.bin"

[[peers]]
public_key = "/etc/rosenpass/peer-${safeId}-mceliece460896-mlkem1024.pub"
endpoint = "${remoteIp}:9999"
key_out = "/run/rosenpass/${safeId}.psk"
exchange_command = ["wg", "set", "wg_${safeId}", "peer", "<REMOTE_X25519_PUBKEY>", "preshared-key", "/run/rosenpass/${safeId}.psk"]`,
        verifyCli: `wg show wg_${safeId} && rosenpass exchange-config /etc/rosenpass/${safeId}.toml`,
      };

    case 'openvpn_dco_oqs':
      return {
        filename: `${safeId}-openvpn-dco.conf`,
        language: 'conf',
        configText: `# AegisCore Open-Source PQC Profile — OpenVPN 2.6 DCO + OpenSSL 3.5 / liboqs
# Tunnel: ${tunnel.name}
dev tun_${safeId}
proto udp4
local ${localIp}
remote ${remoteIp} 1194
port 1194
tun-mtu ${tunnel.mtu}
mssfix 1360

# Kernel Data Channel Offload (ovpn-dco) + AEAD Data Plane
data-ciphers ${tunnel.cipher === 'ChaCha20-Poly1305' ? 'CHACHA20-POLY1305:AES-256-GCM' : 'AES-256-GCM:CHACHA20-POLY1305'}
data-ciphers-fallback AES-256-GCM

# TLS 1.3 Post-Quantum Hybrid Key Agreement (OpenSSL 3.5 / oqsprovider)
tls-version-min 1.3
tls-groups ${tunnel.kemProfile.includes('1024') ? 'SecP384r1MLKEM1024:X25519MLKEM768' : 'X25519MLKEM768:X25519'}
tls-crypt-v2 /etc/openvpn/keys/${safeId}-tls-crypt-v2.key
reneg-sec ${tunnel.rekeyIntervalSec}

# ML-DSA-65 / Mutual X.509 Identity Verification
ca /etc/openvpn/pki/aegis-root-mldsa65.crt
cert /etc/openvpn/pki/${safeId}.crt
key /etc/openvpn/pki/${safeId}.key
remote-cert-tls server
route ${tunnel.remoteCidr}`,
        verifyCli: `openvpn --config /etc/openvpn/${safeId}-openvpn-dco.conf --show-groups && ip link show tun_${safeId}`,
      };

    case 'openbsd_iked':
      return {
        filename: `${safeId}-iked.conf`,
        language: 'conf',
        configText: `# AegisCore Sovereign OpenBSD iked(8) + ipsec(4) Hybrid PQC Configuration
# Tunnel: ${tunnel.name}
# Hardened with pledge(2), unveil(2), and CARP/pfsync HA

set fragmentation
set dpd_check_interval 15

ikev2 "${safeId}" active esp \\
    from ${tunnel.localCidr} to ${tunnel.remoteCidr} \\
    local ${localIp} peer ${remoteIp} \\
    ikesa enc chacha20-poly1305 prf hmac-sha2-384 group sntrup761x25519 \\
    childsa enc ${tunnel.cipher === 'ChaCha20-Poly1305' ? 'chacha20-poly1305' : 'aes-256-gcm'} group sntrup761x25519 \\
    srcid ${safeId}.aegiscore.eu dstid peer-${safeId}.aegiscore.eu \\
    lifetime ${tunnel.rekeyIntervalSec} \\
    tag "AEGIS_PQC_${safeId.toUpperCase()}"

# Corresponding /etc/pf.conf sovereign anchor rule:
# pass in quick on enc0 proto ipencap from ${remoteCidrOrAny(tunnel.remoteCidr)} to ${tunnel.localCidr} tagged AEGIS_PQC_${safeId.toUpperCase()} keep state`,
        verifyCli: `ikectl reload && ikectl show sa && ipsecctl -sa`,
      };

    case 'libreswan_nss':
      return {
        filename: `${safeId}-libreswan.conf`,
        language: 'conf',
        configText: `# AegisCore Open-Source PQC Profile — Libreswan 5.2 + FIPS NSS (RFC 9370 + RFC 8784)
# Tunnel: ${tunnel.name}
conn ${safeId}
    ikev2=insist
    left=${localIp}
    leftsubnet=${tunnel.localCidr}
    leftid=@${safeId}.aegiscore.eu
    leftcert=${safeId}-mldsa87-nss
    right=${remoteIp}
    rightsubnet=${tunnel.remoteCidr}
    rightid=@peer-${safeId}.aegiscore.eu
    authby=rsasig

    # RFC 9370 Hybrid Classical + ML-KEM-1024 + RFC 8784 PQ PPK Defense-in-Depth
    ike=aes_gcm_c_256-sha2_384;dh19-ml_kem_1024
    esp=aes_gcm_c_256;dh19-ml_kem_1024
    ppk=insist
    ppk-ids=aegis-qkd-ppk-01
    ikelifetime=${tunnel.rekeyIntervalSec}s
    salifetime=${Math.max(300, Math.floor(tunnel.rekeyIntervalSec / 2))}s
    fragmentation=yes
    nic-offload=auto
    auto=start`,
        verifyCli: `ipsec auto --replace ${safeId} && ipsec whack --trafficstatus && ipsec status | grep -A 8 ${safeId}`,
      };
  }
}

function remoteCidrOrAny(cidr: string): string {
  return cidr || 'any';
}
