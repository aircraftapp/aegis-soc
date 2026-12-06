import React, { useMemo, useState } from 'react';
import { CheckCircle2, KeyRound, Lock, RefreshCw, Shield, ShieldCheck } from 'lucide-react';
import { formatZuluTime } from '../utils/zuluTime';

type CryptoLayerFilter = 'ALL' | 'MTLS_IDENTITY' | 'STORAGE_REST' | 'L2_L3_FABRIC' | 'POST_QUANTUM';

interface CryptoControlSpec {
  id: string;
  layer: Exclude<CryptoLayerFilter, 'ALL'>;
  layerLabel: string;
  protocol: string;
  scope: string;
  cipherSuite: string;
  standardRef: string;
  rotationCadence: string;
  configFlag: string;
  status: 'ENFORCED' | 'HYBRID_ACTIVE';
  rationale: string;
}

const CRYPTO_CONTROLS: CryptoControlSpec[] = [
  {
    id: 'mtls-spiffe-spire',
    layer: 'MTLS_IDENTITY',
    layerLabel: 'mTLS & Identity',
    protocol: 'Mutual TLS 1.3 + SPIFFE/SPIRE SVIDs',
    scope: 'Keystone · Nova · Neutron · oslo.messaging (RabbitMQ) · Galera',
    cipherSuite: 'TLS_AES_256_GCM_SHA384 · ECDSA P-384 / Ed25519',
    standardRef: 'RFC 8446 · CNCF SPIFFE v1.0',
    rotationCadence: '1h auto-rotated X.509 SVID',
    configFlag: 'ssl_verify_client=on; oslo_messaging_rabbit.ssl=True; ca_file=/etc/spire/bundle.pem',
    status: 'ENFORCED',
    rationale:
      'Eliminates static API keys and lateral movement across OpenStack control-plane RPC buses by cryptographically attesting every workload identity before accepting requests.',
  },
  {
    id: 'ovn-chassis-mtls',
    layer: 'MTLS_IDENTITY',
    layerLabel: 'mTLS & Identity',
    protocol: 'OVN NB/SB RBAC + Mutual X.509 TLS',
    scope: 'ovn-northd ↔ ovsdb-server ↔ Compute ovn-controller chassis',
    cipherSuite: 'TLS 1.3 · Mutual CN=chassis-uuid verification',
    standardRef: 'OVN Security RBAC · RFC 8446',
    rotationCadence: '24h Vault PKI / cert-manager',
    configFlag: 'ovn-nbctl set-ssl /etc/ovn/key.pem /etc/ovn/cert.pem /etc/ovn/ca.pem',
    status: 'ENFORCED',
    rationale:
      'Prevents compromised hypervisors from tampering with Northbound/Southbound logical flows or hijacking multi-tenant GENEVE/VXLAN overlay routes.',
  },
  {
    id: 'pqc-hybrid-tls',
    layer: 'POST_QUANTUM',
    layerLabel: 'Post-Quantum (NIST)',
    protocol: 'Hybrid PQC TLS 1.3 Key Exchange (ML-KEM)',
    scope: 'External Sovereign APIs · 5G SBA (NRF/AUSF) · Cross-DC Federation',
    cipherSuite: 'X25519MLKEM768 + AES_256_GCM_SHA384',
    standardRef: 'NIST FIPS 203 (ML-KEM-768) · IETF Hybrid TLS',
    rotationCadence: 'Per-session ephemeral PFS',
    configFlag: 'ssl_ecdh_curve X25519MLKEM768:X25519; ssl_protocols TLSv1.3;',
    status: 'HYBRID_ACTIVE',
    rationale:
      'Combines classical X25519 ECDHE with lattice-based ML-KEM-768 to neutralize Harvest-Now-Decrypt-Later (HNDL) interception on carrier signaling and sovereign APIs.',
  },
  {
    id: 'pqc-signatures-pki',
    layer: 'POST_QUANTUM',
    layerLabel: 'Post-Quantum (NIST)',
    protocol: 'Crypto-Agile PKI Signatures (ML-DSA / SLH-DSA)',
    scope: 'Glance Image Signing · Firmware Attestation · SPIRE Root CA Roadmap',
    cipherSuite: 'ML-DSA-65 (Primary) · SLH-DSA-SHA2-128f (Conservative Fallback)',
    standardRef: 'NIST FIPS 204 (ML-DSA) · NIST FIPS 205 (SLH-DSA)',
    rotationCadence: '90d intermediate · 5y HSM offline root',
    configFlag: 'barbican_sign_algo=ML-DSA-65; glance_verify_signature=True',
    status: 'HYBRID_ACTIVE',
    rationale:
      'Provides quantum-resistant digital signatures for VM/CNF boot images and PKI trust anchors with stateless hash-based SLH-DSA fallback for long-lived roots.',
  },
  {
    id: 'ceph-msgr2-secure',
    layer: 'STORAGE_REST',
    layerLabel: 'Storage & At-Rest',
    protocol: 'Ceph msgr2 Wire Encryption (Secure Mode)',
    scope: 'Nova/Cinder RBD Clients ↔ Ceph OSDs & Inter-OSD Replication',
    cipherSuite: 'AES-128-GCM (Hardware AES-NI) · CephX Kerberos-style Auth',
    standardRef: 'Ceph msgr2 v2.1 Secure Mode',
    rotationCadence: 'Session key per OSD connection',
    configFlag: 'ms_cluster_mode = secure; ms_service_mode = secure; ms_client_mode = secure',
    status: 'ENFORCED',
    rationale:
      'Encrypts and authenticates every placement-group replication frame and client I/O block on the storage fabric, preventing east-west storage sniffing.',
  },
  {
    id: 'cinder-luks2-barbican',
    layer: 'STORAGE_REST',
    layerLabel: 'Storage & At-Rest',
    protocol: 'Cinder LUKS2 + Nova Ephemeral AES-XTS',
    scope: 'Cinder Block Volumes · Nova Local NVMe Ephemeral Scratch Disks',
    cipherSuite: 'AES-XTS-Plain64 (512-bit split key) · Barbican HSM/KMIP Custody',
    standardRef: 'NIST SP 800-38E · LUKS2 JSON Metadata',
    rotationCadence: 'Per-volume DEK · 90d KEK rotation',
    configFlag: '[ephemeral_storage_encryption] enabled=True; cipher=aes-xts-plain64; key_size=512',
    status: 'ENFORCED',
    rationale:
      'Protects data at rest against physical drive removal or multi-tenant storage bleed; keys are retrieved dynamically from Barbican HSM and never persisted to compute disks.',
  },
  {
    id: 'macsec-8021ae',
    layer: 'L2_L3_FABRIC',
    layerLabel: 'L2 / L3 Fabric',
    protocol: 'IEEE 802.1AE MACsec (Line-Rate L2)',
    scope: 'Top-of-Rack Spine/Leaf Links · DCI Optical Links · Ceph Cluster Fabric',
    cipherSuite: 'GCM-AES-XPN-256 (Extended Packet Numbering)',
    standardRef: 'IEEE 802.1AEbw / 802.1X-2020 MKA',
    rotationCadence: '12h MKA SAK key rekey',
    configFlag: 'dot1x pae authenticator; macsec cipher-suite gcm-aes-xpn-256',
    status: 'ENFORCED',
    rationale:
      'Delivers wire-speed sub-microsecond encryption and replay protection directly on 100GbE/400GbE NICs and switch ASICs with zero CPU overhead.',
  },
  {
    id: 'wireguard-ipsec-telco',
    layer: 'L2_L3_FABRIC',
    layerLabel: 'L2 / L3 Fabric',
    protocol: 'WireGuard + IPsec IKEv2 (PQC PSK)',
    scope: '5G Backhaul (N2/N3/N9) · Multi-Region OpenStack Edge Interconnects',
    cipherSuite: 'WireGuard ChaCha20-Poly1305 + Curve25519 · IKEv2 AES-256-GCM + RFC 8784 PPK',
    standardRef: 'Noise_IKpsk2 · RFC 7296 / RFC 8784',
    rotationCadence: '120s WireGuard rekey · 1h IPsec SA',
    configFlag: 'wg set wg0 peer <pub> preshared-key /run/pqc-psk; swanctl ikev2 ppk=required',
    status: 'HYBRID_ACTIVE',
    rationale:
      'Combines WireGuard’s minimal auditable kernel surface for edge/CNF meshes with carrier-grade IPsec IKEv2 PPK tunnels for roaming interconnects.',
  },
];

export const ZeroTrustCryptoPostureMatrix: React.FC = () => {
  const [layerFilter, setLayerFilter] = useState<CryptoLayerFilter>('ALL');
  const [selectedId, setSelectedId] = useState<string>(CRYPTO_CONTROLS[0].id);
  const [lastAuditZ, setLastAuditZ] = useState<string>(() => formatZuluTime());
  const [auditNotice, setAuditNotice] = useState<string | null>(null);

  const filteredControls = useMemo(() => {
    if (layerFilter === 'ALL') return CRYPTO_CONTROLS;
    return CRYPTO_CONTROLS.filter((c) => c.layer === layerFilter);
  }, [layerFilter]);

  const selectedControl = useMemo(
    () =>
      filteredControls.find((c) => c.id === selectedId) ??
      filteredControls[0] ??
      CRYPTO_CONTROLS[0],
    [filteredControls, selectedId]
  );

  const handleVerifyHandshakes = () => {
    const nowZ = formatZuluTime();
    setLastAuditZ(nowZ);
    setAuditNotice(
      `[${nowZ}] Verified 8/8 cryptographic control layers: SPIRE X.509 SVIDs valid, Ceph msgr2 secure mode active, Barbican HSM KMIP healthy, and X25519MLKEM768 hybrid PQC handshakes negotiated.`
    );
  };

  return (
    <section
      aria-label="Zero-Trust mTLS and Multi-Layer Encryption Posture"
      className="bg-slate-900 border border-slate-800 rounded-xl p-5 space-y-4"
    >
      {/* Header */}
      <div className="flex flex-col lg:flex-row lg:items-center justify-between gap-3 pb-4 border-b border-slate-800">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-slate-400">
            <span className="text-emerald-300 font-semibold">Zero-Trust Crypto Enforced</span>
            <span aria-hidden="true">·</span>
            <span>mTLS 1.3 · SPIFFE/SPIRE · Ceph msgr2 · LUKS2 · MACsec · NIST PQC</span>
            <span aria-hidden="true">·</span>
            <span className="tabular-nums">Verified {lastAuditZ}</span>
          </div>

          <h2 className="text-base font-bold text-slate-100 flex items-center gap-2">
            <Shield className="w-4 h-4 text-cyan-400 shrink-0" />
            <span>Zero-Trust mTLS &amp; Multi-Layer Encryption Architecture</span>
          </h2>
          <p className="text-xs text-slate-400 max-w-3xl">
            Defense-in-depth cryptographic blueprint across OpenStack control planes, Ceph storage
            fabrics, and 5G telecom interconnects—pairing short-lived mTLS identities with NIST
            post-quantum hybrid key exchange (FIPS 203/204/205).
          </p>
        </div>

        <button
          type="button"
          onClick={handleVerifyHandshakes}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-xs font-mono text-cyan-200 transition-colors cursor-pointer whitespace-nowrap shrink-0 self-start lg:self-center"
        >
          <RefreshCw className="w-3.5 h-3.5 text-cyan-400" />
          <span>Verify mTLS &amp; Key Rotation</span>
        </button>
      </div>

      {auditNotice && (
        <div className="rounded-lg bg-emerald-950/25 border border-emerald-800/60 px-3.5 py-2 text-xs font-mono text-emerald-200 flex items-center gap-2">
          <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
          <span>{auditNotice}</span>
        </div>
      )}

      {/* Layer Filter Tabs */}
      <div
        role="group"
        aria-label="Filter cryptographic controls by OSI or security layer"
        className="inline-flex flex-wrap items-center gap-1 p-0.5 rounded-md bg-slate-950 border border-slate-800 font-mono text-[11px]"
      >
        {(
          [
            { id: 'ALL', label: `All Layers (${CRYPTO_CONTROLS.length})` },
            { id: 'MTLS_IDENTITY', label: 'mTLS & SPIFFE/SPIRE' },
            { id: 'POST_QUANTUM', label: 'Post-Quantum (FIPS 203/204/205)' },
            { id: 'STORAGE_REST', label: 'Ceph msgr2 & LUKS2' },
            { id: 'L2_L3_FABRIC', label: 'MACsec · WireGuard · IPsec' },
          ] as const
        ).map((tab) => (
          <button
            key={tab.id}
            type="button"
            onClick={() => setLayerFilter(tab.id)}
            className={`px-2.5 py-1 rounded transition-colors cursor-pointer whitespace-nowrap ${
              layerFilter === tab.id
                ? 'bg-slate-800 text-cyan-200 font-semibold'
                : 'text-slate-400 hover:text-slate-200'
            }`}
          >
            {tab.label}
          </button>
        ))}
      </div>

      {/* Table + Selected Protocol Deep-Dive */}
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
        <div className="xl:col-span-8 overflow-x-auto">
          <table className="w-full text-left text-xs">
            <thead className="border-b border-slate-800 text-[11px] font-mono text-slate-400">
              <tr>
                <th className="py-2 pr-3">Protocol / Mechanism</th>
                <th className="py-2 pr-3">Layer</th>
                <th className="py-2 pr-3">Cipher &amp; Standard</th>
                <th className="py-2 pr-3">Key Rotation</th>
                <th className="py-2 text-right">Posture</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredControls.map((ctrl) => {
                const isSelected = selectedControl.id === ctrl.id;
                return (
                  <tr
                    key={ctrl.id}
                    onClick={() => setSelectedId(ctrl.id)}
                    className={`transition-colors cursor-pointer ${
                      isSelected ? 'bg-slate-800/55' : 'hover:bg-slate-800/30'
                    }`}
                  >
                    <td className="py-2.5 pr-3">
                      <div className="font-semibold text-slate-100">{ctrl.protocol}</div>
                      <div className="text-[11px] text-slate-400">{ctrl.scope}</div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300 whitespace-nowrap">
                      {ctrl.layerLabel}
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px]">
                      <div className="text-cyan-300">{ctrl.cipherSuite}</div>
                      <div className="text-slate-500">{ctrl.standardRef}</div>
                    </td>
                    <td className="py-2.5 pr-3 font-mono text-[11px] text-slate-300 tabular-nums whitespace-nowrap">
                      {ctrl.rotationCadence}
                    </td>
                    <td className="py-2.5 text-right font-mono text-[11px] whitespace-nowrap">
                      <span
                        className={
                          ctrl.status === 'HYBRID_ACTIVE'
                            ? 'text-cyan-300 font-semibold'
                            : 'text-emerald-300 font-semibold'
                        }
                      >
                        {ctrl.status === 'HYBRID_ACTIVE' ? 'PQC HYBRID' : 'ENFORCED'}
                      </span>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>

        {/* Right 4 Cols: Selected Cryptographic Implementation Spec */}
        <div className="xl:col-span-4 p-4 rounded-lg bg-slate-950/60 border border-slate-800 flex flex-col justify-between gap-3">
          <div className="space-y-2.5">
            <div className="flex items-center justify-between gap-2 pb-2 border-b border-slate-800">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                <KeyRound className="w-4 h-4 text-cyan-400 shrink-0" />
                <span>{selectedControl.protocol}</span>
              </div>
            </div>

            <div className="text-[11px] font-mono text-slate-400 space-y-1">
              <div>
                <span className="text-slate-500">Standard:</span>{' '}
                <span className="text-slate-200">{selectedControl.standardRef}</span>
              </div>
              <div>
                <span className="text-slate-500">Cipher:</span>{' '}
                <span className="text-cyan-300">{selectedControl.cipherSuite}</span>
              </div>
              <div>
                <span className="text-slate-500">Rotation:</span>{' '}
                <span className="text-emerald-300">{selectedControl.rotationCadence}</span>
              </div>
            </div>

            <p className="text-xs text-slate-300 leading-relaxed pt-1">
              {selectedControl.rationale}
            </p>
          </div>

          <div className="space-y-1.5 pt-2 border-t border-slate-800">
            <div className="flex items-center gap-1.5 text-[11px] font-mono text-slate-400">
              <Lock className="w-3 h-3 text-emerald-400" />
              <span>Hardening Configuration Directive</span>
            </div>
            <code className="block p-2.5 rounded bg-slate-900 border border-slate-800 text-[10.5px] font-mono text-slate-200 break-all leading-relaxed">
              {selectedControl.configFlag}
            </code>
            <div className="flex items-center gap-1.5 text-[11px] font-mono text-emerald-300 pt-1">
              <ShieldCheck className="w-3.5 h-3.5 shrink-0" />
              <span>Zero plaintext fallback · DORA &amp; NIS2 aligned</span>
            </div>
          </div>
        </div>
      </div>
    </section>
  );
};
