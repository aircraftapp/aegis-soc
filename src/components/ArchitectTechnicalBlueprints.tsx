import React, { useState } from 'react';
import {
  Cpu,
  KeyRound,
  Layers,
  ShieldCheck,
  Terminal,
  Landmark,
  CheckCircle2,
  ArrowRight,
  Lock,
} from 'lucide-react';
import { Pkcs11ThalesHsmConsole } from './Pkcs11ThalesHsmConsole';

interface ArchitectTechnicalBlueprintsProps {
  onLaunchZtnaConsole?: () => void;
  onOpenResearchLibrary?: () => void;
  onOpenSystemArchitecture?: () => void;
}

type SpecTab = 'diagram' | 'pqc_matrix' | 'os_stacks' | 'hsm_reg' | 'investor_diligence';
type OsTarget = 'openbsd' | 'freebsd' | 'linux';

interface PlaneNodeSpec {
  id: string;
  plane: 'Control Plane' | 'Data Plane' | 'Management Plane';
  daemon: string;
  name: string;
  inboundTrust: string;
  cryptoChannel: string;
  keyLocation: string;
  detail: string;
}

const PLANE_NODES: PlaneNodeSpec[] = [
  {
    id: 'qg-pdp',
    plane: 'Control Plane',
    daemon: 'qg-pdp',
    name: 'Policy Decision Point',
    inboundTrust: 'ML-DSA-65 mTLS client cert + TPM 2.0 / agent attestation + PKCS#11 PoP',
    cryptoChannel: 'TLS 1.3 · X25519MLKEM768 (IANA 0x11EC)',
    keyLocation: 'FIPS 140-3 L3 HSM (Open-Source HSM (Nitrokey NetHSM / CrypTech) 7 / Utimaco Se)',
    detail:
      'Continuous 0–100 risk engine (Auth 0–40, Device Health 0–30, UEBA 0–20, Context 0–10). Issues ML-DSA-65 JWT access tokens (3-min max TTL; 30s high-risk TTL) bound to PEP session nonce.',
  },
  {
    id: 'qg-pki',
    plane: 'Control Plane',
    daemon: 'qg-pki',
    name: '4-Tier PQC PKI & SPIFFE/SPIRE',
    inboundTrust: '2-Person Air-Gapped HSM Ceremony (Root) · Automated ACME / SPIRE (Issuing)',
    cryptoChannel: 'Air-gapped Root CA · TLS 1.3 X25519MLKEM768 OCSP (15m staleness)',
    keyLocation: 'Air-gapped HSM PCIe (Root ML-DSA-87, 20y) + Online HA HSM (ML-DSA-65)',
    detail:
      'Issues 90-day user mTLS certs, 1-year device mTLS certs, and 1-hour SPIFFE/SPIRE ML-DSA-65 X.509 SVIDs for east-west service-to-service workload identity.',
  },
  {
    id: 'qg-pep',
    plane: 'Data Plane',
    daemon: 'qg-pep',
    name: 'Policy Enforcement Point',
    inboundTrust: 'mTLS ML-DSA-65 client cert + Verified Bearer JWT (exp <= 3m, nonce + aud match)',
    cryptoChannel: 'OpenSSL 3.3 + OQS-Provider · X25519MLKEM768 · 0-RTT Disabled',
    keyLocation: 'HSM or TPM 2.0 · ML-KEM-1024 STEK rotated every 4h',
    detail:
      'Terminates hybrid PQC TLS 1.3 and tags admitted sessions into pf(4) identity tables (<ztna_tier1>/<ztna_tier2>) or Linux eBPF/XDP BPF_MAP_TYPE_LRU_HASH (1M concurrent sessions).',
  },
  {
    id: 'qg-psk',
    plane: 'Data Plane',
    daemon: 'qg-psk',
    name: 'WireGuard PQC-PSK & IKEv2 AKE',
    inboundTrust: 'Authenticated Control Plane ML-KEM-768 Encapsulation + RFC 9370 AKE',
    cryptoChannel: 'WireGuard Noise_IKpsk2 (OOB ML-KEM-768 PSK) · iked(8) ake mlkem768',
    keyLocation: 'HSM-derived + explicit_bzero() immediately after wg(8) injection',
    detail:
      'Rotates 256-bit WireGuard PSK hourly via HKDF-SHA256(SS_pqc, "wg-pqc-psk" || peer_id) without kernel modifications, defeating Harvest-Now-Decrypt-Later on WAN tunnels.',
  },
  {
    id: 'qg-audit',
    plane: 'Management Plane',
    daemon: 'qg-audit',
    name: 'Merkle SLH-DSA Audit & CryptoPolicy',
    inboundTrust: 'ML-DSA-87 Admin Cert + Monotonically Sequenced CryptoPolicy Bundles',
    cryptoChannel: 'NATS JetStream TLS 1.3 / X25519MLKEM768 · Offline SLH-DSA Batch Signer',
    keyLocation: 'Offline FIPS 140-3 HSM (SLH-DSA-SHA2-128s, 5y lifecycle)',
    detail:
      'Aggregates access & SOC events into 60-second Merkle trees signed with hash-based SLH-DSA-SHA2-128s (7,856 B sigs, ~1 HSM sign/min) for 5+ year algebraic-attack-free DORA/NIS2/CERT-In proof.',
  },
];

const PQC_PARAM_SPECS = [
  {
    algorithm: 'ML-KEM-768 (FIPS 203)',
    level: 'L3 (AES-192)',
    pkBytes: '1,184 B',
    sigOrCtBytes: '1,088 B (CT)',
    perfAvx2: '~33,000 encap/s',
    usage: 'TLS 1.3 X25519MLKEM768 PEP handshake, RFC 9370 IKEv2 AKE, WireGuard OOB PSK',
  },
  {
    algorithm: 'ML-KEM-1024 (FIPS 203)',
    level: 'L5 (AES-256)',
    pkBytes: '1,568 B',
    sigOrCtBytes: '1,568 B (CT)',
    perfAvx2: '~23,000 encap/s',
    usage: 'Long-lived HSM key wrapping & 4-hour TLS Session Ticket Encryption Key (STEK)',
  },
  {
    algorithm: 'ML-DSA-65 (FIPS 204)',
    level: 'L3 (192-bit)',
    pkBytes: '1,952 B',
    sigOrCtBytes: '3,293 B (Sig)',
    perfAvx2: '~8,700 sign/s · 21K vfy/s',
    usage: 'PDP JWT tokens (3-min TTL, 50K/s target via 3-HSM HA), mTLS certs, SPIFFE SVIDs, OCSP',
  },
  {
    algorithm: 'ML-DSA-87 (FIPS 204)',
    level: 'L5 (256-bit)',
    pkBytes: '2,592 B',
    sigOrCtBytes: '4,627 B (Sig)',
    perfAvx2: '~5,600 sign/s · 14K vfy/s',
    usage: '20-year Offline Root CA, 5-year Intermediate CA, Admin PAP & DORA/NIS2 regulatory reports',
  },
  {
    algorithm: 'SLH-DSA-SHA2-128s (FIPS 205)',
    level: 'L1 Hash-Only',
    pkBytes: '32 B',
    sigOrCtBytes: '7,856 B (Sig)',
    perfAvx2: '~6 sign/s (60s Merkle)',
    usage: 'Immutable 60-second Merkle batch audit log sealing (180d–5yr retention) & firmware signing',
  },
];

const OS_STACKS: Record<
  OsTarget,
  {
    title: string;
    kernelPrimitives: string;
    isolation: string;
    tlsBuild: string;
    codeTitle: string;
    snippet: string;
  }
> = {
  openbsd: {
    title: 'OpenBSD 7.5+ · Default-Deny Auditable PEP',
    kernelPrimitives: 'pf(4) identity-tagged tables · relayd(8) + libqg-relay-filter.so · iked(8) RFC 9370 AKE',
    isolation: 'pledge(2) syscall restriction + unveil(2) filesystem lock + W^X + explicit_bzero()',
    tlsBuild: 'Side-installed OpenSSL 3.3 + OQS-Provider (/opt/qg) · Upstream LibreSSL 4.x PQC patch track',
    codeTitle: '/etc/pf.conf & pledge(2) Hardening Profile',
    snippet: `# /etc/pf.conf — Identity-tagged zero-trust microsegmentation
table <ztna_tier1> persist
table <ztna_tier2> persist
table <ztna_blocked> persist
block in all
block out all
pass in on egress inet proto tcp to port 443 keep state tag ZTNA_PEP
pass out on internal inet proto tcp from <ztna_tier1> to <app-connectors> port 8443 tagged ZTNA_PEP keep state
block out from <ztna_blocked> to any

/* qg-pep OpenBSD syscall & filesystem lock after key load */
unveil("/opt/qg/etc/ssl", "r"); unveil(NULL, NULL);
pledge("stdio inet dns recvfd sendfd", NULL);`,
  },
  freebsd: {
    title: 'FreeBSD 14.1 · Multi-Tenant VNET Jail PEP',
    kernelPrimitives: 'jail(8) + vnet(9) isolated network stacks · in-kernel if_wg(4) · Netgraph(4)',
    isolation: 'Capsicum(4) cap_enter() capability mode + allow.raw_sockets=0 + enforce_statfs=2',
    tlsBuild: 'pkg openssl33 + liboqs (-march=native) + oqs-provider + qg-psk hourly WireGuard rotation',
    codeTitle: '/etc/jail.conf & qg-psk WireGuard PQC Hybridisation',
    snippet: `# Multi-tenant PEP jail with virtualised vnet(9) stack
qg_pep_01 {
  path = /jails/qg_pep_01; vnet; vnet.interface = epair0b;
  allow.raw_sockets = 0; allow.set_hostname = 0; allow.sysvipc = 0;
  exec.start = "/usr/local/sbin/qg-pep --config /etc/qg/pep.yaml";
}
# Out-of-band ML-KEM-768 PSK rotation (hourly, zero kernel patch)
qg-psk --interface wg0 --kem ml-kem-768 --hsm-slot 1 --rotate-interval 3600`,
  },
  linux: {
    title: 'Linux (Debian 12 / Ubuntu 24.04 LTS) · High-Throughput eBPF/XDP',
    kernelPrimitives: 'eBPF/XDP BPF_MAP_TYPE_LRU_HASH (1M sessions) · AF_XDP (>50K conn/s) · Kernel 6.11+ crypto/mlkem.c',
    isolation: 'systemd ProtectSystem=strict + Seccomp native + AppArmor profile + K8s non-root sidecar',
    tlsBuild: 'OpenSSL 3.3 + OQS-Provider + SPIFFE/SPIRE ML-DSA-65 Workload API socket',
    codeTitle: 'qg_xdp_kern.c & Kubernetes Hardened Connector',
    snippet: `/* qg_xdp_kern.c — Line-rate kernel-bypass ZTNA session lookup */
struct session_key { __u32 src_ip; __u16 src_port; __u8 nonce[16]; };
struct session_val { __u32 identity_tag; __u64 expiry_ns; __u8 acl_tier; };
struct {
  __uint(type, BPF_MAP_TYPE_LRU_HASH);
  __uint(max_entries, 1 << 20); /* 1M concurrent ZTNA sessions */
} session_table SEC(".maps");
/* Expired sessions dropped via XDP_DROP before userland wake (0.31 W/Gbps) */`,
  },
};

const HSM_MATRIX = [
  {
    vendor: 'Open-Source HSM (Nitrokey NetHSM / CrypTech) (fw 7.7.1+)',
    pqc: 'ML-KEM-512/768/1024 · ML-DSA-44/65/87',
    fips: 'FIPS 140-3 Level 3',
    perf: '~12,000 ML-DSA-65 signs/s per unit (3-HSM HA → 36K+/s)',
    role: 'Primary PDP JWT signing & CA hierarchy',
  },
  {
    vendor: 'Utimaco SecurityServer Se (fw 4.60+)',
    pqc: 'ML-KEM · ML-DSA (PKCS#11 v3.0)',
    fips: 'FIPS 140-3 L3 · ANSSI CSPN track',
    perf: 'EU sovereign compliance & eIDAS QTSP alignment',
    role: 'French/EU OIV & SecNumCloud deployments',
  },
  {
    vendor: 'AWS CloudHSM v3 (2024)',
    pqc: 'ML-KEM-768/1024 native · ML-DSA SDK 5',
    fips: 'FIPS 140-3 Level 3 (#4519)',
    perf: 'Linux/Kubernetes sidecar elastic pools',
    role: 'Cloud-native regulated enclaves',
  },
  {
    vendor: 'SoftHSM2 + liboqs (CI/CD Only)',
    pqc: 'All FIPS 203 / 204 / 205',
    fips: 'Non-Production Dev/Test',
    perf: 'Automated regression & CryptoPolicy CI testbed',
    role: 'Pre-production MVP & academic testbed',
  },
];

const DUAL_REGION_REGULATIONS = [
  { region: 'EU', standard: 'NIS2 Art. 21 & 23', control: 'TLS 1.3 X25519MLKEM768 · ML-DSA-65 3m JWT · SLH-DSA 24h/72h CSIRT audit chain' },
  { region: 'EU Financial', standard: 'DORA Art. 9, 18 & 26', control: 'CryptoPolicy hot-swap agility · €100k materiality matrix · Weekly SLH-DSA evidence locker' },
  { region: 'EU Trust', standard: 'eIDAS 2.0 / ETSI TS 119 312', control: 'ML-DSA-87 Root/Intermediate CA in FIPS 140-3 L3 HSM (QTSP-ready hierarchy)' },
  { region: 'France', standard: 'ANSSI Jan 2024 & LPM OIV', control: 'Mandatory hybrid X25519+ML-KEM-768 & dual-algorithm ECDSA P-384 + ML-DSA-65 certs' },
  { region: 'India', standard: 'DPDPA 2023 (S.8(4) & S.13)', control: 'Per-session PQC encryption · Regional connector data localisation · Access audit evidence' },
  { region: 'India', standard: 'CERT-In Directions 2022 & RBI', control: '6-hour incident notification webhook · 180-day SLH-DSA logs · NTS RFC 8915 NIC/NPLI clock sync' },
];

export const ArchitectTechnicalBlueprints: React.FC<ArchitectTechnicalBlueprintsProps> = ({
  onLaunchZtnaConsole,
  onOpenResearchLibrary,
  onOpenSystemArchitecture,
}) => {
  const [activeTab, setActiveTab] = useState<SpecTab>('diagram');
  const [selectedNodeId, setSelectedNodeId] = useState<string>('qg-pep');
  const [selectedOs, setSelectedOs] = useState<OsTarget>('openbsd');

  const selectedNode = PLANE_NODES.find((n) => n.id === selectedNodeId) || PLANE_NODES[2];
  const osSpec = OS_STACKS[selectedOs];

  return (
    <section
      aria-label="QuantumGate PQC-ZTNA Technical Specifications and Investor Architecture Blueprint"
      className="bg-slate-900 border border-slate-800 rounded-xl p-6 space-y-6"
    >
      {/* Header */}
      <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4 pb-5 border-b border-slate-800">
        <div className="space-y-1.5 max-w-3xl">
          <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
            <span className="text-cyan-400 font-semibold">QuantumGate R&amp;D White Paper v3.0</span>
            <span aria-hidden="true">·</span>
            <span>NIST SP 800-207 + FIPS 203/204/205</span>
            <span aria-hidden="true">·</span>
            <span>Architecture Specs for CISOs, Principal Architects &amp; Technical Investors</span>
          </div>
          <h2 className="text-xl sm:text-2xl font-bold tracking-tight text-slate-100">
            Post-Quantum ZTNA Technical Specifications &amp; System Diagrams
          </h2>
          <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
            Interactive engineering blueprints detailing AegisCore&apos;s five-daemon QuantumGate PQC-ZTNA stack (<code className="font-mono text-cyan-300">qg-pep</code>, <code className="font-mono text-cyan-300">qg-pdp</code>, <code className="font-mono text-cyan-300">qg-pki</code>, <code className="font-mono text-cyan-300">qg-psk</code>, <code className="font-mono text-cyan-300">qg-audit</code>), OS-level kernel enforcement, HSM PKCS#11 v3.0 boundaries, and European sovereign investment alignment.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2 shrink-0">
          {onOpenSystemArchitecture && (
            <button
              type="button"
              onClick={onOpenSystemArchitecture}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors whitespace-nowrap"
            >
              <Layers className="w-3.5 h-3.5" />
              <span>Interactive D3 HA &amp; eBPF Diagrams</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
          {onLaunchZtnaConsole && (
            <button
              type="button"
              onClick={onLaunchZtnaConsole}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-medium text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <span>Inspect Live ZTNA Console</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          )}
          {onOpenResearchLibrary && (
            <button
              type="button"
              onClick={onOpenResearchLibrary}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-mono font-medium text-slate-200 bg-slate-950 hover:bg-slate-800 border border-slate-700 rounded-lg transition-colors whitespace-nowrap"
            >
              <span>Read Full ZTNA White Paper</span>
            </button>
          )}
        </div>
      </div>

      {/* Interactive Spec Navigation */}
      <div className="flex flex-wrap items-center gap-1.5 p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
        {(
          [
            { id: 'diagram', label: '01. 3-Plane Architecture Diagram', icon: Layers },
            { id: 'pqc_matrix', label: '02. PQC Math & Protocol Specs', icon: KeyRound },
            { id: 'os_stacks', label: '03. OpenBSD / FreeBSD / Linux', icon: Terminal },
            { id: 'hsm_reg', label: '04. HSM PKCS#11 & EU/India Regs', icon: ShieldCheck },
            { id: 'investor_diligence', label: '05. Investor & EIB Readiness', icon: Landmark },
          ] as const
        ).map((tab) => {
          const Icon = tab.icon;
          return (
            <button
              key={tab.id}
              type="button"
              onClick={() => setActiveTab(tab.id)}
              className={`inline-flex items-center gap-1.5 px-3 py-2 rounded-md transition-colors whitespace-nowrap ${
                activeTab === tab.id
                  ? 'bg-slate-800 text-cyan-300 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              <Icon className="w-3.5 h-3.5 shrink-0" />
              <span>{tab.label}</span>
            </button>
          );
        })}
      </div>

      {/* TAB 1: Interactive 3-Plane PQC-ZTNA Technical SVG Diagram */}
      {activeTab === 'diagram' && (
        <div className="grid grid-cols-1 xl:grid-cols-12 gap-5 items-stretch">
          <div className="xl:col-span-8 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3 overflow-x-auto">
            <div className="flex flex-wrap items-center justify-between gap-2 text-[11px] font-mono text-slate-400">
              <span>NIST SP 800-207 Cryptographically Isolated 3-Plane Diagram (Click any daemon node)</span>
              <span className="text-emerald-400">Zero Implicit Intra-Plane Trust</span>
            </div>

            <svg
              width={820}
              height={390}
              viewBox="0 0 820 390"
              preserveAspectRatio="xMidYMid meet"
              className="block w-full min-w-[640px] h-auto aspect-[820/390]"
              role="img"
              aria-label="Interactive QuantumGate PQC-ZTNA 3-plane system architecture diagram"
            >
              <defs>
                <marker id="qgArrowCyan" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#22d3ee" />
                </marker>
                <marker id="qgArrowEmerald" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#34d399" />
                </marker>
                <marker id="qgArrowAmber" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#fbbf24" />
                </marker>
              </defs>

              {/* Plane Containers */}
              <rect x="12" y="14" width="796" height="106" rx="8" fill="#0f172a" stroke="#1e293b" strokeWidth="1.2" />
              <text x="26" y="34" fill="#38bdf8" fontSize="11" fontFamily="monospace" fontWeight="700">
                CONTROL PLANE — Identity, Risk Scoring &amp; Air-Gapped PQC PKI
              </text>

              <rect x="12" y="138" width="796" height="122" rx="8" fill="#0f172a" stroke="#1e293b" strokeWidth="1.2" />
              <text x="26" y="158" fill="#34d399" fontSize="11" fontFamily="monospace" fontWeight="700">
                DATA PLANE — Hybrid TLS 1.3 (X25519MLKEM768) &amp; Kernel Microsegmentation
              </text>

              <rect x="12" y="278" width="796" height="98" rx="8" fill="#0f172a" stroke="#1e293b" strokeWidth="1.2" />
              <text x="26" y="298" fill="#fbbf24" fontSize="11" fontFamily="monospace" fontWeight="700">
                MANAGEMENT &amp; HSM PLANE — PKCS#11 v3.0 Root of Trust &amp; SLH-DSA Audit
              </text>

              {/* Connectors */}
              <line x1="150" y1="210" x2="218" y2="210" stroke="#34d399" strokeWidth="1.8" markerEnd="url(#qgArrowEmerald)" />
              <line x1="406" y1="210" x2="466" y2="210" stroke="#34d399" strokeWidth="1.8" markerEnd="url(#qgArrowEmerald)" />
              <line x1="646" y1="210" x2="692" y2="210" stroke="#34d399" strokeWidth="1.8" markerEnd="url(#qgArrowEmerald)" />

              {/* Control <-> Data vertical links */}
              <line x1="312" y1="106" x2="312" y2="174" stroke="#22d3ee" strokeWidth="1.6" strokeDasharray="4 3" markerEnd="url(#qgArrowCyan)" markerStart="url(#qgArrowCyan)" />
              <line x1="556" y1="106" x2="556" y2="174" stroke="#22d3ee" strokeWidth="1.6" strokeDasharray="4 3" markerEnd="url(#qgArrowCyan)" />

              {/* Data/Control -> Management links */}
              <line x1="312" y1="246" x2="312" y2="312" stroke="#fbbf24" strokeWidth="1.5" strokeDasharray="3 3" markerEnd="url(#qgArrowAmber)" />
              <line x1="556" y1="246" x2="556" y2="312" stroke="#fbbf24" strokeWidth="1.5" strokeDasharray="3 3" markerEnd="url(#qgArrowAmber)" />

              {/* Control Plane Nodes */}
              <g onClick={() => setSelectedNodeId('qg-pdp')} className="cursor-pointer">
                <rect
                  x="212"
                  y="46"
                  width="200"
                  height="60"
                  rx="6"
                  fill={selectedNodeId === 'qg-pdp' ? '#083344' : '#020617'}
                  stroke={selectedNodeId === 'qg-pdp' ? '#22d3ee' : '#334155'}
                  strokeWidth={selectedNodeId === 'qg-pdp' ? '2' : '1.2'}
                />
                <text x="224" y="68" fill="#f8fafc" fontSize="12" fontFamily="monospace" fontWeight="700">
                  qg-pdp (Policy Decision)
                </text>
                <text x="224" y="84" fill="#22d3ee" fontSize="10" fontFamily="monospace">
                  ML-DSA-65 JWT (3m TTL)
                </text>
                <text x="224" y="98" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                  Risk Score 0-100 · UEBA + TPM
                </text>
              </g>

              <g onClick={() => setSelectedNodeId('qg-pki')} className="cursor-pointer">
                <rect
                  x="456"
                  y="46"
                  width="220"
                  height="60"
                  rx="6"
                  fill={selectedNodeId === 'qg-pki' ? '#083344' : '#020617'}
                  stroke={selectedNodeId === 'qg-pki' ? '#22d3ee' : '#334155'}
                  strokeWidth={selectedNodeId === 'qg-pki' ? '2' : '1.2'}
                />
                <text x="468" y="68" fill="#f8fafc" fontSize="12" fontFamily="monospace" fontWeight="700">
                  qg-pki (4-Tier PQC CA)
                </text>
                <text x="468" y="84" fill="#34d399" fontSize="10" fontFamily="monospace">
                  Root ML-DSA-87 · SPIRE SVIDs
                </text>
                <text x="468" y="98" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                  ACME mTLS · 15m OCSP Staple
                </text>
              </g>

              {/* Untrusted Client Origin */}
              <rect x="26" y="176" width="124" height="68" rx="6" fill="#020617" stroke="#475569" strokeWidth="1.2" />
              <text x="36" y="198" fill="#e2e8f0" fontSize="11" fontFamily="monospace" fontWeight="700">
                User / Workload
              </text>
              <text x="36" y="214" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                mTLS ML-DSA-65
              </text>
              <text x="36" y="229" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                + FIDO2 / SVID
              </text>

              {/* Data Plane Nodes */}
              <g onClick={() => setSelectedNodeId('qg-pep')} className="cursor-pointer">
                <rect
                  x="220"
                  y="174"
                  width="186"
                  height="72"
                  rx="6"
                  fill={selectedNodeId === 'qg-pep' ? '#064e3b' : '#020617'}
                  stroke={selectedNodeId === 'qg-pep' ? '#34d399' : '#334155'}
                  strokeWidth={selectedNodeId === 'qg-pep' ? '2' : '1.2'}
                />
                <text x="232" y="196" fill="#f8fafc" fontSize="12" fontFamily="monospace" fontWeight="700">
                  qg-pep (Enforcement)
                </text>
                <text x="232" y="212" fill="#34d399" fontSize="10" fontFamily="monospace">
                  X25519MLKEM768 · 0-RTT Off
                </text>
                <text x="232" y="227" fill="#cbd5e1" fontSize="9.5" fontFamily="monospace">
                  pf(4) Tags / eBPF XDP (1M)
                </text>
                <text x="232" y="240" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                  ML-KEM-1024 STEK (4h rot)
                </text>
              </g>

              <g onClick={() => setSelectedNodeId('qg-psk')} className="cursor-pointer">
                <rect
                  x="468"
                  y="174"
                  width="178"
                  height="72"
                  rx="6"
                  fill={selectedNodeId === 'qg-psk' ? '#064e3b' : '#020617'}
                  stroke={selectedNodeId === 'qg-psk' ? '#34d399' : '#334155'}
                  strokeWidth={selectedNodeId === 'qg-psk' ? '2' : '1.2'}
                />
                <text x="480" y="196" fill="#f8fafc" fontSize="12" fontFamily="monospace" fontWeight="700">
                  qg-psk / App Tunnel
                </text>
                <text x="480" y="212" fill="#34d399" fontSize="10" fontFamily="monospace">
                  WireGuard ML-KEM-768 PSK
                </text>
                <text x="480" y="227" fill="#cbd5e1" fontSize="9.5" fontFamily="monospace">
                  iked(8) RFC 9370 AKE
                </text>
                <text x="480" y="240" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                  Outbound-Only Connector
                </text>
              </g>

              {/* Protected Enclave */}
              <rect x="694" y="176" width="102" height="68" rx="6" fill="#020617" stroke="#0e7490" strokeWidth="1.2" />
              <text x="704" y="199" fill="#67e8f9" fontSize="10.5" fontFamily="monospace" fontWeight="700">
                IT / DC / OT
              </text>
              <text x="704" y="215" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                Dark Resources
              </text>
              <text x="704" y="230" fill="#94a3b8" fontSize="9.5" fontFamily="monospace">
                (No Public IP)
              </text>

              {/* Management & HSM Plane Nodes */}
              <g onClick={() => setSelectedNodeId('qg-audit')} className="cursor-pointer">
                <rect
                  x="212"
                  y="310"
                  width="464"
                  height="54"
                  rx="6"
                  fill={selectedNodeId === 'qg-audit' ? '#451a03' : '#020617'}
                  stroke={selectedNodeId === 'qg-audit' ? '#fbbf24' : '#334155'}
                  strokeWidth={selectedNodeId === 'qg-audit' ? '2' : '1.2'}
                />
                <text x="226" y="332" fill="#f8fafc" fontSize="12" fontFamily="monospace" fontWeight="700">
                  qg-audit + CryptoPolicy Bus + FIPS 140-3 Level 3 HSM (PKCS#11 v3.0)
                </text>
                <text x="226" y="350" fill="#fbbf24" fontSize="10" fontFamily="monospace">
                  60s Merkle Batch SLH-DSA-SHA2-128s · NATS JetStream Hot-Swap · CKA_EXTRACTABLE=FALSE
                </text>
              </g>
            </svg>
          </div>

          {/* Right: Clicked Node Technical Spec Inspector */}
          <div className="xl:col-span-4 bg-slate-950 border border-slate-800 rounded-lg p-4 flex flex-col justify-between space-y-4">
            <div className="space-y-3">
              <div className="pb-3 border-b border-slate-800 space-y-1">
                <div className="text-[11px] font-mono text-cyan-400">
                  {selectedNode.plane} · <span className="text-emerald-400">{selectedNode.daemon}</span>
                </div>
                <h3 className="text-sm font-bold text-slate-100">{selectedNode.name}</h3>
              </div>

              <p className="text-xs text-slate-300 leading-relaxed">{selectedNode.detail}</p>

              <div className="divide-y divide-slate-800/80 text-xs font-mono">
                <div className="py-2 space-y-0.5">
                  <div className="text-[10px] text-slate-500">Inbound Trust Requirement</div>
                  <div className="text-slate-200">{selectedNode.inboundTrust}</div>
                </div>
                <div className="py-2 space-y-0.5">
                  <div className="text-[10px] text-slate-500">Cryptographic Channel</div>
                  <div className="text-cyan-300">{selectedNode.cryptoChannel}</div>
                </div>
                <div className="py-2 space-y-0.5">
                  <div className="text-[10px] text-slate-500">Key Material Boundary</div>
                  <div className="text-emerald-400">{selectedNode.keyLocation}</div>
                </div>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-800 flex flex-wrap gap-1.5">
              {PLANE_NODES.map((n) => (
                <button
                  key={n.id}
                  type="button"
                  onClick={() => setSelectedNodeId(n.id)}
                  className={`px-2 py-1 text-[10px] font-mono rounded border transition-colors ${
                    selectedNodeId === n.id
                      ? 'bg-cyan-950 border-cyan-500 text-cyan-200 font-bold'
                      : 'bg-slate-900 border-slate-800 text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {n.daemon}
                </button>
              ))}
            </div>
          </div>
        </div>
      )}

      {/* TAB 2: NIST PQC Algorithm & Hybrid Protocol Specs */}
      {activeTab === 'pqc_matrix' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-2">
              <div className="text-xs font-mono text-cyan-400 font-semibold">
                IETF draft-ietf-tls-hybrid-design · HKDF-SHA384 Combiner
              </div>
              <pre className="text-[11px] font-mono text-emerald-300 bg-slate-900/90 border border-slate-800 rounded p-3 overflow-x-auto leading-relaxed">
{`SS_hybrid = HKDF-SHA384-Extract( 0x00 * 48, SS_classical || SS_pqc )
K_session = HKDF-SHA384-Expand( SS_hybrid, "QuantumGate hybrid v1" || ctx, L )
# Fixed classical-first concatenation guarantees IND-CCA2 security if EITHER
# X25519 (32 B) or ML-KEM-768 (1,184 B pk / 1,088 B ct) remains unbroken.`}
              </pre>
            </div>

            <div className="bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-2">
              <div className="text-xs font-mono text-amber-400 font-semibold">
                RFC 9370 IKEv2 AKE &amp; Post-Quantum WireGuard PSK Derivation
              </div>
              <pre className="text-[11px] font-mono text-cyan-200 bg-slate-900/90 border border-slate-800 rounded p-3 overflow-x-auto leading-relaxed">
{`# IKEv2 Hybrid SKEYSEED (OpenBSD iked(8) ake mlkem768)
SKEYSEED_hybrid = HMAC-SHA384( Ni | Nr, DHi | ML-KEM-SS )

# WireGuard Noise_IKpsk2 Out-of-Band PQC PSK (hourly rotation)
(CT, SS_pqc) = ML-KEM-768.Encapsulate( peer_pk )
PSK_wg       = HKDF-SHA256( SS_pqc, "wg-pqc-psk" || peer_id, 32 )`}
              </pre>
            </div>
          </div>

          <div className="bg-slate-950 border border-slate-800 rounded-lg overflow-hidden">
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-800 text-[11px] font-mono text-slate-400 bg-slate-900/50">
                    <th className="py-2.5 px-3 font-medium">NIST Standard</th>
                    <th className="py-2.5 px-3 font-medium">Security Level</th>
                    <th className="py-2.5 px-3 font-medium text-right">Public Key</th>
                    <th className="py-2.5 px-3 font-medium text-right">CT / Signature</th>
                    <th className="py-2.5 px-3 font-medium text-right">AVX2 Throughput</th>
                    <th className="py-2.5 px-3 font-medium">ZTNA Assignment</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-slate-800/70">
                  {PQC_PARAM_SPECS.map((row) => (
                    <tr key={row.algorithm} className="hover:bg-slate-900/50">
                      <td className="py-2.5 px-3 font-mono font-bold text-cyan-300 whitespace-nowrap">
                        {row.algorithm}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-emerald-400 whitespace-nowrap">
                        {row.level}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-200 whitespace-nowrap">
                        {row.pkBytes}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-200 whitespace-nowrap">
                        {row.sigOrCtBytes}
                      </td>
                      <td className="py-2.5 px-3 font-mono text-right tabular-nums text-slate-300 whitespace-nowrap">
                        {row.perfAvx2}
                      </td>
                      <td className="py-2.5 px-3 text-slate-300">{row.usage}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          </div>
        </div>
      )}

      {/* TAB 3: Multi-OS Enforcement Profiles */}
      {activeTab === 'os_stacks' && (
        <div className="space-y-4">
          <div className="flex flex-wrap items-center gap-2 font-mono text-xs">
            {(
              [
                { id: 'openbsd', label: 'OpenBSD 7.5+ (pf / pledge / iked)' },
                { id: 'freebsd', label: 'FreeBSD 14.1 (jail / vnet / Capsicum)' },
                { id: 'linux', label: 'Linux Debian 12 / Ubuntu 24.04 (eBPF XDP)' },
              ] as const
            ).map((os) => (
              <button
                key={os.id}
                type="button"
                onClick={() => setSelectedOs(os.id)}
                className={`px-3 py-1.5 rounded-lg border transition-colors ${
                  selectedOs === os.id
                    ? 'bg-cyan-950/80 border-cyan-500 text-cyan-200 font-bold'
                    : 'bg-slate-950 border-slate-800 text-slate-400 hover:text-slate-200'
                }`}
              >
                {os.label}
              </button>
            ))}
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            <div className="lg:col-span-5 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
              <h3 className="text-sm font-bold text-slate-100 flex items-center gap-2">
                <Cpu className="w-4 h-4 text-cyan-400" />
                <span>{osSpec.title}</span>
              </h3>
              <div className="divide-y divide-slate-800/80 text-xs">
                <div className="py-2.5 space-y-1">
                  <div className="font-mono text-[10px] text-slate-500">Kernel Network Primitives</div>
                  <div className="text-slate-200">{osSpec.kernelPrimitives}</div>
                </div>
                <div className="py-2.5 space-y-1">
                  <div className="font-mono text-[10px] text-slate-500">Process &amp; Syscall Sandboxing</div>
                  <div className="text-emerald-300">{osSpec.isolation}</div>
                </div>
                <div className="py-2.5 space-y-1">
                  <div className="font-mono text-[10px] text-slate-500">PQC TLS &amp; Crypto Toolchain</div>
                  <div className="text-cyan-300">{osSpec.tlsBuild}</div>
                </div>
              </div>
            </div>

            <div className="lg:col-span-7 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-2">
              <div className="text-xs font-mono text-cyan-400 font-semibold">{osSpec.codeTitle}</div>
              <pre className="text-[11px] font-mono text-slate-200 bg-slate-900/90 border border-slate-800 rounded p-3.5 overflow-x-auto leading-relaxed">
                {osSpec.snippet}
              </pre>
            </div>
          </div>
        </div>
      )}

      {/* TAB 4: HSM PKCS#11 v3.0 & Dual-Region EU + India Compliance */}
      {activeTab === 'hsm_reg' && (
        <div className="space-y-5">
          <Pkcs11ThalesHsmConsole compact />

          <div className="grid grid-cols-1 xl:grid-cols-12 gap-5">
            <div className="xl:col-span-6 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                  <Lock className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Vendor-Neutral PKCS#11 v3.0 HSM Matrix</span>
                </h3>
                <span className="text-[10px] font-mono text-emerald-400">CKA_EXTRACTABLE = FALSE</span>
              </div>
              <div className="divide-y divide-slate-800/80 text-xs">
                {HSM_MATRIX.map((h) => (
                  <div key={h.vendor} className="py-2.5 space-y-1">
                    <div className="flex flex-wrap items-baseline justify-between gap-2">
                      <span className="font-bold text-slate-100">{h.vendor}</span>
                      <span className="text-[11px] font-mono text-cyan-400">{h.fips}</span>
                    </div>
                    <div className="text-[11px] font-mono text-emerald-300">{h.pqc}</div>
                    <div className="text-slate-400">{h.perf} · {h.role}</div>
                  </div>
                ))}
              </div>
            </div>

            <div className="xl:col-span-6 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                  <span>EU &amp; India Cross-Jurisdiction Regulatory Alignment</span>
                </h3>
                <span className="text-[10px] font-mono text-slate-400">NIS2 · DORA · eIDAS 2.0 · DPDPA · CERT-In</span>
              </div>
              <div className="divide-y divide-slate-800/80 text-xs">
                {DUAL_REGION_REGULATIONS.map((reg) => (
                  <div key={reg.standard} className="py-2.5 space-y-1">
                    <div className="flex items-center justify-between gap-2 font-mono">
                      <span className="font-bold text-slate-100">{reg.standard}</span>
                      <span className="text-[10px] text-cyan-400">{reg.region}</span>
                    </div>
                    <div className="text-slate-300 leading-relaxed">{reg.control}</div>
                  </div>
                ))}
              </div>
            </div>
          </div>
        </div>
      )}

      {/* TAB 5: Investor Diligence, 4-Phase Roadmap & European Capital Alignment (EIB 08/2026) */}
      {activeTab === 'investor_diligence' && (
        <div className="space-y-5">
          <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
            {/* Left: European Security & Defence Capital Alignment (Factual EIB 08/2026 Reference) */}
            <div className="lg:col-span-6 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-800 pb-2">
                <h3 className="text-xs font-bold text-slate-100 flex items-center gap-1.5">
                  <Landmark className="w-3.5 h-3.5 text-cyan-400" />
                  <span>Target Institutional &amp; Sovereign Capital Alignment</span>
                </h3>
                <span className="text-[10px] font-mono text-amber-300">Pre-Seed · 0 Funding Raised Yet</span>
              </div>
              <p className="text-xs text-slate-300 leading-relaxed">
                AegisCore&apos;s dual-use sovereign PQC-ZTNA, critical infrastructure protection, and orbital/subsea telemetry roadmap maps directly onto active European and deep-tech institutional funding mandates (reference: <em>European Investment Bank Group, Investing in European Security and Defence, 08/2026</em>):
              </p>
              <ul className="space-y-2 text-xs text-slate-300">
                <li className="flex items-start gap-2">
                  <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  <span>
                    <strong className="text-slate-100">Strategic R&amp;D (38% of &gt;€4B EIB 2025 Security Volume):</strong> Quantum cryptography (FIPS 203–205), sovereign cybersecurity, and zero-trust communications.
                  </span>
                </li>
                <li className="flex items-start gap-2">
                  <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  <span>
                    <strong className="text-slate-100">Critical Infrastructure Protection (32%):</strong> Energy transmission OT/ICS protection, financial clearing DORA compliance, and optical/LEO ground-station resilience.
                  </span>
                </li>
                <li className="flex items-start gap-2">
                  <CheckCircle2 className="w-3.5 h-3.5 text-cyan-400 shrink-0 mt-0.5" />
                  <span>
                    <strong className="text-slate-100">Target Financing Vehicles:</strong> EIC Fund direct equity for early-stage breakthrough tech, EIF Defence Equity Facility (DEF 2.0, €1B target) VC funds, and strategic deep-tech seed syndicates.
                  </span>
                </li>
              </ul>
            </div>

            {/* Right: 4-Phase Engineering Delivery Roadmap (Q3 2026 -> Q2 2027+) */}
            <div className="lg:col-span-6 bg-slate-950 border border-slate-800 rounded-lg p-4 space-y-3">
              <div className="flex items-center justify-between border-b border-slate-800 pb-2">
                <h3 className="text-xs font-bold text-slate-100">
                  QuantumGate / AegisCore 4-Phase Delivery Roadmap
                </h3>
                <span className="text-[10px] font-mono text-emerald-400">Q3 2026 → Q2 2027+</span>
              </div>
              <div className="divide-y divide-slate-800/80 text-xs">
                <div className="py-2 space-y-0.5">
                  <div className="font-mono text-cyan-400 font-semibold">Phase 1 · Foundation (Q3 2026, Wk 1–12)</div>
                  <div className="text-slate-300">
                    2-node FIPS 140-3 HSM HA cluster, offline ML-DSA-87 Root CA ceremony, OpenSSL 3.3 + OQS-Provider on OpenBSD/FreeBSD/Linux, qg-pep X25519MLKEM768 &amp; SLH-DSA audit pipeline.
                  </div>
                </div>
                <div className="py-2 space-y-0.5">
                  <div className="font-mono text-cyan-400 font-semibold">Phase 2 · Identity Migration (Q4 2026, Wk 13–24)</div>
                  <div className="text-slate-300">
                    Dual-algorithm ECDSA+ML-DSA-65 ACME mTLS certs, SPIFFE/SPIRE ML-DSA-65 SVIDs, HSM JWT signing, hourly WireGuard ML-KEM-768 PSK rotation &amp; CERT-In 6h SLA drill.
                  </div>
                </div>
                <div className="py-2 space-y-0.5">
                  <div className="font-mono text-emerald-400 font-semibold">Phase 3 · Full PQC Enforcement (Q1 2027, Wk 25–36)</div>
                  <div className="text-slate-300">
                    Disable classical TLS downgrade, publish ML-DSA-87 primary root, OpenBSD iked(8) RFC 9370 upstream patch, Linux kernel ML-KEM module, ANSSI CSPN pre-qualification dossier.
                  </div>
                </div>
                <div className="py-2 space-y-0.5">
                  <div className="font-mono text-emerald-400 font-semibold">Phase 4 · CryptoPolicy Agility &amp; R&amp;D (Q2 2027+)</div>
                  <div className="text-slate-300">
                    Zero-downtime CryptoPolicy hot-swap (NIST Round 4 HQC/BIKE), FPGA/ARM Neoverse NTT offload, constrained 8KB RAM OT/ICS XMSS proxy, Tamarin formal hybrid proofs &amp; threshold ML-DSA PDP.
                  </div>
                </div>
              </div>
            </div>
          </div>
        </div>
      )}
    </section>
  );
};
