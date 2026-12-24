import React, { useEffect, useMemo, useState } from 'react';
import {
  Activity,
  Check,
  CheckCircle2,
  Copy,
  Download,
  KeyRound,
  Lock,
  Network,
  Plus,
  RefreshCw,
  ShieldCheck,
  Terminal,
  X,
} from 'lucide-react';
import {
  ActiveVpnPqcTunnel,
  DataPlaneCipher,
  generateOssTunnelConfig,
  HandshakeTraceEvent,
  HybridKemProfile,
  INITIAL_HANDSHAKE_TRACES,
  INITIAL_VPN_PQC_TUNNELS,
  OSS_VPN_PQC_ENGINES,
  OssVpnEngineId,
  TunnelAuthSuite,
} from '../data/openSourceVpnPqcData';
import {
  FleetPqcKemConfig,
  PqcHybridKemFleetCard,
} from './PqcHybridKemFleetCard';
import { VpnPeerProvisioningQrPanel } from './VpnPeerProvisioningQrPanel';
import { VxlanGeneveArchitectureGraphicsCard } from './VxlanGeneveArchitectureGraphicsCard';

const KEM_OPTIONS: HybridKemProfile[] = [
  'X25519 + ML-KEM-1024 (FIPS 203)',
  'X25519 + ML-KEM-768 (FIPS 203)',
  'Classic McEliece-460896 + ML-KEM-1024',
  'sntrup761 + X25519 (OpenBSD Hybrid)',
  'X25519 + ML-KEM-1024 + HQC-192 (BSI CatKDF)',
];

const AUTH_OPTIONS: TunnelAuthSuite[] = [
  'ML-DSA-65 X.509 (FIPS 204)',
  'ML-DSA-87 X.509 (FIPS 204)',
  'Rosenpass PQ PSK (120s Rotation)',
  'Ed25519 + RFC 8784 PPK',
];

const CIPHER_OPTIONS: DataPlaneCipher[] = ['AES-256-GCM-16', 'ChaCha20-Poly1305'];

function formatCountdown(seconds: number): string {
  const mins = Math.floor(seconds / 60);
  const secs = seconds % 60;
  return `${mins}m ${String(secs).padStart(2, '0')}s`;
}

function downloadTextFile(filename: string, content: string, mime = 'text/plain;charset=utf-8') {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement('a');
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

export const OpenSourceVpnPqcConsole: React.FC = () => {
  const [tunnels, setTunnels] = useState<ActiveVpnPqcTunnel[]>(INITIAL_VPN_PQC_TUNNELS);
  const [selectedTunnelId, setSelectedTunnelId] = useState<string>(INITIAL_VPN_PQC_TUNNELS[0].id);
  const [selectedEngineTab, setSelectedEngineTab] = useState<OssVpnEngineId>('strongswan_rfc9370');
  const [engineFilter, setEngineFilter] = useState<OssVpnEngineId | 'all'>('all');
  const [traces, setTraces] = useState<HandshakeTraceEvent[]>(INITIAL_HANDSHAKE_TRACES);
  const [copiedTarget, setCopiedTarget] = useState<'config' | 'cli' | null>(null);
  const [isProvisionOpen, setIsProvisionOpen] = useState(false);

  // Provisioning Form State
  const [newName, setNewName] = useState('Lyon Sovereign DC ↔ Milan Carrier Core');
  const [newEngineId, setNewEngineId] = useState<OssVpnEngineId>('wireguard_rosenpass');
  const [newLocalEp, setNewLocalEp] = useState('195.154.88.12:51820');
  const [newRemoteEp, setNewRemoteEp] = useState('185.44.19.60:51820');
  const [newLocalCidr, setNewLocalCidr] = useState('10.84.0.0/16');
  const [newRemoteCidr, setNewRemoteCidr] = useState('10.96.0.0/16');
  const [newKem, setNewKem] = useState<HybridKemProfile>('Classic McEliece-460896 + ML-KEM-1024');
  const [newAuth, setNewAuth] = useState<TunnelAuthSuite>('Rosenpass PQ PSK (120s Rotation)');
  const [newCipher, setNewCipher] = useState<DataPlaneCipher>('ChaCha20-Poly1305');
  const [newRekeySec, setNewRekeySec] = useState<number>(120);

  // Live 1-second rekey countdown ticker
  useEffect(() => {
    const timer = window.setInterval(() => {
      setTunnels((prev) =>
        prev.map((tun) => {
          if (tun.status === 'REKEYING') return tun;
          if (tun.nextRekeySec <= 1) {
            return {
              ...tun,
              nextRekeySec: tun.rekeyIntervalSec,
              rekeyCount: tun.rekeyCount + 1,
              lastHandshakeIso: new Date().toISOString(),
            };
          }
          return { ...tun, nextRekeySec: tun.nextRekeySec - 1 };
        })
      );
    }, 1000);
    return () => window.clearInterval(timer);
  }, []);

  const selectedTunnel = useMemo(
    () => tunnels.find((t) => t.id === selectedTunnelId) ?? tunnels[0],
    [tunnels, selectedTunnelId]
  );

  const activeEngineSpec = useMemo(
    () => OSS_VPN_PQC_ENGINES.find((e) => e.id === selectedEngineTab) ?? OSS_VPN_PQC_ENGINES[0],
    [selectedEngineTab]
  );

  const filteredTunnels = useMemo(
    () =>
      engineFilter === 'all'
        ? tunnels
        : tunnels.filter((t) => t.engineId === engineFilter),
    [tunnels, engineFilter]
  );

  const synthesizedConfig = useMemo(
    () => generateOssTunnelConfig(selectedTunnel),
    [selectedTunnel]
  );

  const kpis = useMemo(() => {
    const totalThroughput = tunnels.reduce((sum, t) => sum + t.throughputGbps, 0);
    const avgHandshake =
      tunnels.reduce((sum, t) => sum + t.handshakeMs, 0) / Math.max(tunnels.length, 1);
    const totalRekeys = tunnels.reduce((sum, t) => sum + t.rekeyCount, 0);
    return {
      activeCount: tunnels.filter((t) => t.status !== 'DEGRADED').length,
      totalThroughput: totalThroughput.toFixed(1),
      avgHandshake: avgHandshake.toFixed(2),
      totalRekeys,
    };
  }, [tunnels]);

  const handleEnginePresetChange = (engineId: OssVpnEngineId) => {
    setNewEngineId(engineId);
    const spec = OSS_VPN_PQC_ENGINES.find((e) => e.id === engineId);
    if (!spec) return;
    setNewKem(spec.defaultKem);
    setNewAuth(spec.defaultAuth);
    setNewCipher(spec.defaultCipher);
    const defaultPort =
      engineId === 'wireguard_rosenpass'
        ? '51820'
        : engineId === 'openvpn_dco_oqs'
          ? '1194'
          : '4500';
    setNewLocalEp((prev) => `${prev.split(':')[0]}:${defaultPort}`);
    setNewRemoteEp((prev) => `${prev.split(':')[0]}:${defaultPort}`);
    setNewRekeySec(engineId === 'wireguard_rosenpass' ? 120 : 1800);
  };

  const handleForceRekey = (tunnelId: string) => {
    const target = tunnels.find((t) => t.id === tunnelId);
    if (!target || target.status === 'REKEYING') return;
    const engine = OSS_VPN_PQC_ENGINES.find((e) => e.id === target.engineId);

    setTunnels((prev) =>
      prev.map((t) => (t.id === tunnelId ? { ...t, status: 'REKEYING' } : t))
    );

    window.setTimeout(() => {
      const nowIso = new Date().toISOString();
      const timeLabel = `${nowIso.slice(11, 19)} UTC`;
      const jitterMs = Number(((engine?.medianHandshakeMs ?? 2.0) + (Math.random() * 0.4 - 0.2)).toFixed(2));

      setTunnels((prev) =>
        prev.map((t) =>
          t.id === tunnelId
            ? {
                ...t,
                status: 'ESTABLISHED',
                nextRekeySec: t.rekeyIntervalSec,
                rekeyCount: t.rekeyCount + 1,
                handshakeMs: jitterMs,
                lastHandshakeIso: nowIso,
              }
            : t
        )
      );

      const phaseByEngine: Record<OssVpnEngineId, string> = {
        strongswan_rfc9370:
          'IKE_SA_INIT (X25519) → IKE_INTERMEDIATE (ADDKE1 ML-KEM) → IKE_AUTH (ML-DSA-65)',
        wireguard_rosenpass:
          'RP_INIT_HELLO (McEliece-460896 + ML-KEM-1024) → HKDF-SHA-512 → wg set preshared-key',
        openvpn_dco_oqs:
          'TLS 1.3 ClientHello (X25519MLKEM768) → tls-crypt-v2 → ovpn-dco Key Install',
        openbsd_iked:
          'IKE_SA_INIT (sntrup761x25519) → IKE_AUTH (Ed25519 + RFC 8784 PPK) → ipsec(4) SADB',
        libreswan_nss:
          'IKE_SA_INIT → ADDKE1 ML-KEM-1024 + RFC 8784 PPK → Linux XFRM NIC Offload',
      };

      const traceEntry: HandshakeTraceEvent = {
        id: `tr-${Date.now()}`,
        timestamp: timeLabel,
        tunnelId: target.id,
        tunnelName: target.name,
        engineShort: engine?.shortName ?? target.engineId,
        phase: phaseByEngine[target.engineId],
        detail: `Manual PQC rekey succeeded (${target.kemProfile} · ${target.cipher}) — zero packet loss`,
        bytesExchanged: engine?.handshakeBytes ?? 6420,
        durationMs: jitterMs,
        status: 'ROTATED',
      };

      setTraces((prev) => [traceEntry, ...prev].slice(0, 12));
    }, 650);
  };

  const handleProvisionTunnel = (e: React.FormEvent) => {
    e.preventDefault();
    const spec = OSS_VPN_PQC_ENGINES.find((item) => item.id === newEngineId) ?? OSS_VPN_PQC_ENGINES[0];
    const id = `vpn-oss-${Date.now().toString().slice(-4)}`;
    const nowIso = new Date().toISOString();

    const created: ActiveVpnPqcTunnel = {
      id,
      name: newName.trim() || `${spec.shortName} Sovereign Tunnel`,
      engineId: newEngineId,
      localEndpoint: newLocalEp.trim() || '195.154.88.12:4500',
      remoteEndpoint: newRemoteEp.trim() || '185.44.19.60:4500',
      localCidr: newLocalCidr.trim() || '10.84.0.0/16',
      remoteCidr: newRemoteCidr.trim() || '10.96.0.0/16',
      kemProfile: newKem,
      authSuite: newAuth,
      cipher: newCipher,
      rekeyIntervalSec: Math.max(60, newRekeySec),
      nextRekeySec: Math.max(60, newRekeySec),
      mtu: spec.recommendedMtu,
      latencyMs: Number((8.5 + Math.random() * 6).toFixed(1)),
      throughputGbps: Number((spec.lineRateGbps * 0.55).toFixed(1)),
      handshakeMs: spec.medianHandshakeMs,
      rekeyCount: 1,
      status: 'ESTABLISHED',
      lastHandshakeIso: nowIso,
      complianceTags: ['Open Source', 'NIST FIPS 203', 'NIS2 / DORA'],
    };

    setTunnels((prev) => [created, ...prev]);
    setSelectedTunnelId(created.id);
    setSelectedEngineTab(created.engineId);
    setTraces((prev) => [
      {
        id: `tr-${Date.now()}`,
        timestamp: `${nowIso.slice(11, 19)} UTC`,
        tunnelId: created.id,
        tunnelName: created.name,
        engineShort: spec.shortName,
        phase: `PROVISION → ${created.kemProfile} → ${created.cipher}`,
        detail: `Provisioned open-source ${spec.shortName} tunnel with ${created.authSuite} and MTU ${created.mtu}`,
        bytesExchanged: spec.handshakeBytes,
        durationMs: spec.medianHandshakeMs,
        status: 'VERIFIED',
      },
      ...prev,
    ]);
    setIsProvisionOpen(false);
  };

  const handleCopy = (target: 'config' | 'cli', text: string) => {
    void navigator.clipboard.writeText(text);
    setCopiedTarget(target);
    window.setTimeout(() => setCopiedTarget(null), 2000);
  };

  const handleApplyFleetKem = (config: FleetPqcKemConfig, nextKemProfile: HybridKemProfile) => {
    const nowIso = new Date().toISOString();
    setTunnels((prev) =>
      prev.map((tun) => ({
        ...tun,
        kemProfile: nextKemProfile,
        rekeyIntervalSec: config.rekeyIntervalSec,
        nextRekeySec: config.rekeyIntervalSec,
        rekeyCount: tun.rekeyCount + 1,
        lastHandshakeIso: nowIso,
      }))
    );

    setTraces((prev) => [
      {
        id: `tr-fleet-${Date.now()}`,
        timestamp: `${nowIso.slice(11, 19)} UTC`,
        tunnelId: 'fleet-all',
        tunnelName: `Fleet-Wide PQC Rollout (${tunnels.length} Active Tunnels)`,
        engineShort: 'All OSS Engines',
        phase: `FLEET_KEM_APPLY → ${config.kemStrength} (${config.classicalPairing})`,
        detail: `Propagated ${nextKemProfile} via ${config.combinerMode} with ${config.rekeyIntervalSec}s rekey${
          config.strictHndlFailClosed ? ' (HNDL fail-closed enforced)' : ''
        }`,
        bytesExchanged: config.kemStrength === 'ML-KEM-1024' ? 3136 : 2272,
        durationMs: config.kemStrength === 'ML-KEM-1024' ? 0.41 : 0.28,
        status: 'ROTATED',
      },
      ...prev,
    ]);
  };

  return (
    <div className="space-y-6">
      {/* Header & Primary Action */}
      <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4 border-b border-slate-800 pb-5">
        <div className="space-y-1.5">
          <p className="text-xs font-mono text-cyan-400">
            Open-Source VPN &amp; Post-Quantum Tunneling · RFC 9370 · WireGuard + Rosenpass · OpenSSL 3.5 · OpenBSD iked(8)
          </p>
          <h1 className="text-2xl sm:text-3xl font-bold tracking-tight text-slate-100">
            Open-Source VPN &amp; Hybrid PQC Tunnel Command Center
          </h1>
          <p className="text-sm text-slate-400 max-w-3xl">
            Provision, monitor, rekey, and synthesize verifiable configurations for audited open-source VPN engines upgraded with NIST FIPS 203/204 hybrid post-quantum key exchanges—zero proprietary black-box appliances.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-3 shrink-0">
          <button
            type="button"
            onClick={() =>
              downloadTextFile(
                `aegiscore-oss-vpn-pqc-inventory-${new Date().toISOString().slice(0, 10)}.json`,
                JSON.stringify(
                  {
                    exportedAt: new Date().toISOString(),
                    engines: OSS_VPN_PQC_ENGINES.map((e) => ({
                      id: e.id,
                      name: e.name,
                      license: e.license,
                      standards: e.standards,
                    })),
                    activeTunnels: tunnels,
                    recentHandshakes: traces,
                  },
                  null,
                  2
                ),
                'application/json;charset=utf-8'
              )
            }
            className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-semibold text-slate-200 border border-slate-700 hover:border-cyan-500/60 hover:text-cyan-300 rounded-lg transition-colors cursor-pointer"
          >
            <Download className="w-3.5 h-3.5" />
            <span>Export Fleet JSON</span>
          </button>

          <button
            type="button"
            onClick={() => setIsProvisionOpen(true)}
            className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors cursor-pointer"
          >
            <Plus className="w-4 h-4" />
            <span>Provision Open-Source PQC Tunnel</span>
          </button>
        </div>
      </div>

      {/* KPI Strip */}
      <div className="grid grid-cols-2 lg:grid-cols-4 gap-4">
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-1">
          <div className="text-xs text-slate-400">Active PQC Tunnels</div>
          <div className="text-2xl font-bold font-mono text-emerald-400 tabular-nums">
            {kpis.activeCount} / {tunnels.length}
          </div>
          <div className="text-[11px] font-mono text-slate-500">5 Audited OSS Engines</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-1">
          <div className="text-xs text-slate-400">Aggregate Encrypted Throughput</div>
          <div className="text-2xl font-bold font-mono text-cyan-400 tabular-nums">
            {kpis.totalThroughput} Gbps
          </div>
          <div className="text-[11px] font-mono text-slate-500">Kernel XFRM · wg0 · ovpn-dco</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-1">
          <div className="text-xs text-slate-400">Median Hybrid KEM Handshake</div>
          <div className="text-2xl font-bold font-mono text-slate-100 tabular-nums">
            {kpis.avgHandshake} ms
          </div>
          <div className="text-[11px] font-mono text-slate-500">ML-KEM-1024 · McEliece · sntrup761</div>
        </div>
        <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4 space-y-1">
          <div className="text-xs text-slate-400">Completed PQ Key Rotations</div>
          <div className="text-2xl font-bold font-mono text-purple-300 tabular-nums">
            {kpis.totalRekeys}
          </div>
          <div className="text-[11px] font-mono text-slate-500">Forward-Secret Ephemeral Rekey</div>
        </div>
      </div>

      {/* Dedicated Fleet-Wide PQC Hybrid KEM (ML-KEM-768 / ML-KEM-1024) Configuration Card */}
      <PqcHybridKemFleetCard
        tunnels={tunnels}
        onApplyFleetKem={handleApplyFleetKem}
      />

      {/* Dual-Plane Architecture Diagram & Open-Source Engine Deep-Dive */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/50 p-5 space-y-4">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div>
              <h2 className="text-sm font-bold text-slate-100">
                Open-Source Hybrid PQC Control &amp; Kernel Data Plane Architecture
              </h2>
              <p className="text-xs text-slate-400">
                Classical ECDH + Post-Quantum KEM key derivation feeding line-rate kernel AEAD datapaths
              </p>
            </div>
            <span className="text-[11px] font-mono text-cyan-400">
              RFC 9370 · Noise_IKpsk2 · TLS 1.3 PQC
            </span>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#070b14] p-3 overflow-x-auto">
            <svg
              viewBox="0 0 760 220"
              className="w-full min-w-[600px] h-auto"
              role="img"
              aria-label="Open-Source Hybrid Post-Quantum VPN Dual-Plane Architecture"
            >
              <defs>
                <marker
                  id="arrowCyanVpn"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#22d3ee" />
                </marker>
                <marker
                  id="arrowEmeraldVpn"
                  viewBox="0 0 10 10"
                  refX="8"
                  refY="5"
                  markerWidth="6"
                  markerHeight="6"
                  orient="auto-start-reverse"
                >
                  <path d="M 0 1 L 10 5 L 0 9 z" fill="#34d399" />
                </marker>
              </defs>

              {/* Left Local Node */}
              <rect x="14" y="20" width="160" height="180" rx="8" fill="#0f172a" stroke="#334155" strokeWidth="1.2" />
              <text x="94" y="42" textAnchor="middle" fill="#22d3ee" fontSize="10" fontFamily="monospace" fontWeight="700">
                LOCAL GATEWAY
              </text>
              <text x="94" y="58" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontWeight="600">
                Linux / OpenBSD
              </text>
              <rect x="28" y="72" width="132" height="48" rx="6" fill="#1e293b" stroke="#0891b2" strokeWidth="1" />
              <text x="94" y="92" textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace">
                Control Daemon
              </text>
              <text x="94" y="108" textAnchor="middle" fill="#cbd5e1" fontSize="8.5" fontFamily="monospace">
                charon / rosenpass / iked
              </text>
              <rect x="28" y="134" width="132" height="52" rx="6" fill="#052e16" stroke="#10b981" strokeWidth="1" />
              <text x="94" y="155" textAnchor="middle" fill="#34d399" fontSize="9.5" fontFamily="monospace">
                Kernel Data Plane
              </text>
              <text x="94" y="172" textAnchor="middle" fill="#d1fae5" fontSize="8.5" fontFamily="monospace">
                XFRM / wg0 / ovpn-dco
              </text>

              {/* Center Control Plane Box */}
              <rect x="225" y="20" width="310" height="82" rx="8" fill="#0c192c" stroke="#22d3ee" strokeWidth="1.2" />
              <text x="380" y="40" textAnchor="middle" fill="#22d3ee" fontSize="10" fontFamily="monospace" fontWeight="700">
                HYBRID PQC KEY AGREEMENT (USER SPACE)
              </text>
              <text x="380" y="59" textAnchor="middle" fill="#f1f5f9" fontSize="10.5" fontWeight="600">
                X25519 + ML-KEM-1024 / Classic McEliece / sntrup761
              </text>
              <text x="380" y="76" textAnchor="middle" fill="#94a3b8" fontSize="9" fontFamily="monospace">
                Auth: ML-DSA-65 / ML-DSA-87 (Open-Source HSM (NetHSM / CrypTech) PKCS#11) · RFC 8784 PPK
              </text>
              <text x="380" y="92" textAnchor="middle" fill="#a78bfa" fontSize="9" fontFamily="monospace">
                Combiner: HKDF-SHA-384 / BSI CatKDF → Fresh 256-bit Session Key
              </text>

              {/* Center Data Plane Box */}
              <rect x="225" y="124" width="310" height="76" rx="8" fill="#06221b" stroke="#10b981" strokeWidth="1.2" />
              <text x="380" y="144" textAnchor="middle" fill="#34d399" fontSize="10" fontFamily="monospace" fontWeight="700">
                LINE-RATE ENCRYPTED TUNNEL (KERNEL SPACE)
              </text>
              <text x="380" y="164" textAnchor="middle" fill="#ecfdf5" fontSize="11" fontWeight="600">
                AES-256-GCM-16 / ChaCha20-Poly1305 AEAD
              </text>
              <text x="380" y="182" textAnchor="middle" fill="#a7f3d0" fontSize="9" fontFamily="monospace">
                Zero-Copy Offload · 120s–1800s Ephemeral Rekey · MTU 1400–1420
              </text>

              {/* Right Remote Node */}
              <rect x="586" y="20" width="160" height="180" rx="8" fill="#0f172a" stroke="#334155" strokeWidth="1.2" />
              <text x="666" y="42" textAnchor="middle" fill="#22d3ee" fontSize="10" fontFamily="monospace" fontWeight="700">
                REMOTE PEER
              </text>
              <text x="666" y="58" textAnchor="middle" fill="#e2e8f0" fontSize="11" fontWeight="600">
                EU Sovereign Site
              </text>
              <rect x="600" y="72" width="132" height="48" rx="6" fill="#1e293b" stroke="#0891b2" strokeWidth="1" />
              <text x="666" y="92" textAnchor="middle" fill="#67e8f9" fontSize="9.5" fontFamily="monospace">
                Peer Daemon
              </text>
              <text x="666" y="108" textAnchor="middle" fill="#cbd5e1" fontSize="8.5" fontFamily="monospace">
                Verifies ML-DSA &amp; KEM
              </text>
              <rect x="600" y="134" width="132" height="52" rx="6" fill="#052e16" stroke="#10b981" strokeWidth="1" />
              <text x="666" y="155" textAnchor="middle" fill="#34d399" fontSize="9.5" fontFamily="monospace">
                Kernel Decrypt
              </text>
              <text x="666" y="172" textAnchor="middle" fill="#d1fae5" fontSize="8.5" fontFamily="monospace">
                VRF / Purdue Zone Route
              </text>

              {/* Arrows */}
              <line x1="174" y1="62" x2="221" y2="62" stroke="#22d3ee" strokeWidth="1.6" markerEnd="url(#arrowCyanVpn)" />
              <line x1="535" y1="62" x2="582" y2="62" stroke="#22d3ee" strokeWidth="1.6" markerEnd="url(#arrowCyanVpn)" />
              <line x1="380" y1="102" x2="380" y2="120" stroke="#a78bfa" strokeWidth="1.6" strokeDasharray="4 3" markerEnd="url(#arrowEmeraldVpn)" />
              <line x1="174" y1="160" x2="221" y2="160" stroke="#34d399" strokeWidth="2" markerEnd="url(#arrowEmeraldVpn)" />
              <line x1="535" y1="160" x2="582" y2="160" stroke="#34d399" strokeWidth="2" markerEnd="url(#arrowEmeraldVpn)" />
            </svg>
          </div>
        </div>

        {/* Open-Source Engine Reference Card */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/50 p-5 flex flex-col justify-between space-y-4">
          <div className="space-y-3">
            <div className="flex flex-wrap gap-1.5">
              {OSS_VPN_PQC_ENGINES.map((engine) => (
                <button
                  key={engine.id}
                  type="button"
                  onClick={() => setSelectedEngineTab(engine.id)}
                  className={`px-2.5 py-1.5 text-[11px] font-semibold rounded-lg transition-colors cursor-pointer ${
                    selectedEngineTab === engine.id
                      ? 'bg-cyan-400 text-slate-950'
                      : 'bg-slate-950 text-slate-300 border border-slate-800 hover:border-slate-700'
                  }`}
                >
                  {engine.shortName}
                </button>
              ))}
            </div>

            <div className="space-y-1 pt-1">
              <div className="flex items-center justify-between text-xs font-mono">
                <span className="text-cyan-400">{activeEngineSpec.license}</span>
                <span className="text-slate-400">{activeEngineSpec.upstreamRepo}</span>
              </div>
              <h3 className="text-base font-bold text-slate-100">{activeEngineSpec.name}</h3>
              <p className="text-xs text-slate-400 leading-relaxed">
                {activeEngineSpec.fragmentationNote}
              </p>
            </div>

            <ul className="space-y-1.5 text-xs text-slate-300">
              {activeEngineSpec.strengths.map((item) => (
                <li key={item} className="flex items-start gap-2">
                  <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
                  <span>{item}</span>
                </li>
              ))}
            </ul>
          </div>

          <div className="grid grid-cols-3 gap-2 pt-3 border-t border-slate-800 text-xs font-mono">
            <div>
              <div className="text-slate-500 text-[10px]">HANDSHAKE</div>
              <div className="text-slate-100 font-semibold tabular-nums">
                {activeEngineSpec.handshakeBytes.toLocaleString()} B
              </div>
            </div>
            <div>
              <div className="text-slate-500 text-[10px]">LINE RATE</div>
              <div className="text-emerald-400 font-semibold tabular-nums">
                {activeEngineSpec.lineRateGbps} Gbps
              </div>
            </div>
            <div>
              <div className="text-slate-500 text-[10px]">REC. MTU</div>
              <div className="text-cyan-300 font-semibold tabular-nums">
                {activeEngineSpec.recommendedMtu} B
              </div>
            </div>
          </div>
        </div>
      </div>

      {/* Live Multi-Tunnel Fleet Table */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden">
        <div className="px-5 py-4 border-b border-slate-800 flex flex-wrap items-center justify-between gap-3">
          <div className="flex items-center gap-2">
            <Network className="w-4 h-4 text-cyan-400" />
            <h2 className="text-sm font-bold text-slate-100">
              Active Sovereign Open-Source PQC VPN Tunnels
            </h2>
          </div>

          <div className="flex flex-wrap items-center gap-1.5">
            <button
              type="button"
              onClick={() => setEngineFilter('all')}
              className={`px-2.5 py-1 text-[11px] font-medium rounded-md cursor-pointer ${
                engineFilter === 'all'
                  ? 'bg-cyan-400 text-slate-950 font-semibold'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              All ({tunnels.length})
            </button>
            {OSS_VPN_PQC_ENGINES.map((engine) => (
              <button
                key={engine.id}
                type="button"
                onClick={() => setEngineFilter(engine.id)}
                className={`px-2.5 py-1 text-[11px] font-medium rounded-md cursor-pointer ${
                  engineFilter === engine.id
                    ? 'bg-cyan-400 text-slate-950 font-semibold'
                    : 'text-slate-400 hover:text-slate-200'
                }`}
              >
                {engine.shortName}
              </button>
            ))}
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-xs">
            <thead>
              <tr className="border-b border-slate-800 bg-slate-950/60 text-slate-400">
                <th className="py-3 px-4 font-semibold">Tunnel &amp; Endpoints</th>
                <th className="py-3 px-4 font-semibold">OSS Engine</th>
                <th className="py-3 px-4 font-semibold">Hybrid PQC KEM &amp; Auth</th>
                <th className="py-3 px-4 font-semibold">Data Plane / MTU</th>
                <th className="py-3 px-4 font-semibold">Telemetry</th>
                <th className="py-3 px-4 font-semibold">Next Rekey</th>
                <th className="py-3 px-4 font-semibold text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-800/70">
              {filteredTunnels.map((tunnel) => {
                const engine = OSS_VPN_PQC_ENGINES.find((e) => e.id === tunnel.engineId);
                const isSelected = tunnel.id === selectedTunnel.id;
                return (
                  <tr
                    key={tunnel.id}
                    onClick={() => {
                      setSelectedTunnelId(tunnel.id);
                      setSelectedEngineTab(tunnel.engineId);
                    }}
                    className={`cursor-pointer transition-colors ${
                      isSelected
                        ? 'bg-cyan-950/35'
                        : 'hover:bg-slate-800/40'
                    }`}
                  >
                    <td className="py-3.5 px-4">
                      <div className="font-semibold text-slate-100">{tunnel.name}</div>
                      <div className="text-[11px] font-mono text-slate-400 mt-0.5">
                        {tunnel.localEndpoint} ↔ {tunnel.remoteEndpoint}
                      </div>
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="font-semibold text-cyan-300">{engine?.shortName}</div>
                      <div className="text-[11px] font-mono text-slate-500">{engine?.license}</div>
                    </td>
                    <td className="py-3.5 px-4">
                      <div className="text-slate-200 font-medium">{tunnel.kemProfile}</div>
                      <div className="text-[11px] font-mono text-purple-300 mt-0.5">
                        {tunnel.authSuite}
                      </div>
                    </td>
                    <td className="py-3.5 px-4 font-mono">
                      <div className="text-slate-200">{tunnel.cipher}</div>
                      <div className="text-[11px] text-slate-500 tabular-nums">MTU {tunnel.mtu} B</div>
                    </td>
                    <td className="py-3.5 px-4 font-mono tabular-nums">
                      <div className="text-emerald-400">{tunnel.throughputGbps} Gbps</div>
                      <div className="text-[11px] text-slate-400">
                        {tunnel.latencyMs} ms · HS {tunnel.handshakeMs} ms
                      </div>
                    </td>
                    <td className="py-3.5 px-4 font-mono tabular-nums">
                      {tunnel.status === 'REKEYING' ? (
                        <span className="text-amber-300 font-semibold">REKEYING...</span>
                      ) : (
                        <div>
                          <div className="text-slate-200">{formatCountdown(tunnel.nextRekeySec)}</div>
                          <div className="text-[11px] text-slate-500">#{tunnel.rekeyCount} rotated</div>
                        </div>
                      )}
                    </td>
                    <td className="py-3.5 px-4 text-right">
                      <button
                        type="button"
                        disabled={tunnel.status === 'REKEYING'}
                        onClick={(e) => {
                          e.stopPropagation();
                          handleForceRekey(tunnel.id);
                        }}
                        className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-lg text-[11px] font-semibold bg-slate-800 hover:bg-cyan-400 hover:text-slate-950 text-cyan-300 transition-colors disabled:opacity-50 cursor-pointer"
                      >
                        <RefreshCw
                          className={`w-3 h-3 ${tunnel.status === 'REKEYING' ? 'animate-spin' : ''}`}
                        />
                        <span>Force PQC Rekey</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      </div>

      {/* Config Synthesizer & Live Handshake Trace Log */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-6">
        {/* Synthesized Open-Source Config */}
        <div className="lg:col-span-7 rounded-xl border border-slate-800 bg-slate-900/50 overflow-hidden flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <Terminal className="w-4 h-4 text-cyan-400" />
              <span className="text-xs font-bold text-slate-100">
                Synthesized Open-Source Config ·{' '}
                <span className="font-mono text-cyan-300">{synthesizedConfig.filename}</span>
              </span>
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => handleCopy('config', synthesizedConfig.configText)}
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold text-slate-200 border border-slate-700 hover:border-cyan-500/60 rounded-md cursor-pointer"
              >
                {copiedTarget === 'config' ? (
                  <>
                    <Check className="w-3 h-3 text-emerald-400" />
                    <span className="text-emerald-400">Copied</span>
                  </>
                ) : (
                  <>
                    <Copy className="w-3 h-3" />
                    <span>Copy Config</span>
                  </>
                )}
              </button>
              <button
                type="button"
                onClick={() =>
                  downloadTextFile(synthesizedConfig.filename, synthesizedConfig.configText)
                }
                className="inline-flex items-center gap-1.5 px-2.5 py-1 text-[11px] font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-md cursor-pointer"
              >
                <Download className="w-3 h-3" />
                <span>Download</span>
              </button>
            </div>
          </div>

          <pre className="p-4 text-[11.5px] leading-relaxed font-mono text-slate-200 bg-[#050811] overflow-x-auto flex-1">
            {synthesizedConfig.configText}
          </pre>

          <div className="px-4 py-3 border-t border-slate-800 bg-slate-950/80 flex flex-wrap items-center justify-between gap-2">
            <div className="text-[11px] font-mono text-slate-400 truncate">
              <span className="text-emerald-400">$ </span>
              {synthesizedConfig.verifyCli}
            </div>
            <button
              type="button"
              onClick={() => handleCopy('cli', synthesizedConfig.verifyCli)}
              className="text-[11px] font-mono text-cyan-400 hover:text-cyan-300 shrink-0 cursor-pointer"
            >
              {copiedTarget === 'cli' ? 'CLI Copied' : 'Copy Verify CLI'}
            </button>
          </div>
        </div>

        {/* Live Handshake & Rekey Trace Feed */}
        <div className="lg:col-span-5 rounded-xl border border-slate-800 bg-slate-900/50 flex flex-col">
          <div className="px-5 py-3.5 border-b border-slate-800 flex items-center justify-between">
            <div className="flex items-center gap-2">
              <KeyRound className="w-4 h-4 text-purple-400" />
              <h2 className="text-xs font-bold text-slate-100">
                Cryptographic Handshake &amp; PQC Rekey Audit Log
              </h2>
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              {traces.length} events
            </span>
          </div>

          <div className="divide-y divide-slate-800/70 overflow-y-auto max-h-[420px]">
            {traces.map((trace) => (
              <div key={trace.id} className="p-4 space-y-1.5 hover:bg-slate-800/25 transition-colors">
                <div className="flex items-center justify-between text-[11px] font-mono">
                  <span className="text-cyan-400 font-semibold">{trace.engineShort}</span>
                  <span className="text-slate-500 tabular-nums">{trace.timestamp}</span>
                </div>
                <div className="text-xs font-semibold text-slate-100">{trace.tunnelName}</div>
                <div className="text-[11px] font-mono text-purple-300">{trace.phase}</div>
                <p className="text-xs text-slate-400 leading-relaxed">{trace.detail}</p>
                <div className="flex items-center justify-between text-[11px] font-mono pt-1">
                  <span className="text-slate-500 tabular-nums">
                    {trace.bytesExchanged.toLocaleString()} B · {trace.durationMs} ms
                  </span>
                  <span className="inline-flex items-center gap-1 text-emerald-400">
                    <CheckCircle2 className="w-3 h-3" />
                    <span>{trace.status}</span>
                  </span>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>

      {/* Interactive OpenVPN & WireGuard Mobile/Desktop Peer Provisioner with Scannable QR Code */}
      <VpnPeerProvisioningQrPanel />

      {/* VXLAN (RFC 7348) & GENEVE (RFC 8926) Overlay Architecture Visuals */}
      <VxlanGeneveArchitectureGraphicsCard />

      {/* Provision New Tunnel Modal */}
      {isProvisionOpen && (
        <div
          className="fixed inset-0 z-50 bg-black/75 backdrop-blur-sm flex items-center justify-center p-4"
          role="dialog"
          aria-modal="true"
          aria-label="Provision Open-Source PQC VPN Tunnel"
        >
          <div className="w-full max-w-2xl rounded-xl border border-slate-700 bg-[#0b1120] shadow-2xl overflow-hidden">
            <div className="px-6 py-4 border-b border-slate-800 flex items-center justify-between">
              <div className="flex items-center gap-2">
                <Lock className="w-4 h-4 text-cyan-400" />
                <h2 className="text-sm font-bold text-slate-100">
                  Provision Open-Source VPN &amp; Hybrid PQC Tunnel
                </h2>
              </div>
              <button
                type="button"
                onClick={() => setIsProvisionOpen(false)}
                className="p-1 text-slate-400 hover:text-slate-100 cursor-pointer"
                aria-label="Close modal"
              >
                <X className="w-4 h-4" />
              </button>
            </div>

            <form onSubmit={handleProvisionTunnel} className="p-6 space-y-4">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Tunnel Name</label>
                  <input
                    type="text"
                    value={newName}
                    onChange={(e) => setNewName(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    required
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">
                    Open-Source VPN Engine
                  </label>
                  <select
                    value={newEngineId}
                    onChange={(e) => handleEnginePresetChange(e.target.value as OssVpnEngineId)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    {OSS_VPN_PQC_ENGINES.map((engine) => (
                      <option key={engine.id} value={engine.id}>
                        {engine.name} ({engine.license})
                      </option>
                    ))}
                  </select>
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Local Endpoint (IP:Port)</label>
                  <input
                    type="text"
                    value={newLocalEp}
                    onChange={(e) => setNewLocalEp(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Remote Endpoint (IP:Port)</label>
                  <input
                    type="text"
                    value={newRemoteEp}
                    onChange={(e) => setNewRemoteEp(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-2 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Local Protected CIDR</label>
                  <input
                    type="text"
                    value={newLocalCidr}
                    onChange={(e) => setNewLocalCidr(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Remote Protected CIDR</label>
                  <input
                    type="text"
                    value={newRemoteCidr}
                    onChange={(e) => setNewRemoteCidr(e.target.value)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                  />
                </div>
              </div>

              <div className="grid grid-cols-1 sm:grid-cols-3 gap-4">
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Hybrid KEM</label>
                  <select
                    value={newKem}
                    onChange={(e) => setNewKem(e.target.value as HybridKemProfile)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    {KEM_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Auth Suite</label>
                  <select
                    value={newAuth}
                    onChange={(e) => setNewAuth(e.target.value as TunnelAuthSuite)}
                    className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                  >
                    {AUTH_OPTIONS.map((opt) => (
                      <option key={opt} value={opt}>
                        {opt}
                      </option>
                    ))}
                  </select>
                </div>
                <div className="space-y-1.5">
                  <label className="text-xs font-medium text-slate-300 block">Data Cipher &amp; Rekey</label>
                  <div className="flex gap-2">
                    <select
                      value={newCipher}
                      onChange={(e) => setNewCipher(e.target.value as DataPlaneCipher)}
                      className="flex-1 bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
                    >
                      {CIPHER_OPTIONS.map((opt) => (
                        <option key={opt} value={opt}>
                          {opt}
                        </option>
                      ))}
                    </select>
                    <input
                      type="number"
                      min={60}
                      max={86400}
                      value={newRekeySec}
                      onChange={(e) => setNewRekeySec(Number(e.target.value))}
                      title="Rekey interval in seconds"
                      className="w-20 bg-slate-950 border border-slate-800 rounded-lg px-2 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
                    />
                  </div>
                </div>
              </div>

              <div className="flex items-center justify-end gap-3 pt-3 border-t border-slate-800">
                <button
                  type="button"
                  onClick={() => setIsProvisionOpen(false)}
                  className="px-4 py-2 text-xs font-medium text-slate-400 hover:text-slate-100 cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg cursor-pointer"
                >
                  <Activity className="w-3.5 h-3.5" />
                  <span>Deploy &amp; Synthesize Config</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}
    </div>
  );
};
