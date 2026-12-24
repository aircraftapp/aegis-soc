import React, { useMemo, useState } from 'react';
import {
  ArrowUpRight,
  Check,
  CheckCircle2,
  Copy,
  KeyRound,
  Lock,
  RefreshCw,
  ShieldCheck,
} from 'lucide-react';
import {
  ActiveVpnPqcTunnel,
  HybridKemProfile,
  INITIAL_VPN_PQC_TUNNELS,
  OSS_VPN_PQC_ENGINES,
} from '../data/openSourceVpnPqcData';

export type KemStrengthLevel = 'ML-KEM-768' | 'ML-KEM-1024';
export type ClassicalCurvePairing = 'X25519' | 'P-384' | 'sntrup761+X25519';
export type HybridCombinerMode = 'RFC_9370_ADDKE1' | 'BSI_CATKDF' | 'TLS13_HYBRID' | 'ROSENPASS_PSK';

export interface FleetPqcKemConfig {
  kemStrength: KemStrengthLevel;
  classicalPairing: ClassicalCurvePairing;
  combinerMode: HybridCombinerMode;
  rekeyIntervalSec: number;
  strictHndlFailClosed: boolean;
}

interface PqcHybridKemFleetCardProps {
  tunnels?: ActiveVpnPqcTunnel[];
  onApplyFleetKem?: (config: FleetPqcKemConfig, nextKemLabel: HybridKemProfile) => void;
  onOpenVpnPqcConsole?: () => void;
  compact?: boolean;
}

const KEM_SPECS: Record<
  KemStrengthLevel,
  {
    nistCategory: string;
    publicKeyBytes: number;
    ciphertextBytes: number;
    handshakeOverheadMs: string;
    recommendedFor: string;
  }
> = {
  'ML-KEM-768': {
    nistCategory: 'NIST Cat-3 (AES-192 equiv.)',
    publicKeyBytes: 1184,
    ciphertextBytes: 1088,
    handshakeOverheadMs: '+0.28 ms',
    recommendedFor: 'High-volume remote access, OpenVPN DCO & low-MTU mobile links',
  },
  'ML-KEM-1024': {
    nistCategory: 'NIST Cat-5 (AES-256 equiv. · CNSA 2.0)',
    publicKeyBytes: 1568,
    ciphertextBytes: 1568,
    handshakeOverheadMs: '+0.41 ms',
    recommendedFor: 'Sovereign DCI, SecNumCloud 3.2, HSM-7 trunks & 25-year HNDL archives',
  },
};

export const PqcHybridKemFleetCard: React.FC<PqcHybridKemFleetCardProps> = ({
  tunnels,
  onApplyFleetKem,
  onOpenVpnPqcConsole,
  compact = false,
}) => {
  const [localTunnels, setLocalTunnels] = useState<ActiveVpnPqcTunnel[]>(INITIAL_VPN_PQC_TUNNELS);
  const [kemStrength, setKemStrength] = useState<KemStrengthLevel>('ML-KEM-1024');
  const [classicalPairing, setClassicalPairing] = useState<ClassicalCurvePairing>('X25519');
  const [combinerMode, setCombinerMode] = useState<HybridCombinerMode>('RFC_9370_ADDKE1');
  const [rekeyIntervalSec, setRekeyIntervalSec] = useState<number>(900);
  const [strictHndlFailClosed, setStrictHndlFailClosed] = useState<boolean>(true);
  const [isApplying, setIsApplying] = useState<boolean>(false);
  const [lastAppliedAt, setLastAppliedAt] = useState<string | null>(null);
  const [copiedCli, setCopiedCli] = useState<boolean>(false);

  const activeTunnels = tunnels ?? localTunnels;
  const spec = KEM_SPECS[kemStrength];

  const resolvedKemProfile: HybridKemProfile = useMemo(() => {
    if (classicalPairing === 'sntrup761+X25519') {
      return 'sntrup761 + X25519 (OpenBSD Hybrid)';
    }
    if (combinerMode === 'BSI_CATKDF') {
      return 'X25519 + ML-KEM-1024 + HQC-192 (BSI CatKDF)';
    }
    if (combinerMode === 'ROSENPASS_PSK') {
      return 'Classic McEliece-460896 + ML-KEM-1024';
    }
    return kemStrength === 'ML-KEM-768'
      ? 'X25519 + ML-KEM-768 (FIPS 203)'
      : 'X25519 + ML-KEM-1024 (FIPS 203)';
  }, [kemStrength, classicalPairing, combinerMode]);

  const complianceSummary = useMemo(() => {
    const mlKem1024Count = activeTunnels.filter((t) => t.kemProfile.includes('1024')).length;
    const mlKem768Count = activeTunnels.filter((t) => t.kemProfile.includes('768')).length;
    const otherPqCount = activeTunnels.length - mlKem1024Count - mlKem768Count;
    return {
      total: activeTunnels.length,
      mlKem1024Count,
      mlKem768Count,
      otherPqCount,
    };
  }, [activeTunnels]);

  const fleetPushCli = useMemo(() => {
    const kemSlug = kemStrength.toLowerCase().replace('-', '');
    const curveSlug = classicalPairing.toLowerCase().replace('+', '_');
    return `aegis-vpnctl fleet-kem apply --kem ${kemSlug} --hybrid ${curveSlug} --combiner ${combinerMode.toLowerCase()} --rekey ${rekeyIntervalSec}s ${
      strictHndlFailClosed ? '--fail-closed-hndl' : '--allow-transition'
    } --tunnels all`;
  }, [kemStrength, classicalPairing, combinerMode, rekeyIntervalSec, strictHndlFailClosed]);

  const handleApplyAcrossFleet = () => {
    setIsApplying(true);
    const config: FleetPqcKemConfig = {
      kemStrength,
      classicalPairing,
      combinerMode,
      rekeyIntervalSec,
      strictHndlFailClosed,
    };

    window.setTimeout(() => {
      if (onApplyFleetKem) {
        onApplyFleetKem(config, resolvedKemProfile);
      } else {
        setLocalTunnels((prev) =>
          prev.map((tun) => ({
            ...tun,
            kemProfile: resolvedKemProfile,
            rekeyIntervalSec,
            nextRekeySec: rekeyIntervalSec,
            rekeyCount: tun.rekeyCount + 1,
            lastHandshakeIso: new Date().toISOString(),
          }))
        );
      }
      setLastAppliedAt(new Date().toISOString().slice(11, 19) + ' UTC');
      setIsApplying(false);
    }, 450);
  };

  return (
    <section className="rounded-xl border border-slate-800 bg-slate-900/60 overflow-hidden">
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 flex flex-col sm:flex-row sm:items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 text-xs font-mono text-purple-300">
            <KeyRound className="w-3.5 h-3.5 text-cyan-400" />
            <span>NIST FIPS 203 Hybrid Key Encapsulation · Global VPN &amp; Tunnel Control</span>
          </div>
          <h2 className="text-base font-bold text-slate-100">
            Fleet-Wide PQC Hybrid KEM Policy ({kemStrength})
          </h2>
        </div>

        <div className="flex flex-wrap items-center gap-3">
          {lastAppliedAt && (
            <span className="inline-flex items-center gap-1.5 text-xs font-mono text-emerald-400">
              <CheckCircle2 className="w-3.5 h-3.5" />
              <span>Applied to {complianceSummary.total} tunnels · {lastAppliedAt}</span>
            </span>
          )}
          {onOpenVpnPqcConsole && (
            <button
              type="button"
              onClick={onOpenVpnPqcConsole}
              className="inline-flex items-center gap-1 text-xs font-semibold text-cyan-400 hover:text-cyan-300 cursor-pointer"
            >
              <span>Open Full VPN &amp; QR Console</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      </div>

      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
        {/* Left: Interactive Policy Controls */}
        <div className="lg:col-span-7 space-y-5">
          {/* ML-KEM-768 vs ML-KEM-1024 Primary Switcher */}
          <div className="space-y-2">
            <label className="text-xs font-semibold text-slate-300 block">
              Post-Quantum KEM Strength (NIST FIPS 203)
            </label>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              {(['ML-KEM-768', 'ML-KEM-1024'] as const).map((level) => {
                const isSelected = kemStrength === level;
                const info = KEM_SPECS[level];
                return (
                  <button
                    key={level}
                    type="button"
                    onClick={() => setKemStrength(level)}
                    className={`text-left p-3.5 rounded-lg border transition-colors cursor-pointer ${
                      isSelected
                        ? 'border-cyan-400 bg-cyan-950/35'
                        : 'border-slate-800 bg-slate-950/70 hover:border-slate-700'
                    }`}
                  >
                    <div className="flex items-center justify-between">
                      <span className="text-sm font-bold font-mono text-slate-100">{level}</span>
                      <span
                        className={`text-[11px] font-mono ${
                          isSelected ? 'text-cyan-300' : 'text-slate-500'
                        }`}
                      >
                        {info.handshakeOverheadMs}
                      </span>
                    </div>
                    <div className="text-[11px] font-mono text-emerald-400 mt-1">
                      {info.nistCategory}
                    </div>
                    <div className="text-[11px] text-slate-400 mt-1 leading-relaxed">
                      PK {info.publicKeyBytes.toLocaleString()} B · CT{' '}
                      {info.ciphertextBytes.toLocaleString()} B
                    </div>
                  </button>
                );
              })}
            </div>
          </div>

          {/* Pairing, Combiner & Rekey Controls */}
          <div className="grid grid-cols-1 sm:grid-cols-3 gap-3">
            <div className="space-y-1.5">
              <label className="text-[11px] font-medium text-slate-400 block">
                Classical ECDH Pairing
              </label>
              <select
                value={classicalPairing}
                onChange={(e) => setClassicalPairing(e.target.value as ClassicalCurvePairing)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="X25519">X25519 (Curve25519)</option>
                <option value="P-384">ECDH P-384 (CNSA 2.0)</option>
                <option value="sntrup761+X25519">sntrup761 + X25519 (OpenBSD)</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] font-medium text-slate-400 block">
                Hybrid Key Combiner
              </label>
              <select
                value={combinerMode}
                onChange={(e) => setCombinerMode(e.target.value as HybridCombinerMode)}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value="RFC_9370_ADDKE1">RFC 9370 IKEv2 ADDKE1</option>
                <option value="BSI_CATKDF">BSI CatKDF (ML-KEM + HQC)</option>
                <option value="TLS13_HYBRID">OpenSSL 3.5 TLS 1.3 Hybrid</option>
                <option value="ROSENPASS_PSK">Rosenpass PQ PSK Inject</option>
              </select>
            </div>

            <div className="space-y-1.5">
              <label className="text-[11px] font-medium text-slate-400 block">
                Ephemeral Rekey Window
              </label>
              <select
                value={rekeyIntervalSec}
                onChange={(e) => setRekeyIntervalSec(Number(e.target.value))}
                className="w-full bg-slate-950 border border-slate-800 rounded-lg px-3 py-2 text-xs font-mono text-slate-100 focus:outline-none focus:border-cyan-500"
              >
                <option value={120}>120s (Rosenpass Max-PFS)</option>
                <option value={900}>900s (15 min Sovereign)</option>
                <option value={1800}>1800s (30 min Carrier)</option>
                <option value={3600}>3600s (60 min Remote)</option>
              </select>
            </div>
          </div>

          {/* Fail-Closed Toggle + Apply CTA */}
          <div className="flex flex-wrap items-center justify-between gap-4 pt-2 border-t border-slate-800/80">
            <label className="inline-flex items-center gap-2.5 text-xs text-slate-300 cursor-pointer select-none">
              <input
                type="checkbox"
                checked={strictHndlFailClosed}
                onChange={(e) => setStrictHndlFailClosed(e.target.checked)}
                className="rounded border-slate-700 bg-slate-950 text-cyan-400 focus:ring-cyan-500"
              />
              <span>Enforce HNDL fail-closed (reject classical-only downgrade)</span>
            </label>

            <button
              type="button"
              disabled={isApplying}
              onClick={handleApplyAcrossFleet}
              className="inline-flex items-center gap-2 px-4 py-2 text-xs font-semibold text-slate-950 bg-cyan-400 hover:bg-cyan-300 rounded-lg transition-colors disabled:opacity-50 cursor-pointer"
            >
              <RefreshCw className={`w-3.5 h-3.5 ${isApplying ? 'animate-spin' : ''}`} />
              <span>
                {isApplying
                  ? 'Propagating Across Fleet...'
                  : `Apply ${kemStrength} Across All ${complianceSummary.total} Tunnels`}
              </span>
            </button>
          </div>
        </div>

        {/* Right: Active Tunnel Coverage & Live CLI Preview */}
        <div className="lg:col-span-5 space-y-4">
          <div className="rounded-lg border border-slate-800 bg-slate-950/80 p-4 space-y-3">
            <div className="flex items-center justify-between text-xs">
              <span className="font-semibold text-slate-200">Active Fleet KEM Posture</span>
              <span className="font-mono text-emerald-400 tabular-nums">
                {complianceSummary.total}/{complianceSummary.total} PQC Hybrid
              </span>
            </div>

            <div className="grid grid-cols-3 gap-2 text-center text-xs font-mono">
              <div className="p-2.5 rounded-md bg-slate-900 border border-slate-800">
                <div className="text-base font-bold text-cyan-300 tabular-nums">
                  {complianceSummary.mlKem1024Count}
                </div>
                <div className="text-[10px] text-slate-400">ML-KEM-1024</div>
              </div>
              <div className="p-2.5 rounded-md bg-slate-900 border border-slate-800">
                <div className="text-base font-bold text-purple-300 tabular-nums">
                  {complianceSummary.mlKem768Count}
                </div>
                <div className="text-[10px] text-slate-400">ML-KEM-768</div>
              </div>
              <div className="p-2.5 rounded-md bg-slate-900 border border-slate-800">
                <div className="text-base font-bold text-emerald-400 tabular-nums">
                  {complianceSummary.otherPqCount}
                </div>
                <div className="text-[10px] text-slate-400">sntrup761</div>
              </div>
            </div>

            {!compact && (
              <div className="space-y-1.5 pt-2 border-t border-slate-800/80 max-h-36 overflow-y-auto">
                {activeTunnels.map((tun) => {
                  const eng = OSS_VPN_PQC_ENGINES.find((e) => e.id === tun.engineId);
                  return (
                    <div
                      key={tun.id}
                      className="flex items-center justify-between text-[11px] gap-2"
                    >
                      <span className="text-slate-300 truncate">
                        <Lock className="w-3 h-3 inline mr-1.5 text-cyan-400" />
                        {tun.name}
                      </span>
                      <span className="font-mono text-emerald-400 shrink-0">
                        {eng?.shortName} · {tun.kemProfile.includes('1024') ? 'ML-KEM-1024' : tun.kemProfile.includes('768') ? 'ML-KEM-768' : 'sntrup761'}
                      </span>
                    </div>
                  );
                })}
              </div>
            )}

            <div className="pt-2 border-t border-slate-800/80 text-[11px] text-slate-400 flex items-start gap-2">
              <ShieldCheck className="w-3.5 h-3.5 text-emerald-400 shrink-0 mt-0.5" />
              <span>{spec.recommendedFor}</span>
            </div>
          </div>

          <div className="rounded-lg border border-slate-800 bg-[#050811] p-3 flex items-center justify-between gap-2">
            <code className="text-[11px] font-mono text-cyan-300 truncate">$ {fleetPushCli}</code>
            <button
              type="button"
              onClick={() => {
                void navigator.clipboard.writeText(fleetPushCli);
                setCopiedCli(true);
                window.setTimeout(() => setCopiedCli(false), 1800);
              }}
              className="p-1.5 rounded text-slate-400 hover:text-cyan-300 shrink-0 cursor-pointer"
              title="Copy fleet CLI command"
            >
              {copiedCli ? <Check className="w-3.5 h-3.5 text-emerald-400" /> : <Copy className="w-3.5 h-3.5" />}
            </button>
          </div>
        </div>
      </div>
    </section>
  );
};
