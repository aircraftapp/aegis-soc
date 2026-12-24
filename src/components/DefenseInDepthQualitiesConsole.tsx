import React, { useMemo, useState } from 'react';
import {
  Shield,
  ShieldCheck,
  ShieldAlert,
  Layers,
  Lock,
  Cpu,
  KeyRound,
  Activity,
  FileCheck2,
  Zap,
  CheckCircle2,
  AlertTriangle,
  Download,
  RefreshCw,
  Eye,
  Crosshair,
} from 'lucide-react';
import { INITIAL_COMPLIANCE_AUDIT_LOG_30D } from '../data/complianceAuditLogData';
import type { CertifiedAuditCustodyPdfReceipt } from '../utils/exportCertifiedAuditCustodyPdf';

interface DefenseLayerSpec {
  id: string;
  ring: number;
  name: string;
  shortLabel: string;
  color: string;
  controls: string;
  rtoTarget: string;
  maturityPct: number;
}

export interface DefenseQualitySpec {
  id: string;
  layerId: string;
  layerTag: string;
  title: string;
  category: 'Architecture' | 'Cryptography' | 'Identity & Access' | 'Detection & Response' | 'Resilience';
  score: number;
  controlMechanism: string;
  standardRef: string;
  threatNeutralized: string;
  enabled: boolean;
}

interface BreachSimulation {
  id: string;
  label: string;
  entryLayerRing: number;
  stoppedAtRing: number;
  stoppedByQuality: string;
  outcomeSummary: string;
}

const DEFENSE_LAYERS: DefenseLayerSpec[] = [
  {
    id: 'L1',
    ring: 1,
    name: 'L1 · Perimeter & BGP/RPKI Shield',
    shortLabel: 'L1 Perimeter/RPKI',
    color: '#22d3ee',
    controls: 'OpenBGPd RPKI ROV + ASPA + Anycast Linux eBPF XDP 28 Mpps Drop Wall',
    rtoTarget: '< 1 ms',
    maturityPct: 97,
  },
  {
    id: 'L2',
    ring: 2,
    name: 'L2 · Heterogeneous Multi-OS Firewall Mesh',
    shortLabel: 'L2 Multi-OS FW',
    color: '#38bdf8',
    controls: 'OpenBSD PF + FreeBSD IPFW + Linux nftables (Zero Monoculture CVE Diversity)',
    rtoTarget: '< 1.2 s CARP',
    maturityPct: 96,
  },
  {
    id: 'L3',
    ring: 3,
    name: 'L3 · Zero Trust Identity & Four-Eyes PAM',
    shortLabel: 'L3 ZTNA & PAM',
    color: '#818cf8',
    controls: 'RCDevs OpenOTP/FIDO2 + WALLIX/Teleport Dual-Custody Break-Glass JIT',
    rtoTarget: 'Zero Standing',
    maturityPct: 95,
  },
  {
    id: 'L4',
    ring: 4,
    name: 'L4 · Microsegmentation & Optical Air-Lock',
    shortLabel: 'L4 Microseg/OT',
    color: '#a855f7',
    controls: 'Purdue L1-L4 Enclave Isolation + Unidirectional Hardware Optical Data Diode',
    rtoTarget: 'Physical Gap',
    maturityPct: 94,
  },
  {
    id: 'L5',
    ring: 5,
    name: 'L5 · Kernel Hardening & eBPF EDR',
    shortLabel: 'L5 Kernel/EDR',
    color: '#ec4899',
    controls: 'OpenBSD pledge/unveil + FreeBSD Capsicum + Linux LSM/eBPF Process Attestation',
    rtoTarget: '< 5 ms Kill',
    maturityPct: 93,
  },
  {
    id: 'L6',
    ring: 6,
    name: 'L6 · Post-Quantum Crypto Agility & QKD',
    shortLabel: 'L6 PQC & QKD',
    color: '#f59e0b',
    controls: 'NIST FIPS 203 ML-KEM-1024 + FIPS 204 ML-DSA-87 + ETSI GS QKD 014 Hybrid',
    rtoTarget: 'HNDL Safe',
    maturityPct: 92,
  },
  {
    id: 'L7',
    ring: 7,
    name: 'L7 · Active Deception, MTD & SOAR',
    shortLabel: 'L7 MTD & SOAR',
    color: '#f43f5e',
    controls: 'Canary Decoys + Moving Target Defense + Automated eBPF/PF/Netcool Playbooks',
    rtoTarget: '< 2 s Contain',
    maturityPct: 94,
  },
  {
    id: 'L8',
    ring: 8,
    name: 'L8 · Immutable Forensics & Cyber-Resilience',
    shortLabel: 'L8 WORM & Core',
    color: '#10b981',
    controls: 'SHA-256 / SLH-DSA Chain of Custody + Air-Gapped ANSSI Backups + Certified PDF',
    rtoTarget: 'RPO 0 / 15m',
    maturityPct: 98,
  },
];

const INITIAL_DEFENSE_QUALITIES: DefenseQualitySpec[] = [
  {
    id: 'Q-01',
    layerId: 'L2',
    layerTag: 'L2 · Diversity',
    title: 'Zero-Monoculture OS Diversity',
    category: 'Architecture',
    score: 98,
    controlMechanism: 'Independent OpenBSD PF, FreeBSD IPFW, and Linux eBPF XDP planes prevent single-CVE cascade.',
    standardRef: 'ANSSI Defense-in-Depth · NIST SP 800-160',
    threatNeutralized: 'Zero-day kernel RCE targeting single commercial firewall vendor',
    enabled: true,
  },
  {
    id: 'Q-02',
    layerId: 'L1',
    layerTag: 'L1 · Fail-Safe',
    title: 'Fail-Closed Deterministic Enforcement',
    category: 'Architecture',
    score: 97,
    controlMechanism: 'Default-deny packet filters, RPKI OVS invalid drops, and optical diodes fail closed on fault.',
    standardRef: 'NIS2 Art. 21 · IEC 62443-3-3',
    threatNeutralized: 'Control-plane crash or BGP route hijack attempting open bypass',
    enabled: true,
  },
  {
    id: 'Q-03',
    layerId: 'L6',
    layerTag: 'L6 · PQC Agility',
    title: 'Post-Quantum Cryptographic Agility',
    category: 'Cryptography',
    score: 94,
    controlMechanism: 'Hybrid X25519+ML-KEM-1024, ML-DSA-87, HQC backup, and CycloneDX 1.6 CBOM rapid cipher swap.',
    standardRef: 'NIST FIPS 203/204/205 · SP 800-227',
    threatNeutralized: 'Harvest-Now-Decrypt-Later (HNDL) adversary intercepting subsea/WAN links',
    enabled: true,
  },
  {
    id: 'Q-04',
    layerId: 'L3',
    layerTag: 'L3 · Dual Custody',
    title: 'Zero Standing Privilege & Four-Eyes PAM',
    category: 'Identity & Access',
    score: 96,
    controlMechanism: 'RCDevs OpenOTP/FIDO2 hardware step-up + independent dual-custodian WALLIX/Teleport JIT minting.',
    standardRef: 'NIST AC-5 / AC-6 · DORA Art. 9',
    threatNeutralized: 'Compromised admin credential or insider rogue root elevation',
    enabled: true,
  },
  {
    id: 'Q-05',
    layerId: 'L4',
    layerTag: 'L4 · Containment',
    title: 'Micro-Enclave Blast-Radius Containment',
    category: 'Architecture',
    score: 95,
    controlMechanism: 'Per-service mTLS ZTNA policies + Purdue L1-L4 air-lock isolate workloads to single compartments.',
    standardRef: 'NIST SP 800-207 · PCI-DSS Req. 1.3',
    threatNeutralized: 'East-west ransomware lateral propagation across IT/OT boundary',
    enabled: true,
  },
  {
    id: 'Q-06',
    layerId: 'L5',
    layerTag: 'L5 · Silicon RoT',
    title: 'Hardware Root-of-Trust & Continuous Attestation',
    category: 'Cryptography',
    score: 95,
    controlMechanism: 'TPM 2.0 measured boot + Open-Source HSM (Nitrokey NetHSM / CrypTech) FIPS 140-3 L3 + signed firmware golden-image verification.',
    standardRef: 'ANSSI SecNumCloud 3.2 · ISO 27001',
    threatNeutralized: 'Supply-chain bootkit or unauthorized firmware tamper implant',
    enabled: true,
  },
  {
    id: 'Q-07',
    layerId: 'L7',
    layerTag: 'L7 · Deception',
    title: 'Active Cyber Deception & Moving Target Defense',
    category: 'Detection & Response',
    score: 92,
    controlMechanism: 'High-interaction canary services, dynamic WireGuard port/key rotation, and eBPF tarpits.',
    standardRef: 'MITRE Engage · NIST SP 800-160 Vol. 2',
    threatNeutralized: 'Stealth APT reconnaissance and living-off-the-land C2 staging',
    enabled: true,
  },
  {
    id: 'Q-08',
    layerId: 'L7',
    layerTag: 'L7 · Auto-SOAR',
    title: 'Autonomous Speed-of-Machine Containment',
    category: 'Detection & Response',
    score: 96,
    controlMechanism: 'Confidence-gated SOAR injects line-rate eBPF XDP / PF drops and pushes Netcool/Splunk/CISO Assistant.',
    standardRef: 'DORA Art. 17 · NIS2 Art. 23',
    threatNeutralized: 'High-velocity automated worm or zero-day exploit burst',
    enabled: true,
  },
  {
    id: 'Q-09',
    layerId: 'L8',
    layerTag: 'L8 · Non-Repudiation',
    title: 'Court-Admissible Forensics & Chain of Custody',
    category: 'Resilience',
    score: 99,
    controlMechanism: 'SHA-256 + SLH-DSA hash-linked custody blocks, RFC 3161 TSA imprints, and Certified PDF dossiers.',
    standardRef: 'ISO/IEC 27037 · EU eIDAS Art. 41',
    threatNeutralized: 'Log tampering, anti-forensic wiping, or regulatory evidentiary rejection',
    enabled: true,
  },
  {
    id: 'Q-10',
    layerId: 'L6',
    layerTag: 'L6 · Transparency',
    title: 'Cryptographic & Software Supply-Chain Hygiene',
    category: 'Cryptography',
    score: 93,
    controlMechanism: 'Automated CycloneDX 1.6 SBOM & CBOM continuous verification with Mosca HNDL expiry radar.',
    standardRef: 'EU CRA · Executive Order 14028',
    threatNeutralized: 'Hidden vulnerable cryptographic library or poisoned OSS dependency',
    enabled: true,
  },
  {
    id: 'Q-11',
    layerId: 'L8',
    layerTag: 'L8 · Recovery',
    title: 'Graceful Degradation & Air-Gapped Recoverability',
    category: 'Resilience',
    score: 97,
    controlMechanism: 'CARP/pfsync sub-second HA failover paired with immutable ANSSI 3-2-1-1-0 offline WORM recovery.',
    standardRef: 'DORA Art. 11/12 · ANSSI Backup Guide',
    threatNeutralized: 'Destructive wiper attack or simultaneous primary datacenter outage',
    enabled: true,
  },
  {
    id: 'Q-12',
    layerId: 'L5',
    layerTag: 'L5 · Observability',
    title: 'Closed-Loop Multi-Pillar Telemetry Verification',
    category: 'Detection & Response',
    score: 95,
    controlMechanism: 'Unified Prometheus, Grafana, Loki, and OpenTelemetry continuously audit every layer for silent drift.',
    standardRef: 'NIST DE.CM · ISO 27001 A.8.16',
    threatNeutralized: 'Silent policy drift or blind-spot evasion between security tools',
    enabled: true,
  },
];

const BREACH_SIMULATIONS: BreachSimulation[] = [
  {
    id: 'SIM-ZERO-DAY',
    label: 'Simulate Perimeter 0-Day Bypass',
    entryLayerRing: 1,
    stoppedAtRing: 2,
    stoppedByQuality: 'Zero-Monoculture OS Diversity (OpenBSD PF + FreeBSD IPFW)',
    outcomeSummary: 'Linux edge exploit neutralized at L2 heterogeneous OpenBSD PF plane; zero lateral penetration.',
  },
  {
    id: 'SIM-STOLEN-CREDS',
    label: 'Simulate Stolen Admin Credential',
    entryLayerRing: 2,
    stoppedAtRing: 3,
    stoppedByQuality: 'Zero Standing Privilege & Four-Eyes PAM (RCDevs FIDO2 + WALLIX)',
    outcomeSummary: 'Credential replay rejected by RCDevs FIDO2 hardware assertion + independent second custodian gate.',
  },
  {
    id: 'SIM-HNDL-TAP',
    label: 'Simulate Subsea Optical Tap (HNDL)',
    entryLayerRing: 1,
    stoppedAtRing: 6,
    stoppedByQuality: 'Post-Quantum Cryptographic Agility (ML-KEM-1024 + QKD Hybrid)',
    outcomeSummary: 'Intercepted ciphertext protected by NIST FIPS 203 hybrid KEM + ETSI QKD key rotation; cryptographically useless.',
  },
  {
    id: 'SIM-WIPER',
    label: 'Simulate Ransomware / Log Wiper',
    entryLayerRing: 4,
    stoppedAtRing: 7,
    stoppedByQuality: 'Active Deception + Autonomous SOAR + Immutable WORM Chain',
    outcomeSummary: 'Canary trip triggers <2s eBPF XDP isolation while WORM SHA-256 Chain of Custody preserves complete legal evidence.',
  },
];

export const DefenseInDepthQualitiesConsole: React.FC = () => {
  const [qualities, setQualities] = useState<DefenseQualitySpec[]>(INITIAL_DEFENSE_QUALITIES);
  const [selectedLayerId, setSelectedLayerId] = useState<string | null>(null);
  const [categoryFilter, setCategoryFilter] = useState<string>('ALL');
  const [activeSimulationId, setActiveSimulationId] = useState<string | null>(null);
  const [isExportingPdf, setIsExportingPdf] = useState<boolean>(false);
  const [pdfReceipt, setPdfReceipt] = useState<CertifiedAuditCustodyPdfReceipt | null>(null);

  const activeSimulation = useMemo(
    () => BREACH_SIMULATIONS.find((s) => s.id === activeSimulationId) ?? null,
    [activeSimulationId]
  );

  const filteredQualities = useMemo(() => {
    return qualities.filter((q) => {
      if (selectedLayerId && q.layerId !== selectedLayerId) return false;
      if (categoryFilter !== 'ALL' && q.category !== categoryFilter) return false;
      return true;
    });
  }, [qualities, selectedLayerId, categoryFilter]);

  const aggregateScore = useMemo(() => {
    const active = qualities.filter((q) => q.enabled);
    if (active.length === 0) return 0;
    const sum = active.reduce((acc, q) => acc + q.score, 0);
    return Math.round((sum / (qualities.length * 100)) * 100);
  }, [qualities]);

  const toggleQuality = (id: string) => {
    setQualities((prev) => prev.map((q) => (q.id === id ? { ...q, enabled: !q.enabled } : q)));
  };

  const handleExportCertifiedPdf = async () => {
    setIsExportingPdf(true);
    try {
      const { exportCertifiedAuditAndCustodyPdf } = await import('../utils/exportCertifiedAuditCustodyPdf');
      const nowIso = new Date().toISOString();
      const custodyBlocks = [
        {
          stageIndex: 1,
          phaseLabel: 'L1 Perimeter RPKI/XDP Capture',
          timestampUtc: nowIso,
          custodian: 'AegisCore eBPF Sensor Daemon',
          systemRef: 'linux-xdp-edge-01',
          actionSummary: 'Captured and cryptographically sealed perimeter drop telemetry and BGP ROV validation snapshot.',
          artifactRef: 'PCAP-XDP-EDGE-001',
          prevHash: '00000000000000000000000000000000',
          blockHash: '7a91c4e82f1b3d095c6e4a12b8f7e3d19a4c6e8f',
          linkValid: true,
        },
        {
          stageIndex: 2,
          phaseLabel: 'L3 Dual-Custody PAM Attestation',
          timestampUtc: nowIso,
          custodian: 'CISO Four-Eyes Quorum (RCDevs FIDO2)',
          systemRef: 'wallix-bastion-eu01',
          actionSummary: 'Verified zero standing privilege state and signed break-glass audit evidence.',
          artifactRef: 'PAM-QUORUM-SEAL-002',
          prevHash: '7a91c4e82f1b3d095c6e4a12b8f7e3d19a4c6e8f',
          blockHash: 'c2e4819b6d04a71f3b89e2c15d7a0f9e41b3c8d2',
          linkValid: true,
        },
        {
          stageIndex: 3,
          phaseLabel: 'L8 WORM Defense-in-Depth Seal',
          timestampUtc: nowIso,
          custodian: 'AegisCore Autonomous Compliance Auditor',
          systemRef: 'aegiscore-worm-vault-eu',
          actionSummary: `Certified ${qualities.filter((q) => q.enabled).length}/${qualities.length} Defense-in-Depth qualities (Resilience Index ${aggregateScore}%).`,
          artifactRef: 'DID-POSTURE-CERT-003',
          prevHash: 'c2e4819b6d04a71f3b89e2c15d7a0f9e41b3c8d2',
          blockHash: 'f8d294a6e103b57c8d2e94a16f0c3b8e72a5d9f4',
          linkValid: true,
        },
      ];

      const receipt = await exportCertifiedAuditAndCustodyPdf({
        reportTitle: 'Certified Compliance Audit Log, Chain of Custody & Defense-in-Depth Report',
        incidentId: 'DID-COMPLIANCE-CERT',
        incidentTitle: `8-Layer Defense-in-Depth Posture (${aggregateScore}% Certified)`,
        jurisdiction: 'EU / France ANSSI · DORA · NIS2 · ISO/IEC 27037 · NIST SP 800-160',
        chainIntact: true,
        custodyBlocks,
        auditLogEntries: INITIAL_COMPLIANCE_AUDIT_LOG_30D,
        defenseInDepthQualities: qualities
          .filter((q) => q.enabled)
          .map((q) => ({
            layer: q.layerTag,
            quality: q.title,
            controlMechanism: q.controlMechanism,
            resilienceScore: q.score,
            standardRef: q.standardRef,
          })),
      });
      setPdfReceipt(receipt);
    } finally {
      setIsExportingPdf(false);
    }
  };

  return (
    <section
      data-testid="defense-in-depth-qualities-console"
      className="bg-slate-950/90 border border-emerald-500/30 rounded-xl overflow-hidden shadow-xl shadow-emerald-950/20"
    >
      {/* Header */}
      <div className="px-5 py-4 border-b border-slate-800 bg-gradient-to-r from-emerald-950/35 via-slate-950 to-cyan-950/35 flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex flex-wrap items-center gap-2">
            <Shield className="w-4 h-4 text-emerald-400" />
            <h3 className="text-sm font-bold uppercase tracking-wide text-slate-100">
              Enhanced Defense-in-Depth Architecture — 8 Concentric Layers &amp; 12 Resilience Qualities
            </h3>
            <span className="px-2 py-0.5 text-[10px] font-mono font-bold rounded bg-emerald-500/15 text-emerald-300 border border-emerald-500/40 tabular-nums">
              RESILIENCE INDEX: {aggregateScore}%
            </span>
          </div>
          <p className="text-xs text-slate-400">
            Interactive multi-layer survivability console combining OS diversity, fail-closed enforcement, PQC agility, dual-custody PAM, active deception, and court-admissible forensics.
          </p>
        </div>

        <button
          type="button"
          data-testid="did-export-certified-pdf-btn"
          disabled={isExportingPdf}
          onClick={() => void handleExportCertifiedPdf()}
          className="px-3.5 py-1.5 rounded-lg bg-emerald-500 hover:bg-emerald-400 disabled:opacity-50 text-slate-950 text-xs font-mono font-bold inline-flex items-center gap-1.5 transition-colors cursor-pointer shrink-0"
        >
          {isExportingPdf ? <RefreshCw className="w-3.5 h-3.5 animate-spin" /> : <FileCheck2 className="w-3.5 h-3.5" />}
          <span>{isExportingPdf ? 'Generating Certified PDF...' : 'Export Certified Audit & Custody PDF'}</span>
        </button>
      </div>

      {pdfReceipt && (
        <div className="px-5 py-2.5 bg-emerald-950/40 border-b border-emerald-500/30 flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-emerald-200">
          <span className="inline-flex items-center gap-1.5">
            <CheckCircle2 className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              Certified PDF Downloaded: <strong>{pdfReceipt.filename}</strong> · Cert ID {pdfReceipt.certificateId} · SHA-256{' '}
              {pdfReceipt.sha256Digest.slice(0, 16)}...
            </span>
          </span>
          <span className="text-[10px] text-emerald-300">{pdfReceipt.rfc3161Imprint.slice(0, 38)}...</span>
        </div>
      )}

      {/* Interactive Adversary Breach Stress-Test Strip */}
      <div className="px-5 py-3 bg-slate-900/75 border-b border-slate-800 flex flex-wrap items-center justify-between gap-2">
        <div className="flex items-center gap-2 text-xs font-mono text-rose-300 font-bold">
          <Crosshair className="w-3.5 h-3.5" />
          <span>BREACH CONTAINMENT STRESS-TEST:</span>
        </div>
        <div className="flex flex-wrap items-center gap-1.5">
          {BREACH_SIMULATIONS.map((sim) => (
            <button
              key={sim.id}
              type="button"
              onClick={() => setActiveSimulationId((prev) => (prev === sim.id ? null : sim.id))}
              className={`px-2.5 py-1 rounded-lg text-[11px] font-mono border transition-colors cursor-pointer ${
                activeSimulationId === sim.id
                  ? 'bg-rose-500/20 text-rose-200 border-rose-500/60 font-bold'
                  : 'bg-slate-950 text-slate-300 border-slate-800 hover:border-slate-700'
              }`}
            >
              {sim.label}
            </button>
          ))}
        </div>
      </div>

      {activeSimulation && (
        <div className="px-5 py-2.5 bg-rose-950/25 border-b border-rose-500/30 flex flex-wrap items-center justify-between gap-2 text-xs font-mono">
          <div className="flex items-center gap-2 text-rose-200">
            <ShieldCheck className="w-4 h-4 text-emerald-400 shrink-0" />
            <span>
              <strong className="text-emerald-300">CONTAINED AT LAYER L{activeSimulation.stoppedAtRing}:</strong>{' '}
              {activeSimulation.stoppedByQuality} — {activeSimulation.outcomeSummary}
            </span>
          </div>
          <button
            type="button"
            onClick={() => setActiveSimulationId(null)}
            className="text-[11px] text-slate-400 hover:text-slate-200 underline cursor-pointer"
          >
            Clear Simulation
          </button>
        </div>
      )}

      {/* Main Split: Concentric Fortress Visual + 12 Enhanced Qualities Matrix */}
      <div className="p-5 grid grid-cols-1 lg:grid-cols-12 gap-5">
        {/* Left: Concentric 8-Ring Defense-in-Depth Fortress SVG */}
        <div className="lg:col-span-5 bg-slate-900/70 border border-slate-800 rounded-xl p-4 flex flex-col items-center space-y-3">
          <div className="w-full flex items-center justify-between text-xs font-mono">
            <span className="text-cyan-300 font-bold">8-RING CONCENTRIC FORTRESS</span>
            {selectedLayerId && (
              <button
                type="button"
                onClick={() => setSelectedLayerId(null)}
                className="text-[10px] text-slate-400 hover:text-cyan-300 underline cursor-pointer"
              >
                Show All Layers
              </button>
            )}
          </div>

          <svg
            viewBox="0 0 340 340"
            className="w-full max-w-[320px] h-[320px]"
            role="img"
            aria-label="8-Layer Concentric Defense-in-Depth Security Fortress"
          >
            {DEFENSE_LAYERS.map((layer) => {
              const radius = 158 - (layer.ring - 1) * 17.5;
              const isSelected = selectedLayerId === layer.id;
              const isBreachEntry = activeSimulation && layer.ring >= activeSimulation.entryLayerRing && layer.ring < activeSimulation.stoppedAtRing;
              const isStoppedHere = activeSimulation && layer.ring === activeSimulation.stoppedAtRing;
              const strokeColor = isStoppedHere
                ? '#10b981'
                : isBreachEntry
                  ? '#f43f5e'
                  : layer.color;

              return (
                <g
                  key={layer.id}
                  onClick={() => setSelectedLayerId((prev) => (prev === layer.id ? null : layer.id))}
                  style={{ cursor: 'pointer' }}
                >
                  <circle
                    cx="170"
                    cy="170"
                    r={radius}
                    fill={isSelected ? layer.color : isStoppedHere ? '#10b981' : '#0f172a'}
                    fillOpacity={isSelected ? 0.22 : isStoppedHere ? 0.2 : 0.45}
                    stroke={strokeColor}
                    strokeWidth={isSelected || isStoppedHere ? 2.8 : 1.4}
                    strokeDasharray={isBreachEntry ? '5 4' : undefined}
                  />
                  <text
                    x="170"
                    y={170 - radius + 11.5}
                    textAnchor="middle"
                    fill={isSelected || isStoppedHere ? '#f8fafc' : '#cbd5e1'}
                    fontSize="7.4"
                    fontFamily="monospace"
                    fontWeight="bold"
                  >
                    {layer.shortLabel}
                  </text>
                </g>
              );
            })}

            {/* Core Crown Jewels */}
            <circle cx="170" cy="170" r="21" fill="#064e3b" stroke="#34d399" strokeWidth="2" />
            <text x="170" y="168" textAnchor="middle" fill="#6ee7b7" fontSize="7.5" fontFamily="monospace" fontWeight="bold">
              CROWN
            </text>
            <text x="170" y="178" textAnchor="middle" fill="#ecfdf5" fontSize="7" fontFamily="monospace">
              DATA
            </text>
          </svg>

          {/* Compact Layer Specs List */}
          <div className="w-full grid grid-cols-2 gap-1.5">
            {DEFENSE_LAYERS.map((layer) => (
              <button
                key={layer.id}
                type="button"
                onClick={() => setSelectedLayerId((prev) => (prev === layer.id ? null : layer.id))}
                className={`p-2 rounded-lg border text-left transition-all cursor-pointer ${
                  selectedLayerId === layer.id
                    ? 'bg-cyan-950/40 border-cyan-400/70'
                    : 'bg-slate-950/80 border-slate-800 hover:border-slate-700'
                }`}
              >
                <div className="flex items-center justify-between text-[10px] font-mono">
                  <span className="font-bold text-slate-200">{layer.shortLabel}</span>
                  <span className="text-emerald-400 font-bold tabular-nums">{layer.maturityPct}%</span>
                </div>
                <div className="text-[9.5px] font-mono text-slate-500 truncate mt-0.5">{layer.rtoTarget}</div>
              </button>
            ))}
          </div>
        </div>

        {/* Right: 12 Defense-in-Depth Qualities Interactive Grid */}
        <div className="lg:col-span-7 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex flex-wrap items-center gap-1 bg-slate-900 border border-slate-800 rounded-lg p-0.5 text-[11px] font-mono">
              {['ALL', 'Architecture', 'Cryptography', 'Identity & Access', 'Detection & Response', 'Resilience'].map(
                (cat) => (
                  <button
                    key={cat}
                    type="button"
                    onClick={() => setCategoryFilter(cat)}
                    className={`px-2 py-1 rounded transition-colors cursor-pointer ${
                      categoryFilter === cat
                        ? 'bg-emerald-500/20 text-emerald-200 font-bold'
                        : 'text-slate-400 hover:text-slate-200'
                    }`}
                  >
                    {cat}
                  </button>
                )
              )}
            </div>
            <span className="text-[11px] font-mono text-slate-400 tabular-nums">
              Showing {filteredQualities.length} / {qualities.length} qualities
            </span>
          </div>

          <div className="grid grid-cols-1 md:grid-cols-2 gap-2.5 max-h-[540px] overflow-y-auto pr-1">
            {filteredQualities.map((q) => (
              <div
                key={q.id}
                className={`p-3 rounded-xl border transition-all flex flex-col justify-between gap-2 ${
                  q.enabled
                    ? 'bg-slate-900/80 border-slate-800 hover:border-emerald-500/40'
                    : 'bg-slate-950/60 border-rose-900/50 opacity-75'
                }`}
              >
                <div className="space-y-1.5">
                  <div className="flex items-start justify-between gap-2">
                    <div className="min-w-0">
                      <div className="flex items-center gap-1.5 text-[10px] font-mono">
                        <span className="text-cyan-400 font-bold">{q.layerTag}</span>
                        <span className="text-slate-600">·</span>
                        <span className="text-slate-400">{q.category}</span>
                      </div>
                      <div className="text-xs font-bold text-slate-100 mt-0.5">{q.title}</div>
                    </div>

                    <button
                      type="button"
                      role="switch"
                      aria-checked={q.enabled}
                      onClick={() => toggleQuality(q.id)}
                      className={`px-2 py-0.5 rounded text-[10px] font-mono font-bold border shrink-0 cursor-pointer ${
                        q.enabled
                          ? 'bg-emerald-500/15 text-emerald-300 border-emerald-500/40'
                          : 'bg-rose-500/15 text-rose-300 border-rose-500/40'
                      }`}
                    >
                      {q.enabled ? `${q.score}%` : 'OFF'}
                    </button>
                  </div>

                  <p className="text-[11px] text-slate-300 leading-relaxed">{q.controlMechanism}</p>
                </div>

                <div className="pt-2 border-t border-slate-800/80 space-y-1 text-[10px] font-mono">
                  <div className="text-emerald-300/90 truncate" title={q.threatNeutralized}>
                    <ShieldCheck className="w-3 h-3 inline mr-1" />
                    Neutralizes: {q.threatNeutralized}
                  </div>
                  <div className="text-slate-500">{q.standardRef}</div>
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
};
