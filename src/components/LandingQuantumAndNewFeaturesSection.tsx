import React, { useRef, useState } from 'react';
import {
  Activity,
  ArrowRight,
  Atom,
  BarChart3,
  EyeOff,
  FileCheck2,
  Fingerprint,
  KeyRound,
  Layers,
  Network,
  Radio,
  Satellite,
  Server,
  ShieldCheck,
  Terminal,
  Zap,
} from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  PolarAngleAxis,
  PolarGrid,
  PolarRadiusAxis,
  Radar,
  RadarChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { AppNavTab } from './TopNav';
import { useI18n } from '../i18n/translations';
import { DiagramExportButtons } from './DiagramExportButtons';
import { ArchimateModelSpec } from '../utils/diagramExporters';

interface LandingQuantumAndNewFeaturesSectionProps {
  onLaunchApp: (initialTab?: AppNavTab) => void;
}

type QuantumShowcaseTab = 'pqc_standards' | 'qkd_modalities' | 'hybrid_cbom';
type BenchmarkMetric = 'mpps' | 'latency';

const PQC_STANDARDS_CARDS = [
  {
    code: 'NIST FIPS 203',
    name: 'ML-KEM-768 / 1024 (Kyber)',
    family: 'Module-Lattice KEM',
    spec: '1,184–1,568 B PK · X25519MLKEM768 TLS 1.3 & RFC 9370 IPsec',
    role: 'Primary quantum-resistant key establishment for VPN trunks, OpenSSH 9.9+, and sovereign cloud ingress.',
  },
  {
    code: 'NIST FIPS 204 & 205',
    name: 'ML-DSA-87 & SLH-DSA (SPHINCS+)',
    family: 'Lattice + Hash-Based Signatures',
    spec: 'CNSA 2.0 Software Signing · Stateless Root CA Anchor',
    role: 'Seals firmware images, X.509 certificates, and immutable forensic Chain of Custody records against quantum forgery.',
  },
  {
    code: 'NIST IR 8545 (Mar 2025)',
    name: 'HQC-192 Code-Based Backup KEM',
    family: 'Non-Lattice Mathematical Hedge',
    spec: 'Hamming Quasi-Cyclic · Zero Lattice Monoculture Risk',
    role: 'Drop-in crypto-agile fallback ensuring confidentiality even if future cryptanalysis weakens structured lattices.',
  },
  {
    code: 'NIST FIPS 206 (Draft)',
    name: 'FN-DSA-1024 (Falcon Compact)',
    family: 'NTRU-Lattice Compact Signatures',
    spec: '1,280 B Signature · DNSSEC, RPKI ROAs & BGPsec Ready',
    role: 'Fits strict UDP/packet MTU budgets for routing authentication, telecom signaling, and constrained OT links.',
  },
];

const PQC_STANDARDS_CARDS_FR = [
  {
    code: 'NIST FIPS 203',
    name: 'ML-KEM-768 / 1024 (Kyber)',
    family: 'KEM à réseaux modulaires',
    spec: 'PK 1 184–1 568 o · TLS 1.3 X25519MLKEM768 & IPsec RFC 9370',
    role: 'Établissement de clés résistant au quantique pour les dorsales VPN, OpenSSH 9.9+ et les accès cloud souverains.',
  },
  {
    code: 'NIST FIPS 204 & 205',
    name: 'ML-DSA-87 & SLH-DSA (SPHINCS+)',
    family: 'Signatures réseaux + hachage',
    spec: 'Signature logicielle CNSA 2.0 · Racine CA sans état',
    role: 'Scelle les firmwares, certificats X.509 et chaînes de preuves forensiques immuables contre toute falsification quantique.',
  },
  {
    code: 'NIST IR 8545 (Mars 2025)',
    name: 'HQC-192 — KEM de secours par codes',
    family: 'Couverture hors réseaux euclidiens',
    spec: 'Quasi-cyclique de Hamming · Zéro monoculture cryptographique',
    role: 'Bascule crypto-agile garantissant la confidentialité même en cas de percée cryptanalytique sur les réseaux structurés.',
  },
  {
    code: 'NIST FIPS 206 (Projet)',
    name: 'FN-DSA-1024 (Falcon compact)',
    family: 'Signatures compactes NTRU',
    spec: 'Signature 1 280 o · Prêt pour DNSSEC, RPKI ROA & BGPsec',
    role: 'Respecte les budgets MTU stricts pour l’authentification du routage, la signalisation télécom et les liaisons OT contraintes.',
  },
];

const QKD_MODALITIES_CARDS = [
  {
    code: 'DV-QKD & CV-QKD',
    name: 'Metro Dark Fiber & DWDM Co-Existence',
    range: '50–120 km · 412–1,450 kbps',
    standard: 'ETSI GS QKD 014 / 015 · IDQ · LuxQuanta · Toshiba',
    role: 'Delivers continuous 256-bit quantum entropy into 100G/400G Layer-1 optical encryptors with sub-millisecond QBER tap detection.',
  },
  {
    code: 'MDI-QKD & TF-QKD',
    name: 'Detector-Immune & 600 km Twin-Field',
    range: '280–600 km Repeaterless Fiber',
    standard: 'Nature 2018 TF-QKD · ETSI GS QKD 020 SDN Relay',
    role: 'Eliminates detector side-channel attacks and links inter-city sovereign data centers (Paris ↔ Lyon ↔ Frankfurt) without trusted relays.',
  },
  {
    code: 'ESA EAGLE-1 & EuroQCI',
    name: 'LEO Satellite Space-Segment QKD',
    range: '550 km LEO · >1,200 km Transcontinental',
    standard: 'EU EuroQCI · ESA/SES EAGLE-1 · ITU-T Y.3800',
    role: 'Replenishes terrestrial Optical Ground Station KME vaults for overseas territories, subsea landing stations, and maritime fleets.',
  },
  {
    code: 'BSI CatKDF Combiner',
    name: 'Triple-Hybrid Classical + PQC + QKD',
    range: 'Zero Single-Point Crypto Failure',
    standard: 'BSI TR-02102-1 · ANSSI-PA-098 · HKDF-SHA384',
    role: 'Fuses X25519 + ML-KEM-1024 + ETSI 014 QKD keys; if an eavesdropper spikes QBER above 11%, FIPS 203 PQC sustains line-rate traffic seamlessly.',
  },
];

const QKD_MODALITIES_CARDS_FR = [
  {
    code: 'DV-QKD & CV-QKD',
    name: 'Fibre noire métropolitaine & coexistence DWDM',
    range: '50–120 km · 412–1 450 kbit/s',
    standard: 'ETSI GS QKD 014 / 015 · IDQ · LuxQuanta · Toshiba',
    role: 'Injecte en continu une entropie quantique 256 bits dans les chiffreurs optiques L1 100G/400G avec détection d’écoute QBER sous la milliseconde.',
  },
  {
    code: 'MDI-QKD & TF-QKD',
    name: 'Immunité détecteur & Twin-Field 600 km',
    range: '280–600 km sans répéteur',
    standard: 'TF-QKD · Relais SDN ETSI GS QKD 020',
    role: 'Supprime les attaques par canaux auxiliaires sur les détecteurs et relie les datacenters souverains (Paris ↔ Lyon ↔ Francfort) sans nœud de confiance.',
  },
  {
    code: 'ESA EAGLE-1 & EuroQCI',
    name: 'QKD satellitaire en orbite basse (LEO)',
    range: '550 km LEO · > 1 200 km transcontinental',
    standard: 'UE EuroQCI · ESA/SES EAGLE-1 · UIT-T Y.3800',
    role: 'Réapprovisionne les coffres KMS des stations sol optiques pour les territoires ultramarins, stations sous-marines et flottes maritimes.',
  },
  {
    code: 'Combinateur BSI CatKDF',
    name: 'Triple-Hybride Classique + PQC + QKD',
    range: 'Zéro point unique de défaillance crypto',
    standard: 'BSI TR-02102-1 · ANSSI-PA-098 · HKDF-SHA384',
    role: 'Fusionne X25519 + ML-KEM-1024 + QKD ETSI 014 ; si un espion fait dépasser 11 % de QBER, le PQC FIPS 203 maintient le trafic à débit ligne.',
  },
];

const KERNEL_BENCHMARK_DATA = [
  { engine: 'Linux eBPF/XDP', mpps: 42.8, latency: 0.14, color: '#22d3ee' },
  { engine: 'FreeBSD IPFW', mpps: 29.6, latency: 0.22, color: '#34d399' },
  { engine: 'OpenBSD PF', mpps: 18.4, latency: 0.31, color: '#a78bfa' },
  { engine: 'Legacy NGFW', mpps: 9.2, latency: 1.85, color: '#64748b' },
];

const DEFENSE_POSTURE_RADAR_DATA = [
  { layer: 'eBPF/XDP', aegis: 98, legacy: 52 },
  { layer: 'BGP / RPKI', aegis: 96, legacy: 48 },
  { layer: 'ASN Geofence', aegis: 97, legacy: 55 },
  { layer: 'Auto SOAR', aegis: 95, legacy: 60 },
  { layer: 'PQC ML-KEM', aegis: 94, legacy: 24 },
  { layer: 'Optical QKD', aegis: 92, legacy: 15 },
  { layer: '2-Person PAM', aegis: 97, legacy: 58 },
  { layer: 'O11y + Custody', aegis: 99, legacy: 62 },
];

export const LandingQuantumAndNewFeaturesSection: React.FC<
  LandingQuantumAndNewFeaturesSectionProps
> = ({ onLaunchApp }) => {
  const { lang } = useI18n();
  const isFr = lang === 'fr';
  const [quantumTab, setQuantumTab] = useState<QuantumShowcaseTab>('pqc_standards');
  const [benchmarkMetric, setBenchmarkMetric] = useState<BenchmarkMetric>('mpps');
  const signalFlowSvgRef = useRef<SVGSVGElement | null>(null);

  const pqcCards = isFr ? PQC_STANDARDS_CARDS_FR : PQC_STANDARDS_CARDS;
  const qkdCards = isFr ? QKD_MODALITIES_CARDS_FR : QKD_MODALITIES_CARDS;

  return (
    <div className="space-y-12">
      {/* Interactive Visual Telemetry, Kernel Benchmarks & 8-Layer Architecture Graphics */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 lg:p-8 space-y-6">
        <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4 pb-5 border-b border-slate-800">
          <div className="space-y-1.5 max-w-2xl">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-cyan-400 font-semibold">
                {isFr
                  ? 'Benchmarks visuels & Télémétrie d’architecture'
                  : 'Live Visual Benchmarks & Architecture Telemetry'}
              </span>
              <span aria-hidden="true">·</span>
              <span>{isFr ? 'Défense en profondeur 8 couches' : '8-Layer Defense-in-Depth'}</span>
              <span aria-hidden="true">·</span>
              <span>{isFr ? 'Filtrage noyau à débit ligne' : 'Line-Rate Kernel Drop'}</span>
            </div>
            <h3
              className="text-xl sm:text-2xl font-bold tracking-tight text-slate-100"
              style={{ textWrap: 'balance' }}
            >
              {isFr
                ? 'Débit noyau Multi-OS mesuré, résilience 8 couches & flux de signaux souverains'
                : 'Measured Multi-OS Kernel Throughput, 8-Layer Resilience & Sovereign Signal Flow'}
            </h3>
            <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
              {isFr
                ? 'Comparez l’inspection Linux eBPF/XDP, FreeBSD IPFW et OpenBSD PF face aux appliances classiques, auditez la posture quantique sur 8 couches et inspectez le pipeline de télémétrie de bout en bout.'
                : 'Compare wire-speed Linux eBPF/XDP, FreeBSD IPFW, and OpenBSD PF inspection against legacy appliances, audit 8-layer quantum-resilient posture, and inspect the end-to-end telemetry pipeline.'}
            </p>
          </div>

          <div className="inline-flex items-center p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs shrink-0 self-start xl:self-auto">
            <button
              type="button"
              onClick={() => setBenchmarkMetric('mpps')}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                benchmarkMetric === 'mpps'
                  ? 'bg-cyan-500/20 text-cyan-200 font-semibold border border-cyan-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {isFr ? 'Débit filtrage (Mpps)' : 'Drop Rate (Mpps)'}
            </button>
            <button
              type="button"
              onClick={() => setBenchmarkMetric('latency')}
              className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                benchmarkMetric === 'latency'
                  ? 'bg-emerald-500/20 text-emerald-200 font-semibold border border-emerald-500/40'
                  : 'text-slate-400 hover:text-slate-200'
              }`}
            >
              {isFr ? 'Latence P99 (ms)' : 'P99 Latency (ms)'}
            </button>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Chart A: Multi-OS Kernel Data-Plane Benchmark (4 cols) */}
          <div className="lg:col-span-4 rounded-xl bg-slate-950 border border-slate-800 p-4 flex flex-col justify-between space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                <BarChart3 className="w-3.5 h-3.5 text-cyan-400" />
                <span>
                  {benchmarkMetric === 'mpps'
                    ? isFr
                      ? 'Débit de blocage paquets (Mpps)'
                      : 'Packet Drop Throughput (Mpps)'
                    : isFr
                      ? 'Latence d’inspection P99 (ms)'
                      : 'P99 Inspection Latency (ms)'}
                </span>
              </div>
              <span className="text-[11px] font-mono text-cyan-400 tabular-nums">
                {benchmarkMetric === 'mpps'
                  ? isFr
                    ? 'Plus haut = plus rapide'
                    : 'Higher = Faster'
                  : isFr
                    ? 'Plus bas = meilleur'
                    : 'Lower = Better'}
              </span>
            </div>

            <div className="h-[215px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={KERNEL_BENCHMARK_DATA}
                  layout="vertical"
                  margin={{ top: 6, right: 18, left: 6, bottom: 4 }}
                >
                  <CartesianGrid strokeDasharray="3 3" stroke="#1e293b" horizontal={false} />
                  <XAxis
                    type="number"
                    tick={{ fill: '#94a3b8', fontSize: 10, fontFamily: 'monospace' }}
                    axisLine={{ stroke: '#334155' }}
                    tickLine={false}
                  />
                  <YAxis
                    type="category"
                    dataKey="engine"
                    width={96}
                    tick={{ fill: '#cbd5e1', fontSize: 10, fontFamily: 'monospace' }}
                    axisLine={false}
                    tickLine={false}
                  />
                  <Tooltip
                    cursor={{ fill: 'rgba(34, 211, 238, 0.08)' }}
                    contentStyle={{
                      backgroundColor: '#020617',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: '#f1f5f9',
                    }}
                    formatter={(value) =>
                      benchmarkMetric === 'mpps'
                        ? [`${value ?? 0} Mpps`, 'Line-Rate Drop']
                        : [`${value ?? 0} ms`, 'P99 Latency']
                    }
                  />
                  <Bar dataKey={benchmarkMetric} radius={[0, 5, 5, 0]} barSize={18}>
                    {KERNEL_BENCHMARK_DATA.map((entry) => (
                      <Cell key={entry.engine} fill={entry.color} />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 flex items-center justify-between tabular-nums">
              <span>{isFr ? 'Zéro verrouillage propriétaire' : 'Zero Proprietary Lock-In'}</span>
              <span className="text-emerald-400 font-semibold">
                {isFr ? '4,6x vs Appliance' : '4.6x vs Appliance'}
              </span>
            </div>
          </div>

          {/* Chart B: 8-Layer Defense-in-Depth & PQC Posture RadarChart (4 cols) */}
          <div className="lg:col-span-4 rounded-xl bg-slate-950 border border-slate-800 p-4 flex flex-col justify-between space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                <Layers className="w-3.5 h-3.5 text-purple-400" />
                <span>
                  {isFr ? 'Couverture défense en profondeur (8 couches)' : '8-Layer Defense-in-Depth Coverage'}
                </span>
              </div>
              <span className="text-[11px] font-mono text-purple-300 tabular-nums">
                {isFr ? 'AegisCore vs Classique' : 'AegisCore vs Legacy'}
              </span>
            </div>

            <div className="h-[215px] w-full">
              <ResponsiveContainer width="100%" height="100%">
                <RadarChart data={DEFENSE_POSTURE_RADAR_DATA} cx="50%" cy="50%" outerRadius="72%">
                  <PolarGrid stroke="#1e293b" />
                  <PolarAngleAxis
                    dataKey="layer"
                    tick={{ fill: '#cbd5e1', fontSize: 9.5, fontFamily: 'monospace' }}
                  />
                  <PolarRadiusAxis angle={30} domain={[0, 100]} tick={false} axisLine={false} />
                  <Radar
                    name="AegisCore XDR"
                    dataKey="aegis"
                    stroke="#22d3ee"
                    fill="#22d3ee"
                    fillOpacity={0.28}
                    strokeWidth={2}
                  />
                  <Radar
                    name="Legacy Appliance"
                    dataKey="legacy"
                    stroke="#64748b"
                    fill="#64748b"
                    fillOpacity={0.18}
                    strokeWidth={1.5}
                  />
                  <Tooltip
                    contentStyle={{
                      backgroundColor: '#020617',
                      border: '1px solid #334155',
                      borderRadius: '8px',
                      fontSize: '11px',
                      fontFamily: 'monospace',
                      color: '#f1f5f9',
                    }}
                  />
                </RadarChart>
              </ResponsiveContainer>
            </div>

            <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 flex items-center justify-between tabular-nums">
              <span>{isFr ? '12 qualités de durcissement' : '12 Hardening Qualities'}</span>
              <span className="text-cyan-300 font-semibold">
                {isFr ? 'Indice composite 96,0 %' : '96.0% Composite Index'}
              </span>
            </div>
          </div>

          {/* Graphic C: Sovereign Multi-Layer Signal Pipeline Tactical SVG (4 cols) */}
          <div className="lg:col-span-4 rounded-xl bg-slate-950 border border-slate-800 p-4 flex flex-col justify-between space-y-3">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-1.5 text-xs font-semibold text-slate-100">
                <ShieldCheck className="w-3.5 h-3.5 text-emerald-400" />
                <span>
                  {isFr ? 'Flux souverain de signaux & confinement' : 'Sovereign Signal & Containment Flow'}
                </span>
              </div>
              <DiagramExportButtons
                svgRef={signalFlowSvgRef}
                filenameBase="aegiscore_sovereign_signal_containment_architecture"
                svgBackground="#020617"
                svgTitle="AegisCore Sovereign 4-Tier Signal & Containment Architecture"
                compact
                testIdPrefix="landing-signal-flow-export"
                getArchimateModel={(): ArchimateModelSpec => ({
                  modelId: 'aegiscore-sovereign-signal-containment',
                  modelName: 'AegisCore Sovereign 4-Tier Defense-in-Depth Architecture',
                  documentation:
                    'End-to-end AegisCore architecture spanning BGP RTBH / RPKI / MPLS Edge LSR, eBPF XDP & OpenBSD pf, Automated SOAR, CatKDF PQC + QKD, CyberArk/WALLIX PAM, and Grafana/Prometheus/Loki/OTel forensic custody.',
                  viewName: 'Sovereign Signal & Containment Flow',
                  nodes: [
                    {
                      id: 'tier1-edge',
                      name: 'L1-L3 Edge: BGP RTBH (65535:666) · RPKI · MPLS LSR · CARP HA',
                      type: 'CommunicationNetwork',
                      x: 40,
                      y: 30,
                      w: 520,
                      h: 72,
                      fillRgb: [255, 228, 230],
                      lineRgb: [244, 63, 94],
                    },
                    {
                      id: 'tier2-kernel',
                      name: 'eBPF XDP + OpenBSD pf Table Drop (42.8 Mpps)',
                      type: 'SystemSoftware',
                      x: 40,
                      y: 140,
                      w: 245,
                      h: 76,
                      fillRgb: [207, 250, 254],
                      lineRgb: [6, 182, 212],
                    },
                    {
                      id: 'tier2-soar',
                      name: 'Autonomous SOAR Playbooks (Netcool · Splunk · CISO)',
                      type: 'ApplicationComponent',
                      x: 315,
                      y: 140,
                      w: 245,
                      h: 76,
                      fillRgb: [224, 231, 255],
                      lineRgb: [99, 102, 241],
                    },
                    {
                      id: 'tier3-pqc',
                      name: 'CatKDF PQC + Optical/EuroQCI QKD (ML-KEM · HQC · ETSI 014)',
                      type: 'TechnologyService',
                      x: 40,
                      y: 255,
                      w: 245,
                      h: 76,
                      fillRgb: [243, 232, 255],
                      lineRgb: [168, 85, 247],
                    },
                    {
                      id: 'tier3-pam',
                      name: 'Enterprise PAM & Microseg (CyberArk · WALLIX · Illumio · NSX-T)',
                      type: 'ApplicationComponent',
                      x: 315,
                      y: 255,
                      w: 245,
                      h: 76,
                      fillRgb: [209, 250, 229],
                      lineRgb: [16, 185, 129],
                    },
                    {
                      id: 'tier4-o11y',
                      name: 'Grafana · Prometheus · Loki · OTel · SHA-256 Custody',
                      type: 'Node',
                      x: 40,
                      y: 370,
                      w: 520,
                      h: 72,
                      fillRgb: [209, 250, 229],
                      lineRgb: [5, 150, 105],
                    },
                  ],
                  relationships: [
                    { id: 'r1', type: 'Flow', sourceId: 'tier1-edge', targetId: 'tier2-kernel', name: 'Line-Rate Ingress' },
                    { id: 'r2', type: 'Triggering', sourceId: 'tier2-kernel', targetId: 'tier2-soar', name: 'Telemetry Alert' },
                    { id: 'r3', type: 'Serving', sourceId: 'tier2-kernel', targetId: 'tier3-pqc', name: 'Encrypted Trunk' },
                    { id: 'r4', type: 'Triggering', sourceId: 'tier2-soar', targetId: 'tier3-pam', name: 'Zero-Trust Ringfence' },
                    { id: 'r5', type: 'Flow', sourceId: 'tier3-pqc', targetId: 'tier4-o11y', name: 'Audit Metrics' },
                    { id: 'r6', type: 'Flow', sourceId: 'tier3-pam', targetId: 'tier4-o11y', name: 'Forensic Trail' },
                  ],
                })}
              />
            </div>

            <div className="flex items-center justify-center py-1">
              <svg
                ref={signalFlowSvgRef}
                viewBox="0 0 320 205"
                className="w-full h-auto"
                role="img"
                aria-label="AegisCore end-to-end defense-in-depth signal architecture from BGP and ASN geofencing through eBPF XDP, SOAR playbooks, CatKDF PQC and QKD encryption, to Grafana, Prometheus, Loki, and certified forensic custody"
              >
                {/* Connectors */}
                <path d="M 160 40 L 160 62" stroke="#22d3ee" strokeWidth="1.6" strokeDasharray="3 2" />
                <path d="M 160 98 L 160 118" stroke="#a78bfa" strokeWidth="1.6" strokeDasharray="3 2" />
                <path d="M 160 152 L 160 168" stroke="#34d399" strokeWidth="1.6" strokeDasharray="3 2" />

                {/* Tier 1: Perimeter Ingress & ASN/BGP */}
                <rect x="14" y="6" width="292" height="34" rx="7" fill="#0f172a" stroke="#f43f5e" strokeWidth="1.2" />
                <text x="26" y="21" fill="#fda4af" fontSize="8.5" fontFamily="monospace" fontWeight="bold">
                  L1–L3 EDGE · MPLS EDGE LSR · BGP RPKI · SRv6 · CARP HA
                </text>
                <text x="26" y="33" fill="#94a3b8" fontSize="7.3" fontFamily="monospace">
                  LSP Loss/Jitter · ZeroTrustBSD CE · QoS/ECN · DNSSEC Anycast
                </text>

                {/* Tier 2: Multi-OS Kernel + SOAR */}
                <rect x="14" y="62" width="140" height="36" rx="7" fill="#082f49" stroke="#22d3ee" strokeWidth="1.2" />
                <text x="24" y="77" fill="#67e8f9" fontSize="8" fontFamily="monospace" fontWeight="bold">
                  eBPF XDP + PF / MPLS
                </text>
                <text x="24" y="90" fill="#cbd5e1" fontSize="7.2" fontFamily="monospace">
                  42.8 Mpps · 0x8847 Guard
                </text>

                <rect x="166" y="62" width="140" height="36" rx="7" fill="#1e1b4b" stroke="#818cf8" strokeWidth="1.2" />
                <text x="176" y="77" fill="#c7d2fe" fontSize="8" fontFamily="monospace" fontWeight="bold">
                  AUTO SOAR PLAYBOOKS
                </text>
                <text x="176" y="90" fill="#cbd5e1" fontSize="7.2" fontFamily="monospace">
                  Netcool · Splunk · CISO
                </text>

                {/* Tier 3: Crypto + Break-Glass PAM */}
                <rect x="14" y="118" width="140" height="34" rx="7" fill="#2e1065" stroke="#c084fc" strokeWidth="1.2" />
                <text x="24" y="133" fill="#e9d5ff" fontSize="8" fontFamily="monospace" fontWeight="bold">
                  CatKDF PQC + QKD
                </text>
                <text x="24" y="145" fill="#cbd5e1" fontSize="7.2" fontFamily="monospace">
                  ML-KEM · HQC · ETSI 014
                </text>

                <rect x="166" y="118" width="140" height="34" rx="7" fill="#064e3b" stroke="#34d399" strokeWidth="1.2" />
                <text x="176" y="133" fill="#a7f3d0" fontSize="8" fontFamily="monospace" fontWeight="bold">
                  2-PERSON PAM + FIDO2
                </text>
                <text x="176" y="145" fill="#cbd5e1" fontSize="7.2" fontFamily="monospace">
                  RCDevs · WALLIX · Teleport
                </text>

                {/* Tier 4: Observability & Certified Audit Custody */}
                <rect x="14" y="168" width="292" height="31" rx="7" fill="#0f172a" stroke="#10b981" strokeWidth="1.2" />
                <text x="26" y="182" fill="#6ee7b7" fontSize="8.2" fontFamily="monospace" fontWeight="bold">
                  GRAFANA · PROMETHEUS · LOKI · OTEL · CERTIFIED PDF CUSTODY
                </text>
                <text x="26" y="193" fill="#94a3b8" fontSize="7.2" fontFamily="monospace">
                  18 OSS &amp; Commercial Telemetry Sinks · SHA-256 RFC 3161 Audit Trail
                </text>
              </svg>
            </div>

            <div className="pt-2 border-t border-slate-800/80 text-[11px] font-mono text-slate-400 flex items-center justify-between">
              <span>SecNumCloud · DORA · NIS2</span>
              <button
                type="button"
                onClick={() => onLaunchApp('architecture')}
                className="text-emerald-400 hover:text-emerald-300 font-semibold cursor-pointer"
              >
                {isFr ? 'Inspecter l’architecture HLD/LLD →' : 'Inspect HLD/LLD Architecture →'}
              </button>
            </div>
          </div>
        </div>
      </div>

      {/* Interactive PQC & QKD Architecture Deep-Dive */}
      <div className="rounded-xl border border-slate-800 bg-slate-900/60 p-6 lg:p-8 space-y-6">
        <div className="flex flex-col xl:flex-row xl:items-end justify-between gap-4 pb-5 border-b border-slate-800">
          <div className="space-y-1.5 max-w-2xl">
            <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
              <span className="text-purple-400 font-semibold">
                {isFr ? 'Architecture Quantique & Recherche' : 'Quantum-Safe Architecture & Research'}
              </span>
              <span aria-hidden="true">·</span>
              <span>NIST FIPS 203–206 + HQC</span>
              <span aria-hidden="true">·</span>
              <span>ETSI GS QKD 014/015/020 &amp; EuroQCI</span>
            </div>
            <h3
              className="text-xl sm:text-2xl font-bold tracking-tight text-slate-100"
              style={{ textWrap: 'balance' }}
            >
              {isFr
                ? 'Cryptographie Post-Quantique (PQC), QKD Optique/Spatial & Radar d’expiration CBOM'
                : 'Post-Quantum Cryptography (PQC), Optical/Space QKD & CBOM Expiry Radar'}
            </h3>
            <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
              {isFr
                ? 'Conçu contre la menace « Collecter aujourd’hui, déchiffrer demain » (HNDL) en combinant les standards NIST PQC (réseaux, codes correcteurs, hachage), la distribution quantique de clés QKD (fibre noire & satellite EuroQCI), notre Passerelle Quantique OT & IT et la documentation d’architecture HLD/LLD 7 niveaux.'
                : 'Engineered directly against Harvest-Now-Decrypt-Later (HNDL) adversaries with standardized lattice, code-based, and hash-based cryptography fused with physics-based QKD, our Bidirectional OT & IT Quantum Gateway, and our updated 7-tier PQC + QKD HLD/LLD architecture blueprints.'}
            </p>
          </div>

          <div className="flex flex-wrap items-center gap-2 shrink-0">
            <div className="inline-flex items-center p-1 bg-slate-950 border border-slate-800 rounded-lg font-mono text-xs">
              {(
                [
                  { id: 'pqc_standards', label: '01. NIST PQC & HQC' },
                  { id: 'qkd_modalities', label: isFr ? '02. QKD Optique & Spatial' : '02. Optical & Space QKD' },
                  { id: 'hybrid_cbom', label: isFr ? '03. CatKDF & Radar CBOM' : '03. CatKDF & Expiry Radar' },
                ] as const
              ).map((tab) => (
                <button
                  key={tab.id}
                  type="button"
                  onClick={() => setQuantumTab(tab.id)}
                  className={`px-3 py-1.5 rounded-md transition-colors whitespace-nowrap cursor-pointer ${
                    quantumTab === tab.id
                      ? 'bg-purple-500/20 text-purple-200 font-semibold border border-purple-500/40'
                      : 'text-slate-400 hover:text-slate-200'
                  }`}
                >
                  {tab.label}
                </button>
              ))}
            </div>

            <button
              type="button"
              onClick={() => onLaunchApp('architecture')}
              className="px-3.5 py-2 text-xs font-semibold text-cyan-200 bg-slate-950 hover:bg-slate-800 border border-cyan-700/70 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <Layers className="w-3.5 h-3.5 text-cyan-400" />
              <span>{isFr ? 'Docs HLD/LLD PQC & QKD' : 'PQC & QKD HLD/LLD Docs'}</span>
            </button>

            <button
              type="button"
              onClick={() => onLaunchApp('pqc_readiness')}
              className="px-4 py-2 text-xs font-semibold text-slate-950 bg-purple-400 hover:bg-purple-300 rounded-lg transition-colors inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer"
            >
              <Atom className="w-3.5 h-3.5" />
              <span>{isFr ? 'Ouvrir le Labo PQC & QKD' : 'Open PQC & QKD Lab'}</span>
              <ArrowRight className="w-3.5 h-3.5" />
            </button>
          </div>
        </div>

        {/* Tab 1: NIST PQC & HQC */}
        {quantumTab === 'pqc_standards' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {pqcCards.map((card) => (
              <div
                key={card.code}
                className="p-5 rounded-xl bg-slate-950 border border-slate-800 flex flex-col justify-between space-y-3"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs font-mono">
                    <span className="text-cyan-400 font-semibold">{card.code}</span>
                    <span className="text-slate-500">{card.family}</span>
                  </div>
                  <h4 className="text-sm font-bold text-slate-100">{card.name}</h4>
                  <p className="text-xs text-slate-400 leading-relaxed">{card.role}</p>
                </div>
                <div className="pt-3 border-t border-slate-800/80 text-[11px] font-mono text-purple-300">
                  {card.spec}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Tab 2: Optical & Space QKD */}
        {quantumTab === 'qkd_modalities' && (
          <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
            {qkdCards.map((card) => (
              <div
                key={card.code}
                className="p-5 rounded-xl bg-slate-950 border border-slate-800 flex flex-col justify-between space-y-3"
              >
                <div className="space-y-2">
                  <div className="flex items-center justify-between gap-2 text-xs font-mono">
                    <span className="text-purple-400 font-semibold">{card.code}</span>
                    <span className="text-emerald-400 tabular-nums">{card.range}</span>
                  </div>
                  <h4 className="text-sm font-bold text-slate-100">{card.name}</h4>
                  <p className="text-xs text-slate-400 leading-relaxed">{card.role}</p>
                </div>
                <div className="pt-3 border-t border-slate-800/80 text-[11px] font-mono text-cyan-300">
                  {card.standard}
                </div>
              </div>
            ))}
          </div>
        )}

        {/* Tab 3: Hybrid Key Combiner, CycloneDX CBOM & Mosca Expiry Radar */}
        {quantumTab === 'hybrid_cbom' && (
          <div className="space-y-5">
            <div className="grid grid-cols-1 lg:grid-cols-4 gap-3 font-mono text-xs">
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[11px] text-sky-400 font-semibold">
                  {isFr ? 'Couche 1 · Classique' : 'Layer 1 · Classical'}
                </div>
                <div className="text-slate-100 font-bold">X25519 / ECDH P-384</div>
                <div className="text-[11px] text-slate-400">
                  {isFr
                    ? 'Robustesse classique éprouvée & conformité FIPS'
                    : 'Proven classical hardness & FIPS compatibility'}
                </div>
              </div>
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[11px] text-purple-400 font-semibold">
                  {isFr ? 'Couche 2 · PQC Agile' : 'Layer 2 · PQC Agile'}
                </div>
                <div className="text-slate-100 font-bold">ML-KEM-1024 + HQC</div>
                <div className="text-[11px] text-slate-400">
                  {isFr
                    ? 'Défense réseaux + codes correcteurs contre les ordinateurs quantiques'
                    : 'Lattice + code-based defense against CRQCs'}
                </div>
              </div>
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1">
                <div className="text-[11px] text-emerald-400 font-semibold">
                  {isFr ? 'Couche 3 · Physique Quantique' : 'Layer 3 · Quantum Physics'}
                </div>
                <div className="text-slate-100 font-bold">ETSI GS QKD 014 / 020</div>
                <div className="text-[11px] text-slate-400">
                  {isFr
                    ? 'Détection d’interception Shor-Preskill à 11 % QBER'
                    : '11% Shor-Preskill QBER tap detection'}
                </div>
              </div>
              <div className="p-4 rounded-xl bg-cyan-950/35 border border-cyan-700/70 space-y-1">
                <div className="text-[11px] text-cyan-300 font-semibold">
                  {isFr ? 'Radar d’expiration automatisé' : 'Automated Expiry Radar'}
                </div>
                <div className="text-slate-100 font-bold">CycloneDX 1.6 CBOM</div>
                <div className="text-[11px] text-cyan-200/80">
                  {isFr
                    ? 'Tickets auto sur RSA/ECDSA exposés au risque Mosca HNDL'
                    : 'Auto-tickets RSA/ECDSA approaching Mosca HNDL'}
                </div>
              </div>
            </div>

            <div className="grid grid-cols-1 md:grid-cols-3 gap-4 font-mono text-xs tabular-nums">
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                <div className="text-cyan-400 font-bold">
                  {isFr ? '2026–2027 · Mandat immédiat' : '2026–2027 · Immediate Mandate'}
                </div>
                <p className="font-sans text-slate-300 leading-relaxed">
                  {isFr
                    ? 'Inventaire cryptographique complet (CBOM CycloneDX), déploiement TLS 1.3 X25519MLKEM768 & OpenSSH PQC, et signature CNSA 2.0.'
                    : 'Complete cryptographic inventory (CycloneDX CBOM), deploy TLS 1.3 X25519MLKEM768 & OpenSSH PQC, and adopt CNSA 2.0 software/firmware signing.'}
                </p>
              </div>
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                <div className="text-purple-400 font-bold">2030 · ANSSI / BSI / NIST IR 8547</div>
                <p className="font-sans text-slate-300 leading-relaxed">
                  {isFr
                    ? 'Dépréciation formelle de RSA-2048, Diffie-Hellman classique et ECDSA seul sur les systèmes critiques européens et fédéraux.'
                    : 'Formal deprecation of RSA-2048, classical Diffie-Hellman, and standalone ECDSA across EU high-risk systems and U.S. federal infrastructure.'}
                </p>
              </div>
              <div className="p-4 rounded-xl bg-slate-950 border border-slate-800 space-y-1.5">
                <div className="text-emerald-400 font-bold">
                  {isFr ? '2033–2035 · Bascule quantique complète' : '2033–2035 · Full Quantum Cutover'}
                </div>
                <p className="font-sans text-slate-300 leading-relaxed">
                  {isFr
                    ? 'Posture exclusivement CNSA 2.0 & EuroQCI sur les dorsales optiques inter-datacenters, corridors sous-marins et racines PKI souveraines.'
                    : 'Exclusive CNSA 2.0 & EuroQCI quantum-safe posture across inter-DC optical trunks, subsea corridors, and sovereign PKI root anchors.'}
                </p>
              </div>
            </div>
          </div>
        )}
      </div>

      {/* Newly Integrated Platform Capabilities — Comprehensive Bento Showcase */}
      <div className="space-y-6">
        <div className="flex flex-col lg:flex-row lg:items-end justify-between gap-4">
          <div className="max-w-2xl space-y-2">
            <p className="text-xs font-medium text-emerald-400">
              {isFr
                ? 'Dernières évolutions d’ingénierie · Modules opérationnels en direct'
                : 'Latest Engineering Releases · Live Interactive Command Modules'}
            </p>
            <h3
              className="text-xl sm:text-2xl font-bold tracking-tight text-slate-100"
              style={{ textWrap: 'balance' }}
            >
              {isFr
                ? 'Threat Intelligence, SOAR, Routage, Observabilité, PQC/QKD & Gouvernance PSSI'
                : 'Recently Shipped Threat Intelligence, SOAR, Routing, PQC/QKD & Security Policy Modules'}
            </h3>
          </div>
          <button
            type="button"
            onClick={() => onLaunchApp('overview')}
            className="text-xs font-semibold text-cyan-400 hover:text-cyan-300 inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer shrink-0"
          >
            <span>{isFr ? 'Ouvrir le Centre de Commande SOC' : 'Enter Live SOC Command Center'}</span>
            <ArrowRight className="w-3.5 h-3.5" />
          </button>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-12 gap-5">
          {/* Card 1 (7 cols): Animated Critical Feed, Quick-Action ASN Geofencing Dropdown & Visual Telemetry Charts */}
          <article className="lg:col-span-7 p-6 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-5">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
                <span className="text-cyan-400 font-semibold">
                  {isFr
                    ? '01. Télémétrie SOC & Flux Threat Intel animé'
                    : '01. Live SOC Telemetry & Animated Threat Feed'}
                </span>
                <span>
                  {isFr
                    ? 'Badges Critiques pulsés · Géofencing ASN · Watchlists'
                    : 'Glowing Critical Badges · ASN Geofencing · Watchlists'}
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Arcs Géodésiques D3, Score Réputation ASN & Abuse Lookup, Badges Pulsés & Export CSV'
                  : 'D3 Geodesic Arcs, Automated ASN Reputation & Abuse Lookup, Pulsing Badges & CSV Audit Export'}
              </h4>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                {isFr
                  ? 'Visualisez en direct les arcs géodésiques D3 reliant les ASN sources aux pare-feu OpenBSD PF et FreeBSD IPFW, inspectez une barre automatisée de réputation ASN et le lien Abuse Contact pour chaque indicateur, repérez les alertes critiques/hautes par animation pulsée et exportez vos IOC filtrés en CSV scellé SHA-256.'
                  : 'Trace live D3 geodesic arcs connecting originating ASNs directly to OpenBSD PF and FreeBSD IPFW firewall nodes, inspect an automated ASN reputation score bar and direct abuse contact lookup link on every indicator, spot critical and high threats via pulsing severity badges, and export filtered IOCs to SHA-256 sealed CSV reports.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={() => onLaunchApp('threat_intel')}
                className="px-3.5 py-2 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Radio className="w-3.5 h-3.5" />
                <span>{isFr ? 'Ouvrir le Flux Threat Intel' : 'Open Threat Feed & Charts'}</span>
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('overview')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Activity className="w-3.5 h-3.5 text-cyan-400" />
                <span>{isFr ? 'Télémétrie SOC 24h' : '24h SOC Telemetry'}</span>
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('cti_maps')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Satellite className="w-3.5 h-3.5 text-rose-400" />
                <span>{isFr ? 'Carte CTI BlackOps' : 'BlackOps CTI Map'}</span>
              </button>
            </div>
          </article>

          {/* Card 2 (5 cols): Automated SOAR Response Playbooks & Quick-Action ASN PF/nftables Rate-Limit Rule Builder */}
          <article className="lg:col-span-5 p-6 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-5">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2 text-xs font-mono text-slate-400">
                <span className="text-rose-400 font-semibold">
                  {isFr ? '02. SOAR automatisé & Règles pare-feu' : '02. Automated SOAR & Rule Builder'}
                </span>
                <span>eBPF XDP · OpenBSD PF · nftables</span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Playbooks SOAR autonomes & Générateur 1-Clic BGP RTBH (65535:666) + Table OpenBSD PF par ASN'
                  : 'Autonomous SOAR Playbooks & One-Click BGP RTBH (65535:666) + OpenBSD PF ASN Blackholing'}
              </h4>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                {isFr
                  ? 'Générez en un clic une annonce BGP Route-Based RTBH (RFC 5635/7999, communauté 65535:666 vers Null0 pour OpenBGPD & FRR), une table OpenBSD PF persistante (/etc/pf.tables) et un set Linux nftables couvrant tous les indicateurs du filtre ASN actif — avec diagramme d’architecture exportable en SVG ou ArchiMate 3.1 XML.'
                  : 'Instantly synthesize RFC 5635/7999 BGP Route-Based RTBH blackhole announcements (community 65535:666 to Null0 for OpenBGPD & FRR), persistent OpenBSD PF tables (/etc/pf.tables), and Linux nftables drop sets for every indicator matching the active ASN filter—complete with live packet-drop diagrams exportable to SVG or ArchiMate 3.1 XML.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={() => onLaunchApp('soar')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-rose-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Zap className="w-3.5 h-3.5" />
                <span>{isFr ? 'Playbooks SOAR' : 'SOAR Playbooks'}</span>
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('threat_intel')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>{isFr ? 'Générateur PF / nftables' : 'PF / nftables Builder'}</span>
              </button>
            </div>
          </article>

          {/* Card 3 (5 cols): MPLS L3VPN Edge LSR, ZeroTrustBSD CE & NetEng Lab */}
          <article className="lg:col-span-5 p-6 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-5">
            <div className="space-y-3">
              <div className="flex items-center justify-between gap-2 text-xs font-mono text-slate-400">
                <span className="text-amber-400 font-semibold">
                  {isFr ? '03. Edge LSR MPLS, ZeroTrustBSD CE & NetEng Lab' : '03. MPLS Edge LSR, ZeroTrustBSD CE & NetEng Lab'}
                </span>
                <span>LSP Loss/Jitter · SRv6 · QoS · DNSSEC</span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Edge LSR MPLS L3VPN (Perte/Gigue LSP), ZeroTrustBSD CE & Atelier Réseau'
                  : 'MPLS L3VPN Edge LSR (LSP Loss & Jitter), ZeroTrustBSD CE & NetEng Lab'}
              </h4>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                {isFr
                  ? 'Supervisez un nœud Edge LSR MPLS L3VPN dédié avec télémétrie temps réel de perte et gigue LSP (TI-LFA FRR < 50 ms), pilotez ZeroTrustBSD CE (ancres pf.conf, openbgpd/RPKI, BFD, IPFIX/Suricata/Zeek) et générez des configurations prêtes à copier pour WireGuard, IPsec, VXLAN, L2TPv3, MPLS, SRv6, DiffServ QoS/ECN et DNSSEC/DoT/DoH/DoQ Anycast.'
                  : 'Monitor a dedicated MPLS L3VPN Edge Label Switching Router (LSR) with real-time LSP path loss and jitter telemetry (<50ms TI-LFA FRR), operate ZeroTrustBSD CE (pf.conf anchors, openbgpd/RPKI, BFD, IPFIX/Suricata/Zeek), and synthesize ready-to-copy OpenBSD PF, FreeBSD ipfw, Linux iproute2/nftables/tc, FRRouting, and Unbound configs.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={() => onLaunchApp('routing_protocols')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-amber-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Network className="w-3.5 h-3.5" />
                <span>{isFr ? 'MPLS Edge LSR & NetEng Lab' : 'MPLS Edge LSR & NetEng Lab'}</span>
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('firewalls')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Terminal className="w-3.5 h-3.5 text-cyan-400" />
                <span>{isFr ? 'Cluster CARP / BSD' : 'CARP / BSD Cluster'}</span>
              </button>
            </div>
          </article>

          {/* Card 4 (7 cols): Grafana, Prometheus, Loki, OTel & 18 OSS / Commercial Telemetry Integrations */}
          <article className="lg:col-span-7 p-6 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-5">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
                <span className="text-emerald-400 font-semibold">
                  {isFr ? '04. Observabilité unifiée & Maillage télémétrique' : '04. Unified Observability & Telemetry Mesh'}
                </span>
                <span>Grafana · Prometheus · Loki · OTel · Datadog · Dynatrace</span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? '18 intégrations de télémétrie Open-Source & Entreprise (PromQL, LogQL & OTLP)'
                  : '18 Open-Source & Commercial Telemetry Integrations (PromQL, LogQL & OTLP)'}
              </h4>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                {isFr
                  ? 'Exportez des pipelines de supervision et d’alerte prêts pour la production vers Grafana, Prometheus, Loki, OpenTelemetry, VictoriaMetrics, Tempo, Vector, Zabbix, SigNoz, Netdata, Datadog, Dynatrace, New Relic, Splunk O11y, IBM Instana et Elastic.'
                  : 'Export production scrape configs, PromQL/LogQL alerting pipelines, and OTLP collectors for Grafana, Prometheus, Loki, OpenTelemetry, VictoriaMetrics, Tempo, Vector, Zabbix, SigNoz, Netdata, Datadog, Dynatrace, New Relic, Splunk O11y, IBM Instana, Elastic Observability, and Chronosphere.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={() => onLaunchApp('telemetry_matrix')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <BarChart3 className="w-3.5 h-3.5" />
                <span>{isFr ? 'Hub Grafana, Prometheus & Loki' : 'Grafana, Prometheus & Loki Hub'}</span>
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('siem_hub')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Server className="w-3.5 h-3.5" />
                <span>SIEM, Netcool &amp; CISO Assistant</span>
              </button>
            </div>
          </article>

          {/* Card 5 (6 cols): Two-Person Break-Glass PAM Approval Workflow */}
          <article className="lg:col-span-6 p-6 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-5">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
                <span className="text-purple-400 font-semibold">
                  {isFr ? '05. IAM Zero-Trust & Bastion PAM souverain' : '05. Zero-Trust IAM & Sovereign PAM'}
                </span>
                <span>RCDevs OpenOTP · FIDO2 · WALLIX · Teleport</span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Validation PAM d’urgence à 2 personnes & MFA matérielle FIDO2'
                  : 'Two-Person Break-Glass PAM Approvals & Hardware MFA Enforcement'}
              </h4>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                {isFr
                  ? 'Associez RCDevs WebADM/OpenOTP et FIDO2 à des octrois de sessions juste-à-temps à double validation sur WALLIX Bastion ou Teleport, avec synchronisation cryptographique dans CISO Assistant.'
                  : 'Pair RCDevs WebADM/OpenOTP & FIDO2 step-up verification with dual-custodian WALLIX Bastion or Teleport just-in-time session grants, automatically syncing every cryptographic approval receipt into CISO Assistant.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center justify-between gap-3 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={() => onLaunchApp('ztna')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-purple-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <KeyRound className="w-3.5 h-3.5" />
                <span>{isFr ? 'Ouvrir le workflow PAM d’urgence' : 'Open Break-Glass PAM Workflow'}</span>
              </button>
              <span className="text-[11px] font-mono text-slate-500">
                {isFr ? 'Double validation JIT · Synchro CISO' : 'Dual-Custodian JIT · CISO Sync'}
              </span>
            </div>
          </article>

          {/* Card 6 (6 cols): 8-Layer Defense-in-Depth Console & Certified Audit/Custody PDF */}
          <article className="lg:col-span-6 p-6 rounded-xl border border-slate-800 bg-slate-900/60 flex flex-col justify-between space-y-5">
            <div className="space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2 text-xs font-mono text-slate-400">
                <span className="text-emerald-400 font-semibold">
                  {isFr ? '06. Défense en profondeur & Preuves forensiques' : '06. Defense-in-Depth & Forensic Evidence'}
                </span>
                <span>{isFr ? '8 couches · 12 qualités · PDF SHA-256' : '8 Layers · 12 Qualities · SHA-256 PDF'}</span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Console Défense en profondeur (8 couches) & Dossiers PDF certifiés'
                  : '8-Layer Defense-in-Depth Console & Certified Compliance / Custody PDF'}
              </h4>
              <p className="text-xs sm:text-sm text-slate-400 leading-relaxed">
                {isFr
                  ? 'Éprouvez le confinement sur 8 couches concentriques et 12 qualités de durcissement, puis exportez des dossiers PDF certifiés scellant la chaîne de preuves SHA-256 et les pistes d’audit SecNumCloud/DORA/NIS2.'
                  : 'Stress-test breach containment across 8 concentric layers and 12 hardening qualities, then export court-ready certified PDF dossiers sealing hash-linked Forensic Chain of Custody blocks and SecNumCloud/DORA/NIS2 audit trails.'}
              </p>
            </div>

            <div className="flex flex-wrap items-center gap-2.5 pt-4 border-t border-slate-800">
              <button
                type="button"
                onClick={() => onLaunchApp('chain_of_custody')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <FileCheck2 className="w-3.5 h-3.5" />
                <span>{isFr ? 'Audit & Preuves PDF certifiés' : 'Certified Audit & Custody PDF'}</span>
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('architecture')}
                className="px-3.5 py-2 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Layers className="w-3.5 h-3.5 text-cyan-400" />
                <span>{isFr ? 'Plans HLD/LLD (PQC + QKD)' : 'HLD/LLD Blueprints (PQC + QKD)'}</span>
              </button>
            </div>
          </article>

          {/* Card 7 (12 cols): Enterprise Security Architecture Authority & PQC/QKD Engineering Stack */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-cyan-900/70 bg-slate-900/75 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-cyan-400 font-semibold">
                  {isFr
                    ? '07. Autorité Architecture Cybersécurité Senior · HLD / LLD PQC & QKD'
                    : '07. Senior Enterprise Security Architecture Authority · PQC & QKD HLD/LLD'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {isFr
                    ? 'Sûreté · Production Industrielle · PQC FIPS 203–206 · QKD ETSI 014/015'
                    : 'Safety · Industrial Production · NIST PQC FIPS 203–206 · ETSI QKD 014/015'}
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Conception, Préconisation & Documentation d’Architecture HLD/LLD (7 Niveaux dont QKD Optique, EuroQCI & Passerelle Quantique OT/IT)'
                  : 'Design Strategy, Advisory & 7-Tier PQC + Optical/EuroQCI QKD + OT & IT Quantum Gateway HLD/LLD Docs'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Référentiel opérationnel complet couvrant les 6 domaines clés exigés en France —{' '}
                  <strong className="text-slate-100">
                    Architecture sécurisée, Cloud souverain, Cryptographie PQC &amp; QKD, IAM/PAM, Sécurité réseaux &amp; protocoles, et Sécurité des OS
                  </strong>
                  {' '}— enrichi des plans HLD/LLD 7 niveaux (dont HLD-T7 Passerelle Quantique Bidirectionnelle OT &amp; IT ISA 62443 SL-4, NIST FIPS 203–206, HQC-192, DV/CV/TF-QKD, ESA EAGLE-1, BSI CatKDF), des clusters CARP/pfsync, des dorsales MPLS/SR-MPLS L3VPN, des firewalls Palo Alto/Fortinet/Check Point, F5 BIG-IP et LAN Datacenter Cisco Nexus/Arista EOS.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Complete operational reference covering the 6 enterprise security architecture pillars —{' '}
                  <strong className="text-slate-100">
                    Secure Architecture, Sovereign Cloud, PQC &amp; QKD Cryptography, IAM/PAM, Network &amp; Protocol Security, and OS Security
                  </strong>
                  {' '}— now updated with 7-tier HLD/LLD blueprints (incl. HLD-T7 Bidirectional OT &amp; IT Quantum Gateway ISA 62443 SL-4, NIST FIPS 203–206, HQC-192, DV/CV/TF-QKD, ESA EAGLE-1, BSI CatKDF), CARP/pfsync HA clusters, MPLS/SR-MPLS L3VPN transport, expert firewalls (Palo Alto, Fortinet, Check Point), F5 BIG-IP, and Datacenter LAN (Cisco Nexus, Arista EOS, OSPF/BGP &amp; VXLAN/EVPN).
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('architecture')}
                className="px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <ShieldCheck className="w-4 h-4" />
                <span>
                  {isFr
                    ? 'Ouvrir les Plans HLD/LLD PQC & QKD'
                    : 'Open PQC & QKD Architecture Docs'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </article>

          {/* Card 8 (12 cols): Security Policy Operations Hub (PSSI, L1 Controls, Waivers, MCO, Audits, Guides, Advisory, Teams & Tools) */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-emerald-900/70 bg-slate-900/75 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-emerald-400 font-semibold">
                  {isFr
                    ? '08. Gouvernance PSSI, Contrôles Niveau 1, Dérogations, MCO & Audits'
                    : '08. Security Policy (PSSI), Level-1 Controls, Waivers, MCO & Audits Hub'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {isFr
                    ? '14 Missions Opérationnelles · Langues strictement séparées (FR / EN / DE / ES / JA)'
                    : '14 Operational Mandates · Strictly Separated 5-Language UI (EN / FR / DE / ES / JA)'}
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Application PSSI, Contrôles périodiques N1, Dérogations, MCO Sécurité, Audits, Guides, Veille & Pilotage d’équipes'
                  : 'Security Policy Enforcement, Periodic Level-1 Controls, Waivers, Infrastructure MCO, Audits, Standards & Team Leadership'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Poste de pilotage complet couvrant la{' '}
                  <strong className="text-slate-100">
                    mise en application et le contrôle périodique de niveau 1 de la Politique de Sécurité, l’instruction et la validation des dérogations, le MCO des infrastructures de sécurité (supervision, incidents/problèmes, installation et configuration)
                  </strong>
                  , les audits internes/externes et remises en conformité, la rédaction de guides et standards (dont PQC &amp; QKD), la veille technologique, les propositions innovantes, la mise en œuvre d’architectures techniques, le pilotage d’équipes et le socle outils &amp; environnement.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Dedicated governance and engineering hub covering{' '}
                  <strong className="text-slate-100">
                    Security Policy enforcement, periodic Level-1 controls, formal waiver/derogation instruction and approval, and Security Infrastructure MCO (monitoring, incident/problem resolution, installation &amp; configuration)
                  </strong>
                  , internal/external audits &amp; remediation, security guides &amp; standards (including PQC &amp; QKD), tech watch, innovation proposals, technical architecture delivery, team leadership, and tools &amp; environment.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('security_policy_ops')}
                className="px-4 py-2.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <FileCheck2 className="w-4 h-4" />
                <span>
                  {isFr
                    ? 'Ouvrir le Hub PSSI, N1 & MCO'
                    : 'Open Security Policy & MCO Hub'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
            </div>
          </article>

          {/* Card 9 (12 cols): Dedicated MPLS Edge LSR Telemetry, ZeroTrustBSD CE & Multi-OS NetEng Lab */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-amber-800/70 bg-slate-900/75 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-amber-400 font-semibold">
                  {isFr
                    ? '09. Edge LSR MPLS L3VPN, Atelier Réseau Avancé & Matrice Zero-Day IAM/PAM'
                    : '09. MPLS L3VPN Edge LSR, Advanced NetEng Lab & Tri-Team IAM/PAM Zero-Day Matrix'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  WireGuard · IPsec · VXLAN · L2TPv3 · MPLS · SRv6 · DiffServ QoS/ECN · DNSSEC/Anycast
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Télémétrie Temps Réel Perte & Gigue LSP, Shaper QoS/ECN, Résolveur DNSSEC/DoT/DoH/DoQ & Génération Multi-OS'
                  : 'Real-Time LSP Path Loss & Jitter Telemetry, DiffServ QoS/ECN Shaper, DNSSEC/DoT/DoH/DoQ Anycast & Multi-OS Config Synthesis'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Pilotez un{' '}
                  <strong className="text-slate-100">
                    routeur Edge LSR MPLS L3VPN avec mesure en direct de perte et de gigue LSP
                  </strong>
                  , calculez instantanément vos budgets MTU/MSS multi-tunnels (WireGuard, IPsec, VXLAN, L2TPv3, MPLS, SRv6), façonnez vos files{' '}
                  <strong className="text-slate-100">DiffServ QoS / ECN</strong> et vérifiez vos chaînes{' '}
                  <strong className="text-slate-100">DNSSEC / DoT / DoH / DoQ &amp; BGP Anycast</strong>. Chaque module exporte des configurations prêtes à copier pour{' '}
                  <strong className="text-cyan-200">
                    OpenBSD PF, FreeBSD ipfw, Linux iproute2/nftables/tc, FRRouting et Unbound
                  </strong>
                  , complétées par la matrice Zero-Day IAM/PAM Red/Purple/Blue Team.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Operate a dedicated{' '}
                  <strong className="text-slate-100">
                    MPLS L3VPN Edge Label Switching Router (LSR) with real-time LSP path loss &amp; jitter telemetry
                  </strong>
                  , compute exact multi-encapsulation MTU/MSS budgets (WireGuard, IPsec, VXLAN, L2TPv3, MPLS, SRv6), tune a{' '}
                  <strong className="text-slate-100">DiffServ QoS / ECN traffic shaper</strong>, and validate{' '}
                  <strong className="text-slate-100">DNSSEC / DoT / DoH / DoQ &amp; BGP Anycast</strong> resolvers. Every module outputs ready-to-copy{' '}
                  <strong className="text-cyan-200">
                    OpenBSD PF, FreeBSD ipfw, Linux iproute2/nftables/tc, FRRouting, and Unbound
                  </strong>{' '}
                  configurations—paired with our Red/Purple/Blue Team IAM &amp; PAM Zero-Day intelligence workbench.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('routing_protocols')}
                className="px-4 py-2.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Network className="w-4 h-4" />
                <span>
                  {isFr
                    ? 'Ouvrir Edge LSR & NetEng Lab'
                    : 'Open Edge LSR & NetEng Lab'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('soar')}
                className="px-3.5 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-slate-200 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <ShieldCheck className="w-3.5 h-3.5 text-rose-400" />
                <span>
                  {isFr ? 'Zero-Day IAM/PAM Tri-Team' : 'IAM/PAM Zero-Day Matrix'}
                </span>
              </button>
            </div>
          </article>

          {/* Card 10 (12 cols): 6-Engine 3D WebGL, Black Ops Visual Studio & Vimana Sovereign Suite */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-emerald-700/70 bg-slate-900/80 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-emerald-400 font-semibold">
                  {isFr
                    ? '10. Studio Graphique 3D WebGL (6 Moteurs), Opérations Black Ops & Suite Vimana'
                    : '10. 6-Engine 3D WebGL Graphics Studio, Black Ops Operations & Vimana Sovereign Suite'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  Three.js WebGL2 BlackOps Stealth · 60fps Radar &amp; EMCON Scope · MITRE Engage Mesh · OT &amp; IT Quantum Gateway
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Cœur 3D WebGL Furtif, Radar Tactique Black Ops 60fps, Maillage MITRE Engage, Tarpit TCP & Passerelle Quantique OT/IT'
                  : 'Stealth 3D WebGL Core, 60fps Black Ops Tactical Radar, MITRE Engage Deception Mesh, TCP Tarpit & OT/IT Quantum Gateway'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Pilotez un{' '}
                  <strong className="text-slate-100">Studio Graphique temps réel à 6 moteurs</strong>{' '}
                  (Cœur Cyber 3D WebGL avec finition Obsidian BlackOps &amp; anneau radar 3D, Flux paquets noyau 60fps, Chord D3, Cascade spectrale BlackOps, Sunburst &amp;{' '}
                  <strong className="text-emerald-300">Moteur Visuel Tactique Black Ops</strong> : radar phosphore 60fps, maillage vectoriel MITRE Engage, oscilloscope EMCON zéro-fuite, Tarpit TCP Window-Zero &amp; règles OpenBSD PF / FreeBSD IPFW / Linux nftables) couplé au studio{' '}
                  <strong className="text-slate-100">Quad-Équipe Red × Purple × Blue × Black Ops</strong> et à la{' '}
                  <strong className="text-cyan-200">Passerelle Quantique Bidirectionnelle OT &amp; IT (ISA 62443 SL-4 + CatKDF + QKD)</strong>.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Command a{' '}
                  <strong className="text-slate-100">6-engine Real-Time Visual Graphics Studio</strong>{' '}
                  (Three.js 3D WebGL Sovereign Core with BlackOps Stealth finish &amp; rotating 3D radar ring, 60fps Kernel Packet Flow, D3 Chord, BlackOps Spectral Waterfall, Defense Sunburst, and{' '}
                  <strong className="text-emerald-300">Black Ops Tactical Visual Engine</strong>: 60fps phosphor sinkhole radar, interactive MITRE Engage deception SVG mesh, zero-leakage EMCON oscilloscope, deceptive TCP Window-Zero tarpit, and OpenBSD PF / FreeBSD IPFW / Linux nftables rulesets) paired with the{' '}
                  <strong className="text-slate-100">Quad-Team Red × Purple × Blue × Black Ops</strong> studio and{' '}
                  <strong className="text-cyan-200">Bidirectional OT &amp; IT Quantum Gateway (ISA 62443 SL-4 + CatKDF + QKD)</strong>.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('overview')}
                className="px-4 py-2.5 rounded-lg bg-emerald-400 hover:bg-emerald-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Activity className="w-4 h-4" />
                <span>
                  {isFr
                    ? 'Ouvrir Studio 6 Moteurs & Black Ops'
                    : 'Open 6-Engine Studio & Black Ops'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('military_defense')}
                className="px-3.5 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-emerald-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Network className="w-3.5 h-3.5" />
                <span>
                  {isFr ? 'Radar Défense & EMCON' : 'Defense & Black Ops Radar'}
                </span>
              </button>
            </div>
          </article>

          {/* Card 11 (12 cols): Black Ops Secure Drop Telemetry Drawer, Animated Security Classification Selector & PQC Key Fingerprint */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-cyan-800/70 bg-slate-900/80 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-cyan-400 font-semibold">
                  {isFr
                    ? '11. Sas Dépôt Sécurisé Black Ops dans le Tiroir de Télémétrie'
                    : '11. Black Ops Secure Drop Panel in Live Telemetry Stream Drawer'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  {isFr
                    ? 'Confidentiel · Secret · Très Secret · Quantique-Sécurisé · Empreinte ML-KEM-1024'
                    : 'Confidential · Secret · Top Secret · Quantum-Secured · ML-KEM-1024 Key Fingerprint'}
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Flux Chiffrés Actifs Furtifs & Recon Silencieuse, Sélecteur de Classification Animé & Empreinte Cryptographique PQC'
                  : 'Encrypted Covert Asset & Silent Recon Drops, Animated Security Classification Selector & Live PQC Key Fingerprint'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Intégré directement dans le{' '}
                  <strong className="text-slate-100">tiroir inférieur Live Telemetry Stream</strong>, le sas{' '}
                  <strong className="text-emerald-300">Black Ops Secure Drop</strong> diffuse en temps réel des journaux d’actifs furtifs et des flux de reconnaissance silencieuse chiffrés PQC. Filtrez instantanément via le{' '}
                  <strong className="text-cyan-200">sélecteur animé de classification de sécurité</strong> (Confidentiel, Secret, Très Secret, Quantique-Sécurisé), vérifiez et copiez l’
                  <strong className="text-slate-100">empreinte de clé chiffrée ML-KEM-1024</strong> (matrice visuelle déterministe, formats SHA-256 / 4×4 HEX / FIPS-203 et rotation Rekey PQC), exportez des archives WORM JSON, zéroïsez la RAM ou escaladez un dépôt en règle de chasse SOC.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Built directly into the bottom{' '}
                  <strong className="text-slate-100">Live Telemetry Stream Drawer</strong>, the{' '}
                  <strong className="text-emerald-300">Black Ops Secure Drop</strong> panel streams PQC-encrypted covert asset logs and silent reconnaissance feeds synchronized with live pause, speed, and clear controls. Filter across tiers via an{' '}
                  <strong className="text-cyan-200">interactive animated security classification badge selector</strong> (Confidential, Secret, Top Secret, Quantum-Secured), inspect and copy the live{' '}
                  <strong className="text-slate-100">ML-KEM-1024 encrypted key fingerprint</strong> (deterministic visual matrix, SHA-256 / 4×4 HEX / FIPS-203 formats, epoch rotation), export sealed WORM JSON bundles, zeroize ephemeral RAM, or escalate any drop directly into a hunt rule.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('overview')}
                className="px-4 py-2.5 rounded-lg bg-cyan-400 hover:bg-cyan-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <EyeOff className="w-4 h-4" />
                <span>
                  {isFr ? 'Ouvrir le Tiroir Black Ops Drop' : 'Launch Black Ops Drop Drawer'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('pqc_readiness')}
                className="px-3.5 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-cyan-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Fingerprint className="w-3.5 h-3.5" />
                <span>{isFr ? 'Clés PQC & QKD' : 'PQC & QKD Keys'}</span>
              </button>
            </div>
          </article>

          {/* Card 12 (12 cols): OpenBSD, FreeBSD & Linux Multi-OS Kernel Lab, Config Synthesizer & 3-Tier Monoculture Elimination */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-purple-800/70 bg-slate-900/80 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-purple-400 font-semibold">
                  {isFr
                    ? '12. Laboratoire Noyaux OpenBSD, FreeBSD & Linux · Synthétiseur & Anti-Monoculture'
                    : '12. OpenBSD, FreeBSD & Linux Kernel Lab, Config Synthesizer & 3-Tier Monoculture Elimination'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  OpenBSD 7.8 (PF/pledge/KARL/SEV-ES) · FreeBSD 15 (OpenZFS/VNET/Capsicum/kTLS/DTrace) · Linux 6.14 (XDP/sched_ext/IPE/IP-TFS)
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Matrice Capacités Noyau, Générateur Multi-OS (.sh) & Simulateur de Confinement Zero-Day 3 Niveaux'
                  : 'Interactive Multi-OS Kernel Matrix, Production Config Synthesizer (.sh) & Live 3-Tier Zero-Day Containment Simulator'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Comparez et exploitez tout l’arsenal{' '}
                  <strong className="text-purple-300">OpenBSD 7.6–7.8</strong>,{' '}
                  <strong className="text-emerald-300">FreeBSD 14.2–15.x</strong> et{' '}
                  <strong className="text-cyan-300">Linux 6.12–6.14+</strong> : générez simultanément des configurations prêtes pour la production (périmètre DDoS/BGP/RPKI, sonde passive EMCON-3 &amp; tarpit, dorsale PQC IP-TFS + coffre OpenZFS WORM, micro-enclaves SEV-ES/VNET/Landlock) et éprouvez 3 architectures hétérogènes éliminant toute monoculture noyau face aux Zero-Day.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Explore and operationalize the full{' '}
                  <strong className="text-purple-300">OpenBSD 7.6–7.8</strong>,{' '}
                  <strong className="text-emerald-300">FreeBSD 14.2–15.x</strong>, and{' '}
                  <strong className="text-cyan-300">Linux 6.12–6.14+</strong> security stack: synthesize simultaneous production configs (DDoS/BGP/RPKI edge, EMCON-3 passive tap &amp; tarpit, PQC IP-TFS trunk &amp; OpenZFS WORM vault, SEV-ES/VNET/Landlock enclaves) and stress-test 3 heterogeneous topologies that halt zero-day blast radius across independent kernels.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('multi_os_lab')}
                className="px-4 py-2.5 rounded-lg bg-purple-400 hover:bg-purple-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Terminal className="w-4 h-4" />
                <span>
                  {isFr ? 'Ouvrir Labo OpenBSD / FreeBSD / Linux' : 'Open Multi-OS Kernel Lab'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('firewalls')}
                className="px-3.5 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-purple-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <ShieldCheck className="w-3.5 h-3.5" />
                <span>{isFr ? 'Flotte Pare-Feux' : 'Firewall Fleet'}</span>
              </button>
            </div>
          </article>

          {/* Card 13 (12 cols): Enterprise PAM & Zero-Trust Micro-Segmentation Integration Hub (CyberArk, WALLIX, Illumio, VMware NSX 4.x & Avi WAF) */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-amber-800/70 bg-slate-900/80 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-amber-400 font-semibold">
                  {isFr
                    ? '13. Hub d’Intégration PAM & Micro-Segmentation Zero-Trust (5 Plateformes)'
                    : '13. Enterprise PAM & Zero-Trust Micro-Segmentation Hub (5 Platforms)'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  CyberArk Privilege Cloud / Conjur · WALLIX Bastion (CSPN/BSZ) · Illumio Core PCE · VMware NSX 4.x DFW · Avi WAF
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Synthétiseur REST API Multi-Plateformes, Simulateur SOAR Boucle Fermée & Vérificateur d’Architecture NSX 4.x + Avi'
                  : '5-Platform REST API & Policy Synthesizer, Closed-Loop SOAR Containment Simulator & NSX 4.x + Avi Architecture Verifier'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Unifiez les connecteurs temps réel de gestion des accès à privilèges et la micro-segmentation L3–L7 : pilotez{' '}
                  <strong className="text-amber-300">CyberArk Privilege Cloud / Conjur</strong>,{' '}
                  <strong className="text-cyan-300">WALLIX Bastion v3</strong> (ANSSI CSPN / BSI BSZ) et{' '}
                  <strong className="text-emerald-300">Illumio Core PCE v2</strong> (confinement PAM↔VEN), synchronisez de manière bidirectionnelle les politiques{' '}
                  <strong className="text-purple-300">VMware NSX-T 4.2 DFW</strong> et{' '}
                  <strong className="text-rose-300">NSX Advanced Load Balancer (Avi 30.2 WAF)</strong> directement dans la flotte pare-feu, et exportez la topologie Zero-Trust en ArchiMate 3.1 XML ou SVG.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Unify live Privileged Access Management connectors with L3–L7 micro-segmentation: orchestrate{' '}
                  <strong className="text-amber-300">CyberArk Privilege Cloud / Conjur</strong>,{' '}
                  <strong className="text-cyan-300">WALLIX Bastion v3</strong> (ANSSI CSPN / BSI BSZ), and{' '}
                  <strong className="text-emerald-300">Illumio Core PCE v2</strong> (PAM↔VEN ringfencing), run bidirectional{' '}
                  <strong className="text-purple-300">VMware NSX-T 4.2 DFW</strong> and{' '}
                  <strong className="text-rose-300">NSX Advanced Load Balancer (Avi 30.2 WAF)</strong> policy sync across your firewall fleet, and export the Zero-Trust topology to ArchiMate 3.1 XML or SVG.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('pam_microseg_hub')}
                className="px-4 py-2.5 rounded-lg bg-amber-400 hover:bg-amber-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <KeyRound className="w-4 h-4" />
                <span>
                  {isFr ? 'Ouvrir Hub PAM & Micro-Seg' : 'Open PAM & Micro-Seg Hub'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('firewalls')}
                className="px-3.5 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-amber-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Network className="w-3.5 h-3.5" />
                <span>{isFr ? 'Sync Flotte NSX-T & Avi' : 'NSX-T & Avi Fleet Sync'}</span>
              </button>
            </div>
          </article>

          {/* Card 14 (12 cols): Live Threat Metrics Diagrams, 1-Click BGP RTBH + OpenBSD PF & Native ArchiMate 3.1 XML / Vector SVG Exports */}
          <article className="lg:col-span-12 p-6 rounded-xl border border-indigo-700/70 bg-slate-900/85 flex flex-col xl:flex-row xl:items-center justify-between gap-6">
            <div className="space-y-3 max-w-4xl">
              <div className="flex flex-wrap items-center gap-2 text-xs font-mono text-slate-400">
                <span className="text-indigo-400 font-semibold">
                  {isFr
                    ? '14. Télémétrie Visuelle BGP RTBH + OpenBSD pf & Export Architecture ArchiMate 3.1 / SVG'
                    : '14. Live BGP RTBH + OpenBSD pf Visual Telemetry & Native ArchiMate 3.1 XML / SVG Exports'}
                </span>
                <span aria-hidden="true">·</span>
                <span>
                  RFC 5635 / RFC 7999 (65535:666) · OpenBSD pfctl · Open Group ArchiMate 3.1 (.archimate.xml) · Standalone Vector SVG
                </span>
              </div>
              <h4 className="text-lg font-bold text-slate-100">
                {isFr
                  ? 'Badges Critiques/Élevés Pulsés, Graphiques ASN Interactifs & Export Direct vers Archi, Sparx EA, BiZZdesign et Figma'
                  : 'Pulsing Critical/High Threat Metrics, Interactive ASN Charts & One-Click Export to Archi, Sparx EA, BiZZdesign & Figma'}
              </h4>
              {isFr ? (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Isolez instantanément tout réseau par <strong className="text-cyan-300">filtre ASN dédié</strong> ou en cliquant sur une barre du graphique de concentration ASN, repérez immédiatement les hausses critiques et élevées grâce aux{' '}
                  <strong className="text-rose-300">badges de sévérité pulsés</strong>, générez en 1 clic le bundle atomique{' '}
                  <strong className="text-amber-300">BGP RTBH (65535:666 → Null0) + OpenBSD pf</strong>, et exportez tous les schémas d’architecture (RTBH/PF, Radar Géofence, Arcs D3 BSD, PAM Zero-Trust, TOGAF SOC et Topologie Force D3) en{' '}
                  <strong className="text-indigo-300">ArchiMate 3.1 Open Exchange XML</strong> ou en <strong className="text-emerald-300">SVG vectoriel autonome</strong>.
                </p>
              ) : (
                <p className="text-xs sm:text-sm text-slate-300 leading-relaxed">
                  Isolate any originating network via the dedicated <strong className="text-cyan-300">table ASN filter</strong> or clickable ASN concentration bar chart, spot elevated threats immediately with{' '}
                  <strong className="text-rose-300">smooth pulsing critical and high metric badges</strong>, trigger one-click{' '}
                  <strong className="text-amber-300">BGP RTBH (65535:666 → Null0) + OpenBSD pf</strong> mitigation bundles, and export every architecture diagram (RTBH/PF pipeline, Geofence Radar, D3 ASN→BSD map, PAM Zero-Trust topology, TOGAF SOC corridor map, and Force-Directed System Topology) to{' '}
                  <strong className="text-indigo-300">Open Group ArchiMate 3.1 XML</strong> or <strong className="text-emerald-300">standalone vector SVG</strong>.
                </p>
              )}
            </div>

            <div className="flex flex-wrap items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => onLaunchApp('threat_intel')}
                className="px-4 py-2.5 rounded-lg bg-indigo-400 hover:bg-indigo-300 text-slate-950 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Zap className="w-4 h-4" />
                <span>
                  {isFr ? 'Tester BGP RTBH + Export' : 'Try BGP RTBH & Diagram Export'}
                </span>
                <ArrowRight className="w-3.5 h-3.5" />
              </button>
              <button
                type="button"
                onClick={() => onLaunchApp('architecture')}
                className="px-3.5 py-2.5 rounded-lg bg-slate-950 hover:bg-slate-800 border border-slate-700 text-indigo-300 text-xs font-semibold inline-flex items-center gap-1.5 whitespace-nowrap cursor-pointer transition-colors"
              >
                <Layers className="w-3.5 h-3.5" />
                <span>{isFr ? 'Topologie ArchiMate / SVG' : 'ArchiMate / SVG Topologies'}</span>
              </button>
            </div>
          </article>
        </div>
      </div>
    </div>
  );
};
